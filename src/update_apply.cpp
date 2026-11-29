// ===========================================================================
//  自动更新 · 检查阶段（HTTP 拉清单 → 解析 → 给结论）
//
//  ★ HTTP 通道是从 mod_lib.cpp 搬过来的**精简副本**。不直接引用那份的原因：
//    SplitUrl/HttpGet 在 mod_lib.cpp 的匿名 namespace 里，跨翻译单元用不了。
//    那份服务着特征库更新（在跑的稳定功能），为了复用去动它的可见性是拿主功能冒险。
//    两份实现暂时共存，各自独立，谁坏了不影响另一个。
//    ★ 原实现踩过的坑已经带过来：**URL 必须剥端口**，否则带显式端口的地址
//      （本地联调 / 内网源）会让 WinHttpConnect 收到 "127.0.0.1:8099" 当主机名，
//      报 err=87，而错误文案会把人引向"网络问题"。
//    ★ 新增一条原实现没有的：**允许跟随重定向**。原实现 status!=200 即失败，
//      3xx 一律当错；清单地址将来若从静态站换成带跳转的对象存储，会直接炸。
//      这里显式打开 WINHTTP_OPTION_REDIRECT_POLICY_ALWAYS。
// ===========================================================================

#include "update_apply.h"

#include <windows.h>
#include <winhttp.h>

#include <cstdlib>
#include <fstream>
#include <string>

#include "common.h"
#include "version.h"

#pragma comment(lib, "winhttp.lib")

namespace sf {
namespace updater {

namespace {

/** 编译期默认清单地址。★ 这个地址会随客户端发出去，改它等于让老客户端失联。 */
constexpr const char* kDefaultSource =
    "https://updates.silverfoxguard.dpdns.org/version.json";

/** 清单体上限：256 KB。清单是平铺小 JSON，超过这个量级一定是拿错文件了。 */
constexpr long long kMaxManifestBytes = 256 * 1024;

std::string TrimCopy(const std::string& s) {
  size_t b = 0, e = s.size();
  while (b < e && (unsigned char)s[b] <= ' ') ++b;
  while (e > b && (unsigned char)s[e - 1] <= ' ') --e;
  return s.substr(b, e - b);
}

bool StartsWith(const std::string& s, const char* p) {
  const size_t n = ::strlen(p);
  return s.size() >= n && s.compare(0, n, p) == 0;
}

std::wstring Utf8ToWide(const std::string& s) {
  if (s.empty()) return std::wstring();
  const int n = MultiByteToWideChar(CP_UTF8, 0, s.data(), (int)s.size(), nullptr, 0);
  if (n <= 0) return std::wstring();
  std::wstring w((size_t)n, L'\0');
  MultiByteToWideChar(CP_UTF8, 0, s.data(), (int)s.size(), &w[0], n);
  return w;
}

std::string WideToUtf8(const std::wstring& w) {
  if (w.empty()) return std::string();
  const int n = WideCharToMultiByte(CP_UTF8, 0, w.data(), (int)w.size(), nullptr, 0, nullptr, nullptr);
  if (n <= 0) return std::string();
  std::string s((size_t)n, '\0');
  WideCharToMultiByte(CP_UTF8, 0, w.data(), (int)w.size(), &s[0], n, nullptr, nullptr);
  return s;
}

/** %ProgramData%\SilvoxSecurity（不带尾部反斜杠）。 */
std::wstring DataDirW() {
  wchar_t buf[MAX_PATH] = {0};
  const DWORD n = GetEnvironmentVariableW(L"ProgramData", buf, MAX_PATH);
  const std::wstring base = (n > 0 && n < MAX_PATH) ? std::wstring(buf, n) : std::wstring(L"C:\\ProgramData");
  return base + L"\\SilvoxSecurity";
}

/**
 * 拆 URL。★ 支持显式端口与 IPv6 字面量 —— 少了这段，本地 8099 直接连不上。
 */
bool SplitUrl(const std::string& url, bool& https, std::wstring& host, DWORD& outPort,
              std::wstring& path, std::string& err) {
  const std::string u = TrimCopy(url);
  https = true;
  std::string rest;
  if (StartsWith(u, "https://")) rest = u.substr(8);
  else if (StartsWith(u, "http://")) { rest = u.substr(7); https = false; }
  else { err = "URL 必须以 http:// 或 https:// 开头"; return false; }

  const size_t slash = rest.find('/');
  const std::string hp = (slash == std::string::npos) ? rest : rest.substr(0, slash);
  const std::string p = (slash == std::string::npos) ? std::string("/") : rest.substr(slash);

  std::string h, portTxt;
  if (!hp.empty() && hp[0] == '[') {
    const size_t close = hp.find(']');
    if (close == std::string::npos) { err = "IPv6 主机缺少 ']'"; return false; }
    h = hp.substr(1, close - 1);
    const std::string tail = hp.substr(close + 1);
    if (!tail.empty()) {
      if (tail[0] != ':') { err = "IPv6 主机后应为 ':端口'"; return false; }
      portTxt = tail.substr(1);
    }
  } else {
    const size_t colon = hp.find(':');
    if (colon == std::string::npos) h = hp;
    else { h = hp.substr(0, colon); portTxt = hp.substr(colon + 1); }
  }
  if (h.empty()) { err = "URL 缺少主机名"; return false; }

  if (portTxt.empty()) {
    outPort = https ? INTERNET_DEFAULT_HTTPS_PORT : INTERNET_DEFAULT_HTTP_PORT;
  } else {
    if (portTxt.size() > 5) { err = "URL 端口过长：" + portTxt; return false; }
    for (size_t i = 0; i < portTxt.size(); ++i) {
      if (portTxt[i] < '0' || portTxt[i] > '9') { err = "URL 端口含非数字字符：" + portTxt; return false; }
    }
    const long long pv = std::atoll(portTxt.c_str());
    if (pv < 1 || pv > 65535) { err = "URL 端口超出 1~65535：" + portTxt; return false; }
    outPort = (DWORD)pv;
  }

  host = Utf8ToWide(h);
  path = Utf8ToWide(p);
  if (host.empty() || path.empty()) { err = "URL 主机或路径转换失败"; return false; }
  return true;
}

}  // namespace

/**
 * 一次 GET，收进内存。
 * @returns 拿到 200 且读完返回 true；其余情况 false 并填 err。
 */
bool HttpGetBody(const std::string& url, unsigned long timeoutMs, long long maxBytes,
                 std::string& body, unsigned long& status, std::string& err) {
  body.clear();
  status = 0;
  bool https = true;
  std::wstring host, path;
  DWORD port = INTERNET_DEFAULT_HTTPS_PORT;
  if (!SplitUrl(url, https, host, port, path, err)) return false;

  HINTERNET hSess = WinHttpOpen(L"SilvoxSecurity/1.0 (update)",
                                WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,
                                WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
  if (!hSess) { err = "WinHttpOpen 失败"; return false; }
  WinHttpSetTimeouts(hSess, (int)timeoutMs, (int)timeoutMs, (int)timeoutMs, (int)timeoutMs);

  bool ok = false;
  HINTERNET hConn = nullptr, hReq = nullptr;
  do {
    hConn = WinHttpConnect(hSess, host.c_str(), (INTERNET_PORT)port, 0);
    if (!hConn) { err = "连接失败（错误码 " + std::to_string((long long)GetLastError()) + "）"; break; }

    hReq = WinHttpOpenRequest(hConn, L"GET", path.c_str(), nullptr,
                              WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES,
                              https ? WINHTTP_FLAG_SECURE : 0);
    if (!hReq) { err = "建请求失败（错误码 " + std::to_string((long long)GetLastError()) + "）"; break; }

    // ★ 允许跟 3xx。静态站当前不会跳，但换源时不该因此炸掉。
    DWORD policy = WINHTTP_OPTION_REDIRECT_POLICY_ALWAYS;
    WinHttpSetOption(hReq, WINHTTP_OPTION_REDIRECT_POLICY, &policy, sizeof(policy));

    if (!WinHttpSendRequest(hReq, WINHTTP_NO_ADDITIONAL_HEADERS, 0, nullptr, 0, 0, 0) ||
        !WinHttpReceiveResponse(hReq, nullptr)) {
      err = "请求失败（错误码 " + std::to_string((long long)GetLastError()) + "）";
      break;
    }

    DWORD st = 0, len = sizeof(st);
    WinHttpQueryHeaders(hReq, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                        WINHTTP_HEADER_NAME_BY_INDEX, &st, &len, WINHTTP_NO_HEADER_INDEX);
    status = st;
    if (st != 200) {
      err = (st == 404) ? "HTTP 404（清单文件不存在）"
                        : ("HTTP " + std::to_string((long long)st));
      break;
    }

    for (;;) {
      DWORD avail = 0;
      if (!WinHttpQueryDataAvailable(hReq, &avail) || avail == 0) break;
      char buf[8192];
      DWORD want = avail < sizeof(buf) ? avail : (DWORD)sizeof(buf);
      DWORD read = 0;
      if (!WinHttpReadData(hReq, buf, want, &read) || read == 0) break;
      if (maxBytes > 0 && (long long)body.size() + read > maxBytes) {
        err = "清单超过 " + std::to_string(maxBytes) + " 字节";
        break;
      }
      body.append(buf, read);
    }
    if (!err.empty()) break;
    ok = true;
  } while (false);

  if (hReq) WinHttpCloseHandle(hReq);
  if (hConn) WinHttpCloseHandle(hConn);
  WinHttpCloseHandle(hSess);
  if (ok && body.empty()) { err = "清单为空"; return false; }
  return ok;
}

std::string InstalledVersionPath() {
  return WideToUtf8(DataDirW() + L"\\version.txt");
}

std::string ReadInstalledVersion() {
  const std::wstring path = DataDirW() + L"\\version.txt";
  std::ifstream f(path.c_str());
  if (!f) return std::string();
  std::string line;
  if (!std::getline(f, line)) return std::string();
  const std::string t = TrimCopy(line);
  // 只认合法的 previewN，其余（手改错的、空的、带 BOM 的）一律当未知，
  // 交给 Decide() 的"未知 ⇒ 放行一次"处理。
  if (ParsePreviewSeq(t) < 0) return std::string();
  return t;
}

long long ReadInstalledBuild() {
  // version.txt 可选第二行 = build 序号。历史文件只有一行，就返回 0（未知）。
  const std::wstring path = DataDirW() + L"\\version.txt";
  std::ifstream f(path.c_str());
  if (!f) return 0;
  std::string line;
  if (!std::getline(f, line)) return 0;   // 第一行 = 版本
  if (!std::getline(f, line)) return 0;   // 没有第二行
  const std::string t = TrimCopy(line);
  if (t.empty() || t.size() > 9) return 0;
  for (char c : t) {
    if (c < '0' || c > '9') return 0;
  }
  return std::atoll(t.c_str());
}

std::string SourceOverridePath() {
  return WideToUtf8(DataDirW() + L"\\update_source.txt");
}

std::string SourceUrl() {
  const std::string path = SourceOverridePath();
  std::ifstream f(Utf8PathW(path).c_str());
  if (f) {
    std::string line;
    while (std::getline(f, line)) {
      const std::string t = TrimCopy(line);
      if (t.empty() || t[0] == '#') continue;
      return t;
    }
  }
  return std::string(kDefaultSource);
}

const char* DecisionName(Decision d) {
  switch (d) {
    case Decision::UpToDate: return "uptodate";
    case Decision::Available: return "available";
    default: return "unknown";
  }
}

bool CheckOnce(CheckResult& out, unsigned long timeoutMs) {
  out = CheckResult();
  out.localVersion = ReadInstalledVersion();
  out.localVersionKnown = !out.localVersion.empty();
  // ★★★ 绝对不要在这里回退到 version::kProductVersion：
  //   preview4 装机的机器没有 version.txt，一旦拿编译期常量兜底成 preview5，
  //   它就会认为"我已经是 preview5 了"⇒ 永远不更新 ⇒ 这批人死锁。
  //   读不到就是未知，交给 Decide() 按"未知放行一次"处理。
  out.localBuild = ReadInstalledBuild();
  out.checkedAtMs = (long long)GetTickCount64();

  const std::string src = SourceUrl();
  std::string err;
  if (!IsSafeDownloadUrl(src, err)) {
    out.err = "清单地址不可用（" + src + "）：" + err;
    return false;
  }

  std::string body;
  unsigned long status = 0;
  if (!HttpGetBody(src, timeoutMs, kMaxManifestBytes, body, status, err)) {
    out.err = "拉取清单失败（" + src + "）：" + err;
    return false;
  }

  RemoteVersion rv;
  if (!ParseVersionJson(body, rv, err)) {
    out.err = "清单解析失败：" + err;
    return false;
  }

  out.remote = rv;
  out.decision = Decide(rv, out.localVersion, out.localBuild);
  out.mandatory = IsBelowMinSupported(rv, out.localVersion);
  out.ok = true;
  return true;
}

std::string CheckResultJson(const CheckResult& r) {
  std::string j = "{";
  j += "\"ok\":" + std::string(r.ok ? "true" : "false");
  j += ",\"err\":" + JsonString(r.err);
  j += ",\"decision\":" + JsonString(DecisionName(r.decision));
  j += ",\"localVersion\":" + JsonString(r.localVersion);
  j += ",\"localVersionKnown\":" + std::string(r.localVersionKnown ? "true" : "false");
  j += ",\"localBuild\":" + std::to_string(r.localBuild);
  j += ",\"mandatory\":" + std::string(r.mandatory ? "true" : "false");
  j += ",\"latest\":" + JsonString(r.remote.latest);
  j += ",\"build\":" + std::to_string(r.remote.build);
  j += ",\"minSupported\":" + JsonString(r.remote.minSupported);
  j += ",\"url\":" + JsonString(r.remote.url);
  j += ",\"sha256\":" + JsonString(r.remote.sha256);
  j += ",\"size\":" + std::to_string(r.remote.size);
  // notes 是嵌套对象，原样内联（已经是合法 JSON 文本，不能再 JsonString 一次）
  j += ",\"notes\":";
  j += r.remote.notesJson.empty() ? std::string("null") : r.remote.notesJson;
  j += ",\"publishedAt\":" + JsonString(r.remote.publishedAt);
  j += ",\"source\":" + JsonString(SourceUrl());
  j += "}";
  return j;
}

}  // namespace updater
}  // namespace sf
