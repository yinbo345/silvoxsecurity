// ===========================================================================
//  自动更新 · 下载与就绪
//
//  见 update_stage.h 顶部流程图。安全相关的三步（验签 / 整包哈希 / 逐文件核对）
//  任何一步不过都**整包丢弃**，没有"先装上再说"的分支 —— 更新链是全机最高
//  权限的代码执行入口，fail-open 在这里等于把整台机器交出去。
// ===========================================================================

#include "update_stage.h"

#include <windows.h>

#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <string>
#include <vector>

#include "common.h"
#include "libsig.h"
#include "update_apply.h"

namespace sf {
namespace updater {

namespace {

std::string TrimCopy(const std::string& s) {
  size_t b = 0, e = s.size();
  while (b < e && (unsigned char)s[b] <= ' ') ++b;
  while (e > b && (unsigned char)s[e - 1] <= ' ') --e;
  return s.substr(b, e - b);
}

std::wstring W(const std::string& s) {
  if (s.empty()) return std::wstring();
  const int n = MultiByteToWideChar(CP_UTF8, 0, s.data(), (int)s.size(), nullptr, 0);
  if (n <= 0) return std::wstring();
  std::wstring w((size_t)n, L'\0');
  MultiByteToWideChar(CP_UTF8, 0, s.data(), (int)s.size(), &w[0], n);
  return w;
}

std::string ToUtf8(const std::wstring& w) {
  if (w.empty()) return std::string();
  const int n = WideCharToMultiByte(CP_UTF8, 0, w.data(), (int)w.size(), nullptr, 0, nullptr, nullptr);
  if (n <= 0) return std::string();
  std::string s((size_t)n, '\0');
  WideCharToMultiByte(CP_UTF8, 0, w.data(), (int)w.size(), &s[0], n, nullptr, nullptr);
  return s;
}

std::wstring DataDirW() {
  wchar_t buf[MAX_PATH] = {0};
  const DWORD n = GetEnvironmentVariableW(L"ProgramData", buf, MAX_PATH);
  const std::wstring base = (n > 0 && n < MAX_PATH) ? std::wstring(buf, n) : std::wstring(L"C:\\ProgramData");
  return base + L"\\SilvoxSecurity";
}

/** 建目录（递归）。 */
bool MakeDirs(const std::wstring& path) {
  if (path.empty()) return false;
  const DWORD attr = GetFileAttributesW(path.c_str());
  if (attr != INVALID_FILE_ATTRIBUTES && (attr & FILE_ATTRIBUTE_DIRECTORY)) return true;
  const size_t slash = path.find_last_of(L"\\/");
  if (slash != std::wstring::npos && slash > 0) {
    if (!MakeDirs(path.substr(0, slash))) return false;
  }
  return CreateDirectoryW(path.c_str(), nullptr) != 0 ||
         (GetLastError() == ERROR_ALREADY_EXISTS);
}

/** 写文本文件（UTF-8）。 */
bool WriteTextFile(const std::string& pathUtf8, const std::string& data, std::string& err) {
  const std::wstring p = W(pathUtf8);
  HANDLE h = CreateFileW(p.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
                         FILE_ATTRIBUTE_NORMAL, nullptr);
  if (h == INVALID_HANDLE_VALUE) {
    err = "无法创建文件（错误码 " + std::to_string((long long)GetLastError()) + "）：" + pathUtf8;
    return false;
  }
  DWORD w = 0;
  const bool ok = data.empty() || WriteFile(h, data.data(), (DWORD)data.size(), &w, nullptr);
  CloseHandle(h);
  if (!ok) err = "写文件失败：" + pathUtf8;
  return ok;
}

/** 读文本文件。 */
bool ReadTextFile(const std::string& pathUtf8, std::string& out, std::string& err) {
  const std::wstring p = W(pathUtf8);
  HANDLE h = CreateFileW(p.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
                         FILE_ATTRIBUTE_NORMAL, nullptr);
  if (h == INVALID_HANDLE_VALUE) {
    err = "读不到文件（错误码 " + std::to_string((long long)GetLastError()) + "）：" + pathUtf8;
    return false;
  }
  out.clear();
  char buf[4096];
  DWORD r = 0;
  for (;;) {
    if (!ReadFile(h, buf, sizeof(buf), &r, nullptr) || r == 0) break;
    out.append(buf, r);
    if (out.size() > 4 * 1024 * 1024) break;
  }
  CloseHandle(h);
  return true;
}

/** 下载并落盘。 */
bool DownloadToFile(const std::string& url, const std::string& pathUtf8,
                    unsigned long timeoutMs, long long expectBytes, std::string& err) {
  std::string body;
  unsigned long status = 0;
  // 上限给足：包本身只有几 MB，但别写死 —— 以后包大了要改这里。
  if (!HttpGetBody(url, timeoutMs, 128 * 1024 * 1024, body, status, err)) return false;
  if (expectBytes > 0 && (long long)body.size() != expectBytes) {
    err = "下载大小不符：清单说 " + std::to_string(expectBytes) +
          " 字节，实际 " + std::to_string((long long)body.size()) + " 字节";
    return false;
  }
  return WriteTextFile(pathUtf8, body, err);
}

/** 从 zip 的 url 推导清单/签名地址。 */
std::string DeriveSiblingUrl(const std::string& zipUrl, const char* suffix) {
  const std::string tail = "-files.zip";
  const size_t p = zipUrl.rfind(tail);
  if (p == std::string::npos) return std::string();
  return zipUrl.substr(0, p) + suffix;
}

/** 跑一个命令行程序，等它结束。 */
bool RunProcess(const std::wstring& exe, const std::wstring& args, int& exitCode, std::string& err) {
  SECURITY_ATTRIBUTES sa = {sizeof(sa), nullptr, TRUE};
  HANDLE readPipe = nullptr, writePipe = nullptr;
  if (!CreatePipe(&readPipe, &writePipe, &sa, 0)) {
    err = "建管道失败";
    return false;
  }
  SetHandleInformation(writePipe, HANDLE_FLAG_INHERIT, 0);
  STARTUPINFOW si;
  ZeroMemory(&si, sizeof(si));
  si.cb = sizeof(si);
  si.dwFlags = STARTF_USESTDHANDLES;
  si.hStdOutput = writePipe;
  si.hStdError = writePipe;
  PROCESS_INFORMATION pi;
  ZeroMemory(&pi, sizeof(pi));
  std::wstring cmd = L"\"" + exe + L"\" " + args;
  if (!CreateProcessW(nullptr, &cmd[0], nullptr, nullptr, TRUE, CREATE_NO_WINDOW,
                      nullptr, nullptr, &si, &pi)) {
    err = "启动 " + ToUtf8(exe) + " 失败（错误码 " + std::to_string((long long)GetLastError()) + "）";
    CloseHandle(readPipe);
    CloseHandle(writePipe);
    return false;
  }
  CloseHandle(writePipe);
  std::string output;
  char buf[4096];
  DWORD r = 0;
  while (ReadFile(readPipe, buf, sizeof(buf), &r, nullptr) && r > 0) output.append(buf, r);
  CloseHandle(readPipe);
  WaitForSingleObject(pi.hProcess, 120000);
  DWORD code = 0;
  GetExitCodeProcess(pi.hProcess, &code);
  CloseHandle(pi.hProcess);
  CloseHandle(pi.hThread);
  exitCode = (int)code;
  if (exitCode != 0) {
    err = ToUtf8(exe) + " 退出码 " + std::to_string(exitCode) + "：" + TrimCopy(output);
    return false;
  }
  return true;
}

}  // namespace

std::string CacheRoot() {
  return ToUtf8(DataDirW() + L"\\update_cache");
}

std::string StageDirFor(const std::string& latest) {
  return CacheRoot() + "\\" + (latest.empty() ? std::string("staging") : latest);
}

std::string UpdateStatePath() {
  return ToUtf8(DataDirW() + L"\\update_state.json");
}

std::string LatestStagedVersion() {
  std::string text, err;
  if (!ReadTextFile(UpdateStatePath(), text, err)) return std::string();
  const std::string state = JsonGetString(text, "state");
  if (state != "ready") return std::string();
  return JsonGetString(text, "latest");
}

bool WriteUpdateState(const std::string& state, const std::string& latest,
                      const std::string& from, long long size,
                      const std::string& notesJson, const std::string& extraJson) {
  std::string j = "{";
  j += "\"state\":" + JsonString(state);
  j += ",\"latest\":" + JsonString(latest);
  j += ",\"from\":" + JsonString(from);
  j += ",\"size\":" + std::to_string(size);
  j += ",\"updatedAt\":" + JsonString(std::string(""));
  j += ",\"notes\":";
  j += notesJson.empty() ? std::string("null") : notesJson;
  if (!extraJson.empty()) j += extraJson;
  j += "}";
  std::string err;
  if (!WriteTextFile(UpdateStatePath(), j, err)) {
    LogDbg("update: 写 update_state.json 失败：" + err);
    return false;
  }
  return true;
}

bool DownloadAndStage(const RemoteVersion& rv, StageResult& out, unsigned long timeoutMs) {
  out = StageResult();
  out.latest = rv.latest;
  out.size = rv.size;
  out.notesJson = rv.notesJson;
  const DWORD t0 = GetTickCount();

  if (rv.url.empty()) {
    out.err = "清单没有给下载地址";
    return false;
  }
  std::string uerr;
  if (!IsSafeDownloadUrl(rv.url, uerr)) {
    out.err = "下载地址不可用：" + uerr;
    return false;
  }

  const std::string dir = StageDirFor(rv.latest);
  if (!MakeDirs(W(dir))) {
    out.err = "建暂存目录失败：" + dir;
    return false;
  }
  const std::string manifestPath = dir + "\\manifest.json";
  const std::string sigPath = dir + "\\manifest.json.sig";
  const std::string zipPath = dir + "\\files.zip";
  const std::string filesDir = dir + "\\files";

  // ── ① 清单与签名 ────────────────────────────────────────────────
  std::string manifestUrl = rv.manifestUrl;
  std::string sigUrl = rv.sigUrl;
  if (manifestUrl.empty()) manifestUrl = DeriveSiblingUrl(rv.url, "-manifest.json");
  if (sigUrl.empty()) sigUrl = DeriveSiblingUrl(rv.url, "-manifest.json.sig");
  if (manifestUrl.empty() || sigUrl.empty()) {
    out.err = "清单没有给 manifest / 签名的下载地址（url 也不是 *-files.zip 形态，推导不出来）";
    return false;
  }
  if (!IsSafeDownloadUrl(manifestUrl, uerr) || !IsSafeDownloadUrl(sigUrl, uerr)) {
    out.err = "清单/签名地址不可用：" + uerr;
    return false;
  }
  std::string err;
  if (!DownloadToFile(manifestUrl, manifestPath, timeoutMs, 0, err)) {
    out.err = "下载清单失败：" + err;
    return false;
  }
  if (!DownloadToFile(sigUrl, sigPath, timeoutMs, 0, err)) {
    out.err = "下载签名失败：" + err;
    return false;
  }

  // ── ② 验签：先比"实际哈希 == 签名自称的哈希"，再走 ECDSA ──────────
  std::string sigText;
  if (!ReadTextFile(sigPath, sigText, err)) {
    out.err = "读签名失败：" + err;
    return false;
  }
  sf::libsig::SigFile sfile;
  std::string perr;
  if (!sf::libsig::ParseSigFile(sigText, sfile, perr)) {
    out.err = "签名文件格式非法：" + perr;
    return false;
  }
  const std::string manifestSha = Sha256File(manifestPath);
  if (manifestSha.empty()) {
    out.err = "算不出清单的 sha256";
    return false;
  }
  if (manifestSha != sfile.libSha256) {
    out.err = "清单与签名对不上：实际 sha256=" + manifestSha.substr(0, 16) +
              "…，签名自称=" + sfile.libSha256.substr(0, 16) + "…";
    return false;
  }
  std::string det;
  const sf::libsig::Result vr = sf::libsig::VerifyLibFile(manifestPath, sigPath, manifestSha, det);
  if (vr != sf::libsig::kOk) {
    out.err = std::string("清单验签未通过[") + sf::libsig::ResultText(vr) + "]：" + det;
    return false;
  }
  out.sigOk = true;

  // ── ③ 下载整包 ─────────────────────────────────────────────────
  if (!DownloadToFile(rv.url, zipPath, timeoutMs, rv.size, err)) {
    out.err = "下载更新包失败：" + err;
    return false;
  }
  if (!rv.sha256.empty()) {
    const std::string zipSha = Sha256File(zipPath);
    if (zipSha != rv.sha256) {
      out.err = "更新包 sha256 与清单不符：实际=" + zipSha.substr(0, 16) +
                "…，清单=" + rv.sha256.substr(0, 16) + "…";
      return false;
    }
    out.zipOk = true;
  }

  // ── ④ 解压 ─────────────────────────────────────────────────────
  if (!MakeDirs(W(filesDir))) {
    out.err = "建解压目录失败：" + filesDir;
    return false;
  }
  // 用系统自带 tar.exe（Win10 1803+ 都有，支持 zip），不引第三方库。
  int code = 0;
  std::string tarExe = "C:\\Windows\\System32\\tar.exe";
  if (GetFileAttributesA(tarExe.c_str()) == INVALID_FILE_ATTRIBUTES) {
    tarExe = "tar.exe";  // 退到 PATH
  }
  const std::wstring args = L"-xf \"" + W(zipPath) + L"\" -C \"" + W(filesDir) + L"\"";
  if (!RunProcess(W(tarExe), args, code, err)) {
    out.err = "解压失败：" + err;
    return false;
  }

  // ── ⑤ 逐文件核对（真正的安全边界）────────────────────────────────
  std::string manifestText;
  if (!ReadTextFile(manifestPath, manifestText, err)) {
    out.err = "读清单失败：" + err;
    return false;
  }
  std::string filesArr;
  ExtractRawJsonValue(manifestText, "files", filesArr);
  if (filesArr.empty()) {
    out.err = "清单里没有 files 列表";
    return false;
  }
  ForEachJsonObject(filesArr, [&](const std::string& item) -> bool {
    ++out.fileCount;
    const std::string path = JsonGetString(item, "path");
    const std::string want = JsonGetString(item, "sha256");
    if (path.empty() || want.empty()) {
      out.err = "清单里有条目缺 path 或 sha256";
      return false;
    }
    const std::string full = filesDir + "\\" + path;
    const std::string got = Sha256File(full);
    if (got.empty()) {
      out.err = "更新包里缺少文件：" + path;
      return false;
    }
    if (got != want) {
      out.err = "文件内容与清单不符：" + path;
      return false;
    }
    ++out.verified;
    return true;
  });
  if (!out.err.empty()) return false;
  if (out.fileCount == 0 || out.verified != out.fileCount) {
    out.err = "逐文件核对没走完（" + std::to_string(out.verified) + "/" +
              std::to_string(out.fileCount) + "）";
    return false;
  }

  out.stagedDir = dir;
  out.tookMs = (long long)(GetTickCount() - t0);

  // ── ⑥ 写 PACKINFO.txt（apply_update.bat 要读它拿版本/文件数/大小）────
  {
    std::string pi = "version=" + rv.latest + "\r\n";
    pi += "mode=files\r\n";
    pi += "files=" + std::to_string(out.fileCount) + "\r\n";
    pi += "size=" + std::to_string(rv.size) + "\r\n";
    if (!rv.minSupported.empty()) pi += "min=" + rv.minSupported + "\r\n";
    std::string werr;
    if (!WriteTextFile(dir + "\\PACKINFO.txt", pi, werr)) {
      out.err = "写 PACKINFO.txt 失败：" + werr;
      return false;
    }
  }

  out.ok = true;
  return true;
}

}  // namespace updater
}  // namespace sf
