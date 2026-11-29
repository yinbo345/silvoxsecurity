// ===========================================================================
//  自动更新 · 版本比较与清单解析
//
//  这个文件**不做 IO**：不联网、不读文件、不起进程。全部是纯函数，
//  所以能用一个独立 exe 直接跑断言（tools/_updtest.cpp）。
//  网络/下载/解压/替换在 update_apply.cpp。
//
//  规则来源：docs/auto-update-plan.md §3.5「怎么判断是不是新版本」。
//  一张判定表就是规格，SelfTest 里逐条对着验。
// ===========================================================================

#include "updater.h"

#include <cctype>
#include <cstdlib>
#include <string>

#include "common.h"

namespace sf {
namespace updater {

namespace detail {

/** 去掉首尾空白（不改变大小写）。 */
std::string TrimCopy(const std::string& s) {
  size_t b = 0, e = s.size();
  while (b < e && (unsigned char)s[b] <= ' ') ++b;
  while (e > b && (unsigned char)s[e - 1] <= ' ') --e;
  return s.substr(b, e - b);
}

/** 取主机名（去 userinfo / 端口；IPv6 保留方括号）。仅用于回环判定。 */
std::string HostOf(const std::string& url) {
  size_t p = url.find("://");
  if (p == std::string::npos) return std::string();
  std::string rest = url.substr(p + 3);
  size_t slash = rest.find_first_of("/?#");
  if (slash != std::string::npos) rest = rest.substr(0, slash);
  size_t at = rest.rfind('@');
  if (at != std::string::npos) rest = rest.substr(at + 1);
  if (!rest.empty() && rest[0] == '[') {
    size_t close = rest.find(']');
    return close == std::string::npos ? rest : rest.substr(0, close + 1);
  }
  size_t colon = rest.find(':');
  if (colon != std::string::npos) rest = rest.substr(0, colon);
  return rest;
}

/**
 * 从平铺 JSON 里按原文截出一个嵌套值（形如 "notes": {...} 或 [...]）。
 * ★ 为什么不用完整解析器：清单里只有 notes 一个嵌套结构，为了它引一个
 *   JSON 库不值当；而 notes 的内容界面自己会 parse，这里只要原文。
 * @returns 截到返 true，out 为含首尾括号的原文。
 */
bool ExtractRawJsonValue(const std::string& json, const std::string& key, std::string& out) {
  out.clear();
  const std::string pat = "\"" + key + "\"";
  size_t pos = json.find(pat);
  while (pos != std::string::npos) {
    size_t i = pos + pat.size();
    while (i < json.size() && std::isspace((unsigned char)json[i])) ++i;
    if (i >= json.size() || json[i] != ':') {
      pos = json.find(pat, pos + pat.size());
      continue;
    }
    ++i;
    while (i < json.size() && std::isspace((unsigned char)json[i])) ++i;
    if (i >= json.size()) return false;
    if (json[i] != '{' && json[i] != '[') return false;
    const char open = json[i];
    const char close = (open == '{') ? '}' : ']';
    const size_t start = i;
    int depth = 0;
    bool inStr = false, esc = false;
    for (; i < json.size(); ++i) {
      const char c = json[i];
      if (inStr) {
        if (esc) esc = false;
        else if (c == '\\') esc = true;
        else if (c == '"') inStr = false;
        continue;
      }
      if (c == '"') { inStr = true; continue; }
      if (c == open) ++depth;
      else if (c == close) {
        if (--depth == 0) {
          out = json.substr(start, i - start + 1);
          return true;
        }
      }
    }
    return false;
  }
  return false;
}

/**
 * 遍历 JSON 数组里的每个对象（原文）。
 * @param arrJson - 数组原文，形如 [{...},{...}]。
 * @param onEach - 每个元素的原文回调；返回 false 可提前中止。
 * @returns 遍历完成返回 true。
 */
bool ForEachJsonObjectInArray(const std::string& arrJson,
                               const std::function<bool(const std::string&)>& onEach) {
  size_t i = 0;
  while (i < arrJson.size() && std::isspace((unsigned char)arrJson[i])) ++i;
  if (i >= arrJson.size() || arrJson[i] != '[') return false;
  ++i;
  for (;;) {
    while (i < arrJson.size() && (std::isspace((unsigned char)arrJson[i]) || arrJson[i] == ',')) ++i;
    if (i >= arrJson.size()) return false;
    if (arrJson[i] == ']') return true;
    if (arrJson[i] != '{') return false;
    const size_t start = i;
    int depth = 0;
    bool inStr = false, esc = false;
    for (; i < arrJson.size(); ++i) {
      const char c = arrJson[i];
      if (inStr) {
        if (esc) esc = false;
        else if (c == '\\') esc = true;
        else if (c == '"') inStr = false;
        continue;
      }
      if (c == '"') { inStr = true; continue; }
      if (c == '{') ++depth;
      else if (c == '}') {
        if (--depth == 0) {
          if (!onEach(arrJson.substr(start, i - start + 1))) return true;
          ++i;
          break;
        }
      }
    }
    if (i >= arrJson.size()) return false;
  }
}

}  // namespace detail

using detail::TrimCopy;
using detail::HostOf;

bool ExtractRawJsonValue(const std::string& json, const std::string& key, std::string& out) {
  return detail::ExtractRawJsonValue(json, key, out);
}

bool ForEachJsonObject(const std::string& arrJson,
                        const std::function<bool(const std::string&)>& onEach) {
  return detail::ForEachJsonObjectInArray(arrJson, onEach);
}

int ParsePreviewSeq(const std::string& tag) {
  // ★ 严格规则（文档 §3.5）：`preview` + 十进制整数，其余一律不认。
  //   宽松解析（认 v21-preview5 / preview5b / 裸 5）会让"清单写坏了"变成
  //   "有个新版本"，然后装上不该装的东西。这里宁可返回 -1 让调用方停手。
  const std::string t = TrimCopy(tag);
  static const char kPre[] = "preview";
  const size_t n = 7;
  if (t.size() <= n) return -1;
  for (size_t i = 0; i < n; ++i) {
    if (std::tolower((unsigned char)t[i]) != kPre[i]) return -1;
  }
  long long v = 0;
  for (size_t i = n; i < t.size(); ++i) {
    if (!std::isdigit((unsigned char)t[i])) return -1;
    v = v * 10 + (t[i] - '0');
    if (v > 100000) return -1;  // 防溢出/防离谱值
  }
  return (int)v;
}

// ── 版本键：正式版 semver 与历史 previewN 并存 ────────────────────────────
// 2026-11-29 起对外版本改用 "1.0.0" 式 semver（正式版体系），但历史装机机器
// 上 %ProgramData%\SilvoxSecurity\version.txt 里仍是 "preview7"。两者必须能比，
// 否则升级链会断在一个**不报错**的地方：本地解析失败 ⇒ CompareVersion 恒 0
// ⇒ 所有老用户永远"已是最新"，而且日志里看不出任何异常。
//
// 比较规则：
//   · 同为 semver   → 逐段数值比（major, minor, patch）
//   · 同为 previewN → 比序号
//   · 一侧 semver、一侧 previewN → **semver 更新**
//     （1.0.0 是 preview 体系的继任者：老用户能升上来；升上来之后，清单里
//       残留的 previewN 也不会把它拉回去）
struct VerKey {
  bool valid = false;
  bool semver = false;
  long long a = 0, b = 0, c = 0;  ///< semver 三段
  int seq = -1;                   ///< previewN 序号
};

/** 读一段十进制数字（不允许空段、不允许符号）。 */
static bool ReadDigits(const std::string& s, size_t& i, long long& out) {
  const size_t st = i;
  long long v = 0;
  while (i < s.size() && std::isdigit((unsigned char)s[i])) {
    v = v * 10 + (s[i] - '0');
    if (v > 1000000) return false;   // 防溢出/防离谱值
    ++i;
  }
  out = v;
  return i > st;
}

static VerKey ParseVerKey(const std::string& tag) {
  VerKey k;
  const int seq = ParsePreviewSeq(tag);      // 历史格式优先（保持严格口径）
  if (seq >= 0) { k.valid = true; k.seq = seq; return k; }

  const std::string t = detail::TrimCopy(tag);
  size_t i = 0;
  long long a = 0, b = 0, c = 0;
  if (!ReadDigits(t, i, a) || i >= t.size() || t[i] != '.') return k;
  ++i;
  if (!ReadDigits(t, i, b) || i >= t.size() || t[i] != '.') return k;
  ++i;
  if (!ReadDigits(t, i, c) || i != t.size()) return k;
  k.valid = true; k.semver = true; k.a = a; k.b = b; k.c = c;
  return k;
}

/** -1/0/1；任一不合法 → 0（不比、不动）。 */
static int CompareKeys(const VerKey& x, const VerKey& y) {
  if (!x.valid || !y.valid) return 0;
  if (x.semver && y.semver) {
    if (x.a != y.a) return x.a > y.a ? 1 : -1;
    if (x.b != y.b) return x.b > y.b ? 1 : -1;
    if (x.c != y.c) return x.c > y.c ? 1 : -1;
    return 0;
  }
  if (!x.semver && !y.semver) {
    if (x.seq == y.seq) return 0;
    return x.seq > y.seq ? 1 : -1;
  }
  return x.semver ? 1 : -1;    // 正式版体系 > previewN 体系
}

int CompareVersion(const std::string& remote, const std::string& local) {
  // 任一侧不合法就不比 —— 清单坏了就别动，不要靠猜。
  return CompareKeys(ParseVerKey(remote), ParseVerKey(local));
}

bool IsNewer(const RemoteVersion& r, const std::string& localVersion, long long localBuild) {
  if (r.latest.empty()) return false;
  if (!ParseVerKey(r.latest).valid) return false;   // 远端版本串不合法 ⇒ 不动
  if (TrimCopy(localVersion).empty()) {
    // ★ 本地版本未知（老机器没有 version.txt）⇒ 放行一次。
    //   不放行就是死锁：这批人永远升不上来。清单是签过名的，最坏结果
    //   也只是装上一个合法的我们的新版，装完立刻写 version.txt。
    return true;
  }
  const int c = CompareVersion(r.latest, localVersion);
  if (c > 0) return true;
  if (c < 0) return false;                          // ⛔ 不回退（用户手动装过新版）
  // ★★ 版本号相同，只有在**本地也记录了 build** 时才比 build。
  //   version.txt 是单行 "preview6" 的历史格式，没有 build ⇒ 本地 build 恒为 0。
  //   如果这时还拿 0 和远端 build 比，那么远端只要写个 build:1，
  //   所有同版本用户每次检查都会被告知"有新更新"，反复下载同一个包。
  //   （2026-11-01 实测踩到：本地 preview6 vs 远端 preview6+build1 → 误判 available）
  if (localBuild <= 0) return false;
  return r.build > localBuild;
}

bool IsBelowMinSupported(const RemoteVersion& r, const std::string& localVersion) {
  if (r.minSupported.empty()) return false;
  const VerKey m = ParseVerKey(r.minSupported);
  const VerKey l = ParseVerKey(localVersion);
  // 任一侧未知则不加强提示 —— 我们不知道它有多老，别吓用户。
  if (!m.valid || !l.valid) return false;
  return CompareKeys(l, m) < 0;
}

Decision Decide(const RemoteVersion& r, const std::string& localVersion, long long localBuild) {
  if (r.latest.empty()) return Decision::Unknown;
  if (!ParseVerKey(r.latest).valid) return Decision::Unknown;
  return IsNewer(r, localVersion, localBuild) ? Decision::Available : Decision::UpToDate;
}

bool ParseVersionJson(const std::string& json, RemoteVersion& out, std::string& err) {
  out = RemoteVersion();
  err.clear();
  if (json.empty()) {
    err = "清单为空";
    return false;
  }
  out.latest = JsonGetString(json, "latest");
  out.build = JsonGetInt64(json, "build");
  out.minSupported = JsonGetString(json, "minSupported");
  out.url = JsonGetString(json, "url");
  out.sha256 = JsonGetString(json, "sha256");
  out.size = JsonGetInt64(json, "size");
  out.manifestUrl = JsonGetString(json, "manifestUrl");
  out.sigUrl = JsonGetString(json, "sigUrl");
  out.publishedAt = JsonGetString(json, "publishedAt");
  ExtractRawJsonValue(json, "notes", out.notesJson);

  if (out.latest.empty()) {
    err = "清单缺少 latest 字段";
    return false;
  }
  if (out.url.empty()) {
    err = "清单缺少 url 字段";
    return false;
  }
  return true;
}

bool IsSafeDownloadUrl(const std::string& url, std::string& err) {
  err.clear();
  const std::string t = TrimCopy(url);
  auto lower = [](std::string s) {
    for (char& c : s) c = (char)std::tolower((unsigned char)c);
    return s;
  };
  const std::string n = lower(t);
  if (n.rfind("https://", 0) == 0) {
    if (t.size() <= 8) {
      err = "地址没有主机名";
      return false;
    }
    return true;
  }
  if (n.rfind("http://", 0) == 0) {
    const std::string host = lower(HostOf(t));
    if (host == "127.0.0.1" || host == "localhost" || host == "[::1]") return true;
    err = "http 只允许回环地址（本地联调）；正式下载源必须是 https";
    return false;
  }
  err = "下载地址不是 http(s) 绝对地址";
  return false;
}

bool SelfTest(std::string& report) {
  report.clear();
  int pass = 0, fail = 0;
  auto check = [&](bool ok, const char* name) {
    if (ok) { ++pass; report += "PASS "; } else { ++fail; report += "FAIL "; }
    report += name;
    report += "\n";
  };

  // ── 解析（严格）───────────────────────────────────────────────
  check(ParsePreviewSeq("preview5") == 5, "preview5 -> 5");
  check(ParsePreviewSeq("Preview4") == 4, "大小写不敏感");
  check(ParsePreviewSeq("  preview12 ") == 12, "两端空白允许");
  check(ParsePreviewSeq("preview0") == 0, "preview0 -> 0");
  check(ParsePreviewSeq("preview5b") == -1, "preview5b 不认");
  check(ParsePreviewSeq("preview5-beta") == -1, "preview5-beta 不认");
  check(ParsePreviewSeq("v21-preview5") == -1, "v21-preview5 不认（文档明确）");
  check(ParsePreviewSeq("5") == -1, "裸数字不认");
  check(ParsePreviewSeq("preview") == -1, "preview 无数字 -> -1");
  check(ParsePreviewSeq("") == -1, "空串 -> -1");
  check(ParsePreviewSeq("preview999999") == -1, "过大值拒绝");

  // ── 比较 ─────────────────────────────────────────────────────
  check(CompareVersion("preview5", "preview4") == 1, "5 比 4 新");
  check(CompareVersion("preview4", "preview5") == -1, "4 比 5 旧");
  check(CompareVersion("preview5", "preview5") == 0, "相同");
  check(CompareVersion("preview5", "junk") == 0, "本地不合法 -> 0");
  check(CompareVersion("junk", "preview5") == 0, "远端不合法 -> 0");

  // ── semver（2026-11-29 正式版体系）────────────────────────────
  //   1.0.0 是第一个正式版；老装机机器本地还是 previewN。
  //   迁移必须成立，否则升级链断在"永远已是最新"（见 ParseVerKey 上方注释）。
  check(ParseVerKey("1.0.0").valid && ParseVerKey("1.0.0").semver, "1.0.0 -> semver");
  check(ParseVerKey(" 10.2.3 ").valid, "semver 两端空白允许");
  check(!ParseVerKey("1.0").valid, "两段不认（避免 1.0 / 1.0.0 两种写法混用）");
  check(!ParseVerKey("1.0.0.0").valid, "四段不认");
  check(!ParseVerKey("1.0.0-beta").valid, "带后缀不认（清单坏了就别动）");
  check(!ParseVerKey("v1.0.0").valid, "带 v 前缀不认");
  check(!ParseVerKey("1..0").valid, "空段不认");
  check(CompareVersion("1.0.1", "1.0.0") == 1, "补丁号进位 -> 新");
  check(CompareVersion("1.10.0", "1.9.9") == 1, "次版本按数值比，不是字符串比");
  check(CompareVersion("2.0.0", "1.99.99") == 1, "主版本优先");
  check(CompareVersion("1.0.0", "1.0.0") == 0, "同版本");
  check(CompareVersion("1.0.0", "preview7") == 1, "正式版比 previewN 新（迁移放行）");
  check(CompareVersion("preview7", "1.0.0") == -1, "previewN 不比正式版新（不回退）");
  {
    RemoteVersion r; r.latest = "1.0.0";
    check(Decide(r, "preview7", 0) == Decision::Available, "老装机 preview7 → 1.0.0 有更新");
    check(Decide(r, "1.0.0", 0) == Decision::UpToDate, "1.0.0 已最新");
    check(Decide(r, "1.1.0", 0) == Decision::UpToDate, "1.1.0 不被 1.0.0 拉回");
    r.minSupported = "preview4";
    check(!IsBelowMinSupported(r, "preview7"), "preview7 不低于 legacy minSupported");
    check(!IsBelowMinSupported(r, "1.0.0"), "1.0.0 不低于 legacy minSupported");
    r.minSupported = "1.0.0";
    check(IsBelowMinSupported(r, "0.9.0"), "0.9.0 低于 1.0.0");
  }

  // ── 文档判定表（§3.5 逐条）────────────────────────────────────
  {
    RemoteVersion r; r.latest = "preview5";
    check(Decide(r, "preview4", 0) == Decision::Available, "表1 preview4→preview5 有更新");
    check(Decide(r, "preview5", 0) == Decision::UpToDate, "表2 preview5→preview5 已最新");
    check(Decide(r, "preview6", 0) == Decision::UpToDate, "表3 preview6 vs preview5 不回退");
    check(Decide(r, "", 0) == Decision::Available, "表4 本地未知 -> 放行一次（老用户破局）");
    r.latest = "preview";
    check(Decide(r, "preview5", 0) == Decision::Unknown, "表5 清单 latest 坏 -> Unknown");
    r.latest.clear();
    check(Decide(r, "preview5", 0) == Decision::Unknown, "表5b latest 空 -> Unknown");
  }
  {
    RemoteVersion r;
    r.latest = "preview5";
    r.minSupported = "preview4";
    check(Decide(r, "preview3", 0) == Decision::Available, "表6 preview3 仍可更新（不阻断）");
    check(IsBelowMinSupported(r, "preview3"), "表6 且标记低于最低支持");
    check(!IsBelowMinSupported(r, "preview4"), "preview4 不低于 minSupported");
    check(!IsBelowMinSupported(r, ""), "本地未知不加强提示");
    r.minSupported.clear();
    check(!IsBelowMinSupported(r, "preview3"), "无 minSupported 不标记");
  }

  // ── build 元组 ───────────────────────────────────────────────
  {
    RemoteVersion r; r.latest = "preview5"; r.build = 3;
    check(IsNewer(r, "preview5", 2), "同版本 build 更新 -> 是");
    check(!IsNewer(r, "preview5", 3), "同版本 build 相同 -> 否");
    check(!IsNewer(r, "preview6", 0), "本地更新 -> 否");
    // ★ 本地 build 未知（version.txt 单行，历史格式）⇒ 不比 build。
    //   否则远端写个 build:1 就能让所有同版本用户反复"更新"同一个包。
    check(!IsNewer(r, "preview5", 0), "本地 build 未知 -> 不比 build，不算更新");
    check(!IsNewer(r, "preview5", -1), "本地 build 非法 -> 同样不比");
  }

  // ── 清单解析 ─────────────────────────────────────────────────
  {
    RemoteVersion p;
    std::string e;
    const std::string sample =
        "{\"latest\":\"preview6\",\"build\":2,\"minSupported\":\"preview4\","
        "\"url\":\"https://x/y.zip\",\"sha256\":\"abc\",\"size\":123,"
        "\"notes\":{\"title\":\"更新完成，这次有 5 处变化\",\"pages\":[{\"tag\":\"add\",\"title\":\"AI 引擎\"}]}}";
    check(ParseVersionJson(sample, p, e), "解析完整清单");
    check(p.latest == "preview6", "latest 取对");
    check(p.build == 2, "build 取对");
    check(p.minSupported == "preview4", "minSupported 取对");
    check(p.size == 123, "size 取对");
    check(p.notesJson.find("\"pages\"") != std::string::npos, "notes 原文含 pages");
    check(p.notesJson.front() == '{' && p.notesJson.back() == '}', "notes 是完整对象");
    // 字符串里出现花括号不能被当结构
    RemoteVersion q;
    check(ParseVersionJson("{\"latest\":\"preview6\",\"url\":\"https://a/b\","
                           "\"notes\":{\"title\":\"a } b { c\"}}", q, e), "notes 内含括号仍能截取");
    check(q.notesJson.find("a } b { c") != std::string::npos, "notes 内容未被截断");
    RemoteVersion r3;
    check(!ParseVersionJson("{\"build\":1}", r3, e), "缺 latest -> 失败");
    check(!ParseVersionJson("{\"latest\":\"preview6\"}", r3, e), "缺 url -> 失败");
  }

  // ── URL 安全 ─────────────────────────────────────────────────
  {
    std::string ue;
    check(IsSafeDownloadUrl("https://a.b/c.zip", ue), "https 放行");
    check(IsSafeDownloadUrl("http://127.0.0.1:8099/g.zip", ue), "回环 http 放行");
    check(IsSafeDownloadUrl("http://localhost:8099/x.zip", ue), "localhost 放行");
    check(!IsSafeDownloadUrl("http://evil.com/x.zip", ue), "公网 http 拦下");
    check(!IsSafeDownloadUrl("ftp://a/b.zip", ue), "非 http(s) 拦下");
    check(!IsSafeDownloadUrl("", ue), "空地址拦下");
  }

  report += "\n" + std::to_string(pass) + " passed, " + std::to_string(fail) + " failed\n";
  return fail == 0;
}

}  // namespace updater
}  // namespace sf
