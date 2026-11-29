// sigma_engine.cpp — 规则集加载与匹配（说明见 sigma_engine.h）
#include "sigma_engine.h"
#include "sigma_yaml.h"

#include <windows.h>
#include <mutex>
#include <map>
#include <algorithm>
#include <cstdio>
#include <cstring>
#include <sstream>

#include "common.h"

namespace sf {
namespace sigma {

// 宽 → UTF-8（common.h 只有 Utf8PathW 这一个方向）
static std::string WToUtf8(const std::wstring& w) {
    if (w.empty()) return std::string();
    const int n = WideCharToMultiByte(CP_UTF8, 0, w.c_str(), (int)w.size(), nullptr, 0, nullptr, nullptr);
    if (n <= 0) return std::string();
    std::string s((size_t)n, '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.c_str(), (int)w.size(), &s[0], n, nullptr, nullptr);
    return s;
}
namespace {

std::mutex               g_mtx;
std::vector<Rule>        g_rules;
std::string              g_lastErr;
std::string              g_dir;        // 当前规则目录（热更新用）
uint64_t                 g_dirSig = 0; // 上次加载时的目录签名（文件名+大小+mtime）

/* 目录签名：任一规则文件被增删改，签名即变。只 stat 不读文件（800 个约几毫秒），
   所以可以每两分钟查一次 —— 云库下发新规则后，服务无需重启、也无需额外命令。 */
uint64_t DirSig(const std::string& dirUtf8, int* files) {
    const std::wstring wdir = Utf8PathW(dirUtf8);
    // ★ 原始字符串：避免 "\*" 被当成非法转义（MSVC 只报 C4129，然后**吞掉反斜杠**，
    //   实际变成 "*.yml" → 会把同目录下的非 yml 文件也当成规则）
    const std::wstring pat  = wdir + LR"(\*.yml)";
    WIN32_FIND_DATAW fd{};
    HANDLE hf = FindFirstFileW(pat.c_str(), &fd);
    if (hf == INVALID_HANDLE_VALUE) { if (files) *files = 0; return 0; }
    uint64_t h = 1469598103934665603ull;
    int n = 0;
    do {
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) continue;
        ++n;
        for (const wchar_t* q = fd.cFileName; *q; ++q) { h ^= (uint64_t)(uint16_t)*q; h *= 1099511628211ull; }
        h ^= ((uint64_t)fd.nFileSizeLow) | (((uint64_t)fd.nFileSizeHigh) << 32);
        h *= 1099511628211ull;
        h ^= ((uint64_t)fd.ftLastWriteTime.dwLowDateTime) | (((uint64_t)fd.ftLastWriteTime.dwHighDateTime) << 32);
        h *= 1099511628211ull;
    } while (FindNextFileW(hf, &fd));
    FindClose(hf);
    if (files) *files = n;
    return h;
}

std::map<std::string, int> g_rejects;   // 拒绝原因 → 条数（决定扩哪个字段/修饰符最划算）

bool ReadFileUtf8(const std::string& path, std::string* out) {
    FILE* f = std::fopen(path.c_str(), "rb");
    if (!f) return false;
    std::string s;
    char buf[8192];
    size_t n = 0;
    while ((n = std::fread(buf, 1, sizeof(buf), f)) > 0) s.append(buf, n);
    std::fclose(f);
    *out = std::move(s);
    return true;
}

}  // namespace

bool LoadDir(const std::string& dirUtf8, int* okN, int* failN, std::string* err) {
    if (okN) *okN = 0;
    if (failN) *failN = 0;
    if (err) err->clear();

    /* ★ 2026-11-18：改 W 版枚举。工程内路径一律 UTF-8，A 版按 ACP 解释字节 ——
       ASCII 目录下看不出问题，规则目录一旦落在中文路径就"静默零规则"（不报错）。
       这是 memory 里那条铁律（路径 UTF-8 ⇒ 禁 ANSI API）的又一处落点。 */
    const std::wstring wdir = Utf8PathW(dirUtf8);
    std::wstring pat = wdir + L"\\*.yml";
    WIN32_FIND_DATAW fd{};
    HANDLE hf = FindFirstFileW(pat.c_str(), &fd);
    if (hf == INVALID_HANDLE_VALUE) {
        if (err) *err = "目录打不开: " + dirUtf8;
        return false;
    }

    std::vector<Rule> fresh;
    int ok = 0, bad = 0;
    { std::lock_guard<std::mutex> lk(g_mtx); g_rejects.clear(); }
    std::ostringstream badList;
    do {
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) continue;
        const std::string name = WToUtf8(std::wstring(fd.cFileName));
        if (name.size() < 5 || name.substr(name.size() - 4) != ".yml") continue;
        std::string txt;
        if (!ReadFileUtf8(dirUtf8 + "\\" + name, &txt)) { ++bad; continue; }
        syaml::Node root;
        std::string perr;
        if (!syaml::Parse(txt, &root, &perr)) {
            ++bad;
            if (bad <= 8) badList << "\n  · " << name << " ｜ " << perr;
            continue;
        }
        Rule r;
        r.sourceFile = name;
        if (!Compile(root, &r)) {
            ++bad;
            if (bad <= 8) badList << "\n  · " << name << " ｜ " << r.err;
            // 归类：把 "不支持字段 TargetImage" 折成 "字段 TargetImage"，便于统计
            std::string k = r.err;
            if (k.rfind("selection「", 0) == 0 || k.rfind("filter「", 0) == 0) {
                const size_t c = k.find("」: ");
                if (c != std::string::npos) k = k.substr(c + 4);
            }
            ++g_rejects[k];
            continue;
        }
        fresh.push_back(std::move(r));
        ++ok;
    } while (FindNextFileW(hf, &fd));
    FindClose(hf);

    {
        std::lock_guard<std::mutex> lk(g_mtx);
        g_rules = std::move(fresh);
        g_lastErr = badList.str();
        g_dir    = dirUtf8;
        g_dirSig = DirSig(dirUtf8, nullptr);   // 记住"刚加载的是哪一版"
    }
    if (okN) *okN = ok;
    if (failN) *failN = bad;
    if (bad > 0)
        LogDbg("[sigma] 加载 " + dirUtf8 + "：成功 " + std::to_string(ok) + " 条，拒绝 " +
               std::to_string(bad) + " 条（原因见下次 --sigma-parity）");
    else
        LogDbg("[sigma] 加载 " + dirUtf8 + "：成功 " + std::to_string(ok) + " 条");
    return true;
}

bool ReloadIfChanged(std::string* msg) {
    std::string dir;
    uint64_t sig = 0;
    {
        std::lock_guard<std::mutex> lk(g_mtx);
        dir = g_dir;
        sig = g_dirSig;
    }
    if (dir.empty()) return false;               // 从未加载成功 → 不处理
    int n = 0;
    if (DirSig(dir, &n) == sig) return false;    // 没变化

    int ok = 0, bad = 0;
    std::string e;
    const bool loaded = LoadDir(dir, &ok, &bad, &e);
    if (msg) {
        *msg = loaded
            ? ("规则目录已变化，热重载：成功 " + std::to_string(ok) + " 条，拒绝 " + std::to_string(bad) + " 条")
            : ("规则目录已变化，但重载失败：" + e);
    }
    return true;
}

size_t Count() {
    std::lock_guard<std::mutex> lk(g_mtx);
    return g_rules.size();
}

std::vector<Hit> MatchAll(const Fields& f) {
    std::vector<Hit> out;
    std::lock_guard<std::mutex> lk(g_mtx);
    for (const auto& r : g_rules) {
        if (!r.ok) continue;
        if (!Eval(r, f)) continue;
        Hit h;
        h.matched = true;
        h.level = r.level;
        h.score = r.score;
        h.tag = r.tag;
        h.title = r.title;
        h.why = r.title;
        out.push_back(std::move(h));
    }
    return out;
}

bool Match(const Fields& f, Hit* out) {
    if (out) *out = Hit();
    std::lock_guard<std::mutex> lk(g_mtx);
    bool any = false;
    for (const auto& r : g_rules) {
        if (!r.ok) continue;
        if (!Eval(r, f)) continue;
        if (!any || r.level > out->level || (r.level == out->level && r.score > out->score)) {
            any = true;
            out->matched = true;
            out->level = r.level;
            out->score = r.score;
            out->tag = r.tag;
            out->title = r.title;
            out->why = r.title;
        }
    }
    return any;
}

std::string RejectReport() {
    std::lock_guard<std::mutex> lk(g_mtx);
    if (g_rejects.empty()) return "[sigma] 无被拒规则";
    std::vector<std::pair<int, std::string>> v;
    for (const auto& kv : g_rejects) v.emplace_back(kv.second, kv.first);
    std::sort(v.begin(), v.end(), [](const std::pair<int, std::string>& a,
                                     const std::pair<int, std::string>& b) { return a.first > b.first; });
    std::ostringstream o;
    o << "[sigma] 被拒 " << v.size() << " 类原因：";
    for (size_t i = 0; i < v.size() && i < 15; ++i)
        o << "\n    " << v[i].first << "× " << v[i].second;
    return o.str();
}

bool EngineSelfTest(std::string* report) {
    std::ostringstream rep;
    int fail = 0;
    auto chk = [&](bool ok, const char* name, const std::string& extra) {
        rep << (ok ? "  ok   " : "  FAIL ") << name;
        if (!extra.empty()) rep << "  → " << extra;
        rep << "\n";
        if (!ok) ++fail;
    };

    // 用临时目录放两条规则，验证"加载 → 匹配 → 取最高档"
    wchar_t tmp[MAX_PATH]{};
    GetTempPathW(MAX_PATH, tmp);
    std::wstring dirW = std::wstring(tmp) + L"sf_sigma_selftest";
    CreateDirectoryW(dirW.c_str(), nullptr);

    const char* r1 = "title: Low one\nlevel: medium\ndetection:\n  selection:\n    CommandLine|contains: 'test-rule'\n  condition: selection\n";
    const char* r2 = "title: High one\nlevel: high\ndetection:\n  selection:\n    Image|endswith: '\\powershell.exe'\n    CommandLine|contains: 'test-rule'\n  condition: selection\n";
    {
        std::string p1 = "sf_sigma_selftest\\a.yml", p2 = "sf_sigma_selftest\\b.yml";
        // 写到 %TEMP% 下（用宽路径避免中文用户名问题，但这里是 ASCII 文件名）
        std::string full;
        char narrow[MAX_PATH]{};
        WideCharToMultiByte(CP_UTF8, 0, dirW.c_str(), -1, narrow, MAX_PATH, nullptr, nullptr);
        full = std::string(narrow);
        FILE* f = std::fopen((full + "\\a.yml").c_str(), "wb");
        if (f) { std::fwrite(r1, 1, std::strlen(r1), f); std::fclose(f); }
        f = std::fopen((full + "\\b.yml").c_str(), "wb");
        if (f) { std::fwrite(r2, 1, std::strlen(r2), f); std::fclose(f); }

        int okN = 0, badN = 0;
        std::string e;
        chk(LoadDir(full, &okN, &badN, &e), "加载临时规则目录", e);
        chk(okN == 2 && badN == 0, "两条规则都编译通过",
            "ok=" + std::to_string(okN) + " bad=" + std::to_string(badN));

        Fields ff;
        ff.image = "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe";
        ff.cmdline = "powershell.exe -Command test-rule";
        Hit h;
        chk(Match(ff, &h) && h.level == 2, "取最高档（high 覆盖 medium）",
            "level=" + std::to_string(h.level) + " title=" + h.title);

        Fields f2;
        f2.image = "C:\\x\\other.exe";
        f2.cmdline = "other.exe test-rule";
        Hit h2;
        chk(Match(f2, &h2) && h2.level == 1, "只命中低档", "level=" + std::to_string(h2.level));

        Fields f3;
        f3.image = "C:\\x\\other.exe";
        f3.cmdline = "other.exe nothing";
        Hit h3;
        chk(!Match(f3, &h3), "不命中", "");

        DeleteFileW((dirW + L"\\a.yml").c_str());
        DeleteFileW((dirW + L"\\b.yml").c_str());
        RemoveDirectoryW(dirW.c_str());
    }
    if (report) *report = rep.str();
    return fail == 0;
}

}  // namespace sigma
}  // namespace sf
