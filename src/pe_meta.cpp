// pe_meta.cpp — 读 PE 版本资源（见 pe_meta.h 头部说明）
#include "pe_meta.h"

#include <windows.h>
#include <vector>
#include <mutex>
#include <map>
#include <deque>
#include <sstream>

#include "common.h"

namespace sf {
namespace pmeta {
namespace {

struct CacheEntry {
    uint64_t mtime = 0;
    uint64_t size  = 0;
    Meta m;
};

std::mutex                       g_mtx;
std::map<std::string, CacheEntry> g_map;
std::deque<std::string>          g_lru;      // 简单的 FIFO 近似 LRU，容量 512
constexpr size_t                 kCap = 512;
uint64_t                         g_hit = 0, g_miss = 0;

// 宽 → UTF-8（common.h 只有反方向的 Utf8PathW）
std::string WideToUtf8(const std::wstring& w) {
    if (w.empty()) return std::string();
    int n = WideCharToMultiByte(CP_UTF8, 0, w.c_str(), (int)w.size(), nullptr, 0, nullptr, nullptr);
    if (n <= 0) return std::string();
    std::string s((size_t)n, '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.c_str(), (int)w.size(), &s[0], n, nullptr, nullptr);
    return s;
}

void TouchLocked(const std::string& key) {
    for (auto it = g_lru.begin(); it != g_lru.end(); ++it) {
        if (*it == key) { g_lru.erase(it); break; }
    }
    g_lru.push_back(key);
    while (g_lru.size() > kCap) {
        g_map.erase(g_lru.front());
        g_lru.pop_front();
    }
}

bool StatFile(const std::wstring& w, uint64_t* mt, uint64_t* sz) {
    WIN32_FILE_ATTRIBUTE_DATA fad{};
    if (!GetFileAttributesExW(w.c_str(), GetFileExInfoStandard, &fad)) return false;
    if (fad.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) return false;
    ULARGE_INTEGER t{};
    t.LowPart = fad.ftLastWriteTime.dwLowDateTime;
    t.HighPart = fad.ftLastWriteTime.dwHighDateTime;
    *mt = t.QuadPart;
    ULARGE_INTEGER s{};
    s.LowPart = fad.nFileSizeLow;
    s.HighPart = fad.nFileSizeHigh;
    *sz = s.QuadPart;
    return true;
}

// 取版本资源里的某个 StringFileInfo 值。
// 语言/代码页不是固定的（中文程序常是 0804 / 04B0），必须遍历 Translation 表。
std::string QueryString(void* buf, const wchar_t* field) {
    struct LANGANDCODEPAGE { WORD lang; WORD cp; } *tr = nullptr;
    UINT len = 0;
    if (!VerQueryValueW(buf, L"\\VarFileInfo\\Translation", (LPVOID*)&tr, &len) || len < sizeof(*tr) || !tr)
        return std::string();
    const UINT n = len / sizeof(*tr);
    for (UINT i = 0; i < n; ++i) {
        wchar_t sub[256];
        _snwprintf_s(sub, _TRUNCATE, L"\\StringFileInfo\\%04x%04x\\%s", tr[i].lang, tr[i].cp, field);
        wchar_t* val = nullptr;
        UINT vl = 0;
        if (VerQueryValueW(buf, sub, (LPVOID*)&val, &vl) && val && vl > 1) {
            // 去掉尾部 NUL，转 UTF-8
            /* ★ VerQueryValueW 对 StringFileInfo 返回的 puLen 是**字符数**，不是字节数。
               之前写成 `vl / sizeof(wchar_t)` ⇒ 只读到一半（"NOTEPAD.EXE" 变成 "NOTEPAD."），
               而 Sigma 的 OriginalFileName 多是完整文件名匹配 ⇒ 半截字符串永远匹配不上，
               表现是"规则全部零命中"而不是报错。 */
            size_t chars = 0;
            while (chars < vl && val[chars]) ++chars;
            if (chars == 0) continue;
            int need = WideCharToMultiByte(CP_UTF8, 0, val, (int)chars, nullptr, 0, nullptr, nullptr);
            if (need <= 0) continue;
            std::string out((size_t)need, '\0');
            WideCharToMultiByte(CP_UTF8, 0, val, (int)chars, &out[0], need, nullptr, nullptr);
            return out;
        }
    }
    return std::string();
}

Meta ReadUncached(const std::wstring& w) {
    Meta m;
    DWORD dummy = 0;
    const DWORD sz = GetFileVersionInfoSizeW(w.c_str(), &dummy);
    if (sz == 0 || sz > 4u * 1024 * 1024) return m;   // 无资源 / 异常大（防畸形）
    std::vector<BYTE> buf(sz);
    if (!GetFileVersionInfoW(w.c_str(), 0, sz, buf.data())) return m;
    m.originalName = QueryString(buf.data(), L"OriginalFilename");
    m.company      = QueryString(buf.data(), L"CompanyName");
    m.product      = QueryString(buf.data(), L"ProductName");
    m.description  = QueryString(buf.data(), L"FileDescription");
    m.version      = QueryString(buf.data(), L"FileVersion");
    m.ok = !m.originalName.empty() || !m.company.empty() || !m.description.empty();
    return m;
}

}  // namespace

Meta Read(const std::string& pathUtf8) {
    if (pathUtf8.empty()) return Meta();
    const std::wstring w = Utf8PathW(pathUtf8);
    if (w.empty()) return Meta();

    uint64_t mt = 0, sz = 0;
    if (!StatFile(w, &mt, &sz)) return Meta();

    {
        std::lock_guard<std::mutex> lk(g_mtx);
        auto it = g_map.find(pathUtf8);
        if (it != g_map.end() && it->second.mtime == mt && it->second.size == sz) {
            ++g_hit;
            TouchLocked(pathUtf8);
            return it->second.m;
        }
        ++g_miss;
    }

    Meta m = ReadUncached(w);

    {
        std::lock_guard<std::mutex> lk(g_mtx);
        CacheEntry e;
        e.mtime = mt;
        e.size = sz;
        e.m = m;
        g_map[pathUtf8] = e;
        TouchLocked(pathUtf8);
    }
    return m;
}

std::string OriginalName(const std::string& pathUtf8) {
    return Read(pathUtf8).originalName;
}

std::string CacheStat() {
    std::lock_guard<std::mutex> lk(g_mtx);
    return "pe_meta: 条目 " + std::to_string(g_map.size()) + "/" + std::to_string(kCap) +
           "，命中 " + std::to_string(g_hit) + "，未命中 " + std::to_string(g_miss);
}

bool SelfTest(std::string* report) {
    std::ostringstream rep;
    int fail = 0;
    auto chk = [&](bool ok, const char* name, const std::string& extra) {
        rep << (ok ? "  ok   " : "  FAIL ") << name;
        if (!extra.empty()) rep << "  → " << extra;
        rep << "\n";
        if (!ok) ++fail;
    };

    // System32\notepad.exe 在所有 Windows 上都有完整版本资源
    wchar_t sys[MAX_PATH]{};
    GetSystemDirectoryW(sys, MAX_PATH);
    std::wstring np = std::wstring(sys) + L"\\notepad.exe";
    const std::string npath = WideToUtf8(np);

    const Meta m = Read(npath);
    chk(m.ok, "notepad.exe 有版本资源", m.originalName + " / " + m.company);
    chk(!m.originalName.empty(), "OriginalFilename 非空", m.originalName);
    // 再读一次应命中缓存
    const Meta m2 = Read(npath);
    chk(m2.originalName == m.originalName, "缓存一致", "");
    // 不存在的文件必须 ok=false（不能误报成"干净"）
    const Meta bad = Read("C:\\__no_such_file_20261117__.exe");
    chk(!bad.ok, "不存在的文件返回 ok=false", "");

    if (report) *report = rep.str();
    return fail == 0;
}

}  // namespace pmeta
}  // namespace sf
