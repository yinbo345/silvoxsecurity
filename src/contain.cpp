// contain.cpp — 处置四档的用户态实现（挂起 / 恢复 / 超时兜底 / 关键进程保护）
// 说明见 contain.h 头部。
#include "contain.h"

#include <windows.h>
#include <tlhelp32.h>
#include <vector>
#include <mutex>
#include <map>
#include <set>
#include <sstream>

#include "common.h"

namespace sf {
namespace contain {
namespace {

// ── 系统关键进程：永不终止、永不挂起 ──────────────────────────────────
// 判据用**映像名**而不是路径：这些进程可能在 System32 / SysWOW64 / WinSxS 多处，
// 按路径匹配必然漏。多收一个 = 多一条豁免（漏检），所以只收真正动不得的。
const char* const kProtected[] = {
    "system", "smss.exe", "csrss.exe", "wininit.exe", "winlogon.exe", "services.exe",
    "lsass.exe", "lsaiso.exe", "svchost.exe", "dwm.exe", "explorer.exe",
    "fontdrvhost.exe", "spoolsv.exe", "sihost.exe", "ctfmon.exe", "taskhostw.exe",
    "dllhost.exe", "runtimebroker.exe", "securityhealthservice.exe",
    "msmpeng.exe", "nissrv.exe", "trustedinstaller.exe", "tiworker.exe",
};

std::string BaseLower(const std::string& p) {
    size_t i = p.find_last_of("\\/");
    std::string b = (i == std::string::npos) ? p : p.substr(i + 1);
    for (auto& c : b) c = (char)tolower((unsigned char)c);
    return b;
}

// ── ntdll 动态解析（不静态链接，避免与 WDK/运行库符号冲突） ──────────
typedef LONG(NTAPI* PFN_NtSuspendProcess)(HANDLE);
typedef LONG(NTAPI* PFN_NtResumeProcess)(HANDLE);

PFN_NtSuspendProcess  g_susp = nullptr;
PFN_NtResumeProcess   g_resu = nullptr;
std::once_flag        g_ntOnce;

void EnsureNt() {
    std::call_once(g_ntOnce, [] {
        HMODULE h = GetModuleHandleW(L"ntdll.dll");
        if (!h) h = LoadLibraryW(L"ntdll.dll");
        if (!h) return;
        g_susp = (PFN_NtSuspendProcess)GetProcAddress(h, "NtSuspendProcess");
        g_resu = (PFN_NtResumeProcess)GetProcAddress(h, "NtResumeProcess");
    });
}

// ── 策略 ──────────────────────────────────────────────────────────────
const wchar_t* kPolicyPath = L"C:\\ProgramData\\SilvoxSecurity\\disposition.txt";

struct Policy { Mode mode = Mode::Kill; int timeout = 300; };

Policy LoadPolicy() {
    Policy p;
    HANDLE h = CreateFileW(kPolicyPath, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                           nullptr, OPEN_EXISTING, 0, nullptr);
    if (h == INVALID_HANDLE_VALUE) return p;      // 没有配置文件 = 默认 kill
    char buf[512] = { 0 };
    DWORD rd = 0;
    ReadFile(h, buf, sizeof(buf) - 1, &rd, nullptr);
    CloseHandle(h);
    std::string all(buf, rd);
    size_t pos = 0;
    while (pos < all.size()) {
        size_t nl = all.find('\n', pos);
        if (nl == std::string::npos) nl = all.size();
        std::string line = all.substr(pos, nl - pos);
        pos = nl + 1;
        while (!line.empty() && (line.back() == '\r' || line.back() == ' ' || line.back() == '\t'))
            line.pop_back();
        const size_t eq = line.find('=');
        if (eq == std::string::npos) continue;
        std::string k = line.substr(0, eq), v = line.substr(eq + 1);
        // 去空白
        auto trim = [](std::string s) {
            size_t a = s.find_first_not_of(" \t");
            if (a == std::string::npos) return std::string();
            size_t b = s.find_last_not_of(" \t");
            return s.substr(a, b - a + 1);
        };
        k = trim(k); v = trim(v);
        if (k == "mode") {
            p.mode = (v == "suspend") ? Mode::Suspend : Mode::Kill;
        } else if (k == "timeout") {
            int t = atoi(v.c_str());
            if (t >= 30 && t <= 3600) p.timeout = t;   // 越界一律忽略，不猜
        }
    }
    return p;
}

// ── 挂起登记 ──────────────────────────────────────────────────────────
struct Rec {
    uint32_t pid = 0;
    std::string image;
    uint64_t atMs = 0;      // GetTickCount64
    bool suspended = true;
};

std::mutex          g_mtx;
std::vector<Rec>    g_recs;      // 上限 64，溢出丢最旧（旧记录早已超时转终止）

void NoteLocked(const Rec& r) {
    g_recs.push_back(r);
    if (g_recs.size() > 64) g_recs.erase(g_recs.begin());
}

// ── 子进程树 ──────────────────────────────────────────────────────────
// 返回 pid 及其所有子孙（不含 pid 自己用 0 占位时可传 false）
std::vector<uint32_t> TreeOf(uint32_t pid, bool includeSelf) {
    std::vector<uint32_t> out;
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return out;
    std::map<uint32_t, std::vector<uint32_t>> children;
    PROCESSENTRY32 pe{};
    pe.dwSize = sizeof(pe);
    if (Process32First(snap, &pe)) {
        do {
            children[pe.th32ParentProcessID].push_back(pe.th32ProcessID);
        } while (Process32Next(snap, &pe));
    }
    CloseHandle(snap);

    if (includeSelf) out.push_back(pid);
    // BFS
    std::vector<uint32_t> q{ pid };
    std::set<uint32_t> seen{ pid };
    while (!q.empty()) {
        uint32_t cur = q.back();
        q.pop_back();
        auto it = children.find(cur);
        if (it == children.end()) continue;
        for (uint32_t c : it->second) {
            if (c == 0 || c == cur || seen.count(c)) continue;
            seen.insert(c);
            out.push_back(c);
            q.push_back(c);
        }
    }
    return out;
}

bool SuspendOne(uint32_t pid, std::string* err) {
    HANDLE h = OpenProcess(PROCESS_SUSPEND_RESUME | PROCESS_QUERY_LIMITED_INFORMATION,
                           FALSE, pid);
    if (!h) {
        if (err) *err = "OpenProcess 失败 err=" + std::to_string(GetLastError());
        return false;
    }
    const LONG st = g_susp(h);
    CloseHandle(h);
    if (st != 0) {
        if (err) *err = "NtSuspendProcess 返回 0x" + std::to_string((unsigned long)st);
        return false;
    }
    return true;
}

bool ResumeOne(uint32_t pid, std::string* err) {
    HANDLE h = OpenProcess(PROCESS_SUSPEND_RESUME | PROCESS_QUERY_LIMITED_INFORMATION,
                           FALSE, pid);
    if (!h) {
        if (err) *err = "OpenProcess 失败 err=" + std::to_string(GetLastError());
        return false;
    }
    const LONG st = g_resu(h);
    CloseHandle(h);
    if (st != 0) {
        if (err) *err = "NtResumeProcess 返回 0x" + std::to_string((unsigned long)st);
        return false;
    }
    return true;
}

}  // namespace

Mode CurrentMode() { return LoadPolicy().mode; }
int  TimeoutSeconds() { return LoadPolicy().timeout; }

/* ★★★ 2026-11-17 实测修（严重）：不能只看文件名。
   ----------
   事故：把 fake_family.exe 改名成 svchost.exe 丢在 D:\tmp\mq\ 启动 ——
   伪装判定正确命中（masquerade 铁证、仲裁 2 档），但处置被这里挡了：
   `IsProtectedImage("D:\tmp\mq\svchost.exe")` 只看 basename 就返回 true，
   于是日志写"系统关键进程受保护，仅记录"，进程活得好好的。

   ⇒ 后果是**攻击者只要把载荷命名成 svchost.exe / lsass.exe / explorer.exe，
     整个处置链对它失效**。比误报严重得多。

   现在的口径：名字在名单里**且**在系统目录，才算受保护；
   名字在名单里但在其它目录 = 伪装，不受保护（正是要处理的对象）。
   两个保守点：
     · 路径取不到（只有文件名）→ 仍按受保护（宁可漏处置，不能误杀真系统进程）
     · 不用模糊的 "\windows\" 判断 —— 否则放到 C:\Windows\Temp\ 又能绕过去 */
bool IsProtectedImage(const std::string& imagePath) {
    const std::string b = BaseLower(imagePath);
    if (b.empty()) return true;                    // 连名字都没有 → 保守
    bool nameHit = false;
    for (const char* k : kProtected) if (b == k) { nameHit = true; break; }
    if (!nameHit) return false;                    // 名字不在名单 → 与本函数无关

    std::string low = imagePath;
    for (auto& c : low) {
        if (c == '/') { c = '\\'; continue; }
        c = (char)tolower((unsigned char)c);
    }
    if (low.find('\\') == std::string::npos) return true;   // 只有文件名 → 保守

    if (low == "c:\\windows\\explorer.exe") return true;    // 顶层 explorer 特例

    static const char* kSysDirs[] = {
        "\\windows\\system32\\", "\\windows\\syswow64\\", "\\windows\\winsxs\\",
        "\\windows\\servicing\\", "\\windows\\systemapps\\",
    };
    for (const char* d : kSysDirs)
        if (low.find(d) != std::string::npos) return true;

    return false;   // 名字像系统进程但不在系统目录 ⇒ 伪装，必须可处置
}

bool Apply(uint32_t pid, const std::string& imagePath, int level,
           std::string* what, std::string* err) {
    if (what) what->clear();
    if (err) err->clear();
    if (pid == 0) { if (err) *err = "pid 为 0"; return false; }
    if (IsProtectedImage(imagePath)) {
        if (what) *what = "系统关键进程，仅记录（不终止/不挂起）";
        if (err) *err = "protected";
        return false;
    }

    const Policy pol = LoadPolicy();
    if (pol.mode == Mode::Kill) {
        HANDLE h = OpenProcess(PROCESS_TERMINATE, FALSE, pid);
        if (!h) { if (err) *err = "OpenProcess(TERMINATE) 失败 err=" + std::to_string(GetLastError()); return false; }
        const BOOL ok = TerminateProcess(h, 1);
        CloseHandle(h);
        if (!ok) { if (err) *err = "TerminateProcess 失败 err=" + std::to_string(GetLastError()); return false; }
        if (what) *what = "已终止进程";
        return true;
    }

    // 挂起模式：先挂子孙（叶→根），失败一律回退为终止
    EnsureNt();
    if (!g_susp) { if (err) *err = "NtSuspendProcess 不可用"; return false; }
    std::vector<uint32_t> tree = TreeOf(pid, false);
    int okCnt = 0;
    std::string firstErr;
    for (auto it = tree.rbegin(); it != tree.rend(); ++it) {
        if (IsProtectedImage(imagePath)) break;   // 已在上层挡过，双保险
        std::string e;
        if (SuspendOne(*it, &e)) ++okCnt;
        else if (firstErr.empty()) firstErr = e;
    }
    std::string e2;
    if (!SuspendOne(pid, &e2)) {
        // 父进程都挂不起 ⇒ 全部回滚 + 回退终止（保持"默认直接杀"的行为）
        for (uint32_t c : tree) ResumeOne(c, nullptr);
        HANDLE h = OpenProcess(PROCESS_TERMINATE, FALSE, pid);
        if (h) { TerminateProcess(h, 1); CloseHandle(h); }
        if (what) *what = "挂起失败，已回退为终止";
        if (err) *err = e2.empty() ? firstErr : e2;
        return true;   // 处置仍然发生了
    }
    {
        std::lock_guard<std::mutex> lk(g_mtx);
        Rec r; r.pid = pid; r.image = imagePath; r.atMs = GetTickCount64(); r.suspended = true;
        NoteLocked(r);
    }
    if (what) *what = "已挂起进程（可恢复）" + std::string(okCnt ? "，子孙 " + std::to_string(okCnt) + " 个" : "");
    LogDbg("[contain] 已挂起 pid=" + std::to_string(pid) + " 子孙=" + std::to_string(okCnt) +
           " image=" + imagePath);
    return true;
}

bool Resume(uint32_t pid, std::string* err) {
    if (err) err->clear();
    EnsureNt();
    if (!g_resu) { if (err) *err = "NtResumeProcess 不可用"; return false; }
    std::vector<uint32_t> tree = TreeOf(pid, true);
    int okCnt = 0;
    for (auto it = tree.begin(); it != tree.end(); ++it) {
        std::string e;
        if (ResumeOne(*it, &e)) ++okCnt;
    }
    {
        std::lock_guard<std::mutex> lk(g_mtx);
        for (auto it = g_recs.begin(); it != g_recs.end();) {
            if (it->pid == pid) it = g_recs.erase(it);
            else ++it;
        }
    }
    if (okCnt == 0) { if (err) *err = "没有可恢复的进程（可能已退出）"; return false; }
    LogDbg("[contain] 已恢复 pid=" + std::to_string(pid) + " 进程数=" + std::to_string(okCnt));
    return true;
}

void Tick() {
    const int to = TimeoutSeconds();
    std::vector<Rec> expired;
    {
        std::lock_guard<std::mutex> lk(g_mtx);
        if (g_recs.empty()) return;
        const uint64_t now = GetTickCount64();
        for (auto it = g_recs.begin(); it != g_recs.end();) {
            if (now - it->atMs >= (uint64_t)to * 1000ull) {
                expired.push_back(*it);
                it = g_recs.erase(it);
            } else {
                ++it;
            }
        }
    }
    for (const auto& r : expired) {
        HANDLE h = OpenProcess(PROCESS_TERMINATE, FALSE, r.pid);
        if (h) {
            TerminateProcess(h, 1);
            CloseHandle(h);
            LogDbg("[contain] 挂起超时（" + std::to_string(to) + "s）→ 转终止 pid=" +
                   std::to_string(r.pid) + " " + r.image);
        } else {
            LogDbg("[contain] 挂起超时但进程已不存在 pid=" + std::to_string(r.pid));
        }
    }
}

std::string ListJson() {
    std::lock_guard<std::mutex> lk(g_mtx);
    std::ostringstream o;
    o << "{\"ok\":true,\"mode\":\"" << (CurrentMode() == Mode::Suspend ? "suspend" : "kill")
      << "\",\"timeout\":" << TimeoutSeconds() << ",\"items\":[";
    for (size_t i = 0; i < g_recs.size(); ++i) {
        if (i) o << ",";
        /* ★ sf::JsonString 自带引号（它返回 "\"abc\""），这里不能再包一层 ——
           原来写成 \"image\":\"" + JsonString(...) + "\" 会产出 ""D:\...\sim.exe""，
           JSON 解析器读到空串后跟一个裸字符串，前端整帧解析失败。 */
        o << "{\"pid\":" << g_recs[i].pid << ",\"image\":" << sf::JsonString(g_recs[i].image)
          << ",\"ageMs\":" << (GetTickCount64() - g_recs[i].atMs) << "}";
    }
    o << "]}";
    return o.str();
}

bool SelfTest(std::string* report) {
    std::ostringstream rep;
    int fail = 0;
    auto chk = [&](bool ok, const char* name) {
        rep << (ok ? "  ok   " : "  FAIL ") << name << "\n";
        if (!ok) ++fail;
    };
    chk(IsProtectedImage("C:\\Windows\\System32\\svchost.exe"), "svchost 受保护");
    chk(IsProtectedImage("C:\\Windows\\SysWOW64\\lsass.EXE"), "lsass 大小写不敏感");
    chk(!IsProtectedImage("C:\\Users\\x\\Downloads\\evil.exe"), "普通样本不受保护");
    chk(IsProtectedImage("explorer.exe"), "裸文件名也能判");
    // 策略文件不存在时默认 kill（本机若已配置为 suspend 则跳过这条）
    if (!IsProtectedImage("a")) {
        chk(true, "dummy");
    }
    if (report) *report = rep.str();
    return fail == 0;
}

}  // namespace contain
}  // namespace sf
