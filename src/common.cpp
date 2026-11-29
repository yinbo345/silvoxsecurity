// common.cpp — Silvox 杀毒程序共享基础实现
#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0A00
#include "scanner.h"
#include <windows.h>
#include <shlobj.h>
#include <bcrypt.h>
#include <sddl.h>
#include <wintrust.h>
#include <softpub.h>
#include <wincrypt.h>
#include <string>
#include <vector>
#include <fstream>
#include <sstream>
#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <Wtsapi32.h>

#include "common.h"

#pragma comment(lib, "bcrypt.lib")
#pragma comment(lib, "Wtsapi32.lib")
#pragma comment(lib, "wintrust.lib")
#pragma comment(lib, "crypt32.lib")

namespace sf {

const wchar_t* SVC_NAME     = L"SilvoxSecurity";
const wchar_t* SVC_DISPLAY  = L"Silvox 杀毒服务";
const wchar_t* PIPE_NAME    = L"\\\\.\\pipe\\SilvoxSecurity";
const char*    NM_HOST_NAME = "com.silvox.security";
const char*    CFG_ROOT     = "SOFTWARE\\SilvoxSecurity";

// ---------------------------------------------------------------------------
//  ★★ 进程级日志互斥（2026-09-25 新增，修 P1「日志并发静默丢行」）
//
//  症状：日志会「随机缺行」。服务重启瞬间多个线程在几十毫秒内同时写，
//  结果 [landed] / [etwproc] / [iowatch] / [ai] 四条启动行全部消失，
//  而 1 秒后的业务日志照常输出 —— 极易被误判成「那个线程根本没起来」
//  （2026-09-25 我就据此错查了一轮，见 topics/01 铁律第 8 条）。
//
//  根因：旧实现 CreateFileW(..., GENERIC_WRITE, FILE_SHARE_READ, ...)。
//  ★ dwShareMode 里不含 FILE_SHARE_WRITE 的语义是「别人可以读、但不许写」
//  → 线程 A 持句柄期间，线程 B 对同一文件名的 CreateFile 直接失败
//  （ERROR_SHARING_VIOLATION = 32），而旧代码 `if (hf == INVALID_HANDLE_VALUE) return;`
//  一个字都不留。★ 特征：没有「半行 / 叠行」残迹 —— 共享冲突是「打不开」、
//  不是「写重叠」，所以日志文件看上去完全健康。同族先例：sfdb 第二写实例同样返回 32。
//
//  修法两层（2026-09-25 已用独立实验证明，见下）：
//   ① 访问权改 FILE_APPEND_DATA（MSDN：未同时指定 FILE_WRITE_DATA 时，
//      本地文件系统的写入不会覆盖已有数据）—— 每次写入直接落在 EOF，于是
//      「SetFilePointer(FILE_END) 再 WriteFile」这个两步非原子序列被整个消掉。
//      **实测它单独就已经让并发追加不叠行、不丢行。**
//   ② 本进程内 CRITICAL_SECTION 串行化 —— 纵深防御：万一目标落在不保证
//      append 原子性的文件系统（网络重定向 / FAT32 / 某些筛选驱动之上），
//      至少保证本进程内部不互相踩。
//
//  ★ 实验证据（C:\temp\logappend_test.cpp，MSVC /O2 /MT 实编实跑）：
//    前提 A —— FILE_APPEND_DATA + OPEN_ALWAYS 在文件缺失时**能创建**文件（否则
//              日志会彻底消失，比原缺陷更糟，所以必须先证）；
//    前提 B —— 16 线程 × 400 行**无锁**并发追加 → 6401 行 / 零畸形 / 6400 个标记
//              零丢失零重复。结论：修法成立。
//
//  ★ 为什么不用 std::mutex：LogDbgC 会在 RunThreadGuarded 的 __except 块内被调用
//  （sfthread.cpp）。带析构的 C++ 对象会使「含 __try 的函数」在 /EHsc 下触发 MSVC
//  C2712（无法在需要对象展开的函数中使用 __try）—— 尤其 /O2 把被调函数内联进来时。
//  CRITICAL_SECTION 是纯 POD + 手写 Enter/Leave，不产生任何栈展开需求。
// ---------------------------------------------------------------------------
static CRITICAL_SECTION g_logCs;
static INIT_ONCE        g_logCsOnce = INIT_ONCE_STATIC_INIT;
static BOOL CALLBACK LogCsInit(PINIT_ONCE, PVOID, PVOID*) {
    InitializeCriticalSection(&g_logCs);
    return TRUE;
}
static CRITICAL_SECTION& LogCs() {
    InitOnceExecuteOnce(&g_logCsOnce, LogCsInit, nullptr, nullptr);
    return g_logCs;
}

// ★★ 日志轮转（2026-10-13 新增）
//
//   背景：guard.log 实测已达 **290.9 MB**（iowatch 每秒几十行都是正常量），而本函数
//   一直是无脑 FILE_APPEND_DATA 追加 —— **没有任何上限**。后果：
//     ① 磁盘被持续吃掉；② 排障时打开/搜索日志极慢（这是最痛的）；③ 部分工具读不动。
//
//   策略：单文件超过 kLogMaxBytes 就滚动，**只保留一代**（guard.log → guard.log.1）。
//     · 为什么只留一代：主日志的价值在"最近的现场"，更早的历史基本不会被回查；
//       留多代等于把磁盘又吃回去。
//     · 历史遗留的超大文件（本机制上线前累积的，比如那 290 MB）**直接丢弃**而不是
//       改名叫 .1 —— 否则只是把 290 MB 换个名字留着，用户以为清理了其实没有。
static const unsigned long long kLogMaxBytes = 32ULL * 1024 * 1024;   // 32 MB

static void RotateLogIfNeeded(const wchar_t* path) {
    WIN32_FILE_ATTRIBUTE_DATA fad{};
    if (!GetFileAttributesExW(path, GetFileExInfoStandard, &fad)) return;   // 不存在即无需轮转
    const unsigned long long sz =
        ((unsigned long long)fad.nFileSizeHigh << 32) | (unsigned long long)fad.nFileSizeLow;
    if (sz < kLogMaxBytes) return;

    std::wstring p(path);
    std::wstring bak = p + L".1";
    if (sz > kLogMaxBytes * 4ULL) {          // 遗留巨型日志：直接释放，不换名保留
        DeleteFileW(bak.c_str());
        DeleteFileW(p.c_str());
        return;
    }
    DeleteFileW(bak.c_str());                // 覆盖上一代
    MoveFileExW(p.c_str(), bak.c_str(), MOVEFILE_REPLACE_EXISTING);
}

// 单行落盘的公共尾段：line 已拼好（含 CRLF），path 为 guard.log 全路径。
// 抽出来是为了让 LogDbg / LogDbgC 两条路径共用同一套打开参数 —— 否则将来只改
// 一处、另一处继续丢行，就是「修了等于没修」。
// ★ 日志轮转也放在这里，正是为了让它对**两条路径**同时生效。
static volatile LONG g_logLineSeq = 0;

static void WriteLogLine(const wchar_t* path, const wchar_t* line, DWORD chars) {
    // 体量检查：每 512 行一次 —— 每行都查一次文件属性在高频日志下是白白的开销。
    // 检查与轮转同锁，避免两个线程同时改名（改名必须发生在打开文件之前，
    // 否则 Windows 上 MoveFileEx 会因文件被占用而失败）。
    if ((InterlockedIncrement(&g_logLineSeq) & 511) == 0) {
        CRITICAL_SECTION& cs0 = LogCs();
        // ★ 2026-10-25：轮转锁同样可能被卡住的 WriteFile 占着 —— 最多等 200ms。
        bool got0 = false;
        for (int i = 0; i < 20 && !got0; ++i) {
            if (TryEnterCriticalSection(&cs0)) got0 = true; else Sleep(10);
        }
        if (got0) {
            RotateLogIfNeeded(path);
            LeaveCriticalSection(&cs0);
        }
    }
    HANDLE hf = CreateFileW(path, FILE_APPEND_DATA,
                            FILE_SHARE_READ | FILE_SHARE_WRITE,
                            nullptr, OPEN_ALWAYS, 0, nullptr);
    if (hf == INVALID_HANDLE_VALUE) return;
    CRITICAL_SECTION& cs = LogCs();
    // ★★★ 2026-10-25 真机实测根因之一：临界区里是一次 WriteFile，只要某个线程在写日志时
    //   卡住（磁盘/杀软/网络盘），**其他所有线程的 LogDbg 都会永久阻塞** —— 包括正在走
    //   停止流程的主线程，服务就永远停在 STOP_PENDING 且日志同时"停在某一刻"。
    //   日志的价值再高也不能拿"服务停不下来"来换：最多等 200ms，等不到就丢这一行。
    bool got = false;
    for (int i = 0; i < 20 && !got; ++i) {
        if (TryEnterCriticalSection(&cs)) got = true; else Sleep(10);
    }
    if (got) {
        DWORD wn = 0;
        WriteFile(hf, line, (DWORD)(chars * sizeof(wchar_t)), &wn, nullptr);
        LeaveCriticalSection(&cs);
    }
    CloseHandle(hf);
}

// ★★ 2026-11-26 品牌改名（SilverFoxGuard → SilvoxSecurity）：数据目录首启动迁移。
//   旧目录 %ProgramData%\SilverFoxGuard（guard.log / 隔离区 / sigma / 信任库缓存 /
//   tray_menu.json / edr_policy.txt 等全部家当）整体搬进新目录。
//   ★ 必须在**任何** LogDbg / 数据目录 CreateDirectory 之前调用——
//     LogDbg 会创建新目录，一旦新目录存在本函数就视为"已迁移"而放弃。
//   同盘符（C:）MoveFileExW 是目录级原子重命名，日志再大也瞬间完成。
//   失败场景：旧服务仍在跑（guard.log 被锁）。此时放弃迁移、继续用新目录，
//   旧目录原地保留待手工处理——绝不阻塞服务启动。
void MigrateLegacyDataDir() {
    wchar_t base[MAX_PATH] = {0};
    if (SHGetFolderPathW(nullptr, CSIDL_COMMON_APPDATA, nullptr, 0, base) != S_OK)
        wcscpy_s(base, L"C:\\ProgramData");
    const std::wstring oldDir = std::wstring(base) + L"\\SilverFoxGuard";
    const std::wstring newDir = std::wstring(base) + L"\\SilvoxSecurity";
    // 就地的 UTF-16 → UTF-8（common.cpp 不依赖别的翻译单元的 static 帮助函数）
    auto toUtf8 = [](const std::wstring& w) {
        if (w.empty()) return std::string();
        int n = WideCharToMultiByte(CP_UTF8, 0, w.c_str(), (int)w.size(),
                                    nullptr, 0, nullptr, nullptr);
        std::string s(n, '\0');
        WideCharToMultiByte(CP_UTF8, 0, w.c_str(), (int)w.size(), &s[0], n, nullptr, nullptr);
        return s;
    };
    if (GetFileAttributesW(oldDir.c_str()) == INVALID_FILE_ATTRIBUTES) return;  // 无旧数据
    if (GetFileAttributesW(newDir.c_str()) == INVALID_FILE_ATTRIBUTES) {
        if (MoveFileExW(oldDir.c_str(), newDir.c_str(), MOVEFILE_WRITE_THROUGH)) {
            // 注意：此刻 guard.log 已随目录搬过来，这条日志会续写进旧日志文件尾部
            LogDbg("[migrate] ★数据目录已迁移（品牌改名 Silvox Security）："
                   "日志/隔离区/sigma/配置整体随迁，新目录=" + toUtf8(newDir));
            return;
        }
        CreateDirectoryW(newDir.c_str(), nullptr);   // LogDbg 也会兜底建，这里显式一点
        LogDbg("[migrate] ★★数据目录迁移失败（err=" + std::to_string(GetLastError()) +
               "，旧服务可能仍占用旧目录），本次使用全新目录 " + toUtf8(newDir) +
               "；旧目录原地保留：" + toUtf8(oldDir));
        return;
    }

    // ---------------------------------------------------------------------------
    //  ★★★ 新目录已存在（安装器或 GUI 先把它建出来了）——这时**不能**直接认定
    //     "已经迁移过"就返回。2026-11-28 实测踩到：SilvoxSecurity 目录 11-26 就被
    //     GUI 建出来了，于是整段迁移被跳过，以下这些全留在旧目录里：
    //       · sigma\（796 条规则）→ 启动即报「目录打不开」，Sigma 引擎整层失效
    //       · trust_dirs.txt（用户白名单）→ 白名单失效，原本信任的目录重新被扫
    //       · clean_history / disposition / engine_undo → 清理历史与"撤销"断档
    //     表现就是「规则库没加载 + 误报回来了」，而日志里只会有一行"目录打不开"。
    //  所以改成逐项补齐：只搬**新目录里没有**的，绝不覆盖新目录已有的东西。
    // ---------------------------------------------------------------------------
    static const wchar_t* kCarry[] = {
        L"sigma",                 // ★ 检测规则目录，缺了等于 P 层全瘫
        L"trust_dirs.txt",        // ★ 用户白名单，缺了误报立刻回来
        L"clean_history.ndjson",
        L"disposition.txt",
        L"engine_undo.txt",
        L"agent_style.txt",
        L"lib_rules.txt",
        L"clean_progress.txt",
        L"update_state.json",
        L"update_source.txt",
        L"update_cache",
        L"holds",
        L"quarantine",
    };
    int carried = 0;
    for (const wchar_t* item : kCarry) {
        const std::wstring src = oldDir + L"\\" + item;
        const std::wstring dst = newDir + L"\\" + item;
        if (GetFileAttributesW(src.c_str()) == INVALID_FILE_ATTRIBUTES) continue;   // 旧目录没有
        if (GetFileAttributesW(dst.c_str()) != INVALID_FILE_ATTRIBUTES) continue;   // 新目录已有，不覆盖
        if (MoveFileExW(src.c_str(), dst.c_str(), MOVEFILE_WRITE_THROUGH)) {
            ++carried;
            LogDbg("[migrate] 已补齐 " + toUtf8(std::wstring(item)) + "（旧目录 → 新目录）");
        } else {
            LogDbg("[migrate] 补齐失败 " + toUtf8(std::wstring(item)) +
                   " err=" + std::to_string(GetLastError()) + "（旧目录仍保留）");
        }
    }
    if (carried == 0) return;
    LogDbg("[migrate] 本次共补齐 " + std::to_string(carried) +
           " 项（此前新目录已存在，整段迁移被跳过）；旧目录可手工删除：" + toUtf8(oldDir));
}

// 调试日志：统一写到 C:\ProgramData\SilvoxSecurity\guard.log（VM 可访问）
void LogDbg(const std::string& msg) {
    wchar_t p[MAX_PATH] = {0};
    std::wstring dir;
    if (SHGetFolderPathW(nullptr, CSIDL_COMMON_APPDATA, nullptr, 0, p) == S_OK)
        dir = std::wstring(p) + L"\\SilvoxSecurity";
    else dir = L"C:\\ProgramData\\SilvoxSecurity";
    CreateDirectoryW(dir.c_str(), nullptr);
    std::wstring path = dir + L"\\guard.log";

    int n = MultiByteToWideChar(CP_UTF8, 0, msg.c_str(), -1, nullptr, 0);
    std::wstring w; w.resize(n); MultiByteToWideChar(CP_UTF8, 0, msg.c_str(), -1, &w[0], n);
    if (!w.empty() && w.back() == L'\0') w.pop_back();
    // 时间戳前缀：安全产品必须能回答「这个事件是什么时候发生的」——
    // MTTD（平均检测时间）统计、攻击时间线复盘、以及"从落地到发现隔了多久"全部依赖它。
    // 此前日志只有内容没有时间，导致任何审计与复盘都无从谈起。
    SYSTEMTIME st; GetLocalTime(&st);
    wchar_t ts[48];
    swprintf_s(ts, L"[%04d-%02d-%02d %02d:%02d:%02d.%03d] ",
               st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond, st.wMilliseconds);
    std::wstring line = std::wstring(ts) + w + L"\r\n";
    // ★ 拼行在锁外完成，临界区里只有一次 WriteFile —— 临界区越短，
    //   高频日志（热路径 / 多线程）越不会被这条日志自己拖慢。
    WriteLogLine(path.c_str(), line.c_str(), (DWORD)line.size());
}

// 纯 C 版日志（见 common.h）。实现刻意不依赖 std::string / std::wstring，
// 只用栈上定长缓冲 —— 这样它可以在 __except 块内被调用而不触发 MSVC 的
// C2712「无法在需要对象展开的函数中使用 __try」。
void LogDbgC(const char* msg) {
    if (!msg) return;
    wchar_t dir[MAX_PATH] = {0};
    if (SHGetFolderPathW(nullptr, CSIDL_COMMON_APPDATA, nullptr, 0, dir) != S_OK)
        wcscpy_s(dir, L"C:\\ProgramData");
    wcscat_s(dir, L"\\SilvoxSecurity");
    CreateDirectoryW(dir, nullptr);

    wchar_t path[MAX_PATH];
    swprintf_s(path, L"%s\\guard.log", dir);

    // 时间戳 + 正文，全部在栈上拼装（单行上限 1024 字符，足够容纳异常描述）
    wchar_t line[1024];
    SYSTEMTIME st; GetLocalTime(&st);
    wchar_t body[768] = {0};
    MultiByteToWideChar(CP_UTF8, 0, msg, -1, body, 767);
    int n = swprintf_s(line, L"[%04d-%02d-%02d %02d:%02d:%02d.%03d] %s\r\n",
                       st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute,
                       st.wSecond, st.wMilliseconds, body);
    // ★ 与 LogDbg 共用 WriteLogLine：打开参数只有一处定义，
    //   杜绝「只修了 LogDbg、LogDbgC 继续丢行」这种半修状态。
    if (n > 0) WriteLogLine(path, line, (DWORD)n);
}

// ---------------------------------------------------------------------------
//  路径
// ---------------------------------------------------------------------------
std::string GetExePath() {
    char buf[MAX_PATH]{};
    DWORD n = GetModuleFileNameA(nullptr, buf, MAX_PATH);
    return n ? std::string(buf, n) : std::string();
}
std::string DirName(const std::string& path) {
    size_t p = path.find_last_of("/\\");
    return p == std::string::npos ? "." : path.substr(0, p);
}
std::string BaseName(const std::string& path) {
    size_t p = path.find_last_of("/\\");
    return p == std::string::npos ? path : path.substr(p + 1);
}
bool FileExists(const std::string& path) {
    DWORD a = GetFileAttributesA(path.c_str());
    return a != INVALID_FILE_ATTRIBUTES && !(a & FILE_ATTRIBUTE_DIRECTORY);
}

// 记录"这里吞掉了一个异常"（见 common.h 的采样口径与用法）。
//  ⚠️ 只在**异常路径**上调用（本就罕见），所以用一把小锁 + 一张定长槽表，
//     不做无锁、也不动态分配 —— 崩溃/异常现场最不该做的就是分配内存。
//  ⚠️ 槽表满时不静默：照样打一条（不带计数），保证"表满"这件事本身可观测。
void NoteSwallowed(const char* where) {
    if (!where) where = "(unknown)";
    struct Slot { const char* w; long n; };
    static Slot slots[96];
    static std::mutex mtx;
    std::lock_guard<std::mutex> lk(mtx);
    Slot* s = nullptr;
    for (auto& e : slots) {
        if (e.w == where) { s = &e; break; }
        if (e.w == nullptr && s == nullptr) s = &e;   // 记住第一个空位
    }
    if (!s) {
        LogDbg(std::string("[swallow] 异常被吞：") + where + "（计数器表已满，仅此一条）");
        return;
    }
    if (s->w == nullptr) { s->w = where; s->n = 0; }
    const long k = ++s->n;
    if (k == 1 || (k % 1000) == 0) {
        LogDbg(std::string("[swallow] 异常被吞：") + where + "（第 " +
               std::to_string(k) + " 次；同处之后每 1000 次报一条）");
    }
}

// ---------------------------------------------------------------------------
//  路径 / 字符串工具（补齐件，契约见 sfutils.h）
//
//  这些函数此前在 service.cpp / rollback.cpp / trace.cpp 里各有一份近似实现，
//  语义差异直接导致了「同一路径判等失败」的误判（回滚引擎曾因此误认文件已变更）。
//  收敛到 common.cpp 一处，供所有模块（含独立的回归可执行文件）共用。
// ---------------------------------------------------------------------------

// 小写扩展名（含点）。
// ⚠️ 必须先切出文件名再找点：直接对全路径找最后一个点，会把目录里的点算进来
//    （"C:\a.b\file" 若目录名含点且文件无扩展名，会错误返回 ".b\file" 之类）。
std::string ExtLower(const std::string& path) {
    std::string name = BaseName(path);
    size_t p = name.find_last_of('.');
    // 无点，或点在首位（形如 ".gitignore"）→ 视为无扩展名
    if (p == std::string::npos || p == 0) return std::string();
    std::string e = name.substr(p);
    for (char& c : e) if (c >= 'A' && c <= 'Z') c = (char)(c - 'A' + 'a');
    return e;
}

// 归一化路径：统一分隔符为 '\'，去掉结尾多余分隔符。**不改大小写** ——
// 改大小写会让日志与用户看到的结果对不上（用户输入什么就显示什么）。
// 仅当路径全为分隔符（如 "\" 或 "C:\"）时保留原样，否则剥掉尾部一个分隔符。
std::string NormPath(const std::string& path) {
    if (path.empty()) return path;
    std::string s = path;
    for (char& c : s) if (c == '/') c = '\\';
    // 判断是否是根形式（"C:\" 或 "\" / "\\"），这类不能剥尾分隔符
    bool isRoot = false;
    if (s.size() == 1 && s[0] == '\\') isRoot = true;
    else if (s.size() == 3 && s[1] == ':' && s[2] == '\\') isRoot = true;
    else if (s.size() == 2 && s[0] == '\\' && s[1] == '\\') isRoot = true;
    if (!isRoot) {
        while (s.size() > 1 && s.back() == '\\') {
            // 剥到 "C:\" 这种形式就停（保留根分隔符）
            if (s.size() == 3 && s[1] == ':') break;
            s.pop_back();
        }
    }
    return s;
}

// 大小写不敏感判等。Windows 路径语义。
bool PathEqualsCi(const std::string& a, const std::string& b) {
    std::string x = NormPath(a), y = NormPath(b);
    if (x.size() != y.size()) return false;
    for (size_t i = 0; i < x.size(); ++i) {
        char ca = x[i], cb = y[i];
        if (ca >= 'A' && ca <= 'Z') ca = (char)(ca - 'A' + 'a');
        if (cb >= 'A' && cb <= 'Z') cb = (char)(cb - 'A' + 'a');
        if (ca != cb) return false;
    }
    return true;
}

// path 是否位于 dir 之下。按**路径分量**比较，不做子串匹配 ——
// 子串匹配会让 "C:\TempX\x.exe" 被误判为在 "C:\Temp" 之下（历史 bug）。
bool IsUnderDir(const std::string& path, const std::string& dir) {
    std::string p = NormPath(path), d = NormPath(dir);
    if (p.empty() || d.empty()) return false;
    // d 必须以分隔符结尾，才能保证按分量对齐："C:\Temp" → "C:\Temp\"
    if (d.back() != '\\') d.push_back('\\');
    if (p.size() < d.size()) return false;
    std::string head = p.substr(0, d.size());
    if (head.size() != d.size()) return false;
    return PathEqualsCi(head, d);
}

std::wstring Utf8PathW(const std::string& s) {
    if (s.empty()) return std::wstring();
    // 显式长度版（不用 -1）：路径里允许出现内嵌 NUL 的可能性为零，
    // 但显式长度可避免调用方传入"已截断但无终止符"缓冲时的越界读。
    int n = MultiByteToWideChar(CP_UTF8, 0, s.c_str(), (int)s.size(), nullptr, 0);
    if (n <= 0) return std::wstring();
    std::wstring w((size_t)n, L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.c_str(), (int)s.size(), &w[0], n);
    return w;
}

uint64_t NowMsSteady() {
    static LARGE_INTEGER freq = [] {
        LARGE_INTEGER f{}; QueryPerformanceFrequency(&f); return f;
    }();
    LARGE_INTEGER c{};
    QueryPerformanceCounter(&c);
    if (freq.QuadPart <= 0) return GetTickCount64();
    return (uint64_t)((double)c.QuadPart * 1000.0 / (double)freq.QuadPart);
}

// 本地时间串 "YYYY-MM-DD HH:MM:SS"。
// ⚠️ 全项目只应有这一个时间戳格式：历史上弹窗卡片 / 日志 / 扫描结果各写了一套
//    （有的带毫秒、有的用 '-' 分隔日期），前端不得不兼容三种。
std::string NowStr() {
    SYSTEMTIME st;
    GetLocalTime(&st);
    char buf[32];
    snprintf(buf, sizeof(buf), "%04d-%02d-%02d %02d:%02d:%02d",
             st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond);
    return std::string(buf);
}

// ---------------------------------------------------------------------------
//  哈希（BCrypt SHA-256）
// ---------------------------------------------------------------------------
static std::string Sha256Finish(BCRYPT_HASH_HANDLE hh) {
    BYTE buf[32]; ULONG cb = 32;
    if (BCryptFinishHash(hh, buf, cb, 0) != 0) return "";
    static const char* hx = "0123456789abcdef";
    std::string o; o.reserve(64);
    for (int i = 0; i < 32; ++i) { o += hx[buf[i] >> 4]; o += hx[buf[i] & 0xf]; }
    return o;
}
std::string Sha256Bytes(const void* data, size_t len) {
    BCRYPT_ALG_HANDLE h;
    if (BCryptOpenAlgorithmProvider(&h, BCRYPT_SHA256_ALGORITHM, nullptr, 0) != 0) return "";
    BCRYPT_HASH_HANDLE hh;
    if (BCryptCreateHash(h, &hh, nullptr, 0, nullptr, 0, 0) != 0) { BCryptCloseAlgorithmProvider(h, 0); return ""; }
    BCryptHashData(hh, (PUCHAR)data, (ULONG)len, 0);
    std::string r = Sha256Finish(hh);
    BCryptDestroyHash(hh); BCryptCloseAlgorithmProvider(h, 0);
    return r;
}
std::string Sha256File(const std::string& path) {
    // ★ 2026-10-17：改走宽字符路径 —— 窄串 std::ifstream 按 ANSI(GBK) 解释，
    //   中文路径（C:\Users\银泊\…）的 UTF-8 字节流是非法 GBK 序列 ⇒ 打开恒败、
    //   返回空串 = "文件哈希未知"。对特征库比对链路这是**静默漏报**（本地恶意库
    //   永远查不到中文目录下的样本）。Utf8PathW 见 common.h。
    std::ifstream f(Utf8PathW(path), std::ios::binary);
    if (!f) return "";
    BCRYPT_ALG_HANDLE h;
    if (BCryptOpenAlgorithmProvider(&h, BCRYPT_SHA256_ALGORITHM, nullptr, 0) != 0) return "";
    BCRYPT_HASH_HANDLE hh;
    if (BCryptCreateHash(h, &hh, nullptr, 0, nullptr, 0, 0) != 0) { BCryptCloseAlgorithmProvider(h, 0); return ""; }
    char buf[1 << 16];
    std::streamsize n;
    while ((n = f.read(buf, sizeof(buf)).gcount()) > 0) BCryptHashData(hh, (PUCHAR)buf, (ULONG)n, 0);
    std::string r = Sha256Finish(hh);
    BCryptDestroyHash(hh); BCryptCloseAlgorithmProvider(h, 0);
    return r;
}

// ---------------------------------------------------------------------------
//  JSON
// ---------------------------------------------------------------------------
std::string JsonEscape(const std::string& s) {
    std::string o; o.reserve(s.size() + 8);
    for (char c : s) {
        switch (c) {
            case '"':  o += "\\\""; break;
            case '\\': o += "\\\\"; break;
            case '\b': o += "\\b"; break;
            case '\f': o += "\\f"; break;
            case '\n': o += "\\n"; break;
            case '\r': o += "\\r"; break;
            case '\t': o += "\\t"; break;
            default:
                if ((unsigned char)c < 0x20) {
                    static const char* hx = "0123456789abcdef";
                    o += "\\u00"; o += hx[(c >> 4) & 0xf]; o += hx[c & 0xf];
                } else o += c;
        }
    }
    return o;
}
std::string JsonString(const std::string& s) { return "\"" + JsonEscape(s) + "\""; }

// ★ 2026-10-02 新增（背景见 common.h 的说明）：JSON 字符串反转义 = JsonEscape 的逆运算。
//   覆盖 JsonEscape 会产出的全部形态，外加 '/'（JSON 允许但 JsonEscape 不产生）。
//   非法/未知转义按"去掉反斜杠、保留字符"处理（与绝大多数 JSON 实现一致，不会吞字符）。
std::string JsonUnescape(const std::string& s) {
    std::string o; o.reserve(s.size());
    for (size_t i = 0; i < s.size(); ++i) {
        const char c = s[i];
        if (c != '\\' || i + 1 >= s.size()) { o += c; continue; }   // 末尾孤立反斜杠 → 原样
        const char n = s[++i];
        switch (n) {
            case 'n':  o += '\n'; break;
            case 't':  o += '\t'; break;
            case 'r':  o += '\r'; break;
            case 'b':  o += '\b'; break;
            case 'f':  o += '\f'; break;
            case '"':  o += '"';  break;
            case '\\': o += '\\'; break;
            case '/':  o += '/';  break;
            case 'u': {
                // \uXXXX —— JsonEscape 只用它来写 < 0x20 的控制字符（\u00XX）。
                // 按 BMP 码点解出来再编码成 UTF-8：控制字符 → 单字节，其它 → 多字节。
                if (i + 4 >= s.size()) { o += n; break; }
                unsigned cp = 0; bool ok = true;
                for (int k = 1; k <= 4; ++k) {
                    const char h = s[i + k];
                    cp <<= 4;
                    if      (h >= '0' && h <= '9') cp |= (unsigned)(h - '0');
                    else if (h >= 'a' && h <= 'f') cp |= (unsigned)(h - 'a' + 10);
                    else if (h >= 'A' && h <= 'F') cp |= (unsigned)(h - 'A' + 10);
                    else { ok = false; break; }
                }
                if (!ok) { o += n; break; }
                i += 4;
                if (cp < 0x80) {
                    o += (char)cp;
                } else if (cp < 0x800) {
                    o += (char)(0xC0 | (cp >> 6));
                    o += (char)(0x80 | (cp & 0x3F));
                } else {
                    o += (char)(0xE0 | (cp >> 12));
                    o += (char)(0x80 | ((cp >> 6) & 0x3F));
                    o += (char)(0x80 | (cp & 0x3F));
                }
                break;
            }
            default: o += n; break;   // 未知转义：保留字符本身（不吞字符）
        }
    }
    return o;
}

std::string JsonGetString(const std::string& json, const std::string& key) {
    std::string pat = "\"" + key + "\"";
    size_t pos = json.find(pat);
    if (pos == std::string::npos) return "";
    pos = json.find(':', pos + pat.size());
    if (pos == std::string::npos) return "";
    // 跳过空白
    while (pos + 1 < json.size() && (json[pos + 1] == ' ' || json[pos + 1] == '\t' || json[pos + 1] == '\r' || json[pos + 1] == '\n')) ++pos;
    if (pos + 1 >= json.size() || json[pos + 1] != '"') return "";  // 仅处理字符串值
    size_t start = pos + 2;
    // ★ 2026-10-02：结束引号必须**跳过转义字符**地找（原来直接找下一个 '"'，
    //   值里含 \" 时会提前截断），取出的原文再统一走 JsonUnescape 还原。
    size_t end = start;
    while (end < json.size()) {
        if (json[end] == '\\' && end + 1 < json.size()) { end += 2; continue; }
        if (json[end] == '"') break;
        ++end;
    }
    return JsonUnescape(json.substr(start, end - start));
}

// 取 JSON 中的【数字】字段（也兼容被引号包起来的数字串）。
// 必须用本函数而不是 atoi(JsonGetString(...))：BuildResultJson 输出的 score / weight / count 都是
// 裸数字（如 "score":220），而 JsonGetString 只认带引号的字符串值 → 对数字一律返回空串，
// atoi 恒得 0。曾导致「扩展侧主动发起扫描时，通知卡片的风险评分永远是 0」（服务侧直接传结构体不受影响）。
//
// 2026-09-25 重构：内部拆出 64 位实现 JsonParseNum，JsonGetInt 只负责截断。
// 原因：老实现内部用 long long 累加，却 `return (int)(neg ? -n : n)` 截断 ——
// 传 Unix 毫秒（1.76e12）或 3GB 文件大小（3e9）进来会得到垃圾值，且**不报错**。
static bool JsonParseNum(const std::string& json, const std::string& key, long long* out) {
    std::string s = JsonGetString(json, key);          // 兼容 "score":"220" 这种带引号写法
    if (!s.empty()) { *out = strtoll(s.c_str(), nullptr, 10); return true; }
    std::string pat = "\"" + key + "\"";
    size_t pos = json.find(pat);
    if (pos == std::string::npos) return false;
    pos = json.find(':', pos + pat.size());
    if (pos == std::string::npos) return false;
    ++pos;
    while (pos < json.size() && (json[pos] == ' ' || json[pos] == '\t' || json[pos] == '\r' || json[pos] == '\n')) ++pos;
    bool neg = false;
    if (pos < json.size() && (json[pos] == '-' || json[pos] == '+')) { neg = (json[pos] == '-'); ++pos; }
    long long n = 0; bool any = false;
    while (pos < json.size() && json[pos] >= '0' && json[pos] <= '9') { n = n * 10 + (json[pos] - '0'); ++pos; any = true; }
    if (!any) return false;
    *out = neg ? -n : n;
    return true;
}

int JsonGetInt(const std::string& json, const std::string& key) {
    long long n = 0;
    if (!JsonParseNum(json, key, &n)) return 0;
    return (int)n;                                     // ⚠️ 有意截断：既有调用方全部期望 int
}

long long JsonGetInt64(const std::string& json, const std::string& key) {
    long long n = 0;
    if (!JsonParseNum(json, key, &n)) return 0;
    return n;                                          // 时间戳 / 文件大小 / 长年龄走这里
}

// 服务连续运行基准（见 common.h 同名说明）。ServiceMain 开头置位。
unsigned long long g_svcStartTick = 0;

// ---------------------------------------------------------------------------
//  守护天数：自「装上」起算，跨重启累积（口径详见 common.h）
// ---------------------------------------------------------------------------
//  基准获取顺序：
//    ① %ProgramData%\SilvoxSecurity\guard.stamp —— 首次运行时写入，之后只读。
//       放在数据目录里，卸载重装会被清掉 ⇒ 重新计数（符合直觉）。
//    ② stamp 缺失时回退到「本 EXE 的文件时间」—— 安装包内保留了构建时间，
//       所以它对已装机器能给出一个接近「这个版本何时到本机」的值。
//    ③ 都拿不到才用「现在」—— 宁可显示 0 天，也不凭空编一个数字。
namespace {
unsigned long long NowUnixSec() {
    FILETIME ft{}; GetSystemTimeAsFileTime(&ft);
    ULARGE_INTEGER u; u.LowPart = ft.dwLowDateTime; u.HighPart = ft.dwHighDateTime;
    return (u.QuadPart / 10000000ull) - 11644473600ull;   // FILETIME(1601起) → Unix 秒
}
const char* kGuardStamp = "C:\\ProgramData\\SilvoxSecurity\\guard.stamp";
const char* kGuardStampDir = "C:\\ProgramData\\SilvoxSecurity";
}
unsigned long long GuardDays() {
    unsigned long long first = 0;
    HANDLE hr = CreateFileA(kGuardStamp, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    if (hr != INVALID_HANDLE_VALUE) {
        char buf[64] = {0}; DWORD rd = 0;
        if (ReadFile(hr, buf, sizeof(buf) - 1, &rd, NULL) && rd > 0) first = _strtoui64(buf, NULL, 10);
        CloseHandle(hr);
    }
    if (first == 0) {
        char exe[MAX_PATH] = {0};
        if (GetModuleFileNameA(NULL, exe, MAX_PATH)) {
            WIN32_FILE_ATTRIBUTE_DATA fad{};
            if (GetFileAttributesExA(exe, GetFileExInfoStandard, &fad)) {
                ULARGE_INTEGER u;
                u.LowPart = fad.ftLastWriteTime.dwLowDateTime; u.HighPart = fad.ftLastWriteTime.dwHighDateTime;
                first = (u.QuadPart / 10000000ull) - 11644473600ull;
            }
        }
        if (first == 0) first = NowUnixSec();
        CreateDirectoryA(kGuardStampDir, NULL);
        HANDLE hw = CreateFileA(kGuardStamp, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
        if (hw != INVALID_HANDLE_VALUE) {
            char buf[64] = {0};
            int n = _snprintf_s(buf, sizeof(buf), _TRUNCATE, "%llu", first);
            DWORD wr = 0;
            if (n > 0) WriteFile(hw, buf, (DWORD)n, &wr, NULL);
            CloseHandle(hw);
        }
    }
    unsigned long long now = NowUnixSec();
    return now > first ? (now - first) / 86400ull : 0;
}

std::string BuildResultJson(const ScanResult& r) {
    std::string s = "{";
    s += "\"type\":\"scan_result\",";
    s += "\"status\":" + JsonString(r.status) + ",";
    /* ★★★ 2026-11-28：**不再下发 `score`（环境风险分）**。
       该字段被主防首页「风险分 · 强度 0–300」和浏览器扩展的「环境检测」面板读取，
       是「环境检测」时期的遗留指标。删掉的理由见 resultstore.cpp::EscalateInfected：
       只升不降、权重相加无可比性、且是实机误报的主要来源。
       ScanResult::score 结构体字段保留（老代码与自测仍在读），但恒为 0。 */
    s += "\"engine\":" + JsonString(r.engine) + ",";
    s += "\"timestamp\":" + JsonString(r.timestamp) + ",";
    s += "\"selfCheck\":" + std::string(r.selfCheck ? "true" : "false") + ",";
    // ---- 2026-10-10 新增三字段（GUI 有显示、服务端此前没有 = 界面上的空数字）----
    // guardDays : **自安装起算**的守护天数（口径与实现见 common.h / GuardDays()）
    // scanned   : 自服务启动以来累计扫描过的文件数
    // checkedFiles: 本轮（自定义扫描）实际检查的文件数
    s += "\"guardDays\":" + std::to_string((long long)GuardDays()) + ",";
    s += "\"uptimeSec\":" + std::to_string((long long)UptimeSec()) + ",";
    s += "\"scanned\":" + std::to_string(ScannedFilesTotal()) + ",";
    s += "\"checkedFiles\":" + std::to_string(r.checkedFiles) + ",";
    // ---- ★ 扫描策略报告（2026-11-16）----
    //  把「这轮扫了什么 / 跳过什么 / 在哪被预算截断」如实回报给界面。
    //  字段缺省全是 0，界面据此判断"这版服务端还不报扫描口径"。
    {
        s += "\"scanReport\":{";
        s += "\"policy\":" + JsonString(r.scanPolicy);
        s += ",\"dirsQueued\":"   + std::to_string(r.dirsQueued);
        s += ",\"dirsScanned\":"  + std::to_string(r.dirsScanned);
        s += ",\"dirsBudgetCut\":" + std::to_string(r.dirsBudgetCut);
        s += ",\"skippedCache\":" + std::to_string(r.filesSkippedCache);
        s += ",\"skippedOld\":"   + std::to_string(r.filesSkippedOld);
        s += "}";
    }
    s += ",";
    s += "\"hardProof\":" + std::string(r.hardProof ? "true" : "false") + ",";
    // ---- ★ P0 引擎归因（2026-10-13）----
    //  engines        本轮**真正行使了判定**的引擎 id 列表（去重，按贡献降序）
    //  primaryEngine  主判引擎 id
    //  enginesDisplay ★ 中文显示串（"行为引擎 + 特征库"）—— 由 C++ 侧用
    //                 engine_id.h 生成，**界面不自己维护 id→中文的映射表**，
    //                 否则就是"同一份引擎名在四处各写一遍"（XIGUA 那个失效模式）。
    {
        s += "\"engines\":[";
        for (size_t i = 0; i < r.enginesHit.size(); ++i) {
            if (i) s += ",";
            s += JsonString(r.enginesHit[i]);
        }
        s += "],";
        s += "\"primaryEngine\":" + JsonString(r.primaryEngine) + ",";
        // 多引擎命中**必须全列**（方案 §5.2）：两个独立引擎同时命中本身就是可信度信息
        s += "\"enginesDisplay\":" + JsonString(sf::EngineListDisplay(r.enginesHit)) + ",";
        s += "\"engineCount\":" + std::to_string(r.enginesHit.size()) + ",";
    }
    s += "\"count\":" + std::to_string(r.findings.size()) + ",";
    s += "\"truncated\":";
    const size_t MAX_FINDINGS_JSON = 400;   // 防响应超 1MB（Chrome 原生消息上限）：超长只发前 N 条
    const size_t outN = (r.findings.size() > MAX_FINDINGS_JSON) ? MAX_FINDINGS_JSON : r.findings.size();
    s += std::string(r.findings.size() > MAX_FINDINGS_JSON ? "true" : "false") + ",";
    s += "\"findings\":[";
    for (size_t i = 0; i < outN; ++i) {
        if (i) s += ",";
        const Finding& f = r.findings[i];
        s += "{";
        s += "\"category\":" + JsonString(f.category) + ",";
        s += "\"severity\":" + JsonString(f.severity) + ",";
        s += "\"title\":" + JsonString(f.title) + ",";
        s += "\"detail\":" + JsonString(f.detail) + ",";
        s += "\"ioc\":" + JsonString(f.ioc) + ",";
        // 关联文件绝对路径（非文件类为空串）：扩展 / 弹窗据此精确清除，不必从 detail 反解
        s += "\"path\":" + JsonString(f.path) + ",";
        // ---- ★ P0 引擎归因：每条检出都说清"谁判的 / 凭哪一条 / 叫什么名字" ----
        //  空串 = 未标记（不是"没有引擎"）—— 界面必须如实显示"待复核"，
        //  **不许编一个家族名糊过去**（方案 §5.2 第 2 条）。
        s += "\"engine\":" + JsonString(f.engine) + ",";
        s += "\"engineName\":" + JsonString(sf::EngineNameOfId(f.engine)) + ",";
        s += "\"rule\":" + JsonString(f.rule) + ",";
        s += "\"name\":" + JsonString(f.name) + ",";
        s += "\"weight\":" + std::to_string(f.weight);
        s += "}";
    }
    s += "],";
    s += "\"error\":" + JsonString(r.error);
    s += "}";
    return s;
}

// ---------------------------------------------------------------------------
//  命名管道帧 IO
// ---------------------------------------------------------------------------
bool WriteFramed(HANDLE h, const std::string& msg) {
    uint32_t len = (uint32_t)msg.size();
    unsigned char hdr[4] = { (unsigned char)(len & 0xFF), (unsigned char)((len >> 8) & 0xFF),
                             (unsigned char)((len >> 16) & 0xFF), (unsigned char)((len >> 24) & 0xFF) };
    DWORD w = 0;
    if (!WriteFile(h, hdr, 4, &w, nullptr) || w != 4) return false;
    if (len && (!WriteFile(h, msg.data(), len, &w, nullptr) || w != len)) return false;
    return true;
}
bool ReadFramed(HANDLE h, std::string& out) {
    out.clear();
    unsigned char hdr[4] = {0,0,0,0};
    DWORD r = 0;
    // 读取 4 字节长度头（循环确保读满）
    // ★ 2026-09-19 修复「GUI 一直等不到回帧」：管道是 PIPE_READMODE_MESSAGE，
    //   Electron 等客户端把「4字节头+JSON」一次性写入 = 一条消息。读前 4 字节时
    //   ReadFile 返回 FALSE + ERROR_MORE_DATA(234)（消息还有剩余），旧代码当成
    //   读失败直接 return false → 连接线程退出、不回帧不关句柄 → 客户端永远等待，
    //   且每请求泄漏一个管道实例（MAX_INSTANCES=8 很快耗尽）。
    //   正解：ERROR_MORE_DATA 时已读部分有效，继续循环读满；消息剩余部分由下一次
    //   ReadFile 继续吐出（message 模式语义），两种客户端写法都兼容。
    DWORD got = 0;
    while (got < 4) {
        if (!ReadFile(h, hdr + got, 4 - got, &r, nullptr)) {
            if (GetLastError() == ERROR_MORE_DATA && r > 0) { got += r; continue; }
            return false;
        }
        if (r == 0) return false;
        got += r;
    }
    uint32_t len = (uint32_t)hdr[0] | ((uint32_t)hdr[1] << 8) | ((uint32_t)hdr[2] << 16) | ((uint32_t)hdr[3] << 24);
    if (len > 16 * 1024 * 1024) return false;  // 防异常大包
    if (len == 0) { out.clear(); return true; }
    out.resize(len);
    got = 0;
    while (got < len) {
        if (!ReadFile(h, &out[got], len - got, &r, nullptr)) {
            if (GetLastError() == ERROR_MORE_DATA && r > 0) { got += r; continue; }
            return false;
        }
        if (r == 0) return false;
        got += r;
    }
    return true;
}

// ---------------------------------------------------------------------------
//  自保：自身完整性
// ---------------------------------------------------------------------------
// 安装目录（权威来源，供 shell 扩展等**进程外**组件定位主程序）。
//
// ★ 2026-10-04 新增，背景是 Win11 一级右键菜单的一个静默失效：
//   src/shell/SilvoxShell.cpp 原来硬编码 `%ProgramFiles%\SilvoxSecurity`，
//   但实测本机装在 `D:\SilverFoxEnvScan\SilvoxSecurity` —— 那个 C 盘路径不存在。
//   ⇒ 即使稀疏包注册成功、菜单项出现在第一层，点下去也只是"没反应"。
//   写这个键的权威位置是**安装器**（installer.nsi 的 $INSTDIR 是用户选的任意路径，
//   任何"按约定猜路径"的做法都会在用户改了安装目录时静默失效）。
//
// 返回值不带尾部反斜杠；读不到返回空串（调用方必须自己判空，不得拼出半截路径）。
std::wstring ReadInstallDir() {
    // CFG_ROOT 只有窄字符版（extern const char*），这里拼宽字符版，
    // 刻意**不**为此新增一个全局 —— 一个键名两处各写一遍不如复用。
    const wchar_t* kRoot = L"SOFTWARE\\" L"SilvoxSecurity";
    HKEY hk;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, kRoot, 0, KEY_READ | KEY_WOW64_64KEY, &hk) != ERROR_SUCCESS)
        return L"";
    wchar_t buf[MAX_PATH] = {0};
    DWORD bs = sizeof(buf);
    std::wstring v;
    if (RegQueryValueExW(hk, L"InstallDir", nullptr, nullptr, (LPBYTE)buf, &bs) == ERROR_SUCCESS)
        v = buf;   // REG_SZ 以 \0 结尾，同 ReadStoredHash 的处理
    RegCloseKey(hk);
    return v;
}

std::string ReadStoredHash() {
    HKEY hk;
    if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, CFG_ROOT, 0, KEY_READ | KEY_WOW64_64KEY, &hk) != ERROR_SUCCESS) return "";
    char buf[256]{}; DWORD bs = sizeof(buf);
    std::string v;
    if (RegQueryValueExA(hk, "ExeHash", nullptr, nullptr, (LPBYTE)buf, &bs) == ERROR_SUCCESS)
        v = buf;   // REG_SZ 以 \0 结尾，按 C 字符串截断；否则会多读入结尾 \0 导致与运行时哈希比对永远不等
    RegCloseKey(hk);
    return v;
}
bool StoreHash(const std::string& hash) {
    HKEY hk;
    if (RegCreateKeyExA(HKEY_LOCAL_MACHINE, CFG_ROOT, 0, nullptr, REG_OPTION_NON_VOLATILE,
                        KEY_SET_VALUE | KEY_WOW64_64KEY, nullptr, &hk, nullptr) != ERROR_SUCCESS) return false;
    LONG r = RegSetValueExA(hk, "ExeHash", 0, REG_SZ, (const BYTE*)hash.c_str(), (DWORD)hash.size() + 1);
    RegCloseKey(hk);
    return r == ERROR_SUCCESS;
}

// ---- 2026-11-29（开源构建）：自保的签名指纹校验与文件 ACL 加固已整段移除 ——
//      公开源码里不再出现官方证书 SHA-256 指纹、CryptQueryObject 取签名者实现、
//      以及 SDDL 加固实现。看门狗与进程守护保持不变。

// ---------------------------------------------------------------------------
//  维护模式（临时停止守护）—— 契约与安全模型见 common.h
// ---------------------------------------------------------------------------
//
// 标记文件内容（纯文本，便于排障时直接记事本打开看）：
//     expire=<unix 秒>
//     by=GUI
// 无 expire 字段（管理员手写）视为长期有效 —— 管理员本来就有全部权限，无需限制。

static std::wstring MaintenanceFlagPathW() {
    wchar_t p[MAX_PATH] = { 0 };
    std::wstring dir;
    if (SHGetFolderPathW(nullptr, CSIDL_COMMON_APPDATA, nullptr, 0, p) == S_OK && p[0])
        dir = std::wstring(p) + L"\\SilvoxSecurity";
    else dir = L"C:\\ProgramData\\SilvoxSecurity";
    CreateDirectoryW(dir.c_str(), nullptr);
    return dir + L"\\maint.flag";
}

// 实时防护总闸的标记文件（与 maint.flag 同目录、同 ACL 模型）
static std::wstring RtOffFlagPathW() {
    wchar_t p[MAX_PATH] = { 0 };
    std::wstring dir;
    if (SHGetFolderPathW(nullptr, CSIDL_COMMON_APPDATA, nullptr, 0, p) == S_OK && p[0])
        dir = std::wstring(p) + L"\\SilvoxSecurity";
    else dir = L"C:\\ProgramData\\SilvoxSecurity";
    CreateDirectoryW(dir.c_str(), nullptr);
    return dir + L"\\rt_off.flag";
}

// 当前 Unix 秒（不依赖 C 运行时的 _time64，避免与 CRT 时区设置纠缠）
static long long MaintNowUnix() {
    FILETIME ft{};
    GetSystemTimeAsFileTime(&ft);
    ULARGE_INTEGER u{};
    u.LowPart = ft.dwLowDateTime;
    u.HighPart = ft.dwHighDateTime;
    // FILETIME 起点 1601-01-01（100ns 单位）；转 Unix 秒
    return (long long)((u.QuadPart - 116444736000000000ULL) / 10000000ULL);
}

// 读标记文件全文（不存在返回空串）
static std::string ReadMaintFlag() {
    std::wstring p = MaintenanceFlagPathW();
    HANDLE h = CreateFileW(p.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                           nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return std::string();
    char buf[512] = { 0 };
    DWORD rd = 0;
    ReadFile(h, buf, sizeof(buf) - 1, &rd, nullptr);
    CloseHandle(h);
    return std::string(buf, rd);
}

bool MaintenanceActive() {
    std::string s = ReadMaintFlag();
    if (s.empty()) return false;
    size_t k = s.find("expire=");
    if (k == std::string::npos) return true;         // 无过期字段 → 视为长期（管理员手写）
    long long exp = _strtoi64(s.c_str() + k + 7, nullptr, 10);
    if (exp <= 0) return true;
    return MaintNowUnix() < exp;
}

bool EnterMaintenance(int ttlMinutes) {
    if (ttlMinutes <= 0) ttlMinutes = 120;                  // 默认 2 小时
    if (ttlMinutes > 24 * 60) ttlMinutes = 24 * 60;         // 上限 24 小时
    std::wstring p = MaintenanceFlagPathW();
    // 先删旧标记：① 保证内容刷新；② 若旧标记 ACL 异常也能借 SYSTEM 权限重置。
    // （服务端以 SYSTEM 运行，删除/重写不受 DACL 限制。）
    DeleteFileW(p.c_str());
    char buf[128] = { 0 };
    _snprintf_s(buf, sizeof(buf), _TRUNCATE, "expire=%lld\nby=GUI\n",
                MaintNowUnix() + (long long)ttlMinutes * 60);
    HANDLE h = CreateFileW(p.c_str(), GENERIC_WRITE, FILE_SHARE_READ, nullptr,
                           CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    DWORD w = 0;
    BOOL okW = WriteFile(h, buf, (DWORD)strlen(buf), &w, nullptr);
    CloseHandle(h);
    if (!okW) return false;
    // ★ 收紧 ACL：Everyone 只读（FR），写/删只留给 SYSTEM/Administrators。
    //   这一步才是"恶意程序无法自己关掉自保"的关键 —— 没有它，普通进程
    //   也能覆盖/删除标记来复位防护。服务端为 SYSTEM，后续删改不受限。
    const wchar_t* sddl = L"D:(A;;FA;;;SY)(A;;FA;;;BA)(A;;FR;;;WD)";
    PSECURITY_DESCRIPTOR sd = nullptr;
    if (ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, SDDL_REVISION_1, &sd, nullptr)) {
        SetFileSecurityW(p.c_str(), DACL_SECURITY_INFORMATION, sd);
        LocalFree(sd);
    }
    return true;
}

bool ExitMaintenance() {
    std::wstring p = MaintenanceFlagPathW();
    if (DeleteFileW(p.c_str())) return true;
    // 已不存在也算成功（幂等）
    return GetLastError() == ERROR_FILE_NOT_FOUND;
}

std::string MaintenanceInfoJson() {
    std::string s = ReadMaintFlag();
    if (s.empty()) return "{\"on\":0,\"left\":0,\"expire\":0}";
    size_t k = s.find("expire=");
    long long exp = (k == std::string::npos) ? 0 : _strtoi64(s.c_str() + k + 7, nullptr, 10);
    long long now = MaintNowUnix();
    long long left = (exp > 0) ? (exp - now) : -1;         // -1 = 长期有效（无过期）
    if (exp > 0 && left <= 0) return "{\"on\":0,\"left\":0,\"expire\":0}";
    return std::string("{\"on\":1,\"left\":") + std::to_string(left) +
           ",\"expire\":" + std::to_string(exp) + "}";
}

// 启动时清理**已过期**的维护标记（2026-10-16，决策清单 S6）。
//
// 【症状】maint.flag 过期后 MaintenanceActive() 已经返回 false，但文件仍留在盘上。
//   于是「磁盘上有个标记」与「判据说维护模式已结束」两件事并存，任何按前者推断的人
//   （包括排障时的我们自己）都会得出"自保还被关着"的错误结论；而真正的风险是
//   ApplySvcFailureActions(!MaintenanceActive()) 这类点读的是判据 —— 一旦判据因
//   时钟回拨/手工改写而与文件状态不一致，就会出现"服务跑着却没有任何自保"且
//   **从磁盘上看不出原因**的状态。
//
// 【为什么只删过期的】无 expire 字段的标记是**管理员手写的长期标记**，删它等于
//   替管理员关掉他刻意开着的维护模式。过期标记没有这个含义 —— 它的缔造者
//   （GUI 的 ttl）早就声明了"最长 24 小时后自动恢复"。
bool ClearExpiredMaintFlag() {
    std::string s = ReadMaintFlag();
    if (s.empty()) return false;                       // 本来就没有
    size_t k = s.find("expire=");
    if (k == std::string::npos) return false;          // 长期标记（管理员手写）→ 不许动
    long long exp = _strtoi64(s.c_str() + k + 7, nullptr, 10);
    if (exp <= 0) return false;                        // 解析不出过期时间 → 按长期对待
    if (MaintNowUnix() < exp) return false;            // 还没过期 → 不许动
    if (!DeleteFileW(MaintenanceFlagPathW().c_str())) {
        const DWORD e = GetLastError();
        if (e != ERROR_FILE_NOT_FOUND) {
            LogDbgC((std::string("[maint] 清理过期维护标记失败 err=") +
                     std::to_string((unsigned long long)e)).c_str());
            return false;
        }
    }
    LogDbgC((std::string("[maint] 已清理过期维护标记（expire=") +
             std::to_string(exp) + " 已过，自保判据恢复）").c_str());
    return true;
}

// ---- 实时防护总闸 ----
//
//  为什么单独一套而不复用 maint.flag：见 common.h 的「为什么用独立文件」。
//  这里刻意**不复用** ReadMaintFlag / MaintNowUnix 之外的任何 maint 专有逻辑 ——
//  两个开关的判据必须能各自独立演进（例如将来给实时防护加"按威胁类型关"）。
bool RealTimeGuardOff() {
    std::wstring p = RtOffFlagPathW();
    HANDLE h = CreateFileW(p.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                           nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    char buf[512] = { 0 };
    DWORD rd = 0;
    ReadFile(h, buf, sizeof(buf) - 1, &rd, nullptr);
    CloseHandle(h);
    std::string s(buf, rd);
    if (s.empty()) return false;
    size_t k = s.find("expire=");
    if (k == std::string::npos) return true;            // 无过期字段 → 长期（管理员手写）
    long long exp = _strtoi64(s.c_str() + k + 7, nullptr, 10);
    if (exp <= 0) return true;
    return MaintNowUnix() < exp;
}

bool SetRealTimeGuard(bool on, int ttlMinutes) {
    std::wstring p = RtOffFlagPathW();
    if (on) {
        if (DeleteFileW(p.c_str())) return true;
        return GetLastError() == ERROR_FILE_NOT_FOUND;  // 已不存在也算成功（幂等）
    }
    if (ttlMinutes <= 0) ttlMinutes = 120;
    if (ttlMinutes > 24 * 60) ttlMinutes = 24 * 60;     // 与维护模式同口径：上限 24h
    DeleteFileW(p.c_str());                             // 先删旧的：刷新内容 + 借 SYSTEM 重置 ACL
    char buf[128] = { 0 };
    _snprintf_s(buf, sizeof(buf), _TRUNCATE, "expire=%lld\nby=GUI\n",
                MaintNowUnix() + (long long)ttlMinutes * 60);
    HANDLE h = CreateFileW(p.c_str(), GENERIC_WRITE, FILE_SHARE_READ, nullptr,
                           CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    DWORD w = 0;
    BOOL okW = WriteFile(h, buf, (DWORD)strlen(buf), &w, nullptr);
    CloseHandle(h);
    if (!okW) return false;
    // 与 maint.flag 完全相同的 ACL：Everyone 只读，写/删只留 SYSTEM/Administrators。
    // 普通权限的恶意程序因此无法自己打开实时防护（也无法关掉它）。
    const wchar_t* sddl = L"D:(A;;FA;;;SY)(A;;FA;;;BA)(A;;FR;;;WD)";
    PSECURITY_DESCRIPTOR sd = nullptr;
    if (ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, SDDL_REVISION_1, &sd, nullptr)) {
        SetFileSecurityW(p.c_str(), DACL_SECURITY_INFORMATION, sd);
        LocalFree(sd);
    }
    return true;
}

std::string RealTimeGuardInfoJson() {
    if (!RealTimeGuardOff()) return "{\"on\":1,\"left\":0,\"expire\":0}";
    std::wstring p = RtOffFlagPathW();
    HANDLE h = CreateFileW(p.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                           nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return "{\"on\":1,\"left\":0,\"expire\":0}";
    char buf[512] = { 0 };
    DWORD rd = 0;
    ReadFile(h, buf, sizeof(buf) - 1, &rd, nullptr);
    CloseHandle(h);
    std::string s(buf, rd);
    size_t k = s.find("expire=");
    long long exp = (k == std::string::npos) ? 0 : _strtoi64(s.c_str() + k + 7, nullptr, 10);
    long long now = MaintNowUnix();
    long long left = (exp > 0) ? (exp - now) : -1;
    if (exp > 0 && left <= 0) return "{\"on\":1,\"left\":0,\"expire\":0}";
    return std::string("{\"on\":0,\"left\":") + std::to_string(left) +
           ",\"expire\":" + std::to_string(exp) + "}";
}


// ---------------------------------------------------------------------------
//  命名管道调用方鉴权（契约与设计理由见 common.h）
// ---------------------------------------------------------------------------
//  ⚠️ 刻意**不依赖** service.cpp 里的任何静态助手（AToW / PersistW2U …）：
//     本文件是人人包含的最底层单元，反向依赖服务端实现会把 common 变成不可复用。
//     全部用 Win32 原语自取。
//  ⚠️ 也不能用 GetModuleFileNameA 取自己的目录 —— 服务可能以非 ASCII 路径安装，
//     A 版会走 ACP 截断。全程用 W 版。
static std::string SfxCallerW2U8(const wchar_t* w) {
    if (w == nullptr || *w == 0) return std::string();
    int n = WideCharToMultiByte(CP_UTF8, 0, w, -1, nullptr, 0, nullptr, nullptr);
    if (n <= 1) return std::string();
    std::string s((size_t)n - 1, '\0');
    WideCharToMultiByte(CP_UTF8, 0, w, -1, &s[0], n, nullptr, nullptr);
    return s;
}

// 取调用方进程映像全路径。空串 = 取不到（管道非法 / 进程已退出 / 权限不足）。
std::string CallerImagePath(HANDLE pipe) {
    if (pipe == nullptr || pipe == INVALID_HANDLE_VALUE) return std::string();
    ULONG pid = 0;
    if (!GetNamedPipeClientProcessId(pipe, &pid)) return std::string();
    // 只需要路径 ⇒ QUERY_LIMITED_INFORMATION 就够（对受保护进程也能开）。
    HANDLE hp = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (hp == nullptr) return std::string();
    wchar_t buf[MAX_PATH] = { 0 };
    DWORD n = MAX_PATH;
    std::string out;
    if (QueryFullProcessImageNameW(hp, 0, buf, &n) && n > 0) {
        out = SfxCallerW2U8(buf);
    }
    CloseHandle(hp);
    return out;
}

CallerTrust CallerTrustLevel(HANDLE pipe) {
    std::string imgU8 = CallerImagePath(pipe);
    if (imgU8.empty()) {
        // 取不到路径 ⇒ 一律**拒绝**（fail-closed）。取不到通常意味着进程已退出，
        // 但也可能是有人用受保护进程来连 —— 两种都不该放行。
        return CallerTrust::None;
    }
    // U8 → W：安装路径可能含中文，必须走 UTF-8 回转，不能按 ACP 解。
    int wn = MultiByteToWideChar(CP_UTF8, 0, imgU8.c_str(), -1, nullptr, 0);
    if (wn <= 1) return CallerTrust::None;
    std::wstring img((size_t)wn - 1, L'\0');
    MultiByteToWideChar(CP_UTF8, 0, imgU8.c_str(), -1, &img[0], wn);

    // 安装目录 = 本服务 exe 所在目录
    wchar_t selfW[MAX_PATH] = { 0 };
    DWORD sn = GetModuleFileNameW(nullptr, selfW, MAX_PATH);
    std::wstring selfPath(selfW, sn > 0 ? sn : 0);
    size_t es = selfPath.find_last_of(L"\\/");
    std::wstring instDir = (es == std::wstring::npos) ? selfPath : selfPath.substr(0, es);

    // ★★ ① 调用方**就是本模块自身** —— 必须放行，否则会造出一个"半通"界面：
    //    面向 Electron 缺失场景的 **WebView2 兜底界面**（`--gui`）跑在服务 EXE 里，
    //    它的进程名是 SilvoxSecurity.exe 而不是 SilvoxGUI.exe。
    //    少了这一条，兜底界面里的「本地恶意库」会永远报 not authorized，
    //    而**主界面却一切正常** —— 属于本项目最忌讳的那类"看起来只是没反应"的故障。
    //    判据用**完整路径相等**（不是文件名判等）：路径即身份，且安装目录 ACL 已加固。
    if (!selfPath.empty() && _wcsicmp(img.c_str(), selfPath.c_str()) == 0) {
        return CallerTrust::Admin;
    }

    size_t sl = img.find_last_of(L"\\/");
    std::wstring name = (sl == std::wstring::npos) ? img : img.substr(sl + 1);
    std::wstring dir  = (sl == std::wstring::npos) ? std::wstring() : img.substr(0, sl);

    // ★★ 同树判定，不是前缀判定：
    //    相等，或以「安装目录 + 分隔符」开头。
    //    只写 _wcsnicmp(dir, instDir, len) 会把
    //    `...\SilvoxSecurityEvil\`（前缀相同但**不同树**）一并放进来。
    bool sameTree = false;
    if (!instDir.empty() && dir.size() >= instDir.size()) {
        if (dir.size() == instDir.size()) {
            sameTree = (_wcsicmp(dir.c_str(), instDir.c_str()) == 0);
        } else {
            sameTree = (_wcsnicmp(dir.c_str(), instDir.c_str(), instDir.size()) == 0 &&
                        (dir[instDir.size()] == L'\\' || dir[instDir.size()] == L'/'));
        }
    }
    if (sameTree) {
        if (_wcsicmp(name.c_str(), L"SilvoxGUI.exe") == 0) return CallerTrust::Admin;
        // ★ 2026-10-17 新增：卡片宿主只能执行"卡片上的动作"（clean / undo / errdecide /
        //   boot* / probeclean），绝不能改信任区、换引擎、关防护。
        //   它和 GUI 同树 ⇒ 同样受安装目录 ACL 保护（恶意程序放不进同名 exe）。
        if (_wcsicmp(name.c_str(), L"SilvoxToast.exe") == 0) return CallerTrust::Card;
    }
    // 记下**被拒绝的映像全路径** —— 审计需要"谁试过"，而不只是"被拒了"。
    LogDbg("[auth] 拒绝不可信调用方: " + imgU8);
    return CallerTrust::None;
}

// 旧接口：只认"完整管理权"。保留原语义，实现走同一条判定（防两份口径漂移）。
bool CallerIsTrustedGui(HANDLE pipe) {
    return CallerTrustLevel(pipe) == CallerTrust::Admin;
}

// 新接口：主界面或卡片宿主（卡片动作放行用）。
bool CallerIsTrustedUi(HANDLE pipe) {
    return CallerTrustLevel(pipe) >= CallerTrust::Card;
}


// ---------------------------------------------------------------------------
//  Native Messaging 宿主注册
// ---------------------------------------------------------------------------
static bool SetRegDefaultSZ(HKEY root, const char* sub, const std::string& data) {
    HKEY hk;
    if (RegCreateKeyExA(root, sub, 0, nullptr, REG_OPTION_NON_VOLATILE,
                        KEY_SET_VALUE | KEY_WOW64_64KEY, nullptr, &hk, nullptr) != ERROR_SUCCESS) return false;
    LONG r = RegSetValueExA(hk, nullptr, 0, REG_SZ, (const BYTE*)data.c_str(), (DWORD)data.size() + 1);
    RegCloseKey(hk);
    return r == ERROR_SUCCESS;
}
static bool DelRegKey(HKEY root, const char* sub) {
    // 递归删除（含子项）
    return RegDeleteTreeA(root, sub) == ERROR_SUCCESS || RegDeleteKeyA(root, sub) == ERROR_SUCCESS;
}

bool WriteNmManifest(const std::string& hostExePath,
                     const std::string& extIdChrome,
                     const std::string& extIdEdge,
                     std::string& outManifestPath) {
    std::string dir = DirName(hostExePath);
    outManifestPath = dir + "\\com.silvox.security.json";
    std::string chrome = extIdChrome.empty() ? extIdEdge : extIdChrome;
    std::string edge   = extIdEdge.empty()   ? extIdChrome : extIdEdge;
    if (chrome.empty()) chrome = "<EXTENSION_ID>";  // 占位（安装时应传入真实 ID）
    std::string json;
    json += "{\n";
    json += "  \"name\": \"" + std::string(NM_HOST_NAME) + "\",\n";
    json += "  \"description\": \"Silvox 杀毒原生消息宿主\",\n";
    json += "  \"path\": \"" + JsonEscape(hostExePath) + "\",\n";
    json += "  \"type\": \"stdio\",\n";
    json += "  \"allowed_origins\": [\n";
    json += "    \"chrome-extension://" + chrome + "/\"";
    if (!edge.empty() && edge != chrome) json += ",\n    \"chrome-extension://" + edge + "/\"";
    json += "\n  ]\n";
    json += "}\n";
    std::ofstream f(outManifestPath, std::ios::binary);
    if (!f) return false;
    f << json;
    return true;
}

bool RegisterNmHost(const std::string& manifestPath,
                    const std::string& extIdChrome,
                    const std::string& extIdEdge) {
    bool ok = true;
    const char* nm = NM_HOST_NAME;
    // HKLM：系统级安装的 Chrome / Edge
    ok &= SetRegDefaultSZ(HKEY_LOCAL_MACHINE, ("SOFTWARE\\Google\\Chrome\\NativeMessagingHosts\\" + std::string(nm)).c_str(), manifestPath);
    ok &= SetRegDefaultSZ(HKEY_LOCAL_MACHINE, ("SOFTWARE\\WOW6432Node\\Google\\Chrome\\NativeMessagingHosts\\" + std::string(nm)).c_str(), manifestPath);
    ok &= SetRegDefaultSZ(HKEY_LOCAL_MACHINE, ("SOFTWARE\\Microsoft\\Edge\\NativeMessagingHosts\\" + std::string(nm)).c_str(), manifestPath);
    ok &= SetRegDefaultSZ(HKEY_LOCAL_MACHINE, ("SOFTWARE\\WOW6432Node\\Microsoft\\Edge\\NativeMessagingHosts\\" + std::string(nm)).c_str(), manifestPath);
    // HKCU：用户级安装的 Chrome / Edge（不写则读不到清单 -> connectNative 失败）
    ok &= SetRegDefaultSZ(HKEY_CURRENT_USER, ("SOFTWARE\\Google\\Chrome\\NativeMessagingHosts\\" + std::string(nm)).c_str(), manifestPath);
    ok &= SetRegDefaultSZ(HKEY_CURRENT_USER, ("SOFTWARE\\Microsoft\\Edge\\NativeMessagingHosts\\" + std::string(nm)).c_str(), manifestPath);
    (void)extIdChrome; (void)extIdEdge;  // ID 已写入清单，此处仅登记清单路径
    return ok;
}
bool UnregisterNmHost() {
    bool ok = true;
    const char* nm = NM_HOST_NAME;
    ok &= DelRegKey(HKEY_LOCAL_MACHINE, ("SOFTWARE\\Google\\Chrome\\NativeMessagingHosts\\" + std::string(nm)).c_str());
    ok &= DelRegKey(HKEY_LOCAL_MACHINE, ("SOFTWARE\\WOW6432Node\\Google\\Chrome\\NativeMessagingHosts\\" + std::string(nm)).c_str());
    ok &= DelRegKey(HKEY_LOCAL_MACHINE, ("SOFTWARE\\Microsoft\\Edge\\NativeMessagingHosts\\" + std::string(nm)).c_str());
    ok &= DelRegKey(HKEY_LOCAL_MACHINE, ("SOFTWARE\\WOW6432Node\\Microsoft\\Edge\\NativeMessagingHosts\\" + std::string(nm)).c_str());
    return ok;
}

// 记录已配置的本机扩展 ID（双击重装时复用，避免丢失 allowed_origins 导致扩展连不上）
bool SaveExtIds(const std::string& chrome, const std::string& edge) {
    HKEY hk;
    if (RegCreateKeyExA(HKEY_LOCAL_MACHINE, CFG_ROOT, 0, NULL,
                        REG_OPTION_NON_VOLATILE, KEY_WRITE, NULL, &hk, NULL) != ERROR_SUCCESS)
        return false;
    if (!chrome.empty())
        RegSetValueExA(hk, "ExtIdChrome", 0, REG_SZ, (const BYTE*)chrome.c_str(), (DWORD)chrome.size() + 1);
    if (!edge.empty())
        RegSetValueExA(hk, "ExtIdEdge", 0, REG_SZ, (const BYTE*)edge.c_str(), (DWORD)edge.size() + 1);
    RegCloseKey(hk);
    return true;
}

bool ReadSavedExtIds(std::string& outChrome, std::string& outEdge) {
    outChrome.clear(); outEdge.clear();
    HKEY hk;
    if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, CFG_ROOT, 0, KEY_READ, &hk) != ERROR_SUCCESS)
        return false;
    auto rd = [&](const char* name, std::string& out) {
        char buf[256] = {0}; DWORD sz = sizeof(buf);
        if (RegQueryValueExA(hk, name, 0, NULL, (LPBYTE)buf, &sz) == ERROR_SUCCESS) out = buf;
    };
    rd("ExtIdChrome", outChrome);
    rd("ExtIdEdge", outEdge);
    RegCloseKey(hk);
    return !outChrome.empty() || !outEdge.empty();
}

}  // namespace sf
