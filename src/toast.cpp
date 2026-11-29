// toast.cpp — 告警卡片派发（新版：只负责把「卡片描述」推给 Electron 卡片栈）
//
// ★★ 2026-10-16：本文件原有的 WebView2 卡片宿主已整段移除（新版正式去除 WebView）。
//    被删掉的是：BuildHtml 及其一整套确认/清除/进度/结果卡 HTML、WndProc、
//    OnController、TriggerEntrance、RunToast / RunPrewarm / RunScanProgress、
//    以及四张只由 WebView2 渲染的卡（查杀/撤销结果/引导结果/清除结果）。
//    这些能力已全部迁到 toast-app（Electron）：
//      · 卡片文案与等级   → toast-app/resources/app/index.html 的 describeCard()
//      · 动作执行与结果卡 → toast-app/resources/app/main.js 的 cardaction 路由
//      · 右键查杀卡       → 本文件 RunProbeToast()（改为推卡进栈，不再自建窗口）
//
// ⚠️ 安装包**仍**附带 WebView2Runtime.7z（177 MB）—— 那是因为**主界面 gui.cpp
//    还是 WebView2 宿主**（gui.html 由它渲染）。"去 WebView" 目前只覆盖告警卡片
//    这一条路；主界面迁 Electron 是独立一件事，完成前不能删那个包。
//
// 本文件现在只做四件事：
//    ① NotifyAnomaly      普通告警 → 推卡进栈（跨会话拉起 Electron）
//    ② NotifySandboxProgress / NotifySandboxResult  沙箱进度/结果卡
//    ③ RunProbeToast      右键自定义查杀 → 推卡进栈
//    ④ 跨会话进程拉起 / 用户令牌 / 调试日志等基础设施
#include <windows.h>
#include <string>
#include <vector>
#include <mutex>
#include <thread>
#include <fstream>
#include <tlhelp32.h>
#include <wtsapi32.h>
#include <dwmapi.h>
#include <shlobj.h>
#include <userenv.h>   // CreateEnvironmentBlock / DestroyEnvironmentBlock / GetUserProfileDirectory
#include "common.h"
#include "cleaner.h"   // ReadCleanProgress（读取服务写入的清除进度）

#pragma comment(lib, "userenv.lib")


#pragma comment(lib, "wtsapi32.lib")
#pragma comment(lib, "dwmapi.lib")
#pragma comment(lib, "shcore.lib")
#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "oleaut32.lib")


namespace {

std::wstring g_logPath;   // 调试日志路径（懒初始化，指向 C:\ProgramData\SilvoxSecurity\guard.log）
std::mutex    g_logMtx;

// 调试日志统一写到 C:\ProgramData\SilvoxSecurity\guard.log，确保 VM 也可访问与回捞
static std::wstring GetLogPath() {
    wchar_t p[MAX_PATH] = {0};
    std::wstring dir;
    if (SUCCEEDED(SHGetFolderPathW(nullptr, CSIDL_COMMON_APPDATA, nullptr, 0, p)) && p[0])
        dir = std::wstring(p) + L"\\SilvoxSecurity";
    else dir = L"C:\\ProgramData\\SilvoxSecurity";
    CreateDirectoryW(dir.c_str(), nullptr);
    return dir + L"\\guard.log";
}

void WriteDbg(const std::wstring& s) {
    std::lock_guard<std::mutex> lk(g_logMtx);
    if (g_logPath.empty()) g_logPath = GetLogPath();
    HANDLE hf = CreateFileW(g_logPath.c_str(), GENERIC_WRITE, FILE_SHARE_READ, nullptr,
                            OPEN_ALWAYS, 0, nullptr);
    if (hf == INVALID_HANDLE_VALUE) return;
    SetFilePointer(hf, 0, nullptr, FILE_END);
    DWORD w = 0;
    std::wstring line = s; if (line.empty() || line.back() != L'\n') line += L"\r\n";
    WriteFile(hf, line.c_str(), (DWORD)(line.size() * sizeof(wchar_t)), &w, nullptr);
    CloseHandle(hf);
}

// UTF-8 → wstring
std::wstring U8W(const std::string& s) {
    int n = MultiByteToWideChar(CP_UTF8, 0, s.c_str(), -1, nullptr, 0);
    std::wstring w; w.resize(n);
    MultiByteToWideChar(CP_UTF8, 0, s.c_str(), -1, &w[0], n);
    if (!w.empty() && w.back() == L'\0') w.pop_back();
    return w;
}

// ---- 单文件查杀：窄/宽互转 与 服务管道请求 ----
static std::string W2U8(const std::wstring& w) {
    int n = WideCharToMultiByte(CP_UTF8, 0, w.c_str(), -1, nullptr, 0, nullptr, nullptr);
    if (n <= 1) return "";
    std::string u(n - 1, '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.c_str(), -1, &u[0], n, nullptr, nullptr);
    return u;
}
static std::string ProbePipeRequest(const std::string& cmdJson) {
    std::string resp;
    HANDLE pipe = CreateFileW(sf::PIPE_NAME, GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING, 0, nullptr);
    for (int i = 0; i < 20 && pipe == INVALID_HANDLE_VALUE; ++i) {
        Sleep(150);
        pipe = CreateFileW(sf::PIPE_NAME, GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING, 0, nullptr);
    }
    if (pipe == INVALID_HANDLE_VALUE) return resp;
    sf::WriteFramed(pipe, cmdJson);
    sf::ReadFramed(pipe, resp);
    CloseHandle(pipe);
    return resp;
}
static std::string ProbeVerdictRequest(const std::wstring& path) {
    return ProbePipeRequest("{\"cmd\":\"probe\",\"path\":\"" + sf::JsonEscape(W2U8(path)) + "\"}");
}
// 从响应里原样抠出 "hits":[...] 数组段（普通查找平衡）
static std::string ExtractHitsRaw(const std::string& resp) {
    size_t hb = resp.find("\"hits\":[");
    if (hb == std::string::npos) return "[]";
    size_t ob = hb + 7, i = ob;
    int depth = 0;
    for (; i < resp.size(); ++i) {
        if (resp[i] == '{' || resp[i] == '[') ++depth;
        else if (resp[i] == '}' || resp[i] == ']') { --depth; if (depth == 0) { ++i; break; } }
    }
    return resp.substr(ob, i - ob);
}


// ---------------------------------------------------------------------------
//  把 probe 的 hits 数组压成**一句人话**（2026-10-17）
//
//  【为什么】原实现把 hits 的原始 JSON 直接拼进副标题，银泊截图里的原文是：
//      D:\tianl\下载\HeySafe-X-setup-0.1.254.exe · [{"sev":2,"name":"包内可疑文件","desc":"解包发现 ...
//    卡片是给人看的，不是给机器看的。JSON 里明明有可读的 name/desc，却把整段灌给了用户。
//
//  【改法】逐条取 name + desc → 「名称：说明」，最多 2 条，其余用「等 N 项」收尾。
//    只做**最小转义还原**（\" \\ \/ \n \t \r），不写 JSON 库：
//    这里的目标是"别把 JSON 甩给用户"，不是解析任意 JSON。
// ---------------------------------------------------------------------------
static std::string JsonUnesc(const std::string& s) {
    std::string o;
    o.reserve(s.size());
    for (size_t i = 0; i < s.size(); ++i) {
        if (s[i] != '\\' || i + 1 >= s.size()) { o += s[i]; continue; }
        const char c = s[++i];
        switch (c) {
            case 'n': o += ' '; break;      // 换行并成空格：副标题只有两行，换行会被吃掉
            case 'r': break;
            case 't': o += ' '; break;
            case 'u': {                     // \uXXXX —— 只处理 BMP，够用；坏了就跳过
                if (i + 4 < s.size()) i += 4;
                break;
            }
            default: o += c; break;         // \" \\ \/ 等
        }
    }
    return o;
}

// 从 from 起找 "key":"<value>"，成功后把 from 推到字符串结尾之后。
static bool JsonStrAt(const std::string& src, const char* key, size_t& from, std::string& out) {
    const std::string pat = std::string("\"") + key + "\":\"";
    const size_t p = src.find(pat, from);
    if (p == std::string::npos) return false;
    size_t i = p + pat.size();
    std::string rawv;
    while (i < src.size()) {
        const char c = src[i++];
        if (c == '\\' && i < src.size()) { rawv += c; rawv += src[i++]; continue; }
        if (c == '"') break;
        rawv += c;
    }
    out = JsonUnesc(rawv);
    from = i;
    return true;
}

// 按 UTF-8 字符边界截断（原实现 `sub.resize(400)` 会切在多字节中间 ⇒ 半个汉字）
static std::string Utf8Cut(const std::string& s, size_t maxBytes) {
    if (s.size() <= maxBytes) return s;
    size_t n = maxBytes;
    while (n > 0 && (static_cast<unsigned char>(s[n]) & 0xC0) == 0x80) --n;   // 退到字符起始字节
    return s.substr(0, n) + "…";
}

// hits -> 「名称：说明；名称2：说明2 等 N 项」
static std::string HitsSummary(const std::string& resp) {
    const std::string hits = ExtractHitsRaw(resp);
    if (hits.empty() || hits == "[]") return std::string();

    std::string parts[2];
    int shown = 0, total = 0;
    size_t pos = 0;
    while (true) {
        size_t p2 = pos;
        std::string name;
        if (!JsonStrAt(hits, "name", p2, name)) break;
        pos = p2;
        std::string desc;
        if (JsonStrAt(hits, "desc", p2, desc)) pos = p2;
        ++total;
        if (shown >= 2) continue;
        std::string one = name;
        if (!desc.empty()) {
            if (!one.empty()) one += "：";
            one += desc;
        }
        if (!one.empty()) parts[shown++] = one;
    }
    if (shown == 0) return std::string();

    std::string out = parts[0];
    if (shown > 1) out += "；" + parts[1];
    if (total > shown) out += " 等 " + std::to_string(total) + " 项";
    return out;
}

}  // namespace

namespace sf {

// 跨会话拉起 --toast 子进程（鲁棒版）。
// 服务运行在 Session 0，必须用活动用户会话的 token 启动 UI，否则窗口创建在 Session 0 而用户
// 根本看不到（表现即「分数够了也不弹窗」）。优先 WTSQueryUserToken；某些 VM / 远程会话下该函数
// 会失败，则回退到从同会话的 explorer.exe 复制主 token（DuplicateTokenEx），确保一定能弹在用户桌面。
static HANDLE GetUserTokenForSession(DWORD sessionId) {
    HANDLE hToken = nullptr;
    if (WTSQueryUserToken(sessionId, &hToken)) return hToken;   // 常规路径
    // 回退：找该会话的 explorer.exe，复制其 token（更稳，VM/远程桌面下也可靠）
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return nullptr;
    PROCESSENTRY32 pe{}; pe.dwSize = sizeof(pe);
    DWORD target = 0;
    if (Process32First(snap, &pe)) {
        do {
            if (_stricmp(pe.szExeFile, "explorer.exe") != 0) continue;
            DWORD sid = 0; ProcessIdToSessionId(pe.th32ProcessID, &sid);
            if (sid == sessionId) { target = pe.th32ProcessID; break; }
        } while (Process32Next(snap, &pe));
    }
    CloseHandle(snap);
    if (!target) return nullptr;
    HANDLE hProc = OpenProcess(PROCESS_QUERY_INFORMATION, FALSE, target);
    if (!hProc) return nullptr;
    HANDLE hSrc = nullptr;
    if (OpenProcessToken(hProc, TOKEN_DUPLICATE | TOKEN_QUERY, &hSrc)) {
        DuplicateTokenEx(hSrc, MAXIMUM_ALLOWED, nullptr, SecurityImpersonation, TokenPrimary, &hToken);
        CloseHandle(hSrc);
    }
    CloseHandle(hProc);
    return hToken;
}

// 取该 token 对应用户的配置目录（用作子进程 cwd，避免 cwd 落到服务 EXE 所在目录）
static std::wstring ProfileDirFor(HANDLE hToken) {
    wchar_t buf[MAX_PATH] = {0}; DWORD n = MAX_PATH;
    if (hToken && GetUserProfileDirectoryW(hToken, buf, &n) && buf[0]) return buf;
    return L"";
}

// 在目标用户会话中拉起子进程（toast-app 共用）。
// ⚠️ 三个必须做对的点，任一遗漏都会让子进程起不来或没有可交互桌面：
//   ① 环境块：必须用 CreateEnvironmentBlock(hToken) 生成后传入。若传 nullptr，子进程继承的是
//      【服务进程（LocalSystem）的环境变量】——LOCALAPPDATA / USERPROFILE / TEMP 全指向
//      C:\Windows\system32\config\systemprofile\...，而进程实际以用户身份运行：既没权限写，
//      也会让 Chromium 把 userData 指到一个建不出来的位置（profile 创建失败 → 启动即退）。
//   ② si.lpDesktop 显式给 "winsta0\\default"：保证子进程有可交互桌面（GUI 渲染必需）。
//   ③ lpCurrentDirectory 给用户配置目录：否则 cwd 继承服务目录，相对路径产物会落在程序目录里。
static bool SpawnInUserSession(HANDLE hToken, const std::wstring& cmd) {
    LPVOID pEnv = nullptr;
    if (hToken) CreateEnvironmentBlock(&pEnv, hToken, FALSE);
    std::wstring cwd = ProfileDirFor(hToken);
    STARTUPINFOW si{}; si.cb = sizeof(si);
    si.lpDesktop = (LPWSTR)L"winsta0\\default";
    PROCESS_INFORMATION pi{};
    // CREATE_NO_WINDOW：不分配控制台，避免任何黑框；CREATE_UNICODE_ENVIRONMENT：配合宽字符环境块。
    const DWORD flags = CREATE_NO_WINDOW | CREATE_UNICODE_ENVIRONMENT;
    BOOL ok = FALSE;
    if (hToken) {
        ok = CreateProcessAsUserW(hToken, nullptr, (LPWSTR)cmd.c_str(), nullptr, nullptr, FALSE,
                                  flags, pEnv, cwd.empty() ? nullptr : cwd.c_str(), &si, &pi);
    }
    if (!ok) {   // token 缺失或 AsUser 失败 → 退化为同会话创建（环境块仍带上，减少二次劣化）
        ok = CreateProcessW(nullptr, (LPWSTR)cmd.c_str(), nullptr, nullptr, FALSE,
                            flags, pEnv, cwd.empty() ? nullptr : cwd.c_str(), &si, &pi);
    }
    if (ok) { if (pi.hThread) CloseHandle(pi.hThread); if (pi.hProcess) CloseHandle(pi.hProcess); }
    if (pEnv) DestroyEnvironmentBlock(pEnv);
    return ok != FALSE;
}

// ---------------------------------------------------------------------------
//  ★ 弹窗宿主选择（2026-09-21）：优先 Electron，失败回退 WebView2
//
//  背景：告警卡原本由本进程以 WebView2 渲染（main.cpp 的 --toast 分支）。
//  银泊指定改为独立 Electron 程序（无边框/不可缩放/不可移动/无托盘/只能由服务调起），
//  但同时要求**保留 WebView2 作为回退** —— 万一 Electron 运行时缺失或启动失败，
//  告警不能就此消失（告警是主防唯一能被用户看见的出口，静默失败后果严重）。
//
//  判定顺序：
//    ① 找 dist\toast\SilvoxToast.exe（与主防服务同目录的相对路径）
//    ② 存在则用服务自己的进程令牌在用户会话里拉起它（与旧路径完全相同的会话注入）
//    ③ 拉起失败或文件不存在 → 回退旧 WebView2 路径（--toast）
//
//  注意：Electron 版的 UI 进程**不做任何防护动作**，全部经命名管道回到服务执行，
//  所以它跑在用户会话是安全的（不给它任何特权，它也无从提权）。
// ---------------------------------------------------------------------------
static std::wstring SvcDirW() {
    wchar_t exepath[MAX_PATH] = {0};
    GetModuleFileNameW(nullptr, exepath, MAX_PATH);
    std::wstring p = exepath;
    size_t slash = p.find_last_of(L"\\/");
    return (slash == std::wstring::npos) ? std::wstring() : p.substr(0, slash);
}

static std::wstring ElectronToastPathW() {
    std::wstring dir = SvcDirW();
    if (dir.empty()) return std::wstring();
    // ★ 两个候选布局都要试（2026-09-23 修）：
    //   此前只查 `toast\` 子目录，而实际安装位把 SilvoxToast.exe 放在**根目录**
    //   （与 SilvoxSecurity.exe 同级）→ 一直静默回退 WebView2，
    //   用户看到的弹窗始终是旧 WebView2 卡（银泊实拍发现）。
    //   ① <INSTDIR>\toast\SilvoxToast.exe —— 安装器把 toast.7z 解到 $INSTDIR\toast
    //   ② <INSTDIR>\SilvoxToast.exe       —— 平铺布局（当前安装位就是这个）
    const wchar_t* kCands[] = { L"\\toast\\SilvoxToast.exe", L"\\SilvoxToast.exe" };
    for (const wchar_t* c : kCands) {
        std::wstring p = dir + c;
        DWORD attr = GetFileAttributesW(p.c_str());
        if (attr != INVALID_FILE_ATTRIBUTES && !(attr & FILE_ATTRIBUTE_DIRECTORY)) return p;
    }
    return std::wstring();
}

// 新版（Electron）告警卡是否可用 —— 供 main.cpp 的 NM 宿主决定「还要不要走扫描预热」。
// ★★ 为什么必须有这个判断（2026-10-14 银泊实拍）：
//   扩展（浏览器）触发的告警走 main.cpp 的 NM 宿主分支，那里**直接拉起 `--toast`**，
//   绕开了本文件的「优先 Electron」逻辑 ⇒ 用户看到的永远是旧 WebView2 卡，
//   新版弹窗程序根本没机会出现。
//   而 NM 宿主里那个 `--scanprogress` 预热进程更麻烦：它渲染的是旧卡，
//   却会**消费预热结果并抢先显示最终告警**（该进程已随 WebView2 一并删除）。
//   ⇒ 有 Electron 时必须**跳过预热**，由 NotifyAnomaly 直接拉起新卡。
bool ElectronToastAvailable() { return !ElectronToastPathW().empty(); }

// ---------------------------------------------------------------------------
//  ★ 告警派发：只有 Electron 一条路（2026-10-16 起，WebView2 回退已整段删除）
// ---------------------------------------------------------------------------
//  【为什么没有回退】新版正式去除 WebView。曾经留过一个 `kAllowWebViewFallback=false`
//    的开关先把行为关掉、代码保留；本轮 WebView2 宿主（BuildHtml / WndProc /
//    OnController / RunToast…）已整段删除，开关随之失去意义，故一并去掉。
//  【失败必须留痕】卡片送不到是**用户能感知**的失败，绝不能静默当成功 ——
//    下面每条分支都写了一行显眼日志。
// ---------------------------------------------------------------------------
void NotifyAnomaly(const std::string& status,
                   const std::string& risk, const std::string& undoToken, bool rolledBack) {
    // ★★★ 2026-11-29：原来这里还有 `int score`，被拼进 payload 的 `;score=N`。
    //   它是「环境检测」时期的整机风险分 —— 服务端早已不再计算，而调用点仍在传
    //   写死的 200，于是卡片右下角永远显示一条「风险 200」的满格进度条。
    //   那个数字没有任何测量支撑（渲染侧 2026-11-29 起也不再画），参数一并删除。
    // 撤销凭据经命令行传递：token 由引擎生成，字符集是 [0-9a-f]，无引号/空格风险。
    // 这里仍做一次白名单过滤——命令行是外部可写边界（任何进程都能带同名参数拉起本
    // 程序），若把任意字符串原样透传给服务，等于开了一个"诱导主防执行 undo"的口子。
    // ★ Electron 与 WebView2 两条路径共用这份过滤结果，避免只改一处漏掉另一处。
    std::string safeToken;
    if (!undoToken.empty()) {
        for (char c : undoToken) {
            bool hex = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
            if (hex && safeToken.size() < 32) safeToken.push_back(c);
        }
    }

    // ---- 定位活动会话（两条路径都需要）----
    DWORD sid = WTS_CURRENT_SESSION;
    bool found = false;
    PWTS_SESSION_INFOW pInfo = nullptr; DWORD count = 0;
    if (WTSEnumerateSessionsW(WTS_CURRENT_SERVER_HANDLE, 0, 1, &pInfo, &count)) {
        for (DWORD i = 0; i < count; ++i) {
            if (pInfo[i].State == WTSActive) { sid = pInfo[i].SessionId; found = true; break; }
        }
        WTSFreeMemory(pInfo);
    }
    { wchar_t b[128]; swprintf_s(b, L"[notify] found=%d sessionId=%d\r\n", (int)found, (int)sid); WriteDbg(b); }

    HANDLE hToken = found ? GetUserTokenForSession(sid) : nullptr;

    // ---- ① 优先 Electron ----
    //
    // ★ 参数格式（2026-09-21 实测定型，改动前务必读这段）
    //
    //  Electron 启动时 Chromium 会先自己解析一遍命令行。实测（Electron 24）：
    //      SilvoxToast.exe --status=infected
    //  **不会**报错，但整条 `--status=…` 被 Chromium 静默吞掉，参数进不去 JS；
    //  主进程照常启动却拿不到 status，于是走"非法调起"分支立刻退出 ——
    //  表现是「窗口闪一下就没了 / 压根没反应」，比直接报错难查得多。
    //  WebView2 无此限制（参数一直这么传），所以从 WebView2 迁过来时极易踩中。
    //
    //  正确写法：用 `--` 把 payload 推到 Chromium 解析范围之外，
    //  多个键值用 `;` 分隔：
    //      SilvoxToast.exe -- sfx=status=infected;score=200;risk=landed;undo=30ab…;rolledback=1
    //  解析侧见 toast-app/resources/app/main.js 的 parseArgs()。
    //
    //  ★ 排查提醒：若在"父进程本身是 Electron/Node"的终端里（WorkBuddy / VS Code 等）
    //  手工试跑，环境里会带 `ELECTRON_RUN_AS_NODE=1`，Electron 退化成纯 Node.js，
    //  于是报 `bad option:` / `Cannot find module '…\sfx=…'`、`--version` 打出 Node 版本号。
    //  那是终端环境的锅，不是打包或代码问题 —— 服务经 CreateEnvironmentBlock 构造
    //  用户环境块调起时不存在该变量。main.js 顶部已加显式检测便于日后一眼定位。
    //
    //  为什么值里不用引号：status 只可能是 normal/warning/infected，
    //  risk 是固定的几个短标识，score 是数字，undo 已过 [0-9a-f] 白名单，
    //  rolledback 是 0/1 —— 全部是命令行安全字符，无需转义，
    //  也就自然没有引号注入面（这是刻意保持的，不要为了"通用"去支持任意字符串）。
    std::wstring elPath = ElectronToastPathW();
    if (!elPath.empty()) {
        // ★★ 栈模式（2026-10-16）：一个**常驻实例**承载整个卡片堆叠。
        //   旧模型是「每张卡起一个 Electron 进程 → 各自停靠到右下角同一坐标」
        //   ⇒ 多张卡物理上必然重叠（这是"卡片遮挡"的根因，与 CSS 无关）。
        //   带 mode=stack 后：首个实例建窗口并驻留，后续调起因单实例锁自动退场，
        //   参数经 additionalData 转交给驻留实例，由它 push 进堆叠。
        //   ★ 必须放在 payload 里（`--` 之后的第一个参数），不能写成 --mode=stack
        //     —— Chromium 会把它吞掉（见 toast-app/main.js parseArgs 的注释）。
        std::wstring payload = L"sfx=mode=stack;status=" + U8W(status)
                             // ★ SDUI（2026-10-17）：服务端点名「要哪些组件 + 什么尺寸档」。
                             //   comps 是**白名单组件名**，渲染侧过滤掉不认识的；size 是尺寸意图
                             //   （compact/normal/tall），像素由渲染侧的档表落地 —— 服务端不碰样式与坐标。
                             + L";size=normal;comps=badge,title,sub,eng,meter,actions";
        if (!risk.empty())          payload += L";risk=" + U8W(risk);
        if (rolledBack)             payload += L";rolledback=1";
        if (!safeToken.empty())     payload += L";undo=" + U8W(safeToken);

        // 注意 `--` 与 payload 之间的空格 —— 这是让 Chromium 停止解析的关键
        std::wstring cmd = L"\"" + elPath + L"\" -- " + payload;

        if (SpawnInUserSession(hToken, cmd)) {
            WriteDbg(L"[notify] 已拉起 Electron 告警卡（用户会话）\r\n");
            if (hToken) CloseHandle(hToken);
            return;
        }
        // 拉起失败：没有第二条路（WebView2 已删）—— 记显眼一行，调用方靠它发现"没弹窗"
        WriteDbg(L"[notify] Electron 拉起失败\r\n");
    } else {
        WriteDbg(L"[notify] 未找到 SilvoxToast.exe（已试 toast\\ 子目录与根目录）\r\n");
    }

    // ---- ② 无回退：告警未能送达 ----
    //  ★ 刻意**不**再退回到任何别的渲染路径：旧 WebView2 卡各起进程、各自停靠到
    //    右下角同一坐标，多张卡必然重叠 —— 比"没弹窗"更糟，还会掩盖
    //    「toast-app 缺失」这个真问题。
    WriteDbg(L"[notify] ★ 告警未能送达：toast-app 缺失或拉起失败（WebView2 回退已移除）\r\n");
    if (hToken) CloseHandle(hToken);
}

// ---------------------------------------------------------------------------
//  ★ 卡片弹窗：沙箱进度/结果卡 + 右键查杀卡（Electron 卡片栈）
//
//  与 NotifyAnomaly 同一跨会话拉起机制，但**只走 Electron 一条路**：
//    · 沙箱卡是「进度告知 / 分析结果」性质，不像勒索告警那样不容有失；
//    · Electron 缺失时记日志跳过 —— 没有第二套渲染器可用（WebView2 已删），
//      而"硬塞进一个没有对应分支的旧卡"会渲染成误导文案，比不弹更糟。
//
//  ★ payload 编码（与 main.js 的约定，改动前先读 toast-app/.../main.js parseArgs）：
//    parseArgs 按 ';' 切键值对、按 '=' 切键值。file / summary / title 是外部文本
//    （文件名 / 沙箱行为摘要 / 查杀标题，可能含空格、中文甚至 ';''='），必须先 URL 编码
//    再拼进 sfx=，JS 侧 decodeURIComponent 还原 —— 否则摘要里的分号会伪造
//    出第二个键（命令行注入面）。
// ---------------------------------------------------------------------------
static std::string UrlEncodeSfx(const std::string& s) {
    static const char* hex = "0123456789ABCDEF";
    std::string out;
    for (unsigned char c : s) {
        bool safe = (c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') ||
                    (c >= 'a' && c <= 'z') || c == '-' || c == '_' ||
                    c == '.' || c == '~';
        if (safe) out.push_back((char)c);
        else { out.push_back('%'); out.push_back(hex[c >> 4]); out.push_back(hex[c & 0xF]); }
    }
    return out;
}

// dedupKey：同类替换键（可选）。栈内出现同 key 的新卡时，渲染进程会**移除旧卡**。
//   ★ 沙箱「进度卡 → 结果卡」就靠它 —— 取代旧模型那套
//     C:\ProgramData\SilvoxSecurity\sb_result.sentinel 跨进程哨兵文件
//     （旧机制存在的原因是"两张卡是两个独立 Electron 进程、彼此无共享"；
//       栈模式下同一个渲染进程内直接替换，不需要文件中介）。
//   ★ 右键查杀卡也用同一 key 语义：同一文件再次被右键查杀时替换旧卡。
//   ★ payloadTail 的第一个键必须是 mode=stack —— 由调用方负责（见 NotifyAnomaly 里
//     「为什么必须放进 payload 而不是 --mode=stack」的说明：Chromium 会吞掉 --k=v）。
static void SpawnCardToStack(const std::string& payloadTail, const std::string& dedupKey = "") {
    // ---- 定位活动会话（与 NotifyAnomaly 同一逻辑）----
    DWORD sid = WTS_CURRENT_SESSION;
    bool found = false;
    PWTS_SESSION_INFOW pInfo = nullptr; DWORD count = 0;
    if (WTSEnumerateSessionsW(WTS_CURRENT_SERVER_HANDLE, 0, 1, &pInfo, &count)) {
        for (DWORD i = 0; i < count; ++i) {
            if (pInfo[i].State == WTSActive) { sid = pInfo[i].SessionId; found = true; break; }
        }
        WTSFreeMemory(pInfo);
    }
    HANDLE hToken = found ? GetUserTokenForSession(sid) : nullptr;

    std::wstring elPath = ElectronToastPathW();
    if (elPath.empty()) {
        WriteDbg(L"[card] 未找到 SilvoxToast.exe，卡片跳过"
                 L"（本路径刻意不走 WebView2 回退：旧卡没有对应分支，会渲染成误导文案）\r\n");
        if (hToken) CloseHandle(hToken);
        return;
    }
    // payloadTail 是纯 ASCII（URL 编码后），U8W 安全
    // ★ 带 mode=stack：进度卡/结果卡/查杀卡都必须进同一个堆叠，
    //   否则它们仍旧各自起进程、各自停靠 ⇒ 与告警卡互相叠。
    std::wstring payload = L"sfx=mode=stack;" + U8W(payloadTail)
                         + (dedupKey.empty() ? std::wstring()
                                             : (L";dedup=" + U8W(dedupKey)))
                         // ★ SDUI：默认给「常规 + 路径 + 元信息」—— 沙箱与查杀卡都需要看路径，
                         //   告警卡（上面那个派卡点）则点名了不含 path 的紧凑组合。
                         + L";size=normal;comps=badge,title,sub,eng,path,meter,actions";
    std::wstring cmd = L"\"" + elPath + L"\" -- " + payload;
    if (SpawnInUserSession(hToken, cmd))
        WriteDbg(L"[card] 已拉起卡片进栈（用户会话）\r\n");
    else
        WriteDbg(L"[card] 拉起卡片失败\r\n");
    if (hToken) CloseHandle(hToken);
}

// 哨兵文件：结果卡发出时由服务写入（更新 mtime）。前端进度卡轮询其 mtime，
// 一旦发现"结果已出"就自行关闭 —— 解决「进度卡倒计时挂很久不消失」的问题。
// 背景：每张卡都是经 SpawnInUserSession 拉起的**独立 Electron 进程**，彼此无共享
// 状态，进度卡无法被结果卡直接关闭，只能靠这个跨进程信号协调。读不到（权限/不存在）
// 时进度卡按自身寿命自然关闭，属优雅降级，不会出错。
// 进度卡：「可疑文件正在送进沙箱检测，预计还剩 N 秒」。
// etaSec 由调用方按文件类型/体积估算（当前统一 30s，判定策略讨论后可细化）。
// ★★ 2026-10-02 修复：哨兵必须「每轮先删、由结果卡重建」，不能让服务端留着旧文件。
//
//   症状（银泊实测）：判定结果早就出来了，进度卡仍卡在「分析即将完成，正在生成报告…」，
//   必须手动关掉。
//
//   根因**不是**前端漏写哨兵 —— main.js 的 did-finish-load 分支里这段代码是有的。
//   问题是它写不进去，而且两条路都写不进去：
//     · 本目录（C:\ProgramData\SilvoxSecurity）的继承 ACE 对**文件**只给 Users:(RX)；
//       那条 (WD,AD,WEA,WA) 带 CI 标志，只作用于**子目录**、不作用于文件。
//     · 文件 owner 是谁都不影响 —— 权限来自 ACL，不是天然特权。
//   实测（以用户身份）：touch 既有哨兵 → Permission denied；新建文件 → 成功。
//   ⇒ 结果卡进程（用户会话）utimesSync 与 writeFileSync 双双 EACCES，被前端两层
//     catch 静默吞掉，**却仍打印 'result sentinel touched'（假绿日志）**。
//   ⇒ 进度卡 statSync 到的 mtime 永远停在旧值，判据 `mtimeMs > cardStart` 恒假，
//     只能等 main.js 的 5 分钟寿命兜底 —— 用户看到的就是"卡住不消失"。
//
//   修法：利用上面那个**不对称性**（用户能建、不能改）—— 服务端以 LocalSystem 身份
//   （对本目录有 F）在每轮拉起进度卡**之前**删掉哨兵；随后结果卡渲染完成时走
//   writeFileSync **新建**（创建只需目录的 WD 权限，必然成功），进度卡便能在 1 秒内
//   看到"刚刚"的时间戳并自行关闭。删除失败只留痕、不阻断（退回寿命兜底）。
//
//   ⚠️ 路径与前端 main.js 的 SENTINEL 常量必须**字面一致**，改一处必须改两处。
static void ResetSandboxResultSentinel() {
    const wchar_t* kSentinel = L"C:\\ProgramData\\SilvoxSecurity\\sb_result.sentinel";
    if (DeleteFileW(kSentinel)) {
        WriteDbg(L"[sandbox] 已清结果哨兵（本轮结果卡渲染完成后重建，用于关闭进度卡）\r\n");
        return;
    }
    const DWORD e = GetLastError();
    // FILE/PATH_NOT_FOUND 是正常路径（上一轮已清干净 / 首次运行），不算故障。
    if (e != ERROR_FILE_NOT_FOUND && e != ERROR_PATH_NOT_FOUND) {
        WriteDbg(L"[sandbox] ⚠ 清结果哨兵失败（err=" + std::to_wstring((unsigned long long)e) +
                 L"）→ 本轮进度卡可能只能靠寿命兜底关闭\r\n");
    }
}

void NotifySandboxProgress(const std::string& file, int etaSec) {
    if (etaSec <= 0) etaSec = 30;
    if (etaSec > 600) etaSec = 600;   // 上限 10 分钟：估算失真也不许卡片挂半天
    ResetSandboxResultSentinel();
    // ★ 同一文件的进度卡与结果卡共用一个 dedup 键 ⇒ 栈内后者替换前者
    const std::string dk = "sandbox:" + UrlEncodeSfx(file);
    SpawnCardToStack("status=sandbox_progress;eta=" + std::to_string(etaSec)
                   + ";file=" + UrlEncodeSfx(file), dk);
}

// 结果卡：verdict = malicious / suspicious / clean / error / not_applicable。
void NotifySandboxResult(const std::string& file, const std::string& verdict,
                         int score, const std::string& summary,
                         const std::string& errToken, int errLeftSec) {
    // verdict 白名单（外部可写边界 —— 来自管道的字符串不可信，必须收敛到枚举）。
    //
    // ★★ 2026-10-01 修正：白名单必须包含 error / not_applicable。
    //   旧版只认三个值，其余**一律降级成 suspicious** —— 于是 sandbox 传来的
    //   "not_applicable"（沙箱不适用于此文件，如压缩包里没有可执行载荷）和
    //   "error"（沙箱没分析成）都被渲染成**琥珀色「可疑程序」**。
    //   把"没看清"说成"看着可疑"是**纯误报**，而且和另一种错法（渲染层把所有
    //   非恶意/可疑值都归成绿色「未发现威胁」）方向正好相反 ——
    //   一个假阳性、一个假阴性，同一个"瞎猜"来源。
    //
    //   未知值改降级到 "error" 而不是 "suspicious"：`error` 是**免责声明**，
    //   `suspicious` 是**指控**。分不清的时候不许指控别人。
    std::string v = verdict;
    if (v != "malicious" && v != "suspicious" && v != "clean" &&
        v != "error" && v != "not_applicable") {
        v = "error";
    }
    if (score < 0)   score = 0;
    // ★★ 2026-10-03（B3）：静默钳制改为**可观测**。
    //   【原状】`if (score > 200) score = 200;` 悄悄把分数压到 200，
    //   界面上「很严重」与「极严重」长得一模一样，而**日志里一个字都没有** ——
    //   又一次「拿不到就悄悄处理」（铁律 46 同族）。
    //   【为什么仍要钳制】下游解析（index.html deriveFlags / main.js parseArgs）
    //   的量程是 0~200，超出会显示异常。所以钳制本身要留，只是不许「静默」。
    //   【改法】钳制时打一行（节流到每次调用一条，因为这个函数每次沙箱结束才调一次，
    //   量级可忽略），并把**原始分**一并带出，供排查核对。
    // ★★ 无结论决策凭据（2026-10-03）：令牌 + 剩余秒数。
    //   只在 errToken 非空时带上（其余档位的 payload 保持原样，零影响）。
    //   ⚠️ 令牌**必须**经 URL 编码：它是服务端生成的 hex，虽只含 [0-9a-f]，
    //   但把"外部给的值直接拼进命令行样式字符串"本身就是坏习惯 ——
    //   一旦将来换成含分隔符的字符，会直接破坏参数解析（半通故障家族）。
    std::string tokPart;
    if (!errToken.empty()) {
        tokPart = ";errtoken=" + UrlEncodeSfx(errToken)
                + ";errleft=" + std::to_string(errLeftSec > 0 ? errLeftSec : 0);
    }
    if (score > 200) {
        const int raw = score;
        score = 200;
        LogDbgC((std::string("[toast] 沙箱结果分 ") + std::to_string(raw) +
                  " 超出下游量程 0~200，已钳制为 200（下游 deriveFlags/parseArgs 不支持更大值）")
                     .c_str());
        SpawnCardToStack("status=sandbox_result;verdict=" + v
                       + ";score=" + std::to_string(score)
                       + ";file=" + UrlEncodeSfx(file)
                       + ";summary=" + UrlEncodeSfx(summary)
                       + tokPart
                       + ";rawscore=" + std::to_string(raw),
                         "sandbox:" + UrlEncodeSfx(file));   // ★ 替换同文件的进度卡
        return;
    }
    SpawnCardToStack("status=sandbox_result;verdict=" + v
                   + ";score=" + std::to_string(score)
                   + ";file=" + UrlEncodeSfx(file)
                   + ";summary=" + UrlEncodeSfx(summary)
                   + tokPart,
                     "sandbox:" + UrlEncodeSfx(file));       // ★ 替换同文件的进度卡
}

void NotifyErrDecisionDone(const std::string& file, const std::string& act) {
    // act 白名单：外部可写边界（file/act 来自管道与内部回调，仍不假设可信）。
    //   只认两个枚举值，其余一律 "del"？不 —— 非法值不该替用户下删除结论。
    //   未知值直接不推卡（宁可不更新，也不能把"不知道"说成"已删除"）。
    std::string a = act;
    if (a != "del" && a != "release") {
        WriteDbg(L"[card] NotifyErrDecisionDone: 非法 act，跳过推卡\r\n");
        return;
    }
    // dedupKey 必须与决策卡（NotifySandboxResult 里 "sandbox:"+file）逐字一致，
    //   否则前端不会替换旧卡，用户会同时看到「决策卡」和「结果卡」两张。
    SpawnCardToStack("status=errdone;act=" + a
                   + ";file=" + UrlEncodeSfx(file),
                     "sandbox:" + UrlEncodeSfx(file));
    WriteDbg(L"[card] 决策结果回推（替换旧决策卡）：act=" + U8W(a) + L" file=" + U8W(file) + L"\r\n");
}

int RunProbeToast(const std::wstring& fileW) {
    // 1) 同步向服务管道请求判定（服务以 SYSTEM 执行，可读受保护文件；大安装包解包可能数十秒，逐秒重试）
    std::string resp;
    for (int i = 0; i < 60 && resp.empty(); ++i) {
        resp = ProbeVerdictRequest(fileW);
        if (!resp.empty()) break;
        Sleep(500);
    }
    int level = sf::JsonGetInt(resp, "level");
    int ratio = sf::JsonGetInt(resp, "score");
    std::string type = sf::JsonGetString(resp, "type");
    std::string title = sf::JsonGetString(resp, "title");
    if (title.empty()) title = (level == 2) ? "疑似危险文件" : (level == 1 ? "存在可疑迹象" : "未发现可疑特征");
    std::string hitsRaw = ExtractHitsRaw(resp);

    // 2) 判定 tier → 栈卡等级（level=high|mid|ok）。**判定只在服务端做**，
    //    这里只搬运结果（判定与处置分离；toast-app 侧不再自己下结论）。
    //    钳制规则与旧卡一致：level>=2 高危，level==1 可疑，其余未发现。
    std::string tier = (level >= 2) ? "high" : (level == 1 ? "mid" : "ok");
    // 副标题：**只放人话摘要**（2026-10-17 修）
    //  ① 原实现把 hits 的原始 JSON 拼进来 ⇒ 用户看到裸 JSON（银泊截图）；
    //  ② 原实现还在摘要前面重复了一遍文件路径，而卡片的 comps 里有 path 组件，
    //     本来就单独画一行绝对路径 ⇒ 同一句话出现两次。
    //  ③ 原实现 `sub.resize(400)` 会切在多字节中间，变成半个汉字/乱码。
    std::string fileU8 = W2U8(fileW);
    std::string sub = HitsSummary(resp);
    if (sub.empty()) {           // 没有命中项：给一句状态话，不要再把路径糊一遍
        sub = (level >= 2) ? std::string("发现高危特征，建议立即清除。")
            : (level == 1) ? std::string("存在可疑迹象，建议进一步确认。")
                           : std::string("未发现可疑特征。");
    }
    sub = Utf8Cut(sub, 400);   // UTF-8 安全截断（栈卡副标题只显示 2 行）

    // 3) 推卡进栈；同一文件再次右键查杀时替换旧卡（dedupKey = probe:<路径>）
    // ★★ 2026-11-29：**必须点名 path 组件**。此前 payload 没带 comps，渲染侧走默认
    //   白名单（badge,title,sub,eng,meter,actions）—— 里面**没有 path**，
    //   于是卡片只说"疑似危险文件"，用户根本不知道是哪个文件（银泊截图）。
    //   这条注释原先就写着"comps 里有 path 组件"，但代码里从来没请求过它。
    SpawnCardToStack("status=probe;level=" + tier
                   + ";score=" + std::to_string(ratio)
                   + ";title=" + UrlEncodeSfx(title)
                   + ";file=" + UrlEncodeSfx(fileU8)
                   + ";summary=" + UrlEncodeSfx(sub)
                   + ";comps=badge,title,sub,path,eng,meter,actions",
                     "probe:" + UrlEncodeSfx(fileU8));
    WriteDbg(L"[probe] 已推入查杀卡（tier=" + U8W(tier) + L" level=" +
             std::to_wstring(level) + L" score=" + std::to_wstring(ratio) + L"）\r\n");
    (void)type;   // type 仅用于服务端归类，卡片文案用 title
    return 0;
}
}  // namespace sf