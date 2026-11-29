// main.cpp — Silvox 杀毒服务主入口（模式分发）
// 本程序无托盘、无独立页面、无本地端口；常驻为 Windows 服务，结果只在扩展内查看。
// 主界面为 Electron（gui\SilvoxGUI.exe，由安装包附带）；本程序负责服务、
// Native Messaging 宿主、弹窗卡片等。★ 2026-10-20：WebView2 版主界面已彻底移除。
#include <windows.h>
#include <shellapi.h>
#include <shlobj.h>   // IsUserAnAdmin

#include <cstdio>
#include <cstdlib>
#include <ctime>
#include <string>

#include "common.h"
#include "service.h"
#include "sandbox.h"   // 沙箱分析（阶段一），供 --sandbox-scan 调试钩子使用
#include "errhold.h"  // 无结论决策待决表（--errhold-selftest）
#include "edr_event.h"   // EDR 统一事件账本（--edr-selftest）
#include "pe_meta.h"    // PE 版本资源读取（--pemeta-selftest，Sigma 的 OriginalFileName 字段源）
#include <vector>
#include <algorithm>
#include <map>
#include "sigma_yaml.h" // YAML 子集解析器（--sigma-selftest）
#include "sigma_rule.h" // Sigma 规则编译/求值（--sigma-rule-selftest）
#include "sigma_engine.h" // 规则集加载/匹配（--sigma-engine-selftest）
#include "edr_attack.h"  // 规则 tag → ATT&CK 映射（同上）
#include "yara_min.h"    // YARA 最小子集引擎（--yara-selftest）
#include "wsc_av.h"      // Windows 安全中心登记（--wsc=register，接管 Defender 的正规入口）

#pragma comment(lib, "shell32.lib")
#pragma comment(lib, "advapi32.lib")

#ifndef IDI_SHIELD
#define IDI_SHIELD 101
#endif

static bool HasArg(int argc, char** argv, const char* name) {
    std::string t = std::string("--") + name;
    for (int i = 1; i < argc; ++i) if (t == argv[i]) return true;
    return false;
}
static std::string GetArg(int argc, char** argv, const char* name) {
    std::string n = std::string("--") + name + "=";
    for (int i = 1; i < argc; ++i) {
        std::string a = argv[i];
        if (a.rfind(n, 0) == 0) {
            std::string v = a.substr(n.size());
            // 去掉外壳可能带入的引号（如安装包 --ext-id="xxx"）
            if (!v.empty() && v.front() == '"' && v.back() == '"') v = v.substr(1, v.size() - 2);
            return v;
        }
    }
    return "";
}

// 用我们的品牌盾牌图标弹窗（替代系统默认图标）
static void ShowShieldMsg(const wchar_t* text) {
    HICON hIcon = (HICON)LoadImageW(GetModuleHandle(NULL),
                                    (LPCWSTR)MAKEINTRESOURCEW(IDI_SHIELD),
                                    IMAGE_ICON, 0, 0, LR_DEFAULTSIZE | LR_SHARED);
    MSGBOXPARAMSW mbp = { sizeof(mbp) };
    mbp.hwndOwner   = NULL;
    mbp.hInstance   = GetModuleHandle(NULL);
    mbp.lpszText    = text;
    mbp.lpszCaption = L"Silvox 杀毒";
    mbp.dwStyle     = MB_OK | MB_USERICON;
    mbp.lpszIcon    = (LPCWSTR)hIcon;
    MessageBoxIndirectW(&mbp);
}

static void GuiNotify(bool ok, const wchar_t* msg) {
    if (GetConsoleWindow() != NULL) return;   // 命令行下不打扰，交给 printf
    ShowShieldMsg(msg);
}

// ASCII 字符串 → wstring（status/score 均为 ASCII 范围，逐字节映射即可）
static std::wstring A2W(const std::string& s) {
    std::wstring w; w.resize(s.size());
    for (size_t i = 0; i < s.size(); ++i) w[i] = (wchar_t)(unsigned char)s[i];
    return w;
}

// ★★★ 让命令行模式的输出真的能看见（2026-11-28 实测踩到）
//   本程序是 **GUI 子系统**（服务程序不能自带控制台窗口）。从 cmd / 批处理里直接调用时，
//   标准输出句柄是 NULL，printf 全部写进虚空 —— 表现是"命令跑了、一个字都没打印"，
//   看起来像参数没生效，其实是输出没地方去。
//   而从 PowerShell / bash **管道**里调用时句柄是管道，输出正常 ⇒ 只在 cmd 里复现，
//   极易误判成程序不认参数。
//   这里：若 stdout 已经有效（管道/文件重定向）就不动；否则挂到调用方的控制台上。
static void EnsureConsoleForCli() {
    HANDLE h = GetStdHandle(STD_OUTPUT_HANDLE);
    if (h != nullptr && h != INVALID_HANDLE_VALUE) return;   // 管道/文件：保持原样

    if (!AttachConsole(ATTACH_PARENT_PROCESS)) {
        // 调用方没有控制台（双击运行等）⇒ 自己开一个，否则用户什么都看不到
        if (!AllocConsole()) return;
    }
    FILE* f = nullptr;
    freopen_s(&f, "CONOUT$", "w", stdout);
    freopen_s(&f, "CONOUT$", "w", stderr);
}

// UTF-8 文本 → 控制台当前代码页再输出。
//   ★ 为什么需要它：程序内部一律 UTF-8（铁律），但中文 Windows 的控制台默认是 936(GBK)。
//     直接 printf 一段 UTF-8 中文，用户看到的就是乱码 —— 而"看得懂的输出"是排查的前提。
//     注意**不能**用 SetConsoleOutputCP(CP_UTF8)：那会把整个控制台的代码页改掉，
//     调用方批处理后面那些 GBK 写的中文 echo 会立刻变成乱码（.bat 本身是 GBK）。
//     所以这里只做"本次输出的一次性转换"，不改变控制台状态。
static void PrintU8(const std::string& u8) {
    if (u8.empty()) return;
    HANDLE h = GetStdHandle(STD_OUTPUT_HANDLE);
    DWORD mode = 0;
    const bool isConsole = (h && h != INVALID_HANDLE_VALUE &&
                            GetFileType(h) == FILE_TYPE_CHAR && GetConsoleMode(h, &mode));
    if (!isConsole) { fwrite(u8.data(), 1, u8.size(), stdout); fflush(stdout); return; }

    const UINT cp = GetConsoleOutputCP();
    if (cp == CP_UTF8) { fwrite(u8.data(), 1, u8.size(), stdout); fflush(stdout); return; }

    int wn = MultiByteToWideChar(CP_UTF8, 0, u8.c_str(), (int)u8.size(), nullptr, 0);
    if (wn <= 0) return;
    std::wstring w((size_t)wn, L'\0');
    MultiByteToWideChar(CP_UTF8, 0, u8.c_str(), (int)u8.size(), &w[0], wn);

    BOOL usedDefault = FALSE;
    int an = WideCharToMultiByte(cp, 0, w.c_str(), wn, nullptr, 0, "?", &usedDefault);
    if (an <= 0) return;
    std::string a((size_t)an, '\0');
    WideCharToMultiByte(cp, 0, w.c_str(), wn, &a[0], an, "?", &usedDefault);
    fwrite(a.data(), 1, a.size(), stdout);
    fflush(stdout);
}

// ANSI(GBK) → wstring：命令行中文参数按系统 ANSI 代码页传入，逐字节映射会变乱码
static std::wstring AnsiToW(const std::string& s) {
    if (s.empty()) return L"";
    int n = MultiByteToWideChar(CP_ACP, 0, s.c_str(), -1, nullptr, 0);
    if (n <= 0) return L"";
    std::wstring w(n, L'\0');
    MultiByteToWideChar(CP_ACP, 0, s.c_str(), -1, &w[0], n);
    if (!w.empty() && w.back() == L'\0') w.pop_back();
    return w;
}

// wstring → UTF-8（供 --sandbox-* 钩子把命令行宽参数转回服务内部使用的 UTF-8 路径）
static std::string W2U8(const std::wstring& w) {
    if (w.empty()) return "";
    int n = WideCharToMultiByte(CP_UTF8, 0, w.c_str(), (int)w.size(), nullptr, 0, nullptr, nullptr);
    if (n <= 0) return "";
    std::string s(n, '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.c_str(), (int)w.size(), &s[0], n, nullptr, nullptr);
    return s;
}

// 从宽命令行里取 --name=value（支持中文 / 空格值；--file= 路径用此取，避免 argv 的 ANSI 截断）
static std::wstring GetArgW(const std::wstring& nameEq) {
    int wargc = 0;
    LPWSTR* wargv = CommandLineToArgvW(GetCommandLineW(), &wargc);
    if (!wargv) return L"";
    std::wstring out;
    for (int i = 0; i < wargc; ++i) {
        std::wstring a(wargv[i]);
        if (a.rfind(nameEq, 0) == 0) { out = a.substr(nameEq.size()); break; }
    }
    LocalFree(wargv);
    return out;
}

// ===== 自保：服务不在运行时的自愈（NM 宿主触发）=====
// 背景：GuardThread 里每 30 分钟 EnsureServiceRegistered() 只能在「服务活着」时防删除；
// 若银狐 \`sc stop\` 停掉服务（正常停止不触发 SCM 失败自启），服务就再也起不来。
// 此处由【浏览器拉起 NM 宿主】触发：连不上服务管道 → 尝试注册并启动服务（自保）。
// 因 NM 宿主由浏览器以用户会话拉起，默认非管理员，SvcInstall/Start 常失败——但我们仍
// 尝试：多数被停的服务仅缺 START（LocalSystem 服务可被普通用户 StartService 的场景
// 有限），因此自愈优先尝试 StartService（无需提权），失败才尝试重建（需管理员）。
// 纯自愈逻辑，静默失败不影响主流程。
static void SelfHealService() {
    if (sf::IsServiceRunning()) return;   // 已在跑 → 无需动作
    // ★ 维护模式闸门（2026-09-27）：这是"删了也回来"的**真凶**——它由【浏览器拉起
    //   NM 宿主】触发，只要用户开一次浏览器就会把被删/被停的服务重新装上并启动，
    //   所以用户"怎么停都停不掉"。维护模式标记存在时直接退出，不做任何自愈。
    //   标记文件由服务端(SYSTEM)创建并收紧 ACL，普通权限无法伪造（见 common.h）。
    if (sf::MaintenanceActive()) {
        static bool logged = false;
        if (!logged) { logged = true; sf::LogDbg("[maint] 维护模式生效：NM 宿主跳过服务自愈"); }
        return;
    }
    // 1) 已注册：直接尝试启动（普通用户 StartService 对 SYSTEM 服务通常被拒，但成本极低）
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!scm) return;
    SC_HANDLE svc = OpenServiceW(scm, sf::SVC_NAME, SERVICE_START);
    if (svc) {
        StartServiceW(svc, 0, nullptr);
        CloseServiceHandle(svc);
        CloseServiceHandle(scm);
        return;
    }
    CloseServiceHandle(scm);
    // 2) 服务已被删除：尝试重建（需管理员；普通用户失败则留给下次扩展重装/安装器接管）
    sf::SvcInstall();
    // 3) 重建后立刻尝试启动
    scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (scm) {
        svc = OpenServiceW(scm, sf::SVC_NAME, SERVICE_START);
        if (svc) { StartServiceW(svc, 0, nullptr); CloseServiceHandle(svc); }
        CloseServiceHandle(scm);
    }
}

// 弹窗去重（落盘版）：浏览器扩展每次轮询都会拉起【新宿主进程】，进程内 static 去重
// 会被重置 → status 非 normal 时每 30 秒弹一次（用户反馈的 bug）。改为写盘记录
// 「已通知状态 + 时间戳」：同状态在 TTL 内不重复弹，状态变化立即弹，TTL 后允许复弹。
// 路径：C:\ProgramData\SilvoxSecurity\toast_dedup.txt，内容 "status|unix秒"
static std::wstring ToastDedupPathW() {
    wchar_t p[MAX_PATH] = {0};
    std::wstring dir;
    if (SHGetFolderPathW(nullptr, CSIDL_COMMON_APPDATA, nullptr, 0, p) == S_OK)
        dir = std::wstring(p) + L"\\SilvoxSecurity";
    else dir = L"C:\\ProgramData\\SilvoxSecurity";
    CreateDirectoryW(dir.c_str(), nullptr);
    return dir + L"\\toast_dedup.txt";
}
// 返回 true=应弹窗（未在 TTL 内通知过相同状态）；false=去重跳过
static bool ShouldToast(const std::string& status, const int ttlSec) {
    std::wstring path = ToastDedupPathW();
    // 读旧记录
    std::string prev;
    HANDLE h = CreateFileW(path.c_str(), GENERIC_READ,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING, 0, nullptr);
    if (h != INVALID_HANDLE_VALUE) {
        char buf[128] = {0}; DWORD n = 0;
        ReadFile(h, buf, sizeof(buf) - 1, &n, nullptr);
        CloseHandle(h);
        if (n) prev.assign(buf, n);
    }
    long long now = (long long)time(nullptr);
    std::string cur = status + "|" + std::to_string(now);
    // 解析旧状态与时间
    if (!prev.empty()) {
        size_t bar = prev.find('|');
        if (bar != std::string::npos) {
            std::string pSt = prev.substr(0, bar);
            long long pT  = atoll(prev.c_str() + bar + 1);
            if (pSt == status && (now - pT) < ttlSec) return false;   // 同状态且未过 TTL
        }
    }
    // 写新记录
    h = CreateFileW(path.c_str(), GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                    nullptr, CREATE_ALWAYS, 0, nullptr);
    if (h != INVALID_HANDLE_VALUE) {
        DWORD w = 0; WriteFile(h, cur.c_str(), (DWORD)cur.size(), &w, nullptr);
        CloseHandle(h);
    }
    return true;
}

// 单程序兼任 Native Messaging 宿主：被浏览器拉起时 stdin 是管道。
// 与服务的命名管道保持【单一长连接】，所有 status/rescan 帧复用同一连接，
// 不再每次轮询都重连（避免反复拉起新宿主进程 / 扩展侧掉线）。
static void RunNmHost() {
    HANDLE inh  = GetStdHandle(STD_INPUT_HANDLE);
    HANDLE outh = GetStdHandle(STD_OUTPUT_HANDLE);
    if (GetFileType(inh) != FILE_TYPE_PIPE) return;

    HANDLE pipe = INVALID_HANDLE_VALUE;
    auto connectPipe = [&]() -> bool {
        for (int i = 0; i < 25; ++i) {
            pipe = CreateFileW(sf::PIPE_NAME, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
            if (pipe != INVALID_HANDLE_VALUE) return true;
            Sleep(300);
        }
        return false;
    };

    while (true) {
        if (pipe == INVALID_HANDLE_VALUE) {
            if (!connectPipe()) {
                // 服务还没起来：①先自保恢复（若被 sc stop / delete 则重建并启动——开源仓库不含此逻辑）②
                // 告知扩展离线，稍后自动重试（保持进程存活，待服务就绪即复用）
                SelfHealService();   // 自保：服务不在运行则拉起，静默失败不影响后续
                sf::WriteFramed(outh, "{\"type\":\"service_unavailable\"}");
                Sleep(2000);
                continue;
            }
        }
        std::string req;
        if (!sf::ReadFramed(inh, req)) break;   // 浏览器关闭端口 → 退出
        std::string type = sf::JsonGetString(req, "type");
        // clean 也复用同一条命名管道：扩展面板里的「一键清除」由服务以最高权限执行（无需 UAC）
        std::string cmd, extra;
        if (type == "rescan") cmd = "rescan";
        else if (type == "clean") cmd = "clean";
        else if (type == "history") cmd = "history";
        else if (type == "gpuget") cmd = "gpuget";
        else if (type == "gpuprog") cmd = "gpuprog";   // 地图加载进度（扩展端进度条轮询）
        else if (type == "gpu") { cmd = "gpu"; extra = ",\"on\":" + std::to_string(sf::JsonGetInt(req, "on")); }
        // 勒索回滚（对齐卡巴 System Watcher）：状态查询 / 快照清单 / 手动回滚 / 清空缓存
        else if (type == "rollbackstatus") cmd = "rollbackstatus";
        else if (type == "rollbacklist")   cmd = "rollbacklist";
        else if (type == "rollbackdo") {
            cmd = "rollbackdo";
            extra = ",\"reason\":\"" + sf::JsonEscape(sf::JsonGetString(req, "reason")) + "\"";
        }
        else if (type == "rollbackclean")  cmd = "rollbackclean";
        else if (type == "rollbackundo") {
            cmd = "rollbackundo";
            extra = ",\"token\":\"" + sf::JsonEscape(sf::JsonGetString(req, "token")) + "\"";
        }
        else cmd = "status";

        // ★★ 2026-10-16：扫描预热已随 WebView2 一并移除。
        //   预热进程（--scanprogress）渲染的是旧卡，还会消费预热结果、抢先显示最终告警，
        //   结果就是扩展触发的弹窗又变回旧卡（银泊 10-14 实拍）。有 Electron 时常驻实例
        //   本身没有冷启动问题，最终告警由 NotifyAnomaly 直接推卡，不需要预热。

        if (!sf::WriteFramed(pipe, "{\"cmd\":\"" + cmd + "\"" + extra + "}")) {
            CloseHandle(pipe); pipe = INVALID_HANDLE_VALUE;   // 连接断了，下一轮重连
            continue;
        }
        std::string resp;
        if (!sf::ReadFramed(pipe, resp)) {
            CloseHandle(pipe); pipe = INVALID_HANDLE_VALUE;
            continue;
        }
        sf::WriteFramed(outh, resp);

        // —— 弹窗触发 ——
        // NM 宿主由浏览器拉起，运行在【用户桌面会话】，由 NotifyAnomaly 拉起的卡片 100% 可见
        // 有声（Session 0 服务跨会话弹窗在 VM/RDP 下不可见）。
        static std::string s_lastNmToast;
        std::string st = sf::JsonGetString(resp, "status");
        // ★ 2026-11-29：原来这里还读一个 `score`（整机风险分）传给卡片。
        //   服务端已不再计算它，卡片也不再显示 ⇒ 读取一并删除。
        if (!st.empty() && st != "normal" && st != s_lastNmToast && ShouldToast(st, 900)) {
            s_lastNmToast = st;
            // ★★ 2026-10-14：改走 NotifyAnomaly —— 它把「卡片描述」推给 Electron 卡片栈。
            //   原实现直接 CreateProcess 拉起 `--toast` ⇒ 恒为旧 WebView2 卡，
            //   新版弹窗程序根本没机会出现（银泊实拍：扩展里弹出的都是 WebView2）。
            //   NM 宿主本身已在用户桌面会话，故无需跨会话；即便拿不到用户令牌，
            //   NotifyAnomaly 内部的 SpawnInUserSession 也会退化为「同会话 CreateProcess」。
            sf::NotifyAnomaly(st);
        }
    }
    if (pipe != INVALID_HANDLE_VALUE) CloseHandle(pipe);
}

// GUI 子系统（/SUBSYSTEM:WINDOWS）下进程默认没有控制台，--console 调试模式需手动挂载：
// 优先附着父进程控制台（从 cmd 运行时可见），失败则新建一个。同时把 std 流重定向到控制台，
// 否则 printf 无处可去（GUI 进程的 stdout 默认不连任何设备）。
static void EnsureConsoleForDebug() {
    // 已被重定向到文件/管道（如脚本里 \`> out.txt\`）时直接沿用，绝不能 AllocConsole：
    DWORD t = GetFileType(GetStdHandle(STD_OUTPUT_HANDLE));
    if (t == FILE_TYPE_DISK || t == FILE_TYPE_PIPE) return;
    if (!AttachConsole(ATTACH_PARENT_PROCESS) && !AllocConsole()) return;
    FILE* f = nullptr;
    freopen_s(&f, "CONOUT$", "w", stdout);
    freopen_s(&f, "CONOUT$", "w", stderr);
    freopen_s(&f, "CONIN$", "r", stdin);
}

// P3 主动防御：进程加固（所有入口最先执行）。
// 本程序是安全软件自身，禁止动态代码生成/修改 → 注入的 shellcode 无法在本进程内执行
// （防 AtomBombing / ATL thunk / 各类 WriteProcessMemory+远程线程 的注入落地）。
// 纯 C++/MT 单文件，无 JIT，无影响。
static void HardenSelf() {
    PROCESS_MITIGATION_DYNAMIC_CODE_POLICY dcp{};
    dcp.ProhibitDynamicCode = 1;
    SetProcessMitigationPolicy(ProcessDynamicCodePolicy, &dcp, sizeof(dcp));
}

int main(int argc, char** argv) {
    // ★ 2026-11-26 品牌改名：数据目录迁移必须最先做——LogDbg 等会创建新目录，
    //   新目录一旦存在迁移就被视为"已完成"而跳过（顺序即正确性）。
    sf::MigrateLegacyDataDir();
    // Electron 宿主模式（--gui / --probe 等）不启用「禁止动态代码」策略：
    // Chromium browser 进程需动态分配可执行内存，被 ProcessDynamicCodePolicy 禁止后
    // 渲染进程初始化失败 → 页面白屏（P3 加固曾致 GUI 白屏，本修复按模式豁免宿主，其余入口仍加固）。
    // ★ 2026-10-16：--toast / --prewarm / --scanprogress 三个 WebView2 宿主入口已删除，
    //   豁免名单随之只剩 --gui（toast-app 是独立 Electron 进程，不经本程序入口）。
    const bool wv2Host = HasArg(argc, argv, "gui");
    if (!wv2Host) HardenSelf();
    // 浏览器通过 Native Messaging 拉起本程序时，stdin 是匿名管道
    //
    // ★★ 2026-10-03 修正（实测卡死 18 分钟）：**显式程序开关优先于 NM 判定**。
    //   原写法只看 `GetFileType(stdin)==FILE_TYPE_PIPE` 就进 NM 宿主，
    //   位置在所有 `--xxx` 分派**之前**。后果：任何**脚本化调用**都会踩 ——
    //   shell 的 `if cmd; then` / `cmd | tee` 会把 stdio 接成管道，
    //   于是 `--errhold-selftest` 这类自测**根本走不到**，
    //   进程进去读管道 ⇒ 永久阻塞，且**不报错、不退出**（构建看起来只是"卡住"）。
    //   实测：为此卡死 18 分钟。
    //
    //   ⚠️ 判据不能用「argc>1」：NM 宿主模式下 Chromium 传的**也是** `--` + payload
    //   （见 toast-app 的 parseArgs：唯一可靠来源就是 `--` 之后那一段），
    //   所以 argc>1 在宿主场景同样成立，会把真宿主误判成程序调用。
    //   ⇒ 只能用**已知程序开关白名单**：这些名字只可能来自人手或脚本，
    //     NM 宿主永远不会带（它的载荷是 `status=…&score=…` 这种 k=v 形态）。
    //   ★ 2026-10-16：`toast` / `prewarm` / `scanprogress` 三个开关已随 WebView2 删除，
    //     白名单同步去掉（留着会让"带这几个参数的调用"被误判成程序调用而不进 NM 宿主）。
    static const char* const kProgSwitches[] = {
        "gui", "console", "install", "uninstall", "run-service", "watchdog",
        "errhold-selftest", "edr-selftest", "xigua-selftest", "xigua-ratestest", "sandbox-scan", "sandbox-qtest",
        "sandbox-result", "sandbox-progress", "probe", "pemeta-selftest", "sigma-selftest",
        "sigma-parity", "sigma-rule-selftest", "sigma-engine-selftest",
        "yara-selftest", "wsc",
    };
    bool hasProgSwitch = false;
    // ★ 2026-11-28：同时认 `--name=值` 形态。原来只做完全相等比较，于是
    //   `--sandbox-scan=C:\x.exe`、`--wsc=status` 这种**带值**的调用在白名单里"看不见"，
    //   一旦 stdin 恰好是管道（`cmd | tee`、脚本 if 块）就会被当成 NM 宿主载荷，
    //   进去读管道、永久阻塞且不报错。
    for (const char* sw : kProgSwitches)
        if (HasArg(argc, argv, sw) || !GetArg(argc, argv, sw).empty()) { hasProgSwitch = true; break; }

    const bool pipeStdin = (GetFileType(GetStdHandle(STD_INPUT_HANDLE)) == FILE_TYPE_PIPE);
    if (pipeStdin && !hasProgSwitch) {
        RunNmHost();
        return 0;
    }
    if (pipeStdin && hasProgSwitch) {
        // 明确记一行：否则「参数被吃掉」这类故障在日志里完全看不见
        //  （现象是"命令没反应 + 没有报错"，极难定位）。
        fprintf(stderr, "[Silvox 杀毒] 提示：检测到 stdin 是管道但命令行带程序开关，"
                        "按程序模式处理（不进入 NM 宿主）。\n");
    }

    if (HasArg(argc, argv, "install") || HasArg(argc, argv, "uninstall")) {
        if (!IsUserAnAdmin())
            fprintf(stderr, "[Silvox 杀毒] 提示：安装 / 卸载需以管理员身份运行。\n");
    }

    if (HasArg(argc, argv, "run-service")) {
        // 服务模式：若配置里开了 wsc_enable，就在真正起线程前把安全中心登记补齐。
        //   放在 RunService 之前是刻意的 —— 登记早于任何扫描结论，
        //   否则会出现"我们已经在新规则下报干净，但安全中心还显示 Defender 在位"的空窗。
        sf::wsc::AutoRegisterIfEnabled();
        sf::RunService();
        return 0;
    }

    // ---- Windows 安全中心（WSC）登记：接管 Defender 的正规入口（2026-11-28）----
    //   为什么不去写 DisableAntiSpyware：
    //     Win10 1903+ 已直接忽略该值；篡改防护开着时停 WinDefend 会被系统立刻拉回；
    //     而且"关掉别的杀软"这个动作与恶意软件完全一致，会被 Defender 和其他杀软判成攻击。
    //   正规做法是让安全中心知道「已有第三方杀软在位且状态健康」，Defender 自己转被动，
    //   实时防护交给登记的产品。不碰 Defender 任何设置，注销即还原。
    //   用法（需管理员）：
    //     SilvoxSecurity.exe --wsc=status        看当前登记了什么
    //     SilvoxSecurity.exe --wsc=register      登记（安全中心出现 Silvox Security）
    //     SilvoxSecurity.exe --wsc=unregister    注销（Defender 立刻恢复）
    //     SilvoxSecurity.exe --wsc=off           把状态改成「实时防护关闭」
    {
        const std::string act = GetArg(argc, argv, "wsc");
        if (!act.empty()) {
            // ★ 第一行永远先打——调用方（批处理）据此判断"这一版认识 --wsc 吗"。
            //   旧构建收到不认识的参数会一声不响地退出，脚本里就是三段空白，
            //   看起来像"命令没反应"，实际是版本没换。这行就是给那个场景留的判据。
            EnsureConsoleForCli();   // GUI 子系统在 cmd 里 stdout 为 NULL，必须先挂上控制台
            PrintU8("[wsc] Silvox Security · Windows 安全中心登记 v1\r\n");

            std::string err;
            bool ok = true;
            if (act == "register") {
                wchar_t self[MAX_PATH] = {0};
                const DWORD n = ::GetModuleFileNameW(nullptr, self, MAX_PATH);
                const std::wstring exe(self, n);
                ok = sf::wsc::Register(exe, sf::wsc::DefaultState(), &err);
                PrintU8(ok ? "[wsc] 已写入登记键（名字 + 状态）\r\n" : "[wsc] 登记键写入失败\r\n");

                // ★ 真正的登记动作：ISV COM 接口。只写键不会让产品出现在 WSC 列表里。
                std::string cerr;
                const bool comOk = sf::wsc::RegisterViaCom(exe, &cerr);
                PrintU8(comOk ? "[wsc] 已通知 Windows 安全中心（COM 登记 + 上报 ON）\r\n"
                              : "[wsc] 安全中心登记失败：" + cerr + "\r\n");
                ok = ok && comOk;
            } else if (act == "unregister") {
                std::string cerr;
                const bool comOk = sf::wsc::UnregisterViaCom(&cerr);
                PrintU8(comOk ? "[wsc] 已从安全中心注销（COM）\r\n"
                              : "[wsc] COM 注销失败：" + cerr + "\r\n");
                ok = sf::wsc::Unregister(&err) && comOk;
                printf(ok ? "[wsc] 已注销，Defender 会自己恢复实时防护\r\n" : "[wsc] 注销失败\r\n");
            } else if (act == "off") {
                ok = sf::wsc::SetState(sf::wsc::StateWith(false, true), &err);
                PrintU8(ok ? "[wsc] 状态已置为「实时防护关闭」\r\n" : "[wsc] 改状态失败\r\n");
            } else if (act != "status") {
                PrintU8("[wsc] 未知操作 " + act + "（可用：status / register / unregister / off）\r\n");
                return 2;
            }
            if (!err.empty()) PrintU8("[wsc] " + err + "\r\n");
            PrintU8(sf::wsc::Report());
            return ok ? 0 : 1;
        }
    }

    /* ★ 2026-11-16：看护模式（供 SYSTEM 计划任务每分钟调用）。
       只做一件事：服务没在跑就启动它，然后退出。
       ★ 必须放进上面的开关白名单 —— 否则带 --watchdog 的调用会被当成 NM 宿主载荷解析。 */
    if (HasArg(argc, argv, "watchdog")) { sf::RunWatchdogOnce(); return 0; }

    // ---- 无结论决策待决表自测（2026-10-03）----
    //  单独保留的理由：errhold 是「删文件」的唯一授权闸门（只认令牌），
    //  它的两类失效都**不报错**：令牌校验松 ⇒ 任何本地程序能让服务删任意文件；
    //  回调缺装配 ⇒ 文件被永久锁死。所以必须有自测兜底并纳入构建硬失败。
    if (HasArg(argc, argv, "errhold-selftest")) {
        return sf::errhold::RunSelfTest();
    }

    // ---- 2026-11-29（开源构建）：云查模块已移除，对应自测入口一并去掉 ----
    //  原来这里有 --xigua-selftest / --xigua-ratestest 两个真实联网自测；
    //  公开源码不含云查（也没有可用的第三方云查凭据）。
    if (HasArg(argc, argv, "xigua-selftest") || HasArg(argc, argv, "xigua-ratestest")) {
        printf("云查模块未包含在本构建中。\n");
        return 2;
    }

    // ---- YARA 最小子集引擎自测（2026-11-26）----
    //  覆盖：文本/hex/正则、and/or/not、N of、filesize/uint、wide，
    //  以及三类"必须拒绝"的负例（base64 / for-in / pe 模块）。
    //  负例最关键：若引擎悄悄接受不支持的语法 ⇒ 规则变恒真 ⇒ 全盘误报。
    if (HasArg(argc, argv, "yara-selftest")) {
        return sf::yara::RunSelfTest();
    }

    // ---- EDR 账本 + ATT&CK 映射自测（2026-11-15）----
    //  为什么必须能脱离服务单独跑：这两块的失效形态**全是静默的** ——
    //    · 账本归属错了 ⇒ 行为链挂空，界面显示"该进程没有其他动作"（看着像正常）；
    //    · tag→技术编号映射错了 ⇒ 案卷上写着 T1562（关防护）而其实是 T1486（加密）；
    //    · 高频闸门错了 ⇒ 要么账本被良性噪音冲干净，要么一条事件都记不进来。
    //  三者都不报错、不打异常日志，只能靠编号对表验。退出码 = 失败项数之和。
    if (HasArg(argc, argv, "edr-selftest")) {
        const int f1 = sf::edr::SelfTest();
        const int f2 = sf::edr::AttackSelfTest();
        // 分两段写，避开窄字符串里的转义（本项目多次栽在"字面量反斜杠掉层"上）
        std::fprintf(stderr, "[edr-selftest] 账本 失败 %d 项 / ATT&CK 映射 失败 %d 项",
                     f1, f2);
        std::fputc('\n', stderr);
        return (f1 + f2) ? 1 : 0;
    }

    /* Sigma 规则解析一致性（2026-11-18）：把真实规则目录整个跑一遍，
       统计解析成功/失败 —— 自测只证明"我写的样例能解析"，这里才证明
       "全世界几百个人写的 1193 条规则都能解析"。失败必带行号与原因。 */
    {
        const std::string sdir = GetArg(argc, argv, "sigma-parity");
        if (!sdir.empty()) {
            int okN = 0, failN = 0;
            std::vector<std::string> fails;
            std::string pat = sdir + "\\*.yml";
            WIN32_FIND_DATAA fd{};
            HANDLE hf = FindFirstFileA(pat.c_str(), &fd);
            if (hf == INVALID_HANDLE_VALUE) {
                std::fprintf(stderr, "[sigma-parity] 目录打不开: %s", sdir.c_str());
                std::fputc('\n', stderr);
                return 2;
            }
            do {
                if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) continue;
                const std::string name = fd.cFileName;
                if (name.size() > 4 && name.substr(name.size() - 4) == ".yml") {
                    const std::string full = sdir + "\\" + name;
                    FILE* fp = std::fopen(full.c_str(), "rb");
                    if (!fp) { ++failN; if (fails.size() < 12) fails.push_back(name + " ｜ 打不开"); continue; }
                    std::string txt;
                    char buf[8192];
                    size_t rd = 0;
                    while ((rd = std::fread(buf, 1, sizeof(buf), fp)) > 0) txt.append(buf, rd);
                    std::fclose(fp);
                    sf::syaml::Node n;
                    std::string err;
                    if (sf::syaml::Parse(txt, &n, &err)) {
                        ++okN;
                    } else {
                        ++failN;
                        if (fails.size() < 12) fails.push_back(name + " ｜ " + err);
                    }
                }
            } while (FindNextFileA(hf, &fd));
            FindClose(hf);
            std::fprintf(stderr, "[sigma-parity] 成功 %d ｜ 失败 %d", okN, failN);
            std::fputc('\n', stderr);
            for (const auto& f : fails) {
                std::fprintf(stderr, "  · %s", f.c_str());
                std::fputc('\n', stderr);
            }
            return failN == 0 ? 0 : 1;
        }
    }

    /* YAML 子集解析器自测（2026-11-17）：Sigma 规则的第一道地基。
       解析器错一个缩进层级，后面所有规则都会静默跑偏。 */
    if (HasArg(argc, argv, "sigma-selftest")) {
        std::string rep;
        const bool ok = sf::syaml::SelfTest(&rep);
        std::fprintf(stderr, "%s[sigma-yaml] 自测%s", rep.c_str(), ok ? "通过" : "失败");
        std::fputc('\n', stderr);
        return ok ? 0 : 1;
    }

    /* Sigma 规则编译/求值自测（2026-11-18）：编译 + 命中 + filter 排除 + 不支持项必须拒绝 */
    if (HasArg(argc, argv, "sigma-rule-selftest")) {
        std::string rep;
        const bool ok = sf::sigma::RuleSelfTest(&rep);
        std::fprintf(stderr, "%s[sigma-rule] 自测%s", rep.c_str(), ok ? "通过" : "失败");
        std::fputc('\n', stderr);
        return ok ? 0 : 1;
    }

    /* Sigma 规则集加载/匹配自测（2026-11-18）：加载目录 → 匹配 → 取最高档 */
    if (HasArg(argc, argv, "sigma-engine-selftest")) {
        std::string rep;
        const bool ok = sf::sigma::EngineSelfTest(&rep);
        std::fprintf(stderr, "%s[sigma-engine] 自测%s", rep.c_str(), ok ? "通过" : "失败");
        std::fputc('\n', stderr);
        return ok ? 0 : 1;
    }

    /* Sigma 回放（2026-11-18）：拿历史事件跑一遍规则，量误报。
       输入文件每行 "映像路径<TAB>命令行"（由 tools/sigma_replay.py 从 guard.log 生成）。
       ★ 这是上线前的唯一闸门：命中率高但全是正常软件的规则，必须补 filter 或降档。 */
    {
        const std::string sf = GetArg(argc, argv, "sigma-scan");
        if (!sf.empty()) {
            int okN = 0, badN = 0;
            std::string se;
            sf::sigma::LoadDir("C:\\ProgramData\\SilvoxSecurity\\sigma", &okN, &badN, &se);
            std::fprintf(stderr, "[sigma-scan] 规则 %d 条（拒绝 %d）", okN, badN);
            std::fputc('\n', stderr);
            {   // 被拒原因：决定"扩字段还是扩修饰符"看这里
                const std::string rr = sf::sigma::RejectReport();
                std::fprintf(stderr, "%s", rr.c_str());
                std::fputc('\n', stderr);
            }

            FILE* fp = std::fopen(sf.c_str(), "rb");
            if (!fp) {
                std::fprintf(stderr, "[sigma-scan] 打不开输入: %s", sf.c_str());
                std::fputc('\n', stderr);
                return 2;
            }
            int lines = 0, hitted = 0;
            std::map<std::string, int> perRule;
            std::map<std::string, std::vector<std::string>> samples;
            std::string txt;
            {
                char buf[8192];
                size_t rd = 0;
                while ((rd = std::fread(buf, 1, sizeof(buf), fp)) > 0) txt.append(buf, rd);
            }
            std::fclose(fp);

            size_t pos = 0;
            while (pos < txt.size()) {
                size_t nl = txt.find('\n', pos);
                if (nl == std::string::npos) nl = txt.size();
                std::string ln = txt.substr(pos, nl - pos);
                pos = nl + 1;
                while (!ln.empty() && (ln.back() == '\r' || ln.back() == ' ')) ln.pop_back();
                if (ln.empty()) continue;
                ++lines;
                const size_t tab = ln.find('\t');
                sf::sigma::Fields f;
                if (tab == std::string::npos) f.cmdline = ln;
                else { f.image = ln.substr(0, tab); f.cmdline = ln.substr(tab + 1); }
                const std::vector<sf::sigma::Hit> hs = sf::sigma::MatchAll(f);
                if (hs.empty()) continue;
                ++hitted;
                for (const auto& h : hs) {
                    perRule[h.title]++;
                    // 每条规则只留 2 个样本：判断"真命中还是误报"就看这行映像名
                    auto& vs = samples[h.title];
                    if (vs.size() < 2) {
                        const std::string base = f.image.empty() ? f.image : f.image;
                        if (base.size() <= 90) vs.push_back(base);
                    }
                }
            }
            std::fprintf(stderr, "[sigma-scan] 样本 %d 条，命中 %d 条（%.1f%%）",
                         lines, hitted, lines ? (100.0 * hitted / lines) : 0.0);
            std::fputc('\n', stderr);
            std::vector<std::pair<int, std::string>> rank;
            for (const auto& kv : perRule) rank.emplace_back(kv.second, kv.first);
            std::sort(rank.begin(), rank.end(), [](const std::pair<int, std::string>& a,
                                                   const std::pair<int, std::string>& b) {
                return a.first > b.first;
            });
            for (size_t i = 0; i < rank.size() && i < 30; ++i) {
                std::fprintf(stderr, "  %4d× %s", rank[i].first, rank[i].second.c_str());
                std::fputc('\n', stderr);
                const auto it = samples.find(rank[i].second);
                if (it != samples.end()) {
                    for (const auto& s : it->second) {
                        std::fprintf(stderr, "        ← %s", s.c_str());
                        std::fputc('\n', stderr);
                    }
                }
            }
            return 0;
        }
    }

    /* PE 版本资源自测（2026-11-17）：Sigma 里 511 条 process_creation 规则依赖
       OriginalFileName —— 这个字段必须先证明"读得到、缓存对、缺资源时不瞎猜"。 */
    if (HasArg(argc, argv, "pemeta-selftest")) {
        std::string rep;
        const bool ok = sf::pmeta::SelfTest(&rep);
        std::fprintf(stderr, "%s[pe-meta] 自测%s", rep.c_str(), ok ? "通过" : "失败");
        std::fputc('\n', stderr);
        return ok ? 0 : 1;
    }

    // 沙箱分析调试钩子（2026-09-27，阶段一）：
    //     --sandbox-scan=<样本路径> [--dryrun] [--wait=<秒>]
    // 用途：在**不依赖界面**的前提下，端到端验证"环境探测 → 快照 → 送检 →
    //   diff → 病毒库点查 → 评分 → 播报"这条链本身是否成立 —— 阶段一最该先
    //   证明的就是这条链，而不是先做界面。
    // 两个刻意的设计：
    //   ① 报告同时写一份 JSON 到 %TEMP%\sf_sandbox_report.json —— 本程序是
    //      GUI 子系统（/SUBSYSTEM:WINDOWS），没有控制台时 printf 什么都看不见，
    //      只靠 stdout 会让"跑通了但像没跑"。
    //   ② --dryrun 不送检，只走快照/diff/评分。沙箱服务（SbieSvc）未就绪时，
    //      这是唯一能验证判定核心的路径。
    // 注意：以本方式运行时病毒库可能尚未加载，哈希点查会返回"无意见"——
    //      那是"这条判据没看到"，**不是"这个文件干净"**。完整判定请走服务端
    //      管道命令 sandboxscan（库已由服务加载）。
    // ★★ 2026-09-27 实测踩坑（首次真机验证就中）：
    //   `--sandbox-scan` 是**带值参数**，必须用 GetArg 取。
    //   原写法 `if (HasArg(argc, argv, "sandbox-scan"))` 是错的 ——
    //   HasArg 用 `t == argv[i]` 做**完全相等**比较，而命令行里是
    //   `--sandbox-scan=C:\...\probe.bat`，永远不相等 → **分支被静默跳过**。
    //   后果：进程一路落到末尾「无参数」分支、**把 Electron 主界面拉起来了**，
    //   退出码 0、stdout 一个字都没有，报告 JSON 也没生成。
    //   这正是本项目最经典的「半通故障」家族：功能没生效 + 没有报错 +
    //   表面上看不出（只能靠"报告文件不存在 / 日志无 [sandbox] 行"反推）。
    //   ⇒ 通用规则：**flag 参数用 HasArg（`--x`），带值参数用 GetArg（`--x=v`）**，
    //     判"用户有没有给"时要两者都看。
    const std::string sbxPath = GetArg(argc, argv, "sandbox-scan");
    if (!sbxPath.empty() || HasArg(argc, argv, "sandbox-scan")) {
        const std::string p = sbxPath;
        const bool dry = HasArg(argc, argv, "dryrun");
        std::string ws = GetArg(argc, argv, "wait");
        const int wait = ws.empty() ? 0 : atoi(ws.c_str());
        if (p.empty()) {
            printf("[沙箱] 用法：--sandbox-scan=<样本路径> [--dryrun] [--wait=秒]\n");
            return 2;
        }
        printf("[沙箱] 开始分析 %s（dryrun=%d，wait=%d）...\n", p.c_str(), dry ? 1 : 0, wait);
        sf::sandbox::Report r;
        sf::sandbox::Scan(p, dry, wait, r);
        printf("[沙箱] 结论：%s    分数：%d    用时：%ds\n",
               r.verdict.c_str(), r.score, r.elapsedSec);
        printf("[沙箱] 说明：%s\n", r.summary.c_str());
        if (!r.err.empty()) printf("[沙箱] 错误：%s\n", r.err.c_str());
        printf("[沙箱] 落地物 %d 个：\n", (int)r.artifacts.size());
        for (size_t i = 0; i < r.artifacts.size() && i < 50; i++) {
            printf("   [%-3s] %-70s %10llu B  +%d  %s\n",
                   r.artifacts[i].action.c_str(),
                   r.artifacts[i].rel.c_str(),
                   r.artifacts[i].size,
                   r.artifacts[i].score,
                   r.artifacts[i].why.c_str());
        }
        // 落盘一份 JSON：GUI 子系统下 stdout 看不见时靠它取证
        {
            char tmp[MAX_PATH] = { 0 };
            if (GetTempPathA(MAX_PATH, tmp)) {
                std::string out = std::string(tmp) + "sf_sandbox_report.json";
                FILE* f = fopen(out.c_str(), "wb");
                if (f) {
                    std::string js = sf::sandbox::LastReportJson();
                    fwrite(js.data(), 1, js.size(), f);
                    fclose(f);
                    printf("[沙箱] 报告已写入：%s\n", out.c_str());
                }
            }
        }
        return 0;
    }

    // =======================================================================
    //  沙箱送检队列自检（2026-09-27）
    // =======================================================================
    // 【为什么必须单独做这个自检】
    //   自动送检是本产品第一条"判定链**自己**发起沙箱送检"的路径，而它
    //   **没法用界面点出来** —— 要触发它得先制造一个"静态初筛判拿不准"的
    //   落地样本，还得等它落进监视目录。等真机部署后才发现队列机制不对，
    //   代价太高（本项目最贵的一类返工）。
    //   所以把机制部分（去重 / 队列上限 / 自动限流 / 结果投递）做成
    //   可独立跑的**确定性**自检。
    //
    // 【两种模式（互斥）】
    //   --sandbox-qtest              机制自检：只入队、不真跑（毫秒级）
    //   --sandbox-qtest=<样本路径>   投递自检：真跑一份（默认 dryrun），
    //                                验证 sink 确实收到了报告
    //
    // 【★ 断言为什么读做差而不是绝对值】
    //   机制自检用的是 dedup=true 那条路，也就是**会消耗自动送检的小时配额**。
    //   同一小时内反复跑，第 13 次起可入队数会变成 0 —— 那不是 bug。
    //   所以断言全部基于"前后两次 QueueStatsJson 的差值"，配额已用过的
    //   情况下依然准确。
    //
    // 【★ 最关键的一条断言：queued + throttled == 尝试次数】
    //   它保证**没有任何一次送检请求静默消失** —— 要么入队、要么被限流计数。
    //   这正是本项目最贵的故障家族（半通故障：请求被受理了，然后没了）。
    // =======================================================================
    {
        const std::string qtPath = GetArg(argc, argv, "sandbox-qtest");
        if (!qtPath.empty() || HasArg(argc, argv, "sandbox-qtest")) {
            int fails = 0;
            auto stat = [](const char* key) -> long long {
                std::string j = sf::sandbox::QueueStatsJson();
                return (long long)sf::JsonGetInt(j, key);
            };

            if (qtPath.empty()) {
                // ---------------- 模式一：机制自检 ----------------
                printf("=== 沙箱队列机制自检（只入队，不真跑）===\n");
                const std::string same = "C:\\__sf_qtest_same.bin";
                const std::string before = sf::sandbox::QueueStatsJson();
                printf("[起点] %s\n", before.c_str());

                const long long q0 = stat("queued"), t0 = stat("throttled");

                // (1) 同一路径 + dedup=true 连入两次 → 只应入 1（去重生效）
                sf::sandbox::EnqueueScan(same, false, 5, true);
                sf::sandbox::EnqueueScan(same, false, 5, true);
                const long long d1 = stat("queued") - q0;
                printf("[1 去重]        同一路径 dedup=true 连入两次 → 入队 %lld（期望 1）\n", d1);
                if (d1 != 1) { printf("   ★ 失败：去重没生效\n"); ++fails; }

                // (2) 同一路径 + dedup=false → 应**再**入 1（人工送检不被去重挡）
                const long long q1 = stat("queued");
                sf::sandbox::EnqueueScan(same, false, 5, false);
                const long long d2 = stat("queued") - q1;
                printf("[2 人工旁路]    同一路径 dedup=false 入一次 → 入队 %lld（期望 1）\n", d2);
                if (d2 != 1) { printf("   ★ 失败：人工送检被去重挡住了\n"); ++fails; }

                // (3) 灌 30 个不同路径（dedup=true）→ 触发限流
                //     断言：入队 + 被限流 == 30（一次都没丢）
                const long long q2 = stat("queued"), t2 = stat("throttled");
                const int N = 30;
                for (int i = 0; i < N; ++i)
                    sf::sandbox::EnqueueScan("C:\\__sf_qtest_x" + std::to_string(i) + ".bin",
                                             false, 5, true);
                const long long dq = stat("queued") - q2;
                const long long dt = stat("throttled") - t2;
                printf("[3 限流]        灌 %d 个不同路径 → 入队 %lld / 限流 %lld（合计应= %d）\n",
                       N, dq, dt, N);
                if (dq + dt != N) {
                    printf("   ★ 失败：有 %lld 次送检请求**静默消失**（既没入队也没计数）\n",
                           (long long)N - dq - dt);
                    ++fails;
                }
                if (dt <= 0) {
                    printf("   ★ 失败：限流没有触发（灌 %d 个却一个都没被限）\n", N);
                    ++fails;
                }

                // (4) depth 应等于本轮入队总数（没有消费者在跑，不应被取走）
                const long long depth = stat("depth");
                printf("[4 队列深度]    depth=%lld（= 本轮入队总数，期望 >= 2）\n", depth);
                if (depth < 2) { printf("   ★ 失败：队列深度异常\n"); ++fails; }

                // (5) 消费循环在已请求停止时应立刻退出、不处理任何任务
                //     （这一步顺带验证"停止信号能打断消费循环"——服务停止路径的关键）
                sf::RequestStop();
                const long long done0 = stat("done");
                sf::sandbox::ConsumePendingLoop();
                const long long dd = stat("done") - done0;
                printf("[5 停止响应]    已请求停止后跑消费循环 → 处理了 %lld 个（期望 0）\n", dd);
                if (dd != 0) { printf("   ★ 失败：停止信号没能打断消费循环\n"); ++fails; }

                printf("[终点] %s\n", sf::sandbox::QueueStatsJson().c_str());
                printf("=== 结果：%s（失败 %d 项）===\n", fails ? "★ 不通过" : "通过", fails);
                return fails ? 1 : 0;
            }

            // ---------------- 模式二：投递自检（真跑一份）----------------
            printf("=== 沙箱队列投递自检：%s ===\n", qtPath.c_str());
            // 为什么 sink 里直接 RequestStop：本模式只用消费循环跑**一份**，
            // 收到报告就收工 —— 这样单线程、无需额外同步，也顺带验证了
            // "结果确实被交到回调手上"（而不是只进了界面卡片）。
            static int s_got = 0;
            static std::string s_verdict, s_summary;
            static int s_score = 0, s_elapsed = 0;
            sf::sandbox::SetSink([](const sf::sandbox::Report& r) {
                s_got++;
                s_verdict = r.verdict;
                s_summary = r.summary;
                s_score   = r.score;
                s_elapsed = r.elapsedSec;
                sf::RequestStop();
            });
            std::string ws = GetArg(argc, argv, "wait");
            const bool dry = HasArg(argc, argv, "dryrun") || !HasArg(argc, argv, "nosend");
            // ★ 默认 dryrun：投递自检的目的是验证**队列→消费→回调**这条链，
            //   不是验证沙箱本身（那条链有 --sandbox-scan）。dryrun 让它在
            //   没有 SbieSvc 的机器上也能跑通。
            sf::sandbox::EnqueueScan(qtPath, dry, ws.empty() ? 5 : atoi(ws.c_str()), false);
            printf("[入队后] %s\n", sf::sandbox::QueueStatsJson().c_str());
            sf::sandbox::ConsumePendingLoop();
            printf("[收到报告] 次数=%d  verdict=%s  score=%d  用时=%ds\n",
                   s_got, s_verdict.c_str(), s_score, s_elapsed);
            printf("[摘要] %s\n", s_summary.c_str());
            printf("=== 结果：%s ===\n", (s_got == 1) ? "通过（sink 收到 1 份报告）"
                                                     : "★ 不通过：sink 没收到报告");
            return (s_got == 1) ? 0 : 1;
        }
    }

    if (HasArg(argc, argv, "install")) {
        std::string c = GetArg(argc, argv, "ext-id");
        std::string e = GetArg(argc, argv, "edge-ext-id");
        bool silent = HasArg(argc, argv, "silent");
        bool ok = sf::DoInstall(c, e);
        printf(ok ? "[Silvox 杀毒] 安装完成。\n" : "[Silvox 杀毒] 安装失败，请检查权限。\n");
        if (!silent) {
            const wchar_t* okMsg   = L"Silvox 杀毒已安装并启动。\n\n可在浏览器扩展「主防」中查看盾牌状态（绿=正常 / 红=感染）。";
            const wchar_t* failMsg = L"Silvox 杀毒安装失败。\n\n请右键本程序以管理员身份运行后再试。";
            GuiNotify(ok, ok ? okMsg : failMsg);
        }
        return ok ? 0 : 1;
    }

    if (HasArg(argc, argv, "uninstall")) {
        bool silent = HasArg(argc, argv, "silent");
        sf::DoUninstall();
        printf("[Silvox 杀毒] 已卸载。\n");
        if (!silent) GuiNotify(true, L"Silvox 杀毒已卸载。\n\n相关 Windows 服务与注册表项已清除。");
        return 0;
    }

    // ★★ 2026-10-16：--toast / --prewarm / --scanprogress 三个入口已删除
    //    （它们渲染的是旧 WebView2 卡，已整段移除）。告警一律由服务端 NotifyAnomaly
    //    直接推卡进 Electron 卡片栈，不再经"再拉起本程序一个子进程"这条弯路。

    // 右键自定义查杀（--probe --file=<path>）：由资源管理器以用户会话拉起本进程，
    // 连服务管道执行单文件启发式判定，拿到结果后**推一张卡进 Electron 卡片栈**
    // （2026-10-16 起：原来是右下角 WebView2 卡片，随新版去 WebView 一并改掉）。
    if (HasArg(argc, argv, "probe")) {
        std::wstring wfile;
        int wargc = 0;
        LPWSTR* wargv = CommandLineToArgvW(GetCommandLineW(), &wargc);
        if (wargv) {
            for (int i = 0; i < wargc; ++i) {
                std::wstring a = wargv[i];
                if (a.rfind(L"--file=", 0) == 0) { wfile = a.substr(7); break; }
            }
            LocalFree(wargv);
        }
        if (wfile.empty()) { ShowShieldMsg(L"Silvox 杀毒：未提供待查杀文件路径。"); return 1; }
        return sf::RunProbeToast(wfile);
    }

    // 沙箱动态分析弹窗（测试 / 调试钩子，与真实判定逻辑解耦——判定策略另议）：
    //   --sandbox-progress --file=<path> --eta=<秒>  → 进度卡（带倒计时）
    //   --sandbox-result   --file=<path> --verdict=<malicious|suspicious|clean>
    //                      --score=<0-200> --summary=<行为摘要>  → 结果卡
    // file / summary 经宽命令行取参并转 UTF-8，支持中文；内部再 URL 编码进 Electron 载荷。
    if (HasArg(argc, argv, "sandbox-progress")) {
        std::string file = W2U8(GetArgW(L"--file="));
        int eta = 30;
        std::string etaS = W2U8(GetArgW(L"--eta="));
        if (!etaS.empty()) { int v = atoi(etaS.c_str()); if (v > 0) eta = v; }
        sf::NotifySandboxProgress(file, eta);
        return 0;
    }
    if (HasArg(argc, argv, "sandbox-result")) {
        std::string file    = W2U8(GetArgW(L"--file="));
        std::string verdict = W2U8(GetArgW(L"--verdict="));
        std::string summary = W2U8(GetArgW(L"--summary="));
        int score = 0;
        std::string sc = W2U8(GetArgW(L"--score="));
        if (!sc.empty()) score = atoi(sc.c_str());
        sf::NotifySandboxResult(file, verdict, score, summary);
        return 0;
    }


    // ⚠️ 同 2026-09-27 的坑：`--notice` 可带值，故判存在时也要看 GetArg，
    //    否则 `--notice=文本` 会被 HasArg 的完全相等比较挡掉、静默不弹窗。
    if (!GetArg(argc, argv, "notice").empty() || HasArg(argc, argv, "notice")) {
        std::string t = GetArg(argc, argv, "notice");
        if (t.empty()) t = "Silvox 杀毒：任务已就绪。";
        ShowShieldMsg(AnsiToW(t).c_str());
        return 0;
    }

    if (HasArg(argc, argv, "console")) { EnsureConsoleForDebug(); sf::RunConsole(); return 0; }

    // ---- 主界面 ----
    // ★ 2026-10-20：WebView2 版主界面（gui.cpp）已**彻底移除**，主界面只用 Electron
    //   （gui\SilvoxGUI.exe，由安装包附带）。--gui 与双击统一走下面的 Electron 启动。

    // 无参数：用户双击 → 优先拉起 Electron 主界面（同目录 gui\SilvoxGUI.exe）。
    //   服务后台常驻，Electron 界面经命名管道实时拉取；服务未运行时界面显示离线状态。
    {
        wchar_t exePath[MAX_PATH] = L"", dir[MAX_PATH] = L"", guiExe[MAX_PATH] = L"";
        GetModuleFileNameW(nullptr, exePath, MAX_PATH);
        wchar_t* cut = wcsrchr(exePath, L'\\');
        if (cut) {
            *cut = L'\0';
            lstrcpynW(dir, exePath, MAX_PATH);
            wsprintfW(guiExe, L"%s\\gui\\SilvoxGUI.exe", dir);
            *cut = L'\\';
        }
        if (guiExe[0] && GetFileAttributesW(guiExe) != INVALID_FILE_ATTRIBUTES) {
            STARTUPINFOW si{}; si.cb = sizeof(si);
            PROCESS_INFORMATION pi{};
            if (CreateProcessW(guiExe, nullptr, nullptr, nullptr, FALSE, 0,
                               nullptr, dir, &si, &pi)) {
                CloseHandle(pi.hThread);
                CloseHandle(pi.hProcess);
                return 0;
            }
        }
    }
    // ★ 2026-10-20：WebView2 兜底已移除 —— Electron 主界面缺失时**明确告知**，不静默退出。
    //   只走安装包发行的场景下 `gui\SilvoxGUI.exe` 一定存在，正常不会走到这里。
    MessageBoxW(nullptr,
        L"没有找到主界面程序：\n"
        L"  <安装目录>\\gui\\SilvoxGUI.exe\n\n"
        L"请重新安装「Silvox 杀毒」（安装包会带上主界面）。\n"
        L"后台防护服务不受影响。",
        L"Silvox 杀毒", MB_ICONWARNING | MB_OK);
    return 1;
}
