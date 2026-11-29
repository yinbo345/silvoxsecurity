// ============================================================================
//  driverlink.cpp -- 主防 ⇄ 内核 minifilter 的接线层（实现）
//
//  协议定义**直接包含驱动那边那一份**（../driver/sfxguard_proto.h）。
//  ★★ 绝不在这里另抄一份结构体 —— "两端结构不一样" 是这类代码最经典的静默故障。
//
//  为什么用 LoadLibrary 而不是链接 fltLib.lib：
//    · build.sh 的链接行不用改，少一个"构建系统差异"来源；
//    · fltLib.dll 每台 Windows 都有；取不到就干净地判定"不可用"，
//      而不是让整个 EXE 因为缺导入库而起不来。
//
//  ★ 纪律：本文件里任何一次失败都**不能**抛异常、不能卡住调用方线程。
//    它跑在服务主循环和心跳线程里，卡住就等于整个服务卡住。
// ============================================================================

#include "common.h"
#include "driverlink.h"

#include <windows.h>
#include <atomic>
#include <thread>
#include <chrono>
#include <mutex>
#include <cstring>

#include "../driver/sfxguard_proto.h"   // ★ 与内核共用同一份协议定义

namespace drv {
namespace {

const wchar_t* kPortName = SFX_PORT_NAME_W;

// fltLib 的函数指针（懒加载，只初始化一次）
typedef HRESULT (WINAPI *PFN_Connect)(LPCWSTR, DWORD, LPCVOID, WORD,
                                      LPSECURITY_ATTRIBUTES, HANDLE*);
typedef HRESULT (WINAPI *PFN_Send)(HANDLE, LPVOID, DWORD, LPVOID, DWORD, LPDWORD);
typedef HRESULT (WINAPI *PFN_Close)(HANDLE);
typedef HRESULT (WINAPI *PFN_Load)(LPCWSTR);

struct FltLib {
    HMODULE    dll = nullptr;
    PFN_Connect connect = nullptr;
    PFN_Send    send    = nullptr;
    PFN_Close   close   = nullptr;
    PFN_Load    load    = nullptr;   // ★ 主防自己把驱动加载起来（见 DecideAndLoad）
    bool        ok      = false;

    FltLib() {
        dll = ::LoadLibraryW(L"fltLib.dll");
        if (!dll) { return; }
        connect = (PFN_Connect)::GetProcAddress(dll, "FilterConnectCommunicationPort");
        send    = (PFN_Send)   ::GetProcAddress(dll, "FilterSendMessage");
        close   = (PFN_Close)  ::GetProcAddress(dll, "FilterClose");
        load    = (PFN_Load)   ::GetProcAddress(dll, "FilterLoad");
        ok = (connect && send && close);
        // ★ load 可缺：不把它算进 ok —— 缺了只是"不能自动加载"，
        //   不该让整个接线层判定为不可用（那会把能用的情况也关掉）。
    }
};

// ★ 函数内 static：C++11 起局部静态的初始化是线程安全的，且只会 LoadLibrary 一次。
FltLib& Flt() {
    static FltLib lib;
    return lib;
}

// ---- 端口句柄 -------------------------------------------------------------
// ★ 只允许一个连接由本进程持有，用互斥量串行化"取用"，避免心跳线程与主循环
//   同时 connect/close 造成句柄泄漏或双连接（驱动侧 MaxConnections=1，
//   第二个连接会被拒，表现为"莫名其妙连不上"）。
std::mutex          g_portMx;
HANDLE              g_port = INVALID_HANDLE_VALUE;
std::atomic<bool>   g_running{false};
std::thread         g_thread;

HANDLE PortLocked() {          // 调用方必须已持 g_portMx
    if (g_port != INVALID_HANDLE_VALUE) { return g_port; }
    FltLib& f = Flt();
    if (!f.ok) { return INVALID_HANDLE_VALUE; }

    HANDLE h = INVALID_HANDLE_VALUE;
    HRESULT hr = f.connect(kPortName, 0, nullptr, 0, nullptr, &h);
    if (FAILED(hr)) { return INVALID_HANDLE_VALUE; }
    g_port = h;
    return g_port;
}

void DropLocked() {
    if (g_port != INVALID_HANDLE_VALUE) {
        FltLib& f = Flt();
        if (f.ok) { f.close(g_port); }
        g_port = INVALID_HANDLE_VALUE;
    }
}

// 发一条消息；失败即视为"连线断了"，立刻丢句柄，下一次调用会重连。
// ★ 绝不在锁外 close，也绝不在失败后继续用旧句柄。
bool SendLocked(unsigned op, unsigned a1, SFX_MSG* reply) {
    HANDLE h = PortLocked();
    if (h == INVALID_HANDLE_VALUE) { return false; }

    SFX_MSG in;
    ::memset(&in, 0, sizeof(in));
    in.Magic = SFX_MSG_MAGIC;
    in.Op    = op;
    in.Arg1  = a1;

    SFX_MSG out;
    ::memset(&out, 0, sizeof(out));
    DWORD ret = 0;
    HRESULT hr = Flt().send(h, &in, sizeof(in), &out, sizeof(out), &ret);
    if (FAILED(hr) || ret < sizeof(out)) {
        DropLocked();
        return false;
    }
    if (out.Magic != SFX_MSG_MAGIC) { DropLocked(); return false; }
    if (reply) { *reply = out; }
    return true;
}

std::mutex g_sendMx;   // SendLocked 的入口锁

// ===========================================================================
//  ★★★ 内核驱动的加载决策 —— 决定权在主防（2026-10-07 银泊裁定）
//
//  【为什么决定权必须在这边】这件事以前由**驱动自己**做（它数扑动、自己拒绝加载）。
//  那个划分是错的：
//    ① 驱动自己拒绝时**日志线程还没起** ⇒ 几乎无法留痕 ⇒
//       「它没触发」与「它坏了」在证据上完全一样（铁律 57）。
//       实测：26 次加载、其中 25 次间隔只有 2 秒，它一次都没拒，且没人看得出来。
//    ② 「回落 ETW / 通知用户 / 调策略」只有**用户态**做得了，改策略也不必重签内核驱动。
//  ⇒ 现在：**驱动只记录 + 执行（读 Disabled），决定在这里做。**
//
//  【判定输入有两份，用途不同，别混】
//    · 驱动写的（只读）：LoadCount / LastLoadTime / FlapCount / BreakerTrace
//      ★ `FlapCount` 只作**参考** —— 驱动自己还会在"健康跑满"后把它清零，
//        拿它当判决依据会得出一份谁也说不清的结论。
//    · **我们自己维护的**（在 HKLM\SOFTWARE\SilvoxSecurity\DrvPolicy）：
//        LastAttemptAt  本次尝试加载的时刻（**加载之前**写）
//        LastHealthyAt  端口连续在线 ≥ kHealthySec 的时刻（健康确认后写）
//        Flap           连续"加载了但从未活下来"的次数
//      ⇒ 判决只认**我们自己这份**。
//
//  【规则】
//      LastHealthyAt < LastAttemptAt（或健康记录缺失而尝试记录存在）
//        ⇒ 上一次加载**没活下来** ⇒ Flap++
//      Flap ≥ kFlapLimit ⇒ 写 `Disabled=1` + 标记文件 + **不加载** ⇒ 走 ETW
//      ★ 首次运行 lastAttempt==0 ⇒ 不算扑动（不能因为"没历史"就判人家有罪）。
// ===========================================================================
const wchar_t* kDrvKey    = L"SOFTWARE\\SilvoxSecurity\\Driver";
const wchar_t* kPolicyKey = L"SOFTWARE\\SilvoxSecurity\\DrvPolicy";
const wchar_t* kMarker    = L"C:\\sfxguard-driver-disabled.txt";

const DWORD kFlapLimit  = 3;    // 连续几次"加载了但没活下来"就放弃加载
const DWORD kHealthySec = 60;   // 端口连续在线多久算"这一轮活下来了"

std::atomic<unsigned> g_upTicks{0};   // 端口连续在线的 5s 计数（在 HeartbeatLoop 里累加）

unsigned long long NowFt() {
    FILETIME ft;
    ::GetSystemTimeAsFileTime(&ft);
    ULARGE_INTEGER u;
    u.LowPart  = ft.dwLowDateTime;
    u.HighPart = ft.dwHighDateTime;
    return u.QuadPart;
}

bool RegGetDw(HKEY root, const wchar_t* sub, const wchar_t* name, DWORD* out) {
    HKEY k = nullptr;
    if (::RegOpenKeyExW(root, sub, 0, KEY_READ, &k) != ERROR_SUCCESS) { return false; }
    DWORD v = 0, cb = sizeof(v), type = 0;
    LONG r = ::RegQueryValueExW(k, name, nullptr, &type, (LPBYTE)&v, &cb);
    ::RegCloseKey(k);
    if (r != ERROR_SUCCESS || type != REG_DWORD) { return false; }
    *out = v;
    return true;
}

bool RegGetQw(HKEY root, const wchar_t* sub, const wchar_t* name, unsigned long long* out) {
    HKEY k = nullptr;
    if (::RegOpenKeyExW(root, sub, 0, KEY_READ, &k) != ERROR_SUCCESS) { return false; }
    unsigned long long v = 0; DWORD cb = sizeof(v), type = 0;
    LONG r = ::RegQueryValueExW(k, name, nullptr, &type, (LPBYTE)&v, &cb);
    ::RegCloseKey(k);
    if (r != ERROR_SUCCESS || type != REG_QWORD) { return false; }
    *out = v;
    return true;
}

// 痕迹字符串本来就是 ASCII；非 ASCII 一律折成 '?'（不给下游留编码地雷）
std::string RegGetStr(HKEY root, const wchar_t* sub, const wchar_t* name) {
    HKEY k = nullptr;
    if (::RegOpenKeyExW(root, sub, 0, KEY_READ, &k) != ERROR_SUCCESS) { return std::string(); }
    wchar_t buf[512]; DWORD cb = sizeof(buf) - sizeof(wchar_t), type = 0;
    LONG r = ::RegQueryValueExW(k, name, nullptr, &type, (LPBYTE)buf, &cb);
    ::RegCloseKey(k);
    if (r != ERROR_SUCCESS || (type != REG_SZ && type != REG_EXPAND_SZ)) { return std::string(); }
    buf[cb / sizeof(wchar_t)] = L'\0';
    // ★ 必须转 UTF-8。此前的写法把 >0x7F 一律换成 '?'，于是注册表里那句中文
    //   拒载原因进了日志就变成「原因=?????? 3 ?????????」，排查时等于没写。
    int n = ::WideCharToMultiByte(CP_UTF8, 0, buf, -1, nullptr, 0, nullptr, nullptr);
    if (n <= 1) { return std::string(); }
    std::string s((size_t)n - 1, '\0');
    ::WideCharToMultiByte(CP_UTF8, 0, buf, -1, &s[0], n, nullptr, nullptr);
    return s;
}

void RegSetDw(HKEY root, const wchar_t* sub, const wchar_t* name, DWORD v) {
    HKEY k = nullptr;
    if (::RegCreateKeyExW(root, sub, 0, nullptr, 0, KEY_WRITE, nullptr, &k, nullptr) != ERROR_SUCCESS) { return; }
    (void)::RegSetValueExW(k, name, 0, REG_DWORD, (const BYTE*)&v, sizeof(v));
    ::RegCloseKey(k);
}

void RegSetQw(HKEY root, const wchar_t* sub, const wchar_t* name, unsigned long long v) {
    HKEY k = nullptr;
    if (::RegCreateKeyExW(root, sub, 0, nullptr, 0, KEY_WRITE, nullptr, &k, nullptr) != ERROR_SUCCESS) { return; }
    (void)::RegSetValueExW(k, name, 0, REG_QWORD, (const BYTE*)&v, sizeof(v));
    ::RegCloseKey(k);
}

void RegSetStr(HKEY root, const wchar_t* sub, const wchar_t* name, const std::string& v) {
    HKEY k = nullptr;
    if (::RegCreateKeyExW(root, sub, 0, nullptr, 0, KEY_WRITE, nullptr, &k, nullptr) != ERROR_SUCCESS) { return; }
    std::wstring w;
    for (char c : v) { w += (wchar_t)(unsigned char)c; }
    (void)::RegSetValueExW(k, name, 0, REG_SZ, (const BYTE*)w.c_str(),
                           (DWORD)((w.size() + 1) * sizeof(wchar_t)));
    ::RegCloseKey(k);
}

void RegDel(HKEY root, const wchar_t* sub, const wchar_t* name) {
    HKEY k = nullptr;
    if (::RegOpenKeyExW(root, sub, 0, KEY_SET_VALUE, &k) != ERROR_SUCCESS) { return; }
    (void)::RegDeleteValueW(k, name);
    ::RegCloseKey(k);
}

std::string Hex32(long v) {
    char b[16];
    ::sprintf_s(b, sizeof(b), "%08lX", (unsigned long)v);
    return std::string(b);
}

// ★ 不加载驱动时**必须**留一个肉眼可见的痕迹 ——
//   否则现场表现又变成"日志不涨"，就踩回本工程反复栽的那个坑。
void WriteMarker(const std::string& text) {
    HANDLE h = ::CreateFileW(kMarker, GENERIC_WRITE, FILE_SHARE_READ, nullptr,
                             CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) { return; }
    DWORD wr = 0;
    (void)::WriteFile(h, text.data(), (DWORD)text.size(), &wr, nullptr);
    ::CloseHandle(h);
}

// 端口连续在线够久 ⇒ 记"这一轮加载活下来了"。★ 这是"上一次到底有没有活下来"的**唯一**判据。
void ConfirmHealthy() {
    unsigned long long att = 0, hea = 0;
    if (!RegGetQw(HKEY_LOCAL_MACHINE, kPolicyKey, L"LastAttemptAt", &att)) { return; }
    if (RegGetQw(HKEY_LOCAL_MACHINE, kPolicyKey, L"LastHealthyAt", &hea) && hea >= att) { return; }
    RegSetQw(HKEY_LOCAL_MACHINE, kPolicyKey, L"LastHealthyAt", NowFt());
    DWORD flap = 0;
    if (RegGetDw(HKEY_LOCAL_MACHINE, kPolicyKey, L"Flap", &flap) && flap != 0) {
        RegSetDw(HKEY_LOCAL_MACHINE, kPolicyKey, L"Flap", 0);
    }
    sf::LogDbg("[drv] \u2605 \u5185\u6838\u9a71\u52a8\u5df2\u8fde\u7eed\u5728\u7ebf " +
               std::to_string(kHealthySec) + "s \u21d2 \u8bb0\u5065\u5eb7\u3001Flap \u6e05\u96f6");
}

}  // namespace

// ---------------------------------------------------------------------------
bool LoadDisabled() {
    HKEY  k = nullptr;
    DWORD v = 0, cb = sizeof(v), type = 0;
    LONG r = ::RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\SilvoxSecurity\\Driver",
                             0, KEY_READ, &k);
    if (r != ERROR_SUCCESS) { return false; }   // 键不存在 = 从没熔断过
    r = ::RegQueryValueExW(k, L"Disabled", nullptr, &type, (LPBYTE)&v, &cb);
    ::RegCloseKey(k);
    return (r == ERROR_SUCCESS && type == REG_DWORD && v == 1);
}

bool Ping() {
    std::lock_guard<std::mutex> lk(g_sendMx);
    bool ok = SendLocked(SFX_OP_PING, 0, nullptr);
    if (!ok) {
        static std::atomic<unsigned> fails{0};
        unsigned n = ++fails;
        if (n == 1 || (n % 60) == 0) {
            sf::LogDbg("[drv] ping failed (x" + std::to_string(n) +
                   ") -- port not reachable" +
                   (LoadDisabled() ? "; circuit breaker is TRIPPED -> use ETW" : ""));
        }
    }
    return ok;
}

bool Available() {
    // ★ 为什么要有它、以及为什么必须自己带缓存：
    //   GUI / 扩展会**高频轮询**状态。如果每次轮询都真去连一次端口，
    //   就会变成"连接风暴"（而且还要考虑驱动的"只允许 1 个客户端"限制）。
    //   所以这里做 **2 秒结果缓存**：窗口内的重复调用直接返回上次结论。
    // ★ 探测手段选 **PING 而不是"只把端口连上"**：
    //   ① 只看"连得上"分不出「驱动活着」与「驱动线程卡死」——端口对象在，
    //      连接照样成功（那是 FltMgr 在处理，不是我们在处理）；
    //   ② PING 顺带**续了驱动的 30 秒看门狗**，属于"越查越健康"，不会把闸门查掉。
    static std::mutex  s_mx;
    static ULONGLONG   s_at = 0;
    static bool        s_ok = false;

    std::lock_guard<std::mutex> lk(s_mx);
    const ULONGLONG now = ::GetTickCount64();
    if (s_at != 0 && (now - s_at) < 2000ULL) { return s_ok; }   // ★ 缓存命中
    s_at = now;
    s_ok = Ping();
    return s_ok;
}

bool SetBlock(bool on) {
    std::lock_guard<std::mutex> lk(g_sendMx);
    SFX_MSG rep;
    bool ok = SendLocked(SFX_OP_SET_BLOCK, on ? 1u : 0u, &rep);
    if (ok && rep.Status != SFX_OK) {
        sf::LogDbg("[drv] SET_BLOCK rejected, status=" + std::to_string(rep.Status));
        return false;
    }
    return ok;
}

bool AddBlockExt(const std::string& ext3) {
    unsigned v = 0;
    int k = 0;
    for (char c : ext3) {
        if (k == 0 && c == '.') { continue; }
        if (c >= 'A' && c <= 'Z') { c = (char)(c + 32); }
        if (c < 0x20 || c > 0x7E) { break; }
        v |= ((unsigned)(unsigned char)c) << (k * 8);
        if (++k >= SFX_EXT_LEN) { break; }
    }
    if (v == 0) { return false; }
    std::lock_guard<std::mutex> lk(g_sendMx);
    SFX_MSG rep;
    return SendLocked(SFX_OP_ADD_EXT, v, &rep);
}

bool AddBlockPid(unsigned pid) {
    if (pid == 0) { return false; }
    std::lock_guard<std::mutex> lk(g_sendMx);
    SFX_MSG rep;
    return SendLocked(SFX_OP_ADD_PID, pid, &rep);
}

bool AllowPid(unsigned pid) {
    if (pid == 0) { return false; }
    std::lock_guard<std::mutex> lk(g_sendMx);
    SFX_MSG rep;
    return SendLocked(SFX_OP_ALLOW_PID, pid, &rep);
}

bool ClearRules() {
    std::lock_guard<std::mutex> lk(g_sendMx);
    return SendLocked(SFX_OP_CLEAR, 0, nullptr);
}

// ---------------------------------------------------------------------------
bool Query(Status& out) {
    std::lock_guard<std::mutex> lk(g_sendMx);

    out.loadDisabled = LoadDisabled();
    SFX_MSG m;
    if (!SendLocked(SFX_OP_QUERY, 0, &m)) {
        out.portOk = false;
        return false;
    }
    out.portOk          = true;
    out.createSeen      = m.Value1;
    out.blocked         = m.Value2;
    out.blockEnabled    = SFX_V3_ENABLED(m.Value3) != 0;
    out.clientConnected = SFX_V3_CLIENT(m.Value3) != 0;
    out.watchdogTrips   = SFX_V3_TRIPS(m.Value3);
    out.blockPids       = SFX_V4_PIDS(m.Value4);
    out.blockExts       = SFX_V4_EXTS(m.Value4);
    out.setInfoSeen     = SFX_R0_SETINFO(&m);
    out.allowedWrite    = SFX_R1_ALLOWED(&m);
    return true;
}

std::string StatusJson() {
    Status s;
    bool ok = Query(s);

    std::string j = "{";
    j += "\"portOk\":"        + std::string(ok ? "true" : "false");
    j += ",\"loadDisabled\":"      + std::string(s.loadDisabled ? "true" : "false");
    // ★ 这一条是给界面用的：熔断时主防必须走 ETW，别显示成"驱动坏了"
    j += ",\"source\":\""     + std::string(s.portOk ? "kernel-driver" : "etw-fallback") + "\"";
    if (ok) {
        j += ",\"createSeen\":"      + std::to_string(s.createSeen);
        j += ",\"setInfoSeen\":"     + std::to_string(s.setInfoSeen);
        j += ",\"blocked\":"         + std::to_string(s.blocked);
        j += ",\"allowedWrite\":"    + std::to_string(s.allowedWrite);
        j += ",\"blockEnabled\":"    + std::string(s.blockEnabled ? "true" : "false");
        j += ",\"clientConnected\":" + std::string(s.clientConnected ? "true" : "false");
        j += ",\"watchdogTrips\":"   + std::to_string(s.watchdogTrips);
        j += ",\"blockPids\":"       + std::to_string(s.blockPids);
        j += ",\"blockExts\":"       + std::to_string(s.blockExts);
    }
    j += "}";
    return j;
}

// ---------------------------------------------------------------------------
static void HeartbeatLoop() {
    // ★ 5 秒一次，远小于驱动的 30 秒看门狗。
    //   写成"只要 running 就 ping"而不是"sleep 5 再 ping"，
    //   这样 Stop() 最多 200ms 就能退出，不会卡住服务关闭。
    int i = 0;
    while (g_running.load()) {
        ::Sleep(200);
        if (++i < 25) { continue; }
        i = 0;
        bool ok = Ping();
        // ★ 顺带做"这一轮加载到底活下来了吗"的健康确认（决定权在主防这一侧）。
        //   **只看"连上了"不够** —— 驱动可能连上之后几秒才崩，那也算没活下来，
        //   所以要连续在线 ≥ kHealthySec 才记健康。
        if (ok) {
            if ((++g_upTicks) * 5u >= kHealthySec) { g_upTicks = 0; ConfirmHealthy(); }
        } else {
            g_upTicks = 0;
        }
    }
}

void Start() {
    if (g_running.exchange(true)) { return; }   // 已在跑
    sf::LogDbg("[drv] driverlink start; breaker=" + std::string(LoadDisabled() ? "TRIPPED" : "clean"));
    g_thread = std::thread(HeartbeatLoop);
}

void Stop() {
    if (!g_running.exchange(false)) { return; }
    if (g_thread.joinable()) { g_thread.join(); }
    std::lock_guard<std::mutex> lk(g_sendMx);
    DropLocked();
    sf::LogDbg("[drv] driverlink stopped");
}

// ---------------------------------------------------------------------------
//  ★★★ 加载决策的公开接口（实现在上方匿名命名空间里）
// ---------------------------------------------------------------------------
bool ReadTelemetry(BootTelemetry& out) {
    out = BootTelemetry();
    DWORD d = 0;
    if (RegGetDw(HKEY_LOCAL_MACHINE, kDrvKey, L"LoadCount", &d)) { out.loadCount = d; }
    if (RegGetDw(HKEY_LOCAL_MACHINE, kDrvKey, L"FlapCount", &d)) { out.flapCount = d; }
    (void)RegGetQw(HKEY_LOCAL_MACHINE, kDrvKey, L"LastLoadTime", &out.lastLoadTime);
    out.disabled = LoadDisabled();
    out.trace    = RegGetStr(HKEY_LOCAL_MACHINE, kDrvKey, L"BreakerTrace");
    out.reason   = RegGetStr(HKEY_LOCAL_MACHINE, kDrvKey, L"DisableReason");
    if (out.lastLoadTime != 0) {
        unsigned long long now = NowFt();
        out.gapSec = (now > out.lastLoadTime) ? ((now - out.lastLoadTime) / 10000000ULL) : 0;
    }
    return true;
}

bool SetLoadDisabled(bool on, const std::string& reason) {
    if (on) {
        RegSetDw(HKEY_LOCAL_MACHINE, kDrvKey, L"Disabled", 1);
        RegSetQw(HKEY_LOCAL_MACHINE, kDrvKey, L"DisabledAt", NowFt());
        RegSetStr(HKEY_LOCAL_MACHINE, kDrvKey, L"DisableReason", reason);
        WriteMarker(
            "Silvox Security - the kernel driver was NOT loaded,"
            " by decision of the service.\r\n"
            "Reason   : " + reason + "\r\n"
            "When     : FILETIME " + std::to_string(NowFt()) + "\r\n"
            "What now : realtime events come from the ETW channel instead.\r\n"
            "Allow one retry (as administrator):\r\n"
            "  reg delete \"HKLM\\SOFTWARE\\SilvoxSecurity\\Driver\"    /v Disabled /f\r\n"
            "  reg delete \"HKLM\\SOFTWARE\\SilvoxSecurity\\DrvPolicy\" /v Flap     /f\r\n");
        return true;
    }
    RegDel(HKEY_LOCAL_MACHINE, kDrvKey, L"Disabled");
    RegDel(HKEY_LOCAL_MACHINE, kDrvKey, L"DisabledAt");
    RegDel(HKEY_LOCAL_MACHINE, kDrvKey, L"DisableReason");
    RegDel(HKEY_LOCAL_MACHINE, kPolicyKey, L"Flap");
    (void)::DeleteFileW(kMarker);
    return true;
}

void DecideAndLoad() {
    BootTelemetry t;
    ReadTelemetry(t);

    unsigned long long lastAttempt = 0, lastHealthy = 0;
    (void)RegGetQw(HKEY_LOCAL_MACHINE, kPolicyKey, L"LastAttemptAt", &lastAttempt);
    (void)RegGetQw(HKEY_LOCAL_MACHINE, kPolicyKey, L"LastHealthyAt", &lastHealthy);
    DWORD flap = 0;
    (void)RegGetDw(HKEY_LOCAL_MACHINE, kPolicyKey, L"Flap", &flap);

    sf::LogDbg("[drv] 加载决策：驱动遥测 LoadCount=" + std::to_string(t.loadCount) +
               " FlapCount=" + std::to_string(t.flapCount) + "(仅参考)" +
               " gap=" + std::to_string(t.gapSec) + "s Disabled=" + (t.disabled ? "1" : "0"));
    sf::LogDbg("[drv] 我方记录：LastAttempt=" + std::to_string(lastAttempt) +
               " LastHealthy=" + std::to_string(lastHealthy) +
               " Flap=" + std::to_string(flap) + "/" + std::to_string(kFlapLimit));
    if (!t.trace.empty()) { sf::LogDbg("[drv] 驱动记录的一行判定：" + t.trace); }

    // ---- ① 上一次加载活下来了吗？★ 只在我们自己两份记录都在时才判 ----
    if (lastAttempt != 0 && (lastHealthy == 0 || lastHealthy < lastAttempt)) {
        flap++;
        RegSetDw(HKEY_LOCAL_MACHINE, kPolicyKey, L"Flap", flap);
        sf::LogDbg("[drv] ★ 上次加载未确认健康 => Flap=" + std::to_string(flap) +
                   "/" + std::to_string(kFlapLimit));
    }

    // ---- ② 我们此前已经下令不加载 ----
    if (t.disabled) {
        sf::LogDbg("[drv] Disabled=1 => 不加载内核驱动，走 ETW。原因=" + t.reason);
        WriteMarker(
            "Silvox Security - the kernel driver is NOT loaded (Disabled=1).\r\n"
            "Reason   : " + t.reason + "\r\n"
            "What now : realtime events come from the ETW channel instead.\r\n"
            "Allow one retry (as administrator):\r\n"
            "  reg delete \"HKLM\\SOFTWARE\\SilvoxSecurity\\Driver\"    /v Disabled /f\r\n"
            "  reg delete \"HKLM\\SOFTWARE\\SilvoxSecurity\\DrvPolicy\" /v Flap     /f\r\n");
        return;
    }

    // ---- ③ 扑动超限 => 现在就下令，并放弃本次加载 ----
    if (flap >= kFlapLimit) {
        std::string why = "连续 " + std::to_string(flap) + " 次加载未确认健康（健康窗口 " +
                          std::to_string(kHealthySec) + "s）";
        SetLoadDisabled(true, why);
        sf::LogDbg("[drv] ★★★ 放弃加载内核驱动 => 转 ETW：" + why);
        return;
    }

    // ---- ④ 记录本次尝试，然后加载 ----
    RegSetQw(HKEY_LOCAL_MACHINE, kPolicyKey, L"LastAttemptAt", NowFt());
    g_upTicks = 0;
    if (Flt().load != nullptr) {
        HRESULT hr = Flt().load(L"sfxguard");
        // ★ 不拿返回值当判据：驱动**已经加载**时它同样会"失败"。
        //   真正的判据是端口连不连得上 —— 心跳线程下一步就会给出答案。
        sf::LogDbg("[drv] FilterLoad(sfxguard) 返回 0x" + Hex32((long)hr) +
                   "（不作为判据；端口连通性才是）");
    } else {
        sf::LogDbg("[drv] ★ 本机 fltLib 无 FilterLoad：只能靠安装器加载。"
                   "Start=3 时这会退化成'驱动永远不加载'，务必确认安装器有加载动作。");
    }
}

static std::string Quote(const std::string& s) {
    std::string o = "\"";
    for (char c : s) {
        if (c == '"' || c == '\\') { o += '\\'; }
        if ((unsigned char)c >= 0x20) { o += c; }
    }
    o += "\"";
    return o;
}

std::string BootJson() {
    BootTelemetry t;
    ReadTelemetry(t);
    unsigned long long lastAttempt = 0, lastHealthy = 0;
    (void)RegGetQw(HKEY_LOCAL_MACHINE, kPolicyKey, L"LastAttemptAt", &lastAttempt);
    (void)RegGetQw(HKEY_LOCAL_MACHINE, kPolicyKey, L"LastHealthyAt", &lastHealthy);
    DWORD flap = 0;
    (void)RegGetDw(HKEY_LOCAL_MACHINE, kPolicyKey, L"Flap", &flap);

    std::string j = "{";
    j += "\"loadCount\":"    + std::to_string(t.loadCount);
    j += ",\"flapCount\":"   + std::to_string(t.flapCount);
    j += ",\"gapSec\":"      + std::to_string(t.gapSec);
    j += ",\"disabled\":"    + std::string(t.disabled ? "true" : "false");
    j += ",\"reason\":"      + Quote(t.reason);
    j += ",\"trace\":"       + Quote(t.trace);
    j += ",\"lastAttempt\":" + std::to_string(lastAttempt);
    j += ",\"lastHealthy\":" + std::to_string(lastHealthy);
    j += ",\"ourFlap\":"     + std::to_string(flap);
    j += ",\"flapLimit\":"   + std::to_string(kFlapLimit);
    j += ",\"healthySec\":"  + std::to_string(kHealthySec);
    j += "}";
    return j;
}

}  // namespace drv
