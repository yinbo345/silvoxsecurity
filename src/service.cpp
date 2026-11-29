// service.cpp — Silvox 杀毒服务：SCM 控制 / 守护循环 / 命名管道 / 自保 / 安装
#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0A00
#include "engine_opinion.h"
#include <windows.h>
#include <sddl.h>
#include <shlobj.h>
#include <thread>
#include <atomic>
#include <cctype>
#include <mutex>
#include <wbemidl.h>
#include <unordered_map>
#include <map>
#include <set>      // B1：案卷统计独立引擎数
#include "contain.h"  // B2：处置四档（挂起/恢复/超时/关键进程保护）
#include "pe_meta.h"   // OriginalFileName（Sigma 规则要用）
#include "sigma_engine.h" // Sigma 规则层（半引擎）
#include <cstdio>
#include <string>
#include <vector>
#include <deque>
#include <memory>
#include <fstream>
#include <chrono>
#include <iomanip>
#include <sstream>
#include <algorithm>   // std::sort（隔离区列表按时间倒序）
#include <ctime>       // time()（隔离区索引时间戳）

#include "scanner.h"
#include "common.h"
#include "hashverdict.h"   // 病毒库点查（原 static HashDbVerdict，2026-09-27 提升为公共实现）
#include "update_apply.h"  // 主防版本更新检查（updcheck 命令）
#include "update_stage.h"   // 主防更新包下载与校验（updapply 命令）
#include "cleaner.h"
#include "compute.h"
#include "probe.h"
#include "rollback.h"
#include "service.h"
#include "behavior.h"   // 实时防护判定核心：JudgeProcess / MakeEntityOfPid / ProcEntity
#include "seqengine.h"  // ★ 2026-10-18 P3：行为序列引擎（第二个范式，只投旁证票）
#include "localmal_policy.h"  // ★ 2026-10-18：什么结论才配写进本地恶意库（唯一判据）
#include "sfcompat.h"    // 2026-10-03 Win10 适配：SeDebugPrivilege / 版本口径 / 多策略命令行
#include "observe.h"     // 放行后监控灰名单：ObserveAdd / ObserveHit
#include "sysrepair.h"   // 系统修复（UAC/防火墙/IFEO/文件关联…）
#include "bootguard.h"  // MBR 引导扇区防护（基线 + 5 秒级监视 + 自动拦截 + 可撤销）
#include "trace.h"      // 行为链记录（弹窗「查看病毒行为图」的数据源，2026-09-21）
#include "netwatch.h"   // 网络外联采集（第四个实时防护事件源，2026-09-22）
#include "resmon.h"      // 进程资源监控（第八个实时防护事件源，2026-10-03，挖矿兜底）
#include "guardcheck.h"   // 能力看门狗（2026-10-03，C1）
#include "errhold.h"     // 无结论文件的用户决策待决表（2026-10-03，errdecide 管道命令）
#include "crashlog.h"   // 崩溃留证（2026-10-03，无条件装未捕获异常过滤器）
#include "packscan.h"   // 压缩包落地深度检测（异步解包 + 内容判定，2026-09-22）
#include "edr_event.h"   // EDR 统一事件账本（2026-10-31）
#include "edr_attack.h"  // 规则 tag → ATT&CK 技术编号（2026-11-15，案卷的 technique 字段）
#include "sandbox.h"    // 动态分析沙箱（异步送检队列 + 结果回调，2026-09-27）
#include "driverlink.h" // 内核 minifilter 接线层（加载决策 + 心跳 + 状态，2026-10-07）
#include "iocs.h"       // 已知 C2 表（C2_IPS / C2_PORTS）—— 与全盘扫描同源，口径一致
#include "resultstore.h"// 扫描结果写入契约（消除 4 处重复的写样板）
#include "sfstop.h"     // 停止信号契约（StopHandle）
#include "sfutils.h"    // 路径/字符串工具（NowStr 等）
#include "module.h"     // 主干式架构：分体契约 + 托管器（2026-09-22）
#include "etwproc.h"    // ETW 进程创建订阅（实时防护第一事件源）
#include "iowatch.h"    // 文件/注册表写操作采集（第六个实时防护事件源，2026-09-25）
#include "auditapi.h"    // 跨进程注入/内存加载采集（第七个实时防护事件源，2026-09-30）
#include "sfthread.h"   // 线程双层兜底（RunThreadGuarded，主干与分体共用）
#include "aiobserve.h"  // ★ 影子模式投递（只投事实、不做 I/O；契约见该文件头）
#include "hashshare.h"  // ★ 云端哈希库查询（病毒库点查；契约与"为什么不给指针"见该文件头）
#include "pehash.h"     // 文件 SHA-256 / imphash（与 hashq 命令同一套算法）

#include <bcrypt.h>     // BCryptGenRandom：隔离区可逆编码的每文件随机密钥（2026-09-26）
#pragma comment(lib, "bcrypt.lib")
#include <aclapi.h>     // SetNamedSecurityInfoW：还原产物 ACL 归还给父目录继承（2026-09-26）
#pragma comment(lib, "advapi32.lib")

#pragma comment(lib, "advapi32.lib")

namespace sf {

SERVICE_STATUS        g_svcStatus{};
SERVICE_STATUS_HANDLE g_svcHandle = NULL;
HANDLE                g_stopEvent = NULL;
std::atomic<bool>     g_stop{false};

// WMI 枚举器 Next 的有界超时（2026-10-17，P-10：WBEM_INFINITE → 30s，见 scanner.cpp 同名常量）
static constexpr long kWmiNextTimeoutMs = 30000;

static void WmiProcessWatch();   // 定义见 GuardThread 之后（ETW 失败时的兜底订阅）
static void ProcessWatch();      // 实时事件订阅线程：ETW 优先，失败回退 WMI
static void RegRunWatch();       // 注册表自启动项实时监控（第二个实时防护事件源）
static void LandedAlertWatch();  // 落地捕获消费线程（第三个实时防护事件源，2026-09-19）
static void NetWatch();          // 网络外联监听（第四个实时防护事件源，2026-09-22）
static void PersistWatch();      // 持久化面全覆盖（第五个实时防护事件源，2026-09-24）
static void IoWatch();           // 文件/注册表写操作采集（第六个实时防护事件源，2026-09-25）
static void ApiWatch();           // 跨进程注入/内存加载采集（第七个实时防护事件源，2026-09-30）
static void ResMonWatch();        // 进程资源监控（第八个实时防护事件源，2026-10-03，挖矿兜底）
static void GuardCheckWatch();    // 能力看门狗（C1，2026-10-03：任一事件源降级/停摆即显式报出）
static std::string TasksRootDir();   // 计划任务目录（UniversalUndo 的 kind=40 也要用）

// ---------------------------------------------------------------------------
//  ⚠️ 线程级异常兜底已抽为公共契约 sf::RunThreadGuarded（实现见 sfthread.cpp）。
//
//  为什么不留在本文件：分体模块（由 module.cpp 托管的 mod_*.cpp 线程）也必须
//  享受同样的双层兜底（SEH + C++ 异常）。原实现是本文件的 static 函数，外部
//  用不到 —— 会造成分体线程比主干线程更脆弱的不对称，是事故温床。
//  抽成公共契约后，主干线程与所有分体线程走同一条兜底路径。
//
//  历史背景（旧架构的致命缺失）：过去 ServiceMain 起线程后直接
//  WaitForSingleObject(INFINITE)，**假设只要服务没被停止、进程就永远活着**。
//  但 C++ 异常（bad_alloc / 越界 / 第三方 COM 抛出）从任一工作线程逃逸，CRT 会
//  直接 std::terminate() → 进程静默死亡，日志干净地断掉、退出码为 0，服务管理器
//  只会按 sc failure 策略重启它 —— 用户看到的是莫名其妙重启，无从追查。
// ---------------------------------------------------------------------------

// 普通清除（cmd=clean）后仍失败的目标清单，供「高级清除（cmd=clean_adv）」阶段消费
static std::vector<std::string> g_failedTargets;
static std::mutex               g_failedMtx;

// rescan 去重：全盘扫描 ~20 秒，用户连点「立即检查」会连发多个 rescan。
// exchange=true 表示已有全盘在跑，后到的 rescan 直接回缓存结果，不再排队重扫。
static std::atomic<bool> g_rescanBusy{ false };

// ★★ C2 处置闭环断言的累计计数（2026-10-03）
//   语义：**累计发生过的「判定了却一件都没处置」次数**。
//   正常应恒为 0。非 0 即表示某条处置分支与判定链脱节（今天实测查出过三处：
//   注入侧只打日志、error 结论无条件放行、送检副本不带依赖）。
//   刻意不按分钟重置 —— 半通故障是要回溯的，跨轮累计才有意义。
static std::atomic<unsigned long long> g_halfOpen{ 0 };


// 前置声明：衍生物清除联动要落历史（定义见清除历史段）
static void AppendCleanHistory(const char* mode, const CleanReport& rep);

// ---------------------------------------------------------------------------
//  ★ 衍生物清除联动（2026-09-20 新增）
//
//  实时拦截的三条路径（进程终止 / 落地隔离 / 自启移除）处置的都是「当前那一个对象」，
//  但银狐从不只释放一个文件——它一次落地多份随机名副本（互相当备份），
//  还会在 Temp/ProgramData/Users\Public 里埋伴生 DLL。只处理当前对象，
//  结果是「拦了一个，另一个把它拉回来」，用户视角就是"清不干净"。
//
//  故三条路径在处置完成后统一调此函数收尾。安全约束（全部在 cleaner.cpp 内实现）：
//    · 目录白名单（IsNeverCleanPath）：反作弊 / Program Files / 系统目录一律不动
//    · 自保：我方程序文件不动
//    · 上限 24 个文件，避免实时路径被扫盘拖慢
//    · 只做轻量删除，删不掉就跳过（不硬删、不夺权、不重启登记）——
//      实时路径绝不自作主张扩大破坏面，顽固文件留给用户显式点「一键清除」
//
//  同一进程名 60 秒内只清一次，避免同一载荷反复拉起时疯狂扫盘。
// ---------------------------------------------------------------------------
static void SweepDerivativesFor(const std::string& seedPath, const char* tag) {
    if (seedPath.empty()) return;
    {
        static std::mutex m;
        static std::unordered_map<std::string, std::chrono::steady_clock::time_point> seen;
        auto now = std::chrono::steady_clock::now();
        std::string key = sf::BaseName(seedPath);
        for (auto& c : key) c = (char)tolower((unsigned char)c);
        if (key.empty()) return;
        std::lock_guard<std::mutex> lk(m);
        auto it = seen.find(key);
        if (it != seen.end() && now - it->second < std::chrono::seconds(60)) return;
        seen[key] = now;
        if (seen.size() > 2048) seen.clear();
    }
    CleanReport rep;
    int n = 0;
    try { n = sf::SweepDerivatives({ seedPath }, &rep, false); } catch (...) { return; }
    if (n <= 0) return;
    LogDbg(std::string("[deriv] 衍生物清除（") + tag + "）：种子=" + seedPath +
           " 清除=" + std::to_string(n) +
           "（requested=" + std::to_string(rep.requested) +
           " failed=" + std::to_string(rep.failed) + "）");
    AppendCleanHistory("deriv", rep);
}

void RequestStop() { g_stop.store(true); if (g_stopEvent) SetEvent(g_stopEvent); }
bool IsStopRequested() { return g_stop.load(); }

// ---- 停止信号契约的访问器（见 sfstop.h）----
// 拆分巨型文件时，service.cpp 之外的模块（netwatch / watch_* / 未来的子模块）
// 不该再直接摸 g_stopEvent 这个全局 —— 它属于 SERVICE_STATUS 生命周期，
// 由 ServiceMain 创建、HandlerEx 触发、ServiceMain 末尾关闭。
// 统一通过本函数读取，句柄所有权仍留在 service.cpp。
HANDLE StopHandle() { return g_stopEvent; }

// ---------------------------------------------------------------------------
//  清除历史（NDJSON 追加写）：扩展端「清除记录」卡片的数据源。
//  每行一条 JSON 记录；读取时取最后 50 行，避免无限增长。
// ---------------------------------------------------------------------------
static std::wstring HistoryPathW() {
    wchar_t p[MAX_PATH] = { 0 };
    std::wstring dir;
    if (SUCCEEDED(SHGetFolderPathW(nullptr, CSIDL_COMMON_APPDATA, nullptr, 0, p)) && p[0])
        dir = std::wstring(p) + L"\\SilvoxSecurity";
    else dir = L"C:\\ProgramData\\SilvoxSecurity";
    CreateDirectoryW(dir.c_str(), nullptr);
    return dir + L"\\clean_history.ndjson";
}

static std::string NowStr() {
    auto now = std::chrono::system_clock::now();
    std::time_t t = std::chrono::system_clock::to_time_t(now);
    std::tm tm{};
    localtime_s(&tm, &t);
    std::ostringstream os;
    os << std::put_time(&tm, "%Y-%m-%d %H:%M:%S");
    return os.str();
}

// 每次清除（普通 / 高级）完成后追加一条记录
static void AppendCleanHistory(const char* mode, const CleanReport& rep) {
    std::string line = "{\"time\":\"" + NowStr() + "\",\"mode\":\"" + mode + "\"";
    line += ",\"requested\":" + std::to_string(rep.requested);
    line += ",\"deleted\":"   + std::to_string(rep.deleted);
    line += ",\"deferred\":"  + std::to_string(rep.deferred);
    line += ",\"failed\":"    + std::to_string(rep.failed);
    line += ",\"killed\":"    + std::to_string(rep.killed);
    line += ",\"extraDlls\":" + std::to_string(rep.extraDlls);
    line += ",\"items\":[";
    for (size_t i = 0; i < rep.items.size(); ++i) {
        if (i) line += ",";
        line += "{\"path\":" + JsonString(rep.items[i].path);
        line += ",\"action\":" + JsonString(rep.items[i].action);
        line += ",\"reason\":" + JsonString(rep.items[i].reason) + "}";
    }
    line += "]}\n";
    HANDLE h = CreateFileW(HistoryPathW().c_str(), FILE_APPEND_DATA,
                           FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
                           OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return;
    DWORD w = 0;
    WriteFile(h, line.data(), (DWORD)line.size(), &w, nullptr);
    CloseHandle(h);
}

// 供 cmd=history：读 NDJSON 最后 50 行，拼成扩展可直接渲染的响应帧
static std::string BuildHistoryJson() {
    std::vector<std::string> lines;
    std::ifstream f(HistoryPathW());
    if (f) {
        std::string ln;
        while (std::getline(f, ln)) {
            if (!ln.empty()) lines.push_back(ln);
            if (lines.size() > 200) lines.erase(lines.begin());   // 防超大文件读爆内存
        }
    }
    size_t start = lines.size() > 50 ? lines.size() - 50 : 0;
    std::string s = "{\"type\":\"clean_history\",\"records\":[";
    for (size_t i = start; i < lines.size(); ++i) {
        if (i > start) s += ",";
        s += lines[i];
    }
    s += "]}";
    return s;
}

// ---------------------------------------------------------------------------
//  服务控制处理
// ---------------------------------------------------------------------------
// ★★★ 2026-10-25：停止流程硬闸。
//   SCM 状态一旦进了 STOP_PENDING 却迟迟不置 STOPPED，用户看到的就是"服务停不下来"
//   —— 升级、卸载、重启全被卡住。正常停止路径应当 10 秒内走完；走到 60 秒说明有
//   分体 / 引擎卡在不可中断的调用里，此时**必须**让进程退出，否则只能靠外部 taskkill。
//   快照与配置在停止过程中都已落盘，强退不会损坏数据（下次启动会重建基线）。
static std::atomic<bool> g_stopDone{false};

static void StartStopWatchdog() {
    std::thread([] {
        for (int i = 0; i < 600; ++i) {          // 60 秒，100ms 一探
            if (g_stopDone.load()) return;
            Sleep(100);
        }
        if (g_stopDone.load()) return;
        LogDbg("[svc] ★ 停止流程 60 秒未完成 → 强制退出进程（避免 SCM 永远停在 STOP_PENDING）");
        Sleep(200);                              // 给日志落盘留一点时间
        TerminateProcess(GetCurrentProcess(), 0);
    }).detach();
}

static DWORD WINAPI HandlerEx(DWORD ctrl, DWORD, LPVOID, LPVOID) {
    switch (ctrl) {
        case SERVICE_CONTROL_STOP:
        case SERVICE_CONTROL_SHUTDOWN:
            g_svcStatus.dwCurrentState = SERVICE_STOP_PENDING;
            SetServiceStatus(g_svcHandle, &g_svcStatus);
            RequestStop();
            StartStopWatchdog();   // ★ 60 秒硬闸：停不下来也必须让 SCM 看到 STOPPED
            break;
        case SERVICE_CONTROL_INTERROGATE:
        default: break;
    }
    SetServiceStatus(g_svcHandle, &g_svcStatus);
    return NO_ERROR;
}

// ---------------------------------------------------------------------------
//  正经杀软模式的统一处置/撤销层（2026-09-19，银泊指示）
// ---------------------------------------------------------------------------
//  撤销 token 统一 10 位 hex：前 2 位是类型码，后 8 位是事件 id ——
//  NotifyAnomaly 对 undoToken 做 [0-9a-f] 白名单过滤（命令行是外部可写边界），
//  所以类型码必须编码进 hex 而不是用 "boot:" 这类带冒号前缀。
//    10xxxxxx = 引导扇区（撤销 = 写回隔离副本）   → boot::UndoIntercept
//    20xxxxxx = 自启动项（撤销 = 写回注册表原值）
//    30xxxxxx = 落地隔离（撤销 = 把文件移回原位）
//    其余     = 勒索回滚（撤销 = 反向回滚）        → rb::UndoLastRollback
struct UndoRec {
    int kind = 0;               // 2=自启动项 3=落地隔离
    std::string a, b, c, d;     // kind=2: hive|keypath|valueName|data  kind=3: 隔离路径|原路径
};
static std::mutex g_undoMtx;
static std::map<std::string, UndoRec> g_undoMap;   // id(hex) → 记录

static std::string NewUndoId() {
    char b[16];
    snprintf(b, sizeof(b), "%08x", (unsigned)(GetTickCount() & 0xFFFFFFFE) | 1);
    return b;
}

// ── 实时事件流（2026-10-31）──────────────────────────────────────────────
//
// 【为什么加】GUI 的「实时防护」页读的是 status 帧里的 live 数组，但服务端
//   **从来没有产出过 live**（BuildResultJson 里没有这个字段）⇒ 那一页永远空白。
//   用户看到的是"防护在跑，但看不到它做了什么"，也就是"不实时、不跟手"的一部分。
//
// 【为什么放这里】SetLastAlertInfo 是**全部 11 条实时链路的唯一告警出口**
//   （引导/压缩包/沙箱/回滚/实时防护/落地捕获/自启动/计划任务/服务/IFEO/WMI）。
//   在这里收集，就一次性覆盖所有链路，不用去改 11 个调用点 ——
//   也就不会出现"新加了一条链路、忘了加事件流"的漏。
//
// 【为什么是环形】事件只用于展示最近发生了什么，用户不会翻一千条前的记录；
//   固定 200 条无界增长风险，也不会把管道消息撑爆。
struct LiveRec {
    uint64_t atMs = 0;
    int level = 1;
    std::string title, detail, engine, engineName;
    // ★ 2026-11-29：关联文件路径（可空）。此前实时事件只有一句人话，消息中心
    //   看不到"到底是哪个文件"，右键查杀命中也无处可查。带上 path 后 GUI 既能
    //   显示完整路径，也能直接在消息详情里隔离/清除。
    std::string path;
};
static std::mutex  g_liveMtx;
static std::deque<LiveRec> g_liveRing;
static const size_t kLiveMax = 200;
// 累计计数（2026-11-15）：环形只有 200 条、状态帧只发 60 条，
// 首页要显示的是「累计发生过多少」，不是"缓冲区里还剩几条" ⇒ 单独计数。
static uint64_t g_liveTotal   = 0;   // 全部实时事件
static uint64_t g_liveBlocked = 0;   // 其中铁证档（level>=2）

// 档位口径与 engine_opinion 一致：特征库族 / 重量级判据 = 铁证(2)，启发式族 = 可疑(1)。
// ★ 刻意的"宁可低报"：单靠行为规则/模型得出的结论不该在界面上和哈希命中同色。
static int LiveLevelOf(sf::EngineId e) {
    switch (e) {
    case sf::EngineId::Hash:
    case sf::EngineId::LibSig:
    case sf::EngineId::LocalMal:
    case sf::EngineId::Cloud:
    case sf::EngineId::Sandbox:
    case sf::EngineId::Rollback:
    case sf::EngineId::Boot:
    case sf::EngineId::Driver:
    case sf::EngineId::GuardCheck:
        return 2;
    default:
        return 1;
    }
}

// ★ 2026-11-29：带**显式档位 + 关联路径**的内部版本。
//   PushLiveEvent 的档位由引擎族推定（特征库族=2、启发式族=1），这对实时拦截够用；
//   但单文件查杀（probe）的档位来自 verdict 本身，引擎只是"哪类判据命中的"标签，
//   用它反推档位会把「启发式判为高危」误降成 1 档。故拆出这一层，档位由调用方给。
static void PushLiveEventLv(const std::string& title, const std::string& detail,
                            sf::EngineId eng, int levelOverride, const std::string& path) {
    LiveRec r;
    r.atMs = (uint64_t)time(nullptr) * 1000ull;
    r.level = (levelOverride > 0) ? levelOverride : LiveLevelOf(eng);
    r.title = title;
    r.detail = detail;
    r.engine = sf::EngineIdStr(eng);
    r.engineName = sf::EngineIdName(eng);
    r.path = path;
    std::lock_guard<std::mutex> lk(g_liveMtx);
    const int lv = r.level;              // 先取：r 随后会被 move 掉
    g_liveRing.push_back(std::move(r));
    while (g_liveRing.size() > kLiveMax) g_liveRing.pop_front();
    ++g_liveTotal;
    if (lv >= 2) ++g_liveBlocked;
}

static void PushLiveEvent(const std::string& title, const std::string& detail, sf::EngineId eng) {
    PushLiveEventLv(title, detail, eng, 0, std::string());
}

// 单文件查杀的 verdict.type 前缀 → 引擎族（仅用于消息里的"检测依据"标签）。
static sf::EngineId ProbeEngineOf(const std::string& type) {
    if (type.rfind("HEUR.ML.", 0) == 0 || type.rfind("ML.", 0) == 0) return sf::EngineId::Ai;
    if (type.rfind("HEUR.", 0) == 0)    return sf::EngineId::Behavior;
    if (type.rfind("IOC", 0) == 0 || type.rfind("FAM", 0) == 0) return sf::EngineId::LibSig;
    if (type.rfind("HASH", 0) == 0)     return sf::EngineId::Hash;
    return sf::EngineId::Behavior;
}

// 最近 n 条（新的在前）。形状对齐 GUI 的 renderLive：
//   { level, title, detail, timestamp, engine, engineName }
static std::string BuildLiveArrayJson(size_t n) {
    std::deque<LiveRec> copy;
    {
        std::lock_guard<std::mutex> lk(g_liveMtx);
        copy = g_liveRing;
    }
    std::string out = "[";
    size_t emitted = 0;
    for (auto it = copy.rbegin(); it != copy.rend() && emitted < n; ++it, ++emitted) {
        if (emitted) out += ",";
        out += "{\"level\":" + std::to_string(it->level);
        out += ",\"title\":"   + sf::JsonString(it->title);
        out += ",\"detail\":"  + sf::JsonString(it->detail);
        out += ",\"timestamp\":" + std::to_string(it->atMs);
        out += ",\"engine\":"   + sf::JsonString(it->engine);
        out += ",\"engineName\":" + sf::JsonString(it->engineName);
        // ★ 只有单文件查杀这类"明确指向一个文件"的事件才带 path；其余省略字段。
        if (!it->path.empty()) out += ",\"path\":" + sf::JsonString(it->path);
        out += "}";
    }
    out += "]";
    return out;
}

// 右下角自动拦截卡的数据源：toast 卡 JS 加载时经管道取 lastalert 回填
// 「某某程序正在干嘛」的归因文本（卡片 HTML 是静态的，进程名不能走命令行 —— 注入面）。
// ── 事件推送（2026-11-01）────────────────────────────────────────────────
//
// 【为什么必须做】命名管道原来是**纯请求-响应**：GUI 问一句、服务答一句。
//   服务端没有任何主动说话的能力，于是 GUI 只能轮询，而轮询就必须"猜"：
//     · 这一帧是本轮扫描结果，还是周期快照？   → 猜（靠 "scan" 标记兜）
//     · 这一轮扫描是用户点的，还是服务端定时的？ → 猜（猜错过：手动扫描被报成"后台自动扫描"）
//   每多一个"猜"就多一个错的机会。银泊的判断是对的：**解决实时，这类问题自然消失**。
//
// 【做法】保留管道，增加一种**订阅连接**：
//   客户端发 {"cmd":"subscribe"} ⇒ 这条连接此后只写不读，服务端有事件就往下推。
//   不做 WebSocket、不开新端口（安全软件不该多开监听面），沿用现有帧格式。
//
// 【为什么不直接照抄 XIGUA】它是 Tauri，`app.emit()` 天然有推送能力，扫描还是
//   前端驱动（前端自己知道进度）。我们是"服务端扫描 + GUI 观察"，必须有推送通道
//   才能把"谁发起的"这类信息如实带过去，而不是让界面去反推。
//
// 【事件信封】统一成 { ev, at, ... }，ev 是事件类型：
//     intercept  实时拦截（来源：SetLastAlertInfo —— 全部 11 条链路的唯一出口）
//     edr        EDR 账本事件（进程/文件/网络/注册表，接上就是行为图的数据源）
//     scan       扫描进度/结束，**带 source=manual|auto**，界面不再猜
//     ping       心跳（客户端据此判断服务端还活着）
struct EventSub {
    HANDLE h = INVALID_HANDLE_VALUE;
    std::mutex mtx;
    std::deque<std::string> q;
    std::atomic<bool> alive{ true };
};

static std::mutex  g_subMtx;
static std::vector<std::shared_ptr<EventSub>> g_subs;

// 有没有界面在听。
// 【为什么单独一个函数】账本每推一帧都要先问这一句。界面没开时（只有托盘、
//   只装了浏览器扩展）订阅表恒空，问一次只是一次加锁读 —— 比先构造 JSON
//   再在 BroadcastEvent 里发现没人听要便宜得多。
static bool HasSubscribers() {
    std::lock_guard<std::mutex> lk(g_subMtx);
    return !g_subs.empty();
}

// 广播一条事件（线程安全，绝不阻塞调用方）
//   · 队列上限 500：慢客户端宁可丢旧事件，也不能把服务端的内存拖爆
//   · 没有任何订阅者时直接返回 —— 常态就是 0 个，这一步必须几乎零成本
static void BroadcastEvent(const std::string& json) {
    std::vector<std::shared_ptr<EventSub>> snap;
    {
        std::lock_guard<std::mutex> lk(g_subMtx);
        if (g_subs.empty()) return;
        snap = g_subs;
    }
    for (auto& sp : snap) {
        if (!sp || !sp->alive.load(std::memory_order_relaxed)) continue;
        std::lock_guard<std::mutex> lk(sp->mtx);
        if (sp->q.size() >= 500) sp->q.pop_front();
        sp->q.push_back(json);
    }
}

// 订阅连接的写循环：阻塞到客户端断开或服务停止。
// 返回后由调用方 break 出读循环（这条连接不再接收命令）。
static void ServeEventStream(HANDLE h) {
    auto sub = std::make_shared<EventSub>();
    sub->h = h;
    {
        std::lock_guard<std::mutex> lk(g_subMtx);
        g_subs.push_back(sub);
    }
    LogDbg("[push] 事件订阅接入（当前 " + std::to_string(g_subs.size()) + " 个）");

    // 先确认一句，客户端据此认为"流已建立"
    if (!WriteFramed(h, "{\"cmd\":\"subscribe\",\"ok\":true,\"ev\":\"ready\"}")) {
        sub->alive.store(false);
        std::lock_guard<std::mutex> lk(g_subMtx);
        for (auto it = g_subs.begin(); it != g_subs.end(); ++it) {
            if (it->get() == sub.get()) { g_subs.erase(it); break; }
        }
        return;
    }

    ULONGLONG lastWrite = GetTickCount64();
    while (sub->alive.load(std::memory_order_relaxed) && !g_stop.load()) {
        std::string msg;
        bool got = false;
        {
            std::lock_guard<std::mutex> lk(sub->mtx);
            if (!sub->q.empty()) { msg = sub->q.front(); sub->q.pop_front(); got = true; }
        }
        if (!got) {
            // 心跳：5 秒没写过就发一帧 ping。
            // 作用不是"保活"（本地管道不会超时），而是**发现断连** ——
            // 不写就永远不知道客户端已经没了，订阅表会一直留着死句柄。
            if (GetTickCount64() - lastWrite >= 5000) {
                msg = "{\"ev\":\"ping\",\"at\":" + std::to_string((unsigned long long)time(nullptr) * 1000ull) + "}";
            } else {
                Sleep(120);
                continue;
            }
        }
        if (!WriteFramed(h, msg)) break;   // 客户端断开
        lastWrite = GetTickCount64();
    }

    sub->alive.store(false);
    {
        std::lock_guard<std::mutex> lk(g_subMtx);
        for (auto it = g_subs.begin(); it != g_subs.end(); ++it) {
            if (it->get() == sub.get()) { g_subs.erase(it); break; }
        }
    }
    LogDbg("[push] 事件订阅断开");
}

// 组一条拦截事件（给 SetLastAlertInfo 用）
static void BroadcastIntercept(const std::string& title, const std::string& detail,
                               const std::string& proc, sf::EngineId eng, int level) {
    std::string js = "{\"ev\":\"intercept\",\"at\":" +
        std::to_string((unsigned long long)time(nullptr) * 1000ull) +
        ",\"level\":" + std::to_string(level) +
        ",\"title\":"  + sf::JsonString(title) +
        ",\"detail\":" + sf::JsonString(detail) +
        ",\"proc\":"   + sf::JsonString(proc) +
        ",\"engine\":" + sf::JsonString(sf::EngineIdStr(eng)) +
        ",\"engineName\":" + sf::JsonString(sf::EngineIdName(eng)) + "}";
    BroadcastEvent(js);
}

static std::mutex g_lastAlertMtx;
static std::string g_lastAlertJson = "{}";
/* ★ 2026-11-17（B2）：加 disp/pid —— 挂起与终止必须让卡片能区分。
   卡片要显示"已挂起（可恢复）"并给「恢复 / 终止」按钮；不加这两个字段，
   前端只能从文案里猜，而文案是给人看的、随时会改。 */
static void SetLastAlertInfo(const std::string& title, const std::string& sub,
                             const std::string& proc, sf::EngineId eng,
                             const char* disp = "", uint32_t pid = 0,
                             const std::string& tag = std::string()) {
    // ★ 先进事件流（独立锁，且在本函数的锁之前取，避免两把锁嵌套）
    PushLiveEvent(title, sub, eng);
    // ★ 同时推给订阅者（2026-11-01）：GUI 的实时列表不再靠 1.5 秒轮询取，
    //   拦截发生的那一刻就到。level 与事件流同口径（特征库/重量级=2，启发式=1）。
    BroadcastIntercept(title, sub, proc, eng, LiveLevelOf(eng));
    std::string js = "{\"title\":" + sf::JsonString(title);
    js += ",\"sub\":"  + sf::JsonString(sub);
    js += ",\"proc\":" + sf::JsonString(proc);
    // ★★ P0 引擎归因（2026-10-13）：这张卡是「哪个引擎判的」的**第 1 个出口**
    //    （方案 §5.1）。用户能不能判断可信度，就看卡面上这一行 ——
    //    特征库命中 ≈ 确凿（只需清掉）；只有行为规则命中 ≈ 需确认（可能要撤销）。
    //  ★ `eng` 刻意**不给默认值**：加了默认值，漏填的调用点会**静默**显示"未记录"；
    //    不给默认值 ⇒ 漏填**编译期就报错**。这是"手写必然漏"唯一能靠编译器兜住的形态。
    js += ",\"engine\":"     + sf::JsonString(sf::EngineIdStr(eng));
    js += ",\"engineName\":" + sf::JsonString(sf::EngineIdName(eng));
    if (disp && *disp) js += ",\"disp\":" + sf::JsonString(disp);
    if (pid) js += ",\"pid\":" + std::to_string(pid);
    // ★ 2026-11-25：命中规则 tag（inject/killsav/ransom…）单独带出，
    //   给弹窗标题下那行灰字「检测依据」用。engine 字段上面已有，
    //   toast 侧把 engine+tag+sub 拼成一行，不再靠解析中文文案猜 tag。
    if (!tag.empty()) js += ",\"tag\":" + sf::JsonString(tag);
    js += "}";
    std::lock_guard<std::mutex> lk(g_lastAlertMtx);
    g_lastAlertJson = js;
}
static std::string LastAlertJson() {
    std::lock_guard<std::mutex> lk(g_lastAlertMtx);
    return g_lastAlertJson;
}

// ---------------------------------------------------------------------------
//  ★ P0 引擎归因：服务端实时产出通道（2026-10-13）
// ---------------------------------------------------------------------------
//  为什么服务端**不复用** scanner.cpp 的 `FindingScope` 作用域盖章：
//    扫描侧的 finding 集中在十几个产出函数里 ⇒ 作用域盖章最省、且新增 finding 不会漏；
//    而服务端这 11 个产出点分散在 11 条完全不同的实时链路（引导/压缩包/沙箱/回滚/
//    实时防护/落地捕获/自启动/计划任务/服务/IFEO/WMI），**每条引擎都不一样** ⇒
//    显式传参比作用域更清楚，也没有"外层默认值盖错"的风险。
//  两者共用同一份 `engine_id.h` 枚举 —— 这就是"引擎身份只在一处定义"的落地。
//
//  ★ `rule`（命中的规则/needle）在这里一并写全：它是**可复核的最小单位**，
//    用户申诉时"哪个引擎 + 哪条规则"就是能改的那一处（方案 §5.3）。
// ---------------------------------------------------------------------------
//  僵尸 finding 清理（2026-11-16）
// ---------------------------------------------------------------------------
//  症状：待处置清单里挂着"文件早就不存在"的条目（隔离掉的样本、手动删掉的载荷、
//  以及我们自己的测试文件）。用户点开发现路径是空的 / 清理时报"文件不存在"，
//  体感就是"你们连自己列的东西都没有"。
//  判据刻意保守：只有 **明确不存在**（GetFileAttributesW 失败且 err==FILE_NOT_FOUND）
//  才剔除；权限拒绝、设备忙、网络盘掉线一律保留 —— 宁可留一条脏数据，
//  也不能把真实告警当成僵尸删掉。
static int PruneStaleFindings() {
    std::lock_guard<std::mutex> lk(g_resultMutex);
    auto& v = g_result.findings;
    int dropped = 0;
    for (size_t i = 0; i < v.size();) {
        const std::string& pa = v[i].path;
        bool stale = false;
        /* ★ 没有标题 = 半成品记录（历史上某条路径只填了 path/ioc 就入列）。
           它既不能展示也不能处置，留着就是界面上一行空白（银泊实测 15 条）。
           Finding 结构里 title 是必填语义，空即 bug —— 直接剔除比留空更诚实。 */
        if (v[i].title.empty()) stale = true;
        if (!stale && !pa.empty()) {
            const std::wstring w = Utf8PathW(pa);
            if (!w.empty()) {
                SetLastError(ERROR_SUCCESS);
                const DWORD at = GetFileAttributesW(w.c_str());
                if (at == INVALID_FILE_ATTRIBUTES && GetLastError() == ERROR_FILE_NOT_FOUND)
                    stale = true;
            }
        }
        if (stale) { v.erase(v.begin() + (long long)i); ++dropped; }
        else ++i;
    }
    if (dropped > 0) {
        LogDbg("[prune] 剔除 " + std::to_string(dropped) + " 条文件已不存在的僵尸记录，剩余 " +
               std::to_string(v.size()) + " 条");
    }
    return dropped;
}

static void AddEngineFinding(ScanResult& r, sf::EngineId eng, const char* rule, Finding&& f) {
    if (f.engine.empty()) f.engine = sf::EngineIdStr(eng);
    if (f.rule.empty() && rule && *rule) f.rule = rule;
    r.findings.push_back(std::move(f));
}

// ---------------------------------------------------------------------------
//  ★ 隔离区硬化（2026-09-21，银泊要求：「放进隔离区里的文件，要保证它完全不能运行」）
// ---------------------------------------------------------------------------
//  为什么必须做：旧的隔离只用 MoveFileW 把文件挪到
//  C:\ProgramData\SilvoxSecurity\quarantine\l_<id>.qtn，**一点权限收紧都没有**。
//  而 ProgramData\SilvoxSecurity 继承来的 DACL 是
//      BUILTIN\Users:(OI)(CI)(RX)              ← 读 + 执行
//      BUILTIN\Users:(CI)(WD,AD,WEA,WA)        ← 还能建文件/改属性
//  也就是说隔离后的样本，普通用户双击照样能跑；攻击者也能往隔离目录里再扔东西。
//  "隔离"名不副实。
//
//  四道锁（缺一不可，全部在 MoveFileW 之前/之后落地）：
//    锁 1  容器 ACL：隔离目录改成只有 SYSTEM + Administrators，
//          并 **关掉继承**（D 前缀的 SDDL 不带 (I) 项）——否则 Users 的权限会
//          从 ProgramData 一路继承下来，给目录级锁形同虚设。
//    锁 2  文件 ACL：文件本身也显式设成仅 SYSTEM/Admins 可读，
//          Everyone 连读都不给（不给执行位是底线，连读都不给更彻底）。
//    锁 3  ▲ 去执行结构：把 PE 头里的 `MZ` 起步区域抹成 `QT`（Quarantine Truncated），
//          并毁掉 `e_lfanew` 指向的 `PE\0\0` 签名。
//          → 即使前两道锁被管理员权限攻破、文件被复制出去，**它也不再是一个
//            合法的可执行映像**，双击只会报"不是有效的 Win32 应用程序"。
//          这是唯一能防住"提权绕过 ACL"的一道锁。
//    锁 4  扩展名 .qtn（不是 .exe/.dll/.scr）—— 防的是"用户自己去隔离目录
//          里翻出来双击"这种最朴素的人为失误；不指望它防攻击者。
//
//  撤销（还原）时：先去执行结构**无法自动还原**（MZ 已被抹），
//  所以隔离文件必须能"失败还原"而不是"假装还原成功"。
//  处理方式：还原前检查头部，若是被截断过的，还原后**明确告知用户文件已不可执行**，
//  需要重新下载/重新获取原文件。宁可如实说，不假装能用。
// ---------------------------------------------------------------------------

// 隔离目录（宽字符）+ 确保存在且已硬化。
// 每次调用都重新收紧一次：用户/其他程序可能把权限改回去。
static std::wstring QuarantineDirW() {
    wchar_t p[MAX_PATH] = {0};
    std::wstring dir;
    if (SUCCEEDED(SHGetFolderPathW(nullptr, CSIDL_COMMON_APPDATA, nullptr, 0, p)) && p[0])
        dir = std::wstring(p) + L"\\SilvoxSecurity\\quarantine";
    else dir = L"C:\\ProgramData\\SilvoxSecurity\\quarantine";
    return dir;
}

// 把目录 DACL 设为「仅 SYSTEM + Administrators」，并断开继承。
// SDDL 说明：
//   D:            → DACL
//   PA            → 保护（P = Protected，阻断从父容器继承）★ 关键
//   (A;;FA;;;SY)  → Allow 完全控制 给 SYSTEM
//   (A;;FA;;;BA)  → Allow 完全控制 给 Builtin Administrators
//   (A;;0x1200a9;;;OW) → 给 Owner 读+执行（便于用户自己看隔离了什么）
// 注意：**不给 Users 组任何权限** —— 普通用户不应当直接接触隔离区，
// 浏览隔离区走服务管道（service 代读），而不是文件系统直读。
static bool HardenQuarantineDir(const std::wstring& dir) {
    // ○ SDDL_REVISION_1 + 显式 PA 前缀：PA 会写入 SE_DACL_PROTECTED，
    //   阻断从 ProgramData 继承下来的 Users:(RX) 与 Users:(WD,AD,...)。
    //   同时 P 与 AI 并存，既有子项的继承 ACE 会被重算掉。
    const wchar_t* sddl =
        L"D:PAI"
        L"(A;OICI;FA;;;SY)"        // SYSTEM 完全控制（含子项）
        L"(A;OICI;FA;;;BA)"        // Administrators 完全控制（含子项）
        L"(A;OICI;0x1200a9;;;OW)"; // CREATOR OWNER 读+执行（目录所有者）
    PSECURITY_DESCRIPTOR sd = nullptr;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl, SDDL_REVISION_1, &sd, nullptr)) return false;
    // SetFileSecurity 直接附着这一个 SD（自带 PROTECTED 语义）；
    // 比 SetNamedSecurityInfo 少一个 aclapi.h 依赖，行为一致。
    BOOL ok = SetFileSecurityW(dir.c_str(),
                               DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION, sd);
    LocalFree(sd);
    return ok != 0;
}

// 把单个隔离文件的 DACL 设为「仅 SYSTEM + Administrators 读取」，Everyone 一律拒绝。
// 显式带一条 Deny(Everyone) —— 就算将来有人往隔离目录加了权限，
// Deny ACE 优先级高于 Allow，仍能挡住。
static bool HardenQuarantineFile(const std::wstring& file) {
    const wchar_t* sddl =
        L"D:PAI"
        L"(D;;FRFX;;;WD)"        // ★ Deny Everyone：读/执行全拒（Deny 优先）
        L"(A;;FA;;;SY)"          // SYSTEM 完全控制（服务要能删/还原/读）
        L"(A;;FA;;;BA)"          // Administrators 完全控制
        L"(A;;FR;;;OW)";         // CREATOR OWNER（服务账户）只读
    PSECURITY_DESCRIPTOR sd = nullptr;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl, SDDL_REVISION_1, &sd, nullptr)) return false;
    BOOL ok = SetFileSecurityW(file.c_str(),
                               DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION, sd);
    LocalFree(sd);
    return ok != 0;
}

// ★ 锁 3b：脚本类正文破坏。
//   为什么单列一道锁：cmd.exe / wscript / powershell / python 这些宿主是
//   **逐行读文本**执行的，完全不看 PE 头。抹 PE 头对 .bat/.ps1 天然无效 ——
//   实测确认：把一个真 PE 改名 .bat 后双击，cmd.exe 会把 'QT...' 当命令逐行解析
//   （虽然全是乱码命令、不会真的执行恶意逻辑，但"能启动"这件事本身说明
//    扩展名与抹头都不构成硬保证）。所以脚本类必须**破坏正文**：
//   把文件内容整体覆写为 0x00（保持文件大小不变，便于事后取证"原本多大"）。
//   覆写为 0 而非删除：① 还原时能判断"这文件被破坏过"；② 不改变 inode 语义，
//   元数据（时间戳/占用簇）仍可分析。
//   返回：true = 正文已被破坏（或文件为空，无需处理）。
static bool WipeScriptBody(const std::wstring& file) {
    HANDLE h = CreateFileW(file.c_str(), GENERIC_READ | GENERIC_WRITE,
                           FILE_SHARE_READ, nullptr, OPEN_EXISTING,
                           FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        sf::LogDbg("[quarantine] 脚本正文破坏失败：无法以写方式打开");
        return false;
    }
    LARGE_INTEGER sz = {0};
    if (!GetFileSizeEx(h, &sz)) { CloseHandle(h); return false; }
    if (sz.QuadPart == 0) { CloseHandle(h); return true; }   // 空文件本就不能执行

    // 分块覆写，避免为超大样本分配内存（上限 8MB，超出只覆写前 8MB +
    // 截掉尾部剩余内容是无法保证的，所以超限时改用"截断到 0"策略）
    const LONGLONG kMax = 8LL * 1024 * 1024;
    bool ok = false;
    if (sz.QuadPart <= kMax) {
        static const DWORD kChunk = 64 * 1024;
        unsigned char zero[kChunk];
        memset(zero, 0, sizeof(zero));
        SetFilePointer(h, 0, nullptr, FILE_BEGIN);
        LONGLONG left = sz.QuadPart;
        ok = true;
        while (left > 0) {
            DWORD want = (DWORD)((left > (LONGLONG)kChunk) ? (LONGLONG)kChunk : left);
            DWORD wr = 0;
            if (!WriteFile(h, zero, want, &wr, nullptr) || wr != want) { ok = false; break; }
            left -= wr;
        }
        if (ok) FlushFileBuffers(h);
    } else {
        // 超大脚本样本极少见；截断为 0 同样能达到"无法运行"的目的
        SetFilePointer(h, 0, nullptr, FILE_BEGIN);
        if (SetEndOfFile(h)) { FlushFileBuffers(h); ok = true; }
    }
    CloseHandle(h);
    return ok;
}

// 判断是否为「靠宿主逐行解释执行的脚本类」文件。
// 依据扩展名 —— 这不是"用扩展名当安全措施"，而是**选择用哪种破坏手段**：
// PE 抹头 vs 正文覆写，两者都做才是完整覆盖。
static bool IsScriptLikeExt(const std::wstring& file) {
    size_t dot = file.rfind(L'.');
    if (dot == std::wstring::npos) return false;
    std::wstring e = file.substr(dot);
    for (size_t i = 0; i < e.size(); ++i) e[i] = (wchar_t)towlower(e[i]);
    static const wchar_t* kExts[] = {
        L".bat", L".cmd", L".js", L".jse", L".vbs", L".vbe", L".wsf", L".wsh",
        L".ps1", L".psm1", L".psd1", L".py", L".pyw", L".pl", L".rb", L".php",
        L".hta", L".lnk", L".scf", L".inf", L".reg", L".sh", L".jar", L".scr",
        L".msi", L".cpl", L".dll", L".sys", L".ocx", nullptr
    };
    for (int i = 0; kExts[i]; ++i) if (e == kExts[i]) return true;
    return false;
}

// ★ 锁 3：去执行结构。把 PE 头部抹掉，使文件不再是合法可执行映像。
//   做法（不改文件大小，不加密，不破坏"能不能看出它是什么"）：
//     ① 开头 2 字节 MZ → QT   （所有加载器第一关就不过）
//     ② e_lfanew(0x3C) 处的 "PE\0\0" → "QU\0\0"
//     ③ 文件属性加 FILE_ATTRIBUTE_READONLY（防手滑覆盖）
//   为何不加密：加密后"还原"要解密，解密逻辑本身是攻击面；
//   而且加密后的文件在磁盘上仍可能被误当数据执行。抹头更直接、不可逆、可自证。
//   也**不做**任何"重命名成 .txt 就以为安全"的事 —— 扩展名挡不住任何人。
//
//   ★ 两道分支（缺一不可，实测得出）：
//     · 有 MZ 头 → 抹 PE 头。加载器实测 LoadLibrary 返回 193「不是有效的 Win32 应用程序」，
//       且**只改 MZ 或只改 PE 签名任意一处**都足以让加载器拒绝。
//     · 无 MZ 头（脚本/文本/数据）→ 破坏正文。cmd.exe 等宿主逐行读文本，
//       不看 PE 头，抹头对它们无效；覆写正文为 0 才能彻底堵死。
//   两种破坏都做，而不是"按扩展名选一种"：扩展名可以随便改，内容才作数。
//   返回：true = 已确认文件不再可执行。
static bool StripExecutableHeader(const std::wstring& file) {
    bool isScript = IsScriptLikeExt(file);
    HANDLE h = CreateFileW(file.c_str(), GENERIC_READ | GENERIC_WRITE,
                           FILE_SHARE_READ, nullptr, OPEN_EXISTING,
                           FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        sf::LogDbg("[quarantine] 去执行结构失败：无法以写方式打开（文件可能被占用）");
        return false;
    }
    unsigned char hdr[64] = {0};
    DWORD got = 0;
    bool ok = false;
    if (ReadFile(h, hdr, sizeof(hdr), &got, nullptr) && got >= 2) {
        if (!(hdr[0] == 'M' && hdr[1] == 'Z')) {
            // ---- 非 PE 分支：正文破坏 ----
            CloseHandle(h);
            h = INVALID_HANDLE_VALUE;
            bool wiped = WipeScriptBody(file);
            if (wiped) {
                sf::LogDbg(std::string("[quarantine] 非 PE 文件已破坏正文（覆写为 0）：") +
                           (isScript ? "脚本类，正文覆写后宿主无法解释执行"
                                     : "数据类，内容已清空"));
                ok = true;
            } else {
                sf::LogDbg("[quarantine] ⚠ 非 PE 文件正文破坏失败，仅 ACL 与扩展名生效");
                ok = false;
            }
        } else {
            // ---- PE 分支：抹头 ----
            // ① 抹 MZ
            hdr[0] = 'Q'; hdr[1] = 'T';
            // ② 抹 e_lfanew 处的 PE 签名（e_lfanew 位于偏移 0x3C，4 字节小端）
            DWORD peOff = 0;
            if (got >= 0x40) {
                peOff = (DWORD)hdr[0x3C] | ((DWORD)hdr[0x3D] << 8) |
                        ((DWORD)hdr[0x3E] << 16) | ((DWORD)hdr[0x3F] << 24);
            }
            SetFilePointer(h, 0, nullptr, FILE_BEGIN);
            DWORD wr = 0;
            WriteFile(h, hdr, 64, &wr, nullptr);
            // ② 单独定位 PE 签名再抹一次（PE 头通常远在 64 字节之后）
            if (peOff > 0 && peOff < 0x1000000) {
                SetFilePointer(h, (LONG)peOff, nullptr, FILE_BEGIN);
                unsigned char sig[4] = {'Q', 'U', 0, 0};
                DWORD w2 = 0;
                WriteFile(h, sig, 4, &w2, nullptr);
            }
            FlushFileBuffers(h);
            ok = true;
            // ★ 扩展名声称是脚本、实际是 PE（伪装样本）：两道破坏都做，
            //   防止攻击者把 PE 改名 .bat 后由别的宿主加载。
            if (isScript) {
                CloseHandle(h);
                h = INVALID_HANDLE_VALUE;
                if (!WipeScriptBody(file))
                    sf::LogDbg("[quarantine] ⚠ 伪脚本 PE 的正文破坏失败（PE 头已抹）");
            }
        }
    }
    if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
    if (ok) {
        SetFileAttributesW(file.c_str(), FILE_ATTRIBUTE_READONLY);
        sf::LogDbg("[quarantine] 已去除可执行结构（PE 抹头 / 非 PE 破坏正文），该文件无法再被加载运行");
    }
    return ok;
}

// 判断一个隔离文件是否已被去除可执行结构（还原时要如实告知用户）。
//   1 = 已抹 PE 头（QT 开头）        → 还原后无法作为可执行映像运行
//   0 = 完整 PE（MZ 开头）           → 还原后可用
//   2 = 非 PE，但正文已被覆写为 0     → 还原后是空壳，脚本类也无法执行
//   3 = 非 PE，正文仍在               → 还原后仍可能被宿主解释执行（旧版本隔离的遗留）
//  -1 = 读不到（已被 ACL 挡住或不存在）
static int QuarantineStrippedState(const std::wstring& file) {
    HANDLE h = CreateFileW(file.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                           nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return -1;   // 读不到（已被 ACL 挡住或不存在）
    unsigned char b[2] = {0}; DWORD got = 0;
    bool rd = ReadFile(h, b, 2, &got, nullptr) && got == 2;
    LARGE_INTEGER sz = {0};
    bool gotSize = GetFileSizeEx(h, &sz) != 0;
    CloseHandle(h);
    if (!rd) {
        // 读不到头 2 字节：可能是 0 字节文件（正文已破坏的一种形态）
        return (gotSize && sz.QuadPart == 0) ? 2 : -1;
    }
    if (b[0] == 'Q' && b[1] == 'T') return 1;    // 已去 PE 头
    if (b[0] == 'M' && b[1] == 'Z') return 0;    // 完整 PE
    if (b[0] == 0 && b[1] == 0) return 2;        // 非 PE 且正文已清零（我们的破坏痕迹）
    return 3;                                     // 非 PE，正文仍在
}

// ===========================================================================
//  ★ 隔离区可逆编码（2026-09-26，银泊方案：记录改动 + 按记录还原）
// ===========================================================================
//  【为什么改】旧实现隔离时不可逆破坏（PE 抹头 / 非 PE 覆 0），「撤销还原」
//  还原回来的是坏文件（实测：NOBELIUM.zip 还原后 7-Zip 打不开、哈希全变）——
//  「隔离 ≠ 删除、可还原」的承诺被实现打破了。
//
//  【新机制】Move 进隔离区后，对副本做**整文件 XOR 每文件随机 32 字节密钥**：
//    · 防御目的达成：编码后头部既非 MZ 也非 QT，PE 加载器拒绝；正文对脚本宿主
//      是乱码命令；zip/文档打开也是乱码 —— 与旧破坏等效的「无法再被加载运行」。
//    · 可逆：还原时按台账记录的密钥**再次 XOR**（自逆）→ 逐字节恢复原文。
//    · 开源无碍：算法公开没关系，安全来自 ①隔离目录/文件的 SYSTEM-only ACL，
//      ②每文件随机密钥（BCryptGenRandom）—— 拿到密钥的前提是先突破 SYSTEM，
//      那时攻击者早已为所欲为，隔离区不是最后防线。
//    · 台账记录 = 「改了什么」的完整文档：keyHex + origSha16 + origSize
//      （QuarEntry 扩列，见上）。还原后按 origSha16 对账，还原错了能发现。
// ===========================================================================
static bool GenQuarKeyHex(std::string& outHex) {
    unsigned char key[32];
    if (FAILED(BCryptGenRandom(nullptr, key, sizeof(key),
                               BCRYPT_USE_SYSTEM_PREFERRED_RNG))) return false;
    static const char* kHex = "0123456789abcdef";
    outHex.resize(64);
    for (int i = 0; i < 32; ++i) {
        outHex[i * 2]     = kHex[key[i] >> 4];
        outHex[i * 2 + 1] = kHex[key[i] & 0x0F];
    }
    return true;
}

// XOR 编码/解码一体（自逆）。分块 4MB 流式处理，不为大样本分配整块内存。
// 成功后设只读属性（与旧抹头一致，防手滑覆盖）。失败时文件内容可能已部分
// 改写 —— 调用方（还原路径）遇到失败必须中止还原并保留隔离副本，绝不半还原。
static bool XorQuarFileWithKey(const std::wstring& file, const unsigned char key[32]) {
    HANDLE h = CreateFileW(file.c_str(), GENERIC_READ | GENERIC_WRITE, 0,
                           nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        sf::LogDbg("[quarantine] 编码/解码失败：无法以读写方式打开（ACL/占用）");
        return false;
    }
    static const DWORD kChunk = 4 * 1024 * 1024;
    std::vector<unsigned char> buf(kChunk);
    uint64_t off = 0;
    bool ok = true;
    for (;;) {
        DWORD got = 0;
        if (!ReadFile(h, buf.data(), kChunk, &got, nullptr)) { ok = false; break; }
        if (got == 0) break;
        for (DWORD i = 0; i < got; ++i) buf[i] ^= key[(off + i) & 31];
        DWORD wr = 0;
        // 回退到本块起点再写回：ReadFile 顺序读后指针在块尾，写回必须回到块头。
        // 用相对定位（FILE_CURRENT）避开 64 位高低位拼 PLONG 的样板与踩坑。
        LONG back = -((LONG)got);
        SetFilePointer(h, back, nullptr, FILE_CURRENT);
        if (!WriteFile(h, buf.data(), got, &wr, nullptr) || wr != got) { ok = false; break; }
        off += got;
        if (got < kChunk) break;
    }
    if (ok) FlushFileBuffers(h);
    CloseHandle(h);
    if (ok) SetFileAttributesW(file.c_str(), FILE_ATTRIBUTE_READONLY);
    return ok;
}

// hex 密钥 → 32 字节。非法输入返回 false（还原路径据此拒绝，绝不瞎解）。
static bool QuarKeyHexToBytes(const std::string& hex, unsigned char out[32]) {
    if (hex.size() != 64) return false;
    for (int i = 0; i < 64; ++i) {
        char c = hex[i];
        unsigned char v;
        if (c >= '0' && c <= '9')      v = (unsigned char)(c - '0');
        else if (c >= 'a' && c <= 'f') v = (unsigned char)(c - 'a' + 10);
        else if (c >= 'A' && c <= 'F') v = (unsigned char)(c - 'A' + 10);
        else return false;
        out[i / 2] = (i % 2 == 0) ? (unsigned char)(v << 4) : (unsigned char)(out[i / 2] | v);
    }
    return true;
}

// ---------------------------------------------------------------------------
//  ★ 隔离区索引（2026-09-20 新增）
//
//  为什么必须落盘：隔离记录原本只存在内存里的 g_undoMap（Process 级），
//  且 size()>64 就整体 clear() —— 服务一重启，隔离区里躺着的文件就**彻底失联**：
//  用户能看到 C:\ProgramData\SilvoxSecurity\quarantine\ 里有一堆 .qtn，
//  但没人知道它们原本叫什么、从哪来、为什么被隔离、还原后还能不能用。
//  「看不到隔离区」这个反馈的根因就在这里 —— GUI 没页面只是表象，
//  真正缺的是这份**可以重建展示的元数据**。
//
//  落盘格式：每行一条制表符分隔（TSV），列序固定（**只增不减**，读侧按"缺列＝空"兼容）：
//      ① id  ② origin(UTF-8 path)  ③ atMs  ④ reason  ⑤ state
//      ⑥ keyHex  ⑦ origSha16  ⑧ origSize           ← 2026-09-26 可逆编码
//      ⑨ engine  ⑩ rule                             ← 2026-10-14 引擎归因
//  行内不出现制表符与换行（path 里的制表符极罕见，写入前统一替换为空格）。
//  索引文件本身也在隔离目录里，靠目录级 ACL（仅 SYSTEM/Admins）保护。
// ---------------------------------------------------------------------------
struct QuarEntry {
    std::string id;       // 8 位 hex（撤销 token 的后 8 位）
    std::string origin;   // 原始路径（UTF-8）
    uint64_t    atMs = 0; // 隔离时刻
    std::string reason;   // 命中原因（落盘捕获 / 实时判定）
    int         state = -1;  // 还原可用性档位（QuarantineStrippedState）
    // ★ 2026-09-26 可逆编码记录（银泊方案）：
    //   隔离不再不可逆破坏内容，改为「整文件 XOR 每文件随机密钥」——副本既不可
    //   直接执行/打开（防御目的与旧抹头/覆0 等效），又能按记录**逐字节还原**。
    //   这三项就是银泊说的「程序到底改了这个文件的什么」的完整记录：
    //     keyHex    = 本次编码的 32 字节随机密钥（64 hex）。算法随开源代码公开
    //                 无妨（Kerckhoffs 原则：安全来自隔离目录 ACL + 每文件随机
    //                 密钥，不来自算法保密）；拿到密钥的前提是先突破 SYSTEM 权限。
    //     origSha16 = 编码前原始内容的 SHA-256 前 16 hex —— 还原后校验用，
    //                 「按文档还原」必须有对账凭证，否则还原错了也不知道。
    //     origSize  = 编码前原始字节数（十进制）。
    //   旧版本隔离的记录（5 列 TSV）这三项为空 → 还原走旧档位逻辑（如实告知不可用）。
    std::string keyHex;
    std::string origSha16;
    std::string origSize;
    // ★ 2026-10-14 引擎归因（方案 §5.1 第 3 出口）：这份文件**是哪个引擎判的**。
    //   为什么必须落在隔离台账里而不是只看日志：用户点「撤销」时、
    //   以及事后统计"哪个引擎误报最多"时，都要拿它当依据 —— 而日志会被轮转掉。
    //   engine 存 `sf::EngineIdStr()` 的规范 id（如 "behavior"），rule 存命中的
    //   具体判据（needle / 规则名 / 哈希标识）；旧记录为空 ⇒ 界面如实显示"未记录"。
    std::string engine;
    std::string rule;
};

static std::mutex          g_qidxMtx;
static std::vector<QuarEntry> g_qidx;
static bool                g_qidxLoaded = false;

static std::wstring QuarantineIndexPathW() {
    return QuarantineDirW() + L"\\index.tsv";
}

// 读索引（懒加载；首次调用时把 index.tsv 全量读进内存）
static void LoadQuarantineIndexLocked() {
    if (g_qidxLoaded) return;
    g_qidxLoaded = true;
    g_qidx.clear();
    std::ifstream f(QuarantineIndexPathW().c_str(), std::ios::binary);
    if (!f) return;
    std::string line;
    while (std::getline(f, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        if (line.empty()) continue;
        // 切列（2026-09-26 扩为 8 列；2026-10-14 扩为 10 列 + engine/rule。
        // 旧版 5 列行兼容 —— 后几列缺省为空，界面显示"未记录"，**不许崩也不许编**）
        std::vector<std::string> c;
        size_t p = 0;
        for (int i = 0; i < 9; ++i) {
            size_t q = line.find('\t', p);
            if (q == std::string::npos) break;
            c.push_back(line.substr(p, q - p));
            p = q + 1;
        }
        c.push_back(line.substr(p));
        if (c.size() < 5) continue;
        QuarEntry e;
        e.id     = c[0];
        e.origin = c[1];
        e.atMs   = (uint64_t)_strtoui64(c[2].c_str(), nullptr, 10);
        e.reason = c[3];
        e.state  = atoi(c[4].c_str());
        if (c.size() > 5) e.keyHex    = c[5];
        if (c.size() > 6) e.origSha16 = c[6];
        if (c.size() > 7) e.origSize  = c[7];
        if (c.size() > 8) e.engine    = c[8];
        if (c.size() > 9) e.rule      = c[9];
        g_qidx.push_back(e);
    }
}

// 整表回写（改一条就重写全表：条目数量级是几十，全写比增量改更不容易写坏）
static void SaveQuarantineIndexLocked() {
    std::wstring dir = QuarantineDirW();
    CreateDirectoryW(dir.c_str(), nullptr);
    // 先写临时文件再原子替换 —— 避免写到一半掉电留下半个索引，
    // 那种情况下用户会看到"隔离区空了"，比索引旧一点严重得多。
    std::wstring tmp = QuarantineIndexPathW() + L".tmp";
    {
        std::ofstream f(tmp.c_str(), std::ios::binary | std::ios::trunc);
        if (!f) return;
        for (const auto& e : g_qidx) {
            std::string o = e.origin, r = e.reason, rl = e.rule;
            for (char& ch : o) if (ch == '\t' || ch == '\n' || ch == '\r') ch = ' ';
            for (char& ch : r) if (ch == '\t' || ch == '\n' || ch == '\r') ch = ' ';
            for (char& ch : rl) if (ch == '\t' || ch == '\n' || ch == '\r') ch = ' ';
            f << e.id << '\t' << o << '\t' << e.atMs << '\t' << r << '\t' << e.state
              << '\t' << e.keyHex << '\t' << e.origSha16 << '\t' << e.origSize
              << '\t' << e.engine << '\t' << rl << "\r\n";
        }
    }
    MoveFileExW(tmp.c_str(), QuarantineIndexPathW().c_str(),
                MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH);
}

// 登记一条隔离记录（QuarantineLanded 成功后调用）
static void AddQuarantineRecord(const std::string& id, const std::string& origin,
                                const std::string& reason, int state,
                                const std::string& keyHex = std::string(),
                                const std::string& origSha16 = std::string(),
                                const std::string& origSize = std::string(),
                                const std::string& engine = std::string(),
                                const std::string& rule = std::string()) {
    std::lock_guard<std::mutex> lk(g_qidxMtx);
    LoadQuarantineIndexLocked();
    for (auto& e : g_qidx) {          // 同 id 覆盖（理论上不会重）
        if (e.id == id) { e.origin = origin; e.reason = reason; e.state = state;
                          e.keyHex = keyHex; e.origSha16 = origSha16; e.origSize = origSize;
                          e.engine = engine; e.rule = rule;
                          e.atMs = GetTickCount64(); SaveQuarantineIndexLocked(); return; }
    }
    QuarEntry e;
    e.id = id; e.origin = origin; e.reason = reason; e.state = state;
    e.keyHex = keyHex; e.origSha16 = origSha16; e.origSize = origSize;
    e.engine = engine; e.rule = rule;
    e.atMs = (uint64_t)time(nullptr) * 1000ull;
    g_qidx.push_back(e);
    SaveQuarantineIndexLocked();
    // ★ 引擎写进日志（与界面上看到的一致），排障时不必再开一次界面
    LogDbg("[quarantine] 已登记隔离记录 id=" + id + " origin=" + origin +
           " state=" + std::to_string(state) +
           " [engine=" + (engine.empty() ? std::string("未记录") : engine) +
           " rule=" + (rule.empty() ? std::string("-") : rule) + "]");
}

// 删除一条隔离记录（还原 / 删除后调用）
static void RemoveQuarantineRecord(const std::string& id) {
    std::lock_guard<std::mutex> lk(g_qidxMtx);
    LoadQuarantineIndexLocked();
    for (size_t i = 0; i < g_qidx.size(); ++i) {
        if (g_qidx[i].id == id) { g_qidx.erase(g_qidx.begin() + (ptrdiff_t)i); break; }
    }
    SaveQuarantineIndexLocked();
}

// ---------------------------------------------------------------------------
//  ★★ P1-E · 引擎统计（命令 `enginestat`）—— 2026-10-14
// ---------------------------------------------------------------------------
//  【它回答的问题】「**哪个引擎误报最多**」。方案 §5.3 说这是唯一能回答它的
//  数据来源；没有它，误报整治只能靠事后翻 guard.log —— 而日志会轮转，
//  而且日志里**没有"这条判定的结局是什么"这一半信息**。
//
//  【三条口径，缺一不可】
//    · quarantined : 隔离台账里**该引擎**名下的条目数（落盘、真实）
//    · lastAtMs    : 该引擎最近一次隔离的时刻（→ 界面显示"多久前"）
//    · undone      : 该引擎的判定**被用户撤销**过几次
//      ⇒ ★★ 「用户点了撤销」是"这是误报"的**唯一硬证据**。
//        它比置信度、比自评、比人工抽样都可信：用户都把文件拿回去了，
//        说明那次判定就是错的。**没有这个数，就永远在猜哪个引擎该收紧。**
//
//  【为什么 undone 必须单独持久化】
//    撤销成功后台账条目会被删掉（RemoveQuarantineRecord / g_undoMap.erase）——
//    不另存一份计数，"撤销过几次"就**永远查不回来**，而这恰恰是最该留下的信息。
//    落盘在数据目录根下的 `engine_undo.txt`（制表符分隔，一行一个引擎）。
//    ★ 刻意不放注册表：它是要给人看、给脚本 parse 的统计，文件比注册表好查好备。
// ---------------------------------------------------------------------------
static std::mutex                g_engStatMtx;
static std::map<std::string,int> g_engUndo;        // engine id → 撤销次数
static bool                      g_engUndoLoaded = false;

static std::wstring EngineUndoPathW() {
    std::wstring q = QuarantineDirW();                 // …\SilvoxSecurity\quarantine
    const size_t p = q.find_last_of(L'\\');
    const std::wstring root = (p == std::wstring::npos) ? q : q.substr(0, p);
    return root + L"\\engine_undo.txt";
}

static void LoadEngineUndoLocked() {
    if (g_engUndoLoaded) return;
    g_engUndoLoaded = true;                            // ★ 先置位再读：避免递归/重复读
    g_engUndo.clear();
    std::ifstream f(EngineUndoPathW().c_str(), std::ios::binary);
    if (!f) return;
    std::string line;
    while (std::getline(f, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        const size_t t = line.find('\t');
        if (t == std::string::npos || t == 0) continue;
        g_engUndo[line.substr(0, t)] = atoi(line.c_str() + (int)t + 1);
    }
}

static void SaveEngineUndoLocked() {
    const std::wstring p = EngineUndoPathW();
    const std::wstring tmp = p + L".tmp";
    {
        std::ofstream f(tmp.c_str(), std::ios::binary | std::ios::trunc);
        if (!f) return;
        for (const auto& kv : g_engUndo) f << kv.first << '\t' << kv.second << "\r\n";
    }
    MoveFileExW(tmp.c_str(), p.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH);
}

// 记一次「用户撤销了某引擎的判定」。
// ★ engineId 为空（旧记录 / 未标记）时**不计数** —— 把"未标记"并进某个引擎的统计里，
//   会让那个数字失去意义（宁缺毋滥：统计的价值全在于它是真的）。
static void NoteEngineUndo(const std::string& engineId) {
    if (engineId.empty()) return;
    int n = 0;
    {
        std::lock_guard<std::mutex> lk(g_engStatMtx);
        LoadEngineUndoLocked();
        n = ++g_engUndo[engineId];
        SaveEngineUndoLocked();
    }
    LogDbg("[enginestat] 用户撤销了 engine=" + engineId + " 的一次判定（累计 " +
           std::to_string(n) + " 次）");
}

// 按隔离 id 回查"它当初是哪个引擎判的"
static std::string EngineOfQuarantineId(const std::string& id) {
    std::lock_guard<std::mutex> lk(g_qidxMtx);
    LoadQuarantineIndexLocked();
    for (const auto& e : g_qidx) if (e.id == id) return e.engine;
    return std::string();
}

static std::string BuildEngineStatJson() {
    struct Row { int quarantined = 0; uint64_t lastAtMs = 0; int undone = 0; };
    std::map<std::string, Row> rows;
    {
        std::lock_guard<std::mutex> lk(g_qidxMtx);
        LoadQuarantineIndexLocked();
        for (const auto& e : g_qidx) {
            if (e.engine.empty()) continue;            // 未标记不并入任何引擎
            Row& r = rows[e.engine];
            ++r.quarantined;
            if (e.atMs > r.lastAtMs) r.lastAtMs = e.atMs;
        }
    }
    {
        std::lock_guard<std::mutex> lk(g_engStatMtx);
        LoadEngineUndoLocked();
        for (const auto& kv : g_engUndo) rows[kv.first].undone = kv.second;
    }

    const uint64_t nowMs = (uint64_t)time(nullptr) * 1000ull;
    std::ostringstream os;
    os << "{\"cmd\":\"enginestat\",\"ok\":true,\"data\":{\"items\":[";
    bool first = true;
    for (const auto& kv : rows) {
        if (!first) os << ",";
        first = false;
        // ★ 中文名由服务端给 —— 界面**不自己维护 id→中文 映射表**，
        //   否则就是同一份引擎名在四处各写一遍（XIGUA 那个失效模式）。
        os << "{\"engine\":"      << sf::JsonString(kv.first)
           << ",\"engineName\":"  << sf::JsonString(sf::EngineNameOfId(kv.first))
           << ",\"quarantined\":" << kv.second.quarantined
           << ",\"undone\":"      << kv.second.undone
           << ",\"lastAt\":"      << kv.second.lastAtMs
           << ",\"lastAgeMs\":"   << (kv.second.lastAtMs && nowMs > kv.second.lastAtMs
                                      ? (nowMs - kv.second.lastAtMs) : 0)
           << "}";
    }
    os << "],\"engines\":" << rows.size() << "}}";
    return os.str();
}

static std::wstring QuarantineFilePathW(const std::string& id) {
    std::wstring dir = QuarantineDirW();
    return dir + L"\\l_" + std::wstring(id.begin(), id.end()) + L".qtn";
}

// 隔离区列表 JSON（含逐条还原可用性档位）。
// 同时做一件事：**校验磁盘上的 .qtn 是否还在** —— 用户可能手工删过，
// 索引里却还留着记录。孤儿记录要标出来，不能让界面显示"可还原"却点不动。
static std::string BuildQuarantineListJson() {
    std::vector<QuarEntry> copy;
    {
        std::lock_guard<std::mutex> lk(g_qidxMtx);
        LoadQuarantineIndexLocked();
        copy = g_qidx;
    }
    // 按隔离时刻倒序：用户最关心"刚才隔离了什么"
    std::sort(copy.begin(), copy.end(),
              [](const QuarEntry& a, const QuarEntry& b) { return a.atMs > b.atMs; });

    // 顺手也扫一遍目录，把「有文件但索引里没记录」的孤儿捡回来
    // （历史版本隔离的文件、或索引被清过的情况）
    {
        std::vector<std::string> known;
        for (const auto& e : copy) known.push_back(e.id);
        std::wstring dir = QuarantineDirW();
        std::wstring pat = dir + L"\\l_*.qtn";
        WIN32_FIND_DATAW fd{};
        HANDLE hf = FindFirstFileW(pat.c_str(), &fd);
        if (hf != INVALID_HANDLE_VALUE) {
            do {
                std::wstring name = fd.cFileName;
                if (name.size() < 6) continue;
                std::string id(name.begin() + 2, name.end() - 4);   // 去 "l_" 与 ".qtn"
                bool dup = false;
                for (const auto& k : known) if (k == id) { dup = true; break; }
                if (dup) continue;
                QuarEntry e;
                e.id = id;
                e.origin = "（未知来源 · 早期版本隔离）";
                e.atMs = ((uint64_t)fd.ftLastWriteTime.dwHighDateTime << 32) |
                         fd.ftLastWriteTime.dwLowDateTime;
                e.atMs = e.atMs / 10000ull - 11644473600000ull;    // FILETIME → Unix ms
                e.reason = "历史遗留条目（本次启动扫描目录时补录）";
                e.state = QuarantineStrippedState(dir + L"\\" + name);
                copy.push_back(e);
            } while (FindNextFileW(hf, &fd));
            FindClose(hf);
        }
    }

    uint64_t nowMs = (uint64_t)time(nullptr) * 1000ull;
    std::ostringstream os;
    std::wstring dir = QuarantineDirW();
    os << "{\"ok\":true,\"dir\":" << sf::JsonString(std::string(dir.begin(), dir.end()))
       << ",\"count\":" << copy.size() << ",\"items\":[";
    size_t n = 0, liveCount = 0;
    for (const auto& e : copy) {
        if (n >= 300) break;      // 与快照列表一致：上限防止管道消息过大
        std::wstring wp = QuarantineFilePathW(e.id);
        bool exists = GetFileAttributesW(wp.c_str()) != INVALID_FILE_ATTRIBUTES;
        // state=4（可逆编码）只有我们能写、且无法从文件内容推断（编码后头部随机）
        // → 直接信台账；其余档位维持内容自证（旧记录兼容、防手工篡改）。
        int  st = exists ? (e.state == 4 ? 4 : QuarantineStrippedState(wp)) : -1;
        if (exists) ++liveCount;
        if (n) os << ",";
        os << "{\"id\":"      << sf::JsonString(e.id)
           << ",\"origin\":"  << sf::JsonString(e.origin)
           << ",\"at\":"      << e.atMs
           << ",\"ageMs\":"   << (nowMs > e.atMs ? (nowMs - e.atMs) : 0)
           << ",\"reason\":"  << sf::JsonString(e.reason)
           << ",\"state\":"   << st
           << ",\"exists\":"  << (exists ? "true" : "false");
        // 还原后能不能用 —— 界面上必须如实写出来，不能让用户还原完才发现文件坏了
        const char* usability =
              (st == 4) ? "encoded"      // 可逆编码存储 → 还原后完整可用
            : (st == 1) ? "stripped"     // 已抹 PE 头 → 还原后不可运行
            : (st == 2) ? "wiped"        // 正文已清零 → 还原后是空壳
            : (st == 0) ? "usable"       // 完整 PE → 可正常使用
            : (st == 3) ? "script"       // 非 PE 正文仍在 → 可能被宿主解释执行
                        : "unknown";     // 读不到
        os << ",\"usability\":" << sf::JsonString(usability);
        // 这个文件当初是不是我们自动隔离的（有索引记录）还是历史补录的
        // ★ 2026-10-07：把「编码前原始 SHA-256 前 16 hex」与「原始字节数」也回传。
        //   用途：本地恶意库（本机学习）的条目只有一串 64 位哈希，用户在界面上
        //   根本认不出哪条是误报 —— 拿这 16 位回查本表，就能把「哈希」翻译成
        //   「哪个文件、多大、什么时候被隔离」，而这正是人工整治误报所需的全部信息。
        //   刻意**不改**本地库的存储格式：它必须保持「每行一个哈希」这个硬契约
        //   （见 hashshare.h 的本地库说明段），翻译在展示层做。
        os << ",\"sha16\":" << sf::JsonString(e.origSha16)
           << ",\"size\":"  << sf::JsonString(e.origSize)
           // ★ 2026-10-14 引擎归因：**是哪个引擎判的** + 命中的具体判据。
           //   空的就回空串 —— 界面自己翻译成"未记录"，服务端不编（方案 §5.2 第 2 条）。
           << ",\"engine\":"     << sf::JsonString(e.engine)
           << ",\"engineName\":" << sf::JsonString(sf::EngineNameOfId(e.engine))
           << ",\"rule\":"       << sf::JsonString(e.rule)
           << ",\"tracked\":" << (e.origin.rfind("（未知来源", 0) == 0 ? "false" : "true") << "}";
        ++n;
    }
    os << "],\"shown\":" << n << ",\"live\":" << liveCount << "}";
    return os.str();
}

// 隔离区还原：先放开 ACL 再 Move（文件被设成 Deny Everyone，不解锁搬不出来），
// 并按档位如实告知「还原后能不能运行」。
static std::string QuarantineRestore(const std::string& id) {
    std::string origin;
    std::string keyHex, origSha16, origSizeS;   // ★ 可逆编码记录（2026-09-26）
    std::string engineOf;                       // ★ P1-E：当初是哪个引擎判的
    int storedState = -1;
    bool found = false;
    {
        std::lock_guard<std::mutex> lk(g_qidxMtx);
        LoadQuarantineIndexLocked();
        for (const auto& e : g_qidx)
            if (e.id == id) { origin = e.origin; found = true;
                              keyHex = e.keyHex; origSha16 = e.origSha16;
                              origSizeS = e.origSize; storedState = e.state;
                              engineOf = e.engine; break; }
    }
    if (!found)
        return "{\"ok\":false,\"reason\":\"找不到该隔离记录（索引可能已被清理）。\"}";

    std::wstring wsrc = QuarantineFilePathW(id);
    if (GetFileAttributesW(wsrc.c_str()) == INVALID_FILE_ATTRIBUTES) {
        RemoveQuarantineRecord(id);
        return "{\"ok\":false,\"reason\":\"隔离文件已不在磁盘上（可能已被手工删除），记录已清除。\"}";
    }
    // 还原前先记录档位 —— 放开 ACL 之后就读不出来了（不是内容变了，是权限流程）。
    // state=4（可逆编码）无法从内容推断（编码后头部随机）→ 信台账存档。
    const int st = (storedState == 4) ? 4 : QuarantineStrippedState(wsrc);

    int w2 = MultiByteToWideChar(CP_UTF8, 0, origin.c_str(), -1, nullptr, 0);
    std::wstring wdst(w2 > 0 ? w2 - 1 : 0, L'\0');
    if (w2 > 1) MultiByteToWideChar(CP_UTF8, 0, origin.c_str(), -1, &wdst[0], w2);

    // 目标目录可能已被删 → 逐级重建（CreateDirectoryW 不建父级）
    {
        size_t pos = wdst.find_last_of(L"\\/");
        if (pos != std::wstring::npos) {
            std::wstring d = wdst.substr(0, pos);
            if (GetFileAttributesW(d.c_str()) == INVALID_FILE_ATTRIBUTES) {
                std::wstring cur;
                for (size_t i = 0; i < d.size(); ++i) {
                    cur += d[i];
                    if (d[i] == L'\\' || d[i] == L'/') CreateDirectoryW(cur.c_str(), nullptr);
                }
                CreateDirectoryW(d.c_str(), nullptr);
            }
        }
    }

    // ★ 放开 ACL：必须在 Move 之前。文件 DACL 是 Deny Everyone(FRFX)，
    //   连读都拒，MoveFileW 会被自己的 Deny ACE 挡回 ERROR_ACCESS_DENIED。
    {
        const wchar_t* sddl = L"D:PAI(A;;FA;;;SY)(A;;FA;;;BA)";
        PSECURITY_DESCRIPTOR sd = nullptr;
        if (ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl, SDDL_REVISION_1, &sd, nullptr)) {
            SetFileSecurityW(wsrc.c_str(),
                             DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION, sd);
            LocalFree(sd);
        }
        SetFileAttributesW(wsrc.c_str(), FILE_ATTRIBUTE_NORMAL);
    }

    // ★ 可逆解码（2026-09-26，银泊方案）：按台账记录的密钥再次 XOR（自逆），
    //   逐字节恢复原文；origSha16 非空时**必须对账** —— 解码产物与隔离时记录的
    //   原始哈希不符，说明记录与文件错位（手工替换/台账损坏），此时**绝不 Move**，
    //   保留隔离副本让问题可查。失败/校验不过都中止还原，绝不半还原。
    bool decodeOk = true;
    std::string decodeErr;
    if (st == 4) {
        unsigned char qk[32];
        if (!QuarKeyHexToBytes(keyHex, qk)) {
            decodeOk = false;
            decodeErr = "编码记录缺失或损坏（台账中无有效密钥），无法安全解码。";
        } else if (!XorQuarFileWithKey(wsrc, qk)) {
            decodeOk = false;
            decodeErr = "解码失败：隔离副本无法以读写方式打开。";
        } else if (!origSha16.empty()) {
            // 对账：解码产物整文件 SHA-256 前 16 位必须等于隔离时记录的原始指纹
            int n8 = WideCharToMultiByte(CP_UTF8, 0, wsrc.c_str(), -1,
                                         nullptr, 0, nullptr, nullptr);
            std::string srcU8;
            if (n8 > 1) { srcU8.resize(n8 - 1);
                         WideCharToMultiByte(CP_UTF8, 0, wsrc.c_str(), -1, &srcU8[0], n8, nullptr, nullptr); }
            std::string shaFull;
            if (sf::pehash::FileSha256Cached(srcU8, shaFull, nullptr) &&
                shaFull.compare(0, 16, origSha16) != 0) {
                decodeOk = false;
                decodeErr = "解码校验不符：还原产物与隔离时记录的原始指纹不一致"
                            "（记录与文件可能错位）。副本保留在隔离区待查。";
                LogDbg("[quarantine] ⚠ 解码对账失败 id=" + id +
                       " 记录=" + origSha16 + " 实得=" + shaFull.substr(0, 16));
            }
        }
        if (decodeOk)
            LogDbg("[quarantine] 已按编码记录解码 id=" + id +
                   (origSha16.empty() ? std::string() : (" sha16=" + origSha16 + " 对账通过")));
    }

    bool ok = false;
    DWORD err = 0;
    if (decodeOk) {
        ok = MoveFileW(wsrc.c_str(), wdst.c_str()) != FALSE;
        err = ok ? 0 : GetLastError();
    }
    if (ok) {
        // ★★ P1-E：用户点「还原」= 那次判定是错的 ⇒ 计入该引擎的误报统计。
        //   放在 MoveFileW **成功之后**：还原失败不算"判定被推翻"
        //   （失败只说明处置没做成，不说明判错 —— 两者绝不能混）。
        NoteEngineUndo(engineOf);
        // ★ 归还正常权限（2026-09-26 修复「还原后拒绝访问」）：同卷 Move 保留
        //   文件的显式 DACL（现值=仅 SY/BA 的受保护 DACL）。用户进程以非提升
        //   令牌运行时 Administrators ACE 不授权（deny-only）→ 双击/7-Zip 全部
        //   ERROR_ACCESS_DENIED。此处清掉显式 DACL 并解除保护，让文件从
        //   **目标父目录**（Desktop/Downloads 等）继承正常用户权限——
        //   「还原」的正确语义就是文件像从没被隔离过一样。
        //   失败只记日志不回滚：文件已移回，权限可手工 icacls /reset 补救。
        DWORD siRc = SetNamedSecurityInfoW(
            const_cast<LPWSTR>(wdst.c_str()), SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | UNPROTECTED_DACL_SECURITY_INFORMATION,
            nullptr, nullptr, nullptr, nullptr);
        if (siRc != ERROR_SUCCESS)
            LogDbg("[quarantine] ⚠ 还原产物 ACL 重置失败 err=" + std::to_string(siRc) +
                   "（可 icacls /reset 手工修复）→ " + origin);
        RemoveQuarantineRecord(id);
        LogDbg("[quarantine] 已还原：" + origin);
    } else {
        LogDbg(decodeOk ? ("[quarantine] 还原失败 err=" + std::to_string(err) + " → " + origin)
                        : ("[quarantine] 还原中止（解码未通过）→ " + origin));
    }

    std::string why;
    if (!decodeOk) {
        why = "还原中止：" + decodeErr;
    } else if (!ok) {
        why = (err == ERROR_ALREADY_EXISTS || err == ERROR_FILE_EXISTS)
                ? "还原失败：目标位置已存在同名文件，未覆盖。请先处理该文件再重试。"
                : "还原失败：目标路径不可写（可能被占用、或被系统保护）。错误码 " + std::to_string(err);
    } else if (st == 4) {
        why = "文件已按隔离记录完整解码还原" +
              (origSha16.empty() ? std::string("。")
                                 : ("，SHA-256 指纹对账一致，内容与隔离前逐字节一致。可正常使用。"));
    } else if (st == 1) {
        why = "文件已移回原位。注意：该文件在隔离时已被移除可执行结构（PE 头），"
              "还原后**无法运行**，如需使用请重新获取原始文件。";
    } else if (st == 2) {
        why = "文件已移回原位。注意：该文件在隔离时内容已被清空，"
              "还原后是空文件、**无法运行**，如需使用请重新获取原始文件。";
    } else if (st == 0) {
        why = "文件已移回原位，可正常使用。";
    } else {
        why = "文件已移回原位。该文件非可执行映像（脚本/数据），"
              "还原后仍可能被其宿主程序解释执行，请谨慎打开。";
    }
    std::ostringstream os;
    os << "{\"ok\":" << (ok ? "true" : "false")
       << ",\"origin\":" << sf::JsonString(origin)
       << ",\"state\":" << st
       << ",\"reason\":" << sf::JsonString(why) << "}";
    return os.str();
}

// 隔离区删除：彻底销毁一份隔离文件（不可撤销）
static std::string QuarantineDelete(const std::string& id) {
    std::wstring wp = QuarantineFilePathW(id);
    bool exists = GetFileAttributesW(wp.c_str()) != INVALID_FILE_ATTRIBUTES;
    if (exists) {
        // 同样先放开 ACL，否则删除也会被自己的 Deny ACE 挡回
        const wchar_t* sddl = L"D:PAI(A;;FA;;;SY)(A;;FA;;;BA)";
        PSECURITY_DESCRIPTOR sd = nullptr;
        if (ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl, SDDL_REVISION_1, &sd, nullptr)) {
            SetFileSecurityW(wp.c_str(),
                             DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION, sd);
            LocalFree(sd);
        }
        SetFileAttributesW(wp.c_str(), FILE_ATTRIBUTE_NORMAL);
    }
    bool ok = exists ? (DeleteFileW(wp.c_str()) != FALSE) : true;
    if (ok) {
        RemoveQuarantineRecord(id);
        LogDbg("[quarantine] 已彻底删除隔离文件 id=" + id);
    }
    return std::string("{\"ok\":") + (ok ? "true" : "false") +
           ",\"reason\":" + sf::JsonString(ok ? "该隔离文件已从磁盘彻底删除，不可恢复。"
                                              : "删除失败：文件被占用或权限不足。") + "}";
}

// 隔离区清空：删除目录下全部 .qtn（索引同步清空）
static std::string QuarantineClear() {
    std::wstring dir = QuarantineDirW();
    int total = 0, done = 0;
    std::wstring pat = dir + L"\\l_*.qtn";
    WIN32_FIND_DATAW fd{};
    HANDLE hf = FindFirstFileW(pat.c_str(), &fd);
    if (hf != INVALID_HANDLE_VALUE) {
        do {
            ++total;
            std::wstring wp = dir + L"\\" + fd.cFileName;
            const wchar_t* sddl = L"D:PAI(A;;FA;;;SY)(A;;FA;;;BA)";
            PSECURITY_DESCRIPTOR sd = nullptr;
            if (ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    sddl, SDDL_REVISION_1, &sd, nullptr)) {
                SetFileSecurityW(wp.c_str(),
                                 DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION, sd);
                LocalFree(sd);
            }
            SetFileAttributesW(wp.c_str(), FILE_ATTRIBUTE_NORMAL);
            if (DeleteFileW(wp.c_str())) ++done;
        } while (FindNextFileW(hf, &fd));
        FindClose(hf);
    }
    {
        std::lock_guard<std::mutex> lk(g_qidxMtx);
        g_qidx.clear();
        g_qidxLoaded = true;
        SaveQuarantineIndexLocked();
    }
    LogDbg("[quarantine] 已清空隔离区：删除 " + std::to_string(done) + "/" +
           std::to_string(total));
    return std::string("{\"ok\":") + (done == total ? "true" : "false") +
           ",\"deleted\":" + std::to_string(done) +
           ",\"total\":"   + std::to_string(total) +
           ",\"reason\":"  +
           sf::JsonString(done == total ? ("已清除全部 " + std::to_string(total) + " 份隔离文件。")
                                        : ("部分删除失败：" + std::to_string(done) + "/" +
                                           std::to_string(total) + "，剩余文件可能被占用。")) + "}";
}

// UTF-8 字符串 → 宽字符路径。
// ★ 为什么必须用它而不是 GetFileAttributesA：
//   本工程的路径字符串**统一是 UTF-8**（ETW/WMI/管道都按 UTF-8 传），
//   而 GetFileAttributesA 按**当前 ANSI 代码页**解释入参。中文用户名
//   （C:\Users\银泊\…）在 UTF-8 字节流里是非法的 GBK 序列 →
//   调用直接失败返回 INVALID_FILE_ATTRIBUTES，于是"文件存在性检查"永远为假，
//   隔离/删除之类的动作被**静默跳过**（而且日志上看不出原因）。
//   凡是拿 UTF-8 路径去问 Windows API，一律先转宽字符。
// ★ 2026-10-17：实现上收至 common（sf::Utf8PathW），此处用 using 保持调用点零改动。
using sf::Utf8PathW;

// 落地载荷自动隔离：移入隔离目录 + 四道锁，可撤销还原。返回撤销 id（失败返回空）。
// reason 用于隔离区索引（在界面上解释「这份文件为什么被隔离」）。
// ★ 2026-10-14（P1 引擎归因）：新增 eng/rule —— 「是谁判的、凭哪一条」必须随记录落盘，
//   否则用户点「撤销」时看不到归因，事后也无法统计"哪个引擎误报最多"。
//   两者都有默认值，旧调用点不改也能编（但**新调用点应当显式给出**）。
// ★ 隔离台账的默认 reason。抽成常量是为了让"只想补引擎、不想改 reason"的调用点
//   能显式复用它 —— 否则同一条中文会被复制到多处，改一处漏一处，用户会在隔离区
//   看到两种说法（这类"同一件事两种措辞"正是界面不可信的来源）。
static const char* kQuarReasonDefault = "落地前置捕获：高危目录 + 可疑载荷特征";

// ---------------------------------------------------------------------------
//  ★★ 2026-10-18：本地恶意库的入库门槛（唯一入口，调用点不得再写死 true）
// ---------------------------------------------------------------------------
//  历史实现是 `QuarantineLanded(..., bool autoAddToLocalDb, ...)`，4 个调用点里
//  3 个硬编码 `true`，包括**随机名落地启发式**那条 —— 于是误报被写进
//  local_malicious.txt，成为永久事实。实测后果：本机 69 条里 55 条是 PortableGit
//  工具（bash/wc/grep/sort.exe）。
//
//  为什么这件事在"给实时链路接 localmal 投票"之前必须修：localmal 命中的语义是
//  **字节同一性 = 铁证**。库里有脏条目，接上投票就等于把误报升级成秒杀。
//  ⇒ 先修门槛，再接投票，顺序不能反。
//
//  判据本体在 localmal_policy.cpp（可单测），这里只负责落一行日志，
//  让"为什么这条进了库 / 为什么没进"在 guard.log 里查得到。
static bool AutoAddLocalDb(sf::EngineId eng, bool sandboxStrong, const std::string& path) {
    std::string why;
    const bool ok = sf::localmal::ShouldAutoAdd(eng, sandboxStrong, &why);
    const char* id = sf::EngineIdStr(eng);
    sf::LogDbg(std::string("[localmal] ") + (ok ? "★入库" : "不入库") +
               "｜引擎=" + (id[0] ? id : "未标记") + "｜" + why + "｜" + path);
    return ok;
}


static std::string QuarantineLanded(const std::string& path,
                                    const std::string& reason = kQuarReasonDefault,
                                    // ★ 默认 false：漏传 = 不入库（安全侧）。
                                    //   调用点必须显式用 AutoAddLocalDb(eng, strong, path)。
                                    bool autoAddToLocalDb = false,
                                    sf::EngineId eng = sf::EngineId::Unknown,
                                    const char* rule = nullptr) {
    std::wstring dir = QuarantineDirW();
    CreateDirectoryW(dir.c_str(), nullptr);
    // ★ 锁 1：先硬化容器。放在建文件之前 —— 否则文件会带着继承 ACE 被创建出来。
    HardenQuarantineDir(dir);

    std::string id = NewUndoId();
    // ★ 本地恶意库：隔离前先取**原始文件** SHA-256（用于高危隔离自动入库，独立于云库）
    std::string localSha;
    sf::pehash::FileSha256(path, localSha);
    // 同名碰撞：id 带时间与自增位，冲突时简单放弃（概率可忽略）
    std::wstring dst = dir + L"\\l_" + std::wstring(id.begin(), id.end()) + L".qtn";
    int needed = MultiByteToWideChar(CP_UTF8, 0, path.c_str(), -1, nullptr, 0);
    std::wstring wsrc(needed > 0 ? needed - 1 : 0, L'\0');
    if (needed > 1) MultiByteToWideChar(CP_UTF8, 0, path.c_str(), -1, &wsrc[0], needed);
    if (!MoveFileW(wsrc.c_str(), dst.c_str())) return "";

    // ★ 锁 3（2026-09-26 可逆编码改造，银泊方案）：Move 之后对副本做**可逆编码**
    //   （整文件 XOR 每文件随机密钥），不再不可逆破坏。旧抹头/覆 0 会把「撤销
    //   还原」变成还原出一个坏文件（实测 NOBELIUM.zip 还原后 7-Zip 打不开）。
    //   编码后防御目的等效（加载器拒绝 + 脚本宿主读到乱码 + 压缩包打不开），
    //   而撤销从此真正可用 —— 台账记下密钥/原始哈希/原始大小，还原按记录逆变换。
    //   编码失败才退回旧破坏路径（有总比没有强），state 相应降档如实告知。
    std::string encKey, origSha16, origSizeS;
    {
        // 编码前先取原始指纹（还原对账凭证；超限/失败则留空，还原时不做哈希校验）
        std::string dstU8;
        {
            int n = WideCharToMultiByte(CP_UTF8, 0, dst.c_str(), -1, nullptr, 0, nullptr, nullptr);
            if (n > 1) { dstU8.resize(n - 1);
                         WideCharToMultiByte(CP_UTF8, 0, dst.c_str(), -1, &dstU8[0], n, nullptr, nullptr); }
        }
        uint64_t osize = 0;
        std::string shaFull;
        if (sf::pehash::FileSha256Cached(dstU8, shaFull, &osize)) {
            origSha16 = shaFull.substr(0, 16);
            origSizeS = std::to_string(osize);
        }
    }
    unsigned char qk[32];
    bool encoded = false;
    if (GenQuarKeyHex(encKey) && QuarKeyHexToBytes(encKey, qk) &&
        XorQuarFileWithKey(dst, qk)) {
        encoded = true;
        sf::LogDbg("[quarantine] 已按随机密钥编码存储（可逆，撤销可完整还原）sha16=" +
                   (origSha16.empty() ? std::string("（超限未记）") : origSha16));
    } else {
        if (!StripExecutableHeader(dst)) {
            sf::LogDbg("[quarantine] ⚠ 警告：文件已隔离但未能去执行结构（ACL 仍生效）：" +
                       std::string(dst.begin(), dst.end()));
        }
    }
    // ★ 锁 2：文件级 ACL（编码之后设，避免 READONLY 属性挡住写入）
    HardenQuarantineFile(dst);

    std::lock_guard<std::mutex> lk(g_undoMtx);
    if (g_undoMap.size() > 64) g_undoMap.clear();
    UndoRec r; r.kind = 3; r.a = std::string(dst.begin(), dst.end()); r.b = path;
    g_undoMap[id] = r;

    // ★ 落盘索引：撤销记录只活到服务重启或 64 条，索引才是隔离区的"户口本"。
    //   state=4 表示「可逆编码存储」—— 还原按台账密钥解码后完整可用。
    AddQuarantineRecord(id, path, reason, encoded ? 4 : QuarantineStrippedState(dst),
                        encKey, origSha16, origSizeS,
                        sf::EngineIdStr(eng), rule ? rule : "");
    // ★ 高危隔离即入库：把样本 SHA-256 写入本地恶意库（独立 local\ 目录，云库更新不触达）
    //  ★★★ 2026-10-18 修正：这条注释从 10-03 就写着"仅高置信形态才入库"，
    //     但**代码没落实** —— 4 个调用点里 3 个直接传 `true`。现在门槛统一由
    //     `sf::localmal::ShouldAutoAdd()` 判定，调用点通过 AutoAddLocalDb() 传入。
    //     参数默认值也从 true 改成 **false**：将来新加的调用点"忘了传"不会
    //     静默入库，而是走安全的那一侧。
    if (!localSha.empty()) {
        if (autoAddToLocalDb) {
            sf::hashshare::AddLocalMaliciousSha256(localSha);
        } else {
            sf::LogDbg("[quarantine] 该结论不够格入本地恶意库（判据见 [localmal] 行）→ "
                       "只隔离，不入库 sha16=" + localSha.substr(0, 16));
        }
    }
    return id;
}


// ---------------------------------------------------------------------------
//  无结论（verdict=error）文件的用户决策 · 执行侧（2026-10-03 银泊裁定）
// ---------------------------------------------------------------------------
// 【三个动作，语义各不相同】
//   删掉    = 先进隔离区留底 → 再彻底删（"误删的代价是去隔离区捞回来"）
//   不删除  = 解锁放行 + 登记 observe 名单（此后行为可疑即自动升危）
//   知道了  = 不动作，**继续锁着**（用户看到了但没选 ⇒ 不替他做决定）
//   超时    = 等价于「删掉」，但日志里必须能区分是超时还是用户点的
//
// 【★ 关于"删原件不需要先解锁"——银泊指正后核实】
//   MakeHold 拿的是 GENERIC_READ + FILE_SHARE_DELETE，即"我允许别人删除它"。
//   所以删除从来不受封锁影响。**曾误记为「必须先 DropHold」，那是把删副本的
//   约束错记到了原件上**（副本确实要先关句柄，但副本不是处置对象）。
//   ⇒ 删前可以直接 QuarantineLanded 搬走：它走 MoveFileW，而 Move 需要
//     DELETE 访问 —— 我们恰好给了别人 DELETE 权限，所以**锁定期间照样搬得走**
//     （MakeHold 处注释已实测记录过这一点）。
//
// 【★ 隔离留底为什么必要】删除不可撤销。若程序判错（error 只说明"我们不知道"，
//   不说明"它有问题"），用户点完就永久没了。留底把不可撤销降级为"多一步"。
static void ErrHoldDeleteNow(const std::string& origPath, const char* whyTag) {
    // ★ 必须走 Utf8PathW：origPath 是 UTF-8，直接交给 GetFileAttributesW 会被
    //   按 ANSI 解释 → 中文路径下"文件不存在"恒为真 → 每次都走"视为已删除"分支
    //   → 用户点的「删掉」变成**什么都没做却报成功**（铁律 4 同族）。
    if (GetFileAttributesW(Utf8PathW(origPath).c_str()) == INVALID_FILE_ATTRIBUTES) {
        // 已被用户自己删掉 —— 视为达成目标，但必须留痕（不能静默当成功）
        LogDbg(std::string("[errhold] 文件已不存在，视为已删除：") + origPath +
               "（" + whyTag + "）");
        return;
    }
    // ① 先隔离留底（可撤销还原）。失败**不阻断删除**：
    //    用户已明确要求删除（银泊裁定），留底只是额外保险，
    //    保险失败不该把正事也拖掉 —— 但必须打日志说明"没留底成功"。
    const std::string qid = QuarantineLanded(
        origPath, "沙箱未测出结论：" + std::string(whyTag) + "（删除前留底）",
        // 沙箱这一次**没测出结论**（verdict=error/inconclusive）⇒ 必然不入库
        AutoAddLocalDb(sf::EngineId::Sandbox, /*sandboxStrong=*/false, origPath),
        sf::EngineId::Sandbox, "sandbox-inconclusive");
    if (qid.empty()) {
        LogDbg("[errhold] ★留底失败（隔离未成功），但仍按用户要求删除：" + origPath +
               " —— 此文件删除后**无法找回**");
    } else {
        LogDbg("[errhold] 已留底到隔离区 id=" + qid + "（可在隔离区还原）：" + origPath);
    }
    // ② 彻底删掉隔离区里的那份。隔离是中间态不是最终态 ——
    //    用户要的是删除，隔离区留一份就等于"没删干净"。
    if (!qid.empty()) {
        const std::string rep = QuarantineDelete(qid);
        LogDbg(std::string("[errhold] 隔离留底已清除（真正删除完成）：") + rep);
    }
    // ③ 副本目录：走公开的 ReleaseHold（先 CloseHandle 再清空目录）。
    //    **必须放在最后**：删原件不需要解锁，但清副本目录需要先关掉
    //    我们自己开着的句柄（否则那些文件仍被占用，删不掉）。
    //    ★ 2026-11-18：ReleaseHold 现在返回"是否真解除了封锁" —— 拿不到记录时
    //    原件句柄不会被关闭（文件仍被锁），这时必须如实说，别写"已放行"。
    if (!sandbox::ReleaseHold(origPath))
        LogDbg("[errhold] ★ 解除送检封锁失败（未找到对应记录）：" + origPath +
               " —— 原件可能仍处于锁定状态，需手动处理");
}

// 超时执行器（注入 errhold::SetTimeoutHandler）
static void OnErrHoldTimeout(const std::string& token, const std::string& origPath) {
    LogDbg("[errhold] ★★ 决策超时（用户未在 30 秒内选择）⇒ **自动删除**："
           + origPath + "（令牌 " + token.substr(0, 6) + "…）");
    ErrHoldDeleteNow(origPath, "决策超时自动删除");
    // ★★ 2026-11-25（银泊）：删完必须**主动回推结果卡**替换旧决策卡。
    //   以前这里删完就完了 —— 前端倒计时走到 0 只显示「已超时，服务端将自动删除」，
    //   之后永远不变，用户以为没删。真实时性要求服务端把结局推过去。
    sf::NotifyErrDecisionDone(origPath, "del");
}

// 用户点「不删除」：解锁 + 登记 observe
static void ErrHoldReleaseNow(const std::string& origPath) {
    // 银泊裁定「放行并持续监控其行为」：登记 observe 后，该文件再次启动且
    // 行为暴露可疑 ⇒ 判定层自动升为高危处置（e.observed 提权路径）。
    // 窗口取 3600 秒：比沙箱放行档的 600 秒长得多 —— 那一份是"刚验过所以盯一会"，
    // 这一份是"没验过但用户选择信任"，风险更高 ⇒ 盯更久。
    sf::ObserveAdd(origPath, 3600);
    // ★ 2026-11-18：只有**确实解除了封锁**才写"已解锁放行"。
    //   以前这里无条件写"已解锁放行"，而实际 ReleaseHold 可能什么都没做
    //   （查不到记录就直接返回）—— 用户看到"已放行"，文件却打不开。
    if (sandbox::ReleaseHold(origPath)) {
        LogDbg("[errhold] 用户选择不删除 ⇒ 已解锁放行 + 登记放行后监控（3600s）：" + origPath +
               "（该文件再次运行时若行为可疑，将自动升为高危处置）");
    } else {
        LogDbg("[errhold] 用户选择不删除，但**解除封锁失败**（未找到送检记录）：" + origPath +
               " —— 已登记放行后监控（3600s），但文件可能仍被锁定，需手动处理");
    }
    // ★★ 2026-11-25：放行也回推结果卡替换旧决策卡（与超时删除对称）。
    //   用户已明确选过，无论解锁成败都不能让决策卡继续挂着等点击。
    sf::NotifyErrDecisionDone(origPath, "release");
}


// 可疑自启动项自动移除：删除注册表值（原值记录在案，可撤销写回）。返回撤销 id。
static std::string RemoveAutorunValue(const std::string& loc) {
    // loc 格式（RegRunWatch collect 产出）："HKLM|path|valueName" / "HKCU|..." / "HKU|sid\path|name"
    size_t p1 = loc.find('|');
    size_t p2 = loc.rfind('|');
    if (p1 == std::string::npos || p2 == std::string::npos || p2 <= p1) return "";
    std::string hive = loc.substr(0, p1);
    std::string keyp = loc.substr(p1 + 1, p2 - p1 - 1);
    std::string name = loc.substr(p2 + 1);
    HKEY root = (hive == "HKLM") ? HKEY_LOCAL_MACHINE
              : (hive == "HKCU") ? HKEY_CURRENT_USER : HKEY_USERS;
    // 先读原值（撤销要用）
    char data[8192] = {0}; DWORD ds = sizeof(data) - 1, type = 0;
    std::string orig;
    {
        HKEY hk;
        if (RegOpenKeyExA(root, keyp.c_str(), 0, KEY_READ, &hk) == ERROR_SUCCESS) {
            if (RegQueryValueExA(hk, name.c_str(), nullptr, &type, (LPBYTE)data, &ds) == ERROR_SUCCESS)
                orig = std::string(data, ds ? ds - 1 : 0);
            RegCloseKey(hk);
        }
    }
    HKEY hk;
    if (RegOpenKeyExA(root, keyp.c_str(), 0, KEY_SET_VALUE, &hk) != ERROR_SUCCESS) return "";
    LSTATUS st = RegDeleteValueA(hk, name.c_str());
    RegCloseKey(hk);
    if (st != ERROR_SUCCESS) return "";
    std::string id = NewUndoId();
    std::lock_guard<std::mutex> lk(g_undoMtx);
    if (g_undoMap.size() > 64) g_undoMap.clear();
    UndoRec r; r.kind = 2; r.a = hive; r.b = keyp; r.c = name; r.d = orig;
    g_undoMap[id] = r;
    return id;
}

// 统一撤销入口：rollbackundo 管道命令按 token 前缀分发到这里/回滚引擎。
// 返回 report JSON（与 BuildUndoResultHtml 的解析格式对齐）。
// ===========================================================================
//  silvox 单文件打分（2026-11-18，银泊提出）
// ---------------------------------------------------------------------------
//  模型口径必须说清楚，否则每次都会混：
//     · Melix    = 西瓜训练的 PE 分类器（HSTREE01，10000 棵树，2568 维）
//     · Silvox   = **我们自己训练的**（SFM1 容器，1.4M 参数，2568 维，
//                  AUC 0.9947，阈值 0.9006 / 0.9779），自带独立引擎
//     · SFM1/proxy_v1.sfm = 48 维占位模型（**不是** silvox，也从未训练）
//  aiscore 问的是第三个，所以永远"无法打开模型文件"。
//  这里走 silvox 的独立引擎：慢（子进程 + 每次装载模型），但结论与训练侧严格一致。
// ===========================================================================
static std::string W2U8sv(const std::wstring& w) {
    if (w.empty()) return std::string();
    const int n = WideCharToMultiByte(CP_UTF8, 0, w.c_str(), (int)w.size(), nullptr, 0, nullptr, nullptr);
    if (n <= 0) return std::string();
    std::string s((size_t)n, '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.c_str(), (int)w.size(), &s[0], n, nullptr, nullptr);
    return s;
}
static std::wstring U82Wsv(const std::string& s) {
    if (s.empty()) return std::wstring();
    const int n = MultiByteToWideChar(CP_UTF8, 0, s.c_str(), (int)s.size(), nullptr, 0);
    if (n <= 0) return std::wstring();
    std::wstring w((size_t)n, L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.c_str(), (int)s.size(), &w[0], n);
    return w;
}
static bool FileExistsWsv(const std::wstring& p) {
    const DWORD a = GetFileAttributesW(p.c_str());
    return a != INVALID_FILE_ATTRIBUTES && !(a & FILE_ATTRIBUTE_DIRECTORY);
}

// 引擎定位顺序（先近后远）：exe 同级 silvox\ → exe 同级 → ProgramData 两处 → 开发目录
static std::string FindSilvoxEngine() {
    std::vector<std::wstring> cands;
    {
        wchar_t pb[MAX_PATH]{};
        const DWORD n = GetModuleFileNameW(nullptr, pb, MAX_PATH);
        if (n > 0) {
            std::wstring w(pb, n);
            const size_t sl = w.find_last_of(L"\\/");
            if (sl != std::wstring::npos) {
                w.resize(sl);
                cands.push_back(w + L"\\silvox\\silvox-engine.exe");
                cands.push_back(w + L"\\silvox-engine.exe");
            }
        }
    }
    wchar_t pd[MAX_PATH]{};
    if (GetEnvironmentVariableW(L"ProgramData", pd, MAX_PATH) > 0) {
        const std::wstring p(pd);
        cands.push_back(p + L"\\SilvoxSecurity\\silvox\\silvox-engine.exe");
        cands.push_back(p + L"\\SilvoxSecurity\\ai\\silvox-engine.exe");
    }
    cands.push_back(L"D:\\SilvoxSecurity\\engine_dist\\silvox-flash\\silvox-engine.exe");  // 开发期兜底
    for (const auto& c : cands) if (FileExistsWsv(c)) return W2U8sv(c);
    return std::string();
}

// 跑一次引擎拿一行 JSON。输出很小（单行 < 4KB），所以先等进程结束再读，
// 不会撞管道缓冲上限。超时 60 秒（引擎自带 20 秒单文件预算）。
static bool RunSilvoxEngine(const std::string& engineU8, const std::string& fileU8,
                           std::string* out, std::string* errOut, int* tookMs) {
    if (out) out->clear();
    if (errOut) errOut->clear();
    const ULONGLONG t0 = GetTickCount64();

    SECURITY_ATTRIBUTES sa{};
    sa.nLength = sizeof(sa);
    sa.lpSecurityDescriptor = nullptr;
    sa.bInheritHandle = TRUE;
    HANDLE rd = nullptr, wr = nullptr;
    if (!CreatePipe(&rd, &wr, &sa, 0)) {
        if (errOut) *errOut = "CreatePipe 失败 err=" + std::to_string(GetLastError());
        return false;
    }
    SetHandleInformation(rd, HANDLE_FLAG_INHERIT, 0);

    HANDLE nul = CreateFileW(L"NUL", GENERIC_READ,
                             FILE_SHARE_READ | FILE_SHARE_WRITE, &sa, OPEN_EXISTING, 0, nullptr);

    STARTUPINFOW si{};
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdInput = nul;
    si.hStdOutput = wr;
    si.hStdError = wr;

    std::wstring cmd = L"\"" + U82Wsv(engineU8) + L"\" \"" + U82Wsv(fileU8) + L"\"";
    std::vector<wchar_t> cb(cmd.begin(), cmd.end());
    cb.push_back(0);

    PROCESS_INFORMATION pi{};
    const BOOL ok = CreateProcessW(nullptr, cb.data(), nullptr, nullptr, TRUE,
                                   CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi);
    CloseHandle(wr);
    if (nul != INVALID_HANDLE_VALUE) CloseHandle(nul);
    if (!ok) {
        if (errOut) *errOut = "CreateProcess 失败 err=" + std::to_string(GetLastError());
        CloseHandle(rd);
        return false;
    }

    const DWORD w = WaitForSingleObject(pi.hProcess, 60000);
    if (w == WAIT_TIMEOUT) TerminateProcess(pi.hProcess, 1);

    std::string buf;
    char tmp[4096];
    DWORD got = 0;
    while (ReadFile(rd, tmp, sizeof(tmp), &got, nullptr) && got > 0) buf.append(tmp, got);
    CloseHandle(rd);

    DWORD code = 0;
    GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);

    if (tookMs) *tookMs = (int)(GetTickCount64() - t0);
    if (out) *out = buf;
    if (buf.empty() && errOut)
        *errOut = "引擎无输出（exit=" + std::to_string(code) + (w == WAIT_TIMEOUT ? "，超时被终止" : "") + "）";
    return !buf.empty();
}

static std::string UniversalUndo(const std::string& token) {
    if (token.size() == 10) {
        std::string kind = token.substr(0, 2);
        std::string id   = token.substr(2);
        if (kind == "10") {
            bool ok = boot::UndoIntercept(id);
            if (ok) LogDbg("[undo] 引导扇区拦截已撤销（token=" + token + "）");
            return std::string("{\"ok\":") + (ok ? "true" : "false") +
                   ",\"restored\":0,\"failed\":0,\"reason\":\"" +
                   (ok ? "引导记录已写回隔离副本，并重立基线。"
                       : "撤销失败：隔离副本不存在或写入被拒。") + "\"}";
        }
        if (kind == "20") {
            std::lock_guard<std::mutex> lk(g_undoMtx);
            auto it = g_undoMap.find(id);
            if (it == g_undoMap.end())
                return std::string("{\"ok\":false,\"restored\":0,\"failed\":0,\"reason\":\"记录已失效（服务重启后撤销窗口失效）。\"}");
            const UndoRec& r = it->second;
            HKEY root = (r.a == "HKLM") ? HKEY_LOCAL_MACHINE
                      : (r.a == "HKCU") ? HKEY_CURRENT_USER : HKEY_USERS;
            HKEY hk;
            bool ok = false;
            if (RegOpenKeyExA(root, r.b.c_str(), 0, KEY_SET_VALUE, &hk) == ERROR_SUCCESS) {
                ok = RegSetValueExA(hk, r.c.c_str(), 0, REG_SZ, (const BYTE*)r.d.c_str(),
                                    (DWORD)(r.d.size() + 1)) == ERROR_SUCCESS;
                RegCloseKey(hk);
            }
            if (ok) g_undoMap.erase(it);
            if (ok) LogDbg("[undo] 自启动项已撤销移除：" + r.a + "|" + r.b + "|" + r.c);
            return std::string("{\"ok\":") + (ok ? "true" : "false") +
                   ",\"restored\":0,\"failed\":0,\"reason\":\"" +
                   (ok ? "自启动项已写回注册表。"
                       : "写回注册表失败（权限不足或键已失效）。") + "\"}";
        }
        if (kind == "30") {
            std::lock_guard<std::mutex> lk(g_undoMtx);
            auto it = g_undoMap.find(id);
            if (it == g_undoMap.end())
                return std::string("{\"ok\":false,\"restored\":0,\"failed\":0,\"reason\":\"隔离记录已失效。\"}");
            const UndoRec& r = it->second;
            int w1 = MultiByteToWideChar(CP_UTF8, 0, r.a.c_str(), -1, nullptr, 0);
            std::wstring wsrc(w1 > 0 ? w1 - 1 : 0, L'\0');
            if (w1 > 1) MultiByteToWideChar(CP_UTF8, 0, r.a.c_str(), -1, &wsrc[0], w1);
            int w2 = MultiByteToWideChar(CP_UTF8, 0, r.b.c_str(), -1, nullptr, 0);
            std::wstring wdst(w2 > 0 ? w2 - 1 : 0, L'\0');
            if (w2 > 1) MultiByteToWideChar(CP_UTF8, 0, r.b.c_str(), -1, &wdst[0], w2);
            // 还原前先放开 ACL：文件被设成 Deny Everyone + READONLY，
            // 不先解除就 MoveFileW 不出来（读/移动权限都被自己的 Deny 挡掉）。
            {
                const wchar_t* sddl = L"D:PAI(A;;FA;;;SY)(A;;FA;;;BA)";
                PSECURITY_DESCRIPTOR sd = nullptr;
                if (ConvertStringSecurityDescriptorToSecurityDescriptorW(
                        sddl, SDDL_REVISION_1, &sd, nullptr)) {
                    SetFileSecurityW(wsrc.c_str(),
                                     DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION, sd);
                    LocalFree(sd);
                }
                SetFileAttributesW(wsrc.c_str(), FILE_ATTRIBUTE_NORMAL);
            }
            // ★★★ 2026-11-18 修复（实测撞出来的数据损坏级 bug）：
            //   隔离时我们 Move 进隔离区并做**整文件 XOR 编码**（state=4），
            //   但撤销路径当年只改了一半 —— 直接把 .qtn Move 回原位。
            //   ⇒ 用户拿回去的是**乱码文件**（不可运行、哈希全变），
            //     而界面还写「文件已移回原位，可正常使用」。
            //   实测：点一次「撤销隔离」，样本立刻变成不可执行的乱码。
            //   现在：按台账 keyHex 解码（XOR 自逆）→ 用 origSha16 对账 → 通过才移回；
            //   解码/校验失败 ⇒ **不移回**，隔离副本保留，如实报错（宁可不还，也不能还坏文件）。
            bool decoded = false;
            std::string decErr;
            {
                QuarEntry qe;
                bool haveEntry = false;
                {
                    std::lock_guard<std::mutex> lk2(g_qidxMtx);
                    LoadQuarantineIndexLocked();
                    for (const auto& e : g_qidx) {
                        if (e.id == id) { qe = e; haveEntry = true; break; }
                    }
                }
                if (haveEntry && qe.state == 4) {
                    unsigned char qk[32] = {0};
                    if (qe.keyHex.empty()) {
                        decErr = "台账缺少解码密钥（记录不完整），为避免还回坏文件，已保留隔离副本";
                    } else if (!QuarKeyHexToBytes(qe.keyHex, qk)) {
                        decErr = "台账密钥格式非法，已保留隔离副本";
                    } else if (!XorQuarFileWithKey(wsrc, qk)) {
                        decErr = "解码写入失败，已保留隔离副本";
                    } else {
                        // 对账：解码后必须与台账记录的原始哈希一致
                        int n = WideCharToMultiByte(CP_UTF8, 0, wsrc.c_str(), -1, nullptr, 0, nullptr, nullptr);
                        std::string wsrcU8;
                        if (n > 1) { wsrcU8.resize(n - 1);
                                     WideCharToMultiByte(CP_UTF8, 0, wsrc.c_str(), -1, &wsrcU8[0], n, nullptr, nullptr); }
                        std::string sha; uint64_t osz = 0;
                        const bool haveSha = sf::pehash::FileSha256Cached(wsrcU8, sha, &osz);
                        if (!qe.origSha16.empty() && haveSha && sha.substr(0, 16) == qe.origSha16) {
                            decoded = true;
                        } else if (qe.origSha16.empty() || !haveSha) {
                            // 无原始哈希可对账（超大样本超上限 / 老记录没记）→ 解码本身成功即放行，
                            // 但要在日志里留痕，便于事后核对。
                            decoded = true;
                            LogDbg("[undo] 解码完成但缺少原始哈希对账（size=" +
                                   std::to_string(osz) + "）：" + r.b);
                        } else {
                            decErr = "解码后哈希与台账不符，已保留隔离副本（宁可不还，也不能还坏文件）";
                        }
                    }
                    // 解码函数成功后会置只读，移回前清掉
                    SetFileAttributesW(wsrc.c_str(), FILE_ATTRIBUTE_NORMAL);
                } else if (!haveEntry) {
                    decErr = "台账里没有这条隔离记录，无法安全还原，已保留隔离副本";
                }
            }
            if (!decoded && decErr.empty()) decErr = "该记录不是可逆编码存储，未做还原处理";
            if (!decoded) {
                // ★ 不移回：隔离副本留在原处，用户可稍后重试或联系技术支持
                LogDbg("[undo] 撤销隔离失败（保留隔离副本，未移回）：" + r.b + " ｜ " + decErr);
                return std::string("{\"ok\":false,\"restored\":0,\"failed\":1,\"reason\":") +
                       sf::JsonString(decErr) + "}";
            }
            // 解码后再判定内容档位（此时文件已是原文，state=0 表示完整可运行）
            const int st = QuarantineStrippedState(wsrc);
            bool ok = MoveFileW(wsrc.c_str(), wdst.c_str()) != FALSE;
            if (ok) g_undoMap.erase(it);
            if (ok) {
                // ★★ P1-E：卡片上点「撤销我的处理」= 拿出**同一份**误报硬证据
                //   （与隔离区点「还原」等价）。两处都要记，否则统计会漏掉一半。
                NoteEngineUndo(EngineOfQuarantineId(id));
                // ★ 2026-11-18：落盘台账也要清掉这条 —— 否则界面会出现一条
                //   exists=false 的「孤儿记录」，让用户以为文件丢了。
                RemoveQuarantineRecord(id);
                LogDbg("[undo] 落地隔离已撤销，文件已按台账解密并移回原位：" + r.b);
            }
            std::string why;
            const bool destroyed = (st == 1 || st == 2);   // 内容已被破坏，还原后不可用
            if (!ok) {
                why = "移回失败：目标位置被占用或文件已失。";
            } else if (st == 1) {
                why = "文件已移回原位。注意：该文件在隔离时已被移除可执行结构（PE 头），"
                      "还原后**无法运行**，如需使用请重新获取原始文件。";
            } else if (st == 2) {
                why = "文件已移回原位。注意：该文件在隔离时内容已被清空，"
                      "还原后是空文件、**无法运行**，如需使用请重新获取原始文件。";
            } else if (st == 0) {
                why = decoded
                    ? "文件已移回原位，并已按台账解密还原（原始哈希校验通过），可正常使用。"
                    : "文件已移回原位，可正常使用。";
            } else {
                why = "文件已移回原位。该文件非可执行映像（脚本/数据），"
                      "还原后仍可能被其宿主程序解释执行，请谨慎打开。";
            }
            return std::string("{\"ok\":") + (ok ? "true" : "false") +
                   ",\"restored\":0,\"failed\":0,\"stripped\":" +
                   (destroyed ? "true" : "false") +
                   ",\"state\":" + std::to_string(st) +
                    ",\"reason\":" + sf::JsonString(why) + "}";
        }
        // ---- kind=40：持久化项（计划任务）----
        // 与 10/20/30 三类并列：撤销 = 把备份的计划任务 XML 写回 Tasks 目录。
        // ⚠️ 逐级重建父目录 —— CreateDirectoryA **不建父级**（隔离区还原踩过同一个坑）。
        if (kind == "40") {
            std::lock_guard<std::mutex> lk(g_undoMtx);
            auto it = g_undoMap.find(id);
            if (it == g_undoMap.end())
                return std::string("{\"ok\":false,\"restored\":0,\"failed\":0,"
                                   "\"reason\":\"持久化撤销记录已失效（服务重启后撤销窗口失效）。\"}");
            const UndoRec& r = it->second;
            if (r.a != "task")
                return std::string("{\"ok\":false,\"restored\":0,\"failed\":0,"
                                   "\"reason\":\"该类持久化项不支持自动撤销。\"}");
            const std::string root = TasksRootDir();
            if (root.empty())
                return std::string("{\"ok\":false,\"restored\":0,\"failed\":0,"
                                   "\"reason\":\"找不到系统计划任务目录。\"}");
            const std::string dst = root + "\\" + r.b;
            for (size_t i = root.size() + 1; i < dst.size(); ++i) {
                if (dst[i] != '\\') continue;
                CreateDirectoryA(dst.substr(0, i).c_str(), nullptr);
            }
            const bool ok = (CopyFileA(r.c.c_str(), dst.c_str(), FALSE) != FALSE);
            if (ok) g_undoMap.erase(it);
            if (ok) LogDbg("[undo] 计划任务已写回：" + r.b);
            return std::string("{\"ok\":") + (ok ? "true" : "false") +
                   ",\"restored\":0,\"failed\":0,\"reason\":" +
                   sf::JsonString(ok
                       ? "计划任务已写回（计划任务服务会在数秒内重新加载该任务）。"
                       : "写回失败：备份文件已丢失或目标目录权限不足。") + "}";
        }
    }
    return rb::UndoLastRollback(token);
}

// ---------------------------------------------------------------------------
//  MBR 告警回调（bootguard 监视线程内执行）：写 findings + 右下角弹专用卡。
//  弹卡去重：自动拦截卡弹一次就够（引导已恢复，用户可不理会）；被动告警
//  （无归因，等用户决定）30 分钟未处理重提一次，避免"弹一次就石沉大海"。
// ---------------------------------------------------------------------------
static std::mutex g_bootAlertMtx;
static bool       g_bootActive = false;
static ULONGLONG  g_bootLastTick = 0;

// ---------------------------------------------------------------------------
//  清除"引导告警活跃"标志（供 mod_boot 分体调用）
//
//  为什么做成函数而不是把 g_bootActive 暴露出去：
//  这个标志属于**服务层状态**（决定弹窗卡是否还要询问用户），不该让分体
//  直接摸全局变量。收敛成一个具名函数后，"谁能改它"在代码里是可检索的。
// ---------------------------------------------------------------------------
void ClearBootAlertActive() {
    std::lock_guard<std::mutex> lk(g_bootAlertMtx);
    g_bootActive = false;
}

static void OnBootAlert(const boot::BootAlert& al) {
    {
        std::lock_guard<std::mutex> lk(g_bootAlertMtx);
        if (g_bootActive) {
            if (al.autoHandled) return;                                   // 自动拦截不重复弹
            if (GetTickCount64() - g_bootLastTick < 30ull * 60 * 1000) return;
        }
        g_bootActive = true;
        g_bootLastTick = GetTickCount64();
    }
    std::string procName = al.procPath.empty() ? "" : sf::BaseName(al.procPath);
    std::string title, sub;
    if (al.autoHandled) {
        title = "已自动拦截 · 引导扇区修改";
        sub   = "「" + (procName.empty() ? "可疑程序" : procName) +
                "」正在修改系统引导扇区（MBR），已自动终止该进程" +
                (al.terminated ? "" : "（进程可能已退出）") +
                "并用基线恢复引导记录。若这是你亲手运行的磁盘/引导工具，可点「撤销拦截」还原。";
    } else {
        title = "引导扇区被修改";
        sub   = "检测到系统引导代码区（MBR）与安装基线不一致。若你近期没有安装系统或引导管理工具，"
                "这可能是 bootkit 正在建立开机持久化，建议「恢复引导」；磁盘工具的合法改动请选「信任此变更」。";
    }
    if (!al.cr.reason.empty()) sub += "\n" + al.cr.reason;
    SetLastAlertInfo(title, sub, procName, sf::EngineId::Boot);

    // ---- 行为链记录（弹窗「查看病毒行为图」的数据源）----
    //  引导扇区是链条的**最后一环**（终极持久化）。这条事实记进去后，
    //  行为图能把它和前面"落地 → 自启 → 进程行为"串成完整链条 ——
    //  而这正是旧弹窗看不到的东西（用户只看到"引导区被改了"）。
    trace::Record(trace::Kind::Boot,
                  procName.empty() ? "未知进程" : procName,
                  al.autoHandled
                      ? ("正在修改系统引导扇区（MBR），已自动终止该进程并用基线恢复引导记录"
                         + std::string(al.terminated ? "" : "（进程可能已自行退出）"))
                      : "系统引导代码区（MBR）与安装基线不一致，可能是 bootkit 建立的持久化",
                  al.procPath,
                  al.autoHandled ? ("10" + al.undoToken) : std::string(),
                  al.autoHandled, 200);

    {
        std::lock_guard<std::mutex> lk(g_resultMutex);
        AddEngineFinding(g_result, sf::EngineId::Boot, "mbr-mismatch", {"引导防护", "高", title, sub + "\n" + al.procPath,
                                     procName, al.procPath});
        g_result.status = "infected";
        if (g_result.score < 200) g_result.score = 200;
        g_result.timestamp = NowStr();
    }
    // token 前缀 "10"（hex），NotifyAnomaly 的 [0-9a-f] 过滤可原样放行
    sf::NotifyAnomaly("infected", "mbr",
                      al.autoHandled ? ("10" + al.undoToken) : std::string(),
                      al.autoHandled);
}

// 快扫节奏的 MBR 兜底校验：监视线程意外退出或错过边沿时，
// 仍保证"最多 3 分钟必有人看一次引导扇区"。
static void BootScanTick() {
    boot::CheckResult cr = boot::CheckNow();
    if (cr.status != 1) return;
    boot::BootAlert a;
    a.cr = cr;
    OnBootAlert(a);   // 被动告警路径（无归因，弹询问卡）
}

// ---------------------------------------------------------------------------
//  压缩包落地命中回调（2026-09-22，在 packscan 的消费者线程上执行）
//
//  为什么需要它：probe.cpp 早已具备完整的递归解包 + 逐层内容判定能力，
//  但那套能力过去**只在用户手动右键查杀时**才被调用。压缩包落到磁盘那一刻，
//  落地捕获（LandedAlertWatch）的 QuickProbeExecutable 只认 PE/脚本，
//  `.zip` 到那一行就 return 0 —— 于是「下载了一个恶意压缩包」在实时防护里
//  是完全静默的。本回调把那套能力接到实时链上。
//
//  处置对象是**归档本体**：包内文件还没落地，隔离包即阻断整条链。
//  隔离走 QuarantineLanded（与落地载荷同一条链，含四道锁 + 索引落盘 + 可撤销）。
//
//  ⚠️ 本函数运行在 packscan 的消费者线程上，**不在** 5 秒轮询的实时路径里 ——
//     所以这里可以放心做隔离这类耗时动作，不会拖慢后续落地事件。
// ---------------------------------------------------------------------------
static void OnPackHit(const std::string& path, int level,
                      const std::string& title, const std::string& detail) {
    if (path.empty()) return;

    // ★ 2026-10-14：顺带把 reason 改对 —— 这里原本用的是默认值
    //   「落地前置捕获：高危目录 + 可疑载荷特征」，而本函数是**压缩包**命中
    //   ⇒ 用户在隔离区看到的是另一件事的说明（界面上的假话，虽小但是假话）。
    std::string quarantineId = QuarantineLanded(
        path, "压缩包检测：解包后发现高危文件",
        // 压缩包检测：结论来自"解包后递归判定"，内层引擎没透传到这里 ⇒ 保守不入库
        AutoAddLocalDb(sf::EngineId::PackScan, /*sandboxStrong=*/false, path),
        sf::EngineId::PackScan, "archive-malware");
    boot::NoteSuspicion(0, path);

    std::string sub = title.empty() ? std::string("压缩包内含高危文件") : title;
    if (!quarantineId.empty()) {
        SweepDerivativesFor(path, "pack");
        sub += "\n已隔离该压缩包（误判可在卡片上点「撤销」移回原位）。";
    } else {
        sub += "\n自动隔离失败（文件被占用或权限不足），请手动处理。";
    }

    {
        std::lock_guard<std::mutex> lk(g_resultMutex);
        bool dup = false;
        for (const auto& f : g_result.findings) if (f.path == path) { dup = true; break; }
        if (!dup)
            AddEngineFinding(g_result, sf::EngineId::PackScan, "archive-malware", { "压缩包检测", "高",
                                          "压缩包内含高危文件",
                                          sub + "\n" + path,
                                          sf::BaseName(path), path });
        g_result.status = "infected";
        if (g_result.score < 200) g_result.score = 200;
        g_result.timestamp = NowStr();
    }

    // 行为链：压缩包落地是投递链的**起点**（"下载 → 落盘"），比包内文件落地更早
    trace::Record(trace::Kind::Landed, sf::BaseName(path),
                  "压缩包落地即检出内含高危文件：" + sub,
                  path, quarantineId.empty() ? std::string() : ("30" + quarantineId),
                  true, 200);

    SetLastAlertInfo("压缩包已拦截",
                     "「" + sf::BaseName(path) + "」" + sub,
                     sf::BaseName(path), sf::EngineId::PackScan);

    if (!quarantineId.empty())
        sf::NotifyAnomaly("infected", "landed", "30" + quarantineId, true);
    else
        sf::NotifyAnomaly("infected");

    LogDbg("[packscan] 命中已处置 level=" + std::to_string(level) + " " + path +
           (quarantineId.empty() ? " [隔离失败]" : " [已隔离]"));
}

// ===========================================================================
//  沙箱送检结果回调（2026-09-27 新增）—— 在**沙箱消费线程**上调用
// ===========================================================================
//  【它补的是哪一段断链】
//    沙箱模块自己会把结果推给界面卡片（NotifySandboxResult），但**判定链
//    看不到它**。于是会出现一种最难被发现的半通故障：
//        卡片告诉用户"这是恶意样本"，而那个文件仍然躺在磁盘上可以双击运行
//        —— 判定发生了，处置没发生，两边都以为对方在做。
//    本回调就是把"判定"接上"处置"的那根线（同型先例：packscan 的
//    level>=2 若不回调 OnPackHit，压缩包被扫出高危也只是一个数字）。
//
//  【口径（银泊 2026-09-27 拍板）】
//    送检来源 = 落地捕获的 lv==1 旁证档（静态初筛判"拿不准"的那批）
//    处置权限 = 报告 + **malicious 一律自动隔离**；其余四档只出报告
//
//  【★ 为什么隔离的是"原始样本"，不是 box 内的落地物】
//    box 内的落地物是样本**释放出来的衍生物**，随一次性 box 一起销毁，留着无用。
//    真正有威胁的是**用户磁盘上那个原始样本** —— 它才是能被双击执行、
//    能被下次开机再拉起的东西。所以这里 quarantine 的是 rep.file。
//
//  【★ 为什么 malicious 才动手，suspicious 不】
//    与 lv>=2 才隔离同一条纪律：**动作要能被解释**。malicious 有两个来源，
//    两者都够格动手且隔离可撤销：
//      (a) 沙箱内落地物命中**病毒库**（字节同一性，结论确凿）
//      (b) 行为分 ≥120（形态推定，结论是概率 —— 阈值本来就是照这个定的）
//    而 suspicious（60~119 分）只是"像"，不够格替用户决定，只记账不越权。
//
//  【★ 为什么必须先排除"我方产物"】
//    沙箱送检会把压缩包解压到 %TEMP%\SilvoxSandbox\，那些是**我们自己造的**
//    临时文件。若无条件对 rep.file 动手，就可能把自家临时解压物隔离掉
//    （隔离一个几秒后就要被删的副本，留下垃圾台账）；更糟的是自喂循环。
//    rollback.cpp 的 IsExcluded 已排除该前缀（落地捕获看不到它），这里再加
//    一道**独立**闸门 —— 两条链各自的入口都要自己把关，不能指望对方。
// ===========================================================================
static bool IsSandboxSampleAllowed(const std::string& path) {
    if (path.empty()) return false;
    std::string low = path;
    for (auto& c : low) if (c >= 'A' && c <= 'Z') c = (char)(c - 'A' + 'a');
    static const char* kDeny[] = {
        "\\programdata\\silverfoxguard\\",   // 自身数据目录（含隔离区、快照缓存）
        "\\programdata\\silvoxsecurity\\",   // 2026-11-26 新品牌数据目录
        "\\silvoxsandbox\\",              // 沙箱自己的临时解压目录
        "\\temp\\sf_stash\\",                // 部署脚本暂存区
        "\\temp\\samples\\",                 // 测试样本仓库
    };
    for (const char* d : kDeny)
        if (low.find(d) != std::string::npos) return false;
    // 文件必须还在（可能已被其它链路隔离/用户删除）
    DWORD a = GetFileAttributesA(path.c_str());
    if (a == INVALID_FILE_ATTRIBUTES) return false;
    if (a & FILE_ATTRIBUTE_DIRECTORY) return false;
    return true;
}

static void OnSandboxReport(const sf::sandbox::Report& rep) {
    if (rep.file.empty()) return;

    const std::string path = rep.file;
    const std::string name = sf::BaseName(path);
    const bool mal = (rep.verdict == "malicious");
    const bool sus = (rep.verdict == "suspicious");

    // ---- 放行档（clean / suspicious）进入「放行后监控」灰名单 ----
    //   这两档都是「没确认恶意、但也没完全信任」。真机运行时若暴露恶意行为
    //   （反沙箱逃逸），由实时防护判定层提权处置。监控窗口 600 秒，过期自动移出。
    //   malicious 不进名单（已被隔离，无需再盯）。
    //
    // ★★★ 2026-10-03 修正（真样本轮实测暴露）：原判据是 `if (!mal)`，
    //   那会把 **error / not_applicable 也一起塞进灰名单**。而 error 时刻
    //   文件正被我们**锁着**、等用户在决策卡上选「删掉 / 不删除」——
    //   它连"能不能运行"都还没定，**根本不在"放行"语义里**。
    //   后果是两条互斥结论同时成立（实测同一秒内两条日志都打了）：
    //       21:45:36.905 [sandbox] ★★ 维持封锁，处置权交回用户（令牌 3e7e6b…）
    //       21:45:37.113 [sandbox] 送检结论 error → 进入放行后监控灰名单（600s）
    //   ⇒ 卡片在问"删不删"，同时名单在准备"盯着它跑"。若用户随后选「不删除」，
    //     就会**叠加两个不同窗口的监控**（600s + 3600s），而日志会让人以为
    //     只有一份 —— 又一处「拿不到/做不了就静默降级」的错位。
    //   正确判据：**只有 clean / suspicious 才是"放行"**。
    //   error / not_applicable 由各自路径处理（error 走 errhold 决策，
    //   not_applicable 本来就无需观察）。
    const bool releaseable = (rep.verdict == "clean" || rep.verdict == "suspicious");
    if (releaseable) {
        sf::ObserveAdd(path, 600);
        LogDbg("[sandbox] 送检结论 " + rep.verdict + " → 进入放行后监控灰名单（600s）：" + path);
    }

    // ---- ① 只记日志的档位：不给用户添噪音，但必须在日志里留痕 ----
    //   error          = 沙箱流程本身出错，本次结果**不具参考价值**（≠干净）
    //   not_applicable = 观察根本不适用（零信息量）
    //   clean          = 看了没看出来（★ 不等于安全，逐字见 rep.summary）
    //   ★ 这三档都**不动手**、也**不写 finding**：它们不是"发现"，
    //     只是"这次没结论"。把它们写成 finding 会让扫描结果列表里塞满
    //     "未发现问题"这种零信息条目。
    if (!mal && !sus) {
        LogDbg("[sandbox] 送检结论 " + rep.verdict + "（不处置，仅监控）：" + path +
               (rep.err.empty() ? "" : " / " + rep.err));
        return;
    }

    // ---- ② 我方产物闸门 ----
    if (!IsSandboxSampleAllowed(path)) {
        LogDbg("[sandbox] ★送检结论 " + rep.verdict + " 但路径属我方产物或已不存在，"
               "不做处置：" + path);
        return;
    }

    std::string quarantineId;
    std::string detail = rep.summary;

    // ★ 2026-10-18 架构层：把沙箱（动态分析）的结论登记进仲裁表。
    //   沙箱是异步的，跑完时那个文件可能早已被判过/还没扫到 —— 所以不能"只在当场生效"，
    //   需要按路径留一条高权威意见，供扫描收尾的仲裁与实时链路查询。
    {
        const int lvSb  = (rep.verdict == "malicious") ? 2 : (rep.verdict == "suspicious" ? 1 : 0);
        const bool hardSb = (rep.verdict == "malicious");   // 动态分析判恶意 = 铁证（最高权威）
        sf::arb::RecordVerdict(path, lvSb, hardSb, rep.score,
                               rep.summary.empty() ? std::string("沙箱判定恶意") : rep.summary.substr(0, 160));
    }
    if (mal) {
        // ---- ③ 自动隔离原始样本 ----
        //  reason 会写进隔离区台账（用户点「撤销」时能看到"为什么被隔离"）
        quarantineId = QuarantineLanded(
            path,
            std::string("沙箱动态分析判定恶意：") + rep.verdict +
            (rep.hashHit ? "（沙箱内落地物命中病毒库）" : "（行为特征累计达恶意阈值）"),
            // 沙箱自己给的置信判定：只有 verdictStrong 才够格进永久库
            AutoAddLocalDb(sf::EngineId::Sandbox, rep.verdictStrong, path),
            sf::EngineId::Sandbox, rep.hashHit ? "sandbox-hash" : "sandbox-behavior");
        boot::NoteSuspicion(0, path);   // MBR 归因登记

        detail += quarantineId.empty()
            ? "\n自动隔离失败（文件被占用或权限不足），请手动处理。"
            : "\n已自动隔离该文件（先处置，误判可点「撤销」移回）。";
        if (!quarantineId.empty()) SweepDerivativesFor(path, "sandbox");
    }

    // ---- ④ 写扫描结果（findings）----
    //  ★ detail 必须带上沙箱的原始摘要：用户要能看出"这条结论是**跑出来的**，
    //    不是静态特征猜的"，否则无从判断该不该信。
    {
        std::lock_guard<std::mutex> lk(g_resultMutex);
        bool dup = false;
        for (const auto& f : g_result.findings) if (f.path == path) { dup = true; break; }
        if (!dup)
            AddEngineFinding(g_result, sf::EngineId::Sandbox, "sandbox-malicious", {
                "沙箱动态分析",
                mal ? "高" : "中",
                mal ? (rep.hashHit ? "沙箱检出已知恶意样本"
                                   : "沙箱检出恶意行为（行为推定）")
                    : "沙箱观察到可疑行为（建议人工确认）",
                detail + "\n" + path,
                name, path });
        if (mal) {
            g_result.status = "infected";
            if (g_result.score < 200) g_result.score = 200;
        }
        g_result.timestamp = NowStr();
    }

    LogDbg("[sandbox] 送检结论已处置：" + rep.verdict +
           " score=" + std::to_string(rep.score) +
           " hashHit=" + std::string(rep.hashHit ? "1" : "0") +
           (quarantineId.empty() ? "" : " [已隔离]") + " " + path);

    // ---- ⑤ 弹卡（仅恶意档：suspicious 不打扰用户，只进结果列表）----
    if (!mal) return;

    // ★★ 两类命中的口径必须分开（与落地捕获同一纪律）：
    //   库中命中 = **字节同一性**，结论确凿，用户动作只有一个：清掉；
    //   行为推定 = **形态可疑**，结论是概率，用户动作是"看一眼再决定"。
    //   混成一张卡，用户就分不出「确凿」与「疑似」，也就无从判断该不该点「撤销」
    //   —— 而把确凿样本恢复回去等于主动放行已知恶意。
    //   risk 值在三个地方有白名单/映射，这里**刻意复用既有值**（hashlanded / landed）
    //   而不新增，避免再引入一处"三副本不同步"的静默失效面：
    //     toast.cpp BuildHtml（WebView2 路径）
    //     toast-app/resources/app/main.js parseArgs（Electron 路径）
    //     toast-app/resources/app/index.html deriveFlags（Electron 渲染）
    const std::string riskKey = rep.hashHit ? "hashlanded" : "landed";
    SetLastAlertInfo(rep.hashHit ? "Silvox Security 安全网络发现已知的病毒文件"
                                 : "沙箱验证：恶意行为已自动隔离",
                     "「" + name + "」" + detail,
                     name, sf::EngineId::Sandbox);
    // ---- 行为链记录 ----
    //  ★ kind 刻意复用 Landed（不新增枚举值）：它记录的确实是「这个落地物
    //    后续被判定为恶意」这一事实，与既有 landed 节点是同一条链上的延续；
    //    而新增 Kind 要同步 trace.cpp 的 KindName/order 与两份 graph.html 的
    //    prio/typeClass —— 那是另一件事（行为图加独立节点），不该混在本次改动里。
    trace::Record(trace::Kind::Landed, name,
                  std::string("沙箱动态分析（") +
                    (rep.hashHit ? "库命中" : "行为推定") + "，用时 " +
                    std::to_string(rep.elapsedSec) + " 秒）判定恶意并自动隔离：" + detail,
                  path, quarantineId.empty() ? std::string() : ("30" + quarantineId),
                  !quarantineId.empty(), 200);

    if (!quarantineId.empty())
        sf::NotifyAnomaly("infected", riskKey, "30" + quarantineId, true);
    else
        sf::NotifyAnomaly("infected");   // 隔离失败 → 普通告警卡（清除威胁）
}

// =============================================================================
// ★★★ 危险命令闸门（2026-10-10）
//
//  这些命令会**改变系统状态或销毁证据**。管道 SDDL 是 Everyone 可读写、权限挡不住
//  （铁律 60）⇒ 只能在命令层拦。
//
//  触发事件：`trustadd` 原先**零鉴权**，而 AddNeverCleanDir 让该目录**永不进入任何
//  清除流程**（cleaner.cpp 有四处硬拦截：617/666/1156/1170）
//  ⇒ 修复前的信任区等于**一把谁都能开的免死金牌**。同一个错误还复制在
//  quardelete / rollbackdo / keyclear 等十余条命令上。
//
//  ★★ 位置纪律（我犯过一次）：必须定义在**使用点之前**，且闸门调用必须排在
//     **分体命令表之前**。第一次放在分体表之后 ⇒ mod_* 的四条清数据命令
//     （aiobclear / keyclear / auditapiclear / iowatchclear）全部绕过。
//
//  ★ 刻意**不含**只读命令（status / hashstat / guardcheck / syshealth / quarlist …）：
//     诊断能力对任何调用者开放，是排查问题的前提。
//  ★ 与 CallerIsTrustedGui 共用同一判据 —— 它已覆盖 `--gui` 跑在服务 EXE 里的
//     兜底界面（common.cpp）。
// ★★★ 2026-10-17 自身安全审计后的分级鉴权（此前是一刀切的 bool）
//
//  【为什么必须分级】
//    实测（普通权限 Python 客户端）：
//      · 普通进程**可以**连管道并发命令（发 status 能收到回包）
//      · 危险命令的鉴权是生效的（发 trustlist 回 not authorized）
//    ⇒ 所以"某条命令没被登记为危险"就等于**任何本地进程都能执行它**。
//    旧清单里漏了 `clean` —— 任何程序发 {"cmd":"clean"} 就能触发实际清除（杀进程/删文件/删服务）。
//
//  【为什么不能简单把 clean 塞进危险清单】
//    卡片宿主是 SilvoxToast.exe，不是 SilvoxGUI.exe，会被一刀切拒绝
//    ⇒ 卡片上的「清除」按钮失效（银泊 2026-10-17 报的"清除不了"正是这条）。
//
//  【两级语义】
//    Card  级：卡片上的动作（clean / probeclean / rollbackundo / errdecide / boot*）
//              ⇒ 允许 GUI **或** 同树的 SilvoxToast.exe
//    Admin 级：改信任区 / 开关 / 库 / 模型 / 删隔离区 / 驱动
//              ⇒ 只允许 GUI（卡片宿主绝不该有这些权力）
enum class DangerLevel { None = 0, Card = 1, Admin = 2 };

static DangerLevel DangerOf(const std::string& cmd) {
    // 卡片按钮能做的 -> Card（Note: 这些全部是"处置/撤销"，但仍然绕不过动作本身的 token 校验）
    static const char* kCard[] = {
        "clean", "probeclean",
        "rollbackundo",
        "errdecide",
        "bootrestore", "bootaccept",
    };
    // 硬权力 -> Admin
    static const char* kAdmin[] = {
        // 隔离区：删 / 清空 / 还原
        "quardelete", "quarclear", "quarrestore",
        // 勒索回滚：执行回滚 / 清回滚记录
        "rollbackdo", "rollbackclean",
        // 处置前备份：还原 / 清空 / 改目录
        "prebackuprestore", "prebackupclear", "prebackupdir",
        // 清数据 / 换引擎
        "aiobclear", "keyclear", "auditapiclear", "iowatchclear",
        "aimodelload", "hashreload", "libupdate",
        "sql", "dbcompact",
        // 信任区：能登记"永不进入清除流程"的目录
        "trustadd", "trustremove", "trustlist", "whitest",
        // 防护开关（能关掉防护 = 最大权力）
        "maint", "rtguard",
        // 驱动
        "drvarm", "drvdisarm", "drvallow", "drvclear",
        // 本地恶意库管理
        "localmallist", "localmalremove", "localmalclear",
        // 处置策略：能改"杀还是挂起"= 影响所有后续处置
        "setdisposition",
        // 系统修复：修复会直接改系统设置（UAC/防火墙/文件关联/启动项）
        "sysrepair",
        // 处置四档（B2）：
        //   · contain 只读（列挂起记录 + 当前策略）⇒ 公开，便于界面/排障读取
        //   · containresume 能恢复被挂起的进程（包括恶意进程）⇒ Admin
        //   · containtest 是验收工具 ⇒ 不在名单里，鉴权在命令内自己做
        //   （containresume 也不在此列：它需要与 containtest 同一把调试钥匙，见命令内鉴权）
    };

    for (const char* d : kCard)  if (cmd == d) return DangerLevel::Card;
    for (const char* d : kAdmin) if (cmd == d) return DangerLevel::Admin;
    return DangerLevel::None;
}

static const char* DangerName(DangerLevel l) {
    switch (l) {
        case DangerLevel::Card:  return "card";
        case DangerLevel::Admin: return "admin";
        default:                 return "none";
    }
}

// 返回 true = 已回包拒绝，本帧到此为止。
static bool RejectIfDangerous(HANDLE h, const std::string& cmd) {
    const DangerLevel lv = DangerOf(cmd);
    if (lv == DangerLevel::None) return false;          // 公开命令 → 放行

    // 分级放行：Admin 只要 GUI；Card 可接受 GUI 或卡片宿主
    const bool ok = (lv == DangerLevel::Admin) ? CallerIsTrustedGui(h)
                                               : CallerIsTrustedUi(h);
    if (ok) return false;

    LogDbg("[guard] 拒绝命令 " + cmd + "（级别=" + DangerName(lv) +
           "）：调用方非可信界面");
    WriteFramed(h, "{\"cmd\":\"" + cmd + "\",\"ok\":false,\"msg\":\"not authorized\"}");
    return true;
}

static void WINAPI ServiceMain(DWORD, LPWSTR*) {
    g_svcStatus.dwServiceType      = SERVICE_WIN32_OWN_PROCESS;
    g_svcStatus.dwCurrentState     = SERVICE_START_PENDING;
    g_svcStatus.dwControlsAccepted = SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN;
    g_svcStatus.dwWin32ExitCode    = 0;
    g_svcStatus.dwServiceSpecificExitCode = 0;
    g_svcStatus.dwCheckPoint = 0;
    g_svcStatus.dwWaitHint   = 3000;

    g_stopEvent = CreateEvent(NULL, TRUE, FALSE, NULL);
    g_svcHandle = RegisterServiceCtrlHandlerExW(SVC_NAME, HandlerEx, NULL);

    // ---- ★ 守护天数基准（2026-10-10 新增）----
    //  唯一置位点。GUI 总览的「守护天数」由它算出（口径见 common.h）。
    //  ★ 放在最前面：任何耗时初始化之前，保证 uptime 从服务真正开始工作算起，
    //    而不是从「初始化快结束时」算起（那会让用户看到的服务刚启动就显示已守护几天）。
    g_svcStartTick = GetTickCount64();
    if (!g_svcHandle) { if (g_stopEvent) CloseHandle(g_stopEvent); return; }

    g_svcStatus.dwCurrentState = SERVICE_RUNNING;
    SetServiceStatus(g_svcHandle, &g_svcStatus);

    // ---- ★ 清理过期的维护标记（2026-10-16，决策清单 S6）----
    //  必须早于 GuardThread / PipeServerThread：自保的几处判据（ApplySvcFailureActions 等）
    //  都读 MaintenanceActive()，而磁盘上留着过期标记会让「文件在」与「判据说已结束」
    //  两件事并存 —— 排障时第一反应必然是"自保还被关着"，与实际判据相反。
    //  只删**已过期**的；无 expire 字段的管理员手写长期标记不动（见 ClearExpiredMaintFlag 注释）。
    sf::ClearExpiredMaintFlag();

    // ---- ★ 崩溃留证（2026-10-03）：必须早于任何工作线程 ----
    //  无条件装未捕获异常过滤器。原因：崩溃现场的价值恰恰在于
    //  「出事那一刻你不会想到去开它」—— 要开关就会漏开 ⇒ 又一次静默失效。
    //  同时若发现上次的 crash-*.txt 会打一行日志（否则「服务莫名重启」永远查无对证）。
    sf::crashlog::Install();

    // ---- 无结论决策的执行器装配（2026-10-03）----
    //  必须在任何送检入队**之前**：errhold 到期时要靠它做「隔离留底 + 强删」，
    //  而那两样能力都在本文件（QuarantineLanded / QuarantineDelete）。
    //  漏装的后果不是「少一个功能」，而是「到期的文件被**无限期永久锁住**」
    //  （句柄是我们自己持有的，唯一解锁路径就是这个回调）—— 已立为硬要求。
    sf::errhold::SetTimeoutHandler(&OnErrHoldTimeout);

    // ---- ★ 2026-10-03 Windows 10 适配：先提权 + 打兼容性自检，再起任何线程 ----
    //
    //  ① 启用 SeDebugPrivilege（★ 本次最关键的一处修复）
    //     服务以 LocalSystem 运行，**默认持有但未启用** SeDebugPrivilege。
    //     未启用时 OpenProcess(PROCESS_TERMINATE) 对其它用户/受保护进程返回
    //     ERROR_ACCESS_DENIED ⇒ 我们的「已自动终止高危进程」永远失败，而日志只写
    //     「终止进程失败（权限不足或进程已退出）」—— **把权限问题伪装成进程已退出**，
    //     排障时会被带偏（实测 innoextract 事件里连续 5 次处置失败）。
    //     ★ 必须放在**所有工作线程启动之前**：处置发生在各线程里，
    //       线程令牌是进程级，进程级提权对已创建的线程同样生效，但顺序上先提权最干净。
    const bool dbgOk = sf::compat::EnableDebugPrivilege();
    if (!dbgOk) {
        LogDbg("[compat] ★★ SeDebugPrivilege 未启用 —— 高危进程自动终止将对受保护进程失败"
               "（日志会误报成「进程已退出」，排障注意）");
    }

    //  ② 兼容性自检：把「这台机器上哪几处不工作」变成日志里可读的事实，
    //     而不是等线上出问题再猜。Win10 与 Win11 的差异点集中在这里。
    LogDbg("[compat] " + sf::compat::CompatDiag());

    // 三个工作线程全部经 RunThreadGuard 包裹：任何异常/结构化异常都就地吞掉并记日志，
    // 绝不允许从线程逃逸出去把服务进程带走（旧架构的致命缺失，见 RunThreadGuard 注释）。
    std::thread guard([] { sf::RunThreadGuarded("guard", GuardThread); });
    std::thread pipe([] { sf::RunThreadGuarded("pipe", PipeServerThread); });
    std::thread evtsub([] { sf::RunThreadGuarded("evtsub", ProcessWatch); });   // ETW 优先，WMI 兜底
    std::thread regrun([] { sf::RunThreadGuarded("regrun", RegRunWatch); });
    // 落地捕获消费线程：把回滚引擎的"落盘初筛结果"接到进程判定链上
    // （银狐链条「下载→落盘→自启」的**第二步**就被捕获，早于进程创建事件）
    std::thread landed([] { sf::RunThreadGuarded("landed", LandedAlertWatch); });
    // 网络外联监听（第四个事件源）：银狐/VALLEYRAT/挖矿/银行木马的共同出口 ——
    // 「下载 → 落盘 → 自启」之后的「连出去想干什么」。只订阅 id=10（TCP 连接建立）。
    std::thread net([] { sf::RunThreadGuarded("net", NetWatch); });
    // 持久化面全覆盖（第五个事件源，2026-09-24）：计划任务 / 系统服务 / IFEO / WMI 订阅。
    // 虚拟机实战暴露：RegRunWatch 只盯 Run 键，而银狐现在更常用计划任务与服务 ——
    // 四条路径一条都不碰 Run 键，于是"持久化"这一环在实时防护里完全静默。
    std::thread persist([] { sf::RunThreadGuarded("persist", PersistWatch); });
    // ★ 文件/注册表写操作采集（第六个事件源，2026-09-25，银泊指示补订阅）。
    //   前五个事件源覆盖「进程出生 / 网络外联 / 目录出现新文件 / 引导扇区 / 持久化面」，
    //   唯独"文件被改写与被改名"从来没有看到过 —— 那正是勒索的画像动作，也是
    //   银狐载荷落地后改名/自删/写配置的那一段。本线程订阅 Kernel-File +
    //   Kernel-Registry 把这段补上（**只采集不处置**，处置判断留给后续模型与上层）。
    std::thread iowatch([] { sf::RunThreadGuarded("iowatch", IoWatch); });
    // ★ 跨进程注入 / 内存加载采集（第七个事件源，2026-09-30，preview4「功能做完整」）。
    //   此前"卡片之间做的事"——注入、进程镂空、跨进程终止、无文件加载——完全空白。
    //   本线程订阅 Microsoft-Windows-Kernel-Audit-API-Calls（GUID 本机实测确认；
    //   keyword=0 收 keyword=0 事件），补上这一盲区。只采集 + 与进程台账 join +
    //   评分层加权，不直接处置（自动终止链路待与银泊联调）。
    std::thread auditapi([] { sf::RunThreadGuarded("auditapi", ApiWatch); });
    // ★★ 进程资源监控（第八个事件源，2026-10-03）：**挖矿检测的最后一道兜底**。
    //   虚拟机真样本那一轮暴露的断链有四环，本线程补的是第四环 ——
    //   全工程此前**没有任何进程 CPU 监控**（GetProcessTimes 只在 sandbox.cpp 用过，
    //   且量的是沙箱自身进程）。挖矿的 CPU 高占用是最稳的特征：攻击者可以换矿池、
    //   改端口、用 HTTPS 隧道（让 IOC 与外联判据全部失效），但挖矿的本质是持续做
    //   哈希运算，**CPU 必然长期占用**，换不掉。
    //   判据要「持续」而非「瞬时」（正常程序高 CPU 是突发的，挖矿是持续的），
    //   且**高 CPU 只是旁证**，必须与进程自身可疑判定叠加才处置（resmon.cpp 内部把关）。
    std::thread resmonthr([] { sf::RunThreadGuarded("resmon", ResMonWatch); });

    // ---- 能力看门狗（2026-10-03，C1）----
    // 放在 resmon 之后：它要等各源起来才能有意义，但**不依赖任何一源成功**——
    // 恰恰是「某源没起来」时它才最该说话，所以不能挂在某源的成败上。
    std::thread guardcheckthr([] { sf::RunThreadGuarded("guardcheck", GuardCheckWatch); });

    // ---- MBR 引导扇区防护（2026-09-19 新增，银泊指示"要像正经杀软一样"）----
    // 基线加载/首建 → 注册告警回调 → 启动 5 秒级监视线程。
    // 监视线程发现引导代码区被改且近 10 分钟有可疑进程活动 → 自动终止 + 恢复引导 +
    // 弹卡（可撤销）；无归因 → 弹卡询问（恢复引导 / 信任此变更）。
    boot::SetStopEvent(g_stopEvent);
    boot::SetAlertCallback(&OnBootAlert);
    if (boot::Init()) boot::StartWatch();

    // ---- 勒索回滚引擎（对齐卡巴 System Watcher 的写前快照 + 回滚）----
    // 与扫描线程并行独立运行：扫描是"事后体检"（分钟级），回滚是"实时拦截"
    // （毫秒级），两者的时间尺度差三个数量级，必须分线程。
    rb::SetStopEvent(g_stopEvent);     // 让监控线程能随服务一起退出
    // 注入告警回调：引擎只管"判定 + 回滚"，展示（写扫描结果 + 弹窗）由服务层负责
    //
    // ---- 三层处置模型的上报端（详见 rollback.h 的说明）----
    //  高风险：引擎**已经**自动终止进程 + 自动回滚（不等用户确认 —— 勒索爆发时
    //          每等一秒就多一批文件被加密）。这里只把结果写进扫描结果并弹窗
    //          **告知**，同时标记"本次处置可撤销"——判定可能误伤（备份软件批量
    //          操作等），必须留反悔通道。
    //  可疑：引擎未动手，弹窗询问用户是否处理（前端走 rollbackdo 命令）。
    rb::SetDetectionCallback([](const rb::DetectionInfo& info) {
        bool highRisk = (info.risk == rb::Risk::High);
        bool didRollback = (info.restored > 0);   // 覆盖写是否真的发生过
        std::string detail;
        if (highRisk && info.autoHandled) {
            // ★ 2026-11-22：区分"终止"与"只回滚" —— 旧文案在未定位肇事进程时
            //   也写"已自动终止"，与同一条案卷里的"肇事进程未定位"自相矛盾。
            detail = info.trigger + "。" +
                     (info.terminated ? std::string("已自动终止进程并回滚恢复 ")
                                      : std::string("已回滚恢复（肇事进程未定位，未能终止）")) +
                     std::to_string(info.restored) + " 个文件";
            if (info.unrecoverable)
                detail += "，另有 " + std::to_string(info.unrecoverable) +
                          " 个文件因无可用快照未能恢复";
            detail += "。";
            if (info.undoable)
                detail += "若判断有误，可在右下角通知卡点「撤销我的处理」还原。";
        } else {
            detail = info.trigger + "。已拦截该操作，等待你确认是否还原文件。";
        }
        if (!info.processPath.empty())
            detail += "肇事进程：" + info.processPath + "（PID " + std::to_string(info.pid) + "）";
        {
            std::lock_guard<std::mutex> lk(g_resultMutex);
            std::string sev = info.unrecoverable ? "中" : "高";
            bool dup = false;
            for (const auto& f : g_result.findings)
                if (f.category == "勒索回滚") { dup = true; break; }
            if (!dup)
                AddEngineFinding(g_result, sf::EngineId::Rollback, "ransom-burst", { "勒索回滚", sev,
                                              highRisk ? "勒索行为已拦截并回滚" : "检测到疑似勒索操作",
                                              detail, info.processPath, info.processPath, 90 });
            // 无论是否已有一条，都置为异常状态 —— 勒索是**进行中的破坏**，
            // 不像普通可疑项可以留在"预警"档观察。
            g_result.status = "infected";
            if (g_result.score < 200) g_result.score = 200;
            g_result.timestamp = NowStr();
        }
        LogDbg("[rollback] 告警已上报: " + detail);
        // 弹窗参数：
        //   risk=high + 真的覆盖写过 → 带上撤销凭据，弹窗会渲染「撤销我的处理」按钮
        //   risk=high + 未覆盖写   → 无须撤销，只告知
        //   risk=suspect            → 弹窗询问用户是否处理
        //   rolling 标志：回滚动作会**写回**大批文件，扩展端在窗口期内看到的状态是
        //   "正在恢复中"；这里传出窗口剩余毫秒，让卡片上的说明与实际进度对得上，
        //   而不是弹窗刚出来就宣称"已恢复正常"（那是撤回报文与磁盘状态不一致的旧 bug）。
        {
            std::string riskStr = highRisk ? "high" : "suspect";
            std::string undo = (info.undoable && didRollback) ? info.undoToken : std::string();

            // ---- 行为链记录：回滚是链条的"处置"环节 ----
            //  拆成两条事实记录，因为它们在行为图上语义不同：
            //    · Key   —— 勒索前兆：检测到批量改写（用户需要知道"它想干什么"）
            //    · Rollback —— 已还原（用户需要知道"我们做了什么、有没有救回来"）
            //  只有真的发生过覆盖写（didRollback）才记 Rollback，否则图上会出现
            //  "已还原 0 个文件"这种自相矛盾的节点。
            std::string culprit = info.processPath.empty() ? std::string("未知进程")
                                                          : sf::BaseName(info.processPath);
            if (didRollback || highRisk) {
                trace::Record(trace::Kind::Key, culprit,
                              info.trigger + (highRisk ? "（已判定为勒索行为）"
                                                       : "（疑似批量改写，等待确认）"),
                              info.processPath, "", highRisk && info.autoHandled, 200);
            }
            if (didRollback) {
                std::string rdet = "已从快照还原 " + std::to_string(info.restored) + " 个文件";
                if (info.unrecoverable)
                    rdet += "，" + std::to_string(info.unrecoverable) +
                            " 个文件因无可用快照不可恢复（诚实上报）";
                else
                    rdet += "，无不可恢复文件";
                trace::Record(trace::Kind::Rollback, culprit, rdet,
                              info.processPath, info.undoable ? info.undoToken : std::string(),
                              true, 200);
            }

            // ★★ 2026-11-22（第二轮修复）：勒索判定 → 在 EDR 账本**开案卷**。
            //   第一轮只 Publish 了一条 ActionTaken 事件，实测银泊反馈"案卷还是空的"：
            //   账本的"案卷"只能由 OpenIncident 创建，单条事件只进事件流，
            //   消息中心"告警案卷"列表永远是空的。OpenIncident 内建同 pid 时间窗
            //   合并，所以连续判定（同一波攻击）只会得到一个案卷、detail 追加。
            //   pid=0（未定位肇事进程）也照开：至少让用户知道发生过一次勒索判定。
            {
                sf::edr::Incident inc;
                inc.atMs      = GetTickCount64();
                inc.pid       = info.pid;
                inc.image     = info.processPath;
                inc.threat    = "Ransom.Burst";
                inc.technique = "T1486";
                inc.detail    = info.trigger + "（涉及 " + std::to_string(info.victims) + " 个文件" +
                                (info.pid ? "" : "，肇事进程未定位") + "）";
                inc.level     = highRisk ? 2 : 1;
                inc.action    = highRisk ? sf::edr::Disposition::Terminate : sf::edr::Disposition::Log;
                inc.evidence.push_back("rollback:ransom-burst(" + std::to_string(highRisk ? 2 : 1) +
                                       ") " + info.trigger);
                inc.stages.push_back("T1486");
                inc.engineCount = 1;
                std::string rcode = sf::edr::OpenIncident(inc);

                std::string actDetail = info.restored > 0
                    ? ((info.terminated ? std::string("已终止肇事进程并回滚 ")
                                        : std::string("已回滚（未终止进程：归因未命中）")) +
                       std::to_string(info.restored) + " 个文件" +
                       (info.unrecoverable ? ("，" + std::to_string(info.unrecoverable) + " 个无快照不可恢复") : ""))
                    : (highRisk
                        ? (info.terminated ? "已终止肇事进程（无可回滚文件）"
                                           : "已判定为勒索行为（无可回滚文件，肇事进程未定位）")
                        : "等待用户确认");
                sf::edr::RecordAction(rcode, inc.action, actDetail);

                sf::edr::Event ev;
                ev.atMs   = GetTickCount64() + 1;
                ev.kind   = sf::edr::Kind::ActionTaken;
                ev.pid    = info.pid;
                ev.image  = info.processPath;
                ev.target = actDetail;
                ev.source = "rollback";
                sf::edr::Publish(ev);
            }

            NotifyAnomaly("infected", riskStr, undo, didRollback);
        }
    });
    rb::Start();

    // GPU 加速开关若已打开（注册表 gpu_scan=1），启动后自动把「特征地图」载入显存，
    // 与「打开开关即加载」保持一致（加载进度可经管道命令 gpuprog 查询）。
    if (compute::IsGpuEnabled()) compute::LoadMapAsync();

    // ---- 动态分析沙箱的结果出口（2026-09-27）----
    //  为什么在这里：处置回调 OnSandboxReport 需要服务层的 QuarantineLanded /
    //  SweepDerivativesFor / g_result / trace，这些不对外暴露 —— 与 packscan 同型。
    //
    //  ★★ 顺序有硬要求：必须在 mod::StartAll() **之前**注册。
    //     沙箱的消费线程正是由 StartAll 拉起的（分体 kModule_sandbox 的 Run）。
    //     回调晚一步就位，就存在"线程已开始取任务、sink 还是空"的窗口 ——
    //     落进那个窗口的报告会被**静默丢弃**，也就是本次要修的那种半通故障：
    //     判定做了、处置没做，两边都以为对方在做。
    //     与其论证"这个窗口只有几微秒"，不如让顺序本身没有歧义。
    //
    //  ★ 沙箱的消费线程由分体框架托管（RunThreadGuarded 双层兜底 + 停止时 join），
    //    所以这里只注册回调，**不 Start 线程**（与 packscan 的差别正在于此）。
    sandbox::SetSink(&OnSandboxReport);

    // ---- ★★★ EDR 事件推送（2026-11-15）----
    //  账本每有新案卷/新事件/新处置就叫一声，这里把它送进 2026-11-01 建好的
    //  订阅长连接（`{"cmd":"subscribe"}`），界面收到即渲染。
    //
    //  【为什么不再轮询】轮询"实时"必须靠缩短间隔换，而间隔越短 CPU 越贵：
    //    1.5 秒一次、每次几 KB 的 JSON 解析 + DOM 重建，空转也照跑。
    //    推送正好相反 —— 没事件就没有任何帧（只有 5 秒一帧 ping 用于发现断连），
    //    有事件则毫秒级到达。空转成本从"定时器 + 解析"降到 0。
    //
    //  【为什么先问 HasSubscribers】没人听的时候连 JSON 都不该构造。
    //    界面没开（只有托盘/浏览器扩展）是常态，此时这一句就是全部成本。
    //
    //  【不注册 = 完全回退】账本对 sink 只做一次原子读，没有它就跟改造前一模一样。
    //    真出问题删掉这三行即可，不需要动账本。
    sf::edr::SetSink([](const std::string& json) {
        if (!HasSubscribers()) return;
        BroadcastEvent(json);
    });

    // ---- ★★★ 内核驱动：加载决策 + 接线（2026-10-07）----
    //  为什么在这里：必须在 mod::StartAll() **之前** —— 分体一起来就会开始处理事件，
    //  而"这台机器到底该不该加载内核驱动"必须先有答案。
    //
    //  ★ DecideAndLoad() 做三件事：读驱动留下的遥测 → 判定（连续几次"加载了但没活下来"
    //    就放弃）→ 需要时写 `Disabled=1` 并**不加载**（转 ETW），否则调 FilterLoad 加载它。
    //    ★★ 决定权在主防这一侧（银泊 2026-10-07 裁定）：驱动只记录 + 执行。
    //       它自己拒绝加载时日志线程还没起，几乎无法留痕 —— 「它没触发」与
    //       「它坏了」在证据上会完全一样（铁律 57）。
    //  ★ Start() 只起心跳线程（5s 一次）；驱动有 30s 看门狗，超时它自己关闸 —— 那是设计。
    //  ★ 这里**不阻塞**：FilterLoad 很快，端口连通性由心跳线程持续验证；
    //    即便失败也只是"内核防护不生效"，绝不会让主防卡住。
    drv::DecideAndLoad();
    drv::Start();

    // ---- ★ 主干式架构：挂载全部分体（2026-09-22）----
    //  放在最后的原因：分体可能依赖上面已装配好的基础设施（回滚引擎、引导防护、
    //  显存地图）。StartAll 内部逐个 Init —— 某个分体初始化失败只跳过它自己，
    //  其余照常挂载（这是刻意的语义，见 module.h 约束 1）。
    {
        std::string issues = mod::SelfCheck();
        if (!issues.empty())
            LogDbg("[mod] ★ 自检发现问题（分体可能静默失效）：" + issues);
        mod::StartAll();
    }

    // ---- 压缩包落地深度检测（2026-09-22）----
    //  它刻意**不做成分体**：命中回调 OnPackHit 需要服务层的 QuarantineLanded /
    //  SweepDerivativesFor / trace 记录等内部能力，这些不对外暴露。
    //  即便做成"分体 + 由 service 注入回调"，service 仍要参与装配，收益为零、
    //  却多一层间接。它属于**服务层能力**，不是"可插拔检测模块"。
    //  分体的判据是"能否独立 Init/Run/Stop 且不依赖服务内部状态"—— 它不满足。
    packscan::SetSink(&OnPackHit);
    packscan::Start();

    WaitForSingleObject(g_stopEvent, INFINITE);
    if (guard.joinable()) guard.join();
    if (pipe.joinable()) pipe.join();
    if (evtsub.joinable()) evtsub.join();
    if (regrun.joinable()) regrun.join();
    if (landed.joinable()) landed.join();
    if (net.joinable()) net.join();
    if (persist.joinable()) persist.join();

    // ★★★ 内核驱动接线层**先**停：一断开端口，驱动侧的「掉线熔断」立刻把拦截闸门关掉
    //   （那是驱动两条 fail-safe 之一，留在内核里是刻意的：必须即时、且不依赖任何外部进程）。
    //   关闭流程的第一优先是"让防护尽快回到绝不拦截"，所以这一步不能排在后面等。
    drv::Stop();

    // 压缩包检测：先停止并 join 消费者线程（它可能正在解包，必须等在途任务收尾）
    packscan::Stop();

    // 服务停止：先停分体（逆序 join + Stop），再停回滚引擎与引导防护 ——
    // 分体可能持有引擎资源的引用，必须比引擎先停。
    mod::StopAll();

    // 服务停止：先停回滚引擎（保留已建立的快照，供下次启动继续使用），
    // 再释放显存中的地图与全部 GPU 资源
    rb::Stop();
    compute::UnloadMap();

    g_stopDone.store(true);        // ★ 关掉停止硬闸
    g_svcStatus.dwCurrentState = SERVICE_STOPPED;
    SetServiceStatus(g_svcHandle, &g_svcStatus);
}

void RunService() {
    // 进程级单实例：防止服务被重复拉起（重复实例会争抢命名管道）
    HANDLE hMutex = CreateMutexW(NULL, FALSE, L"Global\\SilvoxSecurityService");
    if (hMutex && GetLastError() == ERROR_ALREADY_EXISTS) {
        CloseHandle(hMutex);
        return;   // 已有实例在后台运行，直接退出
    }
    SERVICE_TABLE_ENTRYW table[] = {
        { (LPWSTR)SVC_NAME, (LPSERVICE_MAIN_FUNCTIONW)ServiceMain },
        { NULL, NULL }
    };
    StartServiceCtrlDispatcherW(table);
    if (hMutex) CloseHandle(hMutex);
}

// ---------------------------------------------------------------------------
//  守护循环（后台定期扫描）
//
//  ⚠️ 2026-09-18 架构修正（用户实测「每 3 分钟全盘扫描 + 弹窗」的真因）
//
//  旧实现：启动自检跑一次【快扫 + 全盘扫】，然后每 180 秒又跑一次【全盘扫】。
//  全盘扫一轮要遍历 10000+ 文件（含 GPU 深度内容扫描 200000 候选预算），单轮
//  实测 40~90 秒 —— 也就是说**一半以上的时间都在扫盘**，用户观感就是"它一直在扫"。
//
//  更糟的是：全盘扫恰好是 GPU 崩溃的触发点（nvwgf2umx.dll 0xC0000005）。崩了
//  → SCM 按 sc failure 策略 60 秒后重启 → 启动自检又立刻跑一遍快扫+全盘扫
//  → 又崩。用户看到的就是"每 3 分钟扫描一次 + 弹窗"，实际是崩溃重启循环。
//
//  新架构：**分层调度**——重活（全盘扫）降到 6 小时一次并与启动错开，轻活
//  （快扫：只看系统目录与可疑落点）保持 3 分钟一次。这样实时性不丢，CPU/IO
//  占用下降两个数量级，也把 GPU 崩溃的暴露面从"每 3 分钟一次"降到"每 6 小时一次"。
// ---------------------------------------------------------------------------
// 快扫间隔：只读进程/注册表/服务/计划任务快照，不遍历磁盘（实时性靠事件流，见下）
// ★★ 2026-11-27 由 3 分钟改为 10 分钟（银泊实测：每 3 分钟一轮，消息中心每轮都在
//   冒新条目、越积越多，且这一轮自身有可测的 CPU/IO 占用 —— 与"轻量化"直接冲突）。
//   为什么可以拉长：进程创建有 etwproc 实时订阅、文件与注册表变化有 iowatch 事件流，
//   真正的实时性靠事件驱动；这一轮只是**低频兜底**（事件流万一掉订阅时仍有人看着），
//   兜底没必要每 3 分钟做一次。
static const DWORD QUICK_SCAN_INTERVAL_MS = 600000;      // 10 分钟
// 全盘精扫间隔：遍历全盘可写目录，分钟级（完整性靠它）
static const DWORD FULL_SCAN_INTERVAL_MS  = 6 * 3600 * 1000;   // 6 小时
// 启动后延迟多久才做首轮全盘精扫：避开开机高峰，也让快扫先出结果
static const DWORD FULL_SCAN_STARTUP_DELAY_MS = 120000;  // 2 分钟

// ---- ★ 用户可见的「快速扫描」定时调度（2026-10-10 新增）----
//  为什么需要：以前只有「3 分钟轻量巡检（零磁盘遍历）」与「6 小时全盘扫」两档，
//  中间缺了一档 —— **按落地概率查高热区 + 新落地文件**。轻量巡检完全不碰磁盘，
//  所以「昨天下载了一个木马 exe 但没运行、没自启」这一类样本，除了等 6 小时全盘
//  之外没有任何中间频率会去看它。真实杀软的「每日快速扫描」正是补这一档。
//  取 4 小时：比全盘频繁（保证当天投毒的样本当天被发现），又比 3 分钟巡检省得多
//  （快速扫描要读文件内容，重活不能放 3 分钟）。
static const DWORD FAST_SCAN_INTERVAL_MS = 4 * 3600 * 1000;   // 4 小时
// 启动后先等一轮巡检与全盘过去，再开始快速扫描节奏（避免开机即三连扫）。
static const DWORD FAST_SCAN_STARTUP_DELAY_MS = 30 * 60 * 1000;  // 30 分钟

// 状态切换去重：仅当本次状态与上次通知状态不同才弹通知，避免每轮扫描刷屏。
// 首启若为 normal 不弹；之后任何切换（含由异常恢复正常）都弹一次。
//
// ⚠️ 双重去抖（2026-09-18 加固，用户实测「每 3 分钟弹一次」）：
//   ① 状态基线：g_lastToastStatus 跨轮次记忆，同状态不重复弹。
//   ② 升级即时 / 降级滞回：normal→warning/infected 立即弹（风险要马上告知）；
//      warning↔normal 这类「降级」必须连续 DEGRADE_CONFIRM 轮保持才认账并弹，
//      避免单个间歇性发现项（如短暂的高熵临时文件）让状态来回抖动、每轮都弹窗。
//
// ⚠️ 基线持久化（2026-09-18 新增，架构级修复）
//
// 旧实现把基线放在【进程内静态变量】里，服务一重启就清空 → 重启后第一轮扫描
// 必然被当成"新变化"而弹窗。这本身不算错（首启 normal 会跳过），但只要有任何
// 残留发现项（如桌面自建工具被标旁证），每次重启都会弹一次 —— 用户观感就是
// "它老是弹窗"。而服务重启是**常态**：SCM 故障恢复、安装更新、手动重启、
// 崩溃拉起都会触发。所以基线必须落盘。
//
// 落盘文件：<ProgramData>\SilvoxSecurity\toast_state.txt，单行纯文本存上一个
// 已通知过的状态。写入用原子替换（先写 .tmp 再 MoveFileEx）避免半截文件。
static std::string g_lastToastStatus;
static std::string g_pendingStatus;      // 待确认的降级目标状态（连续命中才认账）
static int         g_pendingCount = 0;
static const int   DEGRADE_CONFIRM = 2;  // 降级需连续保持的轮数

// ★★ 2026-11-25（银泊）：EDR 分级处置开关。
//  背景：现在实时链路「命中即 TerminateProcess」，是杀软思维而非 EDR ——
//  EDR 应该是检测到→记账→分级响应，确定性铁证才立即拦，评分/启发式只告警留证。
//  策略文件 <ProgramData>\SilvoxSecurity\edr_policy.txt：
//     tiered=1  （默认）铁证才自动处置；评分/单引擎命中只记录+告警+进 EDR 事件流
//     tiered=0  回退到旧行为：lv>=2 一律自动终止（可回滚闸门）
//  每次判定读一次（文件小、非热路径的处置分支才调），改策略无需重启服务。
static bool EdrTieredEnabled() {
    wchar_t base[MAX_PATH] = { 0 };
    std::wstring dir;
    if (SUCCEEDED(SHGetFolderPathW(nullptr, CSIDL_COMMON_APPDATA, nullptr, 0, base)) && base[0])
        dir = std::wstring(base) + L"\\SilvoxSecurity";
    else dir = L"C:\\ProgramData\\SilvoxSecurity";
    HANDLE h = CreateFileW((dir + L"\\edr_policy.txt").c_str(), GENERIC_READ,
                           FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
                           OPEN_EXISTING, 0, nullptr);
    if (h == INVALID_HANDLE_VALUE) return true;   // 默认：分级开启
    char buf[1024] = { 0 };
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
        // ★ 等号两边都可能有空格（tiered = 0），key/value 都要 trim ——
        //   自测实测：只 trim value 时 "tiered = 0" 会被当成非法值回退成"开启"，
        //   用户以为关了分级其实没关（静默失效）。
        const size_t eq = line.find('=');
        if (eq == std::string::npos) continue;
        std::string k = line.substr(0, eq);
        while (!k.empty() && (k.back() == ' ' || k.back() == '\t')) k.pop_back();
        while (!k.empty() && (k.front() == ' ' || k.front() == '\t')) k.erase(k.begin());
        if (k != "tiered") continue;
        std::string v = line.substr(eq + 1);
        while (!v.empty() && (v.front() == ' ' || v.front() == '\t')) v.erase(v.begin());
        while (!v.empty() && (v.back() == ' ' || v.back() == '\t')) v.pop_back();
        return !(v == "0" || v == "false" || v == "off");
    }
    return true;
}

static std::wstring ToastStatePathW() {
    wchar_t p[MAX_PATH] = { 0 };
    std::wstring dir;
    if (SUCCEEDED(SHGetFolderPathW(nullptr, CSIDL_COMMON_APPDATA, nullptr, 0, p)) && p[0])
        dir = std::wstring(p) + L"\\SilvoxSecurity";
    else dir = L"C:\\ProgramData\\SilvoxSecurity";
    CreateDirectoryW(dir.c_str(), nullptr);
    return dir + L"\\toast_state.txt";
}

static void SaveToastBaseline(const std::string& status) {
    std::wstring path = ToastStatePathW();
    std::wstring tmp  = path + L".tmp";
    HANDLE h = CreateFileW(tmp.c_str(), GENERIC_WRITE, 0, nullptr,
                           CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return;
    DWORD wn = 0;
    WriteFile(h, status.data(), (DWORD)status.size(), &wn, nullptr);
    CloseHandle(h);
    // 原子替换：避免读到写了一半的文件
    MoveFileExW(tmp.c_str(), path.c_str(), MOVEFILE_REPLACE_EXISTING);
}

static std::string LoadToastBaseline() {
    std::string s;
    HANDLE h = CreateFileW(ToastStatePathW().c_str(), GENERIC_READ, FILE_SHARE_READ,
                           nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return s;   // 首次运行：无基线
    char buf[64] = { 0 };
    DWORD got = 0;
    if (ReadFile(h, buf, sizeof(buf) - 1, &got, nullptr) && got > 0) s.assign(buf, got);
    CloseHandle(h);
    // 清掉可能的空白/换行
    while (!s.empty() && (s.back() == '\r' || s.back() == '\n' || s.back() == ' ')) s.pop_back();
    return s;
}

// 上一轮扫描的**时间戳**（用于判断"距离上次扫描过了多久"，决定重启后该不该补扫）。
// 存在同一文件里更省事，但为保持格式简单，单独记一个文件。
static std::wstring LastScanPathW() {
    wchar_t p[MAX_PATH] = { 0 };
    std::wstring dir;
    if (SUCCEEDED(SHGetFolderPathW(nullptr, CSIDL_COMMON_APPDATA, nullptr, 0, p)) && p[0])
        dir = std::wstring(p) + L"\\SilvoxSecurity";
    else dir = L"C:\\ProgramData\\SilvoxSecurity";
    CreateDirectoryW(dir.c_str(), nullptr);
    return dir + L"\\last_scan.txt";
}
static void SaveLastScanTime() {
    auto now = std::chrono::system_clock::now();
    long long sec = (long long)std::chrono::system_clock::to_time_t(now);
    std::string s = std::to_string(sec);
    std::wstring tmp = LastScanPathW() + L".tmp";
    HANDLE h = CreateFileW(tmp.c_str(), GENERIC_WRITE, 0, nullptr,
                           CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return;
    DWORD wn = 0;
    WriteFile(h, s.data(), (DWORD)s.size(), &wn, nullptr);
    CloseHandle(h);
    MoveFileExW(tmp.c_str(), LastScanPathW().c_str(), MOVEFILE_REPLACE_EXISTING);
}
static long long LoadLastScanTime() {
    HANDLE h = CreateFileW(LastScanPathW().c_str(), GENERIC_READ, FILE_SHARE_READ,
                           nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return 0;
    char buf[32] = { 0 };
    DWORD got = 0;
    long long v = 0;
    if (ReadFile(h, buf, sizeof(buf) - 1, &got, nullptr) && got > 0) v = _atoi64(buf);
    CloseHandle(h);
    return v;
}

// 是否为「降级」迁移（风险等级下降：infected→warning→normal）
static int RiskRank(const std::string& s) {
    if (s == "infected") return 2;
    if (s == "warning")  return 1;
    return 0;   // normal / 空
}

static void CheckAndNotify() {
    std::lock_guard<std::mutex> lk(g_resultMutex);
    if (g_result.status == g_lastToastStatus) {
        g_pendingStatus.clear();
        g_pendingCount = 0;
        LogDbg("[check] skip: status unchanged (" + g_result.status + ")");
        return;
    }
    // 复读卡防护（2026-09-19）：回滚引擎判定时**已经直弹过卡**（SetDetectionCallback
    // 里的 NotifyAnomaly），它写进 g_result 的 infected 状态若再被周期体检发现，
    // 就会对同一事件弹第二张「环境异常」卡。检测到当前异常来自引擎写入的
    // 「勒索回滚」发现项时，这里只同步基线、不再弹窗。
    bool fromLiveEngine = false;
    for (const auto& f : g_result.findings)
        if (f.category == "勒索回滚") { fromLiveEngine = true; break; }
    if (fromLiveEngine && g_result.status != "normal") {
        g_lastToastStatus = g_result.status;
        SaveToastBaseline(g_lastToastStatus);
        LogDbg("[check] skip: 异常状态来自回滚引擎实时处置（已弹过卡），仅同步基线");
        return;
    }
    const std::string prev = g_lastToastStatus;
    const bool isDowngrade = !prev.empty() &&
                             RiskRank(g_result.status) < RiskRank(prev);
    if (isDowngrade) {
        // 降级滞回：连续 DEGRADE_CONFIRM 轮看到同一目标状态才认账，
        // 期间只要回升（或又变了）就重置计数，不弹窗。
        if (g_pendingStatus == g_result.status) {
            ++g_pendingCount;
        } else {
            g_pendingStatus = g_result.status;
            g_pendingCount  = 1;
        }
        if (g_pendingCount < DEGRADE_CONFIRM) {
            LogDbg("[check] hold: downgrade pending " + prev + " -> " + g_result.status +
                   " (" + std::to_string(g_pendingCount) + "/" + std::to_string(DEGRADE_CONFIRM) + ")");
            return;
        }
    }
    g_pendingStatus.clear();
    g_pendingCount = 0;
    g_lastToastStatus = g_result.status;
    SaveToastBaseline(g_lastToastStatus);   // 落盘：服务重启后基线不丢
    if (prev.empty() && g_result.status == "normal") {
        LogDbg("[check] skip: first-run normal");
        return;   // 首启即正常：不打扰
    }
    LogDbg("[check] trigger toast: status=" + g_result.status + " score=" + std::to_string(g_result.score));
    sf::NotifyAnomaly(g_result.status);
}

// 只同步「上次已通知状态」而不弹窗。用于清除成功后立刻重扫的场景：
// 清理结果由发起方（弹窗卡片 / 扩展面板）自行呈现，不该再额外弹一次「环境已恢复正常」；
// 但若不同步基线，下一轮定时扫描又会把这次变化判成新变化而弹窗。
static void SyncLastToastStatus() {
    std::lock_guard<std::mutex> lk(g_resultMutex);
    g_lastToastStatus = g_result.status;
    SaveToastBaseline(g_lastToastStatus);
    LogDbg("[check] sync baseline: " + g_result.status);
}

// 清除报告 → JSON 片段（不含外层大括号，供并入扫描结果帧）
static std::string BuildCleanJson(const CleanReport& rep) {
    std::string s = "\"clean\":{";
    s += "\"requested\":" + std::to_string(rep.requested) + ",";
    s += "\"deleted\":"   + std::to_string(rep.deleted)   + ",";
    s += "\"deferred\":"  + std::to_string(rep.deferred)  + ",";
    s += "\"failed\":"    + std::to_string(rep.failed)    + ",";
    s += "\"skipped\":"   + std::to_string(rep.skipped)   + ",";
    s += "\"killed\":"    + std::to_string(rep.killed)    + ",";
    s += "\"extraDlls\":" + std::to_string(rep.extraDlls) + ",";
    s += "\"killedNames\":[";
    for (size_t i = 0; i < rep.killedNames.size(); ++i) {
        if (i) s += ",";
        s += JsonString(rep.killedNames[i]);
    }
    s += "],\"items\":[";
    for (size_t i = 0; i < rep.items.size(); ++i) {
        if (i) s += ",";
        s += "{\"path\":"   + JsonString(rep.items[i].path)   + ",";
        s += "\"action\":"  + JsonString(rep.items[i].action) + ",";
        s += "\"reason\":"  + JsonString(rep.items[i].reason) + "}";
    }
    s += "]}";
    return s;
}

// P3 主动防御：WMI 实时进程创建监听。银狐落地「发现即处置」——
// 用 __InstanceCreationEvent 订阅 Win32_Process 创建事件，对新进程走**双路判定**：
//   ① 文件启发式 QuickProbeExecutable(path)      —— 抓「随机名落地 / 可疑路径 / PE 异常」
//   ② 行为判定   sf::JudgeProcess(MakeEntityOfPid) —— 抓「命令行 / 父子链 / 白利用 / 注入」
// 任一命中即写 g_result.findings（扩展面板实时可见，无需等下一轮定时扫描）。
//
// ⚠️ 2026-09-19 增强（原实现只做 ①，检测面过窄）：
//   旧版仅取 ExecutablePath 调 QuickProbeExecutable，实测 `[real-time]` 命中 **0 次** ——
//   因为银狐的投递链特征是「正常名宿主进程 + 恶意命令行」（如
//   `mshta.exe javascript:...` / `rundll32.exe javascript:...` / `regsvr32.exe /s /u /i:http://...`），
//   或「Office/WPS 拉起 powershell」这类父子链异常 —— **ExecutablePath 永远是白文件**，
//   只看路径必然全漏。现补齐 CommandLine + ParentProcessId + 父子链三路输入。
// ---------------------------------------------------------------------------
//  ★ 病毒库点查（原 HashDbVerdict）已于 2026-09-27 提升为公共实现：
//        sf::hashverdict::MaliciousVerdict()  —— 见 hashverdict.h
//    为什么搬走：沙箱模块要对"沙箱内落地产物"做**同一套**判定。若各自实现一份，
//    两条链路的口径会**悄悄漂移** —— 出现"实时防护判恶意、沙箱判干净"这类
//    无法解释的不一致，且漂移不会有任何报错。本项目铁律：同一条判据只能有
//    一个实现（唯一推导入口）。返回值语义（0 = 无意见 ≠ 干净）见 hashverdict.h。
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
//  ★ 实时进程判定管线（2026-09-23 从 WmiSink 抽出，ETW / WMI 双路径共用）
// ---------------------------------------------------------------------------
//  ETW（首选，毫秒级）与 WMI（兜底，最多 3 秒延迟 + 60 秒重建盲窗）两条采集
//  路径最终都汇到这里，判定与处置口径完全一致：
//    文件启发式 → 行为判定（命令行/父子链/签名）→ 5 秒去抖 → 信誉门 → 分级处置。
//  pathHint：WMI 给完整路径；ETW 的 ImageFileName 只有文件名 —— 统一在开头
//  用 sf::MakeEntityOfPid(pid) 补齐（服务是 LocalSystem，可读绝大多数进程）。
/* ★★ 2026-11-15：延迟重判。ETW 的 ProcessStart 比进程实体更早触发
   （且该事件模板里**没有 CommandLine 字段**，只能读 PEB），那一拍
   OpenProcess 必然失败；同步重试 240ms 也不够 —— 实测样本 100% 读空
   ⇒ 判定 lv=0 ⇒ 实时防护看起来"像死了一样"。
   defer=1 表示这一轮是延迟补判，不再二次延迟（防递归）。 */
static void HandleNewProcess(unsigned long pid, const std::string& pathHint, int defer = 0) {
    // ---- ★ 实时防护总闸（2026-10-16，决策清单 P-7）----
    //  用户在 GUI 关掉「总防护」时，这道闸就是**唯一**让整条进程链路停下来的地方 ——
    //  ETW 订阅线程与 WMI 兜底线程都汇聚到本函数，这里 return 一次等于两条路全断。
    //  【为什么在这里而不在各 watch 线程里】线程级闸门要改三处，且漏一处就出现
    //    "关了防护却还在拦截"；函数级闸门只有一处，漏不掉。
    //  【必须留痕】关防护是用户主动行为，但"关了还在拦"是故障。首次命中打一行，
    //    之后按 1000 次采样打一行（轮询 30s 一次，全打会把日志刷爆）。
    if (sf::RealTimeGuardOff()) {
        static std::atomic<int> s_rtSkip{ 0 };
        if ((s_rtSkip.fetch_add(1) % 1000) == 0)
            LogDbg("[rtguard] 实时防护已关闭：进程事件不判定、不处置（累计跳过 " +
                   std::to_string(s_rtSkip.load()) + " 条）");
        return;
    }
    // ★★ 路径补齐 + 不静默丢弃（2026-09-23 修复「ETW 路径下样本跑完毫无反应」）
    //
    //  ETW 的 ProcessStart 在进程对象**刚创建**时触发，比 WMI（WITHIN 3 秒轮询）
    //  早得多 —— 此时镜像往往还没映射完，MakeEntityOfPid 可能拿不到 imagePath。
    //  旧实现「拿不到完整路径就 return」= 静默丢弃：样本 7 步全没反应、
    //  日志一行都不打（实测踩到，最难查的那种）。
    //
    //  现在两处改进：
    //   ① 短暂重试补齐（最多 5 次 × 40ms ≈ 160ms）——只对少数拿不到路径的事件生效，
    //      不会拖慢消费队列；
    //   ② 仍拿不到就用文件名继续走**行为判定**（命令行 / 父子链），
    //      只跳过依赖完整路径的两项（文件启发式、签名信誉门）。
    //  ★ 重试条件必须**同时看 imagePath 与 commandLine**（2026-09-23 二次修复）：
    //    ETW 事件在进程创建瞬间推送，两个字段就绪时刻不同 ——
    //    实测 `cmd /c "echo vssadmin delete shadows & ping …"` 时 imagePath 已就绪、
    //    而 commandLine 还是空 → 旧条件（只看 imagePath）当场跳出重试 →
    //    拿着空命令行去判定 → 规则全是"命令行子串匹配" → 一律 0 分 → 静默漏报。
    //  （现象：同一批样本里有的拦住有的漏，因为就绪时序随机。）
    sf::ProcEntity ent;
    for (int attempt = 0; attempt < 6; ++attempt) {   // 6 × 40ms ≈ 240ms 上限
        try { ent = sf::MakeEntityOfPid(pid); } catch (...) { sf::NoteSwallowed("service.cpp:2619"); }
        if (!ent.imagePath.empty() && !ent.commandLine.empty()) break;
        Sleep(40);
    }
    // ★★ 2026-10-02 路径归一化（根因修复，**勿删、勿"顺手简化"**）：
    //
    //   现象：反沙箱逃逸样本（fake_antisbx）经确认在**真机**上跑起来并暴露了行为
    //   （释放伪装副本 + 写 Run 键 + 拉起子进程），但主防**一行都没打** ——
    //   「放行后监控」（observe 灰名单升档）整条链死掉。
    //
    //   根因：ETW 的 `ImageName` 是 **NT 设备路径**（`\Device\HarddiskVolume2\Users\x\a.exe`），
    //   而全系统（iowatch 文件事件 / 沙箱报告 / 隔离区 / 放行后监控名单）统一用**盘符路径**。
    //   文件链路一直在 iowatch 里归一化，**进程链路从来没归一化过**（service.cpp 旧注释
    //   还写着"ETW 的 ImageFileName 只有文件名"，与实测不符 —— 实测给的是完整设备路径）。
    //   后果不是报错，而是**静默失效**：
    //     · `sf::ObserveHit` 是**精确匹配**，拿设备路径查盘符名单**永远查不中**
    //       ⇒ 放行后监控 100% 失效（这正是反沙箱逃逸能全身而退的原因）；
    //     · `havePath` 判据只看 `ent.imagePath`，于是 ETW 给出的**完整设备路径被当成
    //       "没拿到路径"** ⇒ 病毒库点查 / 文件启发式 / 新鲜度判定在**首选路径（ETW）下
    //       被整段跳过**（短命进程连路径都拿不到时更甚）。
    //
    //   修法：复用 iowatch 的**唯一实现**（`iowatch.h` 明确写着"也对外暴露，供上层复用"），
    //   对盘符路径**幂等**，不改变任何判定语义；并让 `havePath` 改判**归一化之后**的 p ——
    //   这使 ETW 与 WMI 两条路径的口径重新一致（本函数开头的设计契约就是"口径完全一致"）。
    //
    //   ★ 这已是"路径形态击穿判定"家族在本工程的**第三次**现身（前两次：rollback 的签名
    //     前缀比较、scanner 的 HasCatalogSignature）。共性：路径形态不一致 ⇒ 精确比较恒假
    //     ⇒ **不报错、只是静默不生效**。故此处加注释钉死，避免将来又被"简化"掉。
    ent.imagePath = sf::iowatch::NormalizeFilePath(ent.imagePath);
    std::string p = ent.imagePath.empty() ? sf::iowatch::NormalizeFilePath(pathHint)
                                          : ent.imagePath;
    if (p.empty()) return;                     // 连文件名都拿不到 → 放弃
    // havePath：归一化**之后**再判"是否真的拿到了完整路径"（含目录分隔符）。
    //   裸文件名（无 `\`）仍视为没有路径 → 保持"不凭文件名猜路径"的原有克制。
    const bool havePath = p.find('\\') != std::string::npos;

    /* ★ 命令行空 ⇒ 先丢后台 700ms 重判一次，不在这里下结论。
       并发上限 8：短命工具链（git 的 mv/bash/dumpbin）会连续触发，
       无上限会堆出成百上千个线程。超限就走原路径，宁可漏也不炸。 */
    static std::atomic<int> s_deferBusy{ 0 };
    if (ent.commandLine.empty() && defer == 0) {
        if (s_deferBusy.fetch_add(1) < 8) {
            try {
                std::thread([pid, pathHint] {
                    Sleep(700);
                    HandleNewProcess(pid, pathHint, 1);
                    s_deferBusy.fetch_sub(1);
                }).detach();
                return;                 // 本轮不下结论，等延迟那次
            } catch (...) {
                s_deferBusy.fetch_sub(1);
                sf::NoteSwallowed("service.cpp:defer-judge");
            }
        } else {
            s_deferBusy.fetch_sub(1);
        }
    }

    if (ent.commandLine.empty()) {
        // 拿不到命令行 → 所有「命令行子串」规则都无从判定，等于漏报。
        // 打节流日志（否则排查时是黑洞；这正是「样本跑完毫无反应」的真实原因之一）。
        //
        // ★ 2026-10-03 Win10 适配：补上 **读取策略号 + 累计计数**。
        //   cmdStrategy：0=完全失败 1=直读 PEB 命中 2=走 Ldr 链表兜底命中
        //   （2 也可能返回空 —— 走到了兜底但命令行仍不可得，属于布局差异）
        //   计数用于验收：「这台机器上命令行读取成功率是多少」必须可量化，
        //   否则「规则没生效」与「命令行没取到」永远分不清（铁律 41）。
        static std::atomic<int> s_noCmdLog{ 0 };
        static std::atomic<int> s_noCmdTotal{ 0 };
        const int n = s_noCmdTotal.fetch_add(1) + 1;
        if (s_noCmdLog.fetch_add(1) < 20)
            LogDbg("[real-time] 事件进程 " + std::to_string(pid) + " 命令行暂不可得（image=" +
                   pathHint + "，策略=" + std::to_string(ent.cmdStrategy) +
                   "）→ 无法做行为判定  [累计失败 " + std::to_string(n) + "]");
        else if (n % 500 == 0)
            // ★ 周期性汇总：命令行读取失败率是 Win10 适配的核心指标，
            //   静默只打前 20 条会让它变成看不见的黑洞。
            LogDbg("[real-time] ★命令行读取累计失败 " + std::to_string(n) +
                   " 次（最近一次 pid=" + std::to_string(pid) +
                   " 策略=" + std::to_string(ent.cmdStrategy) + "）");
    }

    if (!havePath) {
        // 诊断日志（节流前 20 条）：路径拿不到时不再静默 —— 否则排查时是黑洞
        static std::atomic<int> s_noPathLog{ 0 };
        if (s_noPathLog.fetch_add(1) < 20)
            LogDbg("[real-time] 事件进程 " + std::to_string(pid) +
                   " 路径暂不可得（image=" + pathHint + "）→ 仅走行为判定");
    }

        // ---- 判定结果汇总 ----
        int  lv     = 0;      // 0=正常 1=可疑 2=高危
        std::string sev, title, detail;
        std::string tag;
        // ★ 判定理由（2026-09-24）：此前只记 tag 不记理由，导致误报无法回溯 ——
        //   例如「tag=rat 但命令行与家族特征都不命中」时完全无从下手。
        std::string reason;
        // ★ 是否"硬规则命中"（behavior.cpp 的 v.hard）。
        // 只有硬规则命中才允许直接终止进程 —— 见下方终止段落的说明。
        bool hardHit = false;
        // ★ 2026-10-18（P3）灰区标记：行为判定说"证据不足、未定性"⇒ 上层转交沙箱。
        bool grayHit = false;
        // ★ ④ 落地档案是否命中（2026-09-24）：供「高危文件是否收进隔离区」判断 ——
        //   只有"确实是刚落地就被拉起"的文件才隔离，避免把用户的老程序搬走。
        bool landedHit = false;
        // ★★ 2026-10-18 架构层：实时链路的**意见收集**。
        //   改造前这里是"轮到谁就把 lv 往上抬一次"（`if (bc > lv) lv = bc;` 之类），
        //   于是「最终等级是几条判据叠出来的、谁主责」事后完全查不出来。
        //   现在每个判据**只投一条意见**，最后由 sf::arb::Arbitrate 统一定档并留痕。
        //   ★ 纪律：这里只收集，不在收集过程中改 lv —— 改 lv 只能由仲裁做。
        std::vector<sf::arb::Opinion> arbOps;

        // ★ 2026-10-18（P3）序列引擎：**先登记再判定**（顺序不能反 —— 先判定的话
        //   当前这条进程自身的事件还没进缓冲，"新父链"判据会漏掉自己）。
        //   它只写内存环形缓冲，无 I/O，成本可忽略。
        sf::seq::Note(pid, p, ent.parentImagePath);
        // ★ 影子模式（2026-09-25）：下面这两个原本是第 ④ 步块内的局部变量，
        //   现在提到这里 —— 因为投递 ObserveEvent 需要它们，而投递点在第 ④ 步**之后**。
        //   ⚠️ 不要为了"少两个变量"把它们又挪回块内：那样投递到的 softLanded* 会恒为 0/false，
        //      而特征 36~41 组（时间与落地）会静默退化成"没有落地旁证" —— 不报错、只是学错。
        int  slLv  = 0;
        bool slSys = false;
        // ★ 行为判定的原始分数（v.score）。此前只在块内用，现在要投递给影子模式 ——
        //   它是训练里的**对照基准**（AI 分数 vs 规则分数），丢了这条整个对照就没意义。
        int  vScore = 0;

        // ⓪ ★★ 病毒库点查（整文件 SHA-256 + imphash）—— **必须先跑**
        //    理由与返回值语义见 hashverdict.h（2026-09-27 已提升为公共实现）。一句话：
        //    它是"同一性"判定而非"相似性"推测，命中即定案，
        //    且命中后就没必要再花一次整文件深度学习判定（下面会跳过）。
        // ★ 2026-10-18：改用**带引擎归因**的版本 —— 云库(hash)与本地恶意库(localmal)
        //   都是铁证，但"谁判的"必须分开记（本地库是误报第一嫌疑，统计要靠它）。
        std::string hashWhy, hashEng;
        bool hashHit = false;
        if (havePath) {
            const sf::hashverdict::Hit hh = sf::hashverdict::MaliciousVerdictEx(p);
            hashHit = (hh.level >= 2);
            hashWhy = hh.why;
            hashEng = hh.engine;
        }
        // ★ 2026-11-29（开源构建）：第三方云查已整体移除。
        //   本构建里"字节同一性"铁证只来自本地特征库（hashdb）与本地恶意库（localmal）。

        // ① 文件启发式（随机名落地 / 可疑路径 / PE 形态）
        //    ★ 需要完整路径；只有文件名时跳过（否则会把 cmd.exe 这类正常名误判）
        int fileLv = hashHit ? 2 : (havePath ? QuickProbeExecutable(p) : 0);
        // ★ 2026-09-24：内容判定补位（消除与全盘扫描链路的判定口径差）。
        //   **只在文件"刚落地"时才跑** —— 完整引擎要读整文件（含递归解包），
        //   对每个新进程都跑会拖垮 ETW 消费线程。银狐的投毒节奏是"落盘后几秒
        //   内执行"，5 分钟窗口足以覆盖；而正常软件被启动时文件早已是老文件
        //   → 天然不触发。这道门同时把开销从"每进程"压到"每新文件"。
        std::string deepNote;
        if (fileLv == 0 && havePath && IsFreshlyCreated(p, 300)) {
            std::string dTitle; int dScore = 0;
            int dl = DeepProbeExecutable(p, &dTitle, &dScore);
            if (dl > fileLv) {
                fileLv = dl;
                deepNote = "内容判定命中：" + dTitle + "（" + std::to_string(dScore) + " 分）";
            }
        }
        if (fileLv > 0) {
            // ★ 2026-10-18：投意见（不再直接定档）
            {
                sf::arb::Opinion op;
                const bool locMal = (hashEng == "localmal");
                op.engine    = hashHit ? (hashEng.empty() ? "hash" : hashEng) : "heuristic";
                op.level     = fileLv;
                op.score     = hashHit ? (locMal ? 85 : 100) : (fileLv >= 2 ? 70 : 40);
                // ★★ 2026-10-18：**本地库已恢复为铁证**（此前一版刻意降级，见下）。
                //   【降级的原因（当时实测）】local_malicious.txt 69 条里有 31 条是
                //     Program Files\Git 下的工具（base64.exe / basename.exe / dd.exe…），
                //     全是"随机名落地启发式"当年自动入库留下的脏数据。那时若给 hard，
                //     用户每跑一次 Git 就会被判 2 档并隔离。
                //   【为什么现在能提回来】三件事都做完了：
                //     ① 入库门槛已修（`localmal_policy`）：只特征库族 / 沙箱强证据入库，
                //        Behavior/AI/PackScan/事件源一律不入库 ⇒ 不再新增脏条目；
                //     ② 存量脏数据已清（银泊点「清理工具链误报」：69 → 10，删掉 59 条
                //        Git 工具；剩下 10 条是**文件已不存在的僵尸条目**，永不命中）；
                //     ③ 死循环的另一个来源（"撤销后又被咬住"）也随①消失。
                //   ⇒ 现在 hard=true：本地库命中 = 字节同一性 = 铁证，可单独定 2 档。
                //   ★ 若以后本地库再被弄脏，**不要**直接改这里，先查 `localmal_policy`
                //     的入库判据 —— 降级 hard 只是止血，脏源不堵永远会复发。
                op.hard      = hashHit;                 // 字节同一性 = 铁证（云库 + 本地库）
                op.authority = hashHit ? 900 : 0;        // 特征库族 900 / 启发式 0
                op.tag       = hashHit ? (hashEng == "localmal" ? "localmal" : "hashdb") : "randname";
                op.why       = hashHit ? hashWhy : deepNote;
                // solo：随机名落地启发式是**单条弱信号**（本项目误报真凶），
                //       绝不给它单独定 2 档的权力；深挖内容命中则属于复合证据。
                op.solo      = (!hashHit && !deepNote.empty());
                arbOps.push_back(op);
            }
            lv    = fileLv;
            sev   = (fileLv >= 2) ? "高" : "中";
            if (hashHit) {
                // 病毒库命中：文案必须说清"是已知样本"，而不是"看起来可疑"——
                // 用户看到"可疑"会以为我们在猜，看到"已知恶意样本"才知道我们有据。
                // ★ 2026-10-18：本地库与云库分开说 —— 用户有权知道"这是我们本机
                //   自己记下来的"还是"云端下发的"，因为前者的可信度取决于本机历史，
                //   而且误报时可以自己删（GUI 有本地库管理）。
                //   ★ 本地库命中同样是铁证（字节同一性），文案可以说"拦截"；
                //     但仍要告诉用户"这是本机自己记的"，因为误报时他能自己删。
                const bool locMal2 = (hashEng == "localmal");
                tag    = locMal2 ? "localmal" : "hashdb";
                reason = hashWhy;
                if (locMal2) {
                    title  = "实时拦截本机库中登记的恶意文件";
                    detail = "进程 " + p + " 正在启动，" + hashWhy +
                             "。该文件与本机库中登记的样本字节一致，判定为已知恶意程序。"
                             "本地库由本机自动登记 + 人工管理组成；若确认是误报，"
                             "请在主界面「本地恶意库」里删除该条目。";
                } else {
                    title  = "实时拦截已知恶意文件";
                    detail = "进程 " + p + " 正在启动，" + hashWhy +
                             "。该文件与云端已收录样本字节一致，判定为已知恶意程序。";
                }
            } else {
                title = (fileLv >= 2) ? "实时发现随机名落地文件" : "实时发现疑似随机名落地文件（旁证）";
                detail = "进程 " + p + " 正在启动，命中随机名落地启发式" +
                         (fileLv >= 2 ? "（PE 形态异常/盘根）" : "（PE 正常）") + "，疑似银狐载荷被拉起。";
                if (!deepNote.empty()) {
                    title  = "实时拦截可疑载荷进程";
                    detail = "进程 " + p + " 正在启动，" + deepNote + "。";
                }
                tag = "heuristic";
            }
        }

        // ② 行为判定（命令行 / 父子链 / 白利用）—— 仅当 ① 未定档时补充，
        //    或 ① 只判「中危」而行为判定给出「高危」时升级。
        //    ★ 复用开头已查询到的 ent（旧实现在这里又查了一次，纯浪费）
        try {
            // ★★ 2026-10-03 修正：此处补路径归一化。**上一行注释说「传入的是已归一化的
            //   ent.imagePath」，而实际并非如此** —— 注释与代码不符，正好害我以为
            //   「三处调用点口径已一致、不用改」（又一次「读过了 ≠ 记住了」）。
            //
            //  【为什么必须在这里做，而不是在三处 ObserveHit 调用点】
            //    `ent.imagePath` 的来源有两个：
            //      ① `MakeEntityOfPid` → `ImagePathOfPid` → `QueryFullProcessImageNameW`
            //         返回的**本来就是盘符路径**（C:\...），不需要归一；
            //      ② 本行的兜底 `= p` —— 而 `p` 来自 **ETW 事件**，是**设备路径**
            //         （\Device\HarddiskVolume3\...）。
            //    灰名单里存的是盘符形态 ⇒ 拿设备路径去查**永远查不中** ⇒
            //    放行后监控在「命令行读不到、只能靠事件路径」的那批进程上 100% 失效。
            //  ⇒ 在**唯一的汇合点**归一一次，三处消费方自动一致（改三处 = 迟早漏一处）。
            if (ent.imagePath.empty()) ent.imagePath = sf::iowatch::NormalizeFilePath(p);
            else                        ent.imagePath = sf::iowatch::NormalizeFilePath(ent.imagePath);
            // ★ 2026-10-02：放行后监控打标 —— **必须留日志**。
            //   这一行此前是**静默**的，于是"没命中"与"命中了但没用上"在日志里
            //   长得一模一样，白排查两轮（铁律 38：日志正常 ≠ 功能生效）。
            //   打一行，一眼可辨。注意传入的是**已归一化**的 ent.imagePath
            //   —— 名单里存的是盘符形态，拿设备路径来查永远查不中。
            if (sf::ObserveHit(ent.imagePath)) {
                ent.observed = true;
                LogDbg("[observe] ★放行后监控命中（进程创建）：" + ent.imagePath);
            }
            sf::ProcVerdict v = sf::JudgeProcess(ent);
            // ★ 2026-10-18：行为判定同样只投意见（v.level/v.hard 由仲裁统一采纳）
            if (v.level > 0) {
                sf::arb::Opinion op;
                op.engine    = "behavior";
                op.level     = v.level;
                op.score     = v.score;
                op.hard      = v.hard;
                op.authority = 0;
                op.tag       = v.tag;
                op.why       = v.reason.size() > 120 ? v.reason.substr(0, 120) : v.reason;
                // solo：**硬规则**（确定性恶意语义，如 vssadmin delete shadows）
                //   或**放行后监控升级**（复合证据：沙箱初判放过 + 真机行为）
                //   才允许单独定案。其余单引擎一律最多 1 档。
                op.solo      = v.hard || v.escalate;
                arbOps.push_back(op);
            }
            /* ★★ 2026-11-17：系统进程伪装 —— 独立投一票（hard 铁证）。
               为什么单独一票而不是塞进 JudgeProcess：
                 · 它要读 PE 版本资源（有 IO），只有"文件名是系统进程"时才值得读；
                   放进 JudgeProcess 会让每个进程都读一次文件。
                 · 它是**确定性判据**（名字对不上就是伪装），不是启发式评分，
                   所以 hard=true —— 仲裁里 hard 直接定 2 档，不需要凑第二票。 */
            {
                const sf::ProcVerdict mq = sf::JudgeMasquerade(ent.imagePath);
                if (mq.level > 0) {
                    sf::arb::Opinion op;
                    op.engine    = "behavior";
                    op.level     = mq.level;
                    op.score     = mq.score;
                    op.hard      = mq.hard;
                    op.authority = 0;
                    op.tag       = mq.tag;
                    op.why       = mq.reason.size() > 120 ? mq.reason.substr(0, 120) : mq.reason;
                    op.solo      = mq.hard;
                    arbOps.push_back(op);
                    LogDbg("[masquerade] " + mq.reason);
                }
            }
            /* ★★ 2026-11-18：Sigma 规则层（半引擎）—— 命中即投一票。
               engine="sigma" 与 "behavior" 是**不同引擎**（规则来源不同、可独立开关），
               所以投独立意见而不是并进 behavior。authority 取 900（规则库族）。 */
            if (sf::sigma::Count() > 0) {
                /* ★ 自豁免（2026-11-18，回放实测）：Sigma 规则不知道"我是杀软"。
                   我们的进程跑在 D:\SilverFoxEnvScan\ 这类非标准位置，正好命中
                   「System File Execution Location Anomaly」——回放里 2 次全是我们自己。
                   规则层必须先把自家产物摘出去，否则每台机器一开机就自报。 */
                std::string lowp = ent.imagePath;
                for (auto& c : lowp) c = (char)tolower((unsigned char)c);
                const bool selfArtifact =
                    lowp.find("silverfox") != std::string::npos;

                sf::sigma::Fields sfl;
                sfl.image       = ent.imagePath;
                sfl.cmdline     = ent.commandLine;
                sfl.parentImage = ent.parentImagePath;
                sfl.origName    = selfArtifact ? std::string()
                                               : sf::pmeta::OriginalName(ent.imagePath);
                sf::sigma::Hit sh;
                if (!selfArtifact && sf::sigma::Match(sfl, &sh)) {
                    sf::arb::Opinion op;
                    op.engine    = "sigma";
                    op.level     = sh.level;
                    op.score     = sh.score;
                    op.hard      = (sh.level >= 2);
                    op.authority = 900;
                    op.tag       = sh.tag;
                    op.why       = sh.title.size() > 120 ? sh.title.substr(0, 120) : sh.title;
                    op.solo      = (sh.level >= 2);
                    arbOps.push_back(op);
                    LogDbg("[sigma] 命中「" + sh.title + "」（" + sh.tag + " level=" +
                           std::to_string(sh.level) + "）" + ent.imagePath);
                }
            }
            // ★ 2026-10-18：放行后监控升级 = **独立一票**（engine=observe）。
            //   旧实现在 behavior.cpp 里直接 `level = 2` 就地改档 —— 不出票、不进
            //   [arb] 留痕、别的引擎也无从否决它。现在拆成两条意见：
            //     behavior(x) + observe(2) ⇒ 两个独立引擎 ⇒ 仲裁取 2 档。
            //   语义与旧行为等价（仍然会处置），但每步都可查。
            //   ★ solo=true：它本身就是复合证据（沙箱/初判已放过 + 之后真的出了
            //     可疑行为，两个独立来源）。
            //   ★ vetoProof=true：运行期实测不该被静态模型一句话推翻。
            if (v.escalate) {
                sf::arb::Opinion ob;
                ob.engine    = "observe";
                ob.level     = 2;
                ob.score     = 55;
                ob.hard      = false;
                ob.authority = 700;      // 运行期实测：仅次于沙箱(1000)/特征库(900)
                ob.tag       = "observed-escalate";
                ob.why       = "放行后监控期行为触发（复合证据：沙箱初判放过 + 真机行为）";
                ob.solo      = true;
                ob.vetoProof = true;
                arbOps.push_back(ob);
                LogDbg("[arb] 放行后监控升级出票 " + p +
                       "（原为 behavior 就地抬档，现改为独立一票）");
            }
            if (v.level > lv) {
                lv     = v.level;
                sev    = (v.level >= 2) ? "高" : "中";
                title  = (v.level >= 2) ? "实时拦截可疑进程行为" : "实时发现可疑进程行为（旁证）";
                detail = std::string("进程 ") + (ent.imagePath.empty() ? p : ent.imagePath) +
                         " 命中行为判定：\n" + v.reason +
                         (ent.parentImagePath.empty() ? "" : ("\n父进程：" + ent.parentImagePath));
                tag = v.tag;
                reason = v.reason;
            }
            hardHit = v.hard;   // 硬规则命中标记（独立于是否升级了 lv）
            grayHit = v.gray;   // 灰区标记（P3：证据不足，交沙箱定性）
            vScore  = v.score;  // ★ 供影子模式做对照基准（见上方声明处说明）

            // ★ 2026-10-18（P3）序列引擎投票：判"过程"而非"单点"。
            //   只投 1 档旁证（单引擎最多 1 档 ⇒ 它永远不能单独处置），
            //   只有在别的引擎也报时才可能叠加升级。单点全干净的投递链，
            //   唯一能暴露它的就是这个引擎。
            {
                sf::arb::Opinion sq = sf::seq::Judge(pid, ent.imagePath.empty() ? p : ent.imagePath,
                                                     ent.parentImagePath);
                if (sq.level > 0) {
                    arbOps.push_back(sq);
                    LogDbg("[arb] 序列引擎出票 " + p + " tag=" + sq.tag +
                           " lv=" + std::to_string(sq.level) + " 依据=" + sq.why);
                }
            }
        } catch (...) { /* 行为判定异常不影响文件启发式结论 */ }

        // ③ 进程出生卡（2026-09-24 新增）—— 与命令行内容**完全无关**的通用判据。
        //   【为什么必须有一条不看命令行的判据】
        //   虚拟机实战：银狐载荷的命令行"很干净"（随机名 exe、无参数），
        //   于是所有基于命令行的特征规则集体失效。攻击者能随意改写命令行，
        //   但改不了三件事：文件有多新、有没有签名、谁把它拉起来的。
        //   三者组合才判高危（见 scanner.cpp 的 BirthCardLevel 说明）。
        //   ★ 2026-09-24 误报压制：把本步之前已经拿到的 `lv` 作为「独立旁证等级」
        //     传进去 —— 解释器父链（powershell/7z/python/node/chrome/微信…）
        //     **单独不再判高危**，必须叠加另一条互不相干的判据才处置。
        //     那 40 多个宿主全是日常操作的父进程，原来的"命中即高危"必然天天误杀。
        if (havePath) {
            std::string bcReason;
            int bc = 0;
            const int lvBeforeBc = lv;      // 出生卡的"独立旁证等级"要传改造前的值
            try { bc = BirthCardLevel(p, ent.parentImagePath, &bcReason, lv); }
            catch (...) { bc = 0; }
            if (bc > 0) {
                // ★ 2026-10-18：投意见。出生卡本身是**复合事实**（文件新鲜度 + 签名 + 父进程），
                //   且内部已要求"叠加独立旁证 lv>=1"才判 2 档 ⇒ 满足 solo 的语义。
                {
                    sf::arb::Opinion op;
                    op.engine    = "birthcard";
                    op.level     = bc;
                    op.score     = (bc >= 2) ? 60 : 30;
                    op.hard      = false;
                    op.authority = 0;
                    op.tag       = "birthcard";
                    op.why       = bcReason.size() > 120 ? bcReason.substr(0, 120) : bcReason;
                    op.solo      = (bc >= 2 && lvBeforeBc >= 1);
                    arbOps.push_back(op);
                }
                if (reason.empty()) reason = bcReason;
                if (bc > lv) {
                    lv     = bc;
                    sev    = (bc >= 2) ? "高" : "中";
                    title  = (bc >= 2) ? "实时拦截新落地载荷进程"
                                       : "实时发现新落地可疑进程（旁证）";
                    detail = "进程 " + p + " 正在启动。\n" + bcReason;
                    tag    = "birthcard";
                }
                if (bc > 0)
                    LogDbg("[real-time] 进程出生卡命中（" + std::to_string(bc) + "级）: " +
                           p + " —— " + bcReason);
            }
        }

        // ④ 落地→执行 组合升档（2026-09-24 新增）
        //   【这一条补的是什么盲区】
        //   ③ 出生卡用"文件有多新"（IsFreshlyCreated 300s）判；若载荷落地后
        //   **隔十几分钟才被拉起**（银狐常见的延时执行节奏），新鲜度门就失效。
        //   本步改用回滚引擎在**落地那一刻**登记下来的档案做匹配 ——
        //   时效窗口放宽到 10 分钟，且完全不看文件时间戳（攻击者可篡改）。
        //   【为什么只认 sysZone】
        //   Temp / AppData / ProgramData / Users\Public / 启动文件夹 是**软件
        //   自己写的**区域，用户不会主动往那里放 exe；而 Downloads / 桌面 是
        //   用户主动落点（下载安装包再双击 = 正常行为），不参与组合，
        //   否则普通安装包会被大面积误伤。
        //   【为什么还要加签名门】
        //   组合成立后再要求**无有效签名**才升档：正规安装包绝大多数已签名，
        //   这道门把"用户下载的无签名绿软"挡在外面，只留真正的投递链画像。
        if (havePath && lv < 2) {
            // ⚠️ 这里**不能**再写 `int slLv = 0; bool slSys = false;` ——
            //    那会遮蔽外层同名变量，导致影子模式投递过去的 softLanded* 恒为 0/false。
            //    这种遮蔽编译器只会给 C4456（/W4 才报，本项目是 /W3）→ 完全静默。
            std::string slWhy;
            bool landed = false;
            try { landed = rb::QuerySoftLanded(p, 10u * 60u * 1000u, &slLv, &slSys, &slWhy); }
            catch (...) { landed = false; }
            landedHit = (landed && slSys);   // 供终止后「是否把文件收进隔离区」判断
            if (landed && slSys) {
                // ★ 2026-09-24 误报压制：升档前先过三道豁免门。
                //   本判据（软件自写区落地 + 10 分钟内执行 + 无签名）的画像与
                //   「正常软件的安装器/更新器把自己的子程序释放到 AppData\Local\Temp
                //   再运行」**完全重合** —— 这是本轮误报的主要来源之一。
                //   三道门互不依赖，任一成立即不升档（不处置、不弹卡；本步之前若已有
                //   1 级旁证，那段记录仍然保留）：
                //     E1 有有效 Authenticode 签名（原有门）
                //     E2 有厂商版本资源 —— 不依赖签名，救回"无签名但完全正常"的绿软 /
                //        自更新器 / 开源工具（它们的 PE 里总有 CompanyName/ProductName，
                //        而银狐 stub 载荷一个字段都没有）
                //     E3 父进程是用户交互外壳（explorer / taskmgr…）—— 人类自己按的，
                //        按投递链处置没有依据
                //   【唯一的例外】slLv >= 2：**落地那一刻**内容引擎就已经把它判成高危。
                //     此时 E2/E3 不再构成豁免 —— 内容证据强于身份证据。但 E1 仍生效：
                //     正规签名的文件交给扫描链路与行为规则处理，不在实时链路动刀。
                const bool sigOk  = IsFileSignatureTrusted(p);
                const bool vendor = HasVendorInfo(p);
                const bool human  = IsUserInteractiveHost(ent.parentImagePath);
                const bool strong = (slLv >= 2);
                const bool exempt = (!strong) && (vendor || human);
                if (!sigOk && !exempt) {
                    // ★ 2026-10-18：投意见。这是**复合证据**（落地登记 + 10 分钟内执行
                    //   + 无签名/无厂商信息，且已过 E1/E2/E3 三道豁免门）⇒ solo。
                    {
                        sf::arb::Opinion op;
                        op.engine    = "landed-exec";
                        op.level     = 2;
                        op.score     = strong ? 80 : 65;
                        op.hard      = false;
                        op.authority = 0;
                        op.tag       = "landed-exec";
                        op.why       = slWhy.size() > 120 ? slWhy.substr(0, 120) : slWhy;
                        op.solo      = true;
                        arbOps.push_back(op);
                    }
                    lv     = 2;
                    sev    = "高";
                    title  = "实时拦截「刚落地即被执行」的可疑程序";
                    detail = "进程 " + p + " 正在启动。\n"
                             "该文件是不久前落在软件自写目录（Temp / AppData / ProgramData 等）"
                             "的可执行文件，落地后短时间内被执行，且**没有有效数字签名、"
                             "也没有任何厂商版本信息**。\n"
                             "落地判定：" + slWhy;
                    if (!deepNote.empty()) detail += "\n" + deepNote;
                    if (strong) detail += "\n旁证：落地那一刻的内容引擎已判定其为高危。";
                    tag    = "landed-exec";
                    if (reason.empty()) reason = "落地后随即执行且无签名：" + slWhy;
                    LogDbg("[real-time] 落地→执行 组合命中: " + p + " —— " + slWhy +
                           (strong ? "（落地时内容引擎已判高危）" : ""));
                } else {
                    LogDbg("[real-time] 落地→执行 组合成立但已豁免、不升档: " + p +
                           "（签名=" + (sigOk ? "有" : "无") +
                           "／厂商信息=" + (vendor ? "有" : "无") +
                           "／用户交互父进程=" + (human ? "是" : "否") +
                           "／落地内容等级=" + std::to_string(slLv) + "）—— " + slWhy);
                }
            }
        }

        // =====================================================================
        //  ④b ★ AI 票：接**真模型**（2026-10-18）
        // =====================================================================
        //  【为什么在这里，而不在 behavior.cpp】
        //    `behavior.cpp` 是**纯判定层**，明令不做 I/O（aifeat.h 的纪律）——
        //    所以它那里的"AI 票"吃的是**已经算出来的进程字段**，走的是我们自己的
        //    SFM1（48 维、自研 MLP）。而 SFM1 **从未训练**：磁盘上只有
        //    `mltrain/_selftest.sfm`（172 B 假模型）⇒ `GlobalModelLoaded()` 恒 false
        //    ⇒ `behavior.cpp` 那段 `if (sf::ai::GlobalModelLoaded())` **整段不执行**。
        //    也就是说：改造前"AI 票"这一环**实际上是空的**，不是"投了票但被压掉"。
        //  ⇒ 真正能打的模型是 Melix（西瓜杀毒授权的 HSTREE01，2568 维 EMBER V3，
        //    441 万样本 / AUC 0.9986，58.7MB 已部署）。但 EMBER 要**读整个 PE**，
    //    那是重 I/O ⇒ 只能放在本层（service.cpp 本来就在做文件操作），不能塞回
        //    behavior.cpp。
        //
        //  【成本护栏（三条，缺一条就会变成第二个性能黑洞）】
        //    ① 触发面窄：只在「已判可疑（lv>=1）」或「30 分钟内新落地」时才算。
        //       正常程序（绝大多数）连文件都不会被打开。
        //    ② 大小上限 32MB（EMBER 要读全文件，几百 MB 的安装包会把热路径卡住）。
        //    ③ 每分钟最多 30 次。超了直接跳过并留痕 —— 宁可这一分钟不投票，
        //       也不能让进程创建事件排队（本项目被"实时采集拖死别的软件"坑过一次）。
        //
        //  【它投什么】
        //    ≥97% ⇒ 2 档，solo=true（模型自己的硬处置阈值，与扫描链口径一致）
        //    85~97% ⇒ 1 档，仅旁证
        //    ★ 单引擎最多 1 档这条规则对 85~97% 那档照样生效。
        // ★ 2026-11-29（开源构建）：实时链的模型票（Melix）已移除 —— 模型文件与打分本体
        //   都不在本构建内，这里不再投 ai 票。仲裁链本身不变，只是少一个引擎参与。
        (void)havePath;

        // =====================================================================
        //  ⑤ ★ 仲裁收口（2026-10-18 新增）—— 实时链路的**唯一定档点**
        // =====================================================================
        //  【为什么单列一段】
        //   改造前：四个判据轮番 `if (x > lv) lv = x;`，谁最后抬的最高就算谁，
        //   于是「等级是几条判据叠出来的、主责是哪条」事后完全查不到；
        //   而沙箱是**异步**的，它跑完时这个进程可能早被判过、也可能还没扫到，
        //   结论无处回溯 —— 这就是「沙箱可以自己判定」一直没落地的地方。
        //   ⇒ 现在：所有判据只投意见，这里统一仲裁；沙箱结论从登记表补一条
        //     authority=1000 的意见并入（动态分析权威最高，可自己定案）。
        //  【纪律】lv 只在这里被改写；任何判据都不得再单独动它。
        {
            sf::arb::Verdict sv;
            const bool sbHit = !ent.imagePath.empty() &&
                               sf::arb::LookupVerdict(ent.imagePath, &sv);
            if (sbHit) {
                sf::arb::Opinion op;
                op.engine    = "sandbox";
                op.level     = sv.level;
                op.score     = sv.score;
                op.hard      = sv.hard;          // 判恶意 = 铁证，不可被否决
                op.authority = 1000;             // 动态分析：最高权威
                op.tag       = "sandbox";
                op.why       = sv.note;
                op.solo      = (sv.level >= 2);  // 沙箱判到处置档即可单独定案
                arbOps.push_back(op);
            }

            if (!arbOps.empty()) {
                const sf::arb::Verdict vd = sf::arb::Arbitrate(arbOps);
                std::string dump;
                for (const auto& o : arbOps) {
                    if (!dump.empty()) dump += ", ";
                    dump += o.engine + ":" + std::to_string(o.level) +
                            (o.hard ? "(铁证)" : "") + (o.solo ? "(复合)" : "") +
                            (o.veto ? "(否决)" : "");
                }
                const int lvBefore = lv;
                if (vd.level < lvBefore) {
                    // 被压回记录档：界面文案必须跟着改，不能"标题写拦截、实际只记录"。
                    // ★ 2026-10-18 补：正文（detail）也要说清楚 —— 否则会出现
                    //   "标题降级了，正文还在写判定为已知恶意程序"这种图文不符。
                    if (vd.level == 1 && !title.empty()) {
                        sev = "中";
                        title += "（仲裁：仅记录，未处置）";
                    } else if (vd.level == 0 && !title.empty()) {
                        sev = "低";
                        title += "（仲裁：证据不足，仅记录）";
                    }
                    if (!detail.empty()) {
                        detail += "\n仲裁说明：" + vd.note + "（本次未按拦截处置）";
                    }
                }
                lv = vd.level;
                // ★ 无条件留痕：这是"谁把等级抬上去/压下来"的唯一可查点。
                LogDbg("[arb] 实时链路 " + p +
                       " lv=" + std::to_string(lvBefore) + "→" + std::to_string(lv) +
                       " hard=" + (vd.hard ? "1" : "0") +
                       " 主责=" + (vd.primary.empty() ? std::string("-") : vd.primary) +
                       " 说明=" + vd.note +
                       " | 意见=[" + dump + "]" +
                       (sbHit ? " 沙箱结论已并入" : ""));
            }
        }

        // =====================================================================
        //  ⑤b ★ 灰区转交沙箱（2026-10-18 · P3）
        // =====================================================================
        //  【它补的是什么】启发式给不出结论时（评分 30~55、无硬规则），旧实现是
        //   "记一条 level 1 就完事" —— 于是这类样本**永远停在可疑**：既不处置，
        //   也没有第二次机会被看清。而沙箱是唯一能把它变成**确定**的手段。
        //  【纪律】
        //    · 只在 lv<2 时送（已经处置的没必要再烧一次沙箱，一次 30~90 秒）；
        //    · dedup=true（走自动送检限流，每小时 12 次）—— 热路径上绝不能因为
        //      一个反复启动的程序把沙箱队列刷满；
        //    · 结论回来走 sandbox sink → RecordVerdict → 实时链路 / 扫描收尾按
        //      authority=1000 采纳，闭环才算真正合上。
        if (grayHit && havePath && lv < 2) {
            try {
                sf::sandbox::EnqueueScan(p, /*dryrun=*/false, /*waitSec=*/0,
                                         /*dedup=*/true, "灰区（规则评分 30~55，证据不足以定性）");
                LogDbg("[gray] 灰区样本已转交动态分析：" + p);
                if (detail.empty())
                    detail = "该程序有可疑迹象但证据不足以定性，已送沙箱观察其实际行为。";
                else
                    detail += "\n已送沙箱动态分析定性（结论稍后单独出卡）。";
            } catch (...) { /* 送检失败不影响本次判定结论 */ }
        }

        // =====================================================================
        //  ⑥ ★ 放行后监控「统一收口」（2026-10-02 新增）—— 反沙箱逃逸的最后一道阀
        // =====================================================================
        //  【为什么必须单独有个收口，而不能继续写在 JudgeProcess 里面】
        //   反沙箱逃逸样本（fake_antisbx 这类银狐 stub）有两条硬特征：
        //     ① 命令行**空**（随机名 exe、无参数）⇒ 行为判定只能给 level 0；
        //     ② 刚落地 ⇒ 真正命中它的判据是 **③ 出生卡** / ④ 落地→执行。
        //   而 `observed` 升档原先**只写在 behavior.cpp 的 JudgeProcessInner 内部**，
        //   且前提是 `level>=1` —— stub 恰好不满足 ⇒ **升档永远轮不到它**。
        //   实测（2026-10-02 20:09:54 真机复测）：进灰名单 ✅、出生卡判 1 级 ✅，
        //   但最终 tag 是 `heuristic` 而非 `observed-escalate` ⇒ **升档没发生**。
        //   ⇒ 结论：升档必须挂在「lv 已被**任一**判据算完」之后，
        //     而不是挂在某一条判据的内部 —— 否则换个判据命中就整条链失效。
        //  【为什么放在 ④ 之后、影子投递之前】
        //   到这里 lv/tag/reason 已经是四个判据的**最终结果**，升档才能覆盖全部形态；
        //   又必须在影子投递之前 —— 否则喂给 AI 的规则等级与实际处置等级不一致。
        //  【语义纪律】只升 `lv>=1` 的；`lv==0` 的正常行为**绝不**升档
        //   —— 与 behavior.cpp:1237 同一条纪律，不给普通程序新增任何误报面。
        if (ent.observed && lv >= 1 && lv < 2) {
            std::string base = reason.empty()
                ? std::string("该程序在放行后监控期内暴露了可疑行为")
                : reason;
            std::string tagBefore = tag.empty() ? std::string("(空)") : tag;
            std::string prevDetail = detail;
            // ★ 2026-10-18：不再就地 `lv = 2`（那是绕过仲裁的第二条路），
            //   改为投一票再让仲裁决定 —— 这一步会进 [arb] 留痕。
            sf::arb::Opinion ob;
            ob.engine    = "observe";
            ob.level     = 2;
            ob.score     = 55;
            ob.hard      = false;
            ob.authority = 700;
            ob.tag       = "observed-escalate";
            ob.why       = "放行后监控期行为触发（复合证据：沙箱初判放过 + 真机行为）";
            ob.solo      = true;
            ob.vetoProof = true;
            arbOps.push_back(ob);

            std::string dump2;
            for (const auto& o : arbOps) {
                if (!dump2.empty()) dump2 += ", ";
                dump2 += o.engine + ":" + std::to_string(o.level) +
                         (o.hard ? "(铁证)" : "") + (o.solo ? "(复合)" : "") +
                         (o.veto ? "(否决)" : "");
            }
            const int lvBefore2 = lv;
            const sf::arb::Verdict vd2 = sf::arb::Arbitrate(arbOps);
            lv = vd2.level;
            LogDbg("[arb] 放行后监控收口 lv=" + std::to_string(lvBefore2) + "→" +
                   std::to_string(lv) + " 主责=" +
                   (vd2.primary.empty() ? std::string("-") : vd2.primary) +
                   " 说明=" + vd2.note + " | 意见=[" + dump2 + "]");

            if (lv >= 2) {
                sev    = "高";
                title  = "实时拦截「放行后监控」期间暴露行为的程序";
                reason = "[放行后监控升级] " + base +
                         "（该程序沙箱初判未确认恶意、处于放行后监控期，真机行为触发即升级处置）";
                detail = "进程 " + p + " 正在启动。\n" + reason;
                if (!prevDetail.empty()) detail += "\n原始判据：" + prevDetail;
                tag    = tag.empty() ? "observed-escalate" : (tag + "+observed");
                LogDbg("[observe] ★放行后监控升级 → 2 级：" + p +
                       "（守候前判据 tag=" + tagBefore + "，理由：" + base + "）");
            } else {
                // 仲裁没让它到 2 档（例如被压回记录）—— 也必须留痕，
                // 否则"没升档"与"压根没命中"在日志里长得一模一样。
                LogDbg("[observe] 命中放行后监控但仲裁未升档（lv=" +
                       std::to_string(lv) + "）：" + p);
            }
        } else if (ent.observed) {
            // 命中灰名单、但本次**未**升档 —— 也要留痕。
            //   否则将来排查时"没升档"与"压根没命中"长得一模一样。
            LogDbg("[observe] 已命中放行后监控但未升档（lv=" + std::to_string(lv) +
                   "，升档要求 1<=lv<2，lv=0 属正常行为不升）：" + p);
        }

        // ---- ★ 影子模式投递（2026-09-25）------------------------------------
        // 【为什么放在这里】四个判据（①文件启发式 ②行为判定 ③出生卡 ④落地→执行）
        //   到此**全部**算完 → 才能把"原始事实 + 规则引擎当时怎么判的"一次性投出去。
        //
        // 【★ 为什么必须在 `if (lv > 0)` **外面】** —— 这是本段最容易改错的地方：
        //   `if (lv > 0)` 是"要不要处置"的分支。把投递放进去，采到的就**只有恶意样本**
        //   （lv>=1 的），良性样本一条都没有。而训练一个二分类模型，
        //   只有正样本等于完全无法训练 —— 更糟的是**它不报错**：日志显示"已写入 N 条"，
        //   表面上一切正常，直到训练时才发现模型只会说"是恶意"。
        //   所以：lv==0（干净进程）也必须投，它们才是样本里最有价值的那一半。
        //
        // 【为什么先判 ObserveEnabled()】影子模式关掉时，下面的 ObserveEvent
        //   构造要拷 3 个字符串（含分配）。关着还付这个钱没有意义 ——
        //   进程创建是实时链路的既有路径，能省则省。
        //   ⚠️ 副作用：`aiobstat` 的 droppedOff 从此只在"通过检查之后、入队之前
        //      恰好被关掉"这种竞态窗口里增长，正常恒为 0。这是**刻意**的：
        //      要判断"为什么没样本"，看 ObserveStat.enabled 就够了，不需要一个
        //      天天在涨的计数器来重复同一件事。
        //
        // 【这一段允许做什么】只搬内存里已有的东西（ent 的几个字段 + 刚算出的
        //   lv/vScore/tag/hardHit + slLv/slSys），**一次磁盘都不碰**。
        //   签名/版本资源/ADS/文件年龄/文件大小全部由 mod_ai 的观察线程现取 ——
        //   分工的理由见 aiobserve.h 文件头（热路径有延迟预算）。
        // ★★★ 2026-10-18：行为影子采集已从产品中移除（银泊拍板）。
        //   理由：行为线 AI 不做（训练只能在真机跑毒），样本没有消费方；
        //   而采集本身有可感知的开销（实测会把同机的开源清理工具拖到卡死）。
        //   这里原本是唯一投递点（ObservePush），删掉它 = 热路径上再无采集成本。
        if (lv > 0) {
            // 5 秒去抖：同一路径只报一次
            static std::mutex m; static std::unordered_map<std::string, std::chrono::steady_clock::time_point> seen;
            auto now = std::chrono::steady_clock::now();
            bool skip = false;
            { std::lock_guard<std::mutex> lk(m);
              auto it = seen.find(p);
              if (it != seen.end() && now - it->second < std::chrono::seconds(5)) skip = true;
              else { seen[p] = now; if (seen.size() > 4096) seen.clear(); } }
            if (!skip) {
                // ============================================================
                //  ★ EDR 开卷（2026-11-15）—— 「判定已定档、处置尚未开始」的唯一位置
                // ============================================================
                //  【为什么必须在这里，而不是处置之后】
                //    · 采集器（iowatch / netwatch / auditapi）记账前会问
                //      WantsEvents(pid)：只有存在在期案卷才写账本。开卷晚一步，
                //      这段时间落地的文件、发出的连接就**永久丢失**，行为链缺一段；
                //    · 终止类告警尤其致命：进程一死就不再产生任何事件，若开卷放在
                //      处置之后，案卷的时间线永远只有"已处置"一条，等于没有行为链。
                //
                //  【level 为什么用 lv 而不是写死 2】
                //    仲裁可能把它压回 1 或 0。案卷必须记**最终**档位 ——
                //    否则界面上"高危"标签与"仅记录"的实际处置自相矛盾。
                //
                //  【threat 为什么直接放 tag】
                //    与 findings 里的"规则名"保持同一口径（AddEngineFinding 的第三参
                //    就是 tag）。同一件事在两个界面用两套名字，是排查时的常见坑。
                //
                //  【整段包 try】
                //    OpenIncident 内部要构造 std::string / 可能重新分配 deque。
                //    热路径上任何一个异常都不该让实时防护中断 —— 账本是"记录"，
                //    记录失败绝不能反过来影响"拦不拦"。
                std::string edrCode;
                /* ★★ 2026-11-15 口径修正：只有高危（lv>=2）才开案卷。
                   原先 `if (lv > 0)` 全开，结果 conhost / where / dllhost /
                   WindowsTerminal / 自家 SilvoxToast 这些「仅记录」的正常程序
                   刷了满屏（银泊实测截图：30 条案卷里没有一条真拦截）。
                   案卷 = 值得人工回溯的事件，不是审计流水：lv=1 继续走原有
                   findings 与日志，但不进 EDR 案卷列表。
                   判了高危、却按信誉门 / 自家 Agent 策略没终止的仍要开卷 ——
                   那比「仅记录」更该让人看见，结果块会如实写明未处置原因。 */
                /* ★ 2026-11-15 二次修正：门槛从「只收 lv>=2」放宽到
                   「lv>=2 或 命中了实质规则的 lv>=1」。
                   第一版只收 lv>=2 的后果：一条有内容的案卷都没有 ——
                   高危进程被立刻终止，行为链天然只剩两个节点，看起来像没做。
                   纯弱评分误报（tag 为空，conhost/dllhost 那批）仍然被排除，
                   因为它们的 tag 是空的（inc.threat 会 fallback 成 behavior）。 */
                /* ★ 2026-11-15 定稿口径（银泊两次纠正后）：**只有高危才进案卷列表**。
                   第一版 lv>0 全开 ⇒ 30 条正常程序刷屏；
                   第二版放宽到「lv>=1 且命中规则」⇒ 随机名落地那批 heuristic 又进来了。
                   现在：lv>=2 才开卷。命中实质规则的可疑仍在 findings/日志里，
                   但不进 EDR 拓扑 —— 那是「值得人工回溯的事件」列表，不是审计流水。 */
                if (lv >= 2) {
                  /* ★ 不要在这里再声明 edrCode：会遮蔽外层那个，
                     OpenIncident 写进去的 code 随块结束销毁，下面
                     RecordAction 拿到的永远是空串 ⇒ 处置结果从不回写，
                     案卷一直停在初值 Log（实测：toast 说已终止、案卷写仅记录）。 */
                  try {
                      sf::edr::Incident inc;
                      inc.pid       = static_cast<uint32_t>(pid);
                      inc.ppid      = static_cast<uint32_t>(ent.parentPid);
                      inc.image     = p;
                      inc.cmdline   = ent.commandLine;
                      inc.threat    = tag.empty() ? std::string("behavior") : tag;
                      inc.technique = sf::edr::TechniqueForTag(tag);
                      inc.detail    = reason.empty() ? title : reason;
                      inc.level     = lv;
                      inc.action    = sf::edr::Disposition::Log;   // 处置结果稍后由 RecordAction 回写
                      /* ★ 2026-11-17（B1）案卷多维化：把"谁投了什么票"显式记进案卷。
                         以前案卷只有单个 threat 名，事后看不出这条结论是几条证据叠出来的；
                         界面上 30 个案卷也就成了 30 个孤立的点，而不是一条链。 */
                      {
                          std::set<std::string> engs;
                          auto addStage = [&inc](const char* tech) {
                              if (!tech || !*tech) return;
                              const char* st = sf::edr::TechniqueStage(tech);
                              if (!st || !*st) return;
                              for (const auto& x : inc.stages) if (x == st) return;
                              inc.stages.emplace_back(st);
                          };
                          for (const auto& o : arbOps) {
                              std::string line = o.engine.empty() ? std::string("?") : o.engine;
                              line += ":";
                              line += o.tag.empty() ? std::string("?") : o.tag;
                              line += "(" + std::to_string(o.level) + ")";
                              if (!o.why.empty()) line += " " + o.why;
                              inc.evidence.push_back(line);
                              engs.insert(o.engine);
                              addStage(sf::edr::TechniqueForTag(o.tag));
                          }
                          inc.engineCount = (int)engs.size();
                          addStage(inc.technique.c_str());
                      }
                      edrCode = sf::edr::OpenIncident(inc);
                  } catch (...) {
                      sf::NoteSwallowed("service.cpp:edr-open");
                  }
                }


                // ---- ★ 分级终止（2026-09-19 新增，修复"拦截太软"）----
                //
                // 【为什么现在才加】旧实现命中 lv>=2 只写 findings + 弹窗，
                // **一行终止都没有** —— 银狐载荷该跑还是在跑。对比同一个程序里
                // 勒索引擎的动作（rollback.cpp 的 RollbackVictims 里有
                // TerminateSuspect），会发现两套标准。这就是"看到了但没拦住"。
                //
                // 【为什么必须分级】文件启发式（随机名 / 盘根 / PE 形态）的
                // 误报率天然高于行为硬规则 —— 绿软、自解压包、游戏补丁都可能命中。
                // 若一律终止，误报的代价就变成"杀掉用户的正常程序"，
                // 比"只记录不动作"更糟。
                //
                // ---- ★ 全量自动拦截（2026-09-19 第二轮，银泊指示"像正经杀软"）----
                //
                // 【第一轮的分级策略已被否决】原设计：仅 hard==true（确定性硬规则）
                // 才终止，纯评分到档只弹窗 —— 因为怕文件启发式误报。银泊明确指示：
                // 正经杀软就是"有风险活动一律自动处理，再问用户要不要撤销"。
                // 误伤的兜底从"不杀"改成"杀了可撤销/可重开"。
                //
                // 现策略：lv>=2（高危）一律 TerminateProcess；lv==1（旁证）仍只记录。
                // 进程终止本身无法"撤销"（进程不能复活），但该进程的文件改写
                // 由回滚引擎兜底（可撤销），自启动项/落地文件/MBR 各有专属撤销。
                bool terminated = false;
                /* ★ 2026-11-17：声明必须在**两个** `if (lv>=2 ...)` 分支的共同外层 ——
                   第一次放在处置块内部，结果下面那个分支（告警文案）读不到，编译报未声明。 */
                bool suspendedByPolicy = false;
                // ★★ 2026-10-03（C2）处置闭环断言 —— 「判了但没处置」当场暴露。
                //
                //  【为什么需要】今天实测查出三处「判定与处置脱节」：
                //    ① 注入侧判到 level≥1 后**只打一行 LogDbg**，无任何处置；
                //    ② 送检 verdict=error 后**无条件解锁放行**（沙箱失效反成放行理由）；
                //    ③ 送检判成功，但副本**不带依赖** ⇒ 样本被饿死，结论恒为 error。
                //  三处的共同形态：日志里「判定」和「处置」**长得一模一样**，
                //  事后翻日志无法区分「判了并处置了」与「判了什么都没做」。
                //
                //  【这里放什么】在**判定已定档、处置尚未开始**的位置记账：
                //    应处置 = 本次进入自动处置路径（lv≥2 且有 pid 且未被信誉门拦）
                //  处置结束时若「应处置 && 一件都没做成」⇒ 打一条 [half-open]。
                //  刻意**不**把信誉门放行算成半通故障 —— 那是设计决策，不是故障。
                //  ★ 2026-10-18 同理不把「自家 Agent 进程树不终止」算半通：
                //    那也是设计决策（见下面 ownAgentHold 的说明）。
                //  ★★ 身份判定必须**提前到这里**（expectDispose 之前），
                //     否则"不终止"会被算成"该处置却没处置"的 half-open 故障。
                static const char* kIronTags[] = { "ransom", "killsav", "mbr", "anti" };
                bool ironProof = false;
                for (const char* t : kIronTags) if (tag == t) { ironProof = true; break; }
                const bool ownAgent = (lv >= 2 && pid > 0 && havePath)
                    ? sf::IsOwnAgentTree(p, ent.parentImagePath) : false;
                const bool ownAgentHold = ownAgent && !ironProof;
                // ★★ 2026-11-25（银泊）EDR 分级响应：铁证才立即处置，其余只告警留证。
                //   铁证 = 硬规则命中(hardHit) 或 ironProof 四类(ransom/killsav/mbr/anti)。
                //   评分/启发式/单引擎命中即使被抬到 lv=2，也只是「检测到了」——
                //   EDR 的正确姿势是记账 + 告警 + 等动态结论/人工裁决，不是当场 kill。
                //   findings / 弹卡 / EDR 事件流照常（下面告警段不动），只是不动进程。
                //   edr_policy.txt 的 tiered=0 可退回旧行为（lv>=2 一律拦）。
                const bool tiered = EdrTieredEnabled();
                const bool ironProofHit = hardHit || ironProof;
                const bool allowDispose = !tiered || ironProofHit;
                const bool expectDispose = (lv >= 2 && pid > 0 && !sf::ProcReputable(p)
                                            && !ownAgentHold && allowDispose);
                bool anyAction = false;   // 是否发生过任何一种实际动作
                // ★★ 2026-10-03（真样本轮实测打出的误报）：「目标进程自己已经退出」
                //   **不算** half-open。
                //   背景：本机一轮测试里 10 次 half-open，逐条核对后发现
                //   **10 次全部**对应「终止进程失败 Win32=87（ERROR_INVALID_PARAMETER，
                //   典型成因就是 pid 已不存在）」，而那些是我自己编译的**短命探针**
                //   （跑完就退的 console 程序）。
                //   ⇒ 目标已经自己退了 = 危害已经消失 = **处置其实成功了**
                //     （以最省事的方式达成），把��记成"判定了却一件都没处置"，
                //     是**凭空造出来的假故障**。
                //   ⇒ 真 half-open（本该处置却做不到：权限不足、句柄占用等）
                //     会被这些噪音淹没 —— 而那正是这个断言存在的唯一理由。
                bool targetGone = false;   // 目标进程已自行退出
                // ★ 2026-09-24（银泊要求）：高危落地文件的**自动隔离**撤销 id。
                //   非空 = 已把文件本体移入隔离区（撤销 token = "30" + 此 id）。
                std::string quarantineId;
                // ★ 信誉门 v2（2026-09-19）：知名厂商签名/可信路径的进程，
                //   「评分型高危」不终止、不拉 infected、不弹高危卡（findings 仍记录）
                //   —— wallpaper64.exe 误杀事故的根治。
                //   但**硬规则行为压过信誉**：vssadmin delete shadows 这类确定性
                //   恶意行为，即使借微软签名的 cmd.exe/powershell.exe 跑也照样拦
                //   —— 否则真银狐借系统工具作案会被信誉门整个放行（测试盲点）。
                const bool reputable = (lv >= 2 && pid > 0 && havePath) ? sf::ProcReputable(p) : false;
                const bool reputableBlock = reputable && !hardHit;
                // ★★ 自家 Agent 进程树（2026-10-18）：主防曾把自己的 Agent 连坐打死
                //   （node.exe 跑 Invoke-Expression 命中 iex 硬规则 ⇒ 整轮任务被终止）。
                //   这里在**处置前**问一句身份：是自家进程树就只留痕、不终止。
                //   ★ 铁证类 tag 例外（ransom/killsav/mbr/anti）—— Agent 若被提示注入
                //     去删卷影、关防护、清事件日志，照旧拦。"自己人不打自己人"与
                //     "被策反了也照打"的分界就在这一行。
                //   ★ 只影响"要不要终止"，不影响判定与 findings —— 上面该记的都记了。
                //   ★ ironProof / ownAgent / ownAgentHold 已在上面（expectDispose 前）算好。
                if (ownAgentHold) {
                    LogDbg("[own] 自家 Agent 进程树，不自动终止：pid=" + std::to_string(pid)
                           + " " + p + "（tag=" + tag + "｜理由：" + reason + "）"
                           + " 父=" + (ent.parentImagePath.empty() ? std::string("(空)") : ent.parentImagePath));
                    detail += "\n该进程属于本产品自带的 Agent 进程树，已改为记录不处置"
                              "（铁证类行为仍会拦截）。";
                }
                // ★ 分级模式下非铁证不动进程（tiered/allowDispose 已在 expectDispose 前算好）
                if (tiered && lv >= 2 && !allowDispose) {
                    LogDbg("[edr] 分级响应：命中非铁证档，只告警留证不终止 pid=" +
                           std::to_string(pid) + " " + p + "（tag=" + tag +
                           "｜理由：" + reason + "）");
                    detail += "\n已按 EDR 分级策略记录并告警（非确定性铁证，未自动终止进程）。";
                }
                if (lv >= 2 && pid > 0 && !reputableBlock && !ownAgentHold && allowDispose) {
                    // ★ 2026-10-03 修正：分两步记原因，别再把权限问题说成"进程已退出"。
                    //   原来只有 `if (hp)`，OpenProcess 失败时**错误码被丢掉**，
                    //   一路落到 2638 那句「终止进程失败（权限不足或进程已退出）」——
                    //   **两种完全不同的原因写在同一句里**，排障会被带偏去查
                    //   "进程是不是自己退了"（实测 5 次全是权限不足，进程一个没死）。
                    //   正确做法：分别记 OpenProcess 失败与 TerminateProcess 失败，
                    //   各自带上真实错误码，这样「权限断层」才能被看见。
                    DWORD termErr = 0;
                    const char* termWhy = "";
                    /* ★★ 2026-11-17（B2）：处置交给 contain::Apply —— 策略决定"终止"还是"挂起"。
                       默认 kill（文件不存在时就是这个行为），用户把 disposition.txt 改成
                       `mode=suspend` 才走挂起（可恢复 + 超时自动转终止）。
                       系统关键进程（svchost/lsass/winlogon…）在这里被拦下：只记录不处置，
                       也不再算成"判了却没处置"的 half-open（那是设计决策，不是故障）。 */
                    bool handledByContain = false;
                    {
                        std::string cwhat, cerr;
                        const bool acted = sf::contain::Apply((uint32_t)pid, p, lv, &cwhat, &cerr);
                        if (acted) {
                            handledByContain = true;
                            terminated = true;
                            suspendedByPolicy = (cwhat.rfind("已挂起", 0) == 0);
                            LogDbg("[real-time] 处置完成 pid=" + std::to_string(pid) + " " + p +
                                   "｜" + cwhat + "（tag=" + tag + "）");
                            detail += "\n" + cwhat + "。";
                        } else if (cerr == "protected") {
                            handledByContain = true;
                            LogDbg("[real-time] 系统关键进程受保护，仅记录：" + std::to_string(pid) +
                                   " " + p + "（tag=" + tag + "）");
                            detail += "\n" + (cwhat.empty() ? std::string("系统关键进程，仅记录") : cwhat) + "。";
                        } else {
                            termWhy = "处置失败";   // 交给下面原有的错误分支兜底
                        }
                    }
                    HANDLE hp = handledByContain ? nullptr : OpenProcess(PROCESS_TERMINATE, FALSE, (DWORD)pid);
                    if (hp) {
                        SetLastError(ERROR_SUCCESS);
                        terminated = (TerminateProcess(hp, 1) != FALSE);
                        if (!terminated) {
                            termErr = GetLastError();
                            termWhy = (termErr == ERROR_ACCESS_DENIED)
                                    ? "OpenProcess 成功但 TerminateProcess 被拒（权限不足）"
                                    : "TerminateProcess 调用失败";
                        }
                        CloseHandle(hp);
                    } else {
                        termErr = GetLastError();
                        // ERROR_INVALID_PARAMETER = 进程已不存在（PID 复用/已退出）
                        // ERROR_ACCESS_DENIED      = 权限不够（**SeDebug 没生效**）
                        termWhy = (termErr == ERROR_INVALID_PARAMETER)
                                ? "进程已退出或 PID 无效"
                                : (termErr == ERROR_ACCESS_DENIED
                                   ? "OpenProcess 被拒：权限不足（★ 检查 SeDebugPrivilege 是否已启用）"
                                   : "OpenProcess 失败");
                    }
                    if (terminated) {
                        /* 挂起≠终止：文案已在 Apply 分支写过，这里只保留衍生物清理与隔离 */
                        if (!suspendedByPolicy) {
                        LogDbg("[real-time] 已自动终止高危进程 pid=" + std::to_string(pid) +
                               " " + p + "（tag=" + tag + "｜理由：" + reason + "）"
                               " [engine=behavior rule=" + (tag.empty() ? std::string("-") : tag) + "]");
                        detail += "\n已自动终止该进程（正经杀软模式：先处置，误伤可另寻撤销）。";
                        }   // if (!suspendedByPolicy)
                        // ★ 衍生物清除联动：进程杀了，它释放的伴生文件不能留
                        //   （否则下一轮它自己被另一个副本拉起来，用户看到"清不干净"）
                        SweepDerivativesFor(p, "proc");

                        // ============================================================
                        //  ★ 2026-09-24（银泊要求）：高危落地文件 → 自动放入隔离区
                        // ============================================================
                        //  【补的是什么】
                        //  此前实时链路判高危只做一件事：TerminateProcess。进程是死了，
                        //  但**文件还完整躺在原地** —— 用户再双击一次、或另一个副本把它
                        //  拉起来，攻击链立刻继续。这就是"拦了但不清干净"的直接来源。
                        //
                        //  【为什么隔离而不是删除】
                        //  删除不可逆：一旦判错，用户文件就没了（本项目最忌讳的后果）。
                        //  隔离可还原：卡片上点「撤销我的处理」或主界面「隔离区」页点
                        //  「还原」，文件原样搬回原位 —— 与"正经杀软：先处置、误伤可撤销"
                        //  的语义完全一致（进程不能复活，文件可以搬回来）。
                        //
                        //  【只隔离"文件类"判定】
                        //  tag=heuristic（随机名落地）/ birthcard（出生卡）/ landed-exec
                        //  （落地即执行）/ **hashdb（病毒库整文件或导入表同一性命中）**
                        //  判定的是**这个文件本身有问题**，隔离它天经地义。
                        //  而行为类判定（ps-encoded / rat / host-url …）指向的是**宿主进程**
                        //  —— powershell.exe / rundll32.exe / 用户自己的正常软件。
                        //  把宿主收进隔离区等于把系统组件锁走，后果比误杀进程严重得多
                        //  → 一律排除，绝不隔离。
                        //
                        //  【护栏】三重复用既有名单，绝不另立一份：
                        //    · sf::IsNeverCleanPath：系统目录 / Program Files / 反作弊 /
                        //      我方自身目录 / 用户信任目录（与衍生物清除同一份白名单）；
                        //    · 必须是"刚落地"的文件（landedHit 或 10 分钟新鲜度），
                        //      否则可能把用户用了半年的老程序搬走；
                        //    · 文件必须真实存在（路径来自 ETW/WMI，可能已消失）。
                        // ============================================================
                        const bool fileVerdict = (tag == "heuristic" ||
                                                  tag == "birthcard" ||
                                                  tag == "landed-exec" ||
                                                  tag == "hashdb");
                        // ★ `tag == "hashdb"` **不受新鲜度限制**（2026-09-25 新增）。
                        //   上面那条"必须是刚落地"的护栏，防的是**启发式的误判**：
                        //   启发式猜错时，把一个用了半年的正常程序搬走，用户会很痛。
                        //   但病毒库命中是**字节同一性**：库里那条记录就是从这个文件
                        //   （或与它逐字节相同的文件）算出来的。一个半年前就躺在盘上的
                        //   已知恶意文件今天被拉起，照样该进隔离区 ——
                        //   这正是"病毒库"相对"启发式"的本质区别，用新鲜度去限制它
                        //   等于把病毒库降级成另一种启发式。
                        const bool freshEnough = landedHit || IsFreshlyCreated(p, 600) ||
                                                 tag == "hashdb";
                        const std::wstring wp = Utf8PathW(p);
                        if (fileVerdict && freshEnough &&
                            !sf::IsNeverCleanPath(p) && !wp.empty() &&
                            GetFileAttributesW(wp.c_str()) != INVALID_FILE_ATTRIBUTES) {
                            std::string why = "实时防护：" +
                                (title.empty() ? std::string("高危文件") : title);
                            if (!reason.empty()) why += "（" + reason + "）";
                            quarantineId = QuarantineLanded(p, why,
                                                            // ★ 行为引擎 = 分数推定 ⇒ 只隔离不入库
                                                            AutoAddLocalDb(sf::EngineId::Behavior, false, p),
                                                            sf::EngineId::Behavior, tag.c_str());
                            if (!quarantineId.empty()) {
                                LogDbg("[real-time] 已自动隔离高危落地文件: " + p +
                                       " → 隔离 id=" + quarantineId +
                                       " [engine=behavior rule=" +
                                       (tag.empty() ? std::string("-") : tag) + "]" +
                                       "（卡片撤销 / 主界面隔离区页均可还原）");
                                detail += "\n已把该文件移入隔离区（可在卡片上点「撤销我的处理」"
                                          "还原回原位，或在主界面「隔离区」里管理）。";
                                anyAction = true;   // C2：文件隔离也是「做成了」
                            } else {
                                LogDbg("[real-time] ⚠ 高危文件隔离失败（被占用或权限不足）: " + p);
                                detail += "\n尝试把该文件移入隔离区失败（被占用或权限不足），"
                                          "请手动处理。";
                            }
                        } else if (lv >= 2 && fileVerdict && !freshEnough) {
                            // 诊断可查性：判了高危但没隔离，必须留下"为什么没隔离"
                            LogDbg("[real-time] 高危文件未隔离（非新落地文件）: " + p);
                        }
                    } else {
                        // ★ 2026-10-03：日志必须能区分「权限不够」与「进程已退出」。
                        //   旧文案「（权限不足或进程已退出）」把两种原因混在一句里，
                        //   实测 5 次全是权限不足，却让人以为是进程自己退了 —— 排障方向直接被带偏。
                        // ★★ 同日再补：`ERROR_INVALID_PARAMETER` 时**标记目标已消失** ——
                        //   它与「处置失败」在后果上是两件事：
                        //     · 权限不足   = 危害还在，处置没做到 ⇒ **真 half-open，必须报**
                        //     · 进程已退出 = 危害自己没了 = 处置其实成功了 ⇒ 不该报
                        //   混报会凭空造出假故障，把真 half-open 淹没。
                        if (termErr == ERROR_INVALID_PARAMETER) targetGone = true;
                        LogDbg("[real-time] 终止进程失败 pid=" + std::to_string(pid) +
                               " " + p + "（tag=" + tag + "）—— 原因：" + termWhy +
                               "（Win32=" + std::to_string((unsigned long)termErr) + "）");
                        detail += std::string("\n尝试自动终止该进程失败：") + termWhy + "。";
                    }
                    // ---- C2 处置闭环断言：到此为止，进程层面「做成了什么」 ----
                    //  成功终止 = 一件实事做成；失败（权限/已退出）= 一件都没做成。
                    //  注意：这里只统计**进程层面**的动作，文件隔离由上面那段独立记账。
                    if (terminated) anyAction = true;
                } else if (reputableBlock) {
                    LogDbg("[real-time] 高危行为命中但进程签名可信 → 信誉门拦截，跳过终止: " + p +
                           "（tag=" + tag + "）");
                    detail += "\n进程有可信厂商签名，已跳过终止（仅记录行为）。";
                }
                {
                    std::lock_guard<std::mutex> lk(g_resultMutex);
                    // 已在 findings 里（如刚被全盘扫到）则不重复入列
                    bool dup = false;
                    for (const auto& f : g_result.findings) if (f.path == p) { dup = true; break; }
                    /* ★★ 2026-11-16 误报治理：**旁证不进「待处置」清单**。
                       银泊实测：一次扫描的待处置清单里 45 条有 23 条是「疑似随机名落地（旁证）」，
                       全都指向 WorkBuddy 自带的 PortableGit 工具（mkdir/bash/date/cp/mv/grep…）。
                       根因是 QuickProbeExecutable 第二段「可疑位置 + 未签名 = 多弱信号 → 可疑层」——
                       而 AppData\Local\Programs 这种 Electron 应用的标准安装目录被当成了"可疑位置"，
                       于是任何未签名工具一启动就投一条旁证。

                       口径修正：**旁证的价值是"背景信息"，不是"待你处置"**。
                       lv==1 只留在实时事件流（防护页能看见）+ 日志，不占待处置清单；
                       清单只收「已经动手 / 需要人决定」的高危项（lv>=2 或字节同一性命中）。
                       这样既没有漏报（旁证本来就不驱动任何处置），也不再逼用户处理噪声。 */
                    const bool worthListing = (lv >= 2) || hashHit;
                    if (!dup && worthListing) AddEngineFinding(g_result, sf::EngineId::Behavior, tag.c_str(),
                                               {"实时防护", sev, title, detail,
                                                sf::BaseName(p), p});
                    else if (!dup)
                        LogDbg("[real-time] 旁证（1 级）仅记录，不进待处置清单: " + p);
                    // 信誉门：可信进程不拉 infected（GUI 不显示"已感染"）
                    if (lv >= 2 && !reputableBlock) { g_result.status = "infected"; g_result.score = 200; }
                    g_result.timestamp = NowStr();
                }
                LogDbg("[real-time] " + sev + " [" + tag + "] " + p +
                       (terminated ? " [已终止]" : "") +
                       (reason.empty() ? "" : ("  ｜理由：" + reason)));

                // ---- C2 处置闭环断言：判定与处置的「对账」 ----
                //  走到这里，判定已定档、处置已尝试完。两种结果都算正常：
                //    · 做了（终止或隔离）⇒ 一致
                //    · 被信誉门拦下 ⇒ 设计决策，不算故障（已单独落日志）
                //  真正的故障只有一种：**应该处置，却一件都没做成**
                //    —— 这正是今天查出的三处「判了不处置」的形态。
                //  断言打在**出口**上，所以任何一条新增的处置分支漏接都不会漏检。
                if (expectDispose && !anyAction && !targetGone) {
                    g_halfOpen.fetch_add(1);
                    LogDbg("[real-time] ★★ [half-open] 判定了却**一件都没处置**：lv=" +
                           std::to_string(lv) + " tag=" + tag + " pid=" + std::to_string(pid) +
                           " " + p + "（理由：" + reason + "）—— 处置链与判定链脱节，请查该分支");
                }
                if (lv >= 2 && !reputableBlock) {
                    // MBR 归因登记 + 弹卡归因数据：可疑活动窗口期内的
                    // MBR 变更要能追到这个进程头上（bootguard 10 分钟窗）
                    boot::NoteSuspicion(pid, p);
                    // ★ 2026-09-24：标题与正文按"是否真的隔离了文件"分流 ——
                    //   隔离成功时给的是**可撤销**的卡片（撤销 = 文件搬回原位），
                    //   没隔离成时才退回"进程已终止、不可撤销"的老文案。
                    //   绝不假装可撤销：token 为空时若仍走五参版本，卡片按钮会
                    //   postMessage 出 'undo:'（服务端解析失败）—— 那是假按钮。
                    // ★ 按「是不是库中命中」分开文案（2026-09-25）：
                    //   库中命中 = 字节同一性（确凿）；其余 = 行为/启发式（疑似）。
                    //   与落地路径（LandedAlertWatch）保持同一口径 ——
                    //   「同一类命中在两条链路上有不同文案」正是本项目反复吃亏的模型。
                    const bool hashTag = (tag == "hashdb");
                    // ★ 2026-11-25 分级模式：非铁证未处置 —— 标题必须说「检测到」而非
                    //   「已拦截」，否则卡片谎报战果（项目反复踩的图文不符坑）。
                    const bool observeOnly = tiered && lv >= 2 && !allowDispose;
                    const std::string alertTitle = observeOnly
                        ? std::string("检测到可疑行为（已记录待研判）")
                        : (quarantineId.empty()
                            ? (hashTag ? std::string("Silvox Security 安全网络发现已知的病毒文件")
                                       : std::string("可疑行为已自动拦截"))
                            : (hashTag ? std::string("Silvox Security 安全网络发现已知的病毒文件")
                                       : std::string("可疑程序已拦截并隔离")));
                    // ★ 2026-11-15：不再无条件报"已自动终止"。OpenProcess 失败 /
                    //   TerminateProcess 被拒时 terminated=false，这行原本照样报捷，
                    //   与账本里的处置结论互相打脸。文件已隔离也算处置成功。
                    const bool disposed = terminated || !quarantineId.empty();
                    /* 四种结果四句话，别再混：仅记录 / 挂起（可恢复）/ 已终止 / 没做成。 */
                    const std::string disposeWord = observeOnly
                        ? std::string("已按 EDR 分级策略记录并告警，未自动终止（非确定性铁证）。")
                        : (suspendedByPolicy
                            ? std::string("已挂起该进程（可恢复）。")
                            : (disposed
                                ? std::string("已自动终止该进程。")
                                : std::string("尝试终止该进程但未成功（原因见服务端日志）。")));
                    SetLastAlertInfo(alertTitle,
                                     "「" + sf::BaseName(p) + "」命中判定（" + tag +
                                     "），" + disposeWord +
                                     (quarantineId.empty()
                                        ? std::string()
                                        : "\n该文件已移入隔离区，点下方「撤销我的处理」可还原回原位。") +
                                     (reason.empty() ? "" : ("\n判定依据：" + reason)),
                                     sf::BaseName(p), sf::EngineId::Behavior,
                                     suspendedByPolicy ? "suspend" : "",
                                     suspendedByPolicy ? (uint32_t)pid : 0u,
                                     tag);   // ★ 检测依据灰字：命中规则缩写
                    // 进程终止本身不可撤销（进程不能复活）；但**文件隔离可以**。
                    // 所以：有 quarantineId → 传 "30"+id 让卡片出现可用的撤销按钮；
                    //       没有 → 只弹四参版本（无撤销按钮）。
                    //
                    // ---- 行为链记录：进程行为是链条的"执行"环节 ----
                    //  detail 里带上机器可读的规则 tag 与命中原因（放 extra），
                    //  这样行为图即使不展开也能看出"是被哪条规则拦的"。
                    const std::string undoToken = quarantineId.empty()
                        ? std::string() : ("30" + quarantineId);
                    trace::Record(trace::Kind::Process, sf::BaseName(p),
                                  "命中判定（" + tag + "），" +
                                  (disposed ? std::string("已自动终止该进程")
                                            : std::string("尝试终止该进程但未成功")) +
                                  (quarantineId.empty() ? std::string()
                                                        : "，并把文件移入隔离区"),
                                  p, undoToken, true, 200);
                    // ★ risk 取值与卡片文案的对应（值在 toast.cpp BuildHtml 与
                    //   index.html deriveFlags **两处**被解释，加值必须同步两处）：
                    //     · 文件确实进了隔离区 → quarantine（疑似）/ hashlanded（确凿）
                    //       → 卡片渲染「…已拦截并隔离」+「撤销我的处理」（token = 30+id）
                    //     · 隔离失败（被占用／权限不足）→ 退回落地的 proc 档：
                    //       卡片渲染「可疑行为已自动拦截」且**不给撤销按钮** ——
                    //       进程杀错了不能复活、文件也没搬走，谎称可撤销就是做假按钮。
                    //       （已知恶意样本落到这一档时标题会被弱化成"可疑行为"，
                    //         这是**刻意**的：宁可低估，也不能说"已隔离"而其实没隔离。
                    //         真实结论由 lastalert 回填的副标题承担。）
                    //   ⚠️ 2026-09-25 修：「quarantine」此前在 toast.cpp 与 index.html
                    //      里**都没有分支**，会一路落到 STATUS==='infected' 兜底分支 ——
                    //      标题错成「高危：疑似环境异常」、按钮错成「清除威胁」，
                    //      撤销入口没渲染 → **隔离了却撤不回来**。已在两处补齐。
                    if (!undoToken.empty())
                        sf::NotifyAnomaly("infected",
                                          hashTag ? "hashlanded" : "quarantine",
                                          undoToken, true);
                    else
                        sf::NotifyAnomaly("infected", "proc");
                }

                // ============================================================
                //  ★ EDR 处置回写（2026-11-15）
                // ============================================================
                //  【它补的是什么】此前隔离、杀进程、回滚之后**账本一无所知** ——
                //  案卷上只有"判了高危"，没有"后来怎么处理的"。于是「判了却一件都
                //  没做成」与「判了并处置成功」在账本里长得一模一样，
                //  而这正是本项目反复吃亏的那类静默（铁律：没结论也要留痕）。
                //
                //  【未处置也必须写】信誉门放行 / 自家 Agent 树 / 进程已自行退出，
                //  这三种都是**设计决策**，不是故障 —— 但必须在案卷里说明原因，
                //  否则事后看到"判了高危却什么都没有"，第一反应一定是"坏了"。
                //  把"为什么不处置"写在案卷上，比写在服务端日志里更靠近用户视角。
                //
                //  【档位只升不降】RecordAction 内部取 max：先记 Log 再记 Terminate
                //  是升级；反过来（先 Terminate 后 Log）不会把结论抹掉。
                if (!edrCode.empty()) {
                    sf::edr::Disposition act = sf::edr::Disposition::Log;
                    std::string note;
                    if (!quarantineId.empty()) {
                        act  = sf::edr::Disposition::Block;
                        note = "已终止该进程，并把文件移入隔离区（id=" + quarantineId + "）";
                    } else if (terminated) {
                        act  = sf::edr::Disposition::Terminate;
                        note = "已终止该进程";
                    } else if (reputableBlock) {
                        note = "进程签名可信，按信誉门跳过终止（仅记录）";
                    } else if (ownAgentHold) {
                        note = "属本产品 Agent 进程树，按设计不自动终止（仅记录）";
                    } else if (targetGone) {
                        note = "目标进程已自行退出";
                    } else if (lv < 2 || pid == 0) {
                        note = "等级为可疑，按策略只记录";
                    } else {
                        note = "处置未成功（原因见服务端日志）";
                    }
                    try {
                        sf::edr::RecordAction(edrCode, act, note);
                    } catch (...) {
                        sf::NoteSwallowed("service.cpp:edr-action");
                    }
                }
            }
        }}

// ETW 消费回调：etwproc 消费线程上调用，直接进判定管线
static void OnEtwProcessEvent(const sf::etwproc::ProcEvent& e) {
    // ★ 2026-10-01：跳过**我们自己起的存活探针**进程（见 ProcessWatch 的心跳看门狗）。
    //   探针是 `cmd.exe /c exit`、父进程是服务本身 —— 若放进判定管线，既每 30 秒
    //   白跑一遍全量判定（噪声 + 无谓开销），又可能撞上"服务拉 cmd"这类父子链规则
    //   而产生自产误报。探针的用途只是"证明事件通道还通"，不该进业务链。
    if (sf::etwproc::IsProbePid(e.pid)) return;

    // ★ EDR 统一账本（2026-10-31）：先记账，再判定。
    //   记账的是"发生过什么"，与判定结果无关 —— 判定失败/放行也要能查到这条进程。
    //   这是"行为链"的数据来源：事后问"这个进程谁拉起来的、还干了什么"靠它回答。
    {
        sf::edr::Event ev;
        ev.atMs  = e.atMs;
        ev.kind  = sf::edr::Kind::ProcStart;
        ev.pid   = e.pid;
        ev.ppid  = e.ppid;
        ev.image = e.image;
        ev.source = "etwproc";
        sf::edr::Publish(ev);
    }

    HandleNewProcess(e.pid, e.image);
}


class WmiSink : public IWbemObjectSink {
    LONG m_ref = 1;
public:
    ULONG STDMETHODCALLTYPE AddRef() override { return (ULONG)InterlockedIncrement(&m_ref); }
    ULONG STDMETHODCALLTYPE Release() override {
        LONG r = InterlockedDecrement(&m_ref);
        if (r == 0) delete this;
        return (ULONG)r;
    }
    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID riid, void** ppv) override {
        if (riid == IID_IUnknown || riid == IID_IWbemObjectSink) { *ppv = this; AddRef(); return S_OK; }
        *ppv = nullptr; return E_NOINTERFACE;
    }
    HRESULT STDMETHODCALLTYPE Indicate(LONG lObjCount, IWbemClassObject** apObjArray) override {
        for (LONG i = 0; i < lObjCount; ++i) {
            VARIANT vt; VariantInit(&vt);
            if (FAILED(apObjArray[i]->Get(L"TargetInstance", 0, &vt, 0, 0)) || vt.vt != VT_UNKNOWN) { VariantClear(&vt); continue; }
            IWbemClassObject* ti = nullptr;
            if (SUCCEEDED(vt.punkVal->QueryInterface(IID_IWbemClassObject, (void**)&ti)) && ti) {
                // ---- 取 ExecutablePath / ProcessId ----
                std::string p;
                unsigned long pid = 0;
                VARIANT ep; VariantInit(&ep);
                if (SUCCEEDED(ti->Get(L"ExecutablePath", 0, &ep, 0, 0)) && ep.vt == VT_BSTR && ep.bstrVal && ep.bstrVal[0]) {
                    int n = WideCharToMultiByte(CP_UTF8, 0, ep.bstrVal, -1, nullptr, 0, nullptr, nullptr);
                    if (n > 1) { p.resize(n - 1); WideCharToMultiByte(CP_UTF8, 0, ep.bstrVal, -1, &p[0], n, nullptr, nullptr); }
                }
                VariantClear(&ep);
                VARIANT vpid; VariantInit(&vpid);
                if (SUCCEEDED(ti->Get(L"ProcessId", 0, &vpid, 0, 0)) && vpid.vt == VT_I4) pid = (unsigned long)vpid.lVal;
                VariantClear(&vpid);

                if (!p.empty()) HandleNewProcess(pid, p);
                ti->Release();
            }
            VariantClear(&vt);
        }
        return WBEM_S_NO_ERROR;
    }
    HRESULT STDMETHODCALLTYPE SetStatus(LONG, HRESULT, BSTR, IWbemClassObject*) override { return WBEM_S_NO_ERROR; }
};

// ---------------------------------------------------------------------------
//  落地前置捕获消费线程（2026-09-19 新增）
// ---------------------------------------------------------------------------
//  为什么需要：银狐链条是「下载 → 落盘 → 自启」。回滚引擎（rollback.cpp）
//  已经把"落盘那一刻"的初筛结果放进队列（见 ProbeLandedFile），
//  但那是**纯文件视角**（路径 + 文件名 + 文件头），不知道是谁写入的。
//  本线程负责把它接到**进程视角**：对刚落地的高危文件，
//  用 QuickProbeExecutable + JudgeProcess 做一次完整判定，
//  命中就写 findings + 弹窗（并可终止 —— 见 WmiSink 的分级终止）。
//
//  为什么要独立线程而不是塞进 GuardThread：GuardThread 是秒级的轻量巡检，
//  本线程是 5 秒级轮询队列，生命周期与扫描无关，混在一起会让调度更难懂。
static void LandedAlertWatch() {
    LogDbg("[landed] 落地捕获消费线程已启动");
    while (!g_stop.load()) {
        if (WaitForSingleObject(g_stopEvent, 5000) != WAIT_TIMEOUT) break;

        std::string json = rb::TakeLandedAlertsJson();   // 取走即清空
        // 极简解析：逐条抠出 path / reason（不引第三方 JSON 库，与项目一贯做法一致）
        size_t pos = 0;
        int handled = 0;
        while (handled < 16) {                            // 单轮上限，避免突发事件刷屏
            size_t p1 = json.find("\"path\":\"", pos);
            if (p1 == std::string::npos) break;
            p1 += 8;
            // ★★★ 2026-10-02 严重误报修复（System32 正版组件被判「无可信签名」并锁死原件）
            //   生产者 rollback.cpp::TakeLandedAlertsJson 走 JsonString() → 标准 JSON 转义，
            //   路径里的每个 '\' 都写成 "\\"。而这里以前直接把两个引号之间的**原文**当路径用
            //   → 服务内部拿到的是 "C:\\WINDOWS\\system32\\cmd.exe"（双反斜杠）。
            //   危害不是"打不开文件"（Win32 自动折叠重复分隔符 → 复制副本、算哈希、加锁全都
            //   照常成功，所以故障完全静默），而是**前缀比较类判定静默失效**：
            //     scanner.cpp HasCatalogSignature 用 ToLowerW(path).compare(0,n,%SystemRoot%)
            //     判"在不在 Windows 目录下" → "c:\\windows" 与 "c:\windows" 第 3 个字符就不等
            //     → 直接 return false = 「无可信签名」→ 右腿送检 → 且被本轮送检封锁锁住原件。
            //   实证（guard.log 2026-10-02 16:39 批次，服务启动后 6 秒内）：refsdedupsvc /
            //   msra / TieringEngineService / dsregcmd / sc / powershell / cmd / Conhost
            //   共 8 个微软正版组件全部被判无签名并锁死，日志里这 8 条的路径都是双反斜杠。
            //   正确做法有两步，缺一不可：
            //     ① 找结束引号时**跳过转义字符**（否则值里含 \" 会提前截断）；
            //     ② 取出的原文必须过 JsonUnescape() 还原（这才是路径本身）。
            size_t p2 = p1;
            while (p2 < json.size()) {
                if (json[p2] == '\\' && p2 + 1 < json.size()) { p2 += 2; continue; }  // 跳过转义字符
                if (json[p2] == '"') break;
                ++p2;
            }
            if (p2 >= json.size()) break;
            std::string path = sf::JsonUnescape(json.substr(p1, p2 - p1));
            pos = p2 + 1;
            if (path.empty()) continue;

            // ---- ★ 实时防护总闸（2026-10-16，决策清单 P-7）----
            //  落地捕获是独立于进程事件的第三条实时链路，必须各自设闸 ——
            //  只闸 HandleNewProcess 会出现"进程不拦了，落地文件照样被隔离"的撕裂状态。
            //  整轮跳过（不是逐条 continue）：关防护期间不该做任何判定/送检/隔离。
            if (sf::RealTimeGuardOff()) {
                static std::atomic<int> s_rtLanded{ 0 };
                if ((s_rtLanded.fetch_add(1) % 500) == 0)
                    LogDbg("[rtguard] 实时防护已关闭：落地捕获本轮不处理（累计跳过 " +
                           std::to_string(s_rtLanded.load()) + " 轮）");
                break;
            }

            // ⓪ ★★ 病毒库点查 —— 先于一切启发式，**也先于 packscan 分流**。
            //    2026-09-26 修「压缩包命中云库却毫无反应」：库条目可能就是压缩包
            //    本身的 SHA-256（theZoo 类投递形态——官方 .sha256 记的是 zip 自身
            //    哈希）。旧顺序 packscan 分流在前 → zip 一律 continue，哈希判定
            //    被整段跳过 → 命中库也无任何反应。现在先查库：命中则掉出分流
            //    走下方通用「lv>=2 自动隔离」路径；不命中才交 packscan 异步解包。
            //    （放在"落地"这一刻尤其合适：文件刚落盘、内容尚未变化，这里算出
            //    的哈希就是它将来被执行时的哈希，且 pehash 缓存可复用。）
            //   使"谁判的"贯穿到隔离台账的引擎字段（hash / localmal）。
            std::string hashWhy, hashEng;
            bool hashHit = false;
            {
                const sf::hashverdict::Hit hh = sf::hashverdict::MaliciousVerdictEx(path);
                hashHit = (hh.level >= 2);
                hashWhy = hh.why;
                hashEng = hh.engine;
            }
            // ★ 2026-11-29（开源构建）：第三方云查已移除，铁证只来自本地特征库。

            // ★ 压缩包落地：归档不适用 QuickProbeExecutable（它只认 PE/脚本，
            //   归档到那行就 return 0），且解包是秒级 + 大量磁盘 I/O 的重活，
            //   **绝不能**在这个 5 秒轮询的实时循环里同步做 —— 攻击者连续丢几个
            //   大压缩包就能把实时防护拖死（可被利用的 DoS 面）。
            //   哈希命中 → 不分流，直接走通用隔离链（四道锁 + 索引 + 可撤销）；
            //   不命中 → 只入队，扫描交给 packscan 的独立消费者线程（异步、串行）。
            //
            // ★ 2026-10-03 澄清（此前我误判此处是断点，核实后不是）：
            //   这个 `continue` 本身**是对的** —— packscan 已在 `service.cpp:1857`
            //   接了 `SetSink(&OnPackHit)`，命中 level>=2 会回调 `OnPackHit`
            //   走隔离+弹卡，处置链是通的（异步是为了防 DoS，不是为了漏处置）。
            //   ★ 真正的漏洞在**分流条件**：`IsArchiveExt` 只认 21 种归档扩展名
            //     （packscan.cpp:62-66），**`.exe` 不在内** ⇒ 而银狐本体恰恰是
            //     **PE 头的安装器**（Inno/NSIS 自解压包，扩展名是 .exe）⇒
            //     它永远进不了 packscan 队列，只能靠 DeepProbeExecutable 单文件判定，
            //     而单文件判定看不见包内的载荷。
            //   ⇒ 判据从「扩展名像不像归档」改成「**外层类型是不是安装器**」。
            //   用 DeepProbeExecutable 已在 2870 行算出的类型，这里复用其结论。
            if (packscan::IsArchiveExt(path) || LooksLikeInstallerExe(path)) {
                if (!hashHit) {
                    packscan::Enqueue(path);
                    continue;
                }
                // 哈希命中：落出本分支，lv = hashHit ? 2 → 走下方 QuarantineLanded。
            }

            // 完整判定（复用与前台扫描完全相同的判定核心，避免规则两套）
            // ★ 2026-10-18：**本地库命中给 2 档（铁证）**，与实时判定票、扫描链三处同口径。
            //   （此前一版因库里混着 Git 工具误条目而降为 1 档旁证；现已修好入库门槛
            //     `localmal_policy` 并清掉存量脏数据，故恢复。详见上方 hash 票处的说明。）
            const bool locMalHit = (hashEng == "localmal");
            int lv = hashHit ? 2 : QuickProbeExecutable(path);

            // ★★★ 2026-10-31：落地路径补 Melix（西瓜 EMBER V3 树集成）。
            //
            //   此前实测确认的漏洞：落地判定只有 hash + QuickProbe 两层，
            //   而 `melixprobe::ProbeFile` 只在扫描链与"进程实时链路"里被调用 ——
            //   银狐的典型形态恰是「随机名 + 新样本 + 无 hash」，
            //   落地那一刻最先进的引擎完全缺席，只剩最弱的一层在守。
            //
            //   阈值沿用模型 meta（hard_block 0.97 / soft_review 0.85）：
            //     ≥97%   → lv=2，与 hash 命中同档，走通用隔离链
            //     85~97% → lv=1，只记录；但下面 `if (lv >= 1 || unsignedSusp)`
            //              会触发现有「异步送沙箱」分支 ⇒ 自动进沙箱排队等动态结论
            //   与扫描链、实时链路同口径（ML. 前缀才给 solo），不新增第二套规则。
            //
            //   走 Throttled 版本：与实时链路共用"每分钟 30 次"的全局预算，
            //   避免两条路径各算一份（那样实际是 60 次/分钟，预算形同虚设）。
            // ★ 2026-11-29（开源构建）：落地链的模型判定已移除。
            //   lv 仍由 hash / QuickProbe / DeepProbe 三层决定，沙箱分流链路不变。
            const bool mlHit = false;
            // ★ 2026-09-24：实时链路接内容 probe —— 消除与全盘扫描的口径差。
            //   实证（虚拟机）：同一个 YouDaoX64.exe，全盘扫描判 level=2 / 300 分
            //   （probe 引擎命中家族串 + INNO 特征），实时链路只给「1 级旁证」。
            //   根因：QuickProbeExecutable 建模的是"随机名落地"这一种形态，
            //   而真实样本命名正常 → 直接判 0。这里在它判 0 时补一次完整内容判定，
            //   两条链路从此同一套判据（probe.cpp 的 ScanTargetFile）。
            std::string deepNote;
            if (lv == 0) {   // 本地库/云库命中已直接 2 档，无需再补内容判定
                std::string dTitle; int dScore = 0;
                int dl = DeepProbeExecutable(path, &dTitle, &dScore);
                if (dl > lv) {
                    lv = dl;
                    deepNote = "\n内容判定命中：" + dTitle +
                               "（" + std::to_string(dScore) + " 分）";
                }
            }
            if (hashHit) deepNote = "\n" + hashWhy + "（已知恶意样本）。";
            std::string detail;
            std::string quarantineId;   // 非空 = 已自动隔离（撤销 token 的后 8 位）
            // ★ 2026-09-27 修正（银泊指出）：门禁不能只认"随机名"。
            //   正常名 + 内容引擎一时看不出的病毒安装包会落进 lv==0 直接放过 —— 给正常名
            //   恶意样本留后门（病毒常伪装成 setup/installer/update 这类正常名）。
            //   改法：除 lv==1 外，凡是「高发区落地的非可信签名可执行体」也送沙箱动态分析
            //   —— 名字正常与否无所谓，关键看有没有可信签名（正经厂商安装器有签名，
            //   恶意安装包通常没有）。病毒库命中(hashHit)走 lv>=2 直接隔离，不在此重复送。
            //   ⚠️ 代价：会把落进高发区的无签名良性工具也送沙箱（良性但无签名很常见），
            //      由 sandbox 的「按路径去重 + 每小时 12 次限流」兜底，不会把沙箱当耗材烧。
            auto extMatch = [&](const char* e) {
                const size_t n = path.size(), m = strlen(e);
                return n >= m && _strcmpi(path.c_str() + n - m, e) == 0;
            };
            const bool exeLike = extMatch(".exe") || extMatch(".com") || extMatch(".scr") ||
                                 extMatch(".dll") || extMatch(".sys");
            const bool unsignedSusp = exeLike && !SigTrustedCached(path) && !hashHit;
            if (lv >= 1 || unsignedSusp) {
                detail = (hashHit ? std::string("文件在落地高发区被创建时即被捕获。")
                                  : std::string("文件在落地高发区被创建时即被捕获，命中初始筛查。"))
                         + deepNote;
                if (lv >= 2) {
                    // 正经杀软模式（银泊 09-19）：高危落地载荷自动隔离，可撤销移回原位
                    // ★ 引擎随判据走：整文件哈希命中＝字节同一性（特征库·哈希 /
                    //   本地恶意库）；否则是形态/内容启发式判定（落地高发区 + 形态
                    //   可疑）＝行为引擎。
                    // ★ 2026-10-18：命中引擎细化到 localmal（原先把两者都盖成 Hash，
                    //   导致隔离台账里"误报来自哪个库"查不出来）。
                    const sf::EngineId hitEng =
                        hashHit ? (locMalHit ? sf::EngineId::LocalMal
                                             : sf::EngineId::Hash)
                                : sf::EngineId::Behavior;
                    quarantineId = QuarantineLanded(path, kQuarReasonDefault,
                                                    // ★ 只有字节同一性（hash/localmal）才够格入库；
                                                    //    landed-heuristic 是随机名落地启发式 —— 误报真凶
                                                    AutoAddLocalDb(hitEng, /*sandboxStrong=*/false, path),
                                                    hitEng,
                                                    hashHit ? (locMalHit ? "landed-localmal"
                                                                         : "landed-hash")
                                                            : "landed-heuristic");
                    boot::NoteSuspicion(0, path);   // MBR 归因登记
                    detail += quarantineId.empty()
                        ? "\n自动隔离失败（文件被占用或权限不足），请手动处理。"
                        : "\n已自动隔离该文件（先处置，误判可点「撤销」移回）。";
                    // ★ 衍生物清除联动：银狐一次落地多份随机名副本，隔离了当前这个，
                    //   同一批写进 Temp/ProgramData/Users\Public 的其它副本必须一并清掉
                    if (!quarantineId.empty()) SweepDerivativesFor(path, "landed");
                } else {
                    // ==========================================================
                    //  ★★ 自动送检沙箱（2026-09-27 新增）—— 补上设计里断掉的那一段
                    // ==========================================================
                    //  lv==1 的确切含义：静态初筛**判拿不准**。
                    //  初筛看到了旁证（随机名 / 可疑位置 / PE 异常 / 家族特征串…），
                    //  但完整内容判定不认账 —— 不够格直接隔离，也**不该直接放行**。
                    //  这正是 sandbox.h 顶部写的那个候选池：
                    //      「静态初筛判『拿不准』的样本 → 送进沙箱跑一遍 → 看它落什么」
                    //  在此之前这条链**只存在于注释里**：送检只能人手点（sandboxscan）。
                    //
                    //  ★ 为什么必须异步：一次沙箱分析要几十秒（建箱 → 送检 → 观察
                    //    窗口 → 采样 → 销毁）。这里是 5 秒轮询的**实时路径**，就地
                    //    同步做会把整条落地防护拖死 —— 攻击者连丢几个样本就能造成
                    //    可被利用的 DoS 面。与 packscan 完全同一条纪律。
                    //  ★ 为什么必须去重：样本自身会反复触发落地事件，指纹级抖动
                    //    就能把队列刷满、把沙箱当一次性耗材烧掉。
                    //  ★ waitSec=0 → 用沙箱模块的默认观察窗口（不在这里写死时长，
                    //    否则调窗口要改两处，且两处一定会走偏）。
                    //
                    //  ⚠️ 这里**只入队**，不做任何处置：结论出来后由
                    //     OnSandboxReport 统一决定（malicious 才隔离）。
                    //     判定与处置分家的原因：送检是"取证"，处置是"裁决"，
                    //     取证期间不能先动手 —— 那等于用静态旁证替动态结论背书。
                    //  ★ 2026-10-01：入队时必须**报出触发腿**，否则无法验证新引擎。
                    //   问题（银泊指出）：两条腿以前在 guard.log 里长得一模一样 ——
                    //   原来那行只打「路径 / 去重 / 队列深度」。用随机名样本做测试时
                    //   永远走左腿、右腿一次没触发，但日志看不出任何区别 →
                    //   **新引擎"跑过没有"不可验证**（典型半通故障：功能在，无从观测）。
                    //   现在拆开：lv>=1 = 左腿；lv==0 且 unsignedSusp = 右腿。
                    std::string whySend =
                        (lv >= 1)
                        ? ("左腿 lv=" + std::to_string(lv) +
                           "（随机名画像/内容判定命中，与文件名形态相关）")
                        : std::string("右腿 unsignedSusp（正常名 + 无可信签名 + 未命中哈希"
                                      "→ 与文件名无关的新送检引擎）");
                    sf::sandbox::EnqueueScan(path, /*dryrun=*/false, /*waitSec=*/0,
                                             /*dedup=*/true, whySend.c_str());
                    detail += "\n已加入沙箱动态分析队列（静态初筛拿不准 → 送进沙箱"
                              "跑一遍看它到底干什么；结论稍后单独出卡）。";
                }
            } else {
                continue;   // 初筛过了但完整判定不认账 → 不报（宁可漏报不误报）
            }

            {
                std::lock_guard<std::mutex> lk(g_resultMutex);
                bool dup = false;
                for (const auto& f : g_result.findings) if (f.path == path) { dup = true; break; }
                if (!dup)
                    // ★ 引擎随判据走：命中哈希 = 字节同一性（特征库·哈希）；否则是形态/内容启发式
                    AddEngineFinding(g_result,
                                     hashHit ? sf::EngineId::Hash : sf::EngineId::Behavior,
                                     hashHit ? "landed-hash" : "landed-heuristic",
                                     { "落地捕获", lv >= 2 ? "高" : "中",
                                                  hashHit ? "落地即捕获已知恶意样本"
                                                          : (lv >= 2 ? "落地即捕获可疑载荷"
                                                                     : "落地即发现可疑文件（旁证）"),
                                                  detail + "\n" + path,
                                                  sf::BaseName(path), path });
                if (lv >= 2) { g_result.status = "infected"; if (g_result.score < 200) g_result.score = 200; }
                g_result.timestamp = NowStr();
            }
            LogDbg("[landed] 落地捕获命中（" + std::to_string(lv) + "级）: " + path +
                   (quarantineId.empty() ? "" : " [已隔离]"));
            if (lv >= 2) {
                if (!quarantineId.empty()) {
                    // ★★ 两类命中的口径必须分开（2026-09-25 新增 hashlanded）：
                    //   库中命中 = **字节同一性** —— 「这就是病毒库里记录的那个样本」。
                    //     结论确凿，用户动作只有一个：清掉（「撤销」只是为了兜误判）。
                    //   启发式命中 = **形态可疑** —— 「它长得像恶意样本」。
                    //     结论是概率，用户动作是"看一眼再决定"。
                    //   混成一张卡，用户就分不出「确凿」与「疑似」，也就无从判断
                    //   该不该点「撤销」——而把确凿样本恢复回去等于主动放行已知恶意。
                    //   所以 risk 值、标题、副标题、行为链描述四处全部按命中来源分开。
                    //
                    //   risk 值在三个地方有白名单/映射，新增值必须同步：
                    //     toast.cpp BuildHtml（WebView2 路径）
                    //     toast-app/resources/app/main.js parseArgs（Electron 路径）
                    //     toast-app/resources/app/index.html deriveFlags（Electron 渲染）
                    const std::string riskKey = hashHit ? "hashlanded" : "landed";
                    // ★ 2026-11-26（银泊）已知病毒文件弹窗统一品牌文案：
                    //   本地库 / 西瓜云查命中（字节同一性）都用这一句。
                    SetLastAlertInfo(hashHit ? "Silvox Security 安全网络发现已知的病毒文件"
                                             : "落地载荷已自动隔离",
                                     hashHit
                                       ? ("「" + sf::BaseName(path) +
                                          "」与病毒库中的已知恶意样本一致，已自动隔离。")
                                       : ("「" + sf::BaseName(path) +
                                          "」在落地高发区被创建且形态可疑，已自动隔离。"),
                                     sf::BaseName(path), hashHit ? sf::EngineId::Hash : sf::EngineId::Behavior);
                    // ---- 行为链记录：落地是链条的**起点**（"下载 → 落盘"）----
                    //  这是行为图里最有价值的一条 —— 用户能看到"它是怎么进来的"。
                    //  detail 用来源 + lv 区分「库中确凿 / 高危载荷 / 旁证级可疑」（诚实口径）。
                    trace::Record(trace::Kind::Landed, sf::BaseName(path),
                                  (hashHit
                                     ? "病毒库命中的已知恶意样本在落地高发区被创建，已自动隔离："
                                     : (lv >= 3 ? "高危载荷在落地高发区被创建，已自动隔离："
                                                : "可疑文件在落地高发区被创建，已自动隔离：")) + detail,
                                  path, "30" + quarantineId, true, 200);
                    sf::NotifyAnomaly("infected", riskKey, "30" + quarantineId, true);
                } else {
                    sf::NotifyAnomaly("infected");   // 隔离失败 → 普通告警卡（清除威胁）
                }
            }
            handled++;
        }
    }
    LogDbg("[landed] 落地捕获消费线程已退出");
}

// ---------------------------------------------------------------------------
//  网络外联监听（第四个实时防护事件源，2026-09-22）
//
//  定位：银狐 / ValleyRAT / 挖矿 / 银行木马的共同出口 —— **它们最终都要外联**。
//  前三个事件源覆盖「下载 → 落盘 → 自启」，本线程补上「连出去想干什么」。
//
//  能力边界（写卡片文案时必须守住，见 docs/six-class-detection-plan.md §四）：
//    纯用户态，ETW 是**事后通知** —— 我们看到 id=10 时连接已经建好了。
//    所以这里能做的是「发现外联 → 处置该进程」，**不是**「阻断这次连接」。
//    无内核级阻断能力，任何"已阻止连接"的文案都是虚假承诺。
//
//  与 etw.cpp 的关系：复用其采集层的写法（会话/订阅/回调/队列），但独立成模块，
//  原因是判定口径与过滤策略完全不同（进程事件看命令行，网络事件看对端 IP/端口）。
// ---------------------------------------------------------------------------
static void NetWatch() {
    // ⚠️ 已知 IOC 外联判定：命中 C2_IPS / C2_PORTS 是**铁证级**信号。
    //   数据源 iocs.h 的 C2_IPS（13 条）/ C2_PORTS（4 条），与全盘扫描同源 ——
    //   这样"实时拦截"和"事后体检"的结论口径一致，不会出现两者互相矛盾。
    //   队列在 netwatch 的消费线程上被调用，**不得做重活**。
    netwatch::Start([](const netwatch::ConnEvent& e) {
        // ★ EDR 账本（2026-11-15）：只在该 pid 有在期案卷时记 —— 全量外联每秒
        //   数百条，无脑入账会把 3000 条的账本在几秒内冲干净。
        //   WantsEvents 的快速门在空闲时只是一次原子读，不取锁。
        //   ⚠️ 刻意**不**在这里取进程路径（MakeEntityOfPid 是重活，且本 sink 明确
        //      禁止磁盘 I/O 与长等待）；image 留空，案卷本身有主体信息。
        /* ★★ 2026-11-15：去掉 WantsEvents 预过滤。
           判定发生在**进程创建那一拍**，那时案卷还没开，闸门必然返回 false ⇒
           ProcStart 和判定前落地的文件/已连的 IP 全部永久丢失（实测被终止的
           样本 events=0，拓扑只剩两个节点）。现在一律 Publish，由账本决定
           是否归属；未归属的只留在预采集环形缓冲里，等开卷时回填。 */
        {
            sf::edr::Event ev;
            ev.atMs   = e.atMs;
            ev.kind   = sf::edr::Kind::NetConnect;
            ev.pid    = (uint32_t)e.pid;
            ev.target = e.remoteIp + ":" + std::to_string((unsigned)e.remotePort);
            ev.source = "netwatch";
            sf::edr::Publish(ev);
        }
        // 逐条比对已知 C2（条数少，线性扫足够；将来 IOC 变多再上哈希表）
        bool hitIp = false;
        for (const char* ip : iocs::C2_IPS) {
            if (ip && e.remoteIp == ip) { hitIp = true; break; }
        }
        bool hitPort = false;
        for (unsigned short port : iocs::C2_PORTS) {
            if (e.remotePort == port) { hitPort = true; break; }
        }
        // 判定口径：IP 命中即高危；仅端口命中只作旁证（9899/5040 等端口偶有正常软件用）
        // ★ 2026-10-03（P1-1 消灭静默降级）：原实现 `if (!hitIp && !hitPort) return;`
        //   ⇒ 未命中 C2 名单的连接**当场丢弃，连一行日志都不打**。实测代价：
        //   挖矿进程 CPU 100% 烧了一整轮、主防零告警，而日志里对此**毫无痕迹** ——
        //   排障时无法区分「没发生」和「发生了但被丢了」（铁律 24 同族）。
        //   改法：① 矿池端口/协议特征另设**旁证**通道（不进 C2 表，避免污染铁证信号）；
        //        ② 未命中 IOC 的外联改为**按周期统计**落日志，让「静默丢弃」变成可观测。
        if (!hitIp && !hitPort) {
            // ---- 旁证通道一：矿池端口 ----
            bool hitMinerPort = false;
            for (std::size_t k = 0; k < iocs::MINER_PORTS_N && !hitMinerPort; ++k) {
                if (e.remotePort == iocs::MINER_PORTS[k]) { hitMinerPort = true; break; }
            }
            // ---- 旁证通道二：矿池协议串（需要进程命令行，稍后取） ----
            bool hitMinerProto = false;
            std::string minerToken;
            if (!hitMinerPort) {
                ProcEntity me = MakeEntityOfPid((unsigned long)e.pid);
                if (!me.commandLine.empty() && me.commandLine == me.imagePath) {
                    // 命令行读不到（Win10 上是已知问题）⇒ 这条旁证本轮不可用
                    me.commandLine.clear();
                }
                if (!me.commandLine.empty()) {
                    std::string cl = to_lower(me.commandLine);
                    for (std::size_t k = 0; k < iocs::MINER_PROTO_TOKENS_N; ++k) {
                        if (cl.find(iocs::MINER_PROTO_TOKENS[k]) != std::string::npos) {
                            hitMinerProto = true; minerToken = iocs::MINER_PROTO_TOKENS[k]; break;
                        }
                    }
                }
                if (hitMinerProto || hitMinerPort) {
                    // 矿池信号：**必须与进程自身可疑叠加**才处置，绝不单凭端口/协议定罪。
                    ProcEntity ent2 = MakeEntityOfPid((unsigned long)e.pid);
                    if (ent2.imagePath.empty()) return;
                    if (ProcReputable(ent2.imagePath)) return;   // 硬纪律：信誉门优先
                    // ★ `observed` 是 ProcEntity 的字段，**不是 ProcVerdict 的** ——
                    //   打标必须打在实体上、再交给 JudgeProcess，判层才会走 observed 升档。
                    //   （写在 verdict 上是类型错误，编译期就会拦；这里记下来防再犯。）
                    if (sf::ObserveHit(ent2.imagePath)) ent2.observed = true;
                    ProcVerdict mv = JudgeProcess(ent2);
                    if (mv.level < 1) {
                        // 旁证不足以独立升级 ⇒ 落日志留痕，不处置（宁可吵不可瞎）
                        LogDbg("[netwatch] 可疑外联·矿池旁证（未升级）pid=" + std::to_string(e.pid) +
                               " " + e.remoteIp + ":" + std::to_string(e.remotePort) +
                               " 进程=" + ent2.imagePath +
                               " 判据=" + (minerToken.empty() ? std::string("矿池端口") : minerToken) +
                               " 进程判定 lv=" + std::to_string(mv.level) +
                               "（需与进程可疑叠加才处置）");
                        return;
                    }
                    // ★ 显式比较而非 std::max —— <algorithm> 的重载与 windows.h 的
                    //   min/max 宏冲突（MSVC 下模板形式触发 C2589）。
                    if (mv.level < 2)   mv.level = 2;
                    if (mv.score < 120) mv.score = 120;
                    mv.hard = true;
                    mv.tag = "miner";
                    mv.reason = std::string("疑似挖矿行为（") +
                                (minerToken.empty() ? ("连接矿池常用端口 " + std::to_string(e.remotePort))
                                                    : ("命令行含矿池协议特征 " + minerToken)) +
                                "）" + (mv.reason.empty() ? "" : ("；" + mv.reason));
                    mv.level = 2;
                    int mlv = mv.level;
                    if (mlv >= 2) {
                        std::string det = "疑似挖矿：连接 " + e.remoteIp + ":" +
                                         std::to_string(e.remotePort);
                        if (!mv.reason.empty()) det += "。" + mv.reason;
                        LogDbg("[netwatch] ★挖矿外联 pid=" + std::to_string(e.pid) +
                               " " + e.remoteIp + ":" + std::to_string(e.remotePort) + " → 升级 2 级");
                        HANDLE mhp = OpenProcess(PROCESS_TERMINATE | PROCESS_QUERY_LIMITED_INFORMATION,
                                                 FALSE, (DWORD)e.pid);
                        bool mkilled = false;
                        DWORD  merr = ERROR_INVALID_PARAMETER;
                        if (mhp) {
                            mkilled = (TerminateProcess(mhp, 0) != 0);
                            if (!mkilled) merr = GetLastError();
                            CloseHandle(mhp);
                        }
                        if (mkilled) {
                            SweepDerivativesFor(ent2.imagePath, "net");
                            det += "。已自动终止该进程";
                        } else {
                            // ★ 按 GetLastError 分开落日志（铁律：不要把两种原因写在一句里，
                            //   否则排障会被带偏去查"是不是进程自己退了"）
                            LogDbg("[netwatch] 终止挖矿进程失败 pid=" + std::to_string(e.pid) +
                                   " 原因：" + (merr == ERROR_ACCESS_DENIED
                                                ? "权限不足（检查 SeDebugPrivilege 是否已启用）"
                                                : "进程已退出或句柄打开失败"));
                        }

                        // ---- 落账四连（与 C2 路径完全同一套契约，顺序固定）----
                        sf::AddFinding("网络", "高", "疑似挖矿行为", det,
                                       ent2.imagePath, e.remoteIp, 60);
                        sf::EscalateInfected(200);
                        trace::Record(trace::Kind::Process, sf::BaseName(ent2.imagePath),
                                      "挖矿外联：" + det, ent2.imagePath, "", true, 200);
                        SetLastAlertInfo("挖矿行为已自动拦截",
                                         "「" + sf::BaseName(ent2.imagePath) + "」" + det,
                                         ent2.imagePath, sf::EngineId::Behavior);
                        sf::NotifyAnomaly("infected", "proc");
                    }
                    return;
                }
            }
            // ---- 都不是：按周期统计落日志，让「静默丢弃」可观测（不逐条打，量太大）----
            {
                static std::atomic<uint64_t> s_passCount{ 0 };
                const uint64_t n = s_passCount.fetch_add(1, std::memory_order_relaxed) + 1;
                if (n % 500 == 1) {
                    LogDbg("[netwatch] 周期统计：未命中 IOC 的外联事件累计 " + std::to_string(n) +
                           " 条（矿池端口命中 0；这些连接不告警、不处置，仅留痕以便排障）");
                }
            }
            return;
        }

        // ---- 归因：拿到发起外联的进程实体 ----
        ProcEntity ent = MakeEntityOfPid((unsigned long)e.pid);
        if (ent.imagePath.empty()) return;   // 进程已退出，无从处置（且不该凭 PID 猜）

        // ★ 硬纪律二：任何终止动作前必须先过信誉门（防止误杀浏览器/系统组件）
        if (ProcReputable(ent.imagePath)) return;

        // ---- 判定：交给统一判定核心，不自己造阈值 ----
        if (sf::ObserveHit(ent.imagePath)) ent.observed = true;   // 放行后监控打标
        ProcVerdict v = JudgeProcess(ent);
        // 已知 C2 命中 → 至少抬到 level 2（否则 IOC 的意义就没了）
        if (hitIp && v.level < 2) { v.level = 2; v.score = 200; v.hard = true; }

        int lv = v.level;
        if (lv >= 2) {
            // ---- 处置：终止 + 清除衍生物（与 WMI 路径同一条处置链）----
            std::string detail = hitIp
                ? ("与已知恶意服务器 " + e.remoteIp + ":" + std::to_string(e.remotePort) + " 建立了连接")
                : ("连接了可疑端口 " + std::to_string(e.remotePort) + "（" + e.remoteIp + "），且进程本身可疑");
            if (!v.reason.empty()) detail += "。" + v.reason;

            HANDLE hp = OpenProcess(PROCESS_TERMINATE | PROCESS_QUERY_LIMITED_INFORMATION,
                                    FALSE, (DWORD)e.pid);
            bool killed = false;
            if (hp) {
                killed = (TerminateProcess(hp, 0) != 0);
                CloseHandle(hp);
            }
            if (killed) {
                SweepDerivativesFor(ent.imagePath, "net");
                detail += "。已自动终止该进程";
            }

            // ---- 落账四连（顺序固定：结果 → 行为链 → 归因 → 弹卡）----
            sf::AddFinding("网络", lv >= 3 ? "高" : "中",
                           "可疑程序外联", detail, ent.imagePath,
                           hitIp ? e.remoteIp : std::string(), 60);
            sf::EscalateInfected(200);

            trace::Record(trace::Kind::Process, sf::BaseName(ent.imagePath),
                          (hitIp ? "外联已知恶意服务器：" : "可疑外联：") + detail,
                          ent.imagePath, "", true, 200);

            SetLastAlertInfo("可疑程序已自动拦截",
                             "「" + sf::BaseName(ent.imagePath) + "」" + detail,
                             ent.imagePath, sf::EngineId::Behavior);

            sf::NotifyAnomaly("infected", "proc");
        } else if (lv == 1) {
            // 旁证级：只记录不处置，避免误伤正常软件的非常规端口
            sf::AddFinding("网络", "中", "可疑外联",
                           "「" + sf::BaseName(ent.imagePath) + "」连接 " + e.remoteIp +
                           ":" + std::to_string(e.remotePort), ent.imagePath,
                           e.remoteIp, 30);
        }
    });

    // 监视线程：定期汇报运行状况 + 响应停止。
    // ⚠️ netwatch::Start 内部已起两个线程（ProcessTrace + 消费），
    //    本函数只负责守着停止信号并做健康检查，不做采集。
    while (!g_stop.load()) {
        if (WaitForSingleObject(g_stopEvent, 5000) != WAIT_TIMEOUT) break;
        if (!netwatch::IsRunning()) break;   // 采集层自己退了（权限/会话问题）→ 收工
        if (!netwatch::IsHealthy(120000)) {
            netwatch::Stats s = netwatch::GetStats();
            LogDbg("[netwatch] 采集层静默超 2 分钟（recv=" + std::to_string(s.received) +
                   " drop=" + std::to_string(s.dropped) +
                   " parseFail=" + std::to_string(s.parseFail) + "）");
        }
    }
    netwatch::Stop();
    LogDbg("[netwatch] 网络外联监听线程已退出");
}

// ---------------------------------------------------------------------------
//  进程资源监控线程（第八个实时防护事件源，2026-10-03）
// ---------------------------------------------------------------------------
//  定位：挖矿检测的**最后一道兜底**，也是本轮唯一「此前完全不存在」的检测面。
//
//  ★ 为什么必须有（虚拟机真样本实测：挖矿 CPU 100% 烧了一整轮、主防零告警）：
//    那次断链有四环，本线程补的是第四环：
//      ① 命令行在 Win10 上读不到（PEB 时序）⇒ `stratum+tcp`/`xmrig` 规则全落空
//      ② `NetWatch` 里 `if (!hitIp && !hitPort) return;`
//         ⇒ 矿池地址不在 13 条 C2 IP 里 ⇒ 连接事件当场丢弃、连日志都不打
//      ③ `netwatch::IsHealthy` 的 `if (last == 0) return true;`
//         ⇒ 从未收到事件 = 「健康」，故障被完全掩盖（铁律 24 同族，本轮已修）
//      ④ ★ 全工程无进程 CPU 监控 —— 而挖矿的 CPU 高占用是**换不掉**的特征
//
//  ★ 为什么 CPU 比外联更稳：攻击者可以换矿池、改端口、走 HTTPS 隧道（让 ①②③
//    全部失效），但挖矿的本质是**持续做哈希运算** ⇒ CPU 必然长期占用。
//    正规沙软（西瓜 / PYAS）都有资源阈值规则，这是行业标准做法。
//
//  判据与纪律（详见 resmon.cpp）：
//    · 用「持续占用」而非「瞬时峰值」区分（正常高负载是突发，挖矿是持续）
//    · **高 CPU 只是旁证**，必须与进程自身可疑判定叠加才处置 —— 单靠 CPU 就终止
//      会误杀编译器/压缩软件/Defender 全盘扫（这些在 resmon.cpp 的白名单里）
//    · 单核机器直接跳过判定（一个进程吃满 100% 在单核上是常态）
static void ResMonWatch() {
    resmon::Start();
    while (!g_stop.load()) {
        if (WaitForSingleObject(g_stopEvent, 5000) != WAIT_TIMEOUT) break;
        if (!resmon::IsRunning()) break;   // 监控层自己退了 → 收工
    }
      resmon::Stop();
      LogDbg("[resmon] 进程资源监控线程已退出");
  }

  // -----------------------------------------------------------------------
  //  能力看门狗线程（2026-10-03，C1）
  // -----------------------------------------------------------------------
  //  为什么必须有：今天在 Win10 单核虚拟机上实测到 `resmon` 因单核门槛
  //  **整条跳过**（日志明写「跳过 CPU 占用判定」），而同期日志一切正常
  //  —— 线程在跑、周期统计每分钟都在打、零报错。**从日志完全看不出它没在工作。**
  //  同族还有 netwatch「从未收到 = 健康」、命令行读空被映像路径顶替。
  //
  //  它本身不检测任何东西，只回答一个问题：**八路事件源现在各是什么状态、
  //  有哪几路在降级或停摆。** 把「拿不到」从隐含变成显式（铁律 24/46）。
  static void GuardCheckWatch() {
      // Sigma 规则集（2026-11-18）：启动时从 %ProgramData% 加载；目录不存在就跳过（不阻塞启动）
    {
        int okN = 0, badN = 0;
        std::string se;
        sf::sigma::LoadDir("C:\\ProgramData\\SilvoxSecurity\\sigma", &okN, &badN, &se);
        if (!se.empty()) sf::LogDbg("[sigma] 启动加载未完成：" + se);
    }
    guardcheck::Start();
      while (!g_stop.load()) {
          if (WaitForSingleObject(g_stopEvent, 5000) != WAIT_TIMEOUT) break;
      }
      guardcheck::Stop();
  }

// ---------------------------------------------------------------------------
//  文件 / 注册表写操作采集线程（第六个实时防护事件源，2026-09-25）
// ---------------------------------------------------------------------------
//  定位：补齐「落地 → 改写 → 自启」链条中间那一段。
//  前五个事件源只能看到「目录里出现了一个新文件」（落地捕获，靠回滚引擎的
//  写前钩子）与「进程起来了」（etwproc）。而在这两者之间，恶意程序真正做的
//  事是：把载荷改名、删掉原始下载文件、把配置/持久化写进 %APPDATA% 或注册表
//  —— 这一段此前完全没有遥测。
//
//  ★ 本线程**只采集，不处置**（V1 定稿）：
//    新增一路高频事件源的同时新增自动终止逻辑，误报风险会成倍放大，而误报
//    是本产品最大的质量红线。采集到的数据先落环形缓冲 + 外发 sink，处置判断
//    留给后续的行为模型评分（docs/behavior-ml-plan.md 阶段 4）与上层决策。
//    这也是把"订阅补全"和"新增拦截"两件事分开做、分开验证的原因。
//
//  能力边界（写卡片文案时必须守住）：ETW 是**事后通知**，我们看到 id=30 时
//  文件已经建好了。本线程不提供任何"已阻止写入"的能力。
static void IoWatch() {
    // sink 只做一件事：把事件写进调试日志（**限量**，否则高频事件会把
    // guard.log 冲垮）。常态查询走 iowatchq 命令读环形缓冲，不读日志。
    //
    // ⚠️ 这个 sink 运行在 iowatch 的消费线程上，**不得做重活**。
    //    遥测日志用**滚动限流**（每秒最多 1 条）而非「只打前 40 条」：
    //    全局限额在服务跑一会儿后就永久耗尽，之后事件流完全不可观测——
    //    2026-09-26 排查「浏览器下载零事件」时想看 ETW 事件流已无从看起。
    static std::atomic<ULONGLONG> lastTelemMs{ 0 };
    iowatch::Start([](const iowatch::IoEvent& e) {
        // ★ ETW 全盘落地哨兵（2026-09-26，银泊提议）：文件新建/改名 → 落地捕获链。
        //   此前落地捕获只挂 ReadDirectoryChangesW 的目录清单，C:\ 自建目录等
        //   位置是盲区（落到那里的云库样本永远进不了隔离链）。ETW 天然全盘，
        //   直接把这一面补掉。NotifyExternalLanded 是纯内存过滤 + 入队（真正的
        //   磁盘判定由 rollback 的重探队列在自己的监视线程里做），符合本 sink
        //   「不得做重活」的约束。必须先于下面的遥测日志限流分支执行。
        //
        // ★★★ 2026-10-02 严重误报事故修复 —— 这条判据曾经是整场事故的闸门失守点
        //   旧代码只判 `kind == Created`，而 iowatch 当年把 **EID 12（打开/创建）**
        //   也归成了 Created → 于是**全系统每一次文件打开**都在这里被当成「刚落地」，
        //   送进重探队列，1.5 秒后被判成落地载荷 → 右腿送检 → 锁住原件。
        //   2026-10-02 16:39 / 16:45 两批共 12 条封锁全部由此而来，被锁的是
        //   cmd.exe / conhost.exe / sc.exe / powershell.exe / dsregcmd.exe / msra.exe
        //   / TieringEngineService.exe / refsdedupsvc.exe（微软正版组件，只是被打开），
        //   以及银泊桌面上数月前就存在的 OneMail.exe / OneMail_Manager.exe 与
        //   PortableGit 的 grep.exe。顺带把沙箱每小时 12 次的送检额度全数烧光。
        //   修法分三层，缺一不可：
        //     ① iowatch.cpp：EID 12 改归 Kind::Opened（语义层根治）；
        //     ② iowatch.cpp：EID 10（NameCreate）**同样改归 Opened** —— 这是事故的
        //        第二入口，2026-10-02 17:42 那批「落地初筛命中（1级）」就是它造成的。
        //        旧注释把 EID 10 误读成"新建文件"，真实语义是"把名字关联到
        //        FILE_OBJECT"，**系统只要读一下存量文件就会发**（与 EID 12 是同一次
        //        打开操作的前后两拍）。更正后，store.exe / mspaint.exe / GetHelp.exe /
        //        olk.exe / regsvr32.exe 这批被系统索引/扫描**读**到的老文件才不再进落地链。
        //     ③ 本行：再加一道 EID 显式硬拦 —— 即使将来有人把分类改回去，
        //        「EID 12 / EID 10 永不进落地链」这条不变量依然成立。
        //       （belt-and-braces：这类事故的代价是封锁用户自己的文件，不能只靠一处。）
        if (!e.registry && e.eid != 12 && e.eid != 10 && e.kind != iowatch::Kind::Opened &&
            (e.kind == iowatch::Kind::Created || e.kind == iowatch::Kind::Renamed)) {
            rb::NotifyExternalLanded(e.path);
        }

        // ★ EDR 账本（2026-11-15）：文件落地 / 注册表写入进账本。
        //   与上一段的落地链**判据完全相同**（同一组 EID 排除），不另立第二套口径 ——
        //   "落地链认为该看的东西"和"账本记下来的东西"必须是同一批，
        //   否则用户看到的隔离记录与行为链会对不上。
        //   注册表侧用 EID 而不是 kind 判：iowatch 把 CreateKey(1)/SetValue(5)/
        //   SetInfo(11) **全部**归成 Kind::Created，只看 kind 会把三种混成一种。
        /* ★★ 2026-11-15：去掉 WantsEvents 预过滤。
           判定发生在**进程创建那一拍**，那时案卷还没开，闸门必然返回 false ⇒
           ProcStart 和判定前落地的文件/已连的 IP 全部永久丢失（实测被终止的
           样本 events=0，拓扑只剩两个节点）。现在一律 Publish，由账本决定
           是否归属；未归属的只留在预采集环形缓冲里，等开卷时回填。 */
        {
            if (e.registry) {
                if (e.eid == 1 || e.eid == 5 || e.eid == 11) {
                    sf::edr::Event ev;
                    ev.atMs   = e.atMs;
                    ev.kind   = sf::edr::Kind::RegSet;
                    ev.pid    = (uint32_t)e.pid;
                    ev.image  = e.procName;   // 采集器已填，取不到为空（不在此处补读）
                    ev.target = e.valueName.empty() ? e.path : (e.path + "\\" + e.valueName);
                    ev.source = "iowatch";
                    sf::edr::Publish(ev);
                }
            } else if (e.eid != 12 && e.eid != 10 && e.kind != iowatch::Kind::Opened &&
                       (e.kind == iowatch::Kind::Created || e.kind == iowatch::Kind::Renamed)) {
                // ★ 2026-11-22：给回滚引擎喂"目录→操作者"索引（行为链归因用）。
                //   纯内存 map 写，符合本 sink 不做重活的约束。
                rb::NoteFileActor(e.path, (uint32_t)e.pid);
                sf::edr::Event ev;
                ev.atMs   = e.atMs;
                ev.kind   = sf::edr::Kind::FileLand;
                ev.pid    = (uint32_t)e.pid;
                ev.image  = e.procName;
                ev.target = e.path;
                ev.source = "iowatch";
                sf::edr::Publish(ev);
            }
        }
        // 遥测滚动限流：每秒最多 1 条（ CAS 定速），事件流长期可观测且不刷爆日志
        const ULONGLONG nowT = GetTickCount64();
        ULONGLONG prevT = lastTelemMs.load();
        if (nowT - prevT < 1000 || !lastTelemMs.compare_exchange_strong(prevT, nowT)) return;
        const char* what = "?";
        switch (e.kind) {
            case iowatch::Kind::Created: what = "创建"; break;
            case iowatch::Kind::Renamed: what = "改名"; break;
            case iowatch::Kind::Deleted: what = "删除"; break;
            case iowatch::Kind::Opened:  what = "打开"; break;   // EID 12：纯遥测，非落地
            default:                     what = "其它"; break;
        }
        LogDbg(std::string("[iowatch] 事件流 ") + (e.registry ? "注册表" : "文件") +
               " " + what +
               " pid=" + std::to_string(e.pid) +
               (e.procName.empty() ? "" : (" 进程=" + sf::BaseName(e.procName))) +
               " EID=" + std::to_string((unsigned)e.eid) +
               " 路径=" + e.path +
               (e.valueName.empty() ? "" : (" 值=" + e.valueName)));
    });

    // 监视线程：守着停止信号 + 健康检查（与 NetWatch 同构）。
    // ⚠️ 本模块**没有 WMI 兜底**（文件写操作没有等价的 WMI 事件源），
    //    ETW 订阅失败就只能是"这一路不可用"，靠日志显式暴露，不静默。
    while (!g_stop.load()) {
        if (WaitForSingleObject(g_stopEvent, 5000) != WAIT_TIMEOUT) break;
        if (!iowatch::IsRunning()) break;      // 采集层自己退了（权限/会话问题）→ 收工

        // ★ 2026-10-02（#618）：每 60 秒一行统计 —— 修好 FindProp 后**效果可验证**：
        //   修复前 delivered 几乎全是 EID=12 兜底、注册表 recvReg 恒 0；
        //   修复后 recvReg 应显著上升、parseFail 应骤降。没有这行，修复无从证实。
        {
            static std::atomic<ULONGLONG> s_lastStatsMs{ 0 };
            const ULONGLONG nowS = GetTickCount64();
            ULONGLONG prevS = s_lastStatsMs.load();
            if (nowS - prevS >= 60000 && s_lastStatsMs.compare_exchange_strong(prevS, nowS)) {
                iowatch::Stats s = iowatch::GetStats();
                LogDbg("[iowatch] 60s 统计 收文件=" + std::to_string(s.receivedFile) +
                       " 收注册表=" + std::to_string(s.receivedReg) +
                       " 外发=" + std::to_string(s.delivered) +
                       " 解析失败=" + std::to_string(s.parseFail) +
                       " 丢队列=" + std::to_string(s.dropped) +
                       " 自滤=" + std::to_string(s.filteredSelf) +
                       " 噪滤=" + std::to_string(s.filteredNoise) +
                       " 去重=" + std::to_string(s.deduped));
            }
        }

        if (!iowatch::IsHealthy(120000)) {
            iowatch::Stats s = iowatch::GetStats();
            LogDbg("[iowatch] 采集层静默超 2 分钟（文件=" + std::to_string(s.receivedFile) +
                   " 注册表=" + std::to_string(s.receivedReg) +
                   " 外发=" + std::to_string(s.delivered) +
                   " 丢队列=" + std::to_string(s.dropped) +
                   " 解析失败=" + std::to_string(s.parseFail) + "）");
        }
    }
    iowatch::Stop();
    LogDbg("[iowatch] 文件/注册表事件采集线程已退出");
}

// 跨进程注入 / 内存加载采集线程（第七个事件源，2026-09-30）
//
// 与 IoWatch 同构：sink 在 auditapi 的消费线程上调用（不得做重活）。
// 关键取舍：只对**真正有注入含义**的事件做进程台账 join + 评分层加权
//   · id=4  NtSetContextThread          —— 铁证注入
//   · id=5 NtOpenProcess 且 access mask 含
//           PROCESS_CREATE_THREAD(0x2) && (PROCESS_VM_OPERATION(0x8)|PROCESS_VM_WRITE(0x20))
//   · id=6 NtOpenThread  且 access mask 含
//           THREAD_SUSPEND_RESUME(0x2) && (THREAD_SET_CONTEXT(0x10)|THREAD_GET_CONTEXT(0x8))
//           —— 两者均为经典注入 / 线程执行劫持的前兆组合
//          ★ 注意：PROCESS_ 与 THREAD_ 是**两套不同的位定义**，必须按 op 区分（见下）。
// 其余事件（跨进程终止 / 驱动回调注册 / 符号链接）只记录、不判定，避免把一切
// 合法 OpenProcess 误判，也避免对高频 OpenProcess 做 MakeEntityOfPid（读远程命令行）的昂贵操作。
// ── 告警取证用的小工具（2026-10-02 补）──────────────────────────────────────
//  ★ 为什么告警行必须打 op / eid / mask / ret：
//    2026-10-02 日志里反复出现这样一条：
//      [auditapi] 注入类操作 → 可疑(level=1 score=45
//                 src=26560(SilvoxSecurity.exe) tgt=28616(svchost.exe))
//    但**全树清单证明我方不具备产生它的能力**：
//      · 所有 OpenProcess 调用点的掩码都不含 CREATE_THREAD(0x2)，
//        也不含 VM_OPERATION(0x8) / VM_WRITE(0x20)；
//      · OpenThread / SuspendThread / GetThreadContext / MiniDumpWriteDump 全树 0 命中。
//    于是只剩两种可能：① 归属解析错（src 并不是真实调用方）；② 掩码解析错。
//    而原告警行**这两样都没打** —— 连"是 4/5/6 里的哪一个事件"都看不出 →
//    无法定性，只能停在猜测上。补上这几个字段后，一次复现即可结案。
//  ★ op/eid 是原始事实；掩码用 hasAccess 区分「真的是 0」与「压根没解析到」，
//    两者混为一谈会让"误判来源"永远查不出来。
static const char* ApiOpName(sf::auditapi::ApiOp op) {
    switch (op) {
        case sf::auditapi::ApiOp::SetContextThread:  return "SetContextThread";
        case sf::auditapi::ApiOp::OpenProcess:       return "OpenProcess";
        case sf::auditapi::ApiOp::OpenThread:        return "OpenThread";
        case sf::auditapi::ApiOp::TerminateProcess:  return "TerminateProcess";
        case sf::auditapi::ApiOp::LoadImageCallback: return "LoadImageCb";
        case sf::auditapi::ApiOp::CreateSymlink:     return "CreateSymlink";
        default:                                     return "unknown";
    }
}

// 32 位十六进制；valid=false 时显式写「未解析」而不是 0x00000000
static std::string Hex32(uint32_t v, bool valid) {
    if (!valid) return "未解析";
    char b[16];
    snprintf(b, sizeof(b), "0x%08X", (unsigned)v);
    return std::string(b);
}

// ★ 注入前兆的**分级计数**（EDR 闭环，2026-10-03）。
//   为什么要分级而不是「一律终止」：
//     · SetContextThread（线程执行劫持）是**铁证**——正常软件几乎不会去改别的线程上下文，
//       一次即可处置；
//     · OpenProcess/OpenThread 带注入前兆组合只是**能力申请**，单次可能是合法软件
//       （调试器、杀软、备份工具都干这事）⇒ 必须同一源进程在窗口内**反复尝试**才处置。
//   窗口取 10 分钟：既能覆盖「注入器连续试探多步」的典型模式，
//   又不会让偶发一次的合法进程在很久之后被误杀。
static unsigned& InjCountOf(unsigned long pid) {
    static std::mutex m;
    static std::map<unsigned long, std::pair<unsigned long long, unsigned>> tbl;  // pid -> (首个计数的时间戳, 次数)
    std::lock_guard<std::mutex> lk(m);
    const unsigned long long now = GetTickCount64();
    auto it = tbl.find(pid);
    if (it == tbl.end()) {
        tbl[pid] = { now, 1 };
        return tbl[pid].second;
    }
    if (now - it->second.first > 10ull * 60 * 1000) {   // 窗口过期，重置
        it->second.first = now;
        it->second.second = 0;
    }
    it->second.second++;
    // ★ 顺带做容量上限：进程表不能无限增长（铁律 28：随机会话不回收 ⇒ 累积泄漏）
    if (tbl.size() > 4096) {
        for (auto i = tbl.begin(); i != tbl.end(); ) {
            if (now - i->second.first > 30ull * 60 * 1000) i = tbl.erase(i); else ++i;
        }
    }
    return it->second.second;
}

// ★★ 2026-10-03 更新（EDR 闭环第一期）：本线程**已接上自动终止链路**，
//   但走的是**分级处置**而非一律终止 —— 详见 sink 里 InjCountOf 上方的说明。
//   原注释「自动终止链路暂未接（误报比漏报更致命）」保留为决策依据：
//   顾虑是真实的（2026-10-02 我方曾被自己的产品报「注入」且至今未归因闭环），
//   所以处置门槛按证据强度分级：铁证一次即处置，前兆需窗口内累计 3 次。
static void ApiWatch() {
    // ── 遥测：**分类汇总**取代旧版「每秒 1 条事件流原始行」──
    //   旧实现无条件每秒刷一条（本机实测 ~8.6 万行/天，把日志淹掉）。这里改为：
    //     · 常规事件**逐条不记**（只计数）；
    //     · 命中注入前兆 → 计入 cInjCap，判到 level>=1 才单条告警（本就稀有）；
    //     · 每 5 分钟输出一行分类汇总（且期间确有事件），既保可观测又不刷屏。
    //   ⚠️ 消费线程**单线程**调用本 sink（auditapi ConsumerLoop）→ 计数无需原子。
    static ULONGLONG lastTelemMs = 0;
    static uint64_t cSetCtx = 0, cOpenProc = 0, cOpenThread = 0;
    static uint64_t cTerm = 0, cLoadCb = 0, cSymlink = 0, cOther = 0;
    static uint64_t cInjCap = 0;   // 命中注入/劫持前兆组合、已进判定的条数
    static uint64_t cAlerts = 0;   // 其中判到 level>=1 的条数
    // ★ 采集层丢队列的**窗口增量**（2026-10-02 补）：
    //   auditapistat 实测 received=2365万 / delivered=1161万 / dropped=1204万
    //   —— **51% 的事件因队列满被静默丢弃**，而 `healthy` 仍报 true。
    //   根因是 IsHealthy 只看"最近有没有事件"，看不出"丢了一半"。
    //   本处只做**可观测**（打印窗口增量与丢弃率），**不改** IsHealthy 的判据 ——
    //   贸然把它接进看门狗会引发重建风暴，而重建期间只会丢得更狠。
    //   ★ 丢弃率 >0 意味着判定是**概率性**的：攻击者的一次注入事件有相当概率
    //     根本没被判定。这是与「日志静默丢行」同族的毛病，必须长期可见。
    static uint64_t lastRecv = 0, lastDrop = 0;
    static constexpr ULONGLONG kTelemEveryMs = 300000;   // 5 分钟

    sf::auditapi::Start([](const sf::auditapi::ApiEvent& e) {
        // ★ EDR 账本（2026-11-15）：跨进程操作进账本（注入前兆/远程线程/杀进程）。
        //   这类事件频率低（一次攻击才几条），但**正是行为链里最能说明"在干什么"
        //   的一环**：文件落地只说"写了个文件"，这里说"它在往 lsass 里塞线程"。
        //   仍然走 WantsEvents 门：无案卷时不记，避免把全系统的句柄申请写进账本。
        /* ★★ 2026-11-15：去掉 WantsEvents 预过滤。
           判定发生在**进程创建那一拍**，那时案卷还没开，闸门必然返回 false ⇒
           ProcStart 和判定前落地的文件/已连的 IP 全部永久丢失（实测被终止的
           样本 events=0，拓扑只剩两个节点）。现在一律 Publish，由账本决定
           是否归属；未归属的只留在预采集环形缓冲里，等开卷时回填。 */
        {
            sf::edr::Event ev;
            ev.atMs   = e.atMs;
            ev.kind   = sf::edr::Kind::ApiCall;
            ev.pid    = (uint32_t)e.srcPid;
            ev.image  = e.srcImage;
            ev.target = std::string(ApiOpName(e.op)) +
                        (e.tgtImage.empty() ? std::string() : (" → " + e.tgtImage));
            ev.source = "auditapi";
            sf::edr::Publish(ev);
        }

        // ① 分类计数（供 5 分钟汇总）
        switch (e.op) {
            case sf::auditapi::ApiOp::SetContextThread:  ++cSetCtx;     break;
            case sf::auditapi::ApiOp::OpenProcess:       ++cOpenProc;   break;
            case sf::auditapi::ApiOp::OpenThread:        ++cOpenThread; break;
            case sf::auditapi::ApiOp::TerminateProcess:  ++cTerm;       break;
            case sf::auditapi::ApiOp::LoadImageCallback: ++cLoadCb;     break;
            case sf::auditapi::ApiOp::CreateSymlink:     ++cSymlink;    break;
            default:                                     ++cOther;      break;
        }

        // ② 注入前兆判定：★ OpenProcess 用 PROCESS_ 位，OpenThread 用 THREAD_ 位
        //    （两套位定义不同；旧版把 PROCESS_ 位套到 OpenThread 上属语义错位）
        bool setCtx   = (e.op == sf::auditapi::ApiOp::SetContextThread);
        bool openProc = (e.op == sf::auditapi::ApiOp::OpenProcess);
        bool openThr  = (e.op == sf::auditapi::ApiOp::OpenThread);
        bool injCapProc = openProc && (e.desiredAccess & 0x2) && (e.desiredAccess & (0x8 | 0x20));
        bool injCapThr  = openThr  && (e.desiredAccess & 0x2) && (e.desiredAccess & (0x8 | 0x10));

        // ★ 自身开自身（src==tgt）不是"跨进程"注入 —— 排除。实测每个进程（含
        //   PowerShell 自己）都会对自己 OpenProcess(ALL_ACCESS=0x1FFFFF)，而
        //   ALL_ACCESS 恰好含 0x2|0x8|0x20 → 不排除会把自开自误报成注入。
        bool selfOp = (e.tgtPid != 0 && e.tgtPid == e.srcPid);

        // ★ 仅对有注入含义的事件做台账 join + 评分层加权（MakeEntityOfPid 读远程命令行较重，必须门控）
        if (!selfOp && (setCtx || injCapProc || injCapThr)) {
            ++cInjCap;
            sf::InjHandleKind kind = openThr ? sf::InjHandleKind::Thread
                                             : sf::InjHandleKind::Process;
            sf::ProcVerdict v = sf::JudgeInjectionActivity(e.srcPid, e.tgtImage,
                                                          e.desiredAccess, setCtx, kind);
            if (v.level >= 1) {
                ++cAlerts;
                // ★ 取证字段前置：op/eid 是原始事实，mask/ret 是判定依据（理由见 ApiOpName 上方）
                std::string msg = "[auditapi] 注入类操作 → 可疑(op=" +
                    std::string(ApiOpName(e.op)) +
                    " eid=" + std::to_string(e.eid) +
                    " level=" + std::to_string(v.level) +
                    " score=" + std::to_string(v.score) +
                    " src=" + std::to_string(e.srcPid) +
                    (e.srcImage.empty() ? "" : ("(" + sf::BaseName(e.srcImage) + ")")) +
                    " tgt=" + std::to_string(e.tgtPid) +
                    (e.tgtImage.empty() ? "" : ("(" + sf::BaseName(e.tgtImage) + ")")) +
                    " tid=" + std::to_string(e.tgtTid) +
                    " mask=" + Hex32(e.desiredAccess, e.hasAccess) +
                    " ret=" + Hex32(e.returnCode, e.hasRet) +
                    ") " + v.reason;
                LogDbg(msg);

                // ★★★ 2026-10-03 EDR 闭环：把注入信号接到**处置链**（此前只打日志）。
                //   架构对比结论（三家正规沙软都是「判出即拦」，我们是「判出、不拦」）：
                //     西瓜/PYAS 靠内核回调在**操作发生前**同步阻断；
                //     我们是用户态 ETW 事后通知 ⇒ **不能阻断这次注入**（那是内核的活），
                //     但**可以立即处置源进程** —— 注入源是攻击者的工具，
                //     留着它下一次还会注入。这是用户态能拿到的最大价值。
                //
                //   ★ 为什么此前不做（不是忘了，是有真实顾虑）：
                //     ① `auditapi` 的事件**概率性丢失**（队列满就丢，日志里能看到 drop 率）
                //        ⇒ 判据必须能扛住误报；
                //     ② 我方曾被自己的产品报「注入」（2026-10-02，见上方 ApiOpName 注释），
                //        至今没结案 ⇒ 在归因没闭环前对注入一律自动终止，
                //        等于**用误杀换拦截**。
                //   ⇒ 本次采取**分级处置**，而不是「一律终止」：
                //     · SetContextThread（线程执行劫持，铁证）→ 源进程直接终止
                //     · OpenProcess/OpenThread 的注入前兆组合 → 累加计数，
                //       同一源进程在窗口内反复尝试才终止（单次可能是正常软件）
                //   这样既拿到拦截，又把误杀面压到最低。
                //
                //   ⚠️ 硬纪律：终止前必须过信誉门（浏览器/系统组件/自家进程一律放过），
                //      且**绝不终止自己**（src == 本进程）。
                //   ⚠️ 这里的控制流**不能用 continue** —— 外层是 lambda 里的 if 块而非循环，
                //      写成 continue 会 C2044。改用 if/else 显式收口。
                const bool srcAlive   = (e.srcPid != 0) && (e.srcPid != GetCurrentProcessId());
                if (!srcAlive) {
                    if (e.srcPid == GetCurrentProcessId()) {
                        LogDbg(msg + "  → 源进程是自己（本服务），不处置");
                    }
                } else {
                    sf::ProcEntity src = sf::MakeEntityOfPid(e.srcPid);
                    if (src.imagePath.empty()) {
                        // 进程已退出，无从处置（且不该凭 PID 猜）
                    } else if (sf::ProcReputable(src.imagePath)) {
                        LogDbg(msg + "  → 源进程信誉可信，仅记录不处置");
                    } else {
                    // 分级：铁证（SetContextThread）立即处置；前兆需累加
                    const bool isIronclad = setCtx;
                    unsigned& cnt = InjCountOf(e.srcPid);
                    if (isIronclad || ++cnt >= 3) {
                        if (isIronclad) cnt = 100;   // 铁证一次即达标
                        const char* why = isIronclad
                            ? "跨进程线程执行劫持（SetContextThread，铁证）"
                            : "反复尝试跨进程注入（窗口内累计多次注入前兆操作）";
                        std::string det = std::string("检测到") + why + "：进程 " +
                                         sf::BaseName(src.imagePath) + "（pid=" +
                                         std::to_string(e.srcPid) + "）试图对 " +
                                         sf::BaseName(e.tgtImage) + "（pid=" +
                                         std::to_string(e.tgtPid) + "）" +
                                         std::string(isIronclad ? "实施线程执行劫持"
                                                                  : "申请注入能力句柄") +
                                         "。已终止该源进程。";
                        LogDbg("[auditapi] ★注入处置 pid=" + std::to_string(e.srcPid) +
                               " " + src.imagePath + " → " + why);

                        HANDLE hp = OpenProcess(PROCESS_TERMINATE | PROCESS_QUERY_LIMITED_INFORMATION,
                                                FALSE, (DWORD)e.srcPid);
                        bool killed = false;
                        DWORD err = ERROR_INVALID_PARAMETER;
                        if (hp) {
                            killed = (TerminateProcess(hp, 0) != 0);
                            if (!killed) err = GetLastError();
                            CloseHandle(hp);
                        }
                        if (killed) {
                            SweepDerivativesFor(src.imagePath, "inj");
                            det += "已自动终止";
                        } else {
                            // ★ 分开落日志：权限不足 vs 进程已退出，必须能区分
                            LogDbg("[auditapi] 终止注入源进程失败 pid=" + std::to_string(e.srcPid) +
                                   " 原因：" + (err == ERROR_ACCESS_DENIED
                                                ? "权限不足（检查 SeDebugPrivilege 是否已启用）"
                                                : "进程已退出或句柄打开失败"));
                        }

                        // ---- 落账四连（与其余事件源同一套契约，顺序固定）----
                        sf::AddFinding("注入", "高", "跨进程注入攻击", det,
                                       src.imagePath, std::string(), 60);
                        sf::EscalateInfected(200);
                        trace::Record(trace::Kind::Process, sf::BaseName(src.imagePath),
                                      "注入攻击：" + det, src.imagePath, e.tgtImage, true, 200);
                        SetLastAlertInfo("跨进程注入已自动拦截",
                                         "「" + sf::BaseName(src.imagePath) + "」" + det,
                                         src.imagePath, sf::EngineId::Behavior);
                        // ★★ 2026-11-25：high 在 toast 里专指「勒索回滚」，
                        //    注入是进程类处置，必须走 proc 档，否则弹窗谎称勒索。
                        sf::NotifyAnomaly("infected", "proc");
                    } else {
                        LogDbg(msg + "  → 注入前兆累计 " + std::to_string(cnt) + "/3（未达阈值，仅记录）");
                    }
                    }   // ← 收口：else（源进程不可信分支）
                }
            }
        }

        // ③ 5 分钟分类汇总（空转不写；静默由 IsHealthy 兜底，不靠这里报活）
        const ULONGLONG nowT = GetTickCount64();
        if (nowT - lastTelemMs >= kTelemEveryMs) {
            lastTelemMs = nowT;
            uint64_t tot = cSetCtx + cOpenProc + cOpenThread + cTerm + cLoadCb + cSymlink + cOther;
            if (tot > 0) {
                // ★ 采集层丢队列（窗口增量）—— 让"丢了一半"这件事在日志里长期可见，
                //   而不是只在 auditapistat 里躺着等人去看。
                sf::auditapi::Stats st = sf::auditapi::GetStats();
                uint64_t dRecv = (st.received >= lastRecv) ? (st.received - lastRecv) : 0;
                uint64_t dDrop = (st.dropped  >= lastDrop) ? (st.dropped  - lastDrop) : 0;
                lastRecv = st.received; lastDrop = st.dropped;
                std::string dropTxt;
                if (dRecv > 0) {
                    dropTxt = " 采到=" + std::to_string(dRecv) +
                              " 丢队列=" + std::to_string(dDrop) +
                              "（" + std::to_string(dDrop * 100 / dRecv) + "%）";
                }
                LogDbg("[auditapi] 5min汇总 事件=" + std::to_string(tot) +
                       "（OpenProcess=" + std::to_string(cOpenProc) +
                       " OpenThread=" + std::to_string(cOpenThread) +
                       " SetContext=" + std::to_string(cSetCtx) +
                       " Terminate=" + std::to_string(cTerm) +
                       " LoadCb=" + std::to_string(cLoadCb) +
                       " Symlink=" + std::to_string(cSymlink) +
                       " 其它=" + std::to_string(cOther) +
                       "）注入前兆=" + std::to_string(cInjCap) +
                       " 可疑告警=" + std::to_string(cAlerts) + dropTxt);
                cSetCtx = cOpenProc = cOpenThread = cTerm = cLoadCb = cSymlink = cOther = 0;
                cInjCap = 0; cAlerts = 0;
            }
        }

        sf::auditapi::PushRecent(e);
    });

    // 监视线程：守着停止信号 + 健康检查（与 IoWatch 同构）。
    // ⚠️ 本模块**没有 WMI 兜底**（Audit-API-Calls 无等价 WMI 事件源），
    //   ETW 订阅失败就只能是"这一路不可用"，靠日志显式暴露，不静默。
    while (!g_stop.load()) {
        if (WaitForSingleObject(g_stopEvent, 5000) != WAIT_TIMEOUT) break;
        if (!sf::auditapi::IsRunning()) break;      // 采集层自己退了（权限/会话问题）→ 收工
        if (!sf::auditapi::IsHealthy(120000)) {
            sf::auditapi::Stats s = sf::auditapi::GetStats();
            LogDbg("[auditapi] 采集层静默超 2 分钟（收到=" + std::to_string(s.received) +
                   " 外发=" + std::to_string(s.delivered) +
                   " 丢队列=" + std::to_string(s.dropped) +
                   " 解析失败=" + std::to_string(s.parseFail) + "）");
        }
    }
    sf::auditapi::Stop();
    LogDbg("[auditapi] 注入/跨进程事件采集线程已退出");
}

// WMI 订阅线程：异步回调（ExecNotificationQueryAsync），每 60 秒重建订阅以防断线；
// g_stop 置位时退出。
static void WmiProcessWatch() {
    HRESULT hr = CoInitializeEx(nullptr, COINIT_MULTITHREADED);
    if (FAILED(hr) && hr != RPC_E_CHANGED_MODE) return;
    IWbemLocator* loc = nullptr;
    if (FAILED(CoCreateInstance(CLSID_WbemLocator, nullptr, CLSCTX_INPROC_SERVER, IID_IWbemLocator, (void**)&loc))) { CoUninitialize(); return; }
    IWbemServices* svc = nullptr;
    BSTR ns = SysAllocString(L"root\\cimv2");
    HRESULT ch = loc->ConnectServer(ns, nullptr, nullptr, nullptr, 0, nullptr, nullptr, &svc);
    SysFreeString(ns);
    if (FAILED(ch) || !svc) { loc->Release(); CoUninitialize(); return; }
    // 进程级 RPC 安全设置（可与本地服务通信）
    CoSetProxyBlanket(svc, RPC_C_AUTHN_WINNT, RPC_C_AUTHZ_NONE, nullptr, RPC_C_AUTHN_LEVEL_PKT_PRIVACY, RPC_C_IMP_LEVEL_IMPERSONATE, nullptr, EOAC_NONE);
    while (!g_stop.load()) {
        WmiSink* sink = new WmiSink();
        BSTR wql = SysAllocString(L"SELECT * FROM __InstanceCreationEvent WITHIN 3 WHERE TargetInstance ISA 'Win32_Process'");
        BSTR path = SysAllocString(L"root\\cimv2");
        if (SUCCEEDED(svc->ExecNotificationQueryAsync(path, wql, WBEM_FLAG_SEND_STATUS, nullptr, sink))) {
            // 订阅成功：等 60 秒或服务停止，然后取消并重建
            WaitForSingleObject(g_stopEvent, 60000);
            svc->CancelAsyncCall(sink);
        }
        SysFreeString(path);
        SysFreeString(wql);
        sink->Release();   // 服务端已持引用；释放本地引用（Cancel 后 sink 自我回收）
        if (g_stop.load()) break;
        Sleep(3000);       // 重建间隔，避免 WMI 风暴
    }
    svc->Release(); loc->Release(); CoUninitialize();
}

// ---------------------------------------------------------------------------
//  实时事件订阅线程（2026-09-23 起：ETW 优先，WMI 兜底）
// ---------------------------------------------------------------------------
//  ETW（Microsoft-Windows-Kernel-Process id=1）毫秒级推送进程创建；
//  WMI（WITHIN 3）最多 3 秒延迟 + 60 秒重建盲窗。银泊指定：整体换 ETW，
//  只有 ETW 订阅失败（权限/会话上限/enable 失败）才回退旧 WMI 订阅。
//
// ★★ 2026-10-01 修复（P0）：**ETW 会话静默失效，烧掉 4 天实时防护。**
//   现象：`[etwproc] 采集统计 recv=0` 自 2026-09-27 18:03 起恒为 0（此前 18:02
//         还是 recv=6894），而每次重启都打印「进程创建事件采集已启动（ETW）」
//         —— `StartTraceW` / `EnableTraceEx2` / `OpenTraceW` **全部返回成功**。
//         即：会话句柄活着、provider 也 enable 成功，事件却一条都不来。
//   根因（架构缺陷，不是参数问题）：旧循环只判 `IsRunning()` —— 那是一个 bool
//         标志位，代表"我们**启动过**"，不代表"事件在**流动**"。模块里其实
//         早写好了 `IsHealthy()`，**却从来没有人调用它** → 代码层面
//         「会话已死」与「系统真安静」不可分 → 静默 4 天无人知。
//   ★ 这与本项目「日志会静默丢行」是**同一族毛病**：能观察到"没有输出"，
//     但代码自己不观察、不告警。
//   修法（三层）：
//     ① 每 30 秒一次**存活探针**（`etwproc::LivenessProbe`）—— 起一个无害子进程，
//        看 ETW 是否把它报到解析层。这是**唯一**能区分"死"与"安静"的判据：
//        静态桌面也可能十几秒没有新进程，但**我们起的探针必然产生一条事件**。
//     ② 连续 2 次探针失败 → 判定会话已死 → `Stop()` + `Start()` **重建**（普通实时模式；
//        会话名固定 + 启动清同名残留 + 撞 183 有限重试，见 2026-10-02 残留治理说明）。
//     ③ 重建累计 3 次仍失败 → **回退 WMI 订阅**（防护不出现空窗）。
//   ★★ 2026-10-02（铁律 35）：会话名改回**固定名**（原为随机后缀），并移除
//      `SYSTEM_LOGGER_MODE`（实测 18/18 无效 + 制造跨重启持久残留）。这两条都在
//      etwproc.cpp 内部实现，本函数不再需要任何模式开关调用。
//   ⚠️ 别把探针换成"看 recv 有没有涨"：那正是**旧代码失败的方式**。
static void ProcessWatch() {
    const int kMaxAttempt = 3;      // 1 次初始 + 最多 2 次重建
    const int kProbeEveryMs = 30000;
    // ★★ 2026-10-02：区分两种"采集层自己退了"。见下方 IsRunning() 分支与循环末尾。
    bool ptFailExhausted = false;

    for (int attempt = 1; attempt <= kMaxAttempt; ++attempt) {
        // ★★ 2026-10-02：**移除 SYSTEM_LOGGER_MODE 实验开关**。它实测启用 18 次全部无效，
        //   且 System Logger 是**跨重启存活的持久会话** = 会话残留的直接来源（铁律 35）。
        //   重建直接用普通实时模式；会话名固定 + 启动清同名残留 + 撞 183 有限重试
        //   已在 etwproc 内部处理（PurgeStaleSession + 3 次重试）。
        bool started = sf::etwproc::Start(OnEtwProcessEvent);
        if (!started) {
            LogDbg("[real-time] ETW 订阅不可用（第 " + std::to_string(attempt) + " 次尝试）");
            break;
        }

        LogDbg("[real-time] 事件订阅已切换到 ETW（WMI 转兜底待命）" +
               (attempt > 1 ? ("，本次为第 " + std::to_string(attempt) + " 次尝试") : std::string()));
        // ★ 每分钟打一次采集统计（2026-09-23 加）：
        //   「样本跑了但毫无反应」这类问题必须先分清是
        //     (a) 事件压根没进来（recv=0 → ETW 会话/provider 问题）
        //     (b) 进来了但判定/处置没生效（recv>0 delivered>0 却无命中日志）
        //   没有这行统计就只能靠猜。periodic 打印成本可忽略。
        ULONGLONG lastStatMs  = GetTickCount64();
        ULONGLONG lastProbeMs = GetTickCount64();
        int       probeFails  = 0;
        bool      sessionDead = false;

        while (!g_stop.load()) {
            if (WaitForSingleObject(g_stopEvent, 5000) != WAIT_TIMEOUT) break;
            if (!sf::etwproc::IsRunning()) {
                // ★★ 2026-10-02：采集层自己退出了 —— 分两种，必须区分：
                //   ① ProcessTrace 连续异常（它内部已经"强制重启一次"仍失败）
                //      → **必须回退 WMI**，防护不能留空窗；
                //   ② 其它（服务在停 / 上层主动 Stop）→ 正常收工，不回退。
                //   标志是"取走即清零"的一次性语义，不会重复消费。
                if (sf::etwproc::TakeWmiFallbackRequest()) {
                    ptFailExhausted = true;
                    LogDbg("[etwproc] 采集层因 ProcessTrace 连续异常而退出（已自动重启过一次）"
                           " → 不再重建，直接回退 WMI 订阅");
                }
                break;
            }
            const ULONGLONG nowTick = GetTickCount64();

            if (nowTick - lastStatMs >= 60000) {
                lastStatMs = nowTick;
                sf::etwproc::Stats st = sf::etwproc::GetStats();
                LogDbg("[etwproc] 采集统计 recv=" + std::to_string(st.received) +
                       " delivered=" + std::to_string(st.delivered) +
                       " parseFail=" + std::to_string(st.parseFail) +
                       " dropped=" + std::to_string(st.dropped) +
                       " ptErr=" + std::to_string(st.ptErrors) +
                       " ptRestart=" + std::to_string(st.ptRestarts));
            }

            // ★ 心跳看门狗：主动探针（不是被动看计数器 —— 见上方根因说明）
            if (nowTick - lastProbeMs >= (ULONGLONG)kProbeEveryMs) {
                lastProbeMs = nowTick;
                unsigned long probePid = 0;
                const bool alive = sf::etwproc::LivenessProbe(6000, &probePid);
                if (alive) {
                    if (probeFails > 0)
                        LogDbg("[etwproc] 存活探针恢复正常（探针进程 pid=" +
                               std::to_string(probePid) + " 已被 ETW 报到）");
                    probeFails = 0;
                } else {
                    ++probeFails;
                    LogDbg("[etwproc] ⚠ 存活探针失败（连续 " + std::to_string(probeFails) +
                           " 次）：已创建探针进程（pid=" + std::to_string(probePid) +
                           "），但 6 秒内 ETW 未报到它 → 会话疑似静默失效");
                    if (probeFails >= 2) { sessionDead = true; break; }
                }
            }
        }
        sf::etwproc::Stop();

        // ★ ProcessTrace 连续异常：采集层内部已经"强制重启会话一次"仍救不回来，
        //   再走下面的"重建"循环只是重复同一个动作 → 直接跳到 WMI 兜底。
        if (ptFailExhausted) break;
        if (!sessionDead) {
            LogDbg("[etwproc] ETW 事件订阅线程已退出");
            return;
        }
        LogDbg("[etwproc] 判定 ETW 会话已静默失效 → 重建订阅（第 " +
               std::to_string(attempt) + "/" + std::to_string(kMaxAttempt) + " 次）");
        Sleep(1500);   // 给 ControlTrace 的会话真正消失留时间（否则 StartTraceW 报 183 名字冲突）
    }

    // ETW 不可用 / 已耗尽重建次数 → 旧 WMI 订阅兜底（防护不出现空窗）
    if (g_stop.load()) { LogDbg("[etwproc] 服务正在停止，不再回退 WMI 订阅"); return; }
    LogDbg("[real-time] ETW 订阅不可用，回退旧 WMI 订阅");
    WmiProcessWatch();
}

// ---------------------------------------------------------------------------
//  注册表自启动项实时监控（第二个实时防护事件源）
// ---------------------------------------------------------------------------
//  为什么需要：WMI 进程创建监听只能看见「已经跑起来的进程」，而银狐的持久化
//  是在**写入自启动项**那一刻完成的 —— 此时进程可能早已退出，下次开机才复活。
//  实测（2026-09-19 日志）`[real-time]` 命中 0 次，正是只有单一事件源的后果。
//
//  覆盖范围（银狐最常用的持久化点）：
//    HKLM\...\Run / RunOnce / RunServices / RunServicesOnce / Policies\Explorer\Run
//    HKCU\...\Run / RunOnce / Policies\Explorer\Run
//    HKU\<SID>\...\Run（服务在 Session 0，HKCU 是 SYSTEM 的 hive，必须显式枚举用户 SID）
//
//  实现：**轮询快照比对**（每 5 秒读一次全部值的「名称→命令行」映射）而不是
//  RegNotifyChangeKeyValue —— 后者只能告警「有变化」、拿不到具体是哪个值变了，
//  还得重新枚举一遍才知道，实际开销反而更高；而这些键的值总数通常 < 100，
//  一次全量枚举在微秒级，5 秒轮询 CPU 占用可忽略。
//
//  判定：新增值交给 sf::JudgeCommandLine()（复用与前台扫描/注册表扫描完全相同的
//  行为判定核心，避免规则两套），命中即写 findings + 弹窗。
// ---------------------------------------------------------------------------
static void RegRunWatch() {
    // 目标键（相对根键的路径）
    static const char* kKeys[] = {
        "Software\\Microsoft\\Windows\\CurrentVersion\\Run",
        "Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce",
        "Software\\Microsoft\\Windows\\CurrentVersion\\RunServices",
        "Software\\Microsoft\\Windows\\CurrentVersion\\RunServicesOnce",
        "Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer\\Run",
        "Software\\Wow6432Node\\Microsoft\\Windows\\CurrentVersion\\Run",
        "Software\\Wow6432Node\\Microsoft\\Windows\\CurrentVersion\\RunOnce",
    };
    const size_t kKeysN = sizeof(kKeys) / sizeof(kKeys[0]);

    // 枚举一个键下的全部「值名 → 值内容」
    auto enumKey = [](HKEY root, const std::string& sub,
                      std::map<std::string, std::string>* out) {
        HKEY hk;
        if (RegOpenKeyExA(root, sub.c_str(), 0, KEY_READ, &hk) != ERROR_SUCCESS) return;
        DWORD nVal = 0, nMax = 0;
        if (RegQueryInfoKeyA(hk, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr,
                             &nVal, &nMax, nullptr, nullptr, nullptr) == ERROR_SUCCESS) {
            std::vector<char> name(nMax + 2), data(8192);
            for (DWORD i = 0; i < nVal; ++i) {
                DWORD ns = (DWORD)name.size(), ds = (DWORD)data.size(), type = 0;
                if (RegEnumValueA(hk, i, name.data(), &ns, nullptr, &type,
                                  (LPBYTE)data.data(), &ds) != ERROR_SUCCESS) continue;
                if (type != REG_SZ && type != REG_EXPAND_SZ) continue;
                std::string v(data.data(), ds ? ds - 1 : 0);   // 去掉结尾 NUL
                (*out)[std::string(name.data(), ns)] = v;
            }
        }
        RegCloseKey(hk);
    };

    // 收集全部受监控键（含 HKU\<SID>）
    // ⚠️ 必须显式捕获 [&]：lambda 内要用到 kKeys / kKeysN / enumKey，裸 [] 会报 C3493。
    auto collect = [&]() {
        std::map<std::string, std::string> all;   // "hive|path|valuename" -> 命令行
        for (size_t i = 0; i < kKeysN; ++i) {
            std::map<std::string, std::string> m;
            enumKey(HKEY_LOCAL_MACHINE, kKeys[i], &m);
            for (auto& kv : m) all["HKLM|" + std::string(kKeys[i]) + "|" + kv.first] = kv.second;
            m.clear();
            enumKey(HKEY_CURRENT_USER, kKeys[i], &m);
            for (auto& kv : m) all["HKCU|" + std::string(kKeys[i]) + "|" + kv.first] = kv.second;
        }
        // HKU\<SID>：服务在 Session 0，HKCU 是 SYSTEM hive，用户级自启必须显式枚举
        HKEY hkUsers;
        if (RegOpenKeyExA(HKEY_USERS, nullptr, 0, KEY_READ, &hkUsers) == ERROR_SUCCESS) {
            DWORD nSub = 0;
            RegQueryInfoKeyA(hkUsers, nullptr, nullptr, nullptr, &nSub, nullptr, nullptr,
                             nullptr, nullptr, nullptr, nullptr, nullptr);
            std::vector<char> nm(256);
            for (DWORD i = 0; i < nSub; ++i) {
                DWORD ns = (DWORD)nm.size();
                if (RegEnumKeyA(hkUsers, i, nm.data(), ns) != ERROR_SUCCESS) continue;
                std::string sid(nm.data());
                if (sid.find("S-1-5-21-") == std::string::npos) continue;   // 只看用户 SID
                for (size_t k = 0; k < kKeysN; ++k) {
                    std::map<std::string, std::string> m;
                    enumKey(HKEY_USERS, sid + "\\" + kKeys[k], &m);
                    for (auto& kv : m) all["HKU|" + sid + "\\" + kKeys[k] + "|" + kv.first] = kv.second;
                }
            }
            RegCloseKey(hkUsers);
        }
        return all;
    };

    // 首轮：建立基线，**不报警**（否则每次服务启动都会把全部既有自启动项报一遍）
    std::map<std::string, std::string> base = collect();
    LogDbg("[real-time] 注册表自启动基线已建立，共 " + std::to_string(base.size()) + " 项");

    while (!g_stop.load()) {
        if (WaitForSingleObject(g_stopEvent, 5000) != WAIT_TIMEOUT) break;
        // ---- ★ 实时防护总闸（2026-10-16，决策清单 P-7）----
        //  注册表自启动是独立于进程事件的第二条实时链路。这里在 collect() **之前**
        //  拦：关防护期间连"枚举受监控键"都不做，省掉每 5 秒一次的注册表全量读取。
        if (sf::RealTimeGuardOff()) {
            static std::atomic<int> s_rtReg{ 0 };
            if ((s_rtReg.fetch_add(1) % 120) == 0)
                LogDbg("[rtguard] 实时防护已关闭：注册表自启动监控本轮不处理（累计跳过 " +
                       std::to_string(s_rtReg.load()) + " 轮）");
            continue;
        }
        std::map<std::string, std::string> cur = collect();
        for (const auto& kv : cur) {
            if (base.count(kv.first)) continue;   // 已有项 → 不是新增
            // ---- 新增自启动项：交给行为判定核心 ----
            const std::string& cmdline = kv.second;
            if (cmdline.empty()) continue;
            // 自排除：我方程序自身写入的项不报
            if (ci_contains(to_lower(cmdline), "silverfox")) continue;
            sf::ProcVerdict v;
            std::string imagePath;
            // 从命令行里抠出可执行路径（首个引号块或首个空格前的 token）
            if (!cmdline.empty() && cmdline[0] == '"') {
                size_t e = cmdline.find('"', 1);
                if (e != std::string::npos) imagePath = cmdline.substr(1, e - 1);
            }
            if (imagePath.empty()) {
                size_t sp = cmdline.find(' ');
                imagePath = (sp == std::string::npos) ? cmdline : cmdline.substr(0, sp);
            }
            try { v = sf::JudgeCommandLine(cmdline, imagePath); } catch (...) { continue; }
            if (v.level <= 0) continue;
            std::string sev = (v.level >= 2) ? "高" : "中";
            std::string removedId;   // 非空 = 已自动移除该启动项（撤销 token 后 8 位）
            if (v.level >= 2) {
                // 正经杀软模式（银泊 09-19）：可疑自启动项自动移除，原值在案可撤销写回
                removedId = RemoveAutorunValue(kv.first);
                boot::NoteSuspicion(0, imagePath);   // MBR 归因登记
                // ★ 衍生物清除联动：自启动项指向的载荷本体还在磁盘上，
                //   留着它下次手动执行照样中招（自启只是它的一种复活方式）
                if (!removedId.empty() && !imagePath.empty())
                    SweepDerivativesFor(imagePath, "regrun");
            }
            {
                std::lock_guard<std::mutex> lk(g_resultMutex);
                bool dup = false;
                for (const auto& f : g_result.findings) if (f.path == cmdline) { dup = true; break; }
                if (!dup) AddEngineFinding(g_result, sf::EngineId::Behavior, "run-key", {"自启动", sev,
                    (v.level >= 2) ? "实时拦截可疑自启动项" : "实时发现新增自启动项（旁证）",
                    "注册表位置：" + kv.first + "\n命令行：" + cmdline + "\n判定依据：" + v.reason +
                    (removedId.empty() ? "" : "\n已自动移除该启动项（误判可点「撤销」写回）。"),
                    "", imagePath});
                if (v.level >= 2) { g_result.status = "infected"; g_result.score = 200; }
                g_result.timestamp = NowStr();
            }
            LogDbg("[real-time] " + sev + " [regrun] " + kv.first + " => " + cmdline +
                   (removedId.empty() ? "" : " [已移除]"));
            if (v.level >= 2) {
                if (!removedId.empty()) {
                    SetLastAlertInfo("可疑自启动项已自动拦截",
                                     "「" + (imagePath.empty() ? cmdline : sf::BaseName(imagePath)) +
                                     "」试图通过注册表自启动建立持久化，已自动移除该启动项。",
                                     imagePath.empty() ? "" : sf::BaseName(imagePath), sf::EngineId::Behavior);
                    // ---- 行为链记录：自启是链条的"持久化"环节 ----
                    //  ★ extra 放注册表位置 —— 行为图展开这条时能直接告诉用户
                    //    "它把自己挂到了哪个键上"，这是取证的第一个落点。
                    {
                        trace::Event ev;
                        ev.kind    = trace::Kind::RegRun;
                        ev.subject = imagePath.empty() ? sf::BaseName(cmdline)
                                                       : sf::BaseName(imagePath);
                        ev.detail  = "试图通过注册表自启动建立持久化，已自动移除该启动项"
                                     + std::string("（判定依据：") + v.reason + "）";
                        ev.path    = imagePath;
                        ev.token   = "20" + removedId;
                        ev.extra   = kv.first;      // 注册表位置
                        ev.handled = true;
                        ev.score   = 200;
                        trace::Record(ev);
                    }
                    sf::NotifyAnomaly("infected", "regrun", "20" + removedId, true);
                } else {
                    sf::NotifyAnomaly("infected");   // 移除失败 → 普通告警卡
                }
            }
        }
        base.swap(cur);   // 更新基线（含被删除项，避免删后重建反复报）
    }
}

// ===========================================================================
//  持久化面全覆盖（2026-09-24）—— 第五个实时防护事件源
// ===========================================================================
//
// 【为什么必须加 · 虚拟机实战实证】
//   银狐从落地到载荷运行，主防全场只拦下"改 Defender 排除项"这一条。
//   根因之一是**持久化监视只覆盖注册表 Run 键**（见 RegRunWatch）。而银狐现在
//   更常用的四条持久化路径，一条都不碰 Run 键，于是完全静默：
//     ① 计划任务        —— schtasks / ITaskService COM / 直接写 System32\Tasks
//     ② 创建系统服务    —— sc create / CreateService
//     ③ WMI 永久事件订阅 —— __EventFilter + CommandLineEventConsumer
//     ④ IFEO 劫持       —— Image File Execution Options\<exe>\Debugger
//
// 【为什么用快照 diff，而不是 API 钩子】
//   纯用户态、无内核驱动/无 minifilter 的前提下，没有可靠的"注册表/计划任务写入"
//   回调：RegNotifyChangeKeyValue 只能盯**已打开**的键，而银狐恰恰是"新建子键"。
//   快照 diff 的代价是"最多 5 秒延迟"，收益是零依赖、零驱动、可独立回退 ——
//   与 RegRunWatch 同一套思路，保持全项目一致。
//
// 【★ 处置分级：这里必须克制，不能一律自动删】
//   新增计划任务/系统服务在**正常软件安装**里极其常见 —— Chrome / Steam /
//   显卡驱动 / 各种更新器都会做。若一律自动删除，用户会说"装个软件就被你删了"，
//   误删代价远高于漏报。所以四个面的处置强度刻意不同：
//     · 计划任务：lv>=2 → 备份 XML 后删除任务文件（可撤销，undo kind=40）
//     · 系统服务：只告警、**不自动处置**（删服务的恢复路径复杂，
//                 误删会让用户刚装的软件失效）——卡片如实说明"需你确认"
//     · WMI 订阅：只告警（正常软件几乎不建 WMI 订阅，所以哪怕只告警信噪比也高；
//                 不自动删是因为撤销要重建三个对象，风险大于收益）
//     · IFEO：命中即高危告警（正常软件不会给**别的**进程设 Debugger）
//
// 【自排除】命令行里含 silverfox 的项一律跳过 —— 我方程序自己写的计划任务不报。

// ---- 小工具：宽字符 → UTF-8 ----
static std::string PersistW2U(const wchar_t* w) {
    if (!w || !*w) return std::string();
    int n = WideCharToMultiByte(CP_UTF8, 0, w, -1, nullptr, 0, nullptr, nullptr);
    if (n <= 1) return std::string();
    std::string s((size_t)n - 1, '\0');
    WideCharToMultiByte(CP_UTF8, 0, w, -1, &s[0], n, nullptr, nullptr);
    return s;
}

// ---- 计划任务目录（%SystemRoot%\System32\Tasks）----
static std::string TasksRootDir() {
    char win[MAX_PATH] = { 0 };
    if (!GetWindowsDirectoryA(win, MAX_PATH)) return std::string();
    return std::string(win) + "\\System32\\Tasks";
}

// 计划任务备份目录
static std::string PersistBackupDir() {
    const std::string base = "C:\\ProgramData\\SilvoxSecurity";
    CreateDirectoryA(base.c_str(), nullptr);
    const std::string d = base + "\\persist_backup";
    CreateDirectoryA(d.c_str(), nullptr);
    return d;
}

// 递归枚举计划任务：map<相对名, 最后写入时间(Unix ms)>
// 用"相对名"作 key 而不是文件名 —— Tasks 目录有子目录（Microsoft\Windows\...），
// 只取文件名会让两个不同路径的同名任务互相覆盖，产生**静默漏报**。
static void CollectTasksRec(const std::string& root, const std::string& rel,
                            std::map<std::string, uint64_t>& out, int depth) {
    if (depth > 8) return;
    const std::string base = root + (rel.empty() ? "" : ("\\" + rel));
    WIN32_FIND_DATAA fd{};
    HANDLE h = FindFirstFileA((base + "\\*").c_str(), &fd);
    if (h == INVALID_HANDLE_VALUE) return;
    do {
        const std::string nm = fd.cFileName;
        if (nm == "." || nm == "..") continue;
        const std::string nrel = rel.empty() ? nm : (rel + "\\" + nm);
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            CollectTasksRec(root, nrel, out, depth + 1);
        } else {
            ULARGE_INTEGER u{};
            u.LowPart  = fd.ftLastWriteTime.dwLowDateTime;
            u.HighPart = fd.ftLastWriteTime.dwHighDateTime;
            out[nrel] = u.QuadPart / 10000ull;
        }
    } while (FindNextFileA(h, &fd));
    FindClose(h);
}

// 读文本文件并统一转 UTF-8（计划任务 XML 通常是 UTF-16LE + BOM）
static std::string ReadTextUtf8(const std::string& path, size_t maxBytes = 512 * 1024) {
    HANDLE h = CreateFileA(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                           nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return std::string();
    DWORD sz = GetFileSize(h, nullptr);
    if (sz == INVALID_FILE_SIZE || sz == 0 || sz > maxBytes) { CloseHandle(h); return std::string(); }
    std::vector<char> buf((size_t)sz + 2, 0);
    DWORD got = 0;
    BOOL ok = ReadFile(h, buf.data(), sz, &got, nullptr);
    CloseHandle(h);
    if (!ok || got == 0) return std::string();
    const unsigned char* p = (const unsigned char*)buf.data();
    auto utf16 = [&](size_t offBytes) -> std::string {
        int wchars = (int)((got - offBytes) / 2);
        if (wchars <= 0) return std::string();
        int n = WideCharToMultiByte(CP_UTF8, 0, (const wchar_t*)(buf.data() + offBytes),
                                    wchars, nullptr, 0, nullptr, nullptr);
        if (n <= 0) return std::string();
        std::string s((size_t)n, '\0');
        WideCharToMultiByte(CP_UTF8, 0, (const wchar_t*)(buf.data() + offBytes),
                            wchars, &s[0], n, nullptr, nullptr);
        return s;
    };
    if (got >= 2 && p[0] == 0xFF && p[1] == 0xFE) return utf16(2);          // UTF-16LE BOM
    if (got >= 3 && p[0] == 0xEF && p[1] == 0xBB && p[2] == 0xBF)           // UTF-8 BOM
        return std::string(buf.data() + 3, got - 3);
    // 无 BOM：奇数位大量 0x00 → 判为 UTF-16LE
    size_t zeros = 0, odd = 0;
    for (DWORD i = 1; i < got; i += 2) { ++odd; if (buf[i] == 0) ++zeros; }
    if (odd && zeros * 2 > odd) return utf16(0);
    return std::string(buf.data(), got);
}

// 从 UTF-8 文本里抠 XML 标签内容
static bool XmlTagText(const std::string& xml, const char* tag, std::string* out) {
    const std::string open  = std::string("<") + tag + ">";
    const std::string close = std::string("</") + tag + ">";
    size_t a = xml.find(open);
    if (a == std::string::npos) return false;
    a += open.size();
    size_t b = xml.find(close, a);
    if (b == std::string::npos) return false;
    if (out) *out = xml.substr(a, b - a);
    return true;
}

// ---- 系统服务：map<服务名, ImagePath> ----
static void CollectServices(std::map<std::string, std::string>& out) {
    HKEY hk = nullptr;
    if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, "SYSTEM\\CurrentControlSet\\Services",
                      0, KEY_READ, &hk) != ERROR_SUCCESS) return;
    DWORD nSub = 0;
    RegQueryInfoKeyA(hk, nullptr, nullptr, nullptr, &nSub, nullptr, nullptr,
                     nullptr, nullptr, nullptr, nullptr, nullptr);
    std::vector<char> nm(512);
    for (DWORD i = 0; i < nSub; ++i) {
        DWORD ns = (DWORD)nm.size();
        if (RegEnumKeyExA(hk, i, nm.data(), &ns, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS) continue;
        const std::string sub(nm.data(), ns);
        std::string ip;
        HKEY hs = nullptr;
        if (RegOpenKeyExA(hk, sub.c_str(), 0, KEY_READ, &hs) == ERROR_SUCCESS) {
            char buf[4096] = { 0 };
            DWORD bs = sizeof(buf) - 1, type = 0;
            if (RegQueryValueExA(hs, "ImagePath", nullptr, &type, (LPBYTE)buf, &bs) == ERROR_SUCCESS &&
                (type == REG_SZ || type == REG_EXPAND_SZ) && bs > 0)
                ip.assign(buf, bs - 1);
            RegCloseKey(hs);
        }
        out[sub] = ip;
    }
    RegCloseKey(hk);
}

// ---- IFEO 劫持：只收**设了 Debugger** 的项（空键位是正常现象，不必看）----
static void CollectIfeo(std::map<std::string, std::string>& out) {
    static const char* kRoots[] = {
        "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options",
        "SOFTWARE\\Wow6432Node\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options",
    };
    for (const char* root : kRoots) {
        HKEY hk = nullptr;
        if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, root, 0, KEY_READ, &hk) != ERROR_SUCCESS) continue;
        DWORD nSub = 0;
        RegQueryInfoKeyA(hk, nullptr, nullptr, nullptr, &nSub, nullptr, nullptr,
                         nullptr, nullptr, nullptr, nullptr, nullptr);
        std::vector<char> nm(512);
        for (DWORD i = 0; i < nSub; ++i) {
            DWORD ns = (DWORD)nm.size();
            if (RegEnumKeyExA(hk, i, nm.data(), &ns, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS) continue;
            const std::string sub(nm.data(), ns);
            std::string dbg;
            HKEY hs = nullptr;
            if (RegOpenKeyExA(hk, sub.c_str(), 0, KEY_READ, &hs) == ERROR_SUCCESS) {
                char buf[4096] = { 0 };
                DWORD bs = sizeof(buf) - 1, type = 0;
                if (RegQueryValueExA(hs, "Debugger", nullptr, &type, (LPBYTE)buf, &bs) == ERROR_SUCCESS &&
                    (type == REG_SZ || type == REG_EXPAND_SZ) && bs > 0)
                    dbg.assign(buf, bs - 1);
                RegCloseKey(hs);
            }
            if (!dbg.empty()) out[sub] = dbg;
        }
        RegCloseKey(hk);
    }
}

// ---- WMI 订阅：把 __EventFilter / *EventConsumer 的名字收成一张表 ----
static bool WmiQueryAll(IWbemServices* svc, const wchar_t* cls,
                        std::map<std::string, std::string>& out) {
    if (!svc) return false;
    BSTR lang = SysAllocString(L"WQL");
    const std::wstring w = std::wstring(L"SELECT * FROM ") + cls;
    BSTR q = SysAllocString(w.c_str());
    IEnumWbemClassObject* en = nullptr;
    HRESULT hr = svc->ExecQuery(lang, q,
        WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY, nullptr, &en);
    SysFreeString(q);
    SysFreeString(lang);
    if (FAILED(hr) || !en) return false;
    IWbemClassObject* o = nullptr;
    ULONG ret = 0;
    while (en->Next(kWmiNextTimeoutMs, 1, &o, &ret) == S_OK && ret == 1 && o) {   // 有界：WMI 提供程序挂死不拖死调用线程
        auto get = [&](const wchar_t* prop) -> std::string {
            VARIANT v; VariantInit(&v);
            std::string r;
            if (SUCCEEDED(o->Get(prop, 0, &v, nullptr, nullptr)) &&
                v.vt == VT_BSTR && v.bstrVal) r = PersistW2U(v.bstrVal);
            VariantClear(&v);
            return r;
        };
        std::string name = get(L"Name");
        std::string extra = get(L"Query");
        const std::string cl = get(L"CommandLineTemplate");
        if (!cl.empty()) extra += std::string(extra.empty() ? "" : " | ") + cl;
        const std::string st = get(L"ScriptText");
        if (!st.empty()) extra += std::string(extra.empty() ? "" : " | ") + st.substr(0, 200);
        if (!name.empty()) out[name] = extra;
        o->Release();
        o = nullptr;
    }
    en->Release();
    return true;
}

// ---- 备份计划任务原文并删除任务文件。返回撤销 id（失败返回空串）----
static std::string RemoveScheduledTask(const std::string& relName) {
    const std::string root = TasksRootDir();
    if (root.empty()) return std::string();
    const std::string src = root + "\\" + relName;

    // ① 先备份**原始字节**（不解码 —— 还原必须一字不差）
    std::string safe = relName;
    for (auto& c : safe) if (c == '\\' || c == '/' || c == ':') c = '_';
    const std::string bak = PersistBackupDir() + "\\task_" + safe;
    if (!CopyFileA(src.c_str(), bak.c_str(), FALSE)) {
        LogDbg("[persist] 计划任务备份失败，为安全起见不删除：" + relName);
        return std::string();
    }
    // ② 删除任务文件（Task Scheduler 监视该目录，删除即生效）
    SetFileAttributesA(src.c_str(), FILE_ATTRIBUTE_NORMAL);
    if (!DeleteFileA(src.c_str())) {
        LogDbg("[persist] 计划任务文件删除失败：" + relName);
        return std::string();
    }
    // ③ 登记撤销（kind=4：写回计划任务）
    const std::string id = NewUndoId();
    {
        std::lock_guard<std::mutex> lk(g_undoMtx);
        UndoRec r;
        r.kind = 4;
        r.a = "task";
        r.b = relName;
        r.c = bak;
        g_undoMap[id] = r;
    }
    return id;
}

static void PersistWatch() {
    const std::string tasksRoot = TasksRootDir();
    // ---- 建立基线（**不报警**，否则每次服务启动都会把全部既有项报一遍）----
    std::map<std::string, uint64_t> baseTasks;
    if (!tasksRoot.empty()) CollectTasksRec(tasksRoot, "", baseTasks, 0);
    std::map<std::string, std::string> baseSvc, baseIfeo, baseWmi;
    CollectServices(baseSvc);
    CollectIfeo(baseIfeo);

    // WMI 会话（本线程独占；不可用不影响其它三个面）
    HRESULT ci = CoInitializeEx(nullptr, COINIT_MULTITHREADED);
    IWbemLocator* loc = nullptr;
    IWbemServices* wmi = nullptr;
    const bool comOk = SUCCEEDED(ci) || ci == RPC_E_CHANGED_MODE;
    if (comOk) {
        if (SUCCEEDED(CoCreateInstance(CLSID_WbemLocator, nullptr, CLSCTX_INPROC_SERVER,
                                       IID_IWbemLocator, (void**)&loc)) && loc) {
            BSTR ns = SysAllocString(L"root\\subscription");
            HRESULT ch = loc->ConnectServer(ns, nullptr, nullptr, nullptr, 0, nullptr, nullptr, &wmi);
            SysFreeString(ns);
            if (FAILED(ch) || !wmi) wmi = nullptr;
            if (wmi)
                CoSetProxyBlanket(wmi, RPC_C_AUTHN_WINNT, RPC_C_AUTHZ_NONE, nullptr,
                                  RPC_C_AUTHN_LEVEL_PKT_PRIVACY, RPC_C_IMP_LEVEL_IMPERSONATE,
                                  nullptr, EOAC_NONE);
        }
    }
    if (wmi) {
        WmiQueryAll(wmi, L"__EventFilter", baseWmi);
        WmiQueryAll(wmi, L"CommandLineEventConsumer", baseWmi);
        WmiQueryAll(wmi, L"ActiveScriptEventConsumer", baseWmi);
    }
    LogDbg("[persist] 持久化基线已建立：计划任务 " + std::to_string(baseTasks.size()) +
           " / 服务 " + std::to_string(baseSvc.size()) +
           " / IFEO " + std::to_string(baseIfeo.size()) +
           " / WMI 订阅 " + std::to_string(baseWmi.size()) +
           (wmi ? "" : "（WMI 不可用 → 该面本次跳过）"));

    while (!g_stop.load()) {
        if (WaitForSingleObject(g_stopEvent, 5000) != WAIT_TIMEOUT) break;

        // =====================================================================
        // ① 计划任务：新增 → 取 XML 里的 Command/Arguments 判命令行
        //    附带：任务指向的可执行文件本身也过一次 QuickProbeExecutable ——
        //    银狐会写一个"指向刚落地载荷"的任务，这样两条判据互相印证。
        // =====================================================================
        if (!tasksRoot.empty()) {
            std::map<std::string, uint64_t> cur;
            CollectTasksRec(tasksRoot, "", cur, 0);
            for (const auto& kv : cur) {
                if (baseTasks.count(kv.first)) continue;         // 已有 → 不是新增
                const std::string full = tasksRoot + "\\" + kv.first;
                const std::string xml = ReadTextUtf8(full);
                std::string cmd, args;
                XmlTagText(xml, "Command", &cmd);
                XmlTagText(xml, "Arguments", &args);
                std::string line = cmd + (args.empty() ? "" : (" " + args));
                if (line.empty()) line = xml.substr(0, 300);
                if (ci_contains(line, "silverfox")) continue;    // 自排除
                sf::ProcVerdict v;
                try { v = sf::JudgeCommandLine(line, cmd); } catch (...) { continue; }
                int lv = v.level;
                if (lv == 0 && !cmd.empty()) {
                    int q = 0;
                    try { q = QuickProbeExecutable(cmd); } catch (...) { q = 0; }
                    // 指向"刚落地"的文件 → 再补一次内容判定（银狐的典型形态：
                    // 先释放载荷，再写一个指向它的计划任务）
                    if (q == 0 && IsFreshlyCreated(cmd, 1800)) {
                        try { q = DeepProbeExecutable(cmd, nullptr, nullptr); } catch (...) { q = 0; }
                    }
                    if (q > 0) lv = q;
                }
                if (lv <= 0) continue;

                const std::string sev = (lv >= 2) ? "高" : "中";
                std::string undoId;
                if (lv >= 2) undoId = RemoveScheduledTask(kv.first);
                {
                    std::lock_guard<std::mutex> lk(g_resultMutex);
                    bool dup = false;
                    for (const auto& f : g_result.findings)
                        if (f.path == line) { dup = true; break; }
                    if (!dup) AddEngineFinding(g_result, sf::EngineId::Behavior, "scheduled-task", { "计划任务", sev,
                        (lv >= 2) ? "实时拦截可疑计划任务" : "实时发现新增计划任务（旁证）",
                        "计划任务：" + kv.first + "\n命令行：" + line +
                        "\n判定依据：" + (v.reason.empty() ? "计划任务指向可疑可执行文件" : v.reason) +
                        (undoId.empty() ? "" : "\n已自动删除该任务（误判可点「撤销」写回）。"),
                        "", cmd });
                    if (lv >= 2) { g_result.status = "infected"; g_result.score = 200; }
                    g_result.timestamp = NowStr();
                }
                LogDbg("[persist] " + sev + " [task] " + kv.first + " => " + line +
                       (undoId.empty() ? "" : " [已删除]"));
                if (lv >= 2) {
                    if (!undoId.empty()) {
                        SetLastAlertInfo("可疑计划任务已自动拦截",
                            "「" + kv.first + "」被创建为计划任务并指向可疑程序，已自动删除该任务。",
                            BaseName(cmd), sf::EngineId::Behavior);
                        trace::Event ev;
                        ev.kind    = trace::Kind::RegRun;   // 语义同属"持久化被建立"
                        ev.subject = kv.first;
                        ev.detail  = "试图通过计划任务建立持久化，已自动删除该任务（判定依据：" +
                                     (v.reason.empty() ? std::string("任务指向可疑可执行文件") : v.reason) + "）";
                        ev.path    = cmd;
                        ev.token   = "40" + undoId;
                        ev.extra   = "计划任务\\" + kv.first;
                        ev.handled = true;
                        ev.score   = 200;
                        trace::Record(ev);
                        sf::NotifyAnomaly("infected", "regrun", "40" + undoId, true);
                    } else {
                        sf::NotifyAnomaly("infected");
                    }
                } else {
                    sf::NotifyAnomaly("warning");
                }
            }
            baseTasks.swap(cur);
        }

        // =====================================================================
        // ② 系统服务：新增 / ImagePath 被改写 → 判定。**只告警不处置**
        //    （正常软件安装就会建服务；自动删服务会让用户刚装的软件失效）
        // =====================================================================
        {
            std::map<std::string, std::string> cur;
            CollectServices(cur);
            for (const auto& kv : cur) {
                auto it = baseSvc.find(kv.first);
                const bool isNew = (it == baseSvc.end());
                const bool changed = (!isNew && it->second != kv.second);
                if (!isNew && !changed) continue;
                if (kv.second.empty()) continue;                 // 无 ImagePath（内核驱动等）→ 不做文本判定
                if (ci_contains(kv.second, "silverfox")) continue;
                // 服务名命中已知恶意项 → 直接高危
                sf::ProcVerdict v;
                try { v = sf::JudgeCommandLine(kv.second, kv.second); } catch (...) { continue; }
                int lv = v.level;
                // ★ 新增服务 + ImagePath 指向"刚落地"的文件 → 补两次文件判定。
                //   正常软件安装的服务指向的是自己安装目录里**已签名**的程序；
                //   而银狐的形态是"先释放服务二进制（无签名、刚落盘）再注册服务"。
                //   所以把重判定**只**挂在这道新鲜度门上，不对每个服务都跑。
                if (lv < 2 && !kv.second.empty() && IsFreshlyCreated(kv.second, 1800)) {
                    int q = 0;
                    try { q = QuickProbeExecutable(kv.second); } catch (...) { q = 0; }
                    if (q > lv) lv = q;
                    if (lv < 2) {
                        int dl = 0;
                        try { dl = DeepProbeExecutable(kv.second, nullptr, nullptr); } catch (...) { dl = 0; }
                        if (dl > lv) lv = dl;
                    }
                }
                if (lv <= 0) continue;
                const std::string sev = (lv >= 2) ? "高" : "中";
                {
                    std::lock_guard<std::mutex> lk(g_resultMutex);
                    bool dup = false;
                    for (const auto& f : g_result.findings)
                        if (f.path == kv.second) { dup = true; break; }
                    if (!dup) AddEngineFinding(g_result, sf::EngineId::Behavior, "service-imagepath", { "系统服务", sev,
                        (lv >= 2) ? "实时发现可疑系统服务" : "实时发现新增系统服务（旁证）",
                        std::string(isNew ? "新增服务：" : "服务指向被改写：") + kv.first +
                        "\nImagePath：" + kv.second +
                        "\n判定依据：" + (v.reason.empty() ? "服务指向可疑可执行文件" : v.reason) +
                        "\n（本类改动不自动处理 —— 正常软件安装也会注册服务，请你确认是否为自己操作）",
                        "", kv.second });
                    if (lv >= 2) { g_result.status = "infected"; g_result.score = 200; }
                    g_result.timestamp = NowStr();
                }
                LogDbg("[persist] " + sev + " [svc] " + kv.first + " => " + kv.second +
                       (isNew ? " [新增]" : " [指向被改]"));
                if (lv >= 2) sf::NotifyAnomaly("infected");
                else         sf::NotifyAnomaly("warning");
            }
            baseSvc.swap(cur);
        }

        // =====================================================================
        // ③ IFEO 劫持：新增了 Debugger 项 = 有程序被指定用别的程序启动
        //    正常软件**不会**给别的进程设 Debugger，所以命中即高危
        // =====================================================================
        {
            std::map<std::string, std::string> cur;
            CollectIfeo(cur);
            for (const auto& kv : cur) {
                if (baseIfeo.count(kv.first)) continue;
                if (ci_contains(kv.second, "silverfox")) continue;
                {
                    std::lock_guard<std::mutex> lk(g_resultMutex);
                    bool dup = false;
                    for (const auto& f : g_result.findings)
                        if (f.path == kv.second) { dup = true; break; }
                    if (!dup) AddEngineFinding(g_result, sf::EngineId::Behavior, "ifeo-debugger", { "IFEO劫持", "高",
                        "实时发现 IFEO 调试器劫持",
                        "被劫持目标：" + kv.first + "\nDebugger：" + kv.second +
                        "\n（Debugger 会在目标程序启动时被优先执行 —— 经典的持久化/提权手法）",
                        "", kv.second });
                    g_result.status = "infected";
                    g_result.score = 200;
                    g_result.timestamp = NowStr();
                }
                LogDbg("[persist] 高 [ifeo] " + kv.first + " => " + kv.second);
                sf::NotifyAnomaly("infected");
            }
            baseIfeo.swap(cur);
        }

        // =====================================================================
        // ④ WMI 永久事件订阅：正常软件几乎不建，所以"新增"本身就值得报
        //    （只告警：撤销要重建 Filter/Consumer/Binding 三个对象，风险大于收益）
        // =====================================================================
        if (wmi) {
            std::map<std::string, std::string> cur;
            WmiQueryAll(wmi, L"__EventFilter", cur);
            WmiQueryAll(wmi, L"CommandLineEventConsumer", cur);
            WmiQueryAll(wmi, L"ActiveScriptEventConsumer", cur);
            for (const auto& kv : cur) {
                if (baseWmi.count(kv.first)) continue;
                if (ci_contains(kv.second, "silverfox")) continue;
                // 含脚本宿主 / 落地高发区路径 → 高危；否则旁证
                const bool evil =
                    ci_contains(kv.second, "powershell") || ci_contains(kv.second, "cmd.exe") ||
                    ci_contains(kv.second, "wscript")    || ci_contains(kv.second, "cscript") ||
                    ci_contains(kv.second, "mshta")      || ci_contains(kv.second, "rundll32") ||
                    ci_contains(kv.second, "\\temp\\")   || ci_contains(kv.second, "\\appdata\\") ||
                    ci_contains(kv.second, "\\programdata\\") || ci_contains(kv.second, "\\users\\public\\");
                const int lv = evil ? 2 : 1;
                const std::string sev = evil ? "高" : "中";
                {
                    std::lock_guard<std::mutex> lk(g_resultMutex);
                    bool dup = false;
                    for (const auto& f : g_result.findings)
                        if (f.path == kv.first) { dup = true; break; }
                    if (!dup) AddEngineFinding(g_result, sf::EngineId::Behavior, "wmi-subscription", { "WMI订阅", sev,
                        evil ? "实时发现恶意 WMI 事件订阅" : "实时发现新增 WMI 事件订阅（旁证）",
                        "订阅名：" + kv.first + "\n定义：" + kv.second +
                        "\n（WMI 永久事件订阅在正常软件里极少出现，是 APT/银行木马的常用驻留手法）",
                        "", kv.first });
                    if (lv >= 2) { g_result.status = "infected"; g_result.score = 200; }
                    g_result.timestamp = NowStr();
                }
                LogDbg("[persist] " + sev + " [wmi] " + kv.first + " => " + kv.second);
                if (lv >= 2) sf::NotifyAnomaly("infected");
                else         sf::NotifyAnomaly("warning");
            }
            baseWmi.swap(cur);
        }
    }

    if (wmi) wmi->Release();
    if (loc) loc->Release();
    if (comOk) CoUninitialize();
    LogDbg("[persist] 持久化监视线程已退出");
}

// ---------------------------------------------------------------------------
//  SCM 失败自启联动（维护模式用）
// ---------------------------------------------------------------------------
// 维护模式的三层守护里，"服务崩溃后被 SCM 拉起"这一层由 SCM 的
// SERVICE_CONFIG_FAILURE_ACTIONS 决定。仅靠跳过 EnsureServiceRegistered 不够：
// 用户 taskkill 掉服务进程（非正常退出）时，SCM 仍会按策略把它拉回来。
// 故进入维护模式时把失败动作清零，退出/下次启动时恢复 3×60s 重启。
//
// 幂等设计：服务每次启动都按"当前维护状态"重新同步一次 → 即使上次维护模式
// 期间机器断电（来不及恢复配置），下次启动也会自动纠回，不会永久失去自保。
// ★★ 2026-09-27 修复：原实现**从不检查 ChangeServiceConfig2A 的返回值**，
//    日志无条件打「已关闭」→ 实测注册表里 FailureActions 仍是 cActions=3，
//    即"日志说关了、实际没关"，而这正是维护模式最容易失效的一层
//    （net stop 能停，但一 taskkill 就被 SCM 在 60s 内拉回）。
//    本次改造三点：
//      ① 统一用 **W 版** API（OpenServiceW / ChangeServiceConfig2W +
//         SERVICE_FAILURE_ACTIONSW），彻底消除 A/W 结构体混用隐患；
//      ② 检查返回值 + 记录 GetLastError()，失败时用合法 reset period 重试一次；
//      ③ **回读验证**（QueryServiceConfig2 读回 cActions）—— 本项目铁律：
//         别信返回值，要看副作用。只有回读到的 cActions 与预期一致才算生效。
// 返回：true = 回读确认已生效。
// ---------------------------------------------------------------------------
//  自保护加固（2026-11-16）：SCM 秒级回归 + 计划任务看护
// ---------------------------------------------------------------------------
//  银泊实测：「一个 kill 指令就会被杀」。查下来的现状：
//    · 失败动作是 3 × 60s ⇒ 被 taskkill 后**要空窗一分钟**才回来（等于没防护）；
//    · 失败动作默认只对"崩溃"生效，被 taskkill 的退出码不一定被判为失败
//      ⇒ 有时根本不触发重启；
//    · 一旦 SCM 三次用完（ResetPeriod 内），后面再被杀就永远不回来。
//  三条对应修法：延迟改 5s/5s/30s；打开 FailureActionsOnNonCrashFailures；
//  再加一个 SYSTEM 计划任务每分钟看护（SCM 不拉它就拉）。
//  ★ 必须如实：管理员 taskkill /F 仍然杀得掉 —— 没有内核拦截、没有 PPL 签名，
//    任何杀软都做不到"管理员杀不掉"。能保证的是"几秒内回来 + 每次都留痕"。
static const DWORD kFailDelays[3] = { 5000, 5000, 30000 };

// 让"非崩溃方式失败"（例如被 taskkill、被 sc 以外的工具终止）也触发恢复动作。
static bool SetFailureActionsFlag(SC_HANDLE svc, bool on) {
    SERVICE_FAILURE_ACTIONS_FLAG f{};
    f.fFailureActionsOnNonCrashFailures = on ? TRUE : FALSE;
    return ChangeServiceConfig2W(svc, SERVICE_CONFIG_FAILURE_ACTIONS_FLAG, &f) != 0;
}

// 静默跑一个外部命令（不弹窗、有超时），返回 exit code==0。
static bool RunHiddenWait(const std::wstring& cmdline, DWORD* outExit) {
    if (outExit) *outExit = 0xFFFFFFFFu;
    std::wstring c = cmdline;
    STARTUPINFOW si{};
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi{};
    if (!CreateProcessW(nullptr, c.data(), nullptr, nullptr, FALSE,
                        CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi)) {
        return false;
    }
    WaitForSingleObject(pi.hProcess, 20000);   // schtasks 正常毫秒级
    DWORD ec = 0xFFFFFFFFu;
    GetExitCodeProcess(pi.hProcess, &ec);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    if (outExit) *outExit = ec;
    return ec == 0;
}

static const wchar_t* kWatchdogTask = L"SilvoxSecurityWatchdog";

bool EnsureWatchdogTask(bool enable) {
    wchar_t exe[MAX_PATH] = { 0 };
    if (!GetModuleFileNameW(nullptr, exe, MAX_PATH)) return false;
    // 任务动作 = 服务 EXE 的 --watchdog 模式（只查 SCM 状态，不做别的）
    std::wstring trArg = std::wstring(L"\"") + exe + L"\" --watchdog";
    std::wstring task  = std::wstring(L"\"") + kWatchdogTask + L"\"";
    const std::wstring sch = L"schtasks.exe";

    DWORD ec = 0;
    if (enable) {
        /* /create /f 每次都重建：幂等，且能自动跟上"服务被重装到别的目录"。
           /sc minute /mo 1 = 每分钟一次（schtasks 的最小粒度）；
           /ru SYSTEM = 即使 GUI 没开也能拉起；/rl HIGHEST 避免被降权。 */
        std::wstring cmd = sch + L" /create /f /tn " + task + L" /tr " + trArg +
                           L" /sc minute /mo 1 /ru SYSTEM /rl HIGHEST";
        RunHiddenWait(cmd, &ec);
        // 回读确认（别信返回值，看副作用 —— 本项目铁律）
        DWORD qec = 0xFFFFFFFFu;
        RunHiddenWait(sch + L" /query /tn " + task, &qec);
        const bool live = (qec == 0);
        LogDbg(std::string("[watchdog] 计划任务 ") + (live ? "已建立/更新" : "★建立失败") +
               "｜create ec=" + std::to_string(ec) + "｜query ec=" + std::to_string(qec));
        return live;
    }
    DWORD cec = 0xFFFFFFFFu;
    RunHiddenWait(sch + L" /change /tn " + task + L" /disable", &cec);
    LogDbg(std::string("[watchdog] 计划任务已停用（维护模式）｜ec=") + std::to_string(cec));
    return cec == 0;
}

// 计划任务调用的单次看护：服务没在跑就启动，然后退出。
void RunWatchdogOnce() {
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!scm) return;
    SC_HANDLE svc = OpenServiceW(scm, SVC_NAME, SERVICE_START | SERVICE_QUERY_STATUS);
    if (!svc) {
        CloseServiceHandle(scm);
        if (EnsureServiceRegistered())
            LogDbg("[watchdog] 服务不存在 → 已重建，下一次看护会拉起它");
        return;
    }
    SERVICE_STATUS ss{};
    if (QueryServiceStatus(svc, &ss)) {
        if (ss.dwCurrentState == SERVICE_STOPPED) {
            const BOOL ok = StartServiceW(svc, 0, nullptr);
            LogDbg(std::string("[watchdog] 发现服务已停止 → 启动") +
                   (ok ? "成功" : ("失败 err=" + std::to_string(GetLastError()))));
        }
    }
    CloseServiceHandle(svc);
    CloseServiceHandle(scm);
}

static bool SetSvcFailureActions(bool enable, DWORD* outChgErr, DWORD* outReadBack) {
    if (outChgErr)  *outChgErr  = 0;
    if (outReadBack) *outReadBack = 0xFFFFFFFFu;   // 哨兵：未能回读

    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!scm) { if (outChgErr) *outChgErr = GetLastError(); return false; }
    SC_HANDLE svc = OpenServiceW(scm, SVC_NAME,
                                 SERVICE_CHANGE_CONFIG | SERVICE_QUERY_CONFIG);
    if (!svc) { if (outChgErr) *outChgErr = GetLastError(); CloseServiceHandle(scm); return false; }

    SC_ACTION actions[3];
    for (int i = 0; i < 3; ++i) { actions[i].Delay = kFailDelays[i]; actions[i].Type = SC_ACTION_RESTART; }
    SERVICE_FAILURE_ACTIONSW fa{};
    if (enable) {
        fa.cActions = 3; fa.lpsaActions = actions; fa.dwResetPeriod = 86400;
    } else {
        fa.cActions = 0; fa.lpsaActions = nullptr; fa.dwResetPeriod = 0;
    }
    // 非崩溃失败（被 taskkill）也算失败，否则有时候根本不触发重启
    if (!SetFailureActionsFlag(svc, enable))
        LogDbg("[maint] FailureActionsOnNonCrashFailures 设置失败 err=" + std::to_string(GetLastError()));

    BOOL ok  = ChangeServiceConfig2W(svc, SERVICE_CONFIG_FAILURE_ACTIONS, &fa);
    DWORD err = ok ? 0 : GetLastError();
    if (!ok) {
        // 备用：个别系统上 dwResetPeriod=0 被拒 → 换成合法周期再试一次
        fa.dwResetPeriod = 86400;
        ok  = ChangeServiceConfig2W(svc, SERVICE_CONFIG_FAILURE_ACTIONS, &fa);
        err = ok ? 0 : GetLastError();
    }

    // ---- 回读验证：真正改动生效与否以此为准 ----
    DWORD need = 0;
    QueryServiceConfig2W(svc, SERVICE_CONFIG_FAILURE_ACTIONS, nullptr, 0, &need);
    if (need > 0) {
        std::vector<BYTE> buf(need);
        DWORD got = 0;
        if (QueryServiceConfig2W(svc, SERVICE_CONFIG_FAILURE_ACTIONS, buf.data(), need, &got)) {
            auto* q = reinterpret_cast<SERVICE_FAILURE_ACTIONSW*>(buf.data());
            if (outReadBack) *outReadBack = q->cActions;
        }
    }

    CloseServiceHandle(svc);
    CloseServiceHandle(scm);
    if (outChgErr) *outChgErr = err;

    DWORD want = enable ? 3u : 0u;
    bool live = (outReadBack && *outReadBack == want);
    return live;
}

static void ApplySvcFailureActions(bool enable) {
    DWORD err = 0, back = 0xFFFFFFFFu;
    bool live = SetSvcFailureActions(enable, &err, &back);
    // 日志必须带上"请求是否被 API 接受"与"回读到的真实值"，否则又是一条
    // "说自己成功、其实没生效"的假日志（这正是本次修复的起因）。
    LogDbg(std::string("[maint] SCM 失败自启 → ") + (enable ? "恢复（5s/5s/30s）" : "关闭") +
           "｜API=" + (err == 0 ? std::string("OK") : ("失败 err=" + std::to_string(err))) +
           "｜回读 cActions=" + (back == 0xFFFFFFFFu ? std::string("(读不到)") : std::to_string(back)) +
           "｜" + (live ? "已生效" : "★未生效"));
    /* ★ 看护任务必须跟着维护模式一起开关：
       维护模式是"用户主动停掉服务"，看护每分钟把它拉起来就等于维护模式失效。 */
    EnsureWatchdogTask(enable);
}

void GuardThread() {
    // ---- 恢复跨进程基线 ----
    // 关键：把上次进程记下的「已通知状态」读回来，避免服务重启后第一轮扫描
    // 把同一个状态又当成新变化弹一次窗（旧架构没做这件事，是"老是弹窗"的元凶之一）。
    {
        std::lock_guard<std::mutex> lk(g_resultMutex);
        g_lastToastStatus = LoadToastBaseline();
        if (!g_lastToastStatus.empty())
            LogDbg("[check] 恢复已通知基线: " + g_lastToastStatus);
    }

    // ---- 启动自检 ----
    // 只跑【秒级轻量巡检】：进程 + 注入 + 注册表 + 服务 + 计划任务，纯内存/注册表读取，
    // 立即出初步结果并通知，用户开机后几秒内即可在扩展看到检测状态。
    // 全盘精扫**不在这里跑**——它要 40~90 秒，且是 GPU 崩溃的触发点；放在启动路径上
    // 会让"服务启动"与"重扫描"强耦合，一旦崩就进入重启循环。
    // ⚠️ 2026-09-19：此处原为 RunQuickScan()（含磁盘遍历），改为 RunGuardTick()（零遍历）。
    RunGuardTick();
    CheckAndNotify();
    // 维护模式（临时停止守护）下跳过自保重建：否则用户"删掉服务项"后，
    // 服务自己每轮又把它装回去，无法排障。见 common.h 的安全模型说明。
    if (!MaintenanceActive()) EnsureServiceRegistered();
    else LogDbg("[maint] 维护模式生效：启动时跳过 EnsureServiceRegistered");
    // 按当前维护状态同步 SCM 失败自启（幂等，见 ApplySvcFailureActions 注释）
    ApplySvcFailureActions(!MaintenanceActive());
    // 哈希基线只在安装时（DoInstall）写入一次，此处不重复写，
    // 避免被篡改的二进制在启动时自我重新基线化、绕过完整性校验。

    // ---- 分层调度 ----
    // 两个独立计时器：快扫高频（实时性）、全盘扫低频（完整性）。
    // 用 WaitForSingleObject 的毫秒超时做粗粒度调度，单轮扫描耗时不影响相位
    // （扫描结束时重置对应计时器，不做"补跑"，避免多轮积压）。
    const ULONGLONG startedAt = GetTickCount64();
    ULONGLONG lastQuick = startedAt;
    // ★ 快速扫描相位（2026-10-10）：初值必须落在**未来**，否则 now - lastFast
    //   在首轮就 >= FAST_SCAN_INTERVAL_MS，开机立刻连跑三轮。
    //   ⚠️ 这里曾被写成 `= 0`（错误）—— GetTickCount64() 已开机几万秒，
    //   于是 0 永远超期，快速扫描变成每 100ms 触发一次（那正是 2026-09-18
    //   「每 3 分钟全盘扫 + 弹窗」事故的同形状复发）。
    ULONGLONG lastFast  = startedAt + FAST_SCAN_STARTUP_DELAY_MS;
    ULONGLONG lastFull  = startedAt;
    ULONGLONG lastGuard = startedAt;   // 自保复核（注册服务项 + ACL 加固）
    bool firstFullDone  = false;

    // 距上次全盘扫描已过多久？若已超过一个完整周期，说明本进程"欠"了一轮全盘扫
    // （服务停过、崩溃过、或机器关机），此时**不等**启动延迟，尽快补上。
    {
        long long last = LoadLastScanTime();
        if (last > 0) {
            auto nowT = std::chrono::system_clock::to_time_t(std::chrono::system_clock::now());
            long long elapsed = (long long)nowT - last;
            if (elapsed * 1000LL >= (long long)FULL_SCAN_INTERVAL_MS) {
                // 让 lastFull 往前推到"已经超期"，从而在首次循环立刻触发全盘扫
                ULONGLONG overdue = (ULONGLONG)(elapsed * 1000LL);
                lastFull = startedAt - (overdue > startedAt ? startedAt : overdue);
                LogDbg("[sched] 距上次全盘扫描 " + std::to_string(elapsed / 3600) +
                       " 小时（已超期），启动后立即补扫");
            }
        }
    }

    while (!g_stop.load()) {
        // 100ms 粒度的轻量等待，便于及时响应停止事件
        if (WaitForSingleObject(g_stopEvent, 100) != WAIT_TIMEOUT) break;
        const ULONGLONG now = GetTickCount64();

        // ---- ★★ 扫描停滞看门狗（2026-10-24）----
        //   病象：扫描线程卡在锁/管道写上（实测：自定义扫描 AI 跑完后线程再也没返回），
        //   g_rescanBusy 永远不释放 ⇒ 后续扫描全被「已有扫描在跑」挡掉，GUI 的
        //   进度文件停在中间相位 ⇒ 界面永远显示「正在扫描」。银泊实测卡了三小时。
        //   判据：忙标记为真，但进度写盘心跳已超过 kScanStallMs 没动 ⇒ 扫描已死。
        //   处置：释放忙标记（让后续扫描能跑）+ 补一帧 done（让界面收尾）。
        //   卡住的线程本身不杀（杀线程风险更高），但它再也不会挡住别人。
        {
            /* ★ 阈值按种类分档（2026-10-24，银泊指出全盘会误判）：全盘的收尾相位
               （RankResult + AddFinding 的 O(n²) 去重）在 finding 量大时能合法静默很久，
               枚举相位慢盘下 256 个文件也能跑几分钟。全盘给 30 分钟，其余 10 分钟。 */
            const std::string wk = ScanProgressKind();
            const ULONGLONG kScanStallMs = (wk == "full") ? 1800000 : 600000;
            static ULONGLONG s_lastWatchLog = 0;
            if (g_rescanBusy.load()) {
                const ULONGLONG hb = g_scanProgressTick.load();
                const ULONGLONG nowT = GetTickCount64();
                if (hb != 0 && nowT - hb > kScanStallMs) {
                    const std::string kind = ScanProgressKind();
                    sf::LogDbg("[watchdog] 扫描停滞 " + std::to_string((nowT - hb) / 1000) +
                               "s（kind=" + kind + "），释放忙标记并补收尾帧");
                    g_rescanBusy.store(false);
                    WriteScanProgress("done", -1, "", kind.c_str());
                    if (nowT - s_lastWatchLog > 60000) s_lastWatchLog = nowT;
                }
            }
        }

        // ---- 全盘精扫（低频；首轮延后到 FULL_SCAN_STARTUP_DELAY_MS）----
        const ULONGLONG fullDue = firstFullDone ? FULL_SCAN_INTERVAL_MS
                                                : FULL_SCAN_STARTUP_DELAY_MS;
        if (now - lastFull >= fullDue) {
            // ★★★ 2026-10-15：定时/启动补扫**必须占用 g_rescanBusy**。
            //   此前它直接 RunFullScan()、不置忙标记 ⇒ 用户点「自定义扫描」时服务端以为
            //   没人扫，于是 RunCustomScan 卡在 g_scanMtx 上等这一轮全盘跑完（实测一轮 2 分钟
            //   以上），而界面读到的是**全盘写的** scan_progress.txt ⇒ 表现为
            //   「自定义扫描变成了全盘扫描」+「一直卡在正在收集要扫描的文件」。
            //   忙时不推进相位（lastFull 不动），100ms 后再试 —— 既不阻塞也不与用户扫描抢锁，
            //   而用户侧会如实收到「已有扫描在跑」而不是干等。
            if (!g_rescanBusy.exchange(true)) {
                firstFullDone = true;
                lastFull = now;
                RunFullScan();
                g_rescanBusy = false;
                CheckAndNotify();
                SaveLastScanTime();
                lastQuick = GetTickCount64();   // 全盘扫已覆盖快扫范围，重置快扫相位
                // 全盘扫同样覆盖了快速扫描的范围 → 也要重置，否则紧接着白跑一轮
                lastFast = GetTickCount64();
                continue;
            }
        }

        // ---- ★ 快速扫描定时档（2026-10-10 新增）----
        //  补的是「3 分钟零遍历巡检」与「6 小时全盘」之间缺的那一档：
        //  按落地概率查高热区 + 24 小时内新落地的可执行文件。
        //  ★ 放在全盘分支之后、巡检之前 —— 全盘扫已覆盖本范围并重置了 lastFast，
        //    不会紧接着白跑一轮。
        if (now - lastFast >= FAST_SCAN_INTERVAL_MS) {
            // 同上：定时快扫也要占忙标记，否则会与用户的扫描抢 g_scanMtx（一方干等）。
            if (!g_rescanBusy.exchange(true)) {
                lastFast = now;
                RunFastScan();
                g_rescanBusy = false;
                CheckAndNotify();
                continue;
            }
        }

        // ---- 轻量巡检（高频，零磁盘遍历）----
        // 2026-09-19 重构：原为 RunQuickScan()，它内部会调 ScanFiles 递归
        // Desktop/Downloads/Temp（预算最多 6 万文件）→ 每 3 分钟一轮缩水全盘，
        // 实测 fullscan 间隔退化为 4~6 分钟（上轮没跑完相位已到期）。
        // 改 RunGuardTick()：只读进程/注册表/服务/计划任务，秒级、CPU 与磁盘近零占用。
        if (now - lastQuick >= QUICK_SCAN_INTERVAL_MS) {
            lastQuick = now;
            RunGuardTick();
            CheckAndNotify();
            sf::contain::Tick();   // B2：挂起超时→转终止（无挂起记录时零开销）
            PruneStaleFindings();   // 顺手清掉"文件已不存在"的僵尸条目（每轮 ≤45 次 stat，可忽略）
            BootScanTick();   // MBR 兜底校验：监视线程意外退出时仍 ≤3 分钟必有人盯引导扇区
        }

        // ---- 自保复核（每 ~30 分钟）----
        if (now - lastGuard >= 30 * 60 * 1000) {
            lastGuard = now;
            // 维护模式下也跳过后续自保动作：用户此时可能需要替换/调试程序文件。
            // ★ 2026-11-29（开源构建）：ACL 加固已移除，这里只做服务项复核。
            if (!MaintenanceActive()) {
                EnsureServiceRegistered();
            }
            // ★ 每轮无条件重同步 SCM 失败自启（幂等）——这是**自动到期**的唯一恢复点：
            //   维护模式开了又到期时，服务进程一直没重启，仅在 GuardThread 启动时同步过
            //   一次（当时是"关闭"状态）。若此处不补，SCM 那 3×60s 崩溃自启会一直停用，
            //   直到下次服务重启才恢复 —— 即"守护悄悄少了一层却毫无提示"。
            ApplySvcFailureActions(!MaintenanceActive());
        }
    }
}

// ---------------------------------------------------------------------------
//  命名管道服务（与 NM 宿主通信，无 TCP 端口，银狐无法劫持）
//  支持：① 单连接多帧（宿主长连接，避免每次轮询都重连 → 不再反复拉起新程序）
//        ② 多客户端并发（nMaxInstances>1，避免 ERROR_PIPE_BUSY 导致扩展侧掉线）
// ---------------------------------------------------------------------------
// ---------------------------------------------------------------------------
//  维护模式调用方鉴权（cmd=maint 专用）
// ---------------------------------------------------------------------------
//  实现已移到 common.cpp 的 `CallerIsTrustedGui()`（2026-10-07 迁移）。
//
//  【为什么必须只有一份】cmd=maint 与 localmal*（本地恶意库管理）共用同一把闸门。
//  复制出去的第二个副本，迟早与第一个不一致 —— 而"不一致"的表现就是
//  某个特权命令**悄悄地少了一道闸门**，且现场看不出任何异常。
//  判据（安装目录树下的 SilvoxGUI.exe）与同树判定的理由见 common.h 注释。
//
//  ★ 这里保留一条 **maint 专有的**例外，它不属于闸门本身：
//    关闭（action=off）刻意不加闸门 —— 关掉维护模式 = 恢复防护，是安全方向的
//    动作，被谁触发都无害；加闸门反而会在"GUI 打不开、用户急着恢复防护"时卡住。

void PipeServerThread() {
    SECURITY_ATTRIBUTES sa{ sizeof(sa) };
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(
            L"D:(A;;FA;;;SY)(A;;FA;;;BA)(A;;FRFW;;;WD)", SDDL_REVISION_1, &sa.lpSecurityDescriptor, nullptr)) {
        return;
    }
    const int MAX_INSTANCES = 8;
    while (!g_stop.load()) {
        HANDLE h = CreateNamedPipeW(PIPE_NAME, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
            PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT, MAX_INSTANCES, 8192, 8192, 0, &sa);
        if (h == INVALID_HANDLE_VALUE) { Sleep(500); continue; }
        OVERLAPPED ov{}; ov.hEvent = CreateEvent(NULL, TRUE, FALSE, NULL);
        ResetEvent(ov.hEvent);
        BOOL ok = ConnectNamedPipe(h, &ov);
        DWORD err = GetLastError();
        if (!ok && err == ERROR_IO_PENDING) {
            HANDLE ws[2] = { ov.hEvent, g_stopEvent };
            // ★ 2026-09-19 修复持续 err=233：等待超时（1s）时客户端可能恰在此刻连上
            //   （事件已触发但等待刚超时返回 WAIT_TIMEOUT），旧代码直接 CloseHandle 把
            //   带着连接的实例扔掉 → 客户端 WriteFile/ReadFile 立刻 233（管道关闭）。
            //   正解：超时后先 GetOverlappedResult(FALSE) 探测，已连接则照常派发。
            DWORD r = WaitForMultipleObjects(2, ws, FALSE, 1000);
            if (r == WAIT_OBJECT_0 + 1 || g_stop.load()) { CloseHandle(h); CloseHandle(ov.hEvent); break; }
            if (r != WAIT_OBJECT_0) {
                DWORD trp = 0;
                if (!GetOverlappedResult(h, &ov, &trp, FALSE)) {
                    CloseHandle(h); CloseHandle(ov.hEvent); continue;   // 真没人连，重开实例
                }
                // 已连接（探测成功）→ 落到下面派发线程
            } else {
                DWORD tr = 0; GetOverlappedResult(h, &ov, &tr, TRUE);
            }
        } else if (!(ok || err == ERROR_PIPE_CONNECTED)) {
            CloseHandle(h); CloseHandle(ov.hEvent); continue;
        }
        CloseHandle(ov.hEvent);
        // 每连接交给独立工作线程：在同一个长连接上循环处理多帧（status/rescan），
        // 主循环立刻回到 accept，从而支持并发与持久连接。
        std::thread([h]() {
            while (!g_stop.load()) {
                std::string req;
                if (!ReadFramed(h, req)) break;            // 客户端断开 → 退出本线程
                std::string cmd = JsonGetString(req, "cmd");

                // ★★★ 危险命令闸门：在**任何**处理之前（含分体命令）。
                //    被拒则回 not authorized 并跳过本帧；放行则照常往下走。
                if (RejectIfDangerous(h, cmd)) continue;

                // ---- ★ 主干分发：先查分体命令表（2026-09-22 主干式架构）----
                //  分体（mod_*.cpp）自带命令表，主干在这里统一找到它们。
                //  因此新增一条命令 = 写一个分体 + 在 modules_list.cpp 加一行清单，
                //  **不必**再改这条 if-else 链，也不必改 gui.cpp 的转发白名单。
                //  返回 false = 分体声明"这不是我的活" → 继续往下走既有分支。
                if (const sf::mod::CmdEntry* ce = sf::mod::FindCommand(cmd)) {
                    if (ce->run(h, req)) continue;
                }

                // ── 事件订阅（2026-11-01）────────────────────────────────
                //   客户端发 {"cmd":"subscribe"} 后，这条连接**只写不读**：
                //   服务端有事件就往这上面推，直到客户端断开。
                //   这是"实时"的根：有了它，界面就不必再用"文件状态反推意图"。
                //   ServeEventStream 里带心跳（5 秒无事件发 ping），
                //   靠写失败发现断连 —— 否则订阅表会一直留着死句柄。
                if (cmd == "subscribe") {
                    ServeEventStream(h);
                    break;   // 跳出读循环 → 外层 DisconnectNamedPipe/CloseHandle
                }

                /* ★★ 2026-11-18：单文件打分 —— 用**我们自己训练的 silvox 模型**。
                   为什么不是 aiscore：aiscore 走的是 48 维 SFM1（proxy_v1.sfm，占位符，
                   从未训练）⇒ 恒返回"无法打开模型文件"。而 silvox 是训好的 2568 维模型
                   （AUC 0.9947，阈值 0.9006 / 0.9779），自带独立引擎 silvox-engine.exe。
                   两者别混：
                     · Melix  = 西瓜的（HSTREE01，10000 棵树）→ melixscore 命令
                     · Silvox = 我们的（SFM1 容器，2568 维）→ 本条命令
                   实现方式：调子进程跑引擎（单文件几十毫秒到几百毫秒；大文件会走抽样，
                   预算 20 秒）。**慢是已知代价**，换来的是"进程内不集成第三方推理代码"。
                   只读、无副作用 ⇒ 与 probe 同级（公开）。 */
                if (cmd == "silvoxscore") {
                    const std::string sp = JsonGetString(req, "path");
                    if (sp.empty()) {
                        WriteFramed(h, "{\"cmd\":\"silvoxscore\",\"ok\":false,\"msg\":\"no path\"}");
                        continue;
                    }
                    const std::string engine = FindSilvoxEngine();
                    if (engine.empty()) {
                        WriteFramed(h, "{\"cmd\":\"silvoxscore\",\"ok\":false,"
                                       "\"msg\":\"找不到 silvox-engine.exe（看 exe 同级 silvox\\ 或 "
                                       "%ProgramData%\\SilvoxSecurity\\silvox\\）\"}");
                        continue;
                    }
                    int tookMs = 0;
                    std::string out, err;
                    const bool ran = RunSilvoxEngine(engine, sp, &out, &err, &tookMs);
                    if (!ran) {
                        WriteFramed(h, "{\"cmd\":\"silvoxscore\",\"ok\":false,\"msg\":" +
                                       sf::JsonString("引擎执行失败：" + (err.empty() ? out : err)) +
                                       ",\"engine\":" + sf::JsonString(engine) + "}");
                        continue;
                    }
                    // 引擎输出严格是"一行一个 JSON"，字段顺序以 README 为准
                    double score = -1.0;
                    bool okFlag = (out.find("\"ok\":true") != std::string::npos);
                    const size_t sp1 = out.find("\"score\":");
                    if (sp1 != std::string::npos) {
                        const char* q = out.c_str() + sp1 + 8;
                        char* endp = nullptr;
                        score = std::strtod(q, &endp);
                        if (endp == q) score = -1.0;
                    }
                    std::string why = "引擎未得出结论";
                    if (!okFlag || score < 0.0) {
                        const size_t wp = out.find("\"why\":\"");
                        if (wp != std::string::npos) {
                            const size_t we = out.find('"', wp + 7);
                            if (we != std::string::npos) why = out.substr(wp + 7, we - wp - 7);
                        }
                    }
                    int lv = 0;
                    const char* verdict = "UNKNOWN";
                    if (okFlag && score >= 0.0) {
                        if (score >= 0.9779)      { lv = 2; verdict = "MALICIOUS";  why = "silvox：恶意（≥0.9779 硬处置阈值）"; }
                        else if (score >= 0.9006) { lv = 1; verdict = "SUSPICIOUS"; why = "silvox：可疑（0.9006~0.9779，仅记录）"; }
                        else                      { lv = 0; verdict = "CLEAN";      why = "silvox：安全（<0.9006）"; }
                    }
                    std::ostringstream o;
                    o << "{\"cmd\":\"silvoxscore\",\"ok\":true,\"path\":" << sf::JsonString(sp)
                      << ",\"data\":{\"engine\":" << sf::JsonString(engine)
                      << ",\"scored\":" << ((okFlag && score >= 0.0) ? "true" : "false")
                      << ",\"score\":" << (score >= 0.0 ? score : 0.0)
                      << ",\"pct\":" << (score >= 0.0 ? (int)(score * 100.0 + 0.5) : 0)
                      << ",\"level\":" << lv
                      << ",\"verdict\":\"" << verdict << "\""
                      << ",\"why\":" << sf::JsonString(why)
                      << ",\"tookMs\":" << tookMs
                      << ",\"hardBlock\":0.9779,\"softReview\":0.9006}}";
                    WriteFramed(h, o.str());
                    continue;
                }
                /* ★ 2026-11-29（开源构建）：单文件模型打分（melixscore）已移除。
                   模型文件与打分本体都不在本构建内。命令保留并返回 ok:false，
                   界面按"本机不可用"显示，不会出现"点了没反应"。 */
                if (cmd == "melixscore") {
                    WriteFramed(h, "{\"cmd\":\"melixscore\",\"ok\":false,"
                                   "\"msg\":\"本构建未包含文件扫描模型\"}");
                    continue;
                }
                if (cmd == "probe") {
                    // 右键自定义查杀：单文件启发式判定（服务以 SYSTEM 执行，可读受保护文件）
                    std::string p = JsonGetString(req, "path");
                    if (p.empty()) { WriteFramed(h, "{\"cmd\":\"probe\",\"ok\":false,\"msg\":\"no path\"}"); continue; }
                    std::string verdict;
                    try { verdict = ScanTargetFile(p); }
                    catch (...) {
                        verdict = "{\"level\":0,\"score\":0,\"type\":\"ERR\",\"title\":\"查杀过程异常\",\"hits\":[]}";
                    }
                    // 平铺字段到顶层 + 原样抠出 hits 数组（极简 JSON 解析器取不了嵌套引号中的值）
                    {
                        std::string flat = "{\"cmd\":\"probe\",\"ok\":true,\"path\":" + JsonString(p);
                        flat += ",\"level\":" + std::to_string(JsonGetInt(verdict, "level"));
                        flat += ",\"score\":" + std::to_string(JsonGetInt(verdict, "score"));
                        flat += ",\"type\":\"" + JsonEscape(JsonGetString(verdict, "type")) + "\"";
                        flat += ",\"title\":\"" + JsonEscape(JsonGetString(verdict, "title")) + "\"";
                        size_t hb = verdict.find("\"hits\":[");
                        if (hb != std::string::npos) {
                            size_t ob = hb + 7; int depth = 0; size_t i = ob;
                            for (; i < verdict.size(); ++i) {
                                if (verdict[i] == '{' || verdict[i] == '[') ++depth;
                                else if (verdict[i] == '}' || verdict[i] == ']') { --depth; if (depth == 0) { ++i; break; } }
                            }
                            flat += ",\"hits\":" + verdict.substr(ob, i - ob);
                        }                         else flat += ",\"hits\":[]";
                        flat += "}";
                        // ★ 2026-11-29：查杀结果必须**留痕**。
                        //   以前 probe 只回一张弹窗卡，卡一关就再也查不到"哪个文件被判了" ——
                        //   消息中心里没有、历史里也没有。这里补一条实时事件（带 path），
                        //   于是消息中心能看到完整路径，并直接对这条做隔离/清除。
                        {
                            const int pLv = JsonGetInt(verdict, "level");
                            if (pLv >= 1) {
                                const std::string pType  = JsonGetString(verdict, "type");
                                const std::string pTitle = JsonGetString(verdict, "title");
                                std::string base = p;
                                size_t sl = base.find_last_of("\\/");
                                if (sl != std::string::npos) base = base.substr(sl + 1);
                                if (base.empty()) base = p;
                                PushLiveEventLv(
                                    std::string("查杀发现：") + base + (pLv >= 2 ? " · 判为高危" : " · 判为可疑"),
                                    pTitle + (pType.empty() ? std::string() : (" · " + pType)),
                                    ProbeEngineOf(pType), pLv, p);
                                LogDbg(std::string("[probe] 已记入消息中心 level=") + std::to_string(pLv) +
                                       " path=" + p);
                            }
                        }
                        WriteFramed(h, flat);
                    }
                    continue;
                }
                if (cmd == "probeclean") {
                    std::string p = JsonGetString(req, "path");
                    if (p.empty()) { WriteFramed(h, "{\"cmd\":\"probeclean\",\"ok\":false,\"msg\":\"no path\"}"); continue; }
                    CleanReport cr = CleanFiles({ p });
                    WriteFramed(h, "{\"cmd\":\"probeclean\",\"ok\":true,\"path\":" + JsonString(p) + "," + BuildCleanJson(cr) + "}");
                    continue;
                }
                // ---- 维护模式（临时停止守护）----
                // 用途：调试 / 排障时临时停掉三层自保（服务重建 / SCM 拉起 / NM 宿主自愈），
                //       否则"停不掉、删了又回来"，只能删整个安装目录 —— 那会把同目录下的
                //       沙箱等组件一起带走。安全模型见 common.h。
                // 响应必须带 cmd 字段（回包契约，避免"静默丢弃"被误判成半通故障）。
                if (cmd == "maint") {
                    std::string act = JsonGetString(req, "action");
                    if (act == "on") {
                        if (!CallerIsTrustedGui(h)) {
                            LogDbg("[maint] 拒绝开启：调用方非安装目录下的 SilvoxGUI.exe");
                            WriteFramed(h, "{\"cmd\":\"maint\",\"ok\":false,\"msg\":\"not authorized\"}");
                            continue;
                        }
                        int ttl = JsonGetInt(req, "ttl");
                        bool okM = EnterMaintenance(ttl);
                        if (okM) ApplySvcFailureActions(false);
                        LogDbg(std::string("[maint] 经 GUI 开启维护模式 ttl=") + std::to_string(ttl) +
                               "min → " + (okM ? "成功" : "失败"));
                        WriteFramed(h, std::string("{\"cmd\":\"maint\",\"ok\":") + (okM ? "true" : "false") +
                                       ",\"data\":" + MaintenanceInfoJson() + "}");
                    } else if (act == "off") {
                        bool okM = ExitMaintenance();
                        if (okM) {
                            // ★ 立即恢复守护，不留空窗：
                            //   维护期间用户可能删过服务项，若不在此刻补装，就要等最多
                            //   30 分钟的 GuardThread 自保复核才会回来 —— 用户已经点了
                            //   "关闭"，却还在无守护状态跑半小时，这是最不该出现的状态。
                            EnsureServiceRegistered();
                            ApplySvcFailureActions(true);
                        }
                        LogDbg(std::string("[maint] 退出维护模式 → ") + (okM ? "成功（自保已即时恢复）" : "失败"));
                        WriteFramed(h, std::string("{\"cmd\":\"maint\",\"ok\":") + (okM ? "true" : "false") +
                                       ",\"data\":" + MaintenanceInfoJson() + "}");
                    } else {
                        // 无 action（或 action=status）：只查状态，前端用于刷新开关与倒计时
                        WriteFramed(h, std::string("{\"cmd\":\"maint\",\"ok\":true,\"data\":") +
                                       MaintenanceInfoJson() + "}");
                    }
                    continue;
                }
                // ---- ★ 实时防护总闸（2026-10-16，决策清单 P-7）----
                //   与 maint **刻意分开的两个开关**：maint 关自保，rtguard 关实时拦截链。
                //   【为什么必须分开】若一个开关同时关掉两者，恶意程序在用户关闭防护的那
                //     24 小时里不仅能肆意活动，还能永久删掉服务 —— TTL 一到防护再也回不来。
                //     自保留着，至少保证"到点一定能恢复"。
                //   【鉴权同 maint】调用方必须是安装目录下的 SilvoxGUI.exe
                //     （该目录 ACL 已加固为仅 SYSTEM/Admin 可写）⇒ 第三方程序无法冒充。
                //   【TTL 同 maint】上限 24h，到点自动恢复，避免忘了关导致长期无防护。
                /* ── B2：处置策略与撤销（2026-11-17）──────────────────
                   contain        列出当前处于挂起态、可恢复的进程 + 当前策略
                   containresume  恢复某个被挂起的进程（pid）*/
                if (cmd == "contain") {
                    /* ★ 2026-11-28：回包带上当前防护强度（edrMode），供 GUI 设置页显示。
                       aggressive = edr_policy.txt 里 tiered=0（lv≥2 一律终止，激进）；
                       normal     = tiered=1（只有铁证才自动终止，普通/默认）。 */
                    const bool tieredNow = EdrTieredEnabled();
                    std::string body = sf::contain::ListJson();   // {"ok":true,...}
                    // 在顶层 "ok":true 之后插入 edrMode（ListJson 首字符必为 '{'）
                    if (!body.empty() && body[0] == '{') {
                        body.insert(1, std::string("\"edrMode\":\"") +
                                       (tieredNow ? "normal" : "aggressive") + "\",");
                    }
                    WriteFramed(h, std::string("{\"cmd\":\"contain\",\"ok\":true,\"data\":") +
                                   body + "}");
                    continue;
                }
                if (cmd == "setedrmode") {
                    /* ★★ 2026-11-28（银泊）：防护强度两套 —— 普通 / 激进。
                       普通(normal)：tiered=1，只有铁证（ransom/killsav/mbr/anti 或硬规则）
                                    才自动终止；评分/启发式/序列命中只告警留证。
                       激进(aggressive)：tiered=0，lv≥2 一律终止（可回滚闸门兜底）。
                       写 <ProgramData>\SilvoxSecurity\edr_policy.txt 的 tiered 键；
                       与 EdrTieredEnabled() 读取格式严格一致（key=value，\r\n 行尾）。 */
                    // ★ 鉴权：改防护强度是敏感操作（直接改变所有后续处置行为），
                    //   只允许安装目录下的 SilvoxGUI.exe 调用（同 containresume/maint）。
                    if (!CallerIsTrustedGui(h)) {
                        WriteFramed(h, "{\"cmd\":\"setedrmode\",\"ok\":false,\"msg\":\"not authorized\"}");
                        continue;
                    }
                    const std::string want = JsonGetString(req, "mode");
                    if (want != "normal" && want != "aggressive") {
                        WriteFramed(h, "{\"cmd\":\"setedrmode\",\"ok\":false,\"msg\":\"mode 只能是 normal 或 aggressive\"}");
                        continue;
                    }
                    const std::string body = std::string("tiered=") +
                                             (want == "aggressive" ? "0" : "1") + "\r\n";
                    // ★ 路径必须与 EdrTieredEnabled() 同源（CSIDL_COMMON_APPDATA），
                    //   否则 ProgramData 被重定向的环境下会写到 A 处、读的是 B 处。
                    wchar_t pb[MAX_PATH] = { 0 };
                    std::wstring pdir;
                    if (SUCCEEDED(SHGetFolderPathW(nullptr, CSIDL_COMMON_APPDATA, nullptr, 0, pb)) && pb[0])
                        pdir = std::wstring(pb) + L"\\SilvoxSecurity";
                    else pdir = L"C:\\ProgramData\\SilvoxSecurity";
                    CreateDirectoryW(pdir.c_str(), nullptr);
                    HANDLE fp = CreateFileW((pdir + L"\\edr_policy.txt").c_str(),
                                            GENERIC_WRITE, FILE_SHARE_READ, nullptr,
                                            CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
                    bool wok = false;
                    if (fp != INVALID_HANDLE_VALUE) {
                        DWORD wr = 0;
                        wok = WriteFile(fp, body.data(), (DWORD)body.size(), &wr, nullptr) && wr == body.size();
                        CloseHandle(fp);
                    }
                    LogDbg(std::string("[edr] 防护强度改为 ") +
                           (want == "aggressive" ? "激进（lv≥2 一律终止）" : "普通（仅铁证终止）") +
                           (wok ? "" : " ★ 写策略文件失败"));
                    std::string rsp = std::string("{\"cmd\":\"setedrmode\",\"ok\":") +
                                      (wok ? "true" : "false") +
                                      ",\"edrMode\":\"" + want + "\"";
                    if (!wok) rsp += ",\"msg\":\"写策略文件失败（权限？）\"";
                    rsp += "}";
                    WriteFramed(h, rsp);
                    continue;
                }
                if (cmd == "setdisposition") {
                    /* 写 disposition.txt（策略文件）。只接受两个值，其它一律拒绝并回原因 ——
                       这个文件直接决定"杀还是挂起"，猜错了会改变所有后续处置行为。 */
                    const std::string want = JsonGetString(req, "mode");
                    int to = (int)JsonGetInt(req, "timeout");
                    if (want != "kill" && want != "suspend") {
                        WriteFramed(h, "{\"cmd\":\"setdisposition\",\"ok\":false,\"msg\":\"mode 只能是 kill 或 suspend\"}");
                        continue;
                    }
                    if (to < 30 || to > 3600) to = 300;
                    const std::string body = "mode=" + want + "\r\ntimeout=" + std::to_string(to) + "\r\n";
                    HANDLE fp = CreateFileW(L"C:\\ProgramData\\SilvoxSecurity\\disposition.txt",
                                            GENERIC_WRITE, FILE_SHARE_READ, nullptr,
                                            CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
                    bool wok = false;
                    if (fp != INVALID_HANDLE_VALUE) {
                        DWORD wr = 0;
                        wok = WriteFile(fp, body.data(), (DWORD)body.size(), &wr, nullptr) && wr == body.size();
                        CloseHandle(fp);
                    }
                    LogDbg(std::string("[contain] 处置策略改为 ") + want + "（超时 " +
                           std::to_string(to) + "s）" + (wok ? "" : " ★ 写文件失败"));
                    WriteFramed(h, std::string("{\"cmd\":\"setdisposition\",\"ok\":") +
                                   (wok ? "true" : "false") +
                                   (wok ? "" : ",\"msg\":\"写策略文件失败（权限？）\"") +
                                   ",\"data\":" + sf::contain::ListJson() + "}");
                    continue;
                }
                if (cmd == "containresume") {
                    /* 与 containtest 同一把调试钥匙：默认只给可信 GUI；
                       需要本地自动化验证时建 _debug_contain，用完删掉。 */
                    {
                        bool okc = CallerIsTrustedGui(h);
                        if (!okc) {
                            const DWORD a = GetFileAttributesW(L"C:\\ProgramData\\SilvoxSecurity\\_debug_contain");
                            okc = (a != INVALID_FILE_ATTRIBUTES && !(a & FILE_ATTRIBUTE_DIRECTORY));
                        }
                        if (!okc) {
                            WriteFramed(h, "{\"cmd\":\"containresume\",\"ok\":false,\"msg\":\"not authorized\"}");
                            continue;
                        }
                    }
                    const int rp = (int)JsonGetInt(req, "pid");
                    std::string rerr;
                    const bool rok = sf::contain::Resume((uint32_t)rp, &rerr);
                    WriteFramed(h, std::string("{\"cmd\":\"containresume\",\"ok\":") +
                                   (rok ? "true" : "false") +
                                   (rerr.empty() ? "" : (",\"msg\":" + sf::JsonString(rerr))) +
                                   ",\"data\":" + sf::contain::ListJson() + "}");
                    continue;
                }
                /* 仅调试/验收用：对指定 pid 直接走一次当前处置策略，**不经过判定链**。
                   用途：在没有可用恶意样本的情况下验证挂起/恢复（例如拿 notepad 试）。
                   安全：已登记为 Admin 级，只有安装目录下的可信 GUI 能调用。 */
                if (cmd == "containtest") {
                    /* 验收工具：默认只给安装目录下的可信 GUI 调用。
                       本地自动化测试需要时，先创建 %ProgramData%\SilvoxSecurity\_debug_contain，
                       用完删掉 —— 这样发布版本里它不可被任意本地进程利用。 */
                    bool allowed = CallerIsTrustedGui(h);
                    if (!allowed) {
                        const DWORD a = GetFileAttributesW(L"C:\\ProgramData\\SilvoxSecurity\\_debug_contain");
                        allowed = (a != INVALID_FILE_ATTRIBUTES && !(a & FILE_ATTRIBUTE_DIRECTORY));
                    }
                    if (!allowed) {
                        WriteFramed(h, "{\"cmd\":\"containtest\",\"ok\":false,\"msg\":\"not authorized\"}");
                        continue;
                    }
                    const int tp = (int)JsonGetInt(req, "pid");
                    const std::string tpath = JsonGetString(req, "path");
                    std::string tw, te;
                    const bool tok = sf::contain::Apply((uint32_t)tp, tpath, 2, &tw, &te);
                    WriteFramed(h, std::string("{\"cmd\":\"containtest\",\"ok\":") +
                                   (tok ? "true" : "false") +
                                   ",\"what\":" + sf::JsonString(tw) +
                                   ",\"err\":" + sf::JsonString(te) +
                                   ",\"data\":" + sf::contain::ListJson() + "}");
                    continue;
                }
                if (cmd == "rtguard") {
                    std::string act = JsonGetString(req, "action");
                    if (act == "on" || act == "off") {
                        if (!CallerIsTrustedGui(h)) {
                            LogDbg("[rtguard] 拒绝操作：调用方非安装目录下的 SilvoxGUI.exe");
                            WriteFramed(h, "{\"cmd\":\"rtguard\",\"ok\":false,\"msg\":\"not authorized\"}");
                            continue;
                        }
                        const bool turnOn = (act == "on");
                        int ttl = JsonGetInt(req, "ttl");
                        bool okR = SetRealTimeGuard(turnOn, ttl);
                        // ★ 关闭是**用户可感知**的状态变化，必须留显眼一行（不许静默）——
                        //   否则"关了防护却还在拦截"这类故障在日志里完全看不见。
                        LogDbg(std::string("[rtguard] 经 GUI ") +
                               (turnOn ? "恢复" : "关闭") + "实时防护 ttl=" + std::to_string(ttl) +
                               "min → " + (okR ? "成功" : "失败") +
                               (turnOn ? "" : "（自保不受影响，仍由 maint 独立控制）"));
                        WriteFramed(h, std::string("{\"cmd\":\"rtguard\",\"ok\":") +
                                       (okR ? "true" : "false") + ",\"data\":" +
                                       RealTimeGuardInfoJson() + "}");
                    } else {
                        WriteFramed(h, std::string("{\"cmd\":\"rtguard\",\"ok\":true,\"data\":") +
                                       RealTimeGuardInfoJson() + "}");
                    }
                    continue;
                }
                // ---- ★ 衍生物清除干跑 / 白名单自检（2026-09-20 新增）----
                // derivdry：只枚举「若现在触发衍生物清除，会删哪些文件」，一个都不删。
                //   用于验收误删面（尤其确认反作弊目录零命中），也可在出事后取证。
                // whitest：路径白名单自检，输入 path 返回是否受保护（含命中的保护原因）。
                if (cmd == "derivdry") {
                    std::string p = JsonGetString(req, "path");
                    bool dry = JsonGetInt(req, "dry") == 1;
                    std::vector<std::string> seeds;
                    if (!p.empty()) seeds.push_back(p);
                    else {
                        // 未指定种子 → 用当前扫描结果里的可疑样本
                        std::lock_guard<std::mutex> lk(g_resultMutex);
                        for (const auto& f : g_result.findings)
                            if (QuickProbeExecutable(f.path) >= 1) seeds.push_back(f.path);
                    }
                    CleanReport rep;
                    int n = sf::SweepDerivatives(seeds, &rep, dry ? true : true);   // 本命令恒为干跑
                    std::string s = "{\"cmd\":\"derivdry\",\"ok\":true,\"mode\":\"dry\",\"seeds\":" +
                                    std::to_string((int)seeds.size()) + ",\"candidates\":" +
                                    std::to_string((int)rep.requested) + "," + BuildCleanJson(rep) + "}";
                    WriteFramed(h, s);
                    continue;
                }
                // ---- ★★★ 信任区：只能由 GUI 控制（2026-10-10 补鉴权）
                //
                //  ★ 鉴权在**管道入口**的 RejectIfDangerous() 里统一做（trustadd /
                //    trustremove / trustlist / whitest 都在 IsDangerousCommand 表内）——
                //    这里只留业务逻辑，不再重复判一次，避免"改了一处忘了另一处"。
                //
                //  漏洞背景：trustadd 原先**没有任何鉴权**，而管道 SDDL 是 Everyone 可读写、
                //  权限挡不住（铁律 60）⇒ 任何能连管道的进程都能把恶意程序所在目录登记成
                //  「信任」，而 IsNeverCleanPath 在 cleaner.cpp 有四处硬拦截
                //  （617/666/1156/1170）⇒ 该目录**从此永不进入任何清除流程**。
                //  也就是说：修复前的信任区等于一把谁都能开的免死金牌。
                if (cmd == "trustadd") {
                    std::string p = JsonGetString(req, "path");
                    if (p.empty()) {
                        WriteFramed(h, "{\"cmd\":\"trustadd\",\"ok\":false,\"msg\":\"未提供路径\"}");
                        continue;
                    }
                    if (p.size() < 4) {
                        WriteFramed(h, "{\"cmd\":\"trustadd\",\"ok\":false,\"msg\":\"路径过短，未加入\"}");
                        continue;
                    }
                    // ★★ 2026-10-13：如实回报「真的新增」还是「本来就在」。
                    //   此前只要路径非空就回 ok:true —— 重复添加与新增长得一模一样，
                    //   界面无从判断，用户看到的现象就是「也不知道添加成功没」。
                    bool added = sf::AddNeverCleanDir(p);
                    WriteFramed(h, std::string("{\"cmd\":\"trustadd\",\"ok\":true,\"added\":") +
                                   (added ? "true" : "false") +
                                   ",\"path\":" + JsonString(p) +
                                   ",\"msg\":" + JsonString(added ? "已加入信任区" : "该目录已在信任区") + "}");
                    continue;
                }
                if (cmd == "trustlist" || cmd == "trustremove" || cmd == "whitest") {
                    if (cmd == "trustlist") {
                        // 手工拼 JSON 数组：信任区通常只有个位数条目，不必为一个
                        // 数组引入新依赖；且这里返回的是**已归一化**的路径。
                        std::string dirs = "[";
                        std::vector<std::string> ul = sf::UserTrustDirs();
                        for (size_t i = 0; i < ul.size(); ++i) {
                            if (i) dirs += ",";
                            dirs += JsonString(ul[i]);
                        }
                        dirs += "]";
                        WriteFramed(h, "{\"cmd\":\"trustlist\",\"ok\":true,\"dirs\":" + dirs + "}");
                        continue;
                    }
                    if (cmd == "trustremove") {
                        std::string p = JsonGetString(req, "path");
                        bool okR = sf::RemoveNeverCleanDir(p);
                        // 带上人话 msg：界面据此提示「已移除」或「该目录不在信任区」
                        WriteFramed(h, std::string("{\"cmd\":\"trustremove\",\"ok\":") + (okR ? "true" : "false") +
                                         ",\"removed\":" + (okR ? "true" : "false") +
                                         ",\"path\":" + JsonString(p) +
                                         ",\"msg\":" + JsonString(okR ? "已移除" : "该目录不在信任区") + "}");
                        continue;
                    }
                    std::string p = JsonGetString(req, "path");
                    bool prot = sf::IsNeverCleanPath(p);
                    WriteFramed(h, "{\"cmd\":\"whitest\",\"ok\":true,\"path\":" + JsonString(p) +
                                   ",\"protected\":" + (prot ? "true" : "false") + "}");
                    continue;
                }
                std::string extra;                         // 附加字段（清除报告）
                if (cmd == "updapply") {
                    // 下载 + 验签 + 逐文件核对 + 解压 → 就绪。
                    // ★ 只在**全部校验通过**后才写 update_state.json(ready)：
                    //   写早了 GUI 会以为"已就绪"，而包还没验过。
                    // ★ 这一步**不碰安装目录**，只写 %ProgramData%\...\update_cache\。
                    updater::CheckResult cr;
                    updater::CheckOnce(cr, 15000);
                    if (!cr.ok) {
                        updater::WriteUpdateState("failed", "", "", 0, "", ",\"err\":" + JsonString(cr.err));
                        WriteFramed(h, "{\"cmd\":\"updapply\",\"ok\":false,\"error\":" + JsonString(cr.err) + "}");
                        continue;
                    }
                    if (cr.decision == updater::Decision::UpToDate) {
                        updater::WriteUpdateState("uptodate", cr.remote.latest, cr.localVersion, 0, cr.remote.notesJson);
                        WriteFramed(h, "{\"cmd\":\"updapply\",\"ok\":true,\"data\":{\"state\":\"uptodate\",\"latest\":"
                                       + JsonString(cr.remote.latest) + "}}");
                        continue;
                    }
                    updater::StageResult sr;
                    if (!updater::DownloadAndStage(cr.remote, sr, 30000)) {
                        updater::WriteUpdateState("failed", cr.remote.latest, cr.localVersion, 0, cr.remote.notesJson,
                                                  ",\"err\":" + JsonString(sr.err));
                        WriteFramed(h, "{\"cmd\":\"updapply\",\"ok\":false,\"error\":" + JsonString(sr.err) + "}");
                        continue;
                    }
                    updater::WriteUpdateState("ready", cr.remote.latest, cr.localVersion, sr.size, cr.remote.notesJson,
                                              ",\"files\":" + std::to_string(sr.fileCount) +
                                              ",\"stagedDir\":" + JsonString(sr.stagedDir));
                    std::string d = "{\"state\":\"ready\",\"latest\":" + JsonString(cr.remote.latest) +
                                    ",\"size\":" + std::to_string(sr.size) +
                                    ",\"files\":" + std::to_string(sr.fileCount) +
                                    ",\"verified\":" + std::to_string(sr.verified) +
                                    ",\"sigOk\":" + std::string(sr.sigOk ? "true" : "false") +
                                    ",\"zipOk\":" + std::string(sr.zipOk ? "true" : "false") +
                                    ",\"tookMs\":" + std::to_string(sr.tookMs) +
                                    ",\"stagedDir\":" + JsonString(sr.stagedDir) + "}";
                    WriteFramed(h, "{\"cmd\":\"updapply\",\"ok\":true,\"data\":" + d + "}");
                    continue;
                }
                if (cmd == "updgo") {
                    // 真正动手：拉起 apply_update.bat（停服务→备份→覆盖→起服务→回滚兜底）。
                    // ★ 为什么由**服务**拉起而不是 GUI：脚本要 sc stop 服务，
                    //   需要管理员权限；服务本身是 SYSTEM，天然有权限。
                    // ★ 脚本是独立进程：它 sc stop 掉我们之后继续跑，我们被替换掉也无所谓。
                    // ★ 主界面（GUI）随后自行退出 —— 正在运行的 Electron 读到半截文件会出事。
                    std::string dir = updater::StageDirFor(std::string());   // 先看有没有 ready 记录
                    dir = updater::StageDirFor(updater::LatestStagedVersion());
                    if (dir.empty()) {
                        WriteFramed(h, "{\"cmd\":\"updgo\",\"ok\":false,\"error\":\"还没有已就绪的更新包\"}");
                        continue;
                    }
                    const std::wstring install = sf::ReadInstallDir();
                    const std::wstring bat = install + L"\\apply_update.bat";
                    if (GetFileAttributesW(bat.c_str()) == INVALID_FILE_ATTRIBUTES) {
                        WriteFramed(h, "{\"cmd\":\"updgo\",\"ok\":false,\"error\":\"安装目录里没有 apply_update.bat\"}");
                        continue;
                    }
                    std::wstring cmdline = L"cmd.exe /c \"" + bat + L"\" \"" + Utf8PathW(dir) + L"\"";
                    STARTUPINFOW si; ZeroMemory(&si, sizeof(si)); si.cb = sizeof(si);
                    PROCESS_INFORMATION pi; ZeroMemory(&pi, sizeof(pi));
                    if (!CreateProcessW(nullptr, &cmdline[0], nullptr, nullptr, FALSE,
                                        CREATE_NO_WINDOW | DETACHED_PROCESS, nullptr, nullptr, &si, &pi)) {
                        WriteFramed(h, "{\"cmd\":\"updgo\",\"ok\":false,\"error\":\"拉起更新脚本失败\"}");
                        continue;
                    }
                    CloseHandle(pi.hThread);
                    CloseHandle(pi.hProcess);
                    WriteFramed(h, "{\"cmd\":\"updgo\",\"ok\":true,\"data\":{\"started\":true}}");
                    continue;
                }
                if (cmd == "updcheck") {
                    // 主防版本更新检查。**纯只读**：只拉官网清单、解析、给结论，
                    // 不下载、不改文件、不起进程 —— 所以可以随便点，点错也没有副作用。
                    // 下载与应用是另外的命令（updapply），那条才会动安装目录。
                    //
                    // ★ 结论三态：uptodate / available / unknown。
                    //   "unknown" 不等于"没更新"，它是"清单拿不到/看不懂"，
                    //   界面必须分开说，不能糊成一句"已是最新"。
                    updater::CheckResult ur;
                    updater::CheckOnce(ur, 15000);
                    WriteFramed(h, "{\"cmd\":\"updcheck\",\"ok\":true,\"data\":"
                                   + updater::CheckResultJson(ur) + "}");
                    continue;
                }
                if (cmd == "rollbackstatus") {
                    // 勒索回滚引擎运行态：快照数量/占用/累计回滚次数/最近触发原因。
                    // 扩展设置页用它在「勒索防护」卡片里展示真实数字（不吹牛、不隐藏）。
                    WriteFramed(h, "{\"cmd\":\"rollbackstatus\",\"ok\":true,\"data\":" + rb::StatusJson() + "}");
                    continue;
                }
                if (cmd == "sysrepair") {
                    // 系统修复：检查被篡改的系统设置（UAC/防火墙/IFEO/文件关联…）。
                    //   sub 缺省 = scan（只读）；sub=fix + ids=逗号分隔 → 执行修复。
                    //   ★ 修复属于写系统设置的硬权力，已在 DangerOf 里归为 Admin。
                    std::string sub = JsonGetString(req, "sub");
                    if (sub == "fix") {
                        std::string ids = JsonGetString(req, "ids");
                        if (ids.empty()) {
                            WriteFramed(h, "{\"cmd\":\"sysrepair\",\"ok\":false,"
                                           "\"err\":\"no_ids\",\"msg\":\"没有指定要修复的项目\"}");
                            continue;
                        }
                        LogDbg(std::string("[sysrepair] fix ids=") + ids);
                        WriteFramed(h, "{\"cmd\":\"sysrepair\",\"ok\":true,\"data\":" +
                                       sysrepair::FixJson(ids) + "}");
                    } else {
                        WriteFramed(h, "{\"cmd\":\"sysrepair\",\"ok\":true,\"data\":" +
                                       sysrepair::ScanJson() + "}");
                    }
                    continue;
                }
                if (cmd == "drvstat") {
                    // 内核驱动接线状态：端口通不通 / 信号源（kernel-driver 还是 etw-fallback）
                    // / 事前拦截计数 / 以及"要不要加载它"的决策输入（★ 决定权在主防）。
                    // 它必须能回答一个关键问题：**现在到底有没有内核防护，没有的话为什么。**
                    std::string d = drv::StatusJson();
                    if (!d.empty() && d[d.size() - 1] == '}') { d.erase(d.size() - 1); }
                    d += ",\"boot\":" + drv::BootJson() + "}";
                    WriteFramed(h, "{\"cmd\":\"drvstat\",\"ok\":true,\"data\":" + d + "}");
                    continue;
                }
                if (cmd == "drvallow") {
                    // 显式"再给内核驱动一次机会"：清掉**我们下的** Disabled 与 Flap 计数。
                    // 决定权在我们这边，所以撤销也由我们做（驱动只读 Disabled，不会自己清）。
                    // 界面上对应"内核防护已停用 → 重试一次"那个按钮。
                    drv::SetLoadDisabled(false, "");
                    WriteFramed(h, "{\"cmd\":\"drvallow\",\"ok\":true}");
                    continue;
                }
                if (cmd == "drvarm") {
                    // ★★ 手动开闸 + 下发规则（第一阶段：先证明链路通）
                    //    参数：ext=<1..3 个 ASCII 字符> 和/或 pid=<十进制>；force=1 解锁高危扩展名。
                    //
                    //    ★ 为什么先只做"手动"这一档：主防现在**没有任何**自动开闸的判据
                    //      ——"什么算高危、拦错了怎么退"都还是没定的策略。先把
                    //      「主防 → 驱动 → 事前拦截」这条链路证明通，再谈策略；
                    //      否则一旦出事，分不清是链路坏了还是策略不对。
                    //
                    //    ⚠️ 规则是**全系统**生效的：按扩展名 = 拦**任何进程**创建/删除
                    //       该扩展名的文件。所以别拿常见扩展名试（见下面的高影响名单）。
                    //
                    //    ★ 注：只开闸不下发规则 = **什么都不拦**（规则才是筛选器）。
                    //      所以"armed 但没规则"是安全的默认组合。
                    std::string ext = JsonGetString(req, "ext");
                    int         pid = JsonGetInt(req, "pid");
                    bool      force = (JsonGetInt(req, "force") == 1);

                    if (ext.size() > 3) {
                        WriteFramed(h, "{\"cmd\":\"drvarm\",\"ok\":false,\"err\":\"ext_too_long\","
                                       "\"msg\":\"ext must be 1..3 chars\"}");
                        continue;
                    }
                    // ★ 挡住"一个手滑把整台机器写文件都拦掉"：这些扩展名一旦开闸，
                    //   连系统自己的日志/临时文件都会被拦，症状看起来像"系统坏了"——
                    //   而这正是本工程反复栽的那类"难归因"故障。要拦必须显式 force=1。
                    std::string lo = ext;
                    for (std::size_t i = 0; i < lo.size(); ++i) {
                        char c = lo[i];
                        if (c >= 'A' && c <= 'Z') { lo[i] = (char)(c - 'A' + 'a'); }
                    }
                    static const char* kHighImpact[] = {
                        "exe", "dll", "sys", "tmp", "log", "dat", "ini", "txt",
                        "cfg", "json", "xml", "db", "msi", "zip", "bin", "etl", "lnk"
                    };
                    bool high = false;
                    for (std::size_t i = 0; i < sizeof(kHighImpact) / sizeof(kHighImpact[0]); ++i) {
                        if (lo == kHighImpact[i]) { high = true; break; }
                    }
                    if (high && !force) {
                        WriteFramed(h, "{\"cmd\":\"drvarm\",\"ok\":false,\"err\":\"high_impact_ext\","
                                       "\"msg\":\"systemic ext; resend with force=1 if you really mean it\"}");
                        continue;
                    }

                    bool armed = drv::SetBlock(true);
                    bool extOk = ext.empty() ? true : drv::AddBlockExt(ext);
                    bool pidOk = (pid > 0)      ? drv::AddBlockPid((unsigned)pid) : true;

                    drv::Status st;
                    bool haveSt = drv::Query(st);
                    std::string d = "{\"armed\":" + std::string(armed ? "true" : "false");
                    d += ",\"ext\":\"" + JsonEscape(ext) + "\",\"extOk\":" + (extOk ? "true" : "false");
                    d += ",\"pid\":" + std::to_string(pid) + ",\"pidOk\":" + (pidOk ? "true" : "false");
                    d += ",\"portOk\":" + std::string(haveSt ? "true" : "false");
                    if (haveSt) {
                        d += ",\"blockEnabled\":" + std::string(st.blockEnabled ? "true" : "false");
                        d += ",\"blocked\":"     + std::to_string(st.blocked);
                        d += ",\"blockExts\":"   + std::to_string(st.blockExts);
                        d += ",\"blockPids\":"   + std::to_string(st.blockPids);
                    }
                    // ★ 读回顺序：armed 是我们发出去的结果，blockEnabled 是驱动读回来的状态。
                    //   两者都是 true 才叫"闸真的开了"——只有前者为 true 就是半通故障。
                    d += ",\"msg\":\"read blockEnabled, not armed, as the truth\"}";
                    WriteFramed(h, "{\"cmd\":\"drvarm\",\"ok\":true,\"data\":" + d + "}");
                    continue;
                }
                if (cmd == "drvdisarm") {
                    // 只关总闸、**保留规则**（测完先关闸的推荐用法）。
                    bool ok = drv::SetBlock(false);
                    drv::Status st;
                    bool haveSt = drv::Query(st);
                    std::string d = "{\"sent\":" + std::string(ok ? "true" : "false");
                    if (haveSt) {
                        d += ",\"blockEnabled\":" + std::string(st.blockEnabled ? "true" : "false");
                        d += ",\"blocked\":"      + std::to_string(st.blocked);
                    }
                    d += ",\"msg\":\"rules kept; gate closed\"}";
                    WriteFramed(h, "{\"cmd\":\"drvdisarm\",\"ok\":true,\"data\":" + d + "}");
                    continue;
                }
                if (cmd == "drvclear") {
                    // 关闸 + 清空规则表（驱动侧 CLEAR 的语义）。
                    bool ok = drv::ClearRules();
                    WriteFramed(h, "{\"cmd\":\"drvclear\",\"ok\":" + std::string(ok ? "true" : "false") + "}");
                    continue;
                }
                if (cmd == "rollbacklist") {
                    // 当前受保护（已持有快照）的文件清单，供 UI 展示"哪些文件有后悔药"
                    WriteFramed(h, "{\"cmd\":\"rollbacklist\",\"ok\":true,\"data\":" + rb::ListSnapshotsJson() + "}");
                    continue;
                }
                if (cmd == "rollbackdo") {
                    // 用户主动发起的回滚：把全部持有快照的文件恢复到快照状态。
                    // 这是一把双刃剑（会把用户正常保存的改动也退回去），
                    // 故扩展端必须二次确认后才允许调用。
                    std::string why = JsonGetString(req, "reason");
                    std::string rep = rb::ManualRollback(why);
                    WriteFramed(h, "{\"cmd\":\"rollbackdo\",\"ok\":true,\"report\":" + rep + "}");
                    continue;
                }
                if (cmd == "rollbackclean") {
                    rb::ClearCache();
                    WriteFramed(h, "{\"cmd\":\"rollbackclean\",\"ok\":true}");
                    continue;
                }
                // ---- 回滚前备份（2026-09-21 新增）----
                // 背景：回滚是 CREATE_ALWAYS 覆盖写，文件系统无删除记录，
                // 回收站/卷影都救不回来。这套接口让用户能把"被覆盖掉的那一版"捞回。
                if (cmd == "prebackuplist") {
                    WriteFramed(h, "{\"cmd\":\"prebackuplist\",\"ok\":true,\"data\":" +
                                   rb::ListPreBackupsJson() + "}");
                    continue;
                }
                if (cmd == "prebackuprestore") {
                    // 还原某一份备份。注意：还原本身也会先备份当前内容
                    // （否则"还原"就变成另一个不可反悔的动作）。
                    std::string id = JsonGetString(req, "id");
                    WriteFramed(h, "{\"cmd\":\"prebackuprestore\",\"ok\":true,\"data\":" +
                                   rb::RestorePreBackup(id) + "}");
                    continue;
                }
                if (cmd == "prebackupclear") {
                    // 默认只清过期的；force=1 才全清（与 keyclear 同一套语义，
                    // 避免用户误点一次就把唯一的副本销毁）
                    bool force = (JsonGetInt(req, "force") == 1);
                    WriteFramed(h, "{\"cmd\":\"prebackupclear\",\"ok\":true,\"data\":" +
                                   rb::ClearPreBackups(force) + "}");
                    continue;
                }
                if (cmd == "prebackupdir") {
                    WriteFramed(h, "{\"cmd\":\"prebackupdir\",\"ok\":true,\"dir\":" +
                                   JsonString(rb::PreBackupDir()) + "}");
                    continue;
                }
                // ---- 隔离区管理（2026-09-20 新增，供主界面「隔离区」页）----
                // 原本隔离只有"进去"没有"出来"：GUI 一行隔离区代码都没有，
                // 隔离记录也只活在内存 g_undoMap 里（服务重启即失联）。
                // 这四条命令 + index.tsv 索引，才让隔离区真正成为一个可管理的功能。
                if (cmd == "quarlist") {
                    WriteFramed(h, std::string("{\"cmd\":\"quarlist\",\"data\":") +
                                BuildQuarantineListJson() + "}");
                    continue;
                }
                // ★ P1-E（2026-10-14）：按引擎统计"隔离了几条 / 被撤销过几次"
                //   —— 回答「哪个引擎误报最多」。只读命令，与 quarlist 同级，
                //   不额外鉴权（它暴露的信息量小于 quarlist 本身）。
                if (cmd == "enginestat") {
                    WriteFramed(h, BuildEngineStatJson());
                    continue;
                }
                if (cmd == "quarrestore") {
                    std::string id = JsonGetString(req, "id");
                    WriteFramed(h, "{\"cmd\":\"quarrestore\",\"ok\":true,\"report\":" +
                                QuarantineRestore(id) + "}");
                    continue;
                }
                if (cmd == "quardelete") {
                    std::string id = JsonGetString(req, "id");
                    WriteFramed(h, "{\"cmd\":\"quardelete\",\"ok\":true,\"report\":" +
                                QuarantineDelete(id) + "}");
                    continue;
                }
                if (cmd == "quarclear") {
                    WriteFramed(h, "{\"cmd\":\"quarclear\",\"ok\":true,\"report\":" +
                                QuarantineClear() + "}");
                    continue;
                }
                if (cmd == "quardir") {
                    std::wstring d = QuarantineDirW();
                    WriteFramed(h, "{\"cmd\":\"quardir\",\"ok\":true,\"dir\":" +
                                sf::JsonString(std::string(d.begin(), d.end())) + "}");
                    continue;
                }
                // ---- 落地前置捕获（2026-09-19 新增）----
                // 只读查看当前待处理的落地初筛命中（**不再取走**，见下面的说明）。
                if (cmd == "landlist") {
                    // ★★★ 2026-11-15：这里**必须**用 Peek（只读）而不是 Take（消费）。
                    //   TakeLandedAlertsJson 是取走即清空的队列，唯一正当消费者是
                    //   LandedAlertWatch 线程（判定 + 隔离 + 弹窗）。界面每进一次
                    //   「防护/增强防护」页都会发 landlist —— 用 Take 就等于
                    //   "打开页面"把待处置的落地告警抽干：既不判定也不隔离，
                    //   只在列表里显示一条路径，而且日志上完全看不出来。
                    WriteFramed(h, "{\"cmd\":\"landlist\",\"ok\":true,\"data\":" + rb::PeekLandedAlertsJson() + "}");
                    continue;
                }
                // 弹窗卡归因回填：最近一次自动拦截事件的标题/详情/进程名（正经杀软文案）
                if (cmd == "lastalert") {
                    WriteFramed(h, "{\"cmd\":\"lastalert\",\"ok\":true,\"data\":" + LastAlertJson() + "}");
                    continue;
                }
                // ★ 资源监控状态查询（2026-10-03 新增）。
                //   可观测性纪律：新增的检测面**必须能查状态**。
                //   否则「它到底跑没跑、扫了几轮、一轮挑出几个」在排障时是黑洞 ——
                //   这正是本轮挖矿零告警踩到的坑（④ 环连日志都没有）。
                //   once=1 时立即跑一轮扫描并返回本轮结果（供验收时手动触发）。
                  if (cmd == "resmonq") {
                      bool once = JsonGetString(req, "once") == "1";
                      unsigned n = 0;
                      if (once) n = resmon::ScanOnce();
                      WriteFramed(h, std::string("{\"cmd\":\"resmonq\",\"ok\":true,\"scanNow\":") +
                                   (once ? "true" : "false") + ",\"hitsNow\":" + std::to_string(n) +
                                   ",\"data\":" + resmon::FormatHits() + "}");
                      continue;
                  }
                  // ---- 能力看门狗查询（C1，2026-10-03）----
                  //  一句话回答「八路事件源现在各是什么状态、有哪几路在降级/停摆」。
                  //  存在的理由：今天出现过「日志一切正常、实际整条检测没在工作」
                  //  （resmon 单核门槛），而**光看日志看不出来** —— 必须能主动查。
                  if (cmd == "guardcheck") {
                      WriteFramed(h, std::string("{\"cmd\":\"guardcheck\",\"ok\":true,\"data\":") +
                                       guardcheck::SummaryJson() + "}");
                      continue;
                  }
                  // ---- 处置闭环断言查询（C2）----
                  //  halfOpen 累计数应恒为 0；非 0 表示存在「判定了却没处置」的分支。
                  if (cmd == "halfopen") {
                      WriteFramed(h, std::string("{\"cmd\":\"halfopen\",\"ok\":true,\"halfOpen\":") +
                                       std::to_string(g_halfOpen.load()) +
                                       ",\"ok_expect_zero\":true}");
                      continue;
                  }
                  // ---- 无结论文件的用户决策（2026-10-03）----
                  //  沙箱没测出结论（verdict=error）时，处置权交回用户：
                  //  删掉 / 不删除 / 知道了，超时 30 秒自动删除。
                  //
                  //  ★★ **只认令牌，绝不认路径**。路径是外部可写边界（渲染进程、
                  //    扩展、任何本地程序都能伪造任意路径字符串）；令牌由服务端生成、
                  //    只认自己发出去的那一批。删文件这种不可逆操作必须以不可伪造的
                  //    凭据为依据，否则任何本地程序都能让服务替它删任意文件。
                  //  ★★ 取用即出表（errhold::Take）⇒ 三条路径互斥且幂等：
                  //    重复点击、点击与超时竞态，都只会有一个结果生效。
                  // ── 扫描暂停 / 继续 / 取消（2026-10-31）──────────────
                  //   用户痛点：开始扫描后只能等它跑完，界面上没有任何干预入口。
                  //   pause 是"原地阻塞"而非中止：扫描线程不退出，进度照常可读，
                  //   继续后从当前模块接着跑（检查点在各 ScanXxx 之间）。
                  if (cmd == "scanpause" || cmd == "scanresume" || cmd == "scancancel") {
                      if (cmd == "scancancel") {
                          SetScanCancel(true);
                          LogDbg("[scan] 用户请求取消当前扫描");
                          WriteFramed(h, "{\"cmd\":\"scancancel\",\"ok\":true,\"cancelled\":true}");
                      } else {
                          const bool paused = (cmd == "scanpause");
                          // ★ 暂停前先清掉上一轮的取消标志（2026-11-01）。
                          //   取消标志是"粘住"的：一旦置位，检查点立刻返回，
                          //   于是下一次点暂停看起来毫无效果（实际被旧标志顶开了）。
                          //   RunFullScan 开头虽也清，但 fast/custom 不走那条路径。
                          if (paused) SetScanCancel(false);
                          SetScanPaused(paused);
                          LogDbg(std::string("[scan] 用户") + (paused ? "暂停" : "继续") + "扫描");
                          WriteFramed(h, std::string("{\"cmd\":\"") + cmd + "\",\"ok\":true,\"paused\":" +
                                          (paused ? "true" : "false") + "}");
                      }
                      continue;
                  }

                  // ── EDR 账本查询（2026-10-31）────────────────────────
                  //   edr-graph     最近事件流（容器级排障 + 行为图数据源）
                  //   edr-incidents 最近告警实例（消息中心列表）
                  //   edr-report    按 code 取某一次的行为链
                  if (cmd == "edr-graph") {
                      WriteFramed(h, sf::edr::BuildGraphJson(120));
                      continue;
                  }
                  if (cmd == "edr-incidents") {
                      WriteFramed(h, sf::edr::BuildIncidentsJson(30));
                      continue;
                  }
                  if (cmd == "edr-report") {
                      const std::string code = JsonGetString(req, "code");
                      WriteFramed(h, sf::edr::BuildIncidentJson(code));
                      continue;
                  }

                  if (cmd == "errdecide") {
                      const std::string tok  = JsonGetString(req, "token");
                      const std::string act  = JsonGetString(req, "act");   // del | keep | release
                      sf::errhold::Pending pd;
                      if (!sf::errhold::Take(tok, pd)) {
                          // 已出表 = 已被处理过（用户点过、或已超时自动处置）。
                          // 回 ok=false 而不是静默成功：前端要据此把按钮置灰，
                          // 否则用户会以为"点了没反应"而反复点。
                          WriteFramed(h, std::string("{\"cmd\":\"errdecide\",\"ok\":false,"
                                       "\"reason\":\"该决策已失效（可能已超时自动处置，或已处理）。\"}"));
                          continue;
                      }
                      LogDbg("[errhold] 收到用户决策 act=" + act + "：" + pd.origPath +
                             "（令牌 " + tok.substr(0, 6) + "…）");
                      if (act == "del") {
                          ErrHoldDeleteNow(pd.origPath, "用户选择删除");
                          WriteFramed(h, std::string("{\"cmd\":\"errdecide\",\"ok\":true,"
                                       "\"act\":\"del\",\"reason\":\"已删除（删除前已留底到隔离区，可在隔离区还原）。\"}"));
                      } else if (act == "release") {
                          ErrHoldReleaseNow(pd.origPath);
                          WriteFramed(h, std::string("{\"cmd\":\"errdecide\",\"ok\":true,"
                                       "\"act\":\"release\",\"reason\":\"已放行，并将在 1 小时内持续监控其行为。\"}"));
                      } else {
                          // act 缺失/非法：**不动作**（继续锁着），但记日志。
                          // ★ 刻意不把它当"删除"：用户没表达删除意图，
                          //   程序替他删是不可撤销的误处置。
                          // ★ 也不再放行：用户没选，就不该替他选。
                          //   结果是文件继续被锁 —— 属"知道了"分支的语义。
                          LogDbg("[errhold] ★决策动作非法或缺失（act=" + act +
                                 "）⇒ 不动作，该文件**继续保持封锁**等用户手动处置：" + pd.origPath);
                          WriteFramed(h, std::string("{\"cmd\":\"errdecide\",\"ok\":false,"
                                       "\"reason\":\"未识别的操作，已保持封锁。\"}"));
                      }
                      continue;
                  }
                  // ---- 待决状态查询（给卡片判断按钮是否还有效）----
                  if (cmd == "errlist") {
                      WriteFramed(h, std::string("{\"cmd\":\"errlist\",\"ok\":true,\"data\":") +
                                   sf::errhold::SummaryJson() + "}");
                      continue;
                  }
                // 撤销最近一次自动回滚（"反向回滚"）：把文件还原回"回滚前"的版本。
                // 高风险自动处置后，用户在弹窗里点「撤销我的处理」时走这条命令。
                if (cmd == "rollbackundo") {
                    std::string tok = JsonGetString(req, "token");
                    // 统一撤销入口（银泊 09-19 正经杀软模式）：按 token 前缀分发 ——
                    // 10=引导扇区（bootguard）/ 20=自启动项 / 30=落地隔离 / 其余=勒索回滚
                    std::string rep = UniversalUndo(tok);
                    WriteFramed(h, "{\"cmd\":\"rollbackundo\",\"ok\":true,\"report\":" + rep + "}");
                    continue;
                }
                if (cmd == "history") {
                    // 清除历史：独立轻量响应（不触发扫描），供扩展端「清除记录」卡片
                    WriteFramed(h, BuildHistoryJson());
                    continue;
                } else if (cmd == "scanfast") {
                    // ★ 用户可见的「快速扫描」（2026-10-10 新增）。
                    //   与 rescan 的区别不是「扫得少」，而是**选择标准不同**：
                    //   rescan 按枚举完整性遍历所有固定盘；scanfast 按落地概率打高发热区
                    //   + 找24 小时内新落地的可执行文件。两者共用同一套判定，不是两套标准。
                    //   为什么要单独一条命令而不复用 rescan：语义不同、耗时差一个数量级，
                    //   让用户点「快速扫描」却跑全盘 = 名字骗人。
                    if (!g_rescanBusy.exchange(true)) {
                        RunFastScan();
                        g_rescanBusy = false;
                        CheckAndNotify();
                        // 回包带 result，让 GUI 渲染扫描结果与「本次检查了 N 个文件」
                        std::string done = BuildResultJson(g_result);
                        WriteFramed(h, "{\"cmd\":\"scanfast\",\"ok\":true,\"result\":" + done + "}");
                    } else {
                        // ★★★ 2026-10-13：这里**必须如实回 ok:false**。
                        //   原实现在忙碌时只打一条日志，然后**照常回 ok:true + 上一次的
                        //   缓存结果** —— 界面于是显示「扫描完成」，而这一轮**根本没扫**。
                        //   用户看到的现象就是「一点『开始扫描』就扫描完成了」。
                        //   实测（guard.log）：全盘扫描单轮 15 分钟以上，服务又每 6 小时
                        //   自动跑一轮，所以「点了却没扫」的命中率相当高。
                        //   ★ 这类「回一个看起来成功的包，实际什么都没做」正是本项目
                        //     反复栽过的哑巴兜底 —— 宁可让用户看到「已有扫描在进行」，
                        //     也不能让他以为刚扫过。
                        LogDbg("[scanfast] 已有扫描在跑 → 如实回 busy（此前会假装扫完）");
                        WriteFramed(h, "{\"cmd\":\"scanfast\",\"ok\":false,\"busy\":true,"
                                       "\"msg\":\"已有扫描正在进行，请等它结束后再试\"}");
                    }
                } else if (cmd == "scancustom") {
                    // ★ 自定义扫描（2026-10-10 新增）：用户指定文件或目录。
                    //   安全边界：RunCustomScan 只**读**，不隔离不删除 ——
                    //   处置只能由用户在「检测与清除」页显式点，或由实时链路触发。
                    std::string sp = JsonGetString(req, "path");
                    if (sp.empty()) {
                        WriteFramed(h, "{\"cmd\":\"scancustom\",\"ok\":false,\"msg\":\"未提供扫描路径\"}");
                        continue;
                    }
                    // 长度上限：防「把一整段超长文本粘进来」导致后续 GetFullPathName 截断
                    if (sp.size() > 4096) {
                        WriteFramed(h, "{\"cmd\":\"scancustom\",\"ok\":false,\"msg\":\"路径过长\"}");
                        continue;
                    }
                    if (!g_rescanBusy.exchange(true)) {
                        long long checkedN = RunCustomScan(sp);
                        g_rescanBusy = false;
                        CheckAndNotify();
                        LogDbg("[scancustom] path=" + sp + " checked=" + std::to_string(checkedN));
                        std::string cdone = BuildResultJson(g_result);
                        WriteFramed(h, "{\"cmd\":\"scancustom\",\"ok\":true,\"checked\":" +
                                       std::to_string(checkedN) + ",\"result\":" + cdone + "}");
                    } else {
                        WriteFramed(h, "{\"cmd\":\"scancustom\",\"ok\":false,\"msg\":\"已有扫描在跑，请稍候\"}");
                    }
                } else if (cmd == "rescan") {
                    // 仅 rescan 触发全量扫描；扫描中收到的重复 rescan 直接走通用回包（返回缓存），
                    // 不排队重扫——否则连点 N 次就串行跑 N 轮全盘、N 个弹窗。
                    if (!g_rescanBusy.exchange(true)) {
                        /* ★ 2026-11-16：rescan 支持 force=1 —— 忽略增量水位、整盘重扫。
                           不传就是默认策略（有水位走增量）。 */
                        RequestForceFullScan(sf::JsonGetInt(req, "force") == 1);
                        RunFullScan();
                        g_rescanBusy = false;
                        CheckAndNotify();
                        // 落到下面的通用回包（沿用原有语义：回扫描后的结果帧）
                    } else {
                        // ★★ 2026-10-13：忙碌时此前**静默落到通用回包**，回的是上一次的
                        //   缓存结果 —— 调用方无法区分「刚扫完」与「根本没扫」。主界面的
                        //   「全盘扫描」走的正是这条路径，于是点下去像是瞬间完成。
                        //   这里保持帧形状不变（本来就是 status 形状，扩展端读 findings），
                        //   只**追加**一个 busy 标记：对既有解析向后兼容，GUI 又能如实提示。
                        LogDbg("[rescan] 已有扫描在跑 → 回包加 busy 标记（此前无法区分）");
                        std::string respBusy;
                        {
                            std::lock_guard<std::mutex> lk(g_resultMutex);
                            respBusy = BuildResultJson(g_result);
                        }
                        if (!respBusy.empty() && respBusy.back() == '}') {
                            respBusy.pop_back();
                            respBusy += ",\"busy\":true}";
                        }
                        if (!WriteFramed(h, respBusy)) break;
                        continue;   // 响应已写出，跳过通用回包流程
                    }
                } else if (cmd == "clean_adv") {
                    // 「高级清除」：普通清除（cmd=clean）仍失败的目标清单在此清理。
                    // 遏制（按基名杀全部实例+子进程树）+ 硬删（清属性/解ACL/POSIX删除/重启登记）。
                    std::vector<std::string> adv;
                    {
                        std::lock_guard<std::mutex> lk(g_failedMtx);
                        adv = g_failedTargets;
                    }
                    CleanReport ar = AdvancedCleanFiles(adv);
                    LogDbg("[clean_adv] requested=" + std::to_string(ar.requested) +
                           " deleted=" + std::to_string(ar.deleted) +
                           " deferred=" + std::to_string(ar.deferred) +
                           " failed=" + std::to_string(ar.failed) +
                           " killed=" + std::to_string(ar.killed));
                    g_failedTargets.clear();
                    // 先回包（含高级清除报告）再复查：全盘复查要几十秒，若放在回包前，
                    // 弹窗进度条到 100% 后还要干等复查完成才显示结果。
                    std::string resp;
                    {
                        std::lock_guard<std::mutex> lk(g_resultMutex);
                        resp = BuildResultJson(g_result);
                    }
                    if (!resp.empty() && resp.back() == '}') {
                        resp.pop_back();
                        resp += "," + BuildCleanJson(ar);
                        resp += "}";
                    }
                    WriteFramed(h, resp);
                    AppendCleanHistory("advanced", ar);   // 落历史（回包后写，不阻塞响应）
                    RunFullScan(); SyncLastToastStatus();   // 高级清除后刷新状态（不阻塞回包）
                    continue;
                } else if (cmd == "quarantine") {
                    // ★★ 2026-11-28（S1）按条隔离：待处置项要能「隔离」而不只是「删除」。
                    //   走既有 QuarantineLanded（含随机密钥可逆编码 + ACL + 落盘索引），
                    //   autoAddToLocalDb 传 false —— 用户手动隔离不等于"确认是恶意"，
                    //   入库门槛交给 ShouldAutoAdd 之外的调用点显式决定。
                    const std::string qp = JsonGetString(req, "path");
                    const std::string qr = JsonGetString(req, "reason");
                    if (qp.empty()) {
                        WriteFramed(h, "{\"v\":1,\"ok\":false,\"cmd\":\"quarantine\",\"reason\":\"缺少 path\"}");
                        continue;
                    }
                    const std::string qid = QuarantineLanded(
                        qp, qr.empty() ? std::string("用户手动隔离（待处置项）") : qr,
                        false, sf::EngineId::Unknown, "manual.quarantine");
                    if (qid.empty()) {
                        WriteFramed(h, std::string("{\"v\":1,\"ok\":false,\"cmd\":\"quarantine\",\"path\":") +
                                       JsonString(qp) + ",\"reason\":\"隔离失败：文件被占用或无权限\"}");
                        LogDbg("[quarantine] 单条失败 path=" + qp);
                    } else {
                        WriteFramed(h, std::string("{\"v\":1,\"ok\":true,\"cmd\":\"quarantine\",\"path\":") +
                                       JsonString(qp) + ",\"id\":" + JsonString(qid) +
                                       ",\"reason\":\"已隔离\"}");
                        LogDbg("[quarantine] 单条成功 id=" + qid + " path=" + qp);
                    }
                    continue;
                } else if (cmd == "clean") {
                    // ★★ 2026-11-28（S0）按条清除：GUI「检测与清除」/扫描结果表点某一条时带 path 进来。
                    //   旧实现不看 path，任何 clean 都跑 RunQuickScan + 全量 CleanFiles，
                    //   既慢、又不是用户点的那一条，回包还是整帧 status ⇒ 前端没有可用回执，
                    //   观感就是「按钮点了没反应」。带 path 时只清这一条，并回一个该条专用的小帧。
                    const std::string onlyPath = JsonGetString(req, "path");
                    if (!onlyPath.empty()) {
                        CleanReport one = CleanFiles(std::vector<std::string>{onlyPath});
                        std::string act = "failed", reason;
                        bool found = false;
                        for (const auto& it : one.items) {
                            if (it.path != onlyPath) continue;
                            act = it.action; reason = it.reason; found = true;
                        }
                        if (!found) {
                            // CleanFiles 没产出这一条的记录：多半是路径已不存在 / 被自保跳过
                            act = "failed";
                            if (reason.empty()) reason = "目标已不存在或无需处理";
                        }
                        if (act == "deferred" && reason.empty())
                            reason = "文件被占用，已登记重启后删除";
                        if (act == "skipped" && reason.empty())
                            reason = "该文件受自保护，未处理";
                        if (act == "failed" && reason.empty())
                            reason = "未能删除（可能被占用或权限不足）";

                        const int removed = (act == "deleted" || act == "deferred") ? 1 : 0;
                        const int failed  = (act == "deleted" || act == "deferred" || act == "skipped") ? 0 : 1;
                        const bool ok = (act == "deleted" || act == "deferred");
                        // ★★★ 2026-11-29：清掉之后必须**同步从结果集里摘掉这一条**。
                        //   不摘的话下一次 status 帧又把它发回来 —— 表现就是"点了清除、
                        //   提示成功、行又出现"，用户以为没清掉，于是反复点（实机连点 8 次）。
                        //   注意路径比较要**大小写不敏感 + 走宽字符**：Windows 路径两种写法
                        //   都合法（c:\Users\… 与 C:\Users\…），直接用 UTF-8 子串比会漏。
                        if (ok) {
                            const std::wstring wTarget = U82Wsv(onlyPath);
                            std::lock_guard<std::mutex> lk(g_resultMutex);
                            auto& fs = g_result.findings;
                            fs.erase(std::remove_if(fs.begin(), fs.end(),
                                [&](const Finding& f) {
                                    if (f.path.empty()) return false;
                                    return _wcsicmp(U82Wsv(f.path).c_str(), wTarget.c_str()) == 0;
                                }), fs.end());
                            if (fs.empty()) {
                                g_result.status = "normal";
                                g_result.hardProof = false;
                            }
                            g_result.timestamp = NowStr();
                        }
                        std::string j = "{\"v\":1,\"ok\":" + std::string(ok ? "true" : "false") +
                                        ",\"cmd\":\"clean\",\"path\":" + JsonString(onlyPath) +
                                        ",\"action\":" + JsonString(act) +
                                        ",\"reason\":" + JsonString(reason) +
                                        ",\"removed\":" + std::to_string(removed) +
                                        ",\"failed\":" + std::to_string(failed) + "}";
                        WriteFramed(h, j);
                        LogDbg("[clean] 单条 path=" + onlyPath + " action=" + act +
                               (reason.empty() ? "" : " reason=" + reason));
                        continue;
                    }
                    // 「一键清除」：清除预扫不重做全盘——直接盯住【上一轮全盘扫描已发现的可疑样本
                    // 所在目录】做定点扫描（RunQuickScan 内部实现：快照 g_result 中样本的父目录，
                    // 只扫这些目录 + 常规落点）。既与展示同源（深层文件夹样本也清得到），又秒级完成。
                    RunQuickScan();
                    std::vector<std::string> targets = CollectCleanTargets();
                    CleanReport cr = CleanFiles(targets);
                    // 记录「未清除干净」的路径清单：failed（当场失败）与 deferred（登记重启删除）都收——
                    // deferred 文件同样有复活/ACL 自保，若留给重启删除可能把样本带到下次开机；
                    // 高级删除（clean_adv）对它们一并夺权+硬删+连坐，当场根除。
                    {
                        std::lock_guard<std::mutex> lk(g_failedMtx);
                        g_failedTargets.clear();
                        for (const auto& it : cr.items)
                            if (it.action == "failed" || it.action == "deferred")
                                g_failedTargets.push_back(it.path);
                    }
                    LogDbg("[clean] requested=" + std::to_string(cr.requested) +
                           " deleted=" + std::to_string(cr.deleted) +
                           " deferred=" + std::to_string(cr.deferred) +
                           " failed=" + std::to_string(cr.failed) +
                           " extraDlls=" + std::to_string(cr.extraDlls) +
                           " killed=" + std::to_string(cr.killed));
                    // 先用「当前结果 + 清除报告」立即回包。全量重扫要 ~20 秒，若放在回包之前，
                    // 调用方（弹窗进度卡片 / 扩展面板）会在进度条走满后干等 20 秒才看到结果。
                    std::string resp;
                    {
                        std::lock_guard<std::mutex> lk(g_resultMutex);
                        resp = BuildResultJson(g_result);
                    }
                    if (!resp.empty() && resp.back() == '}') {
                        resp.pop_back();
                        resp += "," + BuildCleanJson(cr);
                        resp += "}";
                    }
                    WriteFramed(h, resp);
                    AppendCleanHistory("normal", cr);   // 落历史（回包后写，不阻塞响应）
                    // 回包之后再重扫刷新状态；同步通知基线，避免下一轮扫描把「异常→正常」当成新变化又弹一次
                    RunFullScan();
                    SyncLastToastStatus();
                    continue;   // 响应已写出，跳过通用回包流程
                }
                std::string resp;
                {
                    std::lock_guard<std::mutex> lk(g_resultMutex);
                    resp = BuildResultJson(g_result);      // status 直接返回缓存结果（瞬时）
                }
                // 把清除报告并入同一帧响应（status/score 仍在顶层，兼容既有解析）
                if (!extra.empty() && !resp.empty() && resp.back() == '}') {
                    resp.pop_back(); resp += extra; resp += "}";
                }
                // ★★ 扫描回包标记（2026-10-31）：GUI 报「扫描结果串了」——
                //   扫描页里列出的其实是「实时防护」拦下的 System32 项。
                //   根因：rescan 的回包和周期 status 帧**形状完全一样**（都是
                //   BuildResultJson），前端只能靠"控制台是否在等结果"猜，猜错就把
                //   全量待处置清单当成本轮扫描结果。
                //   这里给 rescan 回包加显式标记 `"scan":true`，前端只认它，
                //   不再依赖时序。忙碌分支（respBusy）**不加** —— 那根本没扫。
                if (cmd == "rescan" && resp.size() > 2 && resp.back() == '}') {
                    resp.pop_back();
                    resp += ",\"scan\":true}";
                }

                // ── 实时事件流（2026-10-31）──────────────────────────────
                // 只挂在周期快照上（status / 无 cmd）。其它未识别命令也落这里，
                // 但给它们塞 60 条事件纯属浪费带宽 —— 界面只在 status 帧里读 live。
                if ((cmd.empty() || cmd == "status") && resp.size() > 2 && resp.back() == '}') {
                    resp.pop_back();
                    resp += ",\"live\":" + BuildLiveArrayJson(60);
                    // 累计计数（2026-11-15）：首页「实时事件 / 已拦截」要的是累计值，
                    // 拿 last-60 数组长度当计数会恒 ≤60，看着像"只拦了几十条"。
                    {
                        uint64_t tot = 0, blk = 0;
                        { std::lock_guard<std::mutex> lk(g_liveMtx); tot = g_liveTotal; blk = g_liveBlocked; }
                        resp += ",\"liveTotal\":" + std::to_string((unsigned long long)tot);
                        resp += ",\"liveBlocked\":" + std::to_string((unsigned long long)blk);
                    }
                    resp += "}";
                }
                if (!WriteFramed(h, resp)) break;
            }
            DisconnectNamedPipe(h);
            CloseHandle(h);
        }).detach();
        // ↑ 生命周期登记（P-10/D2）：**每连接一线程**，随客户端断开自然消亡。
        //   服务停止时不 join —— ExitProcess 会先挂起再杀死其余线程，
        //   残留线程最多丢一个未写完的回包，不持有需要回收的资源。
        //   （统一线程登记表属「执行体分体化」阶段，届时收编。）
    }
    if (sa.lpSecurityDescriptor) LocalFree(sa.lpSecurityDescriptor);
}

// ---------------------------------------------------------------------------
//  服务安装 / 自保重建
// ---------------------------------------------------------------------------
// 窄串→宽串（按系统 ANSI 代码页，匹配 GetModuleFileNameA 的返回）。
// 用于以 Unicode（CreateServiceW）注册服务，避免中文显示名 / 中文安装路径在服务管理器里乱码。
static std::wstring AToW(const std::string& s) {
    if (s.empty()) return L"";
    int n = MultiByteToWideChar(CP_ACP, 0, s.c_str(), -1, nullptr, 0);
    if (n <= 0) return L"";
    std::wstring w(n, L'\0');
    MultiByteToWideChar(CP_ACP, 0, s.c_str(), -1, &w[0], n);
    if (!w.empty() && w.back() == L'\0') w.pop_back();
    return w;
}

// 清除历史版本的遗留服务。SilvoxEnvScan 更名为 SilvoxSecurity 后，
// 若旧服务未卸载，新旧两个服务会【同时开机自启】→ 各自跑一份「快速扫 + 每 3 分钟全盘扫」，
// 用户感知就是「每 3 分钟扫一次全盘并弹窗」（2026-09-18 用户实测踩坑）。
// 这里在注册新服务前无条件终结并删除全部历史服务名，保证系统内只有一个扫描引擎。
static void RemoveLegacyServices() {
    //  ★ 每次改名都要往这张表里加一格 —— 2026-11-28 实测漏了 SilverFoxGuardSvc，
    //    于是 SilvoxSecurity 与 SilverFoxGuardSvc 两个服务同时开机自启，
    //    两份 guard.log 同一秒都在写，用户感知就是"每 3 分钟弹一次"。
    static const wchar_t* kLegacy[] = {
        L"SilvoxEnvScan",          // 最早的名字
        L"SilverFoxEnvScanSvc",    // 2026-09 那次更名的遗留
        L"SilverFoxGuardSvc",      // 2026-11 改名 SilvoxSecurity 前的服务名
    };
    SC_HANDLE scm = OpenSCManager(NULL, NULL, SC_MANAGER_CONNECT);
    if (!scm) return;
    for (const wchar_t* name : kLegacy) {
        SC_HANDLE svc = OpenServiceW(scm, name, SERVICE_STOP | SERVICE_QUERY_STATUS | DELETE);
        if (!svc) continue;   // 不存在：正常情况
        // ① 优雅停止
        SERVICE_STATUS ss{};
        ControlService(svc, SERVICE_CONTROL_STOP, &ss);
        for (int i = 0; i < 20 && ss.dwCurrentState != SERVICE_STOPPED; ++i) {
            Sleep(300);
            if (!QueryServiceStatus(svc, &ss)) break;
        }
        // ② 停止超时（服务卡在命名管道阻塞）→ 按 PID 强杀，否则 SCM 不置为 STOPPED，DeleteService 会静默失败
        if (ss.dwCurrentState != SERVICE_STOPPED) {
            SERVICE_STATUS_PROCESS ssp{};
            DWORD cb = 0;
            if (QueryServiceStatusEx(svc, SC_STATUS_PROCESS_INFO,
                                     (LPBYTE)&ssp, sizeof(ssp), &cb) && ssp.dwProcessId) {
                HANDLE hp = OpenProcess(PROCESS_TERMINATE, FALSE, ssp.dwProcessId);
                if (hp) { TerminateProcess(hp, 0); CloseHandle(hp); }
            }
            for (int i = 0; i < 10; ++i) {
                Sleep(300);
                if (!QueryServiceStatus(svc, &ss) || ss.dwCurrentState == SERVICE_STOPPED) break;
            }
        }
        // ③ 删除服务项（失败也无妨：SCM 下次启动会因 ImagePath 缺失而失败，至少不再扫描）
        BOOL del = DeleteService(svc);
        CloseServiceHandle(svc);
        LogDbg(std::string("[install] 清理历史服务 ") +
               std::string(name, name + wcslen(name)) + (del ? " 成功" : " 失败（可能已在删除标记）"));
    }
    CloseServiceHandle(scm);
}

bool SvcInstall() {
    SC_HANDLE scm = OpenSCManager(NULL, NULL, SC_MANAGER_CREATE_SERVICE);
    if (!scm) return false;
    // 先摘除历史服务（SilvoxEnvScan），避免新旧服务并存导致的「双份全盘扫描 + 重复弹窗」
    RemoveLegacyServices();
    std::string exe = GetExePath();
    std::wstring exeW = AToW(exe);
    std::wstring binW = L"\"" + exeW + L"\" --run-service";
    SC_HANDLE svc = CreateServiceW(scm, L"SilvoxSecurity", L"Silvox 杀毒服务",
        SERVICE_ALL_ACCESS, SERVICE_WIN32_OWN_PROCESS, SERVICE_AUTO_START, SERVICE_ERROR_NORMAL,
        binW.c_str(), NULL, NULL, NULL, L"LocalSystem", NULL);
    bool ok = !!svc;
    if (svc) { CloseServiceHandle(svc); svc = NULL; }
    else {
        // 服务已存在：必须把 ImagePath 更新成本次安装所在路径。
        // 否则服务仍从旧文件夹启动，与 DoInstall 写入的哈希基线对不上 → 自身完整性校验永久误报
        // （用户装到别的文件夹就会触发）。这也是“路径被写死”错觉的根因。
        svc = OpenServiceW(scm, L"SilvoxSecurity", SERVICE_CHANGE_CONFIG);
        if (svc) {
            ok = ChangeServiceConfigW(svc, SERVICE_NO_CHANGE, SERVICE_NO_CHANGE, SERVICE_NO_CHANGE,
                                      binW.c_str(), NULL, NULL, NULL, L"LocalSystem", NULL, NULL) != 0;
            CloseServiceHandle(svc); svc = NULL;
        }
    }
    if (ok) {
        // 失败自动重启（自保：被杀后 SCM 拉起）
        // ★ 统一走 W 版并检查返回值（2026-09-27）：与 ApplySvcFailureActions 同源，
        //   避免"安装时没配上、却以为配上了"。此处不写回读日志以免刷屏，
        //   但失败必须留痕 —— 静默失败正是本项目反复踩的坑。
        svc = OpenServiceW(scm, SVC_NAME, SERVICE_ALL_ACCESS);
        if (svc) {
            SC_ACTION actions[3];
            for (int i = 0; i < 3; ++i) { actions[i].Delay = kFailDelays[i]; actions[i].Type = SC_ACTION_RESTART; }
            SERVICE_FAILURE_ACTIONSW fa{};
            fa.cActions = 3; fa.lpsaActions = actions; fa.dwResetPeriod = 86400;
            if (!ChangeServiceConfig2W(svc, SERVICE_CONFIG_FAILURE_ACTIONS, &fa))
                LogDbg("[svcinstall] 失败自启配置失败 err=" + std::to_string(GetLastError()));
            if (!SetFailureActionsFlag(svc, true))
                LogDbg("[svcinstall] FailureActionsOnNonCrashFailures 配置失败 err=" + std::to_string(GetLastError()));
            CloseServiceHandle(svc);
        } else {
            LogDbg("[svcinstall] OpenService(ALL_ACCESS) 失败 err=" + std::to_string(GetLastError()));
        }
    }
    CloseServiceHandle(scm);
    if (ok) EnsureWatchdogTask(true);   // 装好就把看护挂上（每分钟查一次）
    return ok;
}

bool EnsureServiceRegistered() {
    SC_HANDLE scm = OpenSCManager(NULL, NULL, SC_MANAGER_CONNECT);
    if (!scm) return false;
    SC_HANDLE svc = OpenServiceA(scm, "SilvoxSecurity", SERVICE_QUERY_STATUS);
    if (svc) { CloseServiceHandle(svc); CloseServiceHandle(scm); return true; }
    CloseServiceHandle(scm);
    return SvcInstall();   // 被删则重建（服务以 SYSTEM 运行，有权限）
}

bool SvcUninstall() {
    SC_HANDLE scm = OpenSCManager(NULL, NULL, SC_MANAGER_CONNECT);
    if (!scm) return false;
    SC_HANDLE svc = OpenServiceA(scm, "SilvoxSecurity",
                                 SERVICE_STOP | SERVICE_QUERY_STATUS | DELETE);
    if (svc) {
        SERVICE_STATUS ss{};
        // ① 优先优雅停止
        ControlService(svc, SERVICE_CONTROL_STOP, &ss);
        for (int i = 0; i < 20 && ss.dwCurrentState != SERVICE_STOPPED; ++i) {
            Sleep(500); QueryServiceStatus(svc, &ss);
        }
        // ② 优雅停止超时（服务卡在命名管道 Accept/Connect 阻塞等死锁场景）：强制结束进程
        if (ss.dwCurrentState != SERVICE_STOPPED) {
            SERVICE_STATUS_PROCESS ssp{};
            DWORD cb = 0;
            if (QueryServiceStatusEx(svc, SC_STATUS_PROCESS_INFO,
                                    (LPBYTE)&ssp, sizeof(ssp), &cb) && ssp.dwProcessId) {
                HANDLE hp = OpenProcess(PROCESS_TERMINATE, FALSE, ssp.dwProcessId);
                if (hp) { TerminateProcess(hp, 0); CloseHandle(hp); }
            }
            for (int i = 0; i < 10; ++i) {
                Sleep(300); QueryServiceStatus(svc, &ss);
                if (ss.dwCurrentState == SERVICE_STOPPED) break;
            }
        }
        DeleteService(svc);
        CloseServiceHandle(svc);
    }
    CloseServiceHandle(scm);
    // 服务都卸了，看护任务必须一起删 —— 否则它每分钟跑一次、每次都去"重建服务"
    {
        DWORD ec = 0xFFFFFFFFu;
        RunHiddenWait(L"schtasks.exe /delete /f /tn \"SilvoxSecurityWatchdog\"", &ec);
        LogDbg("[watchdog] 卸载：删除看护任务 ec=" + std::to_string(ec));
    }
    return true;
}

bool IsServiceRunning() {
    SC_HANDLE scm = OpenSCManager(NULL, NULL, SC_MANAGER_CONNECT);
    if (!scm) return false;
    SC_HANDLE svc = OpenServiceA(scm, "SilvoxSecurity", SERVICE_QUERY_STATUS);
    bool running = false;
    if (svc) {
        SERVICE_STATUS ss{};
        if (QueryServiceStatus(svc, &ss))
            running = (ss.dwCurrentState == SERVICE_RUNNING ||
                       ss.dwCurrentState == SERVICE_START_PENDING ||
                       ss.dwCurrentState == SERVICE_CONTINUE_PENDING);
        CloseServiceHandle(svc);
    }
    CloseServiceHandle(scm);
    return running;
}

// ---------------------------------------------------------------------------
//  安装器 / 卸载器
// ---------------------------------------------------------------------------
bool DoInstall(const std::string& extIdChrome, const std::string& extIdEdge) {
    std::string svcExe = GetExePath();
    std::string dir = DirName(svcExe);
    // 单程序：服务本体同时作为 Native Messaging 宿主被浏览器拉起
    std::string hostExe = svcExe;

    // 【升级修复】旧服务若正在运行，必须先停止并删除、再重建。原因：ChangeServiceConfig 虽能更新
    // ImagePath，但运行中的服务进程仍执行旧 EXE 的代码（内存映像不会因文件替换而更新）；而紧随其后的
    // StartService 对「已在运行」的服务只会返回 ERROR_SERVICE_ALREADY_RUNNING。结果是
    // 「覆盖安装了新 EXE，服务却仍按旧逻辑跑」——表现为新修复的检测规则不生效。
    SvcUninstall();
    for (int i = 0; i < 30; ++i) {   // 等 SCM 真正移除服务，避免 CreateService 撞上 marked-for-delete
        SC_HANDLE m = OpenSCManager(NULL, NULL, SC_MANAGER_CONNECT);
        if (!m) break;
        SC_HANDLE s = OpenServiceA(m, "SilvoxSecurity", SERVICE_QUERY_STATUS);
        if (!s) { CloseServiceHandle(m); break; }
        CloseServiceHandle(s); CloseServiceHandle(m);
        Sleep(400);
    }

    std::string manifestPath;
    if (!WriteNmManifest(hostExe, extIdChrome, extIdEdge, manifestPath)) {
        printf("[错误] 写入 Native Messaging 清单失败。\n"); return false;
    }
    printf("[信息] 清单已写入：%s\n", manifestPath.c_str());

    SaveExtIds(extIdChrome, extIdEdge);   // 记录扩展 ID，供双击重装复用

    if (!RegisterNmHost(manifestPath, extIdChrome, extIdEdge))
        printf("[警告] 注册 Native Messaging 失败（需管理员权限）。\n");

    if (!SvcInstall()) { printf("[错误] 安装服务失败（需管理员权限）。\n"); return false; }
    printf("[信息] Windows 服务 SilvoxSecurity 已安装（自动启动 / SYSTEM / 失败自启）。\n");

    // ★ 2026-11-29（开源构建）：文件 ACL 加固已移除，只记哈希基线。
    StoreHash(Sha256File(svcExe));

    // 立即启动
    SC_HANDLE scm = OpenSCManager(NULL, NULL, SC_MANAGER_CONNECT);
    if (scm) {
        SC_HANDLE s = OpenServiceA(scm, "SilvoxSecurity", SERVICE_START);
        if (s) { StartServiceA(s, 0, NULL); CloseServiceHandle(s); }
        CloseServiceHandle(scm);
    }
    printf("[完成] Silvox 杀毒已安装并启动。扩展内「主防」将显示盾牌状态。\n");
    return true;
}

bool DoUninstall() {
    SvcUninstall();
    UnregisterNmHost();
    RegDeleteKeyExA(HKEY_LOCAL_MACHINE, CFG_ROOT, KEY_WOW64_64KEY, 0);
    printf("[信息] 已卸载服务、注销原生消息宿主、清除配置。\n");
    return true;
}

// ---------------------------------------------------------------------------
//  调试：前台运行
// ---------------------------------------------------------------------------
static void PrintResult() {
    std::lock_guard<std::mutex> lk(g_resultMutex);
    printf("[%s] status=%s score=%d selfCheck=%d findings=%zu\n",
        g_result.timestamp.c_str(), g_result.status.c_str(), g_result.score,
        (int)g_result.selfCheck, g_result.findings.size());
    for (auto& f : g_result.findings)
        printf("   - [%s/%s] %s | %s | ioc=%s\n", f.category.c_str(), f.severity.c_str(),
               f.title.c_str(), f.detail.c_str(), f.ioc.c_str());
}
void RunConsole() {
    setvbuf(stdout, nullptr, _IONBF, 0);   // 管道下也实时输出，避免被 timeout 杀掉前丢缓冲
    printf("[Silvox 杀毒] 前台调试模式（Ctrl+C 退出）\n");
    g_stopEvent = CreateEvent(NULL, TRUE, FALSE, NULL);
    RunFullScan();
    PrintResult();
    while (!g_stop.load()) {
        DWORD r = WaitForSingleObject(g_stopEvent, 15000);
        if (g_stop.load()) break;
        if (r == WAIT_TIMEOUT) { RunFullScan(); PrintResult(); }
    }
}

}  // namespace sf
