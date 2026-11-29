// common.h — Silvox 杀毒程序共享基础模块
// 被 service（守护/服务）与 nmhost（原生消息宿主）两个可执行文件共用。
#pragma once
#include <windows.h>
#include <string>

// ⚠️ 本头文件的接口里用了 HANDLE（见下方 WriteFramed / ReadFramed），
//    所以必须自带 windows.h —— 否则任何"先 include common.h、后 include
//    windows.h"的编译单元都会报 `common.h(38): error C2065: HANDLE 未声明的
//    标识符`，而错误指向本文件，极易被误判成"common.h 被改坏了"。
//    （2026-09-22 真实踩坑：sfthread.cpp 因此编不过。）
//    若调用方已定义 WIN32_LEAN_AND_MEAN，windows.h 会遵从该宏，行为不变。
#ifdef _WIN32
#  include <windows.h>
#endif

// 扫描结果结构定义（被 BuildResultJson 使用）
#include "scanner.h"

namespace sf {

// ---- 常量 ----
extern const wchar_t* SVC_NAME;        // Windows 服务名
extern const wchar_t* SVC_DISPLAY;     // 服务显示名
extern const wchar_t* PIPE_NAME;       // 命名管道 \\.\pipe\SilvoxSecurity
extern const char*    NM_HOST_NAME;    // Native Messaging 宿主名 com.silvox.security

// ---- 路径 ----
std::string GetExePath();              // 当前模块完整路径（ANSI）
std::string DirName(const std::string& path);
std::string BaseName(const std::string& path);
bool FileExists(const std::string& path);
// ★ 2026-10-17 上收为公共工具（此前 scanner.cpp / service.cpp 各养一份 static 实现，
//   语义一致但口径渐行渐远的风险真实存在）。UTF-8 路径 → 宽字符：
//   凡是拿 UTF-8 路径去问 Windows API / std::ifstream 必须先过本函数 ——
//   中文路径（C:\Users\银泊\…）的 UTF-8 字节流是非法的 ANSI(GBK) 序列，
//   窄串接口直接失败且不留痕迹（存在性检查恒假 / 打开恒败）。
std::wstring Utf8PathW(const std::string& s);

// ---- 时间 ----
// ★ 2026-10-17 上收（P-2 收敛）：单调时钟毫秒。此前 iowatch/etwproc/auditapi/
//   packscan/etw/netwatch/guardcheck 七个文件各养一份逐字（或近似）实现 ——
//   历史上 guardcheck 曾因"以为别人是 GetTickCount64 其实是 QPC"吃过看门狗恒判停摆的亏。
//   口径 = QueryPerformanceCounter（freq 取不到时回退 GetTickCount64），
//   与被替换的六份实现**逐字同语义**，各模块内部比较不受影响。
//   ⚠️ errhold / rollback / mod_ai 用的是 GetTickCount64 口径（本模块内部自洽），
//      **不要**与本函数的返回值跨模块混比 —— 两种时钟纪元不同。
uint64_t NowMsSteady();

// ---- 哈希 ----
std::string Sha256File(const std::string& path);
std::string Sha256Bytes(const void* data, size_t len);

// ---- JSON ----
std::string JsonEscape(const std::string& s);     // 转义 \ " 等
std::string JsonString(const std::string& s);     // 带引号、已转义的 JSON 字符串
// ★ 2026-10-02 新增：JsonEscape 的**逆运算**（还原 \\ \" \/ \n \r \t \b \f \uXXXX）。
//   为什么必须单独提供：本工程的 JSON 解析一律是"字符串查找式"的极简实现，早期调用方
//   （service.cpp 的落地告警消费线程）直接把两个引号之间的**原文**当路径用 —— 于是生产者
//   写出的 "C:\\WINDOWS\\system32\\cmd.exe" 里的双反斜杠被原样带进了路径。
//   后果不是"打不开文件"（Win32 会自动折叠重复分隔符，复制副本/算哈希照常成功），
//   而是**前缀比较类判定静默失效** —— 见 scanner.cpp HasCatalogSignature 的
//   %SystemRoot% 前缀检查：`c:\\windows` 与 `c:\windows` 第 3 个字符就不等 → 判"不在
//   Windows 目录下" → 微软正版系统组件被判「无可信签名」。凡是"从 JSON 取字符串"的
//   地方都必须过一遍本函数，不能拿 find 出来的原文直接用。
std::string JsonUnescape(const std::string& s);
// 极简字段提取：从 {"key":"value"} 中取出 key 对应的字符串值
std::string JsonGetString(const std::string& json, const std::string& key);
// 取出 key 对应的【数字】值（BuildResultJson 输出裸数字，故不能对 JsonGetString 的结果用 atoi）
int JsonGetInt(const std::string& json, const std::string& key);
// ★ 64 位版（2026-09-25）：JsonGetInt 内部虽然用 long long 累加，但末尾 `return (int)(...)`
//   会按 32 位截断 —— Unix 毫秒时间戳（约 1.76e12）、超 2GB 的文件字节数（如 3e9）、
//   百年老文件的年龄秒数（约 3.1e9）全部超 int32，经 JsonGetInt 取回来就是垃圾值。
//   凡是要传时间戳 / 文件大小 / 长年龄的字段一律用本函数。
//   JsonGetInt 保持原样：既有调用方（score/level/count/on/…）全部期望 int，不能改返回类型。
long long JsonGetInt64(const std::string& json, const std::string& key);
// 把扫描结果序列化为 JSON（供管道 / 原生消息传输）
// ---------------------------------------------------------------------------
//  服务连续运行时长基准（2026-10-10 新增）
// ---------------------------------------------------------------------------
//  【为什么需要】GUI 总览要显示「守护天数」，但 status 帧里原本**没有任何
//   天数字段** ⇒ 界面上写了也是空的。而「守护天数」是本产品最核心的可信度指标，
//   不能没有。
//
//  【口径：服务连续运行的秒数】**不是**「安装天数」，也不是「距上次扫描天数」——
//   后两者在用户重启服务或刚扫过时都会归零/跳变，而「守护天数」归零是荒谬的
//   （用户重启一次电脑，守护天数清零？）。用「本进程启动时刻」作为基准最诚实：
//   服务没重启就在持续守护，重启了从头计。
//
//  【置位点】service.cpp 的 ServiceMain 开头（唯一的服务入口）。
//   ★ 不要在别处也置 —— 多个置位点等于没有基准，会出现「守护天数忽大忽小」。
extern unsigned long long g_svcStartTick;   // GetTickCount64() at ServiceMain
//  ★ 2026-10-13 修正：GetTickCount64() 返回的是**毫秒**，本函数此前没除 1000，
//    于是 uptimeSec 比真实值大 1000 倍、guardDays 直接算出 363 天（用户实测）。
inline unsigned long long UptimeSec() {
    if (!g_svcStartTick) return 0;
    unsigned long long now = GetTickCount64();
    return now > g_svcStartTick ? ((now - g_svcStartTick) / 1000ull) : 0;
}

// ---------------------------------------------------------------------------
//  「守护天数」：自本机装上起算，跨服务重启 / 电脑重启累积
// ---------------------------------------------------------------------------
//  ★ 与 UptimeSec 的分工必须分清：
//      UptimeSec  = 本进程活了多久（诊断用；重启即归零，无所谓）
//      GuardDays  = 为你守护了多久（对外展示；**绝不能**因为重启电脑就归零）
//    旧实现把后者错写成 `UptimeSec() / 86400` —— 既口径错（重启归零，
//    而「守护天数」归零是荒谬的），又叠加了上面那个毫秒→秒的漏换算，
//    于是界面上出现了「才装两天却显示已守护 363 天」（用户实测）。
unsigned long long GuardDays();

std::string BuildResultJson(const ScanResult& r);

// ---- 命名管道帧（4 字节小端长度前缀 + 负载）----
bool WriteFramed(HANDLE h, const std::string& msg);
bool ReadFramed(HANDLE h, std::string& out);

// ---- 哈希基线（自保的历史遗存）----
// ★ 2026-11-29（开源构建）：自身完整性校验与文件 ACL 加固已从公开源码移除。
//   这里只剩"写/读安装时哈希基线"两个存取函数；服务启动时仍会写入，
//   便于将来自己接回校验实现时不用重新建基线。
bool StoreHash(const std::string& hash);          // 安装 / 服务自身调用，写受保护注册表
std::string ReadStoredHash();

// ---- 系统通知 ----
// 状态异常时向交互式桌面用户发送系统消息（服务位于 Session 0，需跨会话推送）。
// 内部按状态切换去重：仅当状态较上次变化时弹一次，避免反复刷屏。
//   status = "infected"  → 高危告警（疑似中银狐）
//   status = "warning"   → 风险预警（存在可疑迹象）
//   status = "normal"    → 仅在由异常恢复时弹一次「已恢复正常」
//
// ★★★ 2026-11-29：**删掉 `int score` 参数**。它是「环境检测」时期的整机风险分：
//   服务端早就不算了，而调用点还在传写死的 200，卡片上就摆出一条「风险 200」。
//   一个没有任何测量支撑的数字，比不显示更糟。卡片已经不再渲染它。
//
// 后三个参数供「勒索回滚」场景使用（普通扫描告警留空即可）：
//   risk       = "high"    → 引擎已自动处置，卡片渲染「撤销我的处理」
//                "suspect" → 仅拦截未动手，卡片渲染「还原文件」询问按钮
//   undoToken  = 撤销凭据；非空时卡片会把 token 回传给服务调用 rollbackundo
//   rolledBack = 本次是否真的发生过覆盖写（false 则不显示撤销入口）
void NotifyAnomaly(const std::string& status,
                   const std::string& risk = std::string(),
                   const std::string& undoToken = std::string(),
                   bool rolledBack = false);

// 新版（Electron）告警卡是否可用（exe 同级存在 SilvoxToast.exe / toast\SilvoxToast.exe）。
//   main.cpp 的 NM 宿主用它决定「要不要走旧 WebView2 预热」—— 有 Electron 就不预热：
//   预热进程渲染的是旧 WebView2 卡，且会消费结果、抢先显示告警（见 toast.cpp 实现处的说明）。
bool ElectronToastAvailable();

// 沙箱动态分析弹窗（Electron 卡片，由服务跨会话拉起）：
//   NotifySandboxProgress —— 进度卡「可疑文件正在送进沙箱检测，预计还剩 N 秒」（带倒计时）。
//   NotifySandboxResult   —— 结果卡（verdict = malicious / suspicious / clean，附行为摘要）。
//   file 由调用方传 UTF-8 路径；内部做 URL 编码后拼入 Electron 载荷，JS 侧 decodeURIComponent 还原。
//   etaSec / score 越界会被钳制（eta 1~600s；score 0~200；verdict 非三枚举值按 suspicious 降级）。
void NotifySandboxProgress(const std::string& file, int etaSec);
// errToken / errLeftSec：★ 无结论（verdict=error）时的**用户决策凭据**（2026-10-03）。
//   非空 ⇒ 卡片渲染「删掉 / 不删除」两个按钮 + 倒计时，用户的选择经
//   管道命令 errdecide + 该令牌下达；errLeftSec 秒内无人决策则自动删除。
//   默认空 = 不带决策区（clean/malicious/suspicious/not_applicable 都不需要）。
//   ⚠️ 令牌只由服务端生成、只认自己发出去的那一批；前端拿到的路径**不可**用于删除。
void NotifySandboxResult(const std::string& file, const std::string& verdict,
                         int score, const std::string& summary,
                         const std::string& errToken = std::string(),
                         int errLeftSec = 0);

// ★★ 2026-11-25：无结论决策卡的**结果回推**（真实时性）。
//   决策卡的删除/放行以前只有「用户点按钮」这条路径会推结果卡（前端本地构造）；
//   服务端**超时自动删除**那条路径删完文件后什么都不发 ⇒ 前端卡永远停在
//   「已超时，服务端将自动删除」，用户以为没删。本函数让服务端在两种结局
//   （超时删除 / 用户放行）都主动推一张结果卡，且用与决策卡相同的 dedupKey
//   （"sandbox:"+file），前端据此**替换**旧卡而不是新增一张。
//   act: "del" = 已自动删除；"release" = 已放行并继续监控。
void NotifyErrDecisionDone(const std::string& file, const std::string& act);

// ---- 维护模式（临时停止守护）----
//
// 【解决什么问题】
//   主防有三层"守护自保"，导致用户/AI **无法正常停掉它做调试**：
//     ① 服务被删 → 服务内 GuardThread 每 30 分钟 EnsureServiceRegistered() 重建；
//     ② 服务被停 → SCM 的 failure actions 拉起；
//     ③ 服务停/删后 → 浏览器拉起 NM 宿主时 SelfHealService() 自愈重启（最凶的一条）。
//   实战后果：想临时停服排障，只能"把安装目录整个删掉"——而这会把同目录下的
//   沙箱（Sandboxie）等服务一起带走，代价过大。
//
// 【安全模型 —— 为什么不是"用户写个文件就能关掉自保"】
//   标记文件 C:\ProgramData\SilvoxSecurity\maint.flag 的 ACL 由服务端(SYSTEM)设置：
//   SYSTEM/Administrators 完全控制，Everyone **只读**。所以普通权限的恶意程序
//   写不进、也删不掉这个文件 —— 它无法"自己关掉自保"。
//   开启动作只能经管道命令 cmd=maint 触发，且服务端用 GetNamedPipeClientProcessId
//   校验调用方映像必须是【安装目录下的 SilvoxGUI.exe】（该目录 ACL 已由
//   HardenFileAcl 加固为仅 SYSTEM/Admin 可写）→ 第三方程序无法冒充 GUI。
//   ⚠️ 因此**调试命令行不能开启维护模式**（--maint=on 不实现），这是刻意的。
//   另加 TTL 兜底：标记带过期时间，超时自动失效，避免忘了关导致长期无防护。
bool MaintenanceActive();                  // 标记存在且未过期？
bool EnterMaintenance(int ttlMinutes);     // 写标记（仅服务端鉴权通过后调用）
bool ExitMaintenance();                    // 删标记（需 SYSTEM/Admin 权限）
// 启动时清理**已过期**的维护标记（决策清单 S6）。返回 true = 删掉了过期标记。
// ★ 只删过期的：无 expire 字段的标记是管理员手写的长期标记，一律不许动。
bool ClearExpiredMaintFlag();
std::string MaintenanceInfoJson();         // {"on":1,"left":<秒>,"expire":<unix>}

// ---- ★ 实时防护总闸（2026-10-16，决策清单 P-7「关闭总防护」）----
//  与「维护模式」是**两个独立开关**，刻意不共用：
//    · maint.flag    → 关**自保**（服务重建 / SCM 拉起 / 宿主自愈）
//    · rt_off.flag   → 关**实时拦截链**（进程事件 / 注册表自启 / 落地捕获 / 自动处置）
//  【为什么必须分开】若"关闭实时防护"顺手把自保也关了，恶意程序在用户关闭防护的那 24
//    小时里不仅可以为所欲为，还能**永久删掉服务** —— 等 TTL 一到，防护再也回不来。
//    自保留着，至少保证"到点一定能恢复"。
//  【为什么用独立文件而不给 maint.flag 加字段】旧版标记没有这两个字段，加字段就要做
//    "缺省值倒推"（缺省算开还是算关？），而倒推错一次就是"该关的时候没关"。
//    独立文件 + 独立判据，语义不需要猜。
//  【同一套安全模型】rt_off.flag 与 maint.flag 同 ACL（Everyone 只读），
//    且只能经管道命令 rtguard 开启、调用方必须是安装目录下的 SilvoxGUI.exe。
bool RealTimeGuardOff();                   // 标记存在且未过期 ⇒ 实时防护已关
bool SetRealTimeGuard(bool on, int ttlMinutes);   // on=true 恢复防护；false 关闭
std::string RealTimeGuardInfoJson();       // {"on":1,"left":<秒>,"expire":<unix>}

// ---- 命名管道调用方鉴权：给「只有 GUI 能调」的特权命令用 ----
//
// 【为什么闸门在这一层，而不是在管道权限上】
//   管道的 SDDL 是 `(A;;FA;;;SY)(A;;FA;;;BA)(A;;FRFW;;;WD)` —— Everyone 可读写。
//   这是**故意的**：GUI、NM 宿主、浏览器扩展都要连它。
//   所以"谁连得上"这件事**不构成**任何授权含义 —— 真正的闸门只能是**调用方身份**。
//
// 【判据】调用方进程映像必须是【安装目录树下的 SilvoxGUI.exe】。
//   依据：安装目录 ACL 已由 HardenFileAcl 收紧为仅 SYSTEM/Administrators 可写，
//   所以恶意程序无法在那里放一个同名 exe 冒充 GUI。
//   ⚠️ 实际布局：服务 = <安装目录>\SilvoxSecurity.exe，
//      GUI = <安装目录>\gui\SilvoxGUI.exe —— GUI 在**子目录**里，
//      因此目录判定必须是「同树」而不是「相等」（实现见 common.cpp）。
//
// 【谁在用】cmd=maint（临时停守护）与 localmal*（本地恶意库管理）。
//   ★ 这套模型必须只有**一份实现**：复制出去的那份迟早和这份不一致，
//     而"不一致"的表现就是某个特权命令**悄悄地少了一道闸门**。
std::string CallerImagePath(HANDLE pipe);   // 调用方映像全路径；空串 = 取不到（审计用）
bool        CallerIsTrustedGui(HANDLE pipe);// 调用方是否为安装目录树下的 SilvoxGUI.exe

// ★★ 2026-10-17（自身安全审计）：调用方身份必须**分级**，不能只有"主界面/非主界面"两档。
//   起因：危险命令清单里当时漏了 `clean` —— 而实测**普通权限进程能直接连管道发命令**
//   （Python 客户端发 status 收到回包）。⇒ 任何本地进程发 {"cmd":"clean"} 就能触发实际清除。
//
//   但只把 clean 塞进危险清单会立刻踩另一个坑：卡片宿主 SilvoxToast.exe 不是 GUI，
//   会被一刀切拒绝 ⇒ 卡片上的「清除」按钮失效（今天银泊报的"清除不了"正是这条）。
//
//   所以改为两级：
//     · Card  级 = 卡片上的动作（clean / probeclean / rollbackundo / errdecide / boot*）
//                 ⇒ 允许 GUI **或** 同树下的 SilvoxToast.exe
//     · Admin 级 = 改信任区 / 开关 / 库 / 模型 / 直接删隔离区
//                 ⇒ 只允许 GUI（卡片宿主绝不该有这些权力）
enum class CallerTrust { None = 0, Card = 1, Admin = 2 };

// 判据：安装目录**同树**下的 SilvoxGUI.exe ⇒ Admin；
//       同树下的 SilvoxToast.exe        ⇒ Card；
//       其余（含取不到路径）             ⇒ None（fail-closed）。
CallerTrust CallerTrustLevel(HANDLE pipe);
bool        CallerIsTrustedUi(HANDLE pipe);  // Admin 或 Card（卡片动作放行用）

// 调试日志（写 C:\ProgramData\SilvoxSecurity\guard.log，VM 也可访问）。
// 用于回捞弹窗 / 扫描链路在真实环境中的执行证据。
void LogDbg(const std::string& msg);

// ★ 2026-11-26 品牌改名：数据目录首启动迁移（SilverFoxGuard → SilvoxSecurity）。
//   必须在 main() 最先调用——任何 LogDbg / 数据目录创建之前，否则迁移被跳过。
void MigrateLegacyDataDir();
// 纯 C 版日志：签名只有 POD 参数，供 __except 块内使用。
// MSVC 不允许在 __try 所在函数里展开 C++ 对象（C2712），而 LogDbg 的
// std::string 参数会在调用点构造临时对象 —— 所以 SEH 处理块里必须用这个。
void LogDbgC(const char* msg);

// 记录"这里吞掉了一个异常"（2026-10-16，决策清单 D1）。
//  【为什么要有这个 helper】裸 `catch (...) {}` 是本项目最普遍的故障形态 ——
//    出事后日志里一个字都没有，只能靠猜；而逐个补 LogDbg 又会把热路径刷爆
//    （scanner.cpp 的每文件循环里就有十几处）。
//  【采样口径】同一处**第一次必打**（保证"发生过"可证），之后每 1000 次打一条
//    并带累计数 —— 既留痕又不刷爆。
//  【用法】catch (...) { sf::NoteSwallowed("scanner.cpp:455"); }
//  ⚠️ 刻意不捕获异常内容（std::current_exception / what()）：那些 API 在崩溃现场
//     不一定可用，且本函数的目的是"留痕"而非"诊断"，诊断靠调用点标识自己去查。
void NoteSwallowed(const char* where);

// ---- 告警卡片（2026-10-16：WebView2 渲染路径已整段移除，卡片一律由 Electron 的
//      toast-app 承载；本程序只负责把「卡片描述」推给它，见 toast.cpp 顶部说明）----
// 右键自定义查杀：连服务管道判定，再把结果推成一张卡（不再自建窗口）。
int RunProbeToast(const std::wstring& fileW);

// ---- Native Messaging 宿主注册表 ----
// 写清单 JSON 文件，返回其路径
bool WriteNmManifest(const std::string& hostExePath,
                     const std::string& extIdChrome,
                     const std::string& extIdEdge,
                     std::string& outManifestPath);
// 在 Chrome + Edge 的 NativeMessagingHosts 下写入指向清单的注册表项
bool RegisterNmHost(const std::string& manifestPath,
                    const std::string& extIdChrome,
                    const std::string& extIdEdge);
bool UnregisterNmHost();

// 记录 / 读取已配置的本机扩展 ID（供双击重装复用，避免丢失 allowed_origins）
bool SaveExtIds(const std::string& chrome, const std::string& edge);
bool ReadSavedExtIds(std::string& outChrome, std::string& outEdge);

// 受保护的配置根键（HKLM\SOFTWARE\SilvoxSecurity，安装时以管理员写入）
extern const char* CFG_ROOT;

// 读安装器写入的安装目录（HKLM\SOFTWARE\SilvoxSecurity\InstallDir）。
// ★ 进程外组件（shell 扩展等）**只能**靠它定位主程序 —— 不要按 %ProgramFiles%
//   之类约定猜路径：用户可以把 $INSTDIR 指到任意盘，猜路径会静默失效
//   （菜单出现、点击没反应）。读不到返回空串，调用方必须判空。
std::wstring ReadInstallDir();

}  // namespace sf
