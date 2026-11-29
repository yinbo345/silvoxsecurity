#pragma once
#include <string>
#include <atomic>
#include <vector>
#include <mutex>
#include <chrono>
#include "iocs.h"        // 引擎版本常量（iocs::ENGINE_VERSION，纯头文件）
#include "engine_id.h"   // ★ 引擎身份枚举（单一来源，纯头文件）

// 单条发现
struct Finding {
    std::string category;  // 进程 / 注册表 / 计划任务 / 网络 / 文件 / Defender / WMI
    std::string severity;  // 高 / 中 / 低
    std::string title;     // 简短标题
    std::string detail;    // 详细说明
    std::string ioc;       // 命中的 IOC 原文
    // 关联文件的绝对路径（仅供「一键清除」精确定位；非文件类发现为空）。
    // 注意：不要从 detail 里反解路径——detail 是给人看的中文描述，格式随时会变。
    std::string path;
    int weight = 0;        // 风险权重（由评分引擎按证据强度赋值，见 WeightOf）

    // ================= ★ P0 引擎归因（2026-10-13）=================
    //  让每一条检出都能回答三个问题：**谁判的**（engine）、**凭哪一条**（rule）、
    //  **叫什么名字**（name）。三个字段**一律追加在末尾**，理由是现有 47 处
    //  `findings.push_back({"进程","高",…})` 走的是聚合初始化 —— 按位置填前几个字段，
    //  追加字段自然走默认初始化，**一处都不用改**（改中间字段则 47 处全部要动）。
    //
    //  engine : 规范引擎 id（`sf::EngineIdStr()`，如 "behavior" / "libsig"）。
    //           ★ **空串 = 未标记**，不是"没有引擎" —— 见 engine_id.h 的说明：
    //           空串可被脚本筛出来（忘盖章必须可观测），伪装成 "unknown" 就查不出了。
    //  rule   : 命中的**具体规则/needle/哈希**，给用户复核用。
    //           （呼应铁律「命中才留痕 = 不可证伪」——归因必须能被验证。）
    //           多数规则型引擎填得上；哈希型填 sha16；形态启发式填判据名。
    //  name   : **面向用户的检出名**（如 "HEUR.Behavior.Win32.KillAV"）。
    //           空 = 该来源还没起名（P1 补齐）；绝不为凑格式编造家族名。
    std::string engine;
    std::string rule;
    std::string name;

    // ================= ★ 证据分级（2026-11-16）=================
    //  0 铁证（特征库哈希 / 沙箱）
    //  1 内容（PE 结构 / 家族串 / ML 打分 / WinSxS 比对）
    //  2 行为（命令行 / 父子链 / 持久化）
    //  3 形态（文件名随机、双后缀、路径片段、隐藏属性、ADS、畸形名）
    //  数值越小证据越强。仲裁用 min(tier) 判断"这条路径上最强的证据是什么级别"：
    //  **只有形态证据的路径，最高只到 1 档**。
    //  为什么要这个：扫描链有 8 条纯形态判据，各自都能写 severity="高"，
    //  实测一次误判就连坐出 199 条（WorkBuddy 备份目录的双后缀 → 整目录 DLL）。
    //  默认 2（行为）＝ 不改变任何既有判据的定档行为，只有显式标 3 的才受约束。
    int tier = 2;
};

// 一次完整扫描的结果
struct ScanResult {
    std::string timestamp;  // 本地时间串
    // 两态：normal（环境正常）/ infected（环境异常，即疑似中银狐）
    std::string status;
    int score = 0;          // 风险分：按证据强度赋权累计（高=60/中=30/低=10 基线 + 上下文微调）
    bool hardProof = false; // 是否命中铁证（已知 C2 活跃连接 / 已知银狐进程 / 银狐标记文件 / 自身完整性失败）
    std::string engine = iocs::ENGINE_VERSION;   // 引擎版本
    // ★ 默认初值（2026-09-23 修复）：engine 原先只在扫描完成
    //   （`g_result = std::move(r)`，见 scanner.cpp RunFullScan/RunQuickScan）
    //   那一刻才被赋值。服务重启后、首轮扫描完成前，g_result.engine 一直是空串
    //   → 主界面「引擎版本」显示成「—」（银泊实拍发现）。
    //   版本号是编译期常量，构造时就有值才是正确语义 —— 与扫描进度无关。
    //   顺带堵住另一条隐患：任何路径构造出的 ScanResult（如 GuardTick 的局部 r）
    //   整体赋给 g_result 时，也不会再把 engine 清成空。
    bool selfCheck = true;  // 程序自身完整性校验是否通过（自保）
    std::vector<Finding> findings;
    std::string error;      // 扫描过程致命错误（若有）
    // ★ 本轮实际检查的文件数（2026-10-10 新增）。自定义扫描/快速扫描用它把
    //   真实计数回传给 GUI —— 界面上那个数字必须是真实计数，不能是常量或估算。
    //   全盘/巡检不填（它们统计口径不同：全盘用累计值，见 ScannedFilesTotal()）。
    long long checkedFiles = 0;

    // ================= ★ P0 引擎归因（2026-10-13）=================
    //  enginesHit    : 本轮**真正行使了判定**的独立引擎 id 列表（去重、按贡献降序）。
    //                  口径 = 权重 > 0 的 finding 所带引擎 —— 也就是"各自认为它恶意的引擎"。
    //                  ★ 这是 P3「独立引擎数 ≥ 2 才处置」闸门的直接输入；
    //                    也是"哪个引擎误报最多"的唯一数据来源（方案 §5.3）。
    //  primaryEngine : 主判引擎 = 累计权重最高的那个。
    //  ★ 与上面的 `engine` 字段**语义完全不同**：`engine` 是"引擎**版本**"
    //    （iocs::ENGINE_VERSION，为兼容既有扩展/GUI 保留，语义不改）。
    std::vector<std::string> enginesHit;
    std::string primaryEngine;

    // ================= ★ 扫描策略报告（2026-11-16）=================
    //  为什么要有：此前"这一轮到底扫了哪些目录、跳过了什么、预算在哪被截断"
    //  只有 guard.log 里一行 `collected N dirs`，界面上完全看不到 ⇒ 用户遇到
    //  "快扫报异常、紧接全盘却正常"这类矛盾时无从判断，只能当成 bug 反馈。
    //  这里把口径摊开：入队 / 实扫 / 预算截断 / 因缓存跳过 / 因增量跳过。
    //  ★ 全部是"本轮"计数，不做跨轮累计（累计数在 status 的 scanned 里）。
    std::string scanPolicy;          // quick / full / full-incremental / custom
    long long dirsQueued  = 0;       // 入队目录数
    long long dirsScanned = 0;       // 实际进入遍历的目录数
    long long dirsBudgetCut = 0;     // 预算耗尽被截断的目录数
    long long filesSkippedCache = 0; // 因命中缓存目录名而整枝跳过
    long long filesSkippedOld = 0;   // 增量模式：因文件时间早于水位而跳过
};

// 全局最新结果（被 HTTP 线程与扫描线程共享）
extern ScanResult g_result;
extern std::mutex g_resultMutex;

// ---------------------------------------------------------------------------
//  ★ P0 引擎归因：RAII 作用域盖章器（2026-10-13）
// ---------------------------------------------------------------------------
//  用法 —— 在产出 finding 的函数/代码块开头写一行：
//
//      static void ScanXXXX(ScanResult& r) {
//          FindingScope _eng(r, sf::EngineId::Behavior);   // ← 就这一行
//          ...
//          r.findings.push_back({"注册表","高",...});       // 不用写引擎名
//      }
//
//  该作用域内**新产生**的 finding，会在离开作用域时自动盖上引擎章。
//
//  ★★ 为什么用 RAII，而不是在 47 处 push_back 里手写引擎名（这是本次最关键的设计取舍）：
//    ① **手写必然漏**，而漏写**不会报错** —— 只会让界面显示空引擎/错引擎，
//       这正是 XIGUA 自由字符串那个失效模式（见 engine_id.h 开头的对标结论）。
//       RAII 的兜底是：漏写 = 该 finding 没被盖章 = engine 为空，可被筛出来。
//    ② RAII **天然覆盖中途 return 与异常路径** —— 手写会在这些路径上漏掉。
//    ③ **可嵌套**：内层先盖章，外层跳过已盖章的（`if empty`），
//       所以一个函数里可以按块分引擎（例：ScanProcesses 里 IOC 表命中 → libsig，
//       形态启发式 → behavior）。
//    ④ 需要更细粒度时，另有两条出口：显式给字段赋值，或 AddFileFinding 的 eng 参数。
//
//  ⚠️ 阈值/纪律：本机制**只写归因字段**，不参与任何判定，不改 score/level/status
//     ⇒ 它对检测行为零影响，因此不需要开关来担保（同行为日志的纪律）。
inline thread_local sf::EngineId sf_curEngine = sf::EngineId::Unknown;

struct FindingScope {
    ScanResult&      r;
    sf::EngineId     prev;
    size_t           n0;

    FindingScope(ScanResult& rr, sf::EngineId e)
        : r(rr), prev(sf_curEngine), n0(rr.findings.size()) {
        sf_curEngine = e;
    }
    ~FindingScope() {
        // ★ 只给"本次作用域内新产生且尚未盖章"的 finding 盖章。
        //   已盖章的不覆盖 —— 这就是嵌套与显式赋值都安全的原因。
        for (size_t i = n0; i < r.findings.size(); ++i) {
            if (r.findings[i].engine.empty()) {
                r.findings[i].engine = sf::EngineIdStr(sf_curEngine);
            }
        }
        sf_curEngine = prev;
    }
    FindingScope(const FindingScope&)            = delete;
    FindingScope& operator=(const FindingScope&) = delete;
};

// 当前作用域引擎的规范 id（空串 = 未标记）。给"构造式"产出点用（如 AddFileFinding）。
inline std::string CurrentEngineId() { return sf::EngineIdStr(sf_curEngine); }

// 执行一次全量扫描并写入 g_result
void RunFullScan();
// ── 扫描策略：增量 / 强制全量（2026-11-16）──────────────────────────
//
// 默认口径：**有水位就走增量**（只扫上次全盘完成之后新增/改动的文件），
// 第一次全盘（没有水位）自然是全量。要强制全量重扫（用户怀疑漏扫、
// 或改了特征库想重新过一遍全部文件）调本函数置一次标志，
// 下一次 RunFullScan 消费掉这个标志后立即复位 —— 不会"一次置位、永久全量"。
void RequestForceFullScan(bool on);
// ── 扫描暂停 / 继续（2026-10-31 新增）────────────────────────────────
//
// 用户痛点：一旦开始扫描就只能等它跑完，界面上没有任何干预入口。
//
// 语义：**不是中止扫描**，而是让扫描线程在检查点原地阻塞。
//   · 检查点插在各 ScanXxx 模块之间 —— 当前模块跑完才生效（最多等一个模块）
//   · 暂停期间 GUI 仍可读进度（扫描线程没退出，g_rescanBusy 保持 true）
//   · Cancel 会同时解除暂停并让扫描提前收尾（已有的结果照常落盘）
//
// ★ 为什么不做"真中止 + 断点续传"：全盘遍历的游标要跨进程持久化，
//   状态机复杂度远超收益；暂停语义已经覆盖 95% 的真实需求（先停一下再继续）。
void SetScanPaused(bool paused);
bool IsScanPaused();

void SetScanCancel(bool cancel);
bool IsScanCancelled();

// 快速清除预扫：只扫进程+文件（清除目标的全部来源），秒级返回
// ⚠️ 会做磁盘遍历（递归 Desktop/Downloads/Temp 等落点）——**只允许「清除前预扫」调用**。
//    定时器请用 RunGuardTick()。
void RunQuickScan();

// 轻量巡检（定时器专用）：进程 + 注入 + 注册表 + 服务 + 计划任务。
// 纯内存 / 注册表读取，**零磁盘遍历**，秒级完成。结果合并进 g_result
// （保留上一轮全盘扫出的「文件」类 finding，不被冲掉）。
void RunGuardTick();

// ---------------------------------------------------------------------------
//  ★ 用户可见的「快速扫描」（2026-10-10 新增，与 RunQuickScan 语义完全不同）
// ---------------------------------------------------------------------------
// 【为什么必须新写而不能复用 RunQuickScan】
//   RunQuickScan 的注释写明「只允许清除前预扫调用」—— 它扫的是**清除目标的来源**，
//   不是给人点的「快速扫描」。直接复用会让用户点的按钮语义与名字不符。
//
// 【口径：按「活跃度 / 落地概率」选文件，而不是「扫得少的全盘」】
//   真实杀软的快速扫描不是缩小范围的全盘，而是换一套选择标准。只查高发热区：
//     ① 内存中正在运行的进程映像
//     ② 持久化面（启动项 / 计划任务 / 服务 / IFEO）
//     ③ 落地高发区目录（%AppData% / %LocalAppData% / %Temp% / 下载 / 桌面 / ProgramData / 盘根）
//     ④ 高发区里「最近修改」的可执行/脚本文件（投递链的时间特征）
//     ⑤ 网络外联与注入
//   ⇒ 不遍历全盘，不读大文件内容 ⇒ 分钟级完成。
//
// 【与全盘扫描的关系】两者共用同一套判定（AddPathFinding / QuickProbe /
//   DeepProbe / hashdb），**区别只在选哪些文件**，不是两套标准。
void RunFastScan();

// ---------------------------------------------------------------------------
//  ★ 自定义扫描（2026-10-10 新增）—— 用户指定文件或目录
// ---------------------------------------------------------------------------
// 【为什么是新功能而不是挪位置】
//   旧版 scanner 只有 RunFullScan / RunQuickScan / RunGuardTick，
//   **没有任何「指定路径」入口** ⇒ GUI 上不可能有「自定义扫描」。
//
// 【语义】
//   path 可以是文件（只判这一个）或目录（递归该目录）。
//   跳过不可读路径与重解析点；单目录预算上限 kCustomDirBudget 防止误粘C:\。
//   返回实际检查的文件数，写进 g_result，供 GUI 显示「本次检查了 N 个文件」。
long long RunCustomScan(const std::string& path);

// ---------------------------------------------------------------------------
//  ★ 供 status 帧使用的运行指标（2026-10-10 新增）
// ---------------------------------------------------------------------------
// 【为什么需要】GUI 总览页要显示「已扫描文件」「守护天数」，但 status 帧里
//   原本**没有任何这两个字段**（BuildResultJson 只拼 status/score/engine/
//   timestamp/selfCheck/hardProof/count/findings/error）⇒ 界面上写了也是空的。
//   这里补两个只读取值器，由 BuildResultJson 调用。
//
// 【守护天数的口径】守护天数 = **服务已连续运行的秒数 / 86400**，
//   不是「安装天数」也不是「上次扫描距今天数」—— 后两者在用户重启服务后会倒退，
//   守护天数倒退是荒谬的。当前没有「服务连续运行多长」的记录，
//   用「本进程启动时刻」作为基准（service.cpp 启动时记 g_svcStartTick）。
long long ScannedFilesTotal();      // 本进程生命周期内累计扫描过的文件数

// 初始化 COM 等（main 启动时调用一次）
void ScannerInit();
void ScannerCleanup();

// P3 主动防御：单文件快速启发式判定（供 WMI 进程创建监听调用）。
// 与全盘文件扫描共享同一套启发式（随机名/落地位置/家族串/PE 静态/签名），
// 返回：0=正常或豁免；1=中危旁证；2=高危（随机名+可疑位置+PE 异常或盘根或家族特征串）。
int QuickProbeExecutable(const std::string& path);

// ---------------------------------------------------------------------------
// ★ 文件判定的完整入口（2026-11-28，R1~R8 规则层）
// ---------------------------------------------------------------------------
// 扫描链（AddPathFinding）与离线验证工具**共用这一个函数** —— 判据只有一份实现，
// 否则"线上跑的"和"回归测的"会静默分叉（本项目历史上最贵的一类 bug）。
//
// 内部按成本分级：先算纯计算证据（结构分/能力组合/位置/命名），三类都不成立就
// 直接返回 level 0，一次 I/O 都不做；成立的那批才付签名/厂商/新鲜度/内容的成本。
//
// 返回 false 表示"这个文件不参与判定"（非可执行类型、自己人、白名单例外）。
struct FileVerdict {
    int         level = 0;   // 0 放行 / 1 旁证 / 2 定罪
    unsigned    rules = 0;   // 命中的规则位图（sf::rules::RuleBit）
    std::string title;
    std::string why;
};
// allowCloud=true 时（仅扫描链传）在深判定阶段查西瓜云端哈希库，命中填 R1/R8；
// 实时链走默认 false —— 它已在 service.cpp 落地捕获处查过云，避免重复烧配额。
bool JudgeFileFull(const std::string& path, FileVerdict* out, bool allowCloud = false);

// ---------------------------------------------------------------------------
//  ★ 深度内容判定（2026-09-24）—— 消除「扫描链路 vs 实时链路」的口径差
// ---------------------------------------------------------------------------
// 【背景 · 虚拟机实战实证】
//   同一个 YouDaoX64.exe：
//     · 全盘扫描链路  → level=2 / 300 分（命中 probe 引擎的家族串 + INNO 特征）
//     · 实时链路      → 只有「1 级旁证：落地高发区，命名正常」
//   两条链路的判定能力**不对等**，实时链路看着文件却认不出来。
//
// 【本函数做什么】
//   直接调用 probe.cpp 的完整内容判定引擎（sf::ScanTargetFile：家族特征串 /
//   PE 结构 / 熵 / 导入表 / 递归解包），把扫描链路的判定能力搬到实时链路。
//
// 【为什么必须限流】
//   完整引擎会读整文件（含解包），比 QuickProbeExecutable 重两个数量级。
//   所以：① 只对可执行/脚本/归档类扩展名跑；② 超过 kDeepProbeMaxBytes 直接跳过
//   （宁可不判，也不让实时线程被一个大文件拖住 —— 那是可被利用的 DoS 面）。
//   调用方还应叠加「文件新鲜度」门（见 IsFreshlyCreated）进一步收窄。
int DeepProbeExecutable(const std::string& path,
                        std::string* outTitle = nullptr,
                        int* outScore = nullptr);

// ---------------------------------------------------------------------------
//  ★ 进程出生卡（2026-09-24）—— 与命令行内容完全无关的通用判据
// ---------------------------------------------------------------------------
// 【为什么需要】银狐载荷的命令行"很干净"（随机名 exe，无参数），所有基于
//   命令行/家族串的特征规则集体失效。必须有一条**不看命令行**的判据：
//     ① 镜像文件有多新（刚落地 5 分钟内就被拉起 = 投递链的典型节奏）
//     ② 有没有有效签名（银狐载荷不可能有 Authenticode 签名）
//     ③ 谁把它拉起来的（脚本宿主 / 解压器 / 邮件客户端 / 浏览器 = 内容解释器）
//   三者组合才判高危 —— 单看任一条都会大面积误伤（用户刚下载的绿软、
//   自解压安装包、无签名的开源工具）。
//
// 返回：0=无结论；1=旁证（只记录）；2=高危（可处置）。
// outReason 回填命中理由（进日志与卡片文案，便于误报回溯）。
//
// ★ corroborationLv（2026-09-24 误报压制新增）——「独立旁证等级」，调用方传入。
//   语义：**在本判据之外**，同一文件已经拿到的判定等级（来自文件启发式
//   QuickProbeExecutable / 内容引擎 DeepProbeExecutable / 行为规则 JudgeProcess），
//   0 表示没有旁证。
//   用途：「父进程是内容解释器」这一条**单独不足以判高危** —— 那个名单里 40 多个
//   宿主全是日常操作的父进程（7z 解压绿软、MSI 安装子程序、python 跑刚 build 的
//   产物、Electron 应用自更新）。改为「解释器父链 + 至少一条独立旁证」才升高危，
//   这是标准的证据叠加原则。详见 scanner.cpp 中 BirthCardLevel 的现场注释。
//   注意：pass-by-value 默认值 0 → 不传参的调用方行为 = 「只看父链，不判高危」，
//   即"更保守"的那一侧，符合"宁可少报也不误杀"的收敛方向。
int BirthCardLevel(const std::string& imagePath,
                   const std::string& parentImagePath,
                   std::string* outReason,
                   int corroborationLv = 0);

// 文件创建时间距今是否不超过 maxAgeSec 秒。
// 取不到创建时间（权限/非 NTFS/异常）时返回 false —— 无结论，不参与判定。
bool IsFreshlyCreated(const std::string& path, uint64_t maxAgeSec);

// 文件是否带可信 Authenticode 签名（进程内缓存，复用扫描链路的判定与缓存）。
// ★ 为什么要对外暴露：实时链路要用它做「无签名」判据。若在 service.cpp 里
//   另写一套验签，就又是一次「同一判据维护两份」——本项目反复踩过的坑
//   （scanner.cpp 的规则三副本就是这么来的）。
bool IsFileSignatureTrusted(const std::string& path);

// ---------------------------------------------------------------------------
//  ★ 版本资源豁免（2026-09-24 误报压制）—— 「无签名但正常」的救命判据
// ---------------------------------------------------------------------------
// 【为什么需要】
//   上一轮加的 5 项通用判据（落地捕获全域化 / 实时内容 probe / 进程出生卡 /
//   持久化面 / 落地→执行升档）都以「无有效签名」为前置条件。但现实是：
//   **绝大多数正常程序没有 Authenticode 签名** —— 绿软、自编译作品、开源工具、
//   家用小软件、Electron 自打包应用。于是"无签名"这一条直接把海量正常程序
//   推到高危档，误报率必然爆掉。
//
// 【本判据】
//   读 PE 的二进制版本资源（VersionInfo，**不加载、不执行**），只要
//   CompanyName / ProductName / FileDescription / OriginalFilename 任一非空、
//   长度 >= 3、不是明显占位串（TODO / Unknown / N/A / 未命名 …）、且含字母或 CJK
//   （排除 "1.0.0.0"、"----" 这类），即视为「正常交付物」。
//
// 【为什么它不放过真载荷】
//   银狐的 stub 载荷是极简壳 —— 版本资源**一个字段都没有**（连语言块都可能缺席）。
//   而正常程序几乎总有一个 ProductName。所以这条判据的鉴别力主要来自
//   「有 / 完全没有」，而不是"内容像不像厂商"。
//
// 【权威来源】与签名判定同源同缓存策略：进程内缓存 + 锁外做 I/O（见 scanner.cpp）。
bool HasVendorInfo(const std::string& path);

// 父进程是否为「用户交互外壳」（explorer.exe / 任务管理器 / 开始菜单 / 搜索）。
// 用途：这类父进程意味着**用户自己双击运行的**（例如从资源管理器点开一个文件），
// 属于明确的人类意图，实时链路不该按"投递链"处置 —— 见 service.cpp 的落地升档门。
bool IsUserInteractiveHost(const std::string& imagePath);

// ---------------------------------------------------------------------------
//  ★ 影子模式（ai_observe）复用的三个只读判据（2026-09-25）
// ---------------------------------------------------------------------------
// 【为什么要把它们导出来】
//   AI 引擎的 48 维特征里，第 3 维（文件名随机）/ 第 41 维（ADS）/
//   第 36~37 维（落地新鲜度）分别对应 scanner.cpp 内部**已经存在**的三条判据。
//   若在影子模式里另写一份，就又是一次「同一判据维护两份」—— 本项目反复
//   踩过的坑（规则库三副本 / gui.html 四副本 / IsFileSignatureTrusted 的教训：
//   扫描链路与实时链路口径不一致，同一个 YouDaoX64.exe 一边判 2 级一边判 1 级）。
//   所以这里只做**薄封装**：内部三个 static 函数原封不动，只导出语义相同的入口。
//
// ⚠️ 这三个都会**碰文件系统**（CreateFileA / GetFileInformationByHandle /
//    FindFirstStreamW）。它们是给影子模式的**异步观测线程**用的，
//   绝不允许出现在实时拦截的同步路径上 —— 那条路径有明确的延迟预算
//    （这也正是 BuildFeatures 做成纯函数、把 I/O 全部推给调用方的原因）。
//
// ⚠️ 返回「无结论」与返回「false」含义不同。尤其 FileCreatedAgeSec 的 -1，
//    调用方必须原样传给 FeatureInput.createdAtAgeSec（它接受 -1 = 未知），
//    不要自己折算成 0 —— 那会把"读不到时间"伪装成"刚刚创建"，
//    凭空给可疑度加分（本项目在 prebackup 的 10 分钟保护期上踩过一次同类坑）。

// 文件名是否「短随机名」——与 QuickProbeExecutable / IsSuspExe 内部**同一条判据**。
// 传完整路径或裸文件名都可以（内部取 basename）。
// 语义：去掉 .exe 后长度 5~9、全字母数字、且**数字穿插在字母中间**
//       （即某个数字后面还有字母）。
//   命中：mR1R73Ho / 8t89la / o3M07I1
//   不命中：YouDaoX64 / vcruntime140 / python39（数字是尾缀版本号，属正常命名）
//       —— spoolsv / conhost / msedge（纯小写系统名）也不命中。
// 注意：**纯字母**的随机名（sDhCOy / lTJIjejz）单看文件名无法与正常词区分，
// 由 IsSuspExe 的「父目录随机名」规则兜底；本函数不负责那一条。
bool IsShortRandomFileName(const std::string& pathOrName);

// 文件是否由「可信发布者」签名（Authenticode，缓存结果）。用于区分正经厂商安装器
// 与无签名的恶意安装包 —— 名字正常与否不作数，有没有可信签名才是关键判据。
// 2026-09-27 由 static 提升为导出：落地捕获的自动送检触发需要复用同一套签名判定，
// 不能各写一份（否则"可信签名"的口径会悄悄漂移）。
bool SigTrustedCached(const std::string& path);

// 文件是否带**可疑** NTFS 备用数据流（ADS）。
// 已排除系统与常见软件合法使用的流（Zone.Identifier 来源标记 / WriteData /
// Encryptable 的 EFS 标记 / Office 的 SummaryInformation 与 GUID 流 /
// SmartScreen …），所以返回 true 就是真·可疑流，可直接当证据用。
// 内部返回的是可疑流名（宽字符），这里只暴露"有没有"——影子模式的特征是 bool。
bool FileHasSuspiciousAds(const std::string& path);

// 文件创建时间距今的秒数。**取不到返回 -1**（无结论）。
// 时钟回拨 / 时间戳落在未来 → 返回 0（当作"极新"：攻击者能改时间戳，
// 但改不出"未来"）。与 IsFreshlyCreated 共用同一个 FileCreationMs，
// 所以「新」的定义不会在两处漂移。
long long FileCreatedAgeSec(const std::string& path);

// 大小写不敏感子串查找（ASCII）
bool ci_contains(const std::string& hay, const std::string& needle);
bool ci_ends_with(const std::string& str, const std::string& suffix);
std::string to_lower(const std::string& s);

// ★ 2026-10-24：扫描进度写盘心跳（服务端看门狗用）—— 见 scanner.cpp 的 WriteScanProgress。
//   tick = 最后一次成功写进度的 GetTickCount64；kind = 那一帧的扫描种类。
extern std::atomic<unsigned long long> g_scanProgressTick;   // ULONGLONG 的可移植写法（本头文件不引 windows.h）
extern std::string              g_scanProgressKind;

// ★ 2026-10-24：扫描进度写盘（服务端看门狗也要能补收尾帧，故对外暴露）。
void WriteScanProgress(const char* phase, long long done, const std::string& current,
                       const char* kind = "full");
std::string ScanProgressKind();
