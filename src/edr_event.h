// edr_event.h —— EDR 统一事件模型（2026-10-31）
//
// 【为什么要有这个文件】
//   改造前，实时链路上有 8 个互不相干的事件源，各自定义结构、各自找地方消费：
//     etwproc（进程）/ netwatch（网络）/ iowatch（文件）/ auditapi（API）
//     / packscan（压缩包）/ sandbox（沙箱结论）/ trace / aiobserve
//   结果就是「流过即弃」——判定完只剩一行"已隔离某文件"，
//   事后问"这个文件哪来的、谁写的、还碰过什么"，答不出来。
//
// 【改造目标】
//   所有采集器只调一个 entry：sf::edr::Publish(Event)。
//   由账本统一留存、统一分发到引擎、统一仲裁、统一处置。
//   同时「判定结论」「处置动作」本身也作为事件回到账本 —— 这样才是闭环。
//
// 【与西瓜 EDR 的对照】
//   西瓜是 DetectionRule / MatchPattern / ResponseAction / DetectionResult 四件套，
//   核心是「规则自带处置授权 + matched_detail 可解释」。
//   我们的 Event/Incident 直接承载这两个能力：
//     · Incident.action  —— 处置档位（Log/Notify/Terminate/Block）由规则决定，不硬编码
//     · Incident.detail  —— 命中详情（就是行为链里"为什么红"的那句话）
//
// 【接入方式（增量，不动现有逻辑）】
//   在 etwproc 的 sink、netwatch 的 sink、落地捕获等处各加一行 Publish(...)。
//   第一版只记账、不分发，行为与改造前完全一致；确认账本正确后再接判定。
#pragma once

#include <cstdint>
#include <deque>
#include <functional>
#include <mutex>
#include <string>
#include <vector>

namespace sf {
namespace edr {

// 事件种类。命名按「主体对客体做了什么」，
// 不按「哪个模块抓的」——后者放进 Event::source，只用于诊断。
enum class Kind : uint8_t {
    ProcStart = 0,   // 进程创建
    ProcExit,        // 进程退出
    FileWrite,       // 写文件（高频，默认不进判定）
    FileLand,        // 文件落地完成（低频、关键，进判定）
    NetConnect,      // 网络连接
    RegSet,          // 注册表写入
    ImageLoad,       // 模块加载（DLL 侧载）
    ApiCall,         // 驱动侧 API 审计
    SandboxVerdict,  // 沙箱结论（判定源，也是事件源）
    ScanVerdict,     // 扫描结论
    ActionTaken,     // 已处置（结束进程/隔离/回滚）
};

// 处置档位。落在这里而不是硬编码 if(lv>=2) 的原因见 Incident::action。
enum class Disposition : uint8_t {
    Log = 0,   // 仅记录
    Notify,    // 告知用户
    Terminate, // 结束进程
    Block,     // 拦截（落地隔离/驱动阻断）
};

const char* KindName(Kind k);
const char* DispositionName(Disposition d);

// 一条事件。字段刻意保持扁平：所有采集器都能填，不需要各自的扩展类型。
struct Event {
    uint64_t atMs = 0;          // 单调时钟毫秒（与全系统同口径）
    Kind kind = Kind::ProcStart;

    // 主体
    uint32_t pid = 0;
    uint32_t ppid = 0;          // 取不到为 0
    std::string image;          // 映像名/路径（可能只有文件名）
    std::string cmdline;

    // 客体：文件路径 / 域名:端口 / 注册表键 / API 名
    std::string target;

    // 归属的告警实例（空 = 尚未归属，账本会尝试按 pid+时间窗自动归属）
    std::string incident;

    // 诊断：哪个采集器产生（"etwproc" / "iowatch" / "netwatch" ...）
    // 只用于排查，不参与任何判定 —— 判定必须与来源无关。
    const char* source = "";
};

// 一次告警实例（对应西瓜的 "报告"）。
// 为什么需要它：没有实例标识，事后只能从几千条日志里近似搜索；
// 有了 code，"查看行为链"就变成一次精确查询。
struct Incident {
    std::string code;          // 例：AL-20261031-0007
    uint64_t atMs = 0;
    uint32_t pid = 0;
    uint32_t ppid = 0;
    std::string image;
    std::string cmdline;

    std::string threat;        // 威胁名（ML.Ransom / 行为规则名 / 特征库名）
    std::string technique;     // ATT&CK 技术编号（如 T1059），可为空
    std::string detail;        // 命中详情（行为链里"为什么是它"）
    int level = 0;             // 0=记录 1=可疑 2=高危
    Disposition action = Disposition::Log;

    // 该实例的行为时间线（相对 atMs 的毫秒），由账本自动收集
    std::vector<Event> timeline;

    /* ===== ★ 2026-11-17 案卷多维化 =====
       背景：此前一个案卷=一条规则的结论（`if (lv>=2) OpenIncident`），
       界面上看到的是"30 条各不相关的单点记录"，而不是"一条攻击链"。
       行业里 incident 都是**多个 alert 关联后的产物**，所以这里把证据面显式记下来：
         · evidence   每条证据一行（引擎:规则(档位) 依据）
         · stages     覆盖到的 ATT&CK 阶段（去重，未映射的技术不计入）
         · engineCount 投过票的**独立引擎数**（同一引擎多条规则只算 1）
       这三个字段是"这条案卷配不配叫一条链"的依据，也是后续关联升格的输入。 */
    std::vector<std::string> evidence;
    std::vector<std::string> stages;
    int engineCount = 0;
};

// ── 唯一入口 ────────────────────────────────────────────────────────────
// 所有采集器都调它。线程安全；内部不做任何耗时操作（不读盘、不判定）。
void Publish(const Event& ev);

// ── 账本查询 ────────────────────────────────────────────────────────────
// 最近 N 条事件（按时间升序），用于行为图 / 排障。
std::vector<Event> RecentEvents(size_t n);

// 最近的告警实例（最多 n 个，按时间降序）。
std::vector<Incident> RecentIncidents(size_t n);

// 按 code 取单个实例（找不到返回空 code）。
Incident FindIncident(const std::string& code);

// 行为链 JSON：{ ok, code, timeline:[{rel, kind, pid, ppid, image, target, source}] }
// 相对毫秒便于前端直接画时间轴。
std::string BuildIncidentJson(const std::string& code);

// 全局事件流 JSON：{ ok, events:[...], stats:{total,dropped} }
std::string BuildGraphJson(int limit);

// 告警实例列表 JSON（消息中心左栏用）：{ ok, incidents:[{code,atMs,pid,image,threat,level,action,events}] }
std::string BuildIncidentsJson(size_t n);

// 登记一个告警实例（判定层命中后调用）。
// 返回生成的 code；后续 Publish 的事件若同 pid 且在时间窗内会自动挂到它下面。
std::string OpenIncident(const Incident& inc);

// ── 高频事件闸门 ────────────────────────────────────────────────────────
// 「这个 pid 现在有没有在时间窗内的案卷」。
//
// 【为什么采集器必须先问这一句】
//   文件落地 / 网络外联 / 注册表写入的**全量频率是每秒几百到几千条**，
//   而账本容量只有 3000 条 —— 无脑全publish，账本会在几秒内被良性进程的
//   噪音冲干净，"查这个样本还碰过什么"就无从查起，且白烧 CPU。
//   所以口径定为：**只记案卷期内的事件**。
//     · 无事发生时：恒返 false，采集器一行都不写（成本 = 一次原子读）
//     · 有案卷时：该 pid 的后续动作全部进时间线 —— 这才是行为链要的东西
//   ★ 这也顺带解决了「事件先发生、判定后成立」的另一半：
//     判定就发生在 ProcStart 那一拍，之后落地的文件/发的包天然在案卷之后。
//   ★ 不返「该 pid 是否曾有过案卷」—— 过期案卷不算，否则一个跑完的进程
//     会永远让闸门开着。
bool WantsEvents(uint32_t pid);

// 把一次处置结果写回账本（ActionTaken），让"我处理过了"本身也留痕。
void RecordAction(const std::string& code, Disposition action, const std::string& detail);

// ── 实时推送（2026-11-15）───────────────────────────────────────────────
// 【为什么要回调，而不是账本直接往管道写】
//   edr 模块不认识 service.cpp 的订阅表与命名管道。反过来依赖会让账本
//   无法单独自测（--edr-selftest 就不需要起服务），也会把"记账"和
//   "传话"两件事焊死。所以只留一个出口：service 启动时注册，账本只管叫。
//
// 【不注册就等于没这功能】没注册 = 纯记账，Publish 行为与改造前逐位一致。
//   这条是刻意的：万一推送这条路出问题，删掉注册那一行即可完全回退。
//
// 【节流】sink 的调用方（service）会先判断有没有订阅者。无人订阅时
//   （界面没开、只装了扩展）这里一分钱不花 —— 空闲态 CPU 占用为 0，
//   这是"实时"和"低占用"能同时成立的原因：不靠定时器，靠事件本身。
void SetSink(std::function<void(const std::string&)> fn);

// 自测：不依赖任何外部状态，返回失败项数（0 = 全通过）。
int SelfTest();

} // namespace edr
} // namespace sf
