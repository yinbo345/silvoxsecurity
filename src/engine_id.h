#pragma once
// ===========================================================================
//  ★★★ 引擎身份（Engine Identity）—— 全工程唯一来源  ★★★
// ---------------------------------------------------------------------------
//  2026-10-13 新建。目的：**让每一条检出都能说清"是哪个引擎判的"**。
//
//  【为什么要有这个文件，而不是各处直接写字符串】
//    对标结论（docs/multi-engine-attribution-plan.md §二）：西瓜杀毒用自由字符串
//    记"哪一层判的"（`signature_status` 里塞 `Hash Blacklisted`、实时侧 `source` 塞
//    `AVIC`），**两条通道命名还不统一**。它的后果不是"不够优雅"，而是：
//      · 拼错一个字母**不报错**，界面上就静默显示一个不存在的引擎名；
//      · 没有一个共同的引擎 ID ⇒ **永远无法统计"哪个引擎误报最多"**。
//    ⇒ 我们一次做对：**枚举只在这一处定义，任何地方禁止手写引擎名。**
//      （这正是铁律「命中才留痕 = 不可证伪」的同一类问题：归因必须可复核。）
//
//  【EngineId ↔ 三段身份】一处定义三件事，任何一处漏了都会编译期或运行期暴露：
//    ① 规范 id（ASCII，用于日志 / 上报 / JSON / 统计）—— `EngineIdStr()`
//    ② 中文显示名（给人看，界面上**永远显示中文**，不把英文 id 甩给用户）
//                                                    —— `EngineIdName()`
//    ③ 检出名前缀（`ML.` / `HEUR.` / 空）—— `EngineReportPrefix()`
//
//  【检出名前缀的由来】银泊的要求原话：「要告诉用户是怎么报的毒」。
//    业界格式：`<检出方式>.<类型>.<平台>.<家族>`，例如
//      `Trojan.Win32.Xigua`      ← 无前缀 = 特征库命中（概率最高的一档）
//      `HEUR.Behavior.Win32.KillAV` ← 启发式/行为规则
//      `ML.Trojan.Win32.Stealer`    ← 模型检出
//    前缀的作用是**让用户一眼知道可信度**（特征库命中 ≈ 确凿；只有行为规则命中 ≈ 需确认），
//    而"前缀取哪个"完全由引擎决定 ⇒ 所以它属于引擎身份的一部分，放在这里。
//
//  【归因粒度约定：什么算"特征库"，什么算"行为引擎"】
//    这是本文件唯一需要判断的地方，规则写死如下，避免各处各自解释：
//      · 判据来自 **IOC 数据表**（已知载荷名 / 可疑路径片段 / 家族特征串 /
//        已知 C2 / 标记文件名）⇒ `libsig`（特征库）
//      · 判据来自 **形态 / 结构 / 时序启发式**（随机名、双后缀、可写目录落地、
//        侧加载、注入、启动项、策略劫持、ADS 隐藏…）⇒ `behavior`（行为引擎）
//      · 判据是 **字节同一性**（哈希与库中样本逐字节一致）⇒ `hash`（特征库·哈希）
//    为什么这样分而不是更细：这三类的**误报性质完全不同** ——
//    IOC 命中误报≈0；形态启发式会**系统性**误报（同一条规则打一片）；
//    哈希命中又是 0。用户从引擎名就能判断该不该点"撤销"。
//    （更细的拆分——把 PE 结构启发式单列一个引擎——留待 P1，届时只需在此加一行。）
// ---------------------------------------------------------------------------

#include <string>
#include <vector>
#include <algorithm>
#include <utility>

namespace sf {

// ★ 枚举值必须从 `Unknown = 0` 起**连续递增**（不跳号、不显式赋值）。
//   理由：`engine_id_test` 按**数值遍历** [0, (int)EngineId::GuardCheck] 做完整性校验
//   （每个值都要有 id、中文名、可反解且互不重复）。这样"加了枚举却忘了加名字"
//   会在测试里立刻暴露，而不是等界面上显示一行空白。**新增引擎请追加在末尾。**
enum class EngineId : int {
    Unknown = 0,   // 未标记：**不是**一个引擎，而是"这条 finding 忘了盖引擎章"

    // ---- 特征库族（判据 = 已知恶意知识库，误报率极低）----
    Hash,          // 特征库 · 哈希        —— hashdb / pehash / sfdb（字节同一性）
    LibSig,        // 特征库 · 家族特征串  —— iocs.h 的 IOC 表（载荷名/路径片段/家族串/C2/标记文件）
    LocalMal,      // 本地恶意库           —— mod_sfdb（含 GUI 管理的本地样本库）
    Cloud,         // 云端库 / 云端信誉     —— mod_lib + 云库（slug 8c41d7a2e6b35f90）

    // ---- 启发式族（判据 = 形态/结构/时序，会系统性误报）----
    Behavior,      // 行为引擎             —— behavior.cpp 规则表 + scanner.cpp 的形态判据
    Ai,            // AI 模型              —— SFM1 / Melix（EMBER V3 2568 维 + 树集成）

    // ---- 事件源族（只"入队"，自己不产结论；填在"由它触发的判定"上）----
    Iowatch,       // 文件落点监控         —— iowatch.cpp
    Etw,           // ETW 事件             —— etw.cpp / etwproc.cpp
    AuditApi,      // 内核审计回调         —— auditapi.cpp
    Netwatch,      // 网络外联监控         —— netwatch.cpp
    PackScan,      // 压缩包检测           —— packscan.cpp（解包后递归判定）

    // ---- 重量级/处置族 ----
    Sandbox,       // 沙箱分析             —— sandbox.cpp（真跑，最贵最准）
    Rollback,      // 回滚引擎             —— rollback.cpp（勒索回滚）
    Boot,          // 引导防护             —— bootguard.cpp（MBR）
    Driver,        // 内核驱动             —— driverlink.cpp + driver/（v4 回调 + 数据面）
    GuardCheck,    // 自保 / 完整性校验     —— guardcheck.cpp
};

// ---- 规范 id（ASCII）------------------------------------------------------
//  空串 = 未标记。**故意返回空串而不是 "unknown"**：这样"忘盖章"在日志/JSON 里
//  表现为字段缺失（可被脚本一眼筛出来），而不是伪装成一个叫 unknown 的正常引擎。
inline const char* EngineIdStr(EngineId e) {
    switch (e) {
        case EngineId::Hash:       return "hash";
        case EngineId::LibSig:     return "libsig";
        case EngineId::LocalMal:   return "localmal";
        case EngineId::Cloud:      return "cloud";
        case EngineId::Behavior:   return "behavior";
        case EngineId::Ai:         return "ai";
        case EngineId::Iowatch:    return "iowatch";
        case EngineId::Etw:        return "etw";
        case EngineId::AuditApi:   return "auditapi";
        case EngineId::Netwatch:   return "netwatch";
        case EngineId::PackScan:   return "packscan";
        case EngineId::Sandbox:    return "sandbox";
        case EngineId::Rollback:   return "rollback";
        case EngineId::Boot:       return "boot";
        case EngineId::Driver:     return "driver";
        case EngineId::GuardCheck: return "guardcheck";
        default:                   return "";
    }
}

// ---- 中文显示名（界面**只**用这个，禁止把 id 直接展示给用户）-------------
inline const char* EngineIdName(EngineId e) {
    switch (e) {
        case EngineId::Hash:       return "特征库·哈希";
        case EngineId::LibSig:     return "特征库";
        case EngineId::LocalMal:   return "本地恶意库";
        case EngineId::Cloud:      return "云端库";
        case EngineId::Behavior:   return "行为引擎";
        case EngineId::Ai:         return "AI 模型";
        case EngineId::Iowatch:    return "文件落点监控";
        case EngineId::Etw:        return "ETW 事件";
        case EngineId::AuditApi:   return "内核审计";
        case EngineId::Netwatch:   return "网络监控";
        case EngineId::PackScan:   return "压缩包检测";
        case EngineId::Sandbox:    return "沙箱分析";
        case EngineId::Rollback:   return "回滚引擎";
        case EngineId::Boot:       return "引导防护";
        case EngineId::Driver:     return "内核驱动";
        case EngineId::GuardCheck: return "自保校验";
        default:                   return "未标记";
    }
}

// ---- 检出名前缀 -----------------------------------------------------------
//  返回 "" 表示"特征是确凿的，不加限定前缀"（特征库命中）。
inline const char* EngineReportPrefix(EngineId e) {
    switch (e) {
        case EngineId::Ai:       return "ML.";    // 模型检出
        case EngineId::Behavior: return "HEUR.";  // 启发式 / 行为规则
        case EngineId::Sandbox:  return "SBOX.";  // 沙箱实测
        case EngineId::Cloud:    return "CLOUD."; // 云端库
        default:                 return "";       // 特征库族：确凿，不加前缀
    }
}

// id 字符串 → 枚举（解析日志 / 上报回放用）。无法识别 ⇒ Unknown。
inline EngineId EngineIdFromStr(const std::string& s) {
    if (s == "hash")       return EngineId::Hash;
    if (s == "libsig")     return EngineId::LibSig;
    if (s == "localmal")   return EngineId::LocalMal;
    if (s == "cloud")      return EngineId::Cloud;
    if (s == "behavior")   return EngineId::Behavior;
    if (s == "ai")         return EngineId::Ai;
    if (s == "iowatch")    return EngineId::Iowatch;
    if (s == "etw")        return EngineId::Etw;
    if (s == "auditapi")   return EngineId::AuditApi;
    if (s == "netwatch")   return EngineId::Netwatch;
    if (s == "packscan")   return EngineId::PackScan;
    if (s == "sandbox")    return EngineId::Sandbox;
    if (s == "rollback")   return EngineId::Rollback;
    if (s == "boot")       return EngineId::Boot;
    if (s == "driver")     return EngineId::Driver;
    if (s == "guardcheck") return EngineId::GuardCheck;
    return EngineId::Unknown;
}

// 已标记？（空 engine 字段 = 未标记）
inline bool EngineIdMarked(const std::string& id) { return !id.empty(); }

// 中文显示名（直接吃 Finding.engine 里的 id 字符串 —— 展示层最常用的一路）
inline std::string EngineNameOfId(const std::string& id) {
    return EngineIdName(EngineIdFromStr(id));
}

// ---- 多引擎并列显示 -------------------------------------------------------
//  「行为引擎 + 特征库」——★ 多引擎命中**必须全列**，不能只显示第一个：
//  "两个彼此独立的引擎同时命中"本身就是提高可信度的信息（见方案 §5.2）。
//  入参是引擎 id 列表（已去重、已排好序），出参是给人看的中文串。
inline std::string EngineListDisplay(const std::vector<std::string>& ids) {
    std::string out;
    for (const auto& id : ids) {
        if (id.empty()) continue;                 // 未标记的不并列
        const std::string nm = EngineNameOfId(id);
        if (nm.empty() || nm == "未标记") continue;
        if (!out.empty()) out += " + ";
        out += nm;
    }
    return out;
}

// ---- 独立引擎汇总（P0 归因的核心算法，被 scanner.cpp 与单元测试共用）--------
//  入参 hits = 每条 finding 的 (engine id, weight)，**按 findings 原序**。
//  出参 outList  = enginesHit（去重、累计权重降序、并列按 id 字典序）
//       outPrimary = primaryEngine（列表首个；无有效命中则为空串）
//
//  ★★ 为什么"权重 ≤ 0 不参与"是这里的**决定性规则**：
//    权重 0 的条目是旁证、或被「同 category+title 只算一次」去重掉的重复项 ——
//    它们**没有行使判定**。若把它们算成"这个引擎认为它恶意"，会虚增独立引擎数，
//    而独立引擎数正是 P3「≥2 才处置」闸门的输入 ⇒ 虚增 = 闸门失效。
//    （"多引擎"最容易做错的地方：把"有输出"当成"有一票"。）
//
//  ★ 为什么并列时按 **id 字典序** 而不是出现顺序：同一份输入必须得到同一个结论。
//    用插入序/哈希序会让同一批 finding 在不同运行下报出不同的主判引擎 —— 那就不可复核了。
inline void AggregateEngineHits(const std::vector<std::pair<std::string, int>>& hits,
                                std::vector<std::string>* outList,
                                std::string* outPrimary) {
    if (outList)    outList->clear();
    if (outPrimary) outPrimary->clear();

    std::vector<std::pair<std::string, int>> wsum;   // (engine id, 累计权重)
    for (const auto& h : hits) {
        if (h.first.empty()) continue;               // 未标记：不是引擎，不参与
        if (h.second <= 0)   continue;               // 旁证/重复项：没有行使判定
        bool found = false;
        for (auto& kv : wsum) {
            if (kv.first == h.first) { kv.second += h.second; found = true; break; }
        }
        if (!found) wsum.push_back(h);
    }

    std::sort(wsum.begin(), wsum.end(),
              [](const std::pair<std::string, int>& a, const std::pair<std::string, int>& b) {
                  if (a.second != b.second) return a.second > b.second;   // 累计权重降序
                  return a.first < b.first;                               // 并列：字典序（稳定）
              });

    if (outList) {
        for (const auto& kv : wsum) outList->push_back(kv.first);
    }
    if (outPrimary && !wsum.empty()) *outPrimary = wsum.front().first;
}

} // namespace sf
