// finding_opinion.cpp —— 见 finding_opinion.h 的说明（唯一实现，可单测）
#include "finding_opinion.h"

namespace sf {

int LevelOfSeverity(const std::string& sev) {
    if (sev == "高") return 2;
    if (sev == "中") return 1;
    return 0;
}

const char* SeverityOfLevel(int lv) {
    return lv >= 2 ? "高" : (lv == 1 ? "中" : "低");
}

arb::Opinion OpinionOfFinding(const Finding& f) {
    arb::Opinion o;
    o.engine = f.engine;
    o.level  = LevelOfSeverity(f.severity);
    // 分数的两个来源：权重有值就用权重，否则给一个档位默认值。
    // ★ 不用 std::min —— windows.h 的 min 宏会打架（踩过）。
    o.score  = f.weight > 0 ? (f.weight > 100 ? 100 : f.weight)
                            : (o.level >= 2 ? 90 : 60);

    // ---- 特征库族 = 铁证（字节 / 家族串同一性）----
    // ★★ 2026-10-18：`localmal` **已恢复为铁证**（此前一版刻意降级，见下）。
    //   【降级的原因（当时实测）】本地恶意库是本机"自动入库 + 人工管理"出来的，
    //     本机实测 69 条里有 59 条是 Git 工具（base64.exe / basename.exe / dd.exe…），
    //     全是当年随机名落地启发式造成的误条目。
    //   【为什么现在能提回来】① 入库门槛已修（localmal_policy：只特征库族/沙箱强证据
    //     入库）⇒ 不再新增脏条目；② 存量脏数据已清（69 → 10，剩 10 条是文件已不存在的
    //     僵尸条目，永不命中）；③ "撤销后又被咬住"的死循环来源随①一起消失。
    //   【纪律】两处必须同口径：本文件与 service.cpp 的 `op.hard = hashHit;` 一起改。
    //     一条链算铁证、一条不算，就是本项目最忌讳的"同一判据两套口径"。
    o.hard   = (f.engine == "hash" || f.engine == "localmal" ||
                f.engine == "libsig" || f.engine == "cloud");

    // ---- ★★ 模型硬阈值可以单独定案（2026-10-18 修复回归）----
    //  【踩到的坑】Melix（西瓜杀毒授权的 HSTREE01 树集成，2568 维 EMBER V3）
    //    盖章是 EngineId::Ai ⇒ engine="ai"，不在上面的 hard 名单里；而 Finding
    //    没有 solo 字段 ⇒ 独立引擎数恒为 1 ⇒ 撞上"单引擎最多 1 档"规则，
    //    它 ≥97% 报的「高」被**静默压成「中」**。等于把 AI 的硬处置阈值废掉。
    //    而且它编译通过、回归全过、日志无异常 —— 是最难发现的那种改坏。
    //
    //  【为什么这不是"放宽"，而是恢复原有强度】
    //    Melix 的输出本身就是**概率 + 官方建议阈值**（hard_block 0.97 /
    //    soft_review 0.85），并且它已经在 `MelixProbeFile` 里把两个阈值分成了
    //    两档**命名**：
    //        ≥97%   → "ML.<类>"         ← 达到硬处置阈值
    //        85~97% → "HEUR.ML.<类>"    ← 名字里带 HEUR.，本来就只记录
    //    ⇒ 用**名字前缀**区分：`ML.` 开头的才给 solo。判的是"模型自己认为过了
    //      硬阈值"，不是"我们觉得 AI 该说了算"；85~97% 那档照样只能到 1 档。
    //
    //  【注意前缀匹配的写法】用 rfind("ML.", 0) == 0 判"以 ML. 开头"，
    //    不能写成 find("ML.") == 0 之外的模糊匹配 —— "HEUR.ML.Ransom" 里
    //    同样含 "ML."，一旦写成 contains 就会把只记录那档也放开。
    o.solo   = (f.engine == "ai" && f.name.rfind("ML.", 0) == 0);

    o.tag    = f.name.empty() ? f.title : f.name;
    o.why    = f.detail;
    return o;
}

}  // namespace sf
