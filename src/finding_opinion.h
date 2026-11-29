#pragma once
// ===========================================================================
//  finding_opinion.h —— 「一条扫描发现 → 一条引擎意见」的**唯一实现**
// ---------------------------------------------------------------------------
//  2026-10-18 新建。抽出来的原因很具体：
//
//  【为什么不能留成 scanner.cpp 里的内联代码】
//    它原本是 `ArbitrateFindings()` 循环体里的一段就地构造。而这段构造决定了
//    **每一条 finding 在仲裁里有多大的话语权**（hard / solo / authority 三面旗），
//    恰恰是"等级被谁抬高、被谁压下去"的全部来源。
//    留在 static 函数里 ⇒ 无法被单独验证 ⇒ 上一轮把 Melix（西瓜杀毒授权的
//    HSTREE01）≥97% 的硬处置阈值静默压成「中」，编译 0 error、回归全过、
//    日志也没报错，**没有任何一处能发现它**。
//    抽成独立翻译单元后，`tools/_arbscan.cpp` 可以直接构造 Finding 断言结论。
//
//  【纪律】
//    · 这里只做"翻译"（Finding 的字段 → Opinion 的字段），**不做任何仲裁判断**；
//      定档永远只在 sf::arb::Arbitrate 里发生。
//    · 新增任何"某引擎可以单独定案"的口径，必须在这里写清楚**凭什么**，
//      并且到 `tools/_arbscan.cpp` 补一条用例 —— 否则就是又一次没人能证伪的放宽。
// ===========================================================================

#include "engine_opinion.h"
#include "scanner.h"

#include <string>

namespace sf {

// severity 字符串（高/中/低）与仲裁档位（2/1/0）的互转。
// 两个方向都放在这里，是为了让"档位↔严重度"只有一张映射表。
int         LevelOfSeverity(const std::string& sev);
const char* SeverityOfLevel(int lv);

// ★ 核心：把一条 Finding 翻译成一条引擎意见。
//    填齐 6 个决定话语权的字段：engine / level / score / hard / solo / tag。
arb::Opinion OpinionOfFinding(const Finding& f);

}  // namespace sf
