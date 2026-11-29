// edr_attack.h —— 规则 tag → ATT&CK 技术编号映射（2026-11-15）
//
// 【为什么单独一个文件】
//   edr_pipeline.cpp 的注释写着「不在这里判定」—— 账本只负责收/归属/出。
//   把「这条规则对应哪个 ATT&CK 技术」塞进账本，等于让账本认识业务规则，
//   以后改一条规则就得动账本。所以单独放这里，账本只收一个字符串。
//
// 【为什么是映射表而不是让规则库自带 T 号】
//   规则库 behavior_rules.txt 现在一行五段 `H|level|tag|needle|原因`，
//   再加一段就等于改格式，而规则库是**可热更新**的（线上用户手里也有旧格式）——
//   格式一改，旧库要么加载失败、要么多出一段垃圾字段。
//   所以：**规则库格式不动**，技术编号按 tag 在此映射。
//   代价是同一 tag 下的细分技术无法区分（例如 killsav 的「关防护」与「杀进程」
//   都是 T1562），这对「案卷上显示一个分类标签」已经完全够用。
//
// 【口径：能确定的才写，不确定的返回空串】
//   返回空串时前端不显示技术编号 —— 显示一个错的编号，比不显示更糟：
//   它会让人以为这条告警属于某类攻击，从而按错误的剧本去排查。
#pragma once

#include <string>

namespace sf {
namespace edr {

// 查 tag 对应的 ATT&CK 技术编号（形如 "T1562.001"）。
// 未收录的 tag 返回空串（不是 "T0000" 这种假值）。
const char* TechniqueForTag(const std::string& tag);

/* 技术编号 → ATT&CK 阶段（中文短名）。案卷用它统计"这条链跨了几个阶段"。
   未映射的技术返回空串（宁缺勿错：空的表示"没归类"，不是"没有阶段"）。 */
const char* TechniqueStage(const std::string& technique);

// 技术编号的英文短名，用于 GUI 悬停提示（形如 "Impair Defenses"）。
// 未收录返回空串。
const char* TechniqueName(const std::string& technique);

// 自测：不依赖外部状态。返回失败项数（0 = 全通过）。
int AttackSelfTest();

} // namespace edr
} // namespace sf
