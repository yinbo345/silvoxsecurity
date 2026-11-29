// file_rules.h — 文件判定规则层（R1~R8）
//
// ===========================================================================
//  【为什么要有这一层】
// ===========================================================================
//  2026-11-27 之前，判定散在 AddPathFinding / QuickProbeExecutable 的两百多行
//  if 里，口径是「随机名 + 可疑位置 + PE 形态」——**随机名是必要条件**。
//  这条口径有两个致命问题：
//    · 漏：银狐后来改用正常命名（YouDaoX64.exe 这类白利用宿主），直接隐形；
//    · 误：正常软件里叫 mfc80u.dll / lsm2bin.exe 的一大把，随机名判据收不住。
//  银泊的定调是**改规则**（不是加签名门、不是提高阈值）。
//
//  参照西瓜（XIGUASecurity）的三类判据 —— 行为 API 计数 / 家族唯一字符串 /
//  加壳特征 —— 没有一条看文件名。本层就是把这套思路落成一条可审的链路：
//
//     证据（Evidence） → 规则（R1..R8） → 定档（Verdict）
//
//  **证据与定罪分开**，是为了让「哪条规则把谁判了」永远能答上来。
//  每次判定都会带上命中的规则位图与证据链，日志、弹窗、UI 详情共用同一份措辞。
//
// ===========================================================================
//  【八条规则的定位】
// ===========================================================================
//  R1 已知恶意哈希     —— 特征库 / 云查命中。铁证，不需要旁证。
//  R2 PE 结构异常      —— 加壳、EP 不在代码段、无导入表、伪随机段名…
//                         攻击者要过这一关必须写一个真的加载器。
//  R3 能力画像         —— 导入表按用途分类后的**组合**（注入+联网=远控…）。
//                         单类不计分：notepad 都有「反调试+监视+提权」。
//  R4 无签名+无厂商+新落地 —— 三个"必须付成本"的条件同时成立。
//                         单独一条不足，且**永不单独定罪**。
//  R5 白加黑侧加载     —— 合法宿主 + 同目录未签名系统同名 DLL。铁证。
//  R6 落地位置+命名形态 —— **只加权，永不单独定罪**。这是本层最重要的一条纪律：
//                         文件名是攻击者随手起的，把它从"必要条件"降成"加分项"。
//  R7 家族/通用恶意字符串 —— 内容层的确定性证据（YARA 化后同一入口）。
//  R8 云端信誉         —— 黑=铁证；灰=加分。
//
//  定档口径：
//    硬证据（R1 / R2强 / R3强 / R5 / R7 / R8黑）任何一条 → 2（定罪）
//    软证据（R2中 / R4 / R6 / R8灰）累计 ≥2 → 1（旁证，不处置不弹窗）
//    否则 → 0
#pragma once

#include <string>

namespace sf {
namespace rules {

// 规则编号（位图用，值与 RuleId 一一对应）
enum RuleBit : unsigned {
    kR1Hash      = 1u << 0,
    kR2Structure = 1u << 1,
    kR3Capability= 1u << 2,
    kR4Unsigned  = 1u << 3,
    kR5SideLoad  = 1u << 4,
    kR6Location  = 1u << 5,
    kR7Content   = 1u << 6,
    kR8Cloud     = 1u << 7,
};

// 喂给规则层的原始证据。全部由调用方算好（判据实现留在各自模块里）。
struct Evidence {
    // R1
    bool knownHash      = false;   // 特征库 / 本地恶意库命中
    // R2（来自 pep::StructureScore）
    int  peStruct       = 0;
    // R3（来自 pep::CapabilityScore）
    int  capability     = 0;       // 0 / 1 / 2
    // R4
    bool noSig          = false;   // 无有效 Authenticode
    bool noVendor       = false;   // PE 里无 CompanyName/ProductName
    bool fresh          = false;   // 新落地（≤300s，且创建时间可信）
    // R5
    bool sideLoad       = false;   // 同目录未签名系统同名 DLL
    // R6
    bool suspLoc        = false;   // 落地高发区（Temp/Downloads/AppData/盘根…）
    bool randomName     = false;   // 短随机名（**只作加分**）
    // R7
    bool familyString   = false;   // 家族特征串 / YARA 命中
    // R8
    int  cloud          = 0;       // 0 未知 / 1 灰 / 2 黑
    // 自排除：我方产物不参与任何判定
    bool selfArtifact   = false;
};

struct Verdict {
    int         level = 0;         // 0 放行 / 1 旁证 / 2 定罪
    unsigned    rules = 0;         // 命中的 RuleBit 位图
    std::string title;             // 一句话（列表/弹窗标题，具体到规则）
    std::string why;               // 证据链（人话，可直接给用户看）
};

// 唯一判定入口。纯函数，不做 I/O，可单测。
Verdict Judge(const Evidence& e);

// 把命中的规则位图转成 "R2+R3+R6" 形式（日志/详情用）。
std::string RuleNames(unsigned bits);

}  // namespace rules
}  // namespace sf
