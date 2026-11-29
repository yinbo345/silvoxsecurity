// file_rules.cpp — R1~R8 判定实现（纯函数）
//
// 口径见 file_rules.h。这里只做一件事：把证据按规则加权，得出 0/1/2。
// **任何 I/O 都不允许进来** —— 这一层要能被单测穷举组合。
#include "file_rules.h"

#include <cstdio>
#include <string>

namespace sf {
namespace rules {

namespace {

// 软证据累加到多少算「旁证」。取 2：单条软证据（比如"随机名 + 可疑位置"）
// 不再产生任何可见结果 —— 这正是 3 分钟一轮快扫噪声的来源。
constexpr int kSoftThreshold = 2;

void Append(std::string& s, const char* seg) {
    if (!s.empty()) s += "；";
    s += seg;
}

}  // namespace

Verdict Judge(const Evidence& e) {
    Verdict v;

    // 自排除：我方产物、白名单内的东西，任何规则都不该对它们生效。
    if (e.selfArtifact) return v;

    // ================= R1 已知恶意哈希 =================
    // 铁证。直接返回，不再叠加别的规则 —— 因为后续的"证据链"对用户没有增量，
    // 反而会让一条确定的命中看起来像"猜的"。
    if (e.knownHash) {
        v.level = 2;
        v.rules |= kR1Hash;
        v.title = "已知恶意文件（特征库命中）";
        v.why   = "该文件的哈希与已知恶意样本一致，确认为恶意文件。";
        return v;
    }

    int soft = 0;

    // ================= R2 PE 结构异常 =================
    //  5 分档的组合意味着攻击者必须写一个真的加载器才能做到：
    //    · EP 不在任何可执行区段（4 分，单项即近似铁证）
    //    · 加壳段名(2) + 无导入表(2) / 伪段名(2) / 无文件数据(1) / 解包空间(1)
    if (e.peStruct >= 5) {
        v.level = 2;
        v.rules |= kR2Structure;
        Append(v.why, "PE 结构异常：文件头/区段呈现出加壳或自解码加载器的形态");
        v.title = "发现加壳/自解码可执行文件";
    } else if (e.peStruct >= 3) {
        v.rules |= kR2Structure;
        ++soft;
        Append(v.why, "PE 结构可疑（存在加壳或异常区段布局）");
    }

    // ================= R3 能力画像 =================
    //  CapabilityScore 已经处理了「导入表能证明能力、不能证明意图」——
    //  它返回 2 的前提是「强组合 + (无厂商 或 结构异常)」。
    if (e.capability >= 2) {
        v.level = 2;
        v.rules |= kR3Capability;
        Append(v.why, "导入能力呈现恶意组合（如注入+联网、凭据读取+反调试）");
        if (v.title.empty()) v.title = "发现具备恶意行为能力的程序";
    } else if (e.capability == 1) {
        v.rules |= kR3Capability;
        ++soft;
        Append(v.why, "导入能力面偏宽（旁证）");
    }

    // ================= R5 白加黑侧加载 =================
    if (e.sideLoad) {
        v.level = 2;
        v.rules |= kR5SideLoad;
        Append(v.why, "同目录存在未签名的系统同名 DLL，符合白利用（DLL 侧加载）形态");
        if (v.title.empty()) v.title = "发现白加黑侧加载模块";
    }

    // ================= R7 家族/通用恶意字符串 =================
    if (e.familyString) {
        v.level = 2;
        v.rules |= kR7Content;
        Append(v.why, "文件内容命中已知恶意特征串");
        if (v.title.empty()) v.title = "发现已知恶意特征文件";
    }

    // ================= R8 云端信誉 =================
    if (e.cloud >= 2) {
        v.level = 2;
        v.rules |= kR8Cloud;
        Append(v.why, "云端信誉库判定为已知恶意");
        if (v.title.empty()) v.title = "云端信誉命中已知恶意文件";
    } else if (e.cloud == 1) {
        v.rules |= kR8Cloud;
        ++soft;
        Append(v.why, "云端信誉为可疑（旁证）");
    }

    // ================= R4 无签名 + 无厂商 + 新落地 =================
    //  三个条件都要求攻击者付出真实成本：要签名就得有证书，要厂商信息就得
    //  伪造一份能过目视检查的资源，要"不新"就得提前潜伏。
    //  但三条同时成立在**便携软件 / 自编译工具 / 绿软**上也会出现 ——
    //  所以**只加软分，永不单独定罪**。
    if (e.noSig && e.noVendor && e.fresh) {
        v.rules |= kR4Unsigned;
        ++soft;
        Append(v.why, "新落地、无数字签名且无厂商版本信息");
    }

    // ================= R6 落地位置 + 命名形态 =================
    //  ★ 本层最重要的一条纪律：**随机名从必要条件降为加分项**。
    //    单靠"短随机名 + 可疑目录"最多把软分从 0 加到 1，
    //    永远到不了旁证阈值(2)，更到不了定罪 —— 3 分钟快扫不会再刷这种消息。
    if (e.suspLoc && e.randomName) {
        v.rules |= kR6Location;
        ++soft;
        Append(v.why, "位于落地高发目录且文件名为随机串（旁证）");
    }

    // ================= 定档 =================
    if (v.level == 2) {
        // 定罪档：把命中规则一起写进 why，便于事后追责与调权重。
        std::string tag = "命中规则 " + RuleNames(v.rules);
        if (!v.why.empty()) v.why = tag + "：" + v.why;
        else v.why = tag;
        if (v.title.empty()) v.title = "发现可疑可执行文件";
        return v;
    }
    if (soft >= kSoftThreshold) {
        v.level = 1;
        if (v.title.empty()) v.title = "发现可疑文件（旁证）";
        v.why = "命中规则 " + RuleNames(v.rules) + "：" + v.why;
        return v;
    }

    // 软分不足：**清空规则位图**，避免调用方看到"命中了一条规则"就自行升级。
    // 这条是防"调用方各写一套阈值"的 —— 定档只在这一处。
    v.rules = 0;
    v.why.clear();
    v.title.clear();
    return v;
}

std::string RuleNames(unsigned bits) {
    std::string s;
    auto add = [&s](const char* n) {
        if (!s.empty()) s += "+";
        s += n;
    };
    if (bits & kR1Hash)       add("R1");
    if (bits & kR2Structure)  add("R2");
    if (bits & kR3Capability) add("R3");
    if (bits & kR4Unsigned)   add("R4");
    if (bits & kR5SideLoad)   add("R5");
    if (bits & kR6Location)   add("R6");
    if (bits & kR7Content)    add("R7");
    if (bits & kR8Cloud)      add("R8");
    return s;
}

}  // namespace rules
}  // namespace sf
