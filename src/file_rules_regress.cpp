// file_rules_regress.cpp — R1~R8 判定穷举自测
//
// ★ 为什么规则层必须配回归：它是纯函数，改动成本极低（改一个 +1 就是一个新口径），
//   而每一次改动都会**静默**改变线上判定。这里的用例集就是"改口径前的合同"。
//
// ★★ 最重要的三条断言（2026-11-27 银泊定调）：
//   1. 「随机名 + 可疑位置」**不得**产生任何结果（那是 3 分钟快扫噪声的根源）；
//   2. 「无签名 + 无厂商 + 新落地」单独**不得**定罪（绿色软件就是这样）；
//   3. 任一硬证据单独即可定罪，不需要凑数。
#include "file_rules.h"

#define WIN32_LEAN_AND_MEAN
#include <windows.h>

#include <cstdio>
#include <string>

using namespace sf::rules;

static int g_fail = 0;
static int g_pass = 0;

static void Check(const char* name, const Evidence& e, int wantLv, unsigned wantRules) {
    const Verdict v = Judge(e);
    const bool okLv    = (v.level == wantLv);
    const bool okRules = (v.rules == wantRules);
    if (okLv && okRules) {
        ++g_pass;
        printf("  [ OK ] %-52s level=%d rules=%s\n", name, v.level, RuleNames(v.rules).c_str());
    } else {
        ++g_fail;
        printf("  [FAIL] %-52s 期望 level=%d rules=%s，实际 level=%d rules=%s\n",
               name, wantLv, RuleNames(wantRules).c_str(), v.level, RuleNames(v.rules).c_str());
        if (!v.why.empty()) printf("         实际 why: %s\n", v.why.c_str());
    }
}

int main() {
    // 控制台默认 GBK，中文用例名会乱码到看不出是哪条失败 —— 显式切 UTF-8。
    SetConsoleOutputCP(65001);
    printf("===== R1~R8 规则自测 =====\n");

    // ---------- 反面：不该产生任何结果 ----------
    {
        Evidence e;
        Check("空证据", e, 0, 0);
    }
    {
        Evidence e; e.randomName = true; e.suspLoc = true;
        Check("★ 随机名 + 可疑位置（不得出结果）", e, 0, 0);
    }
    {
        Evidence e; e.noSig = true; e.noVendor = true; e.fresh = true;
        // ★ 用户从网上下载的绿色软件就是这个形态 —— 每次下载都出旁证，
        //   等于把"3 分钟一轮的噪声"原样搬到"每次下载"上。必须判 0。
        Check("★ 无签名+无厂商+新落地（绿色软件，不得出结果）", e, 0, 0);
    }
    {
        Evidence e; e.noSig = true; e.noVendor = true;
        Check("无签名+无厂商（不新，不得出结果）", e, 0, 0);
    }
    {
        Evidence e; e.suspLoc = true;
        Check("只在可疑目录（不得出结果）", e, 0, 0);
    }
    {
        Evidence e; e.randomName = true;
        Check("只有随机名（不得出结果）", e, 0, 0);
    }
    {
        Evidence e; e.peStruct = 2;
        Check("PE 结构 2 分（不足，不得出结果）", e, 0, 0);
    }
    {
        Evidence e; e.capability = 1;
        Check("能力面偏宽 1（旁证不足，不得出结果）", e, 0, 0);
    }

    // ---------- 软证据累积 ----------
    {
        Evidence e; e.peStruct = 3; e.randomName = true; e.suspLoc = true;
        Check("结构3 + 随机名位置 = 旁证", e, 1, kR2Structure | kR6Location);
    }
    {
        Evidence e; e.noSig = true; e.noVendor = true; e.fresh = true;
        e.randomName = true; e.suspLoc = true;
        Check("新落地无签无厂商 + 随机名位置 = 旁证", e, 1, kR4Unsigned | kR6Location);
    }
    {
        Evidence e; e.cloud = 1; e.randomName = true; e.suspLoc = true;
        Check("云端灰 + 随机名位置 = 旁证", e, 1, kR8Cloud | kR6Location);
    }
    {
        Evidence e; e.peStruct = 4; e.capability = 1;
        Check("结构4 + 能力1 = 旁证", e, 1, kR2Structure | kR3Capability);
    }

    // ---------- 硬证据：单独即定罪 ----------
    {
        Evidence e; e.knownHash = true;
        Check("R1 已知哈希（铁证，只带 R1）", e, 2, kR1Hash);
    }
    {
        Evidence e; e.knownHash = true; e.peStruct = 6; e.randomName = true;
        Check("R1 已知哈希（不叠加其它规则）", e, 2, kR1Hash);
    }
    {
        Evidence e; e.peStruct = 5;
        Check("R2 结构 5 分（EP 不在代码段）", e, 2, kR2Structure);
    }
    {
        Evidence e; e.capability = 2;
        Check("R3 能力强组合", e, 2, kR3Capability);
    }
    {
        Evidence e; e.sideLoad = true;
        Check("R5 白加黑侧加载", e, 2, kR5SideLoad);
    }
    {
        Evidence e; e.familyString = true;
        Check("R7 家族特征串", e, 2, kR7Content);
    }
    {
        Evidence e; e.cloud = 2;
        Check("R8 云端黑", e, 2, kR8Cloud);
    }

    // ---------- 硬证据 + 软证据混排 ----------
    {
        Evidence e; e.peStruct = 5; e.randomName = true; e.suspLoc = true; e.noSig = true;
        Check("结构5 + 随机名位置 + 无签名（定罪，规则全带）", e, 2,
              kR2Structure | kR6Location);
    }
    {
        Evidence e; e.capability = 2; e.randomName = true; e.suspLoc = true;
        Check("能力强 + 随机名位置（定罪）", e, 2, kR3Capability | kR6Location);
    }

    // ---------- 自排除 ----------
    {
        Evidence e; e.selfArtifact = true; e.knownHash = true; e.peStruct = 9;
        Check("★ 自排除（哪怕是已知哈希也不判）", e, 0, 0);
    }

    // ---------- 边界：软分刚好到/差一 ----------
    {
        Evidence e; e.peStruct = 3; e.noSig = true; e.noVendor = true; e.fresh = true;
        Check("结构3 + 无签无厂商新落地 = 旁证", e, 1, kR2Structure | kR4Unsigned);
    }
    {
        Evidence e; e.peStruct = 3;
        Check("只有结构 3（单独不够）", e, 0, 0);
    }

    printf("\n通过 %d / 失败 %d\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}
