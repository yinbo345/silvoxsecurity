// engine_id_regress.cpp — 引擎归因自测套件（P0，2026-10-13）
//
// ================================================================
//  ★ 为什么必须有这个文件
// ================================================================
//  本次要解决的问题是「用户看到的每一条检出都要说清是哪个引擎判的」。
//  这个需求有一类特有的失效模式 —— **静默显示错名字**：
//    · 枚举加了、中文名忘了加 ⇒ 界面显示空白（用户以为「没有引擎」）；
//    · id 拼错一个字母、或反解表漏了一项 ⇒ 显示一个根本不存在的引擎名；
//    · 汇总时把「权重 0 的旁证」也算成「这个引擎认为它恶意」⇒ **虚增独立引擎数**，
//      而独立引擎数是 P3「≥2 才处置」闸门的输入 ⇒ **闸门悄悄失效**。
//  这三类都**不会崩、不会报错、日志里也看不出来**，只能靠测试拦。
//
//  ★ 对标教训（docs/multi-engine-attribution-plan.md §2）：
//    XIGUA 用自由字符串记「哪一层判的」（signature_status / source 两条通道还不统一），
//    所以拼错不报错，也无法统计「哪个引擎误报最多」。我们引入枚举就是为了把这类
//    错误变成**可测的** —— 那测试就必须真的写出来，否则等于没引入。
//
// ================================================================
//  纪律
// ================================================================
//  ① 每个用例写明**为什么**（正例 / ★ 反例）；
//  ② **反例不少于正例** —— 只测正例等于没测；
//  ③ 测的是**真实现**：FindingScope 与 AggregateEngineHits 都是生产侧直接调用的
//     同一份代码（汇总算法刻意抽进 engine_id.h，就是为了让测试打在跑的那份上，
//     而不是打在测试里重写的一份副本上）；
//  ④ 加新引擎时必须让 TestEnumCompleteness 通过（枚举值必须连续递增，见 engine_id.h）。
//
// ================================================================
//  ★ 覆盖范围与已知盲区
// ================================================================
//  【覆盖】engine_id.h 全部：枚举完整性 / id 与中文名唯一性 / 反解 / 检出名前缀 /
//          多引擎并列显示 / 独立引擎汇总算法；
//          scanner.h 的 FindingScope（含嵌套与提前返回）。
//  【盲区】① 各产出点**有没有加** FindingScope —— 静态能编译，动态只能靠
//            guard.log 里那行「[engine] 本轮有 N 条 finding 未标记引擎」发现；
//          ② service.cpp 的 AddEngineFinding（依赖 g_result 与服务全局态，
//             无法单独链接）—— 它同样由上面那行告警兜底；
//          ③ 界面（toast / GUI）的实际渲染 —— 需真机目视。
//
//  编译（单独编，不进服务；build.sh 的 src/*.cpp 通配自动跳过 *_regress.cpp）：
//    cl /nologo /MT /std:c++17 /utf-8 /O2 /EHsc engine_id_regress.cpp /Fe:engine_id_regress.exe
// ===========================================================================
#include "scanner.h"     // Finding / ScanResult / FindingScope
#include "engine_id.h"

#include <cstdio>
#include <set>
#include <string>
#include <utility>
#include <vector>

namespace {

int g_pass = 0, g_fail = 0;

void Check(bool cond, const std::string& what) {
    if (cond) { ++g_pass; printf("  [OK]   %s\n", what.c_str()); }
    else      { ++g_fail; printf("  [FAIL] %s\n", what.c_str()); }
}

using Hit = std::pair<std::string, int>;

std::string ListStr(const std::vector<std::string>& v) {
    std::string s = "[";
    for (size_t i = 0; i < v.size(); ++i) { if (i) { s += ","; } s += v[i]; }
    return s + "]";
}

// ---------------------------------------------------------------------------
//  1. 枚举完整性 —— 「加了枚举忘了加名字」必须当场暴露
// ---------------------------------------------------------------------------
void TestEnumCompleteness() {
    printf("\n[1] 枚举完整性（按数值遍历 Unknown..GuardCheck）\n");
    std::set<std::string> ids, names;
    int count = 0;
    for (int i = 0; i <= (int)sf::EngineId::GuardCheck; ++i) {
        const sf::EngineId e = (sf::EngineId)i;
        ++count;
        const char* id = sf::EngineIdStr(e);
        const char* nm = sf::EngineIdName(e);
        Check(id != nullptr, std::string("EngineId(") + std::to_string(i) + ") 的 id 指针非空");
        Check(nm != nullptr, std::string("EngineId(") + std::to_string(i) + ") 的中文名指针非空");
        if (!id || !nm) { continue; }

        if (e == sf::EngineId::Unknown) {
            // ★ 正例：Unknown 必须**没有** id —— 未标记不能伪装成一个叫 unknown 的正常引擎
            Check(id[0] == '\0', "Unknown 的规范 id 为空串（未标记 ≠ 某个引擎）");
            Check(nm[0] != '\0', "Unknown 仍有中文名（界面兜底显示「未标记」）");
            continue;
        }
        Check(id[0] != '\0', std::string("引擎 ") + nm + " 有规范 id");
        Check(nm[0] != '\0', std::string("引擎 id=") + id + " 有中文名");
        // ★ 正例：id 必须能反解回同一个枚举（否则日志/上报回放会错认引擎）
        Check(sf::EngineIdFromStr(id) == e, std::string("id=") + id + " 反解一致");
        // ★ 反例型：重复的 id / 中文名都是 bug（统计会串味）
        Check(ids.insert(id).second, std::string("id 唯一：") + id);
        Check(names.insert(nm).second, std::string("中文名唯一：") + nm);
    }
    printf("       （共遍历 %d 个枚举值）\n", count);

    // ★ 反例：不存在的 id 必须落到 Unknown，而不是随机命中某个引擎
    Check(sf::EngineIdFromStr("behavior-x") == sf::EngineId::Unknown, "未知 id 反解 → Unknown");
    Check(sf::EngineIdFromStr("") == sf::EngineId::Unknown, "空 id 反解 → Unknown");
    Check(std::string(sf::EngineIdStr(sf::EngineId::Unknown)).empty(), "Unknown → 空 id");
    Check(sf::EngineIdMarked("") == false, "空串按「未标记」处理");
    Check(sf::EngineIdMarked("behavior") == true, "非空串按「已标记」处理");
}

// ---------------------------------------------------------------------------
//  2. 检出名前缀 —— 用户判断可信度就看这个
// ---------------------------------------------------------------------------
void TestReportPrefix() {
    printf("\n[2] 检出名前缀（<前缀>.<类型>.<平台>.<家族>）\n");
    Check(std::string(sf::EngineReportPrefix(sf::EngineId::Ai)) == "ML.",
          "AI 模型 → ML. 前缀");
    Check(std::string(sf::EngineReportPrefix(sf::EngineId::Behavior)) == "HEUR.",
          "行为引擎 → HEUR. 前缀");
    Check(std::string(sf::EngineReportPrefix(sf::EngineId::Sandbox)) == "SBOX.",
          "沙箱 → SBOX. 前缀");
    Check(std::string(sf::EngineReportPrefix(sf::EngineId::Cloud)) == "CLOUD.",
          "云端库 → CLOUD. 前缀");
    // ★ 反例型：特征库命中是「确凿」的，**不能**加限定前缀
    //   （加了会让它看起来与启发式一样「不确定」，直接误导用户对可信度的判断）
    Check(std::string(sf::EngineReportPrefix(sf::EngineId::LibSig)).empty(),
          "特征库不加前缀（确凿，不该被降格成疑似）");
    Check(std::string(sf::EngineReportPrefix(sf::EngineId::Hash)).empty(),
          "哈希命中不加前缀（字节同一性）");
}

// ---------------------------------------------------------------------------
//  3. 多引擎并列显示
// ---------------------------------------------------------------------------
void TestEngineListDisplay() {
    printf("\n[3] 多引擎并列显示（必须全列，且给中文）\n");
    const std::vector<std::string> v = { "behavior", "libsig" };
    Check(sf::EngineListDisplay(v) == "行为引擎 + 特征库",
          "两引擎全列且顺序保持：got=" + sf::EngineListDisplay(v));

    // ★ 反例：未标记项不得并列进去（否则界面出现一个空名字的引擎）
    const std::vector<std::string> v2 = { "behavior", "", "libsig" };
    Check(sf::EngineListDisplay(v2) == "行为引擎 + 特征库",
          "未标记条目不并列：got=" + sf::EngineListDisplay(v2));

    // ★ 反例：不认识的 id 不得显示出「未标记」这种脏字（它本来就不是引擎）
    const std::vector<std::string> v3 = { "no-such-engine" };
    Check(sf::EngineListDisplay(v3).empty(),
          "陌生 id 不显示（宁可为空，也不显示「未标记」）：got=" + sf::EngineListDisplay(v3));

    const std::vector<std::string> v4;
    Check(sf::EngineListDisplay(v4).empty(), "空列表 → 空串");
}

// ---------------------------------------------------------------------------
//  4. FindingScope —— 盖章器本身（生产侧同一份代码）
// ---------------------------------------------------------------------------
// ★ 提前返回的辅助函数：RAII 的核心价值就在这条路径上（手写引擎名必然在这里漏）
void HelperEarlyReturn(ScanResult& r) {
    FindingScope s(r, sf::EngineId::LibSig);
    r.findings.push_back({ "进程", "高", "已知载荷", "d", "ioc", "p" });
    return;                       // ← 中途返回，析构仍须盖章
}

void TestFindingScope() {
    printf("\n[4] FindingScope（自动盖章 / 嵌套 / 提前返回 / 未标记）\n");

    // ---- 基本：作用域内产出一律盖章 ----
    {
        ScanResult r;
        {
            FindingScope s(r, sf::EngineId::Behavior);
            r.findings.push_back({ "注册表", "高", "t1", "d", "ioc", "p" });
            r.findings.push_back({ "服务", "高", "t2", "d", "ioc", "p" });
        }
        Check(r.findings.size() == 2, "作用域内两条 finding 都入列");
        Check(r.findings[0].engine == "behavior", "第 1 条自动盖章 behavior");
        Check(r.findings[1].engine == "behavior", "第 2 条自动盖章 behavior");
    }

    // ---- 嵌套：内层覆盖外层，出内层后外层继续生效 ----
    {
        ScanResult r;
        {
            FindingScope outer(r, sf::EngineId::Behavior);
            r.findings.push_back({ "A", "高", "a", "d", "i", "p" });
            {
                FindingScope inner(r, sf::EngineId::LibSig);
                r.findings.push_back({ "B", "高", "b", "d", "i", "p" });
            }
            r.findings.push_back({ "C", "高", "c", "d", "i", "p" });
        }
        Check(r.findings.size() == 3, "嵌套结构下三条都在");
        Check(r.findings[0].engine == "behavior", "外层产出 → behavior");
        Check(r.findings[1].engine == "libsig", "★ 内层产出 → libsig（内层覆盖外层）");
        Check(r.findings[2].engine == "behavior", "出内层后外层继续生效（不是残留 libsig）");
    }

    // ---- ★ 反例：提前返回也必须盖章 ----
    {
        ScanResult r;
        HelperEarlyReturn(r);
        Check(r.findings.size() == 1, "提前返回的 finding 已入列");
        Check(r.findings[0].engine == "libsig",
              "★ 提前返回路径同样盖章（手写引擎名会在这里漏掉）");
    }

    // ---- ★ 反例：没有任何作用域时，必须留空而不是伪装 ----
    {
        ScanResult r;
        r.findings.push_back({ "X", "高", "x", "d", "i", "p" });
        Check(r.findings[0].engine.empty(),
              "★ 无作用域 ⇒ engine 留空（未标记必须可被筛出来，不伪装成正常引擎）");
    }

    // ---- 作用域退出后不得残留（thread_local 必须被还原）----
    {
        ScanResult r;
        {
            FindingScope s(r, sf::EngineId::Sandbox);
            r.findings.push_back({ "S", "高", "s", "d", "i", "p" });
        }
        Check(r.findings[0].engine == "sandbox", "sandbox 作用域盖章正确");
        r.findings.push_back({ "T", "高", "t", "d", "i", "p" });
        Check(r.findings[1].engine.empty(), "作用域退出后新产出回到「未标记」（没有残留 sandbox）");
    }
}

// ---------------------------------------------------------------------------
//  5. 独立引擎汇总 —— P3「≥2 才处置」闸门的判据
// ---------------------------------------------------------------------------
void TestAggregate() {
    printf("\n[5] 独立引擎汇总（enginesHit / primaryEngine）\n");

    // ---- 基本：按累计权重降序 ----
    {
        const std::vector<Hit> hits = { {"behavior", 60}, {"libsig", 30}, {"behavior", 30} };
        std::vector<std::string> list; std::string prim;
        sf::AggregateEngineHits(hits, &list, &prim);
        Check(list.size() == 2, "去重后两个引擎：got=" + ListStr(list));
        Check(list[0] == "behavior", "累计权重最高者排第一（behavior 90 > libsig 30）");
        Check(prim == "behavior", "primaryEngine = 最高累计权重");
    }

    // ---- ★★ 反例：权重 0 的旁证不得算成「这个引擎认为它恶意」 ----
    //   这是本套件最重要的一条：虚增独立引擎数会让 P3 闸门直接失效。
    {
        const std::vector<Hit> hits = { {"behavior", 60}, {"libsig", 0}, {"cloud", 0} };
        std::vector<std::string> list; std::string prim;
        sf::AggregateEngineHits(hits, &list, &prim);
        Check(list.size() == 1, "★ 权重 0 的旁证不构成独立引擎：got=" + ListStr(list));
        Check(list[0] == "behavior", "★ 只剩真正行使判定的那一个");
    }

    // ---- ★ 反例：未标记（空 id）不参与汇总 ----
    {
        const std::vector<Hit> hits = { {"", 100}, {"behavior", 10} };
        std::vector<std::string> list; std::string prim;
        sf::AggregateEngineHits(hits, &list, &prim);
        Check(list.size() == 1 && list[0] == "behavior", "未标记条目被排除：got=" + ListStr(list));
    }

    // ---- 并列 → 字典序，且与输入顺序无关（结果必须可复现）----
    {
        const std::vector<Hit> a = { {"netwatch", 30}, {"hash", 30} };
        const std::vector<Hit> b = { {"hash", 30}, {"netwatch", 30} };
        std::vector<std::string> la, lb; std::string pa, pb;
        sf::AggregateEngineHits(a, &la, &pa);
        sf::AggregateEngineHits(b, &lb, &pb);
        Check(la == lb, "★ 输入顺序变化不影响结论：A=" + ListStr(la) + " B=" + ListStr(lb));
        Check(la.size() == 2 && la[0] == "hash", "并列按 id 字典序（hash < netwatch）：got=" + ListStr(la));
        Check(pa == "hash", "并列时主判引擎也稳定");
    }

    // ---- ★ 反例：空输入不得编出一个主判来 ----
    {
        const std::vector<Hit> hits;
        std::vector<std::string> list; std::string prim;
        sf::AggregateEngineHits(hits, &list, &prim);
        Check(list.empty(), "无命中 ⇒ enginesHit 为空");
        Check(prim.empty(), "无命中 ⇒ primaryEngine 为空（不是 unknown）");
    }

    // ---- 复用同一对出参：必须先清空（否则上一次的残留会被当成命中）----
    {
        std::vector<std::string> list; std::string prim;
        sf::AggregateEngineHits({ {"behavior", 60} }, &list, &prim);
        sf::AggregateEngineHits({ {"sandbox", 10} }, &list, &prim);
        Check(list.size() == 1 && list[0] == "sandbox",
              "★ 出参被复用时会先清空：got=" + ListStr(list));
    }
}

}  // namespace

int main() {
    printf("=== engine_id_regress：引擎归因自测（P0）===\n");
    TestEnumCompleteness();
    TestReportPrefix();
    TestEngineListDisplay();
    TestFindingScope();
    TestAggregate();
    printf("\n===== 结果：%d 通过 / %d 失败 =====\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}
