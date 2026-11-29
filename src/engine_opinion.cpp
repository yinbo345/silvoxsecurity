// =============================================================================
//  engine_opinion.cpp —— 意见仲裁实现（2026-10-18）
//  规则见头文件；这里是唯一实现，任何判定点都不得自带一套。
// =============================================================================

#include "engine_opinion.h"
#include "engine_id.h"
#include <algorithm>
#include <map>
#include <set>
#include <sstream>
#include <mutex>

namespace sf {
namespace arb {

namespace {

// 每个引擎的"独立信号"上限分。放在一处，避免散落到各判定点里调参。
int CapOf(const std::string& e) {
    if (e == "hash" || e == "localmal" || e == "libsig" || e == "cloud") return 100;  // 特征库族
    if (e == "sandbox") return 100;
    if (e == "ai")         return 95;   // 模型给分（永不给满，留一档给人）
    if (e == "behavior")   return 90;
    return 80;
}

}  // namespace

Verdict Arbitrate(const std::vector<Opinion>& in) {
    Verdict v;
    if (in.empty()) {
        v.note = "无意见";
        return v;
    }

    // ① 铁证优先：最高等级 + 该引擎主责
    const Opinion* bestHard = nullptr;
    for (const auto& o : in) {
        if (!o.hard) continue;
        // 等级高者优先；同等级时 authority 大者优先（沙箱 = 1000 > 特征库 = 900）
        if (bestHard == nullptr || o.level > bestHard->level ||
            (o.level == bestHard->level && o.authority > bestHard->authority)) bestHard = &o;
    }
    if (bestHard != nullptr) {
        v.level   = std::max(0, std::min(2, bestHard->level));
        v.hard    = true;
        v.primary = bestHard->engine;
        v.score   = std::min(100, std::max(bestHard->score, CapOf(bestHard->engine)));
        v.note    = std::string("铁证(") + bestHard->engine + ")" +
                    (bestHard->tag.empty() ? "" : (":" + bestHard->tag));
        return v;
    }

    // ② 无铁证：按独立引擎数 + solo（复合证据）定级
    std::set<std::string> engines;
    int maxLevel = 0, maxScore = 0;
    const Opinion* best = nullptr;
    bool anySolo = false;
    bool anyVeto = false;
    bool anyVetoProof = false;
    for (const auto& o : in) {
        engines.insert(o.engine);
        if (o.level > maxLevel) { maxLevel = o.level; best = &o; }
        if (o.score > maxScore) maxScore = o.score;
        if (o.solo && o.level >= 2) anySolo = true;
        if (o.veto) anyVeto = true;
        if (o.vetoProof) anyVetoProof = true;
    }
    const int n = (int)engines.size();

    int level = std::max(0, std::min(2, maxLevel));
    std::ostringstream note;
    if (n >= 2) {
        note << "多引擎(" << n << ")叠加→取最高档";
    } else if (anySolo) {
        note << "单引擎但属复合证据(solo)→允许到 2 档";
    } else {
        if (level > 1) {
            level = 1;
            note << "单引擎不单独处置→降为记录";
        } else {
            note << "单引擎→仅记录";
        }
    }

    // ③ 否决权：无铁证时可降一档（只降一档，最低 0）
    //    例外：存在 vetoProof（运行期实测证据）时否决整体失效 —— 静态推测不得
    //    推翻"它刚才真的做出了可疑行为"这个事实。
    if (anyVeto && !anyVetoProof && level > 0) {
        --level;
        note << "；否决生效→降一档(";
        for (const auto& o : in) {
            if (!o.veto) continue;
            note << o.engine;
            if (!o.why.empty()) note << ":" << o.why;
            break;
        }
        note << ")";
    }

    v.level   = level;
    v.score   = std::min(100, maxScore + (n - 1) * 10);
    v.primary = best != nullptr ? best->engine : "";
    v.note    = note.str();
    return v;
}


// ---------------------------------------------------------------------------
//  结论登记表实现
// ---------------------------------------------------------------------------
namespace {
struct RegEntry { int level; bool hard; int score; std::string why; };
std::mutex g_regMu;
std::map<std::string, RegEntry> g_reg;      // 路径 → 结论
std::vector<std::string> g_regOrder;        // FIFO 淘汰
const size_t kRegMax = 512;
}  // namespace

void RecordVerdict(const std::string& path, int level, bool hard, int score, const std::string& why) {
    if (path.empty()) return;
    std::lock_guard<std::mutex> lk(g_regMu);
    if (g_reg.find(path) == g_reg.end()) {
        g_regOrder.push_back(path);
        if (g_regOrder.size() > kRegMax) {
            g_reg.erase(g_regOrder.front());
            g_regOrder.erase(g_regOrder.begin());
        }
    }
    g_reg[path] = RegEntry{ level, hard, score, why };
}

bool LookupVerdict(const std::string& path, Verdict* out) {
    std::lock_guard<std::mutex> lk(g_regMu);
    auto it = g_reg.find(path);
    if (it == g_reg.end()) return false;
    if (out) {
        out->level   = it->second.level;
        out->hard    = it->second.hard;
        out->score   = it->second.score;
        out->primary = "sandbox";
        out->note    = "沙箱（动态分析）结论：" + it->second.why;
    }
    return true;
}
// ---------------------------------------------------------------------------
//  自测：表驱动。每加一条规则就加一行用例，避免"改了仲裁没人知道行为变了"。
// ---------------------------------------------------------------------------
bool SelfTest(std::string* report) {
    struct Case {
        const char* name;
        std::vector<Opinion> in;
        int wantLevel;
        bool wantHard;
        const char* wantPrimary;   // 空 = 不校验主责
    };

    auto mk = [](const char* e, int lv, int sc, bool hard, const char* tag) {
        Opinion o; o.engine = e; o.level = lv; o.score = sc; o.hard = hard;
        if (tag) o.tag = tag;
        return o;
    };
    auto mkSolo = [](const char* e, int lv, int sc, const char* tag) {
        Opinion o; o.engine = e; o.level = lv; o.score = sc; o.solo = true;
        if (tag) o.tag = tag;
        return o;
    };
    auto mkVeto = [](const char* e, const char* why) {
        Opinion o; o.engine = e; o.level = 0; o.score = 5; o.veto = true;
        o.why = why ? why : "";
        return o;
    };
    // 运行期实测证据（放行后监控升级）：solo + vetoProof
    auto mkObserve = []() {
        Opinion o; o.engine = "observe"; o.level = 2; o.score = 55;
        o.solo = true; o.vetoProof = true; o.tag = "observed-escalate";
        o.why = "放行后监控期行为触发";
        return o;
    };

    std::vector<Case> cases = {
        {"空输入 ⇒ 干净", {}, 0, false, ""},

        {"单条 AI 判 2 档但无铁证 ⇒ 降为 1（单引擎不处置）",
         {mk("ai", 2, 98, false, "ML.Ransom")}, 1, false, "ai"},

        {"病毒库铁证 ⇒ 直接 2 档，主责 hashdb",
         {mk("hash", 2, 100, true, "sfx123")}, 2, true, "hash"},

        {"AI 高分 + 家族串 ⇒ 两个独立引擎 ⇒ 取最高档",
         {mk("ai", 1, 90, false, "ML.Trojan"), mk("behavior", 2, 88, false, "gpu-family")},
         2, false, ""},

        {"铁证优先于 AI 低分（不可被否决）",
         {mk("ai", 0, 10, false, ""), mk("hash", 2, 100, true, "x")},
         2, true, "hash"},

        {"两条同引擎意见 ⇒ 仍算单引擎 ⇒ 最多 1 档",
         {mk("behavior", 2, 80, false, "r1"), mk("behavior", 2, 70, false, "r2")},
         1, false, "behavior"},

        // ---- 2026-10-18 新增：solo（复合证据）/ veto（否决权）----
        {"单条弱启发式判 2 档 ⇒ 降为 1（随机名落地这条误报真凶）",
         {mk("heuristic", 2, 70, false, "randname")}, 1, false, "heuristic"},

        {"复合证据(solo)单引擎 ⇒ 允许 2 档（出生卡：新鲜度+无签名+父进程）",
         {mkSolo("birthcard", 2, 60, "birthcard")}, 2, false, "birthcard"},

        {"AI 投否决 ⇒ 把 1 档压到 0（不再就地改别人分数）",
         {mk("behavior", 1, 40, false, "ps-nop"), mkVeto("ai", "模型恶意分 5%")},
         0, false, ""},

        {"铁证不可被否决（AI 否决 + 病毒库铁证 ⇒ 仍 2 档）",
         {mkVeto("ai", "模型恶意分 3%"), mk("hash", 2, 100, true, "sfx")},
         2, true, "hash"},

        // ---- 2026-10-18 新增：放行后监控升级改为独立一票 ----
        {"放行后监控升级：behavior(1) + observe(2) 两引擎 ⇒ 2 档",
         {mk("behavior", 1, 55, false, "ps-nop"), mkObserve()},
         2, false, "observe"},

        {"运行期实测(vetoProof) 免疫静态否决（AI 说干净也降不下来）",
         {mkObserve(), mkVeto("ai", "模型恶意分 2%")},
         2, false, "observe"},
    };

    int pass = 0;
    std::ostringstream rep;
    for (const auto& c : cases) {
        Verdict v = Arbitrate(c.in);
        bool ok = (v.level == c.wantLevel) && (v.hard == c.wantHard);
        if (ok && c.wantPrimary[0] != '\0') ok = (v.primary == c.wantPrimary);
        rep << (ok ? "[ ok ] " : "[FAIL] ") << c.name
            << "  → level=" << v.level << " hard=" << (v.hard ? "1" : "0")
            << " primary=" << v.primary << "  (" << v.note << ")\n";
        if (ok) ++pass;
    }
    rep << "== 仲裁自测：" << pass << " / " << cases.size() << " ==\n";
    if (report) *report = rep.str();
    return pass == (int)cases.size();
}

}  // namespace arb
}  // namespace sf
