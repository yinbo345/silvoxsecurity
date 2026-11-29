// resultstore.cpp — 扫描结果写入契约的实现（契约见 resultstore.h）
//
// 本文件把 service.cpp 里重复了 4 遍的写样板收敛成三个函数，
// 并把「风险只升不降」这一不变式固化在实现里（而非依赖调用方自觉）。
#include "resultstore.h"
#include "sfutils.h"    // NowStr

namespace sf {

// 大小写不敏感的 path 判等：统一走 sfutils，避免各写一份导致判等失败。
static bool SameKeyCi(const std::string& a, const std::string& b) {
    if (a.size() != b.size()) return false;
    for (size_t i = 0; i < a.size(); ++i) {
        char x = a[i], y = b[i];
        if (x >= 'A' && x <= 'Z') x = (char)(x - 'A' + 'a');
        if (y >= 'A' && y <= 'Z') y = (char)(y - 'A' + 'a');
        if (x != y) return false;
    }
    return true;
}

bool AddFinding(const Finding& f) {
    std::lock_guard<std::mutex> lk(g_resultMutex);

    // 去重键：优先 path（同一文件只留一条），path 为空时退化为 title。
    // ⚠️ 这条退化规则很重要：非文件类发现（注册表项、计划任务、Defender 状态）
    //    path 恒为空，若不做 title 去重，每次巡检都会追加一条重复记录，
    //    几小时后扩展面板里就会堆出上百条同样的「注册表自启动」。
    bool dup = false;
    for (const auto& e : g_result.findings) {
        if (!f.path.empty()) {
            if (!e.path.empty() && SameKeyCi(e.path, f.path)) { dup = true; break; }
        } else {
            if (e.path.empty() && SameKeyCi(e.title, f.title)) { dup = true; break; }
        }
    }
    if (dup) return false;

    g_result.findings.push_back(f);
    g_result.timestamp = NowStr();
    return true;
}

bool AddFinding(const std::string& category, const std::string& severity,
                const std::string& title,    const std::string& detail,
                const std::string& path,     const std::string& ioc,
                int weight) {
    Finding f;
    f.category = category;
    f.severity = severity;
    f.title    = title;
    f.detail   = detail;
    f.path     = path;
    f.ioc      = ioc;
    f.weight   = weight;
    return AddFinding(f);
}

void EscalateInfected(int minScore) {
    std::lock_guard<std::mutex> lk(g_resultMutex);
    g_result.status = "infected";
    /* ★★★ 2026-11-28：**不再计算「环境风险分」**。
       这个分数是「环境检测」时期的遗留物：把各类证据的权重（高 60 / 中 30 / 低 10）
       累加起来当一个"整机评分"（0–300）显示在首页与扩展面板上。
       它有三个绕不过去的毛病：
         ① **只升不降**（见下方历史注释）⇒ 威胁清掉了分数还挂着，界面永远"有风险"；
         ② 不同来源的权重相加没有可比性，"220 分"对用户没有任何可解释的含义；
         ③ 实机上它是误报的主要来源之一 —— 一条启发式的分就能把整机判成"高危环境"。
       判定强度本身已经在每条 finding 的 severity 与仲裁档位里表达清楚了，
       不需要再合成一个人造总分。主防 GUI 首页与浏览器扩展都不再展示它。
       ★ 参数保留是为了不动 4 个调用点（resmon.cpp / service.cpp ×3），语义上已无作用。 */
    (void)minScore;
    g_result.timestamp = NowStr();
}

ScanResult Snapshot() {
    std::lock_guard<std::mutex> lk(g_resultMutex);
    return g_result;   // 持锁深拷贝后立刻释放，调用方拿到的副本可自由使用
}

}  // namespace sf
