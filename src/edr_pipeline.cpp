// edr_pipeline.cpp —— 统一事件账本（2026-10-31）
//
// 职责只有三件：
//   1. 收：Publish() 把事件写进环形账本（线程安全、无阻塞、不读盘）
//   2. 归属：按 pid + 时间窗把事件挂到对应的 Incident 上（行为链的数据来源）
//   3. 出：BuildIncidentJson() / BuildGraphJson() 给 GUI 取
//
// ★ 刻意不做的事：
//   · 不在这里判定。判定在引擎池里，结论以 OpenIncident 的形式回到账本。
//   · 不在这里处置。处置在处置门，结果以 RecordAction 回到账本。
//   这样"账本"是唯一事实来源，而不是又一个逻辑分支。

#include "edr_event.h"

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstdio>
#include <functional>
#include <memory>
#include <sstream>
#include <unordered_map>

namespace sf {
namespace edr {
namespace {

// ── 容量 ───────────────────────────────────────────────────────────────
// 3000 条事件 ≈ 10~30 分钟的实时活动（视机器繁忙程度）。
// 刻意小：账本是为了"解释刚才发生了什么"，不是长期日志库。
constexpr size_t kMaxEvents = 3000;
constexpr size_t kMaxIncidents = 200;

// 事件自动归属的时间窗：进程起来后 60 秒内的动作都算这次活动。
constexpr uint64_t kAttachWindowMs = 60ull * 1000ull;

// 单条案卷的时间线上限。
//
// 【为什么必须封顶】自动归属意味着「案卷期内该 pid 的**所有**事件都往这里塞」。
//   一个解压程序、一个挖矿进程会在几十秒内产生成千上万条 FileLand ——
//   不封顶的话每条案卷都是一个只增不减的 vector，200 条案卷最坏能把进程撑爆。
//   账本是「解释刚才发生了什么」，不是「完整审计」：400 条足够看出行为轮廓
//   （落地→写启动项→外联→注入，通常是几十条量级）。
constexpr size_t kMaxTimelinePerIncident = 400;

void TrimTimeline(Incident& inc) {
    if (inc.timeline.size() <= kMaxTimelinePerIncident) return;
    // 一次丢够（而不是每条丢一个），摊还到 O(1)：否则洪水期每条事件都要搬 400 个元素。
    const size_t drop = inc.timeline.size() - kMaxTimelinePerIncident;
    inc.timeline.erase(inc.timeline.begin(),
                       inc.timeline.begin() + static_cast<std::ptrdiff_t>(drop));
}

std::mutex g_mtx;
std::deque<Event> g_events;
std::deque<Incident> g_incidents;   // 时间升序，超出从头部丢
uint64_t g_total = 0;
uint64_t g_dropped = 0;
uint32_t g_seq = 0;                 // 当日序号，用于生成 code

// 最新一条案卷的时间戳（0 = 从来没有）。
// 只为一件事存在：WantsEvents() 的**无锁快速门** —— 采集器每次文件/网络/注册表
// 事件都会问一句，而空闲机器上必然没有案卷，不该为此取互斥量。
std::atomic<uint64_t> g_newestIncidentMs{ 0 };

/* ── 预采集环形缓冲（2026-11-15）────────────────────────────────────────
   【为什么必须有】开卷发生在"判定成立"那一刻，而 WantsEvents 闸门只放行
   **案卷期内**的事件。进程从启动到被判定这段（ProcStart、已落地的文件、
   已连出去的 IP）全在开卷之前 ⇒ 永久丢失。实测：被终止的高危样本
   `events = 0`，拓扑只剩「主体 + 处理结果」两个节点，看起来就像没做。

   这里留一份最近 2048 条的副本，开卷时按 pid + 时间窗回填到新案卷头部。
   代价：每条事件一次互斥 + 一次结构拷贝。实测 iowatch/netwatch/auditapi
   合计 <50 条/秒，一秒钟几十次微秒级加锁，可忽略；空闲时为零。

   锁序：OpenIncident(持 g_mtx) → Backfill(取 g_ringMtx)；
        Publish(RingPush 只取 g_ringMtx) —— 不构成环，不会死锁。 */
constexpr size_t kRingSlots = 2048;
constexpr uint64_t kBackfillWindowMs = 30ull * 1000ull;   // 往回看 30 秒
std::array<Event, kRingSlots> g_ring;
size_t g_ringPos = 0;
std::mutex g_ringMtx;

void RingPush(const Event& ev) {
    std::lock_guard<std::mutex> lk(g_ringMtx);
    g_ring[g_ringPos] = ev;
    g_ringPos = (g_ringPos + 1) % kRingSlots;
}

/* 把该 pid 在 [开卷时刻-30s, 开卷时刻+2s] 内的事件按时间序回填。
   +2s 是给"判定略晚于事件"留的余量；上界必须卡死，否则会把后来的事件
   也吸进来，等同于把没发生的事写进时间线。 */
void Backfill(Incident& inc) {
    if (inc.pid == 0) return;
    std::vector<Event> pick;
    {
        std::lock_guard<std::mutex> lk(g_ringMtx);
        for (size_t i = 0; i < kRingSlots; ++i) {
            const Event& e = g_ring[i];
            if (e.pid != inc.pid) continue;
            if (e.atMs + kBackfillWindowMs < inc.atMs) continue;
            if (e.atMs > inc.atMs + 2000) continue;
            pick.push_back(e);
        }
    }
    if (pick.empty()) return;
    std::sort(pick.begin(), pick.end(),
              [](const Event& x, const Event& y) { return x.atMs < y.atMs; });
    for (auto& e : pick) {
        e.incident = inc.code;
        inc.timeline.push_back(e);
    }
    TrimTimeline(inc);
}


uint64_t NowMs() {
    using namespace std::chrono;
    return duration_cast<milliseconds>(steady_clock::now().time_since_epoch()).count();
}

// 同日判断（用系统时钟取日期，仅用于 code 命名）
void TodayYmd(int* y, int* m, int* d) {
    using namespace std::chrono;
    std::time_t t = system_clock::to_time_t(system_clock::now());
    std::tm tmv{};
#if defined(_WIN32)
    localtime_s(&tmv, &t);
#else
    localtime_r(&t, &tmv);
#endif
    *y = tmv.tm_year + 1900;
    *m = tmv.tm_mon + 1;
    *d = tmv.tm_mday;
}

std::string JsonEsc(const std::string& s) {
    std::string o;
    o.reserve(s.size() + 8);
    for (unsigned char c : s) {
        switch (c) {
        case '"': o += "\\\""; break;
        case '\\': o += "\\\\"; break;
        case '\n': o += "\\n"; break;
        case '\r': o += "\\r"; break;
        case '\t': o += "\\t"; break;
        default:
            if (c < 0x20) {
                char buf[8];
                std::snprintf(buf, sizeof(buf), "\\u%04x", c);
                o += buf;
            } else {
                o += static_cast<char>(c);
            }
        }
    }
    return o;
}

// ── 实时推送（2026-11-15）──────────────────────────────────────────────
// 【为什么是回调】账本不知道管道、不知道订阅表，也不该知道。它只负责
//   在"有新东西"时叫一声；谁听、传给谁，由 service 决定。这样
//   ① 账本能脱离服务单独自测（--edr-selftest 不用起管道）
//   ② 推送出问题可以只删掉注册那一行，账本行为一字不变
//   ③ 换传输（管道→别的）不用动账本
static std::shared_ptr<std::function<void(const std::string&)>> g_sink;

// ★ 必须在 g_mtx **之外**调用。
//   理由：sink 最终会去取 service 的订阅表锁（g_subMtx）。若在账本锁内回调，
//   两把锁就形成嵌套，而采集器线程（文件/网络事件）会跟着被界面的写阻塞卡住 ——
//   卡的是实时防护本身，不是界面。所有推送点都是「锁内凑数据、锁外发出去」。
static void Emit(const std::string& js) {
    auto s = std::atomic_load(&g_sink);
    if (s && *s) (*s)(js);
}

// 推送预算：每条案卷最多推这么多事件帧。
// 【为什么要有】案卷期内该 pid 的所有动作都进时间线（上限 400），
//   但如果每条都推一帧，一次解压/挖矿能有上千帧 → 管道与界面的负载
//   与"实时"带来的收益完全不成比例。
//   界面本来就只在拓扑里展示有限的节点，完整数据走一次 edr-report 拉。
//   所以推送只负责"让图动起来"，超出预算就不再推（账本仍然完整）。
constexpr size_t kPushBudgetPerIncident = 120;
std::unordered_map<std::string, size_t> g_pushUsed;

// 只在开新案卷时清理（低频），避免给每条事件都加一次查表成本。
void PrunePushBudget() {
    if (g_pushUsed.size() <= kMaxIncidents * 2) return;
    for (auto it = g_pushUsed.begin(); it != g_pushUsed.end();) {
        if (!FindIncident(it->first).code.empty()) ++it; else it = g_pushUsed.erase(it);
    }
    if (g_pushUsed.size() > kMaxIncidents * 4) g_pushUsed.clear();   // 兜底
}

static std::string Num(long long v) { return std::to_string(v); }

// 事件帧：{ ev:"edr", t:"ev", inc, kind, pid, rel, img, tgt }
// 字段刻意短（img/tgt 而非 image/target）—— 这是每事件一帧的高频路径。
static std::string BuildEventFrame(const Event& ev, uint64_t incAt) {
    long long rel = static_cast<long long>(ev.atMs) - static_cast<long long>(incAt);
    if (rel < 0) rel = 0;
    std::string o;
    o.reserve(160 + ev.incident.size() + ev.target.size());
    o += "{\"ev\":\"edr\",\"t\":\"ev\",\"inc\":\"";
    o += JsonEsc(ev.incident);
    o += "\",\"kind\":\""; o += KindName(ev.kind);
    o += "\",\"pid\":"; o += Num(ev.pid);
    o += ",\"rel\":"; o += Num(rel);
    o += ",\"img\":\""; o += JsonEsc(ev.image);
    o += "\",\"tgt\":\""; o += JsonEsc(ev.target);
    o += "\"}";
    return o;
}

// 案卷帧：{ ev:"edr", t:"inc"|"upd", code, pid, img, threat, tech, lv, act, n }
//   inc = 新开案卷（前端插一行并直接起图）
//   upd = 同进程二次判定合并到已有案卷（等级/威胁可能变，图不变）
static std::string BuildIncidentFrame(const Incident& inc, bool merged) {
    std::string o;
    o.reserve(240 + inc.image.size() + inc.threat.size());
    o += "{\"ev\":\"edr\",\"t\":\"";
    o += merged ? "upd" : "inc";
    o += "\",\"code\":\""; o += JsonEsc(inc.code);
    o += "\",\"pid\":"; o += Num(inc.pid);
    o += ",\"img\":\""; o += JsonEsc(inc.image);
    o += "\",\"threat\":\""; o += JsonEsc(inc.threat);
    o += "\",\"tech\":\""; o += JsonEsc(inc.technique);
    o += "\",\"lv\":"; o += Num(inc.level);
    o += ",\"act\":\""; o += DispositionName(inc.action);
    o += "\",\"n\":"; o += Num(static_cast<long long>(inc.timeline.size()));
    o += "}";
    return o;
}


int FindAttachTarget(const std::string& pidImage, uint32_t pid, uint64_t atMs) {
    (void)pidImage;
    for (size_t i = g_incidents.size(); i-- > 0;) {
        const Incident& inc = g_incidents[i];
        if (inc.pid != pid) continue;
        if (atMs < inc.atMs) continue;                    // 早于实例，不挂
        if (atMs - inc.atMs > kAttachWindowMs) break;     // 已超出窗口（更早的更不可能）
        return static_cast<int>(i);
    }
    return -1;
}

} // namespace

const char* KindName(Kind k) {
    switch (k) {
    case Kind::ProcStart: return "proc_start";
    case Kind::ProcExit: return "proc_exit";
    case Kind::FileWrite: return "file_write";
    case Kind::FileLand: return "file_land";
    case Kind::NetConnect: return "net_connect";
    case Kind::RegSet: return "reg_set";
    case Kind::ImageLoad: return "image_load";
    case Kind::ApiCall: return "api_call";
    case Kind::SandboxVerdict: return "sandbox_verdict";
    case Kind::ScanVerdict: return "scan_verdict";
    case Kind::ActionTaken: return "action_taken";
    }
    return "unknown";
}

const char* DispositionName(Disposition d) {
    switch (d) {
    case Disposition::Log: return "log";
    case Disposition::Notify: return "notify";
    case Disposition::Terminate: return "terminate";
    case Disposition::Block: return "block";
    }
    return "log";
}

// ── 推送出口（匿名 namespace 之外：要能被 service 链接到）─────────────
void SetSink(std::function<void(const std::string&)> fn) {
    if (!fn) {
        std::atomic_store(&g_sink, std::shared_ptr<std::function<void(const std::string&)>>());
        return;
    }
    std::atomic_store(&g_sink,
        std::make_shared<std::function<void(const std::string&)>>(std::move(fn)));
}

// ── 唯一入口 ────────────────────────────────────────────────────────────
void Publish(const Event& evIn) {
    Event ev = evIn;
    if (ev.atMs == 0) ev.atMs = NowMs();

    /* ★ 无条件进预采集缓冲（2026-11-15）：采集器现在不再用 WantsEvents 预过滤，
       所有事件都到这里，才有机会在开卷时回填判定期内发生的事。 */
    RingPush(ev);

    // 锁内只做账本，锁外发帧（sink 会取 service 的锁，锁内回调 = 嵌套锁）
    std::string pushJson;
    bool attached = false;
    {
        std::unique_lock<std::mutex> lk(g_mtx);

        // 自动归属：采集器不知道 incident 很正常（事件先发生、判定后成立），
        // 这里按 pid + 时间窗补上，让行为链无需各采集器配合就能挂齐。
        if (ev.incident.empty()) {
            const int idx = FindAttachTarget(ev.image, ev.pid, ev.atMs);
            if (idx >= 0) {
                ev.incident = g_incidents[idx].code;
                g_incidents[idx].timeline.push_back(ev);
                TrimTimeline(g_incidents[idx]);
                attached = true;
            }
        } else {
            // 采集器明确指定了归属：只收时间线，不重复入队
            for (auto& inc : g_incidents) {
                if (inc.code == ev.incident) {
                    inc.timeline.push_back(ev);
                    TrimTimeline(inc);
                    attached = true;
                    break;
                }
            }
        }

        ++g_total;      // 总量统计全部到达的事件（含未归属），stats 才反映真实流量
        /* ★ 只有归属到案卷的事件才进 g_events。采集器不再预过滤之后，
           全收会在几秒内把 3000 条缓冲冲干净 —— 案卷期内的事件反而被挤掉，
           那是最该留下的那批。未归属的事件只留在环形缓冲里，等开卷回填。 */
        if (attached) {
            g_events.push_back(ev);
            while (g_events.size() > kMaxEvents) {
                g_events.pop_front();
                ++g_dropped;
            }
        }

        // 只有"归属到了某条案卷"的事件才值得推 —— 未归属的事件界面上没有落点，
        // 推过去只会让前端做一次无用的重绘。
        if (!ev.incident.empty()) {
            size_t& used = g_pushUsed[ev.incident];
            if (used < kPushBudgetPerIncident) {
                ++used;
                // ★ 不能用 FindIncident()：它也取 g_mtx，这里已持有 ⇒ 自死锁。
                //   直接遍历内部 deque 取 atMs（已有锁，零成本）。
                for (const auto& inc : g_incidents) {
                    if (inc.code == ev.incident) {
                        pushJson = BuildEventFrame(ev, inc.atMs);
                        break;
                    }
                }
            }
        }
    }
    if (!pushJson.empty()) Emit(pushJson);
}

std::vector<Event> RecentEvents(size_t n) {
    std::lock_guard<std::mutex> lk(g_mtx);
    const size_t take = std::min(n, g_events.size());
    return std::vector<Event>(g_events.end() - static_cast<std::ptrdiff_t>(take), g_events.end());
}

std::vector<Incident> RecentIncidents(size_t n) {
    std::lock_guard<std::mutex> lk(g_mtx);
    std::vector<Incident> out;
    const size_t take = std::min(n, g_incidents.size());
    for (size_t i = 0; i < take; ++i) {
        out.push_back(g_incidents[g_incidents.size() - 1 - i]); // 时间降序
    }
    return out;
}

Incident FindIncident(const std::string& code) {
    std::lock_guard<std::mutex> lk(g_mtx);
    for (const auto& inc : g_incidents) {
        if (inc.code == code) return inc;
    }
    return Incident{};
}

// ── 登记告警实例 ────────────────────────────────────────────────────────
std::string OpenIncident(const Incident& incIn) {
    std::unique_lock<std::mutex> lk(g_mtx);

    Incident inc = incIn;
    if (inc.atMs == 0) inc.atMs = NowMs();
    if (inc.code.empty()) {
        int y = 0, m = 0, d = 0;
        TodayYmd(&y, &m, &d);
        char buf[32];
        std::snprintf(buf, sizeof(buf), "AL-%04d%02d%02d-%04u", y, m, d, ++g_seq);
        inc.code = buf;
    }

    // 同一 pid 在时间窗内已有实例 → 合并（银狐一次落 8 个副本不该产生 8 条告警）
    const int idx = FindAttachTarget(inc.image, inc.pid, inc.atMs);
    if (idx >= 0 && (inc.atMs - g_incidents[idx].atMs) <= kAttachWindowMs) {
        Incident& old = g_incidents[idx];
        if (inc.level > old.level) old.level = inc.level;
        if (static_cast<int>(inc.action) > static_cast<int>(old.action)) old.action = inc.action;
        if (old.threat.empty()) old.threat = inc.threat;
        if (!inc.detail.empty()) {
            if (!old.detail.empty()) old.detail += " | ";
            old.detail += inc.detail;
        }
        // 合并也要告诉界面：等级/威胁名可能刚被抬高了，用户看到的那一行必须跟着变。
        // 反例：同一进程先判"可疑"后判"高危"，若只在首次推送，界面会永远停在"可疑"。
        std::string json = BuildIncidentFrame(old, true);
        const std::string code = old.code;
        lk.unlock();
        Emit(json);
        return code;   // 复用已有 code
    }

    g_incidents.push_back(inc);
    /* ★ 回填判定期之前的事件（2026-11-15）：ProcStart、已落地的文件、
       已连出去的 IP 都在开卷之前发生，不回填的话新案卷 timeline 是空的，
       界面上只剩「主体 + 处理结果」两个节点 —— 看起来像功能没做。 */
    Backfill(g_incidents.back());
    // 更新快速门的时间戳。只在变新时写，避免多线程下无意义地反复 store。
    {
        const uint64_t prev = g_newestIncidentMs.load(std::memory_order_relaxed);
        if (inc.atMs > prev) g_newestIncidentMs.store(inc.atMs, std::memory_order_relaxed);
    }
    while (g_incidents.size() > kMaxIncidents) g_incidents.pop_front();

    // 新案卷：清预算 + 推一帧（前端据此立刻插行并起图，不用等下一次查询）
    PrunePushBudget();
    g_pushUsed[inc.code] = 0;
    std::string json = BuildIncidentFrame(inc, false);
    const std::string code = inc.code;
    lk.unlock();
    Emit(json);
    return code;
}

bool WantsEvents(uint32_t pid) {
    if (pid == 0) return false;

    const uint64_t now = NowMs();
    // ★ 无锁快速门：最近一条案卷都早于时间窗 ⇒ 不可能有可归属的案卷。
    //   采集器（iowatch / netwatch / auditapi）每次事件都会问一句，
    //   空闲时这里的花费只有一次 relaxed 原子读，绝不取锁。
    //   ⚠️ 距离按**绝对值**算：案卷时间戳可能略大于 now（判定发生在 ProcStart
    //      那一拍的毫秒边界上，或时钟微调），把它当"过期"会让刚开的案卷
    //      一条事件都收不到 —— 而这种失效完全静默（行为链空着，界面显示
    //      "该进程没有其他动作"，看起来像样本本来就很干净）。
    const uint64_t newest = g_newestIncidentMs.load(std::memory_order_relaxed);
    if (newest == 0) return false;
    const uint64_t gap = (now >= newest) ? (now - newest) : (newest - now);
    if (gap > kAttachWindowMs) return false;

    std::lock_guard<std::mutex> lk(g_mtx);
    // 这里刻意**不复用** FindAttachTarget：那个函数是"事件该挂到哪条案卷上"，
    // 判据是"事件不得早于案卷"。而本函数问的是"这个 pid 现在是否处于观察期"，
    // 该问题对称 —— 用前者的严格性会把未来 1 毫秒的案卷判成"不存在"。
    for (size_t i = g_incidents.size(); i-- > 0;) {
        const Incident& inc = g_incidents[i];
        if (inc.pid != pid) continue;
        const uint64_t d = (now >= inc.atMs) ? (now - inc.atMs) : (inc.atMs - now);
        if (d <= kAttachWindowMs) return true;
        // 队列按时间升序：已经比窗口更早的案卷，再往前只会更早，不必再看。
        if (now > inc.atMs && now - inc.atMs > kAttachWindowMs) break;
    }
    return false;
}

void RecordAction(const std::string& code, Disposition action, const std::string& detail) {
    std::string pushJson;
    {
        std::unique_lock<std::mutex> lk(g_mtx);
        for (auto& inc : g_incidents) {
            if (inc.code != code) continue;
            if (static_cast<int>(action) > static_cast<int>(inc.action)) inc.action = action;
            if (!detail.empty()) {
                if (!inc.detail.empty()) inc.detail += " | ";
                inc.detail += detail;
            }
            // 处置本身也进时间线：这样"我处理过了"可追溯
            Event ev;
            ev.atMs = NowMs();
            ev.kind = Kind::ActionTaken;
            ev.pid = inc.pid;
            ev.ppid = inc.ppid;
            ev.image = inc.image;
            ev.target = detail;
            ev.incident = inc.code;
            ev.source = "disposition";
            inc.timeline.push_back(ev);
            TrimTimeline(inc);
            g_events.push_back(ev);
            while (g_events.size() > kMaxEvents) { g_events.pop_front(); ++g_dropped; }

            // 处置帧：前端把拓扑根节点染成"已处置"色，并在末端加一个动作节点。
            // 这一帧不受 push 预算限制 —— 每条案卷只会处置一次，永远不会成为热点。
            pushJson = BuildEventFrame(ev, inc.atMs);
            // 顺带把新的处置档位带上（前端头部显示"处置"字段要立刻变）
            {
                const std::string act = DispositionName(inc.action);
                pushJson.insert(pushJson.size() - 1, ",\"act\":\"" + act + "\"");
            }
            break;
        }
    }
    if (!pushJson.empty()) Emit(pushJson);
}

// ── 输出 ────────────────────────────────────────────────────────────────
std::string BuildIncidentJson(const std::string& code) {
    Incident inc = FindIncident(code);
    if (inc.code.empty()) return "{\"ok\":false,\"error\":\"incident not found\"}";

    std::ostringstream o;
    o << "{\"ok\":true,\"code\":\"" << JsonEsc(inc.code) << "\""
      << ",\"atMs\":" << inc.atMs
      << ",\"pid\":" << inc.pid
      << ",\"ppid\":" << inc.ppid
      << ",\"image\":\"" << JsonEsc(inc.image) << "\""
      << ",\"cmdline\":\"" << JsonEsc(inc.cmdline) << "\""
      << ",\"threat\":\"" << JsonEsc(inc.threat) << "\""
      << ",\"technique\":\"" << JsonEsc(inc.technique) << "\""
      << ",\"detail\":\"" << JsonEsc(inc.detail) << "\""
      << ",\"level\":" << inc.level
      << ",\"action\":\"" << DispositionName(inc.action) << "\""
      << ",\"timeline\":[";

    for (size_t i = 0; i < inc.timeline.size(); ++i) {
        const Event& e = inc.timeline[i];
        if (i) o << ",";
        const long long rel = static_cast<long long>(e.atMs) - static_cast<long long>(inc.atMs);
        o << "{\"rel\":" << rel   // ★ 保留负值：回填的前置事件负于判定时刻，钳成 0 会让整条链都显示「判定」
          << ",\"kind\":\"" << KindName(e.kind) << "\""
          << ",\"pid\":" << e.pid
          << ",\"ppid\":" << e.ppid
          << ",\"image\":\"" << JsonEsc(e.image) << "\""
          << ",\"target\":\"" << JsonEsc(e.target) << "\""
          << ",\"source\":\"" << JsonEsc(e.source ? e.source : "") << "\"}";
    }
    o << "]}";
    return o.str();
}

std::string BuildGraphJson(int limit) {
    if (limit <= 0 || limit > 500) limit = 120;
    std::vector<Event> evs = RecentEvents(static_cast<size_t>(limit));
    uint64_t total = 0, dropped = 0;
    {
        std::lock_guard<std::mutex> lk(g_mtx);
        total = g_total;
        dropped = g_dropped;
    }

    std::ostringstream o;
    o << "{\"ok\":true,\"stats\":{\"total\":" << total << ",\"dropped\":" << dropped
      << ",\"incidents\":" << RecentIncidents(1).size() << "},\"events\":[";
    for (size_t i = 0; i < evs.size(); ++i) {
        const Event& e = evs[i];
        if (i) o << ",";
        o << "{\"atMs\":" << e.atMs
          << ",\"kind\":\"" << KindName(e.kind) << "\""
          << ",\"pid\":" << e.pid
          << ",\"ppid\":" << e.ppid
          << ",\"image\":\"" << JsonEsc(e.image) << "\""
          << ",\"target\":\"" << JsonEsc(e.target) << "\""
          << ",\"incident\":\"" << JsonEsc(e.incident) << "\""
          << ",\"source\":\"" << JsonEsc(e.source ? e.source : "") << "\"}";
    }
    o << "]}";
    return o.str();
}

std::string BuildIncidentsJson(size_t n) {
    const std::vector<Incident> list = RecentIncidents(n);
    std::ostringstream o;
    o << "{\"ok\":true,\"incidents\":[";
    for (size_t i = 0; i < list.size(); ++i) {
        const Incident& inc = list[i];
        if (i) o << ",";
        o << "{\"code\":\"" << JsonEsc(inc.code) << "\""
          << ",\"atMs\":" << inc.atMs
          << ",\"pid\":" << inc.pid
          << ",\"ppid\":" << inc.ppid
          << ",\"image\":\"" << JsonEsc(inc.image) << "\""
          << ",\"threat\":\"" << JsonEsc(inc.threat) << "\""
          << ",\"technique\":\"" << JsonEsc(inc.technique) << "\""
          << ",\"detail\":\"" << JsonEsc(inc.detail) << "\""
          << ",\"level\":" << inc.level
          << ",\"action\":\"" << DispositionName(inc.action) << "\""
          << ",\"events\":" << inc.timeline.size();
        /* ★ 2026-11-17（B1）：多维证据随案卷下发，GUI 才能显示"这条链有几条证据、跨几个阶段"。
           数组为空时也输出空数组（前端不必判空类型）。 */
        o << ",\"engineCount\":" << inc.engineCount << ",\"stages\":[";
        for (size_t k = 0; k < inc.stages.size(); ++k) {
            if (k) o << ",";
            o << "\"" << JsonEsc(inc.stages[k]) << "\"";
        }
        o << "],\"evidence\":[";
        for (size_t k = 0; k < inc.evidence.size(); ++k) {
            if (k) o << ",";
            o << "\"" << JsonEsc(inc.evidence[k]) << "\"";
        }
        o << "]}";
    }
    o << "]}";
    return o.str();
}

// ── 自测 ────────────────────────────────────────────────────────────────
// 不依赖外部状态：清空 → 造事件 → 验归属/合并/JSON。
int SelfTest() {
    int fail = 0;
    {
        std::lock_guard<std::mutex> lk(g_mtx);
        g_events.clear();
        g_incidents.clear();
        g_total = 0;
        g_dropped = 0;
        g_newestIncidentMs.store(0, std::memory_order_relaxed);
    }
    {
        // 回填会从环形缓冲里捞事件 —— 自测必须先清干净，否则上一轮残留会污染断言
        std::lock_guard<std::mutex> lk(g_ringMtx);
        for (auto& e : g_ring) e = Event();
        g_ringPos = 0;
    }

    // ① 一条告警实例 + 它之前的两条事件（模拟"事件先发生、判定后成立"）
    Event a;
    a.kind = Kind::ProcStart;
    a.pid = 1234;
    a.ppid = 987;
    a.image = "C:\\Temp\\a.exe";
    a.source = "etwproc";
    a.atMs = NowMs();
    Publish(a);

    Event b;
    b.kind = Kind::FileLand;
    b.pid = 1234;
    b.image = "C:\\Temp\\a.exe";
    b.target = "C:\\Temp\\b.dll";
    b.source = "landed";
    b.atMs = a.atMs + 120;
    Publish(b);

    Incident inc;
    inc.pid = 1234;
    inc.ppid = 987;
    inc.image = "C:\\Temp\\a.exe";
    inc.threat = "ML.Trojan";
    inc.technique = "T1059";
    inc.detail = "命令行包含 -enc";
    inc.level = 2;
    inc.action = Disposition::Terminate;
    inc.atMs = b.atMs + 10;
    const std::string code = OpenIncident(inc);
    if (code.empty()) { ++fail; }

    // ② 同 pid 再来一条事件 → 应自动挂到该实例
    Event c;
    c.kind = Kind::NetConnect;
    c.pid = 1234;
    c.image = "C:\\Temp\\a.exe";
    c.target = "evil.example:443";
    c.source = "netwatch";
    c.atMs = inc.atMs + 50;
    Publish(c);

    Incident got = FindIncident(code);
    /* 期望 3：回填拿到 a（ProcStart）与 b（FileLand）两条前置事件，
       再挂上 c。回填生效前这里是 1（只剩 inc.atMs 之后的 c），
       而那正是线上 events=0、拓扑只有两个节点的成因。 */
    if (got.timeline.size() != 3) ++fail;

    // ②b 回填只认同 pid：别的进程在同期的事件不能混进来
    {
        Event other;
        other.kind = Kind::FileLand;
        other.pid = 4321;
        other.image = "C:\\Temp\\other.exe";
        other.target = "C:\\Temp\\x.dat";
        other.source = "iowatch";
        other.atMs = inc.atMs - 100;
        Publish(other);
        Incident g2 = FindIncident(code);
        for (const auto& e : g2.timeline) if (e.pid == 4321) { ++fail; break; }
    }

    // ②c 超出回看窗口（30s）的旧事件不得回填 —— 上界卡不死就等于把没发生的事写进时间线
    {
        Event old;
        old.kind = Kind::FileLand;
        old.pid = 5555;
        old.image = "C:\\Temp\\old.exe";
        old.target = "C:\\Temp\\o.dat";
        old.source = "iowatch";
        old.atMs = inc.atMs - 40000;
        Publish(old);
        Incident oi;
        oi.pid = 5555;
        oi.threat = "selftest";
        oi.level = 2;
        oi.atMs = inc.atMs;
        const std::string oc = OpenIncident(oi);
        if (!FindIncident(oc).timeline.empty()) ++fail;
    }

    // ③ 同 pid 第二个实例 → 应合并复用 code，不产生新实例
    Incident inc2 = inc;
    inc2.atMs = inc.atMs + 1000;
    inc2.detail = "第二条证据";
    const std::string code2 = OpenIncident(inc2);
    if (code2 != code) ++fail;
    got = FindIncident(code);
    if (got.detail.find("第二条证据") == std::string::npos) ++fail;

    // ④ 高频闸门：有案卷的 pid 放行，别的 pid / pid=0 挡住
    //    （这条挡错了的后果：要么行为链全空，要么账本被良性噪音冲干净）
    if (!WantsEvents(1234)) ++fail;
    if (WantsEvents(4321)) ++fail;
    if (WantsEvents(0)) ++fail;

    // ⑤ JSON 可解析形态（粗验：有 key、括号配平）
    const std::string js = BuildIncidentJson(code);
    if (js.find("\"timeline\":") == std::string::npos) ++fail;
    if (js.find("\"ok\":true") == std::string::npos) ++fail;

    // ⑥ 处置回写
    RecordAction(code, Disposition::Block, "已隔离 C:\\Temp\\b.dll");
    got = FindIncident(code);
    if (got.action != Disposition::Block) ++fail;
    if (got.timeline.empty() || got.timeline.back().kind != Kind::ActionTaken) ++fail;

    // ⑦ 不存在的 code
    if (FindIncident("AL-NOPE").code.empty() == false) ++fail;

    // ⑧ 时间线封顶：狂发事件不能把单条案卷撑爆（解压程序/挖矿几十秒上千条是常态）
    {
        Incident big;
        big.pid = 5678;
        big.image = "C:\\Temp\\big.exe";
        big.threat = "test";
        big.atMs = NowMs();
        const std::string c8 = OpenIncident(big);
        for (int i = 0; i < 500; ++i) {
            Event e;
            e.kind = Kind::FileLand;
            e.pid = 5678;
            e.image = "C:\\Temp\\big.exe";
            e.target = "C:\\Temp\\f" + std::to_string(i) + ".dll";
            e.atMs = big.atMs + 1;
            e.source = "test";
            Publish(e);
        }
        const Incident got8 = FindIncident(c8);
        if (got8.timeline.size() != kMaxTimelinePerIncident) ++fail;
    }

    /* ⑨ 推送链路：注册 sink 后，新案卷 / 新事件 / 新处置必须真的发出去。
       ★ 「接上了」不等于「在流动」—— 这一项专门验后半句。
         没有它的话，「sink 注册了但账本从来不叫」和「一切正常」在外部
         完全同形：界面上就是永远不动，而日志里一句异常都没有。 */
    {
        std::vector<std::string> frames;
        SetSink([&frames](const std::string& js) { frames.push_back(js); });

        Incident p9;
        p9.pid = 9090;
        p9.image = "C:\\Temp\\p9.exe";
        p9.threat = "ML.Ransom";
        p9.technique = "T1486";
        p9.level = 2;
        p9.atMs = NowMs();
        const std::string c9 = OpenIncident(p9);
        if (c9.empty()) ++fail;
        if (frames.empty()) ++fail;
        else {
            if (frames.back().find("\"t\":\"inc\"") == std::string::npos) ++fail;
            if (frames.back().find(c9) == std::string::npos) ++fail;
      }
        // 合并同一 pid 的二次判定 → 必须是 upd 帧（否则界面上的等级永远停在旧值）
        {
            const size_t b0 = frames.size();
            Incident dup = p9;
            dup.level = 1;              // 故意给个更低的值：等级只能升不能降
            dup.atMs = p9.atMs + 5;
            OpenIncident(dup);
            if (frames.size() != b0 + 1) ++fail;
            if (frames.back().find("\"t\":\"upd\"") == std::string::npos) ++fail;
        }

        const size_t before = frames.size();
        Event e9;
        e9.kind = Kind::NetConnect;
        e9.pid = 9090;
        e9.image = p9.image;
        e9.target = "45.61.136.7:9899";
        e9.atMs = p9.atMs + 250;
        e9.source = "netwatch";
        Publish(e9);
        if (frames.size() != before + 1) ++fail;                       // 必须恰好一帧，不多不少
        else {
            const std::string& f9 = frames.back();
            if (f9.find("\"t\":\"ev\"") == std::string::npos) ++fail;
            if (f9.find("net_connect") == std::string::npos) ++fail;
            if (f9.find("45.61.136.7:9899") == std::string::npos) ++fail;
            // rel 是相对案卷时刻的毫秒：前端整个时间轴都挂在它上面
            if (f9.find("\"rel\":250") == std::string::npos) ++fail;
        }

        // 未归属任何案卷的事件不该推 —— 界面上没有落点，推过去只是白重绘一次
        {
            const size_t b1 = frames.size();
            Event orphan;
            orphan.kind = Kind::FileLand;
            orphan.pid = 777777;
            orphan.image = "C:\\Temp\\orphan.exe";
            orphan.target = "C:\\Temp\\x.dat";
            orphan.atMs = NowMs();
            orphan.source = "test";
            Publish(orphan);
            if (frames.size() != b1) ++fail;
        }

        // 处置回写也要推：前端据此把根节点从"正在发生"切成"已处置"
        {
            RecordAction(c9, Disposition::Block, "已隔离");
            if (frames.empty()) ++fail;
            else {
                if (frames.back().find("action_taken") == std::string::npos) ++fail;
                if (frames.back().find("\"act\":\"block\"") == std::string::npos) ++fail;
            }
        }

        // 注销后必须彻底静默（这条保证"删掉注册那一行就能完全回退"是真的）
        SetSink(nullptr);
        {
            const size_t b2 = frames.size();
            Publish(e9);
            if (frames.size() != b2) ++fail;
        }
    }

    // 清掉自测数据，避免污染真实账本
    {
        std::lock_guard<std::mutex> lk(g_mtx);
        g_events.clear();
        g_incidents.clear();
        g_total = 0;
        g_dropped = 0;
        g_newestIncidentMs.store(0, std::memory_order_relaxed);
    }
    return fail;
}

} // namespace edr
} // namespace sf
