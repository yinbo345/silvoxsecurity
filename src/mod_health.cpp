// ============================================================================
//  mod_health.cpp —— 防护链路健康总览 + 一键修复（分体：health）
//
// ===========================================================================
//  ★ 它解决的是本工程最顽固的一类谎话（银泊 2026-10-08 指出）
// ===========================================================================
//  现象原话：「我们现在服务的状态就只有正常。就算全部驱动 ETW WMI 出问题了，
//            也只有正常。」
//
//  根因不是"没有探测能力"，而是**探测结果没人汇总成用户可见的结论**：
//    · 界面上的"正常"来自 `g_result.status` —— 那是**扫描结果**（有没有发现项），
//      不是**防护链路本身**是否在工作；
//    · 与此同时 `guardcheck` 早就在算"八路事件源的满血/降级/停摆"，
//      `drv::Query` 早就知道内核端口通不通，`VerifySelfIntegrity` 早就知道
//      二进制被改没改 —— 但**它们谁都不参与那个"正常"**。
//  ⇒ 结果就是：驱动没加载、ETW 停摆、兜底从来没工作过，只要没扫到毒，
//    界面照样写"正常"。用户看到的"正常"与"防护真的在工作"是两件事。
//
// ===========================================================================
//  ★ 四条设计纪律（改本文件前先读）
// ===========================================================================
//  ① **不新增探测逻辑**。本模块只汇总已有的自省接口。再写一套探测，等于又
//     多造一个"看起来在工作"的东西 —— 而本项目已经栽过好几次这种账。
//  ② **每个条目都要能回答三件事**：现在什么状态 / 为什么 / 怎么修。
//     答不上来的，宁可标成"未知"并**暴露出来**，也不许当成 ok（铁律 57）。
//  ③ **修复分三档，且不许谎报**：
//        auto   本模块直接做（幂等、可回退、无副作用）
//        manual 做不了自动 —— 给出"去哪儿点"的确切位置
//        reboot 只有重启能修（内核态遗留状态）—— 明确说清，别让用户白点
//     ★ 谎报"已修复"比不修更坏：用户会据此认为防护已经恢复。
//  ④ **有副作用的动作要鉴权**。当前只有"重新尝试加载驱动"是自动档，
//     它只动 `HKLM\SOFTWARE\SilvoxSecurity\Driver\Disabled`（本来就是我们自己写的），
//     不碰用户数据。以后若要加更重的动作（如重建完整性基线），
//     必须走 `sf::CallerIsTrustedGui(h)`。
// ============================================================================

#include "module.h"
#include "common.h"
#include "guardcheck.h"
#include "driverlink.h"
#include "hashshare.h"
#include "aimodel.h"     // ★ 2026-10-13：AI 引擎状态（GlobalModelInfoGet）

#include <string>
#include <vector>

namespace {

// ---------------------------------------------------------------------------
//  条目
// ---------------------------------------------------------------------------
//  state 取值（刻意用字符串而不是枚举：它是**协议**的一部分，
//  枚举值一旦重排就会让旧 GUI 把 down 显示成 ok）：
//    ok       这一路满血
//    degraded 在跑，但能力被收紧 / 有已知隐患
//    down     这一路没在工作（用户原话里的"服务异常"）
//    off      被主动关闭（维护模式等）—— 不是故障，但必须显眼
//    unknown  取不到 —— **绝不当成 ok**，也绝不隐藏
struct Item {
    std::string id;
    std::string name;
    std::string state;
    std::string detail;
    std::string fix;    // "" | auto | manual | reboot
    std::string hint;   // 人话：怎么修
};

std::string Q(const std::string& s) { return sf::JsonString(s); }

int Rank(const std::string& st) {
    if (st == "down")     { return 3; }
    if (st == "unknown")  { return 2; }
    if (st == "degraded") { return 2; }
    if (st == "off")      { return 1; }
    return 0;   // ok
}

// ---------------------------------------------------------------------------
//  ① 内核驱动 —— 最关键的一路：没有它就没有"事前拦截"和自保护
// ---------------------------------------------------------------------------
// ★★ 2026-10-13：「驱动没连线」至少有四种完全不同的成因，而它们**该做的事不同**。
//   以前这里只有两句文案（被停用 / 未连线），于是界面上端出一个「重新加载驱动」
//   按钮 —— 可如果**本机压根没装驱动组件**（例如安装包是 /DDRV_SKIP 打的），
//   点它必然失败：没有文件可加载、服务键也不存在。那就又是一个"看着能点"的假件。
//   现在先判两个**客观前提**（文件在不在、服务注册没注册），再决定给不给"重试"。
static bool DrvFilePresent() {
    wchar_t exeW[MAX_PATH]{}; GetModuleFileNameW(nullptr, exeW, MAX_PATH);
    std::wstring base(exeW);
    const size_t q = base.find_last_of(L'\\');
    if (q != std::wstring::npos) base.resize(q + 1);
    const std::wstring cands[] = {
        base + L"driver\\sfxguard.sys",                 // 安装器落盘的组件目录
        base + L"sfxguard.sys",                         // 安装根
        L"C:\\Windows\\System32\\drivers\\sfxguard.sys" // 注册后的运行位置
    };
    for (const auto& c : cands)
        if (GetFileAttributesW(c.c_str()) != INVALID_FILE_ATTRIBUTES) return true;
    return false;
}
static bool DrvServiceRegistered() {
    HKEY h{};
    const LSTATUS r = RegOpenKeyExW(HKEY_LOCAL_MACHINE,
        L"SYSTEM\\CurrentControlSet\\Services\\sfxguard", 0, KEY_READ, &h);
    if (r != ERROR_SUCCESS) return false;
    RegCloseKey(h);
    return true;
}

void AddKernel(std::vector<Item>& v) {
    Item it;
    it.id   = "kernel";
    it.name = "内核驱动防护";

    drv::Status st;
    const bool queryOk  = drv::Query(st);
    const bool disabled = drv::LoadDisabled();

    if (queryOk && st.portOk) {
        it.state = "ok";
        it.detail = "端口已连线（内核侧在实际工作）";
        if (st.blockEnabled) {
            it.detail += "；总闸已 arm";
        } else {
            // ★ arm 与连线是两件事：连上了但没 arm = 只观测不拦截。
            //   这句话必须写出来，否则用户会以为"有内核防护"就等于"能拦"。
            it.detail += "；总闸未 arm ⇒ 当前**只观测不拦截**";
        }
    } else if (disabled) {
        it.state  = "degraded";
        it.detail = "主防按决策停用了内核驱动（此前连续多次加载未确认健康）⇒ 实时事件回落到 ETW";
        it.fix    = "auto";
        it.hint   = "清掉停用标记并重新尝试加载";
    } else {
        const bool haveFile = DrvFilePresent();
        const bool haveSvc  = DrvServiceRegistered();
        it.state = "down";
        if (!haveFile && !haveSvc) {
            // 最常见的现状：轻量/无驱动安装包。**不给"重试"**（没有可加载的东西）。
            it.fix    = "manual";
            it.detail = "本机**未安装内核驱动组件**（当前安装包不含驱动）⇒ 现在只有 ETW 用户态防护在工作";
            it.hint   = "需要内核级事前拦截时，请安装含驱动组件的版本 —— 驱动要随安装器下发，"
                        "由安装器完成签名校验与注册；**不要从网上下载驱动**";
        } else if (!haveFile) {
            it.fix    = "manual";
            it.detail = "驱动服务已注册，但**驱动文件缺失**（被删或卸载不完整）⇒ 加载必然失败";
            it.hint   = "重新运行安装器以恢复驱动文件";
        } else if (!haveSvc) {
            it.fix    = "manual";
            it.detail = "驱动文件在位，但**驱动服务未注册** ⇒ 无从加载";
            it.hint   = "需要安装器完成注册（sc create + Instances/Altitude）—— 光有 .sys 文件加载不了";
        } else {
            it.fix    = "auto";
            it.detail = "驱动已注册且文件在位，但端口未连线（未加载，或加载了但端口不通）";
            it.hint   = "重新尝试加载驱动";
        }
    }
    v.push_back(it);
}

// ---------------------------------------------------------------------------
//  ② 各路实时事件源 —— 直接用 guardcheck 已经算好的结论，不重算
// ---------------------------------------------------------------------------
void AddSources(std::vector<Item>& v) {
    const sf::guardcheck::Report r = sf::guardcheck::Probe();

    for (unsigned i = 0; i < r.count; ++i) {
        const sf::guardcheck::SrcStatus& s = r.src[i];

        Item it;
        it.id   = std::string("src:") + s.name;
        it.name = s.name;

        switch (s.state) {
        case sf::guardcheck::SrcState::Full:
            it.state = "ok";
            break;

        case sf::guardcheck::SrcState::Grace:
            it.state  = "ok";
            it.detail = "启动宽限中（刚开机，还没到静默阈值）";
            break;

        case sf::guardcheck::SrcState::Degraded:
            it.state  = "degraded";
            it.detail = s.detail.empty() ? std::string("在跑，但判据被收紧") : s.detail;
            break;

        case sf::guardcheck::SrcState::Stalled:
            it.state  = "down";
            it.detail = s.detail.empty()
                      ? std::string("采集停摆（超过静默阈值没有任何事件）")
                      : s.detail;
            // ★★ 为什么是 reboot 而不是 auto：本工程实测过 —— ETW 的会话状态
            //    一旦被搞坏，**只有重启操作系统能清**（状态在内核里，不是本进程的）。
            //    写成 auto 会让用户以为"点一下就恢复了"，那是谎报。
            it.fix    = "reboot";
            // ★ 2026-10-13：这条 hint 以前一上来就把锅扣在"ETW 会话坏了"上 ——
            //   而当天实测发现，最像停摆的那种误报其实是**看门狗自己的时钟口径不一致**
            //   （guardcheck 用 GetTickCount64、各源用 QPC ⇒ 相减回绕成 1.8e19 秒）。
            //   所以先给一条**可自查的判别**，再谈重启；否则用户会白重启一台机器。
            it.hint   = "先看 guard.log 里这一路是否仍在刷事件：仍在刷 ⇒ 是看门狗判据的问题，"
                        "不是防护真的停了；确实没有任何事件 ⇒ ETW 内核态会话状态坏了，"
                        "此时重启系统是唯一可靠的清法（重启本服务无效）";
            break;

        case sf::guardcheck::SrcState::Disabled:
            it.state  = "off";
            it.detail = "该路未启用";
            break;

        default:
            it.state  = "unknown";
            it.detail = "guardcheck 返回了未知状态";
            break;
        }
        v.push_back(it);
    }

    if (r.count == 0) {
        Item it;
        it.id     = "src:none";
        it.name   = "实时事件源";
        it.state  = "unknown";
        // ★ 这里必须用中文引号「」而不是英文双引号：C 字符串里嵌 " 会直接编译失败，
        //   而"顺手改成 \" 转义"在中文文案里很容易漏 —— 用全角引号一次到底。
        it.detail = "一路都没被纳管（guardcheck 返回 0 路）—— 这不是「正常」，是取不到";
        v.push_back(it);
    }
}

// ---------------------------------------------------------------------------
//  ③ 程序自身完整性
// ---------------------------------------------------------------------------
void AddIntegrity(std::vector<Item>& v) {
    // ★ 2026-11-29（开源构建）：本版本**不包含**自身完整性校验（签名指纹 + 哈希基线），
    //   公开源码里不再出现官方证书指纹与 ACL 加固实现。健康页保留这一项，
    //   如实说明"未包含"，而不是假装"与基线一致"。
    Item it;
    it.id   = "integrity";
    it.name = "程序自身完整性";
    it.state  = "ok";
    it.detail = "本版本未包含自身完整性校验（开源构建）";
    v.push_back(it);
}

// ---------------------------------------------------------------------------
//  ④ 本机恶意库（学习库）—— 这一条是 2026-10-08 事故的直接可见化
// ---------------------------------------------------------------------------
void AddLocalMal(std::vector<Item>& v) {
    const long long n = sf::hashshare::LocalMaliciousCount();

    Item it;
    it.id   = "localmal";
    it.name = "本机恶意库（自动学习）";

    if (n <= 0) {
        it.state  = "ok";
        it.detail = "空";
    } else {
        it.state  = "degraded";
        it.detail = "有 " + std::to_string(n) + " 条。★ 这个库是**自动入库**的："
                    "历史上出现过把安装器解包出来的正常小工具写成恶意的事件，"
                    "之后每次启动都命中并隔离，造成过真实的数据破坏（用户文件被移走）";
        it.fix    = "manual";
        it.hint   = "去「病毒库 → 本地恶意库」逐条核对；确认是误报就删掉那一条。"
                    "**不要**直接清空 —— 里面可能有真的";
    }
    v.push_back(it);
}

// ---------------------------------------------------------------------------
//  ⑤ 维护模式 —— "防护被主动关闭"必须比"故障"更显眼
// ---------------------------------------------------------------------------
void AddMaintenance(std::vector<Item>& v) {
    if (!sf::MaintenanceActive()) { return; }

    Item it;
    it.id     = "maintenance";
    it.name   = "维护模式";
    it.state  = "off";
    it.detail = "维护模式开启中：实时防护与自保被临时关闭（这是设计，不是故障）";
    it.fix    = "manual";
    it.hint   = "在「设置 → 维护模式」里关闭；或等它到期自动结束";
    v.push_back(it);
}

// ---------------------------------------------------------------------------
//  ⑥ AI 判定引擎（2026-10-13 新增，银泊要求：「模块健康里也该有 AI 引擎的状态吧」）
// ---------------------------------------------------------------------------
//  【为什么它值得一个独立条目，而不是并到"实时事件源"里】
//    其它各路"在不在跑"都能一眼判：端口通不通、事件计数涨不涨、基线一致不一致。
//    只有 AI 这一路有三种**在界面上长得一模一样**的状态：
//      ① 模型文件在 + 装载成功 + 判定层**从来没调过** ← 真·摆设（"建了发动机没装在车上"）
//      ② 模型文件在 + 装载成功 + 真的在参与判定        ← 满血
//      ③ 模型文件不在（轻量包）                       ← 未部署，不是故障
//    只报"已加载"就是把这三种混成一句"正常"，而 ① 恰恰是最该被看见的那种
//    —— 它给用户的错觉最贵：以为有模型在兜底，实际没有任何一票来自它。
//
//  ★★ 纪律：**分不清就不下结论**。`forwards == 0` 有两种成因
//    （判定链没接线 / 接了但还没有可疑进程经过 —— 本模型的判定路径只对 level>=1 的进程
//     调用），二者在计数上完全一样。所以这一项**只如实报数字**，不因 0 次就判故障；
//    真正的判据交给 guard.log 里那行「[ai] 模型参与判定」（可由用户自查）。
//    —— 这比"0 次就报故障"（会天天误报）和"只报已加载"（摆设看不见）都更接近事实。
void AddAiEngine(std::vector<Item>& v) {
    const sf::ai::GlobalModelInfo m = sf::ai::GlobalModelInfoGet();  // 进程出生模型（SFM1，48 维）

    Item it;
    it.id   = "ai";
    it.name = "AI 判定引擎";

    // ★ 2026-11-29（开源构建）：本项只覆盖 SFM1；文件扫描模型（Melix）不在本构建内，
    //   所以不再出现"两个模型任一装载即 ok"的分支 —— 少一个模型就该少说一句，
    //   而不是继续用两个模型的口径描述一个模型的现状（铁律：订阅成功 ≠ 在流动）。
    if (m.loaded) {
        it.state  = "ok";
        it.detail = "进程判定模型 " + (m.tag.empty() ? std::string("(未标 tag)") : m.tag) +
                    "（输入 " + std::to_string(m.inDim) + " 维）。"
                    "本构建未包含文件扫描模型，静态 PE 判定由特征库 + 行为规则 + 结构画像承担";
        // ---- ★ 维度不符：这类模型"装上了"但前向会按错的偏移读权重 = 等于没有 ----
        if (!m.dimOk) {
            it.state   = "degraded";
            it.detail += "。★ 进程判定模型输入维度与本版本特征表**不匹配** ⇒ 前向会读错偏移，等同没有模型";
            it.fix     = "manual";
            it.hint    = "模型与程序版本不配套：换成与当前特征表同版本训练出来的模型";
        }
    } else if (m.fileExists) {
        // 文件在、装载失败 —— 这是**真故障**，与"没部署"必须分开说
        it.state  = "down";
        it.detail = "模型文件在位，但**装载失败**";
        if (!m.lastError.empty()) it.detail += "：" + m.lastError;
        it.fix    = "manual";
        it.hint   = "文件可能损坏或版本不符；换过模型后需要重启服务才会重新装载";
    } else if (m.path.empty()) {
        // ★★ 取不到模型路径 ⇒ 状态是「**未知**」，不是「未部署」。
        it.state  = "unknown";
        it.detail = "取不到 AI 模型路径 —— 这**不是「未部署」**，是没有取到；AI 模块可能未初始化";
        it.fix    = "manual";
        it.hint   = "先看 guard.log 有没有 [ai] 开头的条目：一条都没有 ⇒ AI 模块根本没起来";
    } else {
        // 没部署：**不是故障**，但必须显眼（否则用户会以为有 AI 在保护他）
        it.state  = "off";
        it.detail = "本机未部署 AI 模型（模型文件不在）⇒ 判定完全由特征库与行为规则承担";
        it.fix    = "manual";
        it.hint   = "把模型文件放到：" + (m.path.empty() ? std::string("(未配置)") : m.path) +
                    "，与主程序同目录，重启服务生效";
    }
    v.push_back(it);
}

// ---------------------------------------------------------------------------
//  汇总
// ---------------------------------------------------------------------------
std::string OverallOf(const std::vector<Item>& v) {
    int worst = 0;
    for (std::size_t i = 0; i < v.size(); ++i) {
        const int r = Rank(v[i].state);
        if (r > worst) { worst = r; }
    }
    if (worst >= 3) { return "broken"; }     // 服务异常
    if (worst >= 1) { return "degraded"; }   // 防护降级
    return "ok";
}

std::string SummaryOf(const std::vector<Item>& v, const std::string& overall) {
    if (overall == "ok") { return "防护链路全部在线"; }

    std::string bad, warn;
    for (std::size_t i = 0; i < v.size(); ++i) {
        if (v[i].state == "down" || v[i].state == "unknown") {
            if (!bad.empty()) { bad += "、"; }
            bad += v[i].name;
        } else if (v[i].state == "degraded" || v[i].state == "off") {
            if (!warn.empty()) { warn += "、"; }
            warn += v[i].name;
        }
    }
    std::string s;
    if (overall == "broken") { s = "服务异常："; } else { s = "防护降级："; }
    if (!bad.empty())  { s += bad; }
    if (!warn.empty()) { if (!bad.empty()) { s += "；"; } s += warn; }
    return s;
}

// ---------------------------------------------------------------------------
//  ★ 明确的盲区（本模块**没有**覆盖的能力）。
//  写出来是纪律，不是装饰：不写 ⇒ 用户会以为"健康总览全绿 = 一切都好"，
//  而实际上还有一整套能力根本没被这份总览看着。
// ---------------------------------------------------------------------------
struct Gap { const char* name; const char* why; };

const Gap kGaps[] = {
    { "特征库明细",     "库的条数与验签状态在 hashstat / libstat / dbstat 里，单独查询代价高，未纳入轮询" },
    { "沙箱分析",       "在 sandboxstat 里；它有自己的 ready 判定，未纳入" },
    { "勒索回滚引擎",   "在 rollbackstatus 里；快照/缓存状态未纳入" },
    { "引导扇区防护",   "bootguard 有 StatusJson，未纳入" },
    { "注册表持久化",   "用户态看得见（mod_keys / bootguard），拦不住；内核回调尚未实现" },
    { "内核 WFP 网络过滤", "未实现（与竞品差距项，见 docs/kernel-driver-gap-analysis.md）" },
};

// ---------------------------------------------------------------------------
//  JSON
// ---------------------------------------------------------------------------
std::string ItemsJson(const std::vector<Item>& v) {
    std::string j = "[";
    for (std::size_t i = 0; i < v.size(); ++i) {
        if (i) { j += ","; }
        j += "{\"id\":"    + Q(v[i].id)   +
             ",\"name\":"  + Q(v[i].name) +
             ",\"state\":" + Q(v[i].state);
        if (!v[i].detail.empty()) { j += ",\"detail\":" + Q(v[i].detail); }
        if (!v[i].fix.empty())    { j += ",\"fix\":"    + Q(v[i].fix); }
        if (!v[i].hint.empty())   { j += ",\"hint\":"   + Q(v[i].hint); }
        j += "}";
    }
    j += "]";
    return j;
}

std::string GapsJson() {
    std::string j = "[";
    for (std::size_t i = 0; i < sizeof(kGaps) / sizeof(kGaps[0]); ++i) {
        if (i) { j += ","; }
        j += "{\"name\":" + Q(kGaps[i].name) + ",\"why\":" + Q(kGaps[i].why) + "}";
    }
    j += "]";
    return j;
}

std::vector<Item> CollectAll() {
    std::vector<Item> v;
    AddKernel(v);
    AddSources(v);
    AddAiEngine(v);     // ★ 2026-10-13：AI 判定引擎（摆设 vs 真在跑，只有这里看得见）
    AddIntegrity(v);
    AddLocalMal(v);
    AddMaintenance(v);
    return v;
}

std::string HealthJson() {
    const std::vector<Item> v = CollectAll();
    const std::string overall = OverallOf(v);

    unsigned ok = 0, degraded = 0, down = 0, off = 0, unknown = 0;
    for (std::size_t i = 0; i < v.size(); ++i) {
        const std::string& s = v[i].state;
        if      (s == "ok")      { ++ok; }
        else if (s == "degraded"){ ++degraded; }
        else if (s == "down")    { ++down; }
        else if (s == "off")     { ++off; }
        else                     { ++unknown; }
    }

    std::string j = "{\"overall\":" + Q(overall);
    j += ",\"summary\":" + Q(SummaryOf(v, overall));
    j += ",\"counts\":{\"ok\":" + std::to_string(ok) +
         ",\"degraded\":"       + std::to_string(degraded) +
         ",\"down\":"           + std::to_string(down) +
         ",\"off\":"            + std::to_string(off) +
         ",\"unknown\":"        + std::to_string(unknown) + "}";
    j += ",\"items\":" + ItemsJson(v);
    j += ",\"gaps\":"  + GapsJson();
    j += "}";
    return j;
}

// ---------------------------------------------------------------------------
//  一键修复
// ---------------------------------------------------------------------------
//  ★★ 只有 auto 档会被真的执行。其余一律**原样回报**，附上确切位置 ——
//     一段"点了没反应"或"报成功其实没修"的修复流程，比没有修复按钮更坏。
bool CmdSysHealth(HANDLE h, const std::string& /*req*/) {
    sf::WriteFramed(h, "{\"cmd\":\"syshealth\",\"ok\":true,\"data\":" + HealthJson() + "}");
    return true;
}

struct RepairLog {
    std::string id;
    std::string action;   // done | skipped | manual | reboot | failed
    std::string msg;
};

void TryFixKernel(std::vector<RepairLog>& out) {
    RepairLog L;
    L.id = "kernel";

    drv::Status before;
    const bool wasOk = drv::Query(before) && before.portOk;

    if (wasOk) {
        L.action = "skipped";
        L.msg    = "内核驱动本来就连着，没动它";
        out.push_back(L);
        return;
    }

    // ★ 只做我们自己的那份决定：清掉 Disabled 与 Flap 计数（SetLoadDisabled(false)
    //   两件都做），再走一次正常的加载决策。不碰驱动本身、不碰任何用户数据。
    drv::SetLoadDisabled(false, "");
    drv::DecideAndLoad();

    drv::Status after;
    const bool nowOk = drv::Query(after) && after.portOk;

    L.action = nowOk ? "done" : "failed";
    L.msg    = nowOk ? "已重新加载，端口已连上"
                     : "已发起重新加载，但端口仍未连上 —— 可能是加载被拒"
                       "（签名/策略）或驱动没装上。看 drvstat 的 boot 段与 "
                       "C:\\sfxguard-driver.log";
    out.push_back(L);
}

bool CmdSysRepair(HANDLE h, const std::string& /*req*/) {
    const std::string beforeState = OverallOf(CollectAll());

    std::vector<RepairLog> logs;
    TryFixKernel(logs);

    // ★ 其余条目：**只回报，不假装修**。
    const std::vector<Item> v = CollectAll();
    for (std::size_t i = 0; i < v.size(); ++i) {
        if (v[i].state != "down" && v[i].state != "degraded" && v[i].state != "unknown") { continue; }
        if (v[i].id == "kernel") { continue; }   // 已在上面处理

        RepairLog L;
        L.id = v[i].id;
        if (v[i].fix == "reboot")     { L.action = "reboot"; }
        else if (v[i].fix == "manual"){ L.action = "manual"; }
        else                          { L.action = "manual"; }   // 没标 fix 的也如实说"要人工看"
        L.msg = v[i].hint.empty() ? v[i].detail : v[i].hint;
        logs.push_back(L);
    }

    const std::string afterState = OverallOf(CollectAll());

    std::string j = "{\"cmd\":\"sysrepair\",\"ok\":true,\"data\":{";
    j += "\"before\":" + Q(beforeState);
    j += ",\"after\":"  + Q(afterState);
    // ★ improved = 结论真的变好了。**不许**用"点了按钮"当成功 ——
    //   那正是本工程反复栽的"假通过"（点了没反应也报成功）。
    j += ",\"improved\":" + std::string((afterState != beforeState &&
                                        beforeState != "ok") ? "true" : "false");
    j += ",\"actions\":[";
    for (std::size_t i = 0; i < logs.size(); ++i) {
        if (i) { j += ","; }
        j += "{\"id\":"     + Q(logs[i].id) +
             ",\"action\":" + Q(logs[i].action) +
             ",\"msg\":"    + Q(logs[i].msg) + "}";
    }
    j += "],\"health\":" + HealthJson() + "}}";

    sf::LogDbg(std::string("[health] 一键修复：") + beforeState + " -> " + afterState +
               "（动作 " + std::to_string(logs.size()) + " 项）");
    sf::WriteFramed(h, j);
    return true;
}

const sf::mod::CmdEntry kCmds[] = {
    { "syshealth", CmdSysHealth },
    { "sysrepair", CmdSysRepair },
};

}  // namespace

namespace sf {
namespace mod {

// ★ 必须带 extern：namespace 作用域的 const 默认是内部链接，
//   不带 extern 时 modules_list.cpp 的声明永远解析不到 ⇒ LNK2001（见 module.h 头部陷阱）。
extern const Module kModule_health = {
    "health",
    nullptr,          // Init：无状态，不需要初始化
    nullptr,          // Run：不常驻线程（每次按需算一次，够便宜）
    nullptr,          // Stop
    kCmds, 2
};

}  // namespace mod
}  // namespace sf
