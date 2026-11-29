// =============================================================================
//  seqengine.cpp —— 行为序列引擎实现（P3 · 2026-10-18）
//  规则见头文件；这里只有三条结构判据，全部**不看文件名长相**。
// =============================================================================

#include "seqengine.h"
#include "common.h"

#include <algorithm>
#include <chrono>
#include <deque>
#include <map>
#include <mutex>
#include <set>
#include <sstream>
#include <string>

namespace sf {
namespace seq {

namespace {

struct Event {
    int          pid = 0;
    std::string  image;      // 小写全路径
    std::string  parent;     // 小写全路径
    long long    ms  = 0;    // steady clock 毫秒
};

std::mutex          g_mu;
std::deque<Event>   g_ev;                 // 环形（按容量淘汰最老）
const size_t        kMaxEvents = 512;

// 计数（可观测性：判据"跑过没有"必须能看见）
long long g_nBurst = 0, g_nRestart = 0, g_nChain = 0, g_nTotal = 0;

long long NowMs() {
    using namespace std::chrono;
    return duration_cast<milliseconds>(steady_clock::now().time_since_epoch()).count();
}

std::string Low(std::string s) {
    for (auto& c : s) c = (char)tolower((unsigned char)c);
    return s;
}

// 系统/受信目录：来自这里的父进程不参与"新父进程链"判据
bool IsSystemPath(const std::string& l) {
    static const char* kDirs[] = {
        "\\windows\\system32\\", "\\windows\\syswow64\\", "\\windows\\winsxs\\",
        "\\windows\\", "\\program files\\", "\\program files (x86)\\",
    };
    for (const char* d : kDirs) if (l.find(d) != std::string::npos) return true;
    return false;
}

// 用户交互外壳：它们分叉很多子进程是常态（资源管理器、终端、安装器）
bool IsInteractiveHost(const std::string& l) {
    static const char* kNames[] = {
        "explorer.exe", "cmd.exe", "powershell.exe", "pwsh.exe", "windowsterminal.exe",
        "conhost.exe", "taskmgr.exe", "code.exe", "devenv.exe", "msiexec.exe",
        "setup.exe", "install.exe", "7z.exe", "7zg.exe", "winrar.exe", "bandizip.exe",
        "steam.exe", "steamwebhelper.exe", "wechat.exe", "qq.exe", "chrome.exe",
        "msedge.exe", "firefox.exe", "python.exe", "pythonw.exe", "node.exe",
        "java.exe", "javaw.exe", "git.exe", "bash.exe", "wsl.exe", "wslhost.exe",
    };
    const size_t p = l.find_last_of('\\');
    const std::string base = (p == std::string::npos) ? l : l.substr(p + 1);
    for (const char* n : kNames) if (base == n) return true;
    return false;
}

}  // namespace

void Note(int pid, const std::string& imagePath, const std::string& parentImagePath) {
    if (imagePath.empty()) return;
    const long long now0 = NowMs();
    Event e;
    e.pid    = pid;
    e.image  = Low(imagePath);
    e.parent = Low(parentImagePath);
    e.ms     = now0;

    std::lock_guard<std::mutex> lk(g_mu);
    // 去抖：同一 (pid, image) 2 秒内只记一次 —— 实时链路的 ETW 与 WMI 两条路径
    // 会对同一个进程各调一次本函数，不去抖就等于把"分叉风暴"判据自己喂饱。
    for (auto it = g_ev.rbegin(); it != g_ev.rend(); ++it) {
        if (now0 - it->ms > 2000) break;
        if (it->pid == pid && it->image == e.image) return;
    }
    g_ev.push_back(e);
    while (g_ev.size() > kMaxEvents) g_ev.pop_front();
    ++g_nTotal;
}

arb::Opinion Judge(int pid, const std::string& imagePath, const std::string& parentImagePath) {
    arb::Opinion op;
    op.engine = "seq";
    op.level  = 0;

    const std::string img = Low(imagePath);
    const std::string par = Low(parentImagePath);
    if (img.empty()) return op;

    std::lock_guard<std::mutex> lk(g_mu);
    if (g_ev.empty()) return op;

    const long long now = NowMs();

    // -------------------------------------------------------------------------
    // 判据 ①  分叉风暴：同一父进程 5 秒内拉起 ≥3 个**不同**可执行文件
    //   —— 这是 dropper / 释放器最稳的形态（正常软件装东西很少 5 秒三个 exe）。
    //   ★ 豁免：父进程是交互外壳（explorer / 安装器 / 终端），它们本来就这样。
    //
    //   ★★ 2026-11-28 战力提升（V3 低速勒索压测暴露）：
    //    此前本判据固定 lv1，而仲裁「多引擎取最高档、单引擎不处置」令
    //    seq(1)+birthcard(1) 永远停在 lv1 ⇒ 勒索 worker 拦不住。
    //    现加**复合证据(solo)分支**：当三件独立事实同时成立 ——
    //      ① 5 秒内 ≥3 个不同可执行文件（分叉）
    //      ② 父进程自身 ≤10 秒前才出现（刚落地就投放）
    //      ③ 父进程不是交互外壳（有豁免保护，误报面极小）
    //    —— 与出生卡同规格，允许单引擎到 2 档。这正是 dropper 释放载荷的
    //    标准形态，且③把 explorer/终端/安装器全部排除，正常软件不会命中。
    // -------------------------------------------------------------------------
    {
        std::set<std::string> kids;
        for (const auto& e : g_ev) {
            if (e.parent != par || e.parent.empty()) continue;
            if (now - e.ms > 5000) continue;
            kids.insert(e.image);
        }
        if (kids.size() >= 3 && !IsInteractiveHost(par)) {
            ++g_nBurst;
            // 查父进程自身最早出现时刻（判据③复用同一逻辑）
            long long parFirst = -1;
            for (const auto& e : g_ev) {
                if (e.image != par) continue;
                if (parFirst < 0 || e.ms < parFirst) parFirst = e.ms;
            }
            const bool youngParent = (parFirst >= 0 && (now - parFirst) <= 10000);
            op.level = youngParent ? 2 : 1;
            op.score = youngParent ? 70 : 45;
            op.solo  = youngParent;   // 三事实叠加 ⇒ 复合证据，可单独到 2 档
            op.tag   = youngParent ? "seq-dropper-burst" : "seq-burst-fork";
            op.why   = "5 秒内同一父进程拉起 " + std::to_string(kids.size()) +
                       " 个不同可执行文件" +
                       (youngParent ? "，且父进程自身刚落地（≤10s）——释放器投放载荷形态" : "");
            return op;
        }
    }

    // -------------------------------------------------------------------------
    // 判据 ②  重启环：同一映像 5 分钟内被拉起 ≥5 次
    //   —— 崩溃-重启循环（挖矿守护、失败重试的释放器）。正常程序不会这样。
    // -------------------------------------------------------------------------
    {
        int n = 0;
        long long first = 0;
        for (const auto& e : g_ev) {
            if (e.image != img) continue;
            if (now - e.ms > 300000) continue;
            if (n == 0) first = e.ms;
            ++n;
        }
        if (n >= 5) {
            ++g_nRestart;
            op.level = 1;
            op.score = 40;
            op.tag   = "seq-restart-loop";
            op.why   = "同一映像 5 分钟内被拉起 " + std::to_string(n) + " 次（间隔约 " +
                       std::to_string((now - first) / (n > 1 ? (n - 1) : 1)) + " ms）";
            return op;
        }
    }

    // -------------------------------------------------------------------------
    // 判据 ③  新父链：拉起它的父进程自己**刚刚出现**（≤10 秒）且不在系统目录
    //   —— 「A 刚落 → A 拉起 B」，而 A 又不是 explorer/安装器。
    //   单看 B 完全正常；看序列才看得出"B 是 A 生出来的"，而 A 是刚落地的东西。
    // -------------------------------------------------------------------------
    {
        if (!par.empty() && !IsSystemPath(par) && !IsInteractiveHost(par)) {
            long long parFirst = -1;
            for (const auto& e : g_ev) {
                if (e.image != par) continue;
                if (parFirst < 0 || e.ms < parFirst) parFirst = e.ms;
            }
            if (parFirst >= 0 && (now - parFirst) <= 10000) {
                ++g_nChain;
                op.level = 1;
                op.score = 42;
                op.tag   = "seq-young-parent";
                op.why   = "父进程自身 " + std::to_string((now - parFirst) / 1000) +
                           " 秒前才出现（新落地即拉起子进程）";
                return op;
            }
        }
    }

    (void)pid;
    return op;
}

std::string StatsJson() {
    std::lock_guard<std::mutex> lk(g_mu);
    std::ostringstream o;
    o << "{\"events\":" << g_ev.size()
      << ",\"total\":" << g_nTotal
      << ",\"burst\":" << g_nBurst
      << ",\"restart\":" << g_nRestart
      << ",\"chain\":" << g_nChain << "}";
    return o.str();
}

}  // namespace seq
}  // namespace sf
