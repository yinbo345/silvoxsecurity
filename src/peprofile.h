// peprofile.h — PE 结构与能力画像（R2 / R3 的地基）
//
// ===========================================================================
//  【为什么要单列一个模块】
// ===========================================================================
//  重写规则前，扫描链的定罪逻辑是「随机名 + 可疑位置」——
//  文件名是攻击者随手起的（银狐这两年一直在改命名习惯），而正常软件的名字
//  五花八门（mfc80u.dll / lsm2bin.exe / x264 / DX9Setup…），靠"像不像随机"
//  去猜必然两头不讨好。2026-11-27 银泊定调：**改规则，不是加签名门**。
//
//  参照西瓜（XIGUASecurity）的规则设计 —— 它的判据只有三类：
//    ① 行为 API 计数（RAT / 勒索 / 注入… 按导入表统计）
//    ② 家族唯一字符串
//    ③ 加壳特征
//  三类**没有一条看文件名**。本模块正是①②③里属于「静态可判」的那部分，
//  且比它更细：把"加壳特征"从"区段名像 UPX"扩展成结构不变量
//  （EP 落在哪、区段大小关系、时间戳、Rich 头）。
//
// ===========================================================================
//  【设计约束】
// ===========================================================================
//  1. 只读文件，绝不加载执行；所有偏移都先过区段映射，任何越界一律当"无结论"。
//  2. 有界：导入表遍历设 thunk / DLL 上限，畸形 PE 不会把扫描线程吊死。
//  3. **不返回"恶意/安全"，只返回证据**。定档由 file_rules 决定 ——
//     把判据和定罪分开，是为了让"哪条规则把谁判了"可追溯（RuleHit 会带 why）。
//  4. 名字里带 "cached" 的那份带进程级缓存：扫描链对同一个文件会问多次
//     （L2 重判定 + 深度扫描），重复解 PE 是纯浪费。
#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace sf {
namespace pep {

// ---- 能力位（来自导入表，按**用途**分类而非按 DLL 分类）----
enum Cap : unsigned {
    kCapInject  = 1u << 0,   // 进程注入：VirtualAllocEx / WriteProcessMemory / CreateRemoteThread…
    kCapCred    = 1u << 1,   // 凭据窃取：MiniDumpWriteDump / LsaOpenPolicy / CryptUnprotectData…
    kCapAnti    = 1u << 2,   // 反分析：IsDebuggerPresent / NtQueryInformationProcess / NtSetInformationThread
    kCapNet     = 1u << 3,   // 联网：WinHttp / WinINet / Winsock
    kCapSpy     = 1u << 4,   // 监视：键盘钩子 / 取键状态 / 截屏
    kCapPriv    = 1u << 5,   // 提权：AdjustTokenPrivileges / DuplicateTokenEx
    kCapCrypto  = 1u << 6,   // 加解密：CryptEncrypt / BCryptEncrypt（勒索与伪装流量共用）
    kCapEnum    = 1u << 7,   // 枚举：进程快照 / 窗口枚举（勒索选目标、RAT 找猎物）
    kCapService = 1u << 8,   // 服务操作：CreateService / StartService（持久化）
    kCapExec    = 1u << 9,   // 拉起子进程：CreateProcess / ShellExecute / WinExec
};

// ---- 结构证据（全部来自 PE 头与区段表，与文件名无关）----
struct Profile {
    bool     isPe          = false;
    bool     is64          = false;
    bool     hasCode       = false;  // ★ 存在可执行区段（纯资源 DLL 为 false，结构分一律 0）
    bool     isDotNet      = false;  // ★ .NET 程序集（COM Descriptor 目录非空）
    uint32_t sections      = 0;

    // 加壳 / 变形
    bool packedName        = false;  // 区段名像壳（UPX0/vmp0/.aspack/…）
    bool wxSection         = false;  // 存在「可写且可执行」区段
    bool highEntropy       = false;  // 首个可执行区段字节熵 > 6.8
    bool noImports         = false;  // 导入表为空（全部动态解析）
    bool epOutsideCode     = false;  // ★ 入口点不落在任何可执行区段内
    bool epInLastSection   = false;  // 入口点落在最后一个区段（壳的典型布局）
    bool zeroRawExec       = false;  // 有可执行区段但 RawSize = 0（只在内存里展开）
    bool weirdSectionName  = false;  // 区段名含不可打印字符 / 全零
    bool hugeVirtualGap    = false;  // VirtualSize > RawSize*10 且 > 64KB（解包空间）
    bool badTimestamp      = false;  // 时间戳为 0 / 明显未来 / 早于 1990
    bool noRichHeader      = false;  // 无 Rich 头（非 MSVC 常规产物，弱信号）
    bool bigOverlay        = false;  // 附加数据 > 20% 且 > 1MB（弱信号，安装包也有）
    bool isDebugger        = false;  // ★ 导入调试 API（调试器的"注入"是本职，不是证据）
    uint64_t fileSize      = 0;      // ★ 文件体积（R3 的体量门：217MB 的浏览器不是 stub）

    // 导入规模
    int      importDlls    = 0;
    int      importFuncs   = 0;
    unsigned caps          = 0;      // Cap 位图

    // 分项得分（由 Score* 计算，便于日志逐条追溯）
    int      structScore   = 0;
};

// 结构证据分（0~10）。阈值口径见 file_rules.h，不在这里定档。
int StructureScore(const Profile& p);

// ★ 纯计算：导入表里是否具备"恶意能力组合"（五条组合判据见 .cpp）。
//   不涉及签名/厂商信息 ⇒ 扫描链用它做**初判**：只有返回 true 的文件
//   才值得付 WinVerifyTrust 的成本。绝大多数正常文件在这里就被排除了。
bool HasMaliciousCapCombo(const Profile& p);

// 能力组合分（0~2）。signedOk / hasVendor 由调用方给（本模块不做签名校验）。
//   ★ 只有**组合**才计分：单独一个 CreateRemoteThread 在杀软/调试器/反作弊里
//     到处都是，单点判危必然满屏误报。
int CapabilityScore(const Profile& p, bool signedOk, bool hasVendor);

// 把命中的结构证据拼成一行可读文案（日志与弹窗共用同一份措辞）。
std::string StructureWhy(const Profile& p);

// 把命中的能力拼成一行（"注入+联网+反调试"）。
std::string CapabilityWhy(const Profile& p);

// 解析（不缓存）。失败时 out->isPe = false，返回 false。
bool Analyze(const std::string& path, Profile* out);

// 解析并在 apiHits 里列出**具体命中的导入名**（"VirtualAllocEx(注入)"）。
//   只给排障/验规则用 —— 能力表是按名字匹配的，名字错了会让整条判断失真，
//   所以必须能一眼看出"这条命中到底是哪个 API 带进来的"。
bool AnalyzeVerbose(const std::string& path, Profile* out, std::vector<std::string>* apiHits);

// 解析（带进程级缓存）。同一路径多次询问只解一次 PE。
//   ★ 返回值而不是引用：缓存超限会整表 clear，返回引用会悬空 ——
//     这类"看着能用、偶发读到垃圾"的 bug 在扫描链上极难复现。
Profile AnalyzeCached(const std::string& path);

// 缓存统计（排障用：命中率低说明重复解 PE 在拖扫描）。
void CacheStats(uint64_t* hits, uint64_t* misses, size_t* size);
void CacheClear();

}  // namespace pep
}  // namespace sf
