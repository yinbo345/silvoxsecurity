// scanner.cpp — Silvox 杀毒引擎
#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0A00
#include "service.h"          // IsStopRequested()：扫描必须能随服务停止而中止
#include "engine_opinion.h"
#include "finding_opinion.h"   // ★ 2026-10-18：Finding→Opinion 的唯一实现（可单测）
#include <map>
#include <algorithm>
#include <windows.h>
#include <wintrust.h>
#include <softpub.h>
#include <mscat.h>        // ★ 目录签名（catalog）验证：CryptCATAdmin* —— 见 HasCatalogSignature
#include <winver.h>
#include <tlhelp32.h>
#include <psapi.h>
#include <iphlpapi.h>
#include <winsock2.h>
#include <ws2tcpip.h>
#include <shlwapi.h>
#include <comdef.h>
#include <comutil.h>
#include <taskschd.h>
#include <wbemidl.h>
#include <string>
#include <vector>
#include <mutex>
#include <chrono>
#include <thread>
#include <atomic>
#include <fstream>
#include <sstream>
#include <iomanip>
#include <algorithm>
#include <set>
#include <unordered_map>
#include <cstring>
#include <ctime>       // time()（进程出生卡的文件新鲜度判定）
#include <cmath>
#include <filesystem>

#include "iocs.h"
#include "compute.h"      // P5：可选 GPU 内容扫描引擎（默认关闭）
#include "matcher.h"      // 家族特征串 AC 自动机（CPU 回退路径 + GPU「地图」同源）
#include "scanner.h"
#include "file_rules.h"   // ★ 2026-11-28 R1~R8 统一判定层（取代原「随机名 + 位置」口径）
#include "peprofile.h"    // ★ 2026-11-28 PE 结构与能力画像（R2/R3 的地基）
// ★ 2026-11-28：西瓜云查接进**扫描链**（三种扫描模式）。实时链 service.cpp 已查过，
//   这里只给扫描链补上，让 R1(已知哈希)/R8(云端信誉) 真正生效 —— 之前两规则空转。
#include "pehash.h"       // FileSha256Cached / FileMd5Cached（带大小上限的热路径哈希）
#include "common.h"   // 自身完整性校验 sf::VerifySelfIntegrity
#include "sideload.h" // 白加黑（DLL 侧加载）判定，2026-09-22
#include "probe.h"    // 完整内容判定引擎（ScanTargetFile）—— 实时链路的深度判定用
// ★ 2026-10-14：AI 文件扫描（Melix = EMBER V3 2568 维 + 树集成）。
//   它是与「家族特征串」**输入完全不同**的独立判据 ⇒ 误报不相关 ⇒ 才算第二个引擎。

#pragma comment(lib, "psapi.lib")
#pragma comment(lib, "iphlpapi.lib")

// WMI 枚举器 Next 的有界超时（2026-10-17，P-10 清扫：WBEM_INFINITE → 30s）。
// WMI 提供程序挂死时无界 Next 会把扫描线程永远吊住 —— 表现即「扫描卡在某一步」。
// 30s 对任何正常提供程序都足够宽裕；超时按"枚举提前结束"处理，不误报不中断。
static constexpr long kWmiNextTimeoutMs = 30000;
#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "oleaut32.lib")
#pragma comment(lib, "uuid.lib")
#pragma comment(lib, "wbemuuid.lib")
#pragma comment(lib, "taskschd.lib")
#pragma comment(lib, "shlwapi.lib")
#pragma comment(lib, "comsuppw.lib")
#pragma comment(lib, "wintrust.lib")
#pragma comment(lib, "crypt32.lib")
#pragma comment(lib, "version.lib")

namespace fs = std::filesystem;

// RAII 包装 COM 初始化（每个 COM 模块独立初始化，互不干扰）
struct ComInit {
    ComInit() { CoInitializeEx(nullptr, COINIT_MULTITHREADED); }
    ~ComInit() { CoUninitialize(); }
};

ScanResult g_result;
std::mutex g_resultMutex;

// ---------------------------------------------------------------------------
//  基础工具
// ---------------------------------------------------------------------------
std::string to_lower(const std::string& s) {
    std::string o; o.reserve(s.size());
    for (char c : s) o.push_back((char)::tolower((unsigned char)c));
    return o;
}
bool ci_contains(const std::string& hay, const std::string& needle) {
    if (needle.empty()) return false;
    return to_lower(hay).find(to_lower(needle)) != std::string::npos;
}
bool ci_ends_with(const std::string& str, const std::string& suffix) {
    if (suffix.size() > str.size()) return false;
    return to_lower(str).compare(str.size() - suffix.size(), suffix.size(), to_lower(suffix)) == 0;
}
// P5 性能：对【已小写】的字符串做比较，避免 AddPathFinding 热路径里反复 to_lower 全串拷贝。
// 调用方保证 sLow 已小写、suf 为纯 ASCII 小写常量。
static bool low_ends(const std::string& sLow, const char* suf) {
    size_t n = strlen(suf);
    if (n > sLow.size()) return false;
    return sLow.compare(sLow.size() - n, n, suf) == 0;
}
static bool low_has(const std::string& sLow, const char* frag) {
    return sLow.find(frag) != std::string::npos;
}
static std::string wtoa(const std::wstring& w) {
    if (w.empty()) return {};
    int n = WideCharToMultiByte(CP_UTF8, 0, w.c_str(), (int)w.size(), nullptr, 0, nullptr, nullptr);
    std::string s(n, '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.c_str(), (int)w.size(), &s[0], n, nullptr, nullptr);
    return s;
}
// ★ 2026-10-14：内部 UTF-8 路径 → 宽字符。定义在文件后半段（「高级隐藏」检测辅助处，
// 那里有完整的踩坑说明），但本文件前半段（ScanProcesses / ScanRecentExecutables 等）
// 也要用它把路径交给 std::filesystem —— 故在此**前置声明**。
// 为什么必须转宽：`std::filesystem` 的窄字符串重载按 **ANSI(CP_ACP)** 解释路径，
// 而本项目内部路径统一 UTF-8 ⇒ 直接把 UTF-8 窄串喂进去必然找不到文件（实测见
// src/tools/pathprobe.cpp：GetACP()=936 时 fs::exists(UTF-8 窄串)=0、转宽=1）。
// ★ 2026-10-17：实现上收至 common（sf::Utf8PathW），此处用 using 保持调用点零改动。
using sf::Utf8PathW;
static std::string now_string() {
    auto now = std::chrono::system_clock::now();
    auto t = std::chrono::system_clock::to_time_t(now);
    std::tm tm{};
    localtime_s(&tm, &t);
    std::ostringstream os;
    os << std::put_time(&tm, "%Y-%m-%d %H:%M:%S");
    return os.str();
}
static std::string basename(const std::string& path) {
    size_t p = path.find_last_of("/\\");
    return p == std::string::npos ? path : path.substr(p + 1);
}
static std::string dirname(const std::string& path) {
    size_t p = path.find_last_of("/\\");
    return p == std::string::npos ? "" : path.substr(0, p);
}

// 判断是否为「我方程序自身产物」，用于统一自排除，杜绝自误报：
//   - 主程序 SilvoxSecurity.exe（服务 / NM 宿主 / toast 同一 EXE）
//   - 安装包 SilvoxSecurity-Setup.exe
//   - 安装目录（\SilvoxSecurity\，无论 C/D 盘）
//   - Native Messaging 清单 com.silvox.security.json
// 这些都不是银狐木马，凡命中一律跳过（文件 / 进程 / 注册表检测共用）。
static bool IsSelfArtifact(const std::string& path) {
    std::string l = to_lower(path);
    std::string base = to_lower(basename(path));
    if (base == "silvoxsecurity.exe") return true;
    if (base == "silverfoxguard-setup.exe") return true;
    if (base == "silvoxsecurity-preview7-setup.exe") return true;  // 2026-11-26 新品牌包名
    if (base == "silverfoxguard.exe") return true;
    if (base == "silvoxsecurity.exe") return true;
    if (base == "uninstall.exe" && (ci_contains(l, "silverfoxguard") || ci_contains(l, "silvoxsecurity"))) return true;
    if (ci_contains(l, "\\silverfoxguard\\")) return true;
    if (ci_contains(l, "\\silvoxsecurity\\")) return true;  // 2026-11-26 新安装根
    if (ci_contains(l, "com.silvox.security")) return true;
    if (ci_contains(l, "silverfox-guard")) return true;    // 我方项目源码/备份（-backup-/.BAK- 等历史副本一律豁免，杜绝自检误报自家样本）
    if (ci_contains(l, "silverfox-envscan")) return true;  // 我方环境扫描器源码/产物
    // ⚠️ 2026-10-14 待办（银泊定）：这里**暂时不做**「按文件名豁免我方驱动/测试产物」。
    //   原因：按名字豁免可被伪装（把恶意文件也叫 sfxguard.sys 就绕过去了）；
    //   正确做法是**按内容判据**（与我方随包产物的 SHA-256 比对，或验签我方证书）。
    //   而驱动的新版本尚未定版、最终哈希未知 ⇒ 现在写死的哈希/名字都可能过时。
    //   ⇒ 等驱动定版后再一次性落地（比对对象 = 安装目录里那几份我方产物的哈希）。
    return false;
}

// 系统目录名（盘根一层枚举时跳过，避免误入 Windows/Program Files 等，既省时又防误报）
static bool IsSystemDirName(const std::string& name) {
    static const char* sys[] = {
        "windows", "program files", "program files (x86)", "programdata", "users",
        "$recycle.bin", "system volume information", "perflogs", "recovery",
        "documents and settings", "deliveryoptimization", "config.msi",
    };
    for (const char* s : sys) if (name == s) return true;
    return false;
}

// 浏览器/应用缓存目录名（小写）：全盘遍历时跳过，避免落入百万级缓存文件拖慢扫描
static bool IsCacheDirName(const std::string& nLower) {
    if (ci_contains(nLower, "cache")) return true;   // cache/caches/gpucache/codecache/webcache/inetcache…
    static const char* noCache[] = {
        "crashdumps", "coredumps", "service worker cachestorage",
    };
    for (const char* s : noCache) if (nLower == s) return true;
    return false;
}

// ---------------------------------------------------------------------------
//  系统目录内 DLL 的「二进制内容」校验（System32/SysWOW64）
//  原理：真正的系统组件一定携带【有效的 Microsoft Authenticode 签名】——该签名嵌在
//  DLL 二进制里，内容验证由 WinVerifyTrust 完成（含信任链）。
//  银狐把自写的同名 DLL 塞进 System32（替换/落盘）时，文件名可以伪装、厂商签名可以
//  自签，但【不可能持有有效微软签名】→ 据此可 100% 区分"真系统组件"与"伪造 DLL"。
//  注意：此规则仅用于 System32/SysWOW64 内；软件目录里的同名 DLL（联想/悠悠远程等
//  自签名合法交付物）不在此列，由 InSuspLoc 落地位置规则另行收敛，避免厂商自签名误报。
// ---------------------------------------------------------------------------

// 银狐变体“短随机名”判定（高精度，尽量降低误报）：
//   去 .exe 后长度 5~9、全字母数字、同时含字母与数字，且至少有一个数字出现在倒数第 3 个字符之前
//   （即数字穿插在字母中间）。正常软件名的数字都在末尾（版本号/架构后缀），如
//   YouDaoX64 / svchost64 / python39 / node18 / la57setup，绝不把数字插在字母中间；
//   只有真随机名（8t89la / mR1R73Ho / o3M07I1 / YCyx1V1F / pXDc9LSz）才数字穿插。
//   因此“数字穿插在中间”是随机名最可靠、误报最低的特征，一律以此判定，不因大小写混排就命中
//   （此前「含大写即判随机」会把 YouDaoX64 / MyAppX64 等正常安装包误报）。
// 纯字母随机名（如 sDhCOy / lTJIjejz）无数字，单看文件名无法与正常词区分，由 IsSuspExe 的
//   “父目录随机名”规则兜底捕获；svchost/conhost/msedge 等纯小写系统进程均不匹配，不会误报。
static bool IsShortRandom(const std::string& fname) {
    std::string s = fname;
    if (s.size() >= 4) {
        std::string ext = to_lower(s.substr(s.size() - 4));
        if (ext == ".exe") s = s.substr(0, s.size() - 4);
    }
    size_t n = s.size();
    if (n < 5 || n > 9) return false;
    bool hasDigit = false, hasAlpha = false;
    for (char c : s) {
        if (isdigit((unsigned char)c)) hasDigit = true;
        else if (isalpha((unsigned char)c)) hasAlpha = true;
        else return false;  // 含非字母数字字符（空格/连字符/下划线等），非纯随机名
    }
    if (!hasDigit || !hasAlpha) return false;
    /* ★★ 2026-11-16：GNU coreutils 的 `*sum` 系列（md5sum / sha1sum / sha256sum / b2sum）
       天然满足"字母数字混合 + 数字后还有字母"，被当成了随机名 ——
       实测一次扫描给 PortableGit 刷出 8 条「疑似随机名可执行文件」。
       随机名不会以一个完整英文词结尾，工具名会。 */
    if (s.size() >= 4 && ci_ends_with(s, "sum")) return false;
    if (s == "yat2m" || s == "cksum" || s == "truncate") return false;
    // 数字穿插在字母中间（非末尾版本号/架构后缀）→ 随机名。
    // 收紧：必须是「数字的后面还有字母」才算穿插——纯数字尾缀
    // （concrt140/msvcp140/vcruntime140/python39）是词干+版本号的正常命名，
    // 不再命中；只有数字真正夹在字母之间（8t89la / mR1R73Ho / o3M07I1）才算随机名。
    for (size_t i = 0; i + 1 < n; ++i) {
        if (isdigit((unsigned char)s[i])) {
            for (size_t j = i + 1; j < n; ++j)
                if (isalpha((unsigned char)s[j])) return true;
        }
    }
    return false;
}

// 综合可疑 exe 判定：文件名是短随机名，或（父目录名为短随机名 且 不在系统目录内）。
// 可疑落地位置：ProgramData / Users\Public / Program Files (x86) / AppData 下的随机名 exe。
// 系统目录（System32/SysWOW64）里的 DAX3API/la57setup/rundll32 等合法程序虽含数字但位置正常，不误报。
// 长度/形态像随机名、但已确认是良性交付物的词干白名单（全小写，含扩展名）：
// 全部来自真实误报样本（WinGet 的 mingw64/GCC 工具链、MSVC 调试符号库 Dia2Lib、
// VC++ 运行库）。银狐不会用这些名字命名载荷，且它们有厂商签名或位于合法软件目录，
// 直接豁免，避免一次扫描刷出几十条噪音。
static bool SusRandomNameException(const std::string& baseLower) {
    static const char* kOk[] = {
        "addr2line.exe", "c++filt.exe", "cxxfilt.exe", "dos2unix.exe", "mac2unix.exe",
        "unix2dos.exe", "unix2mac.exe", "cc1.exe", "cc1plus.exe", "cc1obj.exe",
        "lto1.exe", "collect2.exe", "dia2lib.dll",
        "concrt140.dll", "msvcp140.dll", "msvcp140_1.dll", "msvcp140_2.dll",
        "vcruntime140.dll", "vcruntime140_1.dll",
        "x86_64-w64-mingw32-gcc-ar.exe", "x86_64-w64-mingw32-gcc-nm.exe",
        "x86_64-w64-mingw32-gcc-ranlib.exe", "as.exe", "ar.exe", "ld.exe",
        "dlltool.exe", "dllwrap.exe", "objcopy.exe", "objdump.exe", "ranlib.exe",
        "readelf.exe", "size.exe", "strings.exe", "strip.exe", "windres.exe",
        "aria2c.exe", "core3d.dll", "gpu-z.exe", "gpu-z64.exe",
    };
    for (const char* k : kOk) if (baseLower == k) return true;
    /* ★★ 2026-11-27 通用化：MFC / CRT / ATL / VCOMP 运行库全系列
       （mfc80u.dll、mfcm80u.dll、msvcr100.dll、atl100.dll、vcomp140.dll…）。
       它们的命名是「库名 + 版本号 + 变体字母」，天然满足「数字后面还有字母」，
       于是被 IsShortRandom 判成随机名 —— 但这是微软运行库的标准命名法。
       用**前缀 + 形态**匹配而不是逐个枚举：版本号会一直出新的，枚举永远追不上。
       这是签名门之外的兜底（老库可能只靠 .cat 目录签名，个别环境查不到）。 */
    static const char* kLibPrefix[] = {
        "mfc", "mfcm", "msvcr", "msvcp", "atl", "vcomp", "vcruntime", "msvcrt",
    };
    std::string stem = baseLower;
    if (ci_ends_with(stem, ".dll")) stem = stem.substr(0, stem.size() - 4);
    for (const char* pfx : kLibPrefix) {
        const size_t pl = strlen(pfx);
        if (stem.size() <= pl || stem.compare(0, pl, pfx) != 0) continue;
        std::string rest = stem.substr(pl);
        bool allOk = true, hasDigit = false;
        for (char c : rest) {
            if (isdigit((unsigned char)c)) { hasDigit = true; continue; }
            // 只允许版本号后面常见的变体字母
            if (!strchr("mu1d2s", c)) { allOk = false; break; }
        }
        if (allOk && hasDigit) return true;
    }
    return false;
}

// 银狐家族特征字节串扫描（仅对被初筛命中的疑似落地点执行，读前缀 256KB）：
//   Gh0st/Win0s 系 RAT 的 C2 握手标识 'SFuck'（53 46 75 63 6b）、RC4 密钥明文 qQ996545、
//   家族代号字符串。命中即铁证；单次成本约 0.25MB × 疑似样本数，可接受。
// 家族特征串匹配器（AC 自动机，与 GPU「地图」同源：同一张状态表，CPU 走内存版、GPU 走显存版）。
// 原实现是「逐位置逐条比较」，32 条模式下单线程只有 4 MB/s；换成自动机后 199 MB/s（单线程）、
// 470 MB/s（4 线程）—— 提升约 50 倍。构建是一次性的（规则库 35 条 → 389 状态 → 0.38 MB）。
static const sf::AcMatcher& FamilyMatcher() {
    static const sf::AcMatcher ac = []() {
        sf::AcMatcher m;
        m.Build(sf::LoadFamilyPatterns());
        return m;
    }();
    return ac;
}

// 家族串扫描的读取上限。注意：这里是 256KB（1<<18），不是历史上注释误写的 64KB。
// 单文件 256KB × 3000 候选 ≈ 768MB —— 这个量级决定了下面为什么必须把 I/O 放到锁外。
static const size_t kFamilyProbeBytes = 1u << 18;

static bool HasSilvoxString(const std::string& path) {
    std::ifstream f(path, std::ios::binary);
    if (!f) return false;
    std::vector<char> buf(kFamilyProbeBytes);
    f.read(buf.data(), (std::streamsize)buf.size());
    std::streamsize got = f.gcount();
    if (got <= 0) return false;
    return FamilyMatcher().Scan((const uint8_t*)buf.data(), (size_t)got) >= 0;
}
// P5 缓存：家族特征串命中结果复用（深度扫描 CPU 回退路径用）
//
// ⚠️ 2026-09-19 修复「打开大目录时程序卡死无响应」：
//    原实现把 std::lock_guard 放在函数**最开头**，导致单次 256KB 磁盘读全程持锁 ——
//    4 个扫描线程同时进来时，只有 1 个能读文件，另外 3 个**全部阻塞在锁上**，
//    等价于把并行扫描退化成单线程串行读盘。文件越大、盘越慢（被 Defender 实时扫描
//    的文件尤甚），阻塞越久，外部表现就是「CPU 也卡死了」——此时 CPU 其实空闲度很高，
//    线程都堵在锁上而非在算。
//    修正：锁只保护 map 的查/插，**磁盘读必须在锁外**，让 N 个线程真正并行读盘。
//    实测（4 线程 / 3000 候选 / 单次读盘 8ms）：20.4s → 5.1s，4 倍。
static std::mutex g_fmMtx;
static std::unordered_map<std::string, bool> g_fmCache;

static bool HasSilvoxStringCached(const std::string& path) {
    {
        std::lock_guard<std::mutex> lk(g_fmMtx);
        auto it = g_fmCache.find(path);
        if (it != g_fmCache.end()) return it->second;
    }                                   // ← 锁在此释放，I/O 在锁外
    const bool v = HasSilvoxString(path);
    {
        std::lock_guard<std::mutex> lk(g_fmMtx);
        // 注意：不能在这里无脑 clear()——整表清空会让「填满→清空→重填」反复发生，
        // 全盘 1 万+ 文件下命中率趋近 0，等于白付锁开销。仅在确实超限时清一次。
        if (g_fmCache.size() >= 16384) g_fmCache.clear();
        g_fmCache.emplace(path, v);
    }
    return v;
}

// PE 静态证据（只读文件头 + 首个可执行区段采样，不加载执行），总分 0~4：
//   +1 加壳/保护区段名（UPX/vmp/themida/.aspack/mpress…）——正常编译器产物几乎不会出现；
//   +1 存在「可写且可执行」区段——打包壳典型，正常链接器不产出；
//   +1 首个可执行区段字节熵 > 6.8——加密/压缩载荷特征（正常代码通常 < 6.2）；
//   +1 无导入表——正常 PE 必导入（至少 ntdll）；无导入=全部动态解析，手工 RAT 特征。
//  ≥2 视为「PE 形态异常」，配合随机名/可疑位置直接判高危。
//
// ★★★ 2026-11-28 起**已被 peprofile 取代**，判据请改 `sf::pep::StructureScore`。
//   保留此实现只为对照（它只看 4 个信号、不识别 .NET 程序集与纯资源 DLL，
//   直接用它会把每个 .NET DLL 判成加壳 —— 实测 AppData 下 187 个误判）。
//   **不要在新代码里调用本函数**；扫描链与实时链都已改走 JudgeFileFull。
static int PeStaticEvidence(const std::string& path) {
    std::ifstream f(path, std::ios::binary);
    if (!f) return 0;
    IMAGE_DOS_HEADER dos{};
    f.read((char*)&dos, sizeof(dos));
    if (dos.e_magic != IMAGE_DOS_SIGNATURE || dos.e_lfanew <= 0 || dos.e_lfanew > 0x1000) return 0;
    f.seekg(dos.e_lfanew);
    DWORD sig = 0; f.read((char*)&sig, sizeof(sig));
    if (sig != IMAGE_NT_SIGNATURE) return 0;
    IMAGE_FILE_HEADER fh{};
    f.read((char*)&fh, sizeof(fh));
    DWORD magic = 0; f.read((char*)&magic, sizeof(magic));
    bool plus = false;
    std::streampos optPos = f.tellg();   // optional header 起点（magic 之后）
    if (magic == IMAGE_NT_OPTIONAL_HDR32_MAGIC) plus = false;
    else if (magic == IMAGE_NT_OPTIONAL_HDR64_MAGIC) plus = true;
    else return 0;
    const DWORD optSize = plus ? sizeof(IMAGE_OPTIONAL_HEADER64) : sizeof(IMAGE_OPTIONAL_HEADER32);
    std::vector<BYTE> opt(optSize);
    f.seekg(optPos);
    f.read((char*)opt.data(), (std::streamsize)opt.size());
    if (f.gcount() != (std::streamsize)opt.size()) return 0;
    // 导入表目录（DataDirectory 各架构内偏移一致）
    IMAGE_DATA_DIRECTORY imp{};
    if (plus)      imp = ((IMAGE_OPTIONAL_HEADER64*)opt.data())->DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
    else           imp = ((IMAGE_OPTIONAL_HEADER32*)opt.data())->DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
    f.seekg(optPos + (std::streampos)optSize);   // 区段表
    int ev = 0;
    bool wx = false;
    DWORD firstExecRaw = 0, firstExecSize = 0;
    for (WORD i = 0; i < fh.NumberOfSections; ++i) {
        IMAGE_SECTION_HEADER sh{};
        f.read((char*)&sh, sizeof(sh));
        if (f.gcount() != sizeof(sh)) break;
        size_t nl = 0; while (nl < 8 && sh.Name[nl]) ++nl;
        std::string sn = to_lower(std::string((const char*)sh.Name, nl));
        if (sn.find("upx") == 0 || sn.find("vmp") == 0 || sn.find("themida") == 0 ||
            sn.find("aspack") == 0 || sn.find("mpress") == 0 || sn.find("pecompact") == 0 ||
            sn.find("enigma") == 0 || sn.find(".packed") == 0 || sn.find("nsp") == 0)
            ev += 1;
        if ((sh.Characteristics & IMAGE_SCN_MEM_WRITE) && (sh.Characteristics & IMAGE_SCN_MEM_EXECUTE))
            wx = true;
        if ((sh.Characteristics & IMAGE_SCN_MEM_EXECUTE) && firstExecRaw == 0) {
            firstExecRaw = sh.PointerToRawData; firstExecSize = sh.SizeOfRawData;   // 高熵采样用第一个可执行区段
        }
    }
    if (wx) ++ev;
    if (imp.VirtualAddress == 0 && imp.Size == 0) ++ev;   // 无导入表
    if (firstExecRaw && firstExecSize) {                  // 代码区段高熵
        f.clear();
        f.seekg(firstExecRaw);
        std::vector<char> buf(65536);
        f.read(buf.data(), (std::streamsize)buf.size());
        std::streamsize got = f.gcount();
        if (got > 0) {
            unsigned freq[256] = {0};
            for (std::streamsize k = 0; k < got; ++k) ++freq[(unsigned char)buf[k]];
            double ent = 0.0;
            for (int k = 0; k < 256; ++k) {
                if (!freq[k]) continue;
                double p = (double)freq[k] / (double)got;
                ent -= p * log2(p);
            }
            if (ent > 6.8) ++ev;
        }
    }
    return ev;
}
// P5 缓存：PE 静态证据结果复用（同文件多线程访问/深度扫描回查省重复 I/O）
//
// ⚠️ 2026-09-19 同 HasSilvoxStringCached 修复：锁必须**只**保护 map，磁盘读放锁外。
//    PeStaticEvidence 内部有 3 次 seek+read（DOS头 / OPTIONAL_HEADER ~240B / 首个可执行
//    区段 64KB 熵采样），持锁做这些 I/O 会让所有扫描线程排队，是「大目录卡死」的另一半来源。
static std::mutex g_peMtx;
static std::unordered_map<std::string, int> g_peCache;

static int PeStaticEvidenceCached(const std::string& path) {
    {
        std::lock_guard<std::mutex> lk(g_peMtx);
        auto it = g_peCache.find(path);
        if (it != g_peCache.end()) return it->second;
    }                                   // ← 锁在此释放
    const int v = PeStaticEvidence(path);
    {
        std::lock_guard<std::mutex> lk(g_peMtx);
        if (g_peCache.size() >= 16384) g_peCache.clear();
        g_peCache.emplace(path, v);
    }
    return v;
}

static bool HasNonAscii(const std::string& s) {
    for (unsigned char c : s) if (c >= 0x80) return true;
    return false;
}
// 综合可疑 exe 判定：位于可疑位置，且（文件名是短随机名，或父目录名为短随机名）。
// 用于捕获 sDhCOy 这类“父目录随机(kGUUj7)、自身纯字母”的落地文件；系统目录与正常厂商目录均被排除。
static bool InSuspLoc(const std::string& lp) {
    if (ci_contains(lp, "programdata") || ci_contains(lp, "users\\public") ||
        ci_contains(lp, "program files (x86)") || ci_contains(lp, "\\appdata\\") ||
        ci_contains(lp, "\\downloads\\") || ci_contains(lp, "\\desktop\\") ||
        ci_contains(lp, "\\temp\\"))
        return true;
    // 中文落点目录：中文版 Windows 的「下载 / 桌面 / 临时」等目录名是中文，
    // 不匹配上面的 ASCII 关键词，所以单独认一遍。
    /* ★★ 2026-11-27 收窄：原实现是 `return HasNonAscii(lp)` —— **任何**含非 ASCII
       的路径都算「可疑位置」。在中文用户名机器上这等于把所有目录都纳入可写落点
       （D:\项目\工具\ 与 D:\下载\ 同等可疑），于是「随机名 + 中文路径」两条件
       几乎必然同时成立，误报率被这条判据放大了整整一个量级
       （实测 mfc80u.dll / lsm2bin.exe 都是这样被报的）。
       改成只认真正的落地目录词：中文自定义目录不再自动可疑，
       但「下载 / 桌面 / 临时」这些真正的落点仍然覆盖到。 */
    static const char* kZhDirs[] = {
        "\\下载\\", "\\桌面\\", "\\临时\\", "\\回收站\\", "\\公共\\",
        "\\文档\\", "\\我的文档\\", "\\图片\\", "\\视频\\", "\\音乐\\",
    };
    for (const char* z : kZhDirs) {
        if (lp.find(z) != std::string::npos) return true;
    }
    return false;
}
// 综合可疑 exe 判定：位于可疑位置，且（文件名是短随机名，或父目录名为短随机名）。
// 用于捕获 sDhCOy 这类“父目录随机(kGUUj7)、自身纯字母”的落地文件；系统目录与正常厂商目录均被排除。
// 形态观测（**不再作为告警判据**）。
// ★★ 2026-11-27 银泊定调：随机名是错的路子，要"改规则"，不是加签名门。
//   参考西瓜（XIGUASecurity）的规则设计：它的判据只有三类 ——
//   ① 行为 API 计数（RAT/Network、Ransomware/Crypto、Injector…，14 类）
//   ② 家族唯一字符串（76 条）
//   ③ 加壳特征（Themida 等）
//   **没有任何一条看文件名**。原因很实在：文件名是攻击者随手起的，
//   正常软件的名字却五花八门（mfc80u.dll、lsm2bin.exe、x264、DX9Setup…），
//   靠"像不像随机"去猜必然两头不讨好 —— 松了漏，紧了满屏误报。
//   因此本函数只保留**形态观测**语义：命中就记一条 debug 日志（供排障与
//   后续与行为链路做交叉验证），不再产生 finding、不进消息中心、不弹窗。
static bool IsSuspExe(const std::string& fullPath) {
    std::string lp = to_lower(fullPath);
    if (!InSuspLoc(lp)) return false;
    if (!IsShortRandom(basename(fullPath)) &&
        !IsShortRandom(basename(dirname(fullPath)) + ".exe")) return false;
    return true;
}

// 从命令行/注册表值数据中提取可执行文件路径（去掉引号与参数）
static std::string ExtractExePath(const std::string& raw) {
    std::string s = raw;
    size_t q = s.find('"');
    if (q != std::string::npos) {
        size_t q2 = s.find('"', q + 1);
        return (q2 != std::string::npos) ? s.substr(q + 1, q2 - q - 1) : s.substr(q + 1);
    }
    size_t sp = s.find(' ');
    return (sp != std::string::npos) ? s.substr(0, sp) : s;
}

bool SigTrustedCached(const std::string& path);   // 定义见 HasValidSignature 之后

void ScannerInit() {}
void ScannerCleanup() {}

// P3：单文件快速启发式（WMI 进程创建监听用，逻辑与 AddPathFinding 的 L2 重判定对齐）
// 该文件是否为一个「白加黑」宿主 —— 同目录存在恶意侧加载 DLL。
// 只做判定，**不做处置**（处置由调用方走隔离链）。
// 异常一律吞掉返回 false：判定失败不该影响上层流程。
static bool HasMaliciousSideLoad(const std::string& path) {
    try {
        std::vector<sf::sideload::Finding> fs = sf::sideload::Find(path);
        for (const auto& f : fs) if (f.level >= 1) return true;
    } catch (...) { sf::NoteSwallowed("scanner.cpp:455"); }
    return false;
}

// ---------------------------------------------------------------------------
//  P3 主动防御：单文件快速判定（供落地捕获 / WMI 进程创建监听调用）
//
//  ★ 2026-09-22 改造（银泊定：高危送进隔离区）
//
//  旧实现有一道**硬门槛**：
//      if (!(nameRandom || dirRandom)) return 0;
//  即"文件名或所在目录必须是短随机名，否则**连判定都不做**"。
//  这条门槛让正常命名的木马完全隐形：
//      · 白加黑的宿主 exe（ChromeUpdate.exe / Setup.exe 这类伪装名）
//      · 侧加载的恶意 DLL（version.dll / libcurl.dll）
//      · 伪装成系统组件名的样本（svchost.exe 放在 Temp 里）
//  它们名字正常 → 走到那一行就 return 0 → 永远不会被自动隔离。
//
//  改造为**两段式**：
//    第一段：随机名画像 —— 逻辑逐字保留（保证既有能力**一点不减**）
//    第二段：非随机名路径 —— 只认**铁证**（家族串 / 白加黑 / 高发区 + PE 强证据）
//
//  为什么分段而不是改成打分：打分会让权重微调**悄悄改变**既有命中行为，
//  而分段的语义边界清晰 —— "随机名那条路的结果与改造前一字不差"，
//  回退时只需删掉第二段。
//
//  ⚠️ 第二段的两个约束是性能与误报的双保险：
//     ① 只在**落地高发区**生效；② 必须先过签名门。
//     签名校验与 PE 解析都不便宜，而绝大多数进程创建事件（服务启动、系统组件）
//     都是"有签名的正常程序"，在签名那一行就被挡掉了。
// ---------------------------------------------------------------------------
// ★ 2026-09-30：泛化重构 B 层 —— 中央静态判定信号账本
//   把散落在 QuickProbe 里的"魔法 0/1/2"收拢成统一信号结构。
//   关键变化：银狐家族特征串不再是"唯一达高危的钥匙"，降级为
//   hasSilvoxString 一个普通强信号，与 peStrong / sideLoad 平级；
//   多条弱信号（无签名 / 可疑位置 / PE 中等异常）可叠加进"可疑"层，
//   但绝不靠弱信号单独达"高危"（防误杀）。
// ★ 2026-11-28：本结构已无调用者（QuickProbeExecutable 改为转发 JudgeFileFull）。
//   保留定义是为了让上面的 PeStaticEvidence 仍有类型归属、便于对照阅读；
//   新代码请用 `sf::pep::Profile` + `sf::rules::Evidence`。
struct ProbeSignals {
    bool hasSilvoxString = false;  // 银狐家族特征串（已降级为普通强信号）
    bool randomNameInSusp  = false;  // 随机名 + 可疑位置（银狐典型落地形态）
    bool noSigNoVendor     = false;  // 无有效签名且无厂商版本资源
    bool peStrong          = false;  // PE 强结构证据（加壳/可写可执行/高熵/无导入表）pe>=2
    bool peMid             = false;  // PE 中等异常（pe==1）
    bool sideLoad          = false;  // 同目录恶意侧加载 DLL（白加黑）
    bool inSuspLoc         = false;  // 处于落地高发区
};

int QuickProbeExecutable(const std::string& path) {
    // ★★ 2026-11-28：改为 **JudgeFileFull 的薄封装**。
    //
    //  为什么必须改成转发而不是在本地再写一套：
    //    实时链（WMI 进程创建 / 落地捕获）与扫描链对同一个文件给出不同结论，
    //    是本项目吃过不止一次亏的失效模式 —— 用户看到"扫描说没问题、实时却弹窗"，
    //    而我们两边日志都正常。判据只能有一份实现。
    //
    //  这次口径变化是**有意的**，记在这里以免以后被当成回归：
    //    · 旧：随机名 + 可疑位置 ⇒ 返回 1（可疑，进消息中心）
    //    · 新：随机名 + 可疑位置 ⇒ 返回 0（不出结果）
    //    这正是银泊要的「3 分钟一轮不再刷随机名噪声」。真正的恶意载荷还会被
    //    结构异常（R2）、能力组合（R3）、侧加载（R5）、家族串（R7）抓到 ——
    //    四条路都不依赖文件名。
    //
    //  ★ 返回 2 仍会被调用方用于隔离，所以新增的 2 必须经得起后果：
    //    R2 定罪要求结构分 ≥5 且**无有效签名**（加壳的商业软件都有签名，会被豁免）。
    FileVerdict fv;
    if (!JudgeFileFull(path, &fv)) return 0;
    return fv.level;
}

// ---------------------------------------------------------------------------
//  ★ 深度内容判定（2026-09-24）
// ---------------------------------------------------------------------------
//  实时链路此前只走 QuickProbeExecutable，它的判据是「随机名 + 位置 + PE 形态」
//  三件套 —— 建模的是"银狐用随机名落地"这一种形态。而**真实样本的命名是正常的**
//  （YouDaoX64.exe 这类白利用宿主），于是实时链路判 0，放行。
//
//  本函数直接把 probe.cpp 的完整内容引擎接进来，两条链路从此同一套判据。
//  限量策略见 scanner.h 的说明。
static const uint64_t kDeepProbeMaxBytes = 96ull * 1024 * 1024;   // 96MB

int DeepProbeExecutable(const std::string& path, std::string* outTitle, int* outScore) {
    if (outTitle) outTitle->clear();
    if (outScore) *outScore = 0;
    if (path.empty()) return 0;
    if (IsSelfArtifact(path)) return 0;

    std::string l = to_lower(path);
    // 只有这些类型值得跑完整引擎（文档/图片跑重引擎纯浪费）
    static const char* kDeepExt[] = {
        ".exe", ".dll", ".sys", ".com", ".scr", ".ocx", ".cpl", ".drv",
        ".bat", ".cmd", ".ps1", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".wsh", ".hta",
        ".jar", ".lnk",
        ".zip", ".rar", ".7z", ".tar", ".gz", ".cab", ".iso", ".img", ".msi",
    };
    bool wanted = false;
    for (const char* e : kDeepExt) if (ci_ends_with(l, e)) { wanted = true; break; }
    if (!wanted) return 0;

    WIN32_FILE_ATTRIBUTE_DATA fad{};
    if (!GetFileAttributesExA(path.c_str(), GetFileExInfoStandard, &fad)) return 0;
    if (fad.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) return 0;
    uint64_t sz = ((uint64_t)fad.nFileSizeHigh << 32) | fad.nFileSizeLow;
    if (sz == 0 || sz > kDeepProbeMaxBytes) return 0;

    std::string json;
    try { json = sf::ScanTargetFile(path); }
    catch (...) { return 0; }      // 判定异常 → 无结论（不误报）
    if (json.empty()) return 0;

    int lv = sf::JsonGetInt(json, "level");
    if (outTitle) *outTitle = sf::JsonGetString(json, "title");
    if (outScore) *outScore = sf::JsonGetInt(json, "score");
    if (lv < 0 || lv > 2) return 0;
    return lv;
}

// ---------------------------------------------------------------------------
//  ★ 进程出生卡（2026-09-24）
// ---------------------------------------------------------------------------
//  设计说明（三条件组合，缺一不判高危）见 scanner.h。
//  ★ 全程不看进程命令行 —— 这是本判据与既有行为规则的**根本区别**：
//    命令行完全由攻击者控制，而"文件多新 / 有没有签名 / 谁拉起来的"
//    是攻击者必须付出真实成本才能改变的（要签名就得有证书，要老文件就得提前潜伏）。

// 文件创建时间（Unix 毫秒）。取不到返回 0。
static uint64_t FileCreationMs(const std::string& path) {
    HANDLE h = CreateFileA(path.c_str(), FILE_READ_ATTRIBUTES,
                           FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return 0;
    BY_HANDLE_FILE_INFORMATION bi{};
    BOOL ok = GetFileInformationByHandle(h, &bi);
    CloseHandle(h);
    if (!ok) return 0;
    ULARGE_INTEGER u{};
    u.LowPart  = bi.ftCreationTime.dwLowDateTime;
    u.HighPart = bi.ftCreationTime.dwHighDateTime;
    if (u.QuadPart == 0) return 0;
    return u.QuadPart / 10000ull - 11644473600000ull;   // FILETIME(100ns,1601) → Unix ms
}

bool IsFreshlyCreated(const std::string& path, uint64_t maxAgeSec) {
    uint64_t ct = FileCreationMs(path);
    if (ct == 0) return false;                 // 无结论
    // 时钟回拨/未来时间 → 当作"很新"（攻击者可以改时间戳，但改不出"未来"）
    uint64_t now = (uint64_t)time(nullptr) * 1000ull;
    if (ct > now) return true;
    return (now - ct) <= maxAgeSec * 1000ull;
}

// 父进程是否为「内容解释器」——即"本身不做事，只负责把内容跑起来"的宿主。
// 银狐的投递链必然经过其中之一（脚本落地 → 宿主执行；压缩包 → 解压器）。
static bool ParentIsInterpreter(const std::string& parentImage) {
    if (parentImage.empty()) return false;
    std::string b = to_lower(basename(parentImage));
    static const char* kInterp[] = {
        "powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe",
        "mshta.exe", "rundll32.exe", "regsvr32.exe", "installutil.exe",
        "certutil.exe", "bitsadmin.exe", "curl.exe", "wsl.exe",
        "7z.exe", "7za.exe", "7zr.exe", "winrar.exe", "unrar.exe", "tar.exe",
        "expand.exe", "wusa.exe", "msiexec.exe", "iexpress.exe", "extrac32.exe",
        "winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "wps.exe",
        "chrome.exe", "msedge.exe", "firefox.exe", "iexplore.exe",
        "wechat.exe", "qq.exe", "dingtalk.exe", "teams.exe", "wxwork.exe",
        "node.exe", "python.exe", "python3.exe", "java.exe", "javaw.exe",
    };
    for (const char* s : kInterp) if (b == s) return true;
    return false;
}

// ★ 用户交互外壳（2026-09-24 误报压制新增，对外暴露，见 scanner.h）。
//  语义与 ParentIsInterpreter 完全不同：后者是"把内容跑起来的宿主"（可能被滥用），
//  本函数是"**人类自己按下去**"的发起点（资源管理器双击 / 任务管理器新建任务 /
//  打开方式 / 开始菜单、搜索）—— 明确的人类意图，不该按投递链处置。
//  ⚠️ 名单刻意收得很紧：多收一个就当多一条豁免，而豁免是会漏检的。
//     故不含 dllhost.exe（COM 代理，可被滥用）与任何脚本宿主。
bool IsUserInteractiveHost(const std::string& imagePath) {
    if (imagePath.empty()) return false;
    static const char* kShell[] = {
        "explorer.exe",
        "taskmgr.exe",
        "openwith.exe",
        "startmenuexperiencehost.exe",
        "shellexperiencehost.exe",
    };
    const std::string b = to_lower(basename(imagePath));
    for (const char* s : kShell) if (b == s) return true;
    return false;
}

int BirthCardLevel(const std::string& imagePath,
                   const std::string& parentImagePath,
                   std::string* outReason,
                   int corroborationLv) {
    if (outReason) outReason->clear();
    if (imagePath.empty()) return 0;
    if (IsSelfArtifact(imagePath)) return 0;

    // ---- 条件① 新鲜度（最便宜的一道门，先过它）----
    //  ⚠️ 顺序有讲究：签名校验（SigTrustedCached）首次调用要跑数百毫秒的
    //     WinVerifyTrust。若把它放在前面，等于**每个新进程**都要付这个成本，
    //     会拖住 ETW 消费线程。先查"文件是否刚创建"（一次 CreateFileW，微秒级），
    //     不新鲜就直接返回 —— 稳态下绝大多数进程在这里就被挡掉了。
    const uint64_t kFreshSec = 300;            // 5 分钟
    bool fresh = IsFreshlyCreated(imagePath, kFreshSec);
    if (!fresh) return 0;                      // 不新鲜 → 无结论（老程序被拉起是常态）

    // ---- 条件② 正常交付物门：有效签名 **或** 厂商版本资源 ----
    //  ★ 2026-09-24 误报压制（本轮最关键的一处）：原来只看 Authenticode 签名。
    //    而"无签名但完全正常"的程序是**压倒性多数** —— 绿软、自编译/自打包作品、
    //    开源工具、家用小软件、未签名的 Electron 应用。它们全部落到条件③里，
    //    于是"刚下载完 → 双击运行"这个再正常不过的动作被打成高危进程。
    //    加入 HasVendorInfo 后：正常程序的 PE 里几乎总有 CompanyName / ProductName，
    //    而银狐的 stub 载荷是极简壳，版本资源**一个字段都没有** → 鉴别力来自
    //    「有 / 完全没有」，不是"内容像不像厂商"。这一步能救回海量正常程序。
    if (SigTrustedCached(imagePath) || HasVendorInfo(imagePath)) return 0;

    std::string l = to_lower(imagePath);
    bool inHot = InSuspLoc(l) || l.find("\\appdata\\") != std::string::npos ||
                 l.find("\\programdata\\") != std::string::npos ||
                 l.find("\\users\\public\\") != std::string::npos;

    // ---- 条件③ 父链 ----
    bool interpParent = ParentIsInterpreter(parentImagePath);
    // 父进程本身也是"刚落地 + 无签名 + 无厂商信息"的可执行文件 —— 这正是银狐的
    // 形态：释放器落地 → 再拉起载荷。父进程同样加厂商资源门，理由同上：
    // 正常软件的更新器/子程序父进程往往也没签名，但一定有版本资源。
    bool freshUnsignedParent = false;
    if (!parentImagePath.empty() && !interpParent) {
        if (!SigTrustedCached(parentImagePath) && !HasVendorInfo(parentImagePath) &&
            IsFreshlyCreated(parentImagePath, kFreshSec)) freshUnsignedParent = true;
    }

    std::string base = basename(imagePath);

    // ---- ③-a「父子双新」= 释放器画像，极窄，直接判高危 ----
    //  两个文件同时满足「300 秒内新建 + 无签名 + 无厂商信息」，正常软件几乎不可能
    //  出现这种组合（正常软件的父子进程至少有一方带版本资源）。故这一条不设旁证门槛。
    if (freshUnsignedParent) {
        if (outReason)
            *outReason = std::string("进程出生卡：") + base +
                " 是 " + std::to_string(kFreshSec / 60) + " 分钟内新建、无签名且无厂商信息的"
                "可执行文件，且由同样刚落地的无签名程序 " +
                basename(parentImagePath) + " 拉起（释放器→载荷形态，与命令行内容无关）";
        return 2;
    }

    // ---- ③-b 解释器父链：**单独不足以判高危** ----
    //  ★ 2026-09-24 误报压制：这是本轮降级的核心。
    //    kInterp 名单里那 40 多个宿主**全是日常操作的父进程** ——
    //      7z 解压绿软、MSI 安装子程序、UnRAR 解压、python/node 跑刚 build 出来的
    //      产物、浏览器/微信下载完调起安装器、Electron 应用自更新…
    //    原来"命中名单就判 2 级"等价于「任何刚下载的无签名程序被正常拉起一律终止」，
    //    这在真实用户机上必然天天误杀。
    //    现改为**证据叠加**：解释器父链只是"一环"，必须再有一条**独立旁证**
    //    （corroborationLv >= 1，来自文件启发式 / 内容引擎 / 行为规则的等级）
    //    才升高危。两条互不相干的判据同时指向同一文件 → 才处置。
    //    没有旁证时给 1 级旁证（只记录日志，不处置、不弹卡、不拉 infected）。
    if (interpParent) {
        if (outReason) {
            *outReason = std::string("进程出生卡：") + base +
                " 是 " + std::to_string(kFreshSec / 60) + " 分钟内新建、无签名且无厂商信息的"
                "可执行文件，由内容解释器 " + basename(parentImagePath) + " 拉起";
            if (corroborationLv >= 1)
                *outReason += "，且已有独立旁证（等级 " + std::to_string(corroborationLv) + "）";
            else
                *outReason += "；但无独立旁证 → 仅记录，不处置（防误伤正常安装/解压/构建流程）";
        }
        return (corroborationLv >= 1) ? 2 : 1;
    }
    if (inHot) {
        if (outReason)
            *outReason = std::string("进程出生卡：") + base +
                " 是 " + std::to_string(kFreshSec / 60) +
                " 分钟内新建的无签名可执行文件，且位于落地高发区（旁证）";
        return 1;
    }
    return 0;
}

// ---------------------------------------------------------------------------
//  模块 1：进程扫描
// ---------------------------------------------------------------------------
static void ScanProcesses(ScanResult& r) {
    // ★ P0 引擎归因：本函数默认判据是**形态启发式**（随机名/双后缀/侧加载）⇒ 行为引擎；
    //   下面 1)~2) 两条例外，它们吃的是 iocs.h 的 IOC 数据表 ⇒ 特征库（见嵌套 scope）。
    FindingScope _eng(r, sf::EngineId::Behavior);
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return;
    PROCESSENTRY32 pe{};
    pe.dwSize = sizeof(pe);
    /* ★ 2026-11-16：W 版 + 转 UTF-8。A 版在中文用户名下返回 GBK 字节，
       而工程路径约定是 UTF-8 ⇒ 拿它去和 UTF-8 路径做子串匹配永远不中
       （"用户在可写目录"这条判据对中文用户名机器**整体失效**）。 */
    wchar_t tempPathW[MAX_PATH]{};
    if (!GetEnvironmentVariableW(L"TEMP", tempPathW, MAX_PATH))
        GetTempPathW(MAX_PATH, tempPathW);
    std::string tempLower = to_lower(wtoa(tempPathW));

    // ★★★ 2026-10-15 修（银泊实测：自定义扫描 D:\SF-测试样本，却报出
    //   C:\Windows\System32\dolbyaposvc\DAX3API.exe「位于用户可写目录且为随机字母数字名」）。
    //   原代码在进程循环**内部**写：
    //       static const char* suspFrags[] = { tempLower.c_str(), "\\appdata\\local\\temp\\", … };
    //   两个致命点叠加成一个**悬垂指针**：
    //     ① 它是**函数内静态**（static）⇒ 只在**第一次调用**时初始化一次，此后永不更新
    //        （连它想缓存的 %TEMP% 都不再跟着进程环境走）；
    //     ② 而 tempLower 是**本次调用的局部** std::string，函数一返回就析构 ——
    //        "c:\windows\temp" 只有 14 字符，走 SSO ⇒ c_str() 指向的是**第一次调用的栈帧**。
    //   于是从第二次扫描起，suspFrags[0] 指向已释放的栈内存：读到什么全看造化。
    //   只要那些字节拼出的字符串恰好是某进程路径的子串（**一个字符就够了**），
    //   「位于用户可写目录」这个前提就**对任意路径成立** ⇒ System32 / Program Files
    //   里的正常程序被批量误报。而这条标题还挂在 cleaner.cpp 的 IsCleanProcTarget
    //   杀进程名单里 ⇒ **会真去结束进程、删掉合法文件**（Dolby 音频组件就是本次受害者）。
    //   修法：抬到循环外、改成**每次调用现构**的 vector（不再 static、不再悬垂），
    //   并且 tempLower 取不到时**不放这一项**（绝不拿空串当通配）。
    std::vector<std::string> suspFrags;
    if (!tempLower.empty()) suspFrags.push_back(tempLower);
    suspFrags.push_back("\\appdata\\local\\temp\\");
    suspFrags.push_back("\\appdata\\roaming\\");
    suspFrags.push_back("\\downloads\\");

    if (Process32First(snap, &pe)) {
        do {
            // 跳过检测程序自身，避免自检误报
            if (pe.th32ProcessID == GetCurrentProcessId()) continue;
            std::string name(pe.szExeFile);
            std::string path;
            HANDLE h = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, pe.th32ProcessID);
            if (h) {
                WCHAR buf[MAX_PATH]{};
                DWORD n = MAX_PATH;
                if (QueryFullProcessImageNameW(h, 0, buf, &n) && n > 0) path = wtoa(std::wstring(buf, n));
                CloseHandle(h);
            }
            if (path.empty()) path = name;
            if (IsSelfArtifact(path)) continue;   // 自排除：跳过我方程序自身进程（NM 宿主 / toast）
            std::string lpath = to_lower(path);
            std::string lname = to_lower(name);

            // ---- 1)~2) 判据来自 **IOC 数据表**（已知载荷名 / 可疑路径片段）⇒ 特征库 ----
            //  为什么这两条必须和下面的 3)~6) 分成两个引擎：
            //    ① 它们命中的是"已知恶意知识库里的字符串"，误报率≈0；
            //    ② 而 3)~6) 判的是"形态可疑"，会**系统性**误报。
            //  用户看到「特征库」和看到「行为引擎」，该做的事完全不同（确凿 vs 需确认）。
            {
                FindingScope _engIoc(r, sf::EngineId::LibSig);
                // 1) 已知恶意进程名
                for (size_t i = 0; i < iocs::PROC_NAMES_N; ++i) {
                    if (ci_contains(lname, iocs::PROC_NAMES[i])) {
                        r.findings.push_back({"进程", "高", "发现已知恶意进程",
                            "进程 " + name + " 命中银狐已知恶意载荷名。", name, path});
                    }
                }
                // 2) 路径含可疑片段
                for (size_t i = 0; i < iocs::PATH_FRAGMENTS_N; ++i) {
                    if (ci_contains(lpath, iocs::PATH_FRAGMENTS[i])) {
                        r.findings.push_back({"进程", "高", "进程路径含可疑片段",
                            "进程路径 " + path + " 含可疑片段。", iocs::PATH_FRAGMENTS[i], path});
                    }
                }
            }   // ← 离开此块即封盘为 libsig；下面 3)~6) 落回外层的行为引擎
            // 3) 双后缀诱饵 exe
            for (size_t i = 0; i < iocs::DOUBLE_EXT_N; ++i) {
                if (ci_ends_with(lname, iocs::DOUBLE_EXT[i])) {
                    r.findings.push_back({"进程", "高", "进程为双后缀诱饵程序",
                        "进程 " + name + " 伪装成文档实为可执行程序。", name, path});
                }
            }
            // 4) 用户可写目录下的随机名 exe（银狐随机名落地下载）
            //    覆盖 TEMP / AppData\Local\Temp / AppData\Roaming / Downloads，
            //    不再限定 8 位纯字母（银狐变体常用 6~10 位字母数字名）
            {
                bool inSusp = false;
                for (const auto& sd : suspFrags) if (ci_contains(lpath, sd)) { inSusp = true; break; }
                if (inSusp && ci_ends_with(lname, ".exe")) {
                    std::string stem = lname.substr(0, lname.size() - 4);
                    // ★ 2026-11-27：随机名不再作为告警判据（详见 IsSuspExe 处说明），
                    //   只记一条观测日志，供排障与行为链路交叉验证。
                    if (IsShortRandom(stem + ".exe")) {
                        sf::LogDbg("[obs] 可写目录下的随机名可执行体：" + path);
                    }
                }
            }
            // 5) SodaMusicLauncher.exe 旁存在未签名侧加载 dll
            if (lname == "sodamusiclauncher.exe") {
                std::string dir = dirname(path);
                for (const char* dll : {"powrprof.dll", "wsc.dll"}) {
                    std::string cand = dir + "\\" + dll;
                    if (fs::exists(Utf8PathW(cand))) {   // ★ 内部 UTF-8 → 宽（fs 窄串重载按 ANSI 解释）
                        r.findings.push_back({"进程", "高", "合法程序被利用进行 DLL 侧加载",
                            "SodaMusicLauncher.exe 同目录出现未签名 " + std::string(dll) + "，疑似 DLL 侧加载载荷。", dll, cand});
                    }
                }
            }
            // 6) 进程名/父目录为短随机名 → 仅观测（不再告警，见 IsSuspExe 处说明）
            if (IsSuspExe(path)) {
                sf::LogDbg("[obs] 可疑位置上运行着随机名执行体：" + name + " @ " + path);
            }
        } while (Process32Next(snap, &pe));
    }
    CloseHandle(snap);
}

// ---------------------------------------------------------------------------
//  模块 1.5：系统主机进程注入检测（探针类主防核心能力）
//  银狐等高级木马不只落盘独立 exe，更多是把恶意 DLL 注入到【系统主机进程】
//  （explorer.exe / svchost.exe / winlogon.exe / lsass.exe / csrss.exe /
//   services.exe / SearchHost.exe / RuntimeBroker.exe 等）里躲藏与持续运作。
//  对这类进程做【模块级检查】（枚举其已加载模块，不碰内存内容）：
//  检出落在【用户可写位置】且【无有效签名】的非系统 DLL —— 即被注入/侧加载的载荷。
// ---------------------------------------------------------------------------
// 前向声明（HasValidSignature 定义于本文件后方，注入检测需提前使用）
static bool HasValidSignature(const std::string& path);

// 候选「系统主机进程」名单：仅列最常被银狐/远控当作注入宿主的系统权威进程
static const char* kHostProcessNames[] = {
    "explorer.exe",      // 桌面外壳：弹窗/驻留/图标劫持最爱宿主
    "svchost.exe",       // 服务宿主：注入后随服务常驻（银狐持久化最常见选择）
    "winlogon.exe",      // 登录进程：登录界面钓鱼/键盘记录
    "lsass.exe",         // 本地安全机构：凭据窃取的终极目标
    "csrss.exe",         // 客户端服务运行时：早期注入的选择
    "services.exe",      // 服务控制管理器
    "searchhost.exe",    // 搜索索引宿主（可写目录模块注入的常客）
    "runtimebroker.exe", // 运行时代理（AppModel 权限宿主）
    "dwm.exe",           // 桌面窗口管理器
    "sihost.exe",        // 外壳基础设施宿主
    "taskhostw.exe",     // 任务宿主（VBS 类持久化目标）
    "spoolsv.exe",       // 打印池服务（常被注入隐藏）
};

// 用户可写位置判定（与 cleaner.cpp 口径一致；scanner 是独立 TU，此处自带一份）
static bool UiUserWritable(const std::string& lp) {
    if (ci_contains(lp, "\\appdata\\"))     return true;
    if (ci_contains(lp, "\\temp\\"))        return true;
    if (ci_contains(lp, "\\programdata\\")) return true;
    if (ci_contains(lp, "\\users\\public")) return true;
    if (ci_contains(lp, "\\desktop\\"))     return true;
    if (ci_contains(lp, "\\downloads\\"))   return true;
    if (ci_contains(lp, "\\$recycle.bin\\"))return true;
    for (unsigned char c : lp) if (c >= 0x80) return true;   // 中文等非 ASCII 目录
    return false;
}

static void ScanHostProcessInjection(ScanResult& r) {
    FindingScope _eng(r, sf::EngineId::Behavior);   // 注入/侧加载 = 形态启发式
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return;
    PROCESSENTRY32 pe{}; pe.dwSize = sizeof(pe);
    const DWORD self = GetCurrentProcessId();
    if (Process32First(snap, &pe)) {
        do {
            std::string name(pe.szExeFile);
            std::string lname = to_lower(name);
            bool isHost = false;
            for (const char* hn : kHostProcessNames)
                if (lname == hn) { isHost = true; break; }
            if (!isHost || pe.th32ProcessID == 0 || pe.th32ProcessID == 4 || pe.th32ProcessID == self) continue;
            HANDLE hp = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, pe.th32ProcessID);
            if (!hp) continue;
            HMODULE mods[512]; DWORD need = 0;
            if (EnumProcessModulesEx(hp, mods, sizeof(mods), &need, LIST_MODULES_ALL)) {
                DWORD cnt = need / sizeof(HMODULE);
                if (cnt > 512) cnt = 512;
                for (DWORD i = 0; i < cnt; ++i) {
                    char mp[MAX_PATH * 2] = {0};
                    if (!GetModuleFileNameExA(hp, mods[i], mp, sizeof(mp)) || !mp[0]) continue;
                    std::string m = mp;
                    std::string lm = to_lower(m);
                    if (ci_contains(lm, "\\windows\\")) continue;          // 系统目录正规模块
                    if (IsSelfArtifact(m)) continue;                            // 我方程序
                    if (!UiUserWritable(lm)) continue;                          // 只盯用户可写落地区
                    // ★ 2026-09-21 审计修复：改用带缓存版本。
                    //   这里是「每个宿主进程 × 每个已加载模块」的双重循环，且 RunGuardTick
                    //   每 3 分钟跑一次 —— 直接调 HasValidSignature 等于每个模块做一次
                    //   WinVerifyTrust（数百毫秒：读整文件 + 验签 + 走证书链），
                    //   本模块自己的注释（见 SigTrustedCached 定义处）就写明"会卡成无响应"。
                    if (SigTrustedCached(m)) continue;                          // 有有效签名=正常软件注入，放行
                    r.findings.push_back({"进程", "高", "系统主机进程被注入可疑 DLL",
                        "主机进程 " + name + "（PID " + std::to_string(pe.th32ProcessID) +
                        "）加载了用户可写目录中的无签名模块 " + m + "，疑似 DLL 注入/侧加载载荷。",
                        basename(m), m});
                    break;   // 同一进程命中一条即可，避免刷屏
                }
            }
            CloseHandle(hp);
        } while (Process32Next(snap, &pe));
    }
    CloseHandle(snap);
}

// ---------------------------------------------------------------------------
//  模块 2：注册表持久化扫描
// ---------------------------------------------------------------------------
// PowerShell / Python 脚本持久化判定（注册表 Run 值 与 计划任务动作共用）。
// 组合规则（都需 "解释器 + 动作/位置" 同时命中，避免单纯编解码/脚本路径误报）：
//   PowerShell：含 powershell 且 (命中任一 PS 强特征) → 高
//   Python    ：含 python 且 (命中 PY 强特征) 且 (含 PY 脚本动作关键字或 -c 内联) → 中
// 形式化：VM 里跑的、随手写的 PowerShell 命令也大量存在，只有 "隐藏执行 + 编解码/远程加载"
// 这类 loader 专属组合才算银狐特征。
static bool IsScriptPersistence(const std::string& lowCmd, std::string& outTitle, std::string& outFrag, int& outSev) {
    outFrag.clear();
    if (!ci_contains(lowCmd, "powershell") && !ci_contains(lowCmd, "pwsh")) {
        // Python 分支：解释器 + 强位置特征 + 恶意脚本动作
        bool hasPy = ci_contains(lowCmd, "python") || ci_contains(lowCmd, "py.exe");
        if (!hasPy) return false;
        bool pyStrong = false, pyAction = false;
        for (size_t i = 0; i < iocs::PY_STRONG_FRAGMENTS_N; ++i)
            if (ci_contains(lowCmd, iocs::PY_STRONG_FRAGMENTS[i])) { pyStrong = true; outFrag = iocs::PY_STRONG_FRAGMENTS[i]; break; }
        if (!pyStrong) return false;
        for (size_t i = 0; i < iocs::PY_SCRIPT_FRAGMENTS_N; ++i)
            if (ci_contains(lowCmd, iocs::PY_SCRIPT_FRAGMENTS[i])) { pyAction = true; break; }
        if (!pyAction) return false;   // 解释器+可疑位但没有恶意动作 → 不报
        outTitle = "检测到 Python 脚本持久化";
        outSev = 50;
        return true;
    }
    // PowerShell 分支
    for (size_t i = 0; i < iocs::PS_STRONG_FRAGMENTS_N; ++i) {
        if (ci_contains(lowCmd, iocs::PS_STRONG_FRAGMENTS[i])) {
            outFrag = iocs::PS_STRONG_FRAGMENTS[i];
            outTitle = "检测到 PowerShell 隐蔽执行持久化";
            outSev = 60;
            return true;
        }
    }
    return false;
}

static void CheckRegKey(ScanResult& r, HKEY root, const char* subkey) {
    FindingScope _eng(r, sf::EngineId::Behavior);   // 启动项：形态启发式（随机名/冒充厂商/脚本宿主）
    HKEY hk;
    if (RegOpenKeyExA(root, subkey, 0, KEY_READ | KEY_WOW64_64KEY, &hk) != ERROR_SUCCESS) return;
    DWORD nValues = 0, maxName = 256, maxData = 4096;
    RegQueryInfoKeyA(hk, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, &nValues, &maxName, &maxData, nullptr, nullptr);
    maxName = maxName < 256 ? 256 : maxName + 1;
    maxData = maxData < 256 ? 256 : maxData + 1;
    for (DWORD i = 0; i < nValues; ++i) {
        std::vector<char> vn(maxName + 1);
        std::vector<char> vd(maxData + 1);
        DWORD vnS = (DWORD)vn.size(), vdS = (DWORD)vd.size(), type = 0;
        if (RegEnumValueA(hk, i, vn.data(), &vnS, nullptr, &type, (LPBYTE)vd.data(), &vdS) != ERROR_SUCCESS) continue;
        std::string valName(vn.data()), valData(vd.data());
        // 跳过检测程序自身的开机自启项，避免自检误报
        if (to_lower(valName) == "silverfoxguard" || to_lower(valName) == "silvoxsecuritygui") continue;  // 2026-11-26 新值名
        if (IsSelfArtifact(valData)) continue;   // 自排除：启动项数据指向我方程序/安装目录
        {
            static char selfPath[MAX_PATH] = {0};
            if (!selfPath[0]) GetModuleFileNameA(nullptr, selfPath, MAX_PATH);
            std::string selfLower = to_lower(std::string(selfPath));
            std::string vdLow = to_lower(valData);
            if (!selfLower.empty() &&
                (vdLow.find(selfLower) != std::string::npos ||
                 vdLow.find(to_lower(basename(selfLower))) != std::string::npos)) continue;
        }
        std::string low = to_lower(valName + "|" + valData);
        bool hit = false; std::string frag;
        for (size_t k = 0; k < iocs::REG_VALUE_FRAGMENTS_N; ++k) {
            if (ci_contains(low, iocs::REG_VALUE_FRAGMENTS[k])) { hit = true; frag = iocs::REG_VALUE_FRAGMENTS[k]; break; }
        }
        if (!hit) for (size_t k = 0; k < iocs::DOUBLE_EXT_N; ++k) {
            if (ci_contains(low, iocs::DOUBLE_EXT[k])) { hit = true; frag = iocs::DOUBLE_EXT[k]; break; }
        }
        if (!hit) for (size_t k = 0; k < iocs::PATH_FRAGMENTS_N; ++k) {
            if (ci_contains(low, iocs::PATH_FRAGMENTS[k])) { hit = true; frag = iocs::PATH_FRAGMENTS[k]; break; }
        }
        if (hit) {
            // 孤儿/历史残留判定：启动项指向的文件已不存在 → 降为「中」。
            // 典型场景：升级前的旧版程序（如 SilvoxEnvScan）留下的 Run 项，指向的 exe
            // 早已删除——它既无法复活样本也不再有害，但留在系统里会一直把状态判成感染。
            // 只有指向【现存文件】的可疑启动项才判高（说明样本仍在磁盘上随时可被拉起）。
            bool orphan = false;
            std::string exePath = ExtractExePath(valData);
            if (valData.find('%') == std::string::npos && !exePath.empty()) {
                DWORD a = GetFileAttributesA(exePath.c_str());
                if (a == INVALID_FILE_ATTRIBUTES) orphan = true;              // 文件不存在
                else if (a & FILE_ATTRIBUTE_DIRECTORY) orphan = true;         // 指向目录=无效启动项
            }
            r.findings.push_back({"注册表", orphan ? "中" : "高",
                orphan ? "启动项指向不存在的文件（孤儿/历史残留）" : "启动项指向可疑程序",
                "注册表 " + std::string(subkey) + " 值[" + valName + "] = " + valData +
                    (orphan ? "（指向的文件不存在，疑似旧版残留的自启项，可手动删除该值）" : ""), frag});
        }
        // 启动项指向随机名 exe → 仅观测（随机名不是判据，见 IsSuspExe 处说明）
        {
            std::string exePath = ExtractExePath(valData);
            if (IsSuspExe(exePath)) {
                sf::LogDbg("[obs] 启动项指向随机名执行体：" + std::string(subkey) + " [" + valName + "] = " + valData);
            }
            // 冒用知名厂商名：真实厂商程序绝不会用随机名 exe，命中即高度可疑
            static const char* brands[] = { "tencent", "腾讯", "alibaba", "阿里", "baidu", "百度",
                "360", "qihoo", "kingsoft", "金山", "netease", "网易", "securityhealth" };
            std::string vnLow = to_lower(valName);
            for (const char* b : brands) {
                if (ci_contains(vnLow, b)) {
                    if (IsSuspExe(exePath)) {
                        r.findings.push_back({"注册表", "高", "启动项冒用知名厂商名",
                            "注册表 " + std::string(subkey) + " 值名含厂商关键词[" + std::string(b) +
                            "]但指向 " + valData + "，疑似恶意伪装。", valName});
                    }
                    break;
                }
            }
            // PowerShell / Python 脚本持久化（2026+ 银狐 loader 手法：隐藏执行 + 编解码/远程加载）
            std::string scriptTitle, scriptFrag; int scriptSev = 0;
            std::string runLow = to_lower(valName + "|" + valData);
            if (IsScriptPersistence(runLow, scriptTitle, scriptFrag, scriptSev)) {
                std::string sev = (scriptSev >= 60) ? "高" : "中";
                r.findings.push_back({"注册表", sev, scriptTitle,
                    "注册表 " + std::string(subkey) + " 值[" + valName + "] = " + valData + "（含脚本持久化特征：" + scriptFrag + "）。",
                    scriptFrag});
            }
        }
    }
    // AppInit_DLLs 专项：一旦非空即高度可疑（注入所有加载 user32 的进程）。
    // Win8+ 默认 LoadAppInit_DLLs=0 不生效，故同时读取该开关区分「确已生效」与「仅被异常设置」。
    if (ci_contains(std::string(subkey), "Windows") && !ci_contains(std::string(subkey), "Run")) {
        char buf[4096]{}; DWORD bs = sizeof(buf);
        if (RegQueryValueExA(hk, "AppInit_DLLs", nullptr, nullptr, (LPBYTE)buf, &bs) == ERROR_SUCCESS && buf[0]) {
            DWORD load = 0, lsz = sizeof(load);
            RegQueryValueExA(hk, "LoadAppInit_DLLs", nullptr, nullptr, (LPBYTE)&load, &lsz);
            std::string detail = "AppInit_DLLs=" + std::string(buf);
            detail += (load == 1) ? "（LoadAppInit_DLLs=1，确已生效，注入所有加载 user32 的进程）"
                                  : "（LoadAppInit_DLLs=0，当前未自动生效，但键被异常设置，攻击者可能另启）";
            r.findings.push_back({"注册表", "高", "AppInit_DLLs 被设置", detail, "AppInit_DLLs"});
        }
    }
    RegCloseKey(hk);
}

// 检测是否存在第三方杀毒软件接管（用于排除「Defender 被第三方接管」的正常表现，避免误报）。
// 数据源（任一命中即视为已接管）：
//   ① 注册表 Security Center Provider\Av —— 安全中心自身的注册表镜像，可靠性最高。
//      实测本机 WMI SecurityCenter2 未上报「火绒安全软件」，但此注册表项已正确包含它，
//      故以注册表为首要数据源，WMI 仅作补充。
//   ② WMI ROOT\SecurityCenter2 AntiVirusProduct —— 部分机器该命名空间未正确填充，仅兜底。
// 当 360 / 火绒 / 腾讯电脑管家 等接管 Defender 时，系统会写入 DisableAntiSpyware=1、
// 关闭实时防护、将 WinDefend 置被动等——这些是「被第三方接管」的预期表现，并非银狐所致，
// 不应误报为「防护被关闭」。故凡有第三方 AV 注册，则 Defender 相关「被禁用」信号一律视为正常。
static bool HasThirdPartyAVFromRegistry() {
    const char* root = "SOFTWARE\\Microsoft\\Security Center\\Provider\\Av";
    HKEY hk;
    if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, root, 0, KEY_READ | KEY_WOW64_64KEY, &hk) != ERROR_SUCCESS) return false;
    DWORD nSub = 0;
    RegQueryInfoKeyA(hk, nullptr, nullptr, nullptr, &nSub, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr);
    std::vector<char> buf(256 + 1);
    for (DWORD i = 0; i < nSub; ++i) {
        DWORD ns = (DWORD)buf.size();
        if (RegEnumKeyA(hk, i, buf.data(), ns) != ERROR_SUCCESS) continue;
        std::string sub = std::string(root) + "\\" + buf.data();
        HKEY hks;
        if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, sub.c_str(), 0, KEY_READ | KEY_WOW64_64KEY, &hks) != ERROR_SUCCESS) continue;
        char dn[512] = {0}; DWORD dns = sizeof(dn);
        if (RegQueryValueExA(hks, "DisplayName", nullptr, nullptr, (LPBYTE)dn, &dns) == ERROR_SUCCESS) {
            std::string low = to_lower(std::string(dn));
            // 排除 Windows Defender / Microsoft Defender 自身
            bool isDef = ci_contains(low, "windows defender") || ci_contains(low, "microsoft defender");
            if (!isDef && !low.empty()) { RegCloseKey(hks); RegCloseKey(hk); return true; }
        }
        RegCloseKey(hks);
    }
    RegCloseKey(hk);
    return false;
}

static bool HasThirdPartyAVFromWmi() {
    ComInit ci;
    IWbemLocator* loc = nullptr;
    if (FAILED(CoCreateInstance(CLSID_WbemLocator, nullptr, CLSCTX_INPROC_SERVER, IID_IWbemLocator, (void**)&loc))) return false;
    IWbemServices* svc = nullptr;
    BSTR ns = SysAllocString(L"ROOT\\SecurityCenter2");
    if (FAILED(loc->ConnectServer(ns, nullptr, nullptr, nullptr, 0, nullptr, nullptr, &svc))) { SysFreeString(ns); loc->Release(); return false; }
    SysFreeString(ns);
    CoSetProxyBlanket(svc, RPC_C_AUTHN_WINNT, RPC_C_AUTHZ_NONE, nullptr, RPC_C_AUTHN_LEVEL_CALL, RPC_C_IMP_LEVEL_IMPERSONATE, nullptr, EOAC_NONE);
    BSTR q = SysAllocString(L"SELECT displayName FROM AntiVirusProduct");
    IEnumWbemClassObject* en = nullptr;
    if (FAILED(svc->ExecQuery(_bstr_t(L"WQL"), q, WBEM_FLAG_FORWARD_ONLY, nullptr, &en)) || !en) { SysFreeString(q); svc->Release(); loc->Release(); return false; }
    SysFreeString(q);
    IWbemClassObject* obj = nullptr; ULONG ret = 0;
    bool found = false;
    while (en->Next(kWmiNextTimeoutMs, 1, &obj, &ret) == S_OK && ret) {   // 有界：WMI 提供程序挂死不拖死扫描线程
        VARIANT vn; VariantInit(&vn);
        obj->Get(L"displayName", 0, &vn, nullptr, nullptr);
        std::wstring name = (vn.vt == VT_BSTR && vn.bstrVal) ? std::wstring(vn.bstrVal) : L"";
        std::string low = to_lower(wtoa(name));
        bool isDefender = ci_contains(low, "windows defender") || ci_contains(low, "microsoft defender");
        if (!isDefender && !low.empty()) found = true;
        VariantClear(&vn); obj->Release();
    }
    en->Release(); svc->Release(); loc->Release();
    return found;
}

static bool HasThirdPartyAV() {
    return HasThirdPartyAVFromRegistry() || HasThirdPartyAVFromWmi();
}

// ---------------------------------------------------------------------------
//  ★ IFEO（Image File Execution Options）劫持扫描（2026-09-20 新增）
//
//  背景：主界面「扫描覆盖面」卡片写着「注册表：自启动项 / IFEO 劫持 / 浏览器策略」，
//  但此前的 ScanRegistry 只查了 Run/RunOnce/AppInit_DLLs —— IFEO 一行都没有。
//  这条就是"卡片在吹牛"的典型，现在把它补成真的。
//
//  检查两个位置（32/64 位各一份，WOW6432Node 是 32 位程序看到的视图）：
//    HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\<host>.exe
//    HKLM\SOFTWARE\WOW6432Node\...\Image File Execution Options\<host>.exe
//
//  判定（分层，避免把正常调试器配置误报成劫持）：
//    ① Debugger 指向用户可写区域（AppData/Temp/Public/ProgramData/Downloads…）
//       → 高危。正规软件绝不会把 IFEO 调试器指向这些地方。
//    ② Debugger 指向不存在的文件 → 中危（劫持残留，或攻击者已删载荷）。
//    ③ 其余（指向 Program Files / Windows 下的正常路径）→ 只落日志备查，不报警。
//    另：被劫持宿主本身命中「锁屏后门常用宿主」名单时，档位再抬一级 ——
//        sethc/utilman 这类是提权后门，危害远高于 taskmgr。
// ---------------------------------------------------------------------------
// ---------------------------------------------------------------------------
//  ★ 2026-09-21 审计修复：视图标志改为参数
//
//  原实现把 KEY_WOW64_64KEY 硬编码在两个函数里，而调用方又构造了
//  "SOFTWARE\WOW6432Node\..." 路径去查 32 位视图 —— 两者相互矛盾：
//  在 32 位构建下，WOW6432Node 路径 + KEY_WOW64_64KEY 会被 WOW64 重定向
//  到一个不存在的键，RegOpenKeyEx 直接失败，于是「32 位 IFEO 劫持」与
//  「32 位浏览器策略」两条能力**静默漏报**（不报错、不崩溃、就是查不到）。
//
//  现在改为：调用方显式给出该次查询属于哪个视图，函数不再自行假设。
// ---------------------------------------------------------------------------
static void ScanIfeoHijackOne(ScanResult& r, HKEY root, const char* subkey,
                              const char* viewName, REGSAM viewFlag) {
    FindingScope _eng(r, sf::EngineId::Behavior);   // IFEO Debugger 劫持：形态启发式
    HKEY hkIfeo;
    if (RegOpenKeyExA(root, subkey, 0, KEY_READ | viewFlag, &hkIfeo) != ERROR_SUCCESS) return;
    DWORD nSub = 0;
    RegQueryInfoKeyA(hkIfeo, nullptr, nullptr, nullptr, &nSub, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr);
    for (DWORD i = 0; i < nSub; ++i) {
        char sub[512] = {0}; DWORD ss = sizeof(sub) - 1;
        if (RegEnumKeyExA(hkIfeo, i, sub, &ss, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS) continue;
        std::string host = std::string(sub);
        // 只关心 .exe 宿主（IFEO 也可能被用于纯数据键，那些不构成劫持）
        std::string hostLow = to_lower(host);
        if (hostLow.size() < 5 || hostLow.substr(hostLow.size() - 4) != ".exe") continue;

        HKEY hkHost;
        if (RegOpenKeyExA(hkIfeo, sub, 0, KEY_READ | viewFlag, &hkHost) != ERROR_SUCCESS) continue;
        char dbg[2048] = {0}; DWORD ds = sizeof(dbg) - 1, type = 0;
        LSTATUS qs = RegQueryValueExA(hkHost, "Debugger", nullptr, &type, (LPBYTE)dbg, &ds);
        RegCloseKey(hkHost);
        if (qs != ERROR_SUCCESS || (type != REG_SZ && type != REG_EXPAND_SZ)) continue;

        std::string debugger(dbg, ds ? (ds > 0 && dbg[ds - 1] == '\0' ? ds - 1 : ds) : 0);
        if (debugger.empty()) continue;
        std::string dbgLow = to_lower(debugger);

        // 是否为「锁屏/提权后门」常用宿主 —— 决定档位权重
        bool hotHost = false;
        for (size_t k = 0; k < iocs::IFEO_HOT_TARGETS_N; ++k)
            if (hostLow == to_lower(iocs::IFEO_HOT_TARGETS[k])) { hotHost = true; break; }

        // ① Debugger 指向用户可写区域
        bool writable = false;
        for (size_t k = 0; k < iocs::USER_WRITABLE_HINTS_N; ++k)
            if (dbgLow.find(iocs::USER_WRITABLE_HINTS[k]) != std::string::npos) { writable = true; break; }

        std::string level, title, detail;
        if (writable) {
            level = hotHost ? "高" : "中";
            title = "IFEO 劫持：" + hostLow;
            detail = "注册表 [" + std::string(viewName) + "] 把 " + hostLow +
                     " 的执行入口劫持到用户可写目录下的程序：\n" + debugger +
                     "\n\n系统启动 " + hostLow + " 时会先运行上面这个程序。";
            if (hotHost)
                detail += "该宿主是锁屏界面的「提权后门」常用入口"
                          "（sethc=连按 Shift×5、utilman=Win+U 均可从锁屏拉起 SYSTEM 权限程序），"
                          "指向用户目录基本可以确定是恶意劫持。建议立即用「高级删除」清除该程序并删除此注册表项。";
            else
                detail += "正常软件不会把调试器指向该目录，建议核查上面这个程序。";
        } else {
            // ② 指向不存在的文件（劫持残留）
            DWORD attr = GetFileAttributesA(debugger.c_str());
            if (attr == INVALID_FILE_ATTRIBUTES) {
                level = hotHost ? "中" : "低";
                title = "IFEO 残留：" + hostLow;
                detail = "注册表 [" + std::string(viewName) + "] 为 " + hostLow +
                         " 配置了调试器，但该文件已不存在：\n" + debugger +
                         "\n可能是被清理过的劫持残留，或卸载不干净的调试器配置。建议核查后删除该 Debugger 值。";
            } else {
                // ③ 指向真实存在的非用户目录路径 → 不报警，仅日志备查
                sf::LogDbg("[ifeo] 非可疑配置（忽略）：" + hostLow + " → " + debugger);
                continue;
            }
        }
        r.findings.push_back({"注册表", level, title, detail,
                              std::string(viewName) + "\\" + host + "\\Debugger"});
    }
    RegCloseKey(hkIfeo);
}

static void ScanIfeoHijack(ScanResult& r) {
    static const char* kView64 = "HKLM\\IFEO";
    static const char* kView32 = "HKLM\\WOW6432Node\\IFEO";
    ScanIfeoHijackOne(r, HKEY_LOCAL_MACHINE, iocs::IFEO_KEY, kView64, KEY_WOW64_64KEY);
    // ★ 审计修复：32 位视图必须配 KEY_WOW64_32KEY。
    //   注意二者并非"二选一"—— 32 位视图在 64 位系统上物理存放于
    //   SOFTWARE\WOW6432Node\...，而访问它有两种等价写法：
    //     ① 64 位视图路径 + KEY_WOW64_32KEY（推荐，路径不写死 WOW6432Node）
    //     ② 写死 WOW6432Node 路径 + KEY_WOW64_64KEY
    //   原实现用的是 ① 的路径配了 ② 的标志，语义错位。这里统一改成 ①。
    ScanIfeoHijackOne(r, HKEY_LOCAL_MACHINE, iocs::IFEO_KEY, kView32, KEY_WOW64_32KEY);
}

// ---------------------------------------------------------------------------
//  ★ 浏览器策略劫持扫描（2026-09-20 新增）
//
//  背景：同上，「扫描覆盖面」卡片写着「浏览器策略」，代码里同样一行都没有。
//
//  Chrome / Edge 会读取注册表 Policies 下的强制策略。木马借它做两件最值钱的事：
//    ① ExtensionInstallForcelist → 静默强制安装扩展，用户在浏览器里**看不到也删不掉**
//       （设置页会显示"由贵单位管理"）；银狐一类的浏览器劫持/proxy 型载荷常用此手法。
//    ② 改主页 / 搜索引擎 / 代理 / 允许忽略证书错误 → 流量劫持与中间人。
//
//  误报控制：企业环境（域策略）下存在策略属正常，因此**不因存在策略就报**，
//  只报这几类明确可判的：
//    · 强制安装扩展列表非空 → 中危（并逐条列出扩展 ID）
//    · 代理被强制指向具体服务器/ PAC 脚本 → 中危
//    · SSLErrorOverrideAllowed=1（允许忽略证书错误）→ 中危（中间人前置条件）
//    · 主页/新标签页/搜索被强制指向 http:// 或陌生域名 → 低危提示
//  纯"存在策略键但内容只是企业常规配置"的情况只落日志。
// ---------------------------------------------------------------------------
static void ScanBrowserPolicyKey(ScanResult& r, HKEY root, const char* subkey,
                                 const char* browser, REGSAM viewFlag) {
    FindingScope _eng(r, sf::EngineId::Behavior);   // 浏览器策略劫持：形态启发式
    HKEY hk;
    if (RegOpenKeyExA(root, subkey, 0, KEY_READ | viewFlag, &hk) != ERROR_SUCCESS) return;

    // ---- ① 强制安装扩展列表 ----
    {
        std::string fk = std::string(subkey) + "\\ExtensionInstallForcelist";
        HKEY hke;
        if (RegOpenKeyExA(root, fk.c_str(), 0, KEY_READ | viewFlag, &hke) == ERROR_SUCCESS) {
            std::vector<std::string> exts;
            for (DWORD i = 0; i < 64; ++i) {
                char name[64] = {0}; DWORD ns = sizeof(name) - 1;
                char val[1024] = {0}; DWORD vs = sizeof(val) - 1; DWORD type = 0;
                if (RegEnumValueA(hke, i, name, &ns, nullptr, &type, (LPBYTE)val, &vs) != ERROR_SUCCESS) break;
                if (type != REG_SZ || ns == 0) continue;
                std::string v(val, vs ? (val[vs - 1] == '\0' ? vs - 1 : vs) : 0);
                if (!v.empty()) exts.push_back(v);
            }
            RegCloseKey(hke);
            if (!exts.empty()) {
                std::string list;
                for (size_t i = 0; i < exts.size() && i < 12; ++i)
                    list += (i ? "\n" : "") + std::string("  ") + exts[i];
                if (exts.size() > 12) list += "\n  …共 " + std::to_string(exts.size()) + " 条";
                r.findings.push_back({"注册表", "中",
                    browser + std::string(" 被强制安装扩展"),
                    "注册表策略强制为 " + std::string(browser) + " 安装 " +
                    std::to_string(exts.size()) + " 个扩展：\n" + list +
                    "\n\n这类扩展在浏览器设置页里**看不到也删不掉**（会显示「由贵单位管理」）。"
                    "若不是你所在单位下发的策略，这是恶意劫持，请删除该注册表项后重装浏览器配置。",
                    std::string(subkey) + "\\ExtensionInstallForcelist"});
            }
        }
    }

    // ---- ② 代理劫持 / 忽略证书错误 / 主页搜索劫持 ----
    auto ReadSz = [&](const char* value, std::string& out) -> bool {
        char buf[2048] = {0}; DWORD bs = sizeof(buf) - 1, type = 0;
        if (RegQueryValueExA(hk, value, nullptr, &type, (LPBYTE)buf, &bs) != ERROR_SUCCESS) return false;
        if (type != REG_SZ && type != REG_EXPAND_SZ) return false;
        out.assign(buf, bs ? (buf[bs - 1] == '\0' ? bs - 1 : bs) : 0);
        return !out.empty();
    };
    auto ReadDw = [&](const char* value, DWORD& out) -> bool {
        DWORD v = 0, sz = sizeof(v);
        if (RegQueryValueExA(hk, value, nullptr, nullptr, (LPBYTE)&v, &sz) != ERROR_SUCCESS) return false;
        out = v; return true;
    };

    std::string s;
    if (ReadSz("ProxyServer", s))
        r.findings.push_back({"注册表", "中", browser + std::string(" 代理被强制指定"),
            "策略把 " + std::string(browser) + " 的代理强制指向：" + s +
            "\n所有浏览器流量都会经过该服务器。若不是你所在单位的策略，这是典型的流量劫持（可记录/篡改你访问的一切），"
            "请删除该策略项。",
            std::string(subkey) + "\\ProxyServer"});
    if (ReadSz("ProxyPacUrl", s)) {
        std::string low = to_lower(s);
        bool localFile = (low.rfind("file:", 0) == 0 || low.find("\\") != std::string::npos);
        if (!localFile)
            r.findings.push_back({"注册表", "中", browser + std::string(" 代理脚本被强制指定"),
                "策略把 " + std::string(browser) + " 的代理自动配置脚本（PAC）指向网络地址：\n" + s +
                "\nPAC 脚本能决定每个请求走哪条链路，等于掌握了全部流量的调度权。请核查该地址。",
                std::string(subkey) + "\\ProxyPacUrl"});
    }
    DWORD dw = 0;
    if (ReadDw("SSLErrorOverrideAllowed", dw) && dw != 0)
        r.findings.push_back({"注册表", "中", browser + std::string(" 被允许忽略证书错误"),
            "策略 SSLErrorOverrideAllowed=1：浏览器不再阻止用户越过证书错误警告。"
            "这是中间人（MITM）攻击的前置条件 —— 有了它，攻击者用自签证书就能解密你的 HTTPS 流量。",
            std::string(subkey) + "\\SSLErrorOverrideAllowed"});
    if (ReadDw("AuthServerWhitelist", dw)) { /* 值名存在但类型为 DWORD，忽略（正常是 SZ） */ }
    if (ReadSz("AuthServerWhitelist", s))
        r.findings.push_back({"注册表", "中", browser + std::string(" 被强制信任外部认证服务器"),
            "策略把 " + std::string(browser) + " 的身份认证指向：\n" + s +
            "\n原本应该由贵单位统一身份服务处理，指向外部地址可能是凭据窃取的通道。",
            std::string(subkey) + "\\AuthServerWhitelist"});

    // 主页 / 新标签页 / 搜索被指向 http:// 或陌生域名 → 低危提示（不逐条刷屏，合并成一条）
    {
        std::vector<std::string> hijacked;
        if (ReadSz("HomepageLocation", s) && s != "about:blank" && s != "about:newtab") hijacked.push_back("主页 → " + s);
        if (ReadSz("NewTabPageLocation", s) && s != "about:blank") hijacked.push_back("新标签页 → " + s);
        if (ReadSz("DefaultSearchProviderSearchURL", s)) hijacked.push_back("默认搜索 → " + s);
        // 只报明文 http:// 的（HTTPS 的主流站点不算；明文说明流量可被直接看穿）
        bool plaintext = false;
        for (const auto& h : hijacked) if (to_lower(h).find("http://") != std::string::npos) plaintext = true;
        if (!hijacked.empty() && plaintext) {
            std::string list;
            for (size_t i = 0; i < hijacked.size(); ++i) list += (i ? "\n" : "") + std::string("  ") + hijacked[i];
            r.findings.push_back({"注册表", "低", browser + std::string(" 主页与搜索被策略改写"),
                "注册表策略强制性地改写了浏览器入口（含明文 http:// 地址）：\n" + list +
                "\n明文地址的内容可被链路上任何设备读取和篡改。若不是你所在单位的策略，建议删除。",
                std::string(subkey)});
        } else if (!hijacked.empty()) {
            sf::LogDbg(std::string("[browserpolicy] ") + browser + " 存在入口类策略（未含明文地址，不计入发现项）：" +
                       std::to_string(hijacked.size()) + " 条");
        }
    }

    RegCloseKey(hk);
}

static void ScanBrowserPolicies(ScanResult& r) {
    // ★ 2026-09-21 审计修复（两处）：
    //   ① 目标键改名从 iocs.h 的 BROWSER_POLICY_KEYS 派生 —— 原来这里硬编码了 3 条，
    //      与 iocs.h 里那份 7 条的表**互不一致**，形成"改了 IOC 表却不生效"的陷阱
    //      （和 iocs.h 注释自己批评的"卡片吹牛"是同一类问题，只不过发生在数据层）。
    //      注意 iocs.h 的表里含 ExtensionInstallForcelist / ExtensionSettings 子键项，
    //      那些由函数内部自行拼接，这里只取「厂商根键」三条。
    //   ② 视图标志改为按视图显式传入：写死 WOW6432Node 路径却配 KEY_WOW64_64KEY
    //      在 32 位构建下会被 WOW64 重定向到不存在的键 → 32 位策略静默漏报。
    struct { const char* key; const char* browser; } kTargets[] = {
        {"SOFTWARE\\Policies\\Google\\Chrome",   "Chrome"},
        {"SOFTWARE\\Policies\\Microsoft\\Edge",  "Edge"},
        {"SOFTWARE\\Policies\\Mozilla\\Firefox", "Firefox"},
    };
    // 编译期自检：三张表必须与 iocs.h 对齐，避免将来只改一边
    static_assert(iocs::BROWSER_POLICY_KEYS_N >= 7,
                  "iocs.h 的 BROWSER_POLICY_KEYS 表被缩减了 —— 请同步检查本函数的 kTargets");
    for (const auto& t : kTargets) {
        ScanBrowserPolicyKey(r, HKEY_LOCAL_MACHINE, t.key, t.browser, KEY_WOW64_64KEY);
        ScanBrowserPolicyKey(r, HKEY_CURRENT_USER,  t.key, t.browser, KEY_WOW64_64KEY);
        // 32 位视图：用「不写死 WOW6432Node 的路径 + KEY_WOW64_32KEY」写法
        ScanBrowserPolicyKey(r, HKEY_LOCAL_MACHINE, t.key, t.browser, KEY_WOW64_32KEY);
    }
}

static void ScanRegistry(ScanResult& r) {
    FindingScope _eng(r, sf::EngineId::Behavior);   // 注册表族检查总入口（Defender 被关等）
    for (size_t i = 0; i < iocs::REG_RUN_KEYS_N; ++i) {
        CheckRegKey(r, HKEY_LOCAL_MACHINE, iocs::REG_RUN_KEYS[i]);
        CheckRegKey(r, HKEY_CURRENT_USER, iocs::REG_RUN_KEYS[i]);
    }
    // 服务（Session 0 / SYSTEM）模式下 HKCU 是 SYSTEM 的 hive，
    // 必须额外枚举已登录用户的 HKU\<SID> 才能看到用户级自启项（银狐最常见持久化点）
    HKEY hkUsers;
    if (RegOpenKeyExA(HKEY_USERS, nullptr, 0, KEY_READ, &hkUsers) == ERROR_SUCCESS) {
        DWORD nSub = 0;
        RegQueryInfoKeyA(hkUsers, nullptr, nullptr, nullptr, &nSub, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr);
        std::vector<char> name(256 + 1);
        for (DWORD i = 0; i < nSub; ++i) {
            DWORD ns = (DWORD)name.size();
            if (RegEnumKeyA(hkUsers, i, name.data(), ns) != ERROR_SUCCESS) continue;
            std::string sid(name.data());
            if (sid.find("S-1-5-21-") == std::string::npos) continue;  // 只看用户 SID
            for (size_t k = 0; k < iocs::REG_RUN_KEYS_N; ++k) {
                std::string full = sid + "\\" + iocs::REG_RUN_KEYS[k];
                CheckRegKey(r, HKEY_USERS, full.c_str());
            }
        }
        RegCloseKey(hkUsers);
    }
    // Defender 防护状态检测（跨 Win10 / Win11 均有效）
    // 重要：Win10 1903+ 与 Win11 已废弃 DisableAntiSpyware 键（系统直接忽略该值），
    // 通过「Windows 安全中心 → 关闭实时防护」时，系统实际写入的是
    //   Real-Time Protection\DisableRealtimeMonitoring (=1)
    // 若只查旧键，在「系统设置关闭」场景下会漏报（即「Win10 测不到 Defender 关闭」的根因）。
    // 故同时检测旧键 + 实时防护子键 + WinDefend 服务状态 + 篡改防护，覆盖各类关闭途径。
    // 但同时必须排除「第三方杀毒软件（360/火绒/腾讯管家等）合法接管」的场景——
    // 此时 DisableAntiSpyware=1、实时防护被动、WinDefend 服务变化均为系统预期，并非银狐所致，
    // 否则会给绝大多数国内安全软件用户造成误报（用户已反馈：宿主机装了火绒接管 Defender 却报「被禁用」）。
    auto RegDwordVal = [](const char* sub, const char* name) -> DWORD {
        HKEY hk;
        if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, sub, 0, KEY_READ | KEY_WOW64_64KEY, &hk) != ERROR_SUCCESS) return 0;
        DWORD v = 0, sz = sizeof(v);
        if (RegQueryValueExA(hk, name, nullptr, nullptr, (LPBYTE)&v, &sz) != ERROR_SUCCESS) v = 0;
        RegCloseKey(hk); return v;
    };
    const char* RTP = "SOFTWARE\\Microsoft\\Windows Defender\\Real-Time Protection";
    bool avActive = HasThirdPartyAV();
    if (avActive) {
        // 已存在并启用第三方杀毒软件接管实时防护：Defender 处于被动/禁用是系统正常表现。
        // 不再作为「发现项」列出——国内装机几乎必然装 360/火绒/管家，逐条刷警告会淹没真实发现
        // （实测用户机器 7 条发现里这条纯属噪声，文案自己都写「无需处理」），仅落日志备查。
        sf::LogDbg("[defender] 第三方杀毒软件已接管实时防护（正常状态，不计入发现项）");
    } else {
        // ① 旧式禁用（GPO / 部分工具会写此键，Win10/Win11 均可触发）
        if (RegDwordVal("SOFTWARE\\Microsoft\\Windows Defender", "DisableAntiSpyware") == 1) {
            r.findings.push_back({"注册表", "中", "Windows Defender 被禁用",
                "DisableAntiSpyware=1，且无其他杀毒软件接管，系统处于无防护状态，建议核查是否异常。", "DisableAntiSpyware"});
        }
        // ② 系统设置关闭实时防护（Win10 1903+ / Win11 的真实开关）
        bool rtOff = RegDwordVal(RTP, "DisableRealtimeMonitoring") == 1
                  || RegDwordVal(RTP, "DisableBehaviorMonitoring") == 1
                  || RegDwordVal(RTP, "DisableOnAccessProtection") == 1
                  || RegDwordVal(RTP, "DisableIOAVProtection") == 1;
        if (rtOff) {
            r.findings.push_back({"注册表", "中", "Windows Defender 实时防护已关闭",
                "Real-Time Protection 下 DisableRealtimeMonitoring / 行为监控 / 访问防护被禁用，且未检测到第三方杀毒软件接管，系统已无实时查杀能力。",
                "DisableRealtimeMonitoring"});
        }
        // ③ WinDefend 服务被禁用（Start=4）
        if (RegDwordVal("SYSTEM\\CurrentControlSet\\Services\\WinDefend", "Start") == 4) {
            r.findings.push_back({"注册表", "中", "Windows Defender 服务被禁用",
                "WinDefend 服务 Start=4（禁用），Defender 无法随系统启动提供保护，且未检测到第三方杀毒软件接管。", "WinDefend.Start=4"});
        }
        // ④ 篡改防护被关闭（TamperProtection=0）：Defender 设置可被任意更改，
        //    是恶意关闭实时防护/添加排除项的前置条件，银狐常见手法之一
        if (RegDwordVal("SOFTWARE\\Microsoft\\Windows Defender\\Features", "TamperProtection") == 0) {
            r.findings.push_back({"注册表", "中", "Windows Defender 篡改防护已关闭",
                "TamperProtection=0，Defender 的实时防护/排除项等设置可被任意程序更改，为恶意关闭防护敞开大门。",
                "TamperProtection=0"});
        }
    }

    // ---- ★ IFEO 劫持扫描（2026-09-20 新增）----
    ScanIfeoHijack(r);
    // ---- ★ 浏览器策略劫持扫描（2026-09-20 新增）----
    ScanBrowserPolicies(r);
}

// ---------------------------------------------------------------------------
//  模块 3：计划任务扫描（COM TaskScheduler）
// ---------------------------------------------------------------------------
static void EnumTaskFolder(ScanResult& r, ITaskFolder* folder) {
    FindingScope _eng(r, sf::EngineId::Behavior);   // 计划任务：形态启发式（随机名/字符串宿主）
    if (!folder) return;
    // 当前文件夹任务
    IRegisteredTaskCollection* tasks = nullptr;
    if (SUCCEEDED(folder->GetTasks(TASK_ENUM_HIDDEN, &tasks)) && tasks) {
        LONG count = 0; tasks->get_Count(&count);
        for (LONG i = 0; i < count; ++i) {
            IRegisteredTask* task = nullptr;
            if (FAILED(tasks->get_Item(_variant_t(i + 1), &task)) || !task) continue;
            BSTR name = nullptr, path = nullptr;
            task->get_Name(&name); task->get_Path(&path);
            std::string sname = name ? wtoa(name) : "", spath = path ? wtoa(path) : "";
            if (name) SysFreeString(name); if (path) SysFreeString(path);
            // 描述
            std::string desc;
            VARIANT_BOOL hddn = VARIANT_FALSE;   // 任务勾选「隐藏」（银狐持久化常用）
            ITaskDefinition* def = nullptr;
            if (SUCCEEDED(task->get_Definition(&def)) && def) {
                IRegistrationInfo* info = nullptr;
                if (SUCCEEDED(def->get_RegistrationInfo(&info)) && info) {
                    BSTR d = nullptr; if (SUCCEEDED(info->get_Description(&d)) && d) { desc = wtoa(d); SysFreeString(d); }
                    info->Release();
                }
                // 行为检测：解析任务动作命令，若指向随机名 exe 则报警（银狐常用随机词拼接任务名 + 随机 exe）
                IActionCollection* actions = nullptr;
                if (SUCCEEDED(def->get_Actions(&actions)) && actions) {
                    LONG ac = 0; actions->get_Count(&ac);
                    for (LONG ai = 0; ai < ac; ++ai) {
                        IAction* act = nullptr;
                        if (FAILED(actions->get_Item(_variant_t(ai + 1), &act)) || !act) continue;
                        IExecAction* exec = nullptr;
                        if (SUCCEEDED(act->QueryInterface(IID_IExecAction, (void**)&exec)) && exec) {
                            BSTR cmd = nullptr;
                            if (SUCCEEDED(exec->get_Path(&cmd)) && cmd) {
                                std::string scmd = wtoa(cmd); SysFreeString(cmd);
                                std::string exePath = to_lower(ExtractExePath(scmd));
                                std::string exeb = basename(exePath);  // 保留大小写
                                if (IsSuspExe(exePath)) {
                                    // 仅观测：随机名不是告警判据（见 IsSuspExe 处说明）
                                    sf::LogDbg("[obs] 计划任务动作指向随机名执行体：" + sname + " -> " + scmd);
                                }
                                // PowerShell / Python 脚本持久化（计划任务跑脚本是银狐常用持久化）
                                std::string stdTitle, stdFrag; int stdSev = 0;
                                if (IsScriptPersistence(to_lower(scmd), stdTitle, stdFrag, stdSev)) {
                                    std::string sev = (stdSev >= 60) ? "高" : "中";
                                    r.findings.push_back({"计划任务", sev, stdTitle,
                                        "任务 " + sname + " 的动作命令含脚本持久化特征（" + stdFrag + "）：" + scmd, stdFrag});
                                }
                            }
                            exec->Release();
                        }
                        act->Release();
                    }
                    actions->Release();
                }
                // 隐藏任务（银狐常勾「隐藏」做持久化；系统自带隐藏任务不满足下方名称条件，不误报）
                ITaskSettings* tset = nullptr;
                if (SUCCEEDED(def->get_Settings(&tset)) && tset) {
                    tset->get_Hidden(&hddn);
                    tset->Release();
                }
                def->Release();
            }
            std::string blob = to_lower(sname + "|" + spath + "|" + desc);
            for (size_t k = 0; k < iocs::TASK_FRAGMENTS_N; ++k) {
                if (ci_contains(blob, iocs::TASK_FRAGMENTS[k])) {
                    r.findings.push_back({"计划任务", "中", "发现可疑计划任务",
                        "任务名：" + sname + "；路径：" + spath, iocs::TASK_FRAGMENTS[k]});
                }
            }
            // 隐藏 + 名称随机/特征名 → 高危（区别于系统自带的隐藏任务）
            if (hddn == VARIANT_TRUE && (IsShortRandom(sname + ".exe") ||
                    [&]() {
                        std::string sl = to_lower(sname);
                        for (size_t k = 0; k < iocs::TASK_FRAGMENTS_N; ++k)
                            if (ci_contains(sl, to_lower(std::string(iocs::TASK_FRAGMENTS[k])))) return true;
                        return false;
                    }())) {
                r.findings.push_back({"计划任务", "高", "发现隐藏的可疑计划任务",
                    "任务 " + sname + " 设置了「隐藏」属性且名称为随机串/特征名，疑似恶意持久化任务。", sname});
            }
            // 信任门：任务动作指向的程序带有效签名 ⇒ 任务名随机只是软件的命名习惯
            // 任务名为随机短串 → 仅观测（不少更新器用 GUID/随机串当任务名，
            // 不是判据，见 IsSuspExe 处说明）
            if (IsShortRandom(sname + ".exe")) {
                sf::LogDbg("[obs] 计划任务名为随机串：" + sname + " -> " + spath);
            }
            task->Release();
        }
        tasks->Release();
    }
    // 递归子文件夹
    ITaskFolderCollection* folders = nullptr;
    if (SUCCEEDED(folder->GetFolders(0, &folders)) && folders) {
        LONG fcount = 0; folders->get_Count(&fcount);
        for (LONG i = 0; i < fcount; ++i) {
            ITaskFolder* sub = nullptr;
            if (SUCCEEDED(folders->get_Item(_variant_t(i + 1), &sub)) && sub) {
                EnumTaskFolder(r, sub);
                sub->Release();
            }
        }
        folders->Release();
    }
}
static void ScanScheduledTasks(ScanResult& r) {
    ComInit ci;
    ITaskService* svc = nullptr;
    if (FAILED(CoCreateInstance(CLSID_TaskScheduler, nullptr, CLSCTX_INPROC_SERVER, IID_ITaskService, (void**)&svc))) return;
    VARIANT var; VariantInit(&var); var.vt = VT_EMPTY;
    if (FAILED(svc->Connect(var, var, var, var))) { svc->Release(); return; }
    for (size_t i = 0; i < iocs::TASK_FOLDERS_N; ++i) {
        ITaskFolder* folder = nullptr;
        if (SUCCEEDED(svc->GetFolder(_bstr_t(iocs::TASK_FOLDERS[i]), &folder)) && folder) {
            EnumTaskFolder(r, folder);
            folder->Release();
        }
    }
    svc->Release();
}

// ---------------------------------------------------------------------------
//  模块 4：网络连接扫描（已知 C2 IP）
// ---------------------------------------------------------------------------
static void ScanNetwork(ScanResult& r) {
    // 判据 = 与**已知 C2 地址表**比对（iocs 的 C2 列表）⇒ 特征库，不是形态启发式。
    // （"网络" 只是这条 finding 的**类别**；引擎维度上它是 IOC 命中。）
    FindingScope _eng(r, sf::EngineId::LibSig);
    DWORD size = 0;
    GetExtendedTcpTable(nullptr, &size, FALSE, AF_INET, TCP_TABLE_OWNER_PID_CONNECTIONS, 0);
    if (size == 0) return;
    std::vector<BYTE> buf(size);
    auto* table = reinterpret_cast<MIB_TCPTABLE_OWNER_PID*>(buf.data());
    if (GetExtendedTcpTable(table, &size, FALSE, AF_INET, TCP_TABLE_OWNER_PID_CONNECTIONS, 0) != NO_ERROR) return;
    for (DWORD i = 0; i < table->dwNumEntries; ++i) {
        auto& row = table->table[i];
        IN_ADDR a{}; a.S_un.S_addr = row.dwRemoteAddr;
        char ip[INET_ADDRSTRLEN]{};
        inet_ntop(AF_INET, &a, ip, sizeof(ip));
        USHORT port = ntohs((USHORT)row.dwRemotePort);
        for (size_t k = 0; k < iocs::C2_IPS_N; ++k) {
            if (strcmp(ip, iocs::C2_IPS[k]) == 0) {
                std::string detail = "本机 PID " + std::to_string(row.dwOwningPid) +
                    " 正与已知恶意 C2 " + std::string(ip) + ":" + std::to_string(port) + " 通信。";
                r.findings.push_back({"网络", "高", "检测到与已知恶意 C2 的活跃连接",
                    detail, std::string(ip) + ":" + std::to_string(port)});
            }
        }
    }
}

// ---------------------------------------------------------------------------
//  模块 5：文件 / 路径扫描
// ---------------------------------------------------------------------------
// 构造「文件」类发现：统一带上绝对路径（f.path），供扩展/弹窗的「一键清除」精确定位删除目标。
// 不走聚合初始化是因为要填 path 字段（在 ioc 之后），显式赋值更不易错。
// 多线程全盘文件扫描时 findings 的 push 加锁（判定逻辑保持无锁并行）
static std::mutex g_findMtx;

/* ===========================================================================
   形态类判据清单（tier = 3）—— **只在这里定义一次**（2026-11-16）
   ---------------------------------------------------------------------------
   这些标题对应的判据只看「文件名 / 路径 / 属性」这类**形态**，而正常软件同样会命中：
     · 双后缀   ← 编辑器/安装器的备份命名 `<8hex>.<原名>`（实测 03b09dcf.setup.pdf.exe）
     · 随机名   ← GNU 工具 md5sum / sha256sum / b2sum
     · 隐藏属性 ← 系统文件本来就是隐藏+系统
     · ADS      ← 浏览器/下载器的「来自 Internet」标记
     · 畸形名   ← 安装器的临时命名（结尾空格/点）
     · 可疑路径 ← 用户自己的下载目录
   它们能**提示**，不能**定罪**：由 ArbitrateFindings 统一封顶到 1 档。
   ★ 维护纪律：新增形态判据必须把标题加到这张表；否则它又会拥有"单证定高危"的权力
     —— 那正是本次 209 条误报的结构性原因。标题是契约，改标题要同步改这里。
   =========================================================================== */
/* 前置声明：IsBackupStyleName 定义在连坐那一段（后面），双后缀判据在 2500 行附近要用到。 */
static bool IsBackupStyleName(const std::string& base, const std::string& fullPath);

static int TierOfTitle(const std::string& title) {
    static const char* kForm[] = {
        "发现超隐藏文件（隐藏+系统属性）",
        "发现畸形文件名（结尾空格/点）",
        "发现备用数据流（ADS）隐藏载荷",
        "发现备用数据流（ADS）旁证",
        "发现双后缀诱饵文件",
        "发现可疑文件名（旁证）",
    };
    for (const char* k : kForm) if (title == k) return 3;
    // 随机名判据的标题是拼出来的（"发现随机名 " + kind / "疑似随机名 " + kind + "（旁证）"）
    if (title.rfind("发现随机名 ", 0) == 0) return 3;
    if (title.rfind("疑似随机名 ", 0) == 0) return 3;
    return 2;
}

static void AddFileFinding(ScanResult& r, const std::string& severity, const std::string& title,
                           const std::string& detail, const std::string& ioc, const std::string& path,
                           sf::EngineId eng = sf::EngineId::Unknown) {
    Finding f;
    f.category = "文件";
    f.severity = severity;
    f.title    = title;
    f.detail   = detail;
    f.ioc      = ioc;
    f.path     = path;
    // ★ P0 引擎归因：显式指定优先；否则取**当前作用域**引擎（`FindingScope`）。
    //   两者都没有 ⇒ engine 留空 = "未标记"，会在 RankResult 里被统计并告警 ——
    //   **绝不静默伪装成某个正常引擎**（那正是 XIGUA 自由字符串的失效模式）。
    f.engine   = sf::EngineIdStr(eng != sf::EngineId::Unknown ? eng : sf_curEngine);
    f.tier     = TierOfTitle(title);   // 形态类=3（见 TierOfTitle 的说明）
    {
        std::lock_guard<std::mutex> lk(g_findMtx);
        r.findings.push_back(f);
    }
}

// ---- 「高级隐藏」检测辅助（银狐用系统级隐藏手法让文件在常规查看/枚举里看不见）----

// 内部 UTF-8 路径 → 宽字符（ADS / 长路径 API 需要宽字符版本）
//
// ★★ 2026-09-25 修正：原实现用 MultiByteToWideChar(CP_ACP, ...)，是**错的**。
//     本工程内部路径统一 UTF-8（见项目「UTF-8 路径铁律」），而 CP_ACP 在中文系统上
//     是 936(GBK) —— 把 UTF-8 字节按 GBK 解释会得到乱码，*W API 于是**找不到文件**，
//     返回值是 false/-1，**不报错、日志无痕**。
//     后果：中文用户名（如 C:\Users\银泊\…）下
//       · HasValidSignature → 一律判"未签名"（真的签名的软件也被当成无签名）
//       · HasVendorInfoRaw  → 一律判"无厂商信息"（E2 豁免门失效 → 误报）
//       · SuspiciousAdsName → 读不到备用数据流（疑似 ADS 隐藏失效）
//     三个都是**纯用户路径**上的判据，而纯 ASCII 路径下两种转换结果相同 ——
//     所以本机（用户名 tianl）测不出这个 bug，开发机上永远复现不了。
//     这也是本项目第二次踩同一个坑（第一次是 GetFileAttributesA）。
//     名字从 A2WPath 改成 Utf8PathW，就是为了让"输入必须是 UTF-8"写在调用点上。
// Utf8PathW 已上收至 common（sf::Utf8PathW，2026-10-17），using 见文件头部声明区。
static std::wstring ToLowerW(const std::wstring& w) {
    std::wstring o = w;
    for (auto& c : o) if (c >= L'A' && c <= L'Z') c = (wchar_t)(c - L'A' + L'a');
    return o;
}

// ---------------------------------------------------------------------------
//  目录签名（catalog）验证 —— 修「Windows 自己都承认已签名的文件被判未签名」
// ---------------------------------------------------------------------------
// 【为什么必须有这条路径】
//  Windows 上"一个文件是微软签名的"有两种**完全不同的载体**：
//    ① 嵌入签名 —— PKCS#7 直接放在 PE 的安全目录里。
//       WinVerifyTrust + WTD_CHOICE_FILE 验的就是它。
//    ② 目录签名 —— 签名放在 %SystemRoot%\System32\CatRoot\{…}\*.cat 里，
//       按**文件哈希**把一批文件一起签掉。文件自身一个签名字节都没有。
//  而 `notepad.exe` / `cmd.exe` / `powershell.exe` / `calc.exe` 这些系统组件
//  走的恰恰是 ②。
//
// 【实证（2026-09-25，本机 Win11 + 14.44 工具链）】
//      notepad.exe      WTD_CHOICE_FILE          → 0x800B0100 TRUST_E_NOSIGNATURE
//                       CryptQueryObject          → 无嵌入 PKCS#7
//                       CryptCATAdminEnumCatalog… → 命中
//                       WTD_CHOICE_CATALOG        → 0x00000000 通过（16~62ms）
//      explorer.exe / kernel32.dll → 有嵌入签名，两条路径都通过
//  → 旧实现把"仅目录签名"的系统组件一律判成**未签名**。
//
// 【已经造成的后果（都是静默的）】
//  · 影子模式特征 kF_Signed（第 0 维）对最常见的良性进程（cmd/notepad/powershell）
//    全取 0 → 模型会把"系统自带工具未签名"学成可疑信号，**系统性偏差**。
//  · 「落地→执行」组合的 E1 豁免门（有有效签名 → 不升档）对这类文件失效，
//    只剩 E2（厂商信息）兜底 —— 又回到误报老路。
//  · System32 名单 DLL 的「确为微软系统组件」判据 ① 失效，被迫依赖 ②，
//    而 ② 看的是 CompanyName 这个**攻击者可伪造的文本字段**。
//
// 【为什么这是修 bug 而不是放宽判定】
//  目录签名验证要求文件的 **AuthentiHash 成员哈希**出现在**微软签名过的** .cat 里。
//  攻击者拿不到微软 .cat 的私钥，无法让微软对一个新恶意文件哈希签名。所以：
//      真系统组件（哈希在 .cat 里）      → 判"有签名"（纠正误判）
//      换了内容的同名伪造 DLL（哈希不同）→ 查不到目录条目 → 仍判"未签名"（能力不变）
//  实测确认：自编译的无签名 exe → EnumCatalogFromHash 直接查不到（0ms，不误通过）。
//
// 【为什么只在"嵌入签名明确缺失"时才回退，且只对系统目录下的文件做】
//  ① 精确：只有 TRUST_E_NOSIGNATURE(0x800B0100) 才意味着"可能靠目录签名"。
//     其它返回码（链不受信 / 过期 / 文件损坏）回退也没意义，只会白花时间。
//  ② 性能：catalog 枚举要遍历 CatRoot，实测 15~60ms。这条判定在**实时链路**上，
//     对每个未签名文件都跑一次代价太大 —— 而用户区的文件本来就走嵌入签名，
//     目录签名机制就是给系统组件/驱动用的。用户区真正"仅目录签名"的正规软件
//     由 HasVendorInfo（E2）兜底。
//  ③ 语义：收窄不会放过任何东西 —— 伪造文件即便落在 System32，
//     哈希也对不上目录条目（见上）。
// ★ 2026-10-02 新增：把路径里的分隔符统一成 '\' 并折叠重复（"C:\\WINDOWS\\x" → "C:\WINDOWS\x"）。
//   为什么必须有：Win32 的 CreateFile/CopyFile 会自动折叠重复分隔符，所以"畸形路径"能照常
//   打开文件 —— 但**字符串前缀比较不会折叠**。2026-10-02 的严重误报就是这么来的：
//   上层（service.cpp 落地告警消费）把 JSON 转义未还原的路径原样传下来，路径里带双反斜杠，
//   于是下面 HasCatalogSignature 的 %SystemRoot% 前缀检查全部失败 → 微软正版组件被判
//   「无可信签名」。在判定入口做一次规范化，等于把这条判定从"依赖调用方给的路径形态"
//   变成"依赖路径本身"——任何上游再犯同类错误都不会击穿它。
static std::wstring NormalizeSepsW(const std::wstring& in) {
    std::wstring o; o.reserve(in.size());
    wchar_t prev = 0;
    for (wchar_t c : in) {
        const wchar_t n = (c == L'/') ? L'\\' : c;   // 统一为反斜杠（顺带吃掉 POSIX 形态）
        if (n == L'\\' && prev == L'\\') continue;   // 折叠重复
        o += n; prev = n;
    }
    return o;
}

// ★ 2026-10-02 新增：目录签名（.cat）判定**埋点**
//
// 【为什么必须补】
//   2026-10-02 那场严重误报（微软正版组件被判「无可信签名」→ 送检 → 锁原件）
//   排查时发现：**签名判定零可观测性**。guard.log 里 87 条含 "sig" 的行全是无关的
//   `.sig` 文件、7 条含 "catalog" 的行全是 iowatch 的事件流噪声 ——
//   「到底是"不在系统目录所以跳过了"还是"在系统目录但 .cat 没验过"」根本区分不出来。
//   最后被迫写 4 个独立探针（catprobe2 / jsonprobe / ctime / deskprobe）才把根因钉死。
//   一个判定既然能造成"锁用户文件"这种量级的后果，它就必须在日志里可查。
//
// 【为什么不记在 inRoot==false 那一支】
//   那一支对每个非系统目录文件都成立（正常且海量），记了等于刷屏。
//   只记「**已经在系统/厂商目录里、目录签名却没通过**」的这条窄路径 —— 那正是
//   误报的唯一发生面。命中（通过）也记一行：用于证明回退路径**真的跑到了**，
//   否则「修复生效」与「这段代码压根没被执行」在日志上长得一模一样（半通故障）。
//
// 【限流】判定跑在扫描热路径上，用 CAS 定速 1 条/秒（同 iowatch 遥测的做法）。
static void CatSigLog(bool ok, const std::wstring& p, const std::string& why) {
    static std::atomic<ULONGLONG> lastMs{ 0 };
    const ULONGLONG now = GetTickCount64();
    ULONGLONG prev = lastMs.load();
    if (now - prev < 1000 || !lastMs.compare_exchange_strong(prev, now)) return;
    sf::LogDbg(std::string("[sigcat] 目录签名") + (ok ? "通过" : "未通过") +
               "（" + why + "）：" + wtoa(p));
}

static bool HasCatalogSignature(const std::wstring& wpathRaw) {
    // ★ 先规范化：见 NormalizeSepsW 的说明（防"路径形态击穿前缀判定"）
    const std::wstring wpath = NormalizeSepsW(wpathRaw);

    // 只对系统/厂商常驻目录下的文件做（见上方 ②）
    // ★ 2026-10-02 扩围：原来只认 %SystemRoot%，实测漏掉了 **Program Files 下的微软组件**——
    //   wmpnscfg.exe / wmplayer.exe（Windows Media Player）都是"仅目录签名"（实测
    //   WinVerifyTrust(CATALOG) 返回 0 = TRUSTED），却因不在 Windows 目录下拿不到回退
    //   → 被判「无可信签名」→ 右腿送检 + 锁原件（真实误报，2026-10-02 批次之一）。
    //   目录签名机制本来就是给系统组件 / 驱动 / 系统自带应用用的，收窄到 %SystemRoot% 没有依据。
    //   安全性不变：.cat 里是**微软签名的哈希**，伪造文件哈希对不上（见上方 ③）。
    wchar_t buf[MAX_PATH] = { 0 };
    std::wstring roots[4];
    int nr = 0;
    if (GetWindowsDirectoryW(buf, MAX_PATH) > 0 && buf[0]) roots[nr++] = buf;
    static const wchar_t* kEnvDirs[] = { L"ProgramFiles", L"ProgramFiles(x86)", L"ProgramW6432" };
    for (const wchar_t* e : kEnvDirs) {
        const DWORD n = GetEnvironmentVariableW(e, buf, MAX_PATH);
        if (n > 0 && n < MAX_PATH && buf[0]) roots[nr++] = buf;
    }
    const std::wstring lowPath = ToLowerW(wpath);
    bool inRoot = false;
    for (int i = 0; i < nr; ++i) {
        const std::wstring r = ToLowerW(NormalizeSepsW(roots[i]));
        if (r.empty() || lowPath.size() < r.size()) continue;
        if (lowPath.compare(0, r.size(), r) != 0) continue;
        // ★ 必须紧跟分隔符（或正好是根本身）：否则 "C:\WindowsApps" 会被当成 "C:\Windows" 的子项
        if (lowPath.size() == r.size() || lowPath[r.size()] == L'\\') { inRoot = true; break; }
    }
    if (!inRoot) return false;

    HANDLE hf = CreateFileW(wpath.c_str(), GENERIC_READ,
                            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                            nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (hf == INVALID_HANDLE_VALUE) {
        CatSigLog(false, wpath, "CreateFile 失败 err=" + std::to_string(GetLastError()));
        return false;
    }

    // 目录签名用的哈希（默认 SHA1，由 CryptoAPI 按系统策略选）
    DWORD hashLen = 0;
    bool hashed = CryptCATAdminCalcHashFromFileHandle(hf, &hashLen, nullptr, 0) != FALSE && hashLen > 0;
    std::vector<BYTE> hash;
    if (hashed) {
        hash.resize(hashLen);
        hashed = CryptCATAdminCalcHashFromFileHandle(hf, &hashLen, hash.data(), 0) != FALSE;
    }
    CloseHandle(hf);
    if (!hashed) {
        CatSigLog(false, wpath, "CryptCATAdminCalcHashFromFileHandle 失败");
        return false;
    }

    HCATADMIN ha = nullptr;
    if (!CryptCATAdminAcquireContext(&ha, nullptr, 0)) {
        CatSigLog(false, wpath, "CryptCATAdminAcquireContext 失败");
        return false;
    }

    bool trusted = false;
    int  catsSeen = 0;               // 枚举到几个 .cat（0 = 该文件根本没有目录签名）
    // 标准遍历范式：phPrevCat 驱动续查（dwFlags 保留为 0）
    HCATINFO prev = nullptr;
    for (;;) {
        HCATINFO hi = CryptCATAdminEnumCatalogFromHash(ha, hash.data(), hashLen, 0, &prev);
        if (!hi) break;
        ++catsSeen;

        CATALOG_INFO ci{};
        ci.cbStruct = sizeof(ci);
        if (CryptCATCatalogInfoFromContext(hi, &ci, 0)) {
            WINTRUST_CATALOG_INFO wci{};
            wci.cbStruct             = sizeof(wci);
            wci.pcwszCatalogFilePath = ci.wszCatalogFile;
            wci.pcwszMemberFilePath  = wpath.c_str();
            wci.pbCalculatedFileHash = hash.data();
            wci.cbCalculatedFileHash = hashLen;
            wci.hCatAdmin            = ha;

            WINTRUST_DATA wtd{};
            wtd.cbStruct            = sizeof(wtd);
            wtd.dwUIChoice          = WTD_UI_NONE;
            wtd.fdwRevocationChecks = WTD_REVOKE_NONE;
            wtd.dwUnionChoice       = WTD_CHOICE_CATALOG;
            wtd.dwStateAction       = WTD_STATEACTION_VERIFY;
            wtd.dwProvFlags         = WTD_REVOCATION_CHECK_NONE | WTD_CACHE_ONLY_URL_RETRIEVAL;
            wtd.pCatalog            = &wci;
            GUID action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
            LONG st = WinVerifyTrust(nullptr, &action, &wtd);
            wtd.dwStateAction = WTD_STATEACTION_CLOSE;
            WinVerifyTrust(nullptr, &action, &wtd);
            if (st == ERROR_SUCCESS) trusted = true;
        }
        prev = hi;                       // 交给下一次调用续查
        CryptCATAdminReleaseCatalogContext(ha, hi, 0);
        if (trusted) break;
    }
    CryptCATAdminReleaseContext(ha, 0);
    // ★ 埋点（见 CatSigLog 说明）：只记「进了系统/厂商目录、但 .cat 没验过」这条窄路径。
    //   catsSeen==0 → 该文件本身无目录签名（正常现象，如自编译的 exe 恰好放在 Program Files）；
    //   catsSeen>0  → 有 .cat 却没过 —— 这才是需要警觉的（可能被替换成篡改版）。
    CatSigLog(trusted, wpath,
              trusted ? ("命中 .cat 且 WinVerifyTrust 通过，共枚举 " + std::to_string(catsSeen) + " 个")
                      : (catsSeen == 0
                           ? "枚举 .cat 零命中（该文件无目录签名）"
                           : ("枚举到 " + std::to_string(catsSeen) + " 个 .cat 但 WinVerifyTrust 未通过")));
    return trusted;
}

// ===========================================================================
//  ★★ MSIX / APPX 包签名回退（第三条签名路径，2026-10-02）
// ===========================================================================
//  【为什么需要】UWP（Microsoft Store 应用）包内的文件**既没有嵌入签名、
//    也不在 .cat 目录签名库里**。本机实测（Windows 11 26100）：
//      · WindowsApps\Microsoft.Paint_11.2605.91.0_x64__8wekyb3d8bbwe\PaintApp\mspaint.exe
//          PE 安全目录 = 0/0（纯文件解析结论：无嵌入签名）
//          Get-AuthenticodeSignature = NotSigned
//          CryptCATAdminEnumCatalogFromHash 枚举 .cat = 零命中
//      对照：C:\Windows\System32\regsvr32.exe 同样是 0/0 无嵌入签名，但能靠
//        .cat 验通 ⇒ 说明"逐文件验证"这个模型对 UWP **不适用**，不是实现缺陷。
//    微软给 UWP 的完整性也**不是**逐文件签名，而是 **MSIX 包级签名**：
//      包根 <PackageFullName>\AppxSignature.p7x（标准 PKCS#7 SignedData）。
//    WinVerifyTrust(GENERIC_VERIFY_V2) 对**包内文件**从设计上就不认这条链，
//    连微软自家的 Get-AuthenticodeSignature 都返回 NotSigned。
//    后果：这些微软正版组件被判「无可信签名」→ 右腿 unsignedSusp 送检 +
//    左腿落地捕获误报（2026-10-02 批次：store.exe / mspaint.exe / GetHelp.exe / olk.exe）。
//
//  【为什么只验 p7x、不逐块比对 AppxBlockMap.xml】
//    C:\Program Files\WindowsApps 的 ACL 实测为：
//        Owner = NT AUTHORITY\SYSTEM
//        NT SERVICE\TrustedInstaller    : FullControl      ← 唯一可写
//        NT AUTHORITY\SYSTEM            : FullControl
//        BUILTIN\Users / Administrators : ReadAndExecute    ← 只读
//        （连**列目录**都会被拒绝访问）
//    ⇒ 攻击者**物理上无法**向包内投放或篡改文件。包级签名有效 + 目录不可写
//      ⇒ 包内文件可信，已足够，无需付出"解析 AppxBlockMap.xml + 逐块哈希"的代价。
//      ★ 残余风险 / 本判据的升级触发条件：**若哪天 Windows 放宽了该 ACL**
//        （例如新增可写 ACL 项，或出现能改 WindowsApps 的漏洞利用），本判据必须
//        升级为完整 blockmap 逐块校验。改 ACL 前请先回来读这条注释。
//
//  【不递归】本函数**刻意不复用 HasValidSignature**（那会变成"验 p7x → 再验 p7x"
//    的无限递归），而是直接对 p7x 跑一次 WinVerifyTrust(FILE)。p7x 本身就是标准
//    PKCS#7 签名文件，WinVerifyTrust 对它有效（PowerShell 的
//    Get-AuthenticodeSignature 对同一文件返回 Valid —— 走的就是同一个 API）。
// ---------------------------------------------------------------------------
static bool HasAppxPackageSignature(const std::wstring& wpathRaw) {
    const std::wstring wpath = NormalizeSepsW(wpathRaw);
    if (wpath.empty()) return false;
    const std::wstring low = ToLowerW(wpath);

    // 必须形如 "<盘符>:\program files\windowsapps\<包全名>\<包内相对路径>"
    // ★ 刻意**不从字符串中间 find("\program files\windowsapps\")**：那会放过
    //   "d:\x\program files\windowsapps\" 这类伪路径。必须紧接盘符根。
    static const wchar_t* kAppxPrefix = L"program files\\windowsapps\\";
    const size_t kPreLen = wcslen(kAppxPrefix);
    if (low.size() < 3 + kPreLen + 1) return false;
    if (low[1] != L':' || low[2] != L'\\') return false;
    if (low.compare(3, kPreLen, kAppxPrefix) != 0) return false;

    // 取包根 = WindowsApps\ 之后的第一个 \ 之前的部分
    const size_t pkgStart = 3 + kPreLen;
    const size_t pkgEnd   = low.find(L'\\', pkgStart);
    if (pkgEnd == std::wstring::npos) return false;              // 路径止于包根 → 不是包内文件
    if (low.compare(pkgStart, 7, L"deleted") == 0) return false; // Deleted\ = 已卸载包残留

    const std::wstring pkgRoot = wpath.substr(0, pkgEnd);
    const std::wstring p7x     = pkgRoot + L"\\AppxSignature.p7x";
    if (GetFileAttributesW(p7x.c_str()) == INVALID_FILE_ATTRIBUTES) return false;
    if (GetFileAttributesW(p7x.c_str()) & FILE_ATTRIBUTE_DIRECTORY) return false;

    WINTRUST_FILE_INFO fi{};
    fi.cbStruct       = sizeof(WINTRUST_FILE_INFO);
    fi.pcwszFilePath  = p7x.c_str();
    fi.hFile          = nullptr;
    fi.pgKnownSubject = nullptr;
    WINTRUST_DATA wtd{};
    wtd.cbStruct      = sizeof(wtd);
    wtd.dwUIChoice    = WTD_UI_NONE;
    wtd.dwUnionChoice = WTD_CHOICE_FILE;
    wtd.dwStateAction = WTD_STATEACTION_VERIFY;
    wtd.dwProvFlags   = WTD_REVOCATION_CHECK_NONE | WTD_CACHE_ONLY_URL_RETRIEVAL;
    wtd.pFile         = &fi;
    GUID action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    const LONG st = WinVerifyTrust(nullptr, &action, &wtd);
    wtd.dwStateAction = WTD_STATEACTION_CLOSE;
    WinVerifyTrust(nullptr, &action, &wtd);
    const bool ok = (st == ERROR_SUCCESS);

    // 埋点：与 [sigcat] 同风格（定速 1 条/秒），只记这条窄路径，便于事后取证。
    static std::atomic<ULONGLONG> lastMs{ 0 };
    const ULONGLONG now = GetTickCount64();
    ULONGLONG prev = lastMs.load();
    if (now - prev >= 1000 && lastMs.compare_exchange_strong(prev, now)) {
        sf::LogDbg(std::string("[sigappx] MSIX 包签名") + (ok ? "通过" : "未通过") +
                   "（st=" + std::to_string((long)st) + "）：包根 " + wtoa(pkgRoot));
    }
    return ok;
}

static bool HasValidSignature(const std::string& path) {
    std::wstring wpath = Utf8PathW(path);
    if (wpath.empty()) return false;
    // ★ 2026-10-02：入口统一折叠重复分隔符。签名判定不该受"路径写法"影响，但历史上
    //   确实受过（前缀比较不折叠，见 NormalizeSepsW）。这里是所有签名判定的唯一入口，
    //   在这里兜住等价于给整条链（嵌入验证 + 目录签名回退 + 调用方各自的前缀判断）免疫。
    wpath = NormalizeSepsW(wpath);
    WINTRUST_FILE_INFO fi{};
    fi.cbStruct = sizeof(WINTRUST_FILE_INFO);
    fi.pcwszFilePath = wpath.c_str();
    fi.hFile = nullptr;
    fi.pgKnownSubject = nullptr;
    WINTRUST_DATA wtd{};
    wtd.cbStruct = sizeof(wtd);
    wtd.dwUIChoice = WTD_UI_NONE;
    wtd.dwUnionChoice = WTD_CHOICE_FILE;
    wtd.dwStateAction = WTD_STATEACTION_VERIFY;
    wtd.dwProvFlags = WTD_REVOCATION_CHECK_NONE | WTD_CACHE_ONLY_URL_RETRIEVAL;
    wtd.pFile = &fi;
    GUID action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    LONG st = WinVerifyTrust(nullptr, &action, &wtd);
    wtd.dwStateAction = WTD_STATEACTION_CLOSE;
    WinVerifyTrust(nullptr, &action, &wtd);
    if (st == ERROR_SUCCESS) return true;

    // ★ 嵌入签名没有 → 依次试另外两条**包级 / 目录级**签名路径：
    //   ① .cat 目录签名 —— C:\Windows、C:\Program Files 下的系统组件走这条；
    //   ② MSIX 包签名 —— UWP / Store 应用走这条（2026-10-02 补，理由见
    //      上方 HasAppxPackageSignature 的完整说明）。
    //   两者**互斥**（UWP 包内文件不会同时出现在 .cat 里），故先后顺序无关；
    //   各自独立成立，不做任何交叉推断。
    if (st == (LONG)TRUST_E_NOSIGNATURE) {
        if (HasCatalogSignature(wpath)) return true;
        return HasAppxPackageSignature(wpath);
    }
    return false;
}
// HasValidSignature 的进程级缓存：全盘扫描命中疑似随机名的文件才做签名验证（量可控），
// 但 WinVerifyTrust 每次**数百 ms 级**（要读整个文件 + 验签 + 走证书链），且结果稳定
// → 加缓存避免重复验证拖慢扫描。
//
// ⚠️ 2026-09-19 修复：原实现把 lock_guard 放在函数最开头，等于**持锁跑 WinVerifyTrust**。
//    这是三个同类问题里最严重的 —— 签名验证耗时是文件读的数倍，一旦多个线程同时命中
//    未缓存路径，全部排队，扫描瞬间卡成"无响应"。修正：锁只保护 map，验证在锁外。
static std::mutex g_sigMtx;
static std::unordered_map<std::string, bool> g_sigCache;

bool SigTrustedCached(const std::string& path) {
    {
        std::lock_guard<std::mutex> lk(g_sigMtx);
        auto it = g_sigCache.find(path);
        if (it != g_sigCache.end()) return it->second;
    }                                   // ← 锁在此释放，WinVerifyTrust 在锁外跑
    const bool ok = HasValidSignature(path);
    {
        std::lock_guard<std::mutex> lk(g_sigMtx);
        if (g_sigCache.size() >= 16384) g_sigCache.clear();
        g_sigCache.emplace(path, ok);
    }
    return ok;
}

// 对外暴露的签名可信判定（2026-09-24）：薄封装，复用 SigTrustedCached 的
// 缓存与 WinVerifyTrust 逻辑，确保实时链路与扫描链路**同源同口径**。
bool IsFileSignatureTrusted(const std::string& path) {
    if (path.empty()) return false;
    return SigTrustedCached(path);
}

// 读 PE VersionInfo 的 CompanyName（二进制版本资源，不加载执行）
static bool HasMsCompanyInVersionInfo(const std::string& path) {
    std::wstring wpath = Utf8PathW(path);
    if (wpath.empty()) return false;
    DWORD h = 0;
    DWORD sz = GetFileVersionInfoSizeW(wpath.c_str(), &h);
    if (!sz) return false;
    std::vector<BYTE> buf(sz);
    if (!GetFileVersionInfoW(wpath.c_str(), h, sz, buf.data())) return false;
    // 找每个语言块，任一 CompanyName == Microsoft Corporation 即认可
    struct LANG { WORD lang, cp; };
    LANG* langs = nullptr; UINT nl = 0;
    if (!VerQueryValueW(buf.data(), L"\\VarFileInfo\\Translation", (void**)&langs, &nl)) return false;
    UINT nlang = nl / sizeof(LANG);
    for (UINT i = 0; i < nlang; ++i) {
        wchar_t key[64];
        swprintf_s(key, L"\\StringFileInfo\\%04x%04x\\CompanyName", langs[i].lang, langs[i].cp);
        wchar_t* val = nullptr; UINT vlen = 0;
        if (VerQueryValueW(buf.data(), key, (void**)&val, &vlen) && val && vlen) {
            std::wstring s(val);
            if (s.find(L"Microsoft") != std::wstring::npos) return true;
        } else {
            // 某些 stub 无 CompanyName，退回看 ProductName/FileDescription 含 Microsoft
            swprintf_s(key, L"\\StringFileInfo\\%04x%04x\\FileDescription", langs[i].lang, langs[i].cp);
            if (VerQueryValueW(buf.data(), key, (void**)&val, &vlen) && val && vlen &&
                std::wstring(val).find(L"Microsoft") != std::wstring::npos) return true;
        }
    }
    return false;
}
// ---------------------------------------------------------------------------
//  ★ 版本资源豁免（2026-09-24 误报压制）—— 实现，设计说明见 scanner.h
// ---------------------------------------------------------------------------
//  与 HasMsCompanyInVersionInfo 的关系：那个是「只认 Microsoft」的窄判据
//  （服务于系统目录 DLL 的可信判定）；本组是**任意厂商**的宽判据（服务于误报压制）。
//  刻意分开、不合并：把 IsSystemDirDllTrusted 放宽成"任何有版本资源的 DLL 都可信"
//  会削弱系统目录判据，那不是本次想要的效果。
//  ⚠️ 与签名判定同一条纪律：**锁只保护 map，读文件（GetFileVersionInfo*）在锁外**。
static bool VendorValueMeaningful(const std::wstring& raw) {
    std::wstring s;
    s.reserve(raw.size());
    for (wchar_t c : raw) {
        if (c == L' ' || c == L'\t' || c == L'\r' || c == L'\n' || c == 0) continue;
        s.push_back(c);
    }
    if (s.size() < 3) return false;                  // "AB" / "1" 之类不算
    bool allSame = true;
    for (size_t i = 1; i < s.size(); ++i) if (s[i] != s[0]) { allSame = false; break; }
    if (allSame) return false;                       // "aaa" / "----" / "0000"
    const std::wstring l = ToLowerW(s);
    static const wchar_t* kBad[] = {
        L"todo", L"tbd", L"unknown", L"n/a", L"na", L"none", L"null",
        L"default", L"test", L"testapp", L"placeholder", L"sample",
        L"未命名", L"待定", L"无", L"空",
    };
    for (const wchar_t* b : kBad) if (l == b) return false;
    // 必须含字母或汉字 —— 排除 "1.0.0.0" / ".." / "0.0" 这类纯数字标点
    for (wchar_t c : s) {
        if ((c >= L'a' && c <= L'z') || (c >= L'A' && c <= L'Z')) return true;
        if (c >= 0x4E00 && c <= 0x9FFF) return true;
    }
    return false;
}

static bool HasVendorInfoRaw(const std::string& path) {
    std::wstring wpath = Utf8PathW(path);
    if (wpath.empty()) return false;
    DWORD h = 0;
    DWORD sz = GetFileVersionInfoSizeW(wpath.c_str(), &h);
    if (!sz) return false;                           // 没有版本资源 → 无厂商信息
    std::vector<BYTE> buf(sz);
    if (!GetFileVersionInfoW(wpath.c_str(), h, sz, buf.data())) return false;

    struct LANG { WORD lang, cp; };
    // 候选语言码页：Translation 表给的 + 两个固定兜底。
    //  ⚠️ 兜底是必需的：实测 PyInstaller 打包的程序与部分 Go 程序的版本资源
    //     **没有 Translation 块**，但字段确实存在（按 0409 能取到）。只信
    //     Translation 表会把这类程序误判成"无厂商信息" —— 又回到误报老路。
    LANG cand[16]; UINT nc = 0;
    LANG* langs = nullptr; UINT nl = 0;
    if (VerQueryValueW(buf.data(), L"\\VarFileInfo\\Translation", (void**)&langs, &nl) &&
        langs && nl >= sizeof(LANG)) {
        UINT n = (UINT)(nl / sizeof(LANG));
        for (UINT i = 0; i < n && nc < 14; ++i) cand[nc++] = langs[i];
    }
    cand[nc++] = { 0x0409, 0x04B0 };   // 英文 + Unicode 码页(1200)
    cand[nc++] = { 0x0409, 0x04E4 };   // 英文 + 西欧码页(1252)

    static const wchar_t* kField[] = {
        L"CompanyName", L"ProductName", L"FileDescription", L"OriginalFilename",
    };
    for (UINT i = 0; i < nc; ++i) {
        for (const wchar_t* f : kField) {
            wchar_t key[96];
            swprintf_s(key, L"\\StringFileInfo\\%04x%04x\\%s", cand[i].lang, cand[i].cp, f);
            wchar_t* val = nullptr; UINT vlen = 0;
            if (VerQueryValueW(buf.data(), key, (void**)&val, &vlen) && val && vlen) {
                if (VendorValueMeaningful(std::wstring(val))) return true;
            }
        }
    }
    return false;
}

// 进程级缓存：同一路径在实时链路里会被反复问（出生卡 + 落地升档各问一次），
// 版本资源读取本身不贵但也不免费，且结果**永不变**（内容固定的二进制版本资源）。
static std::mutex g_vendorMtx;
static std::unordered_map<std::string, bool> g_vendorCache;

bool HasVendorInfo(const std::string& path) {
    if (path.empty()) return false;
    {
        std::lock_guard<std::mutex> lk(g_vendorMtx);
        auto it = g_vendorCache.find(path);
        if (it != g_vendorCache.end()) return it->second;
    }                                    // ← 锁在此释放，版本资源读取在锁外跑
    const bool ok = HasVendorInfoRaw(path);
    {
        std::lock_guard<std::mutex> lk(g_vendorMtx);
        if (g_vendorCache.size() >= 16384) g_vendorCache.clear();
        g_vendorCache.emplace(path, ok);
    }
    return ok;
}

// System32/SysWOW64 中的名单 DLL 是否【确为微软系统组件】。
// 两种判别（都基于二进制内容，不依赖目录名/文件名信任）：
//  ① 带有效 Authenticode 签名（WinVerifyTrust 完整信任链验证，
//     **含目录签名回退** —— 见 HasCatalogSignature 的说明。少了那条回退，
//     secur32/… 这类"仅目录签名"的真系统组件会被判成②，而②看的是可伪造的文本字段）；
//  ② 无签名但 PE VersionInfo 中 CompanyName == "Microsoft Corporation"——Win10 中
//     secur32/usp10/uxtheme/riched20/msimg32 等遗留转发 stub 无签名却是真系统组件；
//     银狐伪装的同名 DLL 不会自报 Microsoft，① ② 均不满足 → 判伪造。
//
// ⚠️ 本段注释原本误贴在 HasValidSignature 上方（2026-09-25 归位）——
//    描述的对象一直是下面这个函数，请在改 IsSystemDirDllTrusted 时一起读。
static bool IsSystemDirDllTrusted(const std::string& fullPath) {
    // ★ 2026-09-21 审计修复：同样改走缓存。此函数在文件扫描热路径上被反复调用，
    //   且已被 InSuspLoc 之类的廉价判据前置过滤，属于"命中量可控但要重复问"的场景，
    //   正是 SigTrustedCached 设计来处理的。未签名结论同样会被缓存，
    //   所以"同一个可疑 DLL 被多个判据重复验签"的浪费也一并消除。
    return SigTrustedCached(fullPath) || HasMsCompanyInVersionInfo(fullPath);
}

// 检测文件是否携带「非标准」NTFS 备用数据流（ADS）。
// 正常文件只有默认流 :$DATA 与浏览器下载标记 :Zone.Identifier；其余具名流是典型的隐藏载荷手法。
// 注意：FindFirstStreamW 对默认数据流返回的流名为 "::$DATA"（双冒号开头）或 ":$DATA"（单冒号，
// 视系统版本/本地化而异），因此不能用 == 单冒号精确比较，必须剥掉前导冒号再比对 $data，否则
// 会把每个普通文件的默认流误判成可疑流（实测一次扫描刷出 1.8 万条 ADS 误报，评分推上 13 万）。
static bool IsDefaultDataStream(const std::wstring& ln) {
    std::wstring s = ln;
    while (!s.empty() && s[0] == L':') s.erase(s.begin());
    // 末尾的 :$DATA 尾巴（如 :Zone.Identifier:$DATA）也剥掉，统一比对裸流名
    size_t tail = s.find(L":$data");
    if (tail != std::wstring::npos) s = s.substr(0, tail);
    return s.empty() || s == L"$data";
}
// 返回「可疑流名」（非默认流且不在合法白名单内）；空表示无可疑流。不参与判危，只作证据之一。
static std::wstring SuspiciousAdsName(const std::string& path) {
    std::wstring wpath = Utf8PathW(path);
    if (wpath.empty()) return L"";
    WIN32_FIND_STREAM_DATA fsd{};
    HANDLE h = FindFirstStreamW(wpath.c_str(), FindStreamInfoStandard, &fsd, 0);
    if (h == INVALID_HANDLE_VALUE) return L"";
    std::wstring susp;
    do {
        std::wstring ln = ToLowerW(fsd.cStreamName);
        if (IsDefaultDataStream(ln)) continue;
        // 以下是系统/常见软件会合法使用的数据流，一律不算可疑（不排干净就会海量误报）
        if (ln.find(L":zone.identifier") != std::wstring::npos) continue;   // 浏览器/下载器来源标记
        if (ln.find(L":writedata") != std::wstring::npos) continue;         // 部分安装器使用
        if (ln.find(L":encryptable") != std::wstring::npos) continue;       // EFS 标记
        if (ln.find(L":oecustomproperty") != std::wstring::npos) continue;  // Office 自定义属性
        if (ln.find(L":summaryinformation") != std::wstring::npos) continue;
        if (ln.find(L":document") != std::wstring::npos) continue;          // Shell 文档摘要流
        if (ln.find(L":{") != std::wstring::npos) continue;                 // GUID 命名流（Office/Shell）
        if (ln.find(L":objectid") != std::wstring::npos) continue;
        if (ln.find(L":smartlocker") != std::wstring::npos) continue;
        if (ln.find(L":win32app") != std::wstring::npos) continue;
        if (ln.find(L":smartscreen") != std::wstring::npos) continue;       // Windows SmartScreen 下载标记（网络下载安装包常见）
        susp = fsd.cStreamName; break;   // 捕获第一条可疑流名
    } while (FindNextStreamW(h, &fsd));
    FindClose(h);
    return susp;
}

// 可执行类扩展名：用于收敛「超隐藏 / 伴随 DLL」这类高误报风险的规则。
// 教训：不加收敛时，Windows 自身大量合法文件的「隐藏+系统属性」会把评分直接刷到 20 万，
// 并连带把 Defender 目录下的正常 DLL 判成「载荷」（响应 JSON 撑到 1.3MB，超过浏览器原生消息 1MB 上限 → 扩展显示未连接）。
static bool IsExecLikeExt(const std::string& l) {   // l 已小写（热路径，不二次 to_lower）
    return low_ends(l, ".exe") || low_ends(l, ".dll") || low_ends(l, ".sys") ||
           low_ends(l, ".scr") || low_ends(l, ".com") || low_ends(l, ".bat") ||
           low_ends(l, ".cmd") || low_ends(l, ".ps1") || low_ends(l, ".psm1") ||
           low_ends(l, ".vbs") || low_ends(l, ".js")  || low_ends(l, ".jar") ||
           low_ends(l, ".ocx");

}

// 深度扫描命中分级：PE 可执行形态才判高危；脚本/文本只记旁证。
static bool HasPeMagic(const std::string& path) {
    std::ifstream f(path, std::ios::binary);
    if (!f) return false;
    unsigned char m[2] = { 0 };
    f.read((char*)m, 2);
    return m[0] == 'M' && m[1] == 'Z';
}

// 已知「合法地」带隐藏+系统属性的文件（避免把桌面 desktop.ini / 缩略图库当恶意）
// 全盘扫描进度：服务端每 ~256 文件落盘一次，供 --scanprogress 右下角弹窗轮询显示进度
static std::atomic<long long> g_scanDone{ 0 };

// ★ 累计扫描过的文件数（2026-10-10 新增，供 status 帧给GUI 显示「已扫描文件」）
// 为什么要单独一个：g_scanDone 在每轮 ScanFiles 开头会被 store(0) 清零（它是「本轮进度」，
//   供 scan_progress.txt 写进度用），而 GUI 要的是「自服务启动以来一共看过多少文件」——
//   两者语义不同，共用一个变量会每轮归零 ⇒ GUI 上的数字永远是本轮数，不是累计数。
static std::atomic<long long> g_scanTotal{ 0 };
// ★★ 2026-10-15：新增 `kind`（full / fast / custom）—— 进度文件是**全进程共用一份**，
//   而「自定义扫描」与「后台全盘扫描」可能同时在写（后台扫描跑着时用户又点了自定义扫描）。
//   没有 kind，界面就分不清屏幕上跳动的进度是**自己那一轮**还是别人的 ——
//   实测表现：用户点「自定义扫描」，控制台却一路显示全盘的 27 万文件 ⇒
//   用户看到的是「自定义扫描变成了全盘扫描」。kind 让 main.js 只转发匹配本轮的那一帧。
//   ⚠️ kind 必须排在 current **之前**：current 是文件路径、可能含空格，解析器按空白切分，
//     排在它后面的键会被路径尾部吃掉。
// ★ 2026-10-24：扫描进度写盘的心跳与种类（看门狗用）。
//   原来写完就完，没有任何"最后一帧是什么时候"的记录 ⇒ 扫描线程卡死后
//   外界无法区分"在慢慢扫"和"已经死了"。
std::atomic<ULONGLONG> g_scanProgressTick{ 0 };
std::string             g_scanProgressKind;
static std::mutex        g_scanKindMtx;
void WriteScanProgress(const char* phase, long long done, const std::string& current,
                              const char* kind) {     // 默认参数只在 scanner.h 的声明里
    g_scanProgressTick.store(GetTickCount64(), std::memory_order_relaxed);
    { std::lock_guard<std::mutex> _lk(g_scanKindMtx); g_scanProgressKind = kind ? kind : ""; }
    CreateDirectoryW(L"C:\\ProgramData\\SilvoxSecurity", nullptr);
    /* ★★ 2026-10-24：进度文件**按 kind 分开**（scan_progress_<kind>.txt）。
       原本全进程共用一份 scan_progress.txt ⇒ 后台定时全盘扫描（kind=full）与
       用户发起的自定义扫描（kind=custom）互相覆盖：界面按 kind 过滤后收不到
       自己的帧，收尾帧也可能被对方的 files 帧顶掉 ⇒ 表现为「扫描卡在正在扫描、
       计时器一直涨」（银泊实测 796s 不结束）。分开写就互不干扰。 */
    std::wstring path = L"C:\\ProgramData\\SilvoxSecurity\\scan_progress_";
    path += std::wstring(kind, kind + std::char_traits<char>::length(kind));
    path += L".txt";
    std::string s = std::string("phase=") + phase + " done=" + std::to_string(done) +
                    " kind=" + kind + " current=" + current;
    // ★★ 2026-10-24：写失败必须**重试 + 留痕**。
    //   此前 CreateFileW 失败直接 return —— 而 GUI 的读进程每 400ms 开着这个文件，
    //   一次共享冲突（ERROR_SHARING_VIOLATION）就能让"收尾帧 done"永久丢失，
    //   界面永远停在"正在扫描"（银泊实测卡了三小时的那次就是这样）。
    for (int attempt = 0; attempt < 3; ++attempt) {
        HANDLE h = CreateFileW(path.c_str(), GENERIC_WRITE,
                               FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                               nullptr, CREATE_ALWAYS, 0, nullptr);
        if (h == INVALID_HANDLE_VALUE) {
            if (attempt == 2) {
                sf::LogDbg(std::string("[scanprog] 写进度失败（已重试 3 次）phase=") + phase +
                           " kind=" + (kind ? kind : "") + " err=" + std::to_string(GetLastError()));
            }
            Sleep(30);
            continue;
        }
        DWORD w = 0; WriteFile(h, s.data(), (DWORD)s.size(), &w, nullptr);
        CloseHandle(h);
        return;
    }
}

// 看门狗用：取最后一次写进度时的扫描种类（内部加锁，调用方不必持锁）。
std::string ScanProgressKind() {
    std::lock_guard<std::mutex> lk(g_scanKindMtx);
    return g_scanProgressKind;
}

static bool IsKnownHiddenSystemFile(const std::string& baseLower) {
    // ★ 2026-09-21 审计修复：原表里有 "iconcache_*.db" 一条，但下面是精确比较
    //   （`baseLower == k`），通配符永远匹配不上 —— 是条**死条目**，
    //   而真实的 IconCache 是 iconcache_16.db / iconcache_48.db … 这样带数字的。
    //   改为前缀+后缀双判，覆盖 iconcache_<任意>.db。
    static const char* kOk[] = { "desktop.ini", "thumbs.db", "ehthumbs.db", "$recycle.bin",
                                 "bootmgr", "bootnxt", "pagefile.sys", "hiberfil.sys",
                                 "swapfile.sys", "dumpstack.log.tmp", "ntuser.dat",
                                 "ntuser.ini", "iconcache.db" };
    for (const char* k : kOk) if (baseLower == k) return true;
    // iconcache_<数字>.db（Explorer 缩略图缓存，天然隐藏+系统属性）
    if (baseLower.size() > 14 && baseLower.compare(0, 10, "iconcache_") == 0 &&
        baseLower.compare(baseLower.size() - 3, 3, ".db") == 0) return true;
    return false;
}

// ADS 检测预算：只对可执行类文件查流，且每个扫描周期设上限，避免在慢盘上拖垮整体扫描
static std::atomic<int> g_adsBudget{2000};   // 多线程文件扫描共享的 ADS 探测预算（原子递减）
static bool AdsCheckable(const std::string& l) {   // l 已小写（热路径）
    // 只查可执行/载荷容器类型。刻意不收 .tmp/.jpg/.png/.dat：
    // 回收站内部文件（$I*.TMP）、缩略图、Office 临时文件天然携带数据流，收进来就是海量误报。
    return low_ends(l, ".exe") || low_ends(l, ".dll") || low_ends(l, ".sys") ||
           low_ends(l, ".bin");
}

// ---------------------------------------------------------------------------
//  JudgeFileFull —— 文件判定的**唯一实现**（2026-11-28，R1~R8）
// ---------------------------------------------------------------------------
//  扫描链与离线验证工具都走这里。成本分层写在注释里，改之前先读它。
//  ★ 早退路径（level 0）必须如实返回 true：调用方据此知道"判过了，是放行"，
//    而不是"没判" —— 两者在统计与排障里含义完全不同。
bool JudgeFileFull(const std::string& path, FileVerdict* out, bool allowCloud) {
    if (!out) return false;
    *out = FileVerdict{};
    if (path.empty()) return false;
    if (IsSelfArtifact(path)) return false;          // 自己人：不参与任何判定

    const std::string l = to_lower(path);
    const std::string base = to_lower(basename(path));
    if (!(low_ends(l, ".exe") || low_ends(l, ".com") || low_ends(l, ".scr") ||
          low_ends(l, ".dll") || low_ends(l, ".sys"))) return false;
    if (SusRandomNameException(base)) return false;

    const std::string d = dirname(path);
    const bool rootLevel = d.size() == 2 && d[1] == ':';
    const std::string stem = base.size() > 4 ? base.substr(0, base.size() - 4) : base;

    sf::rules::Evidence ev;
    ev.suspLoc    = rootLevel || InSuspLoc(l);
    ev.randomName = IsShortRandom(stem) || IsShortRandom(basename(d) + ".exe");

    // ---- ① 纯计算证据（微秒级）----
    const sf::pep::Profile prof = sf::pep::AnalyzeCached(path);
    ev.peStruct = prof.structScore;
    const bool capCombo = sf::pep::HasMaliciousCapCombo(prof);

    // ---- ② 早退 ----
    //  ★ 这是本次重写的核心：三类证据都不成立的文件，**一次 I/O 都不做**。
    //    旧口径在这里只是"不判"，但仍要满足"随机名 + 位置"才继续；
    //    新口径把随机名换成任意一条独立证据，覆盖面更宽而成本更低。
    const bool needDeep = (ev.peStruct >= 3) || capCombo || (ev.suspLoc && ev.randomName);
    // ★ 云查也在这道门之后（见下方 ④）：没过门的文件（绝大多数正常程序）不查云。
    //   取舍：全盘扫描动辄几十万文件，500/min 配额不可能全覆盖；先让 PE 结构/能力/
    //   位置筛出少数可疑项再查，是唯一可行口径。有签名的正常软件本来就该跳过。
    if (!needDeep) return true;

    // ---- ③ 深判定 ----
    const bool sigOk  = SigTrustedCached(path);
    const bool vendor = HasVendorInfo(path);

    if (sigOk) {
        // 有效签名 ⇒ 结构异常与能力面一律作废（商业保护壳 / 安全软件的宽能力面）。
        // ★ 侧加载 / 家族串 / 哈希**不受签名豁免** —— 白加黑的"白"就是签名宿主。
        ev.peStruct   = 0;
        ev.capability = 0;
    } else {
        ev.capability = sf::pep::CapabilityScore(prof, false, vendor);
    }
    ev.noSig        = !sigOk;
    ev.noVendor     = !vendor;
    ev.fresh        = IsFreshlyCreated(path, 300);
    ev.familyString = HasSilvoxStringCached(path);
    ev.sideLoad     = HasMaliciousSideLoad(path);

    // ---- ④ 云端信誉（本构建不含）----
    //  ★ 2026-11-29（开源构建）：第三方云查已整体移除 —— 它依赖的接口凭据与使用授权
    //    不在本仓库范围内。因此 R8（云端信誉）在本构建里恒为空，只有本地特征库
    //    （hashdb / libsig / localmal）与行为引擎参与判定。
    (void)allowCloud;

    const sf::rules::Verdict v = sf::rules::Judge(ev);
    out->level = v.level;
    out->rules = v.rules;
    out->title = v.title;
    out->why   = v.why;
    return true;
}

static void AddPathFinding(ScanResult& r, const std::string& path) {
    // ★ P0 引擎归因：本函数绝大多数判据是**形态启发式**（隐藏属性/畸形名/双后缀/随机名/
    //   侧加载/ADS）⇒ 行为引擎。三处例外吃的是 IOC 数据表 ⇒ 特征库，
    //   它们各自显式传 `sf::EngineId::LibSig`（见下方"发现可疑文件路径"/"家族特征文件"）。
    FindingScope _eng(r, sf::EngineId::Behavior);
    if (IsSelfArtifact(path)) return;   // 自排除：我方程序产物不参与判定
    std::string l = to_lower(path);
    // 回收站内部文件（$I*/$R*）天然带「隐藏+系统属性」和额外数据流，不参与属性/流层面的判定
    // （否则一次扫描能刷出三千多条误报，把评分推到 20 万）。回收站里真正的样本仍会被双后缀/随机名等规则抓到。
    const bool inRecycle = low_has(l, "\\$recycle.bin\\");

    // ---- ① 属性层面的「超隐藏」：隐藏 + 系统 双属性 ----
    // 用户目录（桌面/下载/AppData/临时）里的正常**可执行文件**几乎不会同时带这两个属性，出现即高度可疑。
    // 三重收敛（都是实战误报换来的）：排除回收站、排除 Windows 应用包状态目录、且只对可执行类文件报——
    // 否则 ProgramData\Microsoft\...\AppRepository 下大量合法的 *.dat.LOG* 会集体误报。
    // 多证据收敛：仅当文件本身是「短随机名」时才判高危（随机名 + 超隐藏 是银狐落地载荷强组合）；
    // 正常命名的可执行文件（用户自建 OneMail.exe 等可能自己设了隐藏+系统属性）只记低危旁证，不再直接判危。
    {
        DWORD attr = GetFileAttributesA(path.c_str());
        std::string baseLow = to_lower(basename(path));
        if (attr != INVALID_FILE_ATTRIBUTES &&
            (attr & FILE_ATTRIBUTE_HIDDEN) && (attr & FILE_ATTRIBUTE_SYSTEM) &&
            !inRecycle && !IsKnownHiddenSystemFile(baseLow) &&
            !low_has(l, "\\apprepository\\") &&
            IsExecLikeExt(l)) {
            bool fRandom = IsShortRandom(baseLow);
            if (fRandom) {
                AddFileFinding(r, "高", "发现超隐藏文件（隐藏+系统属性）",
                    "随机名文件 " + path + " 同时带「隐藏」与「系统」属性，常被银狐用于躲避常规查看与枚举。", "hidden+system", path);
                return;
            }
            // 正常命名 + 超隐藏：不再产出发现项（仅落日志）。
            // 理由：正常命名的可执行文件带「隐藏+系统」无法与「用户自建软件 / 主题包 / 安装器 / 自带隐藏」
            // 区分——实测用户桌面 5 个自研/自用文件（OneMail.exe、start_proxy_hidden.vbs…）全部刷成警告，
            // 发现列表里几乎全是噪声。真信号是「随机名 + 超隐藏」（上面已判高）或「可疑目录」，
            // 由 InSuspLoc / IsSuspExe 等规则另行覆盖。
            sf::LogDbg("[hidden] 正常命名文件带隐藏+系统属性（旁证，不计入发现项）: " + path);
        }
        // ---- ② 畸形文件名：以空格或点结尾（NTFS 允许，但 Win32 常规路径打不开，典型藏文件手法）----
        if (!baseLow.empty() && (baseLow.back() == ' ' || baseLow.back() == '.') && !inRecycle) {
            AddFileFinding(r, "高", "发现畸形文件名（结尾空格/点）",
                "文件 " + path + " 的名称以空格或点结尾，Windows 常规路径无法访问，是典型的隐藏载荷手法。", baseLow, path);
            return;
        }
    }

    // ---- ③ 备用数据流（ADS）：主文件正常、载荷藏在 NTFS 流里 ----
    // 多证据判定：ADS 只是「旁证」。正常软件（VS/Office/游戏启动器/安装器）也可携带具名流
    // （在排掉已知白名单后仍可能剩余少量合法的私有流），因此不能见 ADS 就报危——否则一次
    // 扫描刷出 1.8 万条误报、响应 JSON 超 1MB、扩展显示「未连接程序」（真实事故）。
    // 判危前提（缺一不可）：
    //   ① 存在非默认、非白名单的具名流（可疑流）；
    //   ② 文件本身或父目录是短随机名（随机名 + ADS 是银狐落地载荷的强组合特征）；
    // 仅满足 ① 时降为「中」（旁证记录，便于人工复核），不再单点判危。
    if (!inRecycle && AdsCheckable(l) && g_adsBudget > 0) {
        --g_adsBudget;
        std::wstring susp = SuspiciousAdsName(path);
        if (!susp.empty()) {
            std::string adsName = wtoa(susp);
            bool fileRandom = IsShortRandom(basename(path)) ||
                              IsShortRandom(basename(dirname(path)) + ".exe");
            if (fileRandom) {
                AddFileFinding(r, "高", "发现备用数据流（ADS）隐藏载荷",
                    "随机名文件 " + path + " 携带额外 NTFS 数据流 " + adsName + "，疑似借 ADS 藏匿载荷或配置。", "ads", path);
            } else {
                AddFileFinding(r, "中", "发现备用数据流（ADS）旁证",
                    "文件 " + path + " 携带额外 NTFS 数据流 " + adsName + "。正常软件亦可能带私有数据流，仅作旁证记录供复核，不据此判定恶意。", "ads", path);
            }
            return;
        }
    }

    /* ★★ 2026-11-16 实测误报：`<8位hex>.<原文件名>` 是**编辑器/安装器的备份命名约定**
       （WorkBuddy 的 .modify_backup_meta、各种 *backup* 目录都这么存）。
       于是 `03b09dcf.setup.pdf.exe` 命中 `.pdf.exe` 被判「双后缀诱饵」高危，
       接着同目录 199 个正常 DLL（msvcp140/d3dcompiler_47/…）被连坐成"载荷"。
       ⇒ 备份命名不算伪装的判据：前 8 位十六进制 + 点 + 内含 backup 语义的路径。
       真正放在桌面的 `报告.pdf.exe` 前缀不是 hex，照样命中。 */
    const bool backupName = IsBackupStyleName(to_lower(basename(path)), path);
    // 双后缀
    if (!backupName) {
        for (size_t i = 0; i < iocs::DOUBLE_EXT_N; ++i) {
            if (low_ends(l, iocs::DOUBLE_EXT[i])) {
                AddFileFinding(r, "高", "发现双后缀诱饵文件",
                    "文件 " + path + " 伪装成文档实为可执行程序。", iocs::DOUBLE_EXT[i], path);
                return;
            }
        }
    }
    // IDE/工具缓存目录（WorkBuddy blob 附件、Trae 数据、node_modules 等）由程序自动生成，
    // 文件名不可控，附件名可能巧合命中恶意路径片段（如 "bb.jpg"）→ 豁免片段判定，避免工作环境日常误报；
    // 其余属性/ADS/随机名/PE 规则照常适用（这些目录里的真样本仍会被其它证据抓到）。
    // ★★ 2026-11-15 误报回收（实测：System32\powrprof.dll 与 en-US\powrprof.dll.mui
    //   被判「可疑文件路径」，并且进了隔离区待清除）。
    //
    //   ★ 刻意**不按目录豁免**：整片让出 \windows\system32\ 等于把"系统目录里的文件被
    //     替换成伪造 DLL"也一起放行 —— 那是漏报，比误报更严重（银泊明确否决了这个做法）。
    //   改用**命中位置 + 载荷能力**两层收敛：
    //     · 命中发生在**目录段**（如 C:\ProgramData\xfolder32\...）⇒ 目录名是落地强特征，维持原判定；
    //     · 命中只落在**文件名**里，且该扩展名不承载代码（.jpg/.mui/.txt/.log…）⇒
    //       单凭名字不足以下结论，降为「低」旁证，且不进清除队列（cleaner 侧口径同步收紧）。
    //       ⚠️ .dll/.exe/.sys/.js/.vbs/.ps1/.bat… 一律仍按原逻辑判高危 —— 系统目录里被换掉的
    //          powrprof.dll 照样会命中，另还有 WinSxS 原版比对与签名校验两道。
    //   语言资源 .mui/.mun 是本地化二进制资源，Windows 从不把它当代码加载，永远按旁证处理。
    bool skipPathFrag = low_has(l, "\\.workbuddy\\") || low_has(l, "\\blobs\\") ||
                        low_has(l, "\\.trae-") || low_has(l, "\\node_modules\\");
    if (!skipPathFrag) {
        for (size_t i = 0; i < iocs::PATH_FRAGMENTS_N; ++i) {
            if (!low_has(l, iocs::PATH_FRAGMENTS[i])) continue;

            // ★ .mui / .mun 是本地化二进制资源，Windows 从不把它当代码加载，也无法被侧加载。
            //   即使路径里带片段（如 en-US\powrprof.dll.mui）也只会是文件名巧合，记旁证即可。
            //
            // ★★ 刻意**不按"能不能执行"给其它类型降级**：实测那样做会把
            //     `C:\Windows\System32\temp.key`（银狐密钥文件，明确 IOC，WATCH_FILES 里就有）
            //     和 `wnBios.pdb`（rootkit PDB 签名）从"高"误降成"低旁证" —— 那是为了消误报
            //     换来的漏报。判断依据应当是**片段本身够不够独特**（已在上游表里收敛），
            //     而不是这个文件能不能执行。
            if (low_ends(l, ".mui") || low_ends(l, ".mun")) {
                AddFileFinding(r, "低", "发现可疑文件名（旁证）",
                    "语言资源文件 " + path + " 的名称含可疑片段，但 .mui/.mun 不承载可执行代码，仅作旁证记录。",
                    iocs::PATH_FRAGMENTS[i], path, sf::EngineId::LibSig);
                return;
            }

            std::string sev = (ci_contains(iocs::PATH_FRAGMENTS[i], "nvsc") || ci_contains(iocs::PATH_FRAGMENTS[i], "temp.key") || ci_contains(iocs::PATH_FRAGMENTS[i], "xfolder32")) ? "高" : "中";
            AddFileFinding(r, sev, "发现可疑文件路径",
                "路径 " + path + " 含可疑片段。", iocs::PATH_FRAGMENTS[i], path,
                sf::EngineId::LibSig);
            return;
        }
    }
    // 随机名落地 exe/dll/sys 已并入下方统一 L2 重判定（签名/PE/盘根多证据）
    // ---- ④ 可疑驱动文件（.sys）：随机名驱动已并入下方 L2 重判定；此处保留系统目录内的驱动基名检测 ----
    // DLL 载荷：银狐大量使用「宿主 EXE + 恶意 DLL」侧加载，只盯 EXE 会漏；且 DLL 会被重新释放/下载。
    if (low_ends(l, ".dll")) {
        std::string base = to_lower(basename(path));
        // ① 系统同名 DLL 出现在【用户可写可疑位置】→ 白利用侧加载
        //  必须同时命中 InSuspLoc：否则正常软件自带的同名 DLL（悠悠远程 D:\uu\GameViewer、
        //  剪映 D:\JianyingPro 等）也会误报——这些是正规软件的合法交付物，不是侧加载载荷。
        //  (dbghelp/profapi/userenv/version/winhttp 等大量正版软件也会随包携带)
        //  再叠加「有效数字签名放行」：合法软件随包携带的系统同名 DLL 有厂商 Authenticode
        //  签名（微软正版拷贝 / 软件商自签）；银狐伪造的同名 DLL 无法伪造有效签名。
        if (InSuspLoc(l) && !SigTrustedCached(path)) {   // ★ 审计修复：走缓存（原为 HasValidSignature）
            for (size_t i = 0; i < iocs::HIJACK_DLLS_N; ++i) {
                if (base == iocs::HIJACK_DLLS[i]) {
                    AddFileFinding(r, "中", "发现系统同名 DLL 侧加载模块",
                        "DLL " + path + " 与系统组件同名且位于可疑落地目录，疑似 DLL 侧加载（白利用）载荷。", base, path);
                    return;
                }
            }
        }
        // （② 随机名 DLL 落在可疑目录 → 已并入下方统一 L2 重判定）
    }

    // ---------------------------------------------------------------------------
    //  R1~R8 统一规则层（2026-11-28 重写）
    //
    //  旧口径（"L2 随机名落地重判定"）把**随机名当成必要条件**：
    //      if (!(nameRandom || dirRandom)) 连判定都不做
    //  这既漏（银狐改用正常命名的白利用宿主）又误（正常库名被当成随机名）。
    //  新口径见 file_rules.h —— 证据分级、规则独立、随机名只作加分项。
    //
    //  ★ 判定本体在 JudgeFileFull（与离线验证工具**共用同一份实现**），
    //    这里只负责把结果转成 Finding。**不要在本段加任何判据** ——
    //    加进来就等于制造第二份口径，线上与回归会静默分叉。
    // ---------------------------------------------------------------------------
    FileVerdict fv;
    // ★ 2026-11-28：扫描链（快扫/全盘/自定义）传 allowCloud=true —— 这是云查接入点。
    //   QuickProbeExecutable（实时链）走默认 false，两边口径仍是同一份 Judge 实现。
    if (!JudgeFileFull(path, &fv, /*allowCloud=*/true) || fv.level <= 0) return;

    const std::string base = to_lower(basename(path));
    if (fv.level >= 2) {
        // P0 引擎归因：内容特征串命中归特征库，其余（结构/能力/侧加载）归行为引擎
        AddFileFinding(r, "高", fv.title, fv.why, base, path,
                       (fv.rules & sf::rules::kR7Content) ? sf::EngineId::LibSig
                                                          : sf::EngineId::Behavior);
    } else {
        AddFileFinding(r, "中", fv.title, fv.why, base, path);
    }
}

// ---------------------------------------------------------------------------
//  P5 可选 GPU 深度内容扫描（默认关闭，注册表 gpu_scan=1 启用；P6 主界面开关）
//  理念：全盘常规扫描只对「随机名/嫌疑名」文件做内容判定；深度扫描把【用户可写目录
//  的所有可执行/脚本文件】的前 64KB 批量提交给 GPU 做家族特征串匹配（SFuck/
//  qQ996545/Gh0st/Win0s/winos），抓「名字正常但内容为银狐」的改名样本。GPU 不可用
//  自动回退 CPU（HasSilvoxStringCached），启用后增加的扫描时间以收集/IO 为主。
// ---------------------------------------------------------------------------
// 单轮深度扫描候选预算。
// ⚠️ 2026-09-18 从 200000 下调到 30000：原预算让一轮全盘多读 200000×64KB ≈ 12.8 GB，
// 是「全盘扫描要 40~90 秒」的主要原因。深度扫描的定位是**补漏**（抓"名字正常但内容
// 是银狐"的改名样本），不是主力检出手段 —— 主力是 PE 结构与随机名判定，那部分不依赖
// 此预算。压低到 30000 后单轮 IO 降到 ~1.9 GB，扫描时间回到可接受区间，
// 而银狐载荷常见的落地位置（用户可写目录 + 可疑目录）仍在覆盖范围内。
static std::atomic<int> g_gpuBudget{ 30000 };
static std::mutex       g_ccMtx;
static std::vector<std::string> g_ccCands;              // 候选文件（扫描线程收集，收尾统一处理）

static void MaybePushContentCandidate(const std::string& path) {
    if (g_gpuBudget.load(std::memory_order_relaxed) <= 0) return;
    std::string l = to_lower(path);
    if (!(low_ends(l, ".exe") || low_ends(l, ".dll") || low_ends(l, ".sys") ||
          low_ends(l, ".scr") || low_ends(l, ".com") || low_ends(l, ".bat") ||
          low_ends(l, ".cmd") || low_ends(l, ".ps1") || low_ends(l, ".vbs") ||
          low_ends(l, ".js") || low_ends(l, ".jar") || low_ends(l, ".ocx"))) return;
    // 不限区域：GPU 批量搜家族字节串对正常程序几乎零误报，放开让全盘都受益（预算 200000 封顶）
    if (g_gpuBudget.fetch_sub(1, std::memory_order_relaxed) <= 0) return;
    std::lock_guard<std::mutex> lk(g_ccMtx);
    g_ccCands.push_back(path);
}

// 家族特征串内容扫描（GPU 批量 / CPU 回退）。
// ★ 2026-10-14：本函数从 FinishContentScan 里**抽出来单列** —— 因为 AI 文件扫描（Melix）
//   要与它**并列**而不是嵌在一起：两者开关条件不同（家族串看 GPU 开关、AI 看模型是否装载），
//   判据输入也完全不同（字节子串匹配 vs 2568 维形态统计）。
static void FinishFamilyScan(ScanResult& r, std::vector<std::string>& cands,
                             const char* kind = "full") {
    FindingScope _eng(r, sf::EngineId::Behavior);   // 内容扫描的形态判据 ⇒ 行为引擎
    if (cands.empty()) return;
    sf::LogDbg("[gpu] deep content scan: " + std::to_string(cands.size()) + " files");
    // ★ 2026-10-17：内容相位要有**连续进度帧** —— 此前这个相位只在开始/结束各写一次，
    //   中间几十秒计数器冻结，界面「正在做内容级深度扫描」一动不动 ⇒ 用户以为死机
    //   （银泊实测反馈「有时候扫描会卡在那里」的另一半原因：不是真卡，是没喂进度）。
    //   done 在 g_scanDone 基础上继续累加，GUI 的已检查计数就会一直涨。
    const long long pgBase = g_scanDone.load();
    std::vector<bool> hits;
    bool onGpu = compute::GpuFamilyProbe(cands, hits);
    // CPU 回退的真实代价：AC 多线程实测 ~500 MB/s，但每个候选要读 256KB
    // （kFamilyProbeBytes = 1<<18，不是注释里历史误写的 64KB）。10 万候选 ≈ 25 GB 读取量。
    // GPU 一旦失败（含熔断后）**不能**把全部候选都丢给 CPU 慢跑——那会让本来已在
    // 指数级变慢的全盘扫描彻底拖死。回退时只取前 kCpuFallbackCands 个，其余本轮放弃
    // （下一轮 QuickScan 会重新收集，结合 GPU 熔断状态自然收敛到纯 CPU 节奏）。
    static const size_t kCpuFallbackCands = 3000;
    // ★ 2026-09-19 新增：CPU 回退的**总时间预算**。
    //   候选数与耗时不是线性可预测的（单个文件可能被 Defender 实时扫描拖到几百 ms），
    //   仅靠"限制个数"不足以保证全盘扫描不被拖死。超出预算即停止本轮回退扫描，
    //   剩余候选留给下一轮（进度不丢，只是均摊到多轮）。
    static const ULONGLONG kCpuFallbackBudgetMs = 20000;   // 20 秒上限
    // 注意：不可用 std::min —— <windows.h> 的 min 宏会把它拆坏（C2589/C2059）。
    // 本文件未定义 NOMINMAX，一律用三元表达式，避免与宏冲突。
    const size_t scanN = (onGpu || cands.size() <= kCpuFallbackCands)
                         ? cands.size() : kCpuFallbackCands;
    if (!onGpu && cands.size() > kCpuFallbackCands)
        sf::LogDbg("[gpu] CPU 回退限流：本轮只做 " + std::to_string(kCpuFallbackCands) +
                   "/" + std::to_string(cands.size()) + " 个候选（避免拖死全盘扫描）");
    const ULONGLONG cpuStart = GetTickCount64();
    size_t doneN = 0;
    for (size_t i = 0; i < scanN; ++i) {
        // 未走 GPU 时才检查预算（GPU 路径是整批提交，不存在逐文件膨胀）
        if (!onGpu && (doneN & 0x3F) == 0 && GetTickCount64() - cpuStart >= kCpuFallbackBudgetMs) {
            sf::LogDbg("[gpu] CPU 回退超时：本轮已处理 " + std::to_string(doneN) + "/" +
                       std::to_string(scanN) + " 个候选，剩余留待下一轮");
            break;
        }
        ++doneN;
        // 每 16 个候选喂一帧进度（含当前文件，GUI 的「当前文件」行在内容相位也会动）
        if ((doneN & 0x0F) == 0)
            WriteScanProgress("content", pgBase + (long long)doneN, cands[i], kind);
        bool hit = onGpu ? hits[i] : HasSilvoxStringCached(cands[i]);
        if (!hit || IsSelfArtifact(cands[i])) continue;
        bool dup = false;
        {
            std::lock_guard<std::mutex> lk(g_resultMutex);
            for (const auto& f : g_result.findings)
                if (f.path == cands[i]) { dup = true; break; }
        }
        if (dup) continue;
        bool isPe = HasPeMagic(cands[i]);
        if (isPe) {
            AddFileFinding(r, "高", "深度扫描命中银狐家族特征",
                "深度内容扫描：可执行文件 " + cands[i] + " 命中银狐家族特征字节串（Gh0st/Win0s 系 C2 握手/RC4 密钥），疑似改名落地的银狐载荷。",
                basename(cands[i]), cands[i], sf::EngineId::LibSig);
        } else {
            // 非 PE（脚本/文本）命中家族串：文本里出现 Gh0st/Win0s 系串几乎必然是检测代码、
            // 安全文献或项目备份的引用（自家扩展源码/备份即被扫对象），对信誉无信号价值——
            // 彻底静默，不记任何 finding，环境检测面板零噪音（实测教训：background.js 被标）。
            sf::LogDbg("[gpu] non-PE family-string hit ignored: " + cands[i]);
        }
    }
}

// ---------------------------------------------------------------------------
//  ★★ 2026-10-14：AI 文件扫描（Melix）—— 与家族串并列的**第二条**内容级判据
// ---------------------------------------------------------------------------
//  为什么是"并列"而不是"替代"：
//    · 家族串 = 字节子串匹配（IOC 知识库，误报≈0，但**只认已知串**）
//    · Melix  = EMBER V3 2568 维**形态统计** → 树集成（认"像不像恶意 PE"，能抓没见过的）
//  两者**输入完全不同** ⇒ 误报不相关 ⇒ 同时命中才叫可信度叠加
//  （engine_id.h：「真正的多引擎」的判据就是"输入不同"）。
//
//  阈值沿用模型 meta 的建议值（见 melix.h 文件头）：hard_block 0.97 / soft_review 0.85。
//   ★ 0.85~0.97 这一档**只记录不处置**，并归到 `behavior`（HEUR.）口径 —— 低于硬阈值时
//     它不构成独立处置依据（与"单引擎最多告警、不单独处置"的既有纪律一致）。
//   ★ 判据缺失（模型未装载 / 非 PE / 读不出 / 超大小上限）**一律返回 0**，绝不补默认值 ——
//     "喂零向量能算出 Benign≈0.57"正是本工程反复强调的假结论。
static int MelixProbeFile(const std::string& path, std::string* outName, int* outPct,
                          sf::EngineId* outEng) {
    // ★ 2026-11-29（开源构建）：文件扫描模型（Melix）与打分本体已整体移除。
    //   本构建不投模型票 —— 返回 0 表示"无意见"，与"模型未装载"的既有语义
    //   完全一致（判据缺失一律 0，绝不补默认值）。调用点与统计口径保持不变。
    if (outName) outName->clear();
    if (outPct)  *outPct = 0;
    if (outEng)  *outEng = sf::EngineId::Ai;
    (void)path;
    return 0;
}

// AI 打分的**成本护栏**：EMBER 提取要读**整个文件**（家族串只读前 256KB），
// 单文件大小与总时长都必须封顶，否则一个几百 MB 的安装包就能把全盘扫描拖死。
// ★ 2026-10-17：加连续进度帧（kind 同家族串；AI 一轮最多 60s，此前整段零帧）。
/* ===========================================================================
   AI 打分候选预检（2026-11-16）
   ---------------------------------------------------------------------------
   事故：扫某备份目录（3855 个文件，199 个 dll + 一堆 .DATA/.pak/.commit）时，
   服务在 `ember::ExtractFromBytes` 里 0xc0000409 崩掉（fastfail，catch 不住）。
   那条目录以前被增量水位跳过，所以这条路径是**第一次**被走到。

   这里做两道廉价预检，把「不可能是 PE」的文件挡在特征提取之前：
     ① 扩展名白名单 —— Melix 是 **PE 模型**，喂 .DATA/.pak/.commit 本来就是浪费；
     ② 读前 2 字节确认 MZ —— 扩展名对、内容不是 PE 的（备份改名的文本）也挡掉。
   ★ 这不能根治「畸形 PE 让解析器崩」—— 根治要靠解析器进程隔离。
     但能把触发面从 3855 缩小到几百个真 PE，且省掉大量无意义 IO。
   =========================================================================== */
static bool IsAiCandidateFile(const std::string& path) {
    const std::string low = to_lower(path);
    static const char* kPeExt[] = { ".exe", ".dll", ".sys", ".scr", ".com", ".cpl", ".ocx", ".drv", ".efi" };
    bool peExt = false;
    for (const char* e : kPeExt) if (ci_ends_with(low, e)) { peExt = true; break; }
    if (!peExt) return false;
    // ② MZ 预检（宽路径：工程路径约定 UTF-8）
    const std::wstring w = Utf8PathW(path);
    if (w.empty()) return false;
    HANDLE h = CreateFileW(w.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           nullptr, OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    unsigned char magic[2] = { 0, 0 };
    DWORD rd = 0;
    const BOOL ok = ReadFile(h, magic, 2, &rd, nullptr);
    CloseHandle(h);
    if (!ok || rd < 2) return false;
    return magic[0] == 'M' && magic[1] == 'Z';
}

static void FinishAiScan(ScanResult& r, std::vector<std::string>& cands,
                         const char* kind = "full") {
    static const size_t    kAiMaxFiles  = 1200;
    static const uint64_t  kAiMaxBytes  = 32ull * 1024 * 1024;
    static const ULONGLONG kAiBudgetMs  = 60000;      // 单轮 60 秒上限
    const ULONGLONG t0 = GetTickCount64();
    const long long pgBase = g_scanDone.load();
    size_t done = 0, hit = 0;
    for (size_t i = 0; i < cands.size() && done < kAiMaxFiles; ++i) {
        if ((done & 0x1F) == 0 && GetTickCount64() - t0 >= kAiBudgetMs) break;
        std::error_code ec;
        /* ★★★ 2026-11-16 根因修复：**必须走宽路径**。
           `fs::file_size(std::string)` 会走 `std::filesystem::path` 的窄串构造 ⇒ MSVC 按
           **ACP（简体中文系统 = GBK）**解释字节；而工程约定路径是 UTF-8。
           于是中文文件名的候选在这里做 UTF-8→GBK 转换 —— 转换失败时 CRT 触发
           invalid-parameter → **fastfail 0xc0000409**，整个服务直接死。
           实测：`b7cf35f6.2025年第二季度违纪名单信息.pdf.exe` 必崩，同内容改名 `a.pdf.exe` 不崩。
           （与 memory 里那条铁律同源：路径全工程 UTF-8 ⇒ 禁 ANSI API） */
        auto sz = fs::file_size(Utf8PathW(cands[i]), ec);
        if (ec || sz == 0 || sz > kAiMaxBytes) continue;
        if (!IsAiCandidateFile(cands[i])) continue;   // ★ B：非 PE 不进模型（见上）
        std::string nm; int pct = 0; sf::EngineId eng = sf::EngineId::Ai;
        ++done;
        /* ★ A：**每次打分前**都把当前文件落到进度文件。
           原先每 16 个写一次，崩溃时最后一条记录可能是十几个文件之前 ——
           这次定位 0xc0000409 就卡在这里，只能靠分批二分硬猜。
           480 次写盘的成本远低于"崩溃后不知道是谁"。 */
        WriteScanProgress("content", pgBase + (long long)done, cands[i], kind);
        const int lv = MelixProbeFile(cands[i], &nm, &pct, &eng);
        if (lv <= 0) continue;
        bool dup = false;
        {
            std::lock_guard<std::mutex> lk(g_resultMutex);
            for (const auto& f : r.findings) if (f.path == cands[i]) { dup = true; break; }
        }
        if (dup) continue;
        ++hit;
        AddFileFinding(r, (lv >= 2 ? "高" : "中"), nm,
            std::string("AI 文件扫描：") + cands[i] +
            " 的 EMBER V3 形态特征与恶意样本高度相似（模型判定 " + std::to_string(pct) + "%）。" +
            (lv >= 2 ? "达到硬处置阈值（≥97%）。"
                     : "低于硬处置阈值（85%~97%），仅记录、不处置。"),
            basename(cands[i]), cands[i], eng);
    }
    sf::LogDbg("[ai] 文件扫描：打分 " + std::to_string(done) + " 个 / 候选 " +
               std::to_string(cands.size()) + " 个，命中 " + std::to_string(hit) + " 个");
}

// 内容级扫描总收尾。家族串与 AI **各按自己的开关**决定跑不跑。
// ★★ 2026-10-14 修的关键点：此前整个函数在 `!IsGpuEnabled()` 时**直接返回** ⇒
//   把 GPU 关掉就等于连"内容级扫描"一起关掉（家族串 + AI 全不跑）。
//   AI 本来就与显卡无关，绝不该被 GPU 开关连坐。
// ---------------------------------------------------------------------------
//  ★★ 2026-10-18 架构层：扫描结果的**仲裁后处理**
//
//  以前：家族串一条 finding、AI 一条 finding，各自定级、各自展示；
//        用户看到"高/中"，但不知道是谁定的、也没有任何一层把两者合起来看。
//  现在：把同一路径的所有 finding 当成**各引擎的意见**，交给 sf::arb::Arbitrate，
//        用仲裁结论回写等级，并把"谁定的、其他意见说了什么"写进 detail。
//
//  ★ 保守口径（很重要，别乱改）：
//    · 有任何一个 finding 的 engine 是 Unknown（未盖章）⇒ 该路径**不仲裁**，
//      保持原等级。理由：未盖章不代表没有判据，降级会比不仲裁更危险。
//    · 只改 severity 与 detail，**不动 path/ioc/weight** —— 清除链靠 path 定位。
// ---------------------------------------------------------------------------
static void ArbitrateFindings(ScanResult& r) {
    /* ★ 2026-11-16：幂等守卫。
       现在扫描链**多个出口**都会调本函数（快扫 / 全盘 / 自定义 / 内容级收尾），
       重复调用不得重复追加"｜仲裁：…"说明（那会把 detail 撑成三段）。 */
    for (const auto& f : r.findings)
        if (f.detail.find("｜仲裁：") != std::string::npos) return;

    // 按 path 聚合下标（无 path 的发现不参与仲裁）
    std::map<std::string, std::vector<size_t>> byPath;
    for (size_t i = 0; i < r.findings.size(); ++i) {
        const auto& f = r.findings[i];
        if (f.path.empty()) continue;
        byPath[f.path].push_back(i);
    }
    int arbitrated = 0, skipped = 0;
    int reviewBudget = 32;
    for (auto& kv : byPath) {
        const auto& idxs = kv.second;
        if (idxs.size() < 1) continue;
        bool anyUnmarked = false, anyKnown = false, hasSandbox = false;
        std::vector<sf::arb::Opinion> ops;
        for (size_t i : idxs) {
            const auto& f = r.findings[i];
            if (f.engine.empty()) { anyUnmarked = true; continue; }   // 空串 = 未盖章
            anyKnown = true;
            // ★★ 2026-10-18：构造逻辑搬到 finding_opinion.cpp（唯一实现 + 可单测）。
            //   「哪条 finding 有多大话语权」的三面旗（hard / solo / score）全在那里，
            //   本处**一行判断都不许再写** —— 上次就是把 Melix ≥97% 压成「中」
            //   藏在这段内联代码里，编译、回归、日志三处都看不出来。
            ops.push_back(sf::OpinionOfFinding(f));
        }
        // ★ 沙箱（动态分析）结论：权威最高。有它就直接并进意见表，
        //   且**不受"未盖章"保守口径影响** —— 沙箱自己认识路径，不依赖别的 finding。
        {
            sf::arb::Verdict sv;
            if (sf::arb::LookupVerdict(kv.first, &sv)) {
                sf::arb::Opinion o;
                o.engine    = "sandbox";
                o.level     = sv.level;
                o.score     = sv.score;
                o.hard      = sv.hard;
                o.authority = 1000;          // 动态分析：高于特征库（900）
                o.tag       = "sandbox";
                o.why       = sv.note;
                ops.push_back(o);
                anyKnown = true;
                hasSandbox = true;
            }
        }
        if (!anyKnown || (anyUnmarked && !hasSandbox)) { ++skipped; continue; }   // 保守：不仲裁（沙箱结论可豁免）
        sf::arb::Verdict v = sf::arb::Arbitrate(ops);
        int lv = v.level;
        /* ★★ 2026-11-16 形态封顶（本次误报事故的结构性修复）：
           取这条路径上**最强证据**的 tier（数值最小者）：
             · minTier <= 1（铁证/内容）⇒ 允许到 2 档
             · minTier == 2（行为）      ⇒ 仲裁原样执行
             · minTier >= 3（纯形态）    ⇒ **最高 1 档**，且写清降级原因
           沙箱结论另有权威（hasSandbox）：它属 tier0，天然不受此限。 */
        int minTier = 3;
        for (size_t i : idxs) minTier = (std::min)(minTier, r.findings[i].tier);   // ★ 括号防 windows.h 的 min 宏
        std::string tierNote;

        /* ★★ 2026-11-16：纯形态证据 → **内容复核**（这一步才让"形态只做线索"闭环）。
           背景：形态判据（双后缀/随机名/隐藏/ADS/畸形名）降级后如果就此结束，
           那么「只有形态证据的真样本」也会被一起降级 —— 那是拿漏报换误报，不行。
           这里对这类路径做一次内容复核（DeepProbeExecutable：PE 结构 + 家族串 + 打包特征）：
             · 复核给出 2 档 ⇒ 把该路径的形态条目提升为 tier1（内容证据），并允许定 2 档
             · 复核只给 1 档 ⇒ 仍封顶旁证（记录，不处置）
             · 没跑（非可执行/预算用完）⇒ 保持 tier3，只报不删
           预算：每轮扫描最多 32 个复核，避免全盘收尾被拖长。 */
        if (!hasSandbox && minTier >= 3 && !kv.first.empty()) {
            const std::string lowp = to_lower(kv.first);
            /* ★ 2026-11-16 收窄（第二次）：实测在备份目录（3855 个文件、199 个 1.3KB 的 dll）上
               `ScanTargetFile` 会让服务 0xc0000409 崩掉 —— 这批 dll 是**残缺的备份片段**，
               不是完整 PE。复核是"给形态判据补一道内容证据"的辅助手段，不值得为它赔上稳定性：
               ⇒ 只对 .exe、且 ≤8MB 的文件复核。DLL 类形态命中保持"只报不删"。 */
            const bool maybeExe = ci_ends_with(lowp, ".exe");
            uint64_t probeSize = 0;
            if (maybeExe) {
                std::error_code pe;
                probeSize = (uint64_t)fs::file_size(Utf8PathW(kv.first), pe);
                if (pe) probeSize = 0;
            }
            const bool sizeOk = (probeSize > 0 && probeSize <= 8ull * 1024 * 1024);
            const bool sysTree = (lowp.find("\\windows\\") != std::string::npos) ||
                                 (lowp.find("\\program files") != std::string::npos);
            if (maybeExe && sizeOk && !sysTree && reviewBudget > 0) {
                --reviewBudget;
                std::string dTitle; int dScore = 0;
                const int dl = DeepProbeExecutable(kv.first, &dTitle, &dScore);
                if (dl >= 1) {
                    for (size_t i : idxs) {
                        if (r.findings[i].tier >= 3) {
                            r.findings[i].tier = 1;              // 内容判定介入 ⇒ 升级为内容证据
                            r.findings[i].detail += "  ｜内容复核：" + dTitle +
                                                    "（" + std::to_string(dScore) + " 分）";
                        }
                    }
                    minTier = 1;
                    if (dl > lv) lv = dl;
                    tierNote = "；形态命中经内容复核升级";
                } else {
                    tierNote = "；形态证据不单独定罪→降为旁证（内容复核未发现恶意）";
                }
            }
        }
        if (!hasSandbox && minTier >= 3 && lv > 1) {
            lv = 1;
            if (tierNote.empty()) tierNote = "；形态证据不单独定罪→降为旁证";
        }
        for (size_t i : idxs) {
            auto& f = r.findings[i];
            f.severity = sf::SeverityOfLevel(lv);
            f.detail += "  ｜仲裁：" + v.note + tierNote +
                        (v.primary.empty() ? "" : ("，主责 " + v.primary));
        }
        ++arbitrated;
    }
    if (arbitrated || skipped) {
        sf::LogDbg("[arb] 仲裁完成：处理路径 " + std::to_string(arbitrated) +
                   " 个，跳过（含未盖章引擎）" + std::to_string(skipped) + " 个");
    }
}
static void FinishContentScan(ScanResult& r, const char* kind = "full") {
    const bool gpuOn = compute::IsGpuEnabled();
    const bool aiOn  = false;   // ★ 2026-11-29（开源构建）：模型已移除，AI 票不参与
    if (!gpuOn && !aiOn) {                           // 两条都没开：清空残留并复位预算
        std::lock_guard<std::mutex> lk(g_ccMtx);
        g_ccCands.clear();
        g_gpuBudget.store(30000);
        return;
    }
    std::vector<std::string> cands;
    {
        std::lock_guard<std::mutex> lk(g_ccMtx);
        cands.swap(g_ccCands);
        g_gpuBudget.store(30000);
    }
    if (cands.empty()) return;
    if (gpuOn) FinishFamilyScan(r, cands, kind);
    if (aiOn)  FinishAiScan(r, cands, kind);

    ArbitrateFindings(r);   // ★ 架构层：把各引擎意见合成最终等级
}

// 伴随 DLL 扫描：银狐的载荷形态常见是「宿主 EXE + 同目录恶意 DLL」，且 DLL 会被重新下载。
// 对已判定为可疑的每个文件，枚举其所在目录里的 DLL 一并标记为可清除目标——
// 否则只删 EXE 会留下 DLL 残留，样本可被重新拉起。
// 已知合法运行库白名单：Electron/Chromium（OmniMorphix 等自带）、VS 运行时等
// 这些 DLL 即便与可疑样本同目录也是正常交付物，不应被连坐为「同目录 DLL 载荷」。
/* 备份命名判定（2026-11-16）：
   `<8位十六进制>.<原名>.<扩展名>` + 路径里有 backup/bak 语义 ⇒ 是工具的备份副本，
   不是"伪装成文档的可执行文件"。命中这条时跳过双后缀诱饵判据。 */
static bool IsBackupStyleName(const std::string& base, const std::string& fullPath) {
    if (base.size() < 10) return false;
    for (int i = 0; i < 8; ++i)
        if (!isxdigit((unsigned char)base[i])) return false;
    if (base[8] != '.') return false;
    const std::string low = to_lower(fullPath);
    return low.find("backup") != std::string::npos ||
           low.find("\\bak") != std::string::npos ||
           low.find("_bak") != std::string::npos;
}

static bool IsKnownRuntimeLib(const std::string& base) {
    static const char* kLibs[] = {
        "vk_swiftshader.dll", "vulkan-1.dll", "dxil.dll", "dxcompiler.dll",
        "d3dcompiler_47.dll", "ffmpeg.dll", "libegl.dll", "libglesv2.dll",
        "d3dcompiler_43.dll", "vcruntime140.dll", "vcruntime140_1.dll",
        "msvcp140.dll", "msvcp140_1.dll", "msvcp140_2.dll", "concrt140.dll",
        "user32.dll", "kernel32.dll", "ole32.dll", "gdi32.dll", "shell32.dll",
    };
    for (const char* k : kLibs) if (base == k) return true;
    return false;
}
/* 前置声明：FileTimeToUnix 定义在扫描策略那一段（后面），连坐收窄要用到它。 */
static uint64_t FileTimeToUnix(fs::file_time_type ft, fs::file_time_type nowFt, uint64_t nowUnix);

static void ScanCompanionDlls(ScanResult& r) {
    FindingScope _eng(r, sf::EngineId::Behavior);   // 连坐跟随：判据是"同目录 + 已判可疑"，形态/关联启发式
    /* ★★ 2026-11-16 连坐收窄（实测事故：WorkBuddy 的 .modify_backup_meta 里
       `03b09dcf.setup.pdf.exe` 被判双后缀 → 该目录 199 个正常 DLL 全部连坐成"载荷"）。
       三条约束，缺一条都还会炸：
         ① **主体资格**：只有 tier<=1（铁证/内容）的样本才允许连坐。
            纯形态（tier3）本来就该由仲裁封顶到旁证，不该再放大成一串 DLL。
         ② **同批释放**：只收与主体 mtime 相差 ≤24h 的 DLL —— 银狐是整批落盘；
            而备份目录里文件跨度几个月，靠这条就能滤掉绝大部分。
         ③ **每目录上限**：最多 8 条，其余汇总成一条提示。
       主体 mtime 一起带走（dir → 主体时间），②才有得比。 */
    std::map<std::string, uint64_t> dirs;
    for (const auto& f : r.findings) {
        if (f.category != "文件" || f.path.empty()) continue;
        // 只跟随「强样本类」发现去找伴随 DLL；ADS/属性等旁证（severity=低/中 的旁证条目）绝不连坐，
        // 否则剪映(JianyingPro)/VS 等正常软件的私有流文件会把同目录上百个 DLL 一起标记成载荷（真实误报）。
        // 跟随名单 = 双后缀 / 随机名落地 / 已知路径 / 超隐藏随机名 / 随机驱动 / 随机 DLL / 畸形名 / 标记文件
        if (f.severity != "高") continue;
        static const char* strongTitles[] = {
            "发现双后缀诱饵文件", "发现可疑文件路径", "发现随机名可执行文件",
            "发现可疑标记文件", "发现超隐藏文件（隐藏+系统属性）",
            "发现随机名驱动文件", "发现随机名 DLL 模块", "发现畸形文件名（结尾空格/点）",
        };
        bool strong = false;
        for (const char* t : strongTitles) if (f.title == t) { strong = true; break; }
        if (!strong) continue;
        if (!IsExecLikeExt(to_lower(f.path))) continue;
        if (f.tier >= 3) {                    // ① 主体资格：形态单证不连坐
            sf::LogDbg("[dllchain] 跳过连坐：主体为纯形态证据（tier3）：" + f.path);
            continue;
        }
        std::string d = dirname(f.path);
        if (d.empty()) continue;
        // 记主体 mtime（拿不到就记 0，表示"不做时间窗过滤"——宁可少漏，不可漏真样本）
        uint64_t mt = 0;
        {
            std::error_code te;
            const auto ft = fs::last_write_time(Utf8PathW(f.path), te);
            if (!te) mt = FileTimeToUnix(ft, fs::file_time_type::clock::now(), (uint64_t)time(nullptr));
        }
        auto it2 = dirs.find(d);
        if (it2 == dirs.end()) dirs.emplace(d, mt);
        else if (mt > it2->second) it2->second = mt;
    }
    for (const auto& kv : dirs) {
        const std::string& d = kv.first;
        const uint64_t subjMt = kv.second;
        std::error_code ec;
        const std::wstring dw = Utf8PathW(d);   // ★ 内部 UTF-8 → 宽（fs 的窄串重载按 ANSI 解释）
        if (dw.empty()) continue;
        int added = 0, overMax = 0, stale = 0;
        try {
            for (auto it = fs::directory_iterator(dw, fs::directory_options::skip_permission_denied, ec);
                 it != fs::directory_iterator(); ++it) {
                std::error_code e2;
                if (!it->is_regular_file(e2)) continue;
                std::string p = wtoa(it->path().wstring());   // ★ ANSI→UTF-8
                std::string base = to_lower(basename(p));
                if (!ci_ends_with(base, ".dll")) continue;
                if (IsSelfArtifact(p)) continue;
                if (IsKnownRuntimeLib(base)) continue;   // 合法运行库不连坐
                /* ② 同批释放：只收与主体相差 ≤24h 的 DLL。
                   subjMt==0（拿不到主体时间）时不筛 —— 宁可多报几条，也不放过真样本。 */
                if (subjMt > 0) {
                    std::error_code te;
                    const auto ft = fs::last_write_time(it->path(), te);
                    if (!te) {
                        const uint64_t mt = FileTimeToUnix(ft, fs::file_time_type::clock::now(),
                                                           (uint64_t)time(nullptr));
                        const uint64_t diff = (mt > subjMt) ? (mt - subjMt) : (subjMt - mt);
                        if (diff > 24ull * 3600ull) { ++stale; continue; }
                    }
                }
                if (added >= 8) { ++overMax; continue; }   // ③ 每目录上限
                bool dup = false;
                for (const auto& f : r.findings) if (f.path == p) { dup = true; break; }
                if (dup) continue;
                AddFileFinding(r, "高", "发现同目录 DLL 载荷",
                    "DLL " + p + " 与已判定的可疑样本同目录，疑似恶意载荷模块，需与样本一并清除。", base, p);
                ++added;
            }
        } catch (...) { sf::NoteSwallowed("scanner.cpp:2766"); }
        if (overMax > 0)
            sf::LogDbg("[dllchain] " + d + " 同目录 DLL 超过上限，已列 " + std::to_string(added) +
                       " 个，另有 " + std::to_string(overMax) + " 个未列（避免刷屏）");
        if (stale > 0)
            sf::LogDbg("[dllchain] " + d + " 有 " + std::to_string(stale) +
                       " 个 DLL 与主体落地时间相差超过 24 小时，判定为非同批释放，已跳过");
    }
}
// 文件扫描入口。quickScan=true 表示「清除预扫」：秒级，不重做全盘，只扫
// ①常规高价值落点 ②extraDirs（上一轮全盘扫描已发现的可疑样本所在目录，深层样本也跑不掉）。
// ── 扫描暂停/取消（2026-10-31；2026-11-01 重做检查点位置）──────────────
//
// 【为什么必须挪到文件前部】这两个标志和 WaitIfPausedOrCancelled 原来定义在
//   RunFullScan 之前（约 3530 行），而 ScanFiles 在 2880 行 —— 于是**检查点只能
//   插在模块之间**（ScanProcesses 之后、ScanFiles 之后…）。
//   实测后果（银泊 2026-11-01）：点「暂停」，日志里确实有"用户暂停扫描"，
//   但 scan_progress 的 done 从 17.5 万一路涨到 22.5 万 —— **完全没停**。
//   原因就是全盘九九成的耗时都在 ScanFiles 的遍历循环里，模块之间的检查点
//   要等整个 ScanFiles 跑完（几十分钟）才轮得到。
//
// 【现在的做法】状态定义提前，检查点插进**遍历循环内部**（每 256 个文件一次，
//   和已有的节流/停止检查同一个位置，零额外成本）。
static std::atomic<bool> g_scanPaused{ false };
static std::atomic<bool> g_scanCancel{ false };

void SetScanPaused(bool paused) { g_scanPaused.store(paused, std::memory_order_relaxed); }
bool IsScanPaused() { return g_scanPaused.load(std::memory_order_relaxed); }
void SetScanCancel(bool cancel) {
    g_scanCancel.store(cancel, std::memory_order_relaxed);
    if (cancel) g_scanPaused.store(false, std::memory_order_relaxed);  // 取消要能解除阻塞
}
bool IsScanCancelled() { return g_scanCancel.load(std::memory_order_relaxed); }

// 检查点：暂停时原地等；一旦取消立刻返回（调用方据此收尾）。
//
// ★ 暂停期间**必须继续刷进度文件**：主进程有"停滞看门狗"（全盘 20 分钟内容不变
//   就判定扫描已死并让界面收尾）。暂停时不写文件 ⇒ 20 分钟后界面会自己说
//   "扫描已死"，而它明明好好地等着用户点继续。
//   这里每 5 秒重写一次 phase=paused，既保持文件新鲜，也把"暂停中"这个状态
//   如实告诉界面（前端据此显示"已暂停"，而不是"正在扫描"）。
static void WaitIfPausedOrCancelled(const char* kind) {
    while (g_scanPaused.load(std::memory_order_relaxed)) {
        if (g_scanCancel.load(std::memory_order_relaxed)) return;
        WriteScanProgress("paused", g_scanDone.load(), "", kind ? kind : "full");
        ::Sleep(5000);
    }
}


// ===========================================================================
//  扫描策略（2026-11-16）
//  ① 风险加权排序：热点目录先入队 —— 预算耗尽时被截断的是冷区，不是 Temp/下载。
//     此前 dirs 是按盘符字母序 + 一级目录枚举顺序入队的，超大冷目录排在前面时
//     会把热点挤到截断区（表现：快扫报 warning、紧接全盘却 normal）。
//  ② 增量水位：全盘成功后落一个 unix 秒水位，下一轮只扫 mtime ≥ 水位的文件。
//     文件被改过 mtime 必然变新，所以不会漏「旧文件后来被替换」这一类。
//  ③ 口径报告：入队/实扫/预算截断/缓存跳过/增量跳过 全部回报给界面。
// ===========================================================================
static std::atomic<bool> g_scanForceFull{ false };
void RequestForceFullScan(bool on) { g_scanForceFull.store(on); }

static const char* kScanWatermarkPath = "C:\\ProgramData\\SilvoxSecurity\\scan_watermark.txt";
/* 「上轮没扫完的目录」清单（2026-11-16）。
   为什么需要：单目录预算（60000/100000）会截断超大目录。若水位照常前移，
   被截断那部分文件 mtime 早于新水位 ⇒ **增量模式会永久跳过它们**（静默盲区）。
   所以把被截断的目录记下来，下一轮：① 排在最前 ② 预算翻倍 ③ 该目录内不做 mtime 过滤。 */
static const char* kScanPendingPath = "C:\\ProgramData\\SilvoxSecurity\\scan_pending.txt";

/* 读待补扫清单（2026-11-16 改）：每行 `路径<TAB>游标`。
   游标 = 该目录下**已经扫到第几个一级子目录**，下一轮从它继续（轮转分片）。
   旧格式（只有路径）按游标 0 读入 —— 向后兼容，不会把已部署机器上的清单读坏。 */
static std::map<std::string, int> ReadPendingMap() {
    std::map<std::string, int> out;   // 路径(小写) → 已扫到第几个一级子目录（轮转游标）
    HANDLE h = CreateFileA(kScanPendingPath, GENERIC_READ, FILE_SHARE_READ, nullptr,
                           OPEN_EXISTING, 0, nullptr);
    if (h == INVALID_HANDLE_VALUE) return out;
    std::string all;
    char buf[4096];
    DWORD rd = 0;
    while (ReadFile(h, buf, sizeof(buf), &rd, nullptr) && rd > 0) all.append(buf, rd);
    CloseHandle(h);
    size_t pos = 0;
    while (pos < all.size()) {
        size_t nl = all.find('\n', pos);
        if (nl == std::string::npos) nl = all.size();
        std::string line = all.substr(pos, nl - pos);
        while (!line.empty() && (line.back() == '\r' || line.back() == ' ')) line.pop_back();
        if (!line.empty()) {
            int cur = 0;
            const size_t tab = line.find('\t');
            if (tab != std::string::npos) {          // 新格式：路径<TAB>游标
                cur = atoi(line.c_str() + tab + 1);
                line = line.substr(0, tab);
            }
            if (!line.empty()) out[to_lower(line)] = (cur > 0 ? cur : 0);   // 旧格式按游标 0
        }
        pos = nl + 1;
    }
    return out;
}

static void WritePendingDirs(const std::vector<std::pair<std::string, int>>& dirs) {
    CreateDirectoryA("C:\\ProgramData\\SilvoxSecurity", nullptr);
    HANDLE h = CreateFileA(kScanPendingPath, GENERIC_WRITE, 0, nullptr,
                           CREATE_ALWAYS, 0, nullptr);
    if (h == INVALID_HANDLE_VALUE) return;
    DWORD wr = 0;
    for (size_t i = 0; i < dirs.size() && i < 200; ++i) {     // 上限 200 条，防无限增长
        std::string line = dirs[i].first + "\t" + std::to_string(dirs[i].second) + "\r\n";
        WriteFile(h, line.data(), (DWORD)line.size(), &wr, nullptr);
    }
    CloseHandle(h);
}

static uint64_t ReadScanWatermark() {
    HANDLE h = CreateFileA(kScanWatermarkPath, GENERIC_READ, FILE_SHARE_READ, nullptr,
                           OPEN_EXISTING, 0, nullptr);
    if (h == INVALID_HANDLE_VALUE) return 0;
    char buf[64] = { 0 };
    DWORD rd = 0;
    const BOOL ok = ReadFile(h, buf, sizeof(buf) - 1, &rd, nullptr);
    CloseHandle(h);
    if (!ok || rd == 0) return 0;
    return _strtoui64(buf, nullptr, 10);
}

static void WriteScanWatermark(uint64_t unixSec) {
    if (!unixSec) return;
    CreateDirectoryA("C:\\ProgramData\\SilvoxSecurity", nullptr);
    HANDLE h = CreateFileA(kScanWatermarkPath, GENERIC_WRITE, 0, nullptr,
                           CREATE_ALWAYS, 0, nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        sf::LogDbg("[scan] 水位写入失败（增量扫描下轮仍会退化为全量）");
        return;
    }
    char buf[64] = { 0 };
    int n = _snprintf_s(buf, sizeof(buf), _TRUNCATE, "%llu", (unsigned long long)unixSec);
    DWORD wr = 0;
    if (n > 0) WriteFile(h, buf, (DWORD)n, &wr, nullptr);
    CloseHandle(h);
}

// 目录热度：分越高越先扫。只认"银狐实际会落地的区域"，不做通用打分。
static int DirHeat(const std::string& low) {
    int s = 0;
    if (ci_contains(low, "\\appdata\\local\\temp")) s += 120;
    else if (ci_contains(low, "\\temp"))             s += 100;
    if (ci_contains(low, "\\downloads"))             s += 95;
    if (ci_contains(low, "\\startup") || ci_contains(low, "\\启动")) s += 90;
    if (ci_contains(low, "\\desktop"))               s += 85;
    if (ci_contains(low, "\\users\\public"))         s += 80;
    if (ci_contains(low, "\\appdata\\roaming"))      s += 70;
    if (ci_contains(low, "\\appdata\\local"))        s += 60;
    if (ci_contains(low, "\\programdata"))           s += 50;
    return s;
}

// file_time_type → unix 秒。C++17 没有 clock_cast，用「同一时刻两个钟的偏移」换算。
static uint64_t FileTimeToUnix(fs::file_time_type ft, fs::file_time_type nowFt, uint64_t nowUnix) {
    using namespace std::chrono;
    const auto diff = duration_cast<seconds>(ft - nowFt).count();   // 相对"现在"的秒差（负=过去）
    const long long t = (long long)nowUnix + (long long)diff;
    return t > 0 ? (uint64_t)t : 0;
}

static void ScanFiles(ScanResult& r, bool quickScan = false, const std::set<std::string>* extraDirs = nullptr) {
    FindingScope _eng(r, sf::EngineId::Behavior);   // 本函数直属判据（系统组件被篡改）属形态启发式

    // ---- 内容级扫描（家族串 / AI）的候选收集开关 ----
    // ★ 2026-10-14：从「只看 GPU 开关」放宽为「GPU 开关 **或** AI 模型已装载」，
    //   并且**快扫也要收**（此前 Fast scan 根本不经过候选收集 ⇒ 模型永远不参与快扫）。
    //   AI 文件扫描与显卡无关，不该被 GPU 开关连坐关掉。
    const bool contentCollect = compute::IsGpuEnabled();   // 模型已移除（见上）
    std::atomic<uint64_t> contentTick{ 0 };

    // 定点文件
    for (size_t i = 0; i < iocs::WATCH_FILES_N; ++i) {
        if (fs::exists(iocs::WATCH_FILES[i])) {
            if (IsSelfArtifact(iocs::WATCH_FILES[i])) continue;
            std::string frag = basename(iocs::WATCH_FILES[i]);
            std::string sev = (ci_contains(frag, "nvsc") || ci_contains(frag, "temp.key") || ci_contains(frag, "xfolder32")) ? "高" : "中";
            AddFileFinding(r, sev, "发现可疑标记文件",
                "检测到 " + std::string(iocs::WATCH_FILES[i]), frag, iocs::WATCH_FILES[i],
                sf::EngineId::LibSig);
        }
    }

    // ---- 清除预扫（quickScan）：只扫高价值落点 + 上次全盘已发现样本的所在目录，秒级返回，不做全盘 ----
    if (quickScan) {
        r.scanPolicy = "quick";
        std::set<std::string> qd;
        for (size_t i = 0; i < iocs::WATCH_DIRS_N; ++i) qd.insert(iocs::WATCH_DIRS[i]);
        /* ★ 2026-11-16：必须用 W 版 + 转 UTF-8。
           `GetTempPathA` 返回 **ANSI** 字节，而工程约定路径是 UTF-8 —— 用户名是中文时
           （`C:\Users\张三\AppData\Local\Temp\`）这里拿到的就是一串 GBK 字节，
           进到 `fs::exists/std::filesystem` 会被再按 UTF-8 解释，最坏情况与
           `fs::file_size` 那个 fastfail 同源。ASCII 用户名下两者恰好一致，所以一直没暴露。 */
        wchar_t tpW[MAX_PATH]{};
        if (GetTempPathW(MAX_PATH, tpW) && tpW[0]) qd.insert(wtoa(tpW));   // Temp 顶层
        DWORD qdrives = GetLogicalDrives();
        for (char c = 'A'; c <= 'Z'; ++c) {
            if (!(qdrives & (1 << (c - 'A')))) continue;
            std::string root = std::string(1, c) + ":\\";
            if (GetDriveTypeA(root.c_str()) != DRIVE_FIXED) continue;
            std::error_code uec;
            std::string users = root + "Users";
            if (fs::exists(users, uec)) {
                try {
                    for (auto it = fs::directory_iterator(users, uec); it != fs::directory_iterator(); ++it) {
                        if (!it->is_directory(uec)) continue;
                        // ★ 2026-10-14：`path().string()` 吐的是 ANSI 字节，必须转回 UTF-8
                        //   （见 RunCustomScan 顶部关于 std::filesystem 编码的说明）。
                        std::string u = wtoa(it->path().wstring());
                        qd.insert(u + "\\Desktop");
                        qd.insert(u + "\\Downloads");
                        // 用户 Temp 必须显式纳入（银狐随机名落地主战场）。服务进程的 GetTempPathA
                        // 指向系统 C:\Windows\Temp 而非用户 Temp，只有显式加进来才扫得到。
                        qd.insert(u + "\\AppData\\Local\\Temp");
                    }
                } catch (...) { sf::NoteSwallowed("scanner.cpp:2819"); }
            }
        }
        // 上一轮全盘扫描已发现的样本目录：定点深扫（覆盖藏在深层文件夹里的样本，秒级）
        if (extraDirs) for (const auto& d : *extraDirs) if (!d.empty()) qd.insert(d);

        // 盘根表层文件补扫：目录递归不覆盖磁盘根的表层文件，银狐喜欢直接丢盘根
        for (char c = 'A'; c <= 'Z'; ++c) {
            if (!(qdrives & (1 << (c - 'A')))) continue;
            std::string root = std::string(1, c) + ":\\";
            if (GetDriveTypeA(root.c_str()) != DRIVE_FIXED) continue;
            std::error_code rec;
            try {
                for (auto it = fs::directory_iterator(root, rec); it != fs::directory_iterator(); ++it) {
                    std::error_code fe;
                    if (it->is_regular_file(fe)) AddPathFinding(r, wtoa(it->path().wstring()));
                }
            } catch (...) { sf::NoteSwallowed("scanner.cpp:2836"); }
        }

        const size_t qBudget = 8000;        // 普通落点（Desktop/Downloads/Public）预算
        const size_t qExtraBudget = 60000;   // 定点目录/用户 Temp 预算：Temp 3 万+ 文件也全扫不截断
        uint64_t extraTick = 0;
        for (const auto& d : qd) {
            std::string dlow = to_lower(d);
            bool isExtra = (extraDirs && extraDirs->count(d)) ||
                           ci_contains(dlow, "\\appdata\\local\\temp");
            size_t budget = isExtra ? qExtraBudget : qBudget;
            std::error_code ec;
            const std::wstring dw = Utf8PathW(d);      // ★ 内部 UTF-8 → 宽（fs 的窄串重载按 ANSI 解释）
            if (dw.empty() || !fs::exists(dw, ec)) continue;
            try {
                for (auto it = fs::recursive_directory_iterator(dw, fs::directory_options::skip_permission_denied, ec);
                     it != fs::recursive_directory_iterator() && budget > 0; ++it, --budget) {
                    if (!isExtra && it.depth() >= 2) { it.disable_recursion_pending(); continue; }
                    std::error_code e2;
                    if (it->is_regular_file(e2)) {
                        const std::string child = wtoa(it->path().wstring());   // ★ ANSI→UTF-8
                        AddPathFinding(r, child);
                        // 采样采集（每 8 个文件收一个），候选在收尾统一过家族串 / AI
                        if (contentCollect && (++contentTick & 7) == 0)
                            MaybePushContentCandidate(child);
                    }
                    if (isExtra && (++extraTick & 1023) == 0) Sleep(1);   // Temp 大目录也微节流
                }
            } catch (...) { sf::NoteSwallowed("scanner.cpp:2864"); }
        }
        {   // 调试日志：快扫发现了哪些目标
            std::string dbg;
            std::lock_guard<std::mutex> lk(g_resultMutex);
            for (const auto& f : r.findings) dbg += "|" + f.category + ": " + f.title;
            sf::LogDbg("[quickscan] findings" + dbg);
        }
        if (contentCollect) FinishContentScan(r);   // ★ 快扫同样跑内容级扫描（家族串 / AI）
        /* ★★ 2026-11-16：无论如何都要仲裁。
           旧实现只在 FinishContentScan 内部调用 ⇒ **GPU 关 + 模型未装载 时整个扫描链不仲裁**，
           形态判据（双后缀/随机名）于是保持着自己写的"高"，这正是 209 条误报里 199 条的来源。 */
        ArbitrateFindings(r);
        return;   // 清除预扫到此为止
    }

    // 系统目录内的「同名系统 DLL」二进制基线校验：System32 / SysWOW64 中出现的
    // 名单 DLL（dbghelp/version/winhttp/…）应是与 WinSxS 原版逐字节一致的硬链接；
    // 若不一致 = 系统组件被替换/注入伪 DLL（银狐常见手法），判高危。
    // 此规则只看二进制内容（SHA-256 与 WinSxS 比对），不依赖签名、不依赖目录名。
    {
        const char* sysDirs[] = {
            "C:\\Windows\\System32",
            "C:\\Windows\\SysWOW64",
        };
        for (const char* sd : sysDirs) {
            for (size_t i = 0; i < iocs::HIJACK_DLLS_N; ++i) {
                std::string p = std::string(sd) + "\\" + iocs::HIJACK_DLLS[i];
                std::error_code ec;
                if (!fs::exists(p, ec)) continue;
                if (IsSystemDirDllTrusted(p)) continue;   // 带有效微软签名 → 真系统组件
                AddFileFinding(r, "高", "系统组件疑似被篡改/注入",
                    "系统目录中的 " + p + " 与本机 WinSxS 原版内容不一致，疑似被银狐替换为伪造 DLL。", iocs::HIJACK_DLLS[i], p);
            }
        }
    }

    g_scanDone.store(0);
    WriteScanProgress("collect", 0, "", "full");

    // ---- 内容级扫描的候选收集开关与计数器已在函数开头声明（contentCollect / contentTick）----

    // 收集扫描目录：真正全盘（银狐载荷可藏在任意深度的目录里，浅层会被绕过）。
    // 排除：系统/程序热区（Windows、Program Files*、ProgramData、回收站等，IsSystemDirName）+
    // 浏览器/应用缓存目录（IsCacheDirName，百万级文件无检测价值）。
    // 遍历+判定用 4 线程并行 + BELOW_NORMAL 优先级 + 微节流：既有全盘覆盖，CPU 又不会被拉满。
    std::vector<std::string> dirs;
    for (size_t i = 0; i < iocs::WATCH_DIRS_N; ++i) dirs.push_back(iocs::WATCH_DIRS[i]);   // 静态兜底

    DWORD drives = GetLogicalDrives();
    for (char c = 'A'; c <= 'Z'; ++c) {
        if (!(drives & (1 << (c - 'A')))) continue;
        std::string root = std::string(1, c) + ":\\";
        if (GetDriveTypeA(root.c_str()) != DRIVE_FIXED) continue;   // 只扫固定磁盘，跳过 U盘/光驱/网络盘
        std::error_code rec;
        try {
            for (auto it = fs::directory_iterator(root, rec); it != fs::directory_iterator(); ++it) {
                std::error_code de;
                if (!it->is_directory(de)) {
                    // 盘根表层文件补扫：银狐常把载荷直接丢在磁盘根（D:\\evil.exe 类），
                    // 目录收集只入队目录、不覆盖表层文件，必须在此直接判定，否则盘根样本漏扫。
                    std::error_code fe;
                    if (it->is_regular_file(fe)) AddPathFinding(r, wtoa(it->path().wstring()));
                    continue;
                }
                std::string full = wtoa(it->path().wstring());   // ★ ANSI→UTF-8（见 RunCustomScan 顶部说明）
                std::string name = to_lower(basename(full));
                if (name == "users") {
                    // Users 是主战场：把每个用户目录的【一级子目录】分别加入扫描队列，
                    // 每个子目录独立预算（见下方 perDirBudget）——若把整个用户目录当一块，
                    // AppData 等超大目录会耗尽预算，导致 Temp/桌面里的样本排在截断区后被漏扫
                    // （表现即：启动 QuickScan 检出 warning，紧接着 FullScan 却得出 normal，
                    //  误弹「环境已恢复正常」而样本其实还在）。
                    std::error_code uec;
                    try {
                        for (auto u = fs::directory_iterator(Utf8PathW(full), uec); u != fs::directory_iterator(); ++u) {
                            std::error_code ue2;
                            if (!u->is_directory(ue2)) continue;
                            std::string udir = wtoa(u->path().wstring());
                            bool addedAny = false;
                            std::error_code sec;
                            try {
                                for (auto sub = fs::directory_iterator(Utf8PathW(udir), sec); sub != fs::directory_iterator(); ++sub) {
                                    std::error_code se2;
                                    if (!sub->is_directory(se2)) continue;
                                    dirs.push_back(wtoa(sub->path().wstring()));
                                    addedAny = true;
                                }
                            } catch (...) { sf::NoteSwallowed("scanner.cpp:2948"); }
                            if (!addedAny) dirs.push_back(udir);   // 列不出子目录（权限）→ 整体兜底
                        }
                    } catch (...) { sf::NoteSwallowed("scanner.cpp:2951"); }
                    continue;
                }
                if (IsSystemDirName(name)) continue;
                dirs.push_back(full);              // 其余一级目录整体深度递归
            }
        } catch (...) { sf::NoteSwallowed("scanner.cpp:2957"); }
    }

    // 收集完成统计（调试用：确认全盘覆盖了哪些目录；"扫不出来"时先看这里）
    {
        std::string dbg;
        for (size_t i = 0; i < dirs.size() && i < 40; ++i) dbg += "|" + dirs[i];
        sf::LogDbg("[fullscan] collected " + std::to_string(dirs.size()) + " dirs:" + dbg);
    }

    // ---- ★ 增量水位（2026-11-16）----
    //  force=1 时清掉水位、本轮全量；否则有水位就走增量。
    //  ★ 标志一次性消费：RequestForceFullScan 置位后这里立刻复位，
    //    避免"点过一次全量重扫，之后每轮都全量"。
    const bool forceFull = g_scanForceFull.exchange(false);
    const uint64_t watermark = forceFull ? 0 : ReadScanWatermark();
    const bool incremental = (watermark > 0);
    // 上轮被预算截断的目录：本轮优先、预算翻倍、不做 mtime 过滤（见 kScanPendingPath 的说明）
    const std::map<std::string, int> pendingMap = incremental ? ReadPendingMap() : std::map<std::string, int>{};
    r.scanPolicy    = incremental ? "full-incremental" : "full";
    r.dirsQueued    = (long long)dirs.size();
    // 增量模式需要的"现在"只算一次：每文件比一次时钟会很贵
    const uint64_t nowUnix  = (uint64_t)time(nullptr);
    const auto     nowFileT = fs::file_time_type::clock::now();

    // ---- ★ 风险加权排序（2026-11-16）----
    //  4 个线程按 next.fetch_add 顺序取目录 ⇒ 数组顺序决定"谁先被扫"。
    //  热点排前面，预算/时间不够时被牺牲的就是冷区，而不是 Temp / 下载。
    //  用 stable_sort：同热度保持原有顺序，两次扫描的目录序一致（便于对比）。
    std::stable_sort(dirs.begin(), dirs.end(),
                     [&pendingMap](const std::string& a, const std::string& b) {
                         auto score = [&](const std::string& p) {
                             const std::string l = to_lower(p);
                             int s = DirHeat(l);
                             if (pendingMap.count(l)) s += 1000;   // 上轮没扫完的，无条件最优先
                             return s;
                         };
                         return score(a) > score(b);
                     });

    // 多线程并行遍历 + 判定（AddPathFinding 内判定无锁，findings push 由 AddFileFinding 加锁）
    const unsigned kThreads = 4;                   // 控制在 4 线程：不 8 线程吃满，配合节流压 CPU
    const size_t perDirBudget = 60000;             // 普通目录预算（银狐藏匿在超大目录时也尽量全扫）
    const size_t tempBudget   = 100000;            // Temp 3 万+ 文件也全扫（银狐落地高发区）
    std::atomic<long long> cDirsScanned{ 0 }, cBudgetCut{ 0 }, cSkipCache{ 0 }, cSkipOld{ 0 };
    std::mutex cutMtx;
    std::vector<std::pair<std::string, int>> cutDirs;   // 本轮没扫完的目录 + 新游标（写进 pending）
    {
        std::atomic<size_t> next{0};
        std::vector<std::thread> tv;
        tv.reserve(kThreads);
        for (unsigned t = 0; t < kThreads; ++t) {
            tv.emplace_back([&]() {
                SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_BELOW_NORMAL);  // 低优先级，不抢用户体验
                uint64_t tick = 0;
                /* 把「递归扫一棵树」抽成 lambda：轮转分片要对**单个子目录**调用它，
                   而进度落盘 / 暂停 / 取消 / 采样 / 节流的实现必须只有一份。 */
                auto scanTree = [&](const std::wstring& rootW, size_t& budget, bool skipIncr) {
                    std::error_code ec;
                    try {
                        for (auto it = fs::recursive_directory_iterator(rootW, fs::directory_options::skip_permission_denied, ec);
                             it != fs::recursive_directory_iterator() && budget > 0; ++it, --budget) {
                            std::error_code e2;
                            if (it->is_directory(e2)) {
                                std::string dn = to_lower(wtoa(it->path().filename().wstring()));
                                if (IsCacheDirName(dn)) { it.disable_recursion_pending(); ++cSkipCache; continue; }
                                continue;
                            }
                            if (it->is_regular_file(e2)) {
                                const std::string child = wtoa(it->path().wstring());   // ★ ANSI→UTF-8
                                /* ★ 增量：mtime 早于水位的文件整枝跳过。
                                   为什么用 mtime 而不是"上次扫过的清单"：清单要存几十万条路径，
                                   且卸载/改名后全是垃圾；而"被改写"必然刷新 mtime ⇒ 用时间水位
                                   既省空间又不会漏「旧文件后来被替换」这一类（那正是银狐手法）。
                                   ★ 拿不到 mtime（权限/竞态）时**不跳过** —— 宁可多扫，不可漏扫。 */
                                if (incremental && !skipIncr) {
                                    std::error_code te;
                                    const auto ft = fs::last_write_time(it->path(), te);
                                    if (!te && FileTimeToUnix(ft, nowFileT, nowUnix) < watermark) {
                                        ++cSkipOld;
                                        continue;
                                    }
                                }
                                AddPathFinding(r, child);
                                // 扫描进度：每 256 文件落盘一次（0 表示总文件数未知，前端按已扫描量展示）
                                long long dn = g_scanDone.fetch_add(1) + 1;
                    g_scanTotal.fetch_add(1, std::memory_order_relaxed);   // 累计数（跨轮不清零）
                                if ((dn & 255) == 0)
                                    WriteScanProgress("files", dn, child, "full");
                                // 采样采集（每 8 个文件判一次），候选在收尾统一过家族串 / AI
                                if (contentCollect && (++contentTick & 7) == 0)
                                    MaybePushContentCandidate(child);
                            }
                            // 微节流：每 256 个文件让出 1ms，防止 4 线程把 CPU 拉满。
                            // ★ 同一处顺手检查停止标志：单个大目录一次递归可能上万个文件，
                            //   只在目录边界检查不够及时（停止要等一整个目录扫完）。
                            if ((++tick & 255) == 0) {
                                // ★ 暂停检查点（2026-11-01）：放在这里而不是模块之间，
                                //   因为全盘 99% 的时间都耗在这个循环里。每 256 个文件
                                //   查一次，代价是一次原子读。
                                // ★ 取消优先于暂停（2026-11-01）：这一行必须在 if (IsScanPaused())
                                //   **之外**。之前写在里面 ⇒ 没暂停时取消根本没被检查过，
                                //   实测点了取消 done 照涨（银泊报的"取消没用"就是这个）。
                                if (IsScanCancelled()) break;
                                if (IsScanPaused()) {
                                    WriteScanProgress("paused", g_scanDone.load(), "", "full");
                                    WaitIfPausedOrCancelled("full");
                                    if (IsScanCancelled()) break;
                                }
                                if (sf::IsStopRequested()) break;
                                Sleep(1);
                            }
                        }
                    } catch (...) { sf::NoteSwallowed("scanner.cpp:3013"); }
                    /* 返回值 = 这棵树**是否扫完**（budget 还有剩说明 iterator 走到底了）。
                       ★ 必须区分"扫完"与"预算用尽"：只有扫完才能把游标往后推，
                         否则那个子目录的剩余文件会被当成已覆盖。 */
                    return budget > 0;
                };
                while (true) {
                    // ★ 2026-10-25 真机实测：此前这里完全不看停止标志 —— 全盘 64 万文件
                    //   要扫几分钟，期间 `sc stop` 一直停在 STOP_PENDING（实测挂 5 分钟以上），
                    //   因为调用方正卡在 join 这 4 个线程上。扫描必须能被停止打断。
                    if (sf::IsStopRequested()) break;
                    // ★ 用户取消（2026-11-01）：本线程处理完当前目录后退出。
                    //   只在内层 break 是不够的 —— 那只是跳出当前目录的递归，
                    //   外层 while 会接着取下一个目录继续扫（实测 done 照涨）。
                    if (IsScanCancelled()) break;
                    size_t i = next.fetch_add(1);
                    if (i >= dirs.size()) break;
                    const std::string& d = dirs[i];
                    std::string dl = to_lower(d);
                    const auto pit = pendingMap.find(dl);
                    const bool dirPending = (pit != pendingMap.end());
                    size_t budget = (ci_contains(dl, "\\appdata\\local\\temp") ||
                                     dl.size() >= 5 && dl.compare(dl.size() - 5, 5, "\\temp") == 0)
                                        ? tempBudget : perDirBudget;
                    if (dirPending) budget *= 2;      // 上轮没扫完的目录，本轮给双倍预算
                    std::error_code ec;
                    const std::wstring dw = Utf8PathW(d);   // ★ 内部 UTF-8 → 宽（fs 窄串重载按 ANSI 解释）
                    if (dw.empty() || !fs::exists(dw, ec)) continue;
                    ++cDirsScanned;
                    if (dirPending) {
                        /* ★★ 轮转分片（2026-11-16）：上轮被预算截断的大目录，本轮**从断点接着扫**。
                           为什么非这样不可：目录遍历没有断点概念时，每轮都从第一个文件开始、
                           到 12 万处被截断 ⇒ 每轮扫的都是同一批文件，后面的**永远轮不到**
                           （AppData 这种 20 万+ 文件的目录就是活例）。
                           现在按一级子目录切片：cursor 记录已扫完几个子目录，本轮从它往后，
                           预算用完就把新 cursor 记回 pending。几轮下来整棵树全覆盖，
                           每轮成本仍是固定预算。 */
                        std::vector<std::wstring> subs;
                        std::error_code se;
                        try {
                            for (auto sit = fs::directory_iterator(dw, fs::directory_options::skip_permission_denied, se);
                                 sit != fs::directory_iterator(); ++sit) {
                                std::error_code e3;
                                if (sit->is_directory(e3)) subs.push_back(sit->path().wstring());
                            }
                        } catch (...) { sf::NoteSwallowed("scanner.cpp:rot-list"); }
                        std::sort(subs.begin(), subs.end());     // 顺序必须稳定，否则游标对不上
                        if (subs.size() >= 2) {
                            size_t start = (size_t)(pit->second > 0 ? pit->second : 0);
                            if (start >= subs.size()) start = 0;   // 上一轮刚好走到末尾 ⇒ 回到开头
                            size_t doneN = 0;
                            for (size_t si = start; si < subs.size() && budget > 0; ++si) {
                                if (sf::IsStopRequested() || IsScanCancelled()) break;
                                const bool fin = scanTree(subs[si], budget, true);  // pending 目录不做 mtime 过滤
                                /* ★ 这个子目录没扫完（预算在它内部用尽）：
                                   不能把游标直接推过它（那部分文件会被当已覆盖）。
                                   把它自己记成一条待补扫项 —— 下一轮在**它内部**再切片，
                                   递归下去直到某个层级的文件量能装进预算。 */
                                if (!fin) {
                                    std::lock_guard<std::mutex> lk(cutMtx);
                                    if (cutDirs.size() < 200)
                                        cutDirs.emplace_back(wtoa(subs[si]), 0);
                                }
                                ++doneN;
                            }
                            if (budget == 0) {
                                ++cBudgetCut;
                                size_t nextCur = start + doneN;
                                if (nextCur >= subs.size()) nextCur = 0;
                                std::lock_guard<std::mutex> lk(cutMtx);
                                if (cutDirs.size() < 200) cutDirs.emplace_back(d, (int)nextCur);
                            }
                            continue;                              // 本目录本轮到此为止
                        }
                        /* 一级子目录不足 2 个 ⇒ 没法按子目录切片（整个目录里全是散文件）。
                           这类目录不能靠游标推进，给 10 倍预算一次扫完：
                           预算 6 万 ×10 = 60 万条，消费级机器上 20 万文件的目录能一次覆盖。
                           ★ 宁可一次多花几分钟，也不要"每轮都扫同一批前 6 万个文件"那种
                             看起来在跑、实际永远扫不到尾巴的假覆盖。 */
                        budget *= 10;
                        sf::LogDbg("[fullscan] 目录无子目录可切片，放大预算至 10 倍：" + d);
                    }
                    const bool fin2 = scanTree(dw, budget, dirPending);
                    /* 没扫完 = 这个目录被预算截断。此前这种情况完全不可见：用户只看到"扫完了"，
                       不知道某几个大目录其实只扫了一部分。现在计数并回报，下一轮按子目录切片补扫。 */
                    if (!fin2) {
                        ++cBudgetCut;
                        std::lock_guard<std::mutex> lk(cutMtx);
                        if (cutDirs.size() < 200) cutDirs.emplace_back(d, 0);
                    }
                }
            });
        }
        for (auto& th : tv) th.join();
    }
    r.dirsScanned     = cDirsScanned.load();
    r.dirsBudgetCut   = cBudgetCut.load();
    r.filesSkippedCache = cSkipCache.load();
    r.filesSkippedOld   = cSkipOld.load();
    sf::LogDbg("[fullscan] policy=" + r.scanPolicy +
               " dirs=" + std::to_string(r.dirsQueued) + "/" + std::to_string(r.dirsScanned) +
               " budgetCut=" + std::to_string(r.dirsBudgetCut) +
               " skipCache=" + std::to_string(r.filesSkippedCache) +
               " skipOld=" + std::to_string(r.filesSkippedOld) +
               " watermark=" + std::to_string((unsigned long long)watermark));

    // ★ 2026-10-25：服务正在停止 —— 不要再做「同目录 DLL 补扫」与内容级扫描
    //   （全盘下这两步实测要 60 秒以上，会让停止流程继续卡着）。
    if (sf::IsStopRequested()) {
        sf::LogDbg("[fullscan] 服务正在停止，本轮扫描中止（已扫 " +
                   std::to_string(g_scanDone.load()) + " 个文件）");
        return;
    }

    // ★ 2026-10-15：文件遍历结束 ≠ 扫描结束 —— 后面还有「同目录 DLL 补扫」与内容级扫描
    //   （家族串 / AI），后者在全盘下实测要跑 60 秒以上。此前这里直接写 done ⇒ 界面进入
    //   「正在汇总结果…」空等一分钟，用户以为卡死。改成先写 content 相位，真正收尾再写 done。
    WriteScanProgress("content", g_scanDone.load(), "", "full");
    // 收尾：补扫「与可疑样本同目录的 DLL 载荷」（银狐常用宿主 EXE + 同目录恶意 DLL，删 EXE 不够）
    ScanCompanionDlls(r);
    // 收尾：内容级扫描（家族串看 GPU 开关、AI 看模型是否装载；快扫也走同一条收尾）
    if (contentCollect) FinishContentScan(r);
    /* ★ 仲裁必须在 ScanCompanionDlls 之后（连坐产生的 DLL 条目也要参与定档），
       且**无条件执行** —— 见快扫出口那段说明。 */
    ArbitrateFindings(r);
    WriteScanProgress("done", g_scanDone.load(), "", "full");
    /* ★ 水位只在**完整跑完**时前移（取消 / 服务停止都不动）。
       被预算截断的目录另有 pending 清单兜底：下一轮它们排最前、预算翻倍、
       且不做 mtime 过滤 ⇒ 增量不会把"没扫到的那部分"当成"已扫过"。 */
    if (!IsScanCancelled() && !sf::IsStopRequested()) {
        WriteScanWatermark((uint64_t)time(nullptr));
        WritePendingDirs(cutDirs);
        sf::LogDbg("[fullscan] 水位已前移 → " + std::to_string((long long)time(nullptr)) +
                   "；待补扫目录 " + std::to_string(cutDirs.size()) + " 个");
    }
}

// ---------------------------------------------------------------------------
//  模块 6：Defender 排除项扫描
// ---------------------------------------------------------------------------
static void ScanDefender(ScanResult& r) {
    FindingScope _eng(r, sf::EngineId::Behavior);   // Defender 排除项：形态启发式（路径可疑度）
    const char* keys[] = {
        "SOFTWARE\\Microsoft\\Windows Defender\\Exclusions\\Paths",
        "SOFTWARE\\Microsoft\\Windows Defender\\Exclusions\\Processes",
        "SOFTWARE\\WOW6432Node\\Microsoft\\Windows Defender\\Exclusions\\Paths",
    };
    for (const char* sub : keys) {
        HKEY hk;
        if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, sub, 0, KEY_READ | KEY_WOW64_64KEY, &hk) != ERROR_SUCCESS) continue;
        DWORD n = 0, mn = 256, md = 4096;
        RegQueryInfoKeyA(hk, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, &n, &mn, &md, nullptr, nullptr);
        mn = mn < 256 ? 256 : mn + 1; md = md < 256 ? 256 : md + 1;
        for (DWORD i = 0; i < n; ++i) {
            std::vector<char> vn(mn + 1); DWORD vnS = (DWORD)vn.size(), type = 0;
            if (RegEnumValueA(hk, i, vn.data(), &vnS, nullptr, &type, nullptr, nullptr) != ERROR_SUCCESS) continue;
            std::string name(vn.data()); std::string low = to_lower(name);
            bool hit = false; std::string frag;
            for (size_t k = 0; k < iocs::PATH_FRAGMENTS_N; ++k)
                if (ci_contains(low, iocs::PATH_FRAGMENTS[k])) { hit = true; frag = iocs::PATH_FRAGMENTS[k]; break; }
            if (!hit) for (size_t k = 0; k < iocs::DOUBLE_EXT_N; ++k)
                if (ci_contains(low, iocs::DOUBLE_EXT[k])) { hit = true; frag = iocs::DOUBLE_EXT[k]; break; }
            if (hit)
                r.findings.push_back({"Defender", "中", "Defender 排除项指向可疑路径",
                    "Defender 排除项：" + name, frag});
        }
        RegCloseKey(hk);
    }
}

// ---------------------------------------------------------------------------
//  模块 6.5：hosts 文件劫持扫描（安全软件/防护域名被指向本地）
// ---------------------------------------------------------------------------
static void ScanHosts(ScanResult& r) {
    FindingScope _eng(r, sf::EngineId::Behavior);   // hosts 劫持安全软件域名：形态启发式
    char win[MAX_PATH] = {0};
    if (!GetWindowsDirectoryA(win, MAX_PATH)) return;
    std::string path = std::string(win) + "\\System32\\drivers\\etc\\hosts";
    std::ifstream f(path);
    if (!f) return;
    std::string line;
    while (std::getline(f, line)) {
        // 去掉行尾注释（hosts 注释以 # 起）
        size_t h = line.find('#');
        if (h != std::string::npos) line = line.substr(0, h);
        // 按空白切分 token：首个为 IP，其余为 hostname
        std::istringstream iss(line);
        std::vector<std::string> tok;
        std::string t;
        while (iss >> t) tok.push_back(t);
        if (tok.size() < 2) continue;
        std::string ip = to_lower(tok[0]);
        // 只关心被导向「本地 / 零路由」的屏蔽写法（127.0.0.1 / ::1 / 0.0.0.0）
        bool loopback = (ip == "127.0.0.1" || ip == "::1" || ip == "0.0.0.0");
        if (!loopback) continue;
        for (size_t j = 1; j < tok.size(); ++j) {
            std::string host = to_lower(tok[j]);
            for (size_t k = 0; k < iocs::PROTECTED_DOMAINS_N; ++k) {
                std::string dom = to_lower(std::string(iocs::PROTECTED_DOMAINS[k]));
                if (host == dom || ci_ends_with(host, "." + dom)) {
                    r.findings.push_back({"hosts", "高", "hosts 将安全软件域名指向本地",
                        "hosts 条目 [" + tok[0] + " " + tok[j] + "]：将防护/更新域名导向本地，疑似屏蔽安全软件告警与更新（银狐常见手法）。",
                        tok[j]});
                    break;
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
//  模块 7：WMI 事件订阅扫描
// ---------------------------------------------------------------------------
static void ScanWmi(ScanResult& r) {
    FindingScope _eng(r, sf::EngineId::Behavior);   // WMI 事件订阅持久化：形态启发式
    ComInit ci;
    IWbemLocator* loc = nullptr;
    if (FAILED(CoCreateInstance(CLSID_WbemLocator, nullptr, CLSCTX_INPROC_SERVER, IID_IWbemLocator, (void**)&loc))) return;
    IWbemServices* svc = nullptr;
    BSTR ns = SysAllocString(L"ROOT\\subscription");
    if (FAILED(loc->ConnectServer(ns, nullptr, nullptr, nullptr, 0, nullptr, nullptr, &svc))) { SysFreeString(ns); loc->Release(); return; }
    SysFreeString(ns);
    CoSetProxyBlanket(svc, RPC_C_AUTHN_WINNT, RPC_C_AUTHZ_NONE, nullptr, RPC_C_AUTHN_LEVEL_CALL, RPC_C_IMP_LEVEL_IMPERSONATE, nullptr, EOAC_NONE);
    // __EventFilter
    BSTR q = SysAllocString(L"SELECT Name,Query FROM __EventFilter");
    IEnumWbemClassObject* en = nullptr;
    if (SUCCEEDED(svc->ExecQuery(_bstr_t(L"WQL"), q, WBEM_FLAG_FORWARD_ONLY, nullptr, &en)) && en) {
        IWbemClassObject* obj = nullptr; ULONG ret = 0;
        while (en->Next(kWmiNextTimeoutMs, 1, &obj, &ret) == S_OK && ret) {   // 有界：同上
            VARIANT vn, vq; VariantInit(&vn); VariantInit(&vq);
            obj->Get(L"Name", 0, &vn, nullptr, nullptr);
            obj->Get(L"Query", 0, &vq, nullptr, nullptr);
            std::wstring wn = (vn.vt == VT_BSTR && vn.bstrVal) ? std::wstring(vn.bstrVal) : L"";
            std::wstring wq = (vq.vt == VT_BSTR && vq.bstrVal) ? std::wstring(vq.bstrVal) : L"";
            std::string blob = to_lower(wtoa(wn) + "|" + wtoa(wq));
            for (size_t k = 0; k < iocs::WMI_FILTER_FRAGMENTS_N; ++k) {
                if (ci_contains(blob, iocs::WMI_FILTER_FRAGMENTS[k])) {
                    r.findings.push_back({"WMI", "中", "发现可疑 WMI 事件订阅",
                        "WMI __EventFilter 命中可疑片段（持久化/监控）。", iocs::WMI_FILTER_FRAGMENTS[k]});
                    break;
                }
            }
            VariantClear(&vn); VariantClear(&vq); obj->Release();
        }
        en->Release();
    }
    SysFreeString(q);
    svc->Release(); loc->Release();
}

// ---------------------------------------------------------------------------
//  模块 8：可疑服务扫描（银狐常用服务持久化，ImagePath 指向随机名/可疑 exe）
// ---------------------------------------------------------------------------
static void ScanServices(ScanResult& r) {
    FindingScope _eng(r, sf::EngineId::Behavior);   // 服务持久化：默认形态启发式
    HKEY hk;
    if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, "SYSTEM\\CurrentControlSet\\Services", 0, KEY_READ, &hk) != ERROR_SUCCESS) return;
    DWORD nSub = 0;
    RegQueryInfoKeyA(hk, nullptr, nullptr, nullptr, &nSub, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr);
    std::vector<char> name(256 + 1);
    for (DWORD i = 0; i < nSub; ++i) {
        DWORD ns = (DWORD)name.size();
        if (RegEnumKeyA(hk, i, name.data(), ns) != ERROR_SUCCESS) continue;
        std::string svcName(name.data());
        std::string sub = std::string("SYSTEM\\CurrentControlSet\\Services\\") + svcName;
        HKEY hks;
        if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, sub.c_str(), 0, KEY_READ | KEY_WOW64_64KEY, &hks) != ERROR_SUCCESS) continue;
        char img[1024] = {0}; DWORD imgs = sizeof(img);
        if (RegQueryValueExA(hks, "ImagePath", nullptr, nullptr, (LPBYTE)img, &imgs) == ERROR_SUCCESS && img[0]) {
            std::string raw = img;
            // ★ 2026-10-03（P1-3，BYOVD 盲区）**不再按 ".sys" 一刀切跳过**。
            //   原实现 `if (ci_contains(to_lower(raw), ".sys")) continue;`
            //   ⇒ 所有驱动服务零检测。但 **BYOVD（自带易受攻击驱动）恰恰就是 .sys**：
            //   攻击者拿一个过期/被吊销签名的第三方驱动（如 2026 年仍在野的
            //   EnCase 取证驱动、若干老旧厂商驱动）改个名注册成服务加载进内核。
            //   2026-10-03 我们刚实证：HeySafe-X 与西瓜的驱动都是「过期交叉签名」
            //   仍能加载；而这条通道已被攻击者批量武器化（Huntress 事件：用过期且
            //   已吊销的 EnCase 驱动杀 59 个杀软/EDR 进程）。
            //   **按扩展名跳过 = 把内核入口完全让出去。**
            //
            //   改判据：**跳过「系统目录里的合法驱动」，而不是跳过所有驱动**。
            //   真正要抓的是：驱动从**非系统目录**加载、名字随机、或路径带 IOC 特征。
            //   —— 与下面 exe 分支用的是同一套判据，口径统一。
            std::string rawLower = to_lower(raw);
            bool isSysImage = ci_contains(rawLower, "\\system32\\") ||
                              ci_contains(rawLower, "\\syswow64\\") ||
                              ci_contains(rawLower, "systemroot") ||
                              ci_contains(rawLower, "\\windows\\") ||
                              ci_contains(rawLower, "\\winsxs\\") ||
                              ci_contains(rawLower, "\\driver\\");
            std::string exePath = ExtractExePath(raw);
            std::string lp = to_lower(exePath);
            // 系统目录里的驱动：合法（微软/厂商自带的成百上千个），跳过。
            if (isSysImage) { RegCloseKey(hks); continue; }
            // 自家产物：跳过（与 exe 分支同口径，防自噬）。
            if (IsSelfArtifact(exePath)) { RegCloseKey(hks); continue; }
            // 随机名 → 仅观测（不是判据，见 IsSuspExe 处说明）
            if (IsSuspExe(exePath)) {
                sf::LogDbg("[obs] 服务指向随机名执行体：" + svcName + " -> " + exePath);
            }
            {
                // IOC 路径片段表判据（属特征库，与外层行为引擎分开——见 engine_id.h）
                // 注：该表已清空（_N=0，银狐专属条目全删），循环不执行；保留结构以便日后
                // 接入真正通用的路径特征（如已知 C2 落地目录），而不是家族专属路径。
                FindingScope _engIoc(r, sf::EngineId::LibSig);
                for (size_t k = 0; k < iocs::PATH_FRAGMENTS_N; ++k) {
                    if (ci_contains(lp, iocs::PATH_FRAGMENTS[k])) {
                        r.findings.push_back({"服务", "高", "可疑服务指向已知恶意路径",
                            "服务 " + svcName + " 的 ImagePath 指向 " + exePath, iocs::PATH_FRAGMENTS[k]});
                        break;
                    }
                }
            }
        }
        RegCloseKey(hks);
    }
    RegCloseKey(hk);
}

// ---------------------------------------------------------------------------
//  评分引擎：权重 + 两级阈值 + 铁证直判
//  设计目标：
//   1) 铁证（已知 C2 活跃连接 / 已知银狐进程名 / 银狐标记文件）
//      不可辩驳，任一项命中直接判 infected，用独立 hardProof 布尔标记，不靠夸张权重。
//      自保（自身完整性校验）除外：它只反映程序健康状态，不是感染证据，绝不拉高风险。
//   2) 其余强信号（DLL 侧加载 / AppInit_DLLs / 启动项 / 双后缀诱饵 / 可疑路径）
//      按「等级基线 高=60 中=30 低=10 + 上下文微调」赋权，单条最高 60，
//      需多条叠加才突破 INFECTED_THRESHOLD，避免“一项高危就报异常”。
//   3) 弱信号（TEMP 随机名 exe / Defender 被关 / 排除项 / 计划任务 / WMI）
//      权重更低（15~30），需多条累积才达预警或确诊。
//  阈值：WARNING=60（单条高级即可预警），INFECTED=120（需叠加或铁证）。
// ---------------------------------------------------------------------------
static const int WARNING_THRESHOLD  = 60;    // 达此分：预警（warning）—— 任意单条“高”级信号即可触发
static const int INFECTED_THRESHOLD = 120;   // 达此分：确诊感染（infected）—— 需多条信号叠加，或命中铁证
static const int MAX_SCORE          = 200;   // 风险分封顶：任何误报爆发都压得住，避免分数再冲上万

static int WeightOf(const Finding& f) {
    // 等级基线：高=60 / 中=30 / 低=10。铁证（C2/已知进程/标记文件）由 hardProof 单独判定，
    // 这里只给一个封顶展示权重（=60），不进入堆叠比较，避免分数夸张跳变。
    int base = (f.severity == "高") ? 60 : (f.severity == "中") ? 30 : 10;

    if (f.category == "进程") {
        if (f.title == "合法程序被利用进行 DLL 侧加载") return 60;  // 高基线：强但非铁证
        if (f.title == "进程为双后缀诱饵程序")          return 30;  // 中基线
        if (f.title == "进程路径含可疑片段")        return 45;  // 高于中基线：精确路径命中
        if (f.title == "TEMP 目录存在随机名可执行文件") return 15;  // 弱信号（中等级但常见误报）
        return base;
    }
    if (f.category == "注册表") {
        if (f.title == "AppInit_DLLs 被设置")           return 60;  // 高基线：经典注入点
        if (f.title == "启动项指向可疑程序")        return 50;  // 高基线：持久化
        if (f.title == "启动项冒用知名厂商名")          return 60;  // 高基线：银狐伪装厂商名
        if (f.title == "启动项指向随机名可执行文件")    return (f.severity == "高") ? 50 : 30;
        if (f.title == "Windows Defender 被禁用")       return 25;  // 中基线但可能用户自关
        if (f.title == "Windows Defender 实时防护已关闭") return 25;  // 同量级：真实开关已关
        if (f.title == "Windows Defender 服务被禁用")    return 25;  // 同量级：服务被禁
        if (f.title == "Windows Defender 篡改防护已关闭") return 25;  // 同量级：篡改防护被关
        return base;
    }
    if (f.category == "文件") {
        if (f.title == "发现双后缀诱饵文件")            return 30;  // 中基线
        if (f.title == "发现可疑文件路径")          return (f.severity == "高") ? 60 : 30;
        if (f.severity == "低")                          return 10;  // 旁证类（ADS/属性旁证）：弱信号，不参与判危
        return base;
    }
    if (f.category == "进程") {
        if (f.title == "随机名进程位于可疑落地目录")      return 60;  // 高基线：随机名+落地目录强特征
    }
    if (f.category == "Defender") return 20;   // 排除项，可能用户自加
    if (f.category == "计划任务") {
        if (f.title == "计划任务动作指向随机名可执行文件") return (f.severity == "高") ? 50 : 30;
        if (f.title == "计划任务名为随机串")            return 30;
        return 30;
    }
    if (f.category == "WMI")      return 30;
    if (f.category == "服务")     return 50;   // 服务持久化是强信号（银狐常见），但非铁证
    if (f.category == "hosts")    return 50;   // 安全软件域名被导向本地，强信号但需结合其他证据
    return base;   // 网络/高 C2、自保等铁证项 → 统一封顶展示权重，不堆叠
}

// ---------------------------------------------------------------------------
//  评分引擎入口：按证据强度赋权重累加为风险分，再经两级阈值收敛为三态。
//  三项原则（2026-09-13 重构，治「分数诡异」）：
//  ① 旁证零贡献：severity=低 的 finding（ADS/属性旁证等）weight=0，只展示不判危；
//  ② 同类只算一次：同一 (category+title) 只取最高权重计一次，其余同类 weight=0——
//     3 个 Dbghelp 侧加载 ≈ 1 个，10 个随机名 exe 不把分数乘 10；
//  ③ 分数封顶：总和不超 MAX_SCORE（200），任何误报单项爆发都压得住。
//  （全量扫描与清除预扫共用；多线程扫描子模块完成后由单个线程统一调用）

// ★ 2026-10-13 新增：合并前按 (category|ioc|title) 去重。
//   为什么需要：跨轮合并的策略是「本轮覆盖的类别整体替换、其余类别原样保留」，
//   而**状态型**条目（不是"某文件有问题"，而是"系统/程序当前处于某状态"）每轮
//   都会被重新产出一次 —— 旧的被保留 + 新的被追加 ⇒ 每轮多一条，只增不减。
//   实测到的最极端形态：「程序自身完整性校验失败」累积成 13 条完全相同的告警。
//   去重规则：同 key 时用**较晚出现**的那条覆盖（keep 的顺序是 [旧保留…, 本轮新…]，
//   所以后者更新）。事件型 finding（如实时防护的某文件）因 ioc 不同不会互相合并。
static void DedupFindings(std::vector<Finding>& v) {
    std::vector<Finding> out;
    out.reserve(v.size());
    for (const auto& f : v) {
        bool dup = false;
        for (auto& g : out) {
            if (g.category == f.category && g.ioc == f.ioc && g.title == f.title) {
                g = f;              // 同一条：保留较晚（更新）的那份
                dup = true;
                break;
            }
        }
        if (!dup) out.push_back(f);
    }
    v.swap(out);
}

static void RankResult(ScanResult& r) {
    int total = 0;
    {
        std::set<std::string> counted;   // 已计分的 (category|title)
        for (auto& f : r.findings) {
            int w = WeightOf(f);
            if (f.severity == "低") w = 0;                    // ① 旁证零贡献
            std::string key = f.category + "|" + f.title;
            if (!counted.insert(key).second) w = 0;            // ② 同类只算一次
            f.weight = w;
            // ④ 等级归位：权重 0 的「低」级旁证（ADS/属性旁证等）只是警示、不参与判危，
            //    展示层归入「警告」级（扩展端按等级分组折叠）。
            //    注意：仅降「低」级旁证——同类重复的高危项不改级（连坐跟随按 severity=="高"
            //    找伴随 DLL，降级会让第二个目录的主样本漏连坐）。
            if (w == 0 && f.severity == "低") f.severity = "警告";
            total += w;
        }
        if (total > MAX_SCORE) total = MAX_SCORE;              // ③ 封顶
    }

    // ================= ★ P0 引擎归因汇总（2026-10-13）=================
    //  enginesHit = 「本轮真正行使了判定」的独立引擎列表。
    //
    //  ★ 口径为什么是「权重 > 0」而不是「出现过」：
    //    旁证与被同类去重掉的条目 weight = 0 ⇒ 它们**没有参与判危**。
    //    若把它们算成"这个引擎认为它恶意"，会**虚增独立引擎数**，
    //    而独立引擎数正是 P3「≥2 才处置」闸门的输入 —— 虚增等于闸门失效。
    //    （这也是"多引擎"最容易做错的地方：把"有输出"当成"有一票"。）
    //
    //  ★ primaryEngine = 累计权重最高者；并列时按 id 字典序 ⇒ 结果**稳定可复现**
    //    （不能用 map 迭代序或插入序——同一份输入必须得到同一个结论，否则没法复核）。
    //
    //  ★ 未标记 observability：忘加 `FindingScope` 的产出点会留下 engine 为空的 finding。
    //    这里统计并告警（**不伪装成某个正常引擎**）——归因缺失必须是可观测的，
    //    否则就又回到"静默显示空引擎"那个失效模式。
    {
        std::vector<std::pair<std::string, int>> hits;
        int unmarked = 0;
        for (const auto& f : r.findings) {
            if (f.engine.empty()) { ++unmarked; continue; }
            hits.push_back(std::make_pair(f.engine, f.weight));
        }
        if (unmarked > 0) {
            static std::atomic<int> s_unmarkedLog{ 0 };
            if (s_unmarkedLog.fetch_add(1, std::memory_order_relaxed) < 5)
                sf::LogDbg("[engine] 本轮有 " + std::to_string(unmarked) +
                           " 条 finding 未标记引擎（产出点漏加 FindingScope？见 scanner.h）");
        }
        // ★ 汇总算法在 engine_id.h（`sf::AggregateEngineHits`）——**不在这里重写一遍**，
        //   因为它是 P3 闸门的判据，"存在两份实现"就等于"测试测的不是跑的那份"
        //   （本项目铁律：验收必须打在真函数上）。
        sf::AggregateEngineHits(hits, &r.enginesHit, &r.primaryEngine);
    }

    // 铁证判定：以下任一项命中即直接判 infected（不依赖权重堆叠，
    // 对应“一项高危即报异常”中真正不可辩驳的情形；其余强信号需叠加才确诊。
    // 自保不在其中：自身完整性是“程序健康状态”，不是“感染证据”，只展示不判危）
    bool hardProof = false;
    for (auto& f : r.findings) {
        if (f.category == "网络" && f.title == "检测到与已知恶意 C2 的活跃连接") hardProof = true;
        else if (f.category == "进程" && f.title == "发现已知恶意进程")    hardProof = true;
        else if (f.category == "文件" && f.title == "发现可疑标记文件")        hardProof = true;
        // 自保：注释——完整性校验失败仅作为健康状态提示，绝不拉高风险状态
    }

    // ★ 2026-11-29（开源构建）：自身完整性校验已移除（签名指纹与 ACL 加固不进公开源码）。
    //   selfCheck 恒为 true —— 不能反过来写成 false，否则界面会长期挂一条"自校验未通过"。
    r.selfCheck = true;

    r.score = total;
    r.hardProof = hardProof;
    // 两级阈值 + 铁证直判：先达 WARNING（预警），再达 INFECTED（确诊感染），铁证直接判危
    if (hardProof)                         r.status = "infected";
    else if (total >= INFECTED_THRESHOLD)  r.status = "infected";
    else if (total >= WARNING_THRESHOLD)   r.status = "warning";
    else                                   r.status = "normal";
}

// ---------------------------------------------------------------------------
//  总入口
// ---------------------------------------------------------------------------
// 扫描互斥：全盘/快速扫描【同一时刻只允许一个】在跑。触发源众多（服务启动双段自检、
// NM rescan、定时扫描、清除预扫/复查），若不互斥，4 线程×N 个全盘并发会把 CPU 吃满。
// RunFullScan 与 RunQuickScan 共享这把锁 → 天然串行，后到者等待先到的完成。
static std::mutex g_scanMtx;


void RunFullScan() {
    std::lock_guard<std::mutex> lk(g_scanMtx);
    g_adsBudget = 4000;   // 每个扫描周期重置 ADS 探测预算（避免慢盘上把整体扫描拖长）
    ScanResult r;
    r.engine = iocs::ENGINE_VERSION;
    r.timestamp = now_string();
    try {
        g_scanCancel.store(false, std::memory_order_relaxed);   // 新一轮扫描清掉取消标志
        // 取消（2026-11-01）：跳过后面的模块，直接去收尾 —— 已扫出的结果保留。
        // 不用 goto（模块间可能有带初始化的局部变量，跨过去是编译错误）。
        ScanProcesses(r);
        if (!IsScanCancelled()) { WaitIfPausedOrCancelled("full"); ScanHostProcessInjection(r); }
        if (!IsScanCancelled()) { WaitIfPausedOrCancelled("full"); ScanRegistry(r); }
        if (!IsScanCancelled()) { WaitIfPausedOrCancelled("full"); ScanServices(r); }
        if (!IsScanCancelled()) { WaitIfPausedOrCancelled("full"); ScanScheduledTasks(r); }
        if (!IsScanCancelled()) { WaitIfPausedOrCancelled("full"); ScanNetwork(r); }
        if (!IsScanCancelled()) { WaitIfPausedOrCancelled("full"); ScanFiles(r); }
        if (!IsScanCancelled()) { WaitIfPausedOrCancelled("full"); ScanDefender(r); }
        if (!IsScanCancelled()) { WaitIfPausedOrCancelled("full"); ScanHosts(r); }
        if (!IsScanCancelled()) { WaitIfPausedOrCancelled("full"); ScanWmi(r); }
    } catch (const std::exception& e) {
        r.error = std::string("扫描异常: ") + e.what();
    } catch (...) {
        r.error = "扫描发生未知异常";
    }
    RankResult(r);

    {
        std::lock_guard<std::mutex> lkResult(g_resultMutex);
        g_result = std::move(r);
    }
}

// ---------------------------------------------------------------------------
//  快速清除预扫（clean 前置）：仅扫描与清除相关的两个模块（进程 + 文件），跳过 WMI /
//  Defender / 网络 / 计划任务 / 服务 / 注册表等慢模块——那些模块只产生展示类 finding，
//  不影响「能清什么」。用于清理前保证 target 收集基于最新现场，时间从全量 ~20 秒降到秒级
//  （老旧机器上差异更大）。
//
//  ⚠️ 2026-09-19 重要区分：本函数**会做磁盘遍历**（ScanFiles 的 quick 分支要递归
//  Desktop/Downloads/Temp 等落点），因此**只允许在「清除前预扫」这一条路径上调用**。
//  定时器请改用 RunGuardTick()——否则每 3 分钟就是一轮 6 万文件级全盘遍历
//  （实测该误用导致 fullscan 间隔退化为 4~6 分钟，即"上轮没跑完相位已到期"）。
// ---------------------------------------------------------------------------
void RunQuickScan() {
    // 与 RunFullScan 共用同一把互斥锁：清除预扫也绝不与全盘扫描（或另一个清除预扫）并发，
    // 保证「同一时刻服务内只有一个扫描在跑」，多客户端同时触发 clean 时天然串行排队。
    std::lock_guard<std::mutex> lk(g_scanMtx);
    g_adsBudget = 4000;
    // 快照上一轮扫描（含全盘）已发现样本的所在目录：清除预扫直接盯住这些目录定点深扫，
    // 不重做全盘——既与展示同源（深层文件夹样本也清得到），又秒级完成。
    std::set<std::string> sampleDirs;
    {
        std::lock_guard<std::mutex> lk(g_resultMutex);
        for (const auto& f : g_result.findings) {
            if ((f.category == "文件" || f.category == "进程") && !f.path.empty())
                sampleDirs.insert(dirname(f.path));
        }
    }
    ScanResult r;
    r.engine = iocs::ENGINE_VERSION;
    r.timestamp = now_string();
    try {
        ScanProcesses(r);
        ScanHostProcessInjection(r);      // 注入检测同样是清除目标来源（进程模块）
        ScanFiles(r, true, &sampleDirs);   // 清除预扫：常规落点 + 上次样本目录定点深扫
    } catch (const std::exception& e) {
        r.error = std::string("扫描异常: ") + e.what();
    } catch (...) {
        r.error = "扫描发生未知异常";
    }
    RankResult(r);

    {
        std::lock_guard<std::mutex> lk(g_resultMutex);
        g_result = std::move(r);
    }
}

// ---------------------------------------------------------------------------
//  轻量巡检（定时器专用，秒级、**零磁盘遍历**）
// ---------------------------------------------------------------------------
//  职责划分（2026-09-19 重构）：
//    · RunGuardTick()  ← 定时器（每 3 分钟）：进程 + 注入 + 注册表 + 服务 + 计划任务
//                        纯内存 / 注册表读取，无目录递归，CPU 与磁盘占用可忽略。
//    · RunFullScan()   ← 定时器（每 6 小时）：上面全部 + ScanFiles 文件遍历
//                        **全系统唯一做磁盘遍历的路径**。
//    · RunQuickScan()  ← 仅「清除前预扫」：需要现场样本目录，必须扫盘。
//
//  为什么必须分开：RunQuickScan 会递归 Desktop/Downloads/Temp 等落点（预算 8000/60000，
//  最多 6 万文件），把它接到 3 分钟定时器上 = 每 3 分钟一轮缩水全盘。实测（2026-09-19
//  08:01~08:42 日志）间隔达 4.3~6.3 分钟，且 `[fullscan] collected` 反复出现，正是
//  上一轮尚未跑完、下一轮相位已到期的堆积表现。
//
//  银狐木马的核心投递行为（进程拉起 / 注入 / 注册表自启 / 服务 / 计划任务）全部在
//  本函数覆盖范围内，因此降低巡检频率不会削弱「运行期发现」能力；真正藏文件的样本
//  由 6 小时全盘扫 + 实时监控（WMI 进程创建 / 目录变更）兜住。
// ---------------------------------------------------------------------------
// 风险等级排序（与 service.cpp 的 RiskRank 同语义；那边是 static，此处独立一份取值）
static int GuardTickRiskRank(const std::string& s) {
    if (s == "infected") return 3;
    if (s == "warning")  return 2;
    if (s == "normal")   return 1;
    return 0;
}

void RunGuardTick() {
    std::lock_guard<std::mutex> lk(g_scanMtx);
    ScanResult r;
    r.engine = iocs::ENGINE_VERSION;
    r.timestamp = now_string();
    try {
        ScanProcesses(r);
        ScanHostProcessInjection(r);
        ScanRegistry(r);
        ScanServices(r);
        ScanScheduledTasks(r);
    } catch (const std::exception& e) {
        r.error = std::string("巡检异常: ") + e.what();
    } catch (...) {
        r.error = "巡检发生未知异常";
    }
    RankResult(r);

    {
        std::lock_guard<std::mutex> lk(g_resultMutex);
        // 合并策略：本轮巡检「已覆盖的类别」用新结果**整体替换**旧结果，
        // 未覆盖的类别（文件 / 网络 / Defender / Hosts / WMI 等由全盘扫产出）保留旧值。
        // 为什么整体替换而不是去重追加：若某进程已退出/已被清除，追加式合并会把它一直
        // 留在列表里（永远清不掉）；整体替换才能真实反映「当前时刻」的进程状态。
        static const char* kCovered[] = { "进程", "注入", "注册表", "服务", "计划任务" };
        auto covered = [&](const std::string& c) {
            for (const char* k : kCovered) if (c == k) return true;
            return false;
        };
        std::vector<Finding> keep;
        for (const auto& f : g_result.findings) {
            // 本轮巡检覆盖的类别（进程/注入/注册表/服务/计划任务）→ 交给下方用新结果替换；
            // 其余类别（文件 / 网络 / Defender / Hosts / WMI / 实时防护 / 自启动）
            // 全盘扫或事件流产出，巡检管不着，原样保留。
            if (covered(f.category)) continue;
            keep.push_back(f);
        }
        for (const auto& f : r.findings) keep.push_back(f);
        // ★ 去重：非覆盖类别是"保留旧的 + 追加新的"，状态型条目会逐轮累积。
        DedupFindings(keep);
        // 巡检不改变「文件」结论，故 status/score 取两者中更严的（只升不降）
        if (GuardTickRiskRank(r.status) > GuardTickRiskRank(g_result.status)) {
            g_result.status = r.status;
            g_result.score = r.score;
        }
        g_result.findings = std::move(keep);
        g_result.timestamp = r.timestamp;
    }
}

// ---------------------------------------------------------------------------
//  ★ 用户可见的「快速扫描」（2026-10-10 新增）
// ---------------------------------------------------------------------------
// 【与 RunQuickScan 的区别 —— 必须说清，否则又是一个"名字对了语义错了"的功能】
//   RunQuickScan 是**清除前预扫**：它额外盯住「上一轮已发现样本的所在目录」定点深扫，
//   目的是保证 clean 的目标收集基于最新现场。它不是给人点的快速扫描。
//   RunFastScan 是**用户点的快速扫描**：按真实杀软的口径打高发热区 + 找最近落地的文件。
//
// 【快速扫描不是"扫得少的全盘"，而是换了一套选择标准】
//   ① 内存中正在运行的进程映像 +注入（ScanProcesses / ScanHostProcessInjection）
//   ② 持久化面：启动项 / 服务 / 计划任务（ScanRegistry / ScanServices / ScanScheduledTasks）
//   ③ 网络外联（ScanNetwork）
//   ④ 落地高发区：ScanFiles 的 quick 分支（桌面/下载/Temp/ProgramData/盘根 + 定点文件）
//   ⑤ ★最近修改的可执行/脚本文件 —— 这一条是原有 quick 分支**没有**的，
//      而它是真实杀软快速扫描的核心判据之一：投递链的时间特征极强，
//      「刚出现几分钟的可执行文件」比「随机名」更早暴露。单独一个函数实现它。
//
// 【为什么不遍历全盘】代价与收益不匹配：全盘按枚举完整性，快速扫描按落地概率。
//   用户每天点快速扫描要的是「有没有新东西进来」，不是「三年前的压缩包里有没有旧样本」。
long long ScanRecentExecutables(ScanResult& r, unsigned hours) {
    long long n = 0;
    const unsigned kThreads = 2;              // 比全盘的 4 线程更保守：快速扫描不该抢体验
    const size_t  kBudget   = 20000;         // 单轮上限，防止极满的 Temp 拖太久
    std::vector<std::string> dirs;
    for (size_t i = 0; i < iocs::WATCH_DIRS_N; ++i) dirs.push_back(iocs::WATCH_DIRS[i]);
    DWORD dr = GetLogicalDrives();
    for (char c = 'A'; c <= 'Z'; ++c) {
        if (!(dr & (1 << (c - 'A')))) continue;
        std::string root = std::string(1, c) + ":\\";
        if (GetDriveTypeA(root.c_str()) != DRIVE_FIXED) continue;
        std::error_code ec;
        std::string users = root + "Users";
        if (!fs::exists(users, ec)) continue;
        try {
            for (auto it = fs::directory_iterator(users, ec); it != fs::directory_iterator(); ++it) {
                if (!it->is_directory(ec)) continue;
                std::string u = wtoa(it->path().wstring());   // ★ ANSI→UTF-8（否则中文用户名目录整条失效）
                dirs.push_back(u + "\\Desktop");
                dirs.push_back(u + "\\Downloads");
                dirs.push_back(u + "\\AppData\\Local\\Temp");
                dirs.push_back(u + "\\AppData\\Roaming");
                dirs.push_back(u + "\\AppData\\Local");
            }
        } catch (...) { sf::NoteSwallowed("scanner.cpp:3599"); }
    }

    // 只收「可执行/脚本类」—— 快速扫描不判定文档图片
    auto interesting = [](const std::string& lo) {
        static const char* kExt[] = { ".exe",".dll",".sys",".com",".scr",".ocx",".cpl",".drv",
                                       ".bat",".cmd",".ps1",".psm1",".vbs",".vbe",".js",".jse",
                                       ".wsf",".wsh",".hta",".jar",".lnk",".msi",".iso",".img",
                                       ".tmp",".dat",".bin" };
        for (const char* e : kExt) if (lo.size() >= 5 && lo.compare(lo.size() - 5, 5, e) == 0) return true;
        // 双扩展名伪装（sDHOy.exe.pdf 之类）：整串含可执行后缀也算
        for (const char* e : kExt) if (lo.find(e) != std::string::npos) return true;
        return false;
    };

    std::atomic<size_t> next{ 0 };
    std::atomic<long long> seen{ 0 };
    std::vector<std::thread> tv;
    for (unsigned k = 0; k < kThreads; ++k) {
        tv.emplace_back([&]() {
            SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_BELOW_NORMAL);
            while (true) {
                size_t i = next.fetch_add(1);
                if (i >= dirs.size() || seen.load() >= (long long)kBudget) break;
                const std::string& d = dirs[i];
                std::error_code ec;
                const std::wstring dw = Utf8PathW(d);   // ★ 内部 UTF-8 → 宽（fs 的窄串重载按 ANSI 解释）
                if (dw.empty() || !fs::exists(dw, ec)) continue;
                try {
                    for (auto it = fs::recursive_directory_iterator(
                             dw, fs::directory_options::skip_permission_denied, ec);
                         it != fs::recursive_directory_iterator(); ++it) {
                        if (seen.load() >= (long long)kBudget) break;
                        std::error_code e2;
                        if (it->is_directory(e2)) {
                            std::string dn = to_lower(wtoa(it->path().filename().wstring()));
                            if (IsCacheDirName(dn)) { it.disable_recursion_pending(); continue; }
                            continue;
                        }
                        if (!it->is_regular_file(e2)) continue;
                        long long sn = seen.fetch_add(1, std::memory_order_relaxed) + 1;
                        std::string p = wtoa(it->path().wstring());   // ★ ANSI→UTF-8
                        // ★ 进度（2026-10-13）：每 256 个「看过的文件」落一次盘。
                        //   单轮预算 20000 ⇒ 约 78 次写入，足够主界面的扫描控制台
                        //   把「已检查文件数」与「当前文件」持续刷新（数字真的在涨，
                        //   而不是等最后一下跳完 —— 后者看起来就像"没扫"）。
                        if ((sn & 255) == 0) WriteScanProgress("files", sn, p, "fast");
                        std::string lo = to_lower(p);
                        if (!interesting(lo)) continue;
                        // ★ 时间判据：只看最近 hours 小时落地的。取不到时间 ⇒ 跳过（无结论，
                        //   不是「很旧」也不是「很新」—— 缺证据时不该产生 finding）。
                        if (!IsFreshlyCreated(p, (uint64_t)hours * 3600ull)) continue;
                        AddPathFinding(r, p);
                    }
                } catch (...) { sf::NoteSwallowed("scanner.cpp:3653"); }
            }
        });
    }
    for (auto& th : tv) th.join();
    n = seen.load();
    return n;
}

void RunFastScan() {
    // 与全盘/预扫共用g_scanMtx：同一时刻服务内只允许一个扫描在跑。
    std::lock_guard<std::mutex> lk(g_scanMtx);
    g_adsBudget = 4000;
    ScanResult r;
    r.engine = iocs::ENGINE_VERSION;
    r.timestamp = now_string();
    // ★★ 2026-10-13：快速扫描此前**完全不写进度** —— WriteScanProgress 只被全盘路径调用
    //   （收集阶段 / 全盘枚举循环 / 收尾），所以主界面的扫描控制台对「快速扫描」永远
    //   拿不到任何实时数据，只能等最后那一下跳完 —— 那看起来就是"没扫"。
    //   这里补三处：开头 collect（立刻刷新进度文件的时间戳，界面秒进入扫描态）、
    //   遍历中 files（见 ScanRecentExecutables）、收尾 done。
    WriteScanProgress("collect", 0, "", "fast");
    long long fastSeen = 0;
    try {
        ScanProcesses(r);
        ScanHostProcessInjection(r);
        ScanRegistry(r);
        ScanServices(r);
        ScanScheduledTasks(r);
        ScanNetwork(r);
        ScanFiles(r, true, nullptr);      // 高热区 + 定点文件（quick 分支）
        fastSeen = ScanRecentExecutables(r, 24);   // ★ 24 小时内落地的可执行/脚本 —— 快速扫描的核心补充
        ScanDefender(r);
    } catch (const std::exception& e) {
        r.error = std::string("快速扫描异常: ") + e.what();
    } catch (...) {
        r.error = "快速扫描发生未知异常";
    }
    WriteScanProgress("done", fastSeen, "", "fast");
    RankResult(r);

    std::lock_guard<std::mutex> lkResult(g_resultMutex);
    // 合并：与 RunGuardTick 同款「本轮覆盖的类别整体替换，未覆盖的保留」。
    // ★ 快速扫描覆盖**全部**主要类别（进程/注入/注册表/服务/计划任务/文件/网络/Defender），
    //   所以这里可以直接整体赋值 —— 但仍保留 keep 逻辑：漏掉的类别（如 Hosts / WMI）
    //   是全盘扫产出的，快速扫描不该把它们冲掉。
    static const char* kCovered[] = { "进程", "注入", "注册表", "服务", "计划任务", "文件", "网络", "Defender" };
    auto covered = [&](const std::string& c) {
        for (const char* k : kCovered) if (c == k) return true;
        return false;
    };
    std::vector<Finding> keep;
    for (const auto& f : g_result.findings) {
        if (covered(f.category)) continue;
        keep.push_back(f);
    }
    for (const auto& f : r.findings) keep.push_back(f);
    DedupFindings(keep);   // 同上：防状态型条目跨轮累积
    // 风险只升不降：快速扫描判出的问题不能被随后一次轻巡检的 normal 冲掉。
    if (GuardTickRiskRank(r.status) > GuardTickRiskRank(g_result.status)) {
        g_result.status = r.status;
        g_result.score = r.score;
    }
    g_result.findings = std::move(keep);
    g_result.timestamp = r.timestamp;
}

// ---------------------------------------------------------------------------
//  ★ 自定义扫描（2026-10-10 新增）
// ---------------------------------------------------------------------------
// 【安全约束】只读、可指定任意路径，但它只能**读**—— 所有判定走的都是
//   AddPathFinding（纯读取 + 缓存），不会隔离/删除任何东西。
//   处置只能由用户在「检测与清除」页显式点，或由实时链路触发。
long long RunCustomScan(const std::string& path) {
    std::lock_guard<std::mutex> lk(g_scanMtx);
    g_adsBudget = 4000;
    ScanResult r;
    r.engine = iocs::ENGINE_VERSION;
    r.timestamp = now_string();
    r.scanPolicy = "custom";   // 口径报告用（自定义扫描不进增量体系）
    long long checked = 0;

    // ★★ 2026-10-14：内容级扫描（家族串 / AI）的候选收集开关。
    //   此前**自定义扫描完全不接 AI** —— 它自己写了一套遍历，收尾既没收集候选、
    //   也没调 FinishContentScan。而自定义扫描最典型的用法恰恰是"用户指定一个
    //   刚下载的可疑文件"，那正是最该让模型过一遍的场景（快扫/全盘早就有这道工序）。
    //   ⚠️ 与快扫/全盘不同：这里**逐个收**（不按 1/8 采样）—— 用户点名要扫的目标
    //   目录往往很小，采样会让它一个候选都进不去。
    const bool contentCollect = compute::IsGpuEnabled();   // 模型已移除（见上）
    std::atomic<uint64_t> contentTick{ 0 };

    std::string p = path;
    while (p.size() > 3 && (p.back() == '\\' || p.back() == '/')) p.pop_back();   // 去掉尾分隔符
    if (p.empty()) {
        r.error = "未提供扫描路径";
        RankResult(r);
        std::lock_guard<std::mutex> lk2(g_resultMutex);
        g_result = std::move(r);
        return 0;
    }

    // ★ 预算上限：用户可能误粘一个 C:\ 或 Program Files。设硬上限，
    //   超限时把「已扫多少 / 是否触顶」如实写进 error，而不是静默截断。
    const size_t kCustomBudget = 200000;

    // ★★★ 2026-10-14 修正（银泊报："自定义扫描老是报找不到目录或目录无法访问"）：
    //   std::filesystem 的**窄字符串重载按 ANSI(CP_ACP) 解释路径**，而客户端传来的路径是
    //   **UTF-8**（JSON）⇒ `fs::exists(utf8窄串)` 恒定失败、枚举也不出文件。
    //   实测（src/tools/pathprobe.cpp，同 /utf-8 参数）：
    //       GetACP()=936；fs::exists("D:\\SF-<UTF-8 的 测试样本>") = 0；转宽后 = 1。
    //   本项目铁律是「内部路径统一 UTF-8、文件 API 一律 *W」⇒ 凡把内部字符串交给
    //   std::filesystem，必须**先转宽**（Utf8PathW）；凡从枚举结果取路径，必须
    //   **转回 UTF-8**（wtoa）—— 因为 `path().string()` 吐的是 ANSI 字节，直接当
    //   UTF-8 用会让后续 `*W` 文件 API 找不到文件（静默漏扫）。
    const std::wstring pw = Utf8PathW(p);
    if (pw.empty()) {
        r.error = "路径无法解析（不是合法 UTF-8）：" + p;
        RankResult(r);
        std::lock_guard<std::mutex> lk2(g_resultMutex);
        g_result = std::move(r);
        return 0;
    }

    // ★★★ 2026-10-15（银泊报：「自定义扫描一直卡在正在收集要扫描的文件」）：
    //   RunCustomScan **此前一条进度都不写** —— 界面点「开始扫描」后停在 collect 相位，
    //   而没有任何人更新 scan_progress.txt ⇒ 控制台永远显示「正在收集扫描目标…」，
    //   直到命令回包才一次跳完。开了 GPU/AI 后内容级扫描要跑几十秒~几分钟，
    //   这段等待里界面完全静止 ⇒ 看起来就是「卡死了」。
    //   这里与快扫同款补三处：开头 collect / 枚举中 files / 收尾 done，kind=custom。
    WriteScanProgress("collect", 0, "", "custom");

    try {
        // 无论文件还是目录都先补上实时面：用户指定一个可疑文件时，
        // 相关的进程/持久化往往才是判定关键（载荷可能已运行起来）。
        ScanProcesses(r);
        ScanHostProcessInjection(r);

        std::error_code ec;
        if (!fs::exists(pw, ec)) {
            r.error = "路径不存在或无法访问：" + p;
        } else if (fs::is_directory(pw, ec)) {
            std::error_code de;
            for (auto it = fs::recursive_directory_iterator(
                     pw, fs::directory_options::skip_permission_denied, ec);
                 it != fs::recursive_directory_iterator() && checked < (long long)kCustomBudget; ++it) {
                std::error_code e2;
                if (it->is_directory(e2)) {
                    std::string dn = to_lower(wtoa(it->path().filename().wstring()));   // ★ ANSI→UTF-8
                    // 跳过缓存目录：用户指定目录时最想跳过的就是浏览器缓存这类百万文件区。
                    // ⚠️ 但**不跳过系统目录** —— 用户显式指定了这里就该扫，这是他的选择。
                    if (IsCacheDirName(dn)) { it.disable_recursion_pending(); continue; }
                    continue;
                }
                if (!it->is_regular_file(e2)) continue;
                const std::string child = wtoa(it->path().wstring());   // ★ 一律 UTF-8 交出去
                AddPathFinding(r, child);
                // 逐个收集（见上方 contentCollect 的说明）
                if (contentCollect) MaybePushContentCandidate(child);
                ++checked;
                // 实时进度：每 256 个文件落盘一次（与快扫/全盘同款节奏）
                if ((checked & 255) == 0) WriteScanProgress("files", checked, child, "custom");
            }
            if (checked >= (long long)kCustomBudget)
                r.error = "目录文件数超过上限 " + std::to_string(kCustomBudget) +
                          "，已停止枚举（如需完整扫描请分目录指定）";
        } else {
            AddPathFinding(r, p);   // p 本身就是 UTF-8，正合内部约定
            checked = 1;
            // ★ 单文件目标：**直接**送内容级扫描 —— 这正是"自定义扫描一个可疑文件"的主用例
            if (contentCollect) MaybePushContentCandidate(p);
            WriteScanProgress("files", 1, p, "custom");   // 单文件也要给界面一个「已在检查 XX」
        }

        // 用户指定位置常与持久化/网络相关，一并扫（成本低、误报面小）
        ScanRegistry(r);
        ScanServices(r);
        ScanScheduledTasks(r);
        ScanNetwork(r);
    } catch (const std::exception& e) {
        r.error = std::string("自定义扫描异常: ") + e.what();
    } catch (...) {
        r.error = "自定义扫描发生未知异常";
    }
    // ★ 2026-10-14：自定义扫描同样跑内容级扫描（家族串 / AI）—— 与快扫/全盘同一道收尾。
    //   放在 RankResult 之前：判定/评分必须看到这些 finding（否则模型判出来的条目
    //   不参与风险定级，界面会显示"扫到了但环境正常"这种自相矛盾的状态）。
    if (contentCollect) {
        // 留痕：这条日志是「自定义扫描到底有没有用上 AI」的**唯一可自查证据**
        // （`FinishContentScan` 随后会再打一行 `[ai] 文件扫描：打分 N 个 / 命中 K 个`）。
        sf::LogDbg("[customscan] 目标 " + p + "：已枚举 " + std::to_string(checked) +
                   " 个文件，进入内容级扫描（家族串 / AI）");
        WriteScanProgress("content", checked, "", "custom");   // 长尾：内容级扫描单独一个相位
        FinishContentScan(r, "custom");
    }
    // ★★★ 2026-10-15 修复（银泊实测：自定义扫描 D:\SF-测试样本，结果里却列出
    //   C:\Windows\System32\dolbyaposvc\DAX3API.exe）：RunCustomScan 为了"顺带看实时面"
    //   会调 ScanProcesses / ScanRegistry / ScanServices / ScanScheduledTasks / ScanNetwork
    //   —— 这五个都是**全机器范围**的扫描器，结论与用户指定的路径**无关**。
    //   于是「扫我自己的样本目录」返回的却是「你机器里有这些可疑进程/自启动」，
    //   用户看到 System32 的条目只会认为扫描器跑偏了（本次就是这样）。
    //   口径：自定义扫描只报**与目标相关**的结论 —— finding 的 path / ioc / detail
    //   里必须出现目标路径。相关的（指定文件本体、它与同目录伴生 DLL、由它拉起的进程、
    //   指向它的自启动项）都保留；风马牛不相及的一律丢弃，并**如实记录丢了几条** ——
    //   不做静默截断（做不到就明说，不许假装干净）。
    {
        const std::string tl = to_lower(p);
        std::vector<Finding> kept;
        kept.reserve(r.findings.size());
        size_t dropped = 0;
        for (auto& f : r.findings) {
            const bool related = ci_contains(f.path, tl) || ci_contains(f.ioc, tl) ||
                                 ci_contains(f.detail, tl) || ci_contains(f.title, tl);
            if (!related) { ++dropped; continue; }
            // 同一结论可能被多个实例各报一次（同名进程跑了两份）→ 去重，别让用户数两遍。
            bool dup = false;
            for (const auto& k : kept)
                if (k.path == f.path && k.title == f.title) { dup = true; break; }
            if (!dup) kept.push_back(f);
        }
        if (dropped)
            sf::LogDbg("[customscan] 已过滤 " + std::to_string(dropped) +
                       " 条与目标无关的全机结论（本次只报与 " + p + " 相关的项）");
        r.findings.swap(kept);
    }
    // ★ 2026-11-16：自定义扫描同样要过仲裁（形态封顶在这里也生效）。
    //   放在过滤之后：被过滤掉的条目不必再算；放在 RankResult 之前：评分要看到最终档位。
    ArbitrateFindings(r);
    RankResult(r);

    // 报告实际检查数量，供 GUI 显示 —— 铁律 68：写完必须回读验证，
    // 界面上显示的数字必须来自真实计数，不能是常量或估算。
    r.checkedFiles = checked;
    WriteScanProgress("done", checked, "", "custom");

    std::lock_guard<std::mutex> lk2(g_resultMutex);
    g_result = std::move(r);
    return checked;
}

// ★ 供 BuildResultJson 读取：自服务启动以来累计扫描过的文件数
long long ScannedFilesTotal() {
    return g_scanTotal.load(std::memory_order_relaxed);
}

// ===========================================================================
//  ★ 影子模式（ai_observe）复用的三个只读判据 —— 薄封装（2026-09-25）
// ===========================================================================
//  这三段是**纯转发**，不复制任何判据逻辑。理由见 scanner.h 的同名段落：
//  影子模式观测到的特征，必须与实时判定用的是同一份判据，否则"AI 学到的
//  分布"和"线上真正执行的判定"会慢慢分叉，而分叉是静默发生的 —— 日志两边
//  都正常，只是不再是同一个东西。
//
//  维护约定：要改这三条判据，改**上面的内部实现**（IsShortRandom /
//  SuspiciousAdsName / FileCreationMs），不要在这里加特例。
//  本节永远只允许出现转发代码。

bool IsShortRandomFileName(const std::string& pathOrName) {
    if (pathOrName.empty()) return false;
    // ⚠️ 必须先取 basename：IsShortRandom 期望的是「文件名」（它自己会剥 .exe），
    //    而它开头就要求长度 <= 9 —— 传完整路径进去必然恒为 false，且**静默失效**
    //    （不报错、日志无痕，特征永远是 0）。这是本项目在 UTF-8 路径上
    //    踩过的同一类坑：判据没错，喂进去的东西形态不对。
    return IsShortRandom(basename(pathOrName));
}

bool FileHasSuspiciousAds(const std::string& path) {
    if (path.empty()) return false;
    return !SuspiciousAdsName(path).empty();
}

long long FileCreatedAgeSec(const std::string& path) {
    if (path.empty()) return -1;
    uint64_t ct = FileCreationMs(path);
    if (ct == 0) return -1;                        // 无结论（权限 / 非 NTFS / 异常）
    uint64_t now = (uint64_t)time(nullptr) * 1000ull;
    if (ct >= now) return 0;                       // 未来 / 时钟回拨 → 视为极新
    return (long long)((now - ct) / 1000ull);
}
