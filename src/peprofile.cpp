// peprofile.cpp — PE 结构与能力画像实现
//
// 口径与约束见 peprofile.h 顶部。这里只强调三条实现纪律：
//   ① 所有 RVA 访问都先过区段映射，映射失败即"无结论"，绝不按裸偏移读；
//   ② 导入表遍历有硬上限（畸形 PE 不能让扫描线程吊死）；
//   ③ 结构分与能力分**分开算**，因为它们的可信度不同 ——
//      结构分能到"单项即定罪"（EP 不在代码段），能力分必须组合。
#include "peprofile.h"

#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0A00
#include <windows.h>

#include <cstring>
#include <cmath>
#include <ctime>
#include <mutex>
#include <unordered_map>
#include <vector>

namespace sf {
namespace pep {
namespace {

// ---- UTF-8 路径 → 宽字符。铁律：路径全 UTF-8，禁用 CP_ACP ----
std::wstring Widen(const std::string& s) {
    if (s.empty()) return std::wstring();
    const int n = MultiByteToWideChar(CP_UTF8, 0, s.c_str(), (int)s.size(), nullptr, 0);
    if (n <= 0) return std::wstring();
    std::wstring w((size_t)n, L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.c_str(), (int)s.size(), &w[0], n);
    return w;
}

struct Reader {
    HANDLE   h    = INVALID_HANDLE_VALUE;
    uint64_t size = 0;

    ~Reader() { if (h != INVALID_HANDLE_VALUE) CloseHandle(h); }

    bool Open(const std::string& path) {
        const std::wstring w = Widen(path);
        if (w.empty()) return false;
        h = CreateFileW(w.c_str(), GENERIC_READ,
                        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                        nullptr, OPEN_EXISTING,
                        FILE_ATTRIBUTE_NORMAL | FILE_FLAG_SEQUENTIAL_SCAN, nullptr);
        if (h == INVALID_HANDLE_VALUE) return false;
        LARGE_INTEGER li{};
        if (!GetFileSizeEx(h, &li)) return false;
        size = (uint64_t)li.QuadPart;
        return true;
    }

    bool Read(uint64_t off, void* buf, DWORD n) const {
        if (h == INVALID_HANDLE_VALUE || n == 0) return false;
        if (off >= size || off + n > size) return false;
        LARGE_INTEGER li{}; li.QuadPart = (LONGLONG)off;
        if (!SetFilePointerEx(h, li, nullptr, FILE_BEGIN)) return false;
        DWORD got = 0;
        return ReadFile(h, buf, n, &got, nullptr) && got == n;
    }
};

struct Section {
    char     name[9];
    uint32_t vsize;
    uint32_t va;
    uint32_t rawSize;
    uint32_t rawPtr;
    uint32_t chars;
};

// RVA → 文件偏移。任何一个越界都返回 false（= 无结论）。
bool RvaToOff(const Section* secs, uint32_t n, uint32_t rva, uint64_t fileSize,
              uint64_t* out) {
    for (uint32_t i = 0; i < n; ++i) {
        const Section& s = secs[i];
        const uint32_t span = (s.vsize > s.rawSize) ? s.vsize : s.rawSize;
        if (span == 0) continue;
        if (rva < s.va || rva >= s.va + span) continue;
        const uint32_t delta = rva - s.va;
        if (delta >= s.rawSize) return false;          // 落在未初始化区（内存展开区）
        const uint64_t off = (uint64_t)s.rawPtr + delta;
        if (off >= fileSize) return false;
        *out = off;
        return true;
    }
    return false;
}

double Entropy(const unsigned char* p, size_t n) {
    if (n == 0) return 0.0;
    unsigned freq[256] = {0};
    for (size_t i = 0; i < n; ++i) ++freq[p[i]];
    double ent = 0.0;
    for (int i = 0; i < 256; ++i) {
        if (!freq[i]) continue;
        const double q = (double)freq[i] / (double)n;
        ent -= q * log2(q);
    }
    return ent;
}

bool Ilike(const char* a, const char* b) {
    if (!a || !b) return false;
    while (*a && *b) {
        char x = *a++, y = *b++;
        if (x >= 'A' && x <= 'Z') x = (char)(x - 'A' + 'a');
        if (y >= 'A' && y <= 'Z') y = (char)(y - 'A' + 'a');
        if (x != y) return false;
    }
    return *a == '\0' && *b == '\0';
}

// ---- 能力名表 -------------------------------------------------------------
//  收录原则：只收「**只有恶意/特定工具**才会调用的 API」，以及虽然常见但
//  单看无意义的弱项（它们只在组合里起作用）。刻意不收：
//    · WriteFile / CreateFile / RegOpenKey 这类每个程序都用的
//    · 单一 DLL 级别（如 "advapi32.dll"）—— 按用途分类才有鉴别力
//
//  ★★ 2026-11-28 实测后加的两条约束：
//    ① 绝大多数 API **单条不构成证据**：实测 ffmpeg.exe 导入了 SetThreadContext
//       就被判成"进程注入"，node.exe 导入了 MiniDumpWriteDump 就被判成"凭据读取"
//       —— 前者是调试/线程操纵，后者是崩溃转储，都是完全正常的用法。
//       ⇒ 一个能力位要**至少 2 个不同 API** 命中才点亮。
//    ② 只有极少数 API 具备「单独出现即可疑」的强度，见 IsStrongCapApi。
struct CapEntry {
    const char* name;
    unsigned    cap;
};

const CapEntry kCapTable[] = {
    // 进程注入
    { "VirtualAllocEx",             kCapInject },
    { "VirtualProtectEx",           kCapInject },
    { "WriteProcessMemory",         kCapInject },
    { "ReadProcessMemory",          kCapInject },
    { "CreateRemoteThread",         kCapInject },
    { "CreateRemoteThreadEx",       kCapInject },
    { "QueueUserAPC",               kCapInject },
    { "SetThreadContext",           kCapInject },
    { "NtMapViewOfSection",         kCapInject },
    { "ZwMapViewOfSection",         kCapInject },
    { "NtUnmapViewOfSection",       kCapInject },
    { "NtWriteVirtualMemory",       kCapInject },
    { "NtAllocateVirtualMemory",    kCapInject },
    { "RtlCreateUserThread",        kCapInject },
    { "NtCreateThreadEx",           kCapInject },

    // 凭据窃取
    { "MiniDumpWriteDump",          kCapCred },
    { "LsaOpenPolicy",              kCapCred },
    { "LsaEnumerateLogonSessions",  kCapCred },
    { "LsaGetLogonSessionData",     kCapCred },
    { "CryptUnprotectData",         kCapCred },
    { "CryptUnprotectMemory",       kCapCred },
    { "CredEnumerateA",             kCapCred },
    { "CredEnumerateW",             kCapCred },
    { "VaultEnumerateVaults",       kCapCred },
    { "SamQueryInformationUser",    kCapCred },

    // 反分析
    { "IsDebuggerPresent",          kCapAnti },
    { "CheckRemoteDebuggerPresent", kCapAnti },
    { "NtQueryInformationProcess",  kCapAnti },
    { "NtSetInformationThread",     kCapAnti },
    { "ZwSetInformationThread",     kCapAnti },
    { "OutputDebugStringA",         kCapAnti },

    // 联网
    { "InternetOpenA",              kCapNet },
    { "InternetOpenW",              kCapNet },
    { "InternetOpenUrlA",           kCapNet },
    { "InternetOpenUrlW",           kCapNet },
    { "InternetReadFile",           kCapNet },
    { "HttpOpenRequestA",           kCapNet },
    { "HttpOpenRequestW",           kCapNet },
    { "HttpSendRequestA",           kCapNet },
    { "HttpSendRequestW",           kCapNet },
    { "WinHttpOpen",                kCapNet },
    { "WinHttpConnect",             kCapNet },
    { "WinHttpSendRequest",         kCapNet },
    { "WinHttpReadData",            kCapNet },
    { "URLDownloadToFileA",         kCapNet },
    { "URLDownloadToFileW",         kCapNet },
    { "WSAStartup",                 kCapNet },
    { "getaddrinfo",                kCapNet },
    { "socket",                     kCapNet },
    { "connect",                    kCapNet },
    { "send",                       kCapNet },
    { "recv",                       kCapNet },

    // 监视（键盘 / 屏幕 / 剪贴板）
    { "SetWindowsHookExA",          kCapSpy },
    { "SetWindowsHookExW",          kCapSpy },
    { "GetAsyncKeyState",           kCapSpy },
    { "GetKeyState",                kCapSpy },
    { "GetKeyboardState",           kCapSpy },
    { "BitBlt",                     kCapSpy },
    { "GetWindowDC",                kCapSpy },
    { "GetDCEx",                    kCapSpy },
    { "GetClipboardData",           kCapSpy },
    { "GetForegroundWindow",        kCapSpy },

    // 提权
    { "AdjustTokenPrivileges",      kCapPriv },
    { "OpenProcessToken",           kCapPriv },
    { "LookupPrivilegeValueA",      kCapPriv },
    { "LookupPrivilegeValueW",      kCapPriv },
    { "DuplicateTokenEx",           kCapPriv },
    { "ImpersonateLoggedOnUser",    kCapPriv },

    // 加解密
    { "CryptEncrypt",               kCapCrypto },
    { "CryptDecrypt",               kCapCrypto },
    { "CryptGenKey",                kCapCrypto },
    { "CryptAcquireContextA",       kCapCrypto },
    { "CryptAcquireContextW",       kCapCrypto },
    { "BCryptEncrypt",              kCapCrypto },
    { "BCryptDecrypt",              kCapCrypto },
    { "BCryptGenerateSymmetricKey", kCapCrypto },

    // 枚举
    { "CreateToolhelp32Snapshot",   kCapEnum },
    { "Process32First",             kCapEnum },
    { "Process32FirstW",            kCapEnum },
    { "Process32Next",              kCapEnum },
    { "Process32NextW",             kCapEnum },
    { "EnumProcesses",              kCapEnum },
    { "EnumWindows",                kCapEnum },
    { "WTSEnumerateProcesses",      kCapEnum },

    // 服务操作（持久化）
    { "CreateServiceA",             kCapService },
    { "CreateServiceW",             kCapService },
    { "StartServiceA",              kCapService },
    { "StartServiceW",              kCapService },
    { "ChangeServiceConfigA",       kCapService },
    { "ChangeServiceConfigW",       kCapService },
    { "OpenSCManagerA",             kCapService },
    { "OpenSCManagerW",             kCapService },

    // 拉起子进程
    { "CreateProcessA",             kCapExec },
    { "CreateProcessW",             kCapExec },
    { "ShellExecuteA",              kCapExec },
    { "ShellExecuteW",              kCapExec },
    { "ShellExecuteExA",            kCapExec },
    { "ShellExecuteExW",            kCapExec },
    { "WinExec",                    kCapExec },
    { "CreateProcessAsUserA",       kCapExec },
    { "CreateProcessAsUserW",       kCapExec },
};

unsigned CapOf(const char* fn) {
    for (const CapEntry& e : kCapTable) {
        if (Ilike(fn, e.name)) return e.cap;
    }
    return 0;
}

// ★ 单条即可疑的 API（其余能力都要同一个类里凑到 2 个不同 API 才点亮）。
//  入选理由都是「正常软件几乎没有理由调用它」：
//   · CryptUnprotectData / CredEnumerate / VaultEnumerate —— 解密浏览器密码、枚举凭据
//   · Lsa* —— 直接读登录会话与 LSA 策略
//   · SamQueryInformationUser —— 读 SAM 里的账户信息
//   · Nt/ZwSetInformationThread —— 唯一用途是 ThreadHideFromDebugger
//  ⚠️ 刻意**不含** MiniDumpWriteDump（崩溃转储是常规功能，node.exe 就在用）
//     与 SetWindowsHookEx（输入法、辅助工具、游戏覆盖层）。
bool IsStrongCapApi(const char* fn) {
    static const char* kStrong[] = {
        "CryptUnprotectData", "CryptUnprotectMemory",
        "LsaOpenPolicy", "LsaEnumerateLogonSessions", "LsaGetLogonSessionData",
        "CredEnumerateA", "CredEnumerateW", "VaultEnumerateVaults",
        "SamQueryInformationUser",
        "NtSetInformationThread", "ZwSetInformationThread",
    };
    for (const char* s : kStrong) if (Ilike(fn, s)) return true;
    return false;
  }

// ---- 加壳区段名 ----
bool LooksPackedName(const std::string& sn) {
    static const char* kNames[] = {
        "upx", "vmp", "themida", "aspack", "mpress", "pecompact", "enigma",
        ".packed", "nsp", ".petite", "y0da", "ccg", ".boom", ".ccg", "dingxiang",
        "pebundle", "pklstb", ".upx", ".vmp", "winlice", "pec1", "pec2", "mew",
    };
    for (const char* n : kNames) {
        if (sn.compare(0, strlen(n), n) == 0) return true;
    }
    return false;
}

// ===========================================================================
//  解析主体
// ===========================================================================
bool AnalyzeImpl(const std::string& path, Profile* out, std::vector<std::string>* apiHits) {
    Reader r;
    if (!r.Open(path) || r.size < 0x40) return false;

    IMAGE_DOS_HEADER dos{};
    if (!r.Read(0, &dos, sizeof(dos))) return false;
    if (dos.e_magic != IMAGE_DOS_SIGNATURE || dos.e_lfanew <= 0 || dos.e_lfanew > 0x1000) return false;

    DWORD sig = 0;
    if (!r.Read((uint64_t)dos.e_lfanew, &sig, sizeof(sig)) || sig != IMAGE_NT_SIGNATURE) return false;

    IMAGE_FILE_HEADER fh{};
    if (!r.Read((uint64_t)dos.e_lfanew + 4, &fh, sizeof(fh))) return false;
    if (fh.NumberOfSections == 0 || fh.NumberOfSections > 96) return false;

    WORD magic = 0;
    if (!r.Read((uint64_t)dos.e_lfanew + 4 + sizeof(fh), &magic, sizeof(magic))) return false;
    const bool plus = (magic == IMAGE_NT_OPTIONAL_HDR64_MAGIC);
    if (!plus && magic != IMAGE_NT_OPTIONAL_HDR32_MAGIC) return false;

    // ---- 提交基本信息 ----
    out->isPe     = true;
    out->is64     = plus;
    out->sections = fh.NumberOfSections;
    out->fileSize = r.size;

    // ---- 时间戳 ----
    {
        const uint32_t ts = fh.TimeDateStamp;
        const uint64_t now = (uint64_t)time(nullptr);
        // 1990-01-01 = 631152000；未来 1 年以上 = 伪造
        out->badTimestamp = (ts == 0) || (ts < 631152000u) || ((uint64_t)ts > now + 366ull * 86400ull);
    }

    // ---- 可选头：导入表目录 + 入口点 ----
    //  ★ 起点是 magic **之前**（可选头包含 magic 本身）。
    //    一开始写成 magic 之后，于是 AddressOfEntryPoint / DataDirectory 全部错位 2 字节，
    //    表现是「1200 个系统文件里 1091 个判成加壳、无导入、区段名乱码」——
    //    分布体检一眼看出来的那种全错，别只靠单文件抽检。
    const uint64_t optHdrOff = (uint64_t)dos.e_lfanew + 4 + sizeof(fh);
    std::vector<BYTE> opt(plus ? sizeof(IMAGE_OPTIONAL_HEADER64)
                              : sizeof(IMAGE_OPTIONAL_HEADER32));
    if (!r.Read(optHdrOff, opt.data(), (DWORD)opt.size())) return false;

    DWORD epRva = 0;
    IMAGE_DATA_DIRECTORY impDir{};
    IMAGE_DATA_DIRECTORY comDir{};
    if (plus) {
        auto* oh = (IMAGE_OPTIONAL_HEADER64*)opt.data();
        epRva  = oh->AddressOfEntryPoint;
        impDir = oh->DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
        comDir = oh->DataDirectory[IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR];
    } else {
        auto* oh = (IMAGE_OPTIONAL_HEADER32*)opt.data();
        epRva  = oh->AddressOfEntryPoint;
        impDir = oh->DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
        comDir = oh->DataDirectory[IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR];
    }
    // ★ .NET 程序集识别（COM Descriptor 目录非空即为托管镜像）。
    //   必须单独识别，否则「无导入表 + 代码段高熵 + 时间戳 0」这三条会把
    //   每一个 .NET DLL 都判成加壳 —— 实测 AppData 下 187 个结构分 ≥3 的文件
    //   全部是 PresentationFramework.dll / Newtonsoft.Json.dll 这类托管库，
    //   而这三条"异常"恰恰是 .NET 格式本身的常态。
    out->isDotNet = (comDir.VirtualAddress != 0 || comDir.Size != 0);

    // ---- 区段表 ----
    // 按 SizeOfOptionalHeader 跳，而不是 sizeof(struct)：畸形/精简 PE 里两者可能不等，
    // 用 sizeof 会读到错位的"区段表"，然后整片误判。
    const uint64_t secOff = optHdrOff +
        (fh.SizeOfOptionalHeader ? (uint64_t)fh.SizeOfOptionalHeader : (uint64_t)opt.size());
    std::vector<Section> secs(fh.NumberOfSections);
    uint64_t maxRawEnd = 0;
    for (WORD i = 0; i < fh.NumberOfSections; ++i) {
        IMAGE_SECTION_HEADER sh{};
        if (!r.Read(secOff + (uint64_t)i * sizeof(sh), &sh, sizeof(sh))) return false;
        Section& s = secs[i];
        memcpy(s.name, sh.Name, 8);
        s.name[8] = '\0';
        s.vsize   = sh.Misc.VirtualSize;
        s.va      = sh.VirtualAddress;
        s.rawSize = sh.SizeOfRawData;
        s.rawPtr  = sh.PointerToRawData;
        s.chars   = sh.Characteristics;
        if (s.rawPtr && s.rawSize) {
            const uint64_t end = (uint64_t)s.rawPtr + s.rawSize;
            if (end > maxRawEnd) maxRawEnd = end;
        }
    }

    // ---- 结构证据 ----
    bool anyExec = false;
    uint32_t firstExecRaw = 0, firstExecSize = 0;
    bool epInExec = false;
    for (uint32_t i = 0; i < fh.NumberOfSections; ++i) {
        const Section& s = secs[i];
        const std::string sn(s.name);
        const bool exec = (s.chars & IMAGE_SCN_MEM_EXECUTE) != 0;

        if (LooksPackedName(sn)) out->packedName = true;
        if ((s.chars & IMAGE_SCN_MEM_WRITE) && exec) out->wxSection = true;

        // 区段名异常：空名，或含不可打印字符（伪随机名的壳段常带）
        if (sn.empty()) {
            out->weirdSectionName = true;
        } else {
            for (char c : sn) {
                const unsigned char u = (unsigned char)c;
                if (u < 0x20 || u > 0x7E) { out->weirdSectionName = true; break; }
            }
        }

        if (exec) {
            anyExec = true;
            if (s.rawSize == 0) out->zeroRawExec = true;
            if (s.vsize > 0x10000 && s.rawSize > 0 && (uint64_t)s.vsize > (uint64_t)s.rawSize * 10)
                out->hugeVirtualGap = true;
            if (firstExecRaw == 0 && s.rawSize != 0) {
                firstExecRaw  = s.rawPtr;
                firstExecSize = s.rawSize;
            }
            if (epRva != 0) {
                const uint32_t span = (s.vsize > s.rawSize) ? s.vsize : s.rawSize;
                if (epRva >= s.va && epRva < s.va + span) epInExec = true;
            }
        }
    }
    // EP 不落在任何可执行段：壳把入口搬到"数据"段的典型结果（真实加载器自己还原）。
    // epRva == 0 的 DLL 没有入口，不参与判定。
    out->hasCode = anyExec;
    if (anyExec && epRva != 0 && !epInExec) out->epOutsideCode = true;

    if (epRva != 0 && fh.NumberOfSections >= 3) {
        const Section& last = secs[fh.NumberOfSections - 1];
        const uint32_t span = (last.vsize > last.rawSize) ? last.vsize : last.rawSize;
        if (span && epRva >= last.va && epRva < last.va + span) out->epInLastSection = true;
    }

    // ---- 熵（首个可执行段，采样 64KB）----
    if (firstExecRaw && firstExecSize) {
        std::vector<unsigned char> buf(65536);
        const DWORD want = (DWORD)((firstExecSize < buf.size()) ? firstExecSize : buf.size());
        if (r.Read(firstExecRaw, buf.data(), want)) {
            out->highEntropy = Entropy(buf.data(), want) > 6.8;
        }
    }

    // ---- 附加数据（弱信号，只记录）----
    if (maxRawEnd && r.size > maxRawEnd) {
        const uint64_t ov = r.size - maxRawEnd;
        if (ov > 1024ull * 1024ull && ov * 5 > r.size) out->bigOverlay = true;
    }

    // ---- Rich 头（弱信号）----
    {
        std::vector<BYTE> pre((size_t)dos.e_lfanew);
        if (dos.e_lfanew >= 0x40 && r.Read(0, pre.data(), (DWORD)pre.size())) {
            bool rich = false;
            for (size_t i = 0; i + 3 < pre.size(); ++i) {
                if (pre[i] == 'R' && pre[i + 1] == 'i' && pre[i + 2] == 'c' && pre[i + 3] == 'h') {
                    rich = true; break;
                }
            }
            out->noRichHeader = !rich;
        }
    }

    // ---- 导入表 ----
    //  ★ 能力位不在遍历中直接点亮：先按类计数，结束后统一汇总。
    //    理由见 IsStrongCapApi 上方 —— 单条 API 命中几乎不构成证据。
    unsigned capCnt[10] = {0};       // 索引 = 能力位的位序号
    unsigned strongCaps = 0;         // 由"单条即可疑"的 API 直接点亮的位
    unsigned spyStrong = 0;          // 监视类里的强项（键盘记录器专属）
    unsigned spyWeak = 0;            // 监视类里的弱项（安装器/辅助工具也常用）
    unsigned injStrong = 0;          // 注入类强项（真正用于跨进程写入）
    unsigned injWeak = 0;            // 注入类弱项（调试/线程操纵也常用）
    if (impDir.VirtualAddress == 0 || impDir.Size == 0) {
        out->noImports = true;
    } else {
        uint64_t doff = 0;
        if (!RvaToOff(secs.data(), (uint32_t)secs.size(), impDir.VirtualAddress, r.size, &doff)) {
            out->noImports = true;                    // 映射不上 ⇒ 按"无导入"处理（更保守）
        } else {
            const int kMaxDll = 256;
            const int kMaxThunkPerDll = 4096;
            const int kMaxFuncs = 20000;
            uint64_t cur = doff;
            for (int di = 0; di < kMaxDll; ++di) {
                IMAGE_IMPORT_DESCRIPTOR id{};
                if (!r.Read(cur, &id, sizeof(id))) break;
                if (id.Name == 0 && id.FirstThunk == 0 && id.OriginalFirstThunk == 0) break;
                ++out->importDlls;

                const uint32_t thunkRva = id.OriginalFirstThunk ? id.OriginalFirstThunk
                                                                : id.FirstThunk;
                uint64_t toff = 0;
                if (thunkRva && RvaToOff(secs.data(), (uint32_t)secs.size(), thunkRva, r.size, &toff)) {
                    const DWORD step = plus ? 8u : 4u;
                    for (int ti = 0; ti < kMaxThunkPerDll; ++ti) {
                        uint64_t thunk = 0;
                        if (plus) {
                            if (!r.Read(toff + (uint64_t)ti * step, &thunk, 8)) break;
                        } else {
                            uint32_t t32 = 0;
                            if (!r.Read(toff + (uint64_t)ti * step, &t32, 4)) break;
                            thunk = t32;
                        }
                        if (thunk == 0) break;
                        // 最高位 = 序号导入，没有名字可看
                        const uint64_t kOrdinalBit = plus ? 0x8000000000000000ull : 0x80000000ull;
                        if (thunk & kOrdinalBit) continue;

                        uint64_t noff = 0;
                        if (!RvaToOff(secs.data(), (uint32_t)secs.size(),
                                      (uint32_t)thunk, r.size, &noff)) continue;
                        char nb[80] = {0};
                        // IMAGE_IMPORT_BY_NAME: WORD hint + 名字
                        if (!r.Read(noff + 2, nb, (DWORD)sizeof(nb) - 1)) continue;
                        nb[sizeof(nb) - 1] = '\0';
                        if (nb[0] == '\0') continue;
                        ++out->importFuncs;
                        // 调试器识别：调试器的"注入/读写内存"是本职工作，不是恶意证据。
                        if (!out->isDebugger &&
                            (Ilike(nb, "DebugActiveProcess") || Ilike(nb, "DebugActiveProcessStop") ||
                             Ilike(nb, "WaitForDebugEvent")   || Ilike(nb, "ContinueDebugEvent"))) {
                            out->isDebugger = true;
                        }
                        const unsigned cap = CapOf(nb);
                        if (cap) {
                            // 位序号 = 能力序号（kCapInject=1<<0 …）
                            unsigned bit = 0, v = cap;
                            while (v > 1) { v >>= 1; ++bit; }
                            if (bit < 10) ++capCnt[bit];
                            if (cap == kCapSpy) {
                                // ★ 监视类内部再分级：GetAsyncKeyState 这类是键盘记录器
                                //   的标志性调用；SetWindowsHookEx / BitBlt 则是安装器、
                                //   输入法、截图工具都会用的常规手段。
                                if (Ilike(nb, "GetAsyncKeyState") || Ilike(nb, "GetKeyboardState") ||
                                    Ilike(nb, "GetKeyState")) ++spyStrong;
                                else ++spyWeak;
                            }
                            if (cap == kCapInject) {
                                // ★ 注入类同理：跨进程**写入**才是注入的核心
                                //   （WriteProcessMemory / CreateRemoteThread / VirtualAllocEx…）；
                                //   SetThreadContext / ReadProcessMemory 是调试与线程操纵的常规手段，
                                //   实测 Playwright 自带的 ffmpeg 只导入了 SetThreadContext，
                                //   单条点亮就会把媒体工具判成注入器。
                                if (Ilike(nb, "WriteProcessMemory") || Ilike(nb, "CreateRemoteThread") ||
                                    Ilike(nb, "CreateRemoteThreadEx") || Ilike(nb, "VirtualAllocEx") ||
                                    Ilike(nb, "QueueUserAPC") || Ilike(nb, "NtMapViewOfSection") ||
                                    Ilike(nb, "ZwMapViewOfSection") || Ilike(nb, "RtlCreateUserThread") ||
                                    Ilike(nb, "NtWriteVirtualMemory")) ++injStrong;
                                else ++injWeak;
                            }
                            if (IsStrongCapApi(nb)) strongCaps |= cap;
                            if (apiHits) apiHits->push_back(nb);
                        }
                        if (out->importFuncs >= kMaxFuncs) break;
                    }
                }
                cur += sizeof(IMAGE_IMPORT_DESCRIPTOR);
            }
        }
    }

    // ---- 能力位汇总 ----
    //  各能力类点亮所需的最少不同 API 数。
    //  ★ 只有「注入」要求 2 条：CreateRemoteThread / SetThreadContext / ReadProcessMemory
    //    这三样在调试器（gdb）、运行时（node）、媒体工具（ffmpeg）里各出现一条，
    //    单条点亮就会把整类工具判成注入器。其余类单条即可 —— 实测要求 2 条会让
    //    恶意样本的检出从 55 掉到 29（六成样本每类只导入一个 API）。
    static const unsigned kMinHits[10] = {
        99, // kCapInject   —— 由下方 injStrong/injWeak 特判，不走计数
        1,  // kCapCred
        1,  // kCapAnti
        1,  // kCapNet
        2,  // kCapSpy      —— 见下方特判：强项一条即亮，弱项要两条
        1,  // kCapPriv
        1,  // kCapCrypto
        1,  // kCapEnum
        1,  // kCapService
        1,  // kCapExec
    };
    for (int i = 0; i < 10; ++i) {
        if (capCnt[i] >= kMinHits[i]) out->caps |= (1u << i);
    }
    // 监视类的最终裁决：键盘记录器专属 API 一条就够；常规钩子/截屏要两条。
    if (spyStrong >= 1 || spyWeak >= 2) out->caps |= kCapSpy;
    // 注入类：跨进程写入类 API 一条即亮；调试/线程操纵类要两条。
    if (injStrong >= 1 || injWeak >= 2) out->caps |= kCapInject;
    out->caps |= strongCaps;

    out->structScore = StructureScore(*out);
    return true;
}

// ---- 缓存 ----
std::mutex                                  g_mtx;
std::unordered_map<std::string, Profile>    g_cache;
uint64_t                                    g_hits = 0;
uint64_t                                    g_misses = 0;
constexpr size_t                            kCacheMax = 32768;

}  // namespace

// ===========================================================================
//  计分
// ===========================================================================

// 结构分：**单项足够强的直接给高分**，弱项只叠加。
//  阈值（file_rules 用）：>=5 强、3~4 中、<=2 无。
int StructureScore(const Profile& p) {
    // 纯资源 DLL（*Res.dll / *msg.dll / comres.dll）天然「无导入表 + 时间戳 0」，
    // 它们不是代码载体，PE 结构异常在这里没有鉴别力 —— 一律 0 分。
    // 实测：不排除这一条时，System32 前 1200 个文件里 99 个被判「中」，
    // 全部是语言资源包，一次扫描就能刷满消息中心。
    if (!p.isPe || !p.hasCode) return 0;

    int s = 0;

    // ★ .NET 程序集只保留「真正指示加壳」的项。
    //   托管镜像的常态就是：导入表里只有一个 mscoree 跳板（甚至为空）、
    //   IL 与元数据区熵很高、确定性构建把时间戳固定成 0。
    //   把这三条算进分里，等于给每个 .NET DLL 都贴上"加壳"标签 ——
    //   实测 AppData 下 187 个高分文件全部是托管库（含微软自家的
    //   PresentationFramework.dll），一次快扫就能把消息中心刷满。
    if (p.isDotNet) {
        if (p.epOutsideCode)    s += 5;   // 托管镜像的 EP 一定在 stub 里，跑出去就是壳
        if (p.packedName)       s += 2;
        if (p.weirdSectionName) s += 2;
        if (p.wxSection)        s += 1;
        return s;
    }
    if (p.epOutsideCode)    s += 5;   // ★ 最强：入口点不在代码段 —— 单项即到定罪阈值
    if (p.packedName)       s += 2;   // 区段名直接写着壳的名字
    if (p.noImports)        s += 2;   // 全部动态解析
    if (p.weirdSectionName) s += 2;   // 伪随机段名
    if (p.zeroRawExec)      s += 1;
    if (p.hugeVirtualGap)   s += 1;
    if (p.wxSection)        s += 1;
    if (p.highEntropy)      s += 1;
    if (p.epInLastSection)  s += 1;
    if (p.badTimestamp)     s += 1;
    return s;
}

bool HasMaliciousCapCombo(const Profile& p) {
    if (!p.isPe || !p.hasCode) return false;
    if (p.isDebugger) return false;                    // 调试器：注入是本职
    const unsigned c = p.caps;
    if ((c & kCapInject) && (c & kCapNet)) return true;                        // 远控
    if ((c & kCapCred) && ((c & kCapNet) || (c & kCapAnti))) return true;      // 窃密
    if ((c & kCapSpy) && ((c & kCapNet) || (c & kCapInject))) return true;     // 键盘记录
    if ((c & kCapCrypto) && (c & kCapEnum) && (c & kCapExec)) return true;     // 勒索
    if ((c & kCapInject) && (c & kCapPriv) && (c & kCapService)) return true;  // 无文件驻留
    // ⑥ 注入 + 枚举 + 服务操作 = 驻留型 RAT（不联网也能下发，靠别的通道）
    //    实测恶意样本里 11 个是「注入+监视+枚举+服务+执行」这个形状，
    //    旧五条一条都不命中 —— 它们不走 socket，所以"注入+联网"抓不到。
    if ((c & kCapInject) && (c & kCapEnum) && (c & kCapService)) return true;
    return false;
}

int CapabilityScore(const Profile& p, bool signedOk, bool hasVendor) {
    if (!p.isPe || !p.hasCode) return 0;
    if (signedOk) return 0;                    // 有效签名 → 不按能力画像判（能力是壳也能导入）

    if (!HasMaliciousCapCombo(p)) return 0;

    // ---- 调试器：注入/读写内存/枚举进程都是本职 ----
    //  gdb.exe 导入 CreateRemoteThread + WriteProcessMemory + ReadProcessMemory +
    //  SetThreadContext 全套，按能力表看与注入器无异。用调试 API 的存在与否区分。
    if (p.isDebugger) return 0;

    // ---- 体量门：大文件不是 stub ----
    //  实测 chrome-headless-shell.exe（Playwright 的 Chromium，217MB）导入
    //  VirtualAllocEx+WriteProcessMemory+CreateRemoteThread+CryptUnprotectData ——
    //  它是浏览器，这些能力全是本职。恶意 stub 极少超过 16MB（那种是打包型，
    //  该由结构/哈希/内容规则负责），所以大文件最高只记旁证。
    if (p.fileSize > 16ull * 1024 * 1024) return 1;

    // ---- 强组合为什么要再过一道门槛 ----
    //  实测：notepad.exe 的导入里就有「反调试 + 键鼠/屏幕监视 + 提权 + 拉起进程」四类，
    //  curl 有「反调试 + 联网 + 加解密 + 目标枚举」，我们自己的主防更是七类齐全。
    //  也就是说「导入表里有什么」只能证明**能力**，不能证明**意图** ——
    //  任何带沙箱、调试器、注入组件的正常软件都会命中。
    //  ⇒ 只有再缺一样「攻击者要付成本才能伪造」的东西，才升到定罪档：
    //     · 没有版本资源（银狐 stub 的典型形态：一个字段都不填）
    //     · 或结构分 ≥3（加壳/EP 异常，正常软件不这么编译）
    //  再加第三道门槛：**导入规模**。
    //     良性大型程序的能力面天然极宽 —— 实测 ffmpeg.exe 导入 37 个 DLL / 889 个函数，
    //     gdb.exe 32/755，它们把注入、监视、加密、联网全占了。而恶意 stub 通常
    //     5~13 个 DLL / 100~400 个函数（自带的功能就那些）。
    //     "小导入表 + 恶意能力组合 + 无厂商" 才是真形态；大型程序一律只记旁证。
    if (!hasVendor || p.structScore >= 3) {
        if (p.importDlls <= 16) return 2;
    }
    return 1;                                   // 有厂商信息 / 结构正常 / 大导入表 → 只记旁证
}

std::string StructureWhy(const Profile& p) {
    std::string w;
    auto add = [&w](const char* s) {
        if (!w.empty()) w += "、";
        w += s;
    };
    if (p.epOutsideCode)    add("入口点不在任何可执行区段（壳）");
    if (p.packedName)       add("区段名为加壳器特征名");
    if (p.noImports)        add("无导入表（全部动态解析）");
    if (p.weirdSectionName) add("区段名非可打印/为空");
    if (p.zeroRawExec)      add("可执行区段无文件数据（仅内存展开）");
    if (p.hugeVirtualGap)   add("虚拟大小远大于文件大小（解包空间）");
    if (p.wxSection)        add("存在可写且可执行区段");
    if (p.highEntropy)      add("代码区段高熵（加密/压缩）");
    if (p.epInLastSection)  add("入口点位于最后一个区段");
    if (p.badTimestamp)     add("编译时间戳异常（0/未来/过旧）");
    return w;
}

std::string CapabilityWhy(const Profile& p) {
    std::string w;
    auto add = [&w](const char* s) {
        if (!w.empty()) w += "+";
        w += s;
    };
    if (p.caps & kCapInject)  add("进程注入");
    if (p.caps & kCapCred)    add("凭据读取");
    if (p.caps & kCapAnti)    add("反调试");
    if (p.caps & kCapNet)     add("联网");
    if (p.caps & kCapSpy)     add("键鼠/屏幕监视");
    if (p.caps & kCapPriv)    add("提权");
    if (p.caps & kCapCrypto)  add("加解密");
    if (p.caps & kCapEnum)    add("目标枚举");
    if (p.caps & kCapService) add("服务操作");
    if (p.caps & kCapExec)    add("拉起进程");
    return w;
}

bool Analyze(const std::string& path, Profile* out) {
    if (!out) return false;
    *out = Profile{};
    if (path.empty()) return false;
    return AnalyzeImpl(path, out, nullptr);
}

bool AnalyzeVerbose(const std::string& path, Profile* out, std::vector<std::string>* apiHits) {
    if (!out) return false;
    *out = Profile{};
    if (apiHits) apiHits->clear();
    if (path.empty()) return false;
    return AnalyzeImpl(path, out, apiHits);
}

Profile AnalyzeCached(const std::string& path) {
    {
        std::lock_guard<std::mutex> lk(g_mtx);
        auto it = g_cache.find(path);
        if (it != g_cache.end()) { ++g_hits; return it->second; }
        ++g_misses;
    }
    Profile p;
    AnalyzeImpl(path, &p, nullptr);        // 解析在锁外（I/O 不占锁）
    {
        std::lock_guard<std::mutex> lk(g_mtx);
        if (g_cache.size() >= kCacheMax) g_cache.clear();
        g_cache.emplace(path, p);
    }
    return p;
}

void CacheStats(uint64_t* hits, uint64_t* misses, size_t* size) {
    std::lock_guard<std::mutex> lk(g_mtx);
    if (hits)   *hits = g_hits;
    if (misses) *misses = g_misses;
    if (size)   *size = g_cache.size();
}

void CacheClear() {
    std::lock_guard<std::mutex> lk(g_mtx);
    g_cache.clear();
    g_hits = g_misses = 0;
}

}  // namespace pep
}  // namespace sf
