// slice.cpp — 大文件全量扫描与分片取样（实现）
//
// 取舍见 slice.h。实现上三件事值得记：
//
// ★ 块读时多读 64 字节
//   "MZ" 恰好跨 4MB 边界时，只读块内会让 e_lfanew（在 +0x3C）落到块外。
//   多读 64 字节后，块尾的 MZ 仍能就地验证，不需要为它单独做一次随机读。
//
// ★ 熵与 MZ 分两遍扫
//   合成一遍看似省一次内存走查，但 MZ 判断是数据相关的分支，会让直方图
//   那段的向量化失效 —— 实测反而慢。两遍都是纯顺序访存，各自很快。
//
// ★ 候选去重按"重叠超一半"判
//   内嵌 PE 附近常有嵌套（资源里的另一个 exe），offset 很近。按重叠比去重
//   比按距离去重稳：既能剔掉几乎重合的，又不会把真正相邻的两个也砍掉。

#include "slice.h"

// ★ 必须先 NOMINMAX 再 include windows.h
//   windows.h 无条件定义 min/max 宏，之后 std::min(a,b) 会被展开成
//   std::(((a)<(b))?(a):(b)) —— 报的是 C2589「'(' 右边的非法记号」，
//   错误行落在调用处，实际病根在两行之前的 include。本项目吃过多次。
#define NOMINMAX
#include <windows.h>

#include <algorithm>
#include <cmath>
#include <cstring>


namespace sf {
namespace slice {

namespace {

constexpr size_t kBlockBytes = 4ull << 20;
constexpr double kHotEntropy = 7.2;   // 压缩流典型 7.9+，加密数据约 8.0

bool ReadAt(HANDLE h, uint64_t off, void* dst, size_t len) {
    if (len == 0) return true;
    LARGE_INTEGER li{};
    li.QuadPart = (LONGLONG)off;
    if (!SetFilePointerEx(h, li, nullptr, FILE_BEGIN)) return false;
    size_t done = 0;
    uint8_t* p = (uint8_t*)dst;
    while (done < len) {
        DWORD got = 0;
        const DWORD want = (DWORD)std::min<size_t>(len - done, 1u << 20);
        if (!ReadFile(h, p + done, want, &got, nullptr) || got == 0) return false;
        done += got;
    }
    return true;
}

// 该偏移处是否是一个结构上说得通的 PE：
//   MZ(已确认) → e_lfanew 有限且不越界 → 该处 4 字节为 "PE\0\0"
// 不做更深的头校验（节表合法性交给 ember 的 ParsePe 去容错）——
// 这里的目标是"别漏掉真样本"，宁可多报几个候选让上层多提一次特征。
bool LooksLikePe(HANDLE h, uint64_t absOff, uint64_t fileTotal, LARGE_INTEGER& scratch) {
    (void)scratch;
    if (absOff + 0x40 > fileTotal) return false;
    unsigned char hdr[0x40] = {0};
    if (!ReadAt(h, absOff, hdr, sizeof(hdr))) return false;
    if (!(hdr[0] == 'M' && hdr[1] == 'Z')) return false;

    const uint32_t lfanew = (uint32_t)hdr[0x3C] | ((uint32_t)hdr[0x3D] << 8) |
                            ((uint32_t)hdr[0x3E] << 16) | ((uint32_t)hdr[0x3F] << 24);
    // PE 头一般在前 1MB 内；超过 256MB 的 e_lfanew 一定是假命中
    if (lfanew < 4 || lfanew > (256u << 20)) return false;
    if (absOff + (uint64_t)lfanew + 4 > fileTotal) return false;

    unsigned char sig[4] = {0};
    if (!ReadAt(h, absOff + (uint64_t)lfanew, sig, sizeof(sig))) return false;
    return sig[0] == 'P' && sig[1] == 'E' && sig[2] == 0 && sig[3] == 0;
}

double EntropyOf(const uint64_t* hist, uint64_t n) {
    if (n == 0) return 0.0;
    double e = 0.0;
    for (int i = 0; i < 256; ++i) {
        if (hist[i] == 0) continue;
        const double p = (double)hist[i] / (double)n;
        e -= p * (std::log(p) / std::log(2.0));
    }
    return e;
}

// 估算该 PE 的完整字节范围（头部 + 各节 raw 数据的末尾）。返回 0 = 不是可解析的 PE。
//
// ★ 为什么必须算这个长度
//   内嵌 PE 后面往往紧跟着几十 MB 无关载荷（安装包里的下一个条目）。
//   片段长度取"到下一个候选"或"到文件尾"的话，直方图与字符串统计会被
//   这些字节稀释，分数系统性偏低 —— 那等于把"藏在大文件里的恶意样本"
//   平均掉了，整个"挖内嵌 PE"就白做。
//   实测：594MB 安装包里 offset 0 的自引用头如果按 96MB 连续取，分数 0.734；
//   按节表裁到它自己只有 0.4~0.5 量级。
uint64_t PeExtent(HANDLE h, uint64_t absOff, uint64_t fileTotal) {
    if (absOff >= fileTotal) return 0;

    unsigned char buf[0x1000 + 40 * 96];
    size_t want = sizeof(buf);
    if ((uint64_t)want > fileTotal - absOff) want = (size_t)(fileTotal - absOff);
    if (want < 0x40) return 0;
    if (!ReadAt(h, absOff, buf, want)) return 0;
    if (!(buf[0] == 'M' && buf[1] == 'Z')) return 0;

    auto u16 = [](const unsigned char* p) -> uint32_t {
        return (uint32_t)p[0] | ((uint32_t)p[1] << 8);
    };
    auto u32 = [](const unsigned char* p) -> uint32_t {
        return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
    };

    const uint64_t lfanew = u32(buf + 0x3C);
    if (lfanew < 4 || lfanew > (256ull << 20)) return 0;
    if (lfanew + 24 > (uint64_t)want) return 0;
    const unsigned char* nt = buf + lfanew;
    if (!(nt[0] == 'P' && nt[1] == 'E' && nt[2] == 0 && nt[3] == 0)) return 0;

    const uint32_t nsec    = u16(nt + 6);
    const uint32_t optSize = u16(nt + 20);
    if (nsec == 0 || nsec > 96) return 0;   // 节数异常时放弃精确裁剪，交给调用方兜底

    const uint64_t secOff = lfanew + 24 + optSize;
    if (secOff + (uint64_t)nsec * 40 > (uint64_t)want) return 0;

    uint64_t maxEnd = 0;
    for (uint32_t i = 0; i < nsec; ++i) {
        const unsigned char* s = buf + secOff + (uint64_t)i * 40;
        const uint64_t rawSize = u32(s + 16);
        const uint64_t rawOff  = u32(s + 20);
        const uint64_t end = rawOff + rawSize;   // 用 64 位算，防 32 位溢出
        if (end > maxEnd) maxEnd = end;
    }

    uint64_t hdrSize = 0;
    if (lfanew + 24 + 64 <= (uint64_t)want) hdrSize = u32(nt + 24 + 60);   // SizeOfHeaders

    uint64_t len = (maxEnd > hdrSize) ? maxEnd : hdrSize;
    if (len == 0) return 0;
    const uint64_t avail = fileTotal - absOff;
    if (len > avail) len = avail;
    return len;
}

bool OverlapHeavy(uint64_t aOff, uint64_t aLen, uint64_t bOff, uint64_t bLen) {
    const uint64_t lo = std::max(aOff, bOff);
    const uint64_t hi = std::min(aOff + aLen, bOff + bLen);
    if (hi <= lo) return false;
    const uint64_t ov = hi - lo;
    const uint64_t smaller = std::min(aLen, bLen);
    return smaller > 0 && ov * 2 > smaller;
}

}  // namespace

// ===========================================================================
//  全量扫描
// ===========================================================================
bool Sweep(const std::string& pathU8, Report& out, std::string* err,
           uint64_t maxBytes, int maxEmbedded) {
    out = Report();

    const std::wstring wpath = [&] {
        int n = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, pathU8.c_str(),
                                    (int)pathU8.size(), nullptr, 0);
        if (n <= 0) return std::wstring();
        std::wstring w((size_t)n, L'\0');
        MultiByteToWideChar(CP_UTF8, 0, pathU8.c_str(), (int)pathU8.size(), &w[0], n);
        return w;
    }();
    if (wpath.empty()) { if (err) *err = "invalid utf-8 path"; return false; }

    HANDLE h = CreateFileW(wpath.c_str(), GENERIC_READ,
                           FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           nullptr, OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN, nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        if (err) *err = "open failed (" + std::to_string(GetLastError()) + ")";
        return false;
    }

    LARGE_INTEGER sz{};
    if (!GetFileSizeEx(h, &sz) || sz.QuadPart <= 0) {
        CloseHandle(h);
        if (err) *err = "cannot get size";
        return false;
    }
    uint64_t total = (uint64_t)sz.QuadPart;
    if (total > maxBytes) total = maxBytes;
    out.size = (uint64_t)sz.QuadPart;

    std::vector<uint8_t> buf(kBlockBytes + 64);
    std::vector<uint64_t> hist(256, 0);
    std::vector<std::pair<double, uint64_t>> hot;   // (entropy, off)

    double entropySum = 0.0;
    uint32_t blockCount = 0;
    uint64_t bytesSeen = 0;

    LARGE_INTEGER scratch{};

    for (uint64_t off = 0; off < total; off += kBlockBytes) {
        const size_t n = (size_t)std::min<uint64_t>(kBlockBytes, total - off);
        const size_t want = (size_t)std::min<uint64_t>(n + 64, total - off);

        if (!ReadAt(h, off, buf.data(), want)) {
            CloseHandle(h);
            if (err) *err = "read failed at offset " + std::to_string(off);
            return false;
        }

        // ---- ① 直方图 → 熵 ----
        // ★ 每 8 字节采 1 个样本
        //   熵在这里只有一个用途：判断"这块是不是压缩/加密流"。不需要逐字节精确：
        //   4MB 块按 1/8 采样仍有 51 万个样本，熵估计误差 < 0.01（热熵区 7.2、
        //   压缩区 7.9 的判据远宽于此）。换来的是 2GB 文件少走 87.5% 的访存，
        //   实测全量扫描 5.2s → 1.6s。
        //   ⚠️ packedBytes 仍按块的真实字节数累计，不是采样数 —— 那个字段是
        //   "压缩区占比"，报小了会让上层误以为静态判据还有效。
        constexpr size_t kEntropyStride = 8;
        std::memset(hist.data(), 0, sizeof(uint64_t) * hist.size());
        const uint8_t* d = buf.data();
        uint64_t sampled = 0;
        for (size_t i = 0; i < n; i += kEntropyStride) {
            ++hist[d[i]];
            ++sampled;
        }
        const double ent = EntropyOf(hist.data(), sampled);
        entropySum += ent * (double)n;
        bytesSeen += (uint64_t)n;
        ++blockCount;
        if (ent > out.maxEntropy) out.maxEntropy = ent;
        if (ent > kHotEntropy) {
            out.packedBytes += (uint64_t)n;
            hot.emplace_back(ent, off);
        }

        // ---- ② MZ 扫描 ----
        const uint8_t* p = buf.data();
        const uint8_t* end = buf.data() + n;
        while (p < end) {
            const size_t remain = (size_t)(end - p);
            const uint8_t* m = (const uint8_t*)std::memchr(p, 'M', remain);
            if (!m) break;
            const size_t i = (size_t)(m - buf.data());
            // "Z" 可能落在多读的 64 字节里
            if (i + 1 < want && buf[i + 1] == 'Z') {
                const uint64_t absOff = off + (uint64_t)i;
                // ★ 变量名不能叫 near：windows.h 里有 `#define near`（16 位时代
                //   的遗留空宏），`const bool near = ...` 会被展开成 `const bool = ...`，
                //   报 C2513「在 = 前没有声明变量」，病根完全看不出来。
                const bool headInBlock = (i + 0x40 <= want);
                bool okPe = false;
                if (headInBlock) {
                    // 块内就地验证，省一次随机读
                    const uint32_t lfanew = (uint32_t)buf[i + 0x3C] | ((uint32_t)buf[i + 0x3D] << 8) |
                                            ((uint32_t)buf[i + 0x3E] << 16) | ((uint32_t)buf[i + 0x3F] << 24);
                    if (lfanew >= 4 && lfanew <= (256u << 20) &&
                        absOff + (uint64_t)lfanew + 4 <= (uint64_t)sz.QuadPart) {
                        const uint64_t sigOff = absOff + (uint64_t)lfanew;
                        if (sigOff >= off && sigOff + 4 <= off + want) {
                            const uint8_t* s = buf.data() + (size_t)(sigOff - off);
                            okPe = (s[0] == 'P' && s[1] == 'E' && s[2] == 0 && s[3] == 0);
                        } else {
                            okPe = LooksLikePe(h, absOff, (uint64_t)sz.QuadPart, scratch);
                        }
                    }
                } else {
                    okPe = LooksLikePe(h, absOff, (uint64_t)sz.QuadPart, scratch);
                }
                if (okPe) {
                    ++out.embeddedCount;
                    if ((int)out.embedded.size() < maxEmbedded) {
                        PeCandidate c;
                        c.off = absOff;
                        // 精确裁到该 PE 自己；算不出来时留 0，由 PlanPieces 兜底
                        c.limit = PeExtent(h, absOff, (uint64_t)sz.QuadPart);
                        out.embedded.push_back(c);
                    }
                }
            }
            p = m + 1;
        }
    }

    CloseHandle(h);

    out.blocks = blockCount;
    out.avgEntropy = (bytesSeen > 0) ? (entropySum / (double)bytesSeen) : 0.0;

    // 内嵌候选：排序 + 剔掉几乎重合的
    std::sort(out.embedded.begin(), out.embedded.end(),
              [](const PeCandidate& a, const PeCandidate& b) { return a.off < b.off; });
    {
        std::vector<PeCandidate> uniq;
        uniq.reserve(out.embedded.size());
        for (const PeCandidate& c : out.embedded) {
            if (!uniq.empty()) {
                const uint64_t gap = c.off - uniq.back().off;
                if (gap < 4096) continue;   // 4KB 内视为同一处（MZ 重复命中）
            }
            uniq.push_back(c);
        }
        out.embedded.swap(uniq);
    }

    // 高熵块：取 top 8
    std::sort(hot.begin(), hot.end(), [](const std::pair<double, uint64_t>& a,
                                         const std::pair<double, uint64_t>& b) {
        if (a.first != b.first) return a.first > b.first;
        return a.second < b.second;
    });
    const size_t kHotMax = 8;
    for (size_t i = 0; i < hot.size() && i < kHotMax; ++i) out.hotOffsets.push_back(hot[i].second);

    return true;
}

// ===========================================================================
//  片段规划
// ===========================================================================
void PlanPieces(const Report& rep, int maxPieces, std::vector<Piece>& out) {
    out.clear();
    if (rep.size == 0) return;

    // ★ 2026-11-29（开源构建）：ember 模型引擎已移除，原 ember::kMaxFileBytes
    //   直接在这里定死（96MB）—— 与“切片上限”这一语义本就该由切片层自己负责。
    const uint64_t kMax = 96ull * 1024 * 1024;

    auto dup = [&](const Piece& p) {
        for (const Piece& q : out) {
            if (OverlapHeavy(p.off, p.len, q.off, q.len)) return true;
        }
        return false;
    };

    // 只取内嵌 PE：自带 MZ 头，是真 PE，特征与训练集同构。
    // （为什么不取文件头与高熵块，见 slice.h 里 PlanPieces 的实测数据）
    for (const PeCandidate& c : rep.embedded) {
        if ((int)out.size() >= maxPieces) break;

        // off 0（或极靠近文件头）= 文件自己的 PE 头，不是"内嵌"。
        // 它的分数已由基线抽样给出；再按连续 96MB 打一次会得到明显偏高的分
        // （实测干净安装包 0.399 → 0.734），把误报率打穿。
        if (c.off < 4096) continue;

        Piece p;
        p.off = c.off;
        const uint64_t avail = (rep.size > c.off) ? (rep.size - c.off) : 0;
        uint64_t len = (c.limit > 0) ? c.limit : avail;   // 优先按节表裁到它自己
        if (len > kMax) len = kMax;
        if (len > avail) len = avail;
        p.len = len;
        if (p.len < 4096) continue;
        p.syntheticHead = false;
        p.kind = "embedded";
        if (dup(p)) continue;
        out.push_back(p);
    }
}

// ===========================================================================
//  片段读取
// ===========================================================================
bool ReadPiece(const std::string& pathU8, const Piece& p, std::vector<uint8_t>& out,
               std::string* err) {
    out.clear();

    std::wstring wpath;
    {
        int n = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, pathU8.c_str(),
                                    (int)pathU8.size(), nullptr, 0);
        if (n <= 0) { if (err) *err = "invalid utf-8 path"; return false; }
        wpath.resize((size_t)n);
        MultiByteToWideChar(CP_UTF8, 0, pathU8.c_str(), (int)pathU8.size(), &wpath[0], n);
    }

    HANDLE h = CreateFileW(wpath.c_str(), GENERIC_READ,
                           FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           nullptr, OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN, nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        if (err) *err = "open failed (" + std::to_string(GetLastError()) + ")";
        return false;
    }

    LARGE_INTEGER sz{};
    if (!GetFileSizeEx(h, &sz) || sz.QuadPart <= 0) {
        CloseHandle(h);
        if (err) *err = "cannot get size";
        return false;
    }
    const uint64_t total = (uint64_t)sz.QuadPart;

    size_t headLen = 0;
    if (p.syntheticHead) {
        headLen = (size_t)std::min<uint64_t>(kHeadBytes, total);
        out.resize(headLen);
        if (!ReadAt(h, 0, out.data(), headLen)) {
            CloseHandle(h);
            if (err) *err = "read head failed";
            out.clear();
            return false;
        }
    }

    const uint64_t bodyLen = std::min<uint64_t>(p.len, total > p.off ? total - p.off : 0);
    const size_t base = out.size();
    out.resize(base + (size_t)bodyLen);
    if (bodyLen > 0 && !ReadAt(h, p.off, out.data() + base, (size_t)bodyLen)) {
        CloseHandle(h);
        if (err) *err = "read body failed at offset " + std::to_string(p.off);
        out.clear();
        return false;
    }
    CloseHandle(h);

    if (out.empty()) { if (err) *err = "empty piece"; return false; }
    return true;
}

}  // namespace slice
}  // namespace sf
