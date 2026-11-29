// slice.h — 大文件全量扫描与分片取样（Silvox 引擎的超大样本通道）
//
// ===========================================================================
//  ★ 为什么不能再"抽样 96MB"
// ===========================================================================
//  v1.0.1 对 >96MB 的文件取「头 64MB + 中部 8×1MB + 尾 24MB」拼成 96MB。
//  对 2GB 的样本，这意味着 **99.6% 的字节从未被看过**。恶意载荷只要不在
//  头部、不在 8 个 1MB 窗口里、不在尾部，就会被判成干净 —— 那不是漏报，
//  那是根本没检测。
//
//  ★ 为什么不能简单地"每 96MB 切一刀全部跑一遍"
// ===========================================================================
//  两个硬约束：
//    ① 成本：特征提取约 48ms/MB（实测 42MB 文件 2037ms），2GB 全量 = 90 秒。
//       扫描平台单样本超时一般 30 秒级，全量重跑会把结论变成 ERROR。
//    ② 正确性：EMBER 2568 维里约 1800 维（节表/导入导出/数据目录/RichHeader）
//       **全靠 PE 头解析**。第 2 片开始没有 MZ 头，ExtractFromBytes 直接
//       返回「不是 PE」。裸切片等于切了也提不出特征。
//
//  ⇒ 所以是**两段式**：
//       第一段（本文件 Sweep）：顺序读完全量，只做两件廉价事 ——
//         每 4MB 块算香农熵（找压缩/加密区）、扫 MZ 并验证 PE 签名（找内嵌样本）。
//         2GB 目标 2~4 秒，内存恒定 4MB。
//       第二段（main.cpp）：只对**有证据的**位置做完整特征提取 ——
//         文件头 + 每个内嵌 PE + 熵最高的少数几块（拼合成头）。
//       预算默认 20 秒，超预算立刻收手并标 truncated。
//
//  ★ 合成头为什么可以接受
//    对"没有 PE 头的高熵区"取片时，前置原文件的 PE 头（64KB）拼成伪 PE，
//    这样 1800 维结构特征能被算出来（来自真头），内容类特征（直方图/熵/字符串）
//    来自该片。语义上它是"把这段内容套进原文件的骨架里看像不像恶意"，
//    比抽样窗口强得多，但**不如**真实 PE 可靠 —— 所以输出里必须带
//    synthetic:true，裁决层不得把它当铁证。

#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace sf {
namespace slice {

// 内嵌 PE 候选（已通过 MZ + e_lfanew 合理性 + "PE\0\0" 三重验证）
struct PeCandidate {
    uint64_t off = 0;      // 相对文件头的偏移
    uint64_t limit = 0;    // 该 PE 自身的字节长度（按节表算，含头部）；0 = 算不出来
};

struct Report {
    uint64_t size = 0;                 // 文件真实字节数
    uint32_t blocks = 0;               // 扫过的 4MB 块数
    double   maxEntropy = 0.0;         // 单块最高熵（0~8）
    double   avgEntropy = 0.0;         // 全文件平均熵（按块加权）
    uint64_t packedBytes = 0;          // 熵 > 7.2 的块累计字节（压缩/加密区估计）
    int      embeddedCount = 0;        // 内嵌 PE 总数（可能多于 embedded.size()）
    std::vector<PeCandidate> embedded; // 最多 maxEmbedded 个（按 offset 升序）
    std::vector<uint64_t> hotOffsets;  // 高熵块偏移（按熵降序，最多 8 个）
};

// 顺序全量扫描。maxBytes 是硬上限（超过部分不扫，仅在调用方已按 2GB 拦过时冗余）。
// 失败（打不开/读错误）返回 false。
bool Sweep(const std::string& pathU8, Report& out, std::string* err,
           uint64_t maxBytes = 2048ull * 1024 * 1024, int maxEmbedded = 16);

// 一个待打分的片段（只用于内嵌 PE）
struct Piece {
    uint64_t    off = 0;
    uint64_t    len = 0;
    bool        syntheticHead = false;  // 恒 false；留字段是为了输出契约稳定
    const char* kind = "embedded";      // "embedded"
};

// 依 Report 规划要打分的片段。
//
// ★ 只含内嵌 PE，**不含文件头、不含高熵块** —— 这是实测决定的，不是设计洁癖：
//   同一个干净的 594MB NSIS 安装包，三种入口的分数是
//       抽样（v1.0.1 构造）0.399 → 连续 96MB 首片 0.734 → 合成头 96MB 片 0.783
//   后两者来自模型训练分布之外（训练集是 ≤96MB 的真实文件，没有"96MB 连续
//   压缩流"这种形态），分数不可解释，会把干净安装包打成高危。
//   而内嵌 PE 是**真 PE 文件**，特征空间与训练集同构，分数可信。
//   ⇒ 超大字体的检出能力来自"从里面挖出真样本"，不来自"给压缩流打分"。
//   压缩流本身只作为 packed_ratio / entropy 元信息输出，让上层知道"静态判据弱"。
void PlanPieces(const Report& rep, int maxPieces, std::vector<Piece>& out);

// 读片段到内存；syntheticHead 时前置原文件前 kHeadBytes 字节。
// 返回的 buffer 长度 ≤ 96MB（切片层自有上限），可直接喂后续分析。
bool ReadPiece(const std::string& pathU8, const Piece& p, std::vector<uint8_t>& out,
               std::string* err);

// 合成头取多长。前 64KB 足以覆盖 DOS 头 + NT 头 + 节表 + 数据目录；
// 导入表/导出表在节里，不在这 64KB 内，故 imports/exports 组会偏低 —— 已知近似。
constexpr size_t kHeadBytes = 64ull * 1024;

}  // namespace slice
}  // namespace sf
