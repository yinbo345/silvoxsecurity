#pragma once
// ===========================================================================
//  自动更新 —— 版本比较与清单解析（纯逻辑，不碰网络、不碰文件）
//
//  ★★★ 本文件严格按 docs/auto-update-plan.md §3.5 实现，别自行发明规则。
//    那份文档是 2026-10-25 定稿的，含判定表与三个"不要"；改这里之前先对照它。
//
//  与网络/文件/进程相关的部分在 update_apply.cpp，这里只放能离线单测的东西。
//
//  关键约定（照文档，不是照直觉）：
//    · 本地版本**单一真相源**是 %ProgramData%\SilvoxSecurity\version.txt
//      （安装器/更新器写），不是编译期常量 —— 常量的位置在 version.h，只作兜底。
//    · **未知版本 ⇒ 允许升级一次**。上一版装机的机器没有 version.txt，
//      若"读不到就不更新"，这批人永远升不上来（死锁）。
//    · 版本串有两种**合法形态**（2026-11-29 起）：
//        ① 正式版 semver：`1.0.0`（三段纯数字，拒绝 `1.0` / `1.0.0-beta` / `v1.0.0`）
//        ② 历史格式：`preview` + 十进制整数（`preview7`），只为兼容老装机机器
//      其余一律不认（清单坏了就别动，不要靠猜）。两者相比时 **semver 视为更新**
//      —— 1.0.0 是 previewN 的继任者，迁移与"不回退"都靠这一条。
//    · `minSupported` **只用来加强提示，不阻断使用**。安全产品强行让旧版
//      不可用，最容易演变成"打不开、又不知道为什么、还以为自己中毒了"。
// ===========================================================================

#include <functional>
#include <string>

namespace sf {
namespace updater {

/** 官网清单的内容。notes 是嵌套对象，这里原样保留给界面自己解析。 */
struct RemoteVersion {
  std::string latest;        ///< 最新版本，如 "preview5"
  long long build = 0;       ///< 同版本内的构建序号，0 = 未指定
  std::string minSupported;  ///< 最低受支持版本；低于它只加强提示，不阻断
  std::string url;           ///< 更新包直链（整包 zip）
  std::string sha256;        ///< 整包 sha256，64 位小写 hex
  long long size = 0;        ///< 整包字节数，0 = 不校验
  std::string manifestUrl;   ///< 清单直链（manifest.json）—— 验签对象
  std::string sigUrl;        ///< 签名直链（manifest.json.sig）
  std::string notesJson;     ///< notes 原始 JSON 文本（形如 {"title","pages":[...]}）
  std::string publishedAt;   ///< RFC3339，仅用于展示
};

/** 检查结论。★ 没有"太老太旧不能装"这一档 —— 见文件头最后一条。 */
enum class Decision {
  Unknown,    ///< 清单坏了/拿不到，保持现状不动
  UpToDate,   ///< 已是最新
  Available,  ///< 可以更新（含"本地版本未知"的情形）
};

/**
 * 把 "preview5" 解析成 5。
 * @param tag - 版本串。
 * @returns 序号；不合法返回 -1。
 * @note ★ 规则比直觉严格：只接受 `preview` + 纯数字（大小写不敏感、两端空白允许）。
 *       `v21-preview5` / `preview5-beta` / 裸 `5` 全部返回 -1。
 *       宽松解析会让"清单写坏了"被当成"有个新版本"，然后装上不该装的东西。
 * @note ★ 解析失败必须返回 -1 而不是 0 —— 0 会让未知版本被当成最老版本，
 *       于是每次开机都认为有更新。
 */
int ParsePreviewSeq(const std::string& tag);

/**
 * 比较两个版本串。任一侧不合法返回 0（= 不比、不动）。
 * @returns latest 更新则 1，更旧则 -1，相同或不可比则 0。
 */
int CompareVersion(const std::string& remote, const std::string& local);

/**
 * 综合 (version, build) 判断远端是否比本地新。
 * @param r - 远端清单。
 * @param localVersion - 本地版本串；**空串表示未知**（老机器没 version.txt）。
 * @param localBuild - 本地构建序号。
 * @returns true 表示应当更新。本地未知时返回 true（放行一次）。
 */
bool IsNewer(const RemoteVersion& r, const std::string& localVersion, long long localBuild);

/**
 * 给结论。
 * @param r - 远端清单（latest 为空 → Unknown）。
 * @param localVersion - 本地版本；空串 = 未知 ⇒ Available（放行一次）。
 * @param localBuild - 本地构建序号。
 * @returns 结论。
 */
Decision Decide(const RemoteVersion& r, const std::string& localVersion, long long localBuild);

/**
 * 是否低于 minSupported（只影响提示强度：要不要标"建议尽快更新"）。
 * @param r - 远端清单。
 * @param localVersion - 本地版本；空串视为未知，返回 false（未知不加强提示）。
 * @returns 低于最低支持版本返回 true。
 */
bool IsBelowMinSupported(const RemoteVersion& r, const std::string& localVersion);

/**
 * 解析官网清单。用 common.h 的 JsonGetString/JsonGetInt64 —— 清单是平铺的。
 * notes 是嵌套对象，这里按原文截出来塞进 notesJson，不做结构解析。
 * @param json - 原始文本。
 * @param out - 解析结果。
 * @param err - 失败原因（UTF-8）。
 * @returns 至少拿到 latest 与 url 才返回 true。
 */
bool ParseVersionJson(const std::string& json, RemoteVersion& out, std::string& err);

/**
 * 下载地址安全校验。★ 纵深防御，不是安全边界（边界是清单签名）。
 * @param url - 待检查地址。
 * @param err - 失败原因。
 * @returns 通过返回 true。要求 https；仅主机为回环地址时放行 http（本地联调）。
 */
bool IsSafeDownloadUrl(const std::string& url, std::string& err);

/**
 * 从平铺 JSON 里按原文截出一个嵌套值（形如 "notes": {...} 或 [...]）。
 * ★ 为什么不用完整解析器：清单里只有 notes 与 files 两个嵌套结构，
 *   为了它们引一个 JSON 库不值当；notes 的内容界面自己会 parse，这里只要原文。
 * @param json - 原始文本。
 * @param key - 键名（不含引号）。
 * @param out - 截出的原文（含首尾括号）。
 * @returns 截到返回 true。
 */
bool ExtractRawJsonValue(const std::string& json, const std::string& key, std::string& out);

/**
 * 遍历 JSON 数组里的每个对象（用于 manifest 的 files 列表）。
 * @param arrJson - 数组原文，形如 [{...},{...}]。
 * @param onEach - 每个元素的原文回调；返回 false 可提前中止。
 * @returns 遍历完成返回 true。
 */
bool ForEachJsonObject(const std::string& arrJson,
                        const std::function<bool(const std::string&)>& onEach);

/**
 * 自测：解析、比较、清单、URL 校验的断言。
 * @param report - 输出逐条结果。
 * @returns 全部通过返回 true。
 */
bool SelfTest(std::string& report);

}  // namespace updater
}  // namespace sf
