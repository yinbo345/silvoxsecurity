#pragma once
// ===========================================================================
//  自动更新 · 检查与落地（有 IO 的那一半）
//
//  与网络/文件/进程相关；纯逻辑在 updater.h，那个可以离线单测。
//
//  清单地址优先级：
//    1. %ProgramData%\SilvoxSecurity\update_source.txt 里的一行 URL（联调用，
//       指向本地 python -m http.server 就行；删掉即回官网）
//    2. 编译期默认：https://updates.silverfoxguard.dpdns.org/version.json
//
//  ★ 两个地址不要搞混：
//      · 扩展的版本清单是 silverfoxguard.dpdns.org/version.json（根，v1.6.x）
//      · 主防的版本清单是 updates.silverfoxguard.dpdns.org/version.json
//    不同主机名，拿错文件会直接解析失败（字段完全不同）。
// ===========================================================================

#include <string>

#include "updater.h"

namespace sf {
namespace updater {

/** 本地版本单一真相源：%ProgramData%\SilvoxSecurity\version.txt（一行，如 preview5）。 */
std::string InstalledVersionPath();

/**
 * 读本机版本。
 * @returns 版本串；文件不存在或内容不合法返回**空串**（= 未知）。
 * @note ★ 返回空不是错误：上一版装机的机器根本没有这个文件。
 *       调用方必须把空串交给 Decide()，由它按"未知 ⇒ 放行一次"处理。
 */
std::string ReadInstalledVersion();

/**
 * 读本机构建序号（version.txt 第二行，可选）。
 * @returns 序号；没有第二行/不合法返回 0，表示**未知**。
 * @note ★ 未知必须是 0 而不是 -1：IsNewer 里 0 的语义是"不比 build"，
 *       免得远端写个 build 就让所有同版本用户反复更新同一个包。
 */
long long ReadInstalledBuild();

/** 一次检查的完整结果，直接喂给 GUI。 */
struct CheckResult {
  bool ok = false;                         ///< 检查动作本身成功（HTTP + 解析）
  std::string err;                         ///< ok=false 时的原因，人话
  Decision decision = Decision::Unknown;   ///< 结论
  RemoteVersion remote;                    ///< 远端清单
  std::string localVersion;                ///< 本地版本串；空 = 未知
  bool localVersionKnown = false;          ///< version.txt 是否读到且合法
  long long localBuild = 0;                ///< 本地构建序号
  bool mandatory = false;                  ///< 低于 minSupported，界面提示更强
  long long checkedAtMs = 0;               ///< 检查时刻（GetTickCount64）
};

/**
 * 一次 GET，收进内存。
 * @param url - 完整地址（http/https，支持显式端口与 IPv6）。
 * @param timeoutMs - 超时。
 * @param maxBytes - 上限，<=0 表示不限。
 * @param body - 正文。
 * @param status - HTTP 状态码。
 * @param err - 失败原因（人话）。
 * @returns 拿到 200 且读完返回 true。
 */
bool HttpGetBody(const std::string& url, unsigned long timeoutMs, long long maxBytes,
                 std::string& body, unsigned long& status, std::string& err);

/**
 * 官网清单地址。被 update_source.txt 覆盖时返回覆盖值。
 */
std::string SourceUrl();

/** 覆盖文件路径（联调用）。 */
std::string SourceOverridePath();

/**
 * 拉一次清单并给结论。**不下载、不动文件、不起进程** —— 纯只读。
 * @param out - 结果。
 * @param timeoutMs - 单次 HTTP 超时。
 * @returns out.ok。
 */
bool CheckOnce(CheckResult& out, unsigned long timeoutMs = 15000);

/**
 * 决定名 → 字符串，给 GUI 直接用。
 * @returns "unknown" / "uptodate" / "available"。
 */
const char* DecisionName(Decision d);

/**
 * 序列化成一条扁平 JSON（服务端回包用）。notesJson 原样内联，不二次转义。
 * @param r - 检查结果。
 * @returns JSON 文本。
 */
std::string CheckResultJson(const CheckResult& r);

}  // namespace updater
}  // namespace sf
