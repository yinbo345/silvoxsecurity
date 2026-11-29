#pragma once
// ===========================================================================
//  自动更新 · 下载与就绪（第二阶段）
//
//  流程（顺序不能改，任何一步不过就整包丢弃）：
//    ① 下载 manifest.json + manifest.json.sig
//    ② 验签：先比"实际 sha256 == 签名里自称的 sha256"，再走 ECDSA 验签
//    ③ 下载更新包 zip
//    ④ 整包 sha256 与官网清单给的 sha256 比对
//    ⑤ 解压到暂存目录
//    ⑥ **逐文件**核对 sha256（清单里每个文件都比）—— 这才是真正的安全边界
//    ⑦ 写 update_state.json（state=ready），GUI 顶部细条据此出现
//
//  ★ 为什么 ② 和 ⑥ 都要：签名保证"这份清单是我们发的"，逐文件核对保证
//    "解出来的内容就是清单说的那样"。少任何一条都留了缺口：
//    只验签不核对 → zip 被换掉仍会装；只核对不验签 → 攻击者同时改清单和文件。
//
//  ★ 下载地址一律来自官网清单，主防**不做任何链接拼接/镜像轮换**（银泊 2026-11-01 定）。
// ===========================================================================

#include <string>

#include "updater.h"

namespace sf {
namespace updater {

/** 下载暂存根目录：%ProgramData%\SilvoxSecurity\update_cache */
std::string CacheRoot();

/** 本次更新的暂存子目录：<CacheRoot>\<latest> */
std::string StageDirFor(const std::string& latest);

/** update_state.json 的路径。 */
std::string UpdateStatePath();

/**
 * 读 update_state.json 里的最新版本号 —— **只有 state=ready 时才返回**。
 * @returns 版本串；没有就绪记录返回空串。
 */
std::string LatestStagedVersion();

/** 下载与校验的阶段结果。 */
struct StageResult {
  bool ok = false;
  std::string err;          ///< 失败原因（人话，可直接显示给用户）
  std::string latest;
  long long size = 0;
  std::string notesJson;
  bool sigOk = false;       ///< 清单签名通过
  bool zipOk = false;       ///< 整包 sha256 通过
  int fileCount = 0;        ///< 清单声明的文件数
  int verified = 0;         ///< 逐文件核对通过数
  std::string stagedDir;    ///< 解压后的目录（可直接交给 apply_update.bat）
  long long tookMs = 0;
};

/**
 * 走完 ①~⑦。**只在全部校验通过后才写 update_state.json** ——
 * 写早了会让 GUI 以为"已就绪"，而实际上包还没验过。
 * @param rv - 远端清单（需带 url / manifestUrl / sigUrl）。
 * @param out - 阶段结果。
 * @param timeoutMs - 单次 HTTP 超时。
 * @returns out.ok。
 */
bool DownloadAndStage(const RemoteVersion& rv, StageResult& out, unsigned long timeoutMs = 20000);

/**
 * 写 update_state.json（GUI 的 3 秒轮询读它）。
 * @param state - idle / checking / downloading / ready / failed。
 * @param latest - 最新版本号。
 * @param from - 本地版本号（可空）。
 * @param size - 包字节数。
 * @param notesJson - 更新内容（notes 原文，可空）。
 * @param extraJson - 追加字段（形如 ",\"k\":\"v\""，可空）。
 * @returns 写成功返回 true。
 */
bool WriteUpdateState(const std::string& state, const std::string& latest,
                      const std::string& from, long long size,
                      const std::string& notesJson, const std::string& extraJson = "");

}  // namespace updater
}  // namespace sf
