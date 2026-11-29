#pragma once
// ===========================================================================
//  产品版本号 —— 自动更新唯一的比较基准
//
//  ★★★ 为什么必须先有这个文件（2026-11-01）：
//    在这之前整个工程**没有本地版本号**。exe 的 VERSIONINFO 由
//    tools/update_ver.cpp 注入，内容是写死的 "1.0.0-preview" ——
//    preview4 和 preview5 的版本资源**一模一样**。
//    于是"官网版本比我高吗"这个判断根本无从做起：程序不知道自己是哪一版。
//    所以自动更新的第一块地基不是 HTTP、不是下载、也不是更新器，是这个常量。
//
//  ★ 构建时可用 /DSF_PRODUCT_VERSION=\"1.0.1\" 覆盖（构建脚本传参）；
//    不传就用下面的默认值，与当前在发的版本一致。
//
//  ★★ 版本号只能单调前进。往回退会让老机器把"新版本"当成更新去装，
//     装完版本号更小，下次开机再装一遍 —— 无限更新循环。
//
//  ★★★ 2026-11-29：对外版本改用 semver（"1.0.0"），previewN 成为历史格式。
//     老装机机器上 version.txt 仍是 "preview7"，更新器按 ParseVerKey 把
//     semver 视为更新的一代，保证升级链不断；此处只写当前版本串本身。
// ===========================================================================

#ifndef SF_PRODUCT_VERSION
#define SF_PRODUCT_VERSION "1.0.0"
#endif

// 同一版本内的构建序号。previewN 不变但要重发时递增，用来区分"同版本重打"。
// 0 表示未指定。比较规则：version 相同再看 build，build 更大也算有更新。
#ifndef SF_BUILD_SEQ
#define SF_BUILD_SEQ 0
#endif

namespace sf {
namespace version {

/** 编译进程序的版本串，如 "1.0.0"（历史版本是 "preview7"）。 */
inline constexpr const char* kProductVersion = SF_PRODUCT_VERSION;

/** 编译进程序的构建序号。 */
inline constexpr long long kBuildSeq = SF_BUILD_SEQ;

}  // namespace version
}  // namespace sf
