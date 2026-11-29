// pe_meta.h — PE 版本资源（OriginalFilename / Company 等）的唯一读取实现
//
// 【为什么要这个】
//   SigmaHQ 的 process_creation 规则里有 **511 条**用到 `OriginalFileName`
//   （占 43%）。这个字段正是抓"伪装成系统文件"的主力：
//   银狐把木马命名成 svchost.exe / taskhostw.exe，但 PE 版本资源里的
//   OriginalFilename 还是它自己的名字。只看 Image 名永远抓不到。
//
// 【成本与约束】
//   · 只读文件资源段，不执行、不加载模块（GetFileVersionInfoW 是纯解析）
//   · 单个文件约 1~2ms，所以必须带缓存：同路径 + 同 mtime 只读一次
//   · 无版本资源的程序（大量开源工具、脚本编译产物）返回 ok=false，
//     调用方必须把它当作"没有证据"，**不能**当成"干净"
#pragma once
#include <string>

namespace sf {
namespace pmeta {

struct Meta {
    bool ok = false;               // false = 没有版本资源 / 读失败（不是"干净"）
    std::string originalName;      // OriginalFilename
    std::string company;           // CompanyName
    std::string product;           // ProductName
    std::string description;       // FileDescription
    std::string version;           // FileVersion
};

// path 为 UTF-8（工程约定）。内部走宽字符 API。
// 带 LRU 缓存（路径 + mtime + size 作 key，容量 512）。
Meta Read(const std::string& pathUtf8);

// 只取 OriginalFilename（高频调用路径，省去其余字段的拷贝）
std::string OriginalName(const std::string& pathUtf8);

// 缓存统计（诊断用）
std::string CacheStat();

// 自测：用 %WINDIR%\System32 里的已知文件验证；不可用时返回 true（不阻塞构建）
bool SelfTest(std::string* report);

}  // namespace pmeta
}  // namespace sf
