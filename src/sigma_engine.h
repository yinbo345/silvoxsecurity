// sigma_engine.h — Sigma 规则集加载 + 匹配（半引擎的入口）
//
// 【分工】
//   sigma_yaml   → 文本 → 通用树
//   sigma_rule   → 树 → 可执行规则（编译期拒绝不支持的写法）
//   sigma_engine → 规则集管理（加载/热更新）+ 对一次事件跑全部规则
//
// 【为什么单独一层】
//   判定链每秒钟可能问几百次"这个进程命中哪条规则"。这里要保证：
//     · 一次事件只遍历一遍规则表（不重复解析 condition）
//     · 命中多条时取**最高档**（低档命中不覆盖高档）
//     · 规则表热更新时不能和匹配并发冲突（读写锁）
#pragma once
#include <string>
#include <vector>
#include "sigma_rule.h"

namespace sf {
namespace sigma {

// 加载目录下所有 *.yml（不递归）。重复调用会整体替换规则表。
// okN/failN 回填统计；err 回填"目录打不开"这类硬错误。
bool LoadDir(const std::string& dirUtf8, int* okN, int* failN, std::string* err);

// 规则目录发生变化（增删改任一 .yml）时自动重载；返回 true 表示发生了重载。
// 由 guardcheck 的两分钟循环调用 —— 云库下发新规则后无需重启服务。
bool ReloadIfChanged(std::string* msg);

// 当前已加载规则数
size_t Count();

struct Hit {
    bool        matched = false;
    int         level   = 0;
    int         score   = 0;
    std::string tag;      // ATT&CK 技术编号（小写）或 sigma
    std::string title;
    std::string why;      // 一句话说明（规则标题 + 命中字段）
};

// 对一次事件跑全部规则。命中多条时取 level 最高者（同档取分数高的）。
// ★ 只做匹配，不做处置、不写 finding —— 那是调用方的事。
bool Match(const Fields& f, Hit* out);

// 诊断：把命中的**全部**规则列出来（回放用，不参与判定）
std::vector<Hit> MatchAll(const Fields& f);

// 拒绝原因报告（排障 + 决定扩展哪个字段/修饰符最划算）
std::string RejectReport();

// 自测：加载一个内置的临时规则集（不依赖外部文件），验证加载与匹配
bool EngineSelfTest(std::string* report);

}  // namespace sigma
}  // namespace sf
