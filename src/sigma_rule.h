// sigma_rule.h — Sigma 规则的编译与求值（半引擎）
//
// 【范围】（与银泊商定的"半引擎"，覆盖 SigmaHQ 里约 600 条）
//   支持：4 个字段（Image / CommandLine / ParentImage / OriginalFileName）+ CurrentDirectory
//         修饰符 contains / startswith / endswith / equals（含 all 前缀的多值 AND）
//         块内字段 AND、块内多值 OR
//         条件：and / or / not / 括号 / `1 of selection*` / `all of them`
//   不支持：正则（re）、windash、base64、多级嵌套、`-` 前缀的流式集合
//   ⇒ 遇到不支持的写法一律**拒绝编译并记原因**，绝不"尽量糊过去"
//     （糊过去的表现是：规则看着加载了，但某个条件被静默丢弃 ⇒ 误报）
//
// 【为什么单独一层】
//   Sigma 的 detection 是"块 + 条件"，直接散在主流程里会让判定链变成一坨 if。
//   这里只做"规则 → 可执行匹配器"，输入是 YAML 树 + 事件字段，输出是布尔。
#pragma once
#include <string>
#include <vector>
#include "sigma_yaml.h"

namespace sf {
namespace sigma {

// 事件侧能提供的字段（由调用方填；没有的留空 ⇒ 该条件视为不成立）
struct Fields {
    std::string image;          // 完整路径
    std::string cmdline;        // 完整命令行
    std::string parentImage;    // 父进程完整路径（拿不到就空）
    std::string origName;       // PE 版本资源里的 OriginalFilename
    std::string cwd;            // 当前目录
    std::string user;           // 用户名
};

struct Item {
    std::string field;      // 小写：image / commandline / parentimage / originalfilename / currentdirectory / user
    std::string modifier;   // contains / startswith / endswith / equals
    std::string value;      // 已小写
    bool        all = false; // `|all`：多值必须全部命中（否则任一命中即可）
    /* `|windash`：Windows 命令行里 `/enc` 与 `-enc` 等价（Docker/K8s 风格）。
       Sigma 用它抹平两种参数前缀；我们实现为"匹配前把 / 归一成 -"。 */
    bool        windash = false;
};

struct Block {
    std::string name;
    /* ★ 2026-11-18 修：Sigma 的块有两种写法，之前只实现了第一种，导致 551 条规则被拒。
         ① 块是映射         → 一组，组内字段 AND
         ② 块是序列         → 多组，**组间 OR、组内 AND**
            detection:
              selection:
                - Image|endswith: '\a.exe'
                - CommandLine|contains: 'b'
       所以用「组的列表」表示：map 写法只有一组，seq 写法每组一项。 */
    std::vector<std::vector<Item>> groups;
    bool              unsupported = false;
    std::string       why;

    bool Empty() const {
        for (const auto& g : groups) if (!g.empty()) return false;
        return true;
    }
};

struct Rule {
    std::string id, title, tag;
    int         level = 0;        // 1=可疑 2=高危；0=只记录
    int         score = 0;
    std::string sourceFile;

    std::vector<Block> sels;
    std::vector<Block> filts;
    std::string        condition;

    bool        ok = false;       // 编译成功
    std::string err;              // 失败原因（含行号/字段名）
};

// 从 YAML 树编译一条规则。失败时 rule.ok=false + rule.err
bool Compile(const syaml::Node& root, Rule* rule);

// 求值：条件成立返回 true。fields 缺失的字段条件视为不成立。
bool Eval(const Rule& rule, const Fields& fields);

// 自测：编译 + 求值各覆盖典型形态（含"不支持时必须拒绝"的负例）
bool RuleSelfTest(std::string* report);

}  // namespace sigma
}  // namespace sf
