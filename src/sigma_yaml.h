// sigma_yaml.h — 极简 YAML 子集解析器（只为 Sigma 规则服务）
//
// 【为什么不用 yaml-cpp】
//   本项目零第三方依赖（安装包体积 + 供应链）。Sigma 实际只用到 YAML 的一小撮语法：
//     · 映射（key: value）与嵌套映射（缩进 2 或 4 空格）
//     · 序列（- item），含"映射序列"（- key: v）与"标量序列"
//     · 标量：裸串 / 单引号 / 双引号 / 数字 / true/false / null
//     · 多行块：|（保留换行）与 >（折叠成空格）
//     · 注释：# 到行尾（引号内的 # 不算）
//   不需要：锚点/别名、流式集合 {}/[]、标签、多文档 ---、复杂键。
//
// 【设计取舍】
//   · 保序 map（vector 而非 map）：Sigma 的 detection 块顺序有意义（condition 引用块名），
//     而且保序能让错误定位到"第几个块"。
//   · 不做类型系统：所有标量都以 string 保存，由调用方决定怎么解释（level 就是字符串）。
//   · 缩进只认空格（Sigma 规则里没有 Tab 缩进；出现 Tab 直接报错，不猜）。
#pragma once
#include <string>
#include <vector>
#include <utility>

namespace sf {
namespace syaml {

struct Node {
    enum class Type { Null, Scalar, Map, Seq };
    Type type = Type::Null;

    std::string scalar;                                  // Type::Scalar 时的值（已去引号）
    std::vector<std::pair<std::string, Node>> map;       // 保序
    std::vector<Node> seq;

    bool IsMap()  const { return type == Type::Map; }
    bool IsSeq()  const { return type == Type::Seq; }
    bool IsScalar() const { return type == Type::Scalar; }

    // 取子节点（仅 Map）；找不到返回 nullptr
    const Node* Get(const std::string& key) const;

    // 便捷取值：标量直接返回；Map/Seq 返回空串
    std::string Str(const char* def = "") const;

    // 取标量并转小写（Sigma 的字段值比较几乎都是大小写不敏感）
    std::string Lower() const;
};

// 解析整段文本。失败时 err 带行号与原因。
bool Parse(const std::string& text, Node* out, std::string* err);

// 自测：覆盖 Sigma 规则里实际出现的全部语法形态
bool SelfTest(std::string* report);

}  // namespace syaml
}  // namespace sf
