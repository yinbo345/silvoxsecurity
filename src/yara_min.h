// yara_min.h — YARA 规则最小子集引擎（解析 + 编译 + 求值）
//
// ===========================================================================
//  【为什么自己写，不引 libyara】
// ===========================================================================
//  实测 Neo23x0/signature-base 的 5,960 条规则中，**92.1% 只用基础语法**
//  （见 tools/yara_lint.py 体检报告）。libyara 是几十万行 C + autotools 构建，
//  引进来会破坏本工程「纯 MSVC + 零第三方依赖」的底线（构建链、签名链、
//  杀软误报面全要重估）。而基础子集的解析+求值 ≈1200 行，与已有的 Sigma 半引擎
//  （sigma_rule.cpp 452 行）同一量级、同一分层方式。
//
// ===========================================================================
//  【支持范围】（对应 lint 报告「可用」那一档）
// ===========================================================================
//  strings:
//    $a = "text" [wide] [ascii] [nocase] [fullword]
//    $b = { 4D 5A ?? [0-4] 90 }          ← hex，支持 ?? 通配与 [n-m] 跳转
//    $c = /regex/ [nocase]               ← 仅极简正则子集（见下）
//  condition:
//    and / or / not / 括号
//    $a  /  not $a
//    #a 与 #a 比较（== != < > <= >=）
//    $a at <expr>  /  $a in (<expr>..<expr>)
//    filesize 比较（支持 KB / MB 后缀）
//    uint8/16/32(offset) 与 uint8be/16be/32be 比较
//    any of them / all of them / N of them
//    any of ($a,$b) / all of ($a*) / N of ($a*)   ← 通配符
//    true / false
//  算术：+ - * \ % 与括号（只用于 offset/长度这类整数表达式）
//
//  **不支持**（编译期拒绝并记原因，绝不"尽量糊过去"）：
//    for-in 循环、base64/xor 修饰符、pe./math./hash./console. 模块、with 语法、
//    import "非pe"、正则里的捕获组/后向引用/Unicode 属性
//
//  为什么必须"拒绝而不是忽略"：忽略一个条件项 = 该规则变成恒真，表现是
//  「规则加载了、日志干净、但每个文件都命中」——本项目最贵的一类静默失效。
//
// ===========================================================================
//  【极简正则子集】
// ===========================================================================
//  仅支持：字面字符、.、字符类 [abc] / [a-z] / [^x]、\d \w \s \D \W \S、
//          转义 \. \* \+ \? \( \) \[ \] \{ \} \| \\ \xNN、量词 * + ? {n} {n,m}。
//  **不支持**：捕获组 (...)、(?:...)、|、^ $ 锚点、后向引用。
//  遇到不支持 → 该字符串标记 unsupported，整条规则不编译。
//  这样保证：宁可少跑几条规则，也绝不跑一条"匹配语义被削弱"的规则。
#pragma once

#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>
#include <vector>

namespace sf {
namespace yara {

// 匹配上下文：一个文件的字节 + 其文件名/路径（YARA 内置变量 filename/filepath 用）
struct ScanBuf {
    const uint8_t* data = nullptr;
    size_t         size = 0;
    /* `filename` / `filepath` 是 YARA 的内置变量，规则里用它做「重命名检测」
       （如 `not filename matches /cpuz/i` 判定被改名的驱动）。
       不提供时留空 ⇒ 引用它们的规则恒为 false（与 YARA 对无文件名的内存扫描一致）。 */
    std::string    filename;   // 仅文件名（含扩展名）
    std::string    filepath;   // 完整路径
};

struct StringDef {
    std::string id;           // "$a"
    enum Kind { Text, Hex, Regex } kind = Text;

    // ---- 公共修饰符 ----
    bool wide = false;        // UTF-16LE
    bool ascii = true;        // 默认开
    bool nocase = false;
    bool fullword = false;

    // ---- Text ----
    std::string text;         // 已解码的原始字节（含 \xNN 转义）

    // ---- Hex ----
    struct HexTok {
        enum T { Byte, Wild, Jump, Alt, Nibble } t = Byte;
        int  b = 0;           // Byte
        int  jmin = 0, jmax = 0;  // Jump
        /* Nibble：半字节通配 `2?` / `?A`（真实规则里很常见）。
           `2?` = 高半字节必须是 2、低半字节任意 ⇒ 匹配 0x20~0x2F。
           b 存「固定的那半边」，b_high_side 表示固定的是高半字节还是低半字节。 */
        bool nibHigh = true;
        /* Alt：YARA hex 的分组交替，如 `(88|B8)` / `(13|0B)`。
           存成「若干条子序列」，匹配时任一子序列整段命中即可。
           这是真实规则里最常见的 hex 高级写法（Neo23x0 里成百条用）。 */
        std::vector<std::vector<HexTok>> alts;
    };
    std::vector<HexTok> hex;

    // ---- Regex ----
    std::string re;           // 原始正则文本

    // ---- 不支持标记 ----
    bool        unsupported = false;
    std::string why;
};

// 条件 AST 节点前置声明 —— **必须放在命名空间层**。
// 若写成 Rule 的嵌套 `struct Node;`，会得到两个不同且互不可转换的类型。
struct Node;

struct Rule {
    std::string name;
    std::string tag;          // meta 里的 family/tag（用于展示）
    std::string author;
    std::string description;
    int         level = 0;    // 由 meta.severity 映射：1=可疑 2=高危（0=仅记录）
    int         score = 0;
    std::string sourceFile;

    std::vector<StringDef> strings;

    // 条件 AST 节点（定义在 .cpp 的命名空间层）
    // ★ 必须是**命名空间层**的 Node —— 早先写成 Rule 内的嵌套前置声明
    //   `struct Node;`，会造出两个互不相干的类型（编译期 C2664，且报错行落在
    //   语法看起来完全正常的地方，排查方向容易被带偏）。
    std::shared_ptr<Node> cond;

    bool        ok = false;
    std::string err;          // 失败原因（含规则名/位置）
};

// ---- 编译：把一段 .yar 源码解析成若干规则（一个文件可含多条）----
// 返回 false 表示整体语法错误（rule 块都切不出来）；单条规则的失败看 Rule::ok
bool CompileSource(const std::string& src, const std::string& sourceFile,
                   std::vector<Rule>* out, std::string* err);

// ---- 求值：对一个文件字节判断规则是否命中 ----
// 返回 true = 命中。规则未编译成功（ok=false）恒返回 false。
bool Eval(const Rule& rule, const ScanBuf& buf);

// ---- 自测：覆盖典型形态 + 「不支持时必须拒绝」的负例 ----
// 返回进程退出码：0 = 全过
int RunSelfTest();

// ---- 工具 ----
const char* LevelText(int level);

}  // namespace yara
}  // namespace sf
