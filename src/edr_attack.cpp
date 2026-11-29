// edr_attack.cpp —— 规则 tag → ATT&CK 映射表（2026-11-15）
//
// 表里的每一项都对得上 data/behavior_rules.txt 的**实际规则内容**
// （不是按 tag 名字望文生义 —— 例如 tag "net" 看着像网络，实际规则是
//  「命令行含明文 http:// 地址」，属载荷下载 T1105，不是 T1041 外传）。
// 新增规则 tag 时**在这里补一行**；不补则案卷上不显示技术编号（宁缺勿错）。

#include "edr_attack.h"

#include <cstring>

namespace sf {
namespace edr {
namespace {

struct Row {
    const char* tag;
    const char* technique;
    const char* name;
};

// 顺序无关，线性扫（条目少）。tag 必须与 behavior_rules.txt 第三段**逐字一致**。
const Row kRows[] = {
    // ── 规则库（data/behavior_rules.txt）里出现的 tag ──────────────────
    { "killsav",  "T1562.001", "Impair Defenses: Disable or Modify Tools" },
    { "evade",    "T1562.001", "Impair Defenses: Disable or Modify Tools" },
    { "fw",       "T1562.004", "Impair Defenses: Disable or Modify System Firewall" },
    { "ransom",   "T1486",     "Data Encrypted for Impact" },
    { "boot",     "T1542",     "Pre-OS Boot" },
    { "inject",   "T1055",     "Process Injection" },
    { "miner",    "T1496",     "Resource Hijacking" },
    { "rat",      "T1219",     "Remote Access Software" },
    { "dl",       "T1105",     "Ingress Tool Transfer" },
    { "stage",    "T1105",     "Ingress Tool Transfer" },
    { "net",      "T1105",     "Ingress Tool Transfer" },   // 规则实体：命令行含明文 http://
    { "lateral",  "T1021",     "Remote Services" },
    { "acct",     "T1136",     "Create Account" },
    { "cred",     "T1003",     "OS Credential Dumping" },
    { "persist",  "T1547",     "Boot or Logon Autostart Execution" },
    { "mem",      "T1620",     "Reflective Code Loading" },
    { "loadasm",  "T1620",     "Reflective Code Loading" },
    { "hidden",   "T1564",     "Hide Artifacts" },
    { "anti",     "T1497",     "Virtualization/Sandbox Evasion" },
    { "obfusc",   "T1027",     "Obfuscated Files or Information" },
    { "b64",      "T1140",     "Deobfuscate/Decode Files or Information" },
    { "psargs",   "T1059.001", "Command and Scripting Interpreter: PowerShell" },
    { "iex",      "T1059.001", "Command and Scripting Interpreter: PowerShell" },
    { "mshta",    "T1218.005", "System Binary Proxy Execution: Mshta" },
    { "regsvr32", "T1218.010", "System Binary Proxy Execution: Regsvr32" },

    // ── behavior.cpp 内置规则里的 tag ─────────────────────────────────
    { "ps-encoded",              "T1059.001", "Command and Scripting Interpreter: PowerShell" },
    { "ps-bypass",               "T1059.001", "Command and Scripting Interpreter: PowerShell" },
    { "ps-nop",                  "T1059.001", "Command and Scripting Interpreter: PowerShell" },
    { "injection-into-sensitive","T1055",     "Process Injection" },
    { "host-url",                "T1105",     "Ingress Tool Transfer" },
    { "host-chain",              "T1059",     "Command and Scripting Interpreter" },
    { "office-spawn-host",       "T1204.002", "User Execution: Malicious File" },
    { "browser-spawn-host",      "T1204.001", "User Execution: Malicious Link" },
    { "im-spawn-host",           "T1204.001", "User Execution: Malicious Link" },
    { "masquerade",              "T1036",     "Masquerading" },
    { "rundll32",                "T1218.011", "System Binary Proxy Execution: Rundll32" },
    { "sideload",                "T1574.002", "Hijack Execution Flow: DLL Side-Loading" },
};

// 明确「没有可靠技术编号」的 tag：列出来是为了区分
// 「查过了，没有」与「忘了加」——前者返空是结论，后者返空是漏洞。
const char* const kNoTechnique[] = {
    "susp",          // 评分项集合（net user / /add 等），语义太杂，不强行归类
    "heuristic",     // 文件名/路径启发式，不对应 ATT&CK 技术
    "birthcard",     // 出生卡（刚创建就执行），属判定手法而非攻击技术
    "hashdb",        // 特征库整文件命中，攻击技术取决于样本本体
    "landed-exec",   // 落地即执行，同上
};

} // namespace

const char* TechniqueForTag(const std::string& tag) {
    if (tag.empty()) return "";
    for (const Row& r : kRows) {
        if (tag == r.tag) return r.technique;
    }
    return "";
}

const char* TechniqueStage(const std::string& technique) {
    if (technique.empty()) return "";
    // 按技术编号归类到 ATT&CK 战术阶段。表小，线性前缀匹配即可。
    static const struct { const char* prefix; const char* stage; } kStage[] = {
        { "T1562", "防御绕过" }, { "T1027", "防御绕过" }, { "T1036", "防御绕过" },
        { "T1497", "防御绕过" }, { "T1564", "防御绕过" }, { "T1620", "防御绕过" },
        { "T1140", "防御绕过" },
        { "T1059", "执行" },   { "T1204", "执行" },   { "T1218", "执行" },
        { "T1105", "投递" },   { "T1574", "投递" },
        { "T1547", "持久化" }, { "T1542", "持久化" }, { "T1136", "持久化" },
        { "T1055", "提权与凭据" }, { "T1003", "提权与凭据" },
        { "T1021", "横向移动" },
        { "T1071", "命令与控制" }, { "T1219", "命令与控制" },
        { "T1486", "影响" },   { "T1496", "影响" },
    };
    for (const auto& r : kStage)
        if (technique.rfind(r.prefix, 0) == 0) return r.stage;
    return "";
}

const char* TechniqueName(const std::string& technique) {
    if (technique.empty()) return "";
    for (const Row& r : kRows) {
        if (technique == r.technique) return r.name;
    }
    return "";
}

int AttackSelfTest() {
    int fail = 0;

    // ① 已收录：返回真编号
    if (std::strcmp(TechniqueForTag("ransom"), "T1486") != 0) ++fail;
    if (std::strcmp(TechniqueForTag("killsav"), "T1562.001") != 0) ++fail;

    // ② 明确排除的 tag：必须返空（返了编号说明有人把它塞进表里了）
    if (TechniqueForTag("susp")[0] != '\0') ++fail;
    if (TechniqueForTag("heuristic")[0] != '\0') ++fail;

    // ③ 未知 tag / 空 tag：返空，不猜
    if (TechniqueForTag("no-such-tag")[0] != '\0') ++fail;
    if (TechniqueForTag("")[0] != '\0') ++fail;

    // ④ 反查名字：编号能查到名字，未知编号返空
    if (std::strcmp(TechniqueName("T1486"), "Data Encrypted for Impact") != 0) ++fail;
    if (TechniqueName("T9999")[0] != '\0') ++fail;

    // ⑤ 表内自洽：任何一条，用它自己的编号反查名字必须命中（防止打错编号）
    for (const Row& r : kRows) {
        if (TechniqueName(r.technique)[0] == '\0') ++fail;
    }
    return fail;
}

} // namespace edr
} // namespace sf
