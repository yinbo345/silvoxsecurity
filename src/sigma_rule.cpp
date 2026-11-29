// sigma_rule.cpp — Sigma 规则编译与求值（范围见 sigma_rule.h）
#include "sigma_rule.h"

#include <algorithm>
#include <cctype>
#include <sstream>

namespace sf {
namespace sigma {
namespace {

std::string Lower(std::string s) {
    for (auto& c : s) c = (char)tolower((unsigned char)c);
    return s;
}

std::vector<std::string> SplitPipe(const std::string& s) {
    std::vector<std::string> out;
    size_t p = 0;
    while (true) {
        const size_t b = s.find('|', p);
        out.push_back(s.substr(p, b == std::string::npos ? std::string::npos : b - p));
        if (b == std::string::npos) break;
        p = b + 1;
    }
    return out;
}

// 我们支持的字段（小写）。其它字段一律拒绝编译 —— 宁可少一条规则，不要静默丢弃条件。
const char* const kFields[] = {
    "image", "commandline", "parentimage", "originalfilename", "currentdirectory", "user",
};

bool FieldSupported(const std::string& f) {
    for (const char* k : kFields) if (f == k) return true;
    return false;
}

// 修饰符白名单。`all` 是"多值必须全中"的开关，不是匹配方式。
bool ModifierSupported(const std::string& m) {
    return m == "contains" || m == "startswith" || m == "endswith" || m == "equals" ||
           m == "all" || m == "windash";
}

// 从字段值里取对应文本（缺失返回空串 → 该条件不成立）
std::string FieldValue(const Fields& f, const std::string& field) {
    if (field == "image")             return f.image;
    if (field == "commandline")       return f.cmdline;
    if (field == "parentimage")       return f.parentImage;
    if (field == "originalfilename")  return f.origName;
    if (field == "currentdirectory")  return f.cwd;
    if (field == "user")              return f.user;
    return std::string();
}

bool MatchOne(const std::string& hay, const Item& it) {
    if (hay.empty()) return false;
    std::string h = Lower(hay);
    std::string v = it.value;
    /* |windash：把 `/enc` 与 `-enc` 视为同一种写法。
       实现为"匹配前把 / 归一成 -"，只在本条规则内生效 ——
       否则会影响路径类匹配（C:/Windows 被改写成 C:-Windows）。 */
    if (it.windash) {
        for (auto& c : h) if (c == '/') c = '-';
        for (auto& c : v) if (c == '/') c = '-';
    }
    if (it.modifier == "equals")     return h == v;
    if (it.modifier == "startswith") return h.size() >= v.size() && h.compare(0, v.size(), v) == 0;
    if (it.modifier == "endswith") {
        if (h.size() < v.size()) return false;
        return h.compare(h.size() - v.size(), v.size(), v) == 0;
    }
    return h.find(v) != std::string::npos;   // contains（默认）
}

// 一组条件（组内：每个「字段|修饰符」组合是 AND；同一组合的多值 OR，除非 |all）
//
// ★★ 2026-11-18 修（回放实测）：原来按**字段名**分组，导致
//     CommandLine|startswith: [...]
//     CommandLine|contains:   [...]
//   这两条被判成"同一字段的多值 OR" ⇒ 只要命令行以 cmd 开头就命中，
//   实测把普通 C:\Windows\System32\cmd.exe 判成了 Cobalt Strike 命令（误报）。
//   Sigma 的语义是**不同 key 之间 AND**，所以分组键必须是 `字段|修饰符`。
bool EvalGroup(const std::vector<Item>& items, const Fields& f) {
    if (items.empty()) return false;
    std::vector<std::string> groupKeys;    // field|modifier
    std::vector<std::string> groupFields;  // 取 hay 用
    std::vector<std::vector<const Item*>> groups;
    for (const auto& it : items) {
        const std::string key = it.field + "|" + it.modifier;
        size_t idx = 0;
        for (; idx < groupKeys.size(); ++idx) if (groupKeys[idx] == key) break;
        if (idx == groupKeys.size()) {
            groupKeys.push_back(key);
            groupFields.push_back(it.field);
            groups.emplace_back();
        }
        groups[idx].push_back(&it);
    }
    for (size_t g = 0; g < groups.size(); ++g) {
        const std::string hay = FieldValue(f, groupFields[g]);
        const bool needAll = [&] {
            for (const Item* it : groups[g]) if (it->all) return true;
            return false;
        }();
        if (needAll) {
            for (const Item* it : groups[g]) if (!MatchOne(hay, *it)) return false;
        } else {
            bool any = false;
            for (const Item* it : groups[g]) if (MatchOne(hay, *it)) { any = true; break; }
            if (!any) return false;
        }
    }
    return true;
}

// 一个块：组间 OR（map 写法只有一组；seq 写法每组一项）
bool EvalBlock(const Block& b, const Fields& f) {
    if (b.unsupported) return false;
    for (const auto& g : b.groups) if (EvalGroup(g, f)) return true;
    return false;
}

// ── condition 求值（递归下降）──────────────────────────────────────────
struct CondCtx {
    const Rule* r = nullptr;
    const Fields* f = nullptr;
};

const Block* FindSel(const Rule& r, const std::string& name) {
    for (const auto& b : r.sels) if (b.name == name) return &b;
    return nullptr;
}
const Block* FindFilt(const Rule& r, const std::string& name) {
    for (const auto& b : r.filts) if (b.name == name) return &b;
    return nullptr;
}

// 名字 → 块的求值（selection* 与 filter* 都查）
bool EvalNamed(const CondCtx& c, const std::string& name) {
    if (const Block* b = FindSel(*c.r, name))  return EvalBlock(*b, *c.f);
    if (const Block* b = FindFilt(*c.r, name)) return EvalBlock(*b, *c.f);
    return false;
}

std::vector<std::string> SelNames(const Rule& r) {
    std::vector<std::string> v;
    for (const auto& b : r.sels) v.push_back(b.name);
    return v;
}
std::vector<std::string> FiltNames(const Rule& r) {
    std::vector<std::string> v;
    for (const auto& b : r.filts) v.push_back(b.name);
    return v;
}

class CondParser {
public:
    CondParser(const std::string& s, const CondCtx& c) : t_(Lex(s)), c_(c) {}

    bool Parse(std::string* err) {
        if (t_.empty()) { if (err) *err = "空 condition"; return false; }
        const bool v = Or();
        if (pos_ != t_.size()) { if (err) *err = "condition 尾部有多余内容: " + t_[pos_]; return false; }
        val_ = v;
        return true;
    }
    bool Value() const { return val_; }

private:
    static std::vector<std::string> Lex(const std::string& s) {
        std::vector<std::string> out;
        std::string cur;
        for (char c : s) {
            if (c == '(' || c == ')') {
                if (!cur.empty()) { out.push_back(cur); cur.clear(); }
                out.push_back(std::string(1, c));
            } else if (c == ' ' || c == '\t' || c == '\n' || c == '\r') {
                if (!cur.empty()) { out.push_back(cur); cur.clear(); }
            } else {
                cur += c;
            }
        }
        if (!cur.empty()) out.push_back(cur);
        return out;
    }

    bool Or() {
        bool v = And();
        while (pos_ < t_.size() && Lower(t_[pos_]) == "or") { ++pos_; const bool x = And(); v = v || x; }
        return v;
    }
    bool And() {
        bool v = Not();
        while (pos_ < t_.size() && Lower(t_[pos_]) == "and") { ++pos_; const bool x = Not(); v = v && x; }
        return v;
    }
    bool Not() {
        if (pos_ < t_.size() && Lower(t_[pos_]) == "not") { ++pos_; return !Not(); }
        return Primary();
    }
    bool Primary() {
        if (pos_ >= t_.size()) return false;
        const std::string cur = t_[pos_];
        if (cur == "(") {
            ++pos_;
            const bool v = Or();
            if (pos_ < t_.size() && t_[pos_] == ")") ++pos_;
            return v;
        }
        // "1 of selection*" / "all of them" / "any of them"
        const std::string low = Lower(cur);
        if ((low == "1" || low == "any" || low == "all") && pos_ + 2 < t_.size() &&
            Lower(t_[pos_ + 1]) == "of") {
            const bool needAll = (low == "all");
            std::string pat = t_[pos_ + 2];
            pos_ += 3;
            return EvalOf(pat, needAll);
        }
        ++pos_;
        return EvalNamed(c_, cur);
    }
    // pat 支持 "selection*" 通配、"them"（所有 selection+filter）
    bool EvalOf(const std::string& pat, bool needAll) {
        std::vector<std::string> names;
        if (Lower(pat) == "them") {
            names = SelNames(*c_.r);
            for (const auto& n : FiltNames(*c_.r)) names.push_back(n);
        } else if (!pat.empty() && pat.back() == '*') {
            const std::string pre = pat.substr(0, pat.size() - 1);
            for (const auto& n : SelNames(*c_.r)) if (n.rfind(pre, 0) == 0) names.push_back(n);
            for (const auto& n : FiltNames(*c_.r)) if (n.rfind(pre, 0) == 0) names.push_back(n);
        } else {
            names.push_back(pat);
        }
        if (names.empty()) return false;
        if (needAll) {
            for (const auto& n : names) if (!EvalNamed(c_, n)) return false;
            return true;
        }
        for (const auto& n : names) if (EvalNamed(c_, n)) return true;
        return false;
    }

    std::vector<std::string> t_;
    size_t                   pos_ = 0;
    CondCtx                  c_;
    bool                     val_ = false;
};

}  // namespace

bool Compile(const syaml::Node& root, Rule* rule) {
    if (!rule) return false;
    *rule = Rule();
    rule->ok = false;

    if (!root.IsMap()) { rule->err = "根节点不是映射"; return false; }

    if (const syaml::Node* t = root.Get("title")) rule->title = t->Str();
    const std::string lv = root.Get("level") ? root.Get("level")->Lower() : "";
    if (lv == "critical" || lv == "high")        { rule->level = 2; rule->score = 70; }
    else if (lv == "medium")                     { rule->level = 1; rule->score = 40; }
    else if (lv == "low" || lv == "informational") { rule->level = 1; rule->score = 20; }
    else                                          { rule->level = 1; rule->score = 25; }

    std::string tech;
    if (const syaml::Node* tags = root.Get("tags")) {
        for (const auto& x : tags->seq) {
            const std::string s = x.Lower();
            if (s.rfind("attack.t", 0) == 0 && tech.empty()) tech = s.substr(7);
        }
    }
    rule->tag = tech.empty() ? "sigma" : tech;

    const syaml::Node* det = root.Get("detection");
    if (!det || !det->IsMap()) { rule->err = "缺 detection"; return false; }

    for (const auto& kv : det->map) {
        const std::string key = kv.first;
        if (Lower(key) == "condition") { rule->condition = kv.second.Str(); continue; }
        if (Lower(key) == "timeframe") continue;

        Block b;
        b.name = key;
        /* 解析一个映射成"一组条件"；失败写 why */
        auto parseMap = [](const syaml::Node& m, std::vector<Item>* g, std::string* why) -> bool {
            for (const auto& fkv : m.map) {
                const std::vector<std::string> parts = SplitPipe(fkv.first);
                const std::string field = Lower(parts[0]);
                if (!FieldSupported(field)) { *why = "不支持字段 " + parts[0]; return false; }
                std::vector<std::string> mods;
                bool allFlag = false;
                bool windashFlag = false;
                for (size_t i = 1; i < parts.size(); ++i) {
                    const std::string md = Lower(parts[i]);
                    if (md == "all")     { allFlag = true; continue; }
                    if (md == "windash") { windashFlag = true; continue; }   // 开关，不是匹配方式
                    if (!ModifierSupported(md)) { *why = "不支持修饰符 " + parts[i]; return false; }
                    mods.push_back(md);
                }
                const std::string mod = mods.empty() ? "equals" : mods[0];
                bool any = false;
                auto pushVal = [&](const std::string& v) {
                    Item it;
                    it.field = field;
                    it.modifier = mod;
                    it.value = Lower(v);
                    it.all = allFlag;
                    it.windash = windashFlag;
                    if (!it.value.empty()) { g->push_back(it); any = true; }
                };
                if (fkv.second.IsSeq()) { for (const auto& v : fkv.second.seq) pushVal(v.Str()); }
                else pushVal(fkv.second.Str());
                if (!any) { *why = "空值"; return false; }
            }
            return !g->empty();
        };

        if (kv.second.IsMap()) {
            std::vector<Item> g;
            std::string w;
            if (!parseMap(kv.second, &g, &w)) { b.unsupported = true; b.why = w; }
            else b.groups.push_back(std::move(g));
        } else if (kv.second.IsSeq()) {
            // 序列写法：每项一组，组间 OR
            for (const auto& item : kv.second.seq) {
                if (!item.IsMap()) { b.unsupported = true; b.why = "序列项不是映射"; break; }
                std::vector<Item> g;
                std::string w;
                if (!parseMap(item, &g, &w)) { b.unsupported = true; b.why = w; break; }
                b.groups.push_back(std::move(g));
            }
            if (!b.unsupported && b.groups.empty()) { b.unsupported = true; b.why = "空序列"; }
        } else {
            b.unsupported = true;
            b.why = "块既不是映射也不是序列";
        }
        if (key.rfind("selection", 0) == 0) rule->sels.push_back(b);
        else if (key.rfind("filter", 0) == 0) rule->filts.push_back(b);
        else if (!b.unsupported) { /* 未知块名：忽略（condition 里不会引用） */ }
    }

    if (rule->sels.empty()) { rule->err = "没有 selection 块"; return false; }
    for (const auto& b : rule->sels) if (b.unsupported) { rule->err = "selection「" + b.name + "」: " + b.why; return false; }
    for (const auto& b : rule->filts) if (b.unsupported) { rule->err = "filter「" + b.name + "」: " + b.why; return false; }

    if (rule->condition.empty()) {
        // 没有 condition：默认「任一 selection 命中」
        rule->condition = "1 of selection*";
    }
    // condition 语法自检（用空字段跑一遍，只验语法，不看结果）
    {
        CondCtx c; c.r = rule; Fields dummy; c.f = &dummy;
        CondParser p(rule->condition, c);
        std::string e;
        if (!p.Parse(&e)) { rule->err = "condition 解析失败: " + e; return false; }
    }
    rule->ok = true;
    return true;
}

bool Eval(const Rule& rule, const Fields& fields) {
    if (!rule.ok) return false;
    CondCtx c; c.r = &rule; c.f = &fields;
    CondParser p(rule.condition, c);
    std::string e;
    if (!p.Parse(&e)) return false;      // 语法错 = 不命中（编译期已拦过，这里是双保险）
    return p.Value();
}

bool RuleSelfTest(std::string* report) {
    std::ostringstream rep;
    int fail = 0;
    auto chk = [&](bool ok, const char* name, const std::string& extra) {
        rep << (ok ? "  ok   " : "  FAIL ") << name;
        if (!extra.empty()) rep << "  → " << extra;
        rep << "\n";
        if (!ok) ++fail;
    };

    const char* y = R"YAML(title: PS Encoded
level: high
tags:
  - attack.t1059.001
detection:
  selection:
    Image|endswith: '\powershell.exe'
    CommandLine|contains:
      - '-enc'
      - '-encodedcommand'
  filter_sccm:
    ParentImage|endswith:
      - '\CcmExec.exe'
      - '\IntuneManagementExtension.exe'
  condition: selection and not filter_sccm
)YAML";

    syaml::Node root;
    std::string err;
    chk(syaml::Parse(y, &root, &err), "YAML 解析", err);

    Rule r;
    chk(Compile(root, &r), "编译", r.err);
    chk(r.ok && r.level == 2 && r.tag == "t1059.001", "level/tag", r.tag);

    Fields f;
    f.image = "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe";
    f.cmdline = "powershell.exe -NoProfile -EncodedCommand AAAA";
    f.parentImage = "C:\\Windows\\explorer.exe";
    chk(Eval(r, f), "正常命中", "");

    Fields f2 = f;
    f2.parentImage = "C:\\Windows\\CCM\\CcmExec.exe";
    chk(!Eval(r, f2), "filter 生效（SCCM 场景不报）", "");

    Fields f3 = f;
    f3.cmdline = "powershell.exe -File foo.ps1";
    chk(!Eval(r, f3), "主条件不成立不报", "");

    // 不支持修饰符必须拒绝编译（不能静默丢弃条件）
    const char* y2 = R"YAML(title: Bad
level: high
detection:
  selection:
    CommandLine|re: 'foo.*bar'
  condition: selection
)YAML";
    syaml::Node r2;
    chk(syaml::Parse(y2, &r2, &err), "YAML 解析（负例）", err);
    Rule b2;
    chk(!Compile(r2, &b2) && !b2.err.empty(), "不支持修饰符被拒", b2.err);

    // 不支持字段必须拒绝
    const char* y3 = R"YAML(title: Bad2
level: high
detection:
  selection:
    TargetImage|endswith: '\x.exe'
  condition: selection
)YAML";
    syaml::Node r3;
    chk(syaml::Parse(y3, &r3, &err), "YAML 解析（负例2）", err);
    Rule b3;
    chk(!Compile(r3, &b3), "不支持字段被拒", b3.err);

    if (report) *report = rep.str();
    return fail == 0;
}

}  // namespace sigma
}  // namespace sf
