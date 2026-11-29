// sigma_yaml.cpp — 实现见 sigma_yaml.h 头部说明
#include "sigma_yaml.h"

#include <cctype>
#include <sstream>

namespace sf {
namespace syaml {
namespace {

struct Line {
    int          no = 0;      // 1-based 行号（报错用）
    size_t       indent = 0;  // 前导空格数
    std::string  text;        // 去掉缩进与行尾空白后的内容
};

std::string TrimRight(const std::string& s) {
    size_t e = s.size();
    while (e > 0 && (s[e - 1] == ' ' || s[e - 1] == '\t' || s[e - 1] == '\r')) --e;
    return s.substr(0, e);
}

std::string Trim(const std::string& s) {
    size_t b = 0, e = s.size();
    while (b < e && (s[b] == ' ' || s[b] == '\t')) ++b;
    while (e > b && (s[e - 1] == ' ' || s[e - 1] == '\t' || s[e - 1] == '\r')) --e;
    return s.substr(b, e - b);
}

// 去掉行内注释：引号外的第一个 '#' 起算。
// Sigma 规则里注释非常常见（"# 排除 SCCM"），但值里的 '#'（如 URL 片段）不能误删。
std::string StripComment(const std::string& s) {
    bool inS = false, inD = false;
    for (size_t i = 0; i < s.size(); ++i) {
        const char c = s[i];
        if (c == '\\' && inD) { ++i; continue; }
        if (c == '\'' && !inD) { inS = !inS; continue; }
        if (c == '"'  && !inS) { inD = !inD; continue; }
        if (c == '#' && !inS && !inD) {
            if (i == 0 || s[i - 1] == ' ' || s[i - 1] == '\t') return TrimRight(s.substr(0, i));
        }
    }
    return TrimRight(s);
}

std::string Unquote(const std::string& raw) {
    const std::string s = Trim(raw);
    if (s.size() >= 2) {
        if (s.front() == '\'' && s.back() == '\'')
            return s.substr(1, s.size() - 2);
        if (s.front() == '"' && s.back() == '"') {
            // 处理常见转义（\\ \" \n \t）—— Sigma 值里极少出现，够用即可
            std::string o;
            o.reserve(s.size());
            for (size_t i = 1; i + 1 < s.size(); ++i) {
                if (s[i] == '\\' && i + 2 < s.size()) {
                    const char n = s[i + 1];
                    if (n == '\\') { o += '\\'; ++i; continue; }
                    if (n == '"')  { o += '"';  ++i; continue; }
                    if (n == 'n')  { o += '\n'; ++i; continue; }
                    if (n == 't')  { o += '\t'; ++i; continue; }
                }
                o += s[i];
            }
            return o;
        }
    }
    return s;
}

// "key: value" → (key, value)；不是映射行返回 false
bool SplitKV(const std::string& t, std::string* k, std::string* v) {
    bool inS = false, inD = false;
    for (size_t i = 0; i < t.size(); ++i) {
        const char c = t[i];
        if (c == '\'' && !inD) { inS = !inS; continue; }
        if (c == '"'  && !inS) { inD = !inD; continue; }
        if (c == ':' && !inS && !inD) {
            // "a: b" 的冒号后面必须是空格或行尾（避免把 "C:\x" 当键值）
            if (i + 1 == t.size() || t[i + 1] == ' ' || t[i + 1] == '\t') {
                *k = Trim(t.substr(0, i));
                *v = Trim(t.substr(i + 1));
                return !k->empty();
            }
        }
    }
    return false;
}

// 递归下降：解析 [begin, end) 范围内缩进 == indent 的节点
bool ParseBlock(const std::vector<Line>& L, size_t begin, size_t end, size_t indent,
                Node* out, std::string* err);

bool ParseSeq(const std::vector<Line>& L, size_t begin, size_t end, size_t indent,
              Node* out, std::string* err) {
    out->type = Node::Type::Seq;
    size_t i = begin;
    while (i < end) {
        const Line& ln = L[i];
        if (ln.indent != indent || ln.text.empty() || ln.text[0] != '-') {
            if (err) *err = "第 " + std::to_string(ln.no) + " 行：序列项缩进不一致";
            return false;
        }
        std::string body = Trim(ln.text.substr(1));   // 去掉 "-"
        if (body.empty()) {
            // 纯 "-" 换行，下一层是子块
            if (i + 1 < end && L[i + 1].indent > indent) {
                Node child;
                size_t j = i + 1;
                while (j < end && L[j].indent > indent) ++j;
                if (!ParseBlock(L, i + 1, j, L[i + 1].indent, &child, err)) return false;
                out->seq.push_back(std::move(child));
                i = j;
            } else {
                Node n; n.type = Node::Type::Null;
                out->seq.push_back(std::move(n));
                ++i;
            }
            continue;
        }
        // "- key: value" → 项本身是一个 map，且后续同缩进的 key 行也属于这个 map
        std::string k, v;
        if (SplitKV(body, &k, &v)) {
            Node item;
            item.type = Node::Type::Map;
            // 计算 map 内 key 的缩进（"- " 占 2 列）
            const size_t innerIndent = indent + 2;
            Node first;
            if (v.empty()) {
                // 值在下一行（更深缩进）
                if (i + 1 < end && L[i + 1].indent > innerIndent) {
                    size_t j = i + 1;
                    while (j < end && L[j].indent > innerIndent) ++j;
                    if (!ParseBlock(L, i + 1, j, L[i + 1].indent, &first, err)) return false;
                    i = j;
                } else {
                    ++i;
                }
            } else {
                first.type = Node::Type::Scalar;
                first.scalar = Unquote(v);
                ++i;
                // 同一项里的后续 key（缩进 == innerIndent）
                while (i < end && L[i].indent >= innerIndent) {
                    if (L[i].indent == innerIndent && !L[i].text.empty() && L[i].text[0] == '-') break;
                    break;
                }
            }
            item.map.emplace_back(k, std::move(first));
            // 后续同缩进的键值行继续填进这个 map
            while (i < end && L[i].indent == innerIndent && !L[i].text.empty() && L[i].text[0] != '-') {
                std::string k2, v2;
                if (!SplitKV(L[i].text, &k2, &v2)) break;
                Node child;
                if (v2.empty()) {
                    if (i + 1 < end && L[i + 1].indent > innerIndent) {
                        size_t j = i + 1;
                        while (j < end && L[j].indent > innerIndent) ++j;
                        if (!ParseBlock(L, i + 1, j, L[i + 1].indent, &child, err)) return false;
                        i = j;
                    } else {
                        ++i;
                    }
                } else {
                    child.type = Node::Type::Scalar;
                    child.scalar = Unquote(v2);
                    ++i;
                }
                item.map.emplace_back(k2, std::move(child));
            }
            out->seq.push_back(std::move(item));
            continue;
        }
        // 纯标量项
        Node n;
        n.type = Node::Type::Scalar;
        n.scalar = Unquote(body);
        out->seq.push_back(std::move(n));
        ++i;
    }
    return true;
}

bool ParseBlock(const std::vector<Line>& L, size_t begin, size_t end, size_t indent,
                Node* out, std::string* err) {
    if (begin >= end) { out->type = Node::Type::Null; return true; }
    if (!L[begin].text.empty() && L[begin].text[0] == '-')
        return ParseSeq(L, begin, end, indent, out, err);

    out->type = Node::Type::Map;
    size_t i = begin;
    while (i < end) {
        const Line& ln = L[i];
        if (ln.indent < indent) break;
        if (ln.indent > indent) {
            if (err) *err = "第 " + std::to_string(ln.no) + " 行：多余的缩进";
            return false;
        }
        std::string k, v;
        if (!SplitKV(ln.text, &k, &v)) {
            if (err) *err = "第 " + std::to_string(ln.no) + " 行：不是 key: value";
            return false;
        }
        Node child;
        if (v == "|" || v == ">" || v == "|-" || v == ">-") {
            // 多行块：吃掉所有更深缩进的行
            const bool keepNL = (v[0] == '|');
            ++i;
            std::string buf;
            size_t minIndent = (size_t)-1;
            size_t j = i;
            while (j < end && L[j].indent > indent) { if (L[j].indent < minIndent) minIndent = L[j].indent; ++j; }
            for (size_t t = i; t < j; ++t) {
                std::string body = L[t].text;
                if (t != i) buf += keepNL ? "\n" : " ";
                buf += body;
            }
            child.type = Node::Type::Scalar;
            child.scalar = buf;
            out->map.emplace_back(k, std::move(child));
            i = j;
            continue;
        }
        if (v.empty()) {
            ++i;
            if (i < end && L[i].indent > indent) {
                size_t j = i;
                while (j < end && L[j].indent > indent) ++j;
                if (!ParseBlock(L, i, j, L[i].indent, &child, err)) return false;
                i = j;
            } else {
                child.type = Node::Type::Null;
            }
        } else {
            child.type = Node::Type::Scalar;
            child.scalar = Unquote(v);
            ++i;
        }
        out->map.emplace_back(k, std::move(child));
    }
    return true;
}

}  // namespace

const Node* Node::Get(const std::string& key) const {
    if (type != Type::Map) return nullptr;
    for (const auto& kv : map) if (kv.first == key) return &kv.second;
    return nullptr;
}

std::string Node::Str(const char* def) const {
    if (type == Type::Scalar) return scalar;
    if (type == Type::Null) return def ? def : "";
    return def ? def : "";
}

std::string Node::Lower() const {
    std::string s = Str();
    for (auto& c : s) c = (char)tolower((unsigned char)c);
    return s;
}

bool Parse(const std::string& text, Node* out, std::string* err) {
    if (!out) return false;
    out->type = Node::Type::Null;
    out->map.clear();
    out->seq.clear();
    out->scalar.clear();

    // 预处理：去掉空行/纯注释行，记录缩进
    std::vector<Line> L;
    std::istringstream in(text);
    std::string raw;
    int no = 0;
    while (std::getline(in, raw)) {
        ++no;
        if (!raw.empty() && raw.back() == '\r') raw.pop_back();
        size_t sp = 0;
        while (sp < raw.size() && raw[sp] == ' ') ++sp;
        if (sp < raw.size() && raw[sp] == '\t') {
            if (err) *err = "第 " + std::to_string(no) + " 行：用 Tab 缩进（本解析器只接受空格）";
            return false;
        }
        std::string body = StripComment(raw.substr(sp));
        body = TrimRight(body);
        if (body.empty()) continue;
        Line ln;
        ln.no = no;
        ln.indent = sp;
        ln.text = body;
        L.push_back(std::move(ln));
    }
    if (L.empty()) { out->type = Node::Type::Map; return true; }
    return ParseBlock(L, 0, L.size(), L[0].indent, out, err);
}

bool SelfTest(std::string* report) {
    std::ostringstream rep;
    int fail = 0;
    auto chk = [&](bool ok, const char* name, const std::string& extra) {
        rep << (ok ? "  ok   " : "  FAIL ") << name;
        if (!extra.empty()) rep << "  → " << extra;
        rep << "\n";
        if (!ok) ++fail;
    };

    const char* y = R"YAML(title: Test Rule
id: 1234-abcd
status: test
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    Image|endswith: '\powershell.exe'
    CommandLine|contains:
      - '-enc'
      - '-EncodedCommand'
  filter_main_legit:
    ParentImage|endswith:
      - '\CcmExec.exe'
      - '\IntuneManagementExtension.exe'
  condition: selection and not filter_main_legit
falsepositives:
  - Admin scripts
level: high
tags:
  - attack.execution
  - attack.t1059.001
)YAML";

    Node n;
    std::string err;
    const bool ok = Parse(y, &n, &err);
    chk(ok, "整体解析", err);
    if (ok) {
        chk(n.Get("title") && n.Get("title")->Str() == "Test Rule", "顶层标量", "");
        const Node* ls = n.Get("logsource");
        chk(ls && ls->Get("category") && ls->Get("category")->Str() == "process_creation",
            "嵌套映射", "");
        const Node* det = n.Get("detection");
        chk(det != nullptr, "detection 存在", "");
        if (det) {
            const Node* sel = det->Get("selection");
            chk(sel && sel->Get("Image|endswith") &&
                sel->Get("Image|endswith")->Str() == "\\powershell.exe", "带修饰符的键", "");
            const Node* cl = sel ? sel->Get("CommandLine|contains") : nullptr;
            chk(cl && cl->IsSeq() && cl->seq.size() == 2, "值序列",
                cl && cl->IsSeq() ? std::to_string(cl->seq.size()) : std::string("-"));
            if (cl && cl->seq.size() == 2)
                chk(cl->seq[1].Str() == "-EncodedCommand", "序列第二项", cl->seq[1].Str());
            const Node* cond = det->Get("condition");
            chk(cond && cond->Str() == "selection and not filter_main_legit", "condition 原样保留",
                cond ? cond->Str() : "");
        }
        const Node* fp = n.Get("falsepositives");
        chk(fp && fp->IsSeq(), "falsepositives 序列", "");
        const Node* tags = n.Get("tags");
        chk(tags && tags->IsSeq() && tags->seq.size() == 2, "tags 序列", "");
    }
    // 负例：Tab 缩进必须报错
    Node bad;
    std::string e2;
    chk(!Parse("a:\n\tb: 1\n", &bad, &e2), "Tab 缩进被拒", e2);

    if (report) *report = rep.str();
    return fail == 0;
}

}  // namespace syaml
}  // namespace sf
