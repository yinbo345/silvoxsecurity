// yara_min.cpp — YARA 最小子集引擎实现（范围与纪律见 yara_min.h）
//
// 【分层】
//   ① 词法 + 规则块切分（rule/meta/strings/condition）
//   ② 字符串定义解析（text / hex / regex + 修饰符）
//   ③ 条件表达式 → AST（递归下降 + 优先级爬升）
//   ④ 求值（先算各字符串命中偏移，再走 AST）
//
// 【纪律】
//   任何不认识的写法 → 置 unsupported + why，整条规则不编译。
//   绝不"跳过某个条件项继续跑" —— 那会让规则变恒真（静默失效）。
#include "yara_min.h"

#include <algorithm>
#include <cstring>
#include <cstdio>
#include <string>
#include <vector>

namespace sf {
namespace yara {

// ===========================================================================
//  小工具
// ===========================================================================
static bool IsSpace(char c) {
    return c == ' ' || c == '\t' || c == '\r' || c == '\n';
}
static bool IsDigit(char c) { return c >= '0' && c <= '9'; }
static bool IsAlpha(char c) {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
}
static bool IsIdentChar(char c) { return IsAlpha(c) || IsDigit(c) || c == '_'; }
static char LowerCh(char c) { return (c >= 'A' && c <= 'Z') ? (char)(c - 'A' + 'a') : c; }
static std::string LowerStr(const std::string& s) {
    std::string o = s;
    for (char& c : o) c = LowerCh(c);
    return o;
}
static int HexVal(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

// 跳过空白与 // 行注释、/* */ 块注释
static size_t SkipSpaceAndComments(const std::string& s, size_t p) {
    while (p < s.size()) {
        if (IsSpace(s[p])) { ++p; continue; }
        if (s[p] == '/' && p + 1 < s.size() && s[p + 1] == '/') {
            while (p < s.size() && s[p] != '\n') ++p;
            continue;
        }
        if (s[p] == '/' && p + 1 < s.size() && s[p + 1] == '*') {
            p += 2;
            while (p + 1 < s.size() && !(s[p] == '*' && s[p + 1] == '/')) ++p;
            p = (p + 1 < s.size()) ? p + 2 : s.size();
            continue;
        }
        break;
    }
    return p;
}

// 解析 C 风格字符串字面量（"..."），返回解码后的字节；失败返回 false
static bool ParseQuoted(const std::string& s, size_t* p, std::string* out) {
    if (*p >= s.size() || s[*p] != '"') return false;
    ++(*p);
    out->clear();
    while (*p < s.size()) {
        char c = s[(*p)++];
        if (c == '"') return true;
        if (c == '\\' && *p < s.size()) {
            char e = s[(*p)++];
            switch (e) {
                case 'n': out->push_back('\n'); break;
                case 'r': out->push_back('\r'); break;
                case 't': out->push_back('\t'); break;
                case '0': out->push_back('\0'); break;
                case '\\': out->push_back('\\'); break;
                case '"': out->push_back('"'); break;
                case 'x': {
                    if (*p + 1 < s.size()) {
                        int h1 = HexVal(s[*p]), h2 = HexVal(s[*p + 1]);
                        if (h1 >= 0 && h2 >= 0) {
                            out->push_back((char)(h1 * 16 + h2));
                            *p += 2;
                            break;
                        }
                    }
                    out->push_back('x');
                    break;
                }
                default: out->push_back(e); break;
            }
        } else {
            out->push_back(c);
        }
    }
    return false;   // 没遇到闭合引号
}

// ===========================================================================
//  极简正则：解析成原子序列 + 回溯匹配
// ===========================================================================
struct ReAtom {
    enum T { Lit, Any, Class, Esc } t = Lit;
    uint8_t ch = 0;                       // Lit
    bool neg = false;                     // Class 取反
    std::vector<std::pair<uint8_t, uint8_t>> ranges;  // Class
    enum E { D, W, S, ND, NW, NS, NONE } esc = NONE;  // Esc
    int qmin = 1, qmax = 1;               // 量词（qmax<0 = 无限）
};

struct Regex {
    std::vector<ReAtom> atoms;
    bool  caseInsensitive = false;
    bool  ok = false;
    std::string why;
};

static bool ClassMatch(const ReAtom& a, uint8_t c) {
    bool in = false;
    for (const auto& r : a.ranges) {
        if (c >= r.first && c <= r.second) { in = true; break; }
    }
    return a.neg ? !in : in;
}
static bool EscMatch(ReAtom::E e, uint8_t c) {
    bool d = (c >= '0' && c <= '9');
    bool w = IsAlpha((char)c) || d || c == '_';
    bool s = (c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '\f' || c == '\v');
    switch (e) {
        case ReAtom::D:  return d;
        case ReAtom::W:  return w;
        case ReAtom::S:  return s;
        case ReAtom::ND: return !d;
        case ReAtom::NW: return !w;
        case ReAtom::NS: return !s;
        default: return false;
    }
}

static bool ReFromText(const std::string& src, bool nocase, Regex* re) {
    re->caseInsensitive = nocase;
    size_t p = 1;   // 跳过开头的 '/'
    std::vector<ReAtom> atoms;
    while (p < src.size()) {
        char c = src[p];
        if (c == '/') { ++p; break; }
        ReAtom a;
        if (c == '\\') {
            if (p + 1 >= src.size()) { re->why = "正则结尾反斜杠"; return false; }
            char e = src[p + 1];
            p += 2;
            switch (e) {
                case 'd': a.t = ReAtom::Esc; a.esc = ReAtom::D; break;
                case 'w': a.t = ReAtom::Esc; a.esc = ReAtom::W; break;
                case 's': a.t = ReAtom::Esc; a.esc = ReAtom::S; break;
                case 'D': a.t = ReAtom::Esc; a.esc = ReAtom::ND; break;
                case 'W': a.t = ReAtom::Esc; a.esc = ReAtom::NW; break;
                case 'S': a.t = ReAtom::Esc; a.esc = ReAtom::NS; break;
                case 'x': {
                    if (p + 1 >= src.size()) { re->why = "\\x 缺两位"; return false; }
                    int h1 = HexVal(src[p]), h2 = HexVal(src[p + 1]);
                    if (h1 < 0 || h2 < 0) { re->why = "\\x 非法十六进制"; return false; }
                    a.t = ReAtom::Lit; a.ch = (uint8_t)(h1 * 16 + h2);
                    p += 2;
                    break;
                }
                case 'n': a.t = ReAtom::Lit; a.ch = '\n'; break;
                case 'r': a.t = ReAtom::Lit; a.ch = '\r'; break;
                case 't': a.t = ReAtom::Lit; a.ch = '\t'; break;
                default:  a.t = ReAtom::Lit; a.ch = (uint8_t)e; break;
            }
        } else if (c == '.') {
            a.t = ReAtom::Any; ++p;
        } else if (c == '[') {
            a.t = ReAtom::Class; ++p;
            if (p < src.size() && src[p] == '^') { a.neg = true; ++p; }
            bool closed = false;
            while (p < src.size()) {
                if (src[p] == ']') { ++p; closed = true; break; }
                if (src[p] == '\\' && p + 1 < src.size()) {
                    char e = src[p + 1];
                    p += 2;
                    switch (e) {
                        case 'd': a.ranges.push_back({'0', '9'}); break;
                        case 'w': a.ranges.push_back({'a', 'z'}); a.ranges.push_back({'A', 'Z'});
                                  a.ranges.push_back({'0', '9'}); a.ranges.push_back({'_', '_'}); break;
                        case 's': a.ranges.push_back({'\t', '\n'}); a.ranges.push_back({' ', ' '}); break;
                        case 'x': {
                            if (p + 1 < src.size()) {
                                int h1 = HexVal(src[p]), h2 = HexVal(src[p + 1]);
                                if (h1 >= 0 && h2 >= 0) { uint8_t v = (uint8_t)(h1 * 16 + h2);
                                    a.ranges.push_back({v, v}); p += 2; }
                            }
                            break;
                        }
                        default: a.ranges.push_back({(uint8_t)e, (uint8_t)e}); break;
                    }
                    continue;
                }
                uint8_t lo = (uint8_t)src[p++];
                if (p + 1 < src.size() && src[p] == '-' && src[p + 1] != ']') {
                    ++p;
                    uint8_t hi = (uint8_t)src[p++];
                    a.ranges.push_back({lo, hi});
                } else {
                    a.ranges.push_back({lo, lo});
                }
            }
            if (!closed) { re->why = "字符类未闭合"; return false; }
        } else if (c == '(' || c == ')' || c == '|' || c == '^' || c == '$') {
            re->why = "正则含不支持的语法（分组/或/锚点）";
            return false;
        } else {
            a.t = ReAtom::Lit; a.ch = (uint8_t)c; ++p;
        }

        // 量词
        if (p < src.size()) {
            char q = src[p];
            if (q == '*') { a.qmin = 0; a.qmax = -1; ++p; }
            else if (q == '+') { a.qmin = 1; a.qmax = -1; ++p; }
            else if (q == '?') { a.qmin = 0; a.qmax = 1; ++p; }
            else if (q == '{') {
                size_t save = p;
                ++p;
                int n1 = 0; bool has1 = false;
                while (p < src.size() && IsDigit(src[p])) { n1 = n1 * 10 + (src[p] - '0'); ++p; has1 = true; }
                int n2 = n1; bool comm = false;
                if (p < src.size() && src[p] == ',') { ++p; comm = true;
                    if (p < src.size() && IsDigit(src[p])) {
                        n2 = 0;
                        while (p < src.size() && IsDigit(src[p])) { n2 = n2 * 10 + (src[p] - '0'); ++p; }
                    } else { n2 = -1; }
                }
                if (p < src.size() && src[p] == '}' && has1) {
                    ++p;
                    a.qmin = n1;
                    a.qmax = comm ? n2 : n1;
                } else {
                    p = save;   // 不是量词，当字面 '{'
                }
            }
        }
        atoms.push_back(a);
    }
    if (atoms.empty()) { re->why = "空正则"; return false; }
    re->atoms.swap(atoms);
    re->ok = true;
    return true;
}

static bool ReMatchFrom(const Regex& re, size_t ai, const uint8_t* d, size_t n,
                        size_t pos, size_t* endPos) {
    if (ai == re.atoms.size()) { *endPos = pos; return true; }
    const ReAtom& a = re.atoms[ai];
    auto one = [&](size_t p, bool* hit) -> bool {
        if (p >= n) { *hit = false; return true; }
        uint8_t c = d[p];
        switch (a.t) {
            case ReAtom::Lit:
                if (re.caseInsensitive) { *hit = (LowerCh((char)c) == LowerCh((char)a.ch)); }
                else { *hit = (c == a.ch); }
                return true;
            case ReAtom::Any: *hit = true; return true;
            case ReAtom::Class: *hit = ClassMatch(a, c); return true;
            case ReAtom::Esc: *hit = EscMatch(a.esc, c); return true;
        }
        *hit = false;
        return true;
    };
    int maxq = (a.qmax < 0) ? (int)(n - pos) : a.qmax;
    // 贪婪回退：先吃到最多，再逐级回退
    int hi = maxq;
    if (hi > (int)(n - pos)) hi = (int)(n - pos);
    for (int k = hi; k >= a.qmin; --k) {
        bool okAll = true;
        for (int j = 0; j < k; ++j) {
            bool hit = false;
            one(pos + (size_t)j, &hit);
            if (!hit) { okAll = false; break; }
        }
        if (!okAll) continue;
        size_t e = 0;
        if (ReMatchFrom(re, ai + 1, d, n, pos + (size_t)k, &e)) { *endPos = e; return true; }
    }
    return false;
}

// ===========================================================================
//  条件 AST
// ===========================================================================
struct Node {
    enum Kind {
        Num, FileSize, UInt, StrCount, StrOffset, StrExists, StrAt, StrIn,
        Arith, Cmp, And, Or, Not, Of, Bool,
        /* 内置字符串变量：filename / filepath。
           `matches` 运算符单独一种节点（左 = 变量，右 = 正则字面量）。
           字符串字面量（`filename == "x"` 的右操作数）用 StrLit。 */
        FileName, FilePath, StrVarMatches, StrLit
    } kind = Bool;
    long long num = 0;
    int  uintBits = 0;       // 8/16/32
    bool uintBig = false;
    std::string sid;         // "$a"
    char op = 0;             // Arith/Cmp
    std::vector<std::shared_ptr<Node>> kids;
    // Of
    bool ofAll = false, ofAny = false, ofThem = false;
    int  ofMin = 0;
    std::vector<std::string> ofSet;   // 显式集合
    std::string ofWild;               // "$a*" 通配
    bool boolVal = false;
    // StrVarMatches：正则模式 + 是否 nocase（`/re/i`）
    std::string rePat;
    bool        reNocase = false;
    bool        reIsPath = false;     // true=filepath，false=filename
    // StrLit：字符串字面量（用于 filename == "x" / contains 之类的比较）
    std::string strVal;
    bool        ci = false;           // 带 icontains / i 标志
};

// 词法：条件表达式
struct Tok {
    enum T { End, Num, Ident, StrId, CountId, OffId, Punct } t = End;
    long long n = 0;
    std::string s;
    size_t pos = 0;
};

static std::vector<Tok> LexCond(const std::string& s) {
    std::vector<Tok> out;
    size_t p = 0;
    while (true) {
        p = SkipSpaceAndComments(s, p);
        if (p >= s.size()) { Tok t; t.t = Tok::End; t.pos = p; out.push_back(t); break; }
        char c = s[p];
        Tok t; t.pos = p;
        if (c == '$') { ++p; size_t st = p; while (p < s.size() && IsIdentChar(s[p])) ++p;
            t.t = Tok::StrId; t.s = "$" + s.substr(st, p - st); out.push_back(t); continue; }
        if (c == '#') { ++p; size_t st = p; while (p < s.size() && IsIdentChar(s[p])) ++p;
            t.t = Tok::CountId; t.s = "$" + s.substr(st, p - st); out.push_back(t); continue; }
        if (c == '@') { ++p; size_t st = p; while (p < s.size() && IsIdentChar(s[p])) ++p;
            t.t = Tok::OffId; t.s = "$" + s.substr(st, p - st); out.push_back(t); continue; }
        if (IsDigit(c)) {
            long long v = 0;
            if (c == '0' && p + 1 < s.size() && (s[p + 1] == 'x' || s[p + 1] == 'X')) {
                p += 2;
                while (p < s.size() && HexVal(s[p]) >= 0) { v = v * 16 + HexVal(s[p]); ++p; }
            } else {
                while (p < s.size() && IsDigit(s[p])) { v = v * 10 + (s[p] - '0'); ++p; }
            }
            // KB / MB 后缀
            size_t sp2 = SkipSpaceAndComments(s, p);
            if (sp2 + 1 < s.size()) {
                char a = LowerCh(s[sp2]), b = LowerCh(s[sp2 + 1]);
                if (a == 'k' && b == 'b') { v *= 1024; p = sp2 + 2; }
                else if (a == 'm' && b == 'b') { v *= 1024 * 1024; p = sp2 + 2; }
            }
            t.t = Tok::Num; t.n = v; out.push_back(t); continue;
        }
        if (IsAlpha(c) || c == '_') {
            size_t st = p;
            while (p < s.size() && IsIdentChar(s[p])) ++p;
            t.t = Tok::Ident; t.s = LowerStr(s.substr(st, p - st)); out.push_back(t); continue;
        }
        // 双字符运算符
        if (p + 1 < s.size()) {
            std::string two = s.substr(p, 2);
            if (two == "==" || two == "!=" || two == "<=" || two == ">=" || two == "..") {
                t.t = Tok::Punct; t.s = two; p += 2; out.push_back(t); continue;
            }
        }
        t.t = Tok::Punct; t.s = std::string(1, c); ++p; out.push_back(t);
    }
    return out;
}

struct Parser {
    std::vector<Tok> toks;
    size_t i = 0;
    std::string err;
    const std::vector<StringDef>* strings = nullptr;
    std::string condSrc;      // 条件原文（matches 的正则要从原文里按 pos 取，词法不可逆）

    const Tok& Cur() const { return toks[i < toks.size() ? i : toks.size() - 1]; }
    bool IsPunct(const char* p) const {
        return Cur().t == Tok::Punct && Cur().s == p;
    }
    bool IsIdent(const char* v) const {
        return Cur().t == Tok::Ident && Cur().s == v;
    }
    void Advance() { if (i + 1 < toks.size()) ++i; }

    std::string StrIdOf(const std::string& sid) const {
        if (!strings) return "";
        for (const auto& s : *strings) if (s.id == sid) return s.id;
        return "";
    }

    std::shared_ptr<Node> NewNode(Node::Kind k) {
        auto n = std::make_shared<Node>();
        n->kind = k;
        return n;
    }

    // or
    std::shared_ptr<Node> ParseOr() {
        auto l = ParseAnd();
        if (!l) return nullptr;
        while (IsIdent("or")) {
            Advance();
            auto r = ParseAnd();
            if (!r) return nullptr;
            auto n = NewNode(Node::Or);
            n->kids.push_back(l); n->kids.push_back(r);
            l = n;
        }
        return l;
    }
    std::shared_ptr<Node> ParseAnd() {
        auto l = ParseNot();
        while (IsIdent("and")) {
            Advance();
            auto r = ParseNot();
            if (!r) return nullptr;
            auto n = NewNode(Node::And);
            n->kids.push_back(l); n->kids.push_back(r);
            l = n;
        }
        return l;
    }
    std::shared_ptr<Node> ParseNot() {
        if (IsIdent("not")) {
            Advance();
            auto v = ParseNot();
            if (!v) return nullptr;
            auto n = NewNode(Node::Not);
            n->kids.push_back(v);
            return n;
        }
        return ParseCmp();
    }

    // 比较：expr (==|!=|<|>|<=|>=) expr   以及  filename/filepath matches /re/
    std::shared_ptr<Node> ParseCmp() {
        auto l = ParseArith();
        if (!l) return nullptr;
        // `filename contains "x"` / `filepath icontains "x"`
        if (IsIdent("contains") || IsIdent("icontains") || IsIdent("startswith") || IsIdent("endswith")) {
            std::string opName = Cur().s;
            if (l->kind != Node::FileName && l->kind != Node::FilePath) {
                err = opName + " 只支持 filename / filepath 左侧";
                return nullptr;
            }
            Advance();
            if (!IsStrLitTok()) { err = opName + " 右侧必须是字符串"; return nullptr; }
            auto s = ReadStrLit();
            if (!s) return nullptr;
            auto n = NewNode(Node::StrVarMatches);
            n->rePat = s->strVal;
            n->reNocase = (opName == "icontains");
            n->reIsPath = (l->kind == Node::FilePath);
            // 用 op 区分 contains/startswith/endswith（复用 rePat 存字面量）
            n->op = (opName == "contains") ? 'c' : (opName == "icontains" ? 'C' :
                    (opName == "startswith") ? 's' : 'e');
            return n;
        }
        // `filename matches /re/` / `filepath matches /re/is`
        if (IsIdent("matches")) {
            if (l->kind != Node::FileName && l->kind != Node::FilePath) {
                err = "matches 只支持 filename / filepath 左侧";
                return nullptr;
            }
            Advance();
            if (Cur().t != Tok::Punct || Cur().s != "/") { err = "matches 右侧必须是 /正则/"; return nullptr; }
            // 从原始文本里抓 /.../flags：LexCond 已把 '/' 当 punct，重新拼不可靠
            // ⇒ 用记号位置从源串读（LexCond 保留 pos）
            size_t sp = Cur().pos;
            size_t q = sp + 1;
            bool closed = false;
            while (q < condSrc.size()) {
                if (condSrc[q] == '\\' && q + 1 < condSrc.size()) { q += 2; continue; }
                if (condSrc[q] == '/') { closed = true; break; }
                ++q;
            }
            if (!closed) { err = "matches 正则未闭合"; return nullptr; }
            std::string pat = condSrc.substr(sp, q - sp + 1);   // 含首尾 '/'
            ++q;
            bool noc = false;
            while (q < condSrc.size() && IsAlpha(condSrc[q])) {
                if (LowerCh(condSrc[q]) == 'i') noc = true;
                ++q;
            }
            // 把词法指针推到正则之后（重建到 q 位置对应的 token）
            while (i < toks.size() && toks[i].pos < q && toks[i].t != Tok::End) ++i;
            auto n = NewNode(Node::StrVarMatches);
            n->rePat = pat;
            n->reNocase = noc;
            n->reIsPath = (l->kind == Node::FilePath);
            return n;
        }
        if (Cur().t == Tok::Punct) {
            const std::string& o = Cur().s;
            if (o == "==" || o == "!=" || o == "<" || o == ">" || o == "<=" || o == ">=") {
                Advance();
                // 右操作数可能是字符串字面量（`filename == "sudoers"`）
                if ((l->kind == Node::FileName || l->kind == Node::FilePath) && IsStrLitTok()) {
                    auto s = ReadStrLit();
                    if (!s) return nullptr;
                    auto n = NewNode(Node::Cmp);
                    n->op = (o == "==" ? 'E' : (o == "!=" ? 'N' : 0));
                    if (!n->op) { err = "filename/filepath 只支持 == / !="; return nullptr; }
                    n->kids.push_back(l); n->kids.push_back(s);
                    return n;
                }
                auto r = ParseArith();
                if (!r) return nullptr;
                auto n = NewNode(Node::Cmp);
                n->op = (o.size() == 1) ? o[0] : (o == "==" ? 'E' : (o == "!=" ? 'N' : (o == "<=" ? 'L' : 'G')));
                n->kids.push_back(l); n->kids.push_back(r);
                return n;
            }
        }
        return l;
    }

    // 当前记号是字符串字面量吗（LexCond 把 "..." 拆成若干 punct，这里按原文 pos 判断）
    bool IsStrLitTok() const {
        return Cur().t != Tok::End && Cur().pos < condSrc.size() && condSrc[Cur().pos] == '"';
    }
    std::shared_ptr<Node> ReadStrLit() {
        size_t p = Cur().pos;
        std::string out;
        if (!ParseQuoted(condSrc, &p, &out)) { err = "字符串字面量未闭合"; return nullptr; }
        while (i < toks.size() && toks[i].pos < p && toks[i].t != Tok::End) ++i;
        auto n = NewNode(Node::StrLit);
        n->strVal = out;
        return n;
    }

    std::shared_ptr<Node> ParseArith() {
        auto l = ParseTerm();
        while (l && Cur().t == Tok::Punct &&
               (Cur().s == "+" || Cur().s == "-" || Cur().s == "\\" || Cur().s == "%")) {
            char o = Cur().s[0];
            Advance();
            auto r = ParseTerm();
            if (!r) return nullptr;
            auto n = NewNode(Node::Arith);
            n->op = o;
            n->kids.push_back(l); n->kids.push_back(r);
            l = n;
        }
        return l;
    }
    std::shared_ptr<Node> ParseTerm() {
        auto l = ParseUnary();
        while (l && Cur().t == Tok::Punct && Cur().s == "*") {
            Advance();
            auto r = ParseUnary();
            if (!r) return nullptr;
            auto n = NewNode(Node::Arith);
            n->op = '*';
            n->kids.push_back(l); n->kids.push_back(r);
            l = n;
        }
        return l;
    }
    std::shared_ptr<Node> ParseUnary() {
        if (IsPunct("-")) {
            Advance();
            auto v = ParseUnary();
            if (!v) return nullptr;
            auto z = NewNode(Node::Num); z->num = 0;
            auto n = NewNode(Node::Arith); n->op = '-';
            n->kids.push_back(z); n->kids.push_back(v);
            return n;
        }
        return ParsePrimary();
    }

    std::shared_ptr<Node> ParsePrimary() {
        // 括号
        if (IsPunct("(")) {
            Advance();
            auto v = ParseOr();
            if (!v) return nullptr;
            if (!IsPunct(")")) { err = "缺右括号"; return nullptr; }
            Advance();
            return v;
        }
        // 字符串存在 / at / in
        if (Cur().t == Tok::StrId) {
            std::string sid = Cur().s;
            if (StrIdOf(sid).empty()) { err = "条件引用了未定义的字符串 " + sid; return nullptr; }
            Advance();
            if (IsIdent("at")) {
                Advance();
                auto e = ParseArith();
                if (!e) return nullptr;
                auto n = NewNode(Node::StrAt);
                n->sid = sid; n->kids.push_back(e);
                return n;
            }
            if (IsIdent("in")) {
                Advance();
                if (!IsPunct("(")) { err = "in 后缺 ("; return nullptr; }
                Advance();
                auto a = ParseArith();
                if (!a) return nullptr;
                if (!IsPunct("..")) { err = "in 范围缺 .."; return nullptr; }
                Advance();
                auto b = ParseArith();
                if (!b) return nullptr;
                if (!IsPunct(")")) { err = "in 范围缺 )"; return nullptr; }
                Advance();
                auto n = NewNode(Node::StrIn);
                n->sid = sid; n->kids.push_back(a); n->kids.push_back(b);
                return n;
            }
            auto n = NewNode(Node::StrExists);
            n->sid = sid;
            return n;
        }
        if (Cur().t == Tok::CountId) {
            std::string sid = Cur().s;
            if (StrIdOf(sid).empty()) { err = "条件引用了未定义的字符串 " + sid; return nullptr; }
            Advance();
            auto n = NewNode(Node::StrCount);
            n->sid = sid;
            return n;
        }
        if (Cur().t == Tok::OffId) {
            std::string sid = Cur().s;
            if (StrIdOf(sid).empty()) { err = "条件引用了未定义的字符串 " + sid; return nullptr; }
            Advance();
            // @a 可选 [i] 索引：只支持无索引（首次命中）
            if (IsPunct("[")) { err = "@a 索引暂不支持"; return nullptr; }
            auto n = NewNode(Node::StrOffset);
            n->sid = sid;
            return n;
        }
        if (Cur().t == Tok::Num) {
            // ★ `N of them` / `N of ($a,$b)`：数字后紧跟 of 时是量词，不是数值
            size_t save = i;
            long long n = Cur().n;
            Advance();
            if (IsIdent("of")) {
                Advance();
                return ParseOfSet(false, false, (int)n);
            }
            i = save;
            auto node = NewNode(Node::Num);
            node->num = Cur().n;
            Advance();
            return node;
        }
        if (Cur().t == Tok::Ident) {
            const std::string& v = Cur().s;
            if (v == "filesize") { Advance(); return NewNode(Node::FileSize); }
            // YARA 内置字符串变量（重命名检测等常用）
            if (v == "filename") { Advance(); return NewNode(Node::FileName); }
            if (v == "filepath") { Advance(); return NewNode(Node::FilePath); }
            if (v == "true")  { Advance(); auto n = NewNode(Node::Bool); n->boolVal = true; return n; }
            if (v == "false") { Advance(); auto n = NewNode(Node::Bool); n->boolVal = false; return n; }
            // uint8/16/32 + 可选 be
            if (v.size() >= 4 && v.compare(0, 4, "uint") == 0) {
                std::string rest = v.substr(4);
                bool big = false;
                if (rest.size() > 2 && rest.compare(rest.size() - 2, 2, "be") == 0) {
                    big = true; rest = rest.substr(0, rest.size() - 2);
                }
                int bits = 0;
                if (!rest.empty()) {
                    // 支持 "16" / "16be"（已剥）/ "32"
                    long long b = 0;
                    bool alldig = true;
                    for (char c : rest) { if (!IsDigit(c)) { alldig = false; break; } b = b * 10 + (c - '0'); }
                    if (alldig) bits = (int)b;
                }
                if (bits != 8 && bits != 16 && bits != 32) { err = "uint 宽度只支持 8/16/32：" + v; return nullptr; }
                Advance();
                if (!IsPunct("(")) { err = "uintN 后缺 ("; return nullptr; }
                Advance();
                auto off = ParseArith();
                if (!off) return nullptr;
                if (!IsPunct(")")) { err = "uintN 缺 )"; return nullptr; }
                Advance();
                auto n = NewNode(Node::UInt);
                n->uintBits = bits; n->uintBig = big;
                n->kids.push_back(off);
                return n;
            }
            // Of 集合：any/all/N of them|(set)
            if (v == "any" || v == "all") {
                const bool isAll = (v == "all");
                Advance();
                if (!IsIdent("of")) { err = "any/all 后缺 of"; return nullptr; }
                Advance();
                /* ★ 这里必须区分 any / all：早先写成 ParseOfSet(v=="all", false, 0)
                   ⇒ `any of them` 的 ofAny 恒为 false、ofMin 恒为 0
                   ⇒ 求值落到 `hitCount >= 0` ⇒ **恒真**。
                   表现为「任何文件命中所有 `any of them` 规则」（实测 3.8MB 正常
                   签名 exe 被 447 条 APT 规则同时命中）。这类恒真是最危险的静默失效：
                   规则加载成功、无报错、扫描"很勤奋"，但结果是全盘误报。 */
                return ParseOfSet(isAll, !isAll, 0);
            }
            err = "条件里不认识的标识符：" + v;
            return nullptr;
        }
        // N of ...
        err = "条件语法无法识别";
        return nullptr;
    }

    std::shared_ptr<Node> ParseOfSet(bool all, bool any, int minN) {
        auto n = NewNode(Node::Of);
        n->ofAll = all; n->ofAny = any; n->ofMin = minN;
        if (IsIdent("them")) {
            Advance();
            n->ofThem = true;
            return n;
        }
        if (!IsPunct("(")) { err = "of 后缺 them 或 ( 集合"; return nullptr; }
        Advance();
        while (true) {
            if (Cur().t != Tok::StrId) { err = "of 集合里必须是字符串 id"; return nullptr; }
            std::string sid = Cur().s;
            Advance();
            if (IsPunct("*")) { n->ofWild = sid + "*"; Advance(); }
            else {
                if (StrIdOf(sid).empty()) { err = "of 集合引用了未定义字符串 " + sid; return nullptr; }
                n->ofSet.push_back(sid);
            }
            if (IsPunct(",")) { Advance(); continue; }
            break;
        }
        if (!IsPunct(")")) { err = "of 集合缺 )"; return nullptr; }
        Advance();
        return n;
    }
};

// ===========================================================================
//  字符串定义解析
// ===========================================================================
static bool ParseHexPattern(const std::string& s, size_t* p, StringDef* sd) {
    // 位于 '{' 之后
    while (*p < s.size()) {
        size_t q = SkipSpaceAndComments(s, *p);
        *p = q;
        if (*p >= s.size()) { sd->why = "hex 未闭合"; return false; }
        char c = s[*p];
        if (c == '}') { ++(*p); return !sd->hex.empty(); }
        // ★ 分组交替 `(88|B8)`：真实规则里很常见，早先当"非法字符"整条拒掉
        if (c == '(') {
            ++(*p);
            StringDef::HexTok alt;
            alt.t = StringDef::HexTok::Alt;
            // 收集一条子序列，遇到 '|' 或 ')' 结束
            while (true) {
                std::vector<StringDef::HexTok> seq;
                while (true) {
                    size_t q2 = SkipSpaceAndComments(s, *p);
                    *p = q2;
                    if (*p >= s.size()) { sd->why = "hex 分组未闭合"; return false; }
                    char d = s[*p];
                    if (d == '|' || d == ')') break;
                    if (d == '?') {
                        ++(*p);
                        if (*p < s.size() && s[*p] == '?') ++(*p);
                        StringDef::HexTok t; t.t = StringDef::HexTok::Wild;
                        seq.push_back(t);
                        continue;
                    }
                    int h1 = HexVal(d);
                    if (h1 < 0) { sd->why = "hex 分组里有非法字符"; return false; }
                    ++(*p);
                    if (*p >= s.size() || HexVal(s[*p]) < 0) { sd->why = "hex 分组半字节不完整"; return false; }
                    int h2 = HexVal(s[*p]);
                    ++(*p);
                    StringDef::HexTok t; t.t = StringDef::HexTok::Byte; t.b = h1 * 16 + h2;
                    seq.push_back(t);
                }
                if (seq.empty()) { sd->why = "hex 分组里有空分支"; return false; }
                alt.alts.push_back(seq);
                if (*p < s.size() && s[*p] == '|') { ++(*p); continue; }
                break;
            }
            if (*p >= s.size() || s[*p] != ')') { sd->why = "hex 分组未闭合"; return false; }
            ++(*p);
            sd->hex.push_back(alt);
            continue;
        }
        if (c == '[') {
            ++(*p);
            size_t q2 = SkipSpaceAndComments(s, *p);
            *p = q2;
            int lo = 0; bool hasLo = false;
            while (*p < s.size() && IsDigit(s[*p])) { lo = lo * 10 + (s[*p] - '0'); ++(*p); hasLo = true; }
            int hi = lo;
            if (*p < s.size() && s[*p] == '-') {
                ++(*p);
                hi = 0; bool hasHi = false;
                while (*p < s.size() && IsDigit(s[*p])) { hi = hi * 10 + (s[*p] - '0'); ++(*p); hasHi = true; }
                if (!hasHi) hi = -1;   // [n-] 无上限 → 不支持
            }
            if (*p < s.size() && s[*p] == ']') { ++(*p); } else { sd->why = "hex 跳转未闭合"; return false; }
            if (!hasLo) { sd->why = "hex 跳转缺数字"; return false; }
            if (hi < 0) { sd->why = "hex 无上限跳转 [n-] 不支持"; return false; }
            if (hi > 8192) { sd->why = "hex 跳转过大"; return false; }
            StringDef::HexTok t; t.t = StringDef::HexTok::Jump; t.jmin = lo; t.jmax = hi;
            sd->hex.push_back(t);
            continue;
        }
        if (c == '?') {
            ++(*p);
            if (*p < s.size() && s[*p] == '?') { ++(*p);
                StringDef::HexTok t; t.t = StringDef::HexTok::Wild;
                sd->hex.push_back(t);
            } else {
                // `?A`：低半字节固定。YARA 允许半字节通配。
                if (*p < s.size()) {
                    int lo = HexVal(s[*p]);
                    if (lo >= 0) {
                        ++(*p);
                        StringDef::HexTok t; t.t = StringDef::HexTok::Nibble;
                        t.nibHigh = false; t.b = lo;
                        sd->hex.push_back(t);
                        continue;
                    }
                }
                StringDef::HexTok t; t.t = StringDef::HexTok::Wild;
                sd->hex.push_back(t);
            }
            continue;
        }
        int h1 = HexVal(c);
        if (h1 < 0) { sd->why = "hex 里有非法字符"; return false; }
        ++(*p);
        if (*p < s.size() && s[*p] == '?') {
            // `2?`：高半字节固定
            ++(*p);
            StringDef::HexTok t; t.t = StringDef::HexTok::Nibble;
            t.nibHigh = true; t.b = h1;
            sd->hex.push_back(t);
            continue;
        }
        if (*p >= s.size() || HexVal(s[*p]) < 0) { sd->why = "hex 半字节不完整"; return false; }
        int h2 = HexVal(s[*p]);
        ++(*p);
        StringDef::HexTok t; t.t = StringDef::HexTok::Byte; t.b = h1 * 16 + h2;
        sd->hex.push_back(t);
    }
    sd->why = "hex 未闭合";
    return false;
}

static bool ParseOneString(const std::string& s, size_t* p, StringDef* sd) {
    // 已消费 '$id'
    size_t q = SkipSpaceAndComments(s, *p);
    *p = q;
    if (*p >= s.size() || s[*p] != '=') { sd->why = "字符串定义缺 ="; return false; }
    ++(*p);
    q = SkipSpaceAndComments(s, *p);
    *p = q;
    if (*p >= s.size()) { sd->why = "字符串定义缺值"; return false; }

    if (s[*p] == '"') {
        sd->kind = StringDef::Text;
        if (!ParseQuoted(s, p, &sd->text)) { sd->why = "文本串未闭合"; return false; }
    } else if (s[*p] == '{') {
        sd->kind = StringDef::Hex;
        ++(*p);
        if (!ParseHexPattern(s, p, sd)) return false;
    } else if (s[*p] == '/') {
        sd->kind = StringDef::Regex;
        // 找结尾的 '/'（跳过 \/）
        size_t st = *p;
        ++(*p);
        while (*p < s.size()) {
            if (s[*p] == '\\' && *p + 1 < s.size()) { *p += 2; continue; }
            if (s[*p] == '/') { ++(*p); break; }
            ++(*p);
        }
        sd->re = s.substr(st, *p - st);
    } else {
        sd->why = "不认识的字符串形态（只支持 \"text\" / {hex} / /re/）";
        return false;
    }

    // 修饰符
    bool asciiExplicit = false;
    while (true) {
        size_t q2 = SkipSpaceAndComments(s, *p);
        *p = q2;
        if (*p >= s.size() || !IsAlpha(s[*p])) break;
        size_t st = *p;
        while (*p < s.size() && IsIdentChar(s[*p])) ++(*p);
        std::string mod = LowerStr(s.substr(st, *p - st));
        if (mod == "ascii") { sd->ascii = true; asciiExplicit = true; }
        else if (mod == "wide") sd->wide = true;
        else if (mod == "nocase") sd->nocase = true;
        else if (mod == "fullword") sd->fullword = true;
        else if (mod == "private") { /* 无实际影响，忽略 */ }
        else {
            sd->unsupported = true;
            sd->why = "不支持的字符串修饰符：" + mod;
            return false;
        }
    }
    // ★ YARA 语义：`"abc" wide` 是「**只**匹配宽字符」，不是 ascii+wide；
    //   要两者都匹配必须显式写 `wide ascii`。默认（无修饰符）= ascii。
    if (sd->wide && !asciiExplicit) sd->ascii = false;
    return true;
}

// ===========================================================================
//  规则块切分与编译
// ===========================================================================
static int LevelFromMeta(const std::string& meta) {
    // 从 meta 里找 severity / level；Neo23x0 用 severity = 10 之类
    size_t p = 0;
    while (p < meta.size()) {
        size_t e = meta.find('\n', p);
        std::string line = meta.substr(p, (e == std::string::npos) ? std::string::npos : e - p);
        p = (e == std::string::npos) ? meta.size() : e + 1;
        std::string lo = LowerStr(line);
        size_t eq = lo.find('=');
        if (eq == std::string::npos) continue;
        std::string key = LowerStr(line.substr(0, eq));
        std::string val = line.substr(eq + 1);
        int n = 0; bool has = false;
        for (char c : val) { if (IsDigit(c)) { n = n * 10 + (c - '0'); has = true; } else if (has) break; }
        if (!has) continue;
        if (key.find("severity") != std::string::npos || key.find("level") != std::string::npos) {
            if (n >= 8) return 2;
            if (n >= 5) return 1;
            return 0;
        }
    }
    return 1;   // 默认「可疑」，不直接高危
}

static std::string MetaField(const std::string& meta, const char* key) {
    std::string lo = LowerStr(meta);
    std::string k = std::string(key) + " =";
    size_t p = lo.find(k);
    if (p == std::string::npos) return "";
    size_t v = lo.find('=', p);
    if (v == std::string::npos) return "";
    size_t st = meta.find_first_not_of(" \t", v + 1);
    if (st == std::string::npos) return "";
    size_t en = meta.find('\n', st);
    std::string out = meta.substr(st, (en == std::string::npos ? std::string::npos : en - st));
    // 去引号
    if (out.size() >= 2 && out.front() == '"' && out.back() == '"') out = out.substr(1, out.size() - 2);
    return out;
}

static bool CompileOneRule(const std::string& block, const std::string& sourceFile, Rule* r) {
    r->sourceFile = sourceFile;

    // 规则名
    size_t p = SkipSpaceAndComments(block, 0);
    if (p + 4 <= block.size() && LowerStr(block.substr(p, 4)) == "rule") p += 4;
    else if (p + 7 <= block.size() && LowerStr(block.substr(p, 7)) == "private") { p += 7; p = SkipSpaceAndComments(block, p); p += 4; }
    else if (p + 6 <= block.size() && LowerStr(block.substr(p, 6)) == "global") { p += 6; p = SkipSpaceAndComments(block, p); p += 4; }
    p = SkipSpaceAndComments(block, p);
    size_t ns = p;
    while (p < block.size() && IsIdentChar(block[p])) ++p;
    r->name = block.substr(ns, p - ns);
    if (r->name.empty()) { r->err = "规则名为空"; return false; }

    // 可选的 tags：rule Name : tag1 tag2 {
    p = SkipSpaceAndComments(block, p);
    if (p < block.size() && block[p] == ':') {
        ++p;
        size_t te = block.find('{', p);
        std::string tags = (te == std::string::npos) ? "" : block.substr(p, te - p);
        r->tag = tags.substr(0, 40);
        p = (te == std::string::npos) ? block.size() : te;
    }
    p = SkipSpaceAndComments(block, p);
    if (p >= block.size() || block[p] != '{') { r->err = "规则体缺 {"; return false; }
    ++p;

    // 分段：meta / strings / condition
    std::string meta, strings, cond;
    // ★ 规则体闭合必须取"condition 段之后的第一个 '}'"：
    //   用 rfind('}') 会把 hex 串里的 `}`（如 `{ 4D 5A }`）或文件尾部别的报错当成
    //   规则体边界，导致 condition 被截断成"尾部有多余内容：}"。
    std::string lo0 = LowerStr(block);
    size_t condKw = lo0.find("condition:");
    if (condKw == std::string::npos) { r->err = "缺 condition 段"; return false; }
    size_t bodyEnd = block.find('}', condKw);
    if (bodyEnd == std::string::npos || bodyEnd < p) { r->err = "规则体缺 }"; return false; }
    std::string body = block.substr(p, bodyEnd - p);

    // 找三个段的起点
    std::string lo = LowerStr(body);
    size_t pm = lo.find("meta:");
    size_t ps = lo.find("strings:");
    size_t pc = lo.find("condition:");
    if (pc == std::string::npos) { r->err = "缺 condition 段"; return false; }

    if (pm != std::string::npos && pm < pc) {
        size_t e = (ps != std::string::npos && ps > pm) ? ps : pc;
        meta = body.substr(pm + 5, e - pm - 5);
    }
    if (ps != std::string::npos && ps < pc) {
        strings = body.substr(ps + 8, pc - ps - 8);
    }
    cond = body.substr(pc + 10);

    r->level = LevelFromMeta(meta);
    r->author = MetaField(meta, "author");
    r->description = MetaField(meta, "description");
    {
        std::string fam = MetaField(meta, "family");
        if (!fam.empty()) r->tag = fam;
    }

    // ---- strings ----
    size_t sp = 0;
    int anonSeq = 0;
    while (true) {
        sp = SkipSpaceAndComments(strings, sp);
        if (sp >= strings.size()) break;
        if (strings[sp] != '$') { r->err = "strings 段出现非 $ 开头内容"; return false; }
        ++sp;
        size_t ist = sp;
        while (sp < strings.size() && IsIdentChar(strings[sp])) ++sp;
        StringDef sd;
        std::string nm = strings.substr(ist, sp - ist);
        if (nm.empty()) {
            // ★ YARA 允许**匿名字符串**：`$ = "foo"`（sorefang 系列等大量规则用）。
            //   语义上等价于自动命名，condition 里靠 `all of them` / `N of them` 引用。
            //   早先直接判"字符串 id 为空"整条拒掉，白丢了一大批规则。
            sd.id = "$anon" + std::to_string(++anonSeq);
        } else {
            sd.id = "$" + nm;
        }
        if (!ParseOneString(strings, &sp, &sd)) {
            r->err = sd.why.empty() ? ("字符串 " + sd.id + " 解析失败") : sd.why;
            return false;
        }
        r->strings.push_back(sd);
        // ★ 不能"跳到行尾"：YARA 允许多个字符串定义写在同一行
        //   （`strings: $a = "x" $b = "y"`）。ParseOneString 已经消费完修饰符，
        //   指针正好停在下一个 `$` 或段尾，直接继续即可。
    }

    // ---- condition ----
    {
        Parser ps2;
        ps2.toks = LexCond(cond);
        ps2.strings = &r->strings;
        ps2.condSrc = cond;
        auto node = ps2.ParseOr();
        if (!node) {
            r->err = ps2.err.empty() ? "条件解析失败" : ps2.err;
            return false;
        }
        // 必须消费到 End
        if (ps2.Cur().t != Tok::End) {
            r->err = "条件尾部有多余内容：" + ps2.Cur().s;
            return false;
        }
        r->cond = node;
    }

    // 正则预编译检查（不存编译结果，Eval 时再建；这里只验证可解析）
    for (const auto& sd : r->strings) {
        if (sd.kind == StringDef::Regex) {
            Regex re;
            if (!ReFromText(sd.re, sd.nocase, &re)) {
                r->err = "正则不支持：" + re.why;
                return false;
            }
        }
    }

    r->ok = true;
    return true;
}

bool CompileSource(const std::string& src, const std::string& sourceFile,
                   std::vector<Rule>* out, std::string* err) {
    // 切分 rule 块：扫描 `rule` / `private rule` / `global rule` 关键字，
    // 找到规则体后**跳到它的闭合 '}' 之后**继续 —— 这样规则体内部（字符串里的
    // "rule" 字样、注释里的 rule）不会被误当成新规则起点。
    std::vector<size_t> starts;
    size_t p = 0;
    while (p < src.size()) {
        p = SkipSpaceAndComments(src, p);
        if (p >= src.size()) break;
        if (!IsAlpha(src[p]) && src[p] != '_') { ++p; continue; }
        size_t ws = p;
        while (p < src.size() && IsIdentChar(src[p])) ++p;
        std::string word = LowerStr(src.substr(ws, p - ws));
        if (word != "rule" && word != "private" && word != "global") continue;

        size_t ruleKw = p;
        if (word == "private" || word == "global") {
            size_t q = SkipSpaceAndComments(src, p);
            size_t qs = q;
            while (q < src.size() && IsIdentChar(src[q])) ++q;
            if (LowerStr(src.substr(qs, q - qs)) != "rule") continue;   // 不是规则声明
            ruleKw = q;
        }

        starts.push_back(ws);

        // 跳到规则体闭合：先找 '{'，再从 "condition:" 之后找第一个 '}'
        //   （YARA 的 condition 表达式里不含 '}'；hex 串的 {} 在 strings 段，位于 condition 之前）
        size_t brace = src.find('{', ruleKw);
        if (brace == std::string::npos) break;
        size_t cpos = src.find("condition:", brace);
        size_t close = (cpos == std::string::npos) ? std::string::npos : src.find('}', cpos);
        if (close == std::string::npos) break;
        p = close + 1;
    }

    if (starts.empty()) { if (err) *err = "没找到任何 rule 块"; return false; }

    for (size_t k = 0; k < starts.size(); ++k) {
        size_t end = (k + 1 < starts.size()) ? starts[k + 1] : src.size();
        std::string block = src.substr(starts[k], end - starts[k]);
        Rule r;
        CompileOneRule(block, sourceFile, &r);
        out->push_back(std::move(r));
    }
    return true;
}

// ===========================================================================
//  匹配：文本 / hex / 正则
// ===========================================================================
struct Matches {
    std::vector<size_t> offs;   // 命中偏移（截断到上限）
    size_t total = 0;           // 命中总数（可大于 offs.size()）
};

static const size_t kMaxOffs = 64;     // 每条字符串保留的偏移上限
static const size_t kMaxTotal = 100000;

static bool ByteEq(uint8_t a, uint8_t b, bool nocase) {
    if (!nocase) return a == b;
    return LowerCh((char)a) == LowerCh((char)b);
}

static bool IsWordByte(uint8_t c) {
    return IsAlpha((char)c) || IsDigit((char)c) || c == '_';
}

// 朴素搜索一段字面量（ascii / wide）
static void FindLiteral(const ScanBuf& buf, const uint8_t* pat, size_t plen,
                        bool nocase, bool fullword, Matches* out) {
    if (plen == 0 || plen > buf.size) return;
    const uint8_t first = pat[0];
    size_t limit = buf.size - plen;
    if (!nocase) {
        /* ★ 用 memchr 跳着找首字节：这是本引擎的**主要性能来源**。
           5487 条规则的每个字符串都要扫全文件，逐字节比较实测一个 3.8MB 文件
           要 5 分 43 秒；内存扫描的绝大部分时间花在"首字节不匹配"上。 */
        const uint8_t* base = buf.data;
        size_t off = 0;
        while (off <= limit) {
            const uint8_t* hit = (const uint8_t*)memchr(base + off, first, limit - off + 1);
            if (!hit) return;
            size_t i = (size_t)(hit - base);
            bool ok = true;
            for (size_t j = 1; j < plen; ++j) {
                if (base[i + j] != pat[j]) { ok = false; break; }
            }
            if (ok) {
                if (!fullword || ((i == 0 || !IsWordByte(base[i - 1])) &&
                                  (i + plen >= buf.size || !IsWordByte(base[i + plen])))) {
                    if (out->offs.size() < kMaxOffs) out->offs.push_back(i);
                    if (++out->total >= kMaxTotal) return;
                }
            }
            off = i + 1;
        }
        return;
    }
    for (size_t i = 0; i <= limit; ++i) {
        if (!ByteEq(buf.data[i], first, nocase)) continue;
        bool hit = true;
        for (size_t j = 1; j < plen; ++j) {
            if (!ByteEq(buf.data[i + j], pat[j], nocase)) { hit = false; break; }
        }
        if (!hit) continue;
        if (fullword) {
            bool preOk = (i == 0) || !IsWordByte(buf.data[i - 1]);
            bool sufOk = (i + plen >= buf.size) || !IsWordByte(buf.data[i + plen]);
            if (!preOk || !sufOk) continue;
        }
        if (out->offs.size() < kMaxOffs) out->offs.push_back(i);
        if (++out->total >= kMaxTotal) return;
    }
}

// hex 匹配（含 ?? / [n-m] / (a|b) 分组）
static bool HexSeqMatchAt(const std::vector<StringDef::HexTok>& seq, size_t ai,
                          const ScanBuf& buf, size_t pos, size_t* endPos);

static bool HexMatchAt(const StringDef& sd, size_t ai, const ScanBuf& buf,
                       size_t pos, size_t* endPos) {
    if (ai == sd.hex.size()) { *endPos = pos; return true; }
    const auto& t = sd.hex[ai];
    if (t.t == StringDef::HexTok::Byte) {
        if (pos >= buf.size || buf.data[pos] != (uint8_t)t.b) return false;
        return HexMatchAt(sd, ai + 1, buf, pos + 1, endPos);
    }
    if (t.t == StringDef::HexTok::Wild) {
        if (pos >= buf.size) return false;
        return HexMatchAt(sd, ai + 1, buf, pos + 1, endPos);
    }
    if (t.t == StringDef::HexTok::Nibble) {
        if (pos >= buf.size) return false;
        uint8_t v = buf.data[pos];
        uint8_t got = t.nibHigh ? (uint8_t)(v >> 4) : (uint8_t)(v & 0x0F);
        if (got != (uint8_t)t.b) return false;
        return HexMatchAt(sd, ai + 1, buf, pos + 1, endPos);
    }
    if (t.t == StringDef::HexTok::Alt) {
        // 任一子序列命中后，从它的结束位置继续匹配剩余 token
        for (const auto& seq : t.alts) {
            size_t e = 0;
            if (HexSeqMatchAt(seq, 0, buf, pos, &e)) {
                if (HexMatchAt(sd, ai + 1, buf, e, endPos)) return true;
            }
        }
        return false;
    }
    // Jump
    int hi = t.jmax;
    if (hi > (int)(buf.size - pos)) hi = (int)(buf.size - pos);
    for (int k = t.jmin; k <= hi; ++k) {
        if (HexMatchAt(sd, ai + 1, buf, pos + (size_t)k, endPos)) return true;
    }
    return false;
}

// 分组子序列匹配（子序列内部不再含 Alt，YARA 也不支持嵌套分组）
static bool HexSeqMatchAt(const std::vector<StringDef::HexTok>& seq, size_t ai,
                          const ScanBuf& buf, size_t pos, size_t* endPos) {
    if (ai == seq.size()) { *endPos = pos; return true; }
    const auto& t = seq[ai];
    if (t.t == StringDef::HexTok::Byte) {
        if (pos >= buf.size || buf.data[pos] != (uint8_t)t.b) return false;
        return HexSeqMatchAt(seq, ai + 1, buf, pos + 1, endPos);
    }
    if (t.t == StringDef::HexTok::Wild) {
        if (pos >= buf.size) return false;
        return HexSeqMatchAt(seq, ai + 1, buf, pos + 1, endPos);
    }
    return false;   // 分组里不支持 jump（YARA 也不允许）
}

static void FindHex(const ScanBuf& buf, const StringDef& sd, Matches* out) {
    if (sd.hex.empty()) return;
    // ★ 只在「首 token 就是确定 Byte」时才用锚点过滤；否则（首 token 是 ?? 或 [n-m]）
    //   必须从每个位置试 —— 原实现用 step-1 回退，遇到跳转会把起点算错。
    int anchor = -1;
    if (sd.hex[0].t == StringDef::HexTok::Byte) anchor = sd.hex[0].b;
    for (size_t i = 0; i < buf.size; ++i) {
        if (anchor >= 0 && buf.data[i] != (uint8_t)anchor) continue;
        size_t e = 0;
        if (HexMatchAt(sd, 0, buf, i, &e)) {
            if (out->offs.size() < kMaxOffs) out->offs.push_back(i);
            if (++out->total >= kMaxTotal) return;
        }
    }
}

static void FindRegex(const ScanBuf& buf, const StringDef& sd, Matches* out) {
    Regex re;
    if (!ReFromText(sd.re, sd.nocase, &re) || !re.ok) return;
    for (size_t i = 0; i < buf.size; ++i) {
        size_t e = 0;
        if (ReMatchFrom(re, 0, buf.data, buf.size, i, &e)) {
            if (out->offs.size() < kMaxOffs) out->offs.push_back(i);
            if (++out->total >= kMaxTotal) return;
            if (e > i) i = e - 1;   // 避免在已匹配区里反复命中
        }
    }
}

static void ComputeMatches(const Rule& rule, const ScanBuf& buf,
                           std::vector<Matches>* ms) {
    ms->assign(rule.strings.size(), Matches());
    if (!buf.data || buf.size == 0) return;
    for (size_t i = 0; i < rule.strings.size(); ++i) {
        const StringDef& sd = rule.strings[i];
        switch (sd.kind) {
            case StringDef::Text: {
                std::string pat = sd.text;
                if (sd.wide) {
                    std::string w;
                    for (unsigned char c : pat) { w.push_back((char)c); w.push_back('\0'); }
                    FindLiteral(buf, (const uint8_t*)w.data(), w.size(), sd.nocase, sd.fullword, &(*ms)[i]);
                }
                if (sd.ascii || !sd.wide) {
                    FindLiteral(buf, (const uint8_t*)pat.data(), pat.size(), sd.nocase, sd.fullword, &(*ms)[i]);
                }
                break;
            }
            case StringDef::Hex:
                FindHex(buf, sd, &(*ms)[i]);
                break;
            case StringDef::Regex:
                FindRegex(buf, sd, &(*ms)[i]);
                break;
        }
    }
}

// ===========================================================================
//  求值
// ===========================================================================
struct EvalCtx {
    const ScanBuf* buf;
    const std::vector<Matches>* ms;
    const std::vector<StringDef>* strings;

    int IndexOf(const std::string& sid) const {
        for (size_t i = 0; i < strings->size(); ++i) if ((*strings)[i].id == sid) return (int)i;
        return -1;
    }
    long long ReadUInt(int bits, bool big, long long off) const {
        if (off < 0 || (size_t)off + (size_t)(bits / 8) > buf->size) return 0;
        const uint8_t* p = buf->data + off;
        if (bits == 8) return p[0];
        if (bits == 16) return big ? ((p[0] << 8) | p[1]) : ((p[1] << 8) | p[0]);
        return big ? ((long long)p[0] << 24 | p[1] << 16 | p[2] << 8 | p[3])
                   : ((long long)p[3] << 24 | p[2] << 16 | p[1] << 8 | p[0]);
    }
};

static long long EvalNum(const Node& n, const EvalCtx& c);
static bool EvalBool(const Node& n, const EvalCtx& c);

/* 子树里是否存在「未命中的 @a 偏移」。
   YARA 里 @a 未命中是**未定义值**，任何以它参与的算术/比较结果都是 false。
   必须递归判（`(@a - @b) < 700` 的左子是 Arith，不是 StrOffset 本身）。 */
static bool HasUndefinedOffset(const Node& n, const EvalCtx& c) {
    if (n.kind == Node::StrOffset) {
        int i = c.IndexOf(n.sid);
        return (i < 0 || (*c.ms)[i].offs.empty());
    }
    for (const auto& k : n.kids) if (k && HasUndefinedOffset(*k, c)) return true;
    return false;
}

static long long EvalNum(const Node& n, const EvalCtx& c) {
    switch (n.kind) {
        case Node::Num: return n.num;
        case Node::FileSize: return (long long)c.buf->size;
        /* filename / filepath 是**字符串**变量，不能参与数值运算。
           它们在 Cmp 里的字符串相等比较由 EvalBool 的 Cmp 分支单独处理；
           这里返回 0 只是兜底（不该被走到）。 */
        case Node::FileName:
        case Node::FilePath: return 0;
        case Node::UInt: return c.ReadUInt(n.uintBits, n.uintBig, EvalNum(*n.kids[0], c));
        case Node::StrCount: {
            int i = c.IndexOf(n.sid);
            return (i < 0) ? 0 : (long long)(*c.ms)[i].total;
        }
        case Node::StrOffset: {
            int i = c.IndexOf(n.sid);
            /* ★ 未命中必须返回 -1，且**所有比较都要先排除 -1**。
               早先只返回 -1 不做判定 ⇒ 规则 `(@a - @b) < 700` 在两条字符串
               都没命中时算成 `(-1 - -1) = 0 < 700` ⇒ **恒真**（实测 SharePoint
               规则因此命中正常 exe）。YARA 的语义是「未定义」，比较结果 false。
               这里用 -1 当哨兵，由 Cmp 分支统一拦掉。 */
            if (i < 0 || (*c.ms)[i].offs.empty()) return -1;
            return (long long)(*c.ms)[i].offs[0];
        }
        case Node::Arith: {
            long long a = EvalNum(*n.kids[0], c), b = EvalNum(*n.kids[1], c);
            switch (n.op) {
                case '+': return a + b;
                case '-': return a - b;
                case '*': return a * b;
                case '\\': return b ? a / b : 0;
                case '%': return b ? a % b : 0;
                default: return 0;
            }
        }
        default: return 0;
    }
}

static bool EvalBool(const Node& n, const EvalCtx& c) {
    switch (n.kind) {
        case Node::Bool: return n.boolVal;
        case Node::And:
            for (const auto& k : n.kids) if (!EvalBool(*k, c)) return false;
            return true;
        case Node::Or:
            for (const auto& k : n.kids) if (EvalBool(*k, c)) return true;
            return false;
        case Node::Not: return !EvalBool(*n.kids[0], c);
        case Node::Cmp: {
            // filename / filepath 与字符串字面量比较
            if (n.kids.size() == 2 &&
                (n.kids[0]->kind == Node::FileName || n.kids[0]->kind == Node::FilePath) &&
                n.kids[1]->kind == Node::StrLit) {
                const std::string& subject = (n.kids[0]->kind == Node::FileName)
                                             ? c.buf->filename : c.buf->filepath;
                bool eq = (subject == n.kids[1]->strVal);
                return (n.op == 'E') ? eq : !eq;
            }
            long long a = EvalNum(*n.kids[0], c), b = EvalNum(*n.kids[1], c);
            /* ★ `@a` 未命中 = 未定义（YARA 语义）。任一侧含未命中偏移就返回 false ——
               否则 `(@a - @b) < 700` 会算成 `0 < 700` 恒真（实测 SharePoint 规则
               因此命中正常 exe）。递归判，因为偏移可能藏在 Arith 子节点里。 */
            if (HasUndefinedOffset(*n.kids[0], c) || HasUndefinedOffset(*n.kids[1], c))
                return false;
            switch (n.op) {
                case '<': return a < b;
                case '>': return a > b;
                case 'E': return a == b;
                case 'N': return a != b;
                case 'L': return a <= b;
                case 'G': return a >= b;
                default: return false;
            }
        }
        case Node::StrExists: {
            int i = c.IndexOf(n.sid);
            return i >= 0 && (*c.ms)[i].total > 0;
        }
        case Node::StrAt: {
            int i = c.IndexOf(n.sid);
            if (i < 0) return false;
            long long want = EvalNum(*n.kids[0], c);
            for (size_t o : (*c.ms)[i].offs) if ((long long)o == want) return true;
            return false;
        }
        case Node::StrIn: {
            int i = c.IndexOf(n.sid);
            if (i < 0) return false;
            long long lo = EvalNum(*n.kids[0], c), hi = EvalNum(*n.kids[1], c);
            for (size_t o : (*c.ms)[i].offs)
                if ((long long)o >= lo && (long long)o <= hi) return true;
            return false;
        }
        case Node::StrVarMatches: {
            // matches /re/ 或 contains / icontains / startswith / endswith
            const std::string& subject = n.reIsPath ? c.buf->filepath : c.buf->filename;
            if (subject.empty()) return false;
            if (n.op == 0) {
                Regex re;
                if (!ReFromText(n.rePat, n.reNocase, &re) || !re.ok) return false;
                ScanBuf sb;
                sb.data = (const uint8_t*)subject.data();
                sb.size = subject.size();
                for (size_t s = 0; s < sb.size; ++s) {
                    size_t e = 0;
                    if (ReMatchFrom(re, 0, sb.data, sb.size, s, &e)) return true;
                }
                return false;
            }
            // 字面量比较：contains / icontains / startswith / endswith
            std::string hay = subject;
            std::string needle = n.rePat;
            if (n.op == 'C') { hay = LowerStr(hay); needle = LowerStr(needle); }
            switch (n.op) {
                case 'c': case 'C': return hay.find(needle) != std::string::npos;
                case 's': return hay.size() >= needle.size() && hay.compare(0, needle.size(), needle) == 0;
                case 'e': return hay.size() >= needle.size() &&
                                 hay.compare(hay.size() - needle.size(), needle.size(), needle) == 0;
                default: return false;
            }
        }
        case Node::FileName:
        case Node::FilePath:
            // 裸 filename / filepath 出现在布尔位：YARA 里非法，按非空处理
            return !(n.kind == Node::FileName ? c.buf->filename : c.buf->filepath).empty();
        case Node::Of: {
            int totalStrings = (int)c.strings->size();
            int hitCount = 0, considered = 0;
            if (n.ofThem) {
                for (int i = 0; i < totalStrings; ++i) {
                    ++considered;
                    if ((*c.ms)[i].total > 0) ++hitCount;
                }
            } else if (!n.ofWild.empty()) {
                std::string pre = n.ofWild.substr(0, n.ofWild.size() - 1);  // 去掉 '*'
                for (int i = 0; i < totalStrings; ++i) {
                    const std::string& id = (*c.strings)[i].id;
                    if (id.size() >= pre.size() && id.compare(0, pre.size(), pre) == 0) {
                        ++considered;
                        if ((*c.ms)[i].total > 0) ++hitCount;
                    }
                }
            } else {
                for (const auto& sid : n.ofSet) {
                    int i = c.IndexOf(sid);
                    if (i < 0) continue;
                    ++considered;
                    if ((*c.ms)[i].total > 0) ++hitCount;
                }
            }
            if (considered == 0) return false;
            if (n.ofAll) return hitCount == considered;
            if (n.ofAny) return hitCount >= 1;
            return hitCount >= n.ofMin;
        }
        case Node::StrCount:   // 裸 #a 出现在布尔位：YARA 里非法，按 >0 处理
            return EvalNum(n, c) > 0;
        case Node::Num:
            return EvalNum(n, c) != 0;
        default:
            return EvalNum(n, c) != 0;
    }
}

bool Eval(const Rule& rule, const ScanBuf& buf) {
    if (!rule.ok || !rule.cond) return false;
    std::vector<Matches> ms;
    ComputeMatches(rule, buf, &ms);
    EvalCtx c;
    c.buf = &buf;
    c.ms = &ms;
    c.strings = &rule.strings;
    return EvalBool(*rule.cond, c);
}

const char* LevelText(int level) {
    switch (level) {
        case 2: return "高危";
        case 1: return "可疑";
        default: return "记录";
    }
}

// ===========================================================================
//  自测
// ===========================================================================
static int g_fail = 0;
static void Check(bool cond, const char* what) {
    if (!cond) { ++g_fail; std::printf("  [FAIL] %s\n", what); }
    else { std::printf("  [OK]   %s\n", what); }
}

int RunSelfTest() {
    g_fail = 0;
    std::printf("=== YARA 最小子集引擎自测 ===\n");

    // ---- 1. 文本串 + and ----
    {
        const char* src =
            "rule T1 { strings: $a = \"Hello\" $b = \"World\" "
            "condition: $a and $b }\n";
        std::vector<Rule> rs; std::string err;
        Check(CompileSource(src, "t1", &rs, &err) && rs.size() == 1 && rs[0].ok, "T1 编译");
        std::string data = "xxHello__Worldxx";
        ScanBuf buf{ (const uint8_t*)data.data(), data.size() };
        Check(rs.size() == 1 && Eval(rs[0], buf), "T1 命中");
        std::string no = "xxHello only";
        ScanBuf buf2{ (const uint8_t*)no.data(), no.size() };
        Check(rs.size() == 1 && !Eval(rs[0], buf2), "T1 不命中（缺 World）");
    }

    // ---- 2. any of them ----
    {
        const char* src =
            "rule T2 { strings: $a = \"AAA\" $b = \"BBB\" condition: any of them }\n";
        std::vector<Rule> rs; std::string err;
        CompileSource(src, "t2", &rs, &err);
        std::string d = "zzBBBzz";
        ScanBuf b{ (const uint8_t*)d.data(), d.size() };
        Check(rs.size() == 1 && rs[0].ok && Eval(rs[0], b), "T2 any of them 命中");
    }

    // ---- 3. filesize + uint16 ----
    {
        const char* src =
            "rule T3 { condition: uint16(0) == 0x5A4D and filesize < 1MB }\n";
        std::vector<Rule> rs; std::string err;
        CompileSource(src, "t3", &rs, &err);
        unsigned char d[4] = { 'M', 'Z', 0x90, 0x00 };
        ScanBuf b{ d, 4 };
        Check(rs.size() == 1 && rs[0].ok && Eval(rs[0], b), "T3 MZ + filesize 命中");
        d[0] = 'P'; d[1] = 'K';
        ScanBuf b2{ d, 4 };
        Check(rs.size() == 1 && !Eval(rs[0], b2), "T3 非 MZ 不命中");
    }

    // ---- 4. hex 通配 ----
    {
        const char* src =
            "rule T4 { strings: $a = { 4D 5A ?? ?? 90 } condition: $a at 0 }\n";
        std::vector<Rule> rs; std::string err;
        CompileSource(src, "t4", &rs, &err);
        unsigned char d[5] = { 'M', 'Z', 0x11, 0x22, 0x90 };
        ScanBuf b{ d, 5 };
        Check(rs.size() == 1 && rs[0].ok && Eval(rs[0], b), "T4 hex 通配 + at 0");
    }

    // ---- 5. #a 计数 ----
    {
        const char* src =
            "rule T5 { strings: $a = \"ab\" condition: #a == 3 }\n";
        std::vector<Rule> rs; std::string err;
        CompileSource(src, "t5", &rs, &err);
        std::string d = "abXabXab";
        ScanBuf b{ (const uint8_t*)d.data(), d.size() };
        Check(rs.size() == 1 && rs[0].ok && Eval(rs[0], b), "T5 #a == 3");
    }

    // ---- 6. 正则 ----
    {
        const char* src =
            "rule T6 { strings: $a = /cmd\\.exe/ condition: $a }\n";
        std::vector<Rule> rs; std::string err;
        CompileSource(src, "t6", &rs, &err);
        std::string d = "run cmd.exe now";
        ScanBuf b{ (const uint8_t*)d.data(), d.size() };
        Check(rs.size() == 1 && rs[0].ok && Eval(rs[0], b), "T6 正则 cmd\\.exe");
    }

    // ---- 7. 负例：不支持的语法必须拒绝 ----
    {
        const char* src1 =
            "rule N1 { strings: $a = \"abc\" base64 condition: $a }\n";
        std::vector<Rule> rs; std::string err;
        CompileSource(src1, "n1", &rs, &err);
        Check(!rs.empty() && !rs[0].ok, "N1 base64 必须拒绝");

        const char* src2 =
            "rule N2 { strings: $a = \"abc\" condition: for any i in (1..2) : ( $a ) }\n";
        rs.clear(); err.clear();
        CompileSource(src2, "n2", &rs, &err);
        Check(!rs.empty() && !rs[0].ok, "N2 for-in 必须拒绝");

        const char* src3 =
            "rule N3 { condition: pe.imphash() == \"x\" }\n";
        rs.clear(); err.clear();
        CompileSource(src3, "n3", &rs, &err);
        Check(!rs.empty() && !rs[0].ok, "N3 pe 模块必须拒绝");
    }

    // ---- 8. N of (set) ----
    {
        const char* src =
            "rule T8 { strings: $a = \"a1\" $b = \"b2\" $c = \"c3\" "
            "condition: 2 of ($a,$b,$c) }\n";
        std::vector<Rule> rs; std::string err;
        CompileSource(src, "t8", &rs, &err);
        std::string d = "a1 b2";
        ScanBuf b{ (const uint8_t*)d.data(), d.size() };
        Check(rs.size() == 1 && rs[0].ok && Eval(rs[0], b), "T8 2 of (set)");
    }

    // ---- 9. wide 修饰符 ----
    {
        const char* src =
            "rule T9 { strings: $a = \"Hi\" wide condition: $a }\n";
        std::vector<Rule> rs; std::string err;
        CompileSource(src, "t9", &rs, &err);
        unsigned char d[4] = { 'H', 0, 'i', 0 };
        ScanBuf b{ d, 4 };
        Check(rs.size() == 1 && rs[0].ok && Eval(rs[0], b), "T9 wide");
    }

    // ---- 10. 回归：any of them 不能恒真（2026-11-26 实测 bug）----
    {
        const char* src =
            "rule T10 { strings: $a = \"ZZZZ_NEVER_EXIST_QQQQ\" $b = \"YYYY_NEVER_QQ\" "
            "condition: any of them }\n";
        std::vector<Rule> rs; std::string err;
        CompileSource(src, "t10", &rs, &err);
        std::string d = "nothing here";
        ScanBuf b{ (const uint8_t*)d.data(), d.size() };
        /* 曾经 ParseOfSet(v=="all", false, 0) ⇒ ofMin=0 ⇒ `hitCount >= 0` 恒真
           ⇒ 3.8MB 正常 exe 被 447 条 APT 规则命中。 */
        Check(rs.size() == 1 && rs[0].ok && !Eval(rs[0], b), "T10 any of them 不恒真");
    }

    // ---- 11. 回归：@a 未命中时比较必须为 false（2026-11-26 实测 bug）----
    {
        const char* src =
            "rule T11 { strings: $a = \"QQQ_NOT_HERE_1\" $b = \"QQQ_NOT_HERE_2\" "
            "condition: (@a - @b) < 700 }\n";
        std::vector<Rule> rs; std::string err;
        CompileSource(src, "t11", &rs, &err);
        std::string d = "nothing";
        ScanBuf b{ (const uint8_t*)d.data(), d.size() };
        /* 曾经 (-1 - -1) = 0 < 700 ⇒ 恒真（SharePoint 规则因此误报正常 exe） */
        Check(rs.size() == 1 && rs[0].ok && !Eval(rs[0], b), "T11 @a 未命中不恒真");
    }

    std::printf("=== 结果：%s（失败 %d）===\n", g_fail ? "未通过" : "全部通过", g_fail);
    return g_fail ? 1 : 0;
}

}  // namespace yara
}  // namespace sf
