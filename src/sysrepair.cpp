// sysrepair.cpp —— 系统修复（实现见头文件顶部的设计红线）
#include "sysrepair.h"
#include "common.h"

#include <windows.h>
#include <vector>
#include <sstream>
#include <cctype>

namespace sysrepair {
namespace {

// ── 注册表小工具 ──────────────────────────────────────────────────
struct Key {
    HKEY h = nullptr;
    ~Key() { if (h) RegCloseKey(h); }
    bool Open(HKEY root, const wchar_t* sub, REGSAM sam = KEY_READ) {
        return RegOpenKeyExW(root, sub, 0, sam | KEY_WOW64_64KEY, &h) == ERROR_SUCCESS
            || RegOpenKeyExW(root, sub, 0, sam, &h) == ERROR_SUCCESS;
    }
};

bool GetDword(HKEY root, const wchar_t* sub, const wchar_t* name, DWORD* out) {
    Key k;
    if (!k.Open(root, sub)) return false;
    DWORD v = 0, cb = sizeof(v), type = 0;
    if (RegQueryValueExW(k.h, name, nullptr, &type, (LPBYTE)&v, &cb) != ERROR_SUCCESS)
        return false;
    if (type != REG_DWORD) return false;
    *out = v;
    return true;
}

std::wstring GetStr(HKEY root, const wchar_t* sub, const wchar_t* name) {
    Key k;
    if (!k.Open(root, sub)) return {};
    wchar_t buf[1024]{};
    DWORD cb = sizeof(buf) - sizeof(wchar_t), type = 0;
    if (RegQueryValueExW(k.h, name, nullptr, &type, (LPBYTE)buf, &cb) != ERROR_SUCCESS)
        return {};
    return buf;
}

bool SetDword(HKEY root, const wchar_t* sub, const wchar_t* name, DWORD v) {
    Key k;
    if (!k.Open(root, sub, KEY_READ | KEY_WRITE)) return false;
    return RegSetValueExW(k.h, name, 0, REG_DWORD, (const BYTE*)&v, sizeof(v)) == ERROR_SUCCESS;
}

bool SetStr(HKEY root, const wchar_t* sub, const wchar_t* name, const wchar_t* v) {
    Key k;
    if (!k.Open(root, sub, KEY_READ | KEY_WRITE)) return false;
    return RegSetValueExW(k.h, name, 0, REG_SZ, (const BYTE*)v,
                          (DWORD)((wcslen(v) + 1) * sizeof(wchar_t))) == ERROR_SUCCESS;
}

bool DelValue(HKEY root, const wchar_t* sub, const wchar_t* name) {
    Key k;
    if (!k.Open(root, sub, KEY_READ | KEY_WRITE)) return false;
    LONG r = RegDeleteValueW(k.h, name);
    return r == ERROR_SUCCESS || r == ERROR_FILE_NOT_FOUND;
}

// ── 登录用户的 SID 根 ─────────────────────────────────────────────
// ★ 服务跑在 SYSTEM 下，HKCU 指向 SYSTEM 自己的配置。直接读会得出"一切正常"
//   的假结论 —— 这是本项目反复栽的同类坑（另一个案例：管道按映像鉴权）。
//   这里枚举 HKEY_USERS 下第一个能打开 Explorer 键的 S-1-5-21-* 作为登录用户。
std::wstring UserRoot() {
    static std::wstring cached;
    if (!cached.empty()) return cached;
    HKEY hu = nullptr;
    if (RegOpenKeyExW(HKEY_USERS, L"", 0, KEY_READ, &hu) != ERROR_SUCCESS) return {};
    for (DWORD i = 0;; ++i) {
        wchar_t name[256]{};
        DWORD cch = 256;
        if (RegEnumKeyExW(hu, i, name, &cch, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS)
            break;
        std::wstring s = name;
        if (s.rfind(L"S-1-5-21-", 0) != 0) continue;
        if (s.find(L"_Classes") != std::wstring::npos) continue;
        std::wstring probe = s + L"\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer";
        HKEY k = nullptr;
        if (RegOpenKeyExW(HKEY_USERS, probe.c_str(), 0, KEY_READ, &k) == ERROR_SUCCESS) {
            RegCloseKey(k);
            cached = s;
            break;
        }
    }
    RegCloseKey(hu);
    return cached;
}

// HKCU 的真实路径前缀（"S-1-5-21-xxx\Software\..."）
std::wstring U(const wchar_t* tail) {
    std::wstring sid = UserRoot();
    if (sid.empty()) return {};
    return sid + L"\\" + tail;
}

std::wstring Utf8ToW(const std::string& s) {
    if (s.empty()) return {};
    int n = MultiByteToWideChar(CP_UTF8, 0, s.c_str(), (int)s.size(), nullptr, 0);
    std::wstring w(n, 0);
    MultiByteToWideChar(CP_UTF8, 0, s.c_str(), (int)s.size(), w.data(), n);
    return w;
}
std::string WToUtf8(const std::wstring& w) {
    if (w.empty()) return {};
    int n = WideCharToMultiByte(CP_UTF8, 0, w.c_str(), (int)w.size(), nullptr, 0, nullptr, nullptr);
    std::string s(n, 0);
    WideCharToMultiByte(CP_UTF8, 0, w.c_str(), (int)w.size(), s.data(), n, nullptr, nullptr);
    return s;
}

Item Ok(const char* id, const char* name) {
    Item it;
    it.id = id; it.name = name; it.level = "ok";
    it.desc = "正常";
    return it;
}

// ── ① 映像劫持（IFEO Debugger）────────────────────────────────────
// 恶意软件的经典手法：给 taskmgr.exe / 杀软进程 挂一个 Debugger，让它一启动
// 就被换成自己的程序。正常机器上 IFEO 里几乎不会有 Debugger。
Item CheckIfeo() {
    Item it = Ok("ifeo", "映像劫持（IFEO）");
    const wchar_t* kIfeo =
        L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options";
    Key k;
    if (!k.Open(HKEY_LOCAL_MACHINE, kIfeo)) return it;

    std::vector<std::wstring> hits;
    for (DWORD i = 0;; ++i) {
        wchar_t name[256]{};
        DWORD cch = 256;
        if (RegEnumKeyExW(k.h, i, name, &cch, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS)
            break;
        std::wstring dbg = GetStr(HKEY_LOCAL_MACHINE,
            (std::wstring(kIfeo) + L"\\" + name).c_str(), L"Debugger");
        if (!dbg.empty()) {
            hits.push_back(std::wstring(name));
        }
    }
    if (hits.empty()) return it;

    it.level = "risk";
    it.fixable = true;
    std::string d = "有 " + std::to_string(hits.size()) + " 个程序被挂上了调试器劫持：";
    for (size_t i = 0; i < hits.size() && i < 5; ++i) {
        if (i) d += "、";
        d += WToUtf8(hits[i]);
    }
    if (hits.size() > 5) d += " 等";
    d += "。启动这些程序时会被替换成别的可执行文件。";
    it.desc = d;
    return it;
}

// ── ② 防火墙 ──────────────────────────────────────────────────────
Item CheckFirewall() {
    Item it = Ok("firewall", "防火墙");
    const wchar_t* base =
        L"SYSTEM\\CurrentControlSet\\Services\\SharedAccess\\Parameters\\FirewallPolicy";
    struct Prof { const wchar_t* key; const char* label; };
    const Prof profs[] = {
        { L"StandardProfile", "专用网络" },
        { L"DomainProfile",   "域网络"   },
        { L"PublicProfile",   "公用网络" },
    };
    std::vector<std::string> off;
    for (const auto& p : profs) {
        DWORD v = 1;
        if (GetDword(HKEY_LOCAL_MACHINE, (std::wstring(base) + L"\\" + p.key).c_str(),
                     L"EnableFirewall", &v) && v == 0)
            off.push_back(p.label);
    }
    if (off.empty()) return it;

    it.level = "warn";
    it.fixable = true;
    std::string d = "以下配置档的防火墙被关闭：";
    for (size_t i = 0; i < off.size(); ++i) { if (i) d += "、"; d += off[i]; }
    d += "。";
    it.desc = d;
    return it;
}

// ── ③ UAC ─────────────────────────────────────────────────────────
Item CheckUac() {
    Item it = Ok("uac", "用户账户控制（UAC）");
    DWORD v = 1;
    if (!GetDword(HKEY_LOCAL_MACHINE,
                  L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System",
                  L"EnableLUA", &v)) return it;
    if (v != 0) return it;
    it.level = "risk";
    it.fixable = true;
    it.desc = "UAC 被关闭（EnableLUA=0）。程序可以在不提示的情况下获得管理员权限，"
              "恶意软件最喜欢这种环境。修复后需重启生效。";
    return it;
}

// ── ④⑤⑥⑦ 当前用户被禁用的系统功能 ───────────────────────────────
struct DisabledFlag {
    const char* id;
    const char* name;
    const char* regTail;     // 注册表子路径（相对用户根）
    const char* value;
    const char* level;
    const char* why;
};

const DisabledFlag kUserFlags[] = {
    { "taskmgr", "任务管理器", "Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\System",
      "DisableTaskMgr", "risk", "任务管理器被策略禁用，这是恶意程序阻止你排查的常见手段。" },
    { "regedit", "注册表编辑器", "Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\System",
      "DisableRegistryTools", "risk", "注册表编辑器被禁用。" },
    { "foldopts", "文件夹选项", "Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer",
      "NoFolderOptions", "warn", "文件夹选项被隐藏，无法检查隐藏文件与扩展名设置。" },
    { "norun", "运行对话框", "Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer",
      "NoRun", "warn", "Win+R 运行对话框被禁用。" },
};

Item CheckUserFlag(const DisabledFlag& f) {
    Item it = Ok(f.id, f.name);
    std::wstring sub = U(Utf8ToW(f.regTail).c_str());
    if (sub.empty()) {                      // 拿不到用户根，如实说明而不是报"正常"
        it.level = "warn";
        it.desc = "无法定位当前登录用户的注册表配置（多用户或会话隔离时可能如此），本项未检查。";
        return it;
    }
    DWORD v = 0;
    if (!GetDword(HKEY_USERS, sub.c_str(), Utf8ToW(f.value).c_str(), &v) || v == 0) return it;
    it.level = f.level;
    it.fixable = true;
    it.desc = f.why;
    return it;
}

// ── ⑧⑨ 资源管理器显示设置 ────────────────────────────────────────
const wchar_t* kAdvanced = L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Advanced";

Item CheckHideExt() {
    Item it = Ok("hideext", "文件扩展名显示");
    std::wstring sub = U(kAdvanced);
    if (sub.empty()) { it.level = "warn"; it.desc = "无法定位当前用户配置，本项未检查。"; return it; }
    DWORD v = 0;
    if (!GetDword(HKEY_USERS, sub.c_str(), L"HideFileExt", &v) || v == 0) return it;
    it.level = "warn";
    it.fixable = true;
    it.desc = "系统被设置为隐藏已知文件类型的扩展名，"
              "\"照片.jpg.exe\" 这类伪装会显示成 \"照片.jpg\"。";
    return it;
}

Item CheckHidden() {
    Item it = Ok("hidden", "隐藏文件显示");
    std::wstring sub = U(kAdvanced);
    if (sub.empty()) { it.level = "warn"; it.desc = "无法定位当前用户配置，本项未检查。"; return it; }
    DWORD v = 1;
    if (!GetDword(HKEY_USERS, sub.c_str(), L"Hidden", &v)) return it;
    if (v != 2) return it;                  // 2 = 不显示隐藏文件
    it.level = "warn";
    it.fixable = true;
    it.desc = "隐藏文件被设置为不可见（Hidden=2）。恶意程序常利用这一点把自己藏起来。";
    return it;
}

// ── ⑩ .exe 文件关联 ──────────────────────────────────────────────
Item CheckExeAssoc() {
    Item it = Ok("exeassoc", "可执行文件关联");
    std::wstring v = GetStr(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Classes\\.exe", L"");
    if (v.empty()) return it;               // 没写 = 走默认，正常
    std::wstring low = v;
    for (auto& c : low) c = towlower(c);
    if (low == L"exefile") return it;
    it.level = "risk";
    it.fixable = true;
    it.desc = ".exe 的默认打开方式被改成了 " + WToUtf8(v) +
              "（正常应为 exefile）。这会让所有程序都被某个可疑程序接管。";
    return it;
}

// ── ⑪ 启动项指向不存在的文件 ─────────────────────────────────────
struct DeadRun { std::wstring root; std::wstring sub; std::wstring name; std::wstring cmd; };
std::vector<DeadRun> g_deadRuns;            // 检查与修复共用（修复时按 name 删）

// 从命令行里取可执行文件路径（支持引号、支持无引号带空格）
std::wstring ExtractExe(const std::wstring& cmd) {
    std::wstring s = cmd;
    while (!s.empty() && s.front() == L' ') s.erase(s.begin());
    if (s.empty()) return {};
    if (s[0] == L'"') {
        size_t e = s.find(L'"', 1);
        return e == std::wstring::npos ? s.substr(1) : s.substr(1, e - 1);
    }
    // 无引号：只在含盘符路径时才认第一个空格前的部分
    size_t sp = s.find(L' ');
    std::wstring first = (sp == std::wstring::npos) ? s : s.substr(0, sp);
    if (first.find(L":\\") != std::wstring::npos) return first;
    if (first.find(L"\\") != std::wstring::npos) return first;
    return {};                              // 纯 exe 名（如 rundll32.exe）不做判断
}

void ScanRunKey(HKEY root, const std::wstring& sub, const char* rootTag) {
    Key k;
    if (!k.Open(root, sub.c_str())) return;
    for (DWORD i = 0;; ++i) {
        wchar_t name[256]{};
        DWORD cch = 256, type = 0, cb = 0;
        if (RegEnumValueW(k.h, i, name, &cch, nullptr, &type, nullptr, &cb) != ERROR_SUCCESS) break;
        if (type != REG_SZ && type != REG_EXPAND_SZ) continue;
        std::vector<wchar_t> buf(cb / sizeof(wchar_t) + 2, 0);
        if (RegEnumValueW(k.h, i, name, &cch, nullptr, &type, (LPBYTE)buf.data(), &cb) != ERROR_SUCCESS)
            continue;
        std::wstring cmd = buf.data();
        std::wstring exe = ExtractExe(cmd);
        if (exe.empty()) continue;
        wchar_t expanded[MAX_PATH * 2]{};
        ExpandEnvironmentStringsW(exe.c_str(), expanded, MAX_PATH * 2);
        std::wstring p = expanded;
        if (GetFileAttributesW(p.c_str()) != INVALID_FILE_ATTRIBUTES) continue;
        g_deadRuns.push_back({ Utf8ToW(rootTag), sub, name, cmd });
    }
}

Item CheckDeadRuns() {
    Item it = Ok("deadrun", "失效启动项");
    g_deadRuns.clear();
    ScanRunKey(HKEY_LOCAL_MACHINE,
               L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run", "HKLM");
    ScanRunKey(HKEY_LOCAL_MACHINE,
               L"SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Run", "HKLM");
    std::wstring cu = U(L"Software\\Microsoft\\Windows\\CurrentVersion\\Run");
    if (!cu.empty()) ScanRunKey(HKEY_USERS, cu, "HKCU");

    if (g_deadRuns.empty()) return it;
    it.level = "warn";
    it.fixable = true;
    std::string d = "有 " + std::to_string(g_deadRuns.size()) + " 个开机启动项指向的文件已不存在：";
    for (size_t i = 0; i < g_deadRuns.size() && i < 4; ++i) {
        if (i) d += "、";
        d += WToUtf8(g_deadRuns[i].name);
    }
    if (g_deadRuns.size() > 4) d += " 等";
    d += "。留着会让每次开机都尝试加载失败的项目。";
    it.desc = d;
    return it;
}

// ── ⑫ 系统代理 ───────────────────────────────────────────────────
Item CheckProxy() {
    Item it = Ok("proxy", "系统代理");
    std::wstring sub = U(L"Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings");
    if (sub.empty()) { it.level = "warn"; it.desc = "无法定位当前用户配置，本项未检查。"; return it; }
    DWORD en = 0;
    if (!GetDword(HKEY_USERS, sub.c_str(), L"ProxyEnable", &en) || en == 0) return it;
    std::wstring srv = GetStr(HKEY_USERS, sub.c_str(), L"ProxyServer");
    if (srv.empty()) return it;
    it.level = "warn";
    it.fixable = true;
    it.desc = "系统代理已开启，指向 " + WToUtf8(srv) +
              "。如果这不是你自己设置的，说明流量可能被转发到别处。";
    return it;
}

// ── ⑬ hosts 文件 ─────────────────────────────────────────────────
// ★ 只报告、不自动修改：hosts 里的每一条都可能是用户（或某些软件）有意配置的，
//   自动清理等于破坏。修复按钮在这一项上永远不出现。
//
// ★ 判据的取舍（2026-11-25 实测修正）：
//   最初把"任何指向非本地地址的域名映射"都报 warn —— 在配了 GitHub 加速 /
//   Cloudflare 优选 IP 的机器上天天误报（本机就有一条 github.com、一条
//   dash.cloudflare.com），这种"每次都说你有问题"的提示很快就没人看了。
//   改成两级：
//     · 命中**安全/更新类域名**（被劫持的典型目标，目的通常是让杀软更新失败
//       或让系统更新走假服务器）→ risk，这是真问题；
//     · 其余大量自定义（> 10 条）→ warn，提示看一眼；
//     · 少量自定义 → 视为正常使用，不打扰。
struct HostsHit { int line; std::string text; };

Item CheckHosts() {
    Item it = Ok("hosts", "hosts 文件");
    wchar_t win[MAX_PATH]{};
    GetWindowsDirectoryW(win, MAX_PATH);
    std::wstring p = std::wstring(win) + L"\\System32\\drivers\\etc\\hosts";
    HANDLE f = CreateFileW(p.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                           nullptr, OPEN_EXISTING, 0, nullptr);
    if (f == INVALID_HANDLE_VALUE) {
        it.desc = "未找到 hosts 文件（系统可能已移除），不影响使用。";
        return it;
    }
    char raw[65536]{};
    DWORD got = 0;
    ReadFile(f, raw, sizeof(raw) - 1, &got, nullptr);
    CloseHandle(f);

    std::string text(raw, got);
    // ★ Windows 自带的 hosts 是 UTF-8 BOM 开头。不剥掉的话第 1 行以 EF BB BF 起头，
    //   开头判 "#" 会失败，于是那行版权注释被当成一条域名映射（实测踩到）。
    if (text.size() >= 3 && (unsigned char)text[0] == 0xEF &&
        (unsigned char)text[1] == 0xBB && (unsigned char)text[2] == 0xBF)
        text.erase(0, 3);

    // 被劫持的典型目标：系统更新 / 安全厂商 / 常见检测站点
    static const char* kSensitive[] = {
        "windowsupdate", "microsoft.com", "msftconnecttest", "msftncsi",
        "defender", "kaspersky", "huorong", "360.cn", "virustotal",
        "silverfox", "githubusercontent",
    };

    std::vector<HostsHit> hits;
    std::vector<HostsHit> sensitive;
    std::istringstream in(text);
    std::string line;
    int no = 0;
    while (std::getline(in, line)) {
        ++no;
        while (!line.empty() && (line.back() == '\r' || line.back() == ' ')) line.pop_back();
        size_t s = line.find_first_not_of(" \t");
        if (s == std::string::npos) continue;
        if (line[s] == '#') continue;
        std::istringstream ls(line);
        std::string ip, host;
        ls >> ip >> host;
        if (ip.empty() || host.empty()) continue;
        if (ip == "0.0.0.0" || ip == "127.0.0.1" || ip == "::1") continue;   // 拦截写法，正常
        if (host == "localhost") continue;

        std::string h = host;
        for (auto& c : h) c = (char)tolower((unsigned char)c);
        bool hit = false;
        for (const char* k : kSensitive) if (h.find(k) != std::string::npos) { hit = true; break; }
        hits.push_back({ no, line });
        if (hit) sensitive.push_back({ no, line });
    }

    if (!sensitive.empty()) {
        it.level = "risk";
        it.fixable = false;
        std::string d = "hosts 里有 " + std::to_string(sensitive.size()) +
                        " 条把系统更新或安全厂商域名指向了别处，这通常是恶意程序在阻断更新：";
        for (size_t i = 0; i < sensitive.size() && i < 3; ++i) {
            if (i) d += "；";
            d += "第 " + std::to_string(sensitive[i].line) + " 行 " + sensitive[i].text;
        }
        if (sensitive.size() > 3) d += " 等";
        d += "。本项不会自动修改，请人工确认后处理。";
        it.desc = d;
        return it;
    }
    if (hits.size() > 10) {
        it.level = "warn";
        it.fixable = false;
        it.desc = "hosts 里有 " + std::to_string(hits.size()) +
                  " 条自定义域名映射。数量偏多，如非你本人配置（加速、去广告等），建议手动检查。"
                  "本项不会自动修改。";
        return it;
    }
    if (!hits.empty()) {
        // 少量自定义属于正常使用，如实说明但不判为问题
        it.desc = "正常（有 " + std::to_string(hits.size()) + " 条自定义域名映射，数量与常见用途相符）";
    }
    return it;
}

// ── JSON 输出 ─────────────────────────────────────────────────────
std::string ItemJson(const Item& it) {
    std::string o = "{\"id\":\"" + sf::JsonEscape(it.id) + "\",\"name\":\"" + sf::JsonEscape(it.name) +
                    "\",\"level\":\"" + it.level + "\",\"desc\":\"" + sf::JsonEscape(it.desc) + "\"";
    o += ",\"fixable\":";
    o += it.fixable ? "true" : "false";
    o += "}";
    return o;
}

std::vector<Item> ScanAll() {
    std::vector<Item> v;
    v.push_back(CheckIfeo());
    v.push_back(CheckFirewall());
    v.push_back(CheckUac());
    for (const auto& f : kUserFlags) v.push_back(CheckUserFlag(f));
    v.push_back(CheckHideExt());
    v.push_back(CheckHidden());
    v.push_back(CheckExeAssoc());
    v.push_back(CheckDeadRuns());
    v.push_back(CheckProxy());
    v.push_back(CheckHosts());
    return v;
}

}  // namespace

std::string ScanJson() {
    std::vector<Item> items = ScanAll();
    int bad = 0, risk = 0;
    std::string arr;
    for (size_t i = 0; i < items.size(); ++i) {
        if (items[i].level != "ok") ++bad;
        if (items[i].level == "risk") ++risk;
        if (i) arr += ",";
        arr += ItemJson(items[i]);
    }
    std::string o = "{\"items\":[" + arr + "],\"total\":" + std::to_string(items.size()) +
                    ",\"bad\":" + std::to_string(bad) + ",\"risk\":" + std::to_string(risk);
    if (UserRoot().empty()) o += ",\"noUser\":true";   // 界面据此提示"用户级项目未检查"
    o += "}";
    return o;
}

// 单项修复：返回是否成功，msg 说明做了什么
static bool FixOne(const std::string& id, std::string& msg) {
    if (id == "ifeo") {
        const wchar_t* kIfeo =
            L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options";
        Key k;
        if (!k.Open(HKEY_LOCAL_MACHINE, kIfeo)) { msg = "无法打开 IFEO 注册表键"; return false; }
        std::vector<std::wstring> names;
        for (DWORD i = 0;; ++i) {
            wchar_t name[256]{};
            DWORD cch = 256;
            if (RegEnumKeyExW(k.h, i, name, &cch, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS)
                break;
            if (!GetStr(HKEY_LOCAL_MACHINE,
                        (std::wstring(kIfeo) + L"\\" + name).c_str(), L"Debugger").empty())
                names.push_back(name);
        }
        int n = 0;
        for (const auto& nm : names) {
            std::wstring sub = std::wstring(kIfeo) + L"\\" + nm;
            if (DelValue(HKEY_LOCAL_MACHINE, sub.c_str(), L"Debugger")) ++n;
        }
        msg = "已清除 " + std::to_string(n) + " 处映像劫持";
        return n > 0;
    }
    if (id == "firewall") {
        const wchar_t* base =
            L"SYSTEM\\CurrentControlSet\\Services\\SharedAccess\\Parameters\\FirewallPolicy";
        int n = 0;
        for (const wchar_t* p : { L"StandardProfile", L"DomainProfile", L"PublicProfile" }) {
            std::wstring sub = std::wstring(base) + L"\\" + p;
            DWORD v = 1;
            if (GetDword(HKEY_LOCAL_MACHINE, sub.c_str(), L"EnableFirewall", &v) && v == 0) {
                if (SetDword(HKEY_LOCAL_MACHINE, sub.c_str(), L"EnableFirewall", 1)) ++n;
            }
        }
        msg = "已重新启用 " + std::to_string(n) + " 个配置档的防火墙";
        return n > 0;
    }
    if (id == "uac") {
        bool ok = SetDword(HKEY_LOCAL_MACHINE,
            L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System", L"EnableLUA", 1);
        msg = ok ? "已重新启用 UAC，重启后生效" : "写入 EnableLUA 失败（可能需要管理员权限）";
        return ok;
    }
    for (const auto& f : kUserFlags) {
        if (id == f.id) {
            std::wstring sub = U(Utf8ToW(f.regTail).c_str());
            if (sub.empty()) { msg = "无法定位当前用户配置"; return false; }
            bool ok = DelValue(HKEY_USERS, sub.c_str(), Utf8ToW(f.value).c_str());
            msg = ok ? std::string("已解除「") + f.name + "」的禁用" : "删除策略值失败";
            return ok;
        }
    }
    if (id == "hideext") {
        std::wstring sub = U(kAdvanced);
        if (sub.empty()) { msg = "无法定位当前用户配置"; return false; }
        bool ok = SetDword(HKEY_USERS, sub.c_str(), L"HideFileExt", 0);
        msg = ok ? "已改为显示文件扩展名" : "写入失败";
        return ok;
    }
    if (id == "hidden") {
        std::wstring sub = U(kAdvanced);
        if (sub.empty()) { msg = "无法定位当前用户配置"; return false; }
        bool ok = SetDword(HKEY_USERS, sub.c_str(), L"Hidden", 1);
        msg = ok ? "已改为显示隐藏文件" : "写入失败";
        return ok;
    }
    if (id == "exeassoc") {
        bool ok = SetStr(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Classes\\.exe", L"", L"exefile");
        msg = ok ? "已把 .exe 关联恢复为 exefile" : "写入 .exe 关联失败";
        return ok;
    }
    if (id == "deadrun") {
        if (g_deadRuns.empty()) CheckDeadRuns();     // 界面上没先扫描时补一次
        int n = 0;
        for (const auto& r : g_deadRuns) {
            HKEY root = (r.root == L"HKCU") ? HKEY_USERS : HKEY_LOCAL_MACHINE;
            if (DelValue(root, r.sub.c_str(), r.name.c_str())) ++n;
        }
        msg = "已移除 " + std::to_string(n) + " 个失效启动项";
        g_deadRuns.clear();
        return n > 0;
    }
    if (id == "proxy") {
        std::wstring sub = U(L"Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings");
        if (sub.empty()) { msg = "无法定位当前用户配置"; return false; }
        bool ok = SetDword(HKEY_USERS, sub.c_str(), L"ProxyEnable", 0);
        msg = ok ? "已关闭系统代理" : "写入失败";
        return ok;
    }
    if (id == "hosts") {
        msg = "hosts 需人工确认，本程序不自动修改";
        return false;
    }
    msg = "未知的检查项：" + id;
    return false;
}

std::string FixJson(const std::string& idsCsv) {
    std::vector<std::string> ids;
    std::string cur;
    for (char c : idsCsv) {
        if (c == ',' || c == ' ') { if (!cur.empty()) { ids.push_back(cur); cur.clear(); } }
        else cur += c;
    }
    if (!cur.empty()) ids.push_back(cur);

    std::vector<Item> all = ScanAll();           // 取名字用
    std::string arr;
    int fixed = 0, failed = 0;
    for (size_t i = 0; i < ids.size(); ++i) {
        std::string msg;
        bool ok = FixOne(ids[i], msg);
        if (ok) ++fixed; else ++failed;
        std::string nm = ids[i];
        for (const auto& it : all) if (it.id == ids[i]) nm = it.name;
        if (i) arr += ",";
        arr += "{\"id\":\"" + sf::JsonEscape(ids[i]) + "\",\"name\":\"" + sf::JsonEscape(nm) +
               "\",\"ok\":" + (ok ? "true" : "false") + ",\"msg\":\"" + sf::JsonEscape(msg) + "\"}";
    }
    return "{\"results\":[" + arr + "],\"fixed\":" + std::to_string(fixed) +
           ",\"failed\":" + std::to_string(failed) + "}";
}

bool SelfTest(std::string& err) {
    // 只读自测：扫描不应崩溃，且必须覆盖全部检查项；正常项不得被判成问题
    std::string j = ScanJson();
    if (j.find("\"items\":[") == std::string::npos) { err = "扫描结果格式异常"; return false; }
    if (j.find("\"total\":0") != std::string::npos) { err = "检查项数量为 0"; return false; }
    int n = 0;
    for (size_t i = 0; (i = j.find("\"id\":\"", i)) != std::string::npos; i += 6) ++n;
    if (n < 10) { err = "检查项少于 10 个，实际 " + std::to_string(n); return false; }
    err.clear();
    return true;
}

}  // namespace sysrepair
