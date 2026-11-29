#include "wsc_av.h"
#include "common.h"

#include <windows.h>
#include <vector>
#include <cstdio>

namespace sf {
namespace wsc {

const wchar_t* kProviderGuid = L"{8F3C2A14-5B7E-4C1D-9A62-1D4E5F607182}";

static const wchar_t* kRoot    = L"SOFTWARE\\Microsoft\\Security Center\\Provider\\Av";
static const wchar_t* kDisplay = L"Silvox Security";

unsigned DefaultState() { return 0x041100u; }

unsigned StateWith(bool rtOn, bool upToDate) {
    unsigned st = 0;
    if (rtOn)     st |= 0x10u;    // 访问时扫描开启
    if (upToDate) st |= 0x01u;    // 特征库已更新
    return (0x04u << 16) | (st << 8);   // 0x04 = 杀毒软件
}

std::wstring ProductKeyPath() {
    std::wstring p = kRoot;
    p += L"\\";
    p += kProviderGuid;
    return p;
}

// 宽 → UTF-8（日志与返回值统一 UTF-8，全链路不许出现 ANSI）
static std::string W2U(const std::wstring& w) {
    if (w.empty()) return std::string();
    int n = ::WideCharToMultiByte(CP_UTF8, 0, w.c_str(), (int)w.size(), nullptr, 0, nullptr, nullptr);
    if (n <= 0) return std::string();
    std::string s((size_t)n, '\0');
    ::WideCharToMultiByte(CP_UTF8, 0, w.c_str(), (int)w.size(), &s[0], n, nullptr, nullptr);
    return s;
}

static std::wstring ExePathW() {
    wchar_t buf[MAX_PATH] = {0};
    DWORD n = ::GetModuleFileNameW(nullptr, buf, MAX_PATH);
    if (n == 0 || n >= MAX_PATH) return std::wstring();
    return std::wstring(buf, n);
}

static bool SetStr(HKEY k, const wchar_t* name, const std::wstring& v) {
    const DWORD cb = (DWORD)((v.size() + 1) * sizeof(wchar_t));
    return ::RegSetValueExW(k, name, 0, REG_SZ, (const BYTE*)v.c_str(), cb) == ERROR_SUCCESS;
}

static bool SetDw(HKEY k, const wchar_t* name, DWORD v) {
    return ::RegSetValueExW(k, name, 0, REG_DWORD, (const BYTE*)&v, sizeof(v)) == ERROR_SUCCESS;
}

static std::wstring GetStr(HKEY k, const wchar_t* name) {
    wchar_t buf[512] = {0};
    DWORD cb = sizeof(buf) - sizeof(wchar_t), type = 0;
    if (::RegQueryValueExW(k, name, nullptr, &type, (LPBYTE)buf, &cb) != ERROR_SUCCESS) return std::wstring();
    if (type != REG_SZ && type != REG_EXPAND_SZ) return std::wstring();
    buf[cb / sizeof(wchar_t)] = L'\0';
    return std::wstring(buf);
}

static bool GetDw(HKEY k, const wchar_t* name, DWORD* out) {
    DWORD v = 0, cb = sizeof(v), type = 0;
    if (::RegQueryValueExW(k, name, nullptr, &type, (LPBYTE)&v, &cb) != ERROR_SUCCESS) return false;
    if (type != REG_DWORD) return false;
    *out = v;
    return true;
}

static void SetErr(std::string* err, const std::string& msg) { if (err) *err = msg; }

bool Register(const std::wstring& exePath, unsigned state, std::string* err) {
    if (err) err->clear();
    if (exePath.empty()) { SetErr(err, "exePath 为空"); return false; }

    HKEY k = nullptr;
    const LONG rc = ::RegCreateKeyExW(HKEY_LOCAL_MACHINE, ProductKeyPath().c_str(), 0, nullptr,
                                      REG_OPTION_NON_VOLATILE,
                                      KEY_SET_VALUE | KEY_QUERY_VALUE | KEY_WOW64_64KEY,
                                      nullptr, &k, nullptr);
    if (rc != ERROR_SUCCESS) {
        SetErr(err, "打开/创建注册表键失败 rc=" + std::to_string(rc) +
                    "（需要管理员权限）");
        LogDbg("[wsc] ★ 登记失败：无法创建 Provider\\Av 键 rc=" + std::to_string(rc));
        return false;
    }

    bool ok = true;
    // ---------------------------------------------------------------------
    //  ★★★ 值名必须用**大写短名**这一套。2026-11-28 实测踩到：
    //    Win10/11 的 WSC 只认 GUID / DISPLAYNAME / STATE / PRODUCTEXE / REPORTINGEXE；
    //    小写旧名（DisplayName / ProductState / PathToSignedProductExe …）写进去
    //    安全中心**完全不看**，表现为"键在、列表里没有、Defender 照旧 Normal"。
    //    对照样本（本机真实生效的第三方）：
    //      GUID={64D5A468-…} DISPLAYNAME=SevenEndPointSecurity
    //      STATE=0x00041000  PRODUCTEXE=SevenEndPointSecurity
    //      REPORTINGEXE=C:\Windows\System32\Taskmgr.exe
    //    且 WMI 里该产品的 productState 与这里 STATE **逐位相同** ⇒ 状态就是从这读的。
    //    两套都写：大写给 Win10/11，小写留给老系统与我们的诊断输出。
    // ---------------------------------------------------------------------
    const std::wstring guidW = kProviderGuid;
    ok = SetStr(k, L"GUID",         guidW)  && ok;
    ok = SetStr(k, L"DISPLAYNAME",  kDisplay) && ok;
    ok = SetDw (k, L"STATE",        (DWORD)state) && ok;
    ok = SetStr(k, L"PRODUCTEXE",   exePath) && ok;
    ok = SetStr(k, L"REPORTINGEXE", exePath) && ok;

    ok = SetStr(k, L"DisplayName",              kDisplay) && ok;
    ok = SetDw (k, L"ProductState",             (DWORD)state) && ok;
    ok = SetStr(k, L"PathToSignedProductExe",   exePath) && ok;
    ok = SetStr(k, L"PathToSignedReportingExe", exePath) && ok;
    ::RegCloseKey(k);

    if (!ok) {
        SetErr(err, "写注册表值失败");
        LogDbg("[wsc] ★ 登记失败：写值失败");
        return false;
    }
    char stbuf[16];
    sprintf_s(stbuf, "%06X", state);
    LogDbg("[wsc] 已在 Windows 安全中心登记：" + W2U(kDisplay) +
           "  state=0x" + std::string(stbuf) + "  exe=" + W2U(exePath));
    return true;
}

bool Unregister(std::string* err) {
    if (err) err->clear();
    const LONG rc = ::RegDeleteKeyExW(HKEY_LOCAL_MACHINE, ProductKeyPath().c_str(),
                                      KEY_WOW64_64KEY, 0);
    if (rc == ERROR_SUCCESS) {
        LogDbg("[wsc] 已注销 Windows 安全中心登记");
        return true;
    }
    if (rc == ERROR_FILE_NOT_FOUND) return true;   // 本来就没登记
    SetErr(err, "删除注册表键失败 rc=" + std::to_string(rc));
    return false;
}

bool SetState(unsigned state, std::string* err) {
    if (err) err->clear();
    HKEY k = nullptr;
    const LONG rc = ::RegOpenKeyExW(HKEY_LOCAL_MACHINE, ProductKeyPath().c_str(), 0,
                                    KEY_SET_VALUE | KEY_WOW64_64KEY, &k);
    if (rc != ERROR_SUCCESS) {
        SetErr(err, "未登记（键不存在），先 register rc=" + std::to_string(rc));
        return false;
    }
    // 大写 STATE 才是 WSC 真正读的那个（见 Register 里的说明）
    const bool ok = SetDw(k, L"STATE", (DWORD)state) & SetDw(k, L"ProductState", (DWORD)state);
    ::RegCloseKey(k);
    if (!ok) { SetErr(err, "写 STATE 失败"); return false; }
    return true;
}

bool IsRegistered() {
    HKEY k = nullptr;
    const LONG rc = ::RegOpenKeyExW(HKEY_LOCAL_MACHINE, ProductKeyPath().c_str(), 0,
                                    KEY_QUERY_VALUE | KEY_WOW64_64KEY, &k);
    if (rc != ERROR_SUCCESS) return false;
    std::wstring n = GetStr(k, L"DISPLAYNAME");
    if (n.empty()) n = GetStr(k, L"DisplayName");
    ::RegCloseKey(k);
    return !n.empty();
}

unsigned RegGetState() {
    HKEY k = nullptr;
    if (::RegOpenKeyExW(HKEY_LOCAL_MACHINE, ProductKeyPath().c_str(), 0,
                        KEY_QUERY_VALUE | KEY_WOW64_64KEY, &k) != ERROR_SUCCESS) return 0;
    DWORD v = 0;
    bool ok = GetDw(k, L"STATE", &v);
    if (!ok) ok = GetDw(k, L"ProductState", &v);
    ::RegCloseKey(k);
    return ok ? v : 0;
}

std::string Report() {
    std::string out;
    out += "===== Windows 安全中心：已登记的杀毒产品 =====\r\n";

    HKEY root = nullptr;
    if (::RegOpenKeyExW(HKEY_LOCAL_MACHINE, kRoot, 0,
                        KEY_ENUMERATE_SUB_KEYS | KEY_WOW64_64KEY, &root) != ERROR_SUCCESS) {
        out += "  （读不到 Provider\\Av，可能系统未启用安全中心）\r\n";
        return out;
    }

    std::wstring mine = ProductKeyPath();
    wchar_t sub[256];
    DWORD idx = 0;
    int n = 0;
    for (;;) {
        DWORD len = 256;
        const LONG rc = ::RegEnumKeyExW(root, idx++, sub, &len, nullptr, nullptr, nullptr, nullptr);
        if (rc != ERROR_SUCCESS) break;
        std::wstring path = std::wstring(kRoot) + L"\\" + sub;
        HKEY k = nullptr;
        if (::RegOpenKeyExW(HKEY_LOCAL_MACHINE, path.c_str(), 0,
                            KEY_QUERY_VALUE | KEY_WOW64_64KEY, &k) != ERROR_SUCCESS) continue;
        const std::wstring name = [&]{
            std::wstring v = GetStr(k, L"DISPLAYNAME");
            if (v.empty()) v = GetStr(k, L"DisplayName");
            return v;
        }();
        DWORD st = 0;
        if (!GetDw(k, L"STATE", &st)) (void)GetDw(k, L"ProductState", &st);
        std::wstring exe = GetStr(k, L"PRODUCTEXE");
        if (exe.empty()) exe = GetStr(k, L"PathToSignedProductExe");
        ::RegCloseKey(k);

        const bool isMine = (path == mine);
        out += "  ";
        out += isMine ? "[我们] " : "       ";
        out += W2U(name.empty() ? L"(无显示名)" : name);
        char buf[64];
        sprintf_s(buf, "  state=0x%06X", st);
        out += buf;
        if (!exe.empty()) { out += "  exe=" + W2U(exe); }
        if (isMine) out += "   <== Silvox Security";
        out += "\r\n";
        ++n;
    }
    ::RegCloseKey(root);

    if (n == 0) out += "  （没有任何第三方杀毒登记）\r\n";
    out += IsRegistered() ? "  本产品：已登记\r\n" : "  本产品：未登记（跑 --wsc=register）\r\n";

    // 值名自检：Win10/11 只认大写短名，小写旧名写了等于没写 —— 这条最容易"以为成了"
    if (IsRegistered()) {
        HKEY k = nullptr;
        if (::RegOpenKeyExW(HKEY_LOCAL_MACHINE, ProductKeyPath().c_str(), 0,
                            KEY_QUERY_VALUE | KEY_WOW64_64KEY, &k) == ERROR_SUCCESS) {
            DWORD st = 0;
            const bool big = GetDw(k, L"STATE", &st);
            const std::wstring dn = GetStr(k, L"DISPLAYNAME");
            ::RegCloseKey(k);
            out += "  值名自检：";
            out += (big && !dn.empty()) ? "大写名齐全（WSC 会读）\r\n"
                                        : "★ 缺大写名（DISPLAYNAME/STATE），WSC 不会认这一条\r\n";
        }
    }
    return out;
}

// ============================================================================
//  WSC ISV COM 接口 —— 真正让产品出现在安全中心里的入口
// ============================================================================
//  CLSID = Windows Security Center ISV API
static const GUID kClsidWscIsv = {
    0xF2102C37, 0x90C3, 0x450C, { 0xB3, 0xF6, 0x92, 0xBE, 0x16, 0x93, 0xBD, 0xF2 }
};
static const GUID kIidWscAvStatus4 = {
    0x4DCBAFAC, 0x29BA, 0x46B1, { 0x80, 0xFC, 0xB8, 0xBD, 0xE3, 0xC0, 0xAE, 0x4D }
};
enum WscAvState : unsigned int { kAvOn = 0, kAvOff = 1, kAvSnoozed = 2, kAvExpired = 3 };

//  vtable 顺序：IUnknown(3) + Register / Unregister / UpdateStatus
struct IWscAVStatus4 : public IUnknown {
    virtual HRESULT STDMETHODCALLTYPE Register(BSTR path, BSTR name,
                                               unsigned int, unsigned int) = 0;
    virtual HRESULT STDMETHODCALLTYPE Unregister() = 0;
    virtual HRESULT STDMETHODCALLTYPE UpdateStatus(unsigned int state, BOOL unk) = 0;
};

static std::string HrHex(HRESULT hr) {
    char b[32];
    sprintf_s(b, "0x%08lX", (unsigned long)hr);
    return std::string(b);
}

static IWscAVStatus4* CreateWscIsv(HRESULT* outHr) {
    IWscAVStatus4* p = nullptr;
    HRESULT hr = ::CoCreateInstance(kClsidWscIsv, nullptr, CLSCTX_INPROC_SERVER,
                                    kIidWscAvStatus4, (void**)&p);
    if (FAILED(hr)) {
        hr = ::CoCreateInstance(kClsidWscIsv, nullptr, CLSCTX_LOCAL_SERVER,
                                kIidWscAvStatus4, (void**)&p);
    }
    if (outHr) *outHr = hr;
    return p;
}

bool RegisterViaCom(const std::wstring& exePath, std::string* err) {
    if (err) err->clear();
    HRESULT co = ::CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);
    const bool didInit = SUCCEEDED(co) && co != RPC_E_CHANGED_MODE;

    HRESULT chr = S_OK;
    IWscAVStatus4* p = CreateWscIsv(&chr);
    if (!p) {
        SetErr(err, "CoCreateInstance(CLSID_WscIsv) 失败 " + HrHex(chr));
        LogDbg("[wsc] ★ COM 登记失败：取不到 IWscAVStatus4 " + HrHex(chr));
        if (didInit) ::CoUninitialize();
        return false;
    }

    (void)p->Unregister();   // 先清旧登记（不存在时返回失败是正常的）

    BSTR bPath = ::SysAllocString(exePath.c_str());
    BSTR bName = ::SysAllocString(kDisplay);
    HRESULT hr = p->Register(bPath, bName, 0, 0);
    if (FAILED(hr)) {
        // 兼容：部分实现把第一个参数当作显示名而非路径
        HRESULT hr2 = p->Register(bName, bName, 0, 0);
        LogDbg("[wsc] COM Register(path,name) " + HrHex(hr) +
               "，回退 Register(name,name) " + HrHex(hr2));
        hr = hr2;
    }
    HRESULT hrStatus = E_FAIL;
    if (SUCCEEDED(hr)) hrStatus = p->UpdateStatus(kAvOn, TRUE);

    bool ok = SUCCEEDED(hr) && SUCCEEDED(hrStatus);
    if (!ok) {
        SetErr(err, "COM 登记/上报失败 Register=" + HrHex(hr) +
                    " UpdateStatus=" + HrHex(hrStatus));
        LogDbg("[wsc] ★ COM 登记失败 Register=" + HrHex(hr) +
               " UpdateStatus=" + HrHex(hrStatus));
    } else {
        LogDbg("[wsc] COM 登记成功（IWscAVStatus4::Register + UpdateStatus(ON)）");
    }

    ::SysFreeString(bPath);
    ::SysFreeString(bName);
    p->Release();
    if (didInit) ::CoUninitialize();
    return ok;
}

bool UnregisterViaCom(std::string* err) {
    if (err) err->clear();
    HRESULT co = ::CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);
    const bool didInit = SUCCEEDED(co) && co != RPC_E_CHANGED_MODE;

    HRESULT chr = S_OK;
    IWscAVStatus4* p = CreateWscIsv(&chr);
    if (!p) {
        SetErr(err, "CoCreateInstance(CLSID_WscIsv) 失败 " + HrHex(chr));
        if (didInit) ::CoUninitialize();
        return false;
    }
    const HRESULT hr = p->Unregister();
    p->Release();
    if (didInit) ::CoUninitialize();
    if (FAILED(hr)) SetErr(err, "COM Unregister 失败 " + HrHex(hr));
    return SUCCEEDED(hr);
}

void AutoRegisterIfEnabled() {
    DWORD en = 0;
    HKEY k = nullptr;
    if (::RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\SilvoxSecurity", 0,
                        KEY_QUERY_VALUE | KEY_WOW64_64KEY, &k) == ERROR_SUCCESS) {
        (void)GetDw(k, L"wsc_enable", &en);
        ::RegCloseKey(k);
    }
    if (en != 1) return;

    const std::wstring exe = ExePathW();
    if (exe.empty()) return;
    // ★ 不判"已登记就跳过"：我们是**幂等重写**。
    //   跳过会踩一个很隐蔽的坑 —— 键里可能只有小写旧名（历史版本写的），
    //   而 WSC 只认大写名，于是"显示已登记、实际不生效"，永远修不好。
    //   每次服务启动重写一遍，成本是八次注册表写，换来的是自愈。
    std::string err;
    if (!Register(exe, DefaultState(), &err)) {
        LogDbg("[wsc] 自动登记（注册表）失败：" + err);
    }
    // 注册表只是"名字 + 状态"；真正让安全中心收录产品的是 ISV COM 接口。
    std::string cerr;
    if (!RegisterViaCom(exe, &cerr)) {
        LogDbg("[wsc] 自动登记（COM）失败：" + cerr);
    }
}

}  // namespace wsc
}  // namespace sf
