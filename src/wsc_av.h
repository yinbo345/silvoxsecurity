// ============================================================================
//  Windows 安全中心（WSC）杀毒产品注册
//
//  【为什么需要这一层】
//    客户端的"接管"有两种做法：
//      ① 关掉 Defender —— Win10 1903 起 DisableAntiSpyware 被系统忽略，篡改防护
//         开着时停 WinDefend 会被立刻拉回，且这个动作与恶意软件的手法一致，
//         会被 Defender 自己和别的杀软判成攻击。走不通，也不该走。
//      ② 向 Windows 安全中心**登记自己**—— 这是微软给杀毒软件留的正规入口：
//         安全中心读到"已有第三方杀软在位且状态健康"后，Defender 自动转被动，
//         实时防护交给登记的那个产品。不改 Defender 任何设置，卸载时删键即还原。
//    这里实现的是 ②。
//
//  【登记位置】（微软文档：Security Center provider registration）
//    HKLM\SOFTWARE\Microsoft\Security Center\Provider\Av\{GUID}
//      DisplayName            显示名（Windows 安全中心里看到的名字）
//      ProductState           DWORD，编码见下方 StateWith()
//      PathToSignedProductExe 产品主程序（安全中心据此校验签名）
//      PathToSignedReportingExe 状态上报程序（可与主程序同一个）
//
//  【ProductState 编码】（实测对照，不是拍脑袋）
//    位布局： (provider << 16) | (state << 8)
//      provider 0x04 = 杀毒软件
//      state    0x10 = 实时（访问时）扫描开启
//               0x01 = 特征库已更新
//    实测样本：Windows Defender 上报 0x061100（397568）
//              本机另一款第三方杀毒上报 0x041000（266240）
//    我们取 0x041100 = 杀毒 + 实时开启 + 特征已更新。
// ============================================================================
#pragma once

#include <string>

namespace sf {
namespace wsc {

// 我们的固定 GUID。换掉它就等于让 Windows 认为是另一款产品（旧键会残留）。
extern const wchar_t* kProviderGuid;

// 0x041100：杀毒 + 实时防护开启 + 特征库已更新
unsigned DefaultState();
// 按两个维度拼 ProductState（rtOn=false 时安全中心会显示"防护已关闭"）
unsigned StateWith(bool rtOn, bool upToDate);

// 完整注册表路径（诊断输出用）
std::wstring ProductKeyPath();

// 登记 / 注销 / 改状态。exePath 用宽字符（注册表里存的就是它）。
// 失败返回 false 并在 *err 里写原因（err 可为 nullptr）。
bool Register(const std::wstring& exePath, unsigned state, std::string* err);
bool Unregister(std::string* err);

// ★ WSC 的**真正**登记入口：ISV COM 接口 IWscAVStatus4。
//   只写注册表不会让产品出现在 WMI root\SecurityCenter2 里（2026-11-28 反复实测）。
//   这条路径经 wscapi.dll → RPC 正式通知 Security Center。
//   RegisterViaCom 只登记"我们自己"的名字与真实 exe 路径，不注入其它进程、不冒充签名主体。
bool RegisterViaCom(const std::wstring& exePath, std::string* err);
bool UnregisterViaCom(std::string* err);
bool SetState(unsigned state, std::string* err);

bool     IsRegistered();
unsigned RegGetState();          // 没登记过返回 0

// 诊断报告：列出安全中心里当前所有杀毒产品，并标出哪一行是我们。
std::string Report();

// 服务启动时调用：只有配置开了才登记（默认不开，避免"装了就被登记"）。
//   HKLM\SOFTWARE\SilvoxSecurity\wsc_enable = 1 才会生效。
void AutoRegisterIfEnabled();

}  // namespace wsc
}  // namespace sf
