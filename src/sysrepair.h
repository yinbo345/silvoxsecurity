// sysrepair.h —— 系统修复
//
// 定位：恶意程序（以及"优化软件"）通常不会只待在自己的目录里，还会顺手改一批
// 系统设置让自己难以清除：关 UAC、禁任务管理器/注册表编辑器、劫持文件关联、
// 用 IFEO 映像劫持顶掉杀软进程、关防火墙、往 hosts 里塞域名。
//
// 本模块只做两件事：**如实检查**（不夸大、正常项也报 ok）+ **最小修复**
// （把被改的值改回默认，不删除用户的正当自定义）。
//
// ★ 设计红线：
//   1. 所有写操作都必须能说清"改成什么"，不许出现"顺手清一下"的模糊动作；
//   2. hosts 只报告不自动改（每一条都可能是用户自己配的，改了就是破坏）；
//   3. 读 HKCU 必须走登录用户的 SID —— 服务跑在 SYSTEM 下，直接读 HKCU
//      读到的是 SYSTEM 自己的配置，会得出"一切正常"的假结论。
#pragma once

#include <string>

namespace sysrepair {

// 单项检查结果。level：ok / warn / risk
struct Item {
    std::string id;
    std::string name;
    std::string level;
    std::string desc;      // 发现问题时说明具体在哪、改成了什么
    bool        fixable = false;
};

// 扫描全部检查项（每项都会返回，正常项 level=ok）
std::string ScanJson();

// 修复指定项，ids 形如 "ifeo,firewall,uac"
std::string FixJson(const std::string& idsCsv);

// 自测：只读检查项在正常系统上应当全部 ok（不写任何东西）
bool SelfTest(std::string& err);

}  // namespace sysrepair
