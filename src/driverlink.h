// ============================================================================
//  driverlink.h -- 主防 ⇄ 内核 minifilter 的接线层
//
//  职责（只有这三件）：
//    1. 判断内核模块这台机器上到底能不能用（未加载 / 被熔断 / 端口连不上）
//    2. 维护与驱动的心跳（驱动有 30s 看门狗，超时它自己关闸 —— 这是设计，不是故障）
//    3. 把主防的策略下发下去，并把状态报给 GUI/CLI
//
//  ★★ 设计前提（写代码前必须记住）
//   · **驱动自己从不做决定** —— 它默认全放行，只有主防显式 SET_BLOCK=1 才拦；
//     连"要不要加载它自己"这个决定，**也在主防这边**（2026-10-07 银泊裁定）。
//     所以这一层的 bug 不会让用户机器"突然开始拦东西"，只会让防护不生效。
//   · ★★★ **「放弃加载内核驱动」的决定权在主防**，驱动只做两件事：
//       记录（LoadCount/LastLoadTime/FlapCount/BreakerTrace → 供我们读）
//       执行（我们写 `Disabled=1` ⇒ 它拒绝加载）
//     为什么不在内核里做：驱动自己拒绝时**日志线程还没起**，几乎无法留痕，
//     于是「它没触发」与「它坏了」在证据上完全一样（铁律 57）。
//     决定之后必须**回落 ETW**，而不是当作"驱动坏了"反复重试。
//   · ★ 本层用 **LoadLibrary 动态取 fltLib.dll**，不引入导入库 ——
//     这样 build.sh 的链接行一行都不用改，少一个"构建系统差异"来源。
// ============================================================================
#pragma once

#include <string>

namespace drv {

// ★ 主防下过的"不要加载内核驱动"的命令：
//   HKLM\SOFTWARE\SilvoxSecurity\Driver\Disabled == 1
//   **我们读它、也由我们写它**（驱动只读不写 —— 见 driverlink.cpp 的 SetLoadDisabled）。
bool LoadDisabled();

// ---------------------------------------------------------------------------
//  ★★★ 内核驱动的加载决策 + 遥测（决定权在主防）
// ---------------------------------------------------------------------------
// 驱动写在 HKLM\SOFTWARE\SilvoxSecurity\Driver 下的**判定输入**（它只记录，不决定）
struct BootTelemetry {
    unsigned           loadCount    = 0;   // 累计加载次数
    unsigned           flapCount    = 0;   // 驱动算的扑动数（★ 仅供参考，它还会被清零）
    unsigned long long lastLoadTime = 0;   // 上次加载的挂钟时间(FILETIME)
    unsigned long long gapSec       = 0;   // 距上次加载的秒数
    bool               disabled     = false;// Disabled==1（我们此前下的令）
    std::string        trace;              // BreakerTrace（驱动记录的一行判定说明）
    std::string        reason;             // DisableReason
};

bool ReadTelemetry(BootTelemetry& out);

// 关键动作：读遥测 → 判定 → 需要时下令 `Disabled=1` → 加载驱动（或放弃并转 ETW）。
// 在服务启动时调用一次；内部只写注册表 / 调用 FilterLoad，不阻塞。
void DecideAndLoad();

// 撤销"不要加载"的命令（主防判定这台机器已经好了，或用户手动要求再试一次）。
bool SetLoadDisabled(bool on, const std::string& reason);

// 驱动加载的决策状态（给 drvstat / GUI）
std::string BootJson();

// 端口当前是否可用（内部 2 秒缓存，可被状态轮询反复调用而不产生连接风暴）
bool Available();

// 服务启动/停止时调用。Start() 起一个后台心跳线程（5s 一次，远小于驱动 30s 看门狗）。
void Start();
void Stop();

// 主动续一次心跳。返回 false = 端口不通。
bool Ping();

// ---- 策略下发（驱动未连线时全部返回 false，主防据此回落 ETW）----
bool SetBlock(bool on);
bool AddBlockExt(const std::string& ext3);   // 最多 3 个 ASCII 字符，如 "qtn"
bool AddBlockPid(unsigned pid);
bool AllowPid(unsigned pid);
bool ClearRules();

// ---- 观测 ----
struct Status {
    bool     portOk;          // 端口连得上
    bool     loadDisabled;    // ★ 主防自己下令不加载（不是“驱动自我熔断”）
    unsigned createSeen;      // IRP_MJ_CREATE 回调累计
    unsigned setInfoSeen;     // 删除/改名回调累计
    unsigned blocked;         // 被事前拦掉的次数
    unsigned allowedWrite;    // 命中规则但被白名单救回
    bool     blockEnabled;    // 驱动侧总闸
    bool     clientConnected; // 驱动认为主防在线
    unsigned watchdogTrips;   // 驱动自弃权次数
    unsigned blockPids;
    unsigned blockExts;
    Status() : portOk(false), loadDisabled(false), createSeen(0), setInfoSeen(0),
               blocked(0), allowedWrite(0), blockEnabled(false),
               clientConnected(false), watchdogTrips(0), blockPids(0), blockExts(0) {}
};

bool        Query(Status& out);
std::string StatusJson();

}  // namespace drv
