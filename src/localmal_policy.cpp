// localmal_policy.cpp — 见头文件。唯一实现，调用点不得再自带一套判断。
#include "localmal_policy.h"

namespace sf {
namespace localmal {

bool ShouldAutoAdd(EngineId eng, bool sandboxStrong, std::string* outWhy) {
    auto setWhy = [outWhy](const char* s) { if (outWhy) *outWhy = s; };

    switch (eng) {
        // ---- ① 特征库族：入库 ----
        case EngineId::Hash:
            setWhy("特征库·哈希命中（字节同一性）→ 入库");
            return true;
        case EngineId::LibSig:
            setWhy("特征库·家族特征串命中 → 入库");
            return true;
        case EngineId::LocalMal:
            setWhy("本地恶意库再次命中 → 入库（幂等）");
            return true;
        case EngineId::Cloud:
            setWhy("云端库命中 → 入库");
            return true;

        // ---- ② 沙箱：只在它自己判定为高置信时入库 ----
        case EngineId::Sandbox:
            if (sandboxStrong) {
                setWhy("沙箱高置信结论（verdictStrong）→ 入库");
                return true;
            }
            setWhy("沙箱结论非高置信（实测未定性）→ 只隔离，不入库");
            return false;

        // ---- ③ 启发式族：一律不入库（误报固化的源头）----
        case EngineId::Behavior:
            setWhy("行为引擎属分数推定（系统性误报）→ 只隔离，不入库");
            return false;
        case EngineId::Ai:
            setWhy("AI 模型属概率推定 → 只隔离，不入库");
            return false;

        // ---- ④ 压缩包：内层引擎未透传 ⇒ 保守不入库 ----
        case EngineId::PackScan:
            setWhy("压缩包检测：内层引擎未透传 → 只隔离，不入库（保守）");
            return false;

        // ---- ⑤ 事件源族：不该在这里出现 ----
        case EngineId::Iowatch:
        case EngineId::Etw:
        case EngineId::AuditApi:
        case EngineId::Netwatch:
            setWhy("事件源不应作为结论引擎（上游忘盖真正的引擎章）→ 不入库");
            return false;

        // ---- ⑥ 未盖章 ----
        case EngineId::Unknown:
            setWhy("未标记引擎 → 不入库（请查上游为什么没盖章）");
            return false;

        // ---- 其余处置族（Rollback / Boot / Driver / GuardCheck）：不入库 ----
        // 它们不是"这个文件恶意"的判据，而是另外几件事的结论。
        default:
            setWhy("该引擎不产出文件级恶意结论 → 不入库");
            return false;
    }
}

}  // namespace localmal
}  // namespace sf
