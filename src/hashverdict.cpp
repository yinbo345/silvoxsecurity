// hashverdict.cpp — 病毒库点查实现（唯一实现，见 hashverdict.h 的说明）
//
// 2026-09-27：从 service.cpp 的 static HashDbVerdict 原样搬出，做成公共实现。
//   搬运时**逻辑一行未改**（只把函数名换成 MaliciousVerdict），
//   目的是让沙箱模块与实时判定链共用同一判据，避免口径漂移。
//   service.cpp 的两处调用已改为 sf::hashverdict::MaliciousVerdict。
//
// 2026-10-18：加**引擎归因**（Hit.engine）。判据本身一行未改，只在每条 return
//   处标出"这一条是谁命中的"，并补上本地恶意库这一路（原来只查云库）。
#include "hashverdict.h"

#include "pehash.h"
#include "hashshare.h"

namespace sf {
namespace hashverdict {

Hit MaliciousVerdictEx(const std::string& path) {
    Hit h;

    // ★ 整文件 SHA-256 只算一次，云库与本地库**共用**这一次结果。
    //   pehash 内部按 (路径,大小,mtime) 缓存 ⇒ 下面四个判据的实际开销只有一次。
    bool haveSha = false;
    std::string sha;
    {
        std::string tmp;
        haveSha = sf::pehash::FileSha256Cached(path, tmp, nullptr);
        if (haveSha) sha = tmp;
    }

    // ① 云库 · 整文件 SHA-256（精准哈希）
    if (haveSha) {
        std::string why;
        if (sf::hashshare::HitMalicious(sf::hashshare::kAlgoSha256, sha, &why)) {
            h.level  = 2;
            h.engine = "hash";
            h.why    = why + "，整文件 SHA-256 " + sha.substr(0, 16) + "…";
            return h;
        }
    }

    // ①b 本地恶意库 · SHA-256（**独立于云库**，云库更新不触达）
    //    ★ 为什么它也算铁证：同一字节 = 同一个文件，这一点不因库的来路而变。
    //    ★ 为什么必须与云库分开记：本地库是"本机自动入库 + 人工管理"出来的，
    //      是误报的第一嫌疑对象（实测曾有 55 条工具链误条目）。
    //      分开记 source，日后"哪个引擎误报最多"才统计得出来。
    //    ★ 放在云库之后：云库带家族名，是更好的解释；两者都命中时优先云库。
    if (haveSha && sf::hashshare::HitLocalMaliciousSha256(sha)) {
        h.level  = 2;
        h.engine = "localmal";
        h.why    = "命中本地恶意库（此前被本机判为高危后登记），整文件 SHA-256 " +
                   sha.substr(0, 16) + "…";
        return h;
    }

    // ② imphash（派生哈希，等值语义）
    //    ★ 只在对**文件本身**判定时用。非 PE 会在读头部后立刻返回 false，
    //      不构成开销；而它救的正是"同一 loader 换壳"这一类。
    std::string imp;
    if (sf::pehash::ImphashCached(path, imp)) {
        const std::string key = sf::pehash::ImphashKey(imp);
        if (!key.empty()) {
            std::string why;
            if (sf::hashshare::HitMalicious(sf::hashshare::kAlgoImphash, key, &why)) {
                h.level  = 2;
                h.engine = "hash";
                h.why    = why + "，导入表 imphash " + imp.substr(0, 16) + "…";
                return h;
            }
        }
    }

    // ③ 整文件 MD5（精准哈希）。键空间与 SHA-256 正交，复用同一套 hashdb
    //   （32 字节不透明键），但落在独立的 malicious_md5.sfh，物理隔离避免混用。
    std::string md5;
    if (sf::pehash::FileMd5Cached(path, md5, nullptr)) {
        const std::string md5Key = sf::pehash::Md5Key(md5);
        if (!md5Key.empty()) {
            std::string why;
            if (sf::hashshare::HitMalicious(sf::hashshare::kAlgoMd5, md5Key, &why)) {
                h.level  = 2;
                h.engine = "hash";
                h.why    = why + "，整文件 MD5 " + md5.substr(0, 16) + "…";
                return h;
            }
        }
    }

    // ④ 整文件 SHA-1（精准哈希，同上）。
    std::string sha1;
    if (sf::pehash::FileSha1Cached(path, sha1, nullptr)) {
        const std::string sha1Key = sf::pehash::Sha1Key(sha1);
        if (!sha1Key.empty()) {
            std::string why;
            if (sf::hashshare::HitMalicious(sf::hashshare::kAlgoSha1, sha1Key, &why)) {
                h.level  = 2;
                h.engine = "hash";
                h.why    = why + "，整文件 SHA-1 " + sha1.substr(0, 16) + "…";
                return h;
            }
        }
    }
    return h;
}

int MaliciousVerdict(const std::string& path, std::string* outWhy) {
    if (outWhy) outWhy->clear();
    const Hit h = MaliciousVerdictEx(path);
    if (outWhy) *outWhy = h.why;
    return h.level;
}

}  // namespace hashverdict
}  // namespace sf
