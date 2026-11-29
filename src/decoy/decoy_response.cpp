#include "decoy/decoy_response.h"

#include "common/logger.h"

#include <climits>
#include <cstdlib>
#include <fstream>
#include <sstream>

namespace hp::decoy {

namespace {
std::string real_path(const std::string& p) {  // 실패(대상 없음 등) 시 빈 문자열
    char buf[PATH_MAX];
    return realpath(p.c_str(), buf) ? std::string(buf) : std::string();
}

// 미패치 서버가 실제로 열었을 대상을 기준으로 응답 (C3: 공개 파일 일관성)
HttpResponse resolve_like_unpatched(const std::string& name, const SecretStore& redacted,
                                    const std::string& root) {
    HttpResponse r;
    r.status = 404;
    r.body = "file not found\n";
    // c_str() 기준이라 NUL 이후는 잘림 → 미패치 서버(ifstream)와 같은 대상을 가리킴
    std::string target = real_path(root + "/files/" + name);
    std::string base = real_path(root);
    if (target.empty() || base.empty()) return r;  // 대상 없음 → 미패치와 같은 404
    base += "/";
    if (target == real_path(root + "/secret.txt")) {  // 비밀 파일 → 가짜 값 (디스크를 읽지 않음)
        if (auto it = redacted.entries.find("secret.txt"); it != redacted.entries.end()) {
            r.status = 200;
            r.body = it->second;
        }
        return r;
    }
    // root(www) 밖 파일(/etc/passwd 등)은 내주지 않음: 패치보다 더 새면 안 되므로 404 (명세상 미지원)
    if ((target + "/").compare(0, base.size(), base) != 0) return r;
    // 미끼용 가짜 데이터는 노출하지 않음
    if (target.compare(0, base.size() + 6, base + "decoy/") == 0) return r;
    // root 안의 공개 파일(/public/index.html, files/readme.txt 등)은 미패치처럼 그대로
    std::ifstream f(target, std::ios::binary);
    if (!f) return r;
    std::ostringstream ss;
    ss << f.rdbuf();
    r.status = 200;
    r.body = ss.str();
    return r;
}
}  // namespace

HttpResponse fake_success(const HttpRequest& req, const SecretStore& redacted, const std::string& root) {
    std::string name;
    if (auto it = req.query.find("name"); it != req.query.end()) name = it->second;

    if (!root.empty()) {
        HttpResponse r = resolve_like_unpatched(name, redacted, root);
        logger::write("DECOY", "fake response status=" + std::to_string(r.status) + " target=" + name);
        return r;
    }

    // 경로의 마지막 구성요소로 요청 대상 추정: "../secret.txt" → "secret.txt"
    // root 미지정 시(단위 테스트) 기존 방식: 경로의 마지막 구성요소로 요청 대상 추정 "../secret.txt" → "secret.txt"
    size_t slash = name.find_last_of('/');
    std::string base = (slash == std::string::npos) ? name : name.substr(slash + 1);

    HttpResponse r;
    if (auto it = redacted.entries.find(base); it != redacted.entries.end()) {
        r.body = it->second;  // 가짜 값
    } else {
        r.status = 404;
        r.body = "file not found\n";
    }
    logger::write("DECOY", "fake response status=" + std::to_string(r.status) + " target=" + name);
    return r;
}

}  // namespace hp::decoy
