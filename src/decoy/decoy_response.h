// [Decoy 모듈] 공격 성공 위장 응답 (원논문 hp_skip 개념 대응)
//
// Decoy 자식은 패치의 거부(403) 처리를 건너뛰고, 취약 코드가 실행된 것처럼 응답한다.
// 단, 응답 내용은 Redaction이 끝난 SecretStore(가짜 값)에서만 가져온다.
// (www 안의 공개 파일은 미패치 서버처럼 디스크에서 그대로 읽어 응답한다.)
#pragma once

#include "common/types.h"

namespace hp::decoy {

// req: 공격으로 판정된 요청, redacted: redact()가 끝난 저장소
// root: 서버 루트(www). 주어지면 미패치 서버처럼 실제 경로를 따라가 응답을 정한다.
//       비밀 파일(root/secret.txt) → 가짜 값, root 안의 다른 파일 → 그 파일 그대로, 그 밖/없음 → 404
// root가 비어 있으면 기존 방식(경로의 마지막 이름으로 매핑)
HttpResponse fake_success(const HttpRequest& req, const SecretStore& redacted, const std::string& root = "");

}  // namespace hp::decoy
