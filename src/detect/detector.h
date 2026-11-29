// [탐지 모듈] 패치 지점의 입력 검사 (원논문의 "패치 조건문"에 해당)
// 소켓·fork·HTTP 파싱과 무관한 순수 함수 → 단위 테스트로 독립 개발 가능
#pragma once

#include <string>

#include "common/types.h"

namespace hp::detect {

// 입력: URL 디코딩이 끝난 /files 의 name 파라미터 값 (예: "../secret.txt")
// 출력: 경로 탐색 공격 여부와 판정 근거
DetectResult inspect_file_name(const std::string& decoded_name);

// 입력: 기준 디렉터리(예: "www/files")와 inspect_file_name 을 통과한 name
// 출력: 심볼릭 링크를 따라간 실제 경로(realpath)가 기준 디렉터리 밖이면 공격
//       (이름에 "../"가 없어도 files/ 안의 링크가 밖을 가리키는 경우를 잡는다)
//       대상이 없어 realpath 가 실패하면 공격 아님 → 기존 404 흐름 유지
DetectResult inspect_resolved_path(const std::string& base_dir, const std::string& decoded_name);

}  // namespace hp::detect
