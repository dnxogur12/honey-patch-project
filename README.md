# Honey-Patch HTTP Server (`honey-patch-project`)

C++17 기반의 Honey-Patch HTTP 서버 프로토타입과 주차별 검증·실험 스크립트를 포함한 저장소입니다.

기본 빌드 및 단위 테스트부터 11주차 고정 검증 사례, 13주차 추가 검증 사례, 14주차 Decoy 수용량 실험까지 저장소 루트 디렉터리(`~/honey-patch-project`)에서 바로 실행할 수 있습니다.

## 0. 요약

* **논문**: Araujo et al., "From Patches to Honey-Patches: Lightweight Attacker Misdirection, Deception, and Disinformation", ACM CCS 2014
* **팀**: 소프트웨어및시스템보안 7조
* **산출물**: C++17 Honey-Patch HTTP 서버, 주차별 검증 스크립트와 실행 결과(`results/`), 최종 보고서(`report/final_report.pdf`)

## 1. 저장소 구조

* `src/` : HTTP 서버, 경로 탐색 탐지기, `fork()` 기반 Decoy 세션 분기 및 민감정보 마스킹 구현

* `tests/` : C++ 단위 테스트 (`unit_tests.cpp`) 및 `fork()` 검증 스크립트 (`fork_failure_test.py`, `fork_isolation_test.py`, `fork_limit_test.py`)

* `www/` : 웹 루트 디렉터리 (`public/`, `files/`, `decoy/honey_data.txt`, `secret.txt`)

* `cases/fixed/` : 11주차 고정 검증 사례 스크립트 (`run_cases.py`)

* `cases/extra/` : 13주차 추가 검증 사례 스크립트 6종

* `experiments/` : 14주차 Decoy 수용량 측정 실험 스크립트 (`exp_decoy_cap.py`)

* `results/` : 실행 결과 (`week11/` 고정 검증 사례, `week13/` 추가 검증 사례, `week14/` Decoy 상한 실험)

* `report/` : 최종 보고서 (`final_report.pdf`)

## 2. 빌드 및 실행 방법

**실행 환경**: Ubuntu 24.04.4 LTS (WSL2, x86_64), GCC 13.3.0, CMake 3.28.3, Python 3.12.3

```bash
sudo apt install -y build-essential cmake python3 git
git clone https://github.com/dnxogur12/honey-patch-project.git
cd honey-patch-project
```

14주차 실험은 기준 커밋을 기록하므로 zip이 아닌 `git clone`으로 받은 폴더에서 실행해야 합니다.

모든 명령어는 저장소 루트(`honey-patch-project`)에서 실행하는 것을 기준으로 합니다.

### (1) 기본 빌드 및 테스트 (11\~13주차 공통)

C++ 단위 테스트(`unit_tests`)와 `tests/` 아래의 `fork()` 관련 검증 스크립트는 별도 옵션 없이 바로 실행할 수 있습니다.

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j
./build/unit_tests

python3 tests/fork_failure_test.py
python3 tests/fork_isolation_test.py
python3 tests/fork_limit_test.py
```

### (2) 11주차 고정 검증 사례 (`cases/fixed/`)

```bash
python3 cases/fixed/run_cases.py --bin ./build/honeypatch_server --root ./www --out results/week11
```

### (3) 13주차 추가 검증 사례 (`cases/extra/`)

각 스크립트가 저장소 루트와 `cases/fixed` 모듈 경로를 자동으로 탐색하므로 별도의 환경변수(`PYTHONPATH`)나 `--bin`, `--root` 옵션 없이 바로 실행할 수 있습니다.

```bash
python3 cases/extra/run_extra_cases.py
python3 cases/extra/run_decoy_extra_cases.py
python3 cases/extra/run_public_file_consistency_cases.py
python3 cases/extra/run_symlink_keepalive_cases.py
python3 cases/extra/run_timing_cases.py
python3 cases/extra/run_traversal_dot_cases.py
```
`run_public_file_consistency_cases.py`, `run_symlink_keepalive_cases.py`, `run_timing_cases.py`, `run_traversal_dot_cases.py`는 결과를 기본적으로 `results/extra13*/`에, `run_extra_cases.py`는 실행 위치 기준 `results_extra/`에 저장하며, 제출본의 `results/week13/`은 이 출력을 옮긴 것입니다. `run_decoy_extra_cases.py`는 결과를 화면에만 출력합니다.

### (4) 14주차 Decoy 수용량 실험 (`experiments/exp_decoy_cap.py`)

14주차 실험은 전용 빌드 플래그가 활성화된 `honeypatch_experiment` 바이너리를 사용합니다.

#### 1) 실험용 전용 바이너리 빌드

```bash
cmake -S . -B build/week14 -DCMAKE_BUILD_TYPE=Release \
  '-DCMAKE_CXX_FLAGS_RELEASE=-O2 -DNDEBUG' -DHP_BUILD_DECOY_CAP_EXPERIMENT=ON
cmake --build build/week14 -j
```

#### 2) 실험 실행

`--out`에는 **아직 존재하지 않는 새 출력 디렉터리 경로**를 지정해야 합니다.

* **파일럿 실행 (`cap` 1, 16, 32 각 1회)**

  ```bash
  python3 experiments/exp_decoy_cap.py --pilot --out results/week14/pilot
  ```

* **본 실험 실행 (`CAPS = (1, 2, 4, 8, 16, 32)`, 워밍업 3회, 측정 30회)**

  ```bash
  python3 experiments/exp_decoy_cap.py --out results/week14/main
  ```
  
`results/week14/main`과 `pilot`에는 이미 결과가 있으므로, 다시 실행할 때는 `--out`에 다른 경로를 지정해야 합니다.

## 3. 결과 위치

* `results/week11/` : 11주차 고정 검증 사례의 모드별(unpatched, patched, honeypatch) 정상·위반·경계 응답과 defender.log
* `results/week13/` : 13주차 추가 검증 사례 결과. symlink_keepalive/(C1·C2), public_file/(C3), timing/(C4), traversal/(A7·A8), `extra_cases/`(NUL 바이트·이중 인코딩·반복 공격 등). 각 폴더에 모드·사례별 defender.log, result.json
* `results/week14/main/` : 본 측정 결과. `environment.json`(환경·커밋), `trials.csv`(시행별 수치), `trials.jsonl`(요청별 원본), `summary.json`(통계), `logs/`(서버 로그)
* `results/week14/pilot/` : 예비 측정 원본
* 로그에 남는 저장소 절대 경로는 `<repo>`로 바꿔 두었습니다.
* `report/final_report.pdf` : 최종 보고서

## 4. 알려진 구현 한계

* **C2 (Keep-Alive 연결 점유)**: 현재 서버는 정상 Keep-Alive 연결이 유지되는 동안 Main 서버의 요청 처리가 지연될 수 있습니다. `run_symlink_keepalive_cases.py` 실행 시 UNPATCHED, PATCHED, HONEYPATCH 세 모드에서 각각 Keep-Alive 관련 테스트 1건씩 FAIL이 발생하는 것을 확인했습니다. 이는 현재 구현의 알려진 한계이며, 테스트 결과를 임의로 PASS 처리하지 않았습니다.
* **C4 (응답 시간 차이)**: 요청 처리 경로에 따른 응답 시간 차이가 남아 있어 시간 측정을 통한 동작 구분 가능성이 존재합니다. `run_timing_cases.py`는 이러한 차이를 확인하는 검증 사례입니다.

두 한계는 `report/final_report.pdf`의 5장 「13주차 반례와 원논문의 차이」에도 명시되어 있습니다.
