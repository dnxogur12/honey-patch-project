# Honey-Patch HTTP Server (`honey-patch-project`)

C++17 기반의 Honey-Patch HTTP 서버 프로토타입과 주차별 검증·실험 스크립트를 포함한 저장소입니다.

기본 빌드 및 단위 테스트부터 11주차 고정 검증 사례, 13주차 추가 검증 사례, 14주차 Decoy 수용량 실험까지 저장소 루트 디렉터리(`~/honey-patch-project`)에서 바로 실행할 수 있습니다.

## 1. 저장소 구조

* `src/` : HTTP 서버, 경로 탐색 탐지기, `fork()` 기반 Decoy 세션 분기 및 민감정보 마스킹 구현

* `tests/` : C++ 단위 테스트 (`unit_tests.cpp`) 및 `fork()` 검증 스크립트 (`fork_failure_test.py`, `fork_isolation_test.py`, `fork_limit_test.py`)

* `www/` : 웹 루트 디렉터리 (`public/`, `files/`, `decoy/honey_data.txt`, `secret.txt`)

* `cases/fixed/` : 11주차 고정 검증 사례 스크립트 (`run_cases.py`)

* `cases/extra/` : 13주차 추가 검증 사례 스크립트 6종

* `experiments/` : 14주차 Decoy 수용량 측정 실험 스크립트 (`exp_decoy_cap.py`)

* `results/` : 주차별 검증 비교 로그 및 14주차 실험 결과 산출물

## 2. 빌드 및 실행 방법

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
python3 cases/fixed/run_cases.py --bin ./build/honeypatch_server --root ./www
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
  python3 experiments/exp_decoy_cap.py --pilot --out /tmp/exp_pilot
  ```

* **본 실험 실행 (`CAPS = (1, 2, 4, 8, 16, 32)`, 워밍업 3회, 측정 30회)**

  ```bash
  python3 experiments/exp_decoy_cap.py --out results/exp_decoy_cap
  ```
