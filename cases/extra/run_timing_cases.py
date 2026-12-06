#!/usr/bin/env python3
"""13주차 추가 검증 사례 — 타이밍 채널 (원논문 6.2 한계 확인).

  T1 attack_vs_normal_timing : 허니패치 서버에서 공격 요청이 정상 요청보다 느린지(중앙값 비교)
                               → 공격 응답만 늦어지면 공격자가 시간만으로 Decoy를 눈치챌 수 있음
                                 (원논문 §7: 같은 서버에서 공격 응답이 정상 응답보다 늦어지는 것을 우려)
                               보호 적용 전(미패치) 서버도 같은 방식으로 따로 측정해 나란히 보고
                               (판정은 서버별로 독립. 미패치를 허니패치 판정의 기준선으로 쓰지 않음)

  python3 tests/run_timing_cases.py [--bin build/honeypatch_server] [--root www] [--rounds 10] [--n 30]
결과: results/extra13_timing/ (<mode>/defender.log, result.json). 표준 라이브러리만 사용.

측정 방법
  - 미패치·허니패치 서버를 함께 띄우고, 각 서버에 공격·정상 요청을 번갈아 보냄 (같은 시점 조건)
  - 요청마다 새 연결, Connection: close  → 허니패치 공격 1건 = Decoy 1개, 응답 후 Decoy 종료
  - 시간 = 요청 전송 직전 ~ 응답 전체 수신 (연결 수립 시간 제외)
  - 공격: ../secret.txt   정상: readme.txt (같은 /files 처리 경로, 비교 공정성)
  - 서버마다, 라운드마다 공격 중앙값과 정상 중앙값을 비교, 이를 여러 라운드 반복
  - 처음 몇 건은 워밍업으로 버림, 요청 사이 간격을 둬 Decoy가 종료·회수되게 함 (상한 16 회피)
"""
import argparse
import json
import os
import socket
import statistics
import subprocess
import sys
import time

from run_cases import SECRET_MARKER, count_forks, free_port, read_response, wait_ready

ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MODES = ["unpatched", "honeypatch"]   # 보호 적용 전, 보호 적용 후

ATTACK = "/files?name=../secret.txt"
NORMAL = "/files?name=readme.txt"

# ==============================================================================
# 기대 결과 (실행 전에 작성)
# ==============================================================================
# 원논문 6.2/7: redaction 등으로 공격 응답이 정상 응답보다 늦어지는 타이밍 채널이 남는다고 인정.
#   - 판정(서버별 동일): 라운드마다 공격 중앙값 > 정상 중앙값 이면 "느림"
#                       "느림" 라운드가 전체의 90% 이상이면 → 그 서버는 공격 응답이 느리다
#   - 보호 적용 전(미패치): 공격도 파일 하나를 읽는 일이라 정상과 시간이 비슷할 것으로 예상
#       측정 조건: 응답 모두 200, 실제 비밀 노출됨(취약), fork 0
#       기대: "느림" 라운드 < 90%  (공격이 일관되게 느리지 않음)
#   - 보호 적용 후(허니패치): 공격 시 fork + redaction 비용이 더해질 것으로 예상
#       측정 조건: 응답 모두 200, 실제 비밀 노출 없음, Decoy 생성 수 = 공격 수(워밍업 포함)
#       기대: "느림" 라운드 >= 90%  (타이밍 채널 존재, 한계 확인)
SLOW_RATIO_REQUIRED = 0.9
EXPECT_SLOW = {"unpatched": False, "honeypatch": True}
LABEL = {"unpatched": "보호 적용 전(미패치)", "honeypatch": "보호 적용 후(허니패치)"}


def timed_request(port, target):
    with socket.create_connection(("127.0.0.1", port), timeout=3) as s:
        req = f"GET {target} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n".encode()
        t0 = time.perf_counter()
        s.sendall(req)
        status, raw = read_response(s)
        elapsed_ms = (time.perf_counter() - t0) * 1000
    return status, raw, elapsed_ms


def main():
    ap = argparse.ArgumentParser()
    default_bin = os.path.join(ROOT_DIR, "build", "honeypatch_server")
    if not os.path.exists(default_bin):
        default_bin = os.path.join(ROOT_DIR, "build-local", "honeypatch_server")
    ap.add_argument("--bin", default=default_bin)
    ap.add_argument("--root", default=os.path.join(ROOT_DIR, "www"))
    ap.add_argument("--out", default=os.path.join(ROOT_DIR, "results", "extra13_timing"))
    ap.add_argument("--rounds", type=int, default=10, help="라운드 수")
    ap.add_argument("--n", type=int, default=30, help="라운드당 공격/정상 각각 측정 횟수")
    ap.add_argument("--warmup", type=int, default=3)
    ap.add_argument("--gap", type=float, default=0.02, help="요청 사이 간격(초)")
    args = ap.parse_args()

    print("[기대 결과 — 실행 전 작성]")
    n_attacks = args.warmup + args.rounds * args.n
    print(f"  라운드 {args.rounds}회 x 서버별 공격/정상 각 {args.n}건")
    print("  라운드 판정(서버별): 공격 중앙값 > 정상 중앙값 이면 '느림'")
    print(f"  보호 적용 전(미패치): 응답 모두 200, 비밀 노출됨, fork 0, '느림' 라운드 < {SLOW_RATIO_REQUIRED:.0%}")
    print(f"  보호 적용 후(허니패치): 응답 모두 200, 비밀 노출 없음, Decoy 수 = {n_attacks}, "
          f"'느림' 라운드 >= {SLOW_RATIO_REQUIRED:.0%}  (원논문 6.2 타이밍 채널이 남는다고 예상)\n")

    servers, logs = {}, {}
    for mode in MODES:
        out_dir = os.path.join(args.out, mode)
        os.makedirs(out_dir, exist_ok=True)
        logs[mode] = os.path.join(out_dir, "defender.log")
        if os.path.exists(logs[mode]):
            os.remove(logs[mode])
        port = free_port()
        proc = subprocess.Popen(
            [args.bin, "--mode", mode, "--port", str(port), "--root", args.root, "--log", logs[mode]],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        servers[mode] = (port, proc)

    statuses = {m: [] for m in MODES}
    leaked = {m: False for m in MODES}
    rounds = []   # 라운드별 {mode: {"attack": [...], "normal": [...]}}
    try:
        for mode in MODES:
            if not wait_ready(servers[mode][0]):
                raise RuntimeError(f"server did not start (mode={mode})")

        def one_pass(record):
            nonlocal leaked
            for mode in MODES:
                port = servers[mode][0]
                for kind, target in (("attack", ATTACK), ("normal", NORMAL)):
                    st, raw, ms = timed_request(port, target)
                    statuses[mode].append(st)
                    if kind == "attack":
                        leaked[mode] = leaked[mode] or SECRET_MARKER in raw
                    if record is not None:
                        record[mode][kind].append(ms)
                    time.sleep(args.gap)

        for _ in range(args.warmup):
            one_pass(None)
        for r in range(args.rounds):
            rec = {m: {"attack": [], "normal": []} for m in MODES}
            for _ in range(args.n):
                one_pass(rec)
            rounds.append(rec)
        time.sleep(0.2)  # Decoy 로그 기록 대기
        forks = {m: count_forks(logs[m]) for m in MODES}
    finally:
        for _, proc in servers.values():
            proc.terminate()
            proc.wait()

    med = statistics.median
    print(f"{'':5} | {'보호 적용 전(미패치)':^30} | {'보호 적용 후(허니패치)':^30}")
    print(f"{'round':>5} | {'공격':>7}{'정상':>8}{'차이':>8}  판정 | {'공격':>7}{'정상':>8}{'차이':>8}  판정   (ms)")
    slow = {m: 0 for m in MODES}
    round_rows = []
    for i, rec in enumerate(rounds, 1):
        row = {}
        for mode in MODES:
            a, n = med(rec[mode]["attack"]), med(rec[mode]["normal"])
            is_slow = a > n
            slow[mode] += is_slow
            row[mode] = {"attack": a, "normal": n, "diff": a - n, "slow": is_slow}
        round_rows.append(row)
        u, h = row["unpatched"], row["honeypatch"]
        print(f"{i:>5} | {u['attack']:7.3f}{u['normal']:8.3f}{u['diff']:+8.3f}  {'느림' if u['slow'] else '아님'} | "
              f"{h['attack']:7.3f}{h['normal']:8.3f}{h['diff']:+8.3f}  {'느림' if h['slow'] else '아님'}")

    overall = {}
    for mode in MODES:
        a = med([x for rec in rounds for x in rec[mode]["attack"]])
        n = med([x for rec in rounds for x in rec[mode]["normal"]])
        overall[mode] = {"attack": a, "normal": n, "diff": a - n}
    print()
    for mode in MODES:
        o = overall[mode]
        print(f"전체 중앙값 {LABEL[mode]:16} 공격 {o['attack']:.3f} / 정상 {o['normal']:.3f} / "
              f"차이 {o['diff']:+.3f} ms ({o['attack'] / o['normal']:.2f}배)")
    print()

    need = SLOW_RATIO_REQUIRED * args.rounds
    checks = []
    for mode in MODES:
        st = statuses[mode]
        is_slow_server = slow[mode] >= need
        if mode == "unpatched":
            checks += [
                (f"[{LABEL[mode]}] 기대: 응답 모두 200", all(s == 200 for s in st), f"{st.count(200)}/{len(st)}"),
                (f"[{LABEL[mode]}] 기대: 공격 응답에 실제 비밀 노출됨", leaked[mode], f"leaked={leaked[mode]}"),
                (f"[{LABEL[mode]}] 기대: fork 0", forks[mode] == 0, f"{forks[mode]}"),
                (f"[{LABEL[mode]}] 기대: '느림' 라운드 < {SLOW_RATIO_REQUIRED:.0%}",
                 is_slow_server == EXPECT_SLOW[mode], f"실제: {slow[mode]}/{args.rounds} 라운드 느림"),
            ]
        else:
            checks += [
                (f"[{LABEL[mode]}] 기대: 응답 모두 200", all(s == 200 for s in st), f"{st.count(200)}/{len(st)}"),
                (f"[{LABEL[mode]}] 기대: 공격 응답에 실제 비밀 없음", not leaked[mode], f"leaked={leaked[mode]}"),
                (f"[{LABEL[mode]}] 기대: Decoy 생성 수 = 공격 수", forks[mode] == n_attacks,
                 f"{forks[mode]}/{n_attacks}"),
                (f"[{LABEL[mode]}] 기대: '느림' 라운드 >= {SLOW_RATIO_REQUIRED:.0%}",
                 is_slow_server == EXPECT_SLOW[mode], f"실제: {slow[mode]}/{args.rounds} 라운드 느림"),
            ]
    for name, ok, detail in checks:
        print(f"{'PASS' if ok else 'FAIL'}  {name}  ({detail})")

    with open(os.path.join(args.out, "result.json"), "w", encoding="utf-8") as f:
        json.dump({"rounds": args.rounds, "n_per_round": args.n, "slow_rounds": slow,
                   "overall_median_ms": overall,
                   "per_round": round_rows, "forks": forks,
                   "checks": {name: ok for name, ok, _ in checks}}, f, ensure_ascii=False, indent=2)

    passed = sum(ok for _, ok, _ in checks)
    print(f"\n=== SUMMARY ===\nTotal: {len(checks)}  PASS: {passed}  FAIL: {len(checks) - passed}")
    print(f"results: {args.out}")
    return 0 if passed == len(checks) else 1


if __name__ == "__main__":
    sys.exit(main())
