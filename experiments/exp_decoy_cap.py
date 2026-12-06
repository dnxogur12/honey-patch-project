#!/usr/bin/env python3
"""Measure local Decoy capacity with the experiment-only synthetic fixture."""

import argparse
import csv
import gzip
import hashlib
import http.client
import json
import os
from pathlib import Path
import platform
import random
import re
import shlex
import signal
import socket
import statistics
import subprocess
import sys
import time

CAPS = (1, 2, 4, 8, 16, 32)
SESSIONS = 40
PROBES = ("/public", "/files?name=readme.txt")
PROBE_PAIRS = 5
INTERVAL = 0.040
SEED = 1407
FIXTURE = "/__experiment/decoy"
MARKER = b"REAL_SECRET"
ROOT = Path(__file__).resolve().parents[1]
BINARY = Path("build/week14/honeypatch_experiment")
RSS_PAGE_MIB = os.sysconf("SC_PAGE_SIZE") / (1024 * 1024)


def run_text(*command):
    return subprocess.check_output(command, cwd=ROOT, text=True).strip()


def sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def snapshot(parent):
    """Read runtime (ns) and resident pages for the parent and each live child."""
    parent_dir = Path(f"/proc/{parent}")
    children = (parent_dir / "task" / str(parent) / "children").read_text().split()
    runtime = {}
    rss_mib = 0.0
    for pid in [str(parent), *children]:
        proc = Path("/proc") / pid
        runtime[pid] = int((proc / "schedstat").read_text().split()[0])
        rss_mib += int((proc / "statm").read_text().split()[1]) * RSS_PAGE_MIB
    return time.monotonic_ns(), runtime, rss_mib


def wait_until(server, condition, timeout=3):
    deadline = time.monotonic() + timeout
    while not condition():
        if server.poll() is not None:
            raise RuntimeError(f"fixture exited with status {server.returncode}")
        if time.monotonic() >= deadline:
            raise TimeoutError("fixture did not reach the expected state")
        time.sleep(0.002)


def request(conn, path, keep_alive=False):
    conn.request("GET", path, headers={"Connection": "keep-alive" if keep_alive else "close"})
    response = conn.getresponse()
    return response.status, response.read()


def read_workload(server, port, fake_token, public_bodies, held):
    attempts = []
    for _ in range(SESSIONS):
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=1)
        try:
            status, body = request(conn, FIXTURE, keep_alive=True)
            attempts.append({"status": status, "fake": body == fake_token, "leak": MARKER in body})
            if status == 200:
                held.append(conn)
        except (OSError, http.client.HTTPException) as error:
            attempts.append({"status": 0, "fake": False, "leak": False, "error": str(error)})
        finally:
            if conn not in held:
                conn.close()

    first_ns, first_cpu, first_rss = snapshot(server.pid)
    rss_samples = [first_rss]
    probes = []
    for index in range(PROBE_PAIRS):
        deadline = first_ns / 1e9 + INTERVAL * (index + 1)
        for path in PROBES:
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=1)
            start = time.perf_counter_ns()
            probe = {"path": path}
            try:
                status, body = request(conn, path)
                elapsed = time.perf_counter_ns() - start
                probe.update(status=status, correct=status == 200 and body == public_bodies[path],
                             leak=MARKER in body)
            except (OSError, http.client.HTTPException) as error:
                elapsed = time.perf_counter_ns() - start
                probe.update(status=0, correct=False, leak=False, error=str(error))
            finally:
                conn.close()
            probe["ms"] = elapsed / 1e6
            probes.append(probe)
        time.sleep(max(0, deadline - time.monotonic()))
        last_ns, last_cpu, rss = snapshot(server.pid)
        rss_samples.append(rss)

    same_processes = first_cpu.keys() == last_cpu.keys()
    cpu = None
    if same_processes:
        delta = sum(last_cpu[pid] - first_cpu[pid] for pid in first_cpu)
        cpu = 100 * delta / (last_ns - first_ns)
    return attempts, probes, len(first_cpu) - 1, cpu, rss_samples


def run_trial(phase, number, cap, log_path, fake_token, public_bodies):
    with socket.socket() as reservation:
        reservation.bind(("127.0.0.1", 0))
        port = reservation.getsockname()[1]
    command = [str(BINARY), "--mode", "honeypatch", "--bind", "127.0.0.1",
               "--port", str(port), "--max-decoys", str(cap), "--root", "www"]
    held = []
    log_path.parent.mkdir(parents=True, exist_ok=True)
    with log_path.open("w") as log_file:
        log_file.write(f"# phase={phase} trial={number} cap={cap}\n# {shlex.join(command)}\n")
        log_file.flush()
        server = subprocess.Popen(command, cwd=ROOT, stdout=subprocess.DEVNULL,
                                  stderr=log_file, start_new_session=True)
        try:
            wait_until(server, lambda: f"listening on 127.0.0.1:{port}" in log_path.read_text())
            try:
                attempts, probes, alive, cpu, rss = read_workload(server, port, fake_token,
                                                                  public_bodies, held)
            finally:
                for conn in held:
                    conn.close()
                children = Path(f"/proc/{server.pid}/task/{server.pid}/children")
                wait_until(server, lambda: not children.read_text().strip())
        except BaseException:
            try:
                os.killpg(server.pid, signal.SIGTERM)
            except ProcessLookupError:
                pass
            raise
        finally:
            server.terminate()
            server.wait(timeout=3)

    log = log_path.read_text()
    def log_ids(label):
        return {int(conn_id) for conn_id in re.findall(r"\[FORK\] conn=(\d+) " + label, log)}

    started = log_ids("decoy child started")
    handed_off = log_ids("handed off to decoy")
    limited = log_ids("decoy limit reached")
    live = peak = 0
    for line in log.splitlines():
        if "handed off to decoy pid=" in line:
            live += 1
            peak = max(peak, live)
        elif " ended: " in line and "[FORK]" in line:
            live -= 1
    processed = sum(a["status"] == 200 and a["fake"] and i in started & handed_off
                    for i, a in enumerate(attempts, 1))
    limit_403 = sum(a["status"] == 403 and i in limited for i, a in enumerate(attempts, 1))
    leaks = sum(a["leak"] for a in attempts + probes)
    return dict(phase=phase, trial=number, cap=cap, fixture_requests=SESSIONS,
                decoy_responses=processed, limit_403=limit_403, other_fixture=SESSIONS-processed-limit_403,
                created=len(handed_off), ended=log.count(" ended: "), peak_alive=peak,
                alive_at_probes=alive, leak_responses=leaks,
                probe_successes=sum(p["correct"] for p in probes), cpu_pct=cpu,
                mean_rss_mib=statistics.mean(rss), fork_errors=log.count(" fork failed: "),
                log_file=str(log_path.with_suffix(".log.gz").relative_to(log_path.parents[1])),
                attempts=attempts, probes=probes, rss_samples_mib=rss)


def distribution(values):
    if not values:
        return dict(n=0)
    quartiles = statistics.quantiles(values, n=4, method="inclusive") if len(values) > 1 else values * 3
    return dict(n=len(values), median=statistics.median(values), mean=statistics.mean(values),
                stdev=statistics.stdev(values) if len(values) > 1 else None,
                q1=quartiles[0], q3=quartiles[2], iqr=quartiles[2]-quartiles[0])


def summarize(rows, caps):
    summaries = []
    for cap in caps:
        group = [row for row in rows if row["phase"] == "measurement" and row["cap"] == cap]
        if not group:
            continue
        entry = {"cap": cap, "trials": len(group)}
        for key in ("fixture_requests", "decoy_responses", "limit_403", "other_fixture",
                    "leak_responses", "probe_successes", "fork_errors"):
            entry[key] = sum(row[key] for row in group)
        entry["no_leak_trials"] = sum(row["leak_responses"] == 0 for row in group)
        entry["decoy_rate_pct"] = 100 * entry["decoy_responses"] / entry["fixture_requests"]
        for key in ("created", "ended", "peak_alive", "alive_at_probes", "cpu_pct", "mean_rss_mib"):
            entry[key] = distribution([row[key] for row in group if row[key] is not None])
        for path in PROBES:
            # One median per trial gives each repetition equal weight.
            trial_medians = []
            for row in group:
                samples = [p["ms"] for p in row["probes"] if p["path"] == path and p["correct"]]
                if samples:
                    trial_medians.append(statistics.median(samples))
            entry[path] = distribution(trial_medians)
        summaries.append(entry)
    return summaries


def metadata(args, caps):
    build_dir = ROOT / BINARY.parent
    compile_db = json.loads((build_dir / "compile_commands.json").read_text())
    compiler = shlex.split(compile_db[0]["command"])[0]
    tracked = subprocess.check_output(["git", "diff", "--binary", "HEAD"], cwd=ROOT)
    return {
        "utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "command": shlex.join(["python3", *sys.argv]),
        "os": platform.freedesktop_os_release()["PRETTY_NAME"],
        "kernel": platform.release(), "machine": platform.machine(),
        "compiler": run_text(compiler, "--version").splitlines()[0],
        "python": platform.python_version(), "cmake": run_text("cmake", "--version").splitlines()[0],
        "build": "cmake -S . -B build/week14 -DCMAKE_BUILD_TYPE=Release "
                 "'-DCMAKE_CXX_FLAGS_RELEASE=-O2 -DNDEBUG' -DHP_BUILD_DECOY_CAP_EXPERIMENT=ON",
        "compiler_flags": [arg for arg in shlex.split(compile_db[0]["command"])
                           if arg.startswith(("-O", "-std=", "-D", "-W"))],
        "base_commit": run_text("git", "rev-parse", "HEAD"),
        "tracked_diff_sha256": hashlib.sha256(tracked).hexdigest(),
        "script_sha256": sha256(ROOT / "experiments/exp_decoy_cap.py"),
        "binary_sha256": sha256(ROOT / BINARY),
        "caps": caps, "warmup": 0 if args.pilot else args.warmup,
        "repeat": 1 if args.pilot else args.repeat,
        "pilot": args.pilot, "seed": SEED, "fixture_requests_per_trial": SESSIONS,
        "normal_paths": PROBES, "probe_pairs_per_trial": PROBE_PAIRS, "pair_interval_s": INTERVAL,
        "bind": "127.0.0.1", "idle_timeout_s": 10, "decoy_lifetime_s": 120,
        "exclusion": "No completed measurement trial excluded. Latency uses correct responses only; "
                     "failures are counted. CPU is missing if endpoint process sets differ.",
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cap", type=int, choices=CAPS, action="append",
                        help="repeat to select several caps (default: all)")
    parser.add_argument("--repeat", type=int, default=30)
    parser.add_argument("--warmup", type=int, default=3)
    parser.add_argument("--pilot", action="store_true", help="one pilot trial each at 1, 16 and 32")
    parser.add_argument("--out", type=Path, required=True, help="new directory for logs and tables")
    args = parser.parse_args()
    if args.repeat < 1 or args.warmup < 0:
        parser.error("--repeat must be positive and --warmup nonnegative")
    caps = sorted(set(args.cap or ((1, 16, 32) if args.pilot else CAPS)))
    args.out.mkdir(parents=True, exist_ok=False)
    (args.out / "environment.json").write_text(json.dumps(metadata(args, caps), indent=2) + "\n")
    public_bodies = {PROBES[0]: (ROOT / "www/public/index.html").read_bytes(),
                     PROBES[1]: (ROOT / "www/files/readme.txt").read_bytes()}
    honey_data = (ROOT / "www/decoy/honey_data.txt").read_bytes()
    token = re.search(rb"\[admin_token\]\r?\n([^\r\n]+)", honey_data)
    if not token:
        raise ValueError("fixture requires an [admin_token] value")
    fake_token = token.group(1) + b"\n"
    rng = random.Random(SEED)
    phases = [("pilot", 1)] if args.pilot else [("warmup", args.warmup), ("measurement", args.repeat)]
    rows = []
    with (args.out / "trials.jsonl").open("w") as raw, (args.out / "trials.csv").open("w") as table:
        writer = None
        for phase, count in phases:
            for number in range(1, count + 1):
                order = rng.sample(caps, len(caps))
                for cap in order:
                    log_path = args.out / "logs" / f"{phase}-{number:02d}-cap{cap:02d}.log"
                    row = run_trial(phase, number, cap, log_path, fake_token, public_bodies)
                    with gzip.open(log_path.with_suffix(".log.gz"), "wb") as compressed:
                        compressed.write(log_path.read_bytes())
                    log_path.unlink()
                    raw.write(json.dumps(row) + "\n")
                    raw.flush()
                    scalar = {k: v for k, v in row.items() if not isinstance(v, list)}
                    if writer is None:
                        writer = csv.DictWriter(table, fieldnames=scalar)
                        writer.writeheader()
                    writer.writerow(scalar)
                    table.flush()
                    rows.append(row)
                print(f"{phase} {number}/{count}", flush=True)
    (args.out / "summary.json").write_text(json.dumps(summarize(rows, caps), indent=2) + "\n")


if __name__ == "__main__":
    main()
