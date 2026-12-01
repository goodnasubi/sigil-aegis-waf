#!/usr/bin/env python3
"""
scripts/run_long_fuzz.py - Aegis WAF Stage 4 長時間ファジング実行スクリプト (Issue #9, ADR 0068 決定 7)
5つの対象について評価器 (Evaluator) とネイティブ (Native) の両方で指定秒数（既定 3605 秒 ≒ 1 時間超）実行し、
実行回数・所要時間・クラッシュ／ハング／性質違反の有無を記録・集計する。
"""

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import Optional

ARGUS_REPO_URL = "https://github.com/goodnasubi/sigil-argus-observe.git"
ARGUS_PINNED_SHA = "113aeed4932d841d752d752e77dc767ed6b4c886"
DEFAULT_TIMEOUT_GRACE_SECS = 300.0
KILL_GRACE_SECS = 10.0

TARGETS = [
    {"id": 0, "name": "ポリシー JSON", "slug": "policy_json"},
    {"id": 1, "name": "CIDR 表", "slug": "cidr_table"},
    {"id": 2, "name": "経路表", "slug": "route_table"},
    {"id": 3, "name": "PROXY v2", "slug": "proxy_v2"},
    {"id": 4, "name": "HTTP 解析と検査の経路", "slug": "http_inspect"},
]


def read_pinned_argus_sha(repo_root: Path) -> str:
    check_sh = repo_root / "scripts" / "check.sh"
    if check_sh.exists():
        try:
            text = check_sh.read_text(encoding="utf-8", errors="replace")
            match = re.search(r"^argus_sha=([0-9a-fA-F]{40})\s*$", text, re.MULTILINE)
            if match:
                return match.group(1)
        except OSError:
            pass
    return ARGUS_PINNED_SHA


def _resolve_argus_candidate(candidate: Path) -> Optional[Path]:
    if candidate.is_file():
        return candidate
    if candidate.is_dir():
        module_file = candidate / "argus_observe.sigil"
        if module_file.is_file():
            return module_file
    return None


def fetch_pinned_argus(repo_root: Path, work_dir: Path) -> Path:
    argus_sha = read_pinned_argus_sha(repo_root)
    argus_dir = work_dir / "deps" / f"argus-{argus_sha}"
    module_file = argus_dir / "argus_observe.sigil"

    if module_file.is_file():
        head_res = subprocess.run(
            ["git", "-C", str(argus_dir), "rev-parse", "HEAD"],
            capture_output=True,
            text=True,
        )
        status_res = subprocess.run(
            ["git", "-C", str(argus_dir), "status", "--porcelain", "--untracked-files=all"],
            capture_output=True,
            text=True,
        )
        if head_res.returncode == 0 and head_res.stdout.strip() == argus_sha and status_res.returncode == 0 and not status_res.stdout.strip():
            return module_file

    if argus_dir.exists():
        shutil.rmtree(argus_dir)
    argus_dir.parent.mkdir(parents=True, exist_ok=True)

    subprocess.run(["git", "init", "-q", str(argus_dir)], check=True)
    subprocess.run(
        ["git", "-C", str(argus_dir), "fetch", "--no-tags", "--depth=1", ARGUS_REPO_URL, argus_sha],
        check=True,
    )
    subprocess.run(["git", "-C", str(argus_dir), "checkout", "--detach", "FETCH_HEAD"], check=True)

    head_sha = subprocess.check_output(["git", "-C", str(argus_dir), "rev-parse", "HEAD"], text=True).strip()
    if head_sha != argus_sha:
        raise RuntimeError(f"Pinned Argus SHA mismatch: expected {argus_sha}, got {head_sha}")
    status_out = subprocess.check_output(
        ["git", "-C", str(argus_dir), "status", "--porcelain", "--untracked-files=all"],
        text=True,
    ).strip()
    if status_out:
        raise RuntimeError(f"Pinned Argus checkout is not clean: {argus_dir}")
    if not module_file.is_file():
        raise FileNotFoundError(f"Pinned Argus module missing after fetch: {module_file}")
    return module_file


def resolve_argus_observe(repo_root: Path, work_dir: Path, argus_path: Optional[Path] = None) -> Path:
    explicit_raw = str(argus_path) if argus_path is not None else (
        os.environ.get("ARGUS_OBSERVE_PATH") or os.environ.get("SIGIL_ARGUS_OBSERVE_DIR")
    )
    if explicit_raw:
        resolved = _resolve_argus_candidate(Path(explicit_raw).expanduser())
        if resolved is None:
            raise FileNotFoundError(
                f"Specified Argus dependency path does not contain argus_observe.sigil: {explicit_raw}"
            )
        return resolved

    sibling = _resolve_argus_candidate(repo_root.parent / "sigil-argus-observe")
    if sibling is not None:
        return sibling

    try:
        return fetch_pinned_argus(repo_root, work_dir)
    except Exception as ex:
        raise RuntimeError(
            "Failed to resolve argus_observe.sigil. Provide --argus-path or set "
            f"ARGUS_OBSERVE_PATH / SIGIL_ARGUS_OBSERVE_DIR, or ensure git can fetch {ARGUS_REPO_URL}: {ex}"
        ) from ex


def prepare_root(repo_root: Path, work_dir: Path, sigil_root: Path, argus_path: Optional[Path] = None) -> Path:
    fuzz_root = work_dir / "fuzz_root"
    fuzz_root.mkdir(parents=True, exist_ok=True)
    for sigil_file in (repo_root / "sigil").glob("*.sigil"):
        shutil.copy(sigil_file, fuzz_root / sigil_file.name)
    shutil.copy(repo_root / "Sigil.toml", fuzz_root / "Sigil.toml")

    argus_module = resolve_argus_observe(repo_root, work_dir, argus_path=argus_path)
    shutil.copy(argus_module, fuzz_root / "argus_observe.sigil")
    return fuzz_root


def parse_output(output: str):
    lines = output.strip().splitlines()
    iterations = 0
    elapsed_ns = 0
    success = False
    violation = False
    for i, line in enumerate(lines):
        line = line.strip()
        if line == "ERROR_VIOLATION":
            violation = True
        if line == "FINISH_SUCCESS" and i + 2 < len(lines):
            try:
                iterations = int(lines[i + 1].strip())
                elapsed_ns = int(lines[i + 2].strip())
                success = True
            except ValueError:
                pass
    return success, iterations, elapsed_ns, violation


def terminate_and_reap(proc: subprocess.Popen, kill_grace: float = KILL_GRACE_SECS) -> int:
    if proc.poll() is None:
        try:
            proc.terminate()
        except ProcessLookupError:
            pass
        try:
            proc.wait(timeout=kill_grace)
        except subprocess.TimeoutExpired:
            try:
                proc.kill()
            except ProcessLookupError:
                pass
            proc.wait()
    else:
        proc.wait()
    return proc.returncode


def build_mode_result(
    mode: str,
    returncode: int,
    parsed_success: bool,
    iterations: int,
    elapsed_ns: int,
    wall_elapsed: float,
    seed: int,
    timed_out: bool,
    violation: bool,
) -> dict:
    hangs = 1 if timed_out else 0
    violations = 1 if violation else 0
    crashes = 0 if (timed_out or violation) else (1 if (returncode != 0 or not parsed_success) else 0)
    success = parsed_success and returncode == 0 and not timed_out and not violation
    return {
        "mode": mode,
        "returncode": returncode,
        "success": success,
        "iterations": iterations,
        "elapsed_seconds": elapsed_ns / 1e9 if elapsed_ns > 0 else wall_elapsed,
        "wall_time_seconds": wall_elapsed,
        "crashes": crashes,
        "hangs": hangs,
        "violations": violations,
        "timed_out": timed_out,
        "seed": seed,
    }


def format_progress_comment(result: dict) -> str:
    target_name = result["target_name"]
    target_id = result["target_id"]
    e = result["evaluator"]
    n = result["native"]
    total_iters = e["iterations"] + n["iterations"]
    total_crashes = e.get("crashes", 0) + n.get("crashes", 0)
    total_hangs = e.get("hangs", 0) + n.get("hangs", 0)
    total_violations = e.get("violations", 0) + n.get("violations", 0)
    passed = (
        bool(result.get("success", False))
        and bool(e.get("success", False))
        and bool(n.get("success", False))
        and total_crashes == 0
        and total_hangs == 0
        and total_violations == 0
    )
    heading_status = "完了" if passed else "失敗"
    verdict = "**合格**" if passed else "**不合格**"

    failure_detail = ""
    if not passed:
        failure_detail = (
            f"- **詳細**:\n"
            f"  - 評価器: success={e.get('success')}, code={e.get('returncode')}, "
            f"crashes={e.get('crashes', 0)}, hangs={e.get('hangs', 0)}, violations={e.get('violations', 0)}\n"
            f"  - ネイティブ: success={n.get('success')}, code={n.get('returncode')}, "
            f"crashes={n.get('crashes', 0)}, hangs={n.get('hangs', 0)}, violations={n.get('violations', 0)}\n"
        )

    return f"""## 進捗報告: 対象 {target_id}（{target_name}）の長時間ファジング{heading_status}

- **対象**: {target_name}（Target {target_id}）
- **所要時間**:
  - 評価器: {e['elapsed_seconds']:.2f} 秒
  - ネイティブ: {n['elapsed_seconds']:.2f} 秒
  - 壁時計時間: {result['wall_time_seconds']:.2f} 秒
- **実行回数**:
  - 評価器: {e['iterations']:,} 回
  - ネイティブ: {n['iterations']:,} 回
  - 合計: {total_iters:,} 回
- **初期シード**: 評価器 {e['seed']} / ネイティブ {n['seed']}（実行中 10,000 回ごとにシード自動更新）
- **クラッシュ**: {total_crashes} 件
- **ハング**: {total_hangs} 件
- **性質違反**: {total_violations} 件
{failure_detail}- **判定**: {verdict}
"""


def post_progress_comment(result: dict, issue_num: int = 9, repo: str = "goodnasubi/sigil-aegis-waf"):
    body = format_progress_comment(result)
    try:
        subprocess.run(["gh", "issue", "comment", str(issue_num), "--repo", repo, "--body", body], check=True)
        print(f"Posted progress comment for Target {result['target_id']} to Issue #{issue_num}", flush=True)
    except Exception as ex:
        print(f"Failed to post comment to Issue #{issue_num}: {ex}", file=sys.stderr, flush=True)


def run_target(
    target_id: int,
    duration_secs: int,
    repo_root: Path,
    sigil_bin: Path,
    work_dir: Path,
    seeds=(20261128, 20261129),
    post_comment: bool = True,
    timeout_grace: float = DEFAULT_TIMEOUT_GRACE_SECS,
    argus_path: Optional[Path] = None,
):
    target_info = TARGETS[target_id]
    target_name = target_info["name"]
    print(f"==================================================", flush=True)
    print(f"Starting long fuzzing for Target {target_id}: {target_name}", flush=True)
    print(
        f"Target duration: {duration_secs}s (timeout grace: {timeout_grace:.1f}s, "
        f"Evaluator seed: {seeds[0]}, Native seed: {seeds[1]})",
        flush=True,
    )
    print(f"Start time: {time.strftime('%Y-%m-%d %H:%M:%S %Z')}", flush=True)

    fuzz_root = prepare_root(repo_root, work_dir, sigil_bin.parent.parent, argus_path=argus_path)

    # 1. Build native binary
    native_bin = work_dir / f"fuzz_native_{target_id}"
    print(f"Compiling native binary: {native_bin} ...", flush=True)
    build_cmd = [
        str(sigil_bin),
        "build",
        "--root", str(fuzz_root),
        str(fuzz_root / "stage4_fuzz_test.sigil"),
        "run_target_timed",
        "-o", str(native_bin)
    ]
    t0_build = time.monotonic()
    res_build = subprocess.run(build_cmd, capture_output=True, text=True)
    if res_build.returncode != 0:
        print(f"Compilation error: {res_build.stderr}", file=sys.stderr)
        sys.exit(1)
    print(f"Compiled in {time.monotonic() - t0_build:.2f}s", flush=True)

    # 2. Run Evaluator and Native in parallel
    eval_log_path = work_dir / f"target_{target_id}_evaluator.log"
    native_log_path = work_dir / f"target_{target_id}_native.log"

    eval_cmd = [
        str(sigil_bin),
        "run",
        "--root", str(fuzz_root),
        str(fuzz_root / "stage4_fuzz_test.sigil"),
        "run_target_timed",
        str(target_id),
        str(seeds[0]),
        str(duration_secs)
    ]
    native_cmd = [
        str(native_bin),
        str(target_id),
        str(seeds[1]),
        str(duration_secs)
    ]

    print(f"Spawning Evaluator and Native processes concurrently...", flush=True)
    t_start = time.time()
    t_start_mono = time.monotonic()
    deadline = t_start_mono + duration_secs + max(0.0, timeout_grace)
    eval_timed_out = False
    native_timed_out = False

    with open(eval_log_path, "w") as f_eval, open(native_log_path, "w") as f_native:
        p_eval = subprocess.Popen(eval_cmd, stdout=f_eval, stderr=subprocess.STDOUT)
        p_native = subprocess.Popen(native_cmd, stdout=f_native, stderr=subprocess.STDOUT)

        try:
            # Monitor processes with parent-enforced deadline
            last_log = t_start_mono
            while True:
                eval_done = p_eval.poll() is not None
                native_done = p_native.poll() is not None
                if eval_done and native_done:
                    break

                now_mono = time.monotonic()
                if now_mono >= deadline:
                    elapsed = now_mono - t_start_mono
                    if p_eval.poll() is None:
                        eval_timed_out = True
                        print(
                            f"[{elapsed:6.1f}s] Target {target_id} ({target_name}) Evaluator exceeded "
                            f"external deadline ({duration_secs + timeout_grace:.1f}s); terminating as hang.",
                            file=sys.stderr,
                            flush=True,
                        )
                        terminate_and_reap(p_eval)
                    if p_native.poll() is None:
                        native_timed_out = True
                        print(
                            f"[{elapsed:6.1f}s] Target {target_id} ({target_name}) Native exceeded "
                            f"external deadline ({duration_secs + timeout_grace:.1f}s); terminating as hang.",
                            file=sys.stderr,
                            flush=True,
                        )
                        terminate_and_reap(p_native)
                    break

                sleep_secs = min(5.0, max(0.05, deadline - now_mono))
                time.sleep(sleep_secs)
                now_mono = time.monotonic()
                if now_mono - last_log >= 30:
                    elapsed = now_mono - t_start_mono
                    eval_alive = "RUNNING" if p_eval.poll() is None else f"EXITED({p_eval.returncode})"
                    native_alive = "RUNNING" if p_native.poll() is None else f"EXITED({p_native.returncode})"
                    print(
                        f"[{elapsed:6.1f}s / {duration_secs}s] Target {target_id} ({target_name}) | "
                        f"Evaluator: {eval_alive} | Native: {native_alive}",
                        flush=True,
                    )
                    last_log = now_mono
        finally:
            terminate_and_reap(p_eval)
            terminate_and_reap(p_native)

    t_end = time.time()
    total_elapsed = time.monotonic() - t_start_mono
    print(f"Processes completed in {total_elapsed:.2f}s. Analyzing results...", flush=True)

    eval_output = eval_log_path.read_text(encoding="utf-8", errors="replace")
    native_output = native_log_path.read_text(encoding="utf-8", errors="replace")

    eval_parsed_ok, eval_iters, eval_ns, eval_violation = parse_output(eval_output)
    native_parsed_ok, native_iters, native_ns, native_violation = parse_output(native_output)

    eval_result = build_mode_result(
        mode="evaluator",
        returncode=p_eval.returncode,
        parsed_success=eval_parsed_ok,
        iterations=eval_iters,
        elapsed_ns=eval_ns,
        wall_elapsed=total_elapsed,
        seed=seeds[0],
        timed_out=eval_timed_out,
        violation=eval_violation,
    )
    native_result = build_mode_result(
        mode="native",
        returncode=p_native.returncode,
        parsed_success=native_parsed_ok,
        iterations=native_iters,
        elapsed_ns=native_ns,
        wall_elapsed=total_elapsed,
        seed=seeds[1],
        timed_out=native_timed_out,
        violation=native_violation,
    )

    result = {
        "target_id": target_id,
        "target_name": target_name,
        "slug": target_info["slug"],
        "success": eval_result["success"] and native_result["success"],
        "evaluator": eval_result,
        "native": native_result,
        "start_time": time.strftime('%Y-%m-%d %H:%M:%S %Z', time.localtime(t_start)),
        "end_time": time.strftime('%Y-%m-%d %H:%M:%S %Z', time.localtime(t_end)),
        "wall_time_seconds": total_elapsed,
    }

    print(f"Target {target_id} ({target_name}) Results:")
    print(
        f"  Evaluator: {eval_iters:,} iterations in {eval_result['elapsed_seconds']:.2f}s "
        f"(code={p_eval.returncode}, success={eval_result['success']}, "
        f"crashes={eval_result['crashes']}, hangs={eval_result['hangs']}, violations={eval_result['violations']})"
    )
    print(
        f"  Native:    {native_iters:,} iterations in {native_result['elapsed_seconds']:.2f}s "
        f"(code={p_native.returncode}, success={native_result['success']}, "
        f"crashes={native_result['crashes']}, hangs={native_result['hangs']}, violations={native_result['violations']})"
    )
    print(f"==================================================\n", flush=True)

    if post_comment:
        post_progress_comment(result)

    return result


def main():
    parser = argparse.ArgumentParser(description="Aegis WAF Stage 4 Long Fuzzing Runner")
    parser.add_argument("--targets", nargs="*", type=int, default=[0, 1, 2, 3, 4], help="Target IDs to run (0..4)")
    parser.add_argument("--duration", type=int, default=3605, help="Duration in seconds per target (default 3605)")
    parser.add_argument(
        "--timeout-grace",
        type=float,
        default=DEFAULT_TIMEOUT_GRACE_SECS,
        help="Additional grace period in seconds before terminating hung fuzz processes (default 300)",
    )
    parser.add_argument("--sigil-bin", type=str, default="/home/antigravity/sigil-1a4bf/target/release/sigil")
    parser.add_argument(
        "--argus-path",
        type=str,
        default=None,
        help="Path to argus_observe.sigil or directory containing it (overrides env/auto-fetch)",
    )
    parser.add_argument("--work-dir", type=str, default="/tmp/aegis_fuzz_run")
    parser.add_argument("--results-json", type=str, default="docs/records/long_fuzz_results.json")
    parser.add_argument("--no-comment", action="store_true", help="Do not post comments to GitHub issue")
    args = parser.parse_args()

    repo_root = Path(__file__).resolve().parent.parent
    work_dir = Path(args.work_dir)
    work_dir.mkdir(parents=True, exist_ok=True)
    sigil_bin = Path(args.sigil_bin)
    argus_path = Path(args.argus_path) if args.argus_path else None

    results_path = repo_root / args.results_json
    results_path.parent.mkdir(parents=True, exist_ok=True)

    all_results = {}
    if results_path.exists():
        try:
            with open(results_path, "r", encoding="utf-8") as f:
                prev = json.load(f)
                if isinstance(prev, list):
                    for item in prev:
                        if isinstance(item, dict) and "target_id" in item:
                            all_results[int(item["target_id"])] = item
                elif isinstance(prev, dict):
                    for k, item in prev.items():
                        if isinstance(item, dict) and "target_id" in item:
                            all_results[int(item["target_id"])] = item
                        elif isinstance(item, dict):
                            all_results[int(k)] = item
        except Exception:
            all_results = {}

    target_seeds = [
        (20261128, 20261129),
        (20261130, 20261201),
        (20261202, 20261203),
        (20261204, 20261205),
        (20261206, 20261207),
    ]

    failed_targets = []
    for t_id in args.targets:
        res = run_target(
            t_id,
            args.duration,
            repo_root,
            sigil_bin,
            work_dir,
            target_seeds[t_id % len(target_seeds)],
            post_comment=not args.no_comment,
            timeout_grace=args.timeout_grace,
            argus_path=argus_path,
        )
        all_results[t_id] = res
        if not res["success"]:
            failed_targets.append(t_id)

        # Save cumulative results
        results_list = [all_results[k] for k in sorted(all_results.keys())]
        with open(results_path, "w", encoding="utf-8") as f:
            json.dump(results_list, f, indent=2, ensure_ascii=False)

    if failed_targets:
        print(
            f"Fuzzing failed for target(s): {', '.join(str(t) for t in failed_targets)}",
            file=sys.stderr,
            flush=True,
        )
        sys.exit(1)

    print("All requested fuzzing runs completed successfully!")


if __name__ == "__main__":
    main()
