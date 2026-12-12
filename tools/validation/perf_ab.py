#!/usr/bin/env python3
"""Formal interleaved A/B performance driver (baseline tree vs candidate tree).

Cell union (this driver + existing runners; one driver does NOT implement the
whole matrix): this driver owns the per-event production cells (pretool_safe,
posttool_active, user_prompt_active, precompact_active, session_start_resume,
subagent_start, subagent_events, session_end, lifecycle_matched 100-event matched cell,
memory_stop) and delegates the Stop S1 wall-clock cell to each tree's own
tools/validation/benchmark_stop.py runner (each runtime is judged by its own
oracle). Memory uses an in-process tracemalloc cell.

Guarantees (R2): predeclared attempt counts with a recorded interleaved
order; raw per-attempt rows with input/driver/source/runtime identities;
timeouts, child failures and semantic assertion failures retained without
replacement and excluded from success-conditioned latency statistics; the
exact configured Hook wrapper from hooks/hooks.json (or an explicit override
for negative tests, which can never be formal); nearest-rank percentiles via
ceil(n*p/100)-1; incremental result persistence after every started attempt
with partial output preserved and existing results never overwritten; exit
status nonzero when any attempt fails, times out, or violates its semantic
oracle; baseline identity computed with the same versioned hasher, recorded
as unavailable otherwise (formal refuses unavailable identities).
"""
from __future__ import annotations

import argparse
import ast
import contextlib
import datetime as dt
import hashlib
import json
import math
import os
import re
import shutil
import stat
import statistics
import subprocess
import sys
import tempfile
import time
import tracemalloc
from pathlib import Path

# Suppress writes before importing the repository's own process wrapper.
if __name__ == "__main__":
    sys.dont_write_bytecode = True

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))
from scripts import cg_process_tree as process_tree  # noqa: E402
from scripts.cg_process_tree import OwnedProcess  # noqa: E402

DEFAULT_EVENT_TIMEOUT = 10.0
LIFECYCLE_PAIRS = 50  # planned 100-event matched cell


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()



def inspect_windows_shell(path: Path) -> dict:
    """Bind the explicit native PowerShell executable and its actual version."""
    if sys.platform != "win32":
        raise ValueError("--windows-shell is supported only on Windows")
    if not path.is_absolute() or path.suffix.lower() != ".exe" or path.is_symlink() or not path.is_file():
        raise ValueError("Windows shell must be an absolute regular .exe")
    shell = path.resolve(strict=True)

    def file_hash() -> str:
        digest = hashlib.sha256()
        with shell.open("rb") as stream:
            for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                digest.update(chunk)
        return digest.hexdigest()

    before = file_hash()
    try:
        completed = subprocess.run(
            [str(shell), "-NoProfile", "-Command", "$PSVersionTable.PSVersion.ToString()"],
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            timeout=30, check=False)
        version = completed.stdout.decode("utf-8-sig").strip()
    except (OSError, subprocess.TimeoutExpired, UnicodeError) as exc:
        raise ValueError("Windows shell version probe failed") from exc
    if (completed.returncode != 0 or not re.fullmatch(r"[0-9]+(?:\.[0-9]+){1,3}(?:[-+][A-Za-z0-9.-]+)?", version)
            or file_hash() != before):
        raise ValueError("Windows shell version or file identity is invalid")
    return {"path": str(shell), "version": version, "sha256": before}


def preflight_windows_wrappers(shell: dict, wrappers: dict[str, str]) -> dict[str, str]:
    """Parse the exact production commandWindows for each measured tree."""
    script = ("$tokens=$null; $errors=$null; "
              "[void][System.Management.Automation.Language.Parser]::ParseInput("
              "$env:CG_PERF_WRAPPER_INPUT,[ref]$tokens,[ref]$errors); "
              "if ($errors.Count -ne 0) { exit 2 }; [Console]::Out.Write('CG-PARSE-OK')")
    result = {}
    for side, wrapper in wrappers.items():
        env = dict(os.environ, CG_PERF_WRAPPER_INPUT=wrapper)
        try:
            completed = subprocess.run([shell["path"], "-NoProfile", "-Command", script],
                                       stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                       stderr=subprocess.PIPE, env=env, timeout=30, check=False)
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise ValueError("Windows production wrapper parse probe failed") from exc
        if completed.returncode != 0 or completed.stdout != b"CG-PARSE-OK":
            raise ValueError("Windows production wrapper parse probe failed")
        result[side] = sha256_bytes(wrapper.encode("utf-8"))
    return result

def load_wrapper(tree: Path, event: str) -> str:
    hooks = json.loads((tree / "hooks" / "hooks.json").read_text(encoding="utf-8"))
    entry = hooks["hooks"][event][0]["hooks"][0]
    return entry["commandWindows"] if sys.platform == "win32" else entry["command"]


def tree_digest(tree: Path, hasher_module) -> str:
    try:
        return str(hasher_module.runtime_tree_digest(tree))
    except Exception:  # noqa: BLE001 - recorded as unavailable, never substituted
        return "unavailable"


def load_hasher(tree: Path):
    """Load ONE explicitly versioned hasher (the candidate's) used for both
    trees, so baseline and candidate digests are comparable."""
    import importlib.util

    spec = importlib.util.spec_from_file_location(
        "perf_acceptance_identity",
        tree / "tools" / "validation" / "acceptance_identity.py")
    if not spec or not spec.loader:
        return None
    try:
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
    except (OSError, ImportError):
        return None
    return module


def source_identities(tree: Path) -> dict:
    identities = {}
    for rel in ("scripts/context_guard.py", "scripts/cg_hook.py",
                "scripts/run_context_guard.sh", "scripts/run-context-guard.ps1",
                "hooks/hooks.json", "tools/validation/stop_performance_fixture.py",
                "tools/validation/benchmark_stop.py",
                "tools/validation/acceptance_identity.py"):
        path = tree / rel
        identities[rel] = sha256_bytes(path.read_bytes()) if path.is_file() else "absent"
    return identities


def nearest_rank(values, percentile: float):
    """Nearest-rank percentile on a pre-sorted list: ceil(n*p/100)-1."""
    if not values:
        return None
    index = max(0, math.ceil(len(values) * percentile / 100) - 1)
    return values[min(index, len(values) - 1)]


def classify_outcome(elapsed: float, returncode: int | None, error: str | None,
                     timeout: float) -> str:
    if error is not None:
        return "timeout" if error.startswith("TimeoutExpired") else "driver_error"
    if elapsed > timeout:
        return "timeout"
    if returncode != 0:
        return "failed"
    return "completed"


def observe_natural_completion(owned) -> dict:
    """Read BEFORE close: terminating a survivor never proves natural success."""
    if owned.process.poll() is None:
        return {"no_running_members": False, "error": "leader_still_running"}
    if owned.job is not None:
        import ctypes
        accounting = owned.accounting_type()
        if not owned.api.QueryInformationJobObject(
                owned.job, 1, ctypes.byref(accounting), ctypes.sizeof(accounting), None):
            return {"no_running_members": False, "error": "job_query_denied"}
        return {"no_running_members": accounting.ActiveProcesses == 0,
                "active_processes": accounting.ActiveProcesses}
    try:
        os.killpg(owned.process.pid, 0)
    except ProcessLookupError:
        return {"no_running_members": True}
    except OSError as exc:
        return {"no_running_members": False, "error": type(exc).__name__}
    if sys.platform == "darwin":
        return {"no_running_members": process_tree._darwin_group_no_running_members(
            owned.process.pid)}
    return {"no_running_members": False, "error": "process_group_state_unknown"}


def observe_natural_until_deadline(owned, deadline: float, record: dict, *,
                                   observe=None, clock=None) -> bool:
    """Retry only a known active Job count, inside the original event budget."""
    observe = observe_natural_completion if observe is None else observe
    clock = time.perf_counter if clock is None else clock
    record.clear()
    record.update(no_running_members=False, proof_within_deadline=False)
    started = clock()
    first, last, count = None, None, 0
    try:
        while True:
            if clock() > deadline:
                record["deadline_exhausted"] = True
                break
            observation = observe(owned)
            count += 1
            first = first if first is not None else dict(observation)
            last = dict(observation)
            record.clear()
            record.update(observation)
            observed_at = clock()
            record["proof_within_deadline"] = (
                observation.get("no_running_members") is True and observed_at <= deadline)
            if observed_at > deadline:
                record["deadline_exhausted"] = True
                break
            if observation.get("no_running_members") is True:
                break
            active = observation.get("active_processes")
            if observation.get("error") or type(active) is not int or active <= 0:
                break  # Denial/unknown/POSIX uncertainty never earns a retry.
            remaining = deadline - observed_at
            if remaining <= 0:
                record["deadline_exhausted"] = True
                break
            time.sleep(min(0.01, remaining))
    except BaseException as exc:
        record["error"] = type(exc).__name__
        raise
    finally:
        record.setdefault("proof_within_deadline", False)
        record.update(first_observation=first, last_observation=last,
                      observations=count, wait_elapsed=clock() - started)

    return record.get("proof_within_deadline") is True and record.get("no_running_members") is True


# On uncertain pipe recovery keep references until terminal export. Do not close
# a buffered reader that a Windows communicate thread may still hold. A host
# supervisor may need to end a stalled interpreter after the failed raw export.
_RETAINED_EVENT_OWNERS = []
EVENT_RECOVERY_SECONDS = 5.0


def run_event(wrapper: str, tree: Path, data_dir: Path, payload: bytes,
              timeout: float, *, windows_shell: str | None = None) -> dict:
    # Determine the reviewed runtime shape before the Hook clock starts.
    try:
        event = json.loads(payload).get("hook_event_name")
    except (ValueError, AttributeError, TypeError):
        event = None
    may_defer_worker = (sys.platform == "win32" and event == "SessionEnd"
                        and _session_end_worker_mode(tree) == "automatic")
    started = time.perf_counter()
    deadline = started + timeout
    owner = None
    error, interrupt = None, None
    returncode, stdout, stderr = None, b"", b""
    communicated = False
    natural = None
    defer_worker_wait = False
    lifetime = {"event_budget": timeout, "recovery_budget": EVENT_RECOVERY_SECONDS}
    try:
        owner = OwnedProcess.spawn(
            ["sh", "-c", wrapper] if sys.platform != "win32"
            else [windows_shell or "powershell", "-NoProfile", "-Command", wrapper],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            env=dict(os.environ, PLUGIN_ROOT=str(tree), CODEX_HOME=str(data_dir.parent),
                     PYTHONDONTWRITEBYTECODE="1", CONTEXT_GUARD_DATA_DIR=str(data_dir)))
        lifetime["leader_pid"] = owner.process.pid
        remaining = deadline - time.perf_counter()
        if remaining <= 0:
            raise subprocess.TimeoutExpired(owner.process.args, timeout)
        stdout, stderr = owner.process.communicate(payload, timeout=remaining)
        communicated = True
        returncode = owner.process.returncode
        if time.perf_counter() > deadline:
            error = "TimeoutExpired:whole_command_deadline"
        else:
            natural = {"no_running_members": False, "error": "query_incomplete"}
            if may_defer_worker and getattr(owner, "job", None) is not None:
                first = observe_natural_completion(owner)
                active = first.get("active_processes")
                # The Hook leader and its output pipes have already completed.
                # A remaining Job member may be the maintenance child when
                # Windows disallowed breakaway. Require a current fixture
                # claim/attempt before moving only that wait outside timing.
                if (not first.get("error") and type(active) is int and active > 0
                        and _session_end_worker_started(data_dir)):
                    defer_worker_wait = True
                    natural = first
            if not defer_worker_wait:
                natural_ready = observe_natural_until_deadline(owner, deadline, natural)
                if natural.get("deadline_exhausted"):
                    error = "TimeoutExpired:natural_completion_deadline"
                elif not natural_ready:
                    error = "ProcessTreeError:natural_completion_unverified"
    except subprocess.TimeoutExpired as exc:
        error = f"TimeoutExpired:{exc}"
        stdout, stderr = exc.stdout or b"", exc.stderr or b""
    except BaseException as exc:
        error = f"{type(exc).__name__}: {exc}"[:400]
        if not isinstance(exc, Exception):
            interrupt = exc
    # Natural read-only proof, including waiting/query time, is part of the
    # original business budget. Recovery starts only after this unrounded end.
    elapsed = time.perf_counter() - started
    if elapsed > timeout and error is None:
        error = "TimeoutExpired:whole_command_deadline"
    if defer_worker_wait:
        # Do not close the Job while it still contains the detached worker:
        # KILL_ON_JOB_CLOSE would terminate it. This convergence happens
        # after elapsed has been captured, without extending the Hook budget.
        deferred = {}
        try:
            worker_deadline = time.perf_counter() + PERF_WORKER_SETTLE_SECONDS
            ready = observe_natural_until_deadline(owner, worker_deadline, deferred)
            if not ready:
                error = error or "ProcessTreeError:worker_job_completion_unverified"
        except BaseException as exc:
            deferred["error"] = type(exc).__name__
            error = error or "ProcessTreeError:worker_job_completion_unverified"
            if not isinstance(exc, Exception):
                interrupt = exc
        deferred["outside_hook_timing"] = True
        natural = deferred
    lifetime["natural_completion"] = natural
    recovery_started = time.monotonic()
    recovery_deadline = recovery_started + EVENT_RECOVERY_SECONDS
    cleanup, drained = {}, communicated
    observation_ok = True
    if owner is not None:
        try:
            lifetime["leader_rc_before_cleanup"] = owner.process.poll()
        except BaseException as exc:
            observation_ok = False
            lifetime["leader_rc_before_cleanup_error"] = f"{type(exc).__name__}: {exc}"[:200]
            if not isinstance(exc, Exception) and interrupt is None:
                interrupt = exc
        try:
            remaining = recovery_deadline - time.monotonic()
            if remaining > 0:
                cleanup = owner.close(min(3.0, remaining))
            else:
                cleanup = {"process_group_cleanup_error": "recovery_deadline_exhausted"}
        except BaseException as exc:
            cleanup = {"process_group_cleanup_error": f"{type(exc).__name__}: {exc}"[:200]}
            if not isinstance(exc, Exception) and interrupt is None:
                interrupt = exc
        tree_stopped = (cleanup.get("owned_process_exited") is True
                        and cleanup.get("owned_tree_no_running_members") is True
                        and not cleanup.get("process_group_cleanup_error"))
        if not communicated and tree_stopped:
            remaining = recovery_deadline - time.monotonic()
            if remaining > 0:
                try:
                    stdout, stderr = owner.process.communicate(timeout=min(2.0, remaining))
                    drained = True
                except BaseException as exc:
                    lifetime["drain_error"] = f"{type(exc).__name__}: {exc}"[:200]
                    if not isinstance(exc, Exception) and interrupt is None:
                        interrupt = exc
            else:
                lifetime["drain_error"] = "recovery_deadline_exhausted"
        try:
            lifetime["leader_rc_after_cleanup"] = owner.process.poll()
        except BaseException as exc:
            observation_ok = False
            lifetime["leader_rc_after_cleanup_error"] = f"{type(exc).__name__}: {exc}"[:200]
            if not isinstance(exc, Exception) and interrupt is None:
                interrupt = exc
    else:
        tree_stopped = False
        cleanup = {"process_group_cleanup_error": "owner_unavailable"}
    lifetime.update(cleanup=cleanup, drain_complete=drained,
                    recovery_elapsed=time.monotonic() - recovery_started)
    query_known = natural is None or natural.get("no_running_members") is True
    within_recovery = time.monotonic() <= recovery_deadline
    recovered = tree_stopped and drained and query_known and observation_ok and within_recovery
    if not within_recovery:
        lifetime["recovery_error"] = "recovery_deadline_exceeded"
    lifetime["recovery_complete"] = recovered
    if not recovered:
        error = error or "ProcessTreeError:recovery_incomplete"
        if owner is not None:
            _RETAINED_EVENT_OWNERS.append(owner)
    result = {"elapsed": round(elapsed, 4), "elapsed_raw": elapsed,
            "returncode": returncode, "error": error,
            "_stdout": stdout, "_stderr": stderr, "process_lifetime": lifetime,
            "retain_home": not recovered, "stop_batch": not recovered}
    if interrupt is not None:
        interrupt.perf_event_timing = result
        raise interrupt
    return result


def report_row(timing: dict) -> dict:
    return {
        "elapsed": timing["elapsed"],
        **{key: timing[key] for key in ("elapsed_raw", "process_lifetime", "retain_home", "stop_batch") if key in timing},
        "returncode": timing["returncode"],
        "error": timing["error"],
        "stdout_sha256": sha256_bytes(timing["_stdout"]) if timing["_stdout"] else None,
        "stdout_head": timing["_stdout"][:200].decode("utf-8", errors="replace"),
        "stderr_head": timing["_stderr"][:200].decode("utf-8", errors="replace"),
    }


def seed_active_session(tree: Path, data_dir: Path, session: str) -> None:
    spec_file = tree / "scripts" / "context_guard.py"
    script = (
        "import importlib.util, os, sys\n"
        "os.environ['CONTEXT_GUARD_DATA_DIR'] = sys.argv[1]\n"
        "spec = importlib.util.spec_from_file_location('cg_seed', sys.argv[2])\n"
        "cg = importlib.util.module_from_spec(spec); spec.loader.exec_module(cg)\n"
        "cg.dispatch({'hook_event_name': 'UserPromptSubmit', 'session_id': sys.argv[3],"
        " 'cwd': sys.argv[4], 'prompt': 'context-guard on'})\n"
        "cg.dispatch({'hook_event_name': 'UserPromptSubmit', 'session_id': sys.argv[3],"
        " 'cwd': sys.argv[4], 'prompt': '实现模块性能样本。必须运行测试提供验收证据。'})\n"
        "print('seeded')\n"
    )
    completed = subprocess.run(
        [sys.executable, "-c", script, str(data_dir), str(spec_file), session,
         str(data_dir)],
        capture_output=True, text=True, timeout=60,
        env=dict(os.environ, PYTHONDONTWRITEBYTECODE="1"))
    if completed.returncode != 0 or "seeded" not in completed.stdout:
        raise RuntimeError(f"seed failed: {completed.stderr[-400:]}")


ACTIVE = "perf-active"


def payload_state_dir(data_dir: Path, session: str) -> Path:
    v2 = data_dir / "sessions-v2" / session
    return v2 if v2.is_dir() else data_dir / "sessions" / session


def check_semantics(cell: str, row: dict, data_dir: Path, stdout: bytes,
                    expect: dict | None = None) -> None:
    """Per-event output AND persisted-semantics oracle; sets row['assertion']."""
    if row.get("error") is not None or row.get("returncode") != 0:
        row["assertion"] = "skipped_event_failed"
        return
    try:
        parsed = json.loads(stdout.decode("utf-8") or "null")
    except json.JSONDecodeError:
        row["assertion"] = "stdout_not_json"
        return
    session = (expect or {}).get("session")
    state_file = payload_state_dir(data_dir, session) / "state.json" if session else None
    if cell == "pretool_safe":
        row["assertion"] = "ok" if parsed == {} else "expected_empty_object"
        return
    if cell == "lifecycle_matched":
        kind = (expect or {}).get("kind")
        if kind != "post":
            row["assertion"] = "ok" if parsed == {} else "pre_expected_empty"
        else:
            try:
                state = json.loads(state_file.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError, TypeError):
                row["assertion"] = "lifecycle_state_missing"
                return
            expected_count = (expect or {}).get("evidence_after")
            count = len(state.get("evidence") or [])
            evidence = (state.get("evidence") or [{}])[-1]
            command = (expect or {}).get("command")
            pair = (expect or {}).get("pair")
            summary = evidence.get("summary", "")
            associated = (evidence.get("id") == f"E{pair + 1:04d}"
                          and evidence.get("outcome") == "success"
                          and evidence.get("tool") == "bash"
                          and f"input={json.dumps({'command': command}, sort_keys=True)};" in summary
                          and f'"stdout": {json.dumps(command)}' in summary
                          and evidence.get("core_result_seq", 0)
                          == evidence.get("core_call_seq", 0) + 1)
            row["assertion"] = ("ok" if count == expected_count and associated
                                else "lifecycle_evidence_association_failed")
        return
    if not isinstance(parsed, dict) or (state_file is not None and not state_file.is_file()):
        row["assertion"] = "missing_or_invalid_output_or_state"
        return
    if cell == "user_prompt_active":
        context = (parsed.get("hookSpecificOutput") or {}).get("additionalContext") or ""
        row["assertion"] = ("ok" if "checkpoint-status" in context
                            else "discovery_entry_missing")
    elif cell == "posttool_active":
        if state_file is None:
            row["assertion"] = "session_unspecified"
            return
        try:
            state = json.loads(state_file.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            row["assertion"] = "state_unreadable"
            return
        row["assertion"] = "ok" if state.get("evidence") else "evidence_not_recorded"
    elif cell == "precompact_active":
        if session is None:
            row["assertion"] = "session_unspecified"
            return
        row["assertion"] = ("ok" if parsed.get("continue") is True
                            and (payload_state_dir(data_dir, session)
                                 / "recovery.json").is_file()
                            else "precompact_expectations_unmet")
    elif cell == "session_start_resume":
        context = (parsed.get("hookSpecificOutput") or {}).get("additionalContext") or ""
        try:
            state = json.loads(state_file.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            row["assertion"] = "state_unreadable"
            return
        consumed = ((state.get("pending") or {}).get("recovery") or {}).get("state")
        row["assertion"] = ("ok" if "checkpoint-status" in context
                            and consumed == "consumed"
                            else "session_start_expectations_unmet")
    elif cell in {"subagent_start", "subagent_events"}:
        try:
            state = json.loads(state_file.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            row["assertion"] = "state_unreadable"
            return
        agents = state.get("agents") or []
        expected_status = "running" if cell == "subagent_start" else "stopped"
        complete = any(a.get("status") == expected_status
                       and a.get("agent_id") == "perf-agent"
                       for a in agents if isinstance(a, dict))
        row["assertion"] = "ok" if complete else "subagent_record_incomplete"
    elif cell == "session_end":
        try:
            state = json.loads(state_file.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            row["assertion"] = "state_unreadable"
            return
        row["assertion"] = ("ok" if state.get("session", {}).get("ended_at")
                            else "ended_at_missing")
    else:
        row["assertion"] = "ok"


def cell_specs() -> dict:
    post = {"hook_event_name": "PostToolUse", "session_id": ACTIVE, "cwd": "/tmp",
            "tool_name": "bash", "tool_input": {"command": "echo hello"},
            "tool_response": {"stdout": "hello", "exit_code": 0}}
    return {
        "pretool_safe": {
            "event": "PreToolUse", "seed": None, "timeout": DEFAULT_EVENT_TIMEOUT,
            "payload": {"hook_event_name": "PreToolUse", "session_id": "perf-safe",
                        "cwd": "/tmp", "tool_name": "bash",
                        "tool_input": {"command": "echo hello"}},
        },
        "posttool_active": {"event": "PostToolUse", "seed": ACTIVE,
                            "timeout": DEFAULT_EVENT_TIMEOUT, "payload": post,
                            "session": ACTIVE},
        "user_prompt_active": {"event": "UserPromptSubmit", "seed": ACTIVE,
                               "timeout": DEFAULT_EVENT_TIMEOUT,
                               "payload": {"hook_event_name": "UserPromptSubmit",
                                           "session_id": ACTIVE, "cwd": "/tmp",
                                           "prompt": "继续推进模块性能样本，并保持验收要求。"},
                               "session": ACTIVE},
        "precompact_active": {"event": "PreCompact", "seed": ACTIVE,
                              "timeout": 15.0,
                              "payload": {"hook_event_name": "PreCompact",
                                          "session_id": ACTIVE, "cwd": "/tmp",
                                          "trigger": "manual"},
                              "session": ACTIVE},
        "session_start_resume": {"event": "SessionStart", "seed": "precompact-seq",
                                 "timeout": DEFAULT_EVENT_TIMEOUT,
                                 "payload": {"hook_event_name": "SessionStart",
                                             "session_id": "precompact-seq",
                                             "cwd": "/tmp", "source": "compact"},
                                 "session": "precompact-seq",
                                 "seed_events": [
                                     {"hook_event_name": "UserPromptSubmit",
                                      "session_id": "precompact-seq", "cwd": "/tmp",
                                      "prompt": "context-guard on"},
                                     {"hook_event_name": "UserPromptSubmit",
                                      "session_id": "precompact-seq", "cwd": "/tmp",
                                      "prompt": "实现恢复样本。必须运行测试提供验收证据。"},
                                     {"hook_event_name": "PreCompact",
                                      "session_id": "precompact-seq", "cwd": "/tmp",
                                      "trigger": "manual"},
                                 ]},
        "subagent_start": {"event": "SubagentStart", "seed": ACTIVE,
                           "timeout": DEFAULT_EVENT_TIMEOUT,
                           "payload": {"hook_event_name": "SubagentStart",
                                       "session_id": ACTIVE, "cwd": "/tmp",
                                       "agent_id": "perf-agent", "agent_type": "worker"},
                           "session": ACTIVE},
        "subagent_events": {"event": "SubagentStop", "seed": ACTIVE,
                            "timeout": DEFAULT_EVENT_TIMEOUT,
                            "payload": {"hook_event_name": "SubagentStop",
                                        "session_id": ACTIVE, "cwd": "/tmp",
                                        "agent_id": "perf-agent",
                                        "agent_type": "worker",
                                        "last_assistant_message": "子任务完成样本。"},
                            "session": ACTIVE,
                            "seed_events_extra": [
                                {"hook_event_name": "SubagentStart",
                                 "session_id": ACTIVE, "cwd": "/tmp",
                                 "agent_id": "perf-agent", "agent_type": "worker"},
                            ]},
        "session_end": {"event": "SessionEnd", "seed": "perf-end",
                        "timeout": 3.0,
                        "payload": {"hook_event_name": "SessionEnd",
                                    "session_id": "perf-end", "cwd": "/tmp"},
                        "session": "perf-end"},
        "retention_maintenance": {"event": "maintenance", "seed": None,
                                  "timeout": 30.0, "payload": None},
        "terminal_read_large": {"event": "maintenance", "seed": None,
                                "timeout": 30.0, "payload": None},
        "terminal_read_small": {"event": "maintenance", "seed": None,
                                "timeout": 30.0, "payload": None},
        "session_end_busy_locks": {"event": "maintenance", "seed": None,
                                   "timeout": 30.0, "payload": None},
        "lifecycle_matched": {"event": "PreToolUse", "seed": "perf-life",
                              "timeout": 120.0, "payload": None,
                              "session": "perf-life"},
        "memory_stop": {"event": "Stop", "timeout": 10.0},
        "stop_s1": {"event": "Stop", "timeout": 120.0},
    }


def run_retention_attempt(tree: Path, data_dir: Path) -> dict:
    """One bounded retention-maintenance worker pass over a fixed backlog.

    The fixture is twelve real journaled sessions (six fully finished and
    expired, six still unfinished) built by the measured tree's own runtime;
    the measured work is one policy-gated apply pass, which must quarantine
    exactly the six eligible objects and protect the rest with reasons. The
    worker keeps its own budget, separate from every Hook cell.
    """
    started = time.perf_counter()
    restore = None
    try:
        cg, *restore = _retention_import_tree(tree)
        os.environ["CONTEXT_GUARD_DATA_DIR"] = str(data_dir)

        def payload(event, session, **extra):
            base = {"hook_event_name": event, "session_id": session,
                    "cwd": "/tmp"}
            base.update(extra)
            return base

        def make(name, *, ended_days_ago, finished):
            cg.dispatch(payload("UserPromptSubmit", name,
                                prompt="请先核对验收说明。", turn_id="t1"))
            session_dir = data_dir / "sessions-v2" / cg.safe_session_id(name)
            state_path = session_dir / "state.json"
            state = json.loads(state_path.read_text(encoding="utf-8"))
            if finished:
                for item in state.get("requirements", []):
                    item["status"] = "pass"
                for item in state.get("acceptance_items", []):
                    item["status"] = "pass"
                for unit in state.get("work_units", []):
                    unit["status"] = "completed"
                    unit["closed_at"] = cg.utc_now()
                state["open_items"] = []
                state["wait_conditions"] = []
            if ended_days_ago is not None:
                state["session"]["ended_at"] = (
                    cg.dt.datetime.now(cg.dt.timezone.utc)
                    - cg.dt.timedelta(days=ended_days_ago)
                ).isoformat().replace("+00:00", "Z")
            state["content_hash"] = cg.state_content_hash(state)
            state_path.write_text(
                json.dumps(state, ensure_ascii=False, indent=2) + "\n",
                encoding="utf-8")

        for index in range(6):
            make(f"eligible-{index:02d}", ended_days_ago=45, finished=True)
            make(f"kept-{index:02d}", ended_days_ago=45, finished=False)
        cg.write_retention_policy(data_dir, enabled=True)
        report = cg.cleanup_old_sessions(data_dir, apply=True)
        counts = report.get("counts", {})
        eligible = sum(1 for entry in report.get("entries", [])
                       if entry.get("verdict") == "eligible")
        protected = sum(1 for entry in report.get("entries", [])
                        if entry.get("verdict") == "protected")
        ok = (counts.get("quarantined") == 6 and counts.get("eligible") == 6
              and eligible == 6 and counts.get("protected") == 6 and protected == 6
              and (data_dir / "sessions-v2" / "kept-00").is_dir())
        return {"elapsed": round(time.perf_counter() - started, 4),
                "outcome_class": "completed" if ok else "failed",
                "assertion": "ok" if ok else "retention_semantics_failed",
                "error": None,
                "fixture": {"eligible": 6, "kept": 6,
                            "quarantined": counts.get("quarantined"),
                            "protected": counts.get("protected")}}
    except Exception as exc:  # noqa: BLE001 - retain failed attempt
        return {"elapsed": round(time.perf_counter() - started, 4),
                "outcome_class": "failed", "assertion": "retention_cell_error",
                "error": f"{type(exc).__name__}: {exc}"[:200]}
    finally:
        if restore is not None:
            _restore_runtime_imports(*restore)


def _take_runtime_modules(tree: Path) -> dict:
    """Keep one side's sibling imports out of the next in-process sample.

    The runtime loads some siblings only while dispatching a real event.
    Restoring context_guard alone would keep the first side's helpers in
    sys.modules for later attempts. Preserve explicit None sentinels too.
    """
    # Re-importing modules without clearing the process-wide regex cache
    # still lends compiled patterns from the previous sample to this one.
    re.purge()
    names = {"context_guard", "stop_performance_fixture", "benchmark_stop"}
    names.update(p.stem for p in (tree / "scripts").glob("cg_*.py"))
    return {name: sys.modules.pop(name, _NOT_IMPORTED) for name in names}


_NOT_IMPORTED = object()


def _retention_import_tree(tree: Path):
    """Load runtime and direct siblings from the measured source tree."""
    import importlib.util

    old_path = list(sys.path)
    old_env = os.environ.get("CONTEXT_GUARD_DATA_DIR")
    old_modules = _take_runtime_modules(tree)
    try:
        sys.path.insert(0, str(tree / "scripts"))
        spec = importlib.util.spec_from_file_location(
            "context_guard", tree / "scripts" / "context_guard.py")
        cg = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cg)
        return cg, old_path, old_modules, old_env
    except BaseException:
        _restore_runtime_imports(old_path, old_modules, old_env)
        raise


def _restore_runtime_imports(old_path, old_modules, old_env):
    sys.path[:] = old_path
    for name, value in old_modules.items():
        sys.modules.pop(name, None)
        if value is not _NOT_IMPORTED:
            sys.modules[name] = value
    if old_env is None:
        os.environ.pop("CONTEXT_GUARD_DATA_DIR", None)
    else:
        os.environ["CONTEXT_GUARD_DATA_DIR"] = old_env


def run_terminal_read_attempt(tree: Path, data_dir: Path) -> dict:
    """One bounded host-terminal read over a large unrelated row (F03).

    The fixture is the observed Desktop shape: one small unrelated
    response_item far below the line limit, one unrelated row just above
    it, and the real terminal event; the measured work is one
    host_terminal_result call, which must still recognize the success.
    """
    import time as _time
    started = _time.perf_counter()
    cg, old_path, old_modules, old_env = _retention_import_tree(tree)
    try:
        os.environ["CONTEXT_GUARD_DATA_DIR"] = str(data_dir)
        session_id = "perf-terminal"
        code_home = data_dir / "codex-home"
        code_home.mkdir(parents=True, exist_ok=True)
        transcript = code_home / "sessions" / "2026" / "01" / "01" / "t.jsonl"
        transcript.parent.mkdir(parents=True, exist_ok=True)
        work = data_dir / "work"
        work.mkdir(exist_ok=True)
        command = "echo sample"
        invocation = (["pwsh.exe", "-Command", command] if os.name == "nt"
                      else ["/bin/zsh", "-lc", command])
        item = {"type": "CommandExecution", "id": "synthetic-read",
                "command": invocation,
                "parsed_cmd": [{"type": "unknown", "cmd": command}],
                "cwd": work.as_uri(), "exit_code": 0,
                "status": "completed", "stdout": "sample\n"}
        event = {"type": "event_msg", "payload": {
            "type": "item_completed", "thread_id": session_id,
            "turn_id": "perf-turn", "item": item}}
        rows = [{"type": "session_meta", "payload": {
            "id": session_id, "session_id": session_id}},
            {"type": "response_item", "payload": {
                "type": "custom_tool_call_output", "call_id": "other-call",
                "output": "x" * 64}},
            {"type": "response_item", "payload": {
                "type": "custom_tool_call_output", "call_id": "other-big",
                "output": "x" * (cg.HOST_TRANSCRIPT_LINE_LIMIT + 16)}},
            event]
        transcript.write_bytes(
            ("\n".join(json.dumps(r) for r in rows) + "\n").encode())
        state = {"session": {"id": session_id,
                             "transcript_path": str(transcript)}}
        payload = {"session_id": session_id, "turn_id": "perf-turn",
                   "transcript_path": str(transcript), "cwd": str(work),
                   "tool_use_id": "synthetic-read", "tool_name": "Bash",
                   "tool_input": {"command": command},
                   "tool_response": "sample\n"}
        os.environ["CODEX_HOME"] = str(code_home)
        value = cg.host_terminal_result(state, payload)
        ok = (value is not None and value.get("outcome") == "success")
        return {"elapsed": round(_time.perf_counter() - started, 4),
                "outcome_class": "completed" if ok else "failed",
                "assertion": "ok" if ok else "terminal_read_semantics_failed",
                "error": None,
                "fixture": {"rows": len(rows),
                            "unrelated_oversized_rows": 1}}
    except Exception as exc:  # noqa: BLE001 - retain failed attempt
        return {"elapsed": round(_time.perf_counter() - started, 4),
                "outcome_class": "failed",
                "assertion": "terminal_read_cell_error",
                "error": f"{type(exc).__name__}: {exc}"[:200]}
    finally:
        _restore_runtime_imports(old_path, old_modules, old_env)


def run_terminal_read_small_attempt(tree: Path, data_dir: Path) -> dict:
    """One host-terminal read over an ordinary-size transcript (R2).

    The fixture is 200 ordinary unrelated rows of about 2 KB in the legacy
    ``stdout`` shape both the 0.16.1 baseline and the candidate accept, plus
    the real terminal event; the measured work is one host_terminal_result
    call that must recognize the success. It measures the cost of reading
    every ordinary row through the production interpretation.
    """
    import time as _time
    started = _time.perf_counter()
    cg, old_path, old_modules, old_env = _retention_import_tree(tree)
    try:
        os.environ["CONTEXT_GUARD_DATA_DIR"] = str(data_dir)
        session_id = "perf-terminal-small"
        code_home = data_dir / "codex-home"
        transcript = code_home / "sessions" / "2026" / "01" / "01" / "s.jsonl"
        transcript.parent.mkdir(parents=True, exist_ok=True)
        work = data_dir / "work"
        work.mkdir(exist_ok=True)
        command = "echo sample"
        invocation = (["pwsh.exe", "-Command", command] if os.name == "nt"
                      else ["/bin/zsh", "-lc", command])
        item = {"type": "CommandExecution", "id": "synthetic-read",
                "command": invocation,
                "parsed_cmd": [{"type": "unknown", "cmd": command}],
                "cwd": work.as_uri(), "exit_code": 0,
                "status": "completed", "stdout": "sample\n"}
        rows = [{"type": "session_meta", "payload": {
            "id": session_id, "session_id": session_id}}]
        rows += [{"type": "response_item", "payload": {
            "type": "custom_tool_call_output", "call_id": f"other-{index}",
            "output": "x" * 2048}} for index in range(200)]
        rows.append({"type": "event_msg", "payload": {
            "type": "item_completed", "thread_id": session_id,
            "turn_id": "perf-turn", "item": item}})
        transcript.write_bytes(
            ("\n".join(json.dumps(r) for r in rows) + "\n").encode())
        state = {"session": {"id": session_id,
                             "transcript_path": str(transcript)}}
        payload = {"session_id": session_id, "turn_id": "perf-turn",
                   "transcript_path": str(transcript), "cwd": str(work),
                   "tool_use_id": "synthetic-read", "tool_name": "Bash",
                   "tool_input": {"command": command},
                   "tool_response": "sample\n"}
        os.environ["CODEX_HOME"] = str(code_home)
        started = _time.perf_counter()  # measured work: the read call only
        value = cg.host_terminal_result(state, payload)
        ok = (value is not None and value.get("outcome") == "success")
        return {"elapsed": round(_time.perf_counter() - started, 4),
                "outcome_class": "completed" if ok else "failed",
                "assertion": "ok" if ok else "terminal_read_semantics_failed",
                "error": None, "fixture": {"rows": len(rows)}}
    except Exception as exc:  # noqa: BLE001 - retain failed attempt
        return {"elapsed": round(_time.perf_counter() - started, 4),
                "outcome_class": "failed",
                "assertion": "terminal_read_cell_error",
                "error": f"{type(exc).__name__}: {exc}"[:200]}
    finally:
        _restore_runtime_imports(old_path, old_modules, old_env)


def run_busy_lock_session_end_attempt(tree: Path, data_dir: Path) -> dict:
    """One complete SessionEnd dispatch with twelve busy candidate locks.

    The fixture builds one active session plus twelve ended sessions whose
    lifecycle locks are held externally; the measured work is the full
    SessionEnd dispatch, which must save state within the 3-second host
    budget without touching the locked objects.
    """
    import time as _time
    started = _time.perf_counter()
    cg, old_path, old_modules, old_env = _retention_import_tree(tree)
    handles = []
    try:
        os.environ["CONTEXT_GUARD_DATA_DIR"] = str(data_dir)

        def payload(event, session, **extra):
            base = {"hook_event_name": event, "session_id": session,
                    "cwd": "/tmp"}
            base.update(extra)
            return base

        for index in range(12):
            name = f"locked-{index:02d}"
            cg.dispatch(payload("UserPromptSubmit", name,
                                prompt="perf backlog", turn_id="t1"))
            state_path = (data_dir / "sessions-v2" /
                          cg.safe_session_id(name) / "state.json")
            state = json.loads(state_path.read_text(encoding="utf-8"))
            state["session"]["ended_at"] = (
                cg.dt.datetime.now(cg.dt.timezone.utc)
                - cg.dt.timedelta(days=45)).isoformat().replace("+00:00", "Z")
            state["content_hash"] = cg.state_content_hash(state)
            state_path.write_text(json.dumps(state, ensure_ascii=False),
                                  encoding="utf-8")
            lock_path = cg.lifecycle_lock_path(
                data_dir / "sessions-v2" / cg.safe_session_id(name))
            handle = open(lock_path, "a+b")
            handles.append(handle)
            if os.name == "nt":
                import msvcrt
                handle.seek(0, os.SEEK_END)
                if handle.tell() == 0:
                    handle.write(b"0")
                    handle.flush()
                handle.seek(0)
                msvcrt.locking(handle.fileno(), msvcrt.LK_LOCK, 1)
            else:
                import fcntl
                fcntl.flock(handle.fileno(), fcntl.LOCK_EX)
        cg.dispatch(payload("UserPromptSubmit", "perf-current",
                            prompt="current session", turn_id="t1"))
        cg.dispatch(payload("SessionEnd", "perf-current"))
        state_path = (data_dir / "sessions-v2" / "perf-current" / "state.json")
        final = json.loads(state_path.read_text(encoding="utf-8"))
        locked_intact = all(
            (data_dir / "sessions-v2" / f"locked-{i:02d}").is_dir()
            for i in range(12))
        ok = (final["session"]["ended_at"] is not None and locked_intact
              and _time.perf_counter() - started < 3.0)
        return {"elapsed": round(_time.perf_counter() - started, 4),
                "outcome_class": "completed" if ok else "failed",
                "assertion": "ok" if ok else "busy_lock_session_end_failed",
                "error": None,
                "fixture": {"busy_locks": 12}}
    except Exception as exc:  # noqa: BLE001 - retain failed attempt
        return {"elapsed": round(_time.perf_counter() - started, 4),
                "outcome_class": "failed",
                "assertion": "busy_lock_cell_error",
                "error": f"{type(exc).__name__}: {exc}"[:200]}
    finally:
        for handle in handles:
            with contextlib.suppress(Exception):
                handle.close()
        _restore_runtime_imports(old_path, old_modules, old_env)


def run_standard_attempt(wrapper: str, tree: Path, cell: str, spec: dict,
                         data_dir: Path, timeout: float, *,
                         windows_shell: str | None = None) -> dict:
    payload = json.dumps(spec["payload"], ensure_ascii=False).encode("utf-8")
    timing = (run_event(wrapper, tree, data_dir, payload, timeout, windows_shell=windows_shell)
              if windows_shell is not None else run_event(wrapper, tree, data_dir, payload, timeout))
    row = {"event": cell, "payload_sha256": sha256_bytes(payload),
           "returncode": timing["returncode"], "error": timing["error"],
           "outcome_class": classify_outcome(timing.get("elapsed_raw", timing["elapsed"]),
                                             timing["returncode"],
                                             timing["error"], timeout)}
    check_semantics(cell, row, data_dir, timing["_stdout"],
                    {"session": spec.get("session")})
    row.update(report_row(timing))
    if windows_shell is not None:
        row["wrapper_sha256"] = sha256_bytes(wrapper.encode("utf-8"))
    return row


def run_lifecycle_attempt(wrapper: str, tree: Path, data_dir: Path,
                          timeout: float, *, wrapper_override: bool = False) -> dict:
    """One 100-event matched cell: ONE active session receives 50 matched
    Pre/Post pairs with the same tool identity per pair; every event's
    timing/output/expect is recorded and asserted."""
    events = []
    failure = None
    started = time.perf_counter()
    for pair in range(LIFECYCLE_PAIRS):
        command = f"echo pair-{pair}"
        for kind, payload, expect in (
            ("pre", {"hook_event_name": "PreToolUse", "session_id": "perf-life",
                     "cwd": "/tmp", "tool_name": "bash",
                     "tool_input": {"command": command}}, {}),
            ("post", {"hook_event_name": "PostToolUse", "session_id": "perf-life",
                      "cwd": "/tmp", "tool_name": "bash",
                      "tool_input": {"command": command},
                      "tool_response": {"stdout": command, "exit_code": 0}},
             {"session": "perf-life", "kind": "post", "evidence_after": pair + 1,
              "pair": pair, "command": command}),
        ):
            body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            event_wrapper = wrapper if wrapper_override else load_wrapper(tree, payload["hook_event_name"])
            timing = run_event(event_wrapper, tree, data_dir, body, timeout)
            row = {"pair": pair, "kind": kind, "tool_command": command,
                   "wrapper_sha256": sha256_bytes(event_wrapper.encode()),
                   "payload_sha256": sha256_bytes(body),
                   "returncode": timing["returncode"], "error": timing["error"]}
            check_semantics("lifecycle_matched", row, data_dir,
                            timing["_stdout"], expect)
            row.update(report_row(timing))
            events.append(row)
            if row["error"] is not None or row["returncode"] != 0 \
                    or row.get("assertion") != "ok":
                failure = row.get("error") or row.get("assertion") \
                    or f"rc={row['returncode']}"
                break
        if failure:
            break
    elapsed = round(time.perf_counter() - started, 4)
    bad = [e for e in events if e.get("assertion") != "ok"]
    return {"elapsed": elapsed, "events": events,
            "pairs_completed": len(events) // 2,
            "retain_home": any(e.get("retain_home") for e in events),
            "stop_batch": any(e.get("stop_batch") for e in events),
            "outcome_class": "completed" if not failure else "failed",
            "error": failure,
            "assertion": "ok" if not bad else f"{len(bad)}_event_assertions_failed"}


def run_memory_attempt(tree: Path, data_dir: Path) -> dict:
    """Measure Stop allocation with an exact stdout/ledger/turn/integrity oracle."""
    import importlib.util

    started = time.perf_counter()
    old_path = list(sys.path)
    old_env = os.environ.get("CONTEXT_GUARD_DATA_DIR")
    old_modules = _take_runtime_modules(tree)
    try:
        sys.path[:0] = [str(tree / "tools" / "validation"), str(tree / "scripts")]
        spec = importlib.util.spec_from_file_location(
            "stop_performance_fixture", tree / "tools/validation/stop_performance_fixture.py")
        fx = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(fx)
        cg = fx.load_runtime()
        os.environ["CONTEXT_GUARD_DATA_DIR"] = str(data_dir)
        built = fx.build_session(cg, str(data_dir), "S1")
        before = json.loads((built["session_dir"] / "state.json").read_text())
        tracemalloc.start()
        decision = cg.dispatch(built["stop_event"])
        _current, peak = tracemalloc.get_traced_memory()
        tracemalloc.stop()
        state = json.loads((built["session_dir"] / "state.json").read_text())
        final = (state.get("decision_log") or [{}])[-1]
        ok = (decision == {} and state.get("integrity", {}).get("status") == "ok"
              and len(state.get("decision_log") or []) > len(before.get("decision_log") or [])
              and final.get("turn_id") == built["stop_event"].get("turn_id")
              and final.get("outcome") == "silent_end_owner_ambiguous")
        return {"elapsed": round(time.perf_counter() - started, 4),
                "peak_bytes": peak, "fixture": built["counters"],
                "payload_sha256": sha256_bytes(json.dumps(built["stop_event"],
                                                       sort_keys=True).encode()),
                "outcome_class": "completed" if ok else "failed",
                "assertion": "ok" if ok else "memory_semantics_failed", "error": None}
    except Exception as exc:  # noqa: BLE001 - retain failed attempt
        return {"elapsed": round(time.perf_counter() - started, 4),
                "outcome_class": "failed", "assertion": "memory_cell_error",
                "error": f"{type(exc).__name__}: {exc}"[:200]}
    finally:
        if tracemalloc.is_tracing():
            tracemalloc.stop()
        _restore_runtime_imports(old_path, old_modules, old_env)


def run_stop_cell(tree: Path, attempts: int, out_dir: Path) -> dict:
    """Invoke the supported process/S1 runner and validate its terminal schema."""
    runner = tree / "tools/validation/benchmark_stop.py"
    result_path = out_dir / "stop-result.json"
    started = time.perf_counter()
    completed = subprocess.run(
        [sys.executable, str(runner), "--mode", "process", "--shape", "S1",
         "--samples", str(attempts), "--json", str(result_path)],
        capture_output=True, text=True, timeout=1800, cwd=str(tree),
        env=dict(os.environ, PYTHONDONTWRITEBYTECODE="1"))
    try:
        payload = json.loads(result_path.read_text(encoding="utf-8"))
        s1 = payload["S1"]
        ok = (completed.returncode == 0 and s1["verdict"] == "passed"
              and s1["mode"] == "process" and s1["shape"] == "S1"
              and s1["samples"] == attempts and len(s1["times"]) == attempts
              and all(isinstance(x, (float, int)) and x >= 0 for x in s1["times"])
              and isinstance(s1["fixture"], dict) and isinstance(s1["stats"], dict))
    except (OSError, ValueError, KeyError, TypeError):
        s1, ok = {}, False
    return {"elapsed": round(time.perf_counter() - started, 4),
            "stop_wall": s1.get("times", [None])[0], "fixture": s1.get("fixture"),
            "runner": "benchmark_stop.py --mode process --shape S1",
            "returncode": completed.returncode,
            "outcome_class": "completed" if ok else "failed",
            "assertion": "ok" if ok else "stop_runner_schema_or_semantics_failed",
            "error": None if ok else completed.stderr[-400:],
            "runner_result": s1}


def write_report(path: Path, report: dict) -> None:
    tmp = path.with_name(path.name + ".partial")
    tmp.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n",
                   encoding="utf-8")
    # Publication is outside sample timers. This cooperative retry window does
    # not preempt filesystem calls or eliminate changes to inter-sample spacing.
    deadline = time.monotonic() + 0.5 if sys.platform == "win32" else None
    while True:
        try:
            os.replace(tmp, path)
            return
        except OSError as exc:
            if deadline is None or getattr(exc, "winerror", None) not in (5, 32, 33):
                raise
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise
            time.sleep(min(0.02, remaining))
            if time.monotonic() >= deadline:
                raise


class ReportPublicationError(RuntimeError):
    pass


# SessionEnd's detached maintenance is outside the measured Hook deadline.
# The fixture has a fresh data root and exactly one measured SessionEnd.
PERF_WORKER_SETTLE_SECONDS = 45.0
PERF_WORKER_POLL_SECONDS = 0.25


def _session_end_worker_mode(tree: Path) -> str:
    """Recognize the two reviewed SessionEnd shapes; unknown stays unknown.

    The current auto-maintenance path invokes the named trigger directly.
    The published disabled-retention baseline only saves state and recovery.
    Other source shapes must not be silently treated as worker-free.
    """
    try:
        source = (tree / "scripts" / "context_guard.py").read_text(encoding="utf-8")
        module = ast.parse(source)
    except (OSError, UnicodeError, SyntaxError):
        return "unknown"
    handlers = [node for node in module.body
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
                and node.name == "handle_session_end"]
    if len(handlers) != 1:
        return "unknown"
    calls = [node.func for node in ast.walk(handlers[0]) if isinstance(node, ast.Call)]
    names = {node.id for node in calls if isinstance(node, ast.Name)}
    if "_retention_session_end_trigger" in names:
        return "automatic"
    if all(isinstance(node, ast.Name) for node in calls) and names == {
            "utc_now", "save_state", "write_recovery"}:
        return "disabled"
    return "unknown"


def _parse_utc_timestamp(value: object) -> dt.datetime | None:
    if not isinstance(value, str):
        return None
    try:
        parsed = dt.datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo is not None else None



def _session_end_worker_started(data_dir: Path) -> bool:
    """Recognize this fresh fixture's dispatch without relying on a skip."""
    controls = data_dir / "sessions-v2" / ".locks"
    try:
        if (controls / "retention-trigger.claim").is_file():
            return True
        state = json.loads((controls / "retention-trigger.json").read_text(encoding="utf-8"))
        return _parse_utc_timestamp(state.get("last_attempt_at")) is not None
    except (OSError, ValueError, TypeError, AttributeError):
        return False

def _wait_session_end_worker(data_dir: Path, deadline: float) -> dict | None:
    """Wait for this fresh fixture's one worker to finish its data writes.

    The actual runtime records success before releasing its own claim and
    performs no further data-root writes on the successful path. In a fresh
    fixture with one SessionEnd, a matching attempt and later success plus
    an absent claim therefore prove that path has completed its writes.
    A skip, unreadable state, refusal or absent record never supplies proof.
    """
    controls = data_dir / "sessions-v2" / ".locks"
    claim_path = controls / "retention-trigger.claim"
    state_path = controls / "retention-trigger.json"
    while time.monotonic() < deadline:
        try:
            state = json.loads(state_path.read_text(encoding="utf-8"))
            attempt = _parse_utc_timestamp(state.get("last_attempt_at"))
            success = _parse_utc_timestamp(state.get("last_success_at"))
            outcome = state.get("last_outcome")
            try:
                claim_path.lstat()
                claim_absent = False
            except FileNotFoundError:
                claim_absent = True
            if (attempt is not None and success is not None and success >= attempt
                    and isinstance(outcome, dict) and not outcome.get("refused")
                    and claim_absent):
                return {"last_attempt_at": state["last_attempt_at"],
                        "last_success_at": state["last_success_at"],
                        "claim_released": True}
        except (OSError, ValueError, TypeError, AttributeError):
            pass
        time.sleep(min(PERF_WORKER_POLL_SECONDS,
                       max(0.0, deadline - time.monotonic())))
    return None


def row_failed(row: dict) -> bool:
    return (row.get("outcome_class") != "completed" or row.get("assertion") != "ok"
            or row.get("home_cleanup", {}).get("status") in {"error", "retained"}
            or row.get("stop_batch", False))


def finalize_report(report: dict, selected: list[str], attempts: int) -> None:
    failures = sum(row_failed(row) for cell in report["cells"].values()
                   for side in cell["sides"].values() for row in side["raw_rows"])
    coverage = set(report["cells"]) == set(selected)
    for cell, celldata in report["cells"].items():
        for side, data in celldata["sides"].items():
            rows = data["raw_rows"]
            exact = ([r["index"] for r in rows] == list(range(attempts))
                     and all(r["side"] == side and r["outcome_class"] != "started" for r in rows))
            coverage = coverage and exact
            good = sorted((r["stop_wall"] if cell == "stop_s1" else r["elapsed"])
                          for r in rows if r.get("outcome_class") == "completed"
                          and r.get("assertion") == "ok")
            data["summary"] = {
                "attempts": len(rows), "completed_and_asserted": len(good),
                "failed": sum(r.get("outcome_class") == "failed" for r in rows),
                "timeouts": sum(r.get("outcome_class") == "timeout" for r in rows),
                "driver_errors": sum(r.get("outcome_class") == "driver_error" for r in rows),
                "seed_failures": sum(r.get("outcome_class") == "seed_failed" for r in rows),
                "assertion_failures": sum(r.get("assertion") not in (None, "ok") for r in rows),
                "success_median": round(statistics.median(good), 4) if good else None,
                "success_p95": round(nearest_rank(good, 95), 4) if good else None,
                "success_max": round(good[-1], 4) if good else None,
                "peak_bytes": [r["peak_bytes"] for r in rows if "peak_bytes" in r],
                "note": "success-conditioned latency; all failed/censored rows retained",
            }
    report["coverage_complete"] = coverage
    control_failure = bool(report.get("driver_failure") or report.get("publication_failure"))
    report["accepted"] = coverage and failures == 0 and not control_failure
    report["full_profile"] = set(selected) == set(cell_specs())
    report["blocking_failures"] = failures + int(not coverage) + int(control_failure)


@contextlib.contextmanager
def no_bytecode_writes():
    """A library caller must retain its own bytecode policy after a batch."""
    previous = sys.dont_write_bytecode
    try:
        sys.dont_write_bytecode = True
        yield
    finally:
        sys.dont_write_bytecode = previous


def require_source_only_trees(*trees: Path) -> None:
    """-B stops new writes but Python can still load earlier compiled files.

    A redirected cache can differ by interpreter or child process. Keep the
    system library cache untouched and measure clean exports of the product
    and its fixtures. Never delete or rebuild a developer's cache.
    """
    if sys.pycache_prefix is not None or os.environ.get("PYTHONPYCACHEPREFIX"):
        raise ValueError("unset PYTHONPYCACHEPREFIX for source-only timing")
    for tree in trees:
        for relative in ("scripts", "tools/validation"):
            folder = tree / relative
            for directory in (folder, folder / "__pycache__"):
                try:
                    info = directory.lstat()
                except FileNotFoundError:
                    continue
                if (not stat.S_ISDIR(info.st_mode) or getattr(info, "st_reparse_tag", 0)
                        or getattr(info, "st_file_attributes", 0) & 0x400):
                    raise ValueError("redirected source or cache directory in timing input")
                files = list(directory.iterdir())
                if any(p.suffix.lower() in {".pyc", ".pyo"} for p in files):
                    raise ValueError(
                        "precompiled Python in timing input. Use clean git archive "
                        "exports for both sides and run the driver with python -B"
                    )


def main() -> int:
    with no_bytecode_writes():
        return _main()


def _main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--baseline", type=Path, required=True)
    parser.add_argument("--candidate", type=Path, required=True)
    parser.add_argument("--attempts", type=int, default=20)
    parser.add_argument("--cells", default=None)
    parser.add_argument("--formal", action="store_true")
    parser.add_argument("--scope-manifest", type=Path,
                        help="predeclared scoped-formal inputs, cells and budgets")
    parser.add_argument("--fail-fast", action="store_true",
                        help="stop after first failed attempt; partial coverage always blocks acceptance")
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--timeout", type=float, default=None,
                        help="optional tighter timeout; declared event deadlines remain upper bounds")
    parser.add_argument("--windows-shell", type=Path, default=None,
                        help="absolute PowerShell executable for Windows session_end")
    parser.add_argument("--wrapper-override", default=None,
                        help="negative-testing only: replace every cell's wrapper; "
                             "refused together with --formal")
    args = parser.parse_args()
    scope = None
    if args.scope_manifest:
        try:
            scope = json.loads(args.scope_manifest.read_text(encoding="utf-8"))
            if (not isinstance(scope, dict) or set(scope) != {'schema', 'cells', 'attempts',
                    'baseline_runtime_digest', 'candidate_runtime_digest', 'budgets'}
                    or scope['schema'] != 'perf-scoped/v1'
                    or not isinstance(scope['cells'], list) or not scope['cells']
                    or len(scope['cells']) != len(set(scope['cells']))
                    or any(c not in cell_specs() for c in scope['cells'])
                    or type(scope['attempts']) is not int or scope['attempts'] < 20
                    or scope['attempts'] != args.attempts
                    or set(scope['budgets']) != ({'elapsed', 'peak_bytes'} if 'memory_stop' in scope['cells'] else {'elapsed'})):
                raise ValueError('invalid scope')
            for budget in scope['budgets'].values():
                if (not isinstance(budget, dict) or set(budget) != {'relative', 'absolute'}
                        or any(type(v) not in (int, float) or not math.isfinite(v) or v < 0
                               for v in budget.values())):
                    raise ValueError('invalid budget')
        except (OSError, ValueError, TypeError, KeyError) as exc:
            parser.error(f'invalid scope manifest: {exc}')
        if not args.formal or args.wrapper_override:
            parser.error('scope manifest requires --formal and no wrapper override')
    if args.formal and args.attempts < 20:
        parser.error("formal batches require at least 20 predeclared attempts per cell")
    if args.formal and args.wrapper_override:
        parser.error("wrapper overrides are negative-testing only and cannot be formal")
    if args.out.exists():
        parser.error(f"refusing to overwrite existing result {args.out}")

    if args.formal:
        try:
            require_source_only_trees(args.baseline, args.candidate)
        except (OSError, ValueError) as exc:
            parser.error(f"cannot verify source-only timing inputs: {exc}")

    hasher = load_hasher(args.candidate)
    baseline_digest = tree_digest(args.baseline, hasher) if hasher else "unavailable"
    candidate_digest = tree_digest(args.candidate, hasher) if hasher else "unavailable"
    identities = {
        "hasher": "candidate's tools/validation/acceptance_identity.py computes both trees",
        "in_process_imports": "fresh runtime, sibling modules and regular expressions",
        "baseline_tree": str(args.baseline),
        "candidate_tree": str(args.candidate),
        "baseline_runtime_digest": baseline_digest,
        "candidate_runtime_digest": candidate_digest,
        "baseline_sources": source_identities(args.baseline),
        "candidate_sources": source_identities(args.candidate),
        "driver_sha256": sha256_bytes(Path(__file__).read_bytes()),
        "process_owner_sha256": sha256_bytes((REPO / "scripts/cg_process_tree.py").read_bytes()),
        "wrapper_note": "exact hooks/hooks.json command per event via sh -c, "
                        "PLUGIN_ROOT bound per tree",
        "cell_union": "perf_ab event/lifecycle/memory cells + benchmark_stop Stop cells",
    }
    if args.formal and "unavailable" in (baseline_digest, candidate_digest):
        parser.error("formal batches require computable runtime identities for both trees")
    if scope and (scope['baseline_runtime_digest'] != baseline_digest or
                  scope['candidate_runtime_digest'] != candidate_digest):
        parser.error('scope manifest runtime identities differ')

    selected = args.cells.split(",") if args.cells is not None else list(cell_specs())
    if scope:
        if args.cells is not None and selected != scope['cells']:
            parser.error('cells differ from scope manifest')
        selected = scope['cells']
    if args.attempts <= 0 or (args.timeout is not None and
                              (args.timeout <= 0 or not math.isfinite(args.timeout))):
        parser.error("attempts and timeout must be positive and finite")
    if not all(selected) or len(set(selected)) != len(selected) or set(selected) - set(cell_specs()):
        parser.error("unknown, empty or duplicate cell selection")
    if args.formal and not scope and set(selected) != set(cell_specs()):
        parser.error("formal batches require the full registered cell profile")
    if scope and sys.platform == "win32" and selected == ["session_end"] and args.windows_shell is None:
        parser.error("Windows scoped session_end requires --windows-shell")
    shell_identity = None
    if args.windows_shell is not None:
        if selected != ["session_end"] or args.wrapper_override:
            parser.error("--windows-shell requires only session_end and the production wrapper")
        try:
            shell_identity = inspect_windows_shell(args.windows_shell)
            wrapper_hashes = preflight_windows_wrappers(shell_identity, {
                "baseline": load_wrapper(args.baseline, "SessionEnd"),
                "candidate": load_wrapper(args.candidate, "SessionEnd"),
            })
        except (OSError, ValueError, KeyError, TypeError) as exc:
            parser.error(f"Windows shell preflight failed: {exc}")
        identities["windows_shell"] = {"before": shell_identity, "after": None,
                                        "wrapper_sha256": wrapper_hashes}

    report = {"mode": "scoped-formal" if scope else ("formal" if args.formal else "diagnostic"),
              "predeclared_attempts_per_cell": args.attempts, "fail_fast": args.fail_fast,
              "identities": identities, "accepted": False, "cells": {},
              "planned_cells": selected, "coverage_complete": False,
              "full_profile": set(selected) == set(cell_specs()), "blocking_failures": 1,
              "execution_state": "running", "stop_reason": None,
              "measurement_policy": "whole-command absolute deadline before owned spawn; unrounded completion; recovery excluded; same candidate owner on both sides",
              "control_scope": "event wrappers only; seed, Stop runner and memory retain independent timeout routes",
              "acceptance_scope": "cell execution and semantic oracles; comparison targets and host/model acceptance are separate"}
    if scope:
        report['scope_manifest'] = scope
    args.out.parent.mkdir(parents=True, exist_ok=True)

    def persist() -> None:
        try:
            write_report(args.out, report)
        except Exception as exc:
            raise ReportPublicationError(f"{type(exc).__name__}: {exc}") from exc

    try:
        persist()
        cells = {name: cell_specs()[name] for name in selected}
        schedule = ["baseline", "candidate"] * args.attempts
        stop = False
        for cell, spec in cells.items():
            report["cells"][cell] = {
                "sides": {"baseline": {"raw_rows": []}, "candidate": {"raw_rows": []}},
                "interleaved_schedule": list(schedule),
            }
            sides = report["cells"][cell]["sides"]
            side_index = {"baseline": 0, "candidate": 0}
            for side in schedule:
                tree = args.baseline if side == "baseline" else args.candidate
                index = side_index[side]
                side_index[side] += 1
                row = {"index": index, "side": side, "outcome_class": "started",
                       "error": None, "assertion": None}
                sides[side]["raw_rows"].append(row)
                persist()
                home = None
                try:
                    home = Path(tempfile.mkdtemp(prefix=f"cg-perf-{cell}-{side}-"))
                    data_dir = home / "private"
                    data_dir.mkdir()
                    budget = spec["timeout"] if args.timeout is None else min(args.timeout, spec["timeout"])
                    wrapper = None if cell in {
                        "retention_maintenance", "terminal_read_large",
                        "terminal_read_small", "session_end_busy_locks"} else (
                        args.wrapper_override or load_wrapper(tree, spec["event"]))
                    seeded = True
                    if spec.get("seed"):
                        try:
                            seed_active_session(tree, data_dir, spec["seed"])
                            for pre in (spec.get("seed_events_extra", [])
                                        + spec.get("seed_events", [])):
                                seed_wrapper = args.wrapper_override or load_wrapper(tree, pre["hook_event_name"])
                                timing = run_event(seed_wrapper, tree, data_dir,
                                                   json.dumps(pre, ensure_ascii=False).encode(), budget)
                                if timing["error"] or timing["returncode"] != 0:
                                    row.update(retain_home=timing.get("retain_home", False),
                                               stop_batch=timing.get("stop_batch", False),
                                               process_lifetime=timing.get("process_lifetime"))
                                    raise RuntimeError("seed event failed")
                        except Exception as exc:  # noqa: BLE001 - retain seed failure
                            row.update(outcome_class="seed_failed", error=str(exc)[:200])
                            if not (row.get("process_lifetime") or {}).get("recovery_complete"):
                                row.update(retain_home=True, stop_batch=True,
                                           process_scope="seed exception without verified event lifetime")
                            seeded = False
                    if seeded:
                        if cell == "lifecycle_matched":
                            result = run_lifecycle_attempt(wrapper, tree, data_dir,
                                                           min(budget, 10.0),
                                                           wrapper_override=bool(args.wrapper_override))
                        elif cell == "memory_stop":
                            result = run_memory_attempt(tree, data_dir)
                        elif cell == "retention_maintenance":
                            result = run_retention_attempt(tree, data_dir)
                        elif cell == "terminal_read_large":
                            result = run_terminal_read_attempt(tree, data_dir)
                        elif cell == "terminal_read_small":
                            result = run_terminal_read_small_attempt(tree, data_dir)
                        elif cell == "session_end_busy_locks":
                            result = run_busy_lock_session_end_attempt(
                                tree, data_dir)
                        elif cell == "stop_s1":
                            result = run_stop_cell(tree, 1, home)
                        else:
                            if shell_identity is None:
                                result = run_standard_attempt(wrapper, tree, cell, spec, data_dir, budget)
                            else:
                                result = run_standard_attempt(wrapper, tree, cell, spec, data_dir, budget,
                                                              windows_shell=shell_identity["path"])
                        row.update(result)
                        row["host_deadline"] = budget
                except BaseException as exc:  # preserve event ownership on interruption
                    timing = getattr(exc, "perf_event_timing", None)
                    if timing is not None:
                        row.update(report_row(timing))
                    else:
                        row.update(retain_home=True, stop_batch=True,
                                   process_lifetime={"recovery_complete": False,
                                                     "error": "exception_without_owned_event_evidence"})
                    if not isinstance(exc, Exception):
                        raise
                    row.update(outcome_class="driver_error", error=f"{type(exc).__name__}: {exc}"[:200])
                finally:
                    # Actual event bytes reach disk BEFORE potentially failing
                    # HOME deletion. A publisher failure leaves HOME untouched.
                    if home is not None:
                        row["home_cleanup"] = {"status": "pending", "path": str(home)}
                    persist()
                    if home is not None:
                        if row.get("retain_home"):
                            row["home_cleanup"] = {"status": "retained", "path": str(home)}
                        else:
                            try:
                                worker_mode = (_session_end_worker_mode(tree)
                                               if cell in {"session_end", "session_end_busy_locks"}
                                               else "disabled")
                                terminal = None
                                if worker_mode == "automatic":
                                    terminal = _wait_session_end_worker(
                                        data_dir, time.monotonic() + PERF_WORKER_SETTLE_SECONDS)
                                if worker_mode == "unknown" or (
                                        worker_mode == "automatic" and terminal is None):
                                    row["home_cleanup"] = {
                                        "status": "worker_pending", "path": str(home),
                                        "worker_mode": worker_mode}
                                    row["stop_batch"] = True
                                else:
                                    shutil.rmtree(home)
                                    row["home_cleanup"] = {"status": "removed"}
                                    if terminal is not None:
                                        row["home_cleanup"]["worker_terminal"] = terminal
                            except Exception as exc:
                                row["home_cleanup"] = {"status": "error", "path": str(home),
                                                       "error": f"{type(exc).__name__}: {exc}"[:200]}
                                row["stop_batch"] = True
                    persist()
                bad = row_failed(row)
                if row.get("stop_batch") or (args.fail_fast and bad):
                    stop = True
                    report["execution_state"] = "stopped"
                    report["stop_reason"] = "control_failure" if row.get("stop_batch") else "fail_fast"
                    break
            if stop:
                break
        if args.formal:
            require_source_only_trees(args.baseline, args.candidate)
            report["identities"]["source_bytecode"] = "absent_before_and_after"
        if not stop:
            report["execution_state"] = "completed"
        if shell_identity is not None:
            try:
                observed_after = inspect_windows_shell(Path(shell_identity["path"]))
                report["identities"]["windows_shell"]["after"] = observed_after
                if observed_after != shell_identity:
                    report["driver_failure"] = "Windows shell identity changed during sampling"
            except (OSError, ValueError) as exc:
                report["driver_failure"] = "Windows shell identity unavailable after sampling: " + type(exc).__name__
        finalize_report(report, selected, args.attempts)
        persist()
    except ReportPublicationError as exc:
        # Do not recursively call the publisher that just failed. Keep raw and
        # .partial unchanged; one exclusive sidecar preserves in-memory rows.
        report["publication_failure"] = str(exc)[:400]
        report["execution_state"] = "publication_failed"
        finalize_report(report, selected, args.attempts)
        report["accepted"] = False
        report["blocking_failures"] = max(1, report["blocking_failures"])
        try:
            with args.out.with_name(args.out.name + ".failure.json").open(
                    "x", encoding="utf-8") as stream:
                json.dump(report, stream, ensure_ascii=False, indent=2)
                stream.write("\n")
        except Exception as fallback:
            print(f"performance report sidecar failed: {type(fallback).__name__}", file=sys.stderr)
        print(f"performance report publication failed: {exc}", file=sys.stderr)
        return 1
    except BaseException as exc:
        report["driver_failure"] = f"{type(exc).__name__}: {exc}"[:400]
        report["execution_state"] = "interrupted"
        finalize_report(report, selected, args.attempts)
        try:
            persist()
        except ReportPublicationError as publication:
            # No recursive terminal rewrite after this second, distinct failure.
            print(f"performance terminal publication failed: {publication}", file=sys.stderr)
        return 1
    print(json.dumps({"accepted": report["accepted"]}))
    return 0 if report["accepted"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
