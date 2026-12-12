#!/usr/bin/env python3
"""Capture S2/S4 SessionEnd and ordinary Hook A/B timing on isolated data.

This development driver records observations and does not decide release
acceptance. It reuses perf_ab's full configured Hook command and process
owner. All fixtures, raw rows and worker homes are retained under --work-dir.
Existing files are never replaced. Run the same tree on both sides for A/A.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from unittest import mock

if __name__ == "__main__":
    sys.dont_write_bytecode = True

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'tools' / 'validation'))
import perf_ab  # noqa: E402

CELLS = ('S2_auto', 'S2_disabled', 'S4_auto', 'S4_disabled', 'short', 'lifecycle')
SEED_SCRIPT = r'''
import json, os, sys
from pathlib import Path
root=Path(sys.argv[1]); data=Path(sys.argv[2]); shape=sys.argv[3]
sys.path.insert(0,str(root / 'tools' / 'validation'))
import stop_performance_fixture as fixture
cg=fixture.load_runtime()
built=fixture.build_session(cg,str(data),shape)
print(json.dumps({'session':built['session_id'], 'event':built['stop_event'],
                  'counters':built['counters'], 'integrity':built['state_integrity']}))
'''


def child_env(case: Path, *, disable: bool = False) -> dict[str, str]:
    env = dict(os.environ)
    for key in ('PLUGIN_ROOT', 'PLUGIN_DATA', 'CLAUDE_PLUGIN_DATA',
                'CONTEXT_GUARD_DATA_DIR', 'CONTEXT_GUARD_DISABLE_RETENTION_TRIGGER',
                'CODEX_ROLLOUT_TRACE_ROOT'):
        env.pop(key, None)
    env.update(HOME=str(case), USERPROFILE=str(case), CODEX_HOME=str(case / 'codex'),
               CONTEXT_GUARD_DATA_DIR=str(case / 'data'), PYTHONDONTWRITEBYTECODE='1')
    if disable:
        env['CONTEXT_GUARD_DISABLE_RETENTION_TRIGGER'] = '1'
    return env


def write_exclusive(path: Path, value: dict) -> None:
    with path.open('x', encoding='utf-8', newline='\n') as f:
        json.dump(value, f, ensure_ascii=False, indent=2)
        f.write('\n')


def write_progress(path: Path, value: dict) -> None:
    """Atomically replace only our exclusively-created report."""
    with tempfile.NamedTemporaryFile('w', encoding='utf-8', newline='\n',
                                     dir=path.parent, prefix='.recovery-timing-',
                                     delete=False) as f:
        temporary = Path(f.name)
        json.dump(value, f, ensure_ascii=False, indent=2)
        f.write('\n')
        f.flush()
        os.fsync(f.fileno())
    os.replace(temporary, path)


def seed(tree: Path, directory: Path, shape: str) -> dict:
    directory.mkdir(parents=True)
    result = subprocess.run([sys.executable, '-B', '-c', SEED_SCRIPT,
                             str(tree), str(directory / 'data'), shape],
                            env=child_env(directory), capture_output=True,
                            text=True, timeout=300, check=False)
    if result.returncode:
        raise RuntimeError('fixture construction failed: ' + result.stderr[-600:])
    value = json.loads(result.stdout)
    if value.get('integrity') != 'ok':
        raise RuntimeError('fixture integrity was not ok')
    return value


def session_end_observation(tree: Path, source: Path, shape: str, disabled: bool,
                            fixture: dict, case: Path, shell: str | None) -> dict:
    case.mkdir(parents=True)
    data = case / 'data'
    shutil.copytree(source / 'data', data)
    session = fixture['session']
    state_file = data / 'sessions-v2' / session / 'state.json'
    old = json.loads(state_file.read_text(encoding='utf-8'))
    event = dict(fixture['event'], hook_event_name='SessionEnd')
    event.pop('last_assistant_message', None)
    payload = json.dumps(event, ensure_ascii=False).encode('utf-8')
    env = child_env(case, disable=disabled)
    wrapper = perf_ab.load_wrapper(tree, 'SessionEnd')
    # perf_ab inherits its environment and owns the child process tree. The
    # test process itself does not point at the user's production data.
    with mock.patch.dict(os.environ, env, clear=True):
        timing = perf_ab.run_event(wrapper, tree, data, payload, 3.0, windows_shell=shell)
    row = perf_ab.report_row(timing)
    row['shape'] = shape
    row['maintenance'] = 'disabled' if disabled else 'default'
    row['assertion'] = 'event_failed'
    row['retained_case'] = str(case)
    row['payload_sha256'] = hashlib.sha256(payload).hexdigest()
    row['wrapper_sha256'] = hashlib.sha256(wrapper.encode()).hexdigest()
    if not timing['error'] and timing['returncode'] == 0:
        try:
            wire = json.loads(timing['_stdout'].decode('utf-8'))
            state = json.loads(state_file.read_text(encoding='utf-8'))
            recovery = json.loads((state_file.parent / 'recovery.json').read_text(encoding='utf-8'))
            packet_hash = hashlib.sha256(recovery['packet'].encode('utf-8')).hexdigest()
            same_business = all(state.get(k) == old.get(k) for k in
                                ('prompts', 'requirements', 'acceptance_items', 'wait_conditions'))
            row['assertion'] = ('ok' if wire == {} and state['session']['ended_at']
                                and state['integrity']['status'] == 'ok' and same_business
                                and recovery['state_hash'] == state['content_hash']
                                and recovery['packet_sha256'] == packet_hash else 'state_or_wire_mismatch')
        except (OSError, ValueError, TypeError, KeyError) as exc:
            row['assertion'] = 'state_unavailable:' + type(exc).__name__
    if not disabled and not timing['error']:
        terminal = perf_ab._wait_session_end_worker(data, time.monotonic() + perf_ab.PERF_WORKER_SETTLE_SECONDS)
        row['worker'] = 'completed' if terminal is not None else 'unknown'
        if terminal is None:
            row['assertion'] = 'worker_unobserved'
    elif disabled:
        controls = data / 'sessions-v2' / '.locks'
        present = any((controls / name).exists() for name in
                      ('retention-trigger.json', 'retention-trigger.claim'))
        row['worker'] = 'unexpected_trigger' if present else 'disabled'
        if present:
            row['assertion'] = 'unexpected_maintenance_trigger'
    else:
        row['worker'] = 'unobserved_after_event_failure'
    return row


def main(argv=None) -> int:
    with perf_ab.no_bytecode_writes():
        return _main(argv)


def _main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--baseline', type=Path, required=True)
    ap.add_argument('--candidate', type=Path, required=True)
    ap.add_argument('--work-dir', type=Path, required=True, help='new directory outside both source trees')
    ap.add_argument('--attempts', type=int, default=1)
    ap.add_argument('--cells', default=','.join(CELLS))
    ap.add_argument('--windows-shell', help='PowerShell executable for SessionEnd on Windows')
    args = ap.parse_args(argv)
    if args.attempts < 1:
        ap.error('attempts must be positive')
    cells = args.cells.split(',')
    if not cells or len(set(cells)) != len(cells) or set(cells) - set(CELLS):
        ap.error('unknown or duplicate cells')
    trees = {'baseline': args.baseline.resolve(strict=True),
             'candidate': args.candidate.resolve(strict=True)}
    try:
        perf_ab.require_source_only_trees(*trees.values())
    except (OSError, ValueError) as exc:
        ap.error(f"cannot verify source-only timing inputs: {exc}")

    work = args.work_dir.resolve()
    if any(work == tree or tree in work.parents for tree in trees.values()):
        ap.error('work directory must be outside the source trees')
    work.mkdir(parents=True, exist_ok=False)
    report_path = work / 'recovery-timing.json'
    hasher = perf_ab.load_hasher(trees['candidate'])
    if hasher is None:
        raise RuntimeError('candidate hasher unavailable')
    identities = {side: perf_ab.tree_digest(tree, hasher) for side, tree in trees.items()}
    sources = {side: perf_ab.source_identities(tree) for side, tree in trees.items()}
    if 'unavailable' in identities.values():
        raise RuntimeError('runtime identity unavailable')
    report = {'schema':'recovery-timing/v1', 'status':'running', 'attempts':args.attempts,
              'platform':platform.platform(), 'python':sys.version,
              'driver_interpreter':str(Path(sys.executable).resolve()),
              'hook_interpreter':'resolved by the unmodified configured Hook wrapper',
              'runtime_digests':identities, 'source_digests':sources, 'cells':cells, 'rows':[],
              'comparison': ('same-runtime-noise' if identities['baseline'] == identities['candidate']
                             else 'candidate-versus-baseline'),
              'driver_sha256':hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
              'note':'diagnostic measurements, not release acceptance'}
    write_exclusive(report_path, report)
    failed = False
    def assert_unchanged(side: str) -> None:
        tree = trees[side]
        if (perf_ab.tree_digest(tree, hasher) != identities[side]
                or perf_ab.source_identities(tree) != sources[side]):
            raise RuntimeError('source changed during measurement: ' + side)
    try:
        for cell in [c for c in cells if c.startswith('S')]:
            fixture_path = 'tools/validation/stop_performance_fixture.py'
            if sources['baseline'].get(fixture_path) != sources['candidate'].get(fixture_path):
                raise RuntimeError('fixture generators differ between compared runtimes')
            shape, mode = cell.split('_')
            fixture = {}
            for side, tree in trees.items():
                assert_unchanged(side)
                source = work / 'seeds' / side / shape
                if source.exists():
                    fixture[side] = json.loads((source / 'fixture.json').read_text(encoding='utf-8'))
                else:
                    fixture[side] = seed(tree, source, shape)
                    write_exclusive(source / 'fixture.json', fixture[side])
                assert_unchanged(side)
            if fixture['baseline']['counters'] != fixture['candidate']['counters']:
                raise RuntimeError('fixture dimensions differ between compared runtimes')
            for index in range(args.attempts):
                order = ('baseline', 'candidate') if index % 2 == 0 else ('candidate', 'baseline')
                for side in order:
                    row = {'cell':cell, 'side':side, 'index':index, 'assertion':'started'}
                    report['rows'].append(row)
                    write_progress(report_path, report)
                    try:
                        assert_unchanged(side)
                        row.update(session_end_observation(
                            trees[side], work / 'seeds' / side / shape, shape,
                            mode == 'disabled', fixture[side],
                            work / 'samples' / cell / side / str(index), args.windows_shell))
                        assert_unchanged(side)
                    except Exception as exc:  # preserve unfinished attempt
                        row['assertion'] = 'driver_error:' + type(exc).__name__
                        row['error'] = str(exc)[:400]
                    if row['assertion'] != 'ok':
                        failed = True
                    write_progress(report_path, report)
                    if str(row.get('error', '')).startswith('source changed during measurement:'):
                        raise RuntimeError(str(row['error']))
        standard = []
        if 'short' in cells:
            standard += ['pretool_safe', 'posttool_active']
        if 'lifecycle' in cells:
            standard += ['lifecycle_matched']
        if standard:
            child_output = work / 'ordinary-timing.json'
            child_envs = child_env(work / 'ordinary-run')
            cmd = [sys.executable, '-B', str(ROOT / 'tools' / 'validation' / 'perf_ab.py'),
                   '--baseline', str(trees['baseline']), '--candidate', str(trees['candidate']),
                   '--attempts', str(args.attempts), '--cells', ','.join(standard), '--out', str(child_output)]
            for side in trees:
                assert_unchanged(side)
            result = subprocess.run(cmd, env=child_envs, check=False)
            for side in trees:
                assert_unchanged(side)
            report['ordinary_result'] = {'path':str(child_output), 'returncode':result.returncode}
            failed |= result.returncode != 0
        perf_ab.require_source_only_trees(*trees.values())
        report['source_bytecode'] = 'absent_before_and_after'
        report['status'] = 'failed' if failed else 'observed'
    except Exception as exc:
        report.update(status='driver_failed', error=type(exc).__name__ + ': ' + str(exc)[:400])
        failed = True
    finally:
        write_progress(report_path, report)
    return int(failed)


if __name__ == '__main__':
    raise SystemExit(main())
