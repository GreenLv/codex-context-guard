"""The recovery timing driver retains failures and checks real outcomes."""
import hashlib
import importlib.util
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location(
    'benchmark_recovery_sessions', ROOT / 'tools/validation/benchmark_recovery_sessions.py')
driver = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(driver)


class RecoveryTimingTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix='cg-recovery-driver-test-')
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)
        self.tree = self.base / 'tree'
        self.tree.mkdir()

    def test_recovery_refuses_an_asymmetrically_cached_export(self):
        for side in ("baseline", "candidate"):
            with self.subTest(side=side), tempfile.TemporaryDirectory() as tmp:
                trees = {name: Path(tmp) / name for name in ("baseline", "candidate")}
                for tree in trees.values():
                    tree.mkdir()
                cache = trees[side] / "scripts/__pycache__/context_guard.pyc"
                cache.parent.mkdir(parents=True)
                cache.write_bytes(b"existing")
                work = Path(tmp) / "observations"
                with mock.patch.object(driver.perf_ab, "load_hasher") as load, self.assertRaises(SystemExit):
                    driver.main(["--baseline", str(trees["baseline"]),
                                 "--candidate", str(trees["candidate"]),
                                 "--cells", "S2_auto", "--work-dir", str(work)])
                load.assert_not_called()
                self.assertEqual(cache.read_bytes(), b"existing")
                self.assertFalse(work.exists())

    def test_environment_isolates_host_and_preserves_trigger_mode(self):
        with mock.patch.dict(os.environ, {'PLUGIN_DATA':'production',
                                       'CONTEXT_GUARD_DISABLE_RETENTION_TRIGGER':'1'}):
            env = driver.child_env(self.base / 'case')
            self.assertNotIn('PLUGIN_DATA', env)
            self.assertNotIn('CONTEXT_GUARD_DISABLE_RETENTION_TRIGGER', env)
            self.assertEqual(env['CONTEXT_GUARD_DATA_DIR'], str(self.base / 'case/data'))
            self.assertEqual(driver.child_env(self.base / 'case', disable=True)
                             ['CONTEXT_GUARD_DISABLE_RETENTION_TRIGGER'], '1')
        self.assertNotEqual(env['CONTEXT_GUARD_DATA_DIR'], os.environ.get('CONTEXT_GUARD_DATA_DIR'))

    def test_report_atomic_failure_leaves_prior_complete_json(self):
        path = self.base / 'report.json'
        driver.write_exclusive(path, {'status':'started'})
        with mock.patch.object(driver.os, 'replace', side_effect=OSError('injected')):
            with self.assertRaises(OSError):
                driver.write_progress(path, {'status':'finished'})
        self.assertEqual(json.loads(path.read_text()), {'status':'started'})
        with self.assertRaises(FileExistsError):
            driver.write_exclusive(path, {'status':'overwritten'})

    def test_stable_ab_schedule_and_failed_rows_are_preserved(self):
        def seed(_tree, directory, _shape):
            directory.mkdir(parents=True)
            return {'session':'sample', 'event':{}, 'counters':{'prompts':1}, 'integrity':'ok'}
        def observation(_tree, _source, _shape, _disabled, _fixture, case, _shell):
            case.mkdir(parents=True)
            return {'assertion':'failure' if case.parts[-2:] == ('candidate', '0') else 'ok'}
        with mock.patch.object(driver.perf_ab, 'load_hasher', return_value=object()), \
             mock.patch.object(driver.perf_ab, 'tree_digest', return_value='a'*64), \
             mock.patch.object(driver, 'seed', side_effect=seed), \
             mock.patch.object(driver, 'session_end_observation', side_effect=observation):
            rc = driver.main(['--baseline',str(self.tree),'--candidate',str(self.tree),
                              '--work-dir',str(self.base/'report'), '--cells','S2_disabled',
                              '--attempts','2'])
        self.assertEqual(rc, 1)
        data = json.loads((self.base/'report/recovery-timing.json').read_text())
        self.assertEqual(data['status'], 'failed')
        self.assertEqual(data['comparison'], 'same-runtime-noise')
        self.assertEqual([(r['side'],r['index']) for r in data['rows']],
                         [('baseline',0),('candidate',0),('candidate',1),('baseline',1)])
        self.assertEqual(data['rows'][1]['assertion'], 'failure')
        self.assertTrue((self.base/'report/samples/S2_disabled/candidate/0').is_dir())

    def test_session_end_requires_persisted_recovery_and_empty_wire(self):
        fixture = {'session':'s', 'event':{'session_id':'s', 'last_assistant_message':'x'}}
        source = self.base/'source'
        state_path = source/'data/sessions-v2/s/state.json'
        state_path.parent.mkdir(parents=True)
        state = {'session':{'ended_at':None}, 'integrity':{'status':'ok'},
                 'content_hash':'abc', 'prompts':[], 'requirements':[],
                 'acceptance_items':[], 'wait_conditions':[]}
        state_path.write_text(json.dumps(state))
        def run(_wrapper, _tree, data, _payload, _timeout, **_kwargs):
            self.assertEqual(os.environ['CONTEXT_GUARD_DISABLE_RETENTION_TRIGGER'], '1')
            current = dict(state)
            current['session'] = {'ended_at':'2026-01-01'}
            current_path = data/'sessions-v2/s/state.json'
            current_path.write_text(json.dumps(current))
            packet = 'recovery'
            (current_path.parent/'recovery.json').write_text(json.dumps({
                'packet':packet, 'state_hash':'abc',
                'packet_sha256':hashlib.sha256(packet.encode()).hexdigest()}))
            return {'elapsed':.1, 'returncode':0, 'error':None,
                    '_stdout':b'{}', '_stderr':b''}
        with mock.patch.object(driver.perf_ab, 'load_wrapper', return_value='fake'), \
             mock.patch.object(driver.perf_ab, 'run_event', side_effect=run):
            row = driver.session_end_observation(self.tree, source, 'S2', True,
                                                 fixture, self.base/'case', None)
        self.assertEqual(row['assertion'], 'ok')
        self.assertEqual(row['worker'], 'disabled')
        self.assertTrue(Path(row['retained_case']).is_dir())

    def test_maintenance_must_finish_before_default_mode_is_passed(self):
        fixture = {'session':'s', 'event':{'session_id':'s'}}
        source = self.base/'source'
        state_path = source/'data/sessions-v2/s/state.json'
        state_path.parent.mkdir(parents=True)
        state_path.write_text('{}')
        timing = {'elapsed':.1, 'returncode':0, 'error':None,
                  '_stdout':b'{}', '_stderr':b''}
        with mock.patch.object(driver.perf_ab, 'load_wrapper', return_value='fake'), \
             mock.patch.object(driver.perf_ab, 'run_event', return_value=timing), \
             mock.patch.object(driver.perf_ab, '_wait_session_end_worker', return_value=None):
            row = driver.session_end_observation(self.tree, source, 'S2', False,
                                                 fixture, self.base/'case', None)
        self.assertEqual(row['assertion'], 'worker_unobserved')
        self.assertEqual(row['worker'], 'unknown')

    def test_mismatched_fixture_is_not_timed(self):
        def seed(_tree, directory, _shape):
            directory.mkdir(parents=True)
            return {'counters':{'items':int(directory.parts[-2] == 'candidate')}}
        with mock.patch.object(driver.perf_ab, 'load_hasher', return_value=object()), \
             mock.patch.object(driver.perf_ab, 'tree_digest', return_value='a'*64), \
             mock.patch.object(driver, 'seed', side_effect=seed), \
             mock.patch.object(driver, 'session_end_observation') as timing:
            rc = driver.main(['--baseline',str(self.tree),'--candidate',str(self.tree),
                              '--work-dir',str(self.base/'report'), '--cells','S2_auto'])
        self.assertEqual(rc, 1)
        timing.assert_not_called()
        data = json.loads((self.base/'report/recovery-timing.json').read_text())
        self.assertEqual(data['status'], 'driver_failed')
        self.assertEqual(data['rows'], [])

    def test_existing_output_and_in_source_output_are_refused(self):
        work = self.tree/'in-tree'
        with self.assertRaises(SystemExit):
            driver.main(['--baseline',str(self.tree),'--candidate',str(self.tree),
                         '--work-dir',str(work), '--cells','S2_auto'])
        (self.base/'already').mkdir()
        with self.assertRaises(FileExistsError):
            driver.main(['--baseline',str(self.tree),'--candidate',str(self.tree),
                         '--work-dir',str(self.base/'already'), '--cells','S2_auto'])


if __name__ == '__main__':
    unittest.main()
