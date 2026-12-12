"""Interrupted prompt transactions preserve source and committed state."""
import json
import unittest
from pathlib import Path
from unittest import mock

from tests import test_host_terminal_wire as wire

cg = wire.cg


class InterruptedPromptJournalTests(unittest.TestCase):
    def setUp(self):
        self.h = wire.HostTerminalWireTests()
        self.h.setUp()
        self.addCleanup(self.h.doCleanups)
        self.h.start('请修改 a.py。')
        self.path = self.h.root / 'private/sessions-v2' / self.h.session_id
        self.h.turn_id = 'next'

    def submit(self, text='请修改 b.py。'):
        return cg.safe_dispatch(self.h.event('UserPromptSubmit', prompt=text))

    def precompact(self):
        return cg.safe_dispatch(self.h.event('PreCompact'))

    def read(self):
        return json.loads((self.path / 'state.json').read_text(encoding='utf-8'))

    def test_save_failure_recovers_staged_prompt_on_next_event(self):
        before = self.read()
        with mock.patch.object(cg, 'save_state', side_effect=OSError('injected')):
            result = self.submit()
        self.assertIn('warning', result.get('systemMessage', '').lower())
        self.assertTrue((self.path / cg._PROMPT_TRANSACTION_FILENAME).is_file())
        self.assertEqual(self.read(), before)
        self.assertEqual(self.precompact(), {'continue': True})
        state = self.read()
        self.assertEqual(state['integrity']['status'], 'ok')
        self.assertEqual([p['id'] for p in state['prompts']], ['P0001', 'P0002', 'P0003'])
        self.assertTrue(any('b.py' in r['text'] for r in state['requirements']))
        self.assertFalse((self.path / cg._PROMPT_TRANSACTION_FILENAME).exists())
        self.assertEqual(self.precompact(), {'continue': True})
        self.assertEqual(len(self.read()['prompts']), 3)

    def test_failure_before_stage_preserves_prior_state_and_blocks_completion(self):
        before = self.read()
        real = cg.atomic_write_json
        def fail_stage(path, value, **kwargs):
            if path.name == cg._PROMPT_TRANSACTION_FILENAME:
                raise OSError('injected')
            return real(path, value, **kwargs)
        with mock.patch.object(cg, 'atomic_write_json', side_effect=fail_stage):
            self.submit()
        self.assertEqual(before, self.read())
        self.assertTrue((self.path / 'prompts/P0003.json').exists())
        self.assertFalse(self.precompact().get('continue', True))
        self.assertFalse(cg.safe_dispatch(self.h.event('Stop', last_assistant_message='任务已完成。')).get('continue', True))
        protected, reason = cg._retention_state_facts(self.path)
        self.assertIsNone(protected)
        self.assertEqual(reason, 'prompt_catalog_incomplete')
        self.h.turn_id = 'again'
        self.submit('请修改 c.py。')
        state = self.read()
        self.assertEqual(state['integrity']['status'], 'failed')
        self.assertEqual(state['requirements'][:len(before['requirements'])], before['requirements'])
        records = cg.prompt_records_from_disk(self.path)
        seqs = [r['core_event_seq'] for r in records]
        self.assertEqual(len(seqs), len(set(seqs)))
        self.assertEqual([r['id'] for r in records], ['P0001', 'P0002', 'P0003', 'P0004'])
        self.assertFalse(self.precompact().get('continue', True))

    def test_first_prompt_can_recover_without_committed_state(self):
        self.h.session_id = 'new-session'
        fresh = self.h.root / 'private/sessions-v2/new-session'
        with mock.patch.object(cg, 'save_state', side_effect=OSError('injected')):
            self.submit('请读取 new.txt。')
        self.assertFalse((fresh / 'state.json').exists())
        self.assertTrue((fresh / cg._PROMPT_TRANSACTION_FILENAME).is_file())
        self.assertEqual(self.precompact(), {'continue': True})
        state = json.loads((fresh / 'state.json').read_text(encoding='utf-8'))
        self.assertEqual(len(state['prompts']), 1)
        self.assertIn('new.txt', state['requirements'][0]['text'])

    def test_pending_transaction_with_wrong_base_preserves_committed_state(self):
        before = self.read()
        with mock.patch.object(cg, 'save_state', side_effect=OSError('injected')):
            self.submit()
        stage = self.path / cg._PROMPT_TRANSACTION_FILENAME
        obj = json.loads(stage.read_text(encoding='utf-8'))
        obj['base_hash'] = '0' * 64
        stage.write_text(json.dumps(obj), encoding='utf-8')
        self.assertFalse(self.precompact().get('continue', True))
        self.assertEqual(self.read(), before)
        self.assertTrue(stage.exists())

    def test_missing_unit_binding_keeps_stage_untrusted(self):
        before = self.read()
        with mock.patch.object(cg, 'save_state', side_effect=OSError('injected')):
            self.submit()
        (self.path / 'prompts/units/P0003.json').unlink()
        self.assertFalse(self.precompact().get('continue', True))
        self.assertEqual(self.read(), before)
        self.assertTrue((self.path / cg._PROMPT_TRANSACTION_FILENAME).exists())

    def test_pending_state_is_protected_from_cleanup(self):
        with mock.patch.object(cg, 'save_state', side_effect=OSError('injected')):
            self.submit()
        state, reason = cg._retention_state_facts(self.path)
        self.assertIsNone(state)
        self.assertEqual(reason, 'prompt_catalog_incomplete')

    def test_committed_prompt_with_pending_stage_is_not_replayed(self):
        real_unlink = Path.unlink
        def fail_unlink(path, *args, **kwargs):
            if path.name == cg._PROMPT_TRANSACTION_FILENAME:
                raise OSError('injected')
            return real_unlink(path, *args, **kwargs)
        with mock.patch.object(Path, 'unlink', fail_unlink):
            self.submit()
        self.assertTrue((self.path / cg._PROMPT_TRANSACTION_FILENAME).exists())
        self.assertEqual(self.precompact(), {'continue': True})
        self.assertEqual([p['id'] for p in self.read()['prompts']], ['P0001', 'P0002', 'P0003'])
        self.assertFalse((self.path / cg._PROMPT_TRANSACTION_FILENAME).exists())

    def test_tampered_stage_fails_closed_and_preserves_original_state(self):
        before = self.read()
        with mock.patch.object(cg, 'save_state', side_effect=OSError('injected')):
            self.submit()
        stage = self.path / cg._PROMPT_TRANSACTION_FILENAME
        obj = json.loads(stage.read_text(encoding='utf-8'))
        obj['state']['requirements'] = []
        stage.write_text(json.dumps(obj), encoding='utf-8')
        self.assertFalse(self.precompact().get('continue', True))
        self.assertEqual(self.read(), before)
        self.assertTrue(stage.exists())

    def test_old_catalog_ahead_is_rejected_after_later_tool_watermark(self):
        real = cg.atomic_write_json
        def fail_stage(path, value, **kwargs):
            if path.name == cg._PROMPT_TRANSACTION_FILENAME:
                raise OSError('injected')
            return real(path, value, **kwargs)
        with mock.patch.object(cg, 'atomic_write_json', side_effect=fail_stage):
            self.submit()
        self.h.command('later-tool', 'echo ok', stdout='ok\n')
        # Even if the PostToolUse watermark has advanced beyond the orphan,
        # the missing identity cannot disappear from the catalog check.
        self.assertFalse(self.precompact().get('continue', True))

    def test_ordinary_posttool_does_not_scan_catalog(self):
        with mock.patch.object(cg, '_prompt_catalog_names_match', side_effect=AssertionError('scan')):
            self.h.command('tool', 'echo ok', stdout='ok\n')

    def test_same_text_events_are_independent(self):
        self.submit('请修改 b.py。')
        self.submit('请修改 b.py。')
        self.assertEqual([p['id'] for p in self.read()['prompts']], ['P0001', 'P0002', 'P0003', 'P0004'])


if __name__ == '__main__':
    unittest.main()
