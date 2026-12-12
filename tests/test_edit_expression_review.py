"""Common file-edit language must not certify an unchanged readback."""
import unittest
from unittest import mock

from tests import test_host_terminal_wire as wire

cg = wire.cg


class EditExpressionReviewTests(unittest.TestCase):
    def use_host(self):
        h = wire.HostTerminalWireTests()
        h.setUp()
        self.addCleanup(h.doCleanups)
        target = h.cwd / 'config.txt'
        h.write_file(target, 'before\n')
        return h, target

    def test_read_only_never_certifies_direct_edit_or_mixed_review_edit(self):
        templates = (
            '请编辑 {p}。', '请更改 {p} 的设置。', '请删掉 {p} 中的错误设置。',
            '请先检查 {p} 并按需要修改。', 'Please change {p}.',
            'Please update {p}.', 'Please alter {p}.', 'Please rewrite {p}.',
            'Please remove the obsolete setting from {p}.',
            'Please review and edit {p}.',
        )
        for index, template in enumerate(templates):
            with self.subTest(template=template):
                h, target = self.use_host()
                h.session_id = f'edit-{index}'
                h.rows = [h.record('session_meta', {'id': h.session_id, 'session_id': h.session_id})]
                h.write_rows()
                h.start(template.format(p=target))
                h.readback('only-read', target, 'before\n')
                self.assertEqual(cg.dispatch(h.event('Stop', last_assistant_message='任务已完成。')), {})
                state = h.state()
                self.assertNotEqual(state['requirements'][0]['status'], 'pass')
                self.assertNotEqual(state['decision_log'][-1]['outcome'], 'auto_complete_verified')

    def test_simple_edit_is_silently_certified_after_real_patch_and_readback(self):
        templates = ('请编辑 {p}。', '请更改 {p}。', 'Please change {p}.',
                     'Please update {p}.', 'Please alter {p}.', 'Please rewrite {p}.')
        for index, template in enumerate(templates):
            with self.subTest(template=template):
                h, target = self.use_host()
                h.session_id = f'positive-{index}'
                h.rows = [h.record('session_meta', {'id': h.session_id, 'session_id': h.session_id})]
                h.write_rows()
                h.start(template.format(p=target))
                h.patch('patch', target, 'before\n', 'after\n')
                h.readback('read', target, 'after\n')
                self.assertEqual(cg.dispatch(h.event('Stop', last_assistant_message='任务已完成。')), {})
                self.assertEqual(h.state()['requirements'][0]['status'], 'pass')

    def test_explicit_checkpoint_respects_direct_and_mixed_edit_sources(self):
        for template in ('请编辑 {p}。', '请先检查 {p} 并按需要修改。',
                         'Please change {p}.', 'Please review and edit {p}.'):
            with self.subTest(template=template):
                h, target = self.use_host()
                with mock.patch.object(cg.secrets, 'token_urlsafe', return_value='fixture-token'):
                    h.start(template.format(p=target))
                h.readback('read', target, 'before\n')
                with self.assertRaisesRegex(ValueError, 'no verified current edit result'):
                    cg.stage_private_checkpoint(h.root / 'private', h.session_id, h.turn_id,
                                                'fixture-token', ['R001=E0001'], [])

    def test_explicit_checkpoint_can_accept_a_verified_new_edit_expression(self):
        h, target = self.use_host()
        with mock.patch.object(cg.secrets, 'token_urlsafe', return_value='fixture-token'):
            h.start(f'请编辑 {target}。')
        h.patch('patch', target, 'before\n', 'after\n')
        h.readback('read', target, 'after\n')
        cg.stage_private_checkpoint(h.root / 'private', h.session_id, h.turn_id,
                                    'fixture-token', ['R001=E0002'], [])
        self.assertEqual(cg.dispatch(h.event('Stop', last_assistant_message='任务已完成。')), {})
        self.assertEqual(h.state()['requirements'][0]['status'], 'pass')

    def test_open_legacy_unsupported_spelling_does_not_borrow_readback(self):
        h, target = self.use_host()
        h.start(f'请编辑 {target}。')
        state = h.state()
        item = state['requirements'][0]
        # The earlier runtime persisted an unspecified operation for this
        # exact source. Preserve that state shape instead of rewriting history.
        item['operation'] = 'unspecified'
        item['verification_contract']['clause_operation'] = 'unspecified'
        item['verification_contract']['obligations'][0]['operation'] = 'unspecified'
        item['clause_metadata']['clauses'][0]['operation'] = 'unspecified'
        directory = h.root / 'private/sessions-v2' / h.session_id
        with cg.session_lock(directory):
            cg.save_state(directory, state)
        h.readback('read', target, 'before\n')
        self.assertEqual(cg.dispatch(h.event('Stop', last_assistant_message='任务已完成。')), {})
        self.assertEqual(h.state()['requirements'][0]['status'], 'pending')

    def test_non_edit_nouns_negations_and_explanations_do_not_create_actions(self):
        for template in ('请查看 {p}。', '请分析 {p} 的更改内容。',
                         '请说明如何编辑 {p}。', '请不要编辑 {p}。',
                         'Explain how to change {p}.', 'Do not update {p}.',
                         '请查看编辑器 {p} 的版本。'):
            with self.subTest(template=template):
                source = template.format(p='/work/config.txt')
                self.assertFalse(cg.action_matches(dict(cg.ACTION_PATTERNS)['local_edit'], source))

    def test_pure_read_still_closes_silently(self):
        h, target = self.use_host()
        h.start(f'请读取 {target}。')
        h.readback('read', target, 'before\n')
        self.assertEqual(cg.dispatch(h.event('Stop', last_assistant_message='任务已完成。')), {})
        self.assertEqual(h.state()['requirements'][0]['status'], 'pass')


if __name__ == '__main__':
    unittest.main()
