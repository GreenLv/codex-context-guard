"""Closed-world setup-node eligibility and current-head evidence tests."""
from __future__ import annotations

import copy
import unittest
from pathlib import Path
from unittest.mock import patch

from tests.test_hol_fast_forward import (
    BASE,
    ENDPOINT,
    HEAD,
    MERGE,
    REPO,
    check_data,
    pull,
)
from tools.validation import hol_fast_forward as ff

NODE_BRANCH = ff.NODE_BRANCH_PREFIX + '7.2.0'
NODE_CANDIDATE = ff.Candidate(36, HEAD, NODE_BRANCH, BASE, MERGE)
ROOT = Path(__file__).resolve().parents[1]


def workflow(sha=BASE, version='7.1.0'):
    return (f'      - uses: {ff.NODE_ACTION}@{sha} # v{version}\n'
            '        with:\n          node-version: "22"\n').encode()


def node_pull():
    result = pull()
    result['head']['ref'] = NODE_BRANCH
    return result


def commit_data():
    return {'sha':HEAD, 'parents':[{'sha':BASE}], 'author':{'id':ff.DEPENDABOT_ID},
            'commit':{'verification':{'verified':True}}}


def fake_git(before, after, *, raw=None):
    if raw is None:
        raw = (f':100644 100644 {BASE} {HEAD} M\t{ff.NODE_PATH}\n').encode()
    def run(*args, **_kwargs):
        if args[:2] == ('git', 'fetch'):
            return b''
        if args[:2] == ('git', 'rev-parse'):
            return HEAD.encode()
        if args[:2] == ('git', 'diff-tree'):
            return raw
        if args == ('git', 'show', f'{BASE}:{ff.NODE_PATH}'):
            return before
        if args == ('git', 'show', f'{HEAD}:{ff.NODE_PATH}'):
            return after
        raise AssertionError(args)
    return run


class NodeScopeTests(unittest.TestCase):
    def test_accepts_same_major_stable_patch_and_minor_only(self):
        for version in ('7.1.1', '7.2.0', '7.2.3', '7.100.0'):
            with self.subTest(version=version):
                self.assertEqual(ff.changed_node_pin(workflow(), workflow(HEAD, version)),
                                 (version, HEAD))
        for version, sha in (
            ('7.0.99', HEAD), ('7.1.0', HEAD), ('6.99.0', HEAD), ('8.0.0', HEAD),
            ('0.2.0', HEAD), ('7.2.0-rc.1', HEAD), ('7.2', HEAD), ('7.02.0', HEAD),
            ('7.2.0', BASE), ('7.2.0', HEAD[:12]), ('7.2.0', HEAD.upper()),
        ):
            with self.subTest(version=version, sha=sha), self.assertRaises(ff.Ineligible):
                ff.changed_node_pin(workflow(), workflow(sha, version))

    def test_rejects_unrelated_changes_duplicates_and_unknown_pin_forms(self):
        before, after = workflow(), workflow(HEAD, '7.2.0')
        modified = (
            after.replace(b'node-version: "22"', b'node-version: "24"'),
            after.replace(b' # v7.2.0', b' # v7.2.0 extra'),
            after + b'      - uses: actions/setup-node@v7\n',
            after + b'      - uses: "actions/setup-node@v7"\n',
            after + b'      - uses: Actions/Setup-Node@v7\n',
            after.replace(b'actions/setup-node', b'actions/setup-python'),
            after.replace(b'uses:', b'uses:  '),
        )
        for changed in modified:
            with self.subTest(changed=changed), self.assertRaises(ff.Ineligible):
                ff.changed_node_pin(before, changed)
        # A duplicate in the baseline is equally ineligible.
        for duplicate in (b'      - uses: "actions/setup-node@v7"\n',
                          b'      - uses: >-\n          actions/setup-node@v7\n'):
            with self.subTest(duplicate=duplicate), self.assertRaises(ff.Ineligible):
                ff.changed_node_pin(before + duplicate, after + duplicate)
        note = b'      # actions/setup-node is managed by Dependabot\n'
        self.assertEqual(ff.changed_node_pin(before + note, after + note), ('7.2.0', HEAD))

    def test_real_ci_shape_has_one_valid_current_pin(self):
        before = (ROOT / ff.NODE_PATH).read_bytes()
        pin = tuple(ff.NODE_PIN.finditer(before))
        self.assertEqual(len(pin), 1)
        old = pin[0]
        version = tuple(map(int, old.groups()[3:]))
        new_version = f'{version[0]}.{version[1] + 1}.0'.encode()
        new_sha = b'b' * 40 if old[2] != b'b' * 40 else b'c' * 40
        after = before[:old.start(2)] + new_sha + old[3] + new_version + before[old.end():]
        self.assertEqual(ff.changed_node_pin(before, after),
                         (new_version.decode(), new_sha.decode()))

    def test_branch_policy_is_closed_and_old_hol_rule_unchanged(self):
        self.assertEqual(ff.branch_policy(NODE_BRANCH),
                         (ff.NODE_BRANCH_PREFIX, ff.NODE_ACTION, ff.NODE_PATH))
        self.assertEqual(ff.branch_policy(ff.BRANCH_PREFIX+'1.2.3'),
                         (ff.BRANCH_PREFIX, ff.UPSTREAM_ACTION, ff.HOL_PATH))
        for branch in (ff.NODE_BRANCH_PREFIX+'7.2.0-rc.1',
                       ff.NODE_BRANCH_PREFIX+'07.2.0',
                       'dependabot/github_actions/actions/checkout-7.2.0',
                       'refs/heads/'+NODE_BRANCH):
            with self.subTest(branch=branch), self.assertRaises(ff.Ineligible):
                ff.branch_policy(branch)
        with self.assertRaises(ff.Ineligible):
            ff.changed_pin(
                f'  uses: {ff.UPSTREAM_ACTION}@{BASE} # v1.2.3\n'.encode(),
                f'  uses: {ff.UPSTREAM_ACTION}@{HEAD} # v1.3.0\n'.encode())


class NodeCommitTests(unittest.TestCase):
    def verify(self, *, before=None, after=None, commit=None, tag=None, raw=None, candidate=NODE_CANDIDATE):
        data = {f'{ENDPOINT}/commits/{HEAD}':commit or commit_data(),
                f'repos/{ff.NODE_ACTION}/commits/v7.2.0':{'sha':HEAD if tag is None else tag}}
        with patch.object(ff, 'api', side_effect=data.__getitem__), \
             patch.object(ff, 'command', side_effect=fake_git(before or workflow(),
                after or workflow(HEAD, '7.2.0'), raw=raw)), \
             patch.object(ff, 'violations', return_value=[]) as audit:
            ff.verify_commit(candidate, ENDPOINT)
            audit.assert_called_once_with(Path.cwd(), [HEAD])

    def test_verified_commit_single_ci_change_and_exact_tag_pass(self):
        self.verify()

    def test_rejects_wrong_mode_extra_files_wrong_path_and_wrong_tag(self):
        good = f':100644 100644 {BASE} {HEAD} M\t{ff.NODE_PATH}\n'.encode()
        for raw in (good.replace(b':100644 100644', b':100644 100755'),
                    good + good.replace(ff.NODE_PATH.encode(), b'README.md'),
                    good.replace(ff.NODE_PATH.encode(), ff.HOL_PATH.encode())):
            with self.subTest(raw=raw), self.assertRaises(ff.Ineligible):
                self.verify(raw=raw)
        with self.assertRaises(ff.Ineligible):
            self.verify(tag=BASE)
        with self.assertRaises(ff.Ineligible):
            self.verify(candidate=ff.Candidate(36, HEAD, ff.NODE_BRANCH_PREFIX+'7.3.0', BASE, MERGE))

    def test_rejects_unverified_or_wrong_author_and_non_direct_commit(self):
        for change in ('unverified', 'author', 'parents', 'head'):
            commit = commit_data()
            if change == 'unverified':
                commit['commit']['verification']['verified'] = False
            elif change == 'author':
                commit['author']['id'] = 123
            elif change == 'parents':
                commit['parents'] = [{'sha':MERGE}]
            else:
                commit['sha'] = MERGE
            with self.subTest(change=change), self.assertRaises(ff.Ineligible):
                self.verify(commit=commit)

    def test_identity_audit_or_fetch_head_mismatch_refuses_before_inspection(self):
        with patch.object(ff, 'api', return_value=commit_data()), \
             patch.object(ff, 'command', side_effect=fake_git(workflow(), workflow(HEAD, '7.2.0'))) as command, \
             patch.object(ff, 'violations', return_value=['redacted identity mismatch']), \
             self.assertRaisesRegex(ff.Ineligible, 'identity audit'):
            ff.verify_commit(NODE_CANDIDATE, ENDPOINT)
        self.assertFalse(any(args.args[:2] == ('git', 'diff-tree') for args in command.call_args_list))
        def moved(*args, **_kwargs):
            if args[:2] == ('git', 'fetch'):
                return b''
            if args[:2] == ('git', 'rev-parse'):
                return MERGE.encode()
            raise AssertionError(args)
        with patch.object(ff, 'api', return_value=commit_data()), \
             patch.object(ff, 'command', side_effect=moved), \
             patch.object(ff, 'violations') as audit, \
             self.assertRaisesRegex(ff.Ineligible, 'head moved'):
            ff.verify_commit(NODE_CANDIDATE, ENDPOINT)
        audit.assert_not_called()

    def test_node_pr_uses_same_fork_and_latest_check_boundaries(self):
        self.assertEqual(ff.candidate_from_pr(REPO, node_pull(), NODE_BRANCH, HEAD, BASE),
                         NODE_CANDIDATE)
        for change in ('fork', 'author', 'base', 'multi', 'draft'):
            pr = node_pull()
            if change == 'fork':
                pr['head']['repo']['id'] = 99
            elif change == 'author':
                pr['user']['id'] = 123
            elif change == 'base':
                pr['base']['sha'] = MERGE
            elif change == 'multi':
                pr['commits'] = 2
            else:
                pr['draft'] = True
            with self.subTest(change=change), self.assertRaises(ff.Ineligible):
                ff.candidate_from_pr(REPO, pr, NODE_BRANCH, HEAD, BASE)
        data = check_data()
        for value in data.values():
            for run in value.get('workflow_runs', []):
                run['head_branch'] = NODE_BRANCH
        with patch.object(ff, 'api', side_effect=data.__getitem__):
            ff.verify_checks(NODE_CANDIDATE, ENDPOINT, REPO['id'])
        for change in ('failed_job', 'old_head', 'old_merge', 'expired', 'stale_attempt'):
            broken = copy.deepcopy(data)
            scan = broken[f'{ENDPOINT}/actions/runs/2/artifacts?per_page=100']['artifacts'][0]
            runs = next(v['workflow_runs'] for v in broken.values() if 'workflow_runs' in v)
            if change == 'failed_job':
                broken[f'{ENDPOINT}/actions/runs/1/attempts/2/jobs?per_page=100']['jobs'][0]['conclusion'] = 'failure'
            elif change == 'old_head':
                runs[0]['head_sha'] = BASE
            elif change == 'old_merge':
                scan['name'] = f'hol-scan-evidence-{BASE}'
            elif change == 'expired':
                scan['expired'] = True
            else:
                runs[0]['run_attempt'] = 3
                broken[f'{ENDPOINT}/actions/runs/1/attempts/3/jobs?per_page=100'] = {'jobs':[]}
            with self.subTest(change=change), patch.object(ff, 'api', side_effect=broken.__getitem__), \
                 self.assertRaises(ff.Ineligible):
                ff.verify_checks(NODE_CANDIDATE, ENDPOINT, REPO['id'])

    def test_node_completion_event_reaches_all_real_checks(self):
        data = check_data()
        for value in data.values():
            for run in value.get('workflow_runs', []):
                run['head_branch'] = NODE_BRANCH
        data.update({f'{ENDPOINT}/pulls/36': node_pull(),
                     f'{ENDPOINT}/git/ref/heads/main': {'object': {'sha': BASE}},
                     f'{ENDPOINT}/commits/{HEAD}': commit_data(),
                     f'repos/{ff.NODE_ACTION}/commits/v7.2.0': {'sha': HEAD}})
        calls = []
        def api(path, **_kwargs):
            calls.append(path)
            if path.startswith(f'{ENDPOINT}/pulls?'):
                return [node_pull()]
            return data[path]
        git = fake_git(workflow(), workflow(HEAD, '7.2.0'))
        def command(*args, **kwargs):
            if args == ('git', 'rev-parse', 'HEAD'):
                return BASE.encode()
            return git(*args, **kwargs)
        event = {'head_branch':NODE_BRANCH, 'head_sha':HEAD, 'event':'pull_request',
                 'conclusion':'success', 'head_repository':{'id':REPO['id']}}
        with patch.dict('os.environ', {'GITHUB_SHA':BASE}), \
             patch.object(ff, 'api', side_effect=api), \
             patch.object(ff, 'command', side_effect=command), \
             patch.object(ff, 'violations', return_value=[]):
            self.assertEqual(ff.evaluate(REPO, ENDPOINT, event), NODE_CANDIDATE)
        self.assertIn(f'repos/{ff.NODE_ACTION}/commits/v7.2.0', calls)
        self.assertIn(f'{ENDPOINT}/actions/runs/2/artifacts?per_page=100', calls)
        event['head_repository'] = {'id':999}
        with patch.object(ff, 'api') as unexpected, self.assertRaises(ff.Ineligible):
            ff.evaluate(REPO, ENDPOINT, event)
        unexpected.assert_not_called()

    def test_recheck_and_compare_swap_apply_to_node_pr(self):
        changed = node_pull()
        changed['merge_commit_sha'] = 'd'*40
        with patch.object(ff, 'api', return_value=changed), \
             patch.object(ff, 'command') as command, self.assertRaises(ff.Ineligible):
            ff.fast_forward(REPO, ENDPOINT, NODE_CANDIDATE)
        command.assert_not_called()
        with patch.object(ff, 'api', side_effect=[node_pull(), {'object':{'sha':HEAD}}]), \
             patch.object(ff, 'command') as command:
            ff.fast_forward(REPO, ENDPOINT, NODE_CANDIDATE)
        args = command.call_args
        self.assertIn(f'base={BASE}', args.args)
        self.assertIn(f'head={HEAD}', args.args)
        self.assertIn('force: false', args.args[4])

    def test_workflow_subscribes_to_exactly_two_reviewed_branch_patterns(self):
        workflow_text = (ROOT/'.github/workflows/hol-fast-forward.yml').read_text()
        self.assertIn("- 'dependabot/github_actions/actions/setup-node-*'", workflow_text)
        self.assertIn("- 'dependabot/github_actions/hashgraph-online/ai-plugin-scanner-action-*'", workflow_text)
        self.assertIn('python3 -m tools.validation.hol_fast_forward --apply', workflow_text)
        self.assertIn("steps.gate.outputs.eligible == 'true'", workflow_text)


if __name__ == '__main__':
    unittest.main()
