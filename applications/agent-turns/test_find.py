import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).parent))
import find

FAKE_CLI = '''#!/usr/bin/env python3
import json, os, sys
if sys.argv[1] == '--version':
    print('2.1.187 (Claude Code)'); sys.exit()
mode = 'MODE'
if mode == 'oauth':
    assert os.environ.get('CLAUDE_CODE_OAUTH_TOKEN') == 'tok'
    assert 'ANTHROPIC_AUTH_TOKEN' not in os.environ
if mode == 'direct-oauth':
    assert os.environ['CLAUDE_CODE_OAUTH_TOKEN'] == 'DUMMY-INFERENCE'
    assert os.environ['ANTHROPIC_BASE_URL'] == 'https://api.anthropic.com'
    assert os.environ['HTTPS_PROXY'] == 'http://192.0.2.3:18443'
    assert 'ANTHROPIC_AUTH_TOKEN' not in os.environ
model = 'claude-other' if mode == 'swap' else sys.argv[sys.argv.index('--model') + 1]
tool = {'bash': 'Bash', 'browser': 'Bash', 'record': 'Bash', 'edit': 'Edit'}.get(mode, 'Grep')
if mode == 'browser':
    tools, allowed = sys.argv[sys.argv.index('--tools') + 1], sys.argv[sys.argv.index('--allowedTools') + 1]
    assert (tools, allowed) == ('Read,Bash', 'Read,Bash(tt:*)'), (tools, allowed)
if mode == 'edit':
    with open('src/a.py') as f: text = f.read()
    with open('src/a.py', 'w') as f: f.write(text.replace('return 1', 'return 2'))
    with open('NOTES.md', 'w') as f: f.write('f returns 2\\n')
if mode == 'record':
    assert sys.argv[sys.argv.index('--allowedTools') + 1] == 'Bash(tt:*)'
line = 99 if mode == 'badline' else 2
cite = {'pagecite': ('001/text.txt', 2), 'pageout': ('001/text.txt', 1)}.get(mode, ('src/a.py', line))
verdict = {'answer': 'yes', 'rationale': 'checked', 'citations': [] if mode == 'browser' else [{'path': cite[0], 'line': cite[1]}]}
for event in [{'type': 'system', 'subtype': 'init', 'model': model},
              {'type': 'assistant', 'message': {'model': model, 'content': [{'type': 'tool_use', 'name': tool}]}},
              {'type': 'assistant', 'message': {'model': model, 'content': [{'type': 'text', 'text': 'x'}]}},
              {'type': 'result', 'subtype': 'success', 'is_error': False, 'num_turns': 2,
               'result': ('Seen.\\n\\n' if mode == 'browser' else '') + json.dumps(verdict)}]:
    print(json.dumps(event))
'''


class FindTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.cli = self.tmp/'claude'
        self.inputs = self.tmp/'inputs'
        (self.inputs/'src').mkdir(parents=True)
        (self.inputs/'src'/'a.py').write_text('def f():\n    return 1\n')
        os.environ['SENTINEL_ENDPOINT'] = 'http://10.0.2.2:8100/tok'
        self.spec = {'schema': 'dsmack-agent-turn/1', 'prompt': 'Does f return 1?', 'state_in': None,
                     'answers': ['yes', 'no', 'unclear'], 'runs': 3, 'aggregate': 'unanimous',
                     'agent': {'cli_version': '2.1.187', 'cli_sha256': None,
                               'model': 'claude-opus-4-8', 'tools': ['Read', 'Grep', 'Glob'],
                               'max_turns': 20, 'wall_seconds': 30, 'settings': {'disableAllHooks': True}},
                     'inputs_sha256': find.tree_digest(self.inputs)}

    def run_mode(self, mode):
        self.cli.write_text(FAKE_CLI.replace('MODE', mode))
        self.cli.chmod(0o755)
        self.spec['agent']['cli_sha256'] = find.file_sha(self.cli)
        return find.run(self.spec, self.inputs, self.tmp/('out-' + mode), self.cli)

    def test_unanimous_finding(self):
        verdict = self.run_mode('ok')
        self.assertEqual((verdict['answer'], verdict['run_answers']), ('yes', ['yes']*3))
        self.assertEqual(verdict['observed_models'], ['claude-opus-4-8'])
        self.assertEqual(sorted(p.name for p in (self.tmp/'out-ok').iterdir()),
                         sorted(['verdict'] + [f'run-{n}-{k}' for n in (1, 2, 3) for k in ('transcript', 'verdict')]))

    def test_bound_block_passes_through(self):
        # dsmack-agent run adds bound_block to every request. This is HEAD's find.py; the pinned workloads' find.py
        # (1d669ef, 4386846, 45b14ac) has the same run() checks, none on unknown request keys.
        self.spec['bound_block'] = {'number': 1, 'hash': '0x' + '00'*32}
        self.assertEqual(self.run_mode('ok')['answer'], 'yes')

    def test_cli_uses_oauth_mode_through_local_sentinel(self):
        self.assertEqual(self.run_mode('oauth')['answer'], 'yes')

    def test_inference_cli_preserves_native_oauth_and_proxy(self):
        with mock.patch.dict(os.environ, {'SENTINEL_ENDPOINT': 'https://api.anthropic.com',
                                         'CLAUDE_CODE_OAUTH_TOKEN': 'DUMMY-INFERENCE',
                                         'HTTPS_PROXY': 'http://192.0.2.3:18443'}):
            self.assertEqual(self.run_mode('direct-oauth')['answer'], 'yes')

    def test_edit_turn_patch_applies(self):
        for key in ('answers', 'runs', 'aggregate'):
            del self.spec[key]
        self.spec['agent']['tools'] = ['Read', 'Edit', 'Write']
        self.assertEqual(self.run_mode('edit')['answer'], None)
        out = self.tmp/'out-edit'
        self.assertEqual(sorted(p.name for p in out.iterdir()), ['patch', 'run-1-transcript', 'verdict'])
        local = self.tmp/'local'
        shutil.copytree(self.inputs, local)
        subprocess.run(['git', 'apply', str(out/'patch')], cwd=local, check=True)
        self.assertEqual((local/'src'/'a.py').read_text(), 'def f():\n    return 2\n')
        self.assertEqual((local/'NOTES.md').read_text(), 'f returns 2\n')

    def test_browser_turn_teleports_each_run_and_allows_only_tt(self):
        self.spec['tab'] = True
        self.spec['agent']['tools'] = ['Read', find.BROWSER_TOOL]
        with mock.patch.object(find, 'teleport') as teleport:
            self.assertEqual(self.run_mode('browser')['run_answers'], ['yes']*3)
        self.assertEqual(teleport.call_args_list, [mock.call()]*3)

    def test_record_turn_publishes_only_c_and_origins(self):
        for key in ('answers', 'runs', 'aggregate'):
            del self.spec[key]
        self.spec |= {'tab': True, 'record': {'recipient': 'age1x'}}
        self.spec['agent']['tools'] = [find.BROWSER_TOOL]
        sealed = {'C': 'c'*64, 'enc': 'ZW5j', 'snapshots': [{'time': 't', 'url': 'https://claude.ai/settings/billing?x=1'}]}
        import tt
        with mock.patch.object(find, 'teleport'), mock.patch.object(tt, 'post', return_value=sealed) as post:
            verdict = self.run_mode('record')
        self.assertEqual(post.call_args.args[1]['recipient'], 'age1x')
        self.assertIn(b'"type": "result"', __import__('base64').b64decode(post.call_args.args[1]['transcript']))
        self.assertEqual(verdict['recording'], {'C': 'c'*64, 'sha256': find.sha(b'enc'),
                                                'snapshots': [{'time': 't', 'origin': 'https://claude.ai'}]})
        self.assertEqual(sorted(p.name for p in (self.tmp/'out-record').iterdir()), ['recording-enc', 'verdict'])

    def view_inputs(self, staged):
        rows = [['001/text.txt', find.sha(b'alice\n')], ['src/a.py', find.file_sha(self.inputs/'src'/'a.py')]]
        shutil.move(self.inputs/'src', self.tmp/'src')
        (self.inputs/'files').mkdir()
        if 'src' in staged:
            shutil.move(self.tmp/'src', self.inputs/'files'/'src')
        (self.inputs/'index').write_bytes(find.canonical(rows))
        self.spec |= {'recording': {'C': find.sha(find.canonical(rows)), 'record_attestation': '0'*64},
                      'inputs_sha256': find.tree_digest(self.inputs)}

    def test_view_sees_only_staged_files_of_c(self):
        self.view_inputs(['src'])
        verdict = self.run_mode('ok')
        self.assertEqual((verdict['answer'], verdict['staged']), ('yes', ['src/a.py']))
        self.assertFalse((self.inputs/'index').exists())

    def test_view_of_another_recording_refused(self):
        self.view_inputs(['src'])
        self.spec['recording']['C'] = '1'*64
        with self.assertRaisesRegex(ValueError, 'index is not C'):
            self.run_mode('ok')

    def test_view_file_outside_recording_refused(self):
        self.view_inputs(['src'])
        (self.inputs/'files'/'extra.txt').write_text('x')
        self.spec['inputs_sha256'] = find.tree_digest(self.inputs)
        with self.assertRaisesRegex(ValueError, 'not in the recording'):
            self.run_mode('ok')

    def view_lines(self, staged_line, salt=bytes([1])*16):
        """A view of src/a.py whole and line 2 of page 001, whose text is 'alice\\nbob\\ncarol'."""
        self.view_inputs(['src'])
        salts = [bytes([i])*16 for i in range(3)]
        lines_json = json.dumps([find.sha(s + l) for s, l in zip(salts, [b'alice', b'bob', b'carol'])]).encode()
        rows = json.loads((self.inputs/'index').read_bytes()) + [['001/lines.json', find.sha(lines_json)]]
        (self.inputs/'index').write_bytes(find.canonical(rows))
        (self.inputs/'lines'/'001').mkdir(parents=True)
        (self.inputs/'lines'/'001'/'lines.json').write_bytes(lines_json)
        (self.inputs/'lines'/'001'/'text.txt:2-2').write_bytes(find.canonical({'lines': [staged_line], 'salts': [salt.hex()]}))
        self.spec |= {'recording': {'C': find.sha(find.canonical(rows)), 'record_attestation': '0'*64},
                      'inputs_sha256': find.tree_digest(self.inputs)}

    def test_view_sees_only_staged_lines(self):
        self.view_lines('bob')
        verdict = self.run_mode('ok')
        self.assertEqual(verdict['staged'], ['src/a.py', '001/text.txt:2-2'])
        self.assertEqual((self.inputs/'files'/'001'/'text.txt:2-2').read_text(), 'bob')
        self.assertFalse((self.inputs/'lines').exists())

    def test_view_cites_page_line_inside_staged_range(self):
        self.view_lines('bob')
        self.assertEqual(self.run_mode('pagecite')['answer'], 'yes')

    def test_view_cites_page_line_outside_staged_range_refused(self):
        self.view_lines('bob')
        with self.assertRaisesRegex(ValueError, 'citation line not in a staged range'):
            self.run_mode('pageout')

    def test_view_line_absent_from_lines_json_refused(self):
        self.view_lines('mallory')
        with self.assertRaisesRegex(ValueError, 'staged line not in 001/lines.json'):
            self.run_mode('ok')

    def test_view_line_with_its_start_moved_into_the_salt_refused(self):
        # 'ob' with a 17-byte salt ending in b'b' hashes to the entry of 'bob', so only the salt's length catches it.
        self.view_lines('ob', bytes([1])*16 + b'b')
        with self.assertRaisesRegex(ValueError, 'staged line not in 001/lines.json'):
            self.run_mode('ok')

    def test_settings_beyond_disable_all_hooks_refused(self):
        self.spec['agent']['settings'] = {'disableAllHooks': True, 'apiKeyHelper': 'cat /etc/hostname'}
        with self.assertRaisesRegex(ValueError, 'agent.settings'):
            self.run_mode('ok')

    def test_substituted_model_refused(self):
        with self.assertRaisesRegex(ValueError, 'model mismatch'):
            self.run_mode('swap')

    def test_tool_outside_allowlist_refused(self):
        with self.assertRaisesRegex(ValueError, 'Bash'):
            self.run_mode('bash')

    def test_fabricated_citation_refused(self):
        with self.assertRaisesRegex(ValueError, 'citation line'):
            self.run_mode('badline')

    def test_changed_inputs_refused(self):
        (self.inputs/'src'/'a.py').write_text('def f():\n    return 2\n')
        with self.assertRaisesRegex(ValueError, 'inputs digest'):
            self.run_mode('ok')

    def test_check_digest_ignores_inputs(self):
        other = self.spec | {'inputs_sha256': '0'*64, 'state_in': '1'*64}
        self.assertEqual(find.check_digest(self.spec), find.check_digest(other))

    def test_aggregation(self):
        self.assertIsNone(find.aggregate(['yes', 'no', 'yes'], 'unanimous'))
        self.assertEqual(find.aggregate(['yes', 'no', 'yes'], 'majority'), 'yes')


if __name__ == '__main__':
    unittest.main()
