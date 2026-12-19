import gzip
import json
from pathlib import Path
import subprocess
import sys

import pytest

AUDIT = Path(__file__).resolve().parent
sys.path.insert(0, str(AUDIT))
import run
from find import canonical, file_sha

MODEL = 'z-ai/glm-5.3-flash'


@pytest.fixture
def key(tmp_path):
    out = subprocess.run(['age-keygen', '-o', str(tmp_path/'identity')], capture_output=True, text=True, check=True)
    return tmp_path/'identity', out.stderr.split()[-1]


def spec(recipient):
    return {'schema': 'dsmack-agent-turn/1', 'state_in': None, 'prompt': 'Audit.', 'inputs_sha256': '0'*64,
            'agent': {'harness': 'pi', 'version': '1.10.0', 'tools': ['read', 'grep', 'find', 'ls'], 'model': MODEL,
                      'package_lock_sha256': file_sha(AUDIT/'package-lock.json'), 'wall_seconds': 60, 'max_calls': 4,
                      'models_json': json.loads((AUDIT/'models.json').read_bytes())},
            'disclosure': {'models': ['attested'], 'egress': 'offline', 'steering': 'sealed',
                           'outputs': {'recipient_key': recipient, 'public': ['sha256', 'time']}}}


def test_request_settings_are_fixed(key):
    good = spec(key[1])
    run.check(good)
    bad = [('disclosure', 'models', ['attested', 'hosted']), ('disclosure', 'egress', 'reference-hosts'),
           ('disclosure', 'steering', 'gated'), ('agent', 'tools', ['read', 'bash']), ('agent', 'model', 'openai/gpt-5.5'),
           ('agent', 'version', '1.4.0'), ('agent', 'package_lock_sha256', '0'*64)]
    for part, field, value in bad:
        with pytest.raises(ValueError):
            run.check(good | {part: good[part] | {field: value}})
    for outputs in ({'recipient_key': 'age1short', 'public': ['sha256', 'time']},
                    {'recipient_key': key[1], 'public': ['sha256', 'time', 'title']}):
        with pytest.raises(ValueError, match='disclosure outputs'):
            run.check(good | {'disclosure': good['disclosure'] | {'outputs': outputs}})
    with pytest.raises(ValueError, match='disclosure settings'):
        run.check(good | {'disclosure': good['disclosure'] | {'material': {}}})


def test_sealed_outputs_open_only_with_the_recipient_identity(key, tmp_path):
    run.seal(key[1], b'finding', tmp_path/'f.age')
    assert b'finding' not in (tmp_path/'f.age').read_bytes()
    opened = subprocess.run(['age', '-d', '-i', str(key[0]), str(tmp_path/'f.age')], capture_output=True, check=True)
    assert gzip.decompress(opened.stdout) == b'finding'
    subprocess.run(['age-keygen', '-o', str(tmp_path/'other')], capture_output=True, check=True)
    assert subprocess.run(['age', '-d', '-i', str(tmp_path/'other'), str(tmp_path/'f.age')], capture_output=True).returncode


def events(*messages, settled=False):
    lines = [{'type': 'message_end', 'message': m} for m in messages]
    return b'\n'.join(canonical(e) for e in lines + [{'type': 'agent_settled', 'aborted': settled}]) + b'\n'


def assistant(content, stop='stop', model=MODEL):
    return {'role': 'assistant', 'model': model, 'stopReason': stop, 'timestamp': 1797646219000, 'content': content}


def test_transcript_tools_model_and_ending_are_checked(key):
    agent = spec(key[1])['agent']
    call = {'type': 'toolCall', 'id': '1', 'name': 'grep', 'arguments': {}}
    text = {'type': 'text', 'text': '{"findings": []}'}
    assert run.observe(events(assistant([call], 'toolUse'), assistant([text])), agent) == ('{"findings": []}', 1797646219.0)
    for transcript, reason in [(events(assistant([call | {'name': 'bash'}], 'toolUse'), assistant([text])), 'tool outside'),
                               (events(assistant([text], model='other')), 'model mismatch'),
                               (events(assistant([text], 'length')), 'stop reason'),
                               (events(assistant([text]), settled=True), 'did not settle')]:
        with pytest.raises(ValueError, match=reason):
            run.observe(transcript, agent)


def test_findings_must_point_into_the_inputs(tmp_path):
    (tmp_path/'src').mkdir()
    (tmp_path/'src/a.rs').write_text('fn a() {}\nfn b() {}\n')
    finding = {'title': 't', 'severity': 'low', 'path': 'src/a.rs', 'line': 2, 'detail': 'd'}
    block = lambda findings: 'Reasoning.\n\n```json\n' + json.dumps({'findings': findings}) + '\n```\n'
    assert run.admit(block([finding]), tmp_path) == [finding]
    with pytest.raises(ValueError, match='json block'):
        run.admit(json.dumps({'findings': [finding]}), tmp_path)
    with pytest.raises(ValueError, match='json block'):
        run.admit(block([finding]) + 'Done.', tmp_path)
    for change, reason in [({'path': '../a.rs'}, 'path'), ({'path': '/etc/passwd'}, 'path'), ({'line': 4}, 'line'),
                           ({'severity': 'urgent'}, 'severity'), ({'detail': 'x'*2001}, 'text'), ({'extra': 1}, 'fields')]:
        with pytest.raises(ValueError, match=reason):
            run.admit(block([finding | change]), tmp_path)


def test_report_binds_the_request_and_every_artifact(tmp_path):
    for name in run.ARTIFACTS[:-1]:
        (tmp_path/name).write_bytes(name.encode())
    first = run.report(b'request', tmp_path)
    assert run.report(b'other', tmp_path) != first
    for name in run.ARTIFACTS[:-1]:
        (tmp_path/name).write_bytes(b'changed')
        assert run.report(b'request', tmp_path) != first
        (tmp_path/name).write_bytes(name.encode())
    assert run.report(b'request', tmp_path) == first
