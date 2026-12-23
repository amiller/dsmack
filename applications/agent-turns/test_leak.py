import base64
import importlib.machinery
import importlib.util
import json
from pathlib import Path
import sys

import pytest

sys.path.insert(0, str(Path(__file__).parent/'skill'))
path = str(Path(__file__).parent/'skill/dsmack-agent')
spec = importlib.util.spec_from_loader('dsmack_agent', importlib.machinery.SourceFileLoader('dsmack_agent', path))
skill = importlib.util.module_from_spec(spec)
spec.loader.exec_module(skill)

LINES = ['Plan: Ultra', 'Balance', '$9,312', 'Account 4417-1234-5678-9012 Jane Q Doe', 'Café Señor Ünïcode name', 'He said "hi" \\ there ok']
RECORDING = {'001/text.txt': '\n'.join(LINES).encode(), '001/page.json': json.dumps({'url': 'https://bank.example/acct?token=SECRET'}).encode()}


# Unstaged recorded text written into a proof in the forms a transcript or a maker's note can carry it.
@pytest.mark.parametrize('body', [
    b'balance: $9,312.', b'Account  4417-1234-5678-9012\n Jane Q Doe', 'Cafe\u0301 Sen\u0303or U\u0308ni\u0308code name'.encode(),
    b'Caf\\u00E9 Se\\u00F1or \\u00DCn\\u00EFcode name', json.dumps(json.dumps(LINES[5])).encode(), b'He said &quot;hi&quot; \\ there ok',
    b'https%3A%2F%2Fbank.example%2Facct%3Ftoken%3DSECRET', b'see bank.example/acct?token=SECRET'])
def test_unstaged_text_found(body):
    hits, _, _ = skill.leak_hits({'run-1-transcript': body}, RECORDING, {('001', 1)})
    assert hits


def test_staged_and_binary_files_not_flagged():
    proof = {'run-1-transcript': b'Plan: Ultra', 'attestation': LINES[3].encode(), 'inputs/files/001/screen.jpg': LINES[3].encode(),
            'request.json': b'"0x9312ab"'}
    hits, _, skipped = skill.leak_hits(proof, RECORDING, skill.staged_lines(['001/text.txt:1-1'], RECORDING))
    assert (hits, skipped) == ([], ['attestation', 'inputs/files/001/screen.jpg'])


def test_page_staged_whole_counts_as_staged():
    assert skill.staged_lines(['*/text.txt'], RECORDING) == {('001', n) for n in range(1, 7)}


def test_base64_is_not_decoded():
    assert not skill.leak_hits({'t': base64.b64encode(LINES[3].encode())}, RECORDING, set())[0]
