import csv
import io
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import review


def test_quote_normalisation():
    body = '<p>We&#8217;re now  testing <b>Private\nInference</b></p> {"t":"a \\u201csmall\\u201d group"}'.encode()
    v = [('u', 'u', review.variants(body))]
    assert review.find_quote("We're now testing Private Inference", v)['where'][0]['variant'] == 'tags-stripped'
    assert review.find_quote('a "small" group', v)['found']
    assert not review.find_quote('a big group', v)['found']


def test_alternates_and_post_time():
    assert review.alternates('https://x.com/sama/status/2125638790593274259') == [
        ('x-syndication', 'https://cdn.syndication.twimg.com/tweet-result?id=2125638790593274259&lang=en&token=a')]
    assert review.alternates('https://github.com/a/b/blob/c0ffee/d/e.md?plain=1#L3') == [
        ('github-raw', 'https://raw.githubusercontent.com/a/b/c0ffee/d/e.md')]
    assert review.alternates('https://github.com/a/b/issues/1') == []
    assert review.snowflake_time('2125638790593274259') == '2026-11-25T17:12:34Z'


def test_figures():
    rows = 'date,total_all_providers,tee4,phala\n2026-10-01,4000000000000,20000000000,9000000000\n2026-10-02,6000000000000,20000000000,0\n'
    phala = 'posted_utc x\n2026-10-02T01:00  10.00  8.4  0.84   x.com/p/status/1\n'
    spec = {'figures': [
        {'note': 1, 'kind': 'avg', 'series': 'tee4', 'from': '2026-10-01', 'to': '2026-10-02', 'scale': 1e9, 'decimals': 0, 'published': 20},
        {'note': 1, 'kind': 'share', 'series': 'tee4', 'from': '2026-10-01', 'to': '2026-10-02', 'decimals': 2, 'published': 0.40},
        {'note': 1, 'kind': 'max', 'series': 'phala', 'from': '2026-10-02', 'to': '9999', 'scale': 1e9, 'decimals': 0, 'published': 0},
        {'note': 1, 'kind': 'avg', 'series': 'nobody', 'from': '2026-10-01', 'to': '2026-10-02', 'scale': 1e9, 'decimals': 0, 'published': 1},
        {'note': 1, 'kind': 'phala_post', 'posted': '2026-10-02T01:00', 'field': 'openrouter_B', 'decimals': 0, 'published': 8},
        {'note': 1, 'kind': 'absent', 'names': ['maple'], 'published': 0}], 'observations': []}
    r = review.evaluate(spec, rows.encode(), {'data': [{'name': 'Phala', 'slug': 'phala'}]}, phala)
    assert [f['match'] for f in r['figures']] == [True, True, True, False, True, True]
    assert r['figures'][3]['recomputed'] is None
