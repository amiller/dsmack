#!/usr/bin/env python3
"""tt: the agent's browser, the tab-teleport bridge of the compose's `browser` service.

  tt open URL        load URL; print its URL, title and visible text
  tt text            print the current page the same way
  tt screenshot      save a PNG under $TMPDIR and print its path, for the Read tool
  tt click X Y       real mouse click at page coordinates (as in a screenshot)
  tt type TEXT       type TEXT with real key events
  tt key KEYS        press keys, xdotool names (Return, ctrl+a, Tab)
  tt scroll DY       scroll DY wheel steps, positive is down
  tt snap            add the current page (URL, text, screenshot) to the turn's sealed recording

Pages never show their cookies here.
"""
import base64
import json
import os
import sys
import tempfile
import urllib.error
import urllib.request

BRIDGE = 'http://browser:7900'


def post(path, body):
    r = urllib.request.Request(BRIDGE + path, json.dumps(body).encode(), {'Content-Type': 'application/json'})
    try:
        d = json.load(urllib.request.urlopen(r, timeout=180))
    except urllib.error.HTTPError as e:
        raise RuntimeError(e.read().decode()) from e
    if d.get('ok') is False:
        raise RuntimeError(d['error'])
    return d


def run(op, **args):
    return post('/run', {'op': op, 'args': args})['result']


def page(p):
    return f"{p['url']}\n{p['title']}\n\n{p['text']}"


def main(argv):
    op, args = (argv[0], argv[1:]) if argv else ('--help', [])
    if op == 'open':
        return page(run('navigate', url=args[0]))
    if op == 'text':
        return page(run('probe'))
    if op == 'screenshot':
        fd, path = tempfile.mkstemp(suffix='.png', dir=os.environ['TMPDIR'])
        os.write(fd, base64.b64decode(run('screenshot')['png'].split(',', 1)[1]))
        return path
    if op == 'snap':
        r = run('snap')
        return f"snapshot {r['n']}: {r['url']}"
    if op == 'click':
        run('click', x=float(args[0]), y=float(args[1]))
    elif op == 'type':
        run('type', text=' '.join(args))
    elif op == 'key':
        run('key', keys=args[0])
    elif op == 'scroll':
        run('scroll', dy=int(args[0]))
    else:
        return __doc__
    return 'ok'


if __name__ == '__main__':
    try:
        print(main(sys.argv[1:]))
    except RuntimeError as e:
        sys.exit(f'tt: {e}')
