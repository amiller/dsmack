#!/usr/bin/env python3
"""Teleport one site's session from your own Chromium-family browser into a receiver browser.

  python3 teleport.py --browser brave --domain youtube.com --url https://www.youtube.com/ --dev

yt-dlp decrypts cookie values; the cookie database gives the attributes yt-dlp drops (HttpOnly, SameSite,
session). localStorage comes from the profile's LevelDB. The bundle goes straight to the bridge, never to disk.
"""
import argparse, json, os, re, sqlite3, subprocess, urllib.error, urllib.request
from urllib.parse import urlsplit
from yt_dlp.cookies import extract_cookies_from_browser, _get_chromium_based_browser_settings
from chrome_localstorage import read_localstorage

BIN = {'brave': 'brave-browser', 'chrome': 'google-chrome', 'chromium': 'chromium'}
SAMESITE = {-1: 'unspecified', 0: 'no_restriction', 1: 'lax', 2: 'strict'}

def cookies(browser, profile, domain):
    jar = extract_cookies_from_browser(browser, profile)
    values = {(c.domain, c.path, c.name): c.value for c in jar if c.domain.lstrip('.') == domain or c.domain.endswith('.' + domain)}
    db = os.path.join(_get_chromium_based_browser_settings(browser)['browser_dir'], profile, 'Cookies')
    rows = sqlite3.connect(f'file:{db}?mode=ro&immutable=1', uri=True).execute(
        'select host_key,path,name,is_secure,is_httponly,is_persistent,expires_utc,samesite from cookies '
        'where host_key = ? or host_key like ?', (domain, '%.' + domain)).fetchall()
    out = []
    for host, path, name, sec, http, pers, exp, ss in rows:
        c = {'domain': host, 'path': path, 'name': name, 'value': values[(host, path, name)], 'secure': bool(sec),
             'httpOnly': bool(http), 'session': not pers, 'hostOnly': not host.startswith('.'), 'sameSite': SAMESITE[ss]}
        if pers: c['expirationDate'] = exp / 1e6 - 11644473600
        out.append(c)
    return out

def traits(browser, profile):
    major = re.search(r' (\d+)\.', subprocess.run([BIN[browser], '--version'], capture_output=True, text=True, check=True).stdout).group(1)
    prefs = json.load(open(os.path.join(_get_chromium_based_browser_settings(browser)['browser_dir'], profile, 'Preferences')))
    w, h = re.search(r'current (\d+) x (\d+)', subprocess.run(['xrandr', '--current'], capture_output=True, text=True, check=True).stdout).groups()
    return {'userAgent': f'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/{major}.0.0.0 Safari/537.36',
            'languages': prefs['intl']['selected_languages'].split(','),
            'timeZone': subprocess.run(['timedatectl', 'show', '-p', 'Timezone', '--value'], capture_output=True, text=True, check=True).stdout.strip(),
            'screen': [int(w), int(h)]}

def main():
    a = argparse.ArgumentParser()
    a.add_argument('--browser', choices=BIN, required=True); a.add_argument('--profile', default='Default')
    a.add_argument('--domain', required=True, help='registrable domain whose cookies move, e.g. youtube.com')
    a.add_argument('--url', required=True); a.add_argument('--to', default='http://127.0.0.1:7901')
    a.add_argument('--dev', action='store_true', help='receiver is the unattested dev container on this machine')
    a = a.parse_args()
    if not a.dev: raise SystemExit('attested receivers need the attestation check, not built yet; pass --dev for the local container')
    u = urlsplit(a.url); origin = f'{u.scheme}://{u.netloc}'
    ls_dir = os.path.join(_get_chromium_based_browser_settings(a.browser)['browser_dir'], a.profile, 'Local Storage', 'leveldb')
    b = {'url': a.url, 'origin': origin, 'cookies': cookies(a.browser, a.profile, a.domain),
         'storage': {'local': read_localstorage(ls_dir, origin), 'session': {}}, 'traits': traits(a.browser, a.profile)}
    print(f"{len(b['cookies'])} cookies, {len(b['storage']['local'])} localStorage keys, traits {b['traits']}")
    r = urllib.request.Request(a.to + '/teleport', json.dumps(b).encode(), {'Content-Type': 'application/json'})
    try: print(urllib.request.urlopen(r, timeout=120).read().decode())
    except urllib.error.HTTPError as e: raise SystemExit(f'receiver: {e.code} {e.read().decode()}')

main()
