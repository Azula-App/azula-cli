#!/usr/bin/env python3
"""Mint a grant on the phone's host screen and save its token to a 0600 file. Prints no token.

The app's host screen ("host compute on this phone") must be showing, with hosting running.
usage: ADB_DEV=<serial> mint-grant.py OUT [--1h]   (default lifetime 6 h; --1h taps the 1 h chip,
which makes the app revoke the 6 h grant it minted first)"""
import os, re, shutil, subprocess, sys, time

ADB = os.environ.get('ADB') or shutil.which('adb') or os.path.expanduser('~/Library/Android/sdk/platform-tools/adb')
D = os.environ['ADB_DEV']
out = sys.argv[1]
one_hour = '--1h' in sys.argv[2:]


def adb(*a):
    return subprocess.run([ADB, '-s', D, *a], capture_output=True, text=True).stdout


def dump():
    return adb('exec-out', 'uiautomator', 'dump', '/dev/tty')


def center(x, text):
    m = re.search(r'text="%s"[^>]*bounds="\[(\d+),(\d+)\]\[(\d+),(\d+)\]"' % re.escape(text), x)
    return ((int(m[1]) + int(m[3])) // 2, (int(m[2]) + int(m[4])) // 2) if m else None


def token(x):
    m = re.search(r'azc1\.[A-Za-z0-9._-]+', x)
    return m[0] if m else None


c = center(dump(), 'connect a cloud session')
if not c:
    sys.exit('no "connect a cloud session" button: open the host screen first')
adb('shell', 'input', 'tap', str(c[0]), str(c[1]))
tok = None
for _ in range(20):
    time.sleep(1.0)
    tok = token(dump())
    if tok:
        break
if not tok:
    sys.exit('no token on the sheet')
if one_hour:
    c = center(dump(), '1 h')
    if not c:
        sys.exit('no "1 h" chip')
    adb('shell', 'input', 'tap', str(c[0]), str(c[1]))
    first, tok = tok, None
    for _ in range(25):
        time.sleep(1.0)
        t = token(dump())
        if t and t != first:
            tok = t
            break
    if not tok:
        sys.exit('the 1 h token never appeared')
fd = os.open(out, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
os.write(fd, tok.encode())
os.close(fd)
label = re.search(r'text="(cloud session[^"]*)"', dump())
print('token saved:', len(tok), 'chars,', oct(os.stat(out).st_mode & 0o777), '| grant:', label and label[1])
adb('shell', 'input', 'keyevent', 'KEYCODE_BACK')
