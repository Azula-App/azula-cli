#!/usr/bin/env python3
"""Where does sensitive text appear in a recording? Reads ocr.swift's JSON lines for frames taken at
FPS and prints, per match, its time range and box (in the frames' pixels). Prints the text's shape
(letters and digits as x), never the text itself.

usage: scan.py OCR.jsonl FPS
Built-in patterns: azula tokens and invites, identity codes ("ab · word · word"), .local hostnames,
IPv4 private addresses, host:port. Add your own (network names, your name) as a regex in SCAN_EXTRA;
keep that out of any repository."""
import json, os, re, sys

pat = (r"azc1\.|eyJ[A-Za-z0-9]|azi[a-z0-9]{12,}|azula\.app/i/|[0-9a-f]{2} [·•] \w+ [·•] \w+|\.local\b"
       r"|\b192\.168\.|\b10\.\d+\.\d+\.|\b172\.(1[6-9]|2\d|3[01])\.|:\d{4,5}\b")
if os.environ.get('SCAN_EXTRA'):
    pat += '|' + os.environ['SCAN_EXTRA']
P = re.compile(pat, re.I)
fps = float(sys.argv[2])
rows = {}
for line in open(sys.argv[1]):
    d = json.loads(line)
    n = int(re.search(r"(\d+)\.jpg", d["f"])[1])
    t = (n - 1) / fps
    for s, x, y, w, h in d["t"]:
        if P.search(s):
            k = (re.sub(r"[A-Za-z0-9]", "x", s)[:30], round(x / 25), round(y / 25))
            r = rows.setdefault(k, [t, t, 0, x, y, x + w, y + h])
            r[1] = t
            r[2] += 1
            r[3], r[4] = min(r[3], x), min(r[4], y)
            r[5], r[6] = max(r[5], x + w), max(r[6], y + h)
for k, r in sorted(rows.items(), key=lambda kv: kv[1][0]):
    print(f"{r[0]:7.2f}-{r[1]:7.2f}s n={r[2]:4d} box=({r[3]},{r[4]})-({r[5]},{r[6]})  shape={k[0]}")
if not rows:
    print("no matches")
