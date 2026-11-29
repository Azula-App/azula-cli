#!/usr/bin/env python3
"""Proxy pump A/B: one LAN origin (rangesrv.py), fetched direct from the phone's shell and through the
guest's HTTP proxy, at 1, 4 and 16 clients, 256 MiB a run. Reports goodput, first byte, and CPU per
GiB for the app's :vmhost process, crosvm and the guest. Alternates direct and proxied runs so drift
hits both alike.

usage: AZULA_COMPUTE_TOKEN=... ADB_DEV=<phone> proxy-ab.py AZULA ORIGIN_HOST:PORT LABEL OUT [RUNS]
Needs loadgen at /data/local/tmp/loadgen on the phone and at bench/loadgen in the guest, and the
debug build app.azula.dev (its :vmhost /proc entry is read through run-as)."""
import os, re, shutil, subprocess, sys, time

A, origin, label, out = sys.argv[1:5]
runs = int(sys.argv[5]) if len(sys.argv) > 5 else 5
ADB = os.environ.get('ADB') or shutil.which('adb') or os.path.expanduser('~/Library/Android/sdk/platform-tools/adb')
D = os.environ['ADB_DEV']
env = dict(os.environ)
env.pop('AZULA_RELAY_ONLY', None)
env.setdefault('AZULA_COMPUTE_VM', 'default')
env['RUST_LOG'] = 'error'


def sh(cmd):
    return subprocess.run([ADB, '-s', D, 'shell', cmd], capture_output=True, text=True).stdout.replace('\r', '')


pids = {}
for line in sh('ps -A -o PID,NAME').splitlines():
    f = line.split()
    if len(f) == 2 and f[1] in ('app.azula.dev:vmhost', 'crosvm_azula'):
        pids[f[1]] = f[0]


def cpu():
    """CPU seconds so far: :vmhost through run-as, crosvm from the shell (run-as can't read it)."""
    s = sh(f"run-as app.azula.dev cat /proc/{pids.get('app.azula.dev:vmhost', 0)}/stat 2>/dev/null")
    s += sh(f"cat /proc/{pids.get('crosvm_azula', 0)}/stat 2>/dev/null")
    t = {}
    for line in s.splitlines():
        m = re.match(r'(\d+) \(.*\) \S (.*)', line)
        if m:
            f = m[2].split()
            t[m[1]] = (int(f[10]) + int(f[11])) / 100.0
    return {n: t.get(p, 0.0) for n, p in pids.items()}


def busy(line):
    v = [int(x) for x in line.split()[1:9]]
    return v[0] + v[1] + v[2] + v[5] + v[6] + v[7]


KV = re.compile(r'wall=([\d.]+) bytes=(\d+) mibps=([\d.]+) fb_min=([\d.-]+) fb_med=([\d.-]+) fb_max=([\d.-]+) fail=(\d+)')
log = open(out, 'a')


def emit(line):
    print(line, flush=True)
    log.write(line + '\n')
    log.flush()


emit(f"# {label} {time.strftime('%FT%TZ', time.gmtime())}")
for run in range(1, runs + 1):
    for n, each in ((1, 268435456), (4, 67108864), (16, 16777216)):
        for mode in ('direct', 'proxy'):
            c0 = cpu()
            g = None
            if mode == 'direct':
                o = sh(f'/data/local/tmp/loadgen {origin} /f {n} {each}')
            else:
                c = (f'a=$(head -1 /proc/stat); ./bench/loadgen {origin} /f {n} {each} 127.0.0.1:3128; '
                     'b=$(head -1 /proc/stat); echo "$a"; echo "$b"')
                o = subprocess.run([A, 'compute', 'exec', '-q', '--', 'sh', '-c', c], env=env, capture_output=True, text=True).stdout
                L = o.splitlines()
                if len(L) >= 3 and L[-1].startswith('cpu'):
                    g = (busy(L[-1]) - busy(L[-2])) / 100.0
            c1 = cpu()
            m = KV.search(o)
            if not m:
                emit(f"{label},{run},{n},{mode},FAILED,{o.strip()[:120]}")
                continue
            gib = int(m[2]) / (1 << 30)
            d = {k: c1[k] - c0[k] for k in c0}
            line = (f"{label},{run},{n},{mode},mibps={m[3]},wall={m[1]},fb_med_ms={m[5]},fb_max_ms={m[6]},fail={m[7]},"
                    f"vmhost_s_per_GiB={d.get('app.azula.dev:vmhost', 0) / gib:.2f},crosvm_s_per_GiB={d.get('crosvm_azula', 0) / gib:.2f}")
            if g is not None:
                line += f",guest_s_per_GiB={g / gib:.2f}"
            emit(line)
t = re.search(r'Thermal Status: (\d+)', sh('dumpsys thermalservice 2>/dev/null'))
emit(f"# done, thermal status {t[1] if t else '?'}")
