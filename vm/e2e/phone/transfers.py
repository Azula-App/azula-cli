#!/usr/bin/env python3
"""Push and pull timings against a compute host, with the guest's azula-guest CPU seconds and the
client's. Every pulled copy is checked against the source.

usage: AZULA_COMPUTE_TOKEN=... transfers.py AZULA <direct|relay> <MiB,MiB,...> RUNS OUT_DIR
(appends CSV-ish lines to OUT_DIR/transfers.txt; random source files are made once per size)"""
import hashlib, os, re, resource, subprocess, sys, time

A, mode, sizes, runs, outdir = sys.argv[1], sys.argv[2], [int(x) for x in sys.argv[3].split(',')], int(sys.argv[4]), sys.argv[5]
os.makedirs(outdir, exist_ok=True)
env = dict(os.environ)
if mode == 'relay':
    env['AZULA_RELAY_ONLY'] = '1'
else:
    env.pop('AZULA_RELAY_ONLY', None)
env.setdefault('AZULA_COMPUTE_VM', 'default')
env['RUST_LOG'] = 'warn'


def az(*a, timeout=1500):
    return subprocess.run([A, 'compute', *a], env=env, capture_output=True, text=True, timeout=timeout)


def guest_cpu_seconds():
    r = az('exec', '-q', '--', 'sh', '-c', 'getconf CLK_TCK; for p in $(pidof azula-guest); do cat /proc/$p/stat; done')
    lines = r.stdout.splitlines()
    hz, total = int(lines[0]), 0
    for line in lines[1:]:
        f = line.rsplit(')', 1)[1].split()
        total += int(f[11]) + int(f[12])
    return total / hz


def sha(path):
    return hashlib.sha256(open(path, 'rb').read()).hexdigest()


log = open(os.path.join(outdir, 'transfers.txt'), 'a')


def rec(line):
    print(line, flush=True)
    log.write(line + '\n')
    log.flush()


rec(f"# {mode} {time.strftime('%FT%TZ', time.gmtime())}")
back = os.path.join(outdir, 'back.bin')
for mib in sizes:
    src = os.path.join(outdir, f'src-{mib}.bin')
    if not os.path.exists(src):
        with open(src, 'wb') as f:
            for _ in range(mib):
                f.write(os.urandom(1 << 20))
    want = sha(src)
    for run in range(1, runs + 1):
        for op in ('push', 'pull'):
            g0 = guest_cpu_seconds()
            c0 = resource.getrusage(resource.RUSAGE_CHILDREN)
            t = time.time()
            try:
                r = az(op, src, f'transfers/{mib}.bin') if op == 'push' else az(op, f'transfers/{mib}.bin', back)
                rc, err = r.returncode, r.stderr + r.stdout
            except subprocess.TimeoutExpired:
                rc, err = 'TIMEOUT', ''
            dt = time.time() - t
            c1 = resource.getrusage(resource.RUSAGE_CHILDREN)
            g1 = guest_cpu_seconds()
            ok = rc == 0 and (op == 'push' or sha(back) == want)
            cli = (c1.ru_utime + c1.ru_stime) - (c0.ru_utime + c0.ru_stime)
            rec(f"{mode},{mib},{op},{run},rc={rc},{dt:.2f}s,{mib / dt:.2f}MiB/s,guest_cpu={g1 - g0:.2f}s,"
                f"client_cpu={cli:.2f}s,rate_warn={len(re.findall('rate-limiting', err))},ok={ok}")
        if os.path.exists(back):
            os.remove(back)
rec('# done')
