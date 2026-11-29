#!/usr/bin/env bash
# Relay-only transfer probe against a phone host: push 1 MiB and 9 MB, then pull 1 MiB three times
# and 9 MB twice, reporting time, whether the bytes came back identical, lost connections and the
# relay's throttle warnings. It caught the 10 s broker cut-off fixed in 0.4.3.
#   AZULA_COMPUTE_TOKEN_FILE=<0600 file> relay-probe.sh [path/to/azula] [out-dir]
set -uo pipefail
A=${1:-target/release/azula}
OUT=${2:-./relay-probe}
mkdir -p "$OUT"
export AZULA_COMPUTE_TOKEN; AZULA_COMPUTE_TOKEN=$(cat "${AZULA_COMPUTE_TOKEN_FILE:?set AZULA_COMPUTE_TOKEN_FILE}")
export AZULA_COMPUTE_VM=${AZULA_COMPUTE_VM:-default} AZULA_RELAY_ONLY=1 RUST_LOG=warn
R=$OUT/probe-$(date -u +%Y%m%dT%H%M%SZ).txt
say() { echo "$*" | tee -a "$R"; }
t() { python3 -c 'import time;print(time.time())'; }
since() { python3 -c "import time;print('%.1f s' % (time.time()-$1))"; }
say "# relay probe $(date -u +%FT%TZ), client $("$A" --version)"
[ -f "$OUT/src-1.bin" ] || head -c 1048576 /dev/urandom > "$OUT/src-1.bin"
[ -f "$OUT/src-9m.bin" ] || head -c 9000000 /dev/urandom > "$OUT/src-9m.bin"
for f in src-1.bin src-9m.bin; do
  s=$(t); timeout 900 "$A" compute push "$OUT/$f" "probe/$f" > "$OUT/push.log" 2>&1; rc=$?
  say "push $f rc=$rc $(since "$s") lost=$(grep -c 'connection lost' "$OUT/push.log") throttle=$(grep -c rate-limiting "$OUT/push.log")"
done
for f in src-1.bin src-1.bin src-1.bin src-9m.bin src-9m.bin; do
  rm -f "$OUT/back.bin"
  s=$(t); timeout 900 "$A" compute pull "probe/$f" "$OUT/back.bin" > "$OUT/pull.log" 2>&1; rc=$?
  same=$(cmp -s "$OUT/$f" "$OUT/back.bin" && echo identical || echo DIFFERENT)
  say "pull $f rc=$rc $(since "$s") $same lost=$(grep -c 'connection lost' "$OUT/pull.log") throttle=$(grep -c rate-limiting "$OUT/pull.log")"
done
rm -f "$OUT/back.bin"
say "# done $(date -u +%FT%TZ)"
