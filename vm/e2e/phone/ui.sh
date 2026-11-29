#!/usr/bin/env bash
# adb UI driver for the phone. Logs each action, with the phone's clock, to $MEASURE_OUT/events.log.
#   ui.sh dump                     clickable/text nodes: x y clickable package 'text' 'desc'
#   ui.sh tap "<text>" [n]         tap the n-th node whose text or description contains <text>
#   ui.sh xy <x> <y> "<label>"     tap a point
#   ui.sh swipe x1 y1 x2 y2 "<label>"
#   ui.sh mark "<label>"           log an event without touching the screen
# Env: ADB_DEV (required: the phone's serial or ip:port), MEASURE_OUT (default ./ui-log), ADB.
set -euo pipefail
ADB=${ADB:-$(command -v adb || echo "$HOME/Library/Android/sdk/platform-tools/adb")}
D=${ADB_DEV:?set ADB_DEV to the phone}
OUT=${MEASURE_OUT:-./ui-log}
LOG=$OUT/events.log
mkdir -p "$OUT"
now() { "$ADB" -s "$D" shell date +%H:%M:%S.%3N | tr -d '\r'; }
log() { echo "$(now) $*" | tee -a "$LOG"; }
dumpxml() { "$ADB" -s "$D" exec-out uiautomator dump /dev/tty 2>/dev/null | sed 's/UI hierchary dumped to.*//'; }
nodes() {
  dumpxml | python3 -c '
import sys, re, xml.etree.ElementTree as ET
x = sys.stdin.read(); x = x[x.find("<?xml"):] if "<?xml" in x else x
x = x[:x.rfind(">")+1]
r = ET.fromstring(x)
for n in r.iter("node"):
    t = n.get("text") or ""; d = n.get("content-desc") or ""
    if t or d:
        b = re.findall(r"\d+", n.get("bounds"))
        cx = (int(b[0])+int(b[2]))//2; cy = (int(b[1])+int(b[3]))//2
        print("\t".join([str(cx), str(cy), str(n.get("clickable")), str(n.get("package")), repr(t), repr(d)]))
'
}
case "${1:-}" in
  dump) nodes ;;
  tap)
    want=$2; idx=${3:-1}
    line=$(nodes | awk -F'\t' -v w="$want" 'index(tolower($5),tolower(w)) || index(tolower($6),tolower(w))' | sed -n "${idx}p")
    [ -n "$line" ] || { echo "no node matching '$want'" >&2; exit 1; }
    x=$(cut -f1 <<<"$line"); y=$(cut -f2 <<<"$line")
    "$ADB" -s "$D" shell input tap "$x" "$y"; log "TAP '$want' @ $x,$y" ;;
  xy) "$ADB" -s "$D" shell input tap "$2" "$3"; log "TAP '$4' @ $2,$3" ;;
  swipe) "$ADB" -s "$D" shell input swipe "$2" "$3" "$4" "$5" 300; log "SWIPE '$6'" ;;
  mark) log "MARK $2" ;;
  *) sed -n '2,9p' "$0"; exit 2 ;;
esac
