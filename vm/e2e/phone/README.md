# Phone tools for the Android compute host

Small, standalone helpers used to measure and demonstrate the app-hosted VM on a phone over adb
(openspec changes `compute-android-app-host` and `compute-host-performance`). None is part of
the product. They drive a debug build of the app installed beside the real one, `app.azula.dev`
(`azula-app/scripts/side-by-side.sh dev`), and never touch `app.azula`.

| File | What it does |
|---|---|
| `ui.sh` | adb UI driver: `dump` the screen's text nodes, `tap "<text>"`, `xy`, `swipe`, `mark`; logs every action with the phone's clock. Pin the phone with `ADB_DEV`. |
| `mint-grant.py` | Opens "connect a cloud session" on the app's host screen and saves the token it shows to a 0600 file. Prints no token. |
| `relay-probe.sh` | Relay-only push and pull of 1 MiB and 9 MB with timings, lost connections and throttle warnings. |
| `transfers.py` | Push and pull timings by size, with the guest's `azula-guest` CPU seconds and the client's. |
| `loadgen.rs` | Static HTTP load generator (std only): N clients, byte ranges, first-byte and goodput. Builds for the phone's shell and the guest alike. |
| `rangesrv.py` | Plain-HTTP origin with Range support for `loadgen`. Serves random bytes on the LAN while it runs; stop it afterwards. |
| `proxy-ab.py` | Same origin, direct from the phone's shell against through the guest's proxy, at 1, 4 and 16 clients, with app, crosvm and guest CPU per GiB. |
| `video/ocr.swift` | macOS Vision OCR of a folder of frames, one JSON line per frame. |
| `video/scan.py` | Lists where text of given patterns appears in those frames (time range and box), printing shapes, not the text. |
| `video/blurmask.py` | ffmpeg filter chain that blurs rectangles for a time window. |

## Rules these follow

- Tokens live in 0600 files and go to `azula` through the environment, never argv or output.
  Revoke every grant you mint, then check the token is refused, before deleting its file.
- Recordings of the phone show network names, addresses, paired devices and identity codes. Scan
  every frame (`video/scan.py` with your own patterns in `SCAN_EXTRA`) and blur before sharing.
- Wi-Fi adb is the usual link to the phone: don't `adb kill-server` while another session uses
  it, and don't toggle Developer options or Wireless debugging from a script.

## Building `loadgen`

    rustc --edition 2021 -O --target aarch64-unknown-linux-musl -C linker=rust-lld \
      -C link-self-contained=yes -C target-feature=+crt-static loadgen.rs -o loadgen
