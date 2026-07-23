# net-triage

A run-once network diagnostic for "it's slow" tickets. The user double-clicks one binary,
answers three questions, waits two minutes, and gets a report that answers the questions
IT was going to spend the first three emails asking: wired or Wi-Fi? VPN? just you? what
does the path look like? is it the network at all?

Single static Go binary for **Windows (amd64)** and **macOS (arm64)**. No install, no
agent, no admin rights, no runtime dependencies. When it finishes it deletes itself (the
reports stay) — it's a disposable probe, not a monitoring agent.

## Why

"Slow response" tickets arrive with no source, no destination, no timeframe, and no
measurements. Enterprise DEM suites (ThousandEyes, Nexthink, Aternity...) solve this with
permanently installed agents and org-wide subscriptions — overkill when you need *one
good snapshot from one user's machine right now*. Think: the M365 connectivity test, but
vendor-neutral and pointed at whatever the user says is slow.

## What it captures

A layered snapshot, in order, so the verdict engine can localize the problem:

1. Device basics — OS, uptime, CPU/memory pressure
2. Active interface, Wi-Fi RSSI/channel/PHY, VPN tunnel detection (with physical underlay)
3. IP stack — addresses, DNS servers, proxy/PAC, VPN services
4. Concurrent ping series: gateway / DNS servers / 8.8.8.8 / 1.1.1.1 / the target
5. DNS timing per configured server, target vs control
6. Path trace to the target
7. App response: TCP connect / TLS handshake / time-to-first-byte vs a control site
8. ~30s throughput + latency-under-load (bufferbloat grade), TCP retransmit deltas

Then a deterministic verdict engine (no AI, no cloud) turns the measurements into
PASS/WARN/FAIL findings per layer and one plain-English headline. The rules are
VPN-aware: tunnel overhead is annotated rather than blamed, hidden trace hops on VPN are
expected, and ICMP rate-limited hops aren't false alarms.

```
  =============================================================
  MOST LIKELY: WIFI - weak Wi-Fi signal -74 dBm (ch 11 2.4GHz)
  =============================================================
   [WARN    ] wifi           weak Wi-Fi signal -74 dBm (ch 11 2.4GHz)
   [PASS    ] access_layer   gateway clean: 0% loss, avg 2.1 ms, jitter 0.9 ms
   [PASS    ] dns            resolution ok (fastest 12 ms)
   [PASS    ] wan_path       path clean over 9 hops
   [PASS    ] app_response   target: connect 18 ms, TLS 41 ms, TTFB 95 ms (HTTP 200)
   [INFO    ] vpn            VPN active: ExampleVPN [Connected]; tunnels: utun4 - measurements include tunnel overhead

  Done in 96s. Reports:
   C:\Users\jdoe\Desktop\nettriage-adhoc-202607221430-20260722-143212.json
   C:\Users\jdoe\Desktop\nettriage-adhoc-202607221430-20260722-143212.txt
```

Two artifacts land on the user's Desktop: a full JSON report (for tooling) and a
human-readable TXT (for the ticket). Optionally the binary POSTs the JSON straight to
your own collector endpoint (`--post-url`, bearer token via `--post-token` or
`NET_TRIAGE_TOKEN`).

## Transparency by design

The tool is meant to be handed to non-technical users on corporate machines, so it is
loud about what it does:

- Announces up front exactly what it collects: **network diagnostics only** — no files,
  no keystrokes, no browsing history, no screenshots. Machine name, username, and
  internal IPs *are* included, and it says so (IT needs them).
- Asks for consent before starting (ENTER to begin; `--yes` for scripted runs).
- Shows the user the full verdict summary and where the reports were saved.
- The self-delete is announced cleanup hygiene, never stealth — `--keep` disables it.

External endpoints contacted during a run: the target the user names, the machine's own
gateway/DNS, 8.8.8.8 and 1.1.1.1 (reference pings), `www.microsoft.com` (HTTP control
sample), and `speed.cloudflare.com` (throughput legs, skippable with
`--skip-throughput`).

## Usage

Interactive (what an end user does):

```
./triage            # answers 3 questions, runs ~2 min, reports on Desktop
```

Non-interactive (what an engineer scripts):

```
./triage --yes --target https://app.example.com --run-code TICKET-4821 \
         --post-url https://collector.example.com/api/reports
```

| Flag | Meaning |
|------|---------|
| `--target` | Host, `host:port`, or URL the user says is slow |
| `--run-code` | Ticket/tracking reference stamped into the report |
| `--yes` | Non-interactive: skip consent + intake prompts (requires `--target`) |
| `--keep` | Don't self-delete when finished |
| `--skip-throughput` | Skip the ~30s speed test |
| `--ping-count` | Pings per destination (default 20) |
| `--out-dir` | Report directory (default: Desktop) |
| `--post-url` / `--post-token` | POST the JSON report to your collector (token also via `NET_TRIAGE_TOKEN`) |
| `--version` | Print version and exit |

## Build

Requires Go 1.26+. Pure Go, one small dependency (`golang.org/x/sys`).

```bash
go build ./cmd/triage

# cross-compile both release targets
GOOS=windows GOARCH=amd64 go build -o dist/triage-win-amd64.exe ./cmd/triage
GOOS=darwin  GOARCH=arm64 go build -o dist/triage-mac-arm64    ./cmd/triage
```

Binaries come out ~9-10 MB, static, no admin required to run. (Unsigned binaries will
trip SmartScreen/Gatekeeper warnings on corp machines — sign/notarize before wide
distribution.)

## Test

```bash
go test ./...
go vet ./...
```

Table-driven tests cover the parsers (`internal/parse`), target parsing
(`internal/target`), and the verdict engine (`internal/verdict`) against synthetic
fixtures — no live network needed.

## Layout

```
cmd/triage/          CLI: intake prompts, progress UI, report writing, optional POST
internal/collect/    Collectors (shared + per-OS: darwin exec's system tools,
                     windows uses native ICMP + one-shot PowerShell context)
internal/parse/      Output parsers for ping/traceroute/netsh/networksetup etc.
internal/report/     The JSON report schema
internal/verdict/    Deterministic verdict rules + headline priority
internal/selfdelete/ Per-OS self-removal
```

## Status

v0.2.0. The macOS path is validated end-to-end on real hardware; the Windows collectors
compile and are unit-tested against captured fixtures but want a real-Windows shakedown
before you hand the exe to an end user. No code signing yet.

## License

MIT
