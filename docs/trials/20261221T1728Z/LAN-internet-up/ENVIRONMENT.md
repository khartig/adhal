# LAN-internet-up

Trial T2 of [`LAN-DISCOVERY.md`](../../../LAN-DISCOVERY.md) §7: internet up, macOS and Linux on one LAN, 20 drops each way, LAN discovery and the DHT both on

Date: 2026-12-21, harness started 09:21 PST; first slot 09:28:04 PST; last run ended 11:01 PST
Commit: 66e53e8cbde9 on both machines, clean, in every record
Trials: 20 per direction
File: 10 MiB (10485760 bytes) /tmp/test.bin
Slot: 135 seconds, refresh 4000 ms
Relay: off on both machines in both runs (0 of 40 successes relayed)
Environment probe: run on both machines; both reached the DHT (below)
Run A: Machine 1 receiver, Machine 2 sender (seed `20261221T1728Z-LAN-internet-up-a`, slot start 1797874084, 09:28:04 PST)
Run B: Machine 1 sender, Machine 2 receiver (seed `20261221T1728Z-LAN-internet-up-b`, slot start 1797877084, 10:18:04 PST)
Run by Claude: Machine 1 locally, under `caffeinate -i`; Machine 2 over SSH on the Wi-Fi, under `nohup`, with the SSH session closed before the first slot. Started with `tools/cli-trials-run.sh --machine <n> --config LAN-internet-up --start 1797874084` on each

## The network

LAN: the eero mesh's main Wi-Fi, both machines on it (not the guest network). Its uplink was connected: both machines' environment probes reached the DHT, and saw a consistent, port-preserving, firewalled NAT with 16 samples each. The uplink is Comcast, whose service at this location had been poor for several days, as it often is there and for other Comcast subscribers nearby: most likely the connection drops and comes back. The records do not show an outage during the run. The LAN path does not use the uplink, but the race against the DHT, and so the claim that the LAN path won it, ran on that uplink
The cable from the direct-cable run (docs/trials/20261221T0223Z) was unplugged, per the operator, and before the run Machine 1's en7 had no address and Machine 2 had no address but its Wi-Fi's, so the Wi-Fi was the only network the two shared
Pre-flight: `scratch-lan-probe.js --seconds 15` on both at once, finished at 09:20:52 PST, 7 minutes before the first slot ([`preflight-probe-mac.txt`](preflight-probe-mac.txt), [`preflight-probe-linux.txt`](preflight-probe-linux.txt)). Each heard itself and reached the other both ways. Machine 1 chose en0 and `bridge100`, as in T1; Machine 2, wlp4s0b1
Addresses: both sides saw the other at a private IPv4 address (`remoteKind: private`) on every trial. The addresses themselves were not recorded

## Machine 1

Host: DecentralizedDefender.local (darwin/arm64), node v24.22.1
OS: macOS 27.0.1 (26A434)
Network/carrier/ISP: not looked up (`--lookup-isp` not given)
Access type: Wi-Fi via en0 to the eero mesh. Read after the run: 802.11ax, channel 52 (5 GHz, 80 MHz), signal −36 dBm, noise −89 dBm, transmit rate 1200 Mbit/s
NAT: DHT saw consistent, port preserved, firewalled at start
Firewall/router: macOS application firewall disabled, stealth mode off; router: the eero mesh
VPN/relay/hotspot: VPN: not on the route; configured services: ProtonVPN (disconnected); hotspot: none detected; relay: none (`--relay` not given)

## Machine 2

Host: agenticMaster (linux/x64), node v24.24.0
OS: Ubuntu 24.04.5 LTS, kernel 7.0.0-44-generic (24.04.4 on 2026-12-20)
Network/carrier/ISP: not looked up (`--lookup-isp` not given)
Access type: Wi-Fi via wlp4s0b1 (driver b43), NetworkManager connection `expanse`. Read after the run: the adapter supports 2.4 GHz only (`WIFI-PROPERTIES.5GHZ: no`); the network on channel 11, which the scan lists at 130 Mbit/s and signal 97; `/proc/net/wireless` link quality 70, level −30 dBm. The link's own transmit rate was not read: `iw` is not installed
NAT: DHT saw consistent, port preserved, firewalled at start
Firewall/router: ufw, with `16708/udp` and `32768:60999/tcp` allowed; just before the run the operator checked that `sudo nft list ruleset` shows both, which is what failed the first direct-cable attempt; router: the eero mesh
VPN/relay/hotspot: VPN: not on the route; hotspot: none detected; relay: none (`--relay` not given)

## Results

| Run | Direction | Sender | Receiver |
| --- | --- | --- | --- |
| A | Machine 2 (Linux) → Machine 1 (macOS) | 20/20 | 20/20 |
| B | Machine 1 (macOS) → Machine 2 (Linux) | 20/20 | 20/20 |

| Run | Connect median / p90 / max | Transfer median / p90 / max | Complete median | Throughput median (min–max) |
| --- | --- | --- | --- | --- |
| A | 0.5 s / 1.3 s / 2.4 s | 9.4 s / 10.7 s / 11.0 s | 10.1 s | 1.11 MB/s (0.96–1.20) |
| B | 0.5 s / 1.7 s / 3.6 s | 5.5 s / 7.1 s / 8.5 s | 6.1 s | 1.91 MB/s (1.24–2.15) |

Receivers' figures. The senders' agree to within 0.3 s.

## Checks

- Both machines ran `66e53e8cbde9`, clean, with the same seeds, trial counts, slots, and start times.
- Clocks: each receiver started its trial 10 s before the sender (the harness's lead), to within 89 ms in run A and 55 ms in run B.
- Every trial on both sides paired by LAN discovery: `path=lan(private)` and `paired.lan: true`. Every receiver's `announced` came on `path: lan`, at most 242 ms after the CLI started.
- Every side saw exactly one candidate. No `candidate-dropped`, no failed confirmation, no refused duplicate, no contract violation, and no warning but `not-anonymous`: no `lan-unavailable` and no `lan-dials-capped`.
- Every receiver's file matched the sender's SHA-256, by the CLI and by the harness's own hash, and every receiver acknowledged.

## What the run shows

**T2 passes: 40 of 40 in both roles, every one paired by LAN discovery,
with the internet up and the DHT reachable.** Each run's 95% Wilson
interval is 84% to 100%; the 40 together put the lower bound at 91%. No
drop failed, so none failed that a DHT-only drop would have completed.

**Pairing in milliseconds, not seconds, the second goal (§1).** Connect
median 0.5 s in both runs, against 3.0 s for DHT rendezvous on one
machine on 2026-10-18. With both paths racing, the LAN path won every
time, and the DHT path never produced a second candidate: each side saw
one. A DHT-only run on these networks the same day is T4 (`--no-lan`),
which makes the comparison direct.

**Not shown:** whether the DHT path would have paired these drops; the
LAN path always won first. The receiver's `announced` reports only the
first path ready, so whether its DHT announce flushed in each trial is
not in the records. Gate 6 (two paths, one peer) did not come up: no
sender connected over both paths before pairing.

**Throughput is still low, and lower toward macOS:** 1.1 MB/s Linux →
macOS and 1.9 MB/s macOS → Linux, against 24 to 29 MB/s for the same
two machines over one cable (2026-12-20) and 1.1 and 1.4 MB/s over this
Wi-Fi with no uplink in T1. Machine 2's adapter is 2.4 GHz only, on the
b43 driver, while Machine 1 is on 5 GHz; the Linux Wi-Fi link remains
the likeliest limit, but its rate under load was not measured.
