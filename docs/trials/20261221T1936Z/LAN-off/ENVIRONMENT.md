# LAN-off

Trial T4 of [`LAN-DISCOVERY.md`](../../../LAN-DISCOVERY.md) §7: T2's pair with `--no-lan` on both ends and a packet capture on each, 20 drops each way. Also the DHT-only comparison for T2, on the same networks the same day

Date: 2026-12-21, harness started 11:29 PST; first slot 11:36:26 PST; last run ended 13:09 PST
Commit: 9b0ff5218bd2 on both machines, clean, in every record. It is T2's `66e53e8` plus the harness's `--no-lan` option (`tools/cli-trials.js`), its test, and its documentation
Trials: 20 per direction
File: 10 MiB (10485760 bytes) /tmp/test.bin
Slot: 135 seconds, refresh 4000 ms
Relay: off on both machines in both runs (0 of 40 successes relayed)
LAN discovery: off on both machines in both runs. Every record has `noLan: true`, and every CLI's `start` event, all 80, has `lan: false`
Environment probe: run on both machines; both reached the DHT (below)
Run A: Machine 1 receiver, Machine 2 sender (seed `20261221T1936Z-LAN-off-a`, slot start 1797881786, 11:36:26 PST)
Run B: Machine 1 sender, Machine 2 receiver (seed `20261221T1936Z-LAN-off-b`, slot start 1797884786, 12:26:26 PST)
Run by Claude: Machine 1 locally, under `caffeinate -i`; Machine 2 over SSH on the Wi-Fi, detached with `setsid nohup`. Started with `tools/cli-trials-run.sh --machine <n> --config LAN-off --start 1797881786 -- --no-lan` on each

## The network

As T2 ([`../../20261221T1728Z/LAN-internet-up/ENVIRONMENT.md`](../../20261221T1728Z/LAN-internet-up/ENVIRONMENT.md)), 25 minutes after it ended: both machines on the eero mesh's main Wi-Fi with its uplink connected, no cable, Machine 2 with no address but its Wi-Fi's (checked before the run). Both environment probes reached the DHT and saw a consistent, port-preserving, firewalled NAT with 16 samples each. The Wi-Fi link details were read after T2 and not again
Uplink: Comcast, whose service at this location had been poor for several days before the run, as it often is there and for other Comcast subscribers nearby: most likely the connection drops and comes back. The records do not show an outage during the run: both environment probes reached the DHT, and every receiver announced on it. Whether the uplink dropped during any trial is not known
Addresses: both sides saw the other at a private IPv4 address (`remoteKind: private`) on every trial: hyperdht's own LAN shortcut, over UDX, after DHT rendezvous. The addresses themselves were not recorded

## The captures

On both machines, started by the operator before the run and stopped after the control probe, with the filter `udp port 16708 or host 239.255.65.68`:

- Machine 1: `sudo tcpdump -i pktap,all -n -w ~/t4-mac.pcap '<filter>'`, all interfaces
- Machine 2: `sudo tcpdump -Z root -i any -n -w ~/t4-linux.pcap '<filter>'`, all interfaces

Both files were created at 11:27 PST, before either harness started. After both runs ended, `scratch-lan-probe.js --seconds 5` ran on both machines at once, from epoch 1797887396.2 (13:09:56 PST), as the control: it shows that each capture would have recorded LAN discovery's packets. Each probe heard itself and reached the other both ways ([`control-probe-mac.txt`](control-probe-mac.txt), [`control-probe-linux.txt`](control-probe-linux.txt)).

[`captures.txt`](captures.txt) lists every captured packet, with the machines' addresses replaced by names. The raw pcap files are not committed, since they hold both machines' LAN addresses.

| Capture | Packets | Before the control started | First packet |
| --- | --- | --- | --- |
| Machine 1 (macOS) | 46 | 0 | 1797887397.41 |
| Machine 2 (Linux) | 12 | 0 | 1797887396.71 |

Every captured packet is a 45-byte ANNOUNCE or a 43-byte QUERY to 239.255.65.68:16708, from the control probes: on Machine 1 its own, out of en0 and `bridge100` (pktap records each more than once), and one of Linux's; on Machine 2 its own six, and six from the Mac.

## Machine 1

Host: DecentralizedDefender.local (darwin/arm64), node v24.22.1
OS: macOS 27.0.1 (26A434)
Network/carrier/ISP: not looked up (`--lookup-isp` not given)
Access type: Wi-Fi via en0 to the eero mesh (5 GHz, as read after T2)
NAT: DHT saw consistent, port preserved, firewalled at start
Firewall/router: macOS application firewall disabled, stealth mode off; router: the eero mesh
VPN/relay/hotspot: VPN: not on the route; configured services: ProtonVPN (disconnected); hotspot: none detected; relay: none (`--relay` not given)

## Machine 2

Host: agenticMaster (linux/x64), node v24.24.0
OS: Ubuntu 24.04.5 LTS, kernel 7.0.0-44-generic
Network/carrier/ISP: not looked up (`--lookup-isp` not given)
Access type: Wi-Fi via wlp4s0b1 (driver b43, 2.4 GHz only, as read after T2), NetworkManager connection `expanse`
NAT: DHT saw consistent, port preserved, firewalled at start
Firewall/router: ufw, as in T2; router: the eero mesh
VPN/relay/hotspot: VPN: not on the route; hotspot: none detected; relay: none (`--relay` not given)

## Results

| Run | Direction | Sender | Receiver |
| --- | --- | --- | --- |
| A | Machine 2 (Linux) → Machine 1 (macOS) | 20/20 | 20/20 |
| B | Machine 1 (macOS) → Machine 2 (Linux) | 20/20 | 20/20 |

| Run | Connect median / p90 / max | Transfer median / p90 / max | Complete median | Throughput median (min–max) |
| --- | --- | --- | --- | --- |
| A | 4.3 s / 5.1 s / 6.9 s | 11.5 s / 13.4 s / 20.8 s | 16.5 s | 0.91 MB/s (0.51–1.11) |
| B | 12.5 s / 15.8 s / 16.8 s | 7.8 s / 9.5 s / 12.6 s | 20.7 s | 1.34 MB/s (0.83–1.58) |

Receivers' figures. The senders' agree to within 0.1 s.

## Checks

- Both machines ran `9b0ff5218bd2`, clean, with the same seeds, trial counts, slots, and start times.
- Clocks: each receiver started its trial 10 s before the sender, to within 46 ms in run A and 71 ms in run B.
- No trial paired by LAN discovery: every `paired.lan` false, every path `private` over UDX, and every receiver's `announced` on `path: dht` (median 7.8 s and 6.1 s after the CLI started, at most 9.5 s).
- Every side saw exactly one candidate. No `candidate-dropped`, no failed confirmation, no refused duplicate, and no contract violation. Warnings: `not-anonymous` everywhere, and `holepunch-failed` on the Mac's side in 9 trials of run B (below).
- Every receiver's file matched the sender's SHA-256, by the CLI and by the harness's own hash, and every receiver acknowledged.

## What the run shows

**T4 passes: with `--no-lan` on both ends, no packet went to the group
or to port 16708** in 40 drops and the hour and forty minutes around
them, on either machine, while the control, run moments after the
last trial, was captured on both. That is gate 4 on a real network. All 40 drops completed over
the DHT.

**The DHT-only comparison for T2.** The same pair on the same networks,
about two hours apart:

| | T2, LAN discovery on | T4, `--no-lan` |
| --- | --- | --- |
| Run A connect median (Linux → macOS) | 0.5 s | 4.3 s |
| Run B connect median (macOS → Linux) | 0.5 s | 12.5 s |
| Receiver's code ready (`announced`) | at most 0.24 s | median 6.1–7.8 s, at most 9.5 s |
| Drops completed | 40 of 40 | 40 of 40 |

So LAN discovery took about 4 to 12 s off pairing between these two
machines, and showed the code about 6 to 8 s sooner, with no drop lost
either way. The DHT figures depend on the uplink, which the operator
reports had been unreliable for days (above); on a steadier one, DHT
rendezvous may be faster. The 2026-10-18 baseline, two processes on one
Mac over Starlink, was 3.0 s. LAN discovery's figures do not use the
uplink at all.

**Why run B was slow over the DHT.** In 9 of its 20 trials the Mac, as
sender, reported `holepunch-failed`: its punch to the receiver, through
the address the two share, failed, and the connection that carried the
drop waited 4.4 to 10.4 s for that punch to end (`punchWaitMs`) before
it was used. By the sender's clock those 9 connected in 14.2 to
16.7 s, and the other 11 in 6.5 to 12.5 s. Run A, with Linux sending,
had no failed punch and no wait. When both peers sit behind one
address, hyperdht races a hole punch against its LAN shortcut
(`engine/src/swarm.js`, the comment above `UNANSWERED_CONNECTION_MS`),
and here the punch's failure is what the drop waited on; LAN discovery
does not use that path. Why only the Mac's punches failed is not in the
records, nor whether the uplink's trouble played a part.

**Throughput was lower than T2's** in both directions: 0.91 against
1.11 MB/s toward the Mac, and 1.34 against 1.91 MB/s toward Linux. T4
carried data over UDX and T2 over TCP, on the same Wi-Fi; two runs two
hours apart do not separate the transport from the network's load at the
time.
