# LAN-isolated-relay

Trial T3 of [`LAN-DISCOVERY.md`](../../../LAN-DISCOVERY.md) §7: the 2026-10-19 guest and main Wi-Fi pair, isolated from each other, with `--relay` and LAN discovery on, 20 drops each way. Its control, the same pair with `--no-lan`, 10 drops each way, ran straight after: [`../../20261222T0321Z/LAN-isolated-relay-nolan`](../../20261222T0321Z/LAN-isolated-relay-nolan/ENVIRONMENT.md)

Date: 2026-12-21, jobs started 16:21 PST with the pre-flight probe; first slot 16:26:00 PST; last run ended 19:08 PST
Commit: 4de1b9499f3a on both machines, clean, in every record
Trials: 20 per direction
File: 10 MiB (10485760 bytes) /tmp/test.bin
Slot: 240 seconds, refresh 4000 ms
Relay: `--relay=<key>` on Machine 1 only, in both runs. Every success relayed, 27 of 27, and every failure too. Machine 2 connected through the relay without the flag, because hyperdht follows a relay the peer names. The JSON records `relay: true`, never the key
LAN discovery: on, on both machines in both runs. Every record has `noLan: false`, and every CLI's `start` event, all 80, has `lan: true`
Relay server: sluice, on a DigitalOcean server. Before the run, `engine/scratch-relay-probe.js` reached it from Machine 1 in 1256 ms. Its limits were not recorded for this run: sluice started before 2026-12-22 UTC, so this day's log has no `relay-start` record
Relay log: the day's pairing log, [`sluice-pairings-2026-12-22.jsonl`](sluice-pairings-2026-12-22.jsonl), written with addresses on. It covers this run and its control. Before it was committed, the IP address was replaced with `machine-1-macos` and `machine-2-linux` and the ports kept. Both machines had the same public address (`sameAddress: true` in every pairing), so the mapping is by leg: Machine 1, which named the relay, was the initiator in every pairing, and the leg that carried the file was the sender's in every drop. Every session in the log belongs to one of the 60 pairings
Run A: Machine 1 receiver, Machine 2 sender (seed `20261222T0026Z-LAN-isolated-relay-a`, slot start 1797899160, 16:26:00 PST)
Run B: Machine 1 sender, Machine 2 receiver (seed `20261222T0026Z-LAN-isolated-relay-b`, slot start 1797904260, 17:51:00 PST)
Run by Claude: one detached job on each machine, which ran the pre-flight probe, this run, and the control at fixed times, and an outage log throughout. Machine 1 under `caffeinate -i`; Machine 2 started over SSH with `setsid nohup`, before Machine 1 left the main Wi-Fi, after which SSH between them was blocked. Started with `tools/cli-trials-run.sh --machine <n> --config LAN-isolated-relay --start 1797899160 --trials 20 --slot 240`, with `-- --relay <key>` on Machine 1, the key read from a file

## The network

Machine 1 (macOS) on the eero's guest network, "Expanse Guest", per the operator, from 15:57 to 20:47 PST, by its outage log. Its address was in 192.168.11.0/24, and its gateway, 192.168.11.1, never answered ping. Its isolation was on, as the probes below show; its other settings were not recorded. On 2026-10-19 the eero's guest network used 192.168.12.0/24
Machine 2 (Linux) on the eero mesh's main Wi-Fi, NetworkManager connection `expanse`, with no cable, as in T2 and T4. Other software was running on it during the runs, per the operator, not expected to compete with the trials but not ruled out
Uplink: one Comcast connection for both, behind the eero and the Xfinity gateway (the double NAT recorded on 2026-11-03, in the [2026-10-19 record](../../20261019/eero-guest-to-eero-main-hairpin2/ENVIRONMENT.md)). Comcast's service at this location had been poor for days, per the operator (T2, T4)
Isolation, checked: `scratch-lan-probe.js --seconds 30` on both at once, from 16:21:00 PST, five minutes before the first slot ([`preflight-probe-mac.txt`](preflight-probe-mac.txt), [`preflight-probe-linux.txt`](preflight-probe-linux.txt)). Each heard itself and **neither reached the other**: the result T3 needs. In T2, and in T4's control, the same probe reached across both ways
Outage logs: each machine pinged its default gateway and Cloudflare's public DNS resolver, once each with a 2 s timeout, every 10 s on Machine 2 and every 12 s on Machine 1, whose gateway check always waited out its timeout, from 15:56 to 20:56 PST ([`outage-mac.log`](outage-mac.log), [`outage-linux.log`](outage-linux.log)). One line per check: the epoch, then `ok` or `FAIL` for each. Machine 1's `gateway=FAIL` from 15:57 to 20:47 is the guest gateway not answering ping, not an outage

| Window | Machine 1 public checks failed | Machine 2 gateway checks failed | Machine 2 public checks failed |
| --- | --- | --- | --- |
| Before the run, from 15:56 | 0 of 147 | 6 of 176 | 11 of 176 |
| T3 run A, Linux → macOS | 0 of 397 | 15 of 473 (3.2%) | 6 of 473 (1.3%) |
| T3 run B, macOS → Linux | 0 of 445 | 14 of 527 (2.7%) | 22 of 527 (4.2%) |
| Control run A, Linux → macOS | 0 of 198 | 9 of 237 (3.8%) | 1 of 237 (0.4%) |
| Control run B, macOS → Linux | 1 of 256, at 20:11:18, between drops | 13 of 291 (4.5%) | 22 of 291 (7.6%) |

Machine 1's one failed public check was a single check. Machine 2 failed 2 to 4 public checks in a row five times, with its gateway answering each time: at 15:56 PST, before the run, and at 17:59, 20:26, 20:35, and 20:42, each inside a lost macOS → Linux drop (below). A loss shorter than the interval can fall between checks.

## Machine 1

Host: DecentralizedDefender.local (darwin/arm64), node v24.22.1
OS: macOS 27.0.1 (26A434)
Network/carrier/ISP: not looked up (`--lookup-isp` not given); Comcast, per the operator
Access type: Wi-Fi via en0 to the eero's guest network. The link's band and rate were not read on the guest network; on the main Wi-Fi after T2 it was 5 GHz
NAT: DHT saw consistent, port preserved, firewalled at start
Firewall/router: macOS application firewall disabled, stealth mode off; router: the eero mesh, guest network, isolation on
VPN/relay/hotspot: VPN: not on the route; configured services: ProtonVPN (disconnected); hotspot: none detected; relay: `--relay` given as receiver and sender

## Machine 2

Host: agenticMaster (linux/x64), node v24.24.0
OS: Ubuntu 24.04.5 LTS, kernel 7.0.0-44-generic
Network/carrier/ISP: not looked up (`--lookup-isp` not given); Comcast, per the operator
Access type: Wi-Fi via wlp4s0b1 (driver b43, 2.4 GHz only, as read after T2), NetworkManager connection `expanse`
NAT: DHT saw consistent, port preserved, firewalled at start
Firewall/router: ufw, as in T2; router: the eero mesh
VPN/relay/hotspot: VPN: not on the route; hotspot: none detected; relay: none (`--relay` not given)

## Results

| Run | Direction | Sender | Receiver |
| --- | --- | --- | --- |
| A | Machine 2 (Linux) → Machine 1 (macOS) | 20/20 | 20/20 |
| B | Machine 1 (macOS) → Machine 2 (Linux) | 7/20 | 7/20 |

| Run | Connect median / p90 / max, all drops | Transfer median / max, successes | Throughput median (min–max) |
| --- | --- | --- | --- |
| A | 20.7 s / 28.2 s / 29.5 s | 10.3 s / 13.5 s | 1.02 MB/s (0.78–1.15) |
| B | 18.1 s / 24.4 s / 29.4 s | 8.1 s / 10.6 s | 1.30 MB/s (0.99–1.44) |

Receivers' figures. In run B every drop paired, and the 13 failures were all `connection-lost` during the transfer, in trials 1, 3, 4, 6 to 10, 14 to 17, and 20. Each receiver kept what had arrived, 1.6 to 6.2 MB of the 10.5 MB.

## Checks

- Both machines ran `4de1b9499f3a`, clean, with the same seeds, trial counts, slots, and start times.
- Clocks: each sender started its trial 10 s after the receiver, to within 42 ms in run A and 74 ms in run B.
- No trial paired by LAN discovery, and none had a LAN candidate: every side saw exactly one candidate, every `paired.lan` false, and every path relayed. Every receiver's `announced` was on `path: lan`, 0.15 to 0.21 s after the CLI started.
- One pairing in the relay log for each of the 40 drops, every one with `cut: null`: no relay limit ended a drop.
- No `candidate-dropped`, no failed confirmation, and no contract violation. Warnings: `not-anonymous` everywhere, and `holepunch-failed` on every sender, 13.4 to 19.0 s after its CLI started, before it used the relay, and on 37 of the 40 receivers.
- Every completed drop's file matched the sender's SHA-256, by the CLI and by the harness's own hash, and every receiver acknowledged.

## What the run shows

**The relay connected every drop, and LAN discovery neither helped nor
delayed.** All 40 drops paired, all through the relay: the first run
with a relay on this pair, which on 2026-10-19, without one, paired 0
of 20. No drop had a LAN candidate. The control, with `--no-lan`:

| | T3, LAN discovery on | Control, `--no-lan` |
| --- | --- | --- |
| Run A connect median, all drops (Linux → macOS) | 20.7 s | 26.9 s |
| Run B connect median, all drops (macOS → Linux) | 18.1 s | 18.3 s |
| Receiver's code shown (`announced`) | 0.15–0.21 s, on `path: lan` | median 6.3 and 6.8 s, on `path: dht` |
| Drops paired | 40 of 40 | 20 of 20 |
| Linux → macOS completed | 20 of 20 | 10 of 10 |
| macOS → Linux completed | 7 of 20 | 5 of 10 |

Pairing took no longer with LAN discovery on. Run A's control was
slower: its sender's connection waited 7.0 to 9.8 s on a punch
(`punchWaitMs`) in 7 of its 10 drops, against 2.0 to 9.8 s in 4 of
T3's 20, and LAN discovery was off in the control. With it on, the
receiver shows its code at once, from the LAN beacon,
though here no sender could hear it. That changes nothing for the
sender, which pairs over the DHT and the relay when the receiver is
ready on it.

**13 of the 20 transfers macOS → Linux were lost mid-file, and 5 of 10
in the control.** LAN discovery isn't the cause: the control lost them
at the same rate with it off. In 2 of the 18 failures, the connection
closed after the file was nearly or fully sent; in the others the
sender had 4.7 to 7.7 MB out. None in the other direction
failed. The same loss, macOS → Linux, is an open problem in
[`RELAY-HOSTS.md`](../../../RELAY-HOSTS.md) §5, on other networks
(2026-11-24 to 2026-12-04).

sluice's counts, against the clients', locate it. For each run B drop,
what the relay received from each side, as a share of what that side
put on the wire:

| Run B drops | Mac's packets the relay received | Linux's packets the relay received | Linux's packets the Mac received |
| --- | --- | --- | --- |
| 7 completed | 98–100% | 98–100% | 99–100% of what the relay received |
| 13 lost | 45–100%: under 60% in 4, 87–100% in 9 | 20–71% | 99–100% of what the relay received |

- **Linux's packets to the relay were lost in every failure, and in no
  success.** In run B Linux sends only acknowledgments and protocol
  messages. In trial 1, it sent 9,206 packets and the relay received
  3,743, which is what the Mac received.
- **The Mac's packets were lost too, in some.** In 4 of the 13, the
  relay received 45 to 57% of the Mac's; in trials 6 to 10 it received
  99 to 100%, and those drops failed anyway.
- **Linux's leg closed at the relay 18.0 to 18.1 s after the
  pairing** in 10 of the 13, and in 9 of those Linux's CLI failed then,
  with `connection timed out`. In the other three, 23 to 30 s. Linux
  had received 1.6 to 6.2 MB of the file, while the relay took 5,400
  to 15,300 packets from the Mac.
- **Packets were lost after the relay too.** In the lost drops, Linux
  received 55 to 100% of the packets the relay took from the Mac, and
  under 85% in 9 of the 13. In the completed drops, 89 to 100%. The
  relay counts only what arrives, so whether it or the path from it to
  Linux dropped the rest is not in its log.

**Linux lost the internet during the lost drops, with its gateway
answering.** Across T3 and the control, Machine 2's public checks
failed in 22 of the 106 made during lost macOS → Linux drops (21%),
against 5 of 183 during drops that completed and 36 of 1,474 between
drops (both about 2.5%). Its gateway checks failed at about 3% in every
run. Machine 1, on the same Comcast connection, failed one public check
in five hours. So it was not Comcast's link as a whole, nor Linux's
Wi-Fi link failing outright, since the gateway answered over it; it was
traffic between Linux and the internet, and it came with the drops that
failed. Which came first is not in the records: something on Linux's
path that cut it off and so ended the drop, or the drop's own traffic
toward Linux filling a queue on that path. It happened only with the
Mac sending. But T4's macOS → Linux drops, on the main Wi-Fi without
the relay, completed 20 of 20 at about the rate of T3's successes
(1.34 against 1.30 MB/s), so the sending rate alone does not explain
it. The operator's reading is that Linux's networking is the likely
cause, and other software was running on Linux during the runs (above).
The relay's counts put most of the loss on the two machines' links
with it, Linux's above all, where a host can't reach; whether any was the
relay's own, on the way out, they can't show.
