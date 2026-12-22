# LAN-isolated-relay-nolan

The control for trial T3 of [`LAN-DISCOVERY.md`](../../../LAN-DISCOVERY.md) §7: T3's pair and relay with `--no-lan` on both ends, 10 drops each way, straight after T3 ([`../../20261222T0026Z/LAN-isolated-relay`](../../20261222T0026Z/LAN-isolated-relay/ENVIRONMENT.md)). It shows what T3's drops would have done without LAN discovery

Date: 2026-12-21, first slot 19:21:00 PST; last run ended 20:43 PST
Commit: 4de1b9499f3a on both machines, clean, in every record
Trials: 10 per direction
File: 10 MiB (10485760 bytes) /tmp/test.bin
Slot: 240 seconds, refresh 4000 ms
Relay: as T3: `--relay=<key>` on Machine 1 only. Every success relayed, 15 of 15, and every failure too
LAN discovery: off on both machines in both runs. Every record has `noLan: true`, and every CLI's `start` event, all 40, has `lan: false`
Relay log: in T3's directory, [`sluice-pairings-2026-12-22.jsonl`](../../20261222T0026Z/LAN-isolated-relay/sluice-pairings-2026-12-22.jsonl), which covers both runs: one pairing for each of this run's 20 drops, every one with `cut: null`
Run A: Machine 1 receiver, Machine 2 sender (seed `20261222T0321Z-LAN-isolated-relay-nolan-a`, slot start 1797909660, 19:21:00 PST)
Run B: Machine 1 sender, Machine 2 receiver (seed `20261222T0321Z-LAN-isolated-relay-nolan-b`, slot start 1797912360, 20:06:00 PST)
Run by Claude: by the same job on each machine as T3, with `tools/cli-trials-run.sh --machine <n> --config LAN-isolated-relay-nolan --start 1797909660 --trials 10 --slot 240`, and `-- --no-lan` on Machine 2 and `-- --relay <key> --no-lan` on Machine 1

## The network

As T3, without a change between the runs: Machine 1 on the guest Wi-Fi until 20:47 PST, after this run's last drop, and Machine 2 on the main Wi-Fi. The outage logs and their figures for this run's windows are in T3's record. Machine 1's one failed public check of the five hours, at 20:11:18 PST, fell between run B's trials 2 and 3

## Machine 1

As T3: DecentralizedDefender.local (darwin/arm64), node v24.22.1, macOS 27.0.1 (26A434), on the guest Wi-Fi; NAT consistent, port preserved, firewalled at start; macOS application firewall disabled; relay: `--relay` given as receiver and sender

## Machine 2

As T3: agenticMaster (linux/x64), node v24.24.0, Ubuntu 24.04.5 LTS, on the main Wi-Fi via wlp4s0b1 (b43, 2.4 GHz only); NAT consistent, port preserved, firewalled at start; ufw; relay: none (`--relay` not given)

## Results

| Run | Direction | Sender | Receiver |
| --- | --- | --- | --- |
| A | Machine 2 (Linux) → Machine 1 (macOS) | 10/10 | 10/10 |
| B | Machine 1 (macOS) → Machine 2 (Linux) | 5/10 | 5/10 |

| Run | Connect median / max, all drops | Transfer median / max, successes | Throughput median (min–max) |
| --- | --- | --- | --- |
| A | 26.9 s / 32.6 s | 10.4 s / 13.5 s | 1.01 MB/s (0.78–1.09) |
| B | 18.3 s / 19.4 s | 12.1 s / 12.3 s | 0.87 MB/s (0.85–1.22) |

Receivers' figures. In run B every drop paired, and the 5 failures, trials 5 to 8 and 10, were all `connection-lost` during the transfer. In trial 5 the sender had put the whole file out and the receiver had 4.8 MB; in trial 10, 9.6 MB out and 8.8 MB in; in the others, 5.3 to 5.9 MB out and 2.6 to 3.8 MB in.

## Checks

- Both machines ran `4de1b9499f3a`, clean, with the same seeds, trial counts, slots, and start times.
- Clocks: each sender started its trial 10 s after the receiver, to within 70 ms in run A and 66 ms in run B.
- Every side saw exactly one candidate, every path relayed, and every receiver's `announced` was on `path: dht`, 5.2 to 10.2 s after the CLI started.
- No `candidate-dropped`, no failed confirmation, and no contract violation. Warnings: `not-anonymous` everywhere, and `holepunch-failed` on every sender and on 19 of the 20 receivers.
- Every completed drop's file matched the sender's SHA-256, by the CLI and by the harness's own hash, and every receiver acknowledged.

## What the run shows

With LAN discovery off, this pair did what it did in T3 with it on:
every drop paired through the relay, Linux → macOS completed every
time, and macOS → Linux lost half its transfers mid-file, against 13 of
20 in T3. So LAN discovery is not the cause of T3's losses. The relay's
counts show the same pattern as T3's: in the 5 lost drops it received
25 to 87% of Linux's packets and 53 to 96% of the Mac's. Linux's leg
closed 18.0 to 18.1 s after the pairing in 2 of them. T3's record has
the comparison and the analysis.
