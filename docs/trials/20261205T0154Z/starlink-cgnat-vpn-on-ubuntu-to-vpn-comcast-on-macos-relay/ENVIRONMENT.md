# starlink-cgnat-vpn-on-ubuntu-to-vpn-comcast-on-macos-relay

Date: 2026-12-04, harness started 17:49 PST; first slot 17:54:11 PST; last run ended 20:35 PST
Commit: faa17f16cf93 on both machines, clean. It has `waitForOwnPunch` (`8943cf6`)
Trials: 20 per direction
File: 10 MiB (10485760 bytes) /tmp/test.bin
Slot: 240 seconds, refresh 4000 ms
Relay: run A receiver off (19 of 19 successes relayed), sender on (19 of 19 successes relayed); run B receiver on (20 of 20 successes relayed), sender off (20 of 20 successes relayed)
Relay server: sluice, with its caps, on the DigitalOcean server running Ubuntu 26.04.1, per Machine 2's note. Named with `--relay=<key>` on Machine 2 only. The JSON records `relay: true`, never the key. Started, per the operator, with:

```sh
/usr/bin/sluice \
  --storage /var/lib/sluice \
  --port 49738 \
  --pairing-log /var/log/sluice \
  --pairing-log-days 3 \
  --max-pairing-bytes 30MB \
  --max-pairing-time 10m \
  --max-sessions-per-ip 32 \
  --max-pairings-per-ip 16 \
  --ip-rate 128/10m
```

The byte cap is 30 MB, not the 25 MB the plan named. Sluice was started before 2026-12-05 UTC, so this day's log has no `relay-start` record, and its sessions begin at 2. Its version isn't in the log; per the operator, it ran the code published on 2026-12-05 as `sluice-relay` 0.1.0
Relay log: the day's pairing log, [`sluice-pairings-2026-12-05.jsonl`](sluice-pairings-2026-12-05.jsonl), written with addresses on. Before it was committed, the IP addresses were replaced with `machine-1-linux` and `machine-2-macos` and the ports kept. The mapping is by which leg named the relay (the initiator, the Mac) and which carried the file in each run. The Mac's one session from an earlier exit, in the abandoned start below, is `machine-2-macos` too. Every session came from one of the two machines
Relay trace: `tools/relay-trace-preload.js` on both machines, one file per process. Machine 2's in [`relay-trace-20261205T0049Z/`](relay-trace-20261205T0049Z/), Machine 1's in [`relay-trace-linux-20261204/`](relay-trace-linux-20261204/). The run's drops are the 40 `relay-trace-swarm-send-*` and `relay-trace-swarm-receive-*` files in each from 01:54 UTC on. They hold no addresses, and peers are named by a 12-hex-character key prefix
Earlier starts, not part of the results: one at 16:52 PST (slot 1796432180), stopped after 13 drops, in which some punches succeeded, so one exit wasn't randomized; and one on Machine 1 at 17:47 PST (slot 1796435474), stopped before its first slot, whose log is `20261205T0151Z-cli-a-rx.log`. Both left files in the trace directories: the 13 drops before 01:54 UTC, and the files named for those slots. The first one's one relayed pairing (`67811127…`) is in the relay log
Run A: Machine 1 receiver, Machine 2 sender (seed `20261205T0154Z-starlink-cgnat-vpn-on-ubuntu-to-vpn-comcast-on-macos-relay-a`, slot start 1796435651, 17:54:11 PST)
Run B: Machine 1 sender, Machine 2 receiver (seed `20261205T0154Z-starlink-cgnat-vpn-on-ubuntu-to-vpn-comcast-on-macos-relay-b`, slot start 1796440751, 19:19:11 PST)

## Machine 1

Host: agenticMaster (linux/x64), node v24.21.0
OS: Ubuntu 24.04.4 LTS
Network/carrier/ISP: AS212238 CDNEXT - Datacamp Limited, GB. This is the network of the ProtonVPN exit server, US-CA#608 per the note. Underneath the tunnel: Starlink, per the note
Access type: a VPN tunnel via proton0 (ProtonVPN; the protocol is not named in this machine's note), carried over Starlink Wi-Fi, per the note
NAT: DHT saw randomized, firewalled at start, in both runs. This is the VPN exit's NAT. Starlink's CGNAT is inside the tunnel, so the DHT does not see it
Firewall/router: host firewall enabled: ufw; DHT finds it firewalled; router: Starlink, settings not recorded
VPN/relay/hotspot: VPN: the route to the internet went through a tunnel; tunnel interfaces up: proton0; hotspot: none detected; relay: none (--relay not given). It connected through the relay anyway, because hyperdht follows a relay the peer names, and this side did not pass `--refuse-peer-relay`
Notes: starlink wifi. protonVPN US-CA#608 randomized on Ubuntu server

## Machine 2

Host: DecentralizedDefender.local (darwin/arm64), node v24.22.1
OS: macOS 27.0.1 (26A434)
Network/carrier/ISP: AS208172 PV-HOSTED - Proton AG, CH. This is the network of the ProtonVPN exit server, US-CA#1005 per the note. Underneath the tunnel: Comcast Xfinity
Access type: a VPN tunnel via utun6 (ProtonVPN, WireGuard protocol, per the note), carried over Wi-Fi to an eero router on Comcast Xfinity
NAT: DHT saw randomized, firewalled at start, in both runs. This is the VPN exit's NAT. The eero's NAT and the Xfinity gateway's are inside the tunnel, so the DHT does not see them
Firewall/router: host firewall disabled, stealth mode off (macOS application firewall); DHT finds it firewalled; router: eero
Router configuration: as recorded on 2026-11-03 for this network (an eero Pro 6E behind an Xfinity gateway in router mode, a double NAT), in [`../../20261105T0446Z/starlink-cgnat-vpn-on-ubuntu-to-vpn-comcast-on-macos/ENVIRONMENT.md`](../../20261105T0446Z/starlink-cgnat-vpn-on-ubuntu-to-vpn-comcast-on-macos/ENVIRONMENT.md). Not rechecked for this run
VPN/relay/hotspot: VPN: the route to the internet went through a tunnel; configured services: ProtonVPN (connected); hotspot: none detected; relay: --relay given as sender and receiver
Notes: Proton VPN US-CA#1005. Wireguard protocol. Eero router. randomized NAT; relay: blind-relay under Sluice on DigitalOcean, Ubuntu 26.04.1, pairing log on

## Results

| Run | Direction | Sender | Receiver |
| --- | --- | --- | --- |
| A | Machine 2 (macOS) → Machine 1 (Linux) | 19/20 | 19/20 |
| B | Machine 1 (Linux) → Machine 2 (macOS) | 20/20 | 20/20 |

- Run A sender, trial 5: `connection-lost` (phase result)
- Run A receiver, trial 5: `connection-lost`

## Checks

- Both machines are behind randomized NATs: the hard pair, which needs a relay.

**The pair the caps need.** Both exits randomized, as on 2026-11-27 and
2026-12-01, so no punch succeeded and every drop went through the relay,
with sluice's caps in its path. The exit servers differ from
2026-12-01's: Linux on US-CA#608 (US-CA#261 then), the Mac on US-CA#1005
(US-CA#893 then).

| Run | Connect median / p90 / max | Transfer median / p90 | Complete median |
| --- | --- | --- | --- |
| A | 10.6 s / 11.8 s / 12.8 s | 14.8 s / 34.5 s | 25.8 s |
| B | 13.0 s / 17.2 s / 22.0 s | 14.6 s / 17.7 s | 29.1 s |

Receivers' figures. The senders' agree to within 0.6 s.

## What the run shows

**39 of 40 in both roles,** a 95% Wilson interval of 87% to 100%. Run A,
macOS → Linux, 19/20; run B, Linux → macOS, 20/20. All 40 drops that
paired went through the relay.

| | sluice, 2026-11-27 | sluice with the fix, 2026-12-01 | sluice with its caps, 2026-12-04 |
| --- | --- | --- | --- |
| Senders / receivers | 35/40 / 36/40 | 39/40 / 39/40 | 39/40 / 39/40 |
| Trials with a relayed attempt closed before pairing | 4, 25 closes | 0 | 0 |
| Most pairings in one drop | 18 | 1 | 1 |
| Slowest connect | 96.0 s | 17.5 s | 22.0 s |
| Lost mid-file, macOS → Linux | 4, and 1 with RESULT lost | 1 | 1 |
| Connect median, run A / run B | 9.3 s / 12.6 s | 9.7 s / 12.7 s | 10.6 s / 13.0 s |
| Transfer median, run A / run B | 13.5 s / 14.2 s | 9.8 s / 12.9 s | 14.8 s / 14.6 s |

Receivers' figures, from each harness's summary.

**Sluice's caps cut nothing, and refused nothing.** All 41 pairings in
the log have `cut: null` and `unpairedBy: null`, and there is no
`refusals` record. What the run came to, against each cap:

| Cap | Set | Most in this run |
| --- | --- | --- |
| `--max-pairing-bytes` | 30 MB | 19.69 MB, both legs together (run A trial 18). Range 10.83 to 19.69 MB, median 11.35 MB |
| `--max-pairing-time` | 10 min | 89.2 s, the failed trial. The longest that completed: 38.3 s |
| `--max-sessions-per-ip` | 32 | 1 open at a time per address |
| `--ip-rate` | 128 per 10 min | 3 new sessions in any 10 minutes from one address |
| `--max-pairings-per-ip` | 16 | 1. No pairing had both legs on one address |

Every session asked for one pairing and got it. The largest pairing used
66% of the byte cap, and would have used 79% of the 25 MB the plan named.

**The fix acted in 8 drops, and in each the relayed connection carried
the drop.** Run A trials 1, 4, 6, and 13 and run B trials 9, 10, 18, and
20: Linux's own punch was still going when the pairing matched, and the
trace shows it aborting (`HOLEPUNCH_ABORTED`) 0.64 to 2.23 s later. Each
`punchWaitMs` agrees with the trace to within 5 ms: 841 to 1,902 ms in
run A, 636 to 2,236 ms in run B. In 8 other drops, run A trial 10 and run
B trials 1, 2, 3, 5, 6, 7, and 19, Hyperswarm itself destroyed Linux's
pending punch, within 4 ms of the match, to keep the relayed connection
(index.js:371). In the other 24, no punch of Linux's was pending.

**No relayed connection closed early.** Sluice matched 40 pairings in the
run, one per drop, and each carried a file.

**`Duplicate connection` fix: still not triggered.** `duplicatesRefused`
is 0 in all 80 trial records, both machines. With both exits randomized
no punch succeeded, so the race it guards against couldn't happen.

**The one failure was lost near the end of the file, on the paths, not at
the relay.** Run A trial 5, macOS → Linux. Linux kept 8,650,752 bytes of
the 10,485,760 in order and failed with `connection timed out` 23.2 s
after pairing. The Mac had sent every byte and failed waiting for the
receiver's confirmation (phase result), 89 s after pairing. Comparing each
side's counts with sluice's:

- **Mac to sluice:** 10,675,053 of the 10,702,049 bytes the Mac sent
  reached sluice, the last 7.9 s after the pairing matched. Nothing from
  the Mac arrived for the 81 s after that, though its pairing and session
  stayed open. The Mac's counters show 24 retransmits and 7
  retransmission timeouts over the whole connection.
- **Sluice to Linux:** Linux received 10,673,802 bytes, about 1.3 KB
  short of what sluice got. Linux's file stopped at 8.65 MB, so at least
  one packet before that never arrived, and its retransmission couldn't
  get through.
- **Linux to sluice to Mac:** 156,611 of Linux's 195,357 bytes reached
  sluice, and the Mac received all 156,611. Linux's last packet arrived
  22.8 s into the pairing.
- **Linux's session with sluice** timed out at about 23 s, at both ends
  (`ETIMEDOUT` in Linux's trace and in sluice's session record).

So the Mac's upstream to the relay went quiet 7.9 s into the transfer, as
in 2026-11-24's and 2026-11-27's failures, and Linux's link with the
relay failed about 15 s later, as on 2026-12-01. Sluice forwarded all it
received, ended no pairing, and no cap could have applied: 10.8 MB in
89 s. The receiver kept its partial file, and both CLIs gave the relay
note, with resume advice on the receiver.

**Both sides queued for seconds at times.** Machine 2's sender-side RTT
passed 1 s on 3 of run A's 20 trials (3.2 to 6.2 s), and it retransmitted
more than 1,000 times on 9 of them (1,212 to 7,212). Machine 1's, as run
B's sender, passed 1 s on 4 trials (1.0 to 3.3 s), with at most 352
retransmits. All of those trials but one completed. Run A's transfer p90, 34.5 s,
against run B's 17.7 s, comes from its trials 1 and 18 (34.5 and 36.2 s),
in which the Mac retransmitted 2,649 and 7,212 times.

**For sizing sluice's caps.** A 10 MB drop's pairing carried 10.8 to
19.7 MB through the relay, both legs together (median 11.35 MB). The
longest that completed lasted 38.3 s. One pairing per drop, one session
per machine at a time, and no pairing had both legs on one address.
