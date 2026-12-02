# starlink-cgnat-vpn-on-ubuntu-to-vpn-comcast-on-macos-relay

Date: 2026-12-01, harness started 18:44 PST; first slot 18:49:07 PST; last run ended 21:30 PST
Commit: 06da90c5aae3 on both machines, clean. The first run with `waitForOwnPunch` (`8943cf6`)
Trials: 20 per direction
File: 10 MiB (10485760 bytes) /tmp/test.bin
Slot: 240 seconds, refresh 4000 ms
Relay: run A receiver off (19 of 19 successes relayed), sender on (19 of 19 successes relayed); run B receiver on (20 of 20 successes relayed), sender off (20 of 20 successes relayed)
Relay server: sluice, on the DigitalOcean server running Ubuntu 26.04.1, per Machine 2's note. This day's log has no `relay-start` record, and its session numbers run from 270 to 349, so the process had been running since before the day began; which version it is, the log doesn't say. Pairing log on. Named with `--relay=<key>` on Machine 2 only. The JSON records `relay: true`, never the key
Relay log: the day's pairing log, [`sluice-pairings-2026-12-02.jsonl`](sluice-pairings-2026-12-02.jsonl), written with addresses on. Before it was committed, the IP addresses were replaced with `machine-1-linux` and `machine-2-macos` and the ports kept. The mapping is by which leg carried the file in each run. Every session came from one of the two machines
Relay trace: `tools/relay-trace-preload.js` on both machines, one file per process. Machine 2's in [`relay-trace-20261202T0242Z/`](relay-trace-20261202T0242Z/), Machine 1's in [`relay-trace-linux/`](relay-trace-linux/), extracted from `relay-trace.tar`, without four files from a later session (2026-12-02 17:xx UTC). The drops are the 40 `relay-trace-swarm-send-*` and `relay-trace-swarm-receive-*` files in each. They hold no addresses, and peers are named by a 12-hex-character key prefix
Run A: Machine 1 receiver, Machine 2 sender (seed `20261202T0249Z-starlink-cgnat-vpn-on-ubuntu-to-vpn-comcast-on-macos-relay-a`, slot start 1796179747, 18:49:07 PST)
Run B: Machine 1 sender, Machine 2 receiver (seed `20261202T0249Z-starlink-cgnat-vpn-on-ubuntu-to-vpn-comcast-on-macos-relay-b`, slot start 1796184847, 20:14:07 PST)

## Machine 1

Host: agenticMaster (linux/x64), node v24.21.0
OS: Ubuntu 24.04.4 LTS
Network/carrier/ISP: AS9009 M247 - M247 Europe SRL, RO, per run B's lookup (run A's got no answer within 5 s). This is the network of the ProtonVPN exit server, US-CA#261 per the note. Underneath the tunnel: Starlink, per the note
Access type: a VPN tunnel via proton0 (ProtonVPN; the protocol is not named in this machine's note), carried over Starlink Wi-Fi, per the note
NAT: DHT saw randomized, firewalled at start, in both runs. This is the VPN exit's NAT. Starlink's CGNAT is inside the tunnel, so the DHT does not see it
Firewall/router: host firewall enabled: ufw; DHT finds it firewalled; router: Starlink, settings not recorded
VPN/relay/hotspot: VPN: the route to the internet went through a tunnel; tunnel interfaces up: proton0; hotspot: none detected; relay: none (--relay not given). It connected through the relay anyway, because hyperdht follows a relay the peer names, and this side did not pass `--refuse-peer-relay`
Notes: starlink wifi. protonVPN US-CA#261 randomized on Ubuntu server

## Machine 2

Host: DecentralizedDefender.local (darwin/arm64), node v24.22.1
OS: macOS 27.0.1 (26A434)
Network/carrier/ISP: AS212238 CDNEXT - Datacamp Limited, GB. This is the network of the ProtonVPN exit server, US-CA#893 per the note. Underneath the tunnel: Comcast Xfinity
Access type: a VPN tunnel via utun6 (ProtonVPN, WireGuard protocol, per the note), carried over Wi-Fi to an eero router on Comcast Xfinity
NAT: DHT saw randomized, firewalled at start, in both runs. This is the VPN exit's NAT. The eero's NAT and the Xfinity gateway's are inside the tunnel, so the DHT does not see them
Firewall/router: host firewall disabled, stealth mode off (macOS application firewall); DHT finds it firewalled; router: eero
Router configuration: as recorded on 2026-11-03 for this network (an eero Pro 6E behind an Xfinity gateway in router mode, a double NAT), in [`../../20261105T0446Z/starlink-cgnat-vpn-on-ubuntu-to-vpn-comcast-on-macos/ENVIRONMENT.md`](../../20261105T0446Z/starlink-cgnat-vpn-on-ubuntu-to-vpn-comcast-on-macos/ENVIRONMENT.md). Not rechecked for this run
VPN/relay/hotspot: VPN: the route to the internet went through a tunnel; configured services: ProtonVPN (connected); hotspot: none detected; relay: --relay given as sender and receiver
Notes: Proton VPN US-CA#893. Wireguard protocol. Eero router. randomized NAT; relay: blind-relay under Sluice on DigitalOcean, Ubuntu 26.04.1, pairing log on

## Results

| Run | Direction | Sender | Receiver |
| --- | --- | --- | --- |
| A | Machine 2 (macOS) → Machine 1 (Linux) | 19/20 | 19/20 |
| B | Machine 1 (Linux) → Machine 2 (macOS) | 20/20 | 20/20 |

- Run A sender, trial 17: `connection-lost` (phase send)
- Run A receiver, trial 17: `connection-lost`

## Checks

- Both machines are behind randomized NATs: the hard pair, which needs a relay.

**The pair the fix needs.** Both exits randomized, as on 2026-11-27 and
2026-11-24, so no punch succeeded and every drop went through the relay.
That makes 2026-11-27's sluice run
([`../../20261127T2027Z`](../../20261127T2027Z/starlink-cgnat-vpn-on-ubuntu-to-vpn-comcast-on-macos-relay/ENVIRONMENT.md))
the like-for-like comparison without the fix. The exit servers differ
from that run's: Linux on US-CA#261 (US-CA#841 then), the Mac on
US-CA#893 (US-CA#837 then).

| Run | Connect median / p90 / max | Transfer median / p90 | Complete median |
| --- | --- | --- | --- |
| A | 9.7 s / 10.5 s / 13.5 s | 9.8 s / 13.8 s | 19.8 s |
| B | 12.7 s / 17.1 s / 17.5 s | 12.9 s / 15.6 s | 27.1 s |

Receivers' figures. The senders' agree to within 0.2 s.

## What the run shows

**39 of 40 in both roles,** a 95% Wilson interval of 87% to 100%. Run A,
macOS → Linux, 19/20; run B, Linux → macOS, 20/20. All 40 drops that
paired went through the relay.

| | Pear, 2026-11-24 | sluice, 2026-11-27 | sluice with the fix, 2026-12-01 |
| --- | --- | --- | --- |
| Senders / receivers | 35/40 / 35/40 | 35/40 / 36/40 | 39/40 / 39/40 |
| Trials with a relayed attempt closed before pairing | 14, 50 closes | 4, 25 closes | 0 |
| Most pairings in one drop | not measured | 18 | 1 |
| Slowest connect | 170.9 s | 96.0 s | 17.5 s |
| Lost mid-file, macOS → Linux | 3 | 4, and 1 with RESULT lost | 1 |
| Connect median, run A / run B | 10.9 s / 13.1 s | 9.3 s / 12.6 s | 9.7 s / 12.7 s |
| Transfer median, run A / run B | 13.0 s / 14.5 s | 13.5 s / 14.2 s | 9.8 s / 12.9 s |

Receivers' figures, from each harness's summary.

**The fix acted in 8 drops, and in each the relayed connection
carried the drop.** Hyperswarm's tie-break would have discarded the
relayed connection in 8 drops: Linux's key sorted higher, and its own
punch to the Mac was still going when the relay paired them. Those were
run A trials 3 and 15 and run B trials 4, 10, 11, 13, 16, and 19. In
each, the trace shows the punch aborting (`HOLEPUNCH_ABORTED`) 45 ms to
1.86 s after the pairing matched, and the relayed connection then kept.
Its `punchWaitMs` agrees with the trace to within 2 ms: 48 and 137 ms in
run A, 81 to 1,861 ms in run B. Each of these drops made one pairing and
completed.

In the other 32 drops the fix didn't need to act. In 10, Linux's key
sorted lower, and Hyperswarm itself destroyed Linux's pending punch to
keep the relayed connection (index.js:371), as before. In 22, no punch
of Linux's was pending when the pairing matched.

**No relayed connection closed early.** Sluice matched 40 pairings, one
per drop, and every one carried the file. Neither trace has a relayed
connection destroyed by Hyperswarm's `_handleServerConnection`, against
17 on 2026-11-28 and 25 early closes on 2026-11-27. No drop dropped a
candidate, and no trial took longer than 17.5 s to connect. On its own,
0 trials against 2026-11-27's 4 is within chance (Fisher's exact
p ≈ 0.12), and the exit servers changed. What ties the change to the fix
is the trace: the 8 drops above are the ones the tie-break would have
hit. Here each punch aborted within 2 s of the pairing, so without the
fix each of those drops would most likely have lost one pairing and
retried. Where a doomed punch stays pending longer, it loses more.

**`Duplicate connection` fix: still not triggered.** `duplicatesRefused`
is 0 in all 160 records. With both exits randomized no punch succeeded,
so the race it guards against couldn't happen.

**The one failure was lost mid-file, with loss in both directions of
the relayed path.** Run A trial 17, macOS → Linux, failed with
`connection-lost` after 7.1 MB of the 10.5 MB arrived. Sluice's pairing
lasted 21.9 s. Comparing each side's counts with sluice's:

- **Mac to sluice:** the Mac put 26.4 MB on the wire, and 20.7 MB
  reached sluice.
- **Sluice to Linux:** Linux received 19.5 MB, most of what sluice got.
  Its file stopped at 7.1 MB, so most of that was retransmitted
  duplicates.
- **Linux to sluice:** Linux sent 0.68 MB, its acknowledgments, and
  0.16 MB reached sluice. Nothing more from Linux arrived after 15.2 s
  into the pairing. Linux reported 27 retransmission timeouts.

Without Linux's acknowledgments, the Mac kept retransmitting and gave up
with `connection timed out` about 22 s after the pairing matched. Sluice ended
none of the pairings. So this time the loss was not only on the Mac's
side: Linux's upstream, through Starlink and US-CA#261, went quiet too.
These records can't say where between Linux and the relay.

**Both sides queued for seconds at times.** Machine 2's sender-side RTT
passed 1 s on 5 of run A's 20 trials (2.7 to 3.1 s), and it
retransmitted more than 1,000 times on 8 of them (1,112 to 16,042). Machine 1's, as run
B's sender, passed 1 s on 2 trials (2.2 and 2.3 s), with up to 2,832
retransmits. All of those trials but one completed.

**For sizing sluice's caps.** A 10 MB drop's pairing carried 10.9 to
21.3 MB through the relay, both legs together (median 11.3 MB). The
longest pairing lasted 23.0 s. One pairing per drop, one session per
machine at a time, and no pairing had both legs on one address.

**A display bug in `wait=`.** Run A trial 3's line shows `wait=0.0s`
for a 48 ms wait, since the trial line rounds to a tenth of a second.
The JSON has the exact figure.
