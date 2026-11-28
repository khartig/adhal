# starlink-cgnat-vpn-on-ubuntu-to-vpn-comcast-on-macos-relay

Date: 2026-11-27, harness started 12:22 PST; first slot 12:27:50 PST; last run ended 15:09 PST
Commit: 57eee5faa98d on both machines, clean, except Machine 2 in run B, on `832027bdf1fc`, clean: a docs-only commit on top of `57eee5f` (it changes `docs/ARCHITECTURE.md` and `docs/IMPLEMENTATION-PLAN.md`, nothing else), so the code is the same on both machines in both runs
Trials: 20 per direction
File: 10 MiB (10485760 bytes) /tmp/test.bin
Slot: 240 seconds, refresh 4000 ms
Relay: run A receiver off (16 of 16 successes relayed), sender on (15 of 15 successes relayed); run B receiver on (20 of 20 successes relayed), sender off (20 of 20 successes relayed)
Relay server: sluice 0.1.0, its first version (a blind-relay host with a pairing log and no limits), started 18:29 UTC, on a DigitalOcean server running Ubuntu 26.04.1, per Machine 2's note and the relay's `relay-start` record. The same server as the Pear runs of 2026-11-24 and 2026-11-25. Named with `--relay=<key>` on Machine 2 only, as in the runs before. The JSON records `relay: true`, never the key
Relay log: the day's pairing log, [`sluice-pairings-2026-11-27.jsonl`](sluice-pairings-2026-11-27.jsonl), written with addresses on. Before it was committed, the IP addresses were replaced with `machine-1-linux` and `machine-2-macos`, the ports kept, and the relay's public key removed. The mapping is by which leg carried the file in each run. One session at 18:31 UTC, 3 ms long and two hours before the first slot, came from another address, and is marked `not-a-trial-client`
Run A: Machine 1 receiver, Machine 2 sender (seed `20261127T2027Z-starlink-cgnat-vpn-on-ubuntu-to-vpn-comcast-on-macos-relay-a`, slot start 1795811270, 12:27:50 PST)
Run B: Machine 1 sender, Machine 2 receiver (seed `20261127T2027Z-starlink-cgnat-vpn-on-ubuntu-to-vpn-comcast-on-macos-relay-b`, slot start 1795816370, 13:52:50 PST)

## Machine 1

Host: agenticMaster (linux/x64), node v24.21.0
OS: Ubuntu 24.04.4 LTS
Network/carrier/ISP: AS212238 CDNEXT - Datacamp Limited, GB. This is the network of the ProtonVPN exit server, US-CA#841 per the note. Underneath the tunnel: Starlink, per the note
Access type: a VPN tunnel via proton0 (ProtonVPN; the protocol is not named in this machine's note), carried over Starlink Wi-Fi, per the note
NAT: DHT saw randomized, firewalled at start, in both runs. This is the VPN exit's NAT. Starlink's CGNAT is inside the tunnel, so the DHT does not see it
Firewall/router: host firewall enabled: ufw; DHT finds it firewalled; router: Starlink, settings not recorded
VPN/relay/hotspot: VPN: the route to the internet went through a tunnel; tunnel interfaces up: proton0; hotspot: none detected; relay: none (--relay not given). It connected through the relay anyway, because hyperdht follows a relay the peer names, and this side did not pass `--refuse-peer-relay`
Notes: starlink wifi. protonVPN US-CA#841 randomized on Ubuntu server

## Machine 2

Host: DecentralizedDefender.local (darwin/arm64), node v24.22.1
OS: macOS 27.0.1 (26A434)
Network/carrier/ISP: AS212238 CDNEXT - Datacamp Limited, GB. This is the network of the ProtonVPN exit server, US-CA#837 per the note. Underneath the tunnel: Comcast Xfinity
Access type: a VPN tunnel via utun6 (ProtonVPN, WireGuard protocol, per the note), carried over Wi-Fi to an eero router on Comcast Xfinity
NAT: DHT saw randomized, firewalled at start, in both runs. This is the VPN exit's NAT. The eero's NAT and the Xfinity gateway's are inside the tunnel, so the DHT does not see them
Firewall/router: host firewall disabled, stealth mode off (macOS application firewall); DHT finds it firewalled; router: eero
Router configuration: as recorded on 2026-11-03 for this network (an eero Pro 6E behind an Xfinity gateway in router mode, a double NAT), in [`../../20261105T0446Z/starlink-cgnat-vpn-on-ubuntu-to-vpn-comcast-on-macos/ENVIRONMENT.md`](../../20261105T0446Z/starlink-cgnat-vpn-on-ubuntu-to-vpn-comcast-on-macos/ENVIRONMENT.md). Not rechecked for this run
VPN/relay/hotspot: VPN: the route to the internet went through a tunnel; configured services: ProtonVPN (connected); hotspot: none detected; relay: --relay given as sender and receiver
Notes: Proton VPN US-CA#837. Wireguard protocol. Eero router; relay: blind-relay under Sluice on DigitalOcean, Ubuntu 26.04.1

## Results

| Run | Direction | Sender | Receiver |
| --- | --- | --- | --- |
| A | Machine 2 (macOS) → Machine 1 (Linux) | 15/20 | 16/20 |
| B | Machine 1 (Linux) → Machine 2 (macOS) | 20/20 | 20/20 |

- Run A sender, trial 7: `connection-lost` (phase send)
- Run A sender, trial 8: `connection-lost` (phase result)
- Run A sender, trial 13: `connection-lost` (phase send)
- Run A sender, trial 14: `connection-lost` (phase result)
- Run A sender, trial 20: `connection-lost` (phase result)
- Run A receiver, trial 7: `connection-lost`
- Run A receiver, trial 8: `connection-lost`
- Run A receiver, trial 13: `connection-lost`
- Run A receiver, trial 14: `connection-lost`

## Checks

- Both machines are behind randomized NATs: the hard pair, which needs a relay.

**The pair the relay comparison needs.** Both exits randomized, as on
2026-11-13 and 2026-11-24 and unlike 2026-11-25, so no punch succeeded
and all 40 drops that paired went through the relay. That makes this
run's like-for-like Pear baseline the 2026-11-24 run
([`../../20261125T0147Z`](../../20261125T0147Z/starlink-cgnat-vpn-on-ubuntu-to-vpn-comcast-on-macos-relay/ENVIRONMENT.md)),
not 2026-11-25's. The exit servers differ from 2026-11-24's: Linux on
US-CA#841 (US-CA#863 then), the Mac on US-CA#837 (US-CA#821 then).

**One code base on both machines.** The generator flags that Machine 2's
commit changed between its runs: `57eee5f` in run A, `832027b` in run B.
`832027b` is a docs-only commit on top of `57eee5f`, so the code is the
same throughout. hyperswarm 4.17.1, hyperdht 6.36.0, and udx-native
1.21.1 on both machines, as on 2026-11-24.

**The run A trial 20 mismatch is real, not a recording error.** The
receiver saved and verified the file, and the sender failed in phase
result: RESULT never reached it.

| Run | Connect median / p90 / max | Transfer median / p90 | Complete median |
| --- | --- | --- | --- |
| A | 9.3 s / 10.5 s / 14.4 s | 13.5 s / 20.5 s | 21.4 s |
| B | 12.6 s / 40.6 s / 96.0 s | 14.2 s / 16.7 s | 27.2 s |

Receiver's figures. The sender's agree to within 0.1 s, except run A's
transfer and complete figures, where the sender's leave out trial 20.

## What the run shows

**35 of 40 for senders, and 36 of 40 for receivers,** 95% Wilson
intervals of 74% to 95% and 77% to 96%. Run A, macOS → Linux, 15/20 and
16/20; run B, Linux → macOS, 20/20. Every drop that paired went through
the relay, after a failed punch on Machine 2, the side with `--relay`
(THREAT-MODEL §8, gate 6). That's the same total as the Pear baseline of
2026-11-24 (35 of 40), with the failures split differently.

| | Pear, 2026-11-24 | sluice, 2026-11-27 |
| --- | --- | --- |
| Senders / receivers | 35/40 / 35/40 | 35/40 / 36/40 |
| Failed before the handshake | 2 (one per run) | 0 |
| Trials with a relayed candidate closed before pairing | 14 (7 per run), 50 closes | 4 (all run B), 25 closes |
| Slowest connect | 170.9 s | 96.0 s |
| Lost mid-file, macOS → Linux | 3 | 4, and 1 with RESULT lost |
| Connect median, run A / run B | 10.9 s / 13.1 s | 9.3 s / 12.6 s |
| Transfer median, run A / run B | 13.0 s / 14.5 s | 13.5 s / 14.2 s |

Receivers' figures, from each harness's summary.

**Relayed attempts still close before the handshake, through sluice
too.** In run B, Machine 2's relayed candidates closed before pairing in
trials 8, 12, 15, and 19: 17, 4, 2, and 2 times, all from the same peer,
each `ECONNRESET` or a close with no error, none counted against the
drop. Trial 8 took 96.0 s to connect and raised two `contention`
warnings; trial 12 took 40.6 s. Each drop still paired, so none failed,
where on 2026-11-24 two did. So the problem isn't specific to Pear's
relay. The run had fewer of these closes than 2026-11-24's (4 trials of
40 against 14, Fisher's exact p ≈ 0.015), but the exit servers changed
too, so the drop can't be credited to sluice. The difference in failures
before the handshake, 0 against 2, is within chance (p ≈ 0.49).

**Sluice's log shows Linux closing these attempts, not the relay or the
Mac.** The 25 closes are 25 pairings that sluice matched. Every one has
the same signature. Machine 1's leg, Linux, the side without `--relay`,
connected, sent a single 20-byte packet, and reset with `ECONNRESET`
0 to 1 ms later. It closed first every time. Machine 2's leg either
never connected (13, closed after about 5 s) or sent one 163-byte packet
and closed (12). Linux asked for each pairing 39 to 235 ms before the
Mac did. Sluice matched every request, ended none of the pairings
(`unpairedBy` is null throughout), and saw no duplicate requests. Linux's
own JSON reports no candidate for any of them, so its connections closed
below Adhal's handlers, in hyperdht or Hyperswarm. Linux's end of each
relayed stream was most likely already gone when it connected its leg:
20 bytes is a UDX header with no payload. That's an inference from the
packet size. Why Linux's stack drops these streams is the next question,
and it's on Linux's side. Earlier runs saw these closes only from the
Mac, because only the Mac reports relayed candidates.

**The losses mid-file happen between the Mac and the relay.** All five
failures were macOS → Linux, as all three were on 2026-11-24. Machine 2's
sender-side RTT passed 1 s on 8 of the 20 trials, including 4 of the 5
failures (3.9 to 5.4 s), and was 896 ms on the fifth. Its retransmits
ran into the thousands on the worst (22,424 on trial 13), and the
transport gave up with `connection timed out`, while Machine 1 measured
55 to 121 ms. In trials 8 and 14 every byte was sent and the receiver
got all but 0.3 to 0.5 MB, and in trial 20 the file arrived whole and
only RESULT was lost.

Sluice's byte counts place it. Comparing what each sender put on the
wire, what sluice received from it, and what the receiver got:

- **Sluice to Linux lost almost nothing.** In all 40 transfers, the
  receiver got at least 98.9% of what sluice had received from the
  sender.
- **Mac to sluice lost data on the failures.** In trials 13 and 14 the Mac
  put 36.1 and 29.8 MB on the wire, and 20.4 and 15.8 MB reached sluice.
  In all five failures, sluice received nothing more from the Mac after
  15.8 to 25.3 s into the pairing, and Linux's packets stopped within
  0.6 s of that. Linux's leg closed within 2.2 s; the Mac's stayed open,
  silent, until the Mac gave up 10 to 70 s later. The Mac's later
  retransmissions never reached sluice.
- **The retransmits in run A's successes were duplicates.** In trials 5,
  10 to 12, and 19 the Mac retransmitted 2,141 to 5,662 times, and over
  99% of what it put on the wire reached Linux. Those packets were delayed, not lost:
  the sign of a multi-second queue on the round trip.

Sluice ended none of the pairings, and its first version has no limits.
On 2026-11-25 the same multi-second RTTs appeared on direct paths. So
the trouble is on the Mac's side, between the Mac and the internet: its
Wi-Fi, the eero, Xfinity, or the ProtonVPN exit US-CA#837. Neither the
relay nor Linux's downlink is the cause. One caveat: sluice counts what
reached its socket, so a drop inside DigitalOcean's network just before
it would look the same. But Linux's traffic in run B arrived intact.

**For sizing sluice's caps.** A 10 MB drop's pairing carried 8.8 to
20.6 MB through the relay, both legs together (median 11.2 MB), because
retransmits pass through it. So a byte cap per pairing needs about twice
the file size for headroom. The longest pairing lasted 92.5 s. One drop
(run B trial 8) made 18 pairings, 17 of them closed early. Each machine
held at most one session to the relay at a time, and no pairing had both
legs on one address.

**The `Duplicate connection` fix was in place but not tested by this
run.** No drop failed that way. But the fix guards a direct pairing that
a relay retry then races, and here no punch succeeded, so that race
couldn't happen. The fix also doesn't log when it closes a second
connection, so these files can't show whether it ever acted. The
2026-11-25 pair, with one consistent NAT, is the one that exercises it.
