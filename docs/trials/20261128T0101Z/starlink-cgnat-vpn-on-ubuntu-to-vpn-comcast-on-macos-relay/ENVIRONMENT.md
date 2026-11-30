# starlink-cgnat-vpn-on-ubuntu-to-vpn-comcast-on-macos-relay

Date: 2026-11-27, harness started 16:56 PST; first slot 17:01:53 PST; last run ended 19:43 PST
Commit: e782edb812fe on both machines, clean
Trials: 20 per direction
File: 10 MiB (10485760 bytes) /tmp/test.bin
Slot: 240 seconds, refresh 4000 ms
Relay: run A receiver off (5 of 20 successes relayed), sender on (5 of 20 successes relayed); run B receiver on (7 of 20 successes relayed), sender off (7 of 20 successes relayed)
Relay server: sluice, on the DigitalOcean server running Ubuntu 26.04.1, per Machine 2's note. The same process as 2026-11-27's run: this day's log has no `relay-start` record, and its session numbers continue from 132, where 2026-11-27's ended at 131. So it's sluice 0.1.0, with the pairing log on and no limits. Named with `--relay=<key>` on Machine 2 only. The JSON records `relay: true`, never the key
Relay log: the day's pairing log, [`sluice-pairings-2026-11-28.jsonl`](sluice-pairings-2026-11-28.jsonl), written with addresses on. Before it was committed, the IP addresses were replaced with `machine-1-linux` and `machine-2-macos` and the ports kept. The mapping is by which leg carried the file in each run. Every session came from one of the two machines
Relay trace: [`relay-trace-20261128/`](relay-trace-20261128/), one file per process from `tools/relay-trace-preload.js`, loaded on both machines (MEASURING-TRANSFER-RELIABILITY.md, "Tracing relayed connections"). The drops are the `relay-trace-swarm-send-*` and `relay-trace-swarm-receive-*` files dated 2026-11-28, 80 of them. Machine 1's run node v24.21.0, Machine 2's v24.22.1, as each file's `trace-start` record shows. The trace files hold no addresses, and peers are named by a 12-hex-character key prefix
Run A: Machine 1 receiver, Machine 2 sender (seed `20261128T0101Z-starlink-cgnat-vpn-on-ubuntu-to-vpn-comcast-on-macos-relay-a`, slot start 1795827713, 17:01:53 PST)
Run B: Machine 1 sender, Machine 2 receiver (seed `20261128T0101Z-starlink-cgnat-vpn-on-ubuntu-to-vpn-comcast-on-macos-relay-b`, slot start 1795832813, 18:26:53 PST)

## Machine 1

Host: agenticMaster (linux/x64), node v24.21.0
OS: Ubuntu 24.04.4 LTS
Network/carrier/ISP: AS212238 CDNEXT - Datacamp Limited, GB, per run B's lookup (run A's got no answer within 5 s). This is the network of the ProtonVPN exit server, US-CA#886 per the note. Underneath the tunnel: Starlink, per the note
Access type: a VPN tunnel via proton0 (ProtonVPN; the protocol is not named in this machine's note), carried over Starlink Wi-Fi, per the note
NAT: DHT saw randomized, firewalled at start, in both runs. This is the VPN exit's NAT. Starlink's CGNAT is inside the tunnel, so the DHT does not see it
Firewall/router: host firewall enabled: ufw; DHT finds it firewalled; router: Starlink, settings not recorded
VPN/relay/hotspot: VPN: the route to the internet went through a tunnel; tunnel interfaces up: proton0; hotspot: none detected; relay: none (--relay not given). It connected through the relay anyway, because hyperdht follows a relay the peer names, and this side did not pass `--refuse-peer-relay`
Notes: starlink wifi. protonVPN US-CA#886 randomized on Ubuntu server

## Machine 2

Host: DecentralizedDefender.local (darwin/arm64), node v24.22.1
OS: macOS 27.0.1 (26A434)
Network/carrier/ISP: AS212238 CDNEXT - Datacamp Limited, GB. This is the network of the ProtonVPN exit server, US-CA#899 per the note. Underneath the tunnel: Comcast Xfinity
Access type: a VPN tunnel via utun6 (ProtonVPN, WireGuard protocol, per the note), carried over Wi-Fi to an eero router on Comcast Xfinity
NAT: DHT saw consistent, port preserved, firewalled at start, in both runs. This is the VPN exit's NAT. The eero's NAT and the Xfinity gateway's are inside the tunnel, so the DHT does not see them
Firewall/router: host firewall disabled, stealth mode off (macOS application firewall); DHT finds it firewalled; router: eero
Router configuration: as recorded on 2026-11-03 for this network (an eero Pro 6E behind an Xfinity gateway in router mode, a double NAT), in [`../../20261105T0446Z/starlink-cgnat-vpn-on-ubuntu-to-vpn-comcast-on-macos/ENVIRONMENT.md`](../../20261105T0446Z/starlink-cgnat-vpn-on-ubuntu-to-vpn-comcast-on-macos/ENVIRONMENT.md). Not rechecked for this run
VPN/relay/hotspot: VPN: the route to the internet went through a tunnel; configured services: ProtonVPN (connected); hotspot: none detected; relay: --relay given as sender and receiver
Notes: Proton VPN US-CA#899. Wireguard protocol. Eero router. consistent NAT; relay: blind-relay under Sluice on DigitalOcean, Ubuntu 26.04.1, pairing log on

## Results

| Run | Direction | Sender | Receiver |
| --- | --- | --- | --- |
| A | Machine 2 (macOS) → Machine 1 (Linux) | 20/20 | 20/20 |
| B | Machine 1 (Linux) → Machine 2 (macOS) | 20/20 | 20/20 |

## Checks

No mismatches between the sides.

**The pair the `Duplicate connection` check needs.** One exit consistent
(the Mac's, US-CA#899) and one randomized (Linux's, US-CA#886), as on
2026-11-25, so punches could succeed and a relay could race them. 28 of
the 40 drops ended on a direct path and 12 on the relay.

| Run | Connect median / p90 / max | Transfer median / p90 | Complete median |
| --- | --- | --- | --- |
| A | 10.8 s / 25.4 s / 32.6 s | 11.2 s / 15.9 s | 22.7 s |
| B | 13.6 s / 18.8 s / 24.7 s | 13.6 s / 14.6 s | 27.6 s |

Receivers' figures. The senders' agree to within 0.1 s.

## What the run shows

**40 of 40 in both directions,** a 95% Wilson interval of 91% to 100%.
Run A, macOS → Linux: 5 drops relayed (trials 1, 7, 8, 19, and 20).
Run B, Linux → macOS: 7 relayed (trials 1, 6, 7, 11, 14, 15, and 17).
The rest went direct.

**The `Duplicate connection` fix never acted.** `duplicatesRefused` is 0
in all 160 records, and no trial line shows `dup=`. No drop failed, so
the race the fix guards against, a relay retry replacing the drop's
held connection, didn't happen in this run. The fix is still
unconfirmed.

**The trace names what closes relayed attempts before the handshake:
Hyperswarm's tie-break for duplicate connections, on the side without
`--relay`.** Sluice matched 29 pairings. 12 carried the files. The other
17, all in run B, have the signature seen on 2026-11-27: Linux's leg
connected, sent one 20-byte packet, and reset within a millisecond.
Linux's trace has the same 17. Each one is
`Hyperswarm._handleServerConnection` (hyperswarm/index.js:366)
destroying the relayed connection with `Duplicate connection`, 1 to
5 ms after blind-relay matched the pairing. The stack runs from hyperdht's
relay handler (hyperdht/lib/server.js:743) through the engine's
`server.onconnection` wrapper, which passed it on. The 20 bytes were
the one packet UDX sent as the stream closed.

How it happens:

- Only the Mac names the relay, so on Linux a relayed connection always
  arrives as a server connection, from the Mac's dial.
- Linux, meanwhile, has its own dial to the Mac in progress: a punch,
  not yet connected.
- Hyperswarm sees two connections to one peer and keeps one by key
  order (`expectedInitiator`). The drop's keys are fresh for each drop,
  so that choice is a coin flip per drop, and the same for every
  attempt within a drop. `existingIsOutdated` doesn't apply, because a
  dial that hasn't connected has moved no bytes.

The key prefixes in the traces predict every case. In run B, 15 drops
reached the relay before a punch succeeded:

- **In the 7 where Linux's key sorted lower,** Hyperswarm destroyed
  Linux's pending dial and kept the relayed connection: trials 1, 6, 7,
  11, 14, 15, and 17, which all ended relayed, each with one pairing.
- **In the 8 where it sorted higher,** Hyperswarm destroyed every
  relayed connection, 1 to 4 per drop, to keep a dial that hadn't
  connected: trials 5, 8, 12, 13, 16, 18, 19, and 20. Linux's dial was
  still pending when each of those pairings matched, except the last of
  trial 16's four, which came after it connected. The dials connected
  7.7 to 21.8 s after they started, because the Mac's exit was
  consistent, and each of these drops ended direct.

In 7 of the 17 the Mac's leg never connected. In 5 of those, the Mac
had already destroyed its relayed dial in the same tie-break, from its
side, in favor of a connection Linux had made. In the other 2 (trial
20), the engine's unanswered-connection timeout closed the Mac's
relayed candidates, whose far end was already gone. Neither sluice nor
blind-relay ended any pairing: `unpairedBy` is null throughout.

Run A had no early closes, though the same tie-break went against the
relay in trials 1, 8, and 19. There it destroyed direct server
connections instead. Linux, the receiver, kept starting punches that
aborted within 0.3 to 2.5 s, so when those three relayed connections
arrived, no dial was pending, and nothing competed with them. In run B,
Linux made one dial per drop, and it stayed pending for seconds.

This is a likely account of 2026-11-27, though that run had no trace.
With both exits randomized, no punch succeeds. Hyperswarm can keep a
dial that will never connect and destroy relayed connections until
that dial gives up and a relayed connection arrives in a gap. That
would explain the repeated closes and the 96 s connect in that run's
run B trial 8.

**The Mac's upstream loss shows on direct paths too.** Machine 2's
sender-side RTT passed 1 s on 4 of run A's 20 trials: 1 and 19, relayed,
and 3 and 18, direct (3.3 to 4.3 s). It retransmitted 2,327 to 3,685
times on trials 3, 4, 11, and 18, all direct. In run A's relayed drops,
sluice received 10.8 to 14.1 MB from the Mac for a 10.5 MB file. In run
B, Linux's leg delivered 10.68 to 10.70 MB. So the multi-second queue on
the Mac's side, placed between the Mac and the relay on 2026-11-27,
isn't about the relay path. It's the Mac's Wi-Fi, the eero, Xfinity, or
the ProtonVPN exit, as on 2026-11-25's direct paths. Nothing failed this
time.

**For sizing sluice's caps.** The 12 pairings that carried a file moved
11.0 to 15.0 MB through the relay, both legs together (median 11.3 MB).
The longest pairing lasted 28.0 s. The most pairings in one drop was 4
(run B trial 16), all closed early.
