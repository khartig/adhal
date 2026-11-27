# starlink-cgnat-vpn-on-ubuntu-to-vpn-comcast-on-macos-relay

Date: 2026-11-25, harness started 16:51 PST; first slot 16:56:16 PST; last run ended 19:37 PST
Commit: 8aa61adca9e2 on both machines, clean
Trials: 20 per direction
File: 10 MiB (10485760 bytes) /tmp/test.bin
Slot: 240 seconds, refresh 4000 ms
Relay: run A receiver off (3 of 20 successes relayed), sender on (3 of 20 successes relayed); run B receiver on (9 of 19 successes relayed), sender off (9 of 19 successes relayed)
Relay server: a blind-relay under Pear 3.6.0 (blind-relay as bundled, `^1.6.1`) on a DigitalOcean server running Ubuntu 26.04.1, per Machine 2's note. Named with `--relay=<key>` on Machine 2 only, as in the two runs before. This is the Pear baseline for a sluice run on the same networks. The JSON records `relay: true`, never the key
Run A: Machine 1 receiver, Machine 2 sender (seed `20261126T0056Z-starlink-cgnat-vpn-on-ubuntu-to-vpn-comcast-on-macos-relay-a`, slot start 1795654576, 16:56:16 PST)
Run B: Machine 1 sender, Machine 2 receiver (seed `20261126T0056Z-starlink-cgnat-vpn-on-ubuntu-to-vpn-comcast-on-macos-relay-b`, slot start 1795659676, 18:21:16 PST)

## Machine 1

Host: agenticMaster (linux/x64), node v24.21.0
OS: Ubuntu 24.04.4 LTS
Network/carrier/ISP: AS212238 CDNEXT - Datacamp Limited, GB, from run B's lookup; run A's got no answer within 5 s. This is the network of the ProtonVPN exit server, United States US-CA#578 per the note. Underneath the tunnel: Starlink, per the note
Access type: a VPN tunnel via proton0 (ProtonVPN; the protocol is not named in this machine's note), carried over Starlink Wi-Fi, per the note
NAT: DHT saw randomized, firewalled at start, in both runs. This is the VPN exit's NAT. Starlink's CGNAT is inside the tunnel, so the DHT does not see it
Firewall/router: host firewall enabled: ufw; DHT finds it firewalled; router: Starlink, settings not recorded
VPN/relay/hotspot: VPN: the route to the internet went through a tunnel; tunnel interfaces up: proton0; hotspot: none detected; relay: none (--relay not given). It connected through the relay anyway when it had to, because hyperdht follows a relay the peer names
Notes: starlink wifi. protonVPN US-CA#578 randomized on Ubuntu server

## Machine 2

Host: DecentralizedDefender.local (darwin/arm64), node v24.22.1
OS: macOS 27.0.1 (26A434)
Network/carrier/ISP: AS212238 CDNEXT - Datacamp Limited, GB. This is the network of the ProtonVPN exit server, US-CA#871 per the note. Underneath the tunnel: Comcast Xfinity
Access type: a VPN tunnel via utun6 (ProtonVPN, WireGuard protocol, per the note), carried over Wi-Fi to an eero router on Comcast Xfinity
NAT: DHT saw consistent, port preserved, firewalled at start, in both runs. This is the VPN exit's NAT, and it is not randomized: this exit server behaved unlike the ones used before. The eero's NAT and the Xfinity gateway's are inside the tunnel, so the DHT does not see them
Firewall/router: host firewall disabled, stealth mode off (macOS application firewall); DHT finds it firewalled; router: eero
Router configuration: as recorded on 2026-11-03 for this network (an eero Pro 6E behind an Xfinity gateway in router mode, a double NAT), in [`../../20261105T0446Z/starlink-cgnat-vpn-on-ubuntu-to-vpn-comcast-on-macos/ENVIRONMENT.md`](../../20261105T0446Z/starlink-cgnat-vpn-on-ubuntu-to-vpn-comcast-on-macos/ENVIRONMENT.md). Not rechecked for this run
VPN/relay/hotspot: VPN: the route to the internet went through a tunnel; configured services: ProtonVPN (connected); hotspot: none detected; relay: --relay given as sender and receiver
Notes: Proton VPN US-CA#871. Wireguard protocol. Eero router; relay: blind-relay under Pear 3.6.0 on DigitalOcean, Ubuntu 26.04.1

## Results

| Run | Direction | Sender | Receiver |
| --- | --- | --- | --- |
| A | Machine 2 (macOS) → Machine 1 (Linux) | 20/20 | 20/20 |
| B | Machine 1 (Linux) → Machine 2 (macOS) | 19/20 | 19/20 |

- Run B sender, trial 16: `connection-lost` (phase offer)
- Run B receiver, trial 16: `connection-lost`

## Checks

No mismatches between the sides. Both machines ran `8aa61ad`, clean, with
hyperswarm 4.17.1, hyperdht 6.36.0, and udx-native 1.21.1. That commit
includes the rewritten timeout messages; no drop timed out, so none of
them appears in these records.

**This is not the pair the earlier relay runs measured.** Machine 2's
exit server, US-CA#871, gave a consistent, port-preserving NAT, where
the exits of 2026-11-13 and 2026-11-24 (US-CA#830 and US-CA#821)
randomized. One randomized NAT against a consistent one can hole-punch
(2026-11-03, 40 of 40 directly), so most trials connected directly, and
the relay carried only those whose punch failed. The config name still
fits (a VPN at both ends, a relay given), but its results compare with
2026-11-03's pair more than with the two relay runs. A run meant to
compare relays has to check both machines' `nat at start` lines first.

| Run | Connect median / p90 / max | Transfer median / p90 | Complete median |
| --- | --- | --- | --- |
| A | 11.6 s / 21.7 s / 21.9 s | 13.3 s / 16.6 s | 26.1 s |
| B | 11.4 s / 15.9 s / 19.0 s | 14.7 s / 17.9 s | 26.7 s |

Receiver's figures. The sender's agree to within 0.1 s.

## What the run shows

**39 of 40 for senders, and 39 of 40 for receivers,** a 95% Wilson
interval of 87% to 100%. Run A, macOS → Linux, 20/20; run B, Linux →
macOS, 19/20.

**Direct where the punch worked, relayed where it did not.** 27 of the
39 that paired ended on a direct path and 12 through the relay: 3 of 20
in run A, 9 of 19 in run B. Every relayed trial followed a failed punch
on Machine 2, the side with `--relay` (THREAT-MODEL §8, gate 6, on real
networks). Relayed and direct transfers took about as long: medians of
12.5 s and 13.3 s in run A, and 14.5 s and 14.9 s in run B.

**Connects were fast throughout.** The slowest took 21.9 s, against 127 s
on 2026-11-13 and 171 s on 2026-11-24. No drop failed before the
handshake. A candidate dropped before pairing in eight trials, on
Machine 2 in seven (3 in run A, 4 in run B) and on Machine 1 in one
(run B trial 13), and each still paired within 12.6 to 21.9 s. With a consistent NAT on one side, the punch is the main path
and the relay a fallback, so this run says little about the problem the
two relay runs left open.

**The multi-second round trips in the macOS → Linux direction happen
without the relay too.** In run A, Machine 2's sender-side RTT passed 1
s on 4 of the 17 direct trials (up to 5.4 s) and on 2 of the 3 relayed
ones (up to 5.0 s), while Machine 1 measured a median of 120 ms. So the
queueing seen on 2026-11-24 is on the path from the Mac, not at the
relay: the Mac's uplink through the eero and Xfinity, its VPN exit, or
Starlink's downlink to Machine 1. No transfer was lost to it this time;
on 2026-11-24 three were.

**The one failure is new: Hyperswarm closed a paired connection as a
duplicate.** Run B trial 16 paired directly at 8.1 s on the sender, the
receiver accepted the offer, and 44 ms later the connection closed. The
sender's transport reported `Duplicate connection` (hyperswarm 4.17.1's
`ERR_DUPLICATE`), the receiver's `connection reset by peer`, with no
file byte sent. About a second before pairing, the receiver's punch had
failed and it had started trying the relay, so a second connection to
the same peer was most likely completing through it. Hyperswarm keeps
one connection per peer, and here it kept the other one and closed the
one the drop was using. This is the engine's to fix, not the relay's:
once a drop has paired, a second connection to the same peer should not
be able to take its place.

