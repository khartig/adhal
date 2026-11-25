# starlink-cgnat-vpn-on-ubuntu-to-vpn-comcast-on-macos-relay

Date: 2026-11-24, harness started 17:42 PST; first slot 17:47:44 PST; last run ended 20:29 PST
Commit: 45ac48183645 on both machines, clean
Trials: 20 per direction
File: 10 MiB (10485760 bytes) /tmp/test.bin
Slot: 240 seconds, refresh 4000 ms
Relay: run A receiver off (16 of 16 successes relayed), sender on (16 of 16 successes relayed); run B receiver on (19 of 19 successes relayed), sender off (19 of 19 successes relayed)
Relay server: a blind-relay under Pear 3.6.0 (blind-relay as bundled, `^1.6.1`) on a DigitalOcean server running Ubuntu 26.04.1, per Machine 2's note and the 2026-11-13 record. Named with `--relay=<key>` on Machine 2 only, as on 2026-11-13. The JSON records `relay: true`, never the key
Run A: Machine 1 receiver, Machine 2 sender (seed `20261125T0147Z-starlink-cgnat-vpn-on-ubuntu-to-vpn-comcast-on-macos-relay-a`, slot start 1795571264, 17:47:44 PST)
Run B: Machine 1 sender, Machine 2 receiver (seed `20261125T0147Z-starlink-cgnat-vpn-on-ubuntu-to-vpn-comcast-on-macos-relay-b`, slot start 1795576364, 19:12:44 PST)

## Machine 1

Host: agenticMaster (linux/x64), node v24.21.0
OS: Ubuntu 24.04.4 LTS
Network/carrier/ISP: AS212238 CDNEXT - Datacamp Limited, GB. This is the network of the ProtonVPN exit server, which is all the lookup can see. The exit server was United States US-CA#863, as reported after the run (the note says 863). Underneath the tunnel: Starlink, per the note
Access type: a VPN tunnel via proton0 (ProtonVPN; the protocol is not named in this machine's note), carried over Starlink Wi-Fi, per the note
NAT: DHT saw randomized, firewalled at start. This is the VPN exit's NAT. Starlink's CGNAT is inside the tunnel, so the DHT does not see it
Firewall/router: host firewall enabled: ufw; DHT finds it firewalled; router: Starlink, settings not recorded
VPN/relay/hotspot: VPN: the route to the internet went through a tunnel; tunnel interfaces up: proton0; hotspot: none detected; relay: none (--relay not given). It connected through the relay anyway, because hyperdht follows a relay the peer names, and this side did not pass `--refuse-peer-relay`
Notes: starlink wifi. protonVPN 863 randomized on Ubuntu server

## Machine 2

Host: DecentralizedDefender.local (darwin/arm64), node v24.22.1
OS: macOS 27.0.1 (26A434)
Network/carrier/ISP: AS212238 CDNEXT - Datacamp Limited, GB. This is the network of the ProtonVPN exit server, US-CA#821 per the note. Underneath the tunnel: Comcast Xfinity
Access type: a VPN tunnel via utun6 (ProtonVPN, WireGuard protocol, per the note), carried over Wi-Fi to an eero router on Comcast Xfinity
NAT: DHT saw randomized, firewalled at start. This is the VPN exit's NAT. The eero's NAT and the Xfinity gateway's are inside the tunnel, so the DHT does not see them
Firewall/router: host firewall disabled, stealth mode off (macOS application firewall); DHT finds it firewalled; router: eero
Router configuration: as recorded on 2026-11-03 for this network (an eero Pro 6E behind an Xfinity gateway in router mode, a double NAT), in [`../../20261105T0446Z/starlink-cgnat-vpn-on-ubuntu-to-vpn-comcast-on-macos/ENVIRONMENT.md`](../../20261105T0446Z/starlink-cgnat-vpn-on-ubuntu-to-vpn-comcast-on-macos/ENVIRONMENT.md). Not rechecked for this run
VPN/relay/hotspot: VPN: the route to the internet went through a tunnel; configured services: ProtonVPN (connected); hotspot: none detected; relay: --relay given as sender and receiver
Notes: Proton VPN US-CA#821. Wireguard protocol. Eero router; relay: blind-relay under Pear 3.6.0 on DigitalOcean, Ubuntu 26.04.1

## Results

| Run | Direction | Sender | Receiver |
| --- | --- | --- | --- |
| A | Machine 2 (macOS) → Machine 1 (Linux) | 16/20 | 16/20 |
| B | Machine 1 (Linux) → Machine 2 (macOS) | 19/20 | 19/20 |

- Run A sender, trial 4: `connection-lost` (phase send)
- Run A sender, trial 5: `no-handshake`
- Run A sender, trial 9: `connection-lost` (phase send)
- Run A sender, trial 16: `connection-lost` (phase send)
- Run A receiver, trial 4: `connection-lost`
- Run A receiver, trial 5: `no-peer`
- Run A receiver, trial 9: `connection-lost`
- Run A receiver, trial 16: `connection-lost`
- Run B sender, trial 18: `no-peer`
- Run B receiver, trial 18: `no-handshake`

## Checks

- Both machines are behind randomized NATs: the hard pair, which needs a relay.

**Matched this time: one commit and one hyperdht.** Both machines ran
`45ac481`, clean, with hyperswarm 4.17.1, hyperdht 6.36.0, and
udx-native 1.21.1. On 2026-11-13 Linux ran hyperdht 6.34.0, so that
mismatch is ruled out as a cause of anything below. `45ac481` includes
the relay-attempt cap and the cut-off note (THREAT-MODEL §8, gate 5),
so this is their first run on real networks.

**The exit servers differ from 2026-11-13:** Linux on US-CA#863 (US-CA#815 then),
the Mac on US-CA#821 (US-CA#830 then).

**The `killed` flags** on run A trial 5 and run B trial 18 are the
harness's timing, as on earlier runs: each record was bucketed by its
own `failed` event before the stop signal arrived.

| Run | Connect median / p90 / max | Transfer median / p90 | Complete median |
| --- | --- | --- | --- |
| A | 10.9 s / 32.9 s / 70.2 s | 13.0 s / 16.4 s | 26.1 s |
| B | 13.1 s / 104.6 s / 170.9 s | 14.5 s / 18.6 s | 30.4 s |

Receiver's figures. The sender's agree to within 0.1 s for connect, and
to within 1.6 s for complete.

## What the run shows

**Through the relay again, 35 of 40 for senders and 35 of 40 for
receivers**, against 38 of 40 on 2026-11-13
([`../../20261114T0152Z/starlink-cgnat-vpn-on-ubuntu-to-vpn-comcast-on-macos-relay/`](../../20261114T0152Z/starlink-cgnat-vpn-on-ubuntu-to-vpn-comcast-on-macos-relay/ENVIRONMENT.md)) and 0 of 80 without a relay on
2026-11-04. Run B, Linux → macOS, went 19/20; run A, macOS → Linux,
16/20. 35 of 40 is a 95% Wilson interval of 74% to 95% per role, which
overlaps the 2026-11-13 run's 83% to 99%, so the two runs do not show a
change in the rate. Every trial that paired, 38 of 38, paired through
the relay, each after a failed punch.

**Failures that close before the handshake persist with matched
versions.** Run A trial 5 and run B trial 18 are the 2026-11-13
pattern again. Machine 2, the side with `--relay`, saw relayed
connections open and then close before the readiness handshake (10 and
9 of them, 4 and 2 reset, the rest closed with no error) and dialed the relay 20 times. Machine
1 never saw a connection at all and timed out `no-peer` after 60 and
46 failed punches. The same pattern slowed drops that paired. On
Machine 2, the run A drops that lost no attempt paired in 5.1 to 11.5 s
(10 of 16), and those that lost 1 to 3 took 20.9 to 70.2 s. The run B
drops that lost none paired in 12.0 to 16.7 s (13 of 19), and those that
lost 1 to 8 took 32.0 to 170.9 s. hyperdht 6.34.0 against 6.36.0 was
not the cause. The relay server, or the paths between it and the two
exits, are what is left; Pear's relay reports only totals, so this run
cannot say which.

**New in this run: three transfers lost mid-file, all macOS → Linux.**
Run A trials 4, 9, and 16 paired through the relay and then lost the
connection 18 to 29 s in, after the receiver had 4.3, 9.7, and 6.3 MB of
the 10.5 MB. The transport ended them: both sides reported `connection
timed out` on trials 4 and 9, and on trial 16 the sender reported
`connection reset by peer`. No relay limit did, because Pear's relay
has none.

They match a path that was queueing badly in that direction. In run A,
the Mac's sender-side round-trip time was 1 s or more on 10 of the 19
trials that paired (median 1.0 s, up to 12.0 s), with 8 to 7,985
retransmits and up to 1.65 MB in flight. The receiver measured a median
of 94 ms. On 2026-11-13 the same direction's sender RTT never passed
351 ms. In run B, Linux → macOS, the sender's RTT passed 1 s on only 2
trials, and no transfer was lost. The records cannot place the queue:
the Mac's uplink through the eero and Xfinity, its exit server (new
this run), the relay server, or Starlink's downlink to Machine 1 all
sit on that path.

**The cut-off note did what gate 5 asked, on real networks.** All six
records of the three lost transfers carry it: the connection went
through a relay, which can end a connection on a limit of its own. The
receiver's line also says it kept the partial (4,325,376, 9,699,328, and
6,291,456 bytes) and that sending again with a new code resumes; the
sender's says how to resume. Here no relay limit
ended them, so the note's "as well as lose it the way any path can" is
the half that applied.

**The relay-attempt cap did not bite, as intended.** The most dials
any drop made was 20, in the two failed drops, against a cap of 32. No
record carries a `relay-attempts-capped` warning or `relayCapped`.

**Transfers through the relay took about as long as on 2026-11-13:**
medians 13.0 s and 14.5 s, against 12.1 s and 14.0 s then, and 9.7 s
and 12.0 s directly without the VPNs (2026-11-01). Run A trial 2 took
36.3 s, the slowest that completed, with the sender's RTT at 297 ms and
4,558 retransmits.

**Two messages to improve, seen again.** The relay side's `no-handshake`
on run A trial 5 and run B trial 18 says "discovery and hole punching
worked, so this is a handshake or application-layer failure", which
points at Adhal's handshake when the connections never reached the
peer's application. And the peer's `no-peer` advises passing `--relay`
at either end, when the other end already had.

**Changed since, because of this run:** both messages. When every
candidate came through a relay and none failed the code check, the
`no-handshake` now says so, and that the code is not the problem
(`relayedCandidates` on the record). The side without `--relay` now
notices when a peer names a relay in its handshake (`watchPeerRelays` in
`engine/src/swarm.js`), and its `no-peer` then says the peer's relay was
tried and nothing came through it, instead of advising `--relay`
(`peerRelays` on the record). These records predate the change.

