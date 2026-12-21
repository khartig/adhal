# direct-cable

The direct-cable part of trial T1 ([`LAN-DISCOVERY.md`](../../../LAN-DISCOVERY.md) §7): macOS and Linux joined by one Ethernet cable, no DHCP server, no shared internet. Two attempts on 2026-12-20: the first failed on a Linux firewall that was not running the rules `ufw status` listed; the second, after `ufw reload`, completed 6 of 6.

Commit: eb84920e6682 on both machines, clean, in both attempts. Its LAN code is T1's (`12e8e0f`): the six commits between them touch only `engine/src/transfer.js` among the engine and CLI sources
File: 10 MiB (10485760 bytes) /tmp/test.bin on each machine
Slot: 135 seconds, refresh 4000 ms; 3 trials per direction
Relay: off. Environment probe: skipped on both (`--no-environment`)

## The link

Cable: one Ethernet cable between the two machines, 1000baseT full duplex on both ends (read on 2026-12-20 after the second attempt)
Machine 1 (macOS): en7, an AX88179B USB Ethernet adapter, 169.254.83.56/16
Machine 2 (Linux): ens9 (driver tg3), 169.254.138.220/16, `scope link noprefixroute`. Its routes: `169.254.0.0/16 dev ens9 proto kernel` and `224.0.0.0/4 dev ens9 proto static` ([`iproute.txt`](iproute.txt))
How each address was assigned: each machine chose its own 169.254 address, per the operator; neither was set by hand. macOS did so on en7 with no configuration. On Linux, NetworkManager's active connection for ens9, named `Thunderbolt peer`, has `ipv4.method: link-local` (read over SSH on 2026-12-20, after the runs), so NetworkManager chose the address because that connection asks for link-local. A new wired connection defaults to `ipv4.method: auto` (DHCP); whether that would have fallen back to a 169.254 address was not tested. When or by whom the connection was set up is not recorded. Where the `224.0.0.0/4` route on Linux came from is not known
Ping: worked both ways over the cable before the first attempt, per the operator

## Machine 1

Host: DecentralizedDefender.local (darwin/arm64), node v24.22.1
OS: macOS 27.0.1 (26A434), read on 2026-12-10, not rechecked
Firewall: macOS application firewall off (as on 2026-12-10); VPN: none
Wi-Fi: off in the first attempt, per the operator; **on** in the second (en0 on the eero mesh, with internet), so that the session running the trial stayed up. The Linux machine had no Wi-Fi in the second attempt, so the cable was the only network the two shared, and with no internet on Linux the DHT could not pair them

## Machine 2

Host: agenticMaster (linux/x64), node v24.24.0, kernel 7.0.0-44-generic. Since T1 (2026-12-10): kernel 7.0.0-38 to -44, node 24.21.0 to 24.24.0
OS: Ubuntu 24.04.4 LTS (as on 2026-12-10)
Firewall: ufw, default deny incoming. Its listed rules ([`sudoufwstatus.txt`](sudoufwstatus.txt)) include `16708/udp ALLOW IN Anywhere` and `32768:60999/tcp ALLOW IN Anywhere`, added for T1. For the second attempt the operator also allowed SSH, from 192.168.4.0/22 and from 169.254.0.0/16
Wi-Fi: off in both attempts, per the operator; in the second, checked over SSH just before the start: ens9 the only interface with an address, no default route

## Attempt 1: no peer, a firewall not running its rules

Slot start 1797819784 (18:23:04 PST). Run A, Machine 1 receiver, Machine 2 sender. Files: [`20261221T0223Z-cli-a-rx.json`](20261221T0223Z-cli-a-rx.json), `.log`, and [`20261221T0223Z-cli-a-tx.json`](20261221T0223Z-cli-a-tx.json) (the sender's `.log` was not kept)

| Trial | Receiver (macOS) | Sender (Linux) |
| --- | --- | --- |
| 1 | `no-peer`, 0 candidates | `no-peer`, 0 candidates |
| 2 | `no-peer`, 0 candidates | `no-peer`, 0 candidates |

Stopped by the operator before trial 3; run B never started. Both sides started their LAN path (the receiver's `announced` on `path: lan` within 0.2 s, and no `lan-unavailable` on either), and nothing connected.

**Diagnosis**, all with the cable still connected and, unless said, both machines' Wi-Fi on:

1. [`ip4addr.txt`](ip4addr.txt), [`iproute.txt`](iproute.txt): Linux's link-local address and routes, above.
2. [`lanprobeLinux.txt`](lanprobeLinux.txt), [`lanprobeMac.txt`](lanprobeMac.txt): neither reached the other, and Linux did not hear itself. The two were saved ten minutes apart, so they most likely did not overlap, and "reached: NO" there says nothing. [`scratchlanprobe.txt`](scratchlanprobe.txt): Linux alone, again not hearing itself. (Its `--seconds 5`, with a space, was ignored, and it ran the default 20 s: the probe then took only `--seconds=5`. Since 2026-12-21 it takes both forms, and refuses an argument it does not know.)
3. On the Mac, en7's packet counter rose by 9 during a 5 s probe: the Mac's beacons leave by the cable.
4. [`tcpdump.txt`](tcpdump.txt): on Linux, `tcpdump -ni ens9 udp port 16708` saw the Mac's ANNOUNCE arrive once a second from 169.254.83.56.
5. Over SSH, with the Mac's probe beaconing: a plain Python receiver joined to the group on Linux got nothing, on ens9 or on Wi-Fi, and nor did Node. The group was joined on both interfaces (`ip maddr`). Over 10 s, `IpExtInMcastPkts` +19 (about the Mac's beacons on its two links) while `UdpInDatagrams` +1 and `UdpNoPorts` +0; reverse-path filtering loose (2), its counter +0, and no IP-layer discards. So the datagrams reached the IP layer and were dropped before UDP: by netfilter.
6. `sudo nft list ruleset` on Linux: the IPv4 chain `ufw-user-input` held only the 3389 rules and the new SSH rule, with **no `udp dport 16708 accept` and no `tcp dport 32768-60999 accept`**, while the IPv6 table had the 16708 rule. A beacon fell through to the default drop. The full ruleset is not copied here; the IPv4 chain read:

   ```
   chain ufw-user-input {
       ip saddr 192.168.1.0/24 tcp dport 3389 counter packets 0 bytes 0 accept
       tcp dport 3389 counter packets 0 bytes 0 drop
       ip saddr 192.168.4.0/22 tcp dport 22 counter packets 6 bytes 384 accept
   }
   ```

**Fix:** `sudo ufw reload`. After it, the same Python receiver got a beacon on both interfaces at once, and both probes, run at the same moment, reached each other both ways over the link-local addresses: [`after-ufw-reload.txt`](after-ufw-reload.txt).

Why the running rules differed from the listed ones is not known. They must have been in force in T1, when the Mac reached Linux's listener in run B; the reboot for the kernel update is the likeliest time they were lost, but nothing here shows it. `ufw status` reads ufw's own rule files and would not show the difference; `sudo nft list ruleset` does.

## Attempt 2: 6 of 6 over the cable

Run by Claude over SSH: Machine 1 locally, Machine 2 over the cable (`ssh -b 169.254.83.56 kevin@169.254.138.220`, its host key checked against the one already trusted for its Wi-Fi address). Started with `tools/cli-trials-run.sh --machine <n> --config direct-cable --start 1797828746 --trials 3 --gap 60 -- --no-environment` on each.

Run A: Machine 1 receiver, Machine 2 sender (seed `20261221T0452Z-direct-cable-a`, slot start 1797828746, 20:52:26 PST)
Run B: Machine 1 sender, Machine 2 receiver (seed `20261221T0452Z-direct-cable-b`, slot start 1797829211, 21:00:11 PST)

| Run | Direction | Sender | Receiver |
| --- | --- | --- | --- |
| A | Machine 2 (Linux) → Machine 1 (macOS) | 3/3 | 3/3 |
| B | Machine 1 (macOS) → Machine 2 (Linux) | 3/3 | 3/3 |

| Run | Connect, each trial | Transfer, each trial | Throughput |
| --- | --- | --- | --- |
| A | 0.2 s, 0.2 s, 0.3 s | 0.4 s each | 27–29 MB/s |
| B | 0.4 s each | 0.4 s each | 24–25 MB/s |

Receivers' figures. The senders' transfer times are shorter (0.2 s in run B), and their throughput figures higher. The receiver's time ends when the data has arrived, so it is the one to read.

## Checks

- Both machines ran `eb84920e6682`, clean, with the same seeds, trial counts, slots, gap, and start times.
- Every trial on both sides paired by LAN discovery: `path=lan(link-local)`, one candidate, no `candidate-dropped`, and no warning but `not-anonymous`.
- Every receiver's file matched the sender's SHA-256, by the CLI and by the harness's own hash.
- Clocks: each receiver started its trial the harness's 10 s ahead of the sender, to within 46 ms in run A and 96 ms in run B.

## What the runs show

**IPv4 link-local carries a drop, with no DHCP server and no shared internet:** 6 of 6, every one `path=lan(link-local)`. Each run's 95% Wilson interval is 44% to 100%; the six together, 61% to 100%. Each machine chose its own address, macOS with no configuration and Linux under a connection set to link-local (above). That is the input to LAN-DISCOVERY.md §8's IPv6 question.

**A host firewall can stop LAN discovery while saying it allows it.** `ufw status` listed the rules, and the kernel was not running them. A probe that cannot hear itself on Linux, where multicast normally loops back, was the first sign; `sudo nft list ruleset` showed it.

**T1's slow transfers were the Wi-Fi.** Over the cable, the receivers measured 24 to 29 MB/s, against 1.1 to 1.4 MB/s for the same two machines over the eero Wi-Fi in T1. The cable rate is about 200 Mbit/s on a 1 Gbit/s link, so something other than the link limits it there; this run does not say what.

**macOS kept the cable connections on the cable with its Wi-Fi on.** `route -n get 169.254.138.220` on the Mac names en0, the Wi-Fi, yet every connection in attempt 2, both directions, used the link-local path. Adhal binds each LAN connection to the interface's own address (`lan.js`), and macOS evidently routes by it; that is the likely mechanism, not a checked one.
