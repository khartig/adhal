# LAN-trial

Trial T1 of [`LAN-DISCOVERY.md`](../../../LAN-DISCOVERY.md) §7: no internet, macOS and Linux on one LAN, 20 drops each way

Date: 2026-12-10, harness started 18:03 PST; first slot 18:08:33 PST; last run ended 19:43 PST
Commit: 12e8e0fdcfe9 on both machines, clean. It is the commit with LAN discovery, its gate tests, and the T1 steps
Trials: 20 per direction
File: 10 MiB (10485760 bytes) /tmp/test.bin
Slot: 135 seconds, refresh 4000 ms
Relay: off on both machines in both runs (0 of 40 successes relayed)
Environment probe: skipped on Machine 1 (`--no-environment`); run on Machine 2, where it found no DHT (below). Machine 2's command most likely came from the one Machine 1 printed, which does not carry arguments after `--`
Run A: Machine 1 receiver, Machine 2 sender (seed `20261211T0208Z-LAN-trial-a`, slot start 1796954913, 18:08:33 PST)
Run B: Machine 1 sender, Machine 2 receiver (seed `20261211T0208Z-LAN-trial-b`, slot start 1796957913, 18:58:33 PST)

## The network

LAN: the eero mesh's Wi-Fi, both machines on it. No other router: the Comcast gateway, the eero's usual uplink, was disconnected from the mesh, so there was no internet
How the internet was removed: the Comcast gateway disconnected from the eero mesh, per the operator
Addresses: both sides saw the other at a private IPv4 address (`remoteKind: private`) on every trial. The addresses themselves were not recorded
`scratch-lan-probe.js`: run on both machines, per the operator, with the same result on each but for the host line and the other machine's key. Whether it was run online, offline, or both was not recorded. Machine 1's output:

```
+0.0s host darwin 27.0.0, node v24.22.1
+0.0s interface en0: a private address, netmask 255.255.252.0
+0.0s interface bridge100: a private address, netmask 255.255.255.0
+0.0s beaconing, and listening for connections
+0.0s listening for beacons, and dialing what it hears
+0.0s heard and reached itself (dialer): multicast loops back here. Says nothing about the network
+0.4s REACHED another machine (85e6f3c56ecc...) at a private address, as the dialer: its Noise session opened
+1.1s REACHED another machine (85e6f3c56ecc...) at a private address, as the listener: its Noise session opened

+20.0s === RESULT ===
heard itself: yes
reached 85e6f3c56ecc...: as dialer and listener, both ways: ready for a LAN trial
```

Machine 2's host line: `linux 7.0.0-38-generic, node v24.21.0`. Its interface lines were not copied here; its environment record shows one IPv4 interface, wlp4s0b1, so it would have listed that one
macOS Local Network prompt: none seen, per the operator, in the probe or the runs. Warp, the terminal the CLIs ran from, is switched on under System Settings > Privacy & Security > Local Network (checked after the run, per the operator); when that was granted is not known. So a prior grant to the terminal app most likely explains why no prompt came; whether `node` would be prompted without it was not tested
Linux firewall rules added for the run: `ufw allow 16708` (the group's port), and an allow rule for the range in `ip_local_port_range`, which the LAN listener's random port comes from. Per the operator; the exact rules were not copied into this record

## Machine 1

Host: DecentralizedDefender.local (darwin/arm64), node v24.22.1, from its logs
OS: macOS 27.0.1 (26A434). Read on 2026-12-10 after the run, not recorded by it
Network/carrier/ISP: none: the run was offline
Access type: Wi-Fi to the eero mesh, per the operator. The probe chose en0 (netmask 255.255.252.0) and bridge100 (255.255.255.0, the bridge macOS makes for local virtual machines)
NAT: not recorded (`--no-environment`), and no DHT to see it
Firewall/router: macOS application firewall disabled, per the operator, and read so (stealth mode off) on 2026-12-10 after the run; router: the eero mesh, no uplink
VPN/relay/hotspot: VPN: none, per the operator; relay: none (`--relay` not given)

## Machine 2

Host: agenticMaster (linux/x64), node v24.21.0
OS: Ubuntu 24.04.4 LTS, kernel 7.0.0-38-generic
Network/carrier/ISP: none: the run was offline
Access type: Wi-Fi via wlp4s0b1 (driver b43); one IPv4 interface, no global IPv6
NAT: no DHT answered. Run A: the DHT did not bootstrap within 20 s. Run B: it finished bootstrapping in about 12 s with 0 NAT samples, so no node replied. The harness reads those as a change of NAT between the runs; it is the same finding, that no DHT node was reachable, ending two ways. Why one waited out its timer and the other did not is not known
Firewall/router: host firewall enabled: ufw, with the rules above; router: the eero mesh, no uplink
VPN/relay/hotspot: VPN: not on the route; hotspot: none detected; relay: none (`--relay` not given)

## Results

| Run | Direction | Sender | Receiver |
| --- | --- | --- | --- |
| A | Machine 2 (Linux) → Machine 1 (macOS) | 20/20 | 20/20 |
| B | Machine 1 (macOS) → Machine 2 (Linux) | 20/20 | 20/20 |

| Run | Connect median / p90 / max | Transfer median / p90 / max | Complete median | Throughput median (min–max) |
| --- | --- | --- | --- | --- |
| A | 0.5 s / 1.4 s / 2.6 s | 9.9 s / 16.6 s / 17.9 s | 10.9 s | 1.06 MB/s (0.58–1.35) |
| B | 0.7 s / 1.7 s / 1.8 s | 7.8 s / 13.0 s / 13.7 s | 9.3 s | 1.41 MB/s (0.76–2.18) |

Receivers' figures. The senders' agree to within 0.4 s.

## Checks

- Both machines ran `12e8e0fdcfe9`, clean, with the same seeds, trial counts, slots, and start times.
- Clocks: each receiver started its trial 10.00 s before the sender (the harness's 10 s lead), to within 26 ms in run A and 6 ms in run B, so the two clocks agreed to within about 25 ms with no NTP.
- Every trial on both sides paired by LAN discovery: `path=lan(private)`, `paired.lan: true`, and the receiver's `announced` on `path: lan`.
- Every receiver saw exactly one candidate. No `candidate-dropped`, no counted attempt, and no warning but `not-anonymous` (the expected one, which names the LAN): no `lan-unavailable` and no `lan-dials-capped`.
- Every receiver's file matched the sender's SHA-256, by the CLI and by the harness's own hash, and every receiver acknowledged.
- Machine 2 recorded no DHT: see its NAT line. Machine 1 recorded nothing about its network.

## What the run shows

**T1's main part passes: 40 of 40 in both roles, all over the LAN,** with
no internet. Each run's 95% Wilson interval is 84% to 100%; the two
together, 40 of 40, put the lower bound at 91%. No failure to trace.

**The code appears at once, as gate 5 says.** Every receiver's
`announced` came on `path: lan` within 0.3 s of its start (at most 278 ms). Before
LAN discovery, with no DHT, the code took about 12 s and the drop then
failed (LAN-DISCOVERY.md §5).

**Pairing is fast.** Connect median 0.5 s and 0.7 s, against 3.0 s for
DHT rendezvous on one machine on 2026-10-18. That comparison is T2's to
make properly, with the internet up and both paths racing; here it only
says the LAN path does not wait on anything.

**Throughput is low for a LAN, and not explained.** About 1.1 MB/s
Linux → macOS and 1.4 MB/s macOS → Linux, against about 15 MB/s for
two processes on one Mac on 2026-10-18. Machine 2's Wi-Fi uses b43, the
driver for older Broadcom chips, and its link rate was not recorded. The
Wi-Fi link is the first suspect, but this run does not show it: `iw dev
wlp4s0b1 link` on Machine 2, or one drop with both machines wired,
would.

**Not shown by this run:**

- The direct-cable part of T1: two machines on one cable with no DHCP server, and whether both get IPv4 link-local addresses. It is not in this directory, and is still to do.
- Which interfaces the CLIs beaconed on during the trials: the harness does not record it. The probe, which chooses them the same way (`lanInterfaces`), chose en0 and bridge100 on Machine 1, so the trials' beacons most likely went to the VM bridge too (LAN-DISCOVERY.md §8). Every trial paired with the other machine.
