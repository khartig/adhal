# LAN discovery: design, constraints, and gates

**Status: design accepted 2026-12-07; built on 2026-12-08, in the engine
(`engine/src/lan.js`, `acceptOnce` and `connectOnce` in
`engine/src/swarm.js`) and both CLIs. Done: all six gates hold, on
one machine and on CI's macOS and Linux runners (§6, "Where the gates
stand"), and all four real-network trials passed. First released in
0.2.0, on by default. On real networks, T1 (§7)
passed with no internet: 40 of 40 drops over one Wi-Fi network on
2026-12-10, and 6 of 6 over one cable between the two machines, on IPv4
link-local addresses, on 2026-12-20. T2 passed with the internet up:
40 of 40, every one paired over the LAN, connect median 0.5 s, on
2026-12-21. T4 passed the same day: with `--no-lan` on both machines, 40
of 40 drops over the DHT and no packet to the group in either capture.
T3 passed that evening: on guest and main Wi-Fi, isolated from each
other, the relay paired all 40 drops, and LAN discovery neither helped
nor delayed. 13 of its 20 transfers macOS → Linux were lost mid-file,
as were 5 of 10 in a `--no-lan` control: a loss on that network path,
not LAN discovery's.** This is
Stage 3's second step ([`IMPLEMENTATION-PLAN.md`](IMPLEMENTATION-PLAN.md)
§8). As with the relay, the constraints come before the code (§3 there).
The decisions below were made on 2026-12-07. Everything marked
**to verify** is a hypothesis until someone has run it.

---

## 1. What it is for, and what it is not

Two peers on one LAN **already connect directly when the internet works.**
hyperdht's LAN shortcut won every one of 20 trials on one machine
(2026-10-18, [`ARCHITECTURE.md`](ARCHITECTURE.md), "Measured on real
networks"), with a median connect of 3.0 s, nearly all of it DHT
rendezvous. So LAN discovery is not for getting a LAN pair to connect at
all. It is for:

1. **Drops with no internet, or with no reachable DHT.** That covers a
   LAN whose uplink is down, a network that blocks the UDP hyperdht
   needs, and two machines on one switch or hotspot with no uplink.
   Today none of these can drop at all.
2. **Pairing in milliseconds, not seconds**, when both are on one LAN.
   That is a hypothesis until a run measures it (§7, T2).

What it does not do:

- **Isolated networks stay isolated.** Guest and main Wi-Fi behind one
  router, 0 of 20 on 2026-10-19, are kept apart by the same isolation
  that would drop a multicast beacon. Only a relay connects that pair,
  as before.
- **It does not cross routers.** The beacon is link-local in scope (§4).
- **No device names, no "nearby devices" list.** A drop still starts from
  a code. Showing who is nearby would need a persistent, displayable
  identity, which contradicts the plan's #3 and is on its "deliberately
  not building" list (trusted-device auto-accept).

## 2. Decisions (2026-12-07)

| | Decided | Over |
|---|---|---|
| Default | **On, in parallel with the DHT, with `--no-lan` to turn it off.** The first path to pair wins | Opt-in `--lan`; LAN only when the DHT fails |
| Mechanism | **Adhal's own UDP multicast beacon**, specified with test vectors, no new dependency | mDNS / DNS-SD, through a new dependency, whose service names conventionally carry hostnames |
| Specification | **Additive and versioned separately**: "LAN rendezvous v1", drafted in §4, in its own document once settled. `v2-final` stands, and a peer without LAN rendezvous still interoperates over the DHT | A v3 protocol revision |
| IP version | **IPv4 only in v1**, IPv6 if T1 or T2 shows a need (§8) | IPv6 as well, from the start |
| Wire values | **Group 239.255.65.68, UDP port 16708, at most 16 LAN dials per drop and 4 at once** (§4) | Leaving them to the first implementation |
| Order | **This document first.** Code after it is reviewed | Code first, docs after |

Accepted with the design on 2026-12-07: the LAN connection runs
`@hyperswarm/secret-stream` (Noise) over TCP, with the drop's existing
announce keypair (§5). It is already in the lockfile, through
hyperswarm.

## 3. Constraints that hold before the code exists

These are the LAN counterpart of THREAT-MODEL §8's frozen constraints.
§6 turns each one into a gate with a test.

- **Nothing from the secret.** The beacon carries a tag derived from the
  nameplate alone, which is public anyway (PROTOCOL §2). Nothing derived
  from the secret leaves the process before the PAKE, on any path.
- **Nothing persistent.** No hostname, user name, MAC-derived value,
  install ID, or counter that outlives the drop. Every value in a beacon
  is either the tag, a port chosen for this drop, or a constant. The
  Noise keypair is the drop's announce keypair, generated for this drop
  and discarded with it (THREAT-MODEL §4's invariant, unchanged).
- **One drop, one attempt cap.** A LAN candidate runs the same handshake,
  deadline, backoff, and counting as a DHT candidate, against the same
  `AttemptCap` (PROTOCOL §6). Guessing over the LAN is not a second
  budget. A late LAN candidate that confirms is sent `ERR_DROP_TAKEN`, as
  a DHT one is.
- **Same channel, same claims.** The v2 handshake and sealed channel run
  unchanged over the LAN connection. PROTOCOL §12's claims rest on the
  PAKE transcript, not the transport (§3.3 there), so they carry over
  without a new argument.
- **Anyone can send a beacon, so the sender trusts none.** The tag
  comes from the public nameplate, and nothing in a beacon is
  authenticated, so anyone on the network who knows the nameplate can
  send one, and a stranger can send any. The handshake keeps such a
  beacon from taking the drop. What it must not do is steer the sender's
  machine: make it connect to another host on the network, such as a
  router's admin page or a printer, or open thousands of connections.
  So the sender dials only the beacon's UDP source address, and only
  when it is on the subnet of one of the interfaces the sender uses.
  (Not "the interface it arrived on": Node does not report which
  interface a datagram came in on, so the check is against all of them.)
  The
  port is the only thing a beacon says. LAN dials are capped: 16 per
  drop, 4 at once (§4, "Dialing"). A sender writes nothing to a LAN
  candidate beyond the Noise handshake before the receiver's HELLO. The
  DHT is no different: anyone can announce on a topic, and Hyperswarm
  dials at most 16 of them at once (`MAX_PARALLEL`).
- **Off means off.** With `--no-lan`, no multicast socket is opened, no
  listener is bound for the LAN, and no packet is sent to the group.
- **Neither path can end the other.** A DHT that cannot be reached does
  not end a drop while the LAN path is up, and a LAN path that cannot
  start (no interface, multicast refused, permission denied) does not
  end a drop while the DHT is up. A drop fails only when both have.
- **Bounded noise.** A beacon goes out at most once a second per
  interface, plus one answer per query, and only for as long as the join
  timeout allows, as with THREAT-MODEL §3.4's re-announce.

## 4. LAN rendezvous v1, the wire

The values below were chosen on 2026-12-07, and are settled: T1 and T2
showed no problem with them, and the first implementation
(`engine/src/lan.js`) and its test vectors
(`conformance/vectors/lan.json`) exist and agree. Released in 0.2.0.
Another implementation should check itself against those vectors.
Moving this section into a document of its own, as §2 says, is still
to do.

**Scope.** IPv4 multicast in the administratively scoped range
239.255.0.0/16 (RFC 2365, "IPv4 Local Scope"), sent with TTL 1, so a
router does not forward it.

- **Group: 239.255.65.68.** 65.68 is ASCII `AD`. RFC 2365 reserves the
  top /24 of each scope for relative assignments, and IANA lists ten of
  them (SSDP's 239.255.255.250 is one), so the group sits well below
  239.255.255.0. Local-scope addresses are assigned by whoever runs the
  network, not by IANA, so there is no registry entry to hold, and none
  to collide with. Unregistered use by other software cannot be ruled
  out from a registry; a collision would cost only parsing, since a
  datagram without the magic is ignored.
- **UDP port: 16708** (0x4144, ASCII `AD`). Unassigned in IANA's
  service-name and port registry (the block 16667–16788), checked
  2026-12-08 UTC. It is below every common ephemeral range (Linux
  32768–60999; macOS, Windows, and IANA's 49152–65535), so the OS does
  not hand it out as a client's source port.
- **Ethernet.** The group maps to MAC 01:00:5e:7f:41:44, which no
  well-known group on the same LAN shares (SSDP's maps to
  01:00:5e:7f:ff:fa).

IPv4 only in v1 (§8, "IPv6"). Since a beacon carries no
address, IPv6 could be added later as a second group without changing
the format.

**Roles.** The receiver makes the code, so it is always the first to
wait. It listens on TCP and beacons. The sender listens to the group,
sends one query when it starts so it does not wait for the next beacon,
and dials.

**Tag.**

```
tag = BLAKE2b-256(lv_cat("adhal-lan-v1:tag", nameplate))
```

`lv_cat` and the nameplate's canonical form are PROTOCOL §2's. The tag is
domain-separated from the DHT topic, so the two never share a value. It
hides nothing: anyone can hash the 7772² ≈ 6.0 × 10⁷ possible nameplates
and recover the nameplate from the tag in seconds. That is the same
exposure the DHT topic already has (PROTOCOL §2: "the nameplate is a
rendezvous label, not a secret").

**Messages.** All are fixed-length, so a parser has nothing to bound.

| Field | Bytes | ANNOUNCE (receiver) | QUERY (sender) |
|---|---|---|---|
| magic `adhal-lan` | 9 | yes | yes |
| version `0x01` | 1 | yes | yes |
| type | 1 | `0x01` | `0x02` |
| tag | 32 | yes | yes |
| TCP port, big-endian | 2 | yes | absent |

ANNOUNCE is 45 bytes and QUERY 43. A datagram of any other length, magic,
version, or type is ignored and not counted. The receiver sends ANNOUNCE
to the group once a second, and, unicast, to the source of each QUERY
with its tag, at most once a second per source address. The sender sends
QUERY once when it starts, and then relies on ANNOUNCE.

**Dialing.** A LAN endpoint is an address and port from a beacon that
passed §3's checks. The sender dials **at most 16 times per drop, with at
most 4 dials open at once**, and dials an endpoint again only after its
last dial to it has ended. Once the 16 are spent, it stops reading
beacons and says so once (`lan-dials-capped`, as `relay-attempts-capped`
does), and the DHT path carries on. The sizing: a real receiver is one
endpoint per interface it beacons from, so one or two, and the rest is
room for a dial that fails because the receiver's Wi-Fi drops briefly.
The 4 at once keeps a flood of forged beacons from crowding out the real
one while those dials wait out their deadlines. At worst a forger costs
the sender 16 small connections. Guesses made over those connections
still count against the one attempt cap of 100 (gate 2), so the dial cap
bounds connections, not guesses.

**Connection.** TCP to the beacon's source address and the announced
port. On it, a `@hyperswarm/secret-stream` Noise session (proposed, §5),
then PROTOCOL §3 onward exactly as on the DHT path: HELLO, REPLY,
CONFIRM, then the sealed channel.

**Test vectors.** The tag for PROTOCOL §2's example nameplate
`acid-acorn`, and an ANNOUNCE and a QUERY byte for byte, go into
`conformance/vectors/` when the values above are chosen. A second
implementation needs the vectors, the multicast scope, and secret-stream's
framing, which hyperdht already requires of it.

## 5. How it fits the engine

As designed on 2026-12-07, with what the build on 2026-12-08 did about
each item.

**Exists.** `stream-handshake.js` runs the v2 handshake over any stream
the caller has connected. The loopback CLIs and the conformance suite
already run it over plain TCP, which is PROTOCOL §3.3's claim made
concrete. The AEAD channel, the transfer, and resume do not know which
transport carries them.

**Was missing, and now built:**

- **A beacon module** (`engine/src/lan.js`, say): it chooses interfaces,
  opens the multicast socket, sends and parses ANNOUNCE and QUERY, and
  binds the receiver's TCP listener **only on the addresses it beacons
  from**, never on `0.0.0.0`. A listener on every address would answer
  on a public interface too.
- **One candidate pipeline for both paths.** `acceptOnce` and
  `connectOnce` handle a Hyperswarm `'connection'`. A LAN connection has
  to enter the same handler, with the same handshake deadline,
  `AttemptCap`, backoff, `declineLate`, and pairing, so that the cap is
  shared by construction rather than by care. Two parts are UDX-specific
  today and need a TCP counterpart or an explicit skip:
  `watchForAnswer`, which reads `rawStream.packetsReceived`, and
  `connectionStats`. *Built:* `./lan.js` hands each connection to the
  same `onConnection` as Hyperswarm does. `watchForAnswer` skips a LAN
  connection, which has no UDX stream; it has its own 5 s deadline to
  open its Noise session, and then the handshake deadline.
  `connectionStats` reports a LAN connection with `lan: true`, the
  peer's address kind, and the TCP byte counts; the UDX counters, which
  TCP does not expose, are null.
- **The same peer over two paths.** With internet on one LAN, a sender
  can reach the receiver both through the beacon and through the DHT.
  `samePeer` recognizes the paired peer's second connection by its public
  key. If the LAN Noise session uses the drop's announce keypair, the
  second connection is recognized whichever path it took, and the sender
  is not told `ERR_DROP_TAKEN` by its own peer. That reuse adds no
  linkage, since the keypair lasts only for the drop. A test makes both
  paths connect on purpose. *Built, with one thing the design missed.*
  Before pairing, the two connections each run a handshake. The
  receiver pairs on the first REPLY that verifies and, until now, sent
  CONFIRM and `ERR_DROP_TAKEN` on the other. The sender pairs on the
  first CONFIRM to reach it, and with two paths' different latencies
  that could be the other socket, which would break the drop. So the
  receiver now closes a late run from the paired peer's key without a
  word. The sender then sees a REPLY go unanswered, which would count
  as a guess, so it holds that reservation while another run from the
  same key is under way: released when one confirms, counted when the
  key's last run fails. Releasing on the mere existence of another run
  would give a guesser free guesses; holding keeps every reservation in
  the cap. This is why secret-stream is proposed over
  plain TCP; the other reason is THREAT-MODEL §3.3, which says the
  transport is Noise-encrypted underneath the sealed channel, and would
  otherwise need a LAN exception.
- **Showing the code when either path is ready.** The receiver shows its
  code only after the DHT announce has flushed (`onAnnounced`). Measured
  on 2026-12-07, with `ADHAL_BOOTSTRAP` pointing at a closed port on
  127.0.0.1: `announced` at 12.2 s, the code with it, and
  `ERR_NO_PEER` at the 20 s join timeout, which counts from the start. So
  offline, the code appears 12 s late, and an `announced` line claims an
  announce that reached no node. With LAN discovery the code appears as
  soon as the first beacon is sent or the announce flushes, whichever is
  first, and a line says which paths are up. A real loss of network, with
  no route rather than a closed local port, may behave differently
  (**to verify**). *Built:* `announced` carries `path`, `lan` or `dht`.
  Building it found one more delay: with no DHT, destroying the swarm
  at the end waited about 6 s to unannounce. The CLIs now wait at most
  2 s for that and then force it (`destroySwarm`). *T1 (2026-12-10),
  with no internet:* every receiver's `announced` came on `path: lan`
  within 0.3 s of its start, so a real loss of network did not delay the
  code.
- **The CLIs.** `--no-lan` on both. The `not-anonymous` warning names
  the LAN as well as the DHT. `--json` reports which path paired, as an
  additive field ([`CLI-CONTRACT.md`](CLI-CONTRACT.md) to be updated),
  and trial lines get the same. *Built:*
  `--no-lan`, `ADHAL_LAN` for tests (`off`, or `loopback:<port>`),
  `start.lan`, `announced.path`, `paired.lan`, `connection.lan`, and the
  warnings `lan-unavailable` and `lan-dials-capped`, in CLI-CONTRACT.md.
  `tools/cli-trials.js` writes `path=lan(<kind>)` on a trial that paired
  over the LAN, and its summary has a `lan:` line counting them.

## 6. Gates

The LAN path is not part of what a release claims until each of these
holds and a test shows it. A planted bug that breaks the property fails
the test, as with the relay's gates (THREAT-MODEL §8).

1. **The beacon carries only its fields.** Every datagram the CLIs send
   in a drop is ANNOUNCE or QUERY, its tag is the nameplate's, and no
   byte sequence of the secret, the code, the topic, a hostname, or the
   announce key appears in any of them. Two drops from one machine send
   beacons with no field in common but the constants.
2. **One attempt cap.** A guesser on the LAN, with the nameplate and a
   wrong secret, is counted exactly as on the DHT
   (`candidate-dropped`, `counted: true`), and failures over the two
   paths together reach the one cap of 100.
3. **The sender trusts no beacon.** A beacon whose source is off the interface's
   subnet is not dialed. A flood of ANNOUNCEs with the right tag from
   many ports opens at most 4 dials at once and 16 in the drop, and a
   planted bug that ignores either cap fails the test.
4. **Off means off.** With `--no-lan`, a test that listens on the group
   sees no packet, and the process has no LAN listener.
5. **Neither path ends the other.** With an unreachable bootstrap, a drop
   on the LAN completes, and the code is shown without the DHT's delay.
   With multicast unavailable, a drop on a testnet DHT completes.
6. **Two paths, one peer.** A sender that connects over both the LAN and
   the DHT completes its drop, with no `ERR_DROP_TAKEN` to itself and
   nothing counted against the cap.

Whether multicast works on loopback on CI's Linux and macOS runners, so
that these can run there, was **to verify**. It does: on 2026-12-22,
CI's full tier ran every gate test on `macos-latest` and `ubuntu-24.04`,
and all passed (below).

### Where the gates stand (2026-12-08)

On one Mac, over multicast on loopback, in `cli/test/lan.test.js` and
`cli/test/lan-cli.test.js`. Each named planted bug was put in from a
copy of the file, failed its test, and was taken out.

| Gate | Test | Planted bug caught | Not shown yet |
|---|---|---|---|
| 1 | `gate 1:` captures every datagram of a whole drop: all ANNOUNCE or QUERY under the drop's tag, none containing the secret, code, nameplate, topic, either announce key, the hostname, or the user name. `gate 1: two drops` captures two drops' beacons: they share the magic, version, and type bytes and nothing else, tag and port included. Plus the format and tag tests, and `conformance/vectors/lan.json`, rebuilt by the conformance suite's own code | a fixed TCP port | |
| 2 | `gate 2:` a wrong secret over the LAN is `counted: true` with `ERR_PAKE_CONFIRMATION`, and is the 100th failure that burns a cap already holding 99 | a LAN guess not counted | |
| 3 | `gate 3:` 40 forged endpoints: exactly 4 dials open at once, exactly 16 in the drop, and `lan-dials-capped` once. `beaconEndpoint`, the one function the sender asks before dialing, by unit test: wrong tag, QUERY, off-subnet source, and the port taken from the beacon, not the source. `gate 3: ... on real sockets` sends from 127.0.0.2 to a sender whose interface is 127.0.0.1/32 | no open-dial cap; no total cap; no subnet check | The real-socket test is skipped on macOS, which has no 127.0.0.2 unless an alias is added. On Linux it passed on CI's `ubuntu-24.04` runner (2026-12-22) |
| 4 | `gate 4:` with `--no-lan`, even with `ADHAL_LAN` set, a preload that records every `net.Server#listen`, `dgram.Socket#bind`, and `addMembership` in both CLIs records none, and no datagram reaches the group; the control without `--no-lan` records all three | `--no-lan` ignored; the receiver starting LAN despite `--no-lan` | |
| 5 | `gate 5:` with no DHT, the code is ready in milliseconds on `path: lan` and a drop completes, in the engine and through the CLIs, and `connection.lan` says so; with an interface that cannot be bound, a testnet drop completes and both sides say the LAN path is down; with a DHT whose announce rejects outright, a LAN drop completes, and the control shows the same rejection ends a drop with no LAN path | the code waits for the DHT; a failed announce ends a LAN drop | A real loss of network, no route rather than a closed port: shown by T1 (§7). With no internet, every receiver's code was ready on `path: lan` within 0.3 s, and 40 of 40 drops completed |
| 6 | `gate 6:` a real drop with both paths reaching the receiver before it pairs, nothing counted or declined; and three tests driving the sender's runs in a fixed order with in-memory connections | receiver declines its own peer; no hold; no release for a key that confirmed; held reservations released on failure | |

On a real network, T1 (§7) shows gate 5's no-DHT case, as the table
says, and T4 shows gate 4: with `--no-lan` on both machines, captures
on both saw no packet to the group in 40 drops. The trials are not
tests of the other gates: no trial forged a beacon or guessed a code,
and none had a sender reach the receiver over both paths.

On CI (2026-12-22, GitHub Actions run 50979316058, at `0b7108a`), the
full tier ran every gate test above on `macos-latest` and `ubuntu-24.04`
over multicast on loopback, and every one passed: 711 of 713 tests on
macOS and 712 on Linux, the rest skipped for their platform, among them
gate 3's real-socket test on macOS. So these gates are checked on every
push, not only on a developer's machine.

## 7. Real-network trials, and what passes

Each with `tools/cli-trials.js`, its ENVIRONMENT.md recording the
network as it is found, not as assumed
([`TESTING.md`](TESTING.md)). Pairs and counts are to be confirmed when
each run is planned.

- **T1, no internet.** macOS and Linux on one LAN with the uplink
  removed, 20 drops each way. Passes with every drop paired over the
  LAN, and any failure traced to a cause on the network path. Also a
  few drops with the two machines joined by one cable and no DHCP
  server, to see whether both get IPv4 link-local addresses. If they do
  not, that is the need that would bring IPv6 into v1 (§8).
  *Run.* On one eero mesh with its uplink disconnected, 2026-12-10:
  40 of 40, all over the LAN
  ([`trials/20261211T0208Z/LAN-trial`](trials/20261211T0208Z/LAN-trial/ENVIRONMENT.md)).
  Over one cable, 2026-12-20: 6 of 6, all `path=lan(link-local)`, after
  a first attempt that a Linux firewall stopped
  ([`trials/20261221T0223Z/direct-cable`](trials/20261221T0223Z/direct-cable/ENVIRONMENT.md)).
  Each machine chose its own 169.254 address, but on Linux only because
  its connection for that port was set to link-local (§8).
- **T2, internet up, one LAN.** As T1, with the uplink. Passes with the
  LAN path pairing in most drops and no drop failing that a DHT-only
  drop would have completed. Its connect times go against 2026-10-18's
  DHT-only median of 3.0 s, which is the measure of the second goal (§1).
  *Run.* On the same eero mesh with its uplink connected, 2026-12-21:
  40 of 40, every one paired by LAN discovery, though both machines
  reached the DHT. Connect median 0.5 s in both directions, against
  3.0 s
  ([`trials/20261221T1728Z/LAN-internet-up`](trials/20261221T1728Z/LAN-internet-up/ENVIRONMENT.md)).
  No drop failed. The LAN path won every race, so this run does not
  show the DHT path pairing these machines, and no sender connected
  over both paths (gate 6). T4's `--no-lan` drops, on the same networks
  two hours later, are the DHT-only comparison: connect medians 4.3 s
  and 12.5 s, and the code shown after 6 to 8 s, against 0.5 s and
  0.24 s here.
- **T3, isolated LAN.** The 2026-10-19 guest and main Wi-Fi pair, with
  `--relay`. Passes with no regression: the relay still connects it, and
  the LAN path neither helps nor delays.
  *Run.* 2026-12-21, after T4, with the Mac on the guest Wi-Fi and
  Linux on the main one, both behind one Comcast connection: all 40
  drops paired through sluice, none with a LAN candidate, though each
  receiver's beacon went out
  ([`trials/20261222T0026Z/LAN-isolated-relay`](trials/20261222T0026Z/LAN-isolated-relay/ENVIRONMENT.md)). Neither machine's probe
  reached the other before the run. Passes. A control straight after,
  with `--no-lan` on both ends, 10 drops each way
  ([`trials/20261222T0321Z/LAN-isolated-relay-nolan`](trials/20261222T0321Z/LAN-isolated-relay-nolan/ENVIRONMENT.md)):
  connect medians 20.7 s and 18.1 s in T3 against 26.9 s and 18.3 s in
  the control, so LAN discovery added no delay; it showed the receiver's
  code in 0.2 s, against 6 to 7 s on the DHT. Every Linux → macOS
  transfer completed in both. macOS → Linux lost 13 of 20 mid-file in
  T3 and 5 of 10 in the control, so not because of LAN discovery.
  sluice's counts and the outage logs put the loss on the machines'
  links with the relay, Linux's in every failure, and it is the open
  problem in [`RELAY-HOSTS.md`](RELAY-HOSTS.md) §5.
- **T4, off.** T2's pair with `--no-lan` on both ends and a packet
  capture on each: no packet to the group.
  *Run.* 2026-12-21, after T2, with the harness's new `--no-lan`: 40 of
  40 over the DHT, and in captures on all interfaces of both machines,
  from before the run to after it, no packet to the group or to port
  16708 until a control probe ran at the end, which both captured
  ([`trials/20261221T1936Z/LAN-off`](trials/20261221T1936Z/LAN-off/ENVIRONMENT.md)).
  Passes. In run B, the Mac's hole punch through the address the two
  share failed in 9 of 20 drops, and each waited 4.4 to 10.4 s for it,
  which is why that direction's connect median was 12.5 s. The uplink,
  Comcast, had been unreliable for days, so the DHT
  figures are that week's and may be slower than usual.

### T1, step by step

Before the uplink goes:

1. **The same commit on both machines**, committed, so that the run
   header does not say the tree is dirty. `pnpm install` on both: it
   needs the network, and `@hyperswarm/secret-stream` is new.
2. **Clocks.** Trials run in wall-clock slots (135 s by default), and
   with no internet there is no NTP. Let both sync while online and
   compare them (`date -u` on each) just before the uplink goes. A few
   seconds apart is fine; a trial `SKIPPED` for its slot means more.
3. **The probe, online.** `node engine/scratch-lan-probe.js` on both
   machines within a few seconds of each other (it listens for 20 s by
   default). It exits 0 only when each machine reached the other both as
   dialer and as listener. If it does not:
   - on macOS, the first run may raise the Local Network prompt, for the
     terminal app or for `node`; allow it and run again. Which process
     it names is §8's open question: write down what it says;
   - on macOS, the application firewall may ask whether `node` may
     accept incoming connections: allow;
   - on Linux, the firewall must let in UDP to port 16708 (the group)
     and TCP from the LAN on any port, since the listener's port is
     random per drop. Write down the rule added, in ENVIRONMENT.md.
     Then check that the kernel runs it: `sudo nft list ruleset` must
     show `udp dport 16708 accept` in the IPv4 table. On 2026-12-20
     `ufw status` listed both rules while the kernel ran neither, until
     `sudo ufw reload`. On Linux, a probe that does not hear itself is
     the sign;
   - the probe's other hints: client isolation on the access point, or
     a VPN whose interface took the route.
4. **The file** each sends, `/tmp/test.bin`, is made by
   `tools/cli-trials-run.sh` if it is missing.

With the uplink removed (unplugged from the router's WAN port, so the
LAN and its DHCP stay up):

5. **The probe again**, offline, on both. It must exit 0 again.
6. **The run.** On machine 1, with no `--start`, then the command it
   prints on machine 2:

   ```bash
   tools/cli-trials-run.sh --machine 1 --config <name> --no-environment
   ```

   The command it prints for machine 2 carries `--no-environment` too.
   `--no-environment` because the environment probe uses the public
   DHT; how it fails with no internet is not known, and its record would
   say nothing about the LAN. ENVIRONMENT.md's network fields are then
   filled in by hand: the router, the link each machine uses (Wi-Fi or
   wired), each interface's address and netmask, and the firewall rules
   added in step 3. The receiving CLI will report `ERR_NO_PEER` after its
   join timeout on any trial the LAN path cannot pair; the DHT is not
   there to rescue it.
7. **What passes.** Both runs' summaries say `lan: 20 of the trials that
   paired`, with every trial paired; each trial line shows
   `path=lan(private)`. A failure is traced to a cause, from its log, or
   T1 is not passed.

Then the cable: the two machines joined by one Ethernet cable, Wi-Fi
off, no DHCP server.

8. **The addresses.** Wait a minute for each OS to give up on DHCP, then
   record each wired interface's IPv4 address (`ifconfig`, `ip -4 addr`).
   A 169.254.x.x address on both means IPv4 link-local works with no
   configuration. If one has none, record that as found, before changing
   anything: it is the data §8's IPv6 question waits on. Only then
   configure link-local by hand, if needed, and say so in the record.
9. **The probe**, then **a few drops** each way (`--trials 3`), with a
   config name of its own. They pass with `path=lan(link-local)`.

## 8. Open questions

- **macOS's Local Network privacy prompt.** Recent macOS asks before an
  app reaches the local network. Whether it applies to a Node CLI run
  from a terminal, and which process the prompt names, is **to verify**,
  on the Mac used for trials. If it does, the first drop may stall on a
  dialog, and the CLI should say so.
  *What T1 found (2026-12-10):* no prompt appeared, in the probe or in
  the runs. Warp, the terminal the CLIs ran from, already had Local
  Network access, granted at some earlier time, so that grant most
  likely explains it. Whether `node` from a terminal without that grant
  is prompted is still **to verify**.
- **Which interfaces.** Every up, non-loopback interface with a private
  or link-local IPv4 address. A VPN's tunnel interface may carry a
  private address onto a network that is not local, so the build skips
  interfaces named like tunnels (`utun`, `tun`, `tap`, `wg`, `ppp`,
  `ipsec`, `gif`, `stf`, `zt`, `tailscale`; `lanInterfaces` in
  `engine/src/lan.js`). Settled conservatively on 2026-12-08, and to
  test with the VPN setups the relay trials used. Windows shows a
  product's name instead of a driver's, so since 2026-12-23 a name with
  `vpn`, `wireguard`, `wintun`, `nordlynx`, `zerotier`, or
  `cloudflarewarp` anywhere in it is skipped too. Only "Avast SecureLine
  VPN WireGuard" was seen on a machine. A name is a heuristic, so an
  interface with no MAC address is skipped as well, whatever its name:
  that VPN has none, and the same laptop's Wi-Fi has one. A tunnel with
  a MAC address and an unfamiliar name is still used.
- **Multicast on a real interface of this Mac.** On 2026-12-08 a
  datagram sent to the group out of `en0` did not loop back to a socket
  in the same process, while one out of loopback did. It may be macOS's
  Local Network privacy dropping it silently, or loopback of multicast
  on that interface; which it is, a two-machine run answers. The send
  raised no error. The only error seen, `EHOSTUNREACH`, came from a
  socket bound to en0's address sending out of loopback, which the
  build never does: it opens one send socket per interface, bound to
  that interface's address. So a machine not hearing its own beacon
  says nothing about whether the other machine hears it, and
  `scratch-lan-probe.js` reports the two apart.
  *What T1 found (2026-12-10):* the Mac's probe heard itself that time,
  and reached the Linux machine both ways over en0's Wi-Fi network. The
  probe does not say which interface its own beacon came back on (it
  also beaconed on `bridge100`), so why en0 did not loop back on
  2026-12-08 is still open. It did not stop the other machine hearing
  the Mac.
- **Virtual machines' bridges.** On the same Mac, `lanInterfaces` also
  chose `bridge100` (192.168.64.1/24), the bridge macOS creates for
  local virtual machines. It is a private address on a real local
  network, the one to the VMs, so the rule is doing what it says:
  beacons go to the VMs too, and a VM running Adhal could pair. Whether
  to skip bridges by name, as tunnels are, is to decide; T1 records
  which interfaces each machine chose (the probe prints them).
  *What T1 found (2026-12-10):* the Mac's probe chose en0 and
  `bridge100`, so the trials' beacons most likely went to the VM bridge
  too. Every trial still paired with the other machine. Still to decide.
- **IPv6: not in v1 unless T1 or T2 shows a need** (decided
  2026-12-07). Almost every LAN, a phone hotspot with no uplink
  included, hands out IPv4 addresses, so IPv4 reaches the cases §1 is
  for. IPv6 would add a second socket per interface and link-local
  addresses that need a scope (`fe80::…%en0`), and double the
  interfaces to test. The case it would add is a network with no DHCP
  server, such as two machines joined by one cable: IPv6 link-local
  addresses are always there, while IPv4 link-local (169.254.0.0/16)
  depends on the OS's configuration (**to verify** on the Linux used for
  trials). T1 should include that case, so the data decides.
  *What T1 found (2026-12-20):* over one cable, six drops paired over
  IPv4 link-local addresses that each machine chose for itself. macOS
  needed no configuration. Ubuntu 24.04 chose its address only because
  NetworkManager's connection for that port is set to
  `ipv4.method: link-local`; a new wired connection defaults to DHCP
  (`auto`), and whether that falls back to a 169.254 address when no
  DHCP server answers was not tested. So IPv4 link-local works between
  these two with one setting on Linux, and not yet shown with none.
  *Decided 2026-12-20: IPv6 is not needed now.* A cable with no DHCP
  server is the one case it would add, and IPv4 link-local covers it
  with that setting. Adding it
  later changes no byte of the beacon (§4).
- **The spoofed-source beacon.** On a LAN, UDP source addresses can be
  forged, so a beacon can name another host on the subnet. Gate 3 bounds
  how often the sender then dials, and the sender writes only Noise
  handshake bytes to it. Whether that is enough, or whether the receiver
  should answer a QUERY over TCP first, is to decide.
- **Android and iOS.** Multicast on both is gated by platform rules (on
  iOS, reportedly an entitlement). Out of scope until those platforms
  (plan §3), and the beacon format should not need to change for them.
- **THREAT-MODEL.md.** Done (2026-12-07): its §9, "The LAN boundary",
  says what the LAN path exposes and to whom, what an attacker on the
  LAN can do, and the gates above in short.
