# Relay hosts: what Adhal needs from one

For anyone building or running a relay host for Adhal, and in particular
for [sluice](https://github.com/khartig/sluice), the relay host developed
alongside Adhal as a separate project, on npm as [`sluice-relay`](https://www.npmjs.com/package/sluice-relay). Adhal itself never depends on a
particular relay ([`IMPLEMENTATION-PLAN.md`](IMPLEMENTATION-PLAN.md) §3).
This document is what a host has to do to work with it, what has been
measured, and what is still unknown.

Each fact is marked **verified** (checked in code, a test, or a measured
run, with where) or **to check** (believed, not yet shown). As of
2026-12-04.

## 1. The contract: speak blind-relay over hyperdht

Adhal's `--relay=<key>` takes the relay's 32-byte public key, as 64 hex
characters or 52 of z-base-32, and nothing else (`parseRelayKey` in
`engine/src/relay-key.js`). hyperdht does the rest. A host is
wire-compatible with Adhal if it is wire-compatible with Pear's
`pear blind-relay start`:

- **A hyperdht server listening on a stable key pair.** Clients reach it
  with `dht.connect(relayKey)`. Pear derives its key from the platform
  corestore, so it survives restarts; a host should keep its key pair
  across restarts too, or every user's `--relay=` breaks.
- **blind-relay's `Server`** on each accepted connection, unchanged:
  `new BlindRelay.Server({ createStream })` with
  `createStream: (opts) => dht.createRawStream({ ...opts, framed: true })`,
  then `server.accept(socket, { id: socket.remotePublicKey })` per
  connection. **Verified:** `cli/test-helpers/relay.js` (`startRelay`)
  does exactly this and every relay test in `cli/test/relay.test.js` runs
  against it. The `id` must be the client's key: hyperdht's client opens
  its blind-relay channel with it.
- **The version:** Adhal's lockfile has blind-relay 1.6.1 (hyperdht
  6.36.0's dependency); Pear 3.6.0 bundles `^1.6.1`. A host should use
  the same major version.

Nothing in Adhal changes for a different host. **Verified** on real
networks with Pear's relay (2026-11-13 and 2026-11-24 trials, below),
with sluice before its first release (2026-11-27, below), with the code
published as `sluice-relay` 0.1.0, its caps set (2026-12-04, below), and on a testnet with the Node host above.

## 2. How Adhal uses a relay

These shape every limit a host sets. All **verified** in
`engine/src/swarm.js` and `cli/test/relay.test.js` unless marked.

- **Only after a failed hole punch.** A drop that can connect directly
  never contacts the relay (THREAT-MODEL §8, gate 6). A host sees only
  the pairs that need it.
- **One side naming the relay is enough.** The other side follows the
  relay its peer names in the handshake, unless it passed
  `--refuse-peer-relay`. So both sides' addresses reach the host, though
  only one user chose it. (Pear's own documentation says both peers need
  `--relay`; that is Pear's apps, not hyperdht.)
- **A fresh random token per connection**, from blind-relay's `token()`,
  with nothing from the drop code in it (gate 3). A host cannot link two
  connections of one drop by token, and limits per token are trivially
  evaded by re-pairing.
- **A fresh client key per drop.** Hyperswarm creates its DHT node
  without a key pair, so the key a client dials the relay with is random
  for each drop. A host cannot allowlist Adhal users by key today; that
  would need an Adhal change to present a relay credential, which costs
  linkability (§5).
- **The relay key is not a secret.** The side that names a relay sends
  its key to the peer in the handshake.
- **At most 32 relay dials per drop** (`MAX_RELAY_ATTEMPTS`, gate 5).
  Each dial is a session and a pairing request at the host.
- **hyperdht's client gives up on a relay pairing after 15 s**
  (`relayTimeout` in hyperdht 6.36.0 `lib/connect.js`). A half-arrived
  pairing older than that is dead.
- **Everything relayed is sealed under keys from the PAKE**, inside a
  Noise session between the two peers (gates 1 and 2). A host sees two
  IP addresses, connection times, and byte counts, never content, names,
  or digests.
- **A drop cut off by the host can resume.** A new drop with a new code,
  into the same folder, resumes from the last 1 MiB boundary of what the
  receiver kept, through a relay or directly (gate 4, the cut-off test
  in `cli/test/relay.test.js`). Both CLIs tell the user a relay may have
  ended the connection, and how to resume (gate 5).

## 3. What the host can enforce, and how

All of this is the host's to decide; Adhal sets none of it
(THREAT-MODEL §8, the constraint "bounded use, by Adhal").

- **Byte and duration caps per pairing, without slowing the relay.**
  blind-relay forwards inside udx-native (`relayTo`), but the relay-side
  stream's counters still count what passes: **verified** 2026-11-18, 1
  MiB relayed natively showed `bytesReceived` of 1,066,837 on the
  sender's leg. Session `'pair'` events (`isInitiator, token, stream,
  remoteId`) give the host both streams of a pairing; a timer and a
  periodic check of `bytesReceived` are enough, and destroying both
  legs ends the pairing. `cutAfterBytes` in `cli/test-helpers/relay.js`
  is a working example, and the cut-off test runs real CLIs against it.
  **Verified** on real networks with sluice's caps (2026-12-04,
  `docs/trials/20261205T0154Z`): with `--max-pairing-bytes 30MB` and
  `--max-pairing-time 10m`, 40 relayed drops through Adhal's CLIs, and
  no pairing cut. The largest carried 19.69 MB.
- **Refusing connections:** hyperdht's server `firewall(remotePublicKey,
  remotePayload, clientAddress)` hook, for limits per IP address or an
  allowlist. **Verified** on a testnet with hyperdht clients
  (2026-12-02, sluice's `test/limits.test.js`): the hook runs once per
  dial, before any session exists, and a refused dial fails after about
  4 s with `PEER_CONNECTION_FAILED`. Adhal counts that as one of its
  relay dials. On real networks with Adhal's CLIs (2026-12-04), sluice's
  limits per address (`--max-sessions-per-ip 32`, `--ip-rate 128/10m`)
  refused none of the run's 80 sessions. A refusal itself hasn't been
  seen with Adhal's CLIs.
- **Throughput shaping** cannot be done on the native path. It needs
  the operating system's traffic control, or forwarding in JavaScript
  (slow; `tamper` in the test helper does it).
- **Telling a client why it was refused or cut: not possible.**
  **Verified** 2026-12-02 against hyperdht 6.36.0 and blind-relay 1.6.1.
  The `firewall` hook returns only true or false, and a refused client
  gets no reply, just a failed dial. blind-relay's pair message carries
  no reason. A cut sends the client nothing either: destroying a
  relay-side leg, ending it, or closing the client's session leaves the
  client's stream as it was. The client finds out when its own timeouts
  fire: about 13 s with data in flight (`ETIMEDOUT` from UDX), longer
  when idle. Adhal's test relay cuts the same way, so this is what gate
  5's cut-off test covers. With Adhal's CLIs against sluice's byte cap,
  both CLIs gave the relay note and the drop resumed (sluice's
  `test/adhal.test.js`). An Adhal user sees a connection that failed or
  closed, and the note that a relay may have ended it. A host has to
  tell its users what its limits are some other way.

## 4. Measured: what real relayed drops look like

Five runs of 40 trials of 10 MB, Linux on Starlink and macOS on
Comcast, both on ProtonVPN, so both NATs randomized, on one DigitalOcean
server: two through Pear's relay and three through sluice, with its
pairing log on ([`ARCHITECTURE.md`](ARCHITECTURE.md), Measured on real
networks; the run directories under `docs/trials/20261114T0152Z`,
`docs/trials/20261125T0147Z`, `docs/trials/20261127T2027Z`,
`docs/trials/20261202T0249Z`, and `docs/trials/20261205T0154Z`, the last
three with sluice's log, addresses replaced). The last two have Adhal's
fix for relayed connections closed before the handshake
(`waitForOwnPunch`, §5). The last ran the code published as
`sluice-relay` 0.1.0, per its operator, with its caps set: `--max-pairing-bytes
30MB --max-pairing-time 10m --max-sessions-per-ip 32
--max-pairings-per-ip 16 --ip-rate 128/10m`. Another run, on 2026-11-25
(`docs/trials/20261126T0056Z`), is not in the table: the Mac's exit
server gave a consistent NAT, so 27 of 39 drops connected directly and
only 12 through the relay, with connects at most 21.9 s. Nor is the
run of 2026-11-27 evening (`docs/trials/20261128T0101Z`), on the same
kind of pair through sluice: 40 of 40, 12 through the relay. Its
pairings that carried a file moved 11.0 to 15.0 MB, both legs together
(median 11.3 MB), the longest lasted 28.0 s, and the most in one drop
was 4.

| | 2026-11-13, Pear | 2026-11-24, Pear | 2026-11-27, sluice | 2026-12-01, sluice, with the fix | 2026-12-04, sluice with its caps, with the fix |
| --- | --- | --- | --- | --- | --- |
| Completed, per role | 38 of 40 | 35 of 40 | 35 of 40 senders, 36 of 40 receivers | 39 of 40 | 39 of 40 |
| Throughput through the relay, transfer medians | about 0.75 to 0.87 MB/s | about 0.72 to 0.81 MB/s | about 0.74 to 0.78 MB/s | about 0.81 to 1.07 MB/s | about 0.71 to 0.72 MB/s |
| Relay dials in a drop that failed | 22 | 20 and 20 | 1: every failure was mid-file | 1: the failure was mid-file | 1: the failure was mid-file |
| Most pairings in one drop | not measured | not measured | 18, 17 of them closed early | 1 | 1 |
| Connect, drops that lost no relayed attempt | about 6 to 19 s | 5 to 17 s | 4.5 to 16.1 s | 5.7 to 17.5 s, every drop | 5.8 to 22.0 s, every drop |
| Connect, drops that lost some | up to 127 s | 21 to 171 s | 19.6 to 96.0 s | none lost one | none lost one |
| Bytes through the relay in one pairing, both legs | not measured | not measured | 8.8 to 20.6 MB (median 11.2 MB) | 10.9 to 21.3 MB (median 11.3 MB) | 10.8 to 19.7 MB (median 11.4 MB) |
| Longest pairing | not measured | not measured | 92.5 s | 23.0 s | 89.2 s, the failure; 38.3 s for one that completed |
| Pairings cut or sessions refused by the host's caps | no caps | no caps | no caps | no caps | none |

What this means for a host's limits:

- **Size a burst limit for Adhal's bound, not the typical drop.** A drop
  makes at most 32 relay dials from each side that names the relay
  (`MAX_RELAY_ATTEMPTS`, §2), and each dial is one session and one
  pairing request from each end's address. So one end's address sees up
  to 32 per drop, or 64 when both sides name the relay. The typical
  figure has changed. Before `waitForOwnPunch`, a drop could make 20 or
  more in its first 4 minutes, all legitimate (2026-11-13, 2026-11-24,
  and 18 pairings in one drop on 2026-11-27). Since, both runs measured
  made one per drop (2026-12-01 and 2026-12-04). The bound is what holds on every path.
  A host can't tell which drop a request belongs to, because tokens and
  client keys are fresh (§2), so the burst has to be allowed per IP
  address, and an address shared by many users (the next point) needs a
  multiple of it.
- **Both ends of one drop can share an IP address.** On 2026-11-04 both
  machines were behind one ProtonVPN exit server. VPN exits and carrier
  NAT put many users behind one address. Limits per IP must be generous,
  and a pairing whose two legs share an address should count once.
- **A pairing carries more than the file.** Retransmits pass through the
  relay, so a 10 MB drop's pairing carried up to 21.3 MB on 2026-12-01. A
  byte cap per pairing needs about twice the largest file a group wants
  to allow, or it cuts off a drop on a bad path that would have finished.
- **A 10 GB file at the measured throughput takes about 3.5 hours.** A
  duration cap below the transfers a group wants to allow cuts them off.
  Resume makes that recoverable, not free.
- **Sized as above, the caps cut nothing legitimate in one run.** With
  sluice's caps set for 10 MB files (2026-12-04), no pairing was cut and
  no session refused in 40 relayed drops. The largest pairing used 66%
  of the 30 MB byte cap, and would have used 79% of 25 MB. Each address
  held one session at a time and opened at most 3 in any 10 minutes.
  That is one run on one pair of networks, all relayed. Caps per address
  haven't yet met many users behind one address.

## 5. Open problems a host can help with

A host's pairing log is what located both of these. Sluice's, on
2026-11-27, recorded per pairing when each side's request arrived, when
each leg connected, its first and last packet, bytes and packets in,
which leg closed first, and how. That logging holds IP addresses and
timing, so it should be opt-in, kept briefly, and off by default, as
sluice's is.

- **Relayed attempts that close before the handshake.** The side that
  named the relay sees a relayed connection open and then close (reset,
  or closed with no error) before the readiness handshake. It caused one
  failure per direction on 2026-11-24, and every slow connect. Matching
  the hyperdht versions did not remove it, and neither did changing the
  relay: through sluice it happened 25 times in 4 drops, all
  Linux → macOS, though none failed. **Verified** in sluice's log: the
  side *without* `--relay` closes them. Each was a pairing the relay
  matched. The other side's leg connected, sent one 20-byte packet, and
  reset within 1 ms, while the relay ended none of them. That side's
  Adhal never reported them, so they close in its hyperdht or
  Hyperswarm. **Verified** by the relay trace of the next run
  (`docs/trials/20261128T0101Z`): Hyperswarm's tie-break for duplicate
  connections closes them. On the side without `--relay`, a relayed
  connection arrives as a server connection while that side's own punch
  to the peer is still going, and Hyperswarm keeps one of the two by key
  order alone, so for half of all drops it destroys the relayed one. The
  20 bytes are the one packet its stream sent as it closed. Nothing a
  host does causes or prevents it. The fix is Adhal's (`waitForOwnPunch`,
  2026-11-29): it holds such a connection back until the punch settles,
  and keeps it if the punch fails. **Verified** on two runs with both
  NATs randomized (`docs/trials/20261202T0249Z` and
  `docs/trials/20261205T0154Z`): the fix acted in 8 drops in each, each
  relayed connection waiting 48 ms to 2.24 s for a punch that then
  aborted and carrying its drop. No relayed connection closed early, and
  every drop made one pairing.
- **Transfers lost mid-file in one direction.** On 2026-11-24, three
  transfers macOS → Linux died 18 to 29 s in, with the sender's RTT at 1
  to 12 s, to a transport timeout or reset. On 2026-11-27, through sluice,
  four more did, and one whose confirmation was lost. **Verified** in
  sluice's byte counts: the loss is between the Mac and the relay. The
  relay delivered at least 98.9% of what it received to Linux in all 40
  transfers. In two failures, about half of what the Mac put on the wire
  never reached the relay, and in all five nothing more from the Mac
  arrived after 16 to 25 s. With 2026-11-25's direct connections, where
  the same RTTs appeared, that puts it on the Mac's side, between the Mac
  and the internet. On 2026-12-01 one more did, macOS → Linux, and
  sluice's counts showed loss both ways: about 21% of what the Mac put on
  the wire never reached the relay, and of the 0.68 MB of
  acknowledgments Linux sent, 0.16 MB did, with nothing from Linux after
  15.2 s. So Linux's side, through Starlink and its VPN exit, can lose
  data too. On 2026-12-04, with sluice's caps set, one more did,
  macOS → Linux: nothing from the Mac reached the relay after 7.9 s into
  the pairing, so no retransmission of a packet Linux was missing, at
  8.65 MB of the file, got through. Linux's link with the relay timed out about 15 s
  later. The relay forwarded all it received, and no cap applied. On
  2026-12-21, in LAN discovery's T3 and its control, with both machines
  behind one Comcast connection, the Mac on guest Wi-Fi and Linux on
  the main one, 18 of 30 transfers macOS → Linux were lost mid-file,
  and none of 30 the other way, with no cut. Loss on Linux's link was in
  every failure: the relay received 20 to 87% of Linux's packets in the
  lost drops, against at least 98% in T3's completed ones, and Linux,
  whose gateway kept answering, failed 21% of its checks to a public
  address during lost drops, against about 2.5% otherwise. Linux also
  received as few as 55% of the packets the relay took from the Mac, so
  data was lost after the relay as well, where its counts can't say
  whose loss it was. Linux was running other software at the time,
  which the operator thinks unlikely but possible to have competed
  ([`trials/20261222T0026Z`](trials/20261222T0026Z/LAN-isolated-relay/ENVIRONMENT.md)).
  A host can't fix it, but its byte counts are how a host can
  show that a lost transfer wasn't its doing.

  **Next, to diagnose it (planned 2026-12-22, not yet run).** Every
  lost transfer in this list went macOS → Linux, to the same Linux
  machine (`agenticMaster`) on Wi-Fi each time, over Starlink and a VPN
  before and over Comcast in T3, so that machine is the likeliest common
  cause. In T3 its Wi-Fi was the b43, on 2.4 GHz. A few
  macOS → Linux drops through the relay, changing one thing at a time
  against T3's setup:
  1. **With the other software on Linux stopped.** If the losses stop,
     the cause is software on that machine.
  2. **With Linux on Ethernet instead of its b43 Wi-Fi.** If the losses
     stop, the cause is the Wi-Fi link or its driver.

  If neither changes them, the cause is neither, and the Mac's side or
  the path beyond the router is next. Each run should keep sluice's
  pairing log and an outage log on both machines, as T3 did, so its
  counts compare with T3's.

## 6. Testing a host against Adhal

From a clone of Adhal (`pnpm install --frozen-lockfile` first):

- **Reachability:** `node engine/scratch-relay-probe.js <relay-key>
  --expect=<relay's IP address>` prints one JSON line, `ok: true` when
  the key is announced and UDP gets through. Run it on both machines.
- **A relayed drop on one machine:** load the preload that makes every
  hole punch fail into both CLIs ([`TESTING.md`](TESTING.md), "Trying a
  relay"): `node --require ./cli/test-helpers/fail-punch-preload.js
  cli/src/swarm-receive.js ...` and the same for `swarm-send.js` with
  `--relay=<key>`. Both print `through a relay`.
- **A measured rate across two machines:** `tools/cli-trials-run.sh`,
  with `-- --relay <key>` on one machine ([`TESTING.md`](TESTING.md), "A
  measured rate"). Run it once against Pear's relay and once against the
  host, on the same networks, to compare. Check both machines' `nat at
  start` lines first: a VPN exit server alone can turn a randomized NAT
  into a consistent one (2026-11-25), and then most drops connect
  directly and the comparison measures little of the relay.
- **Adhal's own relay tests** run against the Node host in
  `cli/test-helpers/relay.js`, not against an external one. A host's
  tests can drive Adhal's CLIs the way `cli/test/relay.test.js` does.

## 7. What a host must not need

- **No change to Adhal.** If a host's feature needs one, such as a relay
  credential, it is an Adhal design decision first, recorded in
  THREAT-MODEL §8, because of what it does to privacy.
- **No patching of Pear or blind-relay.** Use their public APIs.
- **No content.** A host never needs to, and cannot, see what is
  relayed.
