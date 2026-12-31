# Roadmap

Where Adhal is going, in what order, and what has to be true before each
step counts as done. The finished work items are summarized in §4; their
full record, with the measurements and the findings along the way, is in
[`history/WORK-RECORD.md`](history/WORK-RECORD.md). How the code is built
is in [`ARCHITECTURE.md`](ARCHITECTURE.md), and the protocol is specified
in [`PROTOCOL.md`](PROTOCOL.md).

**Numbering, permanently.** `D1`-`D7` are data-path steps. `W1`-`Wn` are
work items. No bare "item N" anywhere: the old docs used it for both, and
that collision produced at least one documented error.

---

## 1. What Adhal is for

Two people move a file directly between their machines. No account, no
server holding the bytes, no install on a third party's terms.

That sentence is not distinctive on its own: several tools claim it.
What makes Adhal distinctive is the five properties below, each a design
decision that would be expensive to reverse. That expense is what makes
them worth protecting. How they compare with other tools, and how that
will be tested, is in [`POSITIONING.md`](POSITIONING.md).

---

## 2. What it is built around

**1. Serverless-by-default rendezvous.** Discovery is the DHT. A relay is
an opt-in plug-in, never the default path when a direct connection works.
A design that routes discovery and its first hop through relay servers
cannot offer this without being rebuilt, which is why §3 fixed the
relay's constraints before any relay code existed.

**2. Protocol-first.** A published, versioned specification with test
vectors and a conformance suite ([`PROTOCOL.md`](PROTOCOL.md),
[`CONFORMANCE.md`](CONFORMANCE.md); W12). That is what lets a second
implementation exist, and so what lets a one-person project outlive its
author.

**3. Ephemeral-by-construction privacy.** No accounts, no persistent
identity, per-drop keys, nothing linking two drops
([`THREAT-MODEL.md`](THREAT-MODEL.md) §4). Enforced in code since W15b. It
cannot be retrofitted once linkage exists in records other people hold.

**4. Streaming and scripting.** `tar c dir | ad-hal-send <code> -` and
`ad-hal-receive --stdout | tar x` both work, and `--json` reports a drop
as a stable event stream ([`CLI-CONTRACT.md`](CLI-CONTRACT.md); W13).
It serves developers, CI, and headless machines, and it lands naturally on
macOS and Linux first (§3).

**5. Published, reproducible reliability numbers.** Evidence, not a
slogan. `scratch-trials.js` runs repeated real drops, classifies every
failure by code, and reports a rate with an honest confidence bound
([`MEASURING-TRANSFER-RELIABILITY.md`](MEASURING-TRANSFER-RELIABILITY.md)).

### Deliberately not building

- **A polished GUI race.** It cannot be won by one person.
- **Browser receive.** It needs a hosted bridge, which contradicts #1.
- **Trusted-device auto-accept.** It contradicts #3.
- **Content-addressed multi-file sharing.** That is a different design.

---

## 3. Constraints that hold before the code exists

**The relay** ([`THREAT-MODEL.md`](THREAT-MODEL.md) §8, with its merge
gates):

- **Optional**, and never in the default path when a direct connection
  works.
- **Self-hostable**, with its protocol documented.
- Relay tokens carry **nothing from the drop code**: hyperdht makes a
  fresh random token per connection (THREAT-MODEL §8, gate 3, tested
  since 2026-11-15).
- Investigate Holepunch's own blind-relay first: the best relay to
  operate is none. Done: `--relay=<key>` uses it (2026-11-12), out of
  experimental since 2026-12-05.
- **Relay-agnostic.** Adhal takes a relay's key and nothing else, and
  works with any server that speaks blind-relay over hyperdht: Pear's
  own `pear blind-relay start`, or another host. Nothing in Adhal may
  depend on which one runs, or on settings a particular relay has.
- **Caps and abuse controls belong to the relay host, not to Adhal**
  (2026-11-18). Adhal bounds its own use of a relay (THREAT-MODEL §8,
  gate 5). Limits on the relay itself, such as concurrent pairings,
  bytes and duration per pairing, totals per IP address, an egress
  budget, or an allowlist, are for whoever runs the relay. Each of them
  trades privacy against abuse, and that trade is the operator's.
  [sluice](https://github.com/khartig/sluice) is the separate project
  for that: a relay host built on blind-relay, which groups deploy and
  run themselves, wire-compatible with Pear's relay so Adhal cannot tell
  them apart, on npm as `sluice-relay` since 2026-12-05. It is developed
  alongside Adhal but is not part of it, and
  Adhal never requires it. What any relay host needs to know about
  Adhal, with what is measured and what is open, is in
  [`RELAY-HOSTS.md`](RELAY-HOSTS.md).

**LAN discovery** ([`LAN-DISCOVERY.md`](LAN-DISCOVERY.md) §3, with
its gates in §6):

- **Nothing from the secret, nothing persistent.** The beacon carries a
  tag from the nameplate, a port, and constants: no hostname, no stable
  identifier. The Noise keypair is the drop's own announce keypair.
- **One attempt cap** for the LAN and the DHT together, and the same
  handshake and sealed channel, unchanged.
- **Anyone can send a beacon, so the sender trusts none.** It dials
  only the beacon's source address, on the local subnet, a capped number
  of times per drop, so a forged beacon cannot point it elsewhere.
- **`--no-lan` means no LAN socket and no packet**, and neither path's
  failure ends a drop the other can still complete.

**Platform order: macOS + Linux → Windows → Android → iOS.** macOS and
Linux are where development, testing, and every measurement so far have
run, and where #4 lands. The Windows CLI is supported since 2026-12-23.
**iOS is worth sizing early:**
Holepunch's Bare runtime *may* make it reachable, which is unverified, and
"cross-OS including iOS, with no server" is the strongest version of this
project's story.

---

## 4. Done

| | Item | Outcome | Commits |
|---|---|---|---|
| Stage 0 | **W1–W8**: security hardening with no wire change | Leaked IPs purged from history; the threat model; overwrite protection, `O_EXCL`, size cap, free-space check, stall timers, per-candidate deadline; CI with a fast tier. Three bugs found by probing rather than reading | |
| Stage 1 | **W9**: the specification | [`PROTOCOL.md`](PROTOCOL.md), including the three resume traps | |
| | **W10**: PAKE selection | CPace over `@noble/curves`, checked against the CFRG vectors; hand-rolled framing kept; a checkpoint every 5 s | |
| | **W11**: v2 implemented | The handshake, the sealed channel, the full message set, the attempt cap, streaming, and resume | |
| | **W15a**: five wire changes from the security review | The length bound into the tag, the topic via `lv_cat`, the EFF large wordlist, `ERR_DROP_TAKEN`, the `adhal` identifier | `f22e517`, `14c8bea`, `93d99de`, `2937f9a`, `88148a7` |
| | **W15b**: engine and CLI hardening | Terminal escaping, a fresh announce key per swarm, one descriptor per sent file, best-effort key wiping, validated environment | `2e8004a` |
| | **W15c**: consent and what the user is told | The accept prompt, codes off argv by default, contention warnings, the not-anonymous notice | `9d46439` |
| | **W15d**: tests that pin the argument | Security-property tests, the state machine, negative vectors, a fuzz harness, the security claims; the testnet pairing stall found and mitigated | `6154994`, `42f2cf7`, `550ea47`, `a09a387`, `dfc5b3f` |
| | **W16**: release documentation pass | The docs rewritten to match the code; SECURITY.md and SECURITY-REVIEW.md; this plan made a public roadmap, its finished items moved to [`history/WORK-RECORD.md`](history/WORK-RECORD.md); GitHub private vulnerability reporting on, 2026-10-14 | `7e403a0`, `6a1877e`, `15956c4`, `7269725`, `9aa0589`, `4075fc8`, `25cd39f`, `668bab4` |
| | **W17**: the freeze gate | Every line checked by running it, the last 40 drops between macOS and Linux on the public DHT at `8bc808a`, all confirmed on both sides; the Q-01 nonce test's fsync race found on Linux and fixed; PROTOCOL.md tagged `v2-final`, 2026-10-15 | `5c5029e`, `8bc808a` |
| | **Q-08**: supply chain | Advisories fail CI through `pnpm audit` and OSV-Scanner, under [`DEPENDENCY-POLICY.md`](DEPENDENCY-POLICY.md); a CycloneDX SBOM per package on each GitHub Release, from v0.1.0; from 0.1.1, publishing by `release.yml` through npm trusted publishing with a required reviewer, so npm provenance, plus tarballs, `SHA256SUMS`, and a Sigstore-signed attestation on the release. 0.1.1 published 2026-10-22 | `609f814`, `e5961d1`, `f50ebbb`, `eefc4c8` |
| Stage 2 | **W12**: the conformance material | The vectors moved out of the test files into `conformance/vectors/` as JSON; `conformance/src/wire.js`, a second implementation of the wire format, reproduces them; a harness that drives any implementation through 81 scenarios over loopback TCP, with eleven planted bugs showing each kind of check can fail; [`CONFORMANCE.md`](CONFORMANCE.md); property-based tests and a mutation runner (Q-06) | `6595d41` |
| | **W13**: the pipe and scripting contract | `ad-hal-receive --stdout`, which streams the file and is verified only by exit 0; `--json` on both CLIs, one event per line, on the error codes; three CLI-level codes and the exit statuses, written down in [`CLI-CONTRACT.md`](CLI-CONTRACT.md). Four engine API additions, none on the wire: a receive sink, `caps` on `acceptOnce`, `onAccepted`, and `counted` on `onCandidateDropped`. 2026-10-28 | |
| | **W12, the rest**: the first full mutation run | 751 mutants over the nine engine modules that enforce the protocol; every one of the 174 survivors triaged ([`history/W12-MUTATION-TRIAGE.md`](history/W12-MUTATION-TRIAGE.md)), 111 of them gaps, and a test for each, so 92.5% killed, from 76.8%; the runner bounded in memory and journaled after three runs hung the machine; Q-06 closed, and Q-22 found and fixed (a handshake object ends at its first failure), 2026-10-27 | |

The security review's 21 findings and their status are in
[`SECURITY-REVIEW.md`](SECURITY-REVIEW.md), with one found since, Q-22.

---

## 5. Stage 1, finished: the freeze

Stage 1 ended with W17 on 2026-10-15: PROTOCOL.md is tagged `v2-final`,
and a change to the wire from here on is a v3 break. The freeze gate and
how each line of it was checked are in
[`history/WORK-RECORD.md`](history/WORK-RECORD.md). Q-05, the
independent review, can begin.

---

## 6. Open findings, deferred

Each is a finding from the review that W15 did not close, with the work
item it waits for and the reason ([`SECURITY-REVIEW.md`](SECURITY-REVIEW.md)
has all 21).

| | Deferred to | Why not now |
|---|---|---|
| Q-04 layered throttling (per-source, per-key budgets) | After W14 | A Sybil attacker rotates both identifiers. W15c makes the attack visible, and W14's data shows whether it happens. |
| Q-05 independent cryptographic review | After W17 | Reviewing a moving spec wastes the review. |
| Q-07 Windows as a required CI leg | Done 2026-12-23 | Windows is supported since then. The race in opening a partial that was accepted then is fixed (2026-12-24, THREAT-MODEL §6). |
| Q-09 length padding, re-announce back-off | Padding: only if file-size confidentiality becomes a stated goal. Back-off: after W14 | Padding is a protocol change, a negotiated capability and a new message type, since v2 has nowhere to carry it. Back-off changes nothing on the wire, but it matters only for a join timeout the user lengthens, and the 4 s refresh was set by measurement. |
| Q-10 relay invariants | Before the relay leaves experimental | Written into THREAT-MODEL §8 as merge gates (W16). The relay exists since 2026-11-12: all six gates are met: 1 to 3 on 2026-11-15, and 4 and 5 on 2026-11-19, after they were reworded on 2026-11-18, when caps on the relay itself moved to the relay host. The relay trials of 2026-11-13 and 2026-11-24 left two problems open. Relayed attempts that close before the handshake were Hyperswarm's tie-break, found by the trace of 2026-11-28 and fixed (`waitForOwnPunch`, confirmed on the run of 2026-12-01). Transfers lost mid-file are loss on the machines' own network paths, the Mac's and on 2026-12-01 Linux's too, per sluice's byte counts; no relay or Adhal change addresses that. Decided on 2026-12-02: neither holds `--relay` back any longer, and it leaves experimental with sluice's first release (§8, the order from here, step 2). Done on 2026-12-05: `sluice-relay` 0.1.0 published, and `--relay` out of experimental. Resume's half is already met: nothing is persisted, and PREFIX re-hashes the prefix. |

---

## 7. Stage 2 — prove and publish the thesis

- **W14 — Head-to-head reliability** against other peer-to-peer
  file-transfer tools, on identical network pairs, including
  **CGNAT↔CGNAT** and symmetric NAT. Adhal's side runs through its CLIs,
  as every other tool's must, with `tools/cli-trials.js` (built
  2026-10-31; the other tools' drivers are still to write). **This
  single experiment tests the central thesis and decides how much the
  relay matters.** The method, the tools, and the network pairs are in
  [`POSITIONING.md`](POSITIONING.md) §4, and so will the results be.

---

## 8. Stage 3 — reach

From the macOS + Linux CLI: optional relay (under §3) → LAN discovery
(its own multicast beacon, not mDNS; done 2026-12-22) → macOS + Linux desktop app → **Windows** (the CLI is done, 2026-12-23) → **Android** →
**iOS trial build, then build**.

The relay moved to the front on 2026-11-08. Without one, a drop between
two randomized NATs cannot connect at all (0 of 80, 2026-11-04). It is
done: `--relay=<key>` was experimental from 2026-11-12 until
2026-12-05, when THREAT-MODEL §8's merge gates held and the problems
below were resolved (§8, the order from here). Measured on 2026-11-13: with it at one
end, the VPN-at-both-ends pair completed 38 of 40, all through the relay.
Open from that run: relayed attempts that close before the handshake,
seen only by the side that named the relay, which made some connects
take up to 127 s and caused both failures
([`ARCHITECTURE.md`](ARCHITECTURE.md), Measured on real networks).

Gate 5's last half was done on 2026-11-19: a drop dials its relay at
most 32 times, and a relayed drop cut off mid-transfer says a relay may
have ended it and how to resume, which a test shows works through a
relay. With that, all six of THREAT-MODEL §8's gates are met.

Rerun on 2026-11-24 with the hyperdht versions matched: 35 of 40, all
through the relay. Still open before the relay leaves experimental:
the relayed attempts that close before the handshake, which matching
the versions did not remove (one failure in each direction, and
connects up to 171 s), and three transfers lost mid-file, all macOS →
Linux, with the sender's RTT in seconds. Pear's relay reports only
totals, so the next step for the first is a relay host that logs each
pairing, which is sluice's first version. After that run, the two
timeout messages that misled were rewritten: the relay side's
`no-handshake` and the other side's `no-peer`.

The Pear baseline for a sluice run, on 2026-11-25, measured a different
pair: the Mac's exit server gave a consistent NAT, so 27 of 39 drops
connected directly and 12 through the relay, 39 of 40 in all. It
settled one question and raised one. The macOS → Linux multi-second
RTTs appeared on direct paths too, so they are not the relay's, and
belong to the path from the Mac. And one drop failed because Hyperswarm
closed its paired connection as a `Duplicate connection`, most likely
when a second connection to the peer completed through the relay: an
engine bug. Its fix, committed on 2026-11-27 (`57eee5f`), keeps a drop's
paired connection when the peer connects again; a testnet test passes,
and it is not done until a real-network run confirms it. A relay
comparison has to check both machines' `nat at start` lines first, since
the exit server alone decides which pair is measured. A relay host with
caps, abuse controls, and privacy settings of its own is
[sluice](https://github.com/khartig/sluice), a separate project (§3).
Its defaults are to be sized from the runs above: about 0.8 MB/s through
the relay, up to 22 relayed pairing attempts in one failed drop, and
both ends of a drop sometimes behind one VPN exit address, so limits per
IP must allow for shared addresses.

Sluice's first version, which logs each pairing, ran its first trial on
2026-11-27, on the same server and the same kind of pair as 2026-11-24:
both exits randomized, so every drop went through the relay, with the
CLIs at `57eee5f`. It matched Pear's total, 35 of 40, with no failure
before the handshake and the slowest connect 96 s against 171 s. Its log
answered both open questions' "where", and neither one's "why":

- **The relayed attempts that close before the handshake are closed by
  the side without `--relay`.** 25 of them, in 4 trials, all
  Linux → macOS. Each was a pairing sluice matched, and in each Linux's
  leg connected, sent one 20-byte packet, and reset within 1 ms. Linux's
  JSON reports none of them as candidates, so they close below Adhal's
  handlers, in hyperdht or Hyperswarm. Earlier runs saw them only from
  the Mac, because only the side with `--relay` reports relayed
  candidates.
- **The transfers lost mid-file are lost between the Mac and the
  relay.** Four, and one more whose RESULT was lost, all macOS → Linux.
  Sluice delivered at least 98.9% of what it received to Linux in all 40
  transfers. In two failures, about half of what the Mac put on the wire
  never reached sluice, and in all five nothing more from the Mac arrived
  after 16 to 25 s. With 2026-11-25's direct paths, that places it on the
  Mac's side, between the Mac and the internet, not at the relay.

The same run had no punch succeed, so it could not exercise the
`Duplicate connection` fix, which stays unconfirmed. For sluice's caps
it gave: 8.8 to 20.6 MB through the relay for one 10 MB drop, since
retransmits pass through it, a longest pairing of 92.5 s, up to 18
pairings in one drop, and one session per machine at a time.

The next run, the same evening (2026-11-27 PST, `docs/trials/20261128T0101Z`),
used the 2026-11-25 kind of pair, the Mac's exit consistent, with the
relay trace (`tools/relay-trace-preload.js`) loaded on both machines.
40 of 40, 12 through the relay. It answered the first question's "why".
**Hyperswarm's tie-break for duplicate connections closes the relayed
attempts.** Only the side with `--relay` dials through the relay, so on
the other side a relayed connection always arrives as a server
connection, while that side's own punch to the peer is still going.
Hyperswarm keeps one of the two by key order alone
(hyperswarm/index.js, `_handleServerConnection`), and a dial that hasn't
connected never counts as outdated. So for half of all drops it destroys
the relayed connection, already up, in favor of a dial that may never
connect. The trace shows all 17 early closes that way, 1 to 5 ms after
the relay paired them, and the key order predicts all 15 run B drops
that reached the relay before a punch succeeded. Here those punches
connected, because the Mac's exit was consistent. With both exits
randomized, as on 2026-11-27, they can't, which most likely explains
that run's repeated closes and slow connects. The fix, drafted on
2026-11-29 (`waitForOwnPunch`), holds such a connection back until the
dial settles: closed as before if the dial opens, kept if it fails. It's
reported as `punchWaitMs`, `wait=` in trial lines. The run also never
triggered the `Duplicate connection` fix (`duplicatesRefused` 0
throughout), and showed the Mac's multi-second RTTs on direct paths
again, so they belong to the Mac's side, not the relay.

The fix's first run (2026-12-01, `docs/trials/20261202T0249Z`), both
exits randomized, through sluice, with the trace on both machines,
confirmed it. 39 of 40 in both roles, against 35 and 36 of 40 on
2026-11-27. Every drop went through the relay with one pairing, and no
relayed connection closed early. The fix acted in 8 drops, each one
where Hyperswarm's tie-break would have discarded the relayed connection
for Linux's own punch, still going. Each connection waited 48 ms to
1.86 s, the punch aborted, and the relayed connection carried the drop.
`punchWaitMs` matches the trace to within 2 ms. Connects were 5.7 to
17.5 s, against up to 96 s. On its own, 0 trials with early closes
against 4 is within chance (p ≈ 0.12); the trace is what ties the change
to the fix. The one failure was lost mid-file with loss both ways,
Linux's acknowledgments included, so Linux's path can lose data too.

The next run (2026-12-04, `docs/trials/20261205T0154Z`), on the same
kind of pair through sluice with its caps set, repeated it: 39 of 40 in
both roles, one pairing per drop, no relayed connection closed early,
and the fix acting in 8 drops, with waits of 636 ms to 2.24 s that match
the trace to within 5 ms. The caps cut and refused nothing (§8, the
order from here, step 1). Its one failure was the Mac's upstream again:
nothing from the Mac reached sluice after 7.9 s into the pairing, and
Linux's link with sluice timed out about 15 s later.

**Still watched: the `Duplicate connection` fix (`57eee5f`).** The
failure it fixes happened once, on 2026-11-25 (run B trial 16), and
hasn't happened again in the four runs since. None shows the fix
acting: the three that report `duplicatesRefused` (from 2026-11-27
evening on) have it at 0 throughout. It needs a pair where some punches
succeed, so that a relay retry can race a direct pairing. The runs with
both exits randomized can't produce that, and the one with a consistent
exit, on 2026-11-27 evening, didn't. It stays
in place, with a testnet test that makes the second connection on
purpose, and it most likely handles the failure, but no real network
has shown it. It no longer holds up the work below. Every trial run
from here reports it, as `dup=` in trial lines and `duplicatesRefused`
in the JSON. A trial with `dup=` that still succeeded confirms it; a
`Duplicate connection` failure without `dup=` means it missed a case.
`waitForOwnPunch` is watched the same way, through `wait=`, since two
runs confirmed it. Confirming it was the first step of the order below
until 2026-12-01.

The order from here:

1. **Done (2026-12-04): sluice deployed with its caps, and verified in
   a trial run** (`docs/trials/20261205T0154Z`). The caps were
   implemented and tested in sluice itself on 2026-12-02 (bytes and time
   per pairing; sessions, a rate, and pairings per IP address; an
   allowlist; sizing in sluice's `docs/LIMITS.md`). The run, both
   machines on randomized VPN exits so every drop went through the
   relay, with `--max-pairing-bytes 30MB --max-pairing-time 10m
   --max-sessions-per-ip 32 --max-pairings-per-ip 16 --ip-rate 128/10m`,
   met each condition set for it:
   - **No pairing cut, no session refused:** all 41 pairings in the log
     have `cut` null, and there is no `refusals` record. The largest
     pairing carried 19.69 MB, the longest that completed lasted 38.3 s,
     and each address held one session at a time.
   - **Results about those of 2026-12-01:** 39 of 40 in both roles, the
     same.
   - **The failure on the network path:** run A trial 5, macOS → Linux.
     Sluice's counts show nothing from the Mac arriving after 7.9 s into
     the pairing, and sluice forwarding all it received.

   Two things differed from what was planned. The byte cap was 30 MB,
   not 25 MB; the largest pairing would have used 79% of 25 MB. And
   sluice was started before the run's UTC day, so that day's log has no
   `relay-start` record; the operator's command line is in the run's
   ENVIRONMENT.md instead, and the operator has since confirmed it was
   the code published as `sluice-relay` 0.1.0. The
   optional cut on real networks wasn't run; sluice's
   `test/adhal.test.js` covers it on one machine.
2. **Done (2026-12-05): sluice's first release is on npm, as
   [`sluice-relay`](https://www.npmjs.com/package/sluice-relay) 0.1.0,
   and `--relay` is out of experimental.** The 2026-12-04 run used the
   code published, per its operator. `--relay` left experimental with it
   (decided 2026-12-02): its six merge gates are met (THREAT-MODEL §8),
   the early closes are fixed, and the mid-file losses are the network
   paths'. `--relay` still takes any blind-relay key, not only sluice's.
   README.md, QUICKSTART.md, cli/README.md, engine/README.md,
   THREAT-MODEL.md §8 (with a "Leaving experimental" paragraph),
   RELEASE-READINESS.md, SECURITY-REVIEW.md, POSITIONING.md,
   ARCHITECTURE.md, RELAY-HOSTS.md, and §3, §6, and §8 here were
   reworded on 2026-12-05. 0.1.3 is the first release with the relay
   (0.1.2 was cut on 2026-10-27, before it); its notes are
   `docs/releases/0.1.3.md`.
3. **Done (2026-12-05): 0.1.3 released**, on npm as
   [`@ad-hal/cli`](https://www.npmjs.com/package/@ad-hal/cli) and
   [`@ad-hal/engine`](https://www.npmjs.com/package/@ad-hal/engine).
4. **Done (2026-12-22): LAN discovery.** Its design, constraints, gates, and trial
   pass criteria are in [`LAN-DISCOVERY.md`](LAN-DISCOVERY.md), accepted
   on 2026-12-07, and its threat model is THREAT-MODEL §9. Built on
   2026-12-08 in the engine and both CLIs, with its six gates holding on
   one machine (LAN-DISCOVERY §6). T1, no internet, passed: 40 of 40
   over one Wi-Fi network (2026-12-10), and 6 of 6 over one cable on
   IPv4 link-local addresses (2026-12-20), so IPv6 is not needed now
   (LAN-DISCOVERY §8). T2, internet up, passed: 40 of 40 over the LAN,
   connect median 0.5 s (2026-12-21), against 4.3 s and 12.5 s for T4's
   `--no-lan` drops on the same networks, whose captures saw no packet to
   the group (2026-12-21). T3, isolated networks with a relay, passed
   the same day: the relay paired all 40 drops, and LAN discovery
   neither helped nor delayed. Its macOS → Linux transfers were lost
   mid-file in 13 of 20, as often as in a `--no-lan` control, which is
   RELAY-HOSTS §5's open problem, not LAN discovery's. The one gap §6
   named, whether its gate tests can run on CI, closed on 2026-12-22:
   CI's macOS and Linux runners ran every one, and all passed. What is
   left in LAN-DISCOVERY §8 is open questions, none of which blocks a
   release. Decided on 2026-12-07: on by default, in
   parallel with the DHT, with `--no-lan`; Adhal's own UDP multicast
   beacon rather than mDNS; specified additively and versioned on its
   own, so `v2-final` stands.
5. **Done: 0.2.0**, the first release with LAN discovery. A minor
   version, not a patch, because LAN discovery is on by default and
   shows each drop to the local network (decided 2026-12-22). Its notes
   are `docs/releases/0.2.0.md`.
6. **Done: 0.2.1**, the first release that supports Windows. Its notes
   are `docs/releases/0.2.1.md`.
7. **Done: 0.2.2**, a fix for how a cancel mid-transfer is reported. Its
   notes are `docs/releases/0.2.2.md`.
8. **Done: 0.2.3**, the engine under Bare, which the desktop app's worker
   needs. Its notes are `docs/releases/0.2.3.md`. What was run, and what
   is still open, is in [`ARCHITECTURE.md`](ARCHITECTURE.md), Under Bare.
9. **Done: 0.2.4**, two fixes found while building the desktop app: large
   files can be sent under Bare, and a sender notices a receiver that leaves
   before the offer. Its notes are `docs/releases/0.2.4.md`.
10. **Now: 0.2.5**, the word list as an entry point of its own, so an app
    can check a code as it is typed. Its notes are
    `docs/releases/0.2.5.md`. Beside it, the macOS and Linux desktop app,
    macOS first, in a repository of its own.

Adhal still depends on none of this: `--relay` takes any blind-relay
key (§3).

---

## Verification standard

Applies to this roadmap and to anything built from it.

1. `pnpm test` green. `pnpm test:fast` for iteration.
2. `pnpm typecheck` (`tsc --noEmit`) — the repo is JSDoc-typechecked.
3. **Probe, do not infer.** Every security claim in Stage 0 was checked by
   running code against the shipping path. Three defects were found that
   reading had missed, and one claim in the review that prompted the work
   turned out to be false. A finding nobody executed is a hypothesis.
4. `file <src>` must report text for every source file, and `grep` must
   find what is in them.
5. Real two-machine drop on the public DHT (macOS ↔ Linux) before calling
   a transport change safe.
