# Adhal wire protocol, v2

This is the specification of the protocol Adhal speaks: how a drop code
becomes a topic and a PAKE password (§2), the handshake (§3), the message
set and its state machine (§4), the sealed framing (§5), the attempt cap
(§6), and resume (§7). §8 records the decisions behind them, each with the
evidence that settled it. §9 describes v1, which is historical. §10 is the
error vocabulary, §11 the conformance material, §12 what v2 claims and
does not, and §13 how this text has changed.

**Status.** v2 is implemented in full in `engine/src/`, and every frame
after the handshake is sealed. It is frozen: this text is tagged
`v2-final` (W17, [`IMPLEMENTATION-PLAN.md`](IMPLEMENTATION-PLAN.md)). A
change to the wire from here on is v3.

A published specification with test vectors and a conformance suite is
what lets a second implementation exist, and that is what this document
is for.

Numbering: **D1-D7** are data-path steps, **W1-Wn** are work items. No
bare "item N" — that collision has already produced one documented error.

---

## 1. What v2 changed from v1, and why at once

v2 changes the code format, the handshake, the framing, and the message
set, all together. Three separate breaks would be three "redeploy both
machines" events; this is one.

Before the first release, with no outside users, a wire break costs a
`git pull` on two machines. After it, a break costs compatibility code
forever. So every change below was taken together, while it was cheap.

What forced the break:

| Change | Why it could not wait |
| --- | --- |
| Split code into nameplate + secret | v1's topic committed to the whole code, so codes were grindable offline. Fixing it changed what a code *is*. |
| PAKE replaces the HMAC proof | Different messages, different sizes. |
| AEAD channel keyed by the PAKE transcript | Security stops depending on which transport carried the bytes — the precondition for a relay and for browsers. |
| `size: null` + `END{sha256}` | Streaming (`tar c dir \| ad-hal-send <code> -`) cannot be expressed in a manifest that requires a length. Omitting it would have cost a *third* break. |
| `ACCEPT{resumeFrom}` / `CHECKPOINT` | Resume needs a durable offset. |
| `PREFIX{sha256}` | A prefix has to be checked before it is resumed, not after the whole remainder has been sent (§7.5). |

---

## 2. The code

```
code   = nameplate(2 words) + secret(3 words)        5 words total
         ~25.8 bits           ~38.8 bits
topic  = BLAKE2b-256(lv_cat("adhal-v2:topic", nameplate))   public, findable
secret -> PAKE                                     never hashed into anything public
```

`lv_cat` is the CPace draft's length-prefixed concatenation, the same one
§3.2 uses for every CPace input: each field is preceded by its length as
an unsigned LEB128 integer. For the nameplate `acid-acorn` the hashed bytes
are `0e "adhal-v2:topic" 0a "acid-acorn"`. The nameplate is its canonical
form (lowercase, hyphen-separated) in UTF-8.

Words come from the vendored EFF large wordlist: 7772 words of 3-9
letters, which is the published list of 7776 with its four hyphenated
entries (`drop-down`, `felt-tip`, `t-shirt`, `yo-yo`) removed, because `-` is
the word separator. That is log2(7772) ≈ 12.92 bits per word. Word order
is the source file's. See
[`history/ENGINEERING-LOG.md`](history/ENGINEERING-LOG.md#the-drop-code-d1)
for why this list and not BIP39.

Against the attempt cap (§6), 100 counted guesses give a guesser at most
100 / 7772³ ≈ 2.1 × 10⁻¹⁰ of taking one drop. A 50% chance that two live
drops share a nameplate (about 1.18 × √N for N possible nameplates) needs
about 9,150 of them at once.

The nameplate is a **rendezvous label**, not a secret. It is public the
moment the receiver announces. The secret is the only secret, and it never
appears in any value an observer can obtain — so there is no offline
grinding target. Guessing the secret requires a live protocol run against
a peer that is counting (§6).

**The code is shorter than v1's six words and stronger**, because its
entropy no longer has to defend a public hash.

Canonical form is lowercase, hyphen-separated, nameplate first:

```
ADHAL2:ACID-ACORN-ACRE-ACTS-AFAR     <- QR payload, uppercase (alphanumeric mode)
acid-acorn-acre-acts-afar            <- shown to a human
^^^^^^^^^^ nameplate   ^^^^^^^^^^^^^ secret
```

Input normalization is unchanged from v1: case, and any run of `-`, `_`,
`.`, or whitespace, collapse to one canonical form before anything derives
from it.

---

## 3. The handshake

### 3.1 It fits the existing three-message slot, and that is load-bearing

Hyperswarm produces **two** connections per pair (both sides join with
`server: true, client: true`) and destroys one with `ERR_DUPLICATE`. The
tie-break is `existingIsOutdated = rawBytesRead > 0 && rawBytesWritten > 0`
— so a connection that has written but not yet read does not count as
established and is eligible to be destroyed mid-handshake.

v1's code proof was designed carefully not to move either side's first
read or first write. **v2 must not move them either.** CPace is a
one-round-trip simultaneous PAKE, so it drops into the same shape:

```
R -> S   HELLO   { version, caps, sid, Ya }   receiver still writes first
S -> R   REPLY   { Yb, confirmS }             sender still reads first, writes on answering
R -> S   CONFIRM { confirmR }
```

Same three messages, same first-read and first-write points, so **no new
duplicate-resolution risk**. The third message is sent only after both
sides are already established.

The same tie-break works against a connection that *is* established,
once a later one arrives: Hyperswarm then destroys the established one
and keeps the newcomer, on the theory that the peer is reconnecting. A
drop never moves to a second connection, so that replacement would end
it (docs/trials/20261126T0056Z, run B trial 16: a relay retry already in
flight arrived 0.2 s after pairing). So the engine holds a connection
against a newcomer from the same peer key from the moment the peer can
pair on it: the sender from writing REPLY, the receiver from writing
CONFIRM. Before that nothing is held, and a dead connection can still be
replaced by a live redial (`engine/src/swarm.js`, `keepHeldConnections`).

And it works against a connection that is up when the other is still
only a dial. When a server connection arrives while this side's own
dial to the same peer is still punching, Hyperswarm keeps one by key
order alone, so for half of all drops it destroys the connection that is
up in favor of a dial that may never connect. On real networks that is
the relayed connection, on the side without `--relay`
(docs/trials/20261128T0101Z). So the engine holds such a connection back
until the dial settles. If the dial opens, the waiting connection is
closed as Hyperswarm would have closed it, and both sides agree as
before. If the dial fails, the waiting connection is kept
(`engine/src/swarm.js`, `waitForOwnPunch`).

**The wire layout.** `CONFIRM` is fixed-size. `HELLO` and `REPLY` carry a
variable-length capability set, so each has a 2-byte big-endian length
prefix, and a reader takes the prefix before the body:

```
HELLO   = [2-byte BE len][version 1][sid 16][Ya 32][caps_r ...]   R -> S
REPLY   = [2-byte BE len][Yb 32][confirmS 32][caps_s ...]         S -> R
CONFIRM = [confirmR 32]                                           R -> S
```

`version` is `0x02`. Each `caps` field is capped at 128 bytes, so a HELLO
body is 49–177 bytes and a REPLY body 64–192, and a length outside that is
refused before any of the body is buffered. `REPLY` carries `caps_s`
because the receiver needs it: `ADb` is inside the transcript that keys
`confirmS` (§3.2). Its length cannot affect the tie-break above, which
turns on *whether* bytes have moved, never on how many
(`hyperswarm/index.js`, `_handleServerConnection`).

### 3.2 Parameter mapping, transcript, and downgrade resistance

The suite is **CPACE-X25519-SHA512** (`CPace255`), per §8.1. The
composition lives in `engine/src/cpace.js` and is checked against the
CFRG vectors by `cli/test/cpace-vectors.test.js`. What follows is the
part that is *not* in the draft: which Adhal value goes into which CPace
input. It is the only genuinely novel piece of v2's handshake, so it is
specified here in full and its weak points are named rather than left
for a reader to find.

```
PRS = the 3-word secret, canonical form, UTF-8       e.g. "acre-acts-afar"
CI  = lv_cat("adhal-v2", nameplate)                   binds the nameplate into the generator
sid = 16 CSPRNG bytes, chosen by the receiver, sent in HELLO
ADa = lv_cat(version, caps_r)                        receiver = CPace initiator (A)
ADb = lv_cat(version, caps_s)                        sender   = CPace responder (B)

g            = calculate_generator(PRS, CI, sid)
Ya           = X25519(ya, g)       ya fresh per connection, never reused
Yb           = X25519(yb, g)       yb likewise
K            = scalar_mult_vfy(...)                  aborts on the neutral element
transcript   = transcript_ir(Ya, ADa, Yb, ADb)
ISK          = SHA-512( lv_cat("CPace255_ISK", sid, K) || transcript )

mac_key  = HKDF-SHA256(ISK, salt=sid, info="adhal-v2:mac", 32)
confirmS = HMAC-SHA256(mac_key, "adhal-v2:confirm-s" || transcript)
confirmR = HMAC-SHA256(mac_key, "adhal-v2:confirm-r" || transcript)
k_r2s    = HKDF-SHA256(ISK, salt=sid, info="adhal-v2:r2s", 32)
k_s2r    = HKDF-SHA256(ISK, salt=sid, info="adhal-v2:s2r", 32)
```

`lv_cat` is the draft's LEB128 length-prefixed concatenation. Every
composite input uses it, so no two distinct parameter sets can produce
the same hash input by shifting bytes across a field boundary.

**`transcript_ir`, not `transcript_oc`**, because message ordering here
**is** enforced: the receiver always writes first, and §3.1 explains why
that cannot change. The draft permits `_ir` exactly under that condition.
If the write order ever became negotiable, this would have to become
`_oc` in the same change.

#### What this mapping gets right

`version` and `caps` sit in `ADa`/`ADb`, which are inside
`transcript_ir`, which is hashed into `ISK`, which keys both
confirmations. An attacker who strips a capability or forces an older
version makes the two sides derive different keys, and both confirmations
fail. Note the honest scope of that: it is **detection, not prevention**.
The handshake aborts; it does not silently fall back. That is the correct
outcome, and it is the only one available to a one-round-trip PAKE.

Domain tags `-s`/`-r` stop one direction's confirmation being replayed as
the other's. This is the same defense v1 used
(`ROLE_TAGS` in `engine/src/proof.js`) and it is why MACing the *whole*
transcript from both sides — rather than the draft §9.4 suggestion that
each party MAC only its own message — does not open a reflection hole:
the two confirmations are computed over the same bytes under the same
key, but with different prefixes, so neither can stand in for the other.

#### Four things an implementation must get right, or it is wrong

1. **`ya` and `yb` are per *connection*, never per drop.** Draft §9.9
   makes scalar reuse a MUST NOT, and this engine is unusually exposed to
   it: Hyperswarm hands a receiver several candidate peers per drop and
   *two* connections per peer (§3.1). Caching one `Ya` across them to
   save 2 ms would be exactly the reuse the draft forbids. The same
   applies to `sid`.

2. **`caps` needs a byte-exact canonical encoding**, fixed by this spec
   and not left to a serializer. Two implementations that order the same
   capability set differently will derive different keys and fail every
   handshake — and the failure is indistinguishable from an attack, which
   is the worst way for an interoperability bug to present.

3. **Each side binds what it sent and what it received.** Whatever
   capability set a party acts on must be a pure function of `caps_r` and
   `caps_s` as they appear in the transcript. A party that negotiates
   down based on a received value while MACing the original has
   reintroduced the downgrade the transcript exists to prevent.

4. **`PRS` is the secret's canonical form**, lowercase and
   hyphen-separated exactly as §2 defines it and as `engine/src/code.js`
   already produces — `"acre-acts-afar"`, not `"acreactsafar"` and not
   the QR payload's uppercase. The nameplate is *not* in `PRS`; it is in
   `CI`.

#### The weak point: `sid` is chosen by one party

This is the part of the mapping that departs from the draft's advice, so
it is stated plainly rather than buried.

Draft §9.9 recommends that `sid` be "concatenation of ephemeral random
strings contributed by both parties", and §9.11's quantum-resistance
argument is specifically about a **pre-established** `sid`. A
receiver-chosen `sid` is neither.

**Why it is chosen anyway:** `g` depends on `sid`, and the receiver must
compute `g` before it can send `Ya`. A jointly contributed `sid`
therefore costs an extra round trip — the receiver could not write first,
which §3.1 shows is load-bearing for Hyperswarm's duplicate tie-break.
The choice is between a two-party `sid` and the message shape, and the
message shape wins.

**What it does and does not cost.** An attacker posing as the receiver
still verifies exactly **one** password candidate per run: to test a
guess it needs `CDH(g_guess, Yb)`, and choosing `sid` does not give it
that. So the quantity the attempt cap (§6) defends — guesses per run — is
unchanged. What a chosen, reusable `sid` does buy is (a) escaping the UC
proof's premise that session ids are unique, and (b) amortizing the
generator derivation across many attack sessions, which is a constant
factor on work that was never the bottleneck.

**Two mitigations, both cheap, both required:**

- The **sender** remembers the `sid` values it has seen for a nameplate
  and treats a repeat as a failed attempt — countable under §6 rather
  than merely odd. This turns `sid` reuse from invisible into expensive.
- The **receiver** samples `sid` from a CSPRNG per connection, as above.

#### Deviations from the draft, named

So that a second implementation does not assume the draft's text where
this spec differs:

- `mac_key` is `HKDF-SHA256(ISK, salt=sid, info="adhal-v2:mac", 32)`, not
  the draft §9.4 suggestion `H.hash("CPaceMac" || sid || ISK)`. Draft
  §9.4 offers its formula as "one suitable option"; HKDF is used here
  because the same construction already produces `k_r2s`/`k_s2r` and one
  KDF is one thing to get right.
- Both confirmations cover the full transcript with role tags, rather
  than each party covering its own message (draft §9.4). See above for
  why this is reflection-safe.

### 3.3 Channel binding moves to the PAKE transcript

v1 bound its proof to the Noise session's public keys
(`bind = both peers' Noise public keys, ordered by role`). That was correct
for v1 and is wrong for v2, for one reason: it makes the engine's security
depend on which transport carried the bytes. A relayed connection, or a
browser one, would have different or absent Noise keys and the binding
would have to be reinvented per transport.

Binding to the PAKE transcript instead means:

- relay-safe — the relay is a pipe and cannot be a party
- browser-possible, later, without redesigning authentication
- one property to reason about, not one per transport

Noise remains, underneath, and is still valuable. It just stops being
load-bearing for authentication.

### 3.4 The AEAD channel

The ISK derives directional keys:

```
k_r2s = HKDF-SHA256(ISK, salt=sid, info="adhal-v2:r2s", 32)
k_s2r = HKDF-SHA256(ISK, salt=sid, info="adhal-v2:s2r", 32)
```

The full derivation, including `mac_key`, is in §3.2; it is repeated here
only for the reader who arrives at the channel first.

Separate keys per direction, nonces counting from zero and never reused
within a drop. Every frame after the handshake is sealed, and its length
prefix is bound into the tag as associated data. The length stays outside
the ciphertext so the decoder can still bound a frame before buffering it
(§5).

The nonce is 12 bytes: four zero bytes, then the direction's frame counter
as an 8-byte big-endian integer. Each direction's counter starts at 0 for
the first frame sealed under that direction's key, advances by one per
frame, and is never reset or shared. A connection that re-runs the
handshake gets new keys and new counters; nothing carries across.

---

## 4. Message set

Inside the AEAD channel:

```
0x00 reserved (desync sentinel, kept from v1)
0x01 MANIFEST   {v, name, size|null, sha256|null, blockSize}
0x02 CHUNK      raw bytes
0x03 CANCEL     {reason}
0x04 ACCEPT     {resumeFrom}         accept step AND resume, one message
0x05 DECLINE    {reason, code}       R->S answer to an offer (§4.0); either side, first frame only, for ERR_DROP_TAKEN
0x06 CHECKPOINT {offset}             R->S, periodic, post-fsync
0x07 RESULT     {ok, sha256} | {error}
0x08 END        {sha256}             streaming trailer, when size was null
0x09 PREFIX     {sha256}             S->R, the sender's digest of the prefix ACCEPT proposed (§7.5)
```

`0x00` stays reserved and always invalid: a stream read out of phase most
often presents as a length header taken from the middle of a payload, and
zero bytes are what padding and lengths are full of. Reserving it makes
desync fail loudly on the first frame rather than surface later as a hash
mismatch.

### 4.0 The manifest, and the offer it makes

```
{ "v": 2, "name": "report.pdf", "size": 1048576,
  "sha256": "<64 lowercase hex>", "blockSize": 65536 }
```

| Field | Meaning |
| --- | --- |
| `v` | `2`. Checked first, so a v1 manifest is refused on its version and not on its unfamiliar fields. |
| `name` | What the sender calls the file. The receiver decides what it writes (`safeOutputName`), and may differ. |
| `size` | Bytes, a non-negative safe integer; `null` for a stream (§4.3). Absent is malformed, not a stream. |
| `sha256` | Lowercase hex digest of the whole file; `null` exactly when `size` is. |
| `blockSize` | The largest CHUNK the sender will send, `1..maxChunk` (§5). Enforced: a larger chunk is `ERR_PROTOCOL`. |

The field set is **closed**. A field outside it is refused
(`ERR_MANIFEST_INVALID`, naming the field), not ignored, because a
manifest field is forever: a new one is a new `v`. `size` and `sha256`
are both declared or both `null`, the two shapes §4.3 defines. A length
without a digest would be a stream that lied about being one.

There is no `mode` field and no `caps` field. A file's kind, permissions,
or directory structure are not the protocol's to carry: directories
travel as a stream (§4.3), and the protocol moves one named sequence of
bytes without interpreting it. What a transfer may use is decided by the
capabilities in the handshake transcript (§3.2), never by anything the
manifest says about itself. §13 records why both fields were removed.

**The offer.** A MANIFEST is an offer, and the receiver answers it before
any file byte moves:

```
S -> R   MANIFEST
R -> S   ACCEPT{resumeFrom} | DECLINE{reason}
S -> R   CHUNK ...              only after ACCEPT, from resumeFrom
R -> S   RESULT
```

An `ACCEPT{resumeFrom > 0}` is a proposal, not yet the answer. The
sender proves its prefix and the receiver answers again (§7.5):

```
S -> R   MANIFEST
R -> S   ACCEPT{n}                  n > 0: a proposal
S -> R   PREFIX{sha256}             SHA-256 of the sender's first n bytes
R -> S   ACCEPT{n | 0} | DECLINE    the answer: n on a match, 0 after discarding
S -> R   CHUNK ...                  from the answer
R -> S   RESULT
```

Between MANIFEST and the answer the sender may send only CANCEL. Anything
else, including a CHUNK or a second MANIFEST, is `ERR_PROTOCOL`. The
receiver answers in a fixed order, cheapest first: validate the manifest
and the name, ask the local policy (a person at an accept screen, a
script), check free space, open the partial, then ACCEPT. So a declined
offer creates nothing on disk, and an ACCEPT means the file is already
open. Every refusal on that path goes to the sender as DECLINE, and the
sender fails with `ERR_DECLINED`. Before the gate the receiver's only
refusal was to hang up after the upload had started, and the sender saw
exactly what a dead hole punch looks like.

**DECLINE carries a code beside its reason.** §10 forbids matching on
prose, so a refusal that software should act on needs one: retry after
freeing space, rename, or give up. `code` is what the receiver declined
with:

| `code` | The receiver declined because |
| --- | --- |
| `ERR_MANIFEST_INVALID` | a manifest field failed validation, including `size: null` without `stream` negotiated |
| `ERR_UNSAFE_NAME` | the name is not one it will write |
| `ERR_NO_SPACE` | the declared size does not fit |
| `ERR_EXISTS` | no partial could be opened without destroying a file |
| `ERR_DECLINED` | a person or policy said no |
| `ERR_RECEIVER_FAILED` | a local fault; the reason names its errno, the code does not |
| `ERR_DROP_TAKEN` | not a refusal of this offer: the drop is already paired with someone else (below) |

A sender accepts any `code` matching `^ERR_[A-Z0-9_]{1,48}$`, not only
these, so a later receiver's new code reaches automation intact. Anything
else, or no code, decodes as none, and the decline is honored regardless.
The sender's own error stays `ERR_DECLINED`, since §10's codes say how
*that* side's drop ended. The receiver's code is `.declineCode`.

A DECLINE or RESULT reason travels to a peer whose only credential is the
code. It carries a protocol error's own sentence, or for a local fault
only the error's code (`EACCES`), never its message: the message names
the receiver's paths, and with them its username. The free-space figure
is withheld for the same reason.

The receiver does not time the sender out while its own policy decides,
since that is not the peer stalling. The sender bounds the wait instead
(`ACCEPT_TIMEOUT_MS`, 5 minutes, sized for a person deciding).

**A drop that is already taken.** The code is a bearer capability: anyone
who holds it can complete the handshake, and "first handshake wins". So a
second party with the code — a forwarded code, one read off a shared
screen, or someone racing the intended peer — must get an answer rather
than silence, and the side that paired must learn there was a race.

- After pairing, each side keeps answering candidates on the topic for as
  long as its transfer runs. A late candidate runs the full handshake of
  §3, with fresh scalars, the same per-candidate deadline, the same
  backoff, and the same `sid` check.
- A late candidate that confirms is sent exactly one frame, as the first
  sealed frame after CONFIRM, and the connection is closed:

  ```
  R -> S   HELLO        S -> R   REPLY        R -> S   CONFIRM
  X -> Y   DECLINE{reason, code: "ERR_DROP_TAKEN"}      X is the side that had paired
  ```

  A receiver sends it before any MANIFEST has arrived; a sender sends it
  in place of a MANIFEST. Only a peer that proved the secret ever learns
  the drop was taken.
- A late candidate that fails confirmation counts toward the attempt cap
  (§6) exactly as it would have before pairing. If the cap is exhausted,
  answering stops; the transfer already under way is not affected.
- The side that receives `DECLINE{ERR_DROP_TAKEN}` fails with
  `ERR_DROP_TAKEN` (§10), having transferred nothing.
- It is valid only as the first frame. `ERR_DROP_TAKEN` after a receiver
  has answered the offer, or any other DECLINE from a sender, is
  `ERR_PROTOCOL`.
- A second connection from the peer already paired with is transport
  duplicate handling, not a candidate, and is not answered.

Both humans are told: the side that paired reports that another peer
holding the code tried to connect, and the side that lost reports that
the code was used by someone else. Either way, one of the two peers was
not the one intended, and only the people involved can say which.

### 4.1 Why there is no per-chunk ACK

An earlier plan described resume as "ack by index". That is the wrong
primitive. UDX under Noise is **already reliable and ordered** — a
per-chunk acknowledgment re-implements a guarantee the transport gives
for free, and costs a round trip per chunk to do it.

What resume actually needs is a **durable offset**: how much is safely on
disk. That is `CHECKPOINT{offset}`, sent periodically by the receiver
*after* the bytes are fsynced, not per chunk. Periodic because the cost is
an fsync, and the right frequency is a tuning decision, not a protocol one.

### 4.2 RESULT, and making the hash claim true

`RESULT` carries the receiver's computed digest back to the sender. Until
now the sender printed its own hash and the receiver printed its own, and
"both sides show the same hash" was something a human checked by eye
across two terminals. `RESULT` makes it an assertion the protocol makes.

It is also what makes the sender's "done" mean delivered. The receiver
sends it after the file is verified **and published**, so `{ok}` means
the file is on disk under its name, and `{error}` for a digest mismatch
or a publish that failed. The sender succeeds only on `{ok}` carrying the
digest it sent. A close, a timeout, or an unparseable `RESULT` after the
last byte is a failure whose outcome on the receiver is unknown, never a
success. A `RESULT` before the last byte is a protocol error.

Measured, not assumed: before `RESULT`, the sender treated hand-off as
done and destroyed the connection after a 5s close wait. Across 100
trials from a firewalled Comcast sender to a Starlink receiver, the
sender scored 100/100 and the receiver 94. All six failures were trials
where that wait ran out with 0.3–4.2 MB still undelivered.

### 4.3 `size: null` and END — not optional

Streaming is what lets a directory, or the output of any command, be
sent without being written to disk first:

```
tar c dir | ad-hal-send <code> - --name=dir.tar --code-on-argv
ad-hal-receive                      # writes dir.tar once END's digest matches
```

(The code goes on the command line here only because stdin carries the
stream; see the CLI's `--help`.)

A manifest that requires a length cannot express it. So `size` may be
`null`, `sha256` may be `null`, and the sender closes with
`END{sha256}` carrying the digest it computed as it streamed.

The receiver's verification changes shape accordingly: with a declared
size and hash it checks both; with neither it checks the `END` digest
against what it computed. A receiver must not treat a missing `sha256` as
"no verification" — it means "the digest arrives at the end".

**The rules a second implementation has to match.** (In this
implementation, `sendStream` in `engine/src/transfer.js` is `sendFile`
with a different source, sharing one state machine.)

- **Gated by the handshake, not the manifest.** A sender offers
  `size: null` only if `stream` is in the negotiated capability set (§3.2),
  and a receiver declines one otherwise. Both check the transcript's
  result, per trap #3. This is the first place a capability token changes
  behavior.
- **`END` is valid only on a stream, and only after ACCEPT.** On a
  transfer that declared its size it is `ERR_PROTOCOL`: the manifest
  already made that claim, and a second one could only disagree with it.
  An END whose `sha256` is not lowercase hex is `ERR_PROTOCOL`, never
  "unverified".
- **The sender enters the RESULT phase before writing END** (and, for a
  file, before writing the last chunk). A receiver may answer the instant
  the final frame arrives. A transport that delivers synchronously would
  otherwise hand RESULT to a sender that still thinks it is sending, and
  it would refuse the verdict as early.
- **Chunks respect `blockSize`.** A pipe yields whatever its producer
  wrote, so the sender splits to the declared size.
- **Nothing is read from the source before ACCEPT**, so a declined stream
  leaves its producer untouched.
- **The receiver's size limit applies as bytes arrive**, since there is
  no declared size to check up front, and neither is free space. A stream
  that passes the limit is stopped with `CANCEL{reason}`: the sender
  promised no length and is not at fault, so it hears why rather than
  seeing a hang-up. Locally this is `ERR_SIZE_MISMATCH` with `.limit`.
- The receiver still writes a `.part` and publishes only after END's
  digest matches. A receiver that wrote the stream to stdout, for
  `… | tar x`, could not keep that property, because its consumer would
  see bytes before the digest arrived. That output contract is W13's, and
  not specified here: see [`CLI-CONTRACT.md`](CLI-CONTRACT.md) §2.

### 4.4 The state machine (W15d)

Both roles, every state, and what each state accepts. Anything a state
does not accept is refused as shown, and the refusal ends the drop.
`cli/test/state-machine.test.js` sends every message type in every
transfer state below against the real implementation, and fails if a
state or a message has no cell, so a gap in this section is a missing row
rather than a missing thought.

**The handshake, per candidate.** A failure here discards the candidate,
not the drop (§3.1): the side stays joined and waits for the next one.
Only the refusals marked **counted** move the attempt cap (§6).

| Role | State | Entered when | Accepts | Refused, and whether it counts |
| --- | --- | --- | --- | --- |
| receiver | candidate | a connection is surfaced | nothing; writes HELLO, after the §6 backoff | — |
| receiver | awaiting REPLY | HELLO written | REPLY, body 64–192 bytes, canonical `caps_s` | a malformed or non-canonical REPLY: `ERR_PROTOCOL`, not counted. A REPLY whose `confirmS` fails: `ERR_PAKE_CONFIRMATION`, **counted** |
| sender | awaiting HELLO | a connection is surfaced | HELLO, body 49–177 bytes, version `0x02`, canonical `caps_r`, a `sid` not seen on this nameplate | a malformed HELLO or another version: `ERR_PROTOCOL`, not counted. A `sid` already seen: `ERR_SID_REUSED`, **counted** |
| sender | awaiting CONFIRM | an attempt reserved and REPLY written, after the backoff | CONFIRM, exactly 32 bytes | a CONFIRM that fails: `ERR_PAKE_CONFIRMATION`, **counted**. A close, a reset, or the deadline: `ERR_REPLY_UNANSWERED`, **counted** |

In every other state, a close, a reset, the per-candidate deadline
(`HANDSHAKE_TIMEOUT_MS`, 15 s plus any backoff), or a connection that never
receives a packet (`UNANSWERED_CONNECTION_MS`, 5 s; see
`engine/src/swarm.js`) discards the candidate and is **not** counted. A
sender whose failures and reservations already fill the cap drops a
candidate in awaiting HELLO without writing REPLY, uncounted (§6).

The receiver is paired once it has written CONFIRM; the sender once it
has verified it. A side that is paired keeps running these states for
late candidates, and one that reaches the paired point is sent
`DECLINE{ERR_DROP_TAKEN}` as its only sealed frame and closed (§4.0).
That is the drop-taken state: it has no inbound messages.

**The transfer.** After pairing, every frame is sealed (§3.4). A frame
that fails to authenticate is `ERR_PROTOCOL` in every state, and the
channel refuses everything after it. What a state accepts is decided by
the type of the frame that opened:

| Receiver state | Entered when | MANIFEST | CHUNK | CANCEL | ACCEPT | DECLINE | DECLINE `ERR_DROP_TAKEN` | CHECKPOINT | RESULT | END | PREFIX | `0x00` | `0x0a`+ |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| awaiting offer | CONFIRM written | **ok** | P | C | P | P | T | P | P | P | P | P | P |
| considering | MANIFEST received, not yet answered | P | P | C | P | P | P | P | P | P | P | P | P |
| prefix check | ACCEPT{n > 0} sent (§7.5) | P | P | C | P | P | P | P | P | P | **ok** | P | P |
| receiving | ACCEPT sent, size declared | P | **ok** | C | P | P | P | P | P | P | P | P | P |
| receiving a stream | ACCEPT sent, `size: null` | P | **ok** | C | P | P | P | P | P | **ok** | P | P | P |
| done | RESULT sent | — | — | — | — | — | — | — | — | — | — | — | — |

| Sender state | Entered when | MANIFEST | CHUNK | CANCEL | ACCEPT | DECLINE | DECLINE `ERR_DROP_TAKEN` | CHECKPOINT | RESULT | END | PREFIX | `0x00` | `0x0a`+ |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| offered | MANIFEST sent | P | P | C | **ok** | D | T | P | P | P | P | P | P |
| prefix sent | PREFIX sent (§7.5) | P | P | C | **ok** | D | P | P | P | P | P | P | P |
| sending | ACCEPT received | P | P | C | P | P | P | **ok**¹ | P | P | P | P | P |
| awaiting result | the last byte, or END, written | P | P | C | P | P | P | **ok**¹ | **ok** | P | P | P | P |
| done | RESULT received | — | — | — | — | — | — | — | — | — | — | — | — |

P is `ERR_PROTOCOL`, C is `ERR_CANCELLED_PEER`, D is `ERR_DECLINED`
(with the receiver's code as `.declineCode`), and T is `ERR_DROP_TAKEN`.
— means the side has settled and no longer reads: nothing that arrives
is acted on or answered. ¹ Only when `resume` was negotiated and the
transfer is not a stream; otherwise P.

An **ok** cell still checks its body, and a body that fails is refused in
that state:

- ACCEPT in *offered*: `resumeFrom` 0 moves to *sending*. A non-zero one
  moves to *prefix sent* only with `resume` negotiated, on a
  `PREFIX_BOUNDARY` multiple or the whole file, and not past the size;
  otherwise P, and always P for a stream. ACCEPT in *prefix sent*: the
  proposed offset or 0, and nothing else.
- MANIFEST in *awaiting offer*: every §4.0 check, then the local policy,
  free space, and the partial. A refusal is sent as DECLINE with its code
  and ends the drop with that code locally.
- CHUNK: no larger than `blockSize` (P), and never past the declared size
  (`ERR_SIZE_MISMATCH`) or, for a stream, the receiver's limit
  (`ERR_SIZE_MISMATCH` with `.limit`, and the sender is sent CANCEL).
- CHECKPOINT: never backwards and never past what has been sent (P).
- RESULT: `{error}` is `ERR_RECEIVER_FAILED`; `{ok}` with a digest other
  than the one sent is `ERR_HASH_MISMATCH`.
- END and the last CHUNK: a digest that does not match what arrived is
  `ERR_HASH_MISMATCH`, and the sender is told in `RESULT{error}`.

Timers, by state: the receiver waits `MANIFEST_TIMEOUT_MS` (30 s) in
*awaiting offer* and `PROGRESS_TIMEOUT_MS` (60 s) for any progress in
*prefix check* and while receiving, both `ERR_STALLED`. It sets none
while *considering*, since that wait is its own. The sender bounds the
answer to its offer and to its PREFIX with `ACCEPT_TIMEOUT_MS` (5 min)
and RESULT with `RESULT_TIMEOUT_MS` (2 min), both `ERR_STALLED`. A
close in any state before *done* is `ERR_CONNECTION`, and so is a
transport error such as a reset, which keeps its own error as `.cause`.
On the sender it carries `.phase`: `offer`, `prefix`, `send`, or
`result`, for the four sender states in order.

---

## 5. Framing

```
frame  = [4-byte BE length][sealed]
sealed = AEAD(k_dir, nonce, plaintext = [1-byte type][body],
                            aad       = [4-byte BE length])
```

`length` is the byte length of `sealed`: the type byte, the body, and the
16-byte authenticator. The same four bytes are written as the frame header
and passed as the AEAD's associated data.

The length prefix is outside the ciphertext so the decoder can reject an
absurd declared length before buffering toward it. A declared length is
four untrusted bytes; without a bound, a peer announcing `0xFFFFFFFF` makes
the decoder buffer toward 4 GB. A frame whose declared length exceeds the
cap is refused before any of it is buffered.

It is inside the tag so that no byte after the handshake is
unauthenticated. A receiver passes, as associated data, the header of the
frame it is opening — equivalently, the 4-byte big-endian encoding of the
length it just used to delimit that frame. A frame whose length was
rewritten therefore fails to authenticate, which is the same single event
as every other tampering case: the channel does not report which part was
altered.

**The frame budget must account for every term.** v1 got this wrong in a
way worth recording: `MAX_CHUNK_SIZE` and the frame cap were both stated
as `1024 * 1024`, but `encodeMessage` prefixes a one-byte type tag, so a
chunk of exactly the maximum *permitted* size produced a 1048577-byte
payload that the peer refused with `ERR_PROTOCOL`. The manifest validated;
the first chunk died. Latent only because both CLIs use the 64 KB default.

v2 keeps the rule as an equation rather than two constants, and names
every term so that the two different things called "tag" cannot be
confused for each other again:

```
sealed  = AEAD(k_dir, nonce, [1-byte type][body], aad = [4-byte BE length])
frame   = [4-byte BE length][sealed]

typeTagSize = 1        the message type byte, inside the seal
aeadTagSize = 16       ChaCha20-Poly1305's Poly1305 authenticator
nonce                  implicit, a per-direction counter; not on the wire

maxChunk = maxFrame - typeTagSize - aeadTagSize
         = maxFrame - 17
```

With `maxFrame = 1 MiB` that is **1048559** bytes. ChaCha20-Poly1305 is
a stream cipher, so the ciphertext is the same length as the plaintext
and the 16 bytes are the authenticator alone — there is no block
padding term.

No new dependency is needed for this: Node ships `chacha20-poly1305` in
`crypto.getCiphers()` with a 16-byte `authTagLength`, verified on the
Node 24 this was written against.

The implementation keeps v1's pattern — derived, never a second
literal. `maxChunkSize()` in `engine/src/channel.js` is the equation
above, and `MAX_CHUNK_SIZE` in `engine/src/transfer.js` is defined as
its value rather than restated, so the manifest's `chunkSize` bound and
the channel's seal bound cannot drift apart. `sendFile` refuses a
larger `chunkSize` before it opens the file. A chunk of exactly 1 MiB is
still refused, which `engine/scratch-cancel-latency.js` rediscovered by
trying it.

---

## 6. Attempt cap

Count **failed guesses only**. N = 100, exponential backoff. On
exhaustion, burn the drop, fail with `ERR_ATTEMPT_CAP` (§10), and tell the
human that someone was guessing.

A failed guess is one of three things:

- **A failed confirmation**, on either side: `ERR_PAKE_CONFIRMATION`.
- **A repeated `sid`** from a peer, on the sender: `ERR_SID_REUSED`. See
  §3.2, where that mitigation is why a receiver-chosen `sid` is acceptable.
- **A REPLY not answered by a valid CONFIRM**, on the sender:
  `ERR_REPLY_UNANSWERED`. REPLY carries `confirmS`, which lets whoever
  reads it test one guess offline, so a run that read REPLY and then hung
  up, went quiet, or was reset has guessed, whatever happened next
  (§12.5, step 4). The sender **reserves** an attempt before it writes
  REPLY and settles it when the run ends: released if a valid CONFIRM
  arrives, counted otherwise. If failures and reservations together
  already fill the cap, the candidate is dropped without a REPLY and is
  not counted, because it was sent nothing to test. Reserving first,
  rather than counting when a run ends, is what stops a crowd of guessers
  in flight together from all reading REPLY before the first is counted.
  Only settled failures feed the backoff.

The receiver has no equivalent of the third case, because it sends
nothing derived from `K` until `confirmS` has verified.

The count covers the whole drop, including candidates that arrive after
pairing (§4.0, "A drop that is already taken"): guessing does not become
free because a transfer is running. Exhausting the cap after pairing stops
answering late candidates and does not end the transfer.

**Never count dropped candidates.** Stale DHT announces routinely produce
dead candidates — measured in this repo, three were once enough to starve
every connection slot — and counting them would let the DHT's own garbage
burn a legitimate drop. A dead candidate never sends a well-formed HELLO,
so it never receives REPLY, and the third case above does not reach it.
Neither, in 20 drops on a local testnet, did Hyperswarm's duplicate
connection (§3.1): it was destroyed before HELLO every time.

This reverses v1's rule that an attacker must not be able to end a drop by
connecting and failing. Under v2 a nameplate-holder can, after 100 failed
guesses. Accepted deliberately: the alternative is unlimited guessing
against ~38.8 bits, and a denial of service is a better failure than a silent
compromise. See [`THREAT-MODEL.md`](THREAT-MODEL.md) §5.3.

---

## 7. Resume, and the traps in it

Resume is the feature most likely to be implemented wrongly, because the
obvious design is wrong in three separate ways, and two of them change the
manifest. §7.1 re-pairs rather than persisting a secret. §7.2 does not
trust the partial: it is re-hashed, and its prefix is proven by the sender
before any byte moves (§7.5). §7.3 says what the hash means. §7.4 gives
the rules a second implementation has to follow.

### 7.1 The secret must outlive the process

Resuming means re-authenticating, which means having the secret again. Two
options:

- **Persist a capability at rest.** Now there is a long-lived secret on
  disk, which contradicts the ephemeral-by-construction invariant
  ([`THREAT-MODEL.md`](THREAT-MODEL.md) §4) and creates something worth
  stealing.
- **Re-pair.** The human supplies the code again; the receiver matches the
  new drop to an existing partial by `sha256`/name/size.

**Prefer re-pairing.** It keeps the invariant, and the cost — retyping a
five-word code after a crash — is small and comprehensible.

### 7.2 A `.part` prefix cannot be trusted after a restart

The `.part` name is predictable by design, so anything that can write to
the output directory can plant or corrupt one. Nothing about a file on
disk proves it is the prefix of the file now being offered.

So a resumed transfer must either **re-hash the prefix** before trusting
it, or the manifest must carry **per-block hashes** so only the blocks
actually being skipped need checking. Re-hashing is simpler and costs one
read; block hashes are faster for very large files and change the manifest.

**Decided (W10): re-hash the `.part` prefix.** No per-block hashes.

The manifest therefore stays fixed-shape — no block-hash field, and
`blockSize` keeps its existing meaning of "how the sender chunks", not
"the unit of a hash tree". That is the consequence that mattered for the
freeze, and it is now settled.

Why re-hashing wins here:

- The cost is one sequential read of the prefix, against a transfer that
  is about to re-fetch the *remainder* over a network. For any resume
  worth doing, the local read is the cheaper half.
- Block hashes are a manifest field, and a manifest field is forever.
  Adding one to make resume faster would be paying a permanent format
  cost for an optimization nobody has measured a need for.
- A hash tree is also a second thing that can be wrong. The re-hash
  compares against the `sha256` the manifest already carries, so resume
  reuses the integrity check the protocol already has rather than
  introducing a parallel one.

The receiver re-hashes the prefix it holds and carries that hash state
forward, so the final digest covers the whole file without the prefix
being read twice. Re-hashing alone cannot say whether the prefix belongs
to this file — a whole-file digest vouches for no prefix — so the sender
proves its own prefix before any byte is sent (§7.5). A prefix that does
not match is discarded, and the transfer starts at zero on the same
connection. That is not an error to report to the human: a planted or
stale `.part` is exactly the case this defends against, and it is not the
human's doing. The final digest comparison stays, whatever the prefix
check said.

Note what this does **not** cover: `size: null` streaming transfers have
no declared `sha256` (§4.3), so there is nothing to re-hash a prefix
against. **Streaming transfers are not resumable**, and that falls out
of this decision rather than being a separate one.

### 7.3 The displayed hash is integrity, not authenticity

Worth stating in the spec because resume makes it more tempting to
misread: a matching SHA-256 proves the bytes arrived as the sender
described them. It proves nothing about whether the sender was honest
about what it was sending.

### 7.4 The rules a second implementation must follow

A second implementation needs these rules, not just the message shapes:

- **Resumable** means the handshake negotiated `resume` (§3.2) and the
  manifest declared a size. Both sides check the negotiated set. A sender
  refuses `ACCEPT{resumeFrom > 0}` without it, for a stream, past the
  offered size, or off §7.5's boundary. A receiver outside that case
  always answers `resumeFrom: 0`.
- **The partial is found by name**, `<name>.part` (the re-pairing of
  §7.1: a new code, the same file). Before its bytes are trusted as a
  prefix, it must pass three checks, each on the open descriptor:
  - opened `O_NOFOLLOW`, so a planted symlink is refused;
  - exactly one hard link, so a planted hard link to a file elsewhere on
    the volume, which *is* a regular file, is refused;
  - no longer than the offer.

  A partial that fails any of them is left alone, and a fresh one is
  opened beside it. One that passes is the primary partial even if it
  holds less than one boundary (§7.5): it is reused from zero and
  truncated, not left beside a `.part.1` that no later offer would look
  for.
- **Which failures keep a partial.** Only *interruptions*: the
  connection closed, the socket errored, or the sender went silent
  (`ERR_STALLED`). And only for a resumable transfer's primary
  `<name>.part`. A cancel from either side still discards, because a
  cancel means "I do not want this". So do a digest or size mismatch and
  a protocol error, because they make the bytes suspect. The receiver's
  error carries `.partial = {path, bytes}` when it kept one. A crash
  keeps its partial without any rule, since no cleanup runs.
- **Before the final ACCEPT, a reopened partial is never deleted or
  written.** It still belongs to the earlier attempt; the offer only
  opened it to re-hash. A cancel, a dropped connection, a stall, or a
  protocol error while the prefix is being hashed, or while the proposal
  waits for `PREFIX`, closes it and leaves it exactly as it was. The
  transfer adopts it only when it sends the final ACCEPT (§7.5), and
  truncates it to that offset first.
- **CHECKPOINT** (§8.3) is sent only on a resumable transfer. The offset
  is what the file descriptor has taken (`bytesWritten`), fsynced
  (`datasync`) before it is reported, never bytes still buffered in
  memory. It is skipped when nothing new was written. The sender refuses
  one without `resume` negotiated, one that moves backwards, and one past
  what it has sent. The sender surfaces it as `onCheckpoint`: delivery,
  where `onProgress` is only hand-off.

### 7.5 Checking a prefix before resuming

Without this, a wrong prefix would be caught only by the final digest.
The file would never be published wrong, but the whole remainder would be
sent first, the person would see a failure, and the retry would start
from zero. At the
~1 MB/s measured cross-ISP, a 4 GB file resumed at 2 GB on a wrong prefix
would spend about 35 minutes failing before a 70-minute retry. The realistic
cause is not an attacker. It is a stale partial from an interrupted send
of an older `report.pdf`, offered again as a newer file under the same
name.

**The exchange.** A proposal, a proof, and an answer, in lock-step, so no
file byte is ever in flight while a prefix is in question:

```
R -> S   ACCEPT{resumeFrom: n}      n > 0
S -> R   PREFIX{sha256}             SHA-256 of the sender's own bytes [0, n)
R -> S   ACCEPT{resumeFrom: n | 0}  or DECLINE
S -> R   CHUNK ...                  from the second ACCEPT's offset
```

An `ACCEPT{0}` is final at once and has no `PREFIX`, exactly as before.

**Why the sender proves and the receiver checks, and not the reverse.**
The obvious shape is `ACCEPT{resumeFrom, prefix}`: the receiver sends a
digest of its partial and the sender compares. That hands a digest of
the receiver's local file to a peer whose only credential is the code.
If the partial holds something private (a stale file of the same name),
the peer can test guesses of low-entropy content against it offline, as
many as it likes. Keying the digest as an HMAC from the session does
**not** fix this: both sides derive the same ISK (§3.2), so the peer
holds the key and can compute the HMAC of every guess too. The HMAC only
hides the digest from third parties, and the AEAD channel already does.

Reversed, the leak does not exist to mitigate. A digest of the sender's
file tells the receiver nothing it is not about to receive. No function
of the receiver's partial leaves the receiver, in any message. This is
also the direction the final digest already runs: the sender claims, the
receiver verifies, and there is still one verifier.

**Boundaries.** `n` is a multiple of `PREFIX_BOUNDARY` = 1 MiB
(1048576), or exactly the offered `size`. The receiver proposes the
largest boundary its partial reaches, or `size` if the partial is
complete, and re-hashes only that much. The sender refuses any other
proposal with `ERR_PROTOCOL`. The constant is fixed by this spec, not
negotiated, because both sides must agree on it without a round trip.

The reason for the rule is the sender's cost. Hashing `n` bytes on demand
is a read of up to the whole prefix (roughly 5–30 s for 9 GB on an SSD,
more on a spinning disk) while the receiver waits. The sender already
reads the whole file once, to compute the manifest's `sha256`, and on
that pass it records the digest at every boundary: `prefixes[k-1]` is
the SHA-256 of the first `k * 2^20` bytes. That costs 32 bytes per MiB,
256 KB at the 8 GiB default cap, and no second read. The digest for
`n = size` is the manifest's own `sha256`. The cost is at most 1 MiB less
resumed than the partial held, which is re-sent.

**The receiver's rules.**

- It compares its re-hashed prefix digest with `PREFIX.sha256` in
  constant time. The digest is not secret from the sender, but how long
  the check took should reveal nothing about the receiver's partial.
- **A match** answers `ACCEPT{n}`. **Anything else** answers `ACCEPT{0}`.
  Either way it first truncates the partial to the answered offset, on
  the descriptor that passed §7.4's checks and never by reopening the
  path, and resets its hash state for 0. No tail past the confirmed
  prefix, and no prefix that was not this file's, can then sit behind
  the bytes written next.
- A mismatch is **not an error and not reported to the person**. A stale
  or planted partial is not their doing.
- It may answer `DECLINE` instead, if adopting the partial fails (for
  example, the truncate fails). The offer is not answered until the
  second ACCEPT, so DECLINE is still the right message.
- While the proposal is outstanding, the only frames it accepts are
  `PREFIX` and `CANCEL`. Anything else is `ERR_PROTOCOL`. A sender that
  sends nothing is `ERR_STALLED` after the progress timeout. None of these
  touch the partial (§7.4). A `PREFIX` that was not asked for (before a
  proposal, after an `ACCEPT{0}`, a second one, or during the transfer)
  is `ERR_PROTOCOL`. So is one without a lowercase 64-hex `sha256`.

**The sender's rules.**

- After an `ACCEPT{n > 0}` that passes §7.4's checks, it sends exactly
  one `PREFIX` and reads nothing from the file.
- It accepts `ACCEPT{n}`, `ACCEPT{0}`, `DECLINE`, or `CANCEL` as the
  answer. An ACCEPT with any other offset would resume a prefix nobody
  checked, and is `ERR_PROTOCOL`. So is any other frame. It bounds the
  wait with the accept timeout.
- It enters the answer-awaiting state **before** writing `PREFIX`. A
  transport that delivers synchronously can hand the answer back inside
  the write.

**What this does not change.**

- **The final digest check stays mandatory.** `PREFIX` saves time and
  removes a user-visible failure. It adds no integrity. A file that
  changes on the sender between hashing and sending is still caught at
  the end, as is a prefix that matched and a remainder that did not.
- **What remains observable** is one bit per session: whether the
  receiver resumed or restarted tells the sender whether the receiver's
  partial matched the sender's bytes. It costs a full PAKE per guess,
  needs a partial under the same name, and was already observable before
  this section: `resumeFrom > 0` and a later `RESULT{error}` gave the
  same answer at a higher price. Rounding to a boundary also stops
  `resumeFrom` from revealing the partial's exact length.
- **A peer with the code can make the receiver discard a same-named
  partial** by answering with a wrong `PREFIX`. It already could, by
  offering different content under that name and letting the final
  digest fail. The partial is only ever discarded, never published.
- **No new capability.** This is what `resume` means, decided before any
  release. A peer without `PREFIX` cannot interoperate with resume, and
  there is no such peer.

---

## 8. Decisions, and the evidence that settled them

Each decision below was settled in W10, and carries the evidence that
settled it rather than the reasoning that motivated it, so that anyone
who wants to change one can argue with the evidence.

### 8.1 Which PAKE, and on what — **CPACE-X25519-SHA512 over `@noble/curves`**

**First, the correction that started this.** It was asserted that
"libsodium's ristretto primitives are already in your dependency tree via
`sodium-native`". That is **false**, and it is false in two ways:

- `sodium-native@5.1.0` exports **313 symbols and zero**
  `crypto_core_ristretto255_*` ones.
- It is not resolvable from `engine/` at all. It is a transitive
  dependency of `hypercore-crypto`, declared in no `package.json` here.

What it does expose, and what a decision could have rested on, is
ed25519 group arithmetic (`crypto_core_ed25519_from_uniform`,
`crypto_scalarmult_ed25519_noclamp`) and argon2id.

**The decision, and what settled it.** `@noble/curves@2.4.0` with
`@noble/hashes@2.4.0`:

| Evidence | Result |
| --- | --- |
| The 9 CFRG `CPACE-X25519-SHA512` vectors | all reproduce byte-for-byte |
| The 12 low-order / twist vectors | all reproduce; 7 abort, 5 return the stated values |
| `ua`, `ub` — bit #255 set | correct, so `decodeUCoordinate` is handled |
| Cost, p50, this machine | **2.08 ms per side** (generator + 2 scalar mults + SHA-512) |
| Generator derivation alone | 0.11 ms p50 |

`ua` and `ub` deserve the separate row. They are the *same field
elements* as `u3` and `u4` (because `2^255 ≡ 19 mod p`), yet `u3` and
`u4` must abort and `ua` and `ub` must not. That is only consistent if
an implementation masks bit #255 without reducing mod p — RFC 7748 to
the letter. Both natural mistakes, reducing and not masking, fail on
exactly these two inputs and nowhere else, which is why the draft ships
them and why `cli/test/cpace-vectors.test.js` asserts the relationship
and not just the two outputs.

The vectors are the deliverable, not this table. The rule "do not
hand-roll without external review" is met by composition: every field
and group operation comes from the audited library, and the only thing
`engine/src/cpace.js` does itself is put the draft's byte strings
together in the draft's order — which is precisely what a fixed
input/output vector can check.

**The one cost.** `@noble/curves@2.4.0` is ESM-only, and the
CommonJS-compatible `1.9.7` does not export the Elligator2 map at all.
Staying on 1.x would mean reaching into internals or hand-rolling the map,
the thing this decision exists to avoid, so an implementation in Node
needs one that can `require` an ES module. (This one requires Node ≥ 24
for a reason of its own; see [`SETUP.md`](SETUP.md).)

Also confirmed, so that neither forces a further dependency:

- Node ships `chacha20-poly1305` with a 16-byte tag — the v2 AEAD (§5)
  needs nothing new.
- `hypercore-crypto.hash` **is** BLAKE2b-256, checked against the known
  digest of `abc` — §2's topic derivation needs nothing new either.

`_map_to_curve_elligator2_curve25519` is marked experimental by noble
and may be renamed. Both dependencies are pinned to exact versions, and
the vector test is what catches a behavior change.

### 8.2 Protomux or raw stream — **keep the hand-rolled framing**

`protomux@3.12.0` **has no priority, preempt, or urgent path.** It
cork/uncork-batches and writes in order to a single stream. So a
`CANCEL` on a separate channel would queue behind already-written chunk
bytes *exactly* as it does today. It does not solve the problem this
section posed. Two further reasons, either of which would be sufficient:
under v2's AEAD channel it would double-frame, and it binds to a
`NoiseSecretStream`-shaped duplex — the transport dependency §3.3 exists
to remove.

The dependency has been removed from `engine/package.json`; it was never
imported by any source file.

**And the estimate this section was built on was wrong.** §8.2 used to
say a cancel is "delayed by roughly one chunk plus the high-water mark".
`engine/scratch-cancel-latency.js` measures it over a real loopback TCP
socket, at the 64 KB default and either side canceling:

Median latency, and bytes the peer moved *after* being told to stop
shown as a range over 15 trials — that quantity is set by kernel socket
buffers and varies run to run, which is itself part of the finding:

| chunk | sender cancels | receiver cancels |
| --- | --- | --- |
| 16 KiB | 1.7 ms, 16–32 KiB in flight | 0.3 ms, 16 KiB |
| **64 KiB** | **3.4 ms, 256–832 KiB** | **0.4 ms, 64 KiB** |
| 256 KiB | 5.1 ms, 768–2048 KiB | 0.8 ms, 256–512 KiB |
| 1048575 B | 8.4 ms, 2048–3072 KiB | 1.4 ms, 1024–3072 KiB |

"One chunk plus the high-water mark" would be 128 KiB at the default.
The receiver-cancels column beats that and is dead stable at **exactly
one chunk**. The sender-cancels column is **2–6.5× worse** than the
estimate, because `writableHighWaterMark` is 65536 and is *not* the
write-ahead depth: the kernel's send and receive buffers are, they are
an order of magnitude larger, and the framing layer cannot see them.
Estimating from the number Node happens to expose was the error, and no
framing change would have fixed it.

The two directions are also not the same thing, which the old wording
conflated. A sender's `CANCEL` is written into a stream it has already
filled, so it sits behind those bytes — genuine head-of-line blocking,
and the only one of the two a control channel could address. A
receiver's `CANCEL` travels upstream where nothing is queued and is read
promptly; what is delayed is the *effect*, and the bytes already in
flight arrive regardless. No multiplexer recovers those.

**The lever is write-ahead depth, and the measurement shows it.**
Quartering the chunk size from 64 KiB to 16 KiB cut sender-side
in-flight bytes by a factor of 16–26 and halved the latency. Changing
which framing layer carries the control message would have moved none of
these numbers, because every one of them is set below the framing layer.

Loopback has no propagation delay, so read every figure as a floor.

### 8.3 Checkpoint frequency — **every 5 seconds, not every N bytes**

`engine/scratch-fsync.js` measures `fsync` on the target filesystem
(APFS, `/System/Volumes/Data`), and the measurement **refutes the way
this section asked the question.**

fsync cost here is a device round trip, near-independent of how much was
written since the last one:

| bytes since last fsync | p50 | p90 | p99 |
| --- | --- | --- | --- |
| 1 MiB | 6.94 ms | 7.72 ms | 9.11 ms |
| 16 MiB | 14.34 ms | 17.34 ms | 18.00 ms |
| 64 MiB | 15.13 ms | 17.52 ms | 19.36 ms |
| 256 MiB | 19.36 ms | 61.62 ms | 82.05 ms |

64× the data costs about 2× the fsync. Transfer *time* per byte, by
contrast, varies by two orders of magnitude across the links this runs
over. So an interval measured in **bytes cannot have a stable cost** —
the same rule is nearly free on a slow link and ruinous on a fast one:

| interval | at disk speed | at 100 Mbit/s | at 10 Mbit/s |
| --- | --- | --- | --- |
| 1 MiB | 91.8% | 9.6% | 1.1% |
| 16 MiB | 50.9% | 0.97% | 0.10% |
| 64 MiB | 25.0% | 0.31% | 0.03% |

An interval measured in **seconds** has the opposite property, which is
the whole reason to prefer it:

| interval | at any link speed | work lost on a crash |
| --- | --- | --- |
| 1 s | 1.24% | 1 s of transfer |
| 2 s | 0.62% | 2 s |
| **5 s** | **0.25%** | **5 s** |
| 10 s | 0.13% | 10 s |

**The decision: `CHECKPOINT` every 5 seconds of elapsed transfer**, with
one guard — skip a checkpoint if nothing has been written since the last
one, so an idle or stalled transfer does not fsync on a timer. 0.25%
overhead and at most five seconds of lost work, and both of those hold
on a LAN and on a 10 Mbit/s uplink alike, which is the property a byte
interval cannot offer.

This is a receiver-local tuning decision, not a wire format one: the
interval can change without a protocol break. It is recorded here
because §4.1 promised a number and because the *unit* — seconds, not
bytes — is the part a second implementation should copy.

---

## 9. v1, historical

v1 shipped until W11, under the product's old name, and nothing in this
repository speaks it now. It is described only so that a v2
implementation can recognize a v1 peer and say so, rather than reporting
corruption.

```
code  = 6 words
topic = hash(code || app-salt)
key   = HKDF(code, "quay-drop-v1")

R -> S   READY || nonceR                              (1 + 32 bytes)
S -> R   HMAC(K, "s" || nonceR || bind) || nonceS     (32 + 32)
R -> S   HMAC(K, "r" || nonceS || bind)               (32)

bind = both Noise public keys, ordered by role

frame   = [4-byte BE length][payload]      max payload 1 MiB
payload = [1-byte type][body]              cleartext (Noise underneath)

0x00 reserved   0x01 MANIFEST   0x02 CHUNK   0x03 CANCEL
```

Manifest v1: `{v: 1, type: "manifest", name, size, chunkSize, sha256}`.

**Version-skew detection is kept.** A v1 sender's
first frame begins `0x7b` (`{`) if it predates the type tag, which is
reported by name — "redeploy both sides", not "unknown type 0x7b". A v2
implementation meeting a v1 peer should do the same: name the skew rather
than let it present as corruption.

---

## 10. Error codes

Machine-readable, and the thing anything automated should switch on. The
messages are free to be reworded; **nothing may match on them.** This is
not tidiness: the harness behind every reliability number in this repo once
classified failures by regex-matching error prose, which coupled the
project's own measurement instrument to its wording.

| Code | Meaning |
| --- | --- |
| `ABORT_ERR` (`name: AbortError`) | we canceled, locally |
| `ERR_CANCELLED_PEER` | they canceled, with their reason |
| `ERR_HASH_MISMATCH` | the bytes are wrong |
| `ERR_SIZE_MISMATCH` | more or fewer bytes than declared, or a stream past the receiver's limit (`.limit` set; §4.3) |
| `ERR_UNSAFE_NAME` | the name is not one we will write; `.detail` says why |
| `ERR_MANIFEST_INVALID` | a manifest field failed validation |
| `ERR_PROTOCOL` | unknown tag, oversize frame, out-of-order frame |
| `ERR_CONNECTION` | the socket closed before completion |
| `ERR_STALLED` | the peer proved the code and then stopped sending |
| `ERR_NO_SPACE` | the declared size does not fit |
| `ERR_EXISTS` | could not land the file without destroying another |
| `ERR_DECLINED` | the receiver refused the offer before any file byte moved (§4.0); on the sender `.peerReason` is its sentence and `.declineCode` its code; `.local` on the receiver |
| `ERR_NO_PEER` | join timed out having seen nobody |
| `ERR_NO_HANDSHAKE` | join timed out having seen peers that never confirmed |
| `ERR_ATTEMPT_CAP` | the drop was burned after N failed PAKE confirmations (§6) |
| `ERR_DROP_TAKEN` | this side proved the code, and its peer had already paired with someone else (§4.0); `.peerReason` is the peer's sentence |

`ERR_ATTEMPT_CAP` **is thrown as of W11** (`engine/src/attempts.js`). It
was deliberately absent from `engine/src/errors.js` until then: there was
nothing to count until there was a PAKE confirmation to fail, and a code
that nothing throws is a code nothing tests. The name matches §6's own
term ("attempt cap") and the `ERR_NO_PEER` / `ERR_NO_HANDSHAKE` shape.

Three further codes exist in the implementation and are **deliberately
not in this table**: `ERR_PAKE_CONFIRMATION`, `ERR_SID_REUSED`, and
`ERR_REPLY_UNANSWERED`. They say
why one *candidate* was discarded, not how a *drop* ended, and the
distinction is load-bearing — a receiver discards a failed candidate and
keeps waiting, exactly as it does for a dead punch. What the drop reports
is `ERR_NO_HANDSHAKE`, or `ERR_ATTEMPT_CAP` once enough of them have
accumulated. They exist so that `engine/src/swarm.js` can count the three
things §6 says to count and nothing else, and so
`engine/scratch-trials.js` can tally them without matching prose.

It is the one error in this table that means *someone was guessing*, and
the only one whose human-facing message should say so. Everything else
here is a fault; this one is a report.

---

## 11. Conformance (W12)

The spec is only worth what its test vectors are. The conformance
material is in `conformance/`, and [`CONFORMANCE.md`](CONFORMANCE.md) is
the guide to it for a second implementation: the vector files, the
harness, the adapter contract, and what passing means.

- **Test vectors**, as JSON in `conformance/vectors/`, each with its
  source and encoding stated in the file. `cpace.json` is the suite
  itself: the CFRG vectors, transcribed rather than computed. The
  Adhal-specific ones are `code.json` (a code to its nameplate, secret,
  topic, and QR payload) and `handshake.json` (a secret, nameplate, `sid`,
  scalars, and capabilities to the generator, both points, K, the
  transcript, the ISK, both confirmations, and both channel keys). They
  were generated by this implementation, so they pin it rather than prove
  it. Two things narrow that gap. `cli/test/handshake-vectors.test.js`
  recomputes each derivation independently. And `conformance/src/wire.js`,
  a second implementation of the wire format that shares no code with
  `engine/src`, reproduces `cpace.json`, `handshake.json`,
  `frames-negative.json`, and `code.json`'s topics, the last through its
  own BLAKE2b (`conformance/test/wire.test.js`). The engine's
  own tests (`code-vectors`, `cpace-vectors`, `handshake-vectors`, and
  `negative-vectors` in `cli/test/`) read the same files.
- **A conformance harness**, `conformance/src/`, that drives any
  implementation through the handshake, a normal transfer, a cancel, a
  resume, and a streaming transfer, in both roles, over loopback TCP. It
  is a party to the handshake, so it opens every frame the implementation
  sends and checks each against §5's length bounds, its direction's key,
  the next nonce counter, and its own header as associated data, before
  checking what the frame means. It replays the negative vectors below
  against the live implementation, and the §4.4 refusals in both roles:
  81 scenarios. `conformance/test/planted.test.js` plants a bug for each
  kind of check in a copy of the engine and requires the harness to catch
  it.
- **Negative vectors** — published in W15d, now in
  `conformance/vectors/frames-negative.json` and
  `handshake-negative.json`, beside the positive ones, and checked by
  `cli/test/negative-vectors.test.js`. A specification that only says what
  valid looks like has not said much.
  Two kinds, and the difference matters to whoever replays them:
  - *Frame vectors are exact bytes.* The channel keys are fixed
    (`k_s2r = 00 01 … 1f`, `k_r2s = 20 21 … 3f`), so every sealed frame is
    reproducible, and a receiver keyed the same way must refuse each one
    as stated. CHUNK before MANIFEST, a sealed `0x00` tag, a sealed
    unassigned tag, a header declaring 1 MiB + 1 (refused on its four
    bytes), a declared length too short to be sealed, a truncated length
    prefix (`ERR_CONNECTION`: the close decides, never a frame), a length
    rewritten up or down, a frame sealed without the length as associated
    data (the pre-W15a construction, which only the AAD catches), a frame
    sealed for the other direction, a replayed frame, and a PREFIX when
    no resume was proposed. All but the truncated prefix are
    `ERR_PROTOCOL`.
  - *Handshake vectors are transformations of a live handshake*, because
    no implementation should accept an injected scalar or `sid` (§3.2,
    trap #1) and a fixed HELLO would need one: a reflected confirmation
    (the sender's own `confirmS` returned as CONFIRM), capabilities
    stripped from HELLO and from REPLY in transit (both
    `ERR_PAKE_CONFIRMATION` at the receiver), seven non-canonical `caps`
    encodings in each direction (`ERR_PROTOCOL`), a v1 opening, a sealed
    frame where HELLO belongs, a replayed HELLO and a fresh `Ya` under a
    `sid` already seen (both `ERR_SID_REUSED`, counted). The reflection
    vector is also stated over `handshake.json`'s fixed transcript, where
    neither confirmation verifies as the other.
  - For §7.5: a proposal off the boundary, an answer to `PREFIX` naming a
    third offset, a CHUNK instead of `PREFIX`, a malformed `PREFIX`, and
    a wrong `PREFIX` that must end in `ACCEPT{0}` and a truncated
    partial, never in `ERR_HASH_MISMATCH`. `cli/test/resume.test.js`
    covers each of these.
- **The state machine** of §4.4, cell by cell, in
  `cli/test/state-machine.test.js`.
- **A fuzz harness** (W15d), `cli/test/fuzz.test.js`: seeded mutation of
  valid messages, including structure-aware mutation of the JSON bodies,
  over the framer, the channel, every message decoder, manifest
  validation with the name it would write, and the three handshake
  readers. The property is that an input is accepted, or refused with a
  code from §10 or one of the two per-candidate codes, and never throws
  anything else, hangs, or buffers past its cap. Manifests that pass are
  also checked against §4.0 restated independently, because "never
  crashes" alone cannot see a check that is missing. 2,000 iterations
  per target run in the fast tier; `pnpm fuzz` runs 100,000.
- **Property-based tests** (W12), `cli/test/property.test.js`: claims
  about every input of a shape, shrunk to a small counterexample when one
  fails. Each is checked against something independent of the code under
  test: `wire.js` for the channel, the `caps` encoding, and LEB128, a rule
  restated from this document for the manifest, the code, and reason
  sanitizing, or arithmetic for framing and resume.
- **Mutation testing** (W12), `tools/mutate.js`, over the engine modules
  that enforce this document. [`TESTING.md`](TESTING.md) says how to run
  it.

---

## 12. What v2 claims, and what it does not (W15d)

Stated so that the independent review (Q-05, after W17) tests the
protocol against a target rather than inferring one, and so that a claim
made anywhere else in this repository can be checked against this list.
Each claim names the mechanism and the test that pins it. **A property
not listed here is not claimed.**

### 12.1 The adversary

The network is the adversary's: it can read, drop, delay, reorder,
replay, and inject bytes on any path, run any number of peers on any
topic, and act as a relay. It does not hold the drop code, and it does
not control either endpoint's machine. A peer that holds the code is a
different adversary, and §12.3 says what it can do.

### 12.2 Claimed

1. **No offline guessing, and online guessing is capped.** The topic
   commits to the nameplate only (§2). The secret enters nothing but the
   CPace generator, so a transcript, recorded or live, lets an attacker
   test one candidate secret per handshake it completes against a live
   peer, and no more. At 100 failed confirmations the drop is burned
   (§6). With the secret's ~38.8 bits (three words of the EFF large
   list), one drop's chance of falling to a guesser is at most
   100 / 7772³ ≈ 2.1 × 10⁻¹⁰ (§2). Pinned: `attempts.test.js`,
   `security-properties.test.js` (Q-14). A guesser counts whether it
   sends a wrong confirmation or hangs up after reading REPLY (§6,
   §12.5 step 4).
2. **Mutual proof of the code, per connection.** Each side proves the
   secret to the other, `confirmS` then `confirmR`, over the whole
   transcript and with distinct role labels, so neither confirmation can
   be reflected as the other (§3.2). Pinned: `pake-handshake.test.js`,
   the reflection vectors in `negative-vectors.test.js`.
3. **Downgrade detection.** The version and both capability sets are in
   the transcript, so a change in transit fails both confirmations. This
   is detection, not prevention: the handshake aborts rather than
   falling back. Pinned: the stripped-capability vectors.
4. **Every byte after the handshake is confidential and authenticated,
   whatever transport carried it.** ChaCha20-Poly1305 under a key per
   direction, derived from the ISK; nonces are a per-direction counter
   that never repeats (Q-01); the length prefix is associated data; and
   one failed frame ends the channel (§3.4, §5). Altering, replaying,
   reordering, reflecting, or re-delimiting a frame fails it. Truncation
   at a frame boundary is a close, and the protocol never reads a close
   as completion: a transfer that ends without its last byte, its END, or
   its RESULT is `ERR_CONNECTION`. Pinned: `channel.test.js`,
   `sealed-transfer.test.js`, `security-properties.test.js`, the frame
   vectors.
5. **Only negotiated capabilities change behavior, and every one that
   is advertised has a handler** (Q-03). Pinned:
   `security-properties.test.js`.
6. **The sender's "done" means the receiver published a file with the
   declared digest.** RESULT{ok, sha256} is sent after the digest is
   verified and the file is linked under its name, and the sender checks
   the digest it carries (§4.2).
7. **A drop's traffic stays secret if its code leaks later.** The
   session key needs one of the two ephemeral scalars as well as the
   secret, and both are discarded when the handshake ends. Nothing
   long-term exists to compromise: there are no identity keys, and
   channel keys are single-use and wiped when a transfer ends (Q-18, and
   the wiping is best effort, §12.3).
8. **DHT nodes cannot link two drops.** Each swarm announces under a
   fresh keypair (Q-12), and each topic hashes a fresh random nameplate.
   Pinned: `announce-key.test.js`.
9. **A peer is bounded in what it can make the receiver do.** Frames are
   capped before they are buffered, handshake messages likewise, and
   every parser refuses rather than crashes (the fuzz harness). A peer
   cannot write outside the output directory, replace an existing file,
   or have a partial followed through a planted link (§4.0, §7.2,
   `THREAT-MODEL.md` §6). Stalls are timed out (§4.4).

### 12.3 Not claimed

1. **Not UC-secure as composed.** The CPace proof assumes session ids
   that are unique; this `sid` is chosen by the receiver alone (§3.2).
   The sender's memory of `sid` values makes reuse countable, not
   impossible. Guesses per run are unchanged, which is what claim 1 rests
   on, but the composition needs its own argument, with claims 1–4 as the
   target. §12.5 is that argument.
2. **Not anonymous.** Both IP addresses are visible to the peer and to
   DHT nodes near the topic, and sizes and timing are visible on the path:
   nothing is padded (Q-09). See `THREAT-MODEL.md` §3.
3. **Nothing against a peer that holds the code.** The code is a bearer
   capability, and whoever confirms first is the peer. A second holder
   learns `ERR_DROP_TAKEN`; the receiver's accept prompt (W15c) is the
   human check. The digest proves the file is the one offered, not who
   made it (§7.3).
4. **Nothing against a compromised endpoint, and memory hygiene is best
   effort.** Keys and handshake intermediates are zeroed (Q-18), but Node
   cannot reach copies inside OpenSSL or `@noble`, nor buffers the garbage
   collector has moved.
5. **No resistance to a quantum adversary.** X25519.
6. **No resistance to denial of service.** Anyone with the nameplate can
   burn a drop with 100 wrong guesses (§6, deliberately), and anyone on
   the topic can occupy connection slots.
7. **The DHT, hole punching, and Noise are not part of the argument.**
   They carry the bytes and decide whether a drop connects at all, and
   nothing above depends on them (§3.3). Availability does, and is not
   claimed.
8. **No race-free open of a partial on Windows.** Windows has no
   `O_NOFOLLOW`, and its `O_EXCL` follows a dangling symlink or
   junction. Checks before and after the open stand in for both, and one
   race remains: a link swapped in during a fresh open can create an
   empty file where it points
   ([`THREAT-MODEL.md`](THREAT-MODEL.md) §10).

### 12.4 What the claims rest on

- **`@noble/curves` 2.4.0**, for X25519 and the Elligator2 map. The map
  is imported as `_map_to_curve_elligator2_curve25519` from
  `@noble/curves/ed25519.js` (`engine/src/cpace.js`), an export noble
  marks experimental: underscored, and free to be renamed. So the
  dependency is pinned to that exact version, and it is guarded by the
  CFRG vectors in `cpace-vectors.test.js` (9 handshake vectors and 12
  low-order and twist inputs), which fail on any change in its behavior.
  A rename fails at the first handshake rather than silently. An upgrade
  is a change to the security argument, and is reviewed as one.
- **`@noble/hashes` 2.4.0** for SHA-512, pinned likewise.
- **Node's OpenSSL** for ChaCha20-Poly1305, HKDF, HMAC-SHA256, SHA-256,
  and the CSPRNG that samples scalars, `sid` values, and codes.
- **`hypercore-crypto`**'s BLAKE2b-256 for the topic, which claim 8 rests
  on and nothing else does.

The review that produced W15 was AI-assisted, not independent
([`SECURITY-REVIEW.md`](SECURITY-REVIEW.md)). Nothing in this section has yet been
checked by anyone outside the project.

### 12.5 The argument for claims 1–4

This is the argument §12.3.1 says the composition needs. It is informal,
it was written inside the project, and nobody outside has checked it. Its
purpose is to give the independent review (Q-05) specific steps to break,
rather than a design to reconstruct. Each step says what it inherits from
CPace, what this mapping changes, and whether the change matters. Step 4
failed on the code until the change recorded in §13, "After W16".

#### What is inherited, and the property actually used

The analysis the CPace draft relies on (Abdalla, Haase, and Hesse 2021)
shows CPace UC-secure, with SHA-512 and the map to the curve modeled as
random oracles, under Diffie-Hellman assumptions on Curve25519 (the
draft's sCDH and sSDH), and with session ids that are unique. Adhal does
not claim UC security (§12.3.1). Claims 1–4 use a narrower property, and
it is this property the steps below have to re-establish without the
unique-`sid` premise:

> **(P)** One run of the handshake lets a party that sent its own point
> test exactly one candidate secret, and nothing else about the secret.
> A passive observer learns nothing it can test a candidate against.

The intuition is the draft's. `Ya` and `Yb` are multiples of a generator
derived from the secret. To compute `K` for a candidate, an attacker must
have sent a point made from that candidate's generator, and one point
belongs to one candidate. An observer sees the two points and the two
confirmations, and the confirmations are keyed by `K`, which needs a
scalar it does not have.

#### Step 1: the receiver-chosen `sid`

Two of the draft's premises are lost: `sid` is not jointly contributed,
and it is not guaranteed unique. Each role is affected differently.

- **The receiver's sessions.** The receiver samples `sid` itself, from a
  CSPRNG, per connection (§3.2). Across n sessions two `sid` values
  collide with probability about n² / 2¹²⁹. For a session whose receiver
  is honest, the uniqueness premise holds.
- **The sender's sessions.** Here `sid` comes from the peer, which may be
  an attacker and may repeat it. A repeat gives the attacker the same
  generator for the same secret in two sessions. Each sender session still
  samples a fresh `yb` (§3.2, trap 1), so `Yb`, `K`, and the ISK differ in
  each, and the ISK hashes `sid`, `K`, and a transcript containing `Yb`.
  The argument for (P) is that the session's freshness comes from `yb`
  rather than from `sid`, and the attacker's one candidate per session is
  still fixed by the `Ya` it sent.
- **What a chosen `sid` buys.** It lets an attacker derive generators for
  a dictionary once and reuse them across sessions. That is a constant
  factor on work that was never the bottleneck. It also takes the
  composition outside the UC proof. Repeats are counted as failed
  attempts (§6), and the sender remembers the last 1024 values
  (`engine/src/attempts.js`).

#### Step 2: the parameter mapping

- **Each input goes to one place.** `PRS` is the secret alone. `CI` binds
  the nameplate under the label `adhal-v2`. `lv_cat` is injective, so
  distinct (`PRS`, `CI`, `sid`) give distinct generator strings. Two drops
  that share a nameplate have generators that differ only in `PRS`. Their
  handshakes fail and count against each other's cap, which §2 accepts.
- **Version and capabilities are authenticated.** `ADa` and `ADb` carry
  `version` and `caps`. They sit inside `transcript_ir`, which is hashed
  into the ISK. `_ir` is correct because the receiver always writes first
  (§3.1).
- **What is acted on is what is authenticated.** Each side hashes the
  peer's `caps` bytes verbatim. The capability set it acts on is a pure
  function of those same bytes and its own (§3.2, trap 3).

#### Step 3: explicit confirmation

CPace as drafted gives implicit authentication, and Adhal adds explicit
confirmation: `mac_key = HKDF(ISK, salt=sid, "adhal-v2:mac")`, and each
confirmation is HMAC-SHA256 over a role label and the whole transcript
(§3.2).

- **Acceptance.** Each side accepts only after the peer's MAC verifies,
  compared in constant time. The receiver sends nothing derived from `K`
  until `confirmS` has verified. The sender does not pair until
  `confirmR` has verified.
- **Reflection.** The two labels differ, so under one key and one
  transcript `confirmS` and `confirmR` differ except by an HMAC collision.
  A confirmation cannot be returned to its author. Pinned: the reflection
  vectors in `negative-vectors.test.js`.
- **Key separation.** `mac_key`, `k_r2s`, and `k_s2r` come from one ISK
  under three distinct `info` labels. With HKDF as a PRF they are
  independent, so the confirmations an attacker sees say nothing about
  the channel keys. The salt is `sid`, which is public and, on the
  sender's side, attacker-chosen. HKDF does not need a secret salt, and
  the ISK is already uniform.

#### Step 4: who reveals first, and what must be counted

Any explicit confirmation is an oracle for one candidate: whoever holds
a candidate secret and the transcript can check it. (P) limits that to
one candidate per run. Claim 1 also needs every such run to be counted.
The rule that follows:

> **Whichever side sends the first value derived from `K` must charge an
> attempt for every run in which it sent that value and did not then
> receive a valid confirmation.**

- **An attacker in the sender's role.** Before it verifies anything, the
  receiver sends only HELLO: `sid`, `Ya`, and `caps_r`, none of it derived
  from `K`. To learn anything the attacker must send `confirmS` for its
  candidate. A wrong one is `ERR_PAKE_CONFIRMATION`, which `acceptOnce`
  counts. An attacker that hangs up before REPLY has tested nothing.
  **Holds.**
- **An attacker in the receiver's role.** The sender puts `confirmS` in
  REPLY before it has verified anything, so the sender is the side the
  rule binds. It reserves an attempt before writing REPLY, and settles
  the reservation as a failure, `ERR_REPLY_UNANSWERED`, unless a valid
  CONFIRM arrives (§6). An attacker that reads REPLY, checks `confirmS`
  offline, and hangs up is counted. One that goes quiet is counted when
  the per-candidate deadline ends the run. **Holds.** Pinned by the Q-14
  sender tests in `security-properties.test.js`.
- **Guessers in flight together.** A reservation is taken before REPLY
  is written, and refused when failures and reservations already fill
  the cap. So no more than 100 REPLYs ever reach peers that do not
  confirm, however many connect at once. Counting when a run ends would
  not give this: measured over `FakeSwarm`, 301 guessers connecting
  together all read REPLY against a cap of 100. Pinned by "no more
  REPLYs reach guessers than the cap allows".

The cost falls on a legitimate receiver whose connection is ended after
REPLY and before CONFIRM, for instance by Hyperswarm's duplicate
tie-break (§3.1). It is charged one attempt of 100. In 20 drops on a
local testnet this did not happen once: the duplicate was destroyed
before HELLO each time. The public DHT has not been measured. A refund
when the same remote public key later confirms was considered and left
out: it would save one or two attempts, at the cost of a second
mechanism to review. Reordering the messages would not remove the cost
either: if the receiver confirmed first, the oracle would move to the
receiver, which would then need the same rule.

#### Claim by claim

1. **No offline guessing:** holds, by (P). **The online cap:** holds
   against an attacker in either role, by step 4.
2. **Mutual proof, per connection:** holds, by step 3. Fresh scalars per
   connection make each run's transcript and keys fresh, and the role
   labels close reflection.
3. **Downgrade detection:** holds, by step 2. An altered byte of
   `version` or `caps` in transit changes the ISK on one side only, so
   both confirmations fail except by an HMAC-SHA256 forgery.
4. **A confidential, authenticated channel:** holds, by (P) and step 3.
   The directional keys are secret from anyone who did not hold the
   secret, they are fresh per connection, and they are independent of
   each other and of `mac_key`. The rest is ChaCha20-Poly1305 with nonces
   that never repeat (§3.4).

#### What the reviewer should try to break

1. Step 1: whether sender sessions with an attacker-chosen, repeated
   `sid` reduce to the per-session assumption the CPace analysis uses,
   with freshness carried by `yb`.
2. Step 3: whether confirmations over the whole transcript with role
   labels, instead of the draft's per-message ones, lose anything other
   than reflection.
3. Step 4: whether the counting rule is sufficient, and whether
   reserving before REPLY leaves any path on which a peer reads
   `confirmS` and the reservation is released without a valid CONFIRM.
4. Step 2: whether any two distinct (nameplate, secret, `sid`) can
   produce related generators.

---

## 13. Changelog

This specification changed while it was being implemented, and the
changes are recorded rather than edited in silently: a spec that rewrites
its own mistakes quietly teaches a second implementer nothing. The
sections above say what is true now; this says what was true before, and
why it changed.

### W10 — the design is settled

The PAKE suite, the framing, the resume strategy, and the checkpoint
interval were decided, each with the evidence in §8. v2's design was
frozen against them, and W11 implemented it.

### W11 — implementation, and three amendments it forced

**§3.1: REPLY gained a length prefix and `caps_s`.** As frozen by W10,
REPLY was a fixed 64 bytes, `{Yb, confirmS}`. But §3.2 puts
`ADb = lv_cat(version, caps_s)` inside the transcript that keys
`confirmS`, so the receiver needs `caps_s` to verify the confirmation
that arrives *in* REPLY, and the three-message handshake sent it nowhere.
§3.2's handshake was not implementable as §3.1 framed it.

The fix was to length-prefix REPLY as well, so that it carries `caps_s`
(§3.1, "The wire layout"). It keeps the property §3.1 calls
load-bearing: the receiver still writes first, and the sender still reads
first and writes on answering. Checked against Hyperswarm's source rather
than this document's paraphrase of it, the duplicate tie-break turns on
*whether* bytes have moved, never on how many, so a longer REPLY cannot
affect it. "REPLY stays fixed" had been a note about holding sizes as
compile-time constants, not a security claim.

**§4.0: the manifest lost `mode` and `caps`.** As frozen by W10 the
manifest was `{v, name, size|null, sha256|null, mode, blockSize, caps}`.
W11 removed two fields while implementing it:

- **`mode` had no definition anywhere in this spec.** The candidates
  were each wrong. POSIX permission bits do not exist on Windows, an
  eventual target (Node synthesizes `stat.mode` there and `chmod` only
  toggles read-only), and they would let a peer choose to deliver an
  executable. A file/stream kind repeats `size: null`, and a repeated
  fact is two facts that can disagree. A directory kind cannot be a
  one-word field at all: it needs a list of entries, each needing the
  traversal and symlink defenses one name gets now, which is a different
  manifest and so a different `v`. A v2 receiver refuses that by version,
  which is the same clean refusal a `mode` value would have given.
  Directories travel as a stream (`tar c dir | ad-hal-send <code> -`, §4.3). The
  protocol moves one named sequence of bytes and does not interpret it.
- **`caps` was a second copy of what the handshake negotiates.** §3.2's
  trap #3 requires that what a party acts on be a pure function of
  `caps_r` and `caps_s` *as they appear in the transcript*. A manifest
  copy is a second source that can disagree, and it is not in the
  transcript. The receiver checks the manifest against the negotiated set
  instead. `size: null` without `stream` negotiated is refused, and no
  field is needed to say so.

**§7.2: re-hashing cannot verify a prefix before ACCEPT.** W10's text
promised that a receiver would send `ACCEPT{resumeFrom}` only for a
prefix it had verified, and that a wrong one would be discarded without
the person seeing it. That could not be met with what the manifest
carries. The amendment, as W11 recorded it:

> **Amended in W11: re-hashing cannot verify a prefix before ACCEPT.**
> The paragraphs above say the receiver sends `ACCEPT{resumeFrom}` "only
> for a prefix it has verified itself", and that a prefix that does not
> match "is discarded and the transfer starts at zero; it is not an error
> to report to the human". The first half cannot be met with what the
> manifest carries. A whole-file SHA-256 says nothing about whether *n*
> bytes are the first *n* bytes of that file. Re-hashing gives the
> receiver the hash *state* of its prefix, which is what lets it carry
> the state forward. Whether the prefix belonged is known only when the
> final digest is compared.
>
> So the guarantee, stated as it is actually enforced: **a wrong prefix
> is never published.** It fails the final comparison
> (`ERR_HASH_MISMATCH`, with `.resumedFrom`), the partial is deleted, and
> the retry starts from zero. A planted or stale `.part` costs one failed
> transfer, and the human does see that failure. Checking a prefix
> *before* ACCEPT would need the sender to take part, for example a
> prefix digest in ACCEPT that the sender checks, plus a way to fall back
> to zero on the same connection. That is a wire change to ACCEPT and is
> not made here. The per-block hashes W10 rejected would also do it, at
> the manifest cost W10 declined.
>
> **Superseded by §7.5.** The wire change was made, before release, with
> the digest traveling the other way: the sender proves its prefix, and
> the receiver checks. A wrong prefix now costs one round trip, is
> discarded, and is not reported to the person, which is what the first
> paragraphs of this section promised. The final digest comparison stays.

**§8.1: the Node floor.** Not a protocol matter, but §8.1 once carried
it. Because `@noble/curves@2.4.0` is ESM-only, W10 moved `engines.node`
from `>= 18` to `>= 20.19`, the first versions that can `require` an ES
module. It is now `>= 24`, and CI runs Node 24, for an unrelated reason:
on 22.x, six stall-timer and size-cap tests in `cli/test/hardening.test.js`
are reported canceled rather than run (reproducibly on 22.23.2, and
clean on 24.21.0).

### W15a — five wire changes from the security review

The review's findings and their status are in
[`SECURITY-REVIEW.md`](SECURITY-REVIEW.md). Each change regenerated the
vectors it touched.

- **The product was renamed**, and the protocol identifier became
  `adhal`: CPace label `quay-v2` → `adhal-v2`, the HKDF and MAC labels
  likewise, topic label `quay-v2:topic` → `adhal-v2:topic`, QR scheme
  `QUAY2:` → `ADHAL2:` (`f22e517`).
- **§5: the length prefix became associated data** (`14c8bea`). The length
  was previously outside the ciphertext and outside the tag, on the
  argument that a rewritten length re-delimits the stream so the frame
  cannot open anyway. That argument held, but it made the channel's
  integrity depend on the framing rather than on the AEAD.
- **§2: the topic is `lv_cat`-encoded** (`93d99de`). The topic was
  previously the bare concatenation `"adhal-v2:topic" || nameplate`. That
  was unambiguous only because the label had a fixed length and no word
  contains `:`. The length prefixes make the encoding unambiguous whatever
  either field contains.
- **§2: the EFF large wordlist** (`2937f9a`). The list was EFF short list
  #1 (1295 words, about 31 bits of secret). The large list keeps the 2 + 3
  format and raises the secret to about 38.8 bits, so the attempt cap (§6)
  is no longer the only thing standing between an online guesser and a
  ~31-bit secret: at 100 counted guesses the odds per drop fall from about
  4.7 × 10⁻⁸ to about 2 × 10⁻¹⁰. The nameplate rises to about 25.8 bits,
  which moves a 50% nameplate collision (about 1.18 × √N for N possible
  nameplates) from about 1,500 concurrent drops to about 9,150.
- **§4.0: `DECLINE{ERR_DROP_TAKEN}`**, from either side, as the first
  sealed frame after CONFIRM, tells a late peer the drop is taken
  (`88148a7`).

### W15d — the state machine, negative vectors, claims

§4.4 (the state machine), the negative vectors and fuzz harness in §11,
and §12 (what v2 claims) were added. None of them changed the wire.

### W16 — this document became a specification only

The amendment history in the sections above moved here, and the text
they kept now says only what is true. §7.3 and §7.4 were put in order,
§9 was marked historical, the examples became real commands, and remarks
about other products were removed.

### After W16 — an unanswered REPLY is counted

Writing the argument for claims 1–4 (§12.5) found that claim 1's cap did
not hold against a peer in the receiver's role. REPLY carries `confirmS`,
and the sender counted only `ERR_PAKE_CONFIRMATION` and `ERR_SID_REUSED`.
A guesser could send HELLO for one candidate, check `confirmS` offline,
and hang up without sending CONFIRM, and it was never counted. The
backoff stayed at zero, because it grows only with counted failures, and
the Q-14 sender test asserted the case as "never counted". Measured over
`FakeSwarm`: 301 such runs against one sender left an attempt count of 0
and identified the right candidate.

The sender now reserves an attempt before each REPLY and counts it as
`ERR_REPLY_UNANSWERED` unless a valid CONFIRM arrives (§4.4, §6). The
wire did not change.

### W17 — frozen

Tagged `v2-final` on 2026-10-15, once every line of the freeze gate had
been checked by running it, the last being 40 drops between macOS and
Linux on the public DHT. The wire did not change in W17.

### W12 — the conformance material published

The vectors moved out of the test files into `conformance/vectors/`, as
JSON a second implementation can read without running this one, and §11
now describes the harness, the property-based tests, and the mutation
runner rather than requiring them. The wire did not change.
