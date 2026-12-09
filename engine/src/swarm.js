'use strict'

const Hyperswarm = require('hyperswarm')
const HyperDHT = require('hyperdht')
// hyperdht's own handshake wrapper, for refusePeerRelays below. An internal
// module, not public API: see there for why, and what catches a change.
const NoiseWrap = require('hyperdht/lib/noise-wrap.js')
const { TransferError, abortError } = require('./errors')
const { MessageReader } = require('./reader')
const { Initiator, Responder, assertHandshakeInputs, ERR_CONFIRMATION } = require('./handshake')
const { AttemptCap, sidReusedError, replyUnansweredError, ERR_SID_REUSED, ERR_REPLY_UNANSWERED } = require('./attempts')
const { Channel } = require('./channel')
const { TYPE_DECLINE, declineBody, ERR_DROP_TAKEN } = require('./message')
const { startLanReceiver, startLanSender, isLan, lanTransportOf } = require('./lan')

// The readiness handshake, which is also v2's PAKE exchange. The receiver
// writes HELLO once its connection is confirmed stable; three messages
// later both sides have proven to each other that they know the drop
// secret, and only then does either treat the peer as real.
//
//   receiver -> sender:  HELLO   [len][version][sid][Ya][caps_r]
//   sender   -> receiver: REPLY  [len][Yb][confirmS][caps_s]
//   receiver -> sender:  CONFIRM [confirmR]                    (32 bytes)
//
// where the derivation is CPACE-X25519-SHA512 under the ad-hal parameter
// mapping in ./handshake.js, which carries the reasoning for every part of
// that construction -- including the four things PROTOCOL.md section 3.2
// says an implementation must get right, and which of them this file is
// responsible for (trap #1: the per-connection scalars below).
//
// WHAT THIS REPLACED, AND WHY. v1 exchanged HMACs over nonces, keyed by
// the whole code and bound to the Noise session. Both halves of that were
// wrong for v2. Keying on the whole code was useless as a defense, because
// v1's topic was hash(code || salt) and a receiver must announce it --
// so an attacker could grind candidate codes offline and never touch a
// peer. Binding to the Noise session made security depend on which
// transport carried the bytes, which a relay or a browser would have to
// reinvent (section 3.3).
//
// WHAT IS UNCHANGED, AND IT IS THE POINT. Same three messages, same
// first-read and first-write points, same "this candidate confirmed"
// state, same discard-and-keep-waiting response when a candidate fails. A
// peer that fails its confirmation is discarded by the identical path as a
// peer whose punch died, so the resilience below is reused rather than
// duplicated -- it is only the reason string and the countability (W11d)
// that differ. Section 3.1 explains why not moving those points matters:
// Hyperswarm's duplicate tie-break destroys a connection that has written
// but not yet read.
//
// The ACK half was added after a cross-ISP failure that neither side
// reported honestly. The receiver used to resolve on its *first*
// 'connection' event -- clear its timeout, remove its listener, write
// READY, and hand the socket to receiveFile. The sender, by contrast, had
// already been hardened against a peer that connects and then dies before
// confirming (see connectOnce): it discards that candidate and keeps
// waiting. So a half-failed punch, which is routine on a firewalled CGNAT
// path, left the two sides in permanently incompatible states -- the
// sender patiently dialing again, the receiver already committed to a dead
// socket, listener gone and timer cleared, unable to ever answer. Every
// subsequent dial connected at the DHT/UDX layer and then hung, and the
// sender blamed it on "looking for a peer" when it had in fact found
// several.
//
// Measured on Starlink -> Comcast: hyperdht discovery and a raw dial both
// succeeded (engine/scratch-lookup.js --connect reported CONNECTED) while
// swarm-send.js timed out after 120s with no bytes transferred.
//
// With a confirming answer, "this candidate confirmed" is a state both
// sides agree on, so both can discard a candidate that fails and wait for
// the next one.
//
// The message sizes are no longer compile-time constants here: HELLO and
// REPLY are length-prefixed because `caps` is variable-length, so
// ./handshake.js reads the prefix and bounds the body itself. Both sides
// still read by byte count via MessageReader rather than assuming one
// chunk is one message -- nothing in v2's handshake is one byte, so every
// message can arrive split or coalesced with what follows.

// How many connection attempts Hyperswarm may have in flight at once.
//
// Hyperswarm's own default is MAX_PARALLEL = 3 (hyperswarm/index.js), and
// it gates new dials on `connecting < maxParallel`. That is too tight for
// this product, because a drop topic routinely accumulates *stale*
// announces: a DHT announce outlives the process that made it, so every
// abandoned or timed-out drop leaves a dead peer advertised under the
// topic until the record expires.
//
// Dialing a dead peer is not cheap -- a holepunch to a process that is no
// longer there took 10-17s to abort when measured. And Hyperswarm only
// deprioritizes a peer once `attempts > 3` (hyperswarm/lib/peer-info.js),
// i.e. after roughly four such rounds. So with only three slots, three
// stale records are enough to starve a genuinely live peer of any slot at
// all: observed as `swarm-send.js` timing out for 120s against a topic
// carrying three dead announces, on the same network path where a freshly
// generated topic connected in 9s.
//
// Raising this does not make the dead dials any faster; it just stops them
// from crowding out the live peer.
const MAX_PARALLEL = 16

// How long a single candidate may take to finish the readiness handshake
// before we give up on it and wait for the next one.
//
// Without this, every candidate socket lived until the swarm itself was
// destroyed. The join timeout covers the drop as a whole, so nothing
// hung -- but a peer that connects and then simply stops talking held a
// connection slot, and its socket, for the entire remaining budget. With
// MAX_PARALLEL at 16 and a topic that routinely accumulates stale
// announces (see above), that is a cheap way for one misbehaving peer to
// occupy the slots a live one needs.
//
// 15s is well above the worst handshake latency measured on a real
// cross-ISP path (connect median 3.0s, p90 4.3s) and well below the 30s
// receiver / 120s sender join budgets, so a dropped candidate still
// leaves room for several more.
const HANDSHAKE_TIMEOUT_MS = 15000

// How long a candidate's connection may go without receiving a single UDX
// packet before it is treated as dead. Much shorter than the handshake
// budget, because it is not a budget for the peer: it is a test of whether
// the far end of the connection exists at all.
//
// IT OFTEN DOES NOT, AND hyperdht REPORTS IT OPEN ANYWAY (found in W15d).
// When both peers sit behind one address -- one machine, or one LAN --
// hyperdht's client races a LAN shortcut against a holepunch. The server
// side, meanwhile, aborts the holepunch when its NAT analysis comes back
// unstable, and its abort destroys the raw stream the LAN shortcut was
// about to use (hyperdht@6.34.0, lib/server.js, `_onpeerholepunch` ->
// `_abort`). If the client's LAN ping has already succeeded, the client
// opens onto a stream that no longer exists: 'connection' fires, our HELLO
// is written, and every packet it sends is dropped until UDX gives up with
// "connection timed out", 13 s later. The server never emits 'connection'
// at all. On a single-process testnet this was 6 of 16 pairings, each
// ~18.6 s instead of ~4 s; a counterfactual that stops the server's abort
// destroying the stream made it 0 of 16.
//
// And Hyperswarm then PREFERS the dead connection. Its duplicate tie-break
// (hyperswarm/index.js, _handleServerConnection) keeps an existing
// connection unless it has both read and written, and a dead one has read
// nothing -- so while it exists, every live dial from the peer is
// destroyed as a duplicate. When the side holding it is the expected
// initiator this can become a livelock rather than a delay: its own
// redials die the same way, and the peer's are refused, until the peer
// gives up. Traced as the intermittent hang in handshake.test.js (4 of
// 12 runs, every one this sequence), and as two engine processes on one
// testnet taking 14-78 s to pair (median ~24 s over 10).
//
// A live connection is never silent for long. Its far end surfaced it
// because a packet arrived, and answers our first packet with its
// secret-stream header and an ack, so a client-side stream receives
// something within about one round trip -- ~100 ms measured on the
// testnet -- and a server-side one has already received something. A
// stream that has received NOTHING is the one case this catches, and it
// is not a slow peer, so it is safe to drop early. Dropping it removes it
// from Hyperswarm's connection set, which is what lets the next live dial
// through. With it, the two-process case paired in 4-34 s (median ~7 s
// over 10) and the handshake.test.js hang went to 1 of 12. It shortens the
// dead window; it does not close it, since a redial can die the same way.
//
// 5 s is about fifty round trips on a slow path and still well under
// UDX's own 13 s. It has not been measured cross-ISP, because the event
// has not been seen there -- it needs a shared address -- and a false
// positive costs a redial, not the drop.
//
// MAYBE FIXED UPSTREAM, NOT YET SHOWN. hyperdht 6.36.0 no longer aborts
// on an unstable NAT analysis while the LAN path is still pending
// (lib/server.js, `lanPending`), which is the cause above. On a testnet,
// with this check off (scratch-pairing-race.js 16 --unanswered=0), 6.34.0
// paired slowly 8 times in 16 (median 18.6 s) and 6.36.0 never did, every
// pairing in under 0.1 s (2026-11-08). But the same release also returns
// peers in the announce reply, so discovery stopped waiting for the first
// 4 s re-lookup, and that moves the timing the race depended on. Which of
// the two removed it is not separated, and a testnet in one process is
// not two processes on one LAN. So the check stays until those are
// measured.
const UNANSWERED_CONNECTION_MS = 5000

// engine owns all Holepunch join logic (see engine/package.json); cli/
// only ever imports from @ad-hal/engine, never hyperswarm/hyperdht directly.
// `bootstrap` lets tests point at an isolated hyperdht testnet (see
// hyperdht/testnet) instead of the public DHT. Plain client nodes should
// NOT force `ephemeral: false` -- per hyperdht's own isolated-network
// guidance, that's reserved for the one or two persistent nodes that
// provide the network's routing infrastructure (the testnet's own bootstrap
// node already is one); regular peers just point at that bootstrap.
//
// A FRESH ANNOUNCE KEYPAIR PER SWARM, GENERATED HERE (THREAT-MODEL.md
// section 4, Q-12). Every DHT node near the topic sees the public key a
// swarm announces under. If two drops ever shared one, those nodes could
// link them, and "nothing links two drops" would be false in records other
// people hold. Until W15b this held only because Hyperswarm happens to
// generate a keypair when none is passed. That is a library default, not
// a decision, and a default can change in an upgrade. So the key is made
// here, explicitly, and a caller cannot pass one in: a persistent device
// identity (a future "keep this device") belongs inside the authenticated
// channel and never in front of the DHT.
/**
 * @param {{ bootstrap?: Array<{ host: string, port: number }>, maxParallel?: number, refusePeerRelay?: boolean, relayThrough?: Uint8Array | null, maxRelayAttempts?: number }} [options]
 *   `refusePeerRelay` refuses a relay the peer names (see refusePeerRelays).
 *   `relayThrough` is a relay's 32-byte public key, used only once a hole
 *   punch to the peer has failed (see relayOnlyAfterFailedPunch).
 *   `maxRelayAttempts` is how many dials this swarm makes through it at
 *   most (MAX_RELAY_ATTEMPTS by default).
 */
function createSwarm (options = {}) {
  if (options && 'keyPair' in options) {
    throw new TypeError(
      'createSwarm does not take a keyPair: every drop announces under a fresh one, ' +
      'so that DHT nodes cannot link two drops (THREAT-MODEL.md section 4)'
    )
  }
  const { bootstrap, maxParallel = MAX_PARALLEL, refusePeerRelay = false, relayThrough = null, maxRelayAttempts = MAX_RELAY_ATTEMPTS } = options
  if (relayThrough !== null && !(relayThrough instanceof Uint8Array && relayThrough.byteLength === 32)) {
    throw new TypeError('relayThrough must be a relay\'s 32-byte public key (see parseRelayKey)')
  }
  if (!Number.isInteger(maxRelayAttempts) || maxRelayAttempts < 1) {
    throw new TypeError('maxRelayAttempts must be a whole number of at least 1')
  }
  /** @type {RelayAttempts} */
  const relayAttempts = { count: 0, max: maxRelayAttempts, capped: false, listeners: new Set() }
  const swarm = new Hyperswarm({
    keyPair: HyperDHT.keyPair(),
    maxParallel,
    ...(bootstrap ? { bootstrap } : {}),
    ...(relayThrough ? { relayThrough: relayOnlyAfterFailedPunch(Buffer.from(relayThrough), relayAttempts) } : {})
  })

  // A no-op 'error' sink on every connection, and it is load-bearing
  // rather than tidy.
  //
  // An 'error' event with no listener is a process-killing uncaught
  // exception in Node. A Hyperswarm connection can emit one at any time
  // -- "connection reset by peer" is routine on a flaky punch -- and
  // there are windows where nothing of ours is listening: before the
  // application attaches its handler, and after acceptOnce/connectOnce
  // have removed their 'connection' listener while the swarm goes on
  // accepting dials until it is destroyed. Sockets from that second
  // window are the ones that reset during teardown.
  //
  // Observed as an intermittent test failure -- "a resource generated
  // asynchronous activity after the test ended ... connection reset by
  // peer" -- which reproduces on the pre-Stage-0 tree, so it predates
  // this work. It matters more now that CI exists: a suite that is
  // randomly red teaches people to ignore it.
  //
  // This hides nothing. Extra 'error' listeners do not displace the
  // application's own, so anything that wants to report an error still
  // receives it; both CLIs attach one and both still print what they
  // get. What it removes is the default behavior of letting one dead
  // candidate socket kill the process -- which is the same lesson
  // acceptOnce/connectOnce already learned about discarding a failed
  // candidate rather than treating it as fatal.
  swarm.on('connection', (socket) => { socket.on('error', () => {}) })

  // The LAN path's sockets and listeners close with the swarm, since the
  // CLIs end a drop by destroying it (see onSwarmDestroy).
  const closers = new Set()
  swarmClosers.set(swarm, closers)
  const destroy = swarm.destroy.bind(swarm)
  swarm.destroy = (/** @type {any[]} */ ...args) => {
    for (const fn of closers) { try { fn() } catch {} }
    closers.clear()
    return destroy(...args)
  }

  keepHeldConnections(swarm)
  watchRefusedPunches(swarm)
  watchPeerRelays(swarm, { refuse: refusePeerRelay })
  // Last, so that it wraps the other two: it tells a relay dial by the
  // options it was called with, and refusePeerRelays adds some.
  watchRelayDials(swarm)
  if (relayThrough) relayAttemptCounts.set(swarm, relayAttempts)
  return swarm
}

/** @type {WeakMap<object, Set<() => void>>} */
const swarmClosers = new WeakMap()

// How long ending a drop waits for its swarm to unannounce, before it
// stops waiting and destroys the swarm without unannouncing.
const DESTROY_GRACE_MS = 2000

/**
 * Destroys `swarm`, unannouncing its topics first as a plain destroy does,
 * but waits at most `graceMs` for that. Unannouncing goes through the DHT,
 * so with no DHT to reach, which is the drop LAN discovery makes possible,
 * a plain destroy waits out hyperdht's own timeouts: measured on
 * 2026-12-08 at about 6 s after a completed drop, before the process could
 * exit. Past the grace it destroys with `force`, which skips the
 * unannounce. The records it leaves expire on the DHT nodes on their own.
 * @param {any} swarm
 * @param {{ graceMs?: number }} [options]
 * @returns {Promise<void>}
 */
async function destroySwarm (swarm, { graceMs = DESTROY_GRACE_MS } = {}) {
  /** @type {NodeJS.Timeout | undefined} */
  let timer
  const grace = new Promise((resolve) => { timer = setTimeout(() => resolve('grace'), graceMs) })
  const plain = Promise.resolve(swarm.destroy()).then(() => 'done', () => 'done')
  const first = await Promise.race([plain, grace])
  clearTimeout(timer)
  if (first === 'grace') await swarm.destroy({ force: true }).catch(() => {})
}

/**
 * Runs `fn` when `swarm` is destroyed, if createSwarm made it. Returns the
 * function that unregisters it.
 * @param {any} swarm
 * @param {() => void} fn
 * @returns {() => void}
 */
function onSwarmDestroy (swarm, fn) {
  const closers = swarmClosers.get(swarm)
  if (!closers) return () => {}
  closers.add(fn)
  return () => { closers.delete(fn) }
}

/** @param {any} peerInfo @returns {string | null} */
function peerKeyOf (peerInfo) {
  const k = peerInfo && peerInfo.publicKey
  return k && Buffer.isBuffer(k) ? k.toString('hex') : null
}

// USING A RELAY (--relay=<key>), AND ONLY WHEN THE PUNCH HAS FAILED.
//
// THREAT-MODEL.md section 8, gate 6: a drop that can connect directly does
// so, and the relay is not used. Hyperswarm calls `relayThrough(force)`
// before each dial, and hyperdht relays any dial that names a relay. Each
// dial starts with `force` false. After a dial fails with a punch-class
// error (HOLEPUNCH_ABORTED, HOLEPUNCH_DOUBLE_RANDOMIZED_NATS,
// CANNOT_HOLEPUNCH, or REMOTE_NOT_HOLEPUNCHABLE: shouldForceRelaying in
// hyperswarm 4.17.1 index.js), Hyperswarm retries that peer with `force`
// true.
//
// Hyperswarm's default for a bare key (toRelayFunction) also relays when
// `swarm.dht.randomized` holds, that is, whenever THIS side's NAT is
// randomized, before any punch is tried. That is a different rule. hyperdht
// punches from one randomized NAT to a consistent one, so it would send
// pairs through the relay that could have connected directly. Hence a
// function, which Hyperswarm uses as given.
//
// The relayed connection is not final. hyperdht goes on punching while it
// relays, and moves the stream onto a direct path if the punch gets through
// (lib/connect.js, `isDone` and `firewall`). So "relayed" is read when it
// is reported (connectionStats), not when the peer pairs.
//
// Each time it answers with the key is a dial through the relay, and those
// are counted, so that a drop that times out can say the relay was tried
// (timeoutMessage).
//
// AND CAPPED (THREAT-MODEL.md section 8, gate 5: Adhal bounds its own use
// of a relay). Without a cap, a drop that waits long enough dials the relay
// for as long as it waits: every peer whose punch fails is retried through
// it, again and again, and with ADHAL_JOIN_TIMEOUT=0 that is forever. Each
// dial costs the relay a session and a pairing request. Past the cap, the
// relay is not offered again; Hyperswarm goes on retrying the peer
// directly, which costs the relay nothing, and a relay the peer names is
// still followed. The listeners hear the first dial refused, once.
//
// MAX_RELAY_ATTEMPTS is sized from the 2026-11-13 trials through a real
// relay (docs/trials/20261114T0152Z): a drop that paired took one to seven
// relayed connections, and the worst failed one made 22 dials in 225 s.
// 32 leaves room above both, so a drop that would have paired through the
// relay is not cut short by its own cap, and a drop that cannot pair stops
// dialing after a few minutes rather than never.
const MAX_RELAY_ATTEMPTS = 32

/**
 * @typedef {{ count: number, max: number, capped: boolean, listeners: Set<(count: number) => void> }} RelayAttempts
 */

/**
 * @param {Buffer} key
 * @param {RelayAttempts} attempts
 * @returns {(force: boolean) => Buffer | null}
 */
function relayOnlyAfterFailedPunch (key, attempts) {
  return (force) => {
    if (!force) return null
    if (attempts.count >= attempts.max) {
      if (!attempts.capped) {
        attempts.capped = true
        for (const fn of attempts.listeners) fn(attempts.count)
      }
      return null
    }
    attempts.count++
    return key
  }
}

// Dials this swarm made through its own relay, for swarms made with one.
/** @type {WeakMap<object, RelayAttempts>} */
const relayAttemptCounts = new WeakMap()

/**
 * Calls `fn` once, with the number of dials made, the first time this
 * swarm would have dialed its relay again and did not, because it had
 * reached its cap (MAX_RELAY_ATTEMPTS). Never, for a swarm with no relay.
 * @param {any} swarm
 * @param {(count: number) => void} fn
 * @returns {() => void}
 */
function onRelayCapReached (swarm, fn) {
  const state = relayAttemptCounts.get(swarm)
  if (!state) return () => {}
  state.listeners.add(fn)
  return () => { state.listeners.delete(fn) }
}

/**
 * Whether `swarm` has stopped offering its relay, having reached its cap.
 * @param {any} swarm
 * @returns {boolean}
 */
function relayCapReached (swarm) {
  const state = relayAttemptCounts.get(swarm)
  return Boolean(state && state.capped)
}

/**
 * How many dials `swarm` has made through its own relay so far, or null
 * if it was made without one.
 * @param {any} swarm
 * @returns {number | null}
 */
function relayAttemptsOf (swarm) {
  const state = relayAttemptCounts.get(swarm)
  return state ? state.count : null
}

// WHICH CONNECTIONS WENT THROUGH A RELAY, whoever chose it: this side's
// --relay, or a relay the peer named (refusePeerRelays has why that can
// happen). hyperdht has no flag for it. What it does have: it reaches a
// relay with a bare `dht.connect(relayPublicKey)`, with no options, on the
// dialing side (lib/connect.js, relayConnection) and on the dialed side
// (lib/server.js, _relayConnection), and those are its only calls to
// dht.connect. A relayed peer stream is then connected to that relay
// socket's remote address and port (`c.rawStream.connect(socket, remoteId,
// remotePort, remoteHost)`). So a dial with no `keyPair` is a relay dial,
// since every Hyperswarm dial passes one (hyperswarm 4.17.1 index.js,
// _connect), and a peer connection whose remote is a relay's address is
// relayed. cli/test/relay.test.js fails if an upgrade changes either.

// A SECOND CONNECTION FROM THE PEER NEVER REPLACES THE DROP'S
// (docs/trials/20261126T0056Z, run B trial 16).
//
// Hyperswarm keeps one connection per peer key. When a server connection
// arrives from a key it already has one to, and the existing one has both
// read and written, it destroys the EXISTING one with "Duplicate
// connection" and keeps the new one, on the theory that the peer lost it
// and is reconnecting (hyperswarm/index.js, _handleServerConnection). A
// drop never adopts a second connection: its handshake keys and its
// transfer are bound to the one it paired on, and a second connection from
// the paired peer is ignored (samePeer). So that replacement ends the drop
// and gains nothing. In the trial, the receiver's relay retry, started a
// second before the direct connection paired, reached the sender 0.2 s
// after pairing. The sender's Hyperswarm closed the connection the receiver
// had just accepted the offer on.
//
// So once a drop has committed to a connection, this side holds it, and a
// new server connection from the same key is closed instead, as Hyperswarm
// itself does when its tie-break keeps the existing one. The receiver holds
// it from writing CONFIRM, and the sender from writing REPLY. The sender
// cannot wait until it reads CONFIRM: the receiver has paired by then, and
// a replacement in that half round trip would end the drop the same way.
// Nothing is held before that, so a connection whose far end is gone
// (UNANSWERED_CONNECTION_MS) can still be replaced by a live redial.
//
// A held connection is released when it closes. If it died without
// closing, the drop fails on it either way, since a second connection could
// not carry the drop on. Only server connections arrive this way. A dial
// this side makes is never a second connection to a held peer: Hyperswarm
// does not dial a key it already has a connection to (_connect), and one
// already in flight is the "existing" when the peer's connection arrives.
// cli/test/duplicate-connection.test.js fails if an upgrade moves the hook.
//
// Each refusal is counted against the held connection it protected, and
// connectionStats reports the count as `duplicatesRefused`. The bug this
// guards against ended 1 drop in 40 on real networks, so a run of 40 with
// no failure would be little evidence the hold works. A drop that refused a
// duplicate and still completed is.
/** @type {WeakMap<object, Map<string, any>>} */
const heldConnections = new WeakMap()
/** @type {WeakMap<object, number>} held connection -> second connections refused on its behalf */
const duplicatesRefused = new WeakMap()

/** @param {any} swarm */
function keepHeldConnections (swarm) {
  const server = swarm && swarm.server
  if (!server || typeof server.onconnection !== 'function') return
  /** @type {Map<string, any>} */
  const held = new Map()
  heldConnections.set(swarm, held)
  const onconnection = server.onconnection.bind(server)
  server.onconnection = (/** @type {any} */ socket) => {
    const key = socket && socket.remotePublicKey
    const existing = key ? held.get(Buffer.from(key).toString('hex')) : undefined
    if (existing && existing !== socket && !existing.destroyed) {
      if (typeof existing.sendKeepAlive === 'function') existing.sendKeepAlive()
      duplicatesRefused.set(existing, (duplicatesRefused.get(existing) || 0) + 1)
      socket.on('error', () => {})
      socket.destroy(new Error('Duplicate connection'))
      return
    }
    // See waitForOwnPunch. On release it comes back through here, so a
    // hold taken meanwhile, or a new dial, is checked again.
    if (waitForOwnPunch(swarm, socket, () => server.onconnection(socket))) return
    onconnection(socket)
  }
}

// AN INCOMING CONNECTION IS NOT THROWN AWAY FOR A DIAL THAT HAS NOT
// CONNECTED (docs/trials/20261128T0101Z).
//
// When a server connection arrives from a peer this side is already
// dialing, Hyperswarm keeps one of the two by key order alone
// (hyperswarm/index.js, _handleServerConnection: `expectedInitiator`). The
// existing one counts as outdated only once it has read and written, and
// a dial still punching has done neither. So for half of all drops (the
// keys are fresh per drop) an incoming connection that is already up is
// destroyed in favor of a dial that may never connect. On real networks
// that incoming connection is the relayed one: only the side that names
// the relay dials through it, so on the other side a relayed connection
// always arrives as a server connection, while that side's own punch is
// still going. The relay trace of 2026-11-28 shows all 17 relayed
// connections closed early that way, 1 to 5 ms after the relay paired
// them, each for a dial still punching, and the key order predicts every
// drop. Those dials connected, because one NAT was consistent. Where both
// are randomized, a punch never connects, and every relayed connection
// that arrives while it is going is lost.
//
// So when Hyperswarm would discard the incoming connection for a dial
// that has not opened, the connection waits instead, until the dial
// settles. If the dial opens, the incoming connection is closed as
// Hyperswarm would have closed it, and both sides end on the dial, as
// they do today. If the dial fails, Hyperswarm is given the incoming
// connection with nothing to compare it to, and keeps it. Where
// Hyperswarm would keep the incoming connection, nothing changes; it
// closes the dial itself.
//
// Why wait, rather than prefer the incoming connection outright: both
// sides decide independently, and key order is what makes them agree.
// If each side kept the other's connection over its own unopened dial,
// two dials that crossed would each be closed by the side that made the
// other one, and the drop would lose both. Waiting changes the outcome
// only once the dial has failed, when there is nothing left to agree on.
//
// The wait is bounded by the dial: hyperdht ends a punch that cannot
// succeed. Meanwhile the waiting connection is up at the peer, which may
// time it out (UNANSWERED_CONNECTION_MS, the handshake deadline); that is
// network noise there, never counted against a drop. connectionStats
// reports the wait as `punchWaitMs` on the connection that was let
// through, so a run can show where this acted.
//
// This reads Hyperswarm's private `_allConnections`, where a dial is
// listed from the moment it starts, and `connections`, where it is added
// on 'open'. cli/test/punch-wait.test.js fails if an upgrade changes
// either, or the tie-break this predicts.
/** @type {WeakMap<object, number>} connection -> ms it waited for this side's own dial */
const punchWaits = new WeakMap()

/**
 * Holds `socket` back while this side's own dial to the same peer is
 * still punching and Hyperswarm would otherwise discard `socket` for it.
 * Returns whether it did; `release` is called if the dial fails.
 * @param {any} swarm
 * @param {any} socket
 * @param {() => void} release
 * @returns {boolean}
 */
function waitForOwnPunch (swarm, socket, release) {
  const all = swarm && swarm._allConnections
  const open = swarm && swarm.connections
  const key = socket && socket.remotePublicKey
  if (!key || !all || typeof all.get !== 'function' || !open || typeof open.has !== 'function') return false
  const dial = all.get(key)
  if (!dial || dial === socket || dial.destroyed || !dial.isInitiator || open.has(dial)) return false
  if (hyperswarmKeepsNew(dial, socket)) return false

  const started = Date.now()
  socket.on('error', () => {})
  const cleanup = () => {
    dial.removeListener('open', onOpen)
    dial.removeListener('close', onClose)
    socket.removeListener('close', cleanup)
  }
  const onOpen = () => {
    cleanup()
    if (socket.destroyed) return
    if (typeof dial.sendKeepAlive === 'function') dial.sendKeepAlive()
    socket.destroy(new Error('Duplicate connection'))
  }
  const onClose = () => {
    cleanup()
    if (socket.destroyed) return
    punchWaits.set(socket, (punchWaits.get(socket) || 0) + (Date.now() - started))
    release()
  }
  dial.once('open', onOpen)
  dial.once('close', onClose)
  socket.once('close', cleanup)
  return true
}

/**
 * Hyperswarm's tie-break for a server connection `conn` arriving while
 * `existing` is listed for the same peer (hyperswarm 4.17.1 index.js,
 * _handleServerConnection): whether it keeps `conn`.
 * @param {any} existing
 * @param {any} conn
 * @returns {boolean}
 */
function hyperswarmKeepsNew (existing, conn) {
  const existingIsOutdated = existing.rawBytesRead > 0 && existing.rawBytesWritten > 0
  const expectedInitiator = Buffer.compare(Buffer.from(conn.publicKey), Buffer.from(conn.remotePublicKey)) > 0
  return existingIsOutdated || expectedInitiator === conn.isInitiator
}

/**
 * Holds `socket` against replacement by a second connection from the same
 * peer, until it closes. See keepHeldConnections.
 * @param {any} swarm
 * @param {any} socket
 */
function holdConnection (swarm, socket) {
  const held = heldConnections.get(swarm)
  const key = socket && socket.remotePublicKey
  if (!held || !key || socket.destroyed) return
  const hex = Buffer.from(key).toString('hex')
  held.set(hex, socket)
  socket.once('close', () => { if (held.get(hex) === socket) held.delete(hex) })
}

/** @type {WeakMap<object, { addresses: Set<string>, keys: Map<string, Buffer> }>} */
const relayDials = new WeakMap()

/** @param {any} swarm */
function watchRelayDials (swarm) {
  const dht = swarm && swarm.dht
  if (!dht || typeof dht.connect !== 'function') return
  /** @type {{ addresses: Set<string>, keys: Map<string, Buffer> }} */
  const state = { addresses: new Set(), keys: new Map() }
  relayDials.set(swarm, state)
  const connect = dht.connect.bind(dht)
  dht.connect = (/** @type {any} */ publicKey, /** @type {any} */ opts) => {
    const conn = connect(publicKey, opts)
    if (!opts || opts.keyPair === undefined) {
      conn.once('open', () => {
        const raw = conn.rawStream
        if (!raw || !raw.remoteHost) return
        const address = `${raw.remoteHost}:${raw.remotePort}`
        state.addresses.add(address)
        state.keys.set(address, Buffer.from(publicKey))
      })
    }
    return conn
  }
  swarm.on('connection', (/** @type {any} */ socket) => { connectionSwarms.set(socket, swarm) })
}

// The swarm each connection came from, so that connectionStats can say
// whether it is relayed without its callers passing the swarm along.
/** @type {WeakMap<object, object>} */
const connectionSwarms = new WeakMap()

/**
 * The relay `socket` is going through now, or null if it is direct. Also
 * null for a connection from a swarm createSwarm did not make, which is
 * not watched. Read it late: hyperdht can move a relayed connection onto a
 * direct path, never the reverse.
 * @param {any} socket
 * @returns {Buffer | null} the relay's public key
 */
function relayOf (socket) {
  const swarm = socket && connectionSwarms.get(socket)
  const state = swarm && relayDials.get(swarm)
  const raw = socket && socket.rawStream
  if (!state || !raw || !raw.remoteHost) return null
  return state.keys.get(`${raw.remoteHost}:${raw.remotePort}`) || null
}

/**
 * Whether `socket` is going through a relay now: true or false for a
 * connection from a swarm createSwarm made, null for any other.
 * @param {any} socket
 * @returns {boolean | null}
 */
function isRelayed (socket) {
  if (!socket || !connectionSwarms.has(socket)) return null
  return relayOf(socket) !== null
}

// The one hole punch hyperdht refuses outright. When both this side's NAT
// and the peer's are randomized -- a new external port per destination --
// hyperdht aborts the attempt before punching (6.34.0 and 6.36.0, lib/connect.js,
// HOLEPUNCH_DOUBLE_RANDOMIZED_NATS), because no punch can work. Without a
// relay, that pair cannot connect at all.
//
// Hyperswarm swallows the error: its own handler on the dialed connection
// only decides whether to relay, and no 'connection' ever fires. So a drop
// between two randomized NATs used to sit out its whole join timeout and
// then blame the code ("check both sides are using the same code"). Found
// 2026-11-04, with both machines on one ProtonVPN exit: 0 of 80 trials.
//
// The error is seen on the dialing side only. The side being dialed is
// told the attempt was aborted, without the reason.
const HOLEPUNCH_REFUSED = 'HOLEPUNCH_DOUBLE_RANDOMIZED_NATS'

// The other punch-class failures: a punch that hyperdht tried, or was told
// it could not try, and that did not connect. These are the codes on which
// Hyperswarm retries through a relay, when it has one (shouldForceRelaying
// in hyperswarm 4.17.1 index.js), less the refusal above, which is counted
// on its own. Each comes after the peer answered the connection's
// handshake, so a live peer was found.
const HOLEPUNCH_FAILED = new Set(['HOLEPUNCH_ABORTED', 'CANNOT_HOLEPUNCH', 'REMOTE_NOT_HOLEPUNCHABLE'])

/** @type {WeakMap<object, { count: number, listeners: Set<() => void>, failedListeners: Set<() => void> }>} */
const refusedPunches = new WeakMap()

// Wraps the swarm's dht.connect so each connection Hyperswarm dials also
// reports that one refusal to us. Another 'error' listener changes nothing
// for Hyperswarm's own (see the sink above). A swarm this module did not
// create is not watched, and reports no refusals.
/** @param {any} swarm */
function watchRefusedPunches (swarm) {
  const dht = swarm && swarm.dht
  if (!dht || typeof dht.connect !== 'function') return
  /** @type {{ count: number, listeners: Set<() => void>, failedListeners: Set<() => void> }} */
  const state = { count: 0, listeners: new Set(), failedListeners: new Set() }
  refusedPunches.set(swarm, state)
  const connect = dht.connect.bind(dht)
  dht.connect = (/** @type {any[]} */ ...args) => {
    const conn = connect(...args)
    conn.on('error', (/** @type {any} */ err) => {
      if (!err) return
      if (err.code === HOLEPUNCH_REFUSED) {
        state.count++
        for (const fn of state.listeners) fn()
      } else if (HOLEPUNCH_FAILED.has(err.code)) {
        for (const fn of state.failedListeners) fn()
      }
    })
    return conn
  }
}

/**
 * Calls `fn` for each hole punch that fails on this swarm from now on, for
 * any reason in HOLEPUNCH_FAILED, until the returned function is called.
 * A refusal (onRefusedPunch) is not one of them.
 * @param {any} swarm
 * @param {() => void} fn
 * @returns {() => void}
 */
function onFailedPunch (swarm, fn) {
  const state = refusedPunches.get(swarm)
  if (!state) return () => {}
  state.failedListeners.add(fn)
  return () => { state.failedListeners.delete(fn) }
}

/**
 * Calls `fn` for each hole punch hyperdht refuses on this swarm from now
 * on, until the returned function is called.
 * @param {any} swarm
 * @param {() => void} fn
 * @returns {() => void}
 */
function onRefusedPunch (swarm, fn) {
  const state = refusedPunches.get(swarm)
  if (!state) return () => {}
  state.listeners.add(fn)
  return () => { state.listeners.delete(fn) }
}

// REFUSING A RELAY THE PEER NAMES (--refuse-peer-relay).
//
// hyperdht pairs a connection through a relay named in the peer's
// handshake payload, whatever this side's own relay setting: the side
// being dialed follows the dialer's choice (hyperdht 6.36.0,
// lib/server.js, `if (relayThrough || remotePayload.relayThrough)`), and
// the dialer follows the dialed side's (lib/connect.js, relayConnection).
// It has no option to decline. The peer is unauthenticated at that point,
// before the PAKE, so anyone who finds the topic can make this side
// connect to a relay of their choosing (THREAT-MODEL.md section 8, which
// accepts that by default; docs/UPSTREAM-HYPERDHT.md section 1, which
// proposes the upstream option that would replace this).
//
// Both sides build their handshake through a `createHandshake` factory,
// so a wrapper around hyperdht's own NoiseWrap can clear `relayThrough`
// from the peer's decoded payload before hyperdht acts on it. Refused, the
// relay is never contacted from this side: no pairing, no bytes, and this
// side's address never reaches the relay. The peer learns nothing; it
// waits out its own 15 s relay timeout. This side's own relay setting is
// untouched, since only the PEER's payload is filtered.
//
// Two internals carry it, and neither is public API: lib/noise-wrap.js,
// and `server.createHandshake` being a property read on each handshake
// (lib/server.js, `this.createHandshake(this._keyPair, null)`). Checked
// unchanged from 6.34.0 to 6.36.0. If an upgrade changes either, the hook
// is refused here when it is missing, and cli/test/peer-relay.test.js
// fails when it is present but no longer refuses.
//
// The dialing half (a dialed side naming a relay) is installed but never
// arises between two Adhal peers: a dialed Adhal side names none.
//
// THE SAME HOOK OBSERVES, ON EVERY SWARM. Without --refuse-peer-relay it
// changes nothing and only counts the relays peers named, so a drop that
// times out can tell "no relay was tried" from "the peer's relay was
// tried and nothing came through it" (timeoutMessage). Before this, the
// side without --relay advised passing --relay at either end, when the
// other end already had (docs/trials/20261125T0147Z). Observing fails
// open: if the hook is missing, nothing is counted and the advice is what
// it was. Refusing still fails closed.

/** @type {WeakMap<object, { count: number, listeners: Set<(refused: number) => void> }>} */
const peerRelayRefusals = new WeakMap()

/** @type {WeakMap<object, { count: number }>} relays peers named, refused or not */
const peerRelayOffers = new WeakMap()

/**
 * How many times a peer has named a relay in its handshake with `swarm`
 * so far, or null if this swarm cannot tell (a swarm createSwarm did not
 * make, or a hyperdht without the hook).
 * @param {any} swarm
 * @returns {number | null}
 */
function peerRelayOffersOf (swarm) {
  const state = peerRelayOffers.get(swarm)
  return state ? state.count : null
}

/** @param {any} swarm */
function refusePeerRelays (swarm) {
  watchPeerRelays(swarm, { refuse: true })
}

/**
 * @param {any} swarm
 * @param {{ refuse: boolean }} options
 */
function watchPeerRelays (swarm, { refuse }) {
  const dht = swarm && swarm.dht
  const server = swarm && swarm.server
  if (!dht || typeof dht.connect !== 'function' || !server ||
      typeof server.createHandshake !== 'function' ||
      typeof NoiseWrap !== 'function' || typeof NoiseWrap.prototype.recv !== 'function') {
    // Fail closed: a refusal that silently does nothing is worse than none.
    if (refuse) throw new Error('refusePeerRelay: this hyperdht has no handshake hook to refuse a peer\'s relay with')
    return
  }
  // Installed once per swarm. refusePeerRelays on a swarm that already
  // observes turns refusing on rather than wrapping the handshake twice.
  if (refuse) peerRelayRefusals.set(swarm, { count: 0, listeners: new Set() })
  if (peerRelayOffers.has(swarm)) return
  const offers = { count: 0 }
  peerRelayOffers.set(swarm, offers)

  /** @param {any} keyPair @param {any} remotePublicKey */
  const createHandshake = (keyPair, remotePublicKey) => {
    const handshake = new NoiseWrap(keyPair, remotePublicKey)
    const recv = handshake.recv.bind(handshake)
    handshake.recv = (/** @type {any} */ buf) => {
      const payload = recv(buf)
      if (payload && payload.relayThrough) {
        offers.count++
        const state = peerRelayRefusals.get(swarm)
        if (state) {
          payload.relayThrough = null
          state.count++
          for (const fn of state.listeners) fn(state.count)
        }
      }
      return payload
    }
    return handshake
  }

  server.createHandshake = createHandshake
  const connect = dht.connect.bind(dht)
  dht.connect = (/** @type {any} */ publicKey, /** @type {any} */ opts = {}) =>
    connect(publicKey, { ...opts, createHandshake })
}

/**
 * Calls `fn` for each relay a peer named that this swarm refused, with
 * the count so far, until the returned function is called. A swarm made
 * without `refusePeerRelay` refuses none.
 * @param {any} swarm
 * @param {(refused: number) => void} fn
 * @returns {() => void}
 */
function onPeerRelayRefused (swarm, fn) {
  const state = peerRelayRefusals.get(swarm)
  if (!state) return () => {}
  state.listeners.add(fn)
  return () => { state.listeners.delete(fn) }
}

// How often we re-run our own DHT lookup while waiting for a peer.
//
// Hyperswarm's PeerDiscovery only re-queries on its own REFRESH_INTERVAL
// of 10 minutes plus up to 2 minutes of jitter (see
// hyperswarm/lib/peer-discovery.js). A topic announce is not instantly
// visible network-wide: it propagates to the nodes closest to the topic,
// and a lookup only finds it if it happens to query a node that already
// has the record. So if both sides join at the same moment, the loser of
// that race finds nothing and then sits idle for ten-plus minutes.
//
// Measured on a home NAT with both peers starting simultaneously: the
// connection either completed in ~5s or never completed at all -- 5 of 11
// runs succeeded, and raising the timeout from 30s to 120s did not rescue
// a single stuck run. Gating the client on the server's announce having
// flushed made 4 of 4 runs succeed. Re-querying on our own much shorter
// schedule fixes the same race without depending on who started first.
//
// CAUTION, AND WHY THIS IS NOW CONFIGURABLE: the evidence behind 4000 is
// entirely from peers on ONE machine (`demo:swarm` spawns both locally),
// where the hole punch is trivial. It is only validated as a fix for the
// *client*-side lookup race.
//
// For a peer joined with `server: true`, `PeerDiscovery._refresh()` issues
// a DHT *announce*, not a lookup (hyperswarm/lib/peer-discovery.js picks
// `dht.announce` over `dht.lookup` when announcing). Re-announcing every
// four seconds therefore re-registers holepunch relay state continuously,
// and a sender that harvested relay addresses from one announce may be
// punching against state that has already been replaced. That costs
// nothing when both peers are local and relay state is irrelevant; on two
// firewalled NATs across ISPs it is a live suspect for a punch that fails
// silently on both sides.
//
// ADHAL_REFRESH_INTERVAL exists to test that without editing code: set it
// to 30000 to match scratch-serve.js (which is observed to accept
// cross-ISP connections), or 0 to fall back to Hyperswarm's own 10-minute
// schedule. Do not change this default until there is cross-ISP evidence
// for the new value.
const REFRESH_INTERVAL = 4000

// Re-runs the DHT lookup/announce for `discovery` every `interval` ms
// until `isSettled()` reports we're done. Returns a stop function.
// `interval: 0` disables our own refreshing entirely, leaving Hyperswarm's
// internal schedule as the only one.
//
// Refresh errors are deliberately swallowed: a single failed re-query is
// transient and shouldn't abort a drop that the next tick may complete.
// The caller's timeout remains the backstop for "never connected".
/**
 * @param {{ refresh: (opts?: object) => Promise<unknown> }} discovery
 * @param {() => boolean} isSettled
 * @param {number} [interval]
 */
function keepRefreshing (discovery, isSettled, interval = REFRESH_INTERVAL) {
  if (!interval) return () => {}
  const timer = setInterval(() => {
    if (isSettled()) return
    discovery.refresh({ client: true, server: true }).catch(() => {})
  }, interval)
  return () => clearInterval(timer)
}

// Distinguishes the two ways a join can time out, because they have
// nothing to do with each other and the old message ("timed out looking
// for a peer") described only the first while being emitted for both.
//
// Zero candidates means discovery genuinely found nobody: wrong code, or
// the other side is not running or has not announced yet. One or more
// candidates means the DHT and the punch both worked and the handshake did
// not -- a completely different investigation, and the one that actually
// cost a debugging session.
function timeoutMessage (phase, timeout, candidates, refused = 0, { failed = 0, relay = false, relayAttempts = 0, relayCapped = false, peerRelays = 0, relayedCandidates = 0, counted = 0 } = {}) {
  const head = `timed out after ${timeout}ms ${phase}: no peer ever connected. `
  // How a relay is given, for the advice below. Named for the CLI, which
  // is where these messages are read.
  const giveRelay = 'A relay can connect this pair: run the drop again with --relay=<key> at either end'
  // THE PEER ALREADY GAVE ONE. This side passed no --relay, but a peer named
  // its own in the handshake, and hyperdht followed it (watchPeerRelays).
  // Advising --relay "at either end" here sent people to fix what was not
  // broken (docs/trials/20261125T0147Z): the relay was tried, and nothing
  // came through it to this side.
  const peerRelayTried = !relay && peerRelays > 0
  const peerRelayNote = 'The peer named a relay of its own, and a connection through it never reached this side. ' +
    'Check that the relay is running, and reachable from this side as well as the peer\'s: ' +
    'this side uses it without a --relay of its own'
  // All checked before the advice about the code, which would be wrong
  // here: a peer was found, and the punch to it did not connect.
  if (candidates === 0 && relay && relayAttempts > 0 && (refused > 0 || failed > 0)) {
    const why = refused > 0
      ? `hyperdht refused ${refused} hole punch(es), because this side's NAT and the peer's are both randomized`
      : `${failed} hole punch(es) to a peer failed`
    const tried = relayCapped
      ? `was tried ${relayAttempts} time(s) without connecting, the most one drop tries`
      : `was tried ${relayAttempts} time(s) without connecting`
    return head + `${why}, and the relay given with --relay ${tried}. ` +
      'Check that the relay is running and reachable from both sides, and that the peer did not pass --refuse-peer-relay'
  }
  if (candidates === 0 && refused > 0) {
    return head +
      `hyperdht refused ${refused} hole punch(es), because this side's NAT and the peer's are both ` +
      'randomized, which a VPN at both ends usually causes. No direct connection is possible ' +
      'between two randomized NATs. ' +
      (peerRelayTried ? peerRelayNote : `${relay ? 'Turn' : `${giveRelay}, or turn`} the VPN off at one end`)
  }
  if (candidates === 0 && failed > 0) {
    return head +
      `A peer was found, but ${failed} hole punch(es) to it failed, so this path did not connect directly` +
      (relay ? '' : `. ${peerRelayTried ? peerRelayNote : giveRelay}`)
  }
  if (candidates === 0) {
    return `timed out after ${timeout}ms ${phase}: no peer ever connected ` +
      '(check both sides are using the same code, and that the other side ' +
      'has printed its "announced" line)'
  }
  // EVERY CANDIDATE CAME THROUGH A RELAY, AND NONE FAILED THE CODE. The
  // generic sentence below blames the handshake, which is wrong here: the
  // connections closed before a HELLO or a REPLY could be judged, and in
  // the relayed runs of 2026-11-13 and 2026-11-24 the peer's side never
  // saw them at all (docs/trials/20261125T0147Z).
  if (relayedCandidates > 0 && relayedCandidates === candidates && counted === 0) {
    return `timed out after ${timeout}ms ${phase}: ${candidates} connection(s) came through a relay, and each ` +
      'closed before the readiness handshake, so none could prove the code. The code is not the problem: ' +
      'no candidate failed the code check. A relayed connection that closes this early may never have ' +
      'reached the peer: if its log shows no connection, check that the relay is running, and reachable ' +
      'from both sides'
  }
  return `timed out after ${timeout}ms ${phase}: ${candidates} peer(s) connected ` +
    'but none completed the readiness handshake -- discovery and hole punching ' +
    'worked, so this is a handshake or application-layer failure, not a DHT one ' +
    '(the per-candidate lines say which of them failed the PAKE confirmation)'
}

// The same distinction, carried as a code rather than as prose.
//
// engine/scratch-trials.js classified these two outcomes by regex-matching
// the sentences above, which made the project's own measurement instrument
// depend on their wording. The message stays exactly as it was -- it is
// the useful thing for a human to read -- and the code is what anything
// automated should switch on. See engine/src/errors.js.
/**
 * @param {string} phase
 * @param {number} timeout
 * @param {number} candidates
 * @param {number} [refused] hole punches hyperdht refused (HOLEPUNCH_REFUSED)
 * @param {{ failed?: number, relay?: boolean, relayAttempts?: number, relayCapped?: boolean, peerRelays?: number, relayedCandidates?: number, counted?: number }} [punch]
 *   `failed` hole punches that failed otherwise (HOLEPUNCH_FAILED);
 *   `relay` whether this side had a relay; `relayAttempts` dials made
 *   through it; `relayCapped` whether they reached MAX_RELAY_ATTEMPTS;
 *   `peerRelays` how many times a peer named a relay of its own;
 *   `relayedCandidates` candidates that came through a relay; `counted`
 *   candidates that failed the code check (attempts.js)
 *
 * Still ERR_NO_PEER when punches were refused or failed: nothing
 * connected, which is what that code means. `holepunchRefused`,
 * `holepunchFailed`, and `relayAttempts` are what say why.
 */
function timeoutError (phase, timeout, candidates, refused = 0, punch = {}) {
  const { failed = 0, relayAttempts = 0, relayCapped = false, peerRelays = 0, relayedCandidates = 0 } = punch
  return new TransferError(
    candidates === 0 ? 'ERR_NO_PEER' : 'ERR_NO_HANDSHAKE',
    timeoutMessage(phase, timeout, candidates, refused, punch),
    {
      candidates,
      timeout,
      ...(refused > 0 ? { holepunchRefused: refused } : {}),
      ...(failed > 0 ? { holepunchFailed: failed } : {}),
      ...(relayAttempts > 0 ? { relayAttempts } : {}),
      ...(relayCapped ? { relayCapped } : {}),
      ...(peerRelays > 0 ? { peerRelays } : {}),
      ...(relayedCandidates > 0 ? { relayedCandidates } : {})
    }
  )
}

// AFTER PAIRING, A LATE CANDIDATE IS TOLD THE DROP IS TAKEN (PROTOCOL.md
// section 4, DECLINE; W15a). The code is a bearer capability, so a second
// person holding it -- a forwarded code, one read off a shared screen, or
// someone racing the intended peer -- can complete the handshake just as
// the first did. Before this, whoever confirmed second was simply never
// answered and waited out its own timeout with no idea why, while the
// winner's human had no idea there had been a race at all.
//
// Now both acceptOnce and connectOnce keep answering candidates after they
// resolve. A late candidate runs the SAME handshake code as the one that
// paired -- same per-connection scalars, same deadline, same backoff, same
// sid check, same attempt cap -- so there is no second implementation to
// drift. One that confirms is sent a single sealed frame,
// DECLINE{code: ERR_DROP_TAKEN}, and closed. Only a peer that proved the
// secret learns the drop was taken, which is exactly the audience that
// needs to: the other human in the race.
//
// A late candidate that fails its confirmation is still counted: guessing
// does not become free because a transfer is running. If that burns the
// cap, answering stops -- the transfer already under way is not touched.
//
// Answering stops when the caller calls `stopAnswering()` from the
// resolved value, or when it destroys the swarm, which every CLI does in a
// `finally` once the transfer ends.

// How long a late candidate's socket is given to flush the DECLINE before
// it is destroyed. Only bounds a peer that never closes its end.
const LATE_FLUSH_MS = 2000

const DROP_TAKEN_REASON = 'this drop code has already been used by another peer'

// A second connection from the peer we paired with is Hyperswarm's own
// duplicate-connection handling, not a candidate, and is left alone.
/**
 * @param {any} peerInfo
 * @param {any} paired
 * @returns {boolean}
 */
function samePeer (peerInfo, paired) {
  const a = peerInfo && peerInfo.publicKey
  const b = paired && paired.publicKey
  return Boolean(a && b && Buffer.isBuffer(a) && a.equals(b))
}

// Seals the one frame a late candidate gets and closes. `first` is any
// handshake message that must precede it -- the receiver's CONFIRM, without
// which the late sender never finishes its handshake to read the DECLINE.
/**
 * @param {any} socket
 * @param {{ sendKey: Buffer, receiveKey: Buffer }} keys
 * @param {Buffer | null} first
 */
function declineLate (socket, { sendKey, receiveKey }, first) {
  socket.on('error', () => {})
  const channel = new Channel({ sendKey, receiveKey, onMessage: () => {} })
  if (first) socket.write(first)
  socket.end(channel.seal(TYPE_DECLINE, declineBody(DROP_TAKEN_REASON, ERR_DROP_TAKEN)))
  // The one frame this connection will ever carry is sealed (Q-18).
  channel.wipe()
  const timer = setTimeout(() => socket.destroy(), LATE_FLUSH_MS)
  if (typeof timer.unref === 'function') timer.unref()
  socket.once('close', () => clearTimeout(timer))
}

// Arms UNANSWERED_CONNECTION_MS for one candidate: `onDead` runs if its UDX
// stream has received no packet by then. Only a Hyperswarm connection has
// a raw stream to ask, so anything else (a test's duplex pair) is left to
// the handshake deadline alone.
/**
 * @param {any} socket
 * @param {number} ms
 * @param {(err: Error) => void} onDead
 * @returns {NodeJS.Timeout | null}
 */
function watchForAnswer (socket, ms, onDead) {
  if (!ms || !socket.rawStream || typeof socket.rawStream.packetsReceived !== 'number') return null
  const timer = setTimeout(() => {
    const raw = socket.rawStream
    if (raw && raw.packetsReceived === 0) {
      onDead(new Error(
        `opened, but no packet arrived from the peer within ${ms}ms: its end of the ` +
        'connection is gone (see UNANSWERED_CONNECTION_MS in engine/src/swarm.js)'
      ))
    }
  }, ms)
  if (typeof timer.unref === 'function') timer.unref()
  return timer
}

// Classifies an address without recording it. `null` for no address.
/** @param {string | null | undefined} host */
function addressKind (host) {
  if (!host) return null
  let h = String(host).toLowerCase()
  if (h.startsWith('::ffff:') && h.includes('.')) h = h.slice(7)
  const v4 = h.match(/^(\d+)\.(\d+)\.(\d+)\.(\d+)$/)
  if (v4) {
    const [a, b] = [Number(v4[1]), Number(v4[2])]
    if (a === 127) return 'loopback'
    if (a === 10 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168)) return 'private'
    if (a === 100 && b >= 64 && b <= 127) return 'cgnat'
    if (a === 169 && b === 254) return 'link-local'
    return 'public'
  }
  if (h === '::1') return 'loopback'
  if (/^f[cd]/.test(h)) return 'private'
  if (/^fe[89ab]/.test(h)) return 'link-local'
  return 'public'
}

// What the transport saw on one connection, from UDX's own counters, for
// reporting on a drop once it has ended: the CLIs' --json `done` and
// `failed` (CLI-CONTRACT.md section 3.5), and the trial harnesses. Counts
// and the kind of the peer's address, never the address itself.
//
// Added on 2026-11-03, after a VPN trial's sender waited out its whole
// RESULT_TIMEOUT_MS on a path that had gone silent, and nothing recorded
// could say whether its data was still unacknowledged or what its RTT had
// grown to. `inflight` above 0 at the end is data the peer never acked.
//
// Safe to call after the socket has closed: the counters live in a buffer
// UDX allocates on the JS side. `rttMs` is UDX's smoothed RTT. null for
// anything without a raw stream, such as a test's duplex pair.
// `duplicatesRefused` is not UDX's: it is how many second connections from
// the peer this side closed to keep this one (keepHeldConnections).
// Nor is `punchWaitMs`: how long this connection was held back while this
// side's own dial to the peer was still punching (waitForOwnPunch).
//
// `lan` is whether the connection came over the LAN path (./lan.js). A LAN
// connection is TCP, which has no counters like UDX's: it reports its
// address kind and its bytes, and null for the rest.
/**
 * @param {any} socket
 * @returns {{ lan: boolean, relayed: boolean | null, remoteKind: string | null, rttMs: number | null, mtu: number | null, retransmits: number | null, rtoCount: number | null, fastRecoveries: number | null, inflight: number | null, packetsSent: number | null, packetsReceived: number | null, bytesSent: number, bytesReceived: number, duplicatesRefused: number, punchWaitMs: number } | null}
 */
function connectionStats (socket) {
  const lan = lanTransportOf(socket)
  if (lan) {
    return {
      lan: true,
      relayed: false,
      remoteKind: addressKind(lan.remoteAddress),
      rttMs: null,
      mtu: null,
      retransmits: null,
      rtoCount: null,
      fastRecoveries: null,
      inflight: null,
      packetsSent: null,
      packetsReceived: null,
      bytesSent: lan.bytesSent,
      bytesReceived: lan.bytesReceived,
      duplicatesRefused: 0,
      punchWaitMs: 0
    }
  }
  const raw = socket && socket.rawStream
  if (!raw || typeof raw.packetsReceived !== 'number') return null
  return {
    lan: false,
    // Whether it ended going through a relay (isRelayed). When it did,
    // remoteKind is the relay's address kind, not the peer's.
    relayed: isRelayed(socket),
    remoteKind: addressKind(raw.remoteHost),
    rttMs: raw.rtt,
    mtu: raw.mtu,
    retransmits: raw.retransmits,
    rtoCount: raw.rtoCount,
    fastRecoveries: raw.fastRecoveries,
    inflight: raw.inflight,
    packetsSent: raw.packetsTransmitted,
    packetsReceived: raw.packetsReceived,
    bytesSent: raw.bytesTransmitted,
    bytesReceived: raw.bytesReceived,
    duplicatesRefused: duplicatesRefused.get(socket) || 0,
    punchWaitMs: punchWaits.get(socket) || 0
  }
}

// Joins `topic` and resolves with the first peer to complete the readiness
// handshake *and* prove it knows the code. One drop, one peer -- the Hyperswarm work
// doesn't need to handle multiple simultaneous peers, but it does need to
// survive peers that connect and then vanish, and peers that connect
// without any right to, which is what the exchange above is for.
//
// Both accept/connect join with the (default) server:true, client:true --
// matching Hyperswarm's own basic README example. An earlier version of
// this code split roles asymmetrically (receiver server-only, sender
// client-only), which turned out to break the connection: the server
// side's 'connection' event never fired even though the client believed
// it had connected. Verified empirically against an isolated hyperdht
// testnet; joining symmetrically on both sides fixed it.
//
// `onAnnounced` fires once our announce has flushed, i.e. once we are
// actually discoverable. Callers should wait for it before telling a
// human the drop code is ready to use -- showing the code earlier invites
// exactly the lookup-before-announce race described above.
/**
 * @param {InstanceType<typeof Hyperswarm>} swarm
 * @param {Buffer} topic
 * @param {{
 *   secret: string,
 *   nameplate: string,
 *   timeout?: number,
 *   refreshInterval?: number,
 *   handshakeTimeout?: number,
 *   unansweredTimeout?: number,
 *   caps?: string[],
 *   signal?: AbortSignal,
 *   onAnnounced?: (info: { path: 'dht' | 'lan' }) => void,
 *   onCandidate?: (peerInfo: any) => void,
 *   attemptCap?: InstanceType<typeof AttemptCap>,
 *   lan?: boolean | import('./lan').LanOptions,
 *   onLanUnavailable?: (err: Error) => void,
 *   onCandidateDropped?: (peerInfo: any, reason: string, code: string | undefined, counted: boolean) => void,
 *   onDropTaken?: (peerInfo: any) => void,
 *   onHolepunchRefused?: (refused: number) => void,
 *   onHolepunchFailed?: (failed: number) => void
 * }} options not optional, because `secret` and `nameplate` are not
 *   `attemptCap` counts failed confirmations for THIS drop (section 6);
 *   one is created per join, so burning it burns only this drop.
 *   `unansweredTimeout` is UNANSWERED_CONNECTION_MS unless a test needs
 *   otherwise; 0 turns the check off, leaving the handshake deadline.
 *   `secret` and `nameplate` are the two halves of the drop code -- see
 *   splitCode in ./code.js and resolveCode in ./resolve-code.js. The
 *   secret is the PAKE password and must be the canonical form.
 *   `caps` is the capability set this receiver advertises in HELLO, all
 *   it knows by default. A receiver writing to a sink leaves out
 *   `resume`, having no partial to resume from; what both sides act on is
 *   still the intersection, from the transcript.
 *   `onDropTaken` hears each late candidate that proved the secret and
 *   was told the drop is taken (see declineLate); after pairing, a late
 *   candidate that fails is reported through `onCandidateDropped` only if
 *   its failure was counted.
 *   `onHolepunchRefused` hears each hole punch hyperdht refused because
 *   both NATs are randomized (see HOLEPUNCH_REFUSED), with the count so
 *   far. It is not a failure: the drop goes on waiting, because a peer on
 *   the topic need not be the intended one, and refusing to wait for the
 *   real peer because of a stranger's NAT would let anyone who finds the
 *   topic end the drop. The count is on the timeout error as
 *   `holepunchRefused`.
 *   `onHolepunchFailed` hears each hole punch that failed for any other
 *   reason (see HOLEPUNCH_FAILED), with the count so far. Not a failure
 *   either, for the same reason. With a relay, Hyperswarm retries that
 *   peer through it; without one, the timeout error says a relay could
 *   connect the pair, and carries the count as `holepunchFailed`.
 *   `lan` turns on LAN discovery (./lan.js, docs/LAN-DISCOVERY.md) in
 *   parallel with the DHT: true for the defaults, or options for tests.
 *   Off unless asked for: the CLIs turn it on unless --no-lan.
 *   `onAnnounced` then fires on whichever path is ready first, with that
 *   path, and a DHT that cannot be reached does not end the drop while
 *   the LAN path is up. `onLanUnavailable` hears why the LAN path could
 *   not start; the drop goes on over the DHT.
 * @returns {Promise<{
 *   socket: any, peerInfo: any, pending: Buffer | null,
 *   sendKey: Buffer, receiveKey: Buffer, caps: string[],
 *   stopAnswering: () => void
 * }>}
 *   `sendKey`/`receiveKey` are this side's directional channel keys
 *   (k_r2s and k_s2r respectively for a receiver). Pass both to
 *   receiveFile, which seals every frame under them. `stopAnswering`
 *   stops telling late candidates the drop is taken.
 */
function acceptOnce (swarm, topic, { secret, nameplate, timeout = 30000, refreshInterval = REFRESH_INTERVAL, handshakeTimeout = HANDSHAKE_TIMEOUT_MS, unansweredTimeout = UNANSWERED_CONNECTION_MS, attemptCap = new AttemptCap(), caps, signal, lan = false, onAnnounced, onCandidate, onCandidateDropped, onDropTaken, onHolepunchRefused, onHolepunchFailed, onLanUnavailable }) {
  // Validated up front rather than per connection, and required rather
  // than defaulted. A missing secret can only mean a caller that was not
  // updated for v2, and the failure mode of quietly carrying on without
  // one is the exact hole this function exists to close: it would accept
  // any stranger who found the topic, silently and forever.
  //
  // Up front matters as much as strict: the per-connection construction
  // below would throw identically for every candidate, so a bad secret
  // would present as "every peer failed the handshake" -- the most
  // expensive misdiagnosis available, because it looks like a network
  // problem.
  assertHandshakeInputs(secret, nameplate)
  return new Promise((resolve, reject) => {
    let settled = false
    // Separate from `settled`: pairing settles the promise but keeps the
    // listener, so late candidates can be told the drop is taken. Every
    // per-candidate check below is on this, not on `settled`.
    let listening = true
    /** @type {any} */
    let paired = null
    let candidates = 0
    /** @type {(() => void) | null} */
    let stopRefreshing = null
    // Hole punches hyperdht refused while this join waited; see onHolepunchRefused.
    let refused = 0
    const stopWatchingRefused = onRefusedPunch(swarm, () => {
      if (settled) return
      refused++
      if (onHolepunchRefused) onHolepunchRefused(refused)
    })
    // And those that failed otherwise; see onHolepunchFailed.
    let failed = 0
    const stopWatchingFailed = onFailedPunch(swarm, () => {
      if (settled) return
      failed++
      if (onHolepunchFailed) onHolepunchFailed(failed)
    })
    const stopWatching = () => { stopWatchingRefused(); stopWatchingFailed() }
    // Dials through this side's relay before this join, so the timeout
    // counts only its own.
    const relayAttemptsBefore = relayAttemptsOf(swarm)
    // And the relays peers named, and the code-check failures, during it.
    const peerRelaysBefore = peerRelayOffersOf(swarm) ?? 0
    const countedBefore = attemptCap.attempts
    let relayedCandidates = 0
    const punchSummary = () => {
      const now = relayAttemptsOf(swarm)
      return {
        failed,
        relay: now !== null,
        relayAttempts: now === null ? 0 : now - /** @type {number} */ (relayAttemptsBefore),
        relayCapped: relayCapReached(swarm),
        peerRelays: (peerRelayOffersOf(swarm) ?? 0) - peerRelaysBefore,
        relayedCandidates,
        counted: attemptCap.attempts - countedBefore
      }
    }

    // The LAN path (./lan.js), when `lan` is on. `lanUp` once its first
    // beacon is out; `lanDown` once it has failed to start. The two errors
    // are kept because a drop fails on them only when both paths have
    // (LAN-DISCOVERY.md section 3, "Neither path can end the other").
    /** @type {{ stopBeacons: () => void, close: () => void, destroyAll: () => void } | null} */
    let lanSide = null
    let lanClosed = false
    let lanUp = false
    let lanDown = !lan
    /** @type {Error | null} */
    let dhtError = null
    let announced = false
    const closeLan = () => {
      lanClosed = true
      if (lanSide) lanSide.close()
    }
    // Destroying the swarm ends the drop, and every LAN connection with
    // it, the paired one included: Hyperswarm does the same for its own.
    const destroyLan = () => {
      lanClosed = true
      if (lanSide) lanSide.destroyAll()
    }
    /** @param {'dht' | 'lan'} path */
    const announce = (path) => {
      if (settled || announced) return
      announced = true
      if (onAnnounced) onAnnounced({ path })
    }

    const stopListening = () => {
      listening = false
      swarm.removeListener('connection', onConnection)
      closeLan()
    }

    const finish = () => {
      settled = true
      if (timer) clearTimeout(timer)
      if (stopRefreshing) stopRefreshing()
      stopWatching()
      if (signal) signal.removeEventListener('abort', onAbort)
      // Paired, or ended: no more beacons. The listener stays until
      // stopListening, so a late sender is still told the drop is taken.
      if (lanSide) lanSide.stopBeacons()
    }

    // Waiting for a peer is the likeliest moment for a human to give up --
    // it is the only part of a drop that can take 30 seconds with nothing
    // to show -- and until that work there was no path to cancel it at all.
    //
    // CAREFUL: this removes OUR listener, stops OUR timer, and rejects. It
    // must not destroy the swarm. The swarm belongs to the caller, which
    // may still need it (and does: every CLI destroys it in a `finally`,
    // after this rejection has propagated).
    function onAbort () {
      if (settled) return
      finish()
      stopListening()
      reject(abortError(0, signal.reason))
    }

    const timer = timeout
      ? setTimeout(() => {
        if (settled) return
        finish()
        stopListening()
        reject(timeoutError('waiting for a peer', timeout, candidates, refused, punchSummary()))
      }, timeout)
      : null

    function onConnection (socket, peerInfo) {
      if (!listening) return
      if (paired && samePeer(peerInfo, paired)) {
        // Hyperswarm deduplicates its own connections; a LAN one from the
        // paired peer is ours to close.
        if (isLan(socket)) socket.destroy()
        return
      }
      candidates++
      if (isRelayed(socket)) relayedCandidates++
      if (!paired && onCandidate) onCandidate(peerInfo)

      // SECTION 3.2 TRAP #1, AND THE LINE THAT SATISFIES IT. Constructing
      // the Initiator here -- inside the per-connection handler -- is what
      // makes `ya` and `sid` per connection rather than per drop. Draft
      // section 9.9 makes scalar reuse a MUST NOT, and this engine is
      // unusually exposed to it: a topic routinely accumulates several
      // dials (see MAX_PARALLEL) and Hyperswarm produces two connections
      // per peer, so hoisting this out of the handler to save 2 ms would
      // not be an exotic slip -- reuse would be the ordinary case.
      //
      // It is also why ./handshake.js offers no way to inject a scalar or
      // a sid: there is no correct caller for one.
      const handshake = new Initiator({ secret, nameplate, caps })
      const reader = new MessageReader()
      /** @type {NodeJS.Timeout | null} */
      let helloTimer = null

      // See HANDSHAKE_TIMEOUT_MS: a candidate that goes quiet mid-
      // handshake is dropped on its own schedule rather than holding a
      // connection slot until the whole drop times out.
      //
      // The attempt cap's backoff is added to the budget rather than
      // spent out of it. Without that, a delayed HELLO could be dropped
      // before it was even written -- the defense would be timing out its
      // own handshakes and reporting them as peers that never confirmed.
      const candidateBudget = handshakeTimeout
        ? handshakeTimeout + attemptCap.delayMs()
        : 0
      const deadline = candidateBudget
        ? setTimeout(() => onFailed(new Error(`did not complete the handshake within ${candidateBudget}ms`)), candidateBudget)
        : null
      if (deadline && typeof deadline.unref === 'function') deadline.unref()
      // A connection whose far end hyperdht already discarded; see
      // UNANSWERED_CONNECTION_MS. Not counted: it is not a peer at all.
      const unanswered = watchForAnswer(socket, unansweredTimeout, (err) => onFailed(err))

      const detach = () => {
        if (deadline) clearTimeout(deadline)
        if (unanswered) clearTimeout(unanswered)
        if (helloTimer) clearTimeout(helloTimer)
        socket.removeListener('error', onFailed)
        socket.removeListener('close', onFailed)
        socket.removeListener('data', onData)
      }

      // A candidate that dies before confirming is discarded, not fatal:
      // stay joined, keep the timeout armed, and wait for the next dial.
      // 'close' matters as much as 'error' here -- a punch that quietly
      // goes away never raises an error at all, and treating that as
      // success is precisely the bug this function used to have.
      //
      // A candidate that fails its confirmation takes this same path. It is
      // reported with CONFIRMATION_FAILED, and with a code, so that it is
      // distinguishable in the log from a dead punch -- and so that W11d
      // can count the one without counting the other. Counting dropped
      // candidates would let the DHT's own stale announces burn a
      // legitimate drop (section 6).
      function onFailed (err) {
        if (!listening) return
        // THE ONE THING THAT IS COUNTED, and the check is on the CODE
        // rather than the message: a confirmation failure means a peer
        // reached the nameplate without the secret, which is either
        // somebody guessing or a mistyped code. Everything else arriving
        // here -- a dead punch, a socket reset, a candidate that went
        // quiet -- is network noise and must not be counted, or the DHT's
        // own stale announces would burn a legitimate drop (section 6).
        const counted = Boolean(err && err.code === ERR_CONFIRMATION)
        const burned = counted ? attemptCap.fail() : false
        detach()
        // detach() just removed the only 'error' listener, and destroy()
        // on a NoiseSecretStream can emit one asynchronously -- "connection
        // reset by peer", arriving after we have stopped listening, which
        // Node then raises as an uncaughtException and which the test
        // runner reports as "a resource generated asynchronous activity
        // after the test ended".
        //
        // Mostly latent while onFailed was only reached from 'error' or
        // 'close' (the socket was already dead, so destroy had nothing to
        // report). The per-candidate deadline changed that: it fires on a
        // socket that is alive but slow, and destroying a live stream is
        // exactly the case that emits. The sink stays for the socket's
        // remaining life because there is no longer anyone to tell.
        socket.on('error', () => {})
        socket.destroy()
        // After pairing, only a counted failure is worth a line: dead punches
        // mid-transfer would only interleave with the progress bar.
        if (onCandidateDropped && (!paired || counted)) {
          onCandidateDropped(
            peerInfo,
            err ? err.message : 'closed before confirming',
            err ? err.code : undefined,
            counted
          )
        }

        // Burning the drop happens HERE rather than inside the counter,
        // because there are listeners and timers to unwind first and
        // throwing from a counter would skip them. Reported after the
        // dropped-candidate line, so a log reads in the order things
        // happened: the hundredth failure, then the drop ending.
        if (burned) {
          stopListening()
          if (paired) return // the transfer under way is not ours to end
          finish()
          reject(attemptCap.error())
        }
      }

      function onData (chunk) {
        if (!listening) return
        reader.push(chunk)

        /** @type {ReturnType<InstanceType<typeof Initiator>['readReply']>} */
        let confirmed
        try {
          confirmed = handshake.readReply(reader)
        } catch (err) {
          // Covers a failed confirmation, a malformed or non-canonical
          // caps field, a REPLY whose declared length is out of range, and
          // the draft's neutral-element abort. All of them mean "this
          // candidate is not the peer", and all take the discard path.
          onFailed(err)
          return
        }
        if (!confirmed) return // still arriving; wait for the rest

        detach()
        if (paired && samePeer(peerInfo, paired)) {
          // The peer we paired with, over its other path (LAN and DHT both,
          // LAN-DISCOVERY.md section 5). Closed without CONFIRM, so it
          // cannot pair on this socket while we listen on the other, and
          // without DECLINE, since it is not another peer. Not counted: it
          // proved the secret. The sender releases what it reserved here
          // once its own other run confirms (connectOnce, `deferred`).
          socket.on('error', () => {})
          socket.destroy()
          return
        }
        if (paired) {
          // CONFIRM first: the late sender cannot read a sealed frame until
          // its own handshake has completed.
          declineLate(socket, confirmed, confirmed.confirm)
          if (onDropTaken) onDropTaken(peerInfo)
          return
        }
        // Stop the flow until the caller has attached its own reader.
        // Removing a 'data' listener does not pause a stream, so without
        // this, bytes arriving in the gap between resolving and
        // receiveFile attaching would be dropped on the floor.
        socket.pause()
        finish()
        paired = peerInfo
        // Held before CONFIRM, which is what lets the sender pair on it.
        // See keepHeldConnections.
        holdConnection(swarm, socket)
        // CONFIRM. Written before resolving so the sender is released into
        // sendFile only after we are on our way into receiveFile.
        socket.write(confirmed.confirm)
        // Anything the sender coalesced after its REPLY. It cannot be
        // manifest bytes in a correct exchange -- the sender does not write
        // those until our CONFIRM arrives -- but handing leftovers back
        // rather than swallowing them is the contract receiveFile's
        // `pending` was built on, and it stays honest if that order ever
        // changes. Those leftovers would be sealed frames: everything after
        // CONFIRM is, so receiveFile opens them under the keys below.
        resolve({
          socket,
          peerInfo,
          pending: reader.rest(),
          sendKey: confirmed.sendKey,
          receiveKey: confirmed.receiveKey,
          caps: confirmed.caps,
          stopAnswering: stopListening
        })
      }

      socket.once('error', onFailed)
      socket.once('close', onFailed)
      socket.on('data', onData)

      // The server side's 'connection' event only fires once the
      // UDX/Noise session is fully confirmed (verified empirically: the
      // client side's event fires earlier/optimistically, and if the
      // client starts writing before the server-side confirmation is
      // truly done, the server never sees the connection at all). Signal
      // readiness so connectOnce's sender knows it's now safe to write,
      // and carry Ya, the sid, and our capabilities in the same message.
      //
      // Delayed by the attempt cap's backoff once anything has failed. A
      // DELAY, not a refusal: declining to talk during a backoff window
      // would discard the legitimate sender along with the guesser, and
      // the legitimate sender is the one that cannot retry a thousand
      // times. A guess needs this HELLO, so delaying it is what makes
      // guessing cost wall-clock time. See engine/src/attempts.js.
      const backoff = attemptCap.delayMs()
      if (backoff === 0) {
        socket.write(handshake.hello())
      } else {
        helloTimer = setTimeout(() => {
          if (!listening || socket.destroyed) return
          socket.write(handshake.hello())
        }, backoff)
        if (typeof helloTimer.unref === 'function') helloTimer.unref()
      }
    }

    swarm.on('connection', onConnection)

    if (signal) {
      if (signal.aborted) {
        stopListening()
        // finish() as well as removing the listener: without it the join
        // timer stayed armed after an already-aborted signal short-
        // circuited the join, holding the event loop open for the full
        // budget on a drop that had already been abandoned.
        finish()
        reject(abortError(0, signal.reason))
        return
      }
      signal.addEventListener('abort', onAbort, { once: true })
    }

    const discovery = swarm.join(topic)
    stopRefreshing = keepRefreshing(discovery, () => settled, refreshInterval)

    discovery.flushed().then(
      () => announce('dht'),
      (err) => {
        dhtError = err
        if (settled || !lanDown) return
        finish()
        stopListening()
        reject(err)
      }
    )

    if (lan) {
      onSwarmDestroy(swarm, destroyLan)
      startLanReceiver({
        ...(typeof lan === 'object' ? lan : {}),
        keyPair: swarm.keyPair,
        nameplate,
        onConnection
      }).then(
        (side) => {
          if (lanClosed) { side.destroyAll(); return }
          lanSide = side
          lanUp = true
          if (settled) side.stopBeacons()
          announce('lan')
        },
        (err) => {
          lanDown = true
          if (onLanUnavailable && !settled) onLanUnavailable(err)
          if (dhtError && !settled) {
            finish()
            stopListening()
            reject(dhtError)
          }
        }
      )
    }
  })
}

// Joins `topic` and resolves once connected to the first peer it finds.
// See acceptOnce's comment for why this joins symmetrically rather than
// client-only, and see REFRESH_INTERVAL for why this re-queries the DHT
// on its own schedule instead of trusting Hyperswarm's 10-minute one.
/**
 * @param {InstanceType<typeof Hyperswarm>} swarm
 * @param {Buffer} topic
 * @param {{
 *   secret: string,
 *   nameplate: string,
 *   timeout?: number,
 *   refreshInterval?: number,
 *   handshakeTimeout?: number,
 *   unansweredTimeout?: number,
 *   attemptCap?: InstanceType<typeof AttemptCap>,
 *   signal?: AbortSignal,
 *   onCandidate?: (peerInfo: any) => void,
 *   onCandidateDropped?: (peerInfo: any, reason: string, code: string | undefined, counted: boolean) => void,
 *   onDropTaken?: (peerInfo: any) => void,
 *   onHolepunchRefused?: (refused: number) => void,
 *   onHolepunchFailed?: (failed: number) => void,
 *   lan?: boolean | import('./lan').LanOptions,
 *   onLanUnavailable?: (err: Error) => void,
 *   onLanDialsCapped?: (dials: number) => void
 * }} options not optional, because `secret` and `nameplate` are not
 *   `unansweredTimeout` is as for acceptOnce. So are `lan` and
 *   `onLanUnavailable`; `onLanDialsCapped` hears, once, that the LAN
 *   path has made all the dials it may (MAX_LAN_DIALS in ./lan.js).
 *   `attemptCap` is where the SENDER's extra duty lives: as well as
 *   counting failed confirmations it remembers the sid values it has seen
 *   for this nameplate, and treats a repeat as a failed attempt. That is
 *   section 3.2's mitigation for a receiver-chosen sid, and it is why that
 *   choice is acceptable at all. It also counts every run that was sent
 *   REPLY and did not answer it with a valid CONFIRM, because the sender
 *   is the side that reveals a confirmation first (section 12.5, step 4).
 * @returns {Promise<{
 *   socket: any, peerInfo: any, pending: Buffer | null,
 *   sendKey: Buffer, receiveKey: Buffer, caps: string[],
 *   stopAnswering: () => void
 * }>}
 *   For a sender, `sendKey` is k_s2r and `receiveKey` is k_r2s -- the
 *   mirror of acceptOnce's view. Pass both to sendFile. `onDropTaken` and
 *   `stopAnswering` are as for acceptOnce: a sender that has paired tells
 *   a second receiver the drop is taken.
 */
function connectOnce (swarm, topic, { secret, nameplate, timeout = 30000, refreshInterval = REFRESH_INTERVAL, handshakeTimeout = HANDSHAKE_TIMEOUT_MS, unansweredTimeout = UNANSWERED_CONNECTION_MS, attemptCap = new AttemptCap(), signal, lan = false, onCandidate, onCandidateDropped, onDropTaken, onHolepunchRefused, onHolepunchFailed, onLanUnavailable, onLanDialsCapped }) {
  // See acceptOnce: required rather than defaulted, and validated up
  // front, because carrying on without a secret would silently hand a file
  // to whoever answered.
  assertHandshakeInputs(secret, nameplate)
  return new Promise((resolve, reject) => {
    let settled = false
    // Separate from `settled`: pairing settles the promise but keeps the
    // listener, so late candidates can be told the drop is taken. Every
    // per-candidate check below is on this, not on `settled`.
    let listening = true
    /** @type {any} */
    let paired = null
    let candidates = 0
    /** @type {(() => void) | null} */
    let stopRefreshing = null
    // Hole punches hyperdht refused while this join waited; see onHolepunchRefused.
    let refused = 0
    const stopWatchingRefused = onRefusedPunch(swarm, () => {
      if (settled) return
      refused++
      if (onHolepunchRefused) onHolepunchRefused(refused)
    })
    // And those that failed otherwise; see onHolepunchFailed.
    let failed = 0
    const stopWatchingFailed = onFailedPunch(swarm, () => {
      if (settled) return
      failed++
      if (onHolepunchFailed) onHolepunchFailed(failed)
    })
    const stopWatching = () => { stopWatchingRefused(); stopWatchingFailed() }
    // Dials through this side's relay before this join, so the timeout
    // counts only its own.
    const relayAttemptsBefore = relayAttemptsOf(swarm)
    // And the relays peers named, and the code-check failures, during it.
    const peerRelaysBefore = peerRelayOffersOf(swarm) ?? 0
    const countedBefore = attemptCap.attempts
    let relayedCandidates = 0
    const punchSummary = () => {
      const now = relayAttemptsOf(swarm)
      return {
        failed,
        relay: now !== null,
        relayAttempts: now === null ? 0 : now - /** @type {number} */ (relayAttemptsBefore),
        relayCapped: relayCapReached(swarm),
        peerRelays: (peerRelayOffersOf(swarm) ?? 0) - peerRelaysBefore,
        relayedCandidates,
        counted: attemptCap.attempts - countedBefore
      }
    }

    // The LAN path (./lan.js), when `lan` is on. The sender stops dialing
    // once it has paired, or the drop has ended.
    /** @type {{ close: () => void, destroyAll: () => void } | null} */
    let lanSide = null
    let lanClosed = false
    const closeLan = () => {
      lanClosed = true
      if (lanSide) lanSide.close()
    }
    // Destroying the swarm ends the drop, and every LAN connection with
    // it, the paired one included: Hyperswarm does the same for its own.
    const destroyLan = () => {
      lanClosed = true
      if (lanSide) lanSide.destroyAll()
    }

    // ONE PEER OVER TWO PATHS, AND THE ATTEMPT CAP (LAN-DISCOVERY.md
    // section 5, gate 6). A receiver reached over both the LAN and the DHT
    // runs a handshake on each, pairs on the first REPLY that verifies, and
    // closes the other without answering it (acceptOnce). That close would
    // count here as ERR_REPLY_UNANSWERED, and it is not a guess: the key
    // behind it is about to prove the secret on the other run.
    //
    // So an unanswered REPLY from a key with another run still under way
    // is held, not settled: released if a run from that key confirms,
    // counted if the key's last run fails. Held, its reservation still
    // fills the cap (AttemptCap.charge), so a guesser who keeps one run
    // open to hold back its other guesses' counts gets no more than the
    // cap's worth of guesses. A run from a key that has already confirmed
    // is released at once. Noise authenticates the key, so one key is one
    // party, whichever path it came by.
    /** @type {Map<string, number>} key -> runs under way */
    const runsByKey = new Map()
    /** @type {Map<string, { peerInfo: any, err: Error }[]>} key -> held reservations */
    const deferred = new Map()
    /** @type {Set<string>} keys that have confirmed */
    const confirmedKeys = new Set()
    /** @param {string | null} key */
    const runStarted = (key) => { if (key) runsByKey.set(key, (runsByKey.get(key) || 0) + 1) }
    /** @param {string | null} key @param {boolean} ok @returns {boolean} burned */
    const runEnded = (key, ok) => {
      if (!key) return false
      const left = (runsByKey.get(key) || 1) - 1
      if (left > 0) runsByKey.set(key, left)
      else runsByKey.delete(key)
      if (ok) confirmedKeys.add(key)
      const held = deferred.get(key)
      if (!held || (!ok && left > 0)) return false
      deferred.delete(key)
      let burned = false
      for (const h of held) {
        if (attemptCap.settle(ok)) burned = true
        if (!ok && onCandidateDropped) onCandidateDropped(h.peerInfo, h.err.message, ERR_REPLY_UNANSWERED, true)
      }
      return burned
    }
    const burn = () => {
      stopListening()
      if (paired) return // the transfer under way is not ours to end
      finish()
      reject(attemptCap.error())
    }

    const stopListening = () => {
      listening = false
      swarm.removeListener('connection', onConnection)
      closeLan()
    }

    const finish = () => {
      settled = true
      if (timer) clearTimeout(timer)
      if (stopRefreshing) stopRefreshing()
      stopWatching()
      if (signal) signal.removeEventListener('abort', onAbort)
      closeLan()
    }

    // See acceptOnce's onAbort: removes our listener and our timer, never
    // touches the caller's swarm.
    function onAbort () {
      if (settled) return
      finish()
      stopListening()
      reject(abortError(0, signal.reason))
    }

    const timer = timeout
      ? setTimeout(() => {
        if (settled) return
        finish()
        stopListening()
        reject(timeoutError('looking for a peer', timeout, candidates, refused, punchSummary()))
      }, timeout)
      : null

    // Note this stays armed until the READY byte actually arrives, not
    // just until a 'connection' event fires. A peer can connect and then
    // die before confirming, and that must not hang the drop forever.
    function onConnection (socket, peerInfo) {
      if (!listening) return
      if (paired && samePeer(peerInfo, paired)) {
        if (isLan(socket)) socket.destroy()
        return
      }
      const key = peerKeyOf(peerInfo)
      runStarted(key)
      let ran = true
      // Exactly once per run, whichever way it ends.
      const endRun = (/** @type {boolean} */ ok) => {
        if (!ran) return false
        ran = false
        return runEnded(key, ok)
      }
      candidates++
      if (isRelayed(socket)) relayedCandidates++
      if (!paired && onCandidate) onCandidate(peerInfo)

      // A connection can fail between the 'connection' event and the
      // server's READY byte -- observed as "connection reset by peer"
      // when the server side never confirmed the session. With no 'error'
      // listener attached during that window, the NoiseSecretStream emits
      // an uncaught 'error' and takes the whole process down.
      //
      // Treat it as "this candidate didn't work out", not as a fatal drop
      // failure: drop the dead socket, stay joined, and keep waiting for
      // the next candidate until the timeout fires.
      // Per connection, for the reason acceptOnce's copy of this spells
      // out: `yb` must not be reused across candidates, and a sender dials
      // every candidate it discovers.
      const handshake = new Responder({ secret, nameplate })
      const reader = new MessageReader()
      let replied = false
      // True from the moment an attempt is reserved for this run, which is
      // just before REPLY is written, until the run is settled. Not when
      // REPLY is computed: with a backoff the write waits on replyTimer, and
      // a peer that leaves before it fires was never sent confirmS and has
      // tested nothing.
      let charged = false
      /** @type {NodeJS.Timeout | null} */
      let replyTimer = null

      // See HANDSHAKE_TIMEOUT_MS, and acceptOnce's copy of this --
      // including why the backoff is added to the budget rather than spent
      // out of it.
      const candidateBudget = handshakeTimeout
        ? handshakeTimeout + attemptCap.delayMs()
        : 0
      const deadline = candidateBudget
        ? setTimeout(() => onFailed(new Error(`did not complete the handshake within ${candidateBudget}ms`)), candidateBudget)
        : null
      if (deadline && typeof deadline.unref === 'function') deadline.unref()
      // See acceptOnce's copy, and UNANSWERED_CONNECTION_MS.
      const unanswered = watchForAnswer(socket, unansweredTimeout, (err) => onFailed(err))

      const detach = () => {
        if (deadline) clearTimeout(deadline)
        if (unanswered) clearTimeout(unanswered)
        if (replyTimer) clearTimeout(replyTimer)
        socket.removeListener('error', onFailed)
        socket.removeListener('close', onFailed)
        socket.removeListener('data', onData)
      }

      function onFailed (err) {
        if (!listening) return
        // See acceptOnce's copy: a confirmation failure and a reused sid
        // are counted, and a dead punch or a reset socket is not -- UNLESS
        // it happened after REPLY went out. REPLY carries confirmS, so a
        // peer that read it has tested one guess, and a guesser that hangs
        // up instead of sending a wrong CONFIRM must not be free
        // (PROTOCOL.md section 12.5, step 4). Its reservation is settled as
        // a failure, under its own code so the log says it was counted.
        let burned = false
        // `released`: not counted, because this key has proved the secret
        // on another run. `held`: not settled yet, and reported when it is
        // (runEnded), so a log has one line for it, saying how it ended.
        let released = false
        let held = false
        if (charged) {
          charged = false
          if (!(err && err.code === ERR_CONFIRMATION)) {
            err = replyUnansweredError(err)
            if (key && confirmedKeys.has(key)) {
              attemptCap.settle(true)
              released = true
            } else if (key && (runsByKey.get(key) || 0) > 1) {
              // Another run from this key is under way; see `deferred`.
              const list = deferred.get(key) || []
              list.push({ peerInfo, err })
              deferred.set(key, list)
              held = true
            } else {
              burned = attemptCap.settle(false)
            }
          } else {
            burned = attemptCap.settle(false)
          }
        } else if (err && (err.code === ERR_CONFIRMATION || err.code === ERR_SID_REUSED)) {
          // A reused sid is caught before REPLY. So is a wrong CONFIRM that
          // arrived coalesced with HELLO while REPLY waited on the backoff.
          burned = attemptCap.fail()
        }
        const counted = !released && !held && Boolean(err && (err.code === ERR_CONFIRMATION || err.code === ERR_SID_REUSED || err.code === ERR_REPLY_UNANSWERED))
        detach()
        // detach() just removed the only 'error' listener, and destroy()
        // on a NoiseSecretStream can emit one asynchronously -- "connection
        // reset by peer", arriving after we have stopped listening, which
        // Node then raises as an uncaughtException and which the test
        // runner reports as "a resource generated asynchronous activity
        // after the test ended".
        //
        // Mostly latent while onFailed was only reached from 'error' or
        // 'close' (the socket was already dead, so destroy had nothing to
        // report). The per-candidate deadline changed that: it fires on a
        // socket that is alive but slow, and destroying a live stream is
        // exactly the case that emits. The sink stays for the socket's
        // remaining life because there is no longer anyone to tell.
        socket.on('error', () => {})
        socket.destroy()
        // After pairing, only a counted failure is worth a line: dead punches
        // mid-transfer would only interleave with the progress bar.
        if (onCandidateDropped && !held && (!paired || counted)) {
          onCandidateDropped(
            peerInfo,
            err ? err.message : 'closed before confirming',
            err ? err.code : undefined,
            counted
          )
        }
        // This run is over: the key's held reservations are counted now,
        // and reported, if it was the key's last.
        if (endRun(false)) burned = true

        if (burned) burn()
      }

      // Reserves an attempt, then writes REPLY. With no room in the cap the
      // candidate is dropped unanswered and uncounted: it was sent no
      // confirmation, so it has tested nothing.
      function sendReply (/** @type {Buffer} */ reply) {
        if (!attemptCap.charge()) {
          onFailed(new Error(
            `not answered: the attempt cap has no room for another guess ` +
            `(${attemptCap.attempts} failed, ${attemptCap.pending} in flight)`
          ))
          return
        }
        charged = true
        // Held from REPLY, since the receiver pairs on it; see
        // keepHeldConnections. A candidate that fails is released when it
        // closes.
        holdConnection(swarm, socket)
        socket.write(reply)
      }

      // Two reads, in order, off one listener: the receiver's HELLO, then
      // its CONFIRM. Waiting for HELLO before writing anything is
      // load-bearing beyond the handshake -- writing immediately after the
      // 'connection' event can prevent the server from ever confirming the
      // connection (see acceptOnce).
      function onData (chunk) {
        if (!listening) return
        reader.push(chunk)

        /** @type {ReturnType<InstanceType<typeof Responder>['readConfirm']>} */
        let confirmed
        try {
          if (!replied) {
            const answer = handshake.readHello(reader)
            if (!answer) return
            replied = true

            // SECTION 3.2'S MITIGATION FOR A RECEIVER-CHOSEN sid, and the
            // reason that departure from the draft is acceptable. The
            // draft recommends a sid contributed by both parties; here the
            // receiver must compute the generator before it can send Ya,
            // so a jointly contributed sid would cost a round trip and the
            // receiver could not write first -- which section 3.1 shows is
            // load-bearing for Hyperswarm's duplicate tie-break. The
            // message shape wins, and the sender remembers instead. That
            // turns sid reuse from invisible into countable.
            //
            // Note what a repeat does NOT mean: a 16-byte CSPRNG value
            // does not repeat by chance, but a buggy peer reusing one
            // lands here too. Either way it is something a correct peer
            // never does, so the reason says "reused" rather than
            // "attacked".
            if (attemptCap.seenSid(answer.sid)) {
              onFailed(sidReusedError(answer.sid))
              return
            }

            // REPLY carries Yb, our confirmation, and our capabilities in
            // one message, so this stays the same number of round trips as
            // the v1 handshake it replaces.
            //
            // Delayed by the attempt cap's backoff once something has
            // failed -- a delay rather than a refusal, for the reason
            // acceptOnce's copy of this gives. A guess against a sender
            // needs this REPLY.
            const backoff = attemptCap.delayMs()
            if (backoff === 0) {
              sendReply(answer.reply)
            } else {
              replyTimer = setTimeout(() => {
                if (!listening || socket.destroyed) return
                sendReply(answer.reply)
              }, backoff)
              if (typeof replyTimer.unref === 'function') replyTimer.unref()
            }
          }

          // Falls through in the same tick when both messages arrived
          // coalesced; otherwise returns and waits.
          confirmed = handshake.readConfirm(reader)
        } catch (err) {
          // A version skew, a malformed or non-canonical caps field, an
          // out-of-range length, the neutral-element abort, or a failed
          // confirmation. Every one means this candidate is not the peer.
          onFailed(err)
          return
        }
        if (!confirmed) return

        // A valid CONFIRM releases the reservation uncounted.
        if (charged) {
          charged = false
          attemptCap.settle(true)
        }
        // Releases anything held for this key: it has proved the secret.
        endRun(true)
        detach()
        if (paired) {
          declineLate(socket, confirmed, null)
          if (onDropTaken) onDropTaken(peerInfo)
          return
        }
        // Paused until sendFile attaches its reader, as acceptOnce does for
        // receiveFile. It used to matter less: the receiver wrote nothing
        // until it had the MANIFEST. A receiver that paired with someone
        // else now writes DECLINE{ERR_DROP_TAKEN} straight after CONFIRM,
        // and without the pause it could arrive while sendFile is still
        // hashing the file, with no listener, and be lost -- leaving the
        // losing sender to report a disconnect instead of the reason.
        socket.pause()
        finish()
        paired = peerInfo
        // Leftovers are handed back, exactly as acceptOnce does.
        //
        // This used to read "sendFile never reads, so leftover bytes would
        // mean a peer that talked out of turn". The failure-reporting work made that false:
        // the sender now runs a decoder of its own so that a receiver's
        // CANCEL is distinguishable from the socket dying. The receiver
        // still writes nothing in the ordinary case, so `pending` is
        // almost always empty -- but "almost always" is not a contract,
        // and swallowing a coalesced CANCEL would lose precisely the
        // message this item exists to deliver.
        resolve({
          socket,
          peerInfo,
          pending: reader.rest(),
          sendKey: confirmed.sendKey,
          receiveKey: confirmed.receiveKey,
          caps: confirmed.caps,
          stopAnswering: stopListening
        })
      }

      socket.once('error', onFailed)
      socket.once('close', onFailed)
      socket.on('data', onData)
    }

    swarm.on('connection', onConnection)

    // THIS REGISTRATION WAS MISSING, and nothing caught it for four
    // items. `onAbort` was written, `finish()` removed it, the `signal`
    // option was documented in the JSDoc, and swarm-send.js passed one in
    // with a comment explaining why canceling here matters -- but no
    // line ever attached it, so the signal was inert. acceptOnce (above)
    // had the equivalent line all along, which is exactly why the gap was
    // invisible: the receiver's Ctrl-C worked, so the feature looked
    // shipped.
    //
    // Measured before the fix, with a 500ms abort against a 5000ms
    // budget: acceptOnce rejected at 502ms, connectOnce ran the full
    // 5001ms and then reported ERR_NO_PEER. For a sender that is up to
    // two minutes of a Ctrl-C doing nothing at all -- and README.md,
    // ARCHITECTURE.md, and swarm-send.js all described the opposite as
    // working. There is now a test on the sender side (cancel.test.js),
    // which is the thing whose absence let this survive.
    if (signal) {
      if (signal.aborted) {
        stopListening()
        finish()
        reject(abortError(0, signal.reason))
        return
      }
      signal.addEventListener('abort', onAbort, { once: true })
    }

    const discovery = swarm.join(topic)
    stopRefreshing = keepRefreshing(discovery, () => settled, refreshInterval)

    if (lan) {
      onSwarmDestroy(swarm, destroyLan)
      startLanSender({
        ...(typeof lan === 'object' ? lan : {}),
        keyPair: swarm.keyPair,
        nameplate,
        onConnection,
        onDialsCapped: (dials) => { if (onLanDialsCapped && !settled) onLanDialsCapped(dials) }
      }).then(
        (side) => {
          if (lanClosed) { side.destroyAll(); return }
          lanSide = side
        },
        (err) => { if (onLanUnavailable && !settled) onLanUnavailable(err) }
      )
    }
  })
}

// timeoutMessage is exported for tests: asserting both of its branches
// end to end would mean racing a real peer against a real timeout, which
// is exactly the kind of timing-dependent test that fails only under load.
module.exports = { isLan, createSwarm, destroySwarm, DESTROY_GRACE_MS, refusePeerRelays, onPeerRelayRefused, peerRelayOffersOf, isRelayed, relayOf, relayAttemptsOf, onRelayCapReached, relayCapReached, MAX_RELAY_ATTEMPTS, onFailedPunch, acceptOnce, connectOnce, connectionStats, addressKind, timeoutMessage, timeoutError, HOLEPUNCH_REFUSED, HANDSHAKE_TIMEOUT_MS, UNANSWERED_CONNECTION_MS }
