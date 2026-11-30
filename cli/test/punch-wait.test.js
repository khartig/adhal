'use strict'

// An incoming connection must not be thrown away for a dial of this side's
// own that has not connected (docs/trials/20261128T0101Z; waitForOwnPunch
// in engine/src/swarm.js).
//
// When a server connection arrives from a peer this side is still dialing,
// Hyperswarm keeps one of the two by key order alone. On 2026-11-28 that
// closed all 17 relayed connections that closed early, each for a dial
// still punching. The engine now holds such a connection back until the
// dial settles: closed as before if the dial opens, kept if it fails.
//
// These tests run the real Hyperswarm behind the engine's hook, and hand it
// stand-in connections, so the key order, and whether the dial opens or
// fails, are the test's to choose. A real punch decides both by chance.
// The last test checks, with a real dial on a testnet, the one thing the
// stand-ins assume about Hyperswarm: that a dial is listed in
// `_allConnections` from the start, and in `connections` only once open.

const test = require('node:test')
const assert = require('node:assert/strict')
const crypto = require('node:crypto')
const { EventEmitter } = require('node:events')
const createTestnet = require('hyperdht/testnet')

const { createSwarm, connectionStats } = require('@ad-hal/engine')
const { slow } = require('../test-helpers/tiers')

const RAW = { remoteHost: '203.0.113.7', rtt: 1, mtu: 1200, retransmits: 0, rtoCount: 0, fastRecoveries: 0, inflight: 0, packetsTransmitted: 1, packetsReceived: 1, bytesTransmitted: 1, bytesReceived: 1 }

// A connection as Hyperswarm sees one: keys, which side initiated, the raw
// byte counts its tie-break reads, and destroy() ending in 'close'.
class StandIn extends EventEmitter {
  /** @param {{ publicKey: Buffer, remotePublicKey: Buffer, isInitiator: boolean }} opts */
  constructor ({ publicKey, remotePublicKey, isInitiator }) {
    super()
    this.publicKey = publicKey
    this.remotePublicKey = remotePublicKey
    this.isInitiator = isInitiator
    this.rawBytesRead = 0
    this.rawBytesWritten = 0
    this.rawStream = { ...RAW }
    this.destroyed = false
    /** @type {Error | null} */
    this.destroyedWith = null
    this.keepAlives = 0
    this.on('error', () => {})
  }

  sendKeepAlive () { this.keepAlives++ }

  /** @param {Error} [err] */
  destroy (err) {
    if (this.destroyed) return
    this.destroyed = true
    this.destroyedWith = err || null
    setImmediate(() => this.emit('close'))
  }
}

// A peer key that sorts above or below this swarm's own, which decides
// Hyperswarm's tie-break for a server connection.
/** @param {Buffer} own @param {'above' | 'below'} where */
function peerKey (own, where) {
  for (;;) {
    const key = crypto.randomBytes(32)
    if ((Buffer.compare(key, own) > 0) === (where === 'above')) return key
  }
}

// A swarm with a dial of its own to `peer` in progress, listed the way
// Hyperswarm lists one (hyperswarm 4.17.1 index.js, _connect): in
// `_allConnections` at once, in `connections` on 'open', and out of both
// on 'close'. Hyperswarm's listeners come first, as they do for a real dial.
/** @param {any} t @param {'above' | 'below'} where */
function swarmDialing (t, where) {
  const swarm = /** @type {any} */ (createSwarm({ bootstrap: [] }))
  t.after(() => swarm.destroy())
  const own = swarm.keyPair.publicKey
  const remote = peerKey(own, where)
  const dial = new StandIn({ publicKey: own, remotePublicKey: remote, isInitiator: true })
  swarm._allConnections.add(dial)
  dial.on('open', () => swarm.connections.add(dial))
  dial.on('close', () => { swarm.connections.delete(dial); swarm._allConnections.delete(dial) })
  const incoming = new StandIn({ publicKey: own, remotePublicKey: remote, isInitiator: false })
  return { swarm, dial, incoming }
}

const tick = () => new Promise((resolve) => setImmediate(resolve))
const sleep = (/** @type {number} */ ms) => new Promise((resolve) => setTimeout(resolve, ms))

test('control: Hyperswarm alone discards an incoming connection for a dial that has not connected, when the peer\'s key sorts lower', async (t) => {
  // Bypasses the engine's hook. If this fails, Hyperswarm's tie-break has
  // changed, and waitForOwnPunch's reading of it needs checking.
  const { swarm, dial, incoming } = swarmDialing(t, 'below')
  swarm._handleServerConnection(incoming)
  assert.equal(incoming.destroyedWith?.message, 'Duplicate connection')
  assert.equal(dial.destroyed, false)
})

test('an incoming connection waits for a dial that has not connected, and is kept when the dial fails', async (t) => {
  const { swarm, dial, incoming } = swarmDialing(t, 'below')
  swarm.server.onconnection(incoming)
  await tick()
  assert.equal(incoming.destroyed, false, 'not discarded for the dial')
  assert.equal(swarm.connections.has(incoming), false, 'not given to the swarm yet')

  await sleep(30)
  dial.destroy(new Error('HOLEPUNCH_ABORTED'))
  await tick()
  await tick()
  assert.equal(incoming.destroyed, false)
  assert.equal(swarm.connections.has(incoming), true, 'kept once the dial failed')
  const waited = /** @type {any} */ (connectionStats(incoming)).punchWaitMs
  assert.ok(waited >= 25, `the wait is reported: ${waited} ms`)
})

test('an incoming connection that waited is closed as before when the dial opens, so both sides end on the dial', async (t) => {
  const { swarm, dial, incoming } = swarmDialing(t, 'below')
  swarm.server.onconnection(incoming)
  await tick()
  dial.emit('open')
  await tick()
  assert.equal(incoming.destroyedWith?.message, 'Duplicate connection')
  assert.equal(dial.destroyed, false)
  assert.equal(dial.keepAlives, 1, 'the kept dial is kept alive, as Hyperswarm does')
  assert.equal(swarm.connections.has(incoming), false)
})

test('where Hyperswarm keeps the incoming connection anyway, nothing waits: it closes the dial itself', async (t) => {
  const { swarm, dial, incoming } = swarmDialing(t, 'above')
  swarm.server.onconnection(incoming)
  assert.equal(dial.destroyedWith?.message, 'Duplicate connection', 'Hyperswarm closed its own dial')
  await tick()
  await tick()
  assert.equal(swarm.connections.has(incoming), true)
  assert.equal(/** @type {any} */ (connectionStats(incoming)).punchWaitMs, 0, 'no wait to report')
})

test('a dial that has opened is not waited for: Hyperswarm\'s tie-break decides, as before', async (t) => {
  const { swarm, dial, incoming } = swarmDialing(t, 'below')
  dial.emit('open')
  swarm.server.onconnection(incoming)
  assert.equal(incoming.destroyedWith?.message, 'Duplicate connection')
  assert.equal(dial.destroyed, false)
})

test('an incoming connection that closes while it waits is not handed on when the dial later fails', async (t) => {
  const { swarm, dial, incoming } = swarmDialing(t, 'below')
  swarm.server.onconnection(incoming)
  await tick()
  incoming.destroy(new Error('connection reset by peer'))
  await tick()
  dial.destroy(new Error('HOLEPUNCH_ABORTED'))
  await tick()
  await tick()
  assert.equal(swarm.connections.has(incoming), false)
  assert.equal(dial.listenerCount('open'), 1, 'its wait left no listener on the dial')
})

test('a real dial is listed in _allConnections from the start, and in connections only once open', slow, async (t) => {
  const testnet = await createTestnet(3)
  t.after(() => testnet.destroy())
  const swarm = /** @type {any} */ (createSwarm({ bootstrap: testnet.bootstrap }))
  t.after(() => swarm.destroy())
  // A key nobody holds: the dial starts and never opens. Hyperswarm says
  // 'update' as it starts one, and again as it ends.
  const nobody = crypto.randomBytes(32)
  /** @type {any} */
  let seen = null
  swarm.on('update', () => {
    const dial = swarm._allConnections.get(nobody)
    if (dial && !seen) seen = { dial, open: swarm.connections.has(dial) }
  })
  swarm.joinPeer(nobody)
  await sleep(50)
  assert.ok(seen, 'listed in _allConnections while it is still dialing')
  assert.equal(seen.dial.isInitiator, true)
  assert.equal(seen.open, false, 'not in connections before it opens')
})
