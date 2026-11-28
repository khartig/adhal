'use strict'

// A second connection from the paired peer must not replace the drop's
// connection (docs/trials/20261126T0056Z, run B trial 16).
//
// Hyperswarm keeps one connection per peer key. When a new server
// connection arrives from a key it already has a connection to, and the
// existing one has both read and written, it destroys the EXISTING one
// with "Duplicate connection" and keeps the new one, on the theory that
// the peer lost it and is reconnecting (hyperswarm/index.js,
// _handleServerConnection). A drop never adopts a second connection: the
// handshake ran on the first, and its keys and transfer are bound to it.
// So that replacement ends the drop. In the trial, the receiver's relay
// retry, started a second before the direct connection paired, reached the
// sender 0.2 s after pairing, and the sender's Hyperswarm closed the
// connection the receiver had just accepted the offer on.
//
// These tests make that second connection on purpose, with a bare
// dht.connect under the peer's own key pair, in both directions, and check
// that the paired transfer still completes byte for byte.

const test = require('node:test')
const assert = require('node:assert/strict')
const path = require('node:path')
const os = require('node:os')
const fs = require('node:fs')
const crypto = require('node:crypto')
const createTestnet = require('hyperdht/testnet')

const {
  createSwarm,
  acceptOnce,
  connectOnce,
  sendFile,
  receiveFile,
  topicFromNameplate,
  generateCode,
  splitCode,
  connectionStats
} = require('@ad-hal/engine')
const { slow } = require('../test-helpers/tiers')

/** @param {any} t */
async function fixture (t) {
  const dir = await fs.promises.mkdtemp(path.join(os.tmpdir(), 'adhal-duplicate-'))
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }))
  const sourcePath = path.join(dir, 'source.bin')
  const body = crypto.randomBytes(256 * 1024)
  await fs.promises.writeFile(sourcePath, body)
  const outputDir = path.join(dir, 'rx')
  await fs.promises.mkdir(outputDir)
  return { sourcePath, outputDir, sha256: crypto.createHash('sha256').update(body).digest('hex') }
}

/** @param {any} t @param {any} testnet */
function swarmFor (t, testnet) {
  const swarm = createSwarm({ bootstrap: testnet.bootstrap })
  t.after(() => swarm.destroy())
  return swarm
}

/** @param {any} t @param {any} testnet */
async function pairOf (t, testnet) {
  const halves = splitCode(generateCode())
  const topic = topicFromNameplate(halves.nameplate)
  const rxSwarm = swarmFor(t, testnet)
  const txSwarm = swarmFor(t, testnet)
  /** @type {(value?: any) => void} */
  let announced = () => {}
  const ready = new Promise((resolve) => { announced = resolve })
  const accepted = acceptOnce(rxSwarm, topic, { ...halves, timeout: 60000, onAnnounced: () => announced() })
  await ready
  const [rx, tx] = await Promise.all([accepted, connectOnce(txSwarm, topic, { ...halves, timeout: 60000 })])
  rx.socket.on('error', () => {})
  tx.socket.on('error', () => {})
  return { rx, tx, rxSwarm, txSwarm }
}

// A second connection from `from` to `to`, under `from`'s own key pair, as
// a relay retry or a redial already in flight would be. Resolves once it
// has closed, or after 15 s with it still open. Either way the paired
// connection has had its chance to be replaced by then.
/** @param {any} from @param {any} to */
function secondConnection (from, to) {
  const conn = from.dht.connect(to.keyPair.publicKey, { keyPair: from.keyPair })
  conn.on('error', () => {})
  return new Promise((resolve) => {
    const timer = setTimeout(() => { conn.destroy(); resolve('stayed open') }, 15000)
    conn.once('close', () => { clearTimeout(timer); resolve('closed') })
  })
}

/** @param {any} pair @param {string} sourcePath @param {string} outputDir */
function transfer (pair, sourcePath, outputDir) {
  return Promise.all([
    receiveFile(pair.rx.socket, outputDir, { sendKey: pair.rx.sendKey, receiveKey: pair.rx.receiveKey, caps: pair.rx.caps, pending: pair.rx.pending }),
    sendFile(pair.tx.socket, sourcePath, { sendKey: pair.tx.sendKey, receiveKey: pair.tx.receiveKey, caps: pair.tx.caps, pending: pair.tx.pending })
  ])
}

for (const direction of ['receiver to sender', 'sender to receiver']) {
  test(`a second connection from the paired peer (${direction}) does not replace the drop's connection`, slow, async (t) => {
    const testnet = await createTestnet(3)
    t.after(() => testnet.destroy())
    const { sourcePath, outputDir, sha256 } = await fixture(t)
    const pair = await pairOf(t, testnet)

    // Bytes both ways on the paired connection, as after an accepted offer:
    // this is what makes Hyperswarm treat it as outdated.
    assert.ok(pair.rx.socket.rawBytesRead > 0 && pair.rx.socket.rawBytesWritten > 0)
    assert.ok(pair.tx.socket.rawBytesRead > 0 && pair.tx.socket.rawBytesWritten > 0)

    const [from, to] = direction === 'receiver to sender'
      ? [pair.rxSwarm, pair.txSwarm]
      : [pair.txSwarm, pair.rxSwarm]
    const second = await secondConnection(from, to)

    assert.equal(pair.rx.socket.destroyed, false, 'the receiver\'s paired connection is still open')
    assert.equal(pair.tx.socket.destroyed, false, 'the sender\'s paired connection is still open')
    assert.equal(second, 'closed', 'the second connection is the one closed')
    const [received, sent] = await transfer(pair, sourcePath, outputDir)
    assert.equal(sent.sha256, sha256)
    assert.equal(received.sha256, sha256)

    // The refusal is reported on the connection it protected, on the side
    // that refused: what a real-network run reads to know the hold acted.
    const [refusing, other] = direction === 'receiver to sender'
      ? [pair.tx.socket, pair.rx.socket]
      : [pair.rx.socket, pair.tx.socket]
    assert.equal(connectionStats(refusing)?.duplicatesRefused, 1, 'the side that refused counts it')
    assert.equal(connectionStats(other)?.duplicatesRefused, 0, 'the other side refused nothing')
  })
}

test('a connection that refused no duplicate reports 0, and one without a raw stream reports nothing', () => {
  assert.equal(connectionStats({}), null)
  const rawStream = { remoteHost: '203.0.113.7', rtt: 1, mtu: 1200, retransmits: 0, rtoCount: 0, fastRecoveries: 0, inflight: 0, packetsTransmitted: 1, packetsReceived: 1, bytesTransmitted: 1, bytesReceived: 1 }
  assert.equal(connectionStats({ rawStream })?.duplicatesRefused, 0)
})
