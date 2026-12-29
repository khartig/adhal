'use strict'

// RESULT (PROTOCOL.md section 4.2): the receiver's verdict, sent back to
// the sender once the file is verified and published.
//
// WHY THIS FILE EXISTS. Before RESULT, sendFile resolved once its last
// chunk was handed to the transport, and both CLIs then ended the socket,
// waited up to 5s for a close, and destroyed the swarm. On a 100-trial run
// between a Starlink receiver and a firewalled Comcast sender, the sender
// scored 100/100 and the receiver 94: all six failures were trials whose
// 5s wait ran out with 0.3 to 4.2 MB still undelivered, and the receiver
// saw "connection reset by peer". The first test below is that trial,
// reduced to a stream.
//
// The hand-rolled receiver here plays the peer, so each test can hold
// RESULT back, garble it, or never send it. It speaks the sealed v2
// channel (../test-helpers/sealed.js), because that is all sendFile will
// open.

const test = require('node:test')
const assert = require('node:assert/strict')
const path = require('node:path')
const os = require('node:os')
const fs = require('node:fs')
const crypto = require('node:crypto')

const {
  sendFile,
  receiveFile,
  resultBody,
  acceptBody,
  cancelBody,
  TYPE_CANCEL,
  TYPE_MANIFEST,
  TYPE_CHUNK,
  TYPE_ACCEPT,
  TYPE_RESULT
} = require('@ad-hal/engine')
const { duplexPair } = require('../test-helpers/duplex-pair')
const { channelKeys, sealedPeer, sealedSender } = require('../test-helpers/sealed')
const { assertSameBytes } = require('../test-helpers/bytes')

async function fixture (t, label, size = 256 * 1024) {
  const dir = await fs.promises.mkdtemp(path.join(os.tmpdir(), `adhal-${label}-`))
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }))
  const sourcePath = path.join(dir, 'source.bin')
  const outputDir = path.join(dir, 'out')
  await fs.promises.mkdir(outputDir)
  const body = crypto.randomBytes(size)
  await fs.promises.writeFile(sourcePath, body)
  const sha256 = crypto.createHash('sha256').update(body).digest('hex')
  return { sourcePath, outputDir, body, sha256 }
}

/** @param {any} promise */
async function settle (promise) {
  return promise.then((value) => ({ ok: true, value }), (error) => ({ ok: false, error }))
}

// Plays the receiver against a real sendFile: returns the socket and keys
// to hand sendFile, a `reply` that seals a message back, and `allIn`, which
// resolves once every byte the manifest declared has arrived -- the moment
// the sender starts waiting for RESULT. It accepts every offer at once, as
// an honest receiver with nothing to object to does.
function receiverPeer () {
  const [txSocket, peer] = duplexPair()
  const keys = channelKeys()
  let manifest = null
  let received = 0
  /** @type {(m: any) => void} */
  let done
  const allIn = new Promise((resolve) => { done = resolve })
  const rx = sealedPeer(peer, keys.receiver, {
    onMessage: (type, body) => {
      if (type === TYPE_MANIFEST) {
        manifest = JSON.parse(body.toString('utf8'))
        rx.send(TYPE_ACCEPT, acceptBody({ resumeFrom: 0 }))
      }
      if (type === TYPE_CHUNK) received += body.length
      if (manifest && received === manifest.size) done(manifest)
    }
  })
  return {
    txSocket,
    peer,
    keys: keys.sender,
    allIn,
    /** @param {Buffer} body */
    reply: (body) => rx.send(TYPE_RESULT, body)
  }
}

// Plays the sender against a real receiveFile: `offer` sends a manifest
// and then, once accepted, the chunks; `frames` returns what it wrote
// back, JSON-decoded.
function senderPeer () {
  const tx = sealedSender()
  const frames = () => tx.received.map(({ type, body }) => ({ type, body: JSON.parse(body.toString('utf8')) }))
  return { rxSocket: tx.socket, keys: tx.keys, frames, offer: tx.offer }
}

const tick = () => new Promise((resolve) => setTimeout(resolve, 20))

test('a receiver that closes after every byte but before RESULT fails the send, not passes it', async (t) => {
  const { sourcePath } = await fixture(t, 'result-close')
  const { txSocket, peer, keys, allIn } = receiverPeer()

  const sent = settle(sendFile(txSocket, sourcePath, { ...keys }))
  await allIn
  // The proofv2-3 trials, reduced: every byte handed off, then the
  // connection goes away. This used to resolve as a success.
  peer.end()

  const outcome = await sent
  assert.equal(outcome.ok, false)
  assert.equal(outcome.error.code, 'ERR_CONNECTION')
  assert.equal(outcome.error.phase, 'result')
})

// 2026-10-12, run A trial 9: the receiver had the file, and the sender
// reported a bare "connection reset by peer" -- no code, no phase, no byte
// count -- because a socket 'error' reached fail() ahead of the 'close'
// that carries all three. A reset is a close with a reason attached.
const reset = () => Object.assign(new Error('connection reset by peer'), { code: 'ECONNRESET' })

test('a reset after every byte but before RESULT is reported as the result phase, not a raw socket error', async (t) => {
  const { sourcePath } = await fixture(t, 'result-reset')
  const { txSocket, keys, allIn } = receiverPeer()

  const sent = settle(sendFile(txSocket, sourcePath, { ...keys }))
  await allIn
  txSocket.destroy(reset())

  const outcome = await sent
  assert.equal(outcome.ok, false)
  assert.equal(outcome.error.code, 'ERR_CONNECTION')
  assert.equal(outcome.error.phase, 'result')
  assert.equal(outcome.error.bytes, 256 * 1024)
  assert.equal(outcome.error.cause.code, 'ECONNRESET', 'the transport\'s own error is kept')
})

test('a reset on the receiver mid-transfer is reported as the sender disconnecting, not a raw socket error', async (t) => {
  const { body, sha256, outputDir } = await fixture(t, 'result-rx-reset', 128 * 1024)
  const { rxSocket, keys, offer } = senderPeer()

  const received = settle(receiveFile(rxSocket, outputDir, { ...keys }))
  await offer({ v: 2, name: 'payload.bin', size: body.length, sha256, blockSize: 64 * 1024 }, body.subarray(0, 64 * 1024))
  await tick()
  rxSocket.destroy(reset())

  const outcome = await received
  assert.equal(outcome.ok, false)
  assert.equal(outcome.error.code, 'ERR_CONNECTION')
  assert.equal(outcome.error.bytes, 64 * 1024)
  assert.equal(outcome.error.cause.code, 'ECONNRESET')
})

test('the sender does not resolve on hand-off, only on RESULT', async (t) => {
  const { sourcePath, sha256 } = await fixture(t, 'result-wait')
  const { txSocket, keys, allIn, reply } = receiverPeer()

  let resolved = false
  const sent = sendFile(txSocket, sourcePath, { ...keys }).then((r) => { resolved = true; return r })
  await allIn
  await tick()
  assert.equal(resolved, false, 'every byte was handed off, but nothing has confirmed them')

  reply(resultBody({ ok: true, sha256 }))
  const result = await sent
  assert.equal(result.sha256, sha256)
})

test('RESULT{error} fails the send with the receiver\'s own reason', async (t) => {
  const { sourcePath } = await fixture(t, 'result-error')
  const { txSocket, keys, allIn, reply } = receiverPeer()

  const sent = settle(sendFile(txSocket, sourcePath, { ...keys }))
  await allIn
  reply(resultBody({ error: 'disk full\u001b[2J' }))

  const outcome = await sent
  assert.equal(outcome.ok, false)
  assert.equal(outcome.error.code, 'ERR_RECEIVER_FAILED')
  // Printed into the sender's terminal, so it is sanitized like a CANCEL
  // reason.
  assert.equal(outcome.error.peerReason, 'disk full [2J')
})

test('an {ok} RESULT carrying a different digest is not a success', async (t) => {
  const { sourcePath, sha256 } = await fixture(t, 'result-wrong-digest')
  const { txSocket, keys, allIn, reply } = receiverPeer()

  const sent = settle(sendFile(txSocket, sourcePath, { ...keys }))
  await allIn
  reply(resultBody({ ok: true, sha256: '0'.repeat(64) }))

  const outcome = await sent
  assert.equal(outcome.ok, false)
  assert.equal(outcome.error.code, 'ERR_HASH_MISMATCH')
  assert.equal(outcome.error.reportedBy, 'receiver')
  assert.equal(outcome.error.expected, sha256)
})

test('a RESULT the sender cannot parse is a protocol error, never a success', async (t) => {
  const { sourcePath } = await fixture(t, 'result-garbled')
  const { txSocket, keys, allIn, reply } = receiverPeer()

  const sent = settle(sendFile(txSocket, sourcePath, { ...keys }))
  await allIn
  // Sealed properly, so this reaches decodeResult: it is the verdict that
  // is unreadable, not the frame.
  reply(Buffer.from('{"ok":true}', 'utf8'))

  const outcome = await sent
  assert.equal(outcome.ok, false)
  assert.equal(outcome.error.code, 'ERR_PROTOCOL')
})

test('a RESULT before the last byte is refused', async (t) => {
  // Large enough that the sender cannot finish in the tick it takes the
  // manifest to arrive.
  const { sourcePath, sha256 } = await fixture(t, 'result-early', 4 * 1024 * 1024)
  const { txSocket, peer, keys, reply } = receiverPeer()

  const sent = settle(sendFile(txSocket, sourcePath, { ...keys }))
  peer.once('data', () => reply(resultBody({ ok: true, sha256 })))

  const outcome = await sent
  assert.equal(outcome.ok, false)
  assert.equal(outcome.error.code, 'ERR_PROTOCOL')
})

test('a receiver that never answers times out as unconfirmed rather than hanging the sender', async (t) => {
  const { sourcePath } = await fixture(t, 'result-timeout')
  const { txSocket, keys, allIn } = receiverPeer()

  const sent = settle(sendFile(txSocket, sourcePath, { ...keys, resultTimeout: 100 }))
  await allIn

  const outcome = await sent
  assert.equal(outcome.ok, false)
  assert.equal(outcome.error.code, 'ERR_STALLED')
  assert.equal(outcome.error.phase, 'result')
})

test('a receiver that vanishes mid-send is reported as the send phase', async (t) => {
  const { sourcePath } = await fixture(t, 'result-midsend', 4 * 1024 * 1024)
  const { txSocket, peer, keys } = receiverPeer()

  const sent = settle(sendFile(txSocket, sourcePath, { ...keys }))
  peer.once('data', () => peer.end())

  const outcome = await sent
  assert.equal(outcome.ok, false)
  assert.equal(outcome.error.code, 'ERR_CONNECTION')
  assert.equal(outcome.error.phase, 'send')
})

// The sender reads the whole file before it offers it. Nothing listened to
// the socket meanwhile, so a receiver that left then was never noticed, and
// the send waited out acceptTimeout, 5 minutes, for an answer.
test('a receiver that leaves before the offer ends the send there, without reading on', async (t) => {
  const { sourcePath } = await fixture(t, 'left-early', 8 * 1024 * 1024)
  const probe = await fs.promises.open(sourcePath, 'r')
  const reads = t.mock.method(Object.getPrototypeOf(probe), 'read')
  await probe.close()
  for (const when of ['before', 'during']) {
    reads.mock.resetCalls()
    const [socket, peer] = duplexPair()
    socket.on('error', () => {})
    const reset = new Error('reset')
    if (when === 'before') {
      const closed = new Promise((resolve) => socket.once('close', resolve))
      socket.destroy()
      await closed
    }
    const sending = sendFile(socket, sourcePath, { ...channelKeys().sender, acceptTimeout: 20000 })
    if (when === 'during') socket.destroy(reset)
    const { ok, error } = await settle(sending)
    peer.destroy()
    assert.equal(ok, false)
    assert.equal(error.code, 'ERR_CONNECTION', when)
    assert.equal(error.phase, 'offer')
    assert.equal(error.bytes, 0)
    assert.equal(error.cause, when === 'during' ? reset : undefined)
    assert.ok(reads.mock.callCount() < 8, `${reads.mock.callCount()} reads, ${when}`)
    for (const event of ['error', 'end', 'close']) assert.ok(socket.listenerCount(event) <= 1, `${event} listeners left behind`)
  }
})

test('a cancel while the file is being hashed stops the reading', async (t) => {
  const { sourcePath } = await fixture(t, 'cancel-hash', 8 * 1024 * 1024)
  const probe = await fs.promises.open(sourcePath, 'r')
  const reads = t.mock.method(Object.getPrototypeOf(probe), 'read')
  await probe.close()
  const [socket] = duplexPair()
  const abort = new AbortController()
  const sending = sendFile(socket, sourcePath, { ...channelKeys().sender, signal: abort.signal })
  abort.abort()
  await assert.rejects(sending, { code: 'ABORT_ERR' })
  assert.ok(reads.mock.callCount() < 8, `${reads.mock.callCount()} reads`)
})

test('the receiver sends {ok, sha256} only once the file is under its real name', async (t) => {
  const { body, sha256, outputDir } = await fixture(t, 'result-rx-ok', 1024)
  const { rxSocket, keys, frames, offer } = senderPeer()

  const received = receiveFile(rxSocket, outputDir, { ...keys })
  offer({ v: 2, name: 'payload.bin', size: body.length, sha256, blockSize: 64 * 1024 }, body)

  const result = await received
  assert.deepEqual(frames(), [
    { type: TYPE_ACCEPT, body: { resumeFrom: 0 } },
    { type: TYPE_RESULT, body: { ok: true, sha256 } }
  ])
  // Already published by the time RESULT is out, which is what {ok}
  // promises the sender.
  assert.deepEqual(await fs.promises.readdir(outputDir), ['payload.bin'])
  assert.equal(result.sha256, sha256)
})

test('a receiver that refuses the file on its digest tells the sender why', async (t) => {
  const { body, outputDir } = await fixture(t, 'result-rx-mismatch', 1024)
  const { rxSocket, keys, frames, offer } = senderPeer()

  const received = settle(receiveFile(rxSocket, outputDir, { ...keys }))
  offer({ v: 2, name: 'payload.bin', size: body.length, sha256: 'f'.repeat(64), blockSize: 64 * 1024 }, body)

  const outcome = await received
  assert.equal(outcome.ok, false)
  assert.equal(outcome.error.code, 'ERR_HASH_MISMATCH')
  const [accept, result, ...rest] = frames()
  assert.equal(accept.type, TYPE_ACCEPT)
  assert.deepEqual(rest, [])
  assert.equal(result.type, TYPE_RESULT)
  assert.match(result.body.error, /does not match the manifest's digest/)
  assert.equal('ok' in result.body, false)
})

// There used to be an end-to-end test here that flipped a CHUNK byte in
// transit to produce a digest mismatch on the receiver. Under v2 that is
// no longer reachable: the altered frame fails to authenticate and the
// receive stops at that frame, before the digest is ever compared. The
// test moved to sealed-transfer.test.js and now asserts that instead. The
// sender's half of a digest refusal is still covered above, by
// "RESULT{error} fails the send", and the receiver's half by the test
// before this note.

test('a RESULT that arrives the instant the last chunk lands is the verdict, not an early one', async (t) => {
  // A receiver on a transport that delivers synchronously -- the test
  // duplex does -- answers inside the sender's own write of the last
  // chunk. The sender used to enter the RESULT phase only on its read
  // stream's 'end', a tick later, and refused that answer as "RESULT
  // before the file was complete". A real socket delivers later, which is
  // all that kept it latent: the phase has to change before the write
  // that lets the receiver answer.
  const { sourcePath, sha256 } = await fixture(t, 'result-sync')
  const [txSocket, peer] = duplexPair()
  const keys = channelKeys()
  let size = 0
  let received = 0
  const rx = sealedPeer(peer, keys.receiver, {
    onMessage: (type, body) => {
      if (type === TYPE_MANIFEST) {
        size = JSON.parse(body.toString('utf8')).size
        rx.send(TYPE_ACCEPT, acceptBody({ resumeFrom: 0 }))
      }
      if (type === TYPE_CHUNK) {
        received += body.length
        if (received === size) rx.send(TYPE_RESULT, resultBody({ ok: true, sha256 }))
      }
    }
  })

  const result = await sendFile(txSocket, sourcePath, { ...keys.sender })
  assert.equal(result.sha256, sha256)
})

test('a file that shrinks after it was offered fails the send instead of passing short', async (t) => {
  // stat and hash happen before the offer; the read happens after ACCEPT.
  // Between the two the file is anyone's, and the gate makes that window
  // as long as the receiver takes to decide.
  const { sourcePath } = await fixture(t, 'result-shrink')
  const [txSocket, peer] = duplexPair()
  const keys = channelKeys()
  const rx = sealedPeer(peer, keys.receiver, {
    onMessage: (type) => {
      if (type !== TYPE_MANIFEST) return
      fs.truncateSync(sourcePath, 1000)
      rx.send(TYPE_ACCEPT, acceptBody({ resumeFrom: 0 }))
    }
  })

  const outcome = await settle(sendFile(txSocket, sourcePath, { ...keys.sender }))
  assert.equal(outcome.ok, false)
  assert.equal(outcome.error.code, 'ERR_SIZE_MISMATCH')
  assert.equal(outcome.error.bytes, 1000)
  assert.equal(outcome.error.size, 256 * 1024)
})

test('a file that grows after its size was taken is sent exactly as it was offered', async (t) => {
  // Q-16's promise, from the side the shrink test above does not cover:
  // the size, the digest, and the bytes sent all describe the same first
  // `size` bytes, however much is appended in between. The growth is
  // planted at the one moment that tests both reads -- right after the
  // size is taken, before the hash and the send -- by wrapping the
  // descriptor's stat().
  const { sourcePath, outputDir, body, sha256 } = await fixture(t, 'result-grow')
  const realOpen = fs.promises.open
  t.mock.method(fs.promises, 'open', async (/** @type {any[]} */ ...args) => {
    const handle = await realOpen.apply(fs.promises, /** @type {any} */ (args))
    if (args[0] === sourcePath) {
      const realStat = handle.stat.bind(handle)
      handle.stat = async (/** @type {any[]} */ ...a) => {
        const stats = await realStat(...a)
        fs.appendFileSync(sourcePath, 'appended after the size was taken')
        return stats
      }
    }
    return handle
  })

  const [txSocket, rxSocket] = duplexPair()
  const keys = channelKeys()
  const [sent, received] = await Promise.all([
    settle(sendFile(txSocket, sourcePath, { ...keys.sender, resultTimeout: 2000 })),
    settle(receiveFile(rxSocket, outputDir, { ...keys.receiver, progressTimeout: 2000 }))
  ])
  assert.equal(sent.ok, true, sent.error && sent.error.message)
  assert.equal(received.ok, true, received.error && received.error.message)
  assert.equal(sent.value.size, body.length)
  assert.equal(sent.value.sha256, sha256, 'the digest offered is of the bytes as they were')
  assertSameBytes(await fs.promises.readFile(received.value.path), body)
})

test('a digest refusal on a transfer that was not resumed does not claim it was', async (t) => {
  // The resume clause in ERR_HASH_MISMATCH's message tells the person a
  // partial was discarded and the retry starts over. For a transfer that
  // started at zero, there was no partial to discard.
  const { body, outputDir } = await fixture(t, 'result-mismatch-fresh', 1024)
  const { rxSocket, keys, offer } = senderPeer()
  const received = settle(receiveFile(rxSocket, outputDir, { ...keys }))
  offer({ v: 2, name: 'payload.bin', size: body.length, sha256: 'f'.repeat(64), blockSize: 64 * 1024 }, body)
  const outcome = await received
  assert.equal(outcome.error.code, 'ERR_HASH_MISMATCH')
  assert.equal(outcome.error.resumedFrom, 0)
  assert.doesNotMatch(outcome.error.message, /resumed/)
})

test('a frame that rides in behind the last byte cannot reopen a transfer that has ended', async (t) => {
  // The last CHUNK ends the transfer, but a peer can put another frame in
  // the same write, and the channel opens every frame a write carries. The
  // verdict reached on the last byte -- published, or refused on its
  // digest -- must stand, and the frame behind it must not run the
  // failure path a second time: doing so after the channel's keys are
  // wiped threw out of the RESULT it was trying to send. That throw would
  // end this test process, so it is caught here and reported as a failure.
  const { body, sha256, outputDir } = await fixture(t, 'result-trailing', 1024)
  /** @type {any[]} */
  const escaped = []
  const onEscape = (/** @type {any} */ err) => { escaped.push(err) }
  process.on('unhandledRejection', onEscape)
  process.on('uncaughtException', onEscape)
  t.after(() => {
    process.removeListener('unhandledRejection', onEscape)
    process.removeListener('uncaughtException', onEscape)
  })

  for (const [digest, verdict] of [['f'.repeat(64), 'ERR_HASH_MISMATCH'], [sha256, 'published']]) {
    const [peer, socket] = duplexPair()
    const keys = channelKeys()
    const tx = sealedPeer(peer, keys.sender, {
      onMessage: (type) => {
        if (type !== TYPE_ACCEPT) return
        peer.write(Buffer.concat([tx.channel.seal(TYPE_CHUNK, body), tx.channel.seal(TYPE_CANCEL, cancelBody('too late'))]))
      }
    })
    const received = settle(receiveFile(socket, outputDir, { ...keys.receiver }))
    tx.send(TYPE_MANIFEST, Buffer.from(JSON.stringify({ v: 2, name: 'payload.bin', size: body.length, sha256: digest, blockSize: 64 * 1024 })))
    const outcome = await received
    await tick()
    assert.deepEqual(escaped.map((e) => String(e && e.message)), [], `${verdict}: nothing escaped the receive`)
    assert.equal(outcome.ok ? 'published' : outcome.error.code, verdict, outcome.error && outcome.error.message)
    const results = tx.received.filter((f) => f.type === TYPE_RESULT)
    assert.equal(results.length, 1, `${verdict}: exactly one RESULT`)
    if (outcome.ok) await fs.promises.rm(outcome.value.path)
    assert.deepEqual(await fs.promises.readdir(outputDir), [], `${verdict}: no partial left`)
  }
})
