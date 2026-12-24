'use strict'

// The accept gate (PROTOCOL.md section 4): a MANIFEST is an offer, the
// receiver answers ACCEPT{resumeFrom} or DECLINE{reason}, and no file byte
// moves before the answer.
//
// WHAT IT REPLACES. The sender used to write the manifest and the chunks
// back to back, and the receiver's only way to refuse -- a name it will
// not write, a size over its cap, a disk without room -- was to hang up.
// The sender had by then started uploading, and reported "the receiver
// disconnected", which is byte for byte what a dead hole punch looks like.
// Each test below states which half of that it pins.
//
// Both halves are played by hand here, one at a time, so each test can
// withhold the answer, garble it, or break the order on purpose; the last
// tests run the real pair end to end.

const test = require('node:test')
const assert = require('node:assert/strict')
const path = require('node:path')
const os = require('node:os')
const fs = require('node:fs')
const crypto = require('node:crypto')

const {
  sendFile,
  receiveFile,
  acceptBody,
  declineBody,
  resultBody,
  cancelBody,
  TYPE_MANIFEST,
  TYPE_CHUNK,
  TYPE_CANCEL,
  TYPE_ACCEPT,
  TYPE_DECLINE,
  TYPE_CHECKPOINT,
  TYPE_RESULT,
  TransferError,
  Channel,
  validateManifest,
  DEFAULT_MAX_SIZE
} = require('@ad-hal/engine')
const { duplexPair } = require('../test-helpers/duplex-pair')
const { cannotLink } = require('../test-helpers/links')
const { channelKeys, sealedPeer, sealedSender } = require('../test-helpers/sealed')
const { assertSameBytes } = require('../test-helpers/bytes')
const { describeError } = require('../src/report')

async function fixture (t, label, size = 256 * 1024) {
  const dir = await fs.promises.mkdtemp(path.join(os.tmpdir(), `adhal-${label}-`))
  t.after(async () => {
    await fs.promises.chmod(dir, 0o755).catch(() => {})
    fs.rmSync(dir, { recursive: true, force: true })
  })
  const sourcePath = path.join(dir, 'source.bin')
  const outputDir = path.join(dir, 'out')
  await fs.promises.mkdir(outputDir)
  const body = crypto.randomBytes(size)
  await fs.promises.writeFile(sourcePath, body)
  const sha256 = crypto.createHash('sha256').update(body).digest('hex')
  return { dir, sourcePath, outputDir, body, sha256 }
}

function manifestFor (body, overrides = {}) {
  return {
    v: 2,
    name: 'payload.bin',
    size: body.length,
    sha256: crypto.createHash('sha256').update(body).digest('hex'),
    blockSize: 64 * 1024,
    ...overrides
  }
}

/** @param {any} promise */
async function settle (promise) {
  return promise.then((value) => ({ ok: true, value }), (error) => ({ ok: false, error }))
}

const tick = (ms = 20) => new Promise((resolve) => setTimeout(resolve, ms))

// Plays the receiver against a real sendFile, and answers nothing on its
// own: `answer` seals a reply, and `frames` is everything the sender wrote.
function receiverPeer () {
  const [txSocket, peer] = duplexPair()
  const keys = channelKeys()
  /** @type {(m: any) => void} */
  let offered = () => {}
  const manifest = new Promise((resolve) => { offered = resolve })
  const rx = sealedPeer(peer, keys.receiver, {
    onMessage: (type, body) => {
      if (type === TYPE_MANIFEST) offered(JSON.parse(body.toString('utf8')))
    }
  })
  return {
    txSocket,
    peer,
    keys: keys.sender,
    manifest,
    frames: rx.received,
    /** @param {number} type @param {Buffer} body */
    answer: (type, body) => rx.send(type, body)
  }
}

// --- the sender's half ----------------------------------------------------

test('the sender offers manifest v2 and sends no file byte until it is accepted', async (t) => {
  const { sourcePath, body, sha256 } = await fixture(t, 'gate-wait')
  const { txSocket, keys, manifest, frames, answer } = receiverPeer()

  const sent = sendFile(txSocket, sourcePath, { ...keys })
  const offer = await manifest
  // Exactly the v2 field set, and nothing of v1's.
  assert.deepEqual(offer, { v: 2, name: 'source.bin', size: body.length, sha256, blockSize: 64 * 1024 })

  // THE ASSERTION. Before the gate the chunks followed the manifest in the
  // same tick; now they wait for an answer that has not come.
  await tick(50)
  assert.deepEqual(frames.map((f) => f.type), [TYPE_MANIFEST], 'nothing may follow the offer before ACCEPT')

  answer(TYPE_ACCEPT, acceptBody({ resumeFrom: 0 }))
  await tick(50)
  const chunks = frames.filter((f) => f.type === TYPE_CHUNK)
  assertSameBytes(Buffer.concat(chunks.map((f) => f.body)), body, 'after ACCEPT the whole file follows')

  answer(TYPE_RESULT, resultBody({ ok: true, sha256 }))
  assert.equal((await sent).sha256, sha256)
})

test('a DECLINE fails the send with the receiver\'s reason, before any file byte', async (t) => {
  const { sourcePath } = await fixture(t, 'gate-decline')
  const { txSocket, keys, manifest, frames, answer } = receiverPeer()

  const sent = settle(sendFile(txSocket, sourcePath, { ...keys }))
  await manifest
  // Printed into the sender's terminal, so sanitized like a CANCEL reason.
  answer(TYPE_DECLINE, declineBody('too big for this disk\u001b[2J'))

  const outcome = await sent
  assert.equal(outcome.ok, false)
  assert.equal(outcome.error.code, 'ERR_DECLINED')
  assert.equal(outcome.error.peerReason, 'too big for this disk [2J')
  assert.equal(outcome.error.bytes, 0)
  assert.deepEqual(frames.map((f) => f.type), [TYPE_MANIFEST], 'a declined file is never sent')
})

test('a DECLINE code reaches the sender as .declineCode, and only in a safe shape', async (t) => {
  // The code is what automation switches on (PROTOCOL.md section 10:
  // nothing may match on prose). A code this build does not know still
  // passes, so a later receiver's new one is not lost; one that is not
  // shaped like a code is dropped to null, because a CLI may print it and
  // the peer chose it. The decline itself is honored in every case.
  const { sourcePath } = await fixture(t, 'gate-decline-code')

  for (const [body, expected] of [
    [declineBody('disk full', 'ERR_NO_SPACE'), 'ERR_NO_SPACE'],
    [declineBody('over quota', 'ERR_QUOTA_EXCEEDED'), 'ERR_QUOTA_EXCEEDED'],
    [declineBody('no code at all'), null],
    [Buffer.from(JSON.stringify({ reason: 'x', code: 'ERR_X\u001b[2J' })), null],
    [Buffer.from(JSON.stringify({ reason: 'x', code: 'err_lowercase' })), null],
    [Buffer.from(JSON.stringify({ reason: 'x', code: 42 })), null],
    [Buffer.from('not json'), null]
  ]) {
    const { txSocket, keys, manifest, answer } = receiverPeer()
    const sent = settle(sendFile(txSocket, sourcePath, { ...keys }))
    await manifest
    answer(TYPE_DECLINE, /** @type {Buffer} */ (body))
    const outcome = await sent
    assert.equal(outcome.error.code, 'ERR_DECLINED', 'the sender\'s own outcome is always ERR_DECLINED')
    assert.equal(outcome.error.declineCode, expected, `for ${body.toString()}`)
  }
})

test('a receiver that cannot open any partial declines with ERR_EXISTS', async (t) => {
  // Every candidate .part name taken: the one refusal that comes from
  // opening the file rather than from checking the offer.
  const { outputDir, body } = await fixture(t, 'gate-exists', 16)
  const base = path.join(outputDir, 'payload.bin.part')
  await fs.promises.writeFile(base, '')
  for (let n = 1; n <= 1000; n++) await fs.promises.writeFile(`${base}.${n}`, '')
  const { socket, keys, offer } = sealedSender()

  const received = settle(receiveFile(socket, outputDir, { ...keys }))
  const reply = await offer(manifestFor(body), body)
  assert.equal(reply.type, TYPE_DECLINE)
  assert.equal(reply.body.code, 'ERR_EXISTS')
  assert.equal((await received).error.code, 'ERR_EXISTS')
})

test('an answer that is neither ACCEPT nor DECLINE is a protocol error, named', async (t) => {
  const { sourcePath, sha256 } = await fixture(t, 'gate-wrong-answer')

  for (const [type, body, named] of [
    [TYPE_RESULT, resultBody({ ok: true, sha256 }), /RESULT before answering the offer/],
    [TYPE_CHECKPOINT, Buffer.from('{"offset":0}'), /CHECKPOINT before answering the offer/]
  ]) {
    const { txSocket, keys, manifest, answer } = receiverPeer()
    const sent = settle(sendFile(txSocket, sourcePath, { ...keys }))
    await manifest
    answer(/** @type {number} */ (type), /** @type {Buffer} */ (body))
    const outcome = await sent
    assert.equal(outcome.ok, false)
    assert.equal(outcome.error.code, 'ERR_PROTOCOL')
    assert.match(outcome.error.message, /** @type {RegExp} */ (named))
  }
})

test('an ACCEPT the sender cannot act on is refused, not guessed at', async (t) => {
  const { sourcePath } = await fixture(t, 'gate-bad-accept')

  for (const [body, why] of [
    // Resume is not implemented: starting at 0 against a receiver that
    // kept a prefix would append the whole file to it.
    [acceptBody({ resumeFrom: 4096 }), /resume from byte 4096/],
    [Buffer.from('{"resumeFrom":-1}'), /non-negative integer resumeFrom/],
    [Buffer.from('{"resumeFrom":"0"}'), /non-negative integer resumeFrom/],
    [Buffer.from('not json'), /ACCEPT is not valid JSON/]
  ]) {
    const { txSocket, keys, manifest, frames, answer } = receiverPeer()
    const sent = settle(sendFile(txSocket, sourcePath, { ...keys }))
    await manifest
    answer(TYPE_ACCEPT, /** @type {Buffer} */ (body))
    const outcome = await sent
    assert.equal(outcome.ok, false)
    assert.equal(outcome.error.code, 'ERR_PROTOCOL')
    assert.match(outcome.error.message, /** @type {RegExp} */ (why))
    assert.equal(frames.filter((f) => f.type === TYPE_CHUNK).length, 0)
  }
})

test('a receiver that never answers times out as the offer phase, with nothing sent', async (t) => {
  const { sourcePath } = await fixture(t, 'gate-timeout')
  const { txSocket, keys, manifest } = receiverPeer()

  const sent = settle(sendFile(txSocket, sourcePath, { ...keys, acceptTimeout: 100 }))
  await manifest
  const outcome = await sent
  assert.equal(outcome.ok, false)
  assert.equal(outcome.error.code, 'ERR_STALLED')
  assert.equal(outcome.error.phase, 'offer')
  assert.equal(outcome.error.bytes, 0)
})

test('a receiver that hangs up on the offer is reported as the offer phase', async (t) => {
  const { sourcePath } = await fixture(t, 'gate-hangup')
  const { txSocket, peer, keys, manifest } = receiverPeer()

  const sent = settle(sendFile(txSocket, sourcePath, { ...keys }))
  await manifest
  peer.end()
  const outcome = await sent
  assert.equal(outcome.error.code, 'ERR_CONNECTION')
  assert.equal(outcome.error.phase, 'offer')
})

// --- the receiver's half --------------------------------------------------

test('a chunk sent before ACCEPT is a protocol error and writes nothing', async (t) => {
  const { outputDir, body } = await fixture(t, 'gate-early-chunk', 1024)
  const { socket, keys, send } = sealedSender()

  const received = settle(receiveFile(socket, outputDir, { ...keys }))
  // v1's shape of sender: manifest and bytes back to back, no answer
  // awaited.
  send(TYPE_MANIFEST, Buffer.from(JSON.stringify(manifestFor(body)), 'utf8'))
  send(TYPE_CHUNK, body)

  const outcome = await received
  assert.equal(outcome.ok, false)
  assert.equal(outcome.error.code, 'ERR_PROTOCOL')
  assert.match(outcome.error.message, /CHUNK before its offer was answered/)
  assert.deepEqual(await fs.promises.readdir(outputDir), [])
})

test('a second MANIFEST while the first is being considered is a protocol error', async (t) => {
  const { outputDir, body } = await fixture(t, 'gate-two-offers', 1024)
  const { socket, keys, send } = sealedSender()

  const received = settle(receiveFile(socket, outputDir, { ...keys }))
  const manifest = Buffer.from(JSON.stringify(manifestFor(body)), 'utf8')
  send(TYPE_MANIFEST, manifest)
  send(TYPE_MANIFEST, manifest)

  const outcome = await received
  assert.equal(outcome.error.code, 'ERR_PROTOCOL')
  assert.match(outcome.error.message, /MANIFEST before its offer was answered/)
})

test('onOffer sees the name that will be written and the one that was asked for', async (t) => {
  const { outputDir, body, sha256 } = await fixture(t, 'gate-onoffer-args', 1024)
  const { socket, keys, offer } = sealedSender()

  /** @type {any[]} */
  const offers = []
  const received = receiveFile(socket, outputDir, {
    ...keys,
    platform: 'win32',
    onOffer: (o) => { offers.push(o); return true }
  })
  await offer(manifestFor(body, { name: 'aux.txt' }), body)
  await received

  // The safe name, not the peer's: an accept screen has to show what will
  // actually land on disk, and the peer's original beside it.
  assert.deepEqual(offers, [{ name: '_aux.txt', declaredName: 'aux.txt', size: 1024, sha256, blockSize: 64 * 1024, partial: 0 }])
})

test('onOffer is told about a partial it may resume, without it being opened', async (t) => {
  // The accept prompt's resume note (W15c). onOffer runs before anything
  // is opened, so the hint is an lstat: a declined offer must leave an
  // earlier attempt's partial exactly as it was.
  const { outputDir, body } = await fixture(t, 'gate-onoffer-partial', 4096)
  const partPath = path.join(outputDir, 'payload.bin.part')
  const prefix = body.subarray(0, 1000)
  await fs.promises.writeFile(partPath, prefix)
  const before = await fs.promises.stat(partPath)

  /** @param {string[]} caps */
  const partialSeen = async (caps) => {
    const { socket, keys, offer } = sealedSender()
    let seen = -1
    const received = settle(receiveFile(socket, outputDir, { ...keys, caps, onOffer: (o) => { seen = o.partial; return false } }))
    await offer(manifestFor(body), body)
    await received
    return seen
  }

  assert.equal(await partialSeen(['resume']), 1000)
  assert.equal(await partialSeen([]), 0, 'without resume negotiated there is nothing to resume')
  const after = await fs.promises.stat(partPath)
  assertSameBytes(await fs.promises.readFile(partPath), prefix, 'the partial is untouched')
  assert.equal(after.mtimeMs, before.mtimeMs)
})

test('onOffer can decline, with or without a reason, and nothing is created', async (t) => {
  const { outputDir, body } = await fixture(t, 'gate-onoffer-decline', 1024)

  for (const [verdict, reason] of [
    [false, 'the receiver declined the file'],
    ['not expecting a file\u0007 today', 'not expecting a file  today'],
    // A hook that forgot to return must not have said yes.
    [undefined, 'the receiver declined the file'],
    [1, 'the receiver declined the file']
  ]) {
    const { socket, keys, offer } = sealedSender()
    const received = settle(receiveFile(socket, outputDir, { ...keys, onOffer: async () => /** @type {any} */ (verdict) }))
    const reply = await offer(manifestFor(body), body)
    assert.equal(reply.type, TYPE_DECLINE, `${JSON.stringify(verdict)} must decline`)
    assert.equal(reply.body.reason, reason)
    assert.equal(reply.body.code, 'ERR_DECLINED', 'a policy refusal is coded as one')

    const outcome = await received
    assert.equal(outcome.error.code, 'ERR_DECLINED')
    assert.equal(outcome.error.local, true)
  }
  assert.deepEqual(await fs.promises.readdir(outputDir), [], 'a declined offer opens nothing')
})

test('onOffer is only asked about an offer the engine would take', async (t) => {
  const { outputDir, body } = await fixture(t, 'gate-onoffer-unsafe', 1024)
  const { socket, keys, offer } = sealedSender()

  let asked = 0
  const received = settle(receiveFile(socket, outputDir, { ...keys, onOffer: () => { asked++; return true } }))
  const reply = await offer(manifestFor(body, { name: '../escape.bin' }), body)

  assert.equal(reply.type, TYPE_DECLINE)
  assert.match(reply.body.reason, /resolves outside|separator|refusing the peer's filename/)
  assert.equal(reply.body.code, 'ERR_UNSAFE_NAME')
  assert.equal((await received).error.code, 'ERR_UNSAFE_NAME')
  assert.equal(asked, 0, 'a person must never be asked to approve a name the engine refuses anyway')
})

test('a slow decision is not mistaken for a stalled sender', async (t) => {
  const { outputDir, body } = await fixture(t, 'gate-slow-decision', 1024)
  const { socket, keys, offer } = sealedSender()

  // A person at an accept screen, taking three stall budgets to decide.
  const received = receiveFile(socket, outputDir, {
    ...keys,
    manifestTimeout: 50,
    progressTimeout: 50,
    onOffer: () => new Promise((resolve) => setTimeout(() => resolve(true), 150))
  })
  await offer(manifestFor(body), body)
  const result = await received
  assertSameBytes(await fs.promises.readFile(result.path), body)
})

test('a sender that cancels while its offer is considered is heard, and not accepted after', async (t) => {
  const { outputDir, body } = await fixture(t, 'gate-cancel-offer', 1024)
  const { socket, keys, send, received: frames } = sealedSender()

  /** @type {(v: boolean) => void} */
  let decide = () => {}
  const received = settle(receiveFile(socket, outputDir, {
    ...keys,
    onOffer: () => new Promise((resolve) => { decide = resolve })
  }))
  send(TYPE_MANIFEST, Buffer.from(JSON.stringify(manifestFor(body)), 'utf8'))
  await tick()
  send(TYPE_CANCEL, cancelBody('changed my mind'))

  const outcome = await received
  assert.equal(outcome.error.code, 'ERR_CANCELLED_PEER')
  assert.equal(outcome.error.peerReason, 'changed my mind')

  // The person answers after the sender has gone. Nothing may follow.
  decide(true)
  await tick()
  assert.deepEqual(frames.map((f) => f.type), [], 'no ACCEPT for an offer that was withdrawn')
  assert.deepEqual(await fs.promises.readdir(outputDir), [])
})

test('a chunk larger than the declared blockSize is refused', async (t) => {
  const { outputDir, body } = await fixture(t, 'gate-blocksize', 4096)
  const { socket, keys, offer } = sealedSender()

  const received = settle(receiveFile(socket, outputDir, { ...keys }))
  await offer(manifestFor(body, { blockSize: 1024 }), body)

  const outcome = await received
  assert.equal(outcome.error.code, 'ERR_PROTOCOL')
  assert.match(outcome.error.message, /4096-byte chunk, over the 1024-byte blockSize/)
  assert.deepEqual(await fs.promises.readdir(outputDir), [])
})

// --- what the sender is told ---------------------------------------------

test('a decline for a local fault tells the peer its code, not the receiver\'s paths', { skip: process.platform === 'win32' || process.getuid?.() === 0 ? 'needs POSIX permissions and a non-root user' : false }, async (t) => {
  const { outputDir, body } = await fixture(t, 'gate-leak', 1024)
  // The .part cannot be created, so the open fails with EACCES -- whose
  // message is "EACCES: permission denied, open '<outputDir>/payload.bin.part'".
  await fs.promises.chmod(outputDir, 0o555)
  const { socket, keys, offer } = sealedSender()

  const received = settle(receiveFile(socket, outputDir, { ...keys }))
  const reply = await offer(manifestFor(body), body)

  assert.equal(reply.type, TYPE_DECLINE)
  assert.match(reply.body.reason, /EACCES/)
  // The errno is prose. The code is the protocol's own, and says only
  // that the fault was the receiver's.
  assert.equal(reply.body.code, 'ERR_RECEIVER_FAILED')
  assert.equal(reply.body.reason.includes(outputDir), false, `the reason leaked a local path: ${reply.body.reason}`)
  assert.equal(reply.body.reason.includes(os.userInfo().username), false)
  // The receiver's own report keeps the full detail; only the peer's copy
  // is trimmed.
  assert.match((await received).error.message, /permission denied/)
})

test('a size the disk cannot hold is declined without saying how full the disk is', async (t) => {
  const { outputDir } = await fixture(t, 'gate-nospace', 0)
  const { socket, keys, offer } = sealedSender()

  // 4 PiB: past any real disk while still a safe integer, and past the
  // default cap too, which is opted out of so that the free-space check is
  // what refuses it.
  const size = 2 ** 52
  const received = settle(receiveFile(socket, outputDir, { ...keys, maxSize: null }))
  const reply = await offer({ v: 2, name: 'huge.bin', size, sha256: 'a'.repeat(64), blockSize: 64 * 1024 })

  const outcome = await received
  assert.equal(outcome.error.code, 'ERR_NO_SPACE')
  assert.equal(reply.type, TYPE_DECLINE)
  assert.equal(reply.body.reason, `the receiver does not have ${size} bytes free`)
  assert.equal(reply.body.code, 'ERR_NO_SPACE')
})

// --- end to end -----------------------------------------------------------

test('end to end: a receiver that declines is reported by the sender with its reason', async (t) => {
  const { sourcePath, outputDir } = await fixture(t, 'gate-e2e-decline')
  const [txSocket, rxSocket] = duplexPair()
  const keys = channelKeys()
  let progressed = 0

  const [sent, received] = await Promise.all([
    settle(sendFile(txSocket, sourcePath, { ...keys.sender, onProgress: ({ bytes }) => { progressed = bytes } })),
    settle(receiveFile(rxSocket, outputDir, { ...keys.receiver, onOffer: () => 'only photos, please' }))
  ])

  assert.equal(sent.error.code, 'ERR_DECLINED')
  assert.equal(sent.error.peerReason, 'only photos, please')
  assert.equal(sent.error.declineCode, 'ERR_DECLINED')
  assert.equal(received.error.code, 'ERR_DECLINED')
  assert.equal(progressed, 0, 'no byte of a declined file was handed off')
  assert.deepEqual(await fs.promises.readdir(outputDir), [])

  // And both CLIs say so in words, rather than falling through to the
  // generic "error:" line an unknown code gets.
  assert.equal(describeError(sent.error), 'the receiver declined the file: only photos, please. Nothing was sent.')
  assert.equal(describeError(received.error), 'declined the offer: only photos, please. The sender was told, and nothing was written.')
})

test('end to end: an empty file is offered, accepted, and confirmed', async (t) => {
  const { sourcePath, outputDir, sha256 } = await fixture(t, 'gate-e2e-empty', 0)
  const [txSocket, rxSocket] = duplexPair()
  const keys = channelKeys()

  const [sent, received] = await Promise.all([
    sendFile(txSocket, sourcePath, { ...keys.sender }),
    receiveFile(rxSocket, outputDir, { ...keys.receiver })
  ])
  assert.equal(sent.sha256, sha256)
  assert.equal(received.size, 0)
  assert.deepEqual(await fs.promises.readdir(outputDir), ['source.bin'])
})

// --- ERR_DROP_TAKEN: a peer that paired with someone else first -----------
//
// ./swarm.js keeps answering candidates after it pairs, and a late one that
// proves the code is sent DECLINE{code: ERR_DROP_TAKEN} as the first sealed
// frame and closed. These pin how each role hears that, and that it is
// accepted nowhere else: DECLINE is otherwise the receiver's answer to an
// offer, and a sender that could send it at any point would be a peer
// ending transfers with a reason the protocol does not allow.

test('a receiver that paired elsewhere: the sender reports ERR_DROP_TAKEN, and sends nothing', async (t) => {
  const { sourcePath } = await fixture(t, 'drop-taken-sender')
  const { txSocket, keys, manifest, frames, answer } = receiverPeer()

  const sent = settle(sendFile(txSocket, sourcePath, { ...keys }))
  await manifest
  answer(TYPE_DECLINE, declineBody('already paired', 'ERR_DROP_TAKEN'))

  const outcome = await sent
  assert.equal(outcome.ok, false)
  assert.equal(outcome.error.code, 'ERR_DROP_TAKEN', 'its own code, not ERR_DECLINED: nothing about this file was refused')
  assert.equal(outcome.error.peerReason, 'already paired')
  assert.equal(outcome.error.bytes, 0)
  assert.deepEqual(frames.map((f) => f.type), [TYPE_MANIFEST])
  assert.match(describeError(outcome.error), /already used by another peer/)
})

test('DECLINE{ERR_DROP_TAKEN} after the receiver has already answered is a protocol error', async (t) => {
  // The prefix phase: the receiver asked to resume, the sender sent
  // PREFIX, and only now a "drop taken" arrives. The receiver has already
  // answered the offer, so this cannot be the first frame it sent.
  const { sourcePath } = await fixture(t, 'drop-taken-late', 2 * 1024 * 1024)
  const { txSocket, keys, manifest, frames, answer } = receiverPeer()

  const sent = settle(sendFile(txSocket, sourcePath, { ...keys, caps: ['resume'] }))
  await manifest
  answer(TYPE_ACCEPT, acceptBody({ resumeFrom: 1024 * 1024 }))
  await tick()
  answer(TYPE_DECLINE, declineBody('', 'ERR_DROP_TAKEN'))

  const outcome = await sent
  assert.equal(outcome.error.code, 'ERR_PROTOCOL')
  assert.match(outcome.error.message, /only valid as the first frame/)
  assert.ok(frames.every((f) => f.type !== TYPE_CHUNK), 'no file byte was sent')
})

test('a sender that paired elsewhere: the receiver reports ERR_DROP_TAKEN and writes nothing', async (t) => {
  const { outputDir } = await fixture(t, 'drop-taken-receiver')
  const { socket, keys, send, received } = sealedSender()

  const outcome = settle(receiveFile(socket, outputDir, { ...keys }))
  send(TYPE_DECLINE, declineBody('already paired', 'ERR_DROP_TAKEN'))

  const result = await outcome
  assert.equal(result.ok, false)
  assert.equal(result.error.code, 'ERR_DROP_TAKEN')
  assert.equal(result.error.peerReason, 'already paired')
  assert.deepEqual(received, [], 'the receiver answers nothing: there is no offer to answer')
  assert.deepEqual(await fs.promises.readdir(outputDir), [], 'no partial, no file')
  assert.match(describeError(result.error), /already used by another peer/)
})

test('any other DECLINE from a sender is a protocol error, first frame or not', async (t) => {
  const { outputDir } = await fixture(t, 'drop-taken-other')

  // First frame, but not the one code a sender may send.
  {
    const { socket, keys, send } = sealedSender()
    const outcome = settle(receiveFile(socket, outputDir, { ...keys }))
    send(TYPE_DECLINE, declineBody('no thanks', 'ERR_NO_SPACE'))
    const result = await outcome
    assert.equal(result.error.code, 'ERR_PROTOCOL')
    assert.match(result.error.message, /only to say the drop is already taken/)
  }

  // The right code, but after a MANIFEST: not the first frame.
  {
    const { socket, keys, send } = sealedSender()
    const outcome = settle(receiveFile(socket, outputDir, {
      ...keys,
      // Holds the offer open, so the DECLINE arrives while it is considered.
      onOffer: () => new Promise((resolve) => setTimeout(() => resolve(true), 200))
    }))
    send(TYPE_MANIFEST, Buffer.from(JSON.stringify(manifestFor(Buffer.alloc(16))), 'utf8'))
    await tick()
    send(TYPE_DECLINE, declineBody('', 'ERR_DROP_TAKEN'))
    const result = await outcome
    assert.equal(result.error.code, 'ERR_PROTOCOL')
  }
  assert.deepEqual(await fs.promises.readdir(outputDir), [])
})

// --- the offer's limits and its refusals, pinned ---------------------------

test('with no cap passed, the largest offer a receiver takes is 8 GiB exactly', () => {
  // The default cap is the only size limit a caller who forgot one has,
  // and PROTOCOL.md states its value. The tests that refuse an oversize
  // offer are written against the exported constant, so they move with
  // it; this one is written against the number.
  const GiB = 1024 * 1024 * 1024
  assert.equal(DEFAULT_MAX_SIZE, 8 * GiB)
  const body = Buffer.from('x')
  // `undefined` is what an options object without maxSize passes.
  validateManifest(manifestFor(body, { size: 8 * GiB }), undefined)
  assert.throws(() => validateManifest(manifestFor(body, { size: 8 * GiB + 1 }), undefined), (/** @type {any} */ err) => {
    assert.equal(err.code, 'ERR_MANIFEST_INVALID')
    assert.equal(err.field, 'size')
    return true
  })
})

test('an onOffer hook that throws is reported to the sender as ERR_RECEIVER_FAILED, whatever it threw', async (t) => {
  // The DECLINE code is protocol vocabulary, and only the receiver's own
  // refusals choose it. A hook's TransferError with some other code, a
  // plain Error that happens to carry a decline code, and a bare `null`
  // are all local faults: the sender hears ERR_RECEIVER_FAILED, promptly,
  // and not the hook's choice of code -- or, for the `null`, silence
  // until its accept wait runs out.
  const thrown = [
    new TransferError('ERR_PROTOCOL', 'not a decline code'),
    Object.assign(new Error('a decline code on an Error'), { code: 'ERR_EXISTS' }),
    null
  ]
  for (const value of thrown) {
    const { sourcePath, outputDir } = await fixture(t, 'gate-hook-throws', 1024)
    const [txSocket, rxSocket] = duplexPair()
    const keys = channelKeys()
    const [sent, received] = await Promise.all([
      settle(sendFile(txSocket, sourcePath, { ...keys.sender, acceptTimeout: 1000 })),
      settle(receiveFile(rxSocket, outputDir, { ...keys.receiver, onOffer: () => { throw value } }))
    ])
    assert.equal(received.ok, false)
    assert.equal(sent.ok, false)
    assert.equal(sent.error.code, 'ERR_DECLINED', `for ${value}: ${sent.error.message}`)
    assert.equal(sent.error.declineCode, 'ERR_RECEIVER_FAILED', `for ${value}`)
  }
})

test('a receiver that cancels or hangs up before answering leaves the sender reporting no bytes sent', async (t) => {
  // `bytes` is how a log or a retry tells "nothing moved" from "it died
  // partway", and before the answer nothing has moved.
  const { sourcePath } = await fixture(t, 'gate-early-end', 1024)
  for (const [what, act] of /** @type {Array<[string, (p: any) => void]>} */ ([
    ['a CANCEL', (p) => p.answer(TYPE_CANCEL, cancelBody('not now'))],
    ['a hang-up', (p) => p.peer.end()]
  ])) {
    const p = receiverPeer()
    const sent = settle(sendFile(p.txSocket, sourcePath, { ...p.keys }))
    await p.manifest
    act(p)
    const outcome = await sent
    assert.equal(outcome.ok, false, what)
    assert.equal(outcome.error.bytes, 0, what)
  }
})

test('a reply that arrived split from the handshake, however it was split, still answers the offer', async (t) => {
  // The handshake hands over whatever it read past its own last message
  // as `pending`, and where that cut falls is up to the network and the
  // peer's writes -- including one byte into the receiver's first frame.
  // Every split point has to reassemble into the same ACCEPT.
  const { sourcePath, body, sha256 } = await fixture(t, 'gate-pending-split', 1000)
  const probe = new Channel({ ...channelKeys().receiver, onMessage: () => {} })
  const frameLength = probe.seal(TYPE_ACCEPT, acceptBody({ resumeFrom: 0 })).length

  for (let cut = 1; cut < frameLength; cut++) {
    const [txSocket, peer] = duplexPair()
    const keys = channelKeys()
    const rx = sealedPeer(peer, keys.receiver, {
      onMessage: (type, frame) => {
        if (type === TYPE_MANIFEST) peer.write(accept.subarray(cut))
        if (type === TYPE_CHUNK && frame.length === body.length) rx.send(TYPE_RESULT, resultBody({ ok: true, sha256 }))
      }
    })
    // Sealed first, so it takes the receiver's first nonce, as a real
    // reply sent right after the handshake does.
    const accept = rx.channel.seal(TYPE_ACCEPT, acceptBody({ resumeFrom: 0 }))
    const outcome = await settle(sendFile(txSocket, sourcePath, { ...keys.sender, pending: accept.subarray(0, cut), acceptTimeout: 300 }))
    assert.equal(outcome.ok, true, `cut at ${cut} of ${frameLength}: ${outcome.error && outcome.error.message}`)
  }
})

test('the last of the thousand suffixed partial names is still used before an offer is declined', async (t) => {
  // "A receiver that cannot open any partial" takes every name; this one
  // leaves only `.part.1000`, the last candidate openPartial tries, so a
  // search that stops one short declines a file it had room for.
  const { outputDir, body } = await fixture(t, 'gate-last-part', 16)
  const base = path.join(outputDir, 'payload.bin.part')
  fs.writeFileSync(base, '')
  for (let n = 1; n < 1000; n++) fs.writeFileSync(`${base}.${n}`, '')
  const { socket, keys, offer } = sealedSender()

  const received = settle(receiveFile(socket, outputDir, { ...keys }))
  const reply = await offer(manifestFor(body), body)
  assert.equal(reply.type, TYPE_ACCEPT)
  const outcome = await received
  assert.equal(outcome.ok, true, outcome.error && outcome.error.message)
  assertSameBytes(await fs.promises.readFile(outcome.value.path), body)
})

/**
 * What onOffer is told about a partial for `manifest`, with resume
 * negotiated; the offer is declined, so nothing is opened.
 * @param {string} outputDir @param {any} manifest
 */
async function partialHinted (outputDir, manifest) {
  const { socket, keys, offer } = sealedSender()
  let seen = -1
  const received = settle(receiveFile(socket, outputDir, { ...keys, caps: ['resume'], onOffer: (o) => { seen = o.partial; return false } }))
  await offer(manifest)
  await received
  return seen
}

test('onOffer hears of a partial only when one is there and reopening could take it', async (t) => {
  // The hint is the accept screen's "an earlier attempt left N bytes", so
  // it has to say 0 when there is no partial, and 0 for one reopenPartial
  // will refuse -- one longer than the offer -- while a partial that
  // already holds every byte is the best case there is, not nothing.
  const { outputDir, body } = await fixture(t, 'gate-hint-edges', 4096)
  const partPath = path.join(outputDir, 'payload.bin.part')
  const manifest = manifestFor(body)

  assert.equal(await partialHinted(outputDir, manifest), 0, 'no partial at all')
  await fs.promises.writeFile(partPath, body)
  assert.equal(await partialHinted(outputDir, manifest), body.length, 'a partial of every byte')
  await fs.promises.writeFile(partPath, crypto.randomBytes(body.length + 1))
  assert.equal(await partialHinted(outputDir, manifest), 0, 'a partial longer than the offer')
})

test('onOffer is not told of a symlinked partial', { skip: cannotLink('symlink') }, async (t) => {
  // reopenPartial refuses a symlinked .part, so it is not offered as
  // resumable either. Its own test, so that a machine that cannot make a
  // symlink skips this check and not the ones above.
  const { outputDir, body } = await fixture(t, 'gate-hint-symlink', 4096)
  const elsewhere = path.join(outputDir, 'elsewhere')
  await fs.promises.writeFile(elsewhere, body.subarray(0, 1000))
  await fs.promises.symlink(elsewhere, path.join(outputDir, 'payload.bin.part'))
  assert.equal(await partialHinted(outputDir, manifestFor(body)), 0)
})

test('onOffer is not told of a hard-linked partial', { skip: cannotLink('hardlink') }, async (t) => {
  // reopenPartial refuses a .part with a second link, because appending
  // to it would write into the other file; the hint must agree.
  const { dir, outputDir, body } = await fixture(t, 'gate-hint-hardlink', 4096)
  const other = path.join(dir, 'bashrc')
  await fs.promises.writeFile(other, body.subarray(0, 1000))
  await fs.promises.link(other, path.join(outputDir, 'payload.bin.part'))
  assert.equal(await partialHinted(outputDir, manifestFor(body)), 0)
})

test('an offer that arrived split from the handshake, however it was split, is still read', async (t) => {
  // The receiving twin of "a reply that arrived split from the
  // handshake": acceptOnce hands over what it read past the handshake as
  // `pending`, and the cut can fall one byte into the sender's MANIFEST.
  // Every split point has to reassemble.
  const { outputDir, body, sha256 } = await fixture(t, 'gate-pending-offer', 1000)
  const manifest = Buffer.from(JSON.stringify(manifestFor(body, { blockSize: 1000 })), 'utf8')
  const probe = new Channel({ ...channelKeys().sender, onMessage: () => {} })
  const frameLength = probe.seal(TYPE_MANIFEST, manifest).length

  for (const cut of [1, 2, frameLength - 1]) {
    const [peer, socket] = duplexPair()
    const keys = channelKeys()
    const tx = sealedPeer(peer, keys.sender, {
      onMessage: (type) => { if (type === TYPE_ACCEPT) tx.send(TYPE_CHUNK, body) }
    })
    const frame = tx.channel.seal(TYPE_MANIFEST, manifest)
    const received = settle(receiveFile(socket, outputDir, { ...keys.receiver, pending: frame.subarray(0, cut), manifestTimeout: 300 }))
    peer.write(frame.subarray(cut))
    const outcome = await received
    assert.equal(outcome.ok, true, `cut at ${cut} of ${frameLength}: ${outcome.error && outcome.error.message}`)
    assert.equal(outcome.value.sha256, sha256)
    await fs.promises.rm(outcome.value.path)
  }
})
