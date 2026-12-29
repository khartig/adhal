'use strict'

// What the engine does differently under Bare (engine/src/runtime.js), run
// on Node through ../test-helpers/bare-engine.js.
//
// Each of these failed in the engine as it was under real Bare on
// 2026-12-28. The one that matters most is the resume: bare-fs's write
// stream ignores `start`, so the resumed bytes landed on top of the
// prefix, and since the digest is taken over the bytes as they arrive, the
// receiver reported a corrupt file as verified. So these tests compare
// what is ON DISK, never only the digest.

const test = require('node:test')
const assert = require('node:assert/strict')
const path = require('node:path')
const os = require('node:os')
const fs = require('node:fs')
const crypto = require('node:crypto')
const { Readable, Writable } = require('node:stream')

const { PREFIX_BOUNDARY, TYPE_MANIFEST, TYPE_CHUNK, TYPE_ACCEPT, TYPE_PREFIX, acceptBody } = require('@ad-hal/engine')
const { sendFile, sendStream, receiveFile, runtime } = require('../test-helpers/bare-engine')
const { bareRuntime } = require('../../engine/src/runtime.js')
const { duplexPair } = require('../test-helpers/duplex-pair')
const { cannotLink } = require('../test-helpers/links')
const { channelKeys, sealedPeer } = require('../test-helpers/sealed')
const { assertSameBytes } = require('../test-helpers/bytes')

const MiB = 1024 * 1024
const RESUME = ['resume']
// Some NTFS file ids do not fit a Number, and for those the code for Bare
// refuses to receive into a directory. Which files is up to the disk, so
// these tests would pass or fail by chance on Windows. The refusal has its
// own test below.
const INEXACT = process.platform === 'win32' ? 'some file ids here do not fit a Number, and the code for Bare refuses to write those files' : false

const sha = (/** @type {Buffer} */ b) => crypto.createHash('sha256').update(b).digest('hex')

/** @param {any} t @param {number} size */
async function fixture (t, size) {
  const dir = await fs.promises.mkdtemp(path.join(os.tmpdir(), 'adhal-bare-'))
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }))
  const sourcePath = path.join(dir, 'payload.bin')
  const outputDir = path.join(dir, 'out')
  await fs.promises.mkdir(outputDir)
  const body = crypto.randomBytes(size)
  await fs.promises.writeFile(sourcePath, body)
  return { dir, sourcePath, outputDir, body, partPath: path.join(outputDir, 'payload.bin.part') }
}

/** @param {string} sourcePath @param {string} outputDir @param {any} [options] */
async function drop (sourcePath, outputDir, options = {}) {
  const [tx, rx] = duplexPair()
  const keys = channelKeys()
  /** @type {number[]} */
  const checkpoints = []
  const [sent, received] = await Promise.all([
    sendFile(tx, sourcePath, { ...keys.sender, caps: RESUME, onCheckpoint: ({ offset }) => checkpoints.push(offset) }),
    receiveFile(rx, outputDir, { ...keys.receiver, caps: RESUME, ...options })
  ])
  return { sent, received, checkpoints }
}

test('a resumed drop writes its bytes after the prefix, not over it', { skip: INEXACT }, async (t) => {
  const f = await fixture(t, 3 * MiB + 5)
  await fs.promises.writeFile(f.partPath, f.body.subarray(0, 2 * PREFIX_BOUNDARY + 77))
  const { sent, received } = await drop(f.sourcePath, f.outputDir)
  assert.equal(received.resumedFrom, 2 * PREFIX_BOUNDARY)
  assert.equal(sent.resumedFrom, 2 * PREFIX_BOUNDARY)
  assertSameBytes(await fs.promises.readFile(/** @type {string} */ (received.path)), f.body)
})

test('a partial of some other file is discarded, and the drop starts over', { skip: INEXACT }, async (t) => {
  const f = await fixture(t, 2 * MiB)
  await fs.promises.writeFile(f.partPath, crypto.randomBytes(PREFIX_BOUNDARY))
  const { received } = await drop(f.sourcePath, f.outputDir)
  assert.equal(received.resumedFrom, 0)
  assertSameBytes(await fs.promises.readFile(/** @type {string} */ (received.path)), f.body)
})

test('fresh drops of awkward sizes land whole', { skip: INEXACT }, async (t) => {
  for (const size of [0, 1, 64 * 1024, PREFIX_BOUNDARY, PREFIX_BOUNDARY + 1]) {
    const f = await fixture(t, size)
    const { received } = await drop(f.sourcePath, f.outputDir)
    assertSameBytes(await fs.promises.readFile(/** @type {string} */ (received.path)), f.body)
    assert.deepEqual(await fs.promises.readdir(f.outputDir), ['payload.bin'], `${size} bytes`)
  }
})

test('a planted link at the partial is never followed', { skip: INEXACT || cannotLink('symlink') }, async (t) => {
  const f = await fixture(t, 64 * 1024)
  const target = path.join(f.dir, 'authorized_keys')
  await fs.promises.writeFile(target, 'the real key')
  await fs.promises.symlink(target, f.partPath)
  const { received } = await drop(f.sourcePath, f.outputDir)
  assertSameBytes(await fs.promises.readFile(/** @type {string} */ (received.path)), f.body)
  assert.equal(await fs.promises.readFile(target, 'utf8'), 'the real key')
})

test('the O_NOFOLLOW value used where the constant is missing is the one this kernel honors', { skip: process.platform === 'win32' ? 'no O_NOFOLLOW on Windows' : false }, () => {
  assert.equal(runtime.noFollowFlag({}), fs.constants.O_NOFOLLOW)
  assert.equal(bareRuntime('win32', 'x64').noFollowFlag({}), 0)
  assert.equal(bareRuntime('linux', 'an-arch-we-do-not-know').noFollowFlag({}), 0, 'never a guess')
})

test('file ids too large to compare exactly are refused, and the reason says so', async (t) => {
  // 2^53 and 2^53 + 1 are one Number, so two files would pass for one.
  const f = await fixture(t, 10)
  const handle = await fs.promises.open(f.sourcePath, 'r')
  t.after(() => handle.close())
  const rounded = /** @type {any} */ ({ stat: async () => ({ ino: 2 ** 53, dev: 1 }) })
  await assert.rejects(runtime.heldAndThere(rounded, f.sourcePath), { code: 'ERR_INEXACT_FILE_ID' })
})

test('exact file ids are used where the runtime has them', async (t) => {
  const f = await fixture(t, 10)
  const handle = await fs.promises.open(f.sourcePath, 'r')
  t.after(() => handle.close())
  const [held, there] = await runtime.heldAndThere(handle, f.sourcePath)
  assert.equal(typeof held.ino, 'bigint')
  assert.equal(typeof there.ino, 'bigint')
  assert.equal(held.ino, there.ino)
})

test('an empty CHUNK does not strand the receive', { skip: INEXACT }, async (t) => {
  const f = await fixture(t, 1000)
  const [peer, socket] = duplexPair()
  const keys = channelKeys()
  const tx = sealedPeer(peer, keys.sender)
  const received = receiveFile(socket, f.outputDir, { ...keys.receiver })
  tx.send(TYPE_MANIFEST, Buffer.from(JSON.stringify({ v: 2, name: 'payload.bin', size: 1000, sha256: sha(f.body), blockSize: 65536 })))
  while (tx.received.length === 0) await new Promise((resolve) => setImmediate(resolve))
  // Counted on the stream, because it is under Bare, not Node, that an
  // empty write never completes.
  const empty = t.mock.method(Writable.prototype, 'write')
  for (const part of [f.body.subarray(0, 500), Buffer.alloc(0), f.body.subarray(500)]) tx.send(TYPE_CHUNK, part)
  assertSameBytes(await fs.promises.readFile(/** @type {string} */ ((await received).path)), f.body)
  assert.equal(empty.mock.calls.filter((c) => /** @type {any} */ (c.arguments[0])?.length === 0).length, 0)
})

test('checkpoints report how much the file has taken', { skip: INEXACT }, async (t) => {
  const f = await fixture(t, 1000)
  const handle = await fs.promises.open(path.join(f.dir, 'w'), 'w')
  const stream = runtime.writeFrom(handle, 0)
  assert.equal(stream.bytesWritten, 0)
  await new Promise((resolve) => stream.write(f.body, resolve))
  assert.equal(stream.bytesWritten, 1000)
  assert.equal(stream.closed, false, 'closed means the file is closed, not that writing is over')
  const closed = new Promise((resolve) => stream.once('close', resolve))
  stream.end()
  assert.equal(stream.closed, false, 'ended, and the file still open')
  await closed
  assert.equal(stream.closed, true)
})

test('a write the file takes only part of is finished, not dropped', async () => {
  /** @type {Array<{ at: number, bytes: Buffer }>} */
  const writes = []
  let closes = 0
  const handle = /** @type {any} */ ({
    async write (/** @type {Buffer} */ buffer, /** @type {number} */ offset, /** @type {number} */ length, /** @type {number} */ at) {
      const taken = Math.min(length, 7)
      writes.push({ at, bytes: Buffer.from(buffer.subarray(offset, offset + taken)) })
      return { bytesWritten: taken }
    },
    async close () { closes++ }
  })
  const body = crypto.randomBytes(100)
  const stream = runtime.writeFrom(handle, 50)
  const closed = new Promise((resolve) => stream.once('close', resolve))
  stream.end(body)
  await closed
  const out = Buffer.alloc(150)
  for (const { at, bytes } of writes) bytes.copy(out, at)
  assertSameBytes(out.subarray(50), body)
  assert.equal(closes, 1, 'the handle is closed once')
})

test('a stream destroyed mid-write closes the file only after that write', async () => {
  /** @type {string[]} */
  const order = []
  const handle = /** @type {any} */ ({
    async write (/** @type {Buffer} */ _b, /** @type {number} */ _o, /** @type {number} */ length) {
      await new Promise((resolve) => setTimeout(resolve, 20))
      order.push('written')
      return { bytesWritten: length }
    },
    async close () { order.push('closed') }
  })
  const stream = runtime.writeFrom(handle, 0)
  const closed = new Promise((resolve) => stream.once('close', resolve))
  stream.write(Buffer.alloc(10))
  await new Promise((resolve) => setImmediate(resolve))
  stream.destroy()
  await closed
  assert.deepEqual(order, ['written', 'closed'])
})

test('a range is read exactly, and the handle outlives it', async (t) => {
  const f = await fixture(t, 100 * 1024)
  const handle = await fs.promises.open(f.sourcePath, 'r')
  t.after(() => handle.close())
  /** @type {Buffer[]} */
  const parts = []
  for await (const part of runtime.readRange(handle, { start: 11, end: 90000, highWaterMark: 4096 })) {
    assert.ok(part.length <= 4096, 'never more than the blockSize the manifest declares')
    parts.push(part)
  }
  assertSameBytes(Buffer.concat(parts), f.body.subarray(11, 90001))
  assert.equal((await handle.stat()).size, f.body.length, 'still open')
})

test('the copyable hash agrees with SHA-256, before and after a copy', () => {
  const body = crypto.randomBytes(200000)
  const hash = runtime.createPrefixHash()
  hash.update(body.subarray(0, 70001))
  assert.equal(hash.copy().digest('hex'), sha(body.subarray(0, 70001)))
  hash.update(body.subarray(70001))
  assertSameBytes(hash.digest(), Buffer.from(sha(body), 'hex'))
})

test('the copyable hash gives its one copy, and carries on', () => {
  const hash = runtime.createPrefixHash()
  hash.update(Buffer.from('a'))
  hash.copy()
  assert.throws(() => hash.copy(), /only once/)
  hash.update(Buffer.from('b'))
  assert.equal(hash.digest('hex'), sha(Buffer.from('ab')))
})

// The sender's side of a resume, with the receiver scripted. `during` runs
// while the sender is reading the prefix again.
/** @param {any} t @param {(o: { peer: any, tx: any, abort: AbortController }) => void} [during] */
async function resumeAgainst (t, during) {
  const f = await fixture(t, 3 * MiB)
  const [peer, socket] = duplexPair()
  const keys = channelKeys()
  const abort = new AbortController()
  const tx = sealedPeer(peer, keys.receiver)
  const sending = sendFile(socket, f.sourcePath, { ...keys.sender, caps: RESUME, signal: abort.signal })
  sending.catch(() => {})
  while (tx.received.length === 0) await new Promise((resolve) => setImmediate(resolve))
  tx.send(TYPE_ACCEPT, acceptBody({ resumeFrom: 2 * MiB }))
  if (during) during({ peer, tx, abort })
  return { f, tx, peer, sending }
}

test('a prefix the sender did not record is read again, and is the right one', async (t) => {
  assert.equal(runtime.recordsPrefixes, false)
  const { f, tx, peer, sending } = await resumeAgainst(t)
  while (tx.received.length === 1) await new Promise((resolve) => setImmediate(resolve))
  assert.equal(tx.received[1].type, TYPE_PREFIX)
  assert.equal(JSON.parse(tx.received[1].body.toString()).sha256, sha(f.body.subarray(0, 2 * MiB)))
  peer.destroy()
  await assert.rejects(sending, { code: 'ERR_CONNECTION' })
})

test('while the prefix is read again, an early answer, a close, and a cancel each end the send', async (t) => {
  const early = await resumeAgainst(t, ({ tx }) => tx.send(TYPE_ACCEPT, acceptBody({ resumeFrom: 2 * MiB })))
  await assert.rejects(early.sending, { code: 'ERR_PROTOCOL' })
  assert.ok(!early.tx.received.some((/** @type {any} */ m) => m.type === TYPE_CHUNK || m.type === TYPE_PREFIX))
  const closed = await resumeAgainst(t, ({ peer }) => peer.destroy())
  await assert.rejects(closed.sending, { code: 'ERR_CONNECTION', phase: 'prefix' })
  const canceled = await resumeAgainst(t, ({ abort }) => abort.abort())
  await assert.rejects(canceled.sending, { code: 'ABORT_ERR' })
})

test('randomInt draws again past the last whole multiple, and stays in range', (t) => {
  // 2^32 mod 7772 is not 0, so the top of the range is redrawn.
  const draws = [Buffer.from([0xff, 0xff, 0xff, 0xff]), Buffer.from([0, 0, 0x1e, 0x5d])]
  const random = t.mock.method(crypto, 'randomBytes', () => draws.shift())
  assert.equal(runtime.randomInt(7772), 0x1e5d % 7772)
  assert.equal(random.mock.callCount(), 2)
  random.mock.restore()
  const seen = new Set(Array.from({ length: 500 }, () => runtime.randomInt(5)))
  assert.deepEqual([...seen].sort(), [0, 1, 2, 3, 4])
  for (const bad of [0, -1, 1.5, 2 ** 32 + 1, NaN]) assert.throws(() => runtime.randomInt(bad), RangeError)
})

test('a stream into a sink is confirmed once the sink has taken it', async (t) => {
  // whenFlushed under Bare rests on streamx's Writable.drained, which
  // Node's Writable does not have, so it is stood in for here.
  const body = crypto.randomBytes(100 * 1024)
  /** @type {Buffer[]} */
  const parts = []
  const sink = new Writable({ write (chunk, _enc, done) { parts.push(chunk); setImmediate(done) } })
  const drained = async () => {
    while (sink.writableLength > 0) await new Promise((resolve) => setImmediate(resolve))
    return true
  }
  Object.assign(Writable, { drained })
  t.after(() => { delete (/** @type {any} */ (Writable)).drained })
  const [tx, rx] = duplexPair()
  const keys = channelKeys()
  const caps = ['stream']
  const [, received] = await Promise.all([
    sendStream(tx, Readable.from([body]), { ...keys.sender, caps, name: 'piped' }),
    receiveFile(rx, null, { ...keys.receiver, caps, sink })
  ])
  assert.equal(received.size, body.length)
  assertSameBytes(Buffer.concat(parts), body)
})
