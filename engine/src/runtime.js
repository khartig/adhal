'use strict'

// The few places where Node and Bare differ under the engine.
//
// Bare is Holepunch's JavaScript runtime, and what a Pear app's worker
// runs in. The engine names Node's builtins everywhere, and a Bare host
// maps them to Holepunch's stand-ins with an import map
// (docs/ARCHITECTURE.md, "Under Bare"). Most of the stand-ins behave as
// Node does. The ones here do not, measured on 2026-12-28 with bare 1.40.2,
// bare-fs 4.10.0, and bare-crypto 1.18.0:
//
//   - A FileHandle's write stream ignores `start`. A resumed transfer's
//     bytes went over the front of the partial, and the digest, which is
//     taken over the bytes as they arrive, still matched: a corrupt file,
//     reported as verified.
//   - Its streams ignore `autoClose: false`, and closing one leaves the
//     handle holding a stale descriptor number. The handle's own close()
//     then closed whichever file had been given that number since.
//   - A write stream has no `bytesWritten`, which CHECKPOINT reports.
//   - `O_NOFOLLOW` is not among the constants, though open() honors it.
//   - lstat takes no options, and file ids are always Numbers.
//   - A hash has no copy(), and crypto has no randomInt. A sender therefore
//     cannot record its prefix digests, and reads a prefix again if asked.
//   - An empty write queued behind another is never taken off the queue
//     (streamx 2.28.1), so its callback never runs.
//
// ON NODE EVERY FUNCTION HERE IS THE BUILTIN CALL IT REPLACED, so nothing
// about the shipping CLI depends on the code for Bare. The first two
// differences are silent, so they cannot be found by looking for a missing
// function: the choice is by runtime, not by feature.

const fs = require('fs')
const crypto = require('crypto')
const { Readable, Writable } = require('stream')

/**
 * @typedef {{
 *   update: (data: Buffer) => any,
 *   copy: () => PrefixHash,
 *   digest: { (): Buffer, (encoding: 'hex'): string }
 * }} PrefixHash a SHA-256 whose running state can be copied. Under Bare,
 *   only once
 *
 * @typedef {{
 *   noFollowFlag: (constants: Record<string, any>) => number,
 *   heldAndThere: (handle: fs.promises.FileHandle, filePath: string) => Promise<[any, any]>,
 *   readRange: (handle: fs.promises.FileHandle, range: { start: number, end: number, highWaterMark?: number }) => Readable,
 *   writeFrom: (handle: fs.promises.FileHandle, start: number) => fs.WriteStream,
 *   recordsPrefixes: boolean,
 *   createPrefixHash: () => PrefixHash,
 *   randomInt: (max: number) => number,
 *   whenFlushed: (stream: NodeJS.WritableStream, cb: (err?: Error | null) => void) => void
 * }} Runtime
 *
 *   noFollowFlag      O_NOFOLLOW for open(), or 0 where there is none
 *   heldAndThere      the open file's stat, and an lstat of the path, with
 *                     ids that are safe to compare
 *   readRange         bytes `start` to `end` inclusive; leaves the handle open
 *   writeFrom         writes from `start`; closes the handle when it closes
 *   recordsPrefixes   whether a sender can take the digest of every prefix on
 *                     its one pass over the file. If not, it reads a prefix
 *                     again when a resume asks for it
 *   whenFlushed       calls back once every write so far has been taken
 */

/** @type {Runtime} */
const nodeRuntime = {
  noFollowFlag: (constants) => constants.O_NOFOLLOW || 0,
  heldAndThere: (handle, filePath) =>
    Promise.all([handle.stat({ bigint: true }), fs.promises.lstat(filePath, { bigint: true })]),
  readRange: (handle, range) => handle.createReadStream({ ...range, autoClose: false }),
  writeFrom: (handle, start) => start === 0 ? handle.createWriteStream() : handle.createWriteStream({ start }),
  recordsPrefixes: true,
  createPrefixHash: () => /** @type {any} */ (crypto.createHash('sha256')),
  randomInt: (max) => crypto.randomInt(max),
  // A write's callback runs once it and every write before it have gone.
  whenFlushed: (stream, cb) => { stream.write(Buffer.alloc(0), cb) }
}

// O_NOFOLLOW's value is the kernel's, so it is the same whichever runtime
// passes it to open(). macOS and iOS: <sys/fcntl.h>. Linux and Android:
// asm-generic/fcntl.h, which arm and arm64 override. Anything not listed
// gets 0, and with it the path the engine takes on Windows: no worse than
// there, and never a wrong flag.
const DARWIN_NOFOLLOW = 0x100
/** @type {Record<string, number>} */
const LINUX_NOFOLLOW = { x64: 0x20000, ia32: 0x20000, arm: 0x8000, arm64: 0x8000 }

/**
 * @param {string} platform
 * @param {string} arch
 */
function noFollowValue (platform, arch) {
  if (platform === 'darwin' || platform === 'ios') return DARWIN_NOFOLLOW
  if (platform === 'linux' || platform === 'android') return LINUX_NOFOLLOW[arch] || 0
  return 0
}

/** Reads a byte range by position, and never closes the handle. */
class RangeReader extends Readable {
  /**
   * @param {fs.promises.FileHandle} handle
   * @param {{ start: number, end: number, highWaterMark?: number }} range
   */
  constructor (handle, { start, end, highWaterMark = 64 * 1024 }) {
    super({ highWaterMark })
    this._handle = handle
    this._position = start
    this._stop = end + 1
    this._chunk = highWaterMark
  }

  _read () {
    const length = Math.min(this._chunk, this._stop - this._position)
    if (length <= 0) {
      this.push(null)
      return
    }
    const buffer = Buffer.allocUnsafe(length)
    this._handle.read(buffer, 0, length, this._position).then(({ bytesRead }) => {
      this._position += bytesRead
      this.push(bytesRead === 0 ? null : buffer.subarray(0, bytesRead))
    }, (err) => this.destroy(err))
  }
}

/** Writes by position from `start`, and closes the handle once, at the end. */
class PositionWriter extends Writable {
  /**
   * @param {fs.promises.FileHandle} handle
   * @param {number} start
   */
  constructor (handle, start) {
    super({ highWaterMark: 64 * 1024 })
    this._handle = handle
    this._position = start
    this._handleClosed = false
    /** @type {Promise<void>} */
    this._writing = Promise.resolve()
    // What the descriptor has taken, as fs.WriteStream counts it.
    this.bytesWritten = 0
  }

  // bare-stream says `closed` as soon as end() is called. The engine asks
  // it to learn whether the file is still open.
  // @ts-ignore an accessor over Writable's own
  get closed () {
    return this._handleClosed
  }

  /**
   * @param {Buffer} chunk
   * @param {string} _encoding
   * @param {(err?: Error | null) => void} cb
   */
  _write (chunk, _encoding, cb) {
    const writing = this._writeAll(chunk)
    this._writing = writing.catch(() => {})
    writing.then(() => cb(null), cb)
  }

  // One write may take fewer bytes than it was given.
  /** @param {Buffer} chunk */
  async _writeAll (chunk) {
    let offset = 0
    while (offset < chunk.length) {
      const { bytesWritten } = await this._handle.write(chunk, offset, chunk.length - offset, this._position)
      if (bytesWritten === 0) throw Object.assign(new Error('the file took none of a write'), { code: 'EIO' })
      offset += bytesWritten
      this._position += bytesWritten
      this.bytesWritten += bytesWritten
    }
  }

  // After the write in flight, so its descriptor is never closed, and
  // perhaps reused, underneath it.
  /**
   * @param {Error | null} err
   * @param {(err?: Error | null) => void} cb
   */
  _destroy (err, cb) {
    this._writing.then(() => this._handle.close()).then(() => {
      this._handleClosed = true
      cb(err)
    }, (closeErr) => {
      this._handleClosed = true
      cb(err || closeErr)
    })
  }
}

// Bare's native hash cannot copy its state, so this is two of them fed the
// same bytes: a copy hands over the second. One copy is all a receiver
// needs, to check a partial and then carry on from it. It used to be
// @noble/hashes, which copies freely and ran at 54 MiB/s under Bare on an
// Apple silicon Mac against the native hash's 2,300 (2026-12-28).
/** @returns {PrefixHash} */
function pairedHash () {
  const hash = crypto.createHash('sha256')
  /** @type {crypto.Hash | null} */
  let spare = crypto.createHash('sha256')
  return {
    update (data) {
      hash.update(data)
      if (spare) spare.update(data)
      return this
    },
    copy () {
      if (!spare) throw new Error('this hash can be copied only once')
      const copied = spare
      spare = null
      return /** @type {any} */ (copied)
    },
    digest: /** @type {any} */ ((/** @type {any} */ encoding) => hash.digest(encoding))
  }
}

/**
 * @param {string} platform
 * @param {string} arch
 * @returns {Runtime}
 */
function bareRuntime (platform, arch) {
  return {
    noFollowFlag: (constants) => constants.O_NOFOLLOW || noFollowValue(platform, arch),
    // A Number past 2^53 stands for several file ids, so two files could
    // compare as one, and this comparison is what tells a planted link
    // from our own file. A bare-fs that gives bigint ids is asked for
    // them. One that does not ignores the option on a handle, but would
    // take it for a callback on lstat, so the handle is asked first. With
    // rounded ids, one past 2^53 is refused rather than guessed at: NTFS
    // ids pass that once their slot on the disk has been reused about 32
    // times.
    async heldAndThere (handle, filePath) {
      const held = await handle.stat({ bigint: true })
      const exact = typeof held.ino === 'bigint'
      const there = await (exact ? fs.promises.lstat(filePath, { bigint: true }) : fs.promises.lstat(filePath))
      if (!exact) {
        for (const { ino, dev } of [held, there]) {
          if (!Number.isSafeInteger(ino) || !Number.isSafeInteger(dev)) {
            throw Object.assign(
              new Error('this runtime cannot tell files on this filesystem apart: it rounds their ids'),
              { code: 'ERR_INEXACT_FILE_ID' }
            )
          }
        }
      }
      return [held, there]
    },
    readRange: (handle, range) => new RangeReader(handle, range),
    writeFrom: (handle, start) => /** @type {any} */ (new PositionWriter(handle, start)),
    recordsPrefixes: false,
    createPrefixHash: pairedHash,
    // Rejection sampling, as crypto.randomInt does it: values past the
    // last whole multiple of `max` are drawn again, so none is likelier.
    randomInt (max) {
      if (!Number.isSafeInteger(max) || max < 1 || max > 2 ** 32) throw new RangeError(`randomInt: max out of range: ${max}`)
      const limit = 2 ** 32 - (2 ** 32 % max)
      for (;;) {
        const value = crypto.randomBytes(4).readUInt32BE(0)
        if (value < limit) return value % max
      }
    },
    whenFlushed (stream, cb) {
      // streamx's own: false when the stream was destroyed first.
      const drained = /** @type {any} */ (Writable).drained(stream)
      drained.then((/** @type {boolean} */ ok) => cb(ok ? null : new Error('the output closed before everything was written to it')), cb)
    }
  }
}

const Bare = /** @type {any} */ (globalThis).Bare

module.exports = {
  runtime: Bare ? bareRuntime(Bare.platform, Bare.arch) : nodeRuntime,
  // For the tests, which run the code for Bare on Node.
  bareRuntime
}
