'use strict'

// A trace of relayed connections from inside one CLI process, for finding
// why relayed attempts close before the handshake (IMPLEMENTATION-PLAN.md
// §8, the order from here, step 1).
//
// Sluice's pairing log of 2026-11-27 showed the side without --relay
// closing them: its leg connected, sent one 20-byte packet, and reset
// within 1 ms, and its Adhal never saw a candidate. So whatever closes them
// sits below Adhal's handlers, in hyperdht, Hyperswarm, blind-relay, or
// udx-native. This records, per process, each relay pairing request and
// its outcome, each UDX stream's connect, destroy, and close, and each
// encrypted socket's start, open, destroy, and close. Every destroy comes
// with the stack that called it, which is the point: it names the code that
// tore the stream down.
//
// USE. Set ADHAL_RELAY_TRACE to a directory and load this into the CLIs:
//
//   ADHAL_RELAY_TRACE=~/trials/trace NODE_OPTIONS="--require $PWD/tools/relay-trace-preload.js" \
//     tools/cli-trials-run.sh ...
//
// tools/cli-trials.js passes its environment to the CLIs it starts, so
// every drop is traced. Each process writes its own file there,
// relay-trace-<script>-<pid>-<epoch ms>.jsonl. Without ADHAL_RELAY_TRACE,
// loading this does nothing. It writes nothing to stdout or stderr, so
// --json stays exactly the contract's.
//
// JOINING IT TO A RELAY'S LOG. A pairing is named by the first 16 hex
// characters of its token, as sluice names it (`pairing` in its log), so
// the two sides' traces and the relay's records join on that.
//
// WHAT IT KEEPS OUT. No IP addresses, ports, file names, or codes, and no
// argv beyond the script's name. A peer is named by the first 12 hex
// characters of its key, as the CLIs' --json `peer` field names it; keys
// are fresh for every drop. A dial to the relay is written as `relay`,
// never its key: hyperdht's own relay dial passes no options, and
// Hyperswarm's peer dials pass a keyPair (fail-punch-preload.js tells them
// apart the same way). Stacks are trimmed to package names and paths
// relative to the repository.
//
// A preload, not an option in the CLIs, for the reason
// cli/test-helpers/fail-punch-preload.js gives: nothing in shipping code
// exists only to observe it.

const Module = require('node:module')
const fs = require('node:fs')
const path = require('node:path')
const { performance } = require('node:perf_hooks')

const dir = process.env.ADHAL_RELAY_TRACE
const REPO = path.resolve(__dirname, '..')
const STACK_FRAMES = 14

if (dir) install(dir)

/** @param {string} into */
function install (into) {
  fs.mkdirSync(into, { recursive: true })
  const script = path.basename(process.argv[1] || 'node', '.js')
  const file = path.join(into, `relay-trace-${script}-${process.pid}-${Date.now()}.jsonl`)
  const fd = fs.openSync(file, 'a', 0o600)

  /** @param {string} ev @param {Record<string, any>} [fields] */
  function write (ev, fields = {}) {
    const at = performance.timeOrigin + performance.now()
    try {
      fs.writeSync(fd, JSON.stringify({ at: new Date(at).toISOString(), ms: Math.round(performance.now()), ev, ...fields }) + '\n')
    } catch {
      // A full disk must not end the drop being traced.
    }
  }

  /** @type {WeakMap<object, number>} */
  const ids = new WeakMap()
  let nextId = 1
  /** @param {any} obj */
  const idOf = (obj) => {
    if (!obj || typeof obj !== 'object') return null
    let id = ids.get(obj)
    if (id === undefined) { id = nextId++; ids.set(obj, id) }
    return id
  }
  /** UDX stream -> the relay pairing it was handed to, by token prefix. @type {WeakMap<object, string>} */
  const pairingOf = new WeakMap()

  // Each module's version is in its `wrapped` record.
  write('trace-start', { script, pid: process.pid, node: process.version })

  /** @type {any} */
  const loader = Module
  const load = loader._load
  /** @type {Set<string>} */
  const done = new Set()

  loader._load = function (/** @type {string} */ request, /** @type {any} */ parent, /** @type {any[]} */ ...rest) {
    const exported = load.call(this, request, parent, ...rest)
    if (done.has(request)) return exported
    try {
      if (request === 'blind-relay') { done.add(request); wrapBlindRelay(exported) }
      if (request === 'udx-native') { done.add(request); wrapUdx(loader._resolveFilename(request, parent)) }
      if (request === '@hyperswarm/secret-stream') { done.add(request); wrapSecretStream(exported) }
      if (request === 'hyperdht') { done.add(request); wrapDht(exported) }
      if (done.has(request)) write('wrapped', { module: request, version: versionOf(request, parent) })
    } catch (err) {
      write('wrap-failed', { module: request, error: String(err && /** @type {any} */ (err).message) })
    }
    return exported
  }

  /** @param {string} request @param {any} parent */
  function versionOf (request, parent) {
    try {
      let at = path.dirname(loader._resolveFilename(request, parent))
      while (at !== path.dirname(at)) {
        const pkg = path.join(at, 'package.json')
        if (fs.existsSync(pkg)) {
          const json = JSON.parse(fs.readFileSync(pkg, 'utf8'))
          if (json.name === request) return json.version
        }
        at = path.dirname(at)
      }
    } catch {}
    return null
  }

  // --- blind-relay: pair requests and their outcome -------------------------

  /** @param {any} relay */
  function wrapBlindRelay (relay) {
    const Client = relay.Client
    const pair = Client.prototype.pair
    Client.prototype.pair = function (/** @type {boolean} */ isInitiator, /** @type {Buffer} */ token, /** @type {any} */ stream) {
      const pairing = Buffer.from(token).toString('hex').slice(0, 16)
      pairingOf.set(stream, pairing)
      write('pair-request', { pairing, initiator: isInitiator, stream: idOf(stream), udxId: stream && stream.id })
      const request = pair.call(this, isInitiator, token, stream)
      request.on('data', (/** @type {any} */ remoteId) => write('pair-matched', { pairing, stream: idOf(stream), remoteUdxId: remoteId }))
      request.on('error', (/** @type {any} */ err) => write('pair-error', { pairing, stream: idOf(stream), error: errorOf(err) }))
      request.on('close', () => write('pair-request-closed', { pairing, stream: idOf(stream) }))
      return request
    }
    const unpair = Client.prototype.unpair
    Client.prototype.unpair = function (/** @type {Buffer} */ token) {
      write('unpair', { pairing: Buffer.from(token).toString('hex').slice(0, 16), stack: stackHere() })
      return unpair.call(this, token)
    }
  }

  // --- udx-native: each stream's connect, destroy, and close ----------------

  /** @param {string} udxMain the resolved path of udx-native's entry */
  function wrapUdx (udxMain) {
    const Stream = require(path.join(path.dirname(udxMain), 'stream.js'))
    const connect = Stream.prototype.connect
    Stream.prototype.connect = function (/** @type {any} */ socket, /** @type {number} */ remoteId, /** @type {any[]} */ ...rest) {
      const pairing = pairingOf.get(this) || null
      write('udx-connect', { stream: idOf(this), udxId: this.id, remoteUdxId: remoteId, pairing, destroying: !!this.destroying, destroyed: !!this.destroyed })
      if (!this.__traceClose) {
        this.__traceClose = true
        this.once('close', () => write('udx-close', { stream: idOf(this), pairing: pairingOf.get(this) || null, ...countersOf(this) }))
      }
      return connect.call(this, socket, remoteId, ...rest)
    }
    const destroy = Stream.prototype.destroy
    Stream.prototype.destroy = function (/** @type {any} */ err) {
      if (!this.destroying) {
        write('udx-destroy', { stream: idOf(this), udxId: this.id, pairing: pairingOf.get(this) || null, connected: !!this.connected, error: errorOf(err), stack: stackHere() })
      }
      return destroy.call(this, err)
    }
  }

  // --- @hyperswarm/secret-stream: the encrypted socket on top ---------------

  /** @param {any} NoiseSecretStream */
  function wrapSecretStream (NoiseSecretStream) {
    const start = NoiseSecretStream.prototype.start
    NoiseSecretStream.prototype.start = function (/** @type {any} */ rawStream, /** @type {any[]} */ ...rest) {
      write('secret-start', { socket: idOf(this), stream: idOf(rawStream), pairing: pairingOf.get(rawStream) || null, initiator: this.isInitiator, destroying: !!this.destroying })
      watchSocket(this)
      return start.call(this, rawStream, ...rest)
    }
    const destroy = NoiseSecretStream.prototype.destroy
    NoiseSecretStream.prototype.destroy = function (/** @type {any} */ err) {
      if (!this.destroying) {
        write('secret-destroy', { socket: idOf(this), stream: idOf(this.rawStream), pairing: (this.rawStream && pairingOf.get(this.rawStream)) || null, opened: !!this.opened, error: errorOf(err), stack: stackHere() })
      }
      return destroy.call(this, err)
    }
  }

  /** @param {any} socket */
  function watchSocket (socket) {
    if (socket.__traceWatched) return
    socket.__traceWatched = true
    socket.once('open', () => write('secret-open', { socket: idOf(socket), stream: idOf(socket.rawStream), pairing: (socket.rawStream && pairingOf.get(socket.rawStream)) || null }))
    socket.once('close', () => write('secret-close', { socket: idOf(socket) }))
  }

  // --- hyperdht: dials, to a peer or to the relay ---------------------------

  /** @param {any} HyperDHT */
  function wrapDht (HyperDHT) {
    const connect = HyperDHT.prototype.connect
    HyperDHT.prototype.connect = function (/** @type {Buffer} */ remotePublicKey, /** @type {any} */ opts) {
      const socket = connect.call(this, remotePublicKey, opts)
      // hyperdht's own relay dial passes no options; Hyperswarm's peer
      // dials pass a keyPair.
      const toRelay = !opts || !opts.keyPair
      write('dht-connect', {
        socket: idOf(socket),
        peer: toRelay ? 'relay' : Buffer.from(remotePublicKey).toString('hex').slice(0, 12),
        relayThrough: !!(opts && opts.relayThrough)
      })
      watchSocket(socket)
      return socket
    }
  }

  // --- helpers --------------------------------------------------------------

  /** @param {any} err */
  function errorOf (err) {
    if (!err) return null
    return { code: err.code || null, message: String(err.message || err).slice(0, 200) }
  }

  /** @param {any} stream */
  function countersOf (stream) {
    try {
      return {
        bytesSent: stream.bytesTransmitted,
        bytesReceived: stream.bytesReceived,
        packetsSent: stream.packetsTransmitted,
        packetsReceived: stream.packetsReceived
      }
    } catch {
      return {}
    }
  }

  // The caller's stack, without this file's frames, as package names and
  // repository paths rather than absolute ones.
  function stackHere () {
    const lines = String(new Error().stack || '').split('\n').slice(1)
    return lines
      .filter((l) => !l.includes(__filename))
      .slice(0, STACK_FRAMES)
      .map((l) => l.trim()
        .replace(/\(?\/[^()]*node_modules\/\.pnpm\/[^/]+\/node_modules\/((?:@[^/]+\/)?[^/]+)\//g, '($1/')
        .replace(new RegExp(`\\(?${REPO.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}/`, 'g'), '(')
        .replace(/^at /, ''))
  }
}
