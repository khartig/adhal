'use strict'

// Regression test for the failure that broke the first cross-ISP drop
// attempt (Starlink sender -> Comcast receiver): hyperdht discovery and a
// raw dial both succeeded, but no bytes ever moved and the sender reported
// "timed out looking for a peer" having in fact found one.
//
// Cause: acceptOnce resolved on its first 'connection' event, clearing its
// timeout and removing its listener before the peer had proven itself. A
// punch that half-failed -- routine on a firewalled CGNAT path, and the
// exact case connectOnce was already hardened against -- therefore
// consumed the receiver permanently. The sender correctly discarded the
// dead candidate and kept dialing; the receiver could no longer answer any
// of it.
//
// The peer these tests use to reproduce that is a real Hyperswarm node
// that joins the topic and then declines to finish the handshake: it takes
// the receiver's HELLO and drops the connection. That is what a
// half-failed punch, and equally a scratch-lookup.js --connect probe,
// looks like from the receiver's side.
//
// Peers that answer *wrongly* -- the PAKE threat model -- are covered in
// pake-handshake.test.js. This file stays about candidates that die rather
// than candidates that lie.

const test = require('node:test')
const assert = require('node:assert/strict')
const path = require('node:path')
const os = require('node:os')
const fs = require('node:fs')
const crypto = require('node:crypto')
const { spawn } = require('node:child_process')
const createTestnet = require('hyperdht/testnet')

const {
  createSwarm,
  acceptOnce,
  connectOnce,
  timeoutMessage,
  timeoutError,
  HOLEPUNCH_REFUSED,
  topicFromNameplate,
  splitCode,
  generateCode,
  sendFile,
  receiveFile,
  AttemptCap,
  Responder,
  MessageReader,
  UNANSWERED_CONNECTION_MS
} = require('@ad-hal/engine')
const { slow } = require('../test-helpers/tiers')
const { FakeSwarm } = require('../test-helpers/fake-swarm')
const { joinAsPeer, within } = require('../test-helpers/test-peer')

const REPO_ROOT = path.resolve(__dirname, '..', '..')
const SWARM_RECEIVE = path.join(REPO_ROOT, 'cli', 'src', 'swarm-receive.js')

// Joins `topic`, waits for the receiver's HELLO, then drops the connection
// without answering -- a peer that punches through and then vanishes
// mid-handshake.
//
// Waiting for HELLO before destroying is what makes this deterministic:
// the receiver is guaranteed to have reached the candidate stage, so the
// test exercises "candidate discarded" rather than racing the connection
// against the receiver's own bookkeeping.
//
// Through joinAsPeer (test-helpers/test-peer.js), which is what stopped
// this wait from hanging: a raw peer that also announced could livelock
// against the receiver over the testnet's pairing race, in 4 of 12 runs.
// The wait is bounded now too, so if it ever recurs it fails and says
// where to look.
async function joinAsBadPeer (bootstrap, topic) {
  /** @type {(value?: any) => void} */
  let sawHello = () => {}
  const helloSeen = new Promise((resolve) => { sawHello = resolve })
  const { swarm, flushed } = joinAsPeer(bootstrap, topic, (socket) => {
    socket.once('data', () => {
      sawHello()
      socket.destroy()
    })
  })
  await flushed
  return { swarm, helloSeen: within(helloSeen, 45000, "the receiver's HELLO reaching the bad peer") }
}

function captureOutput (child) {
  const state = { stdout: '', stderr: '' }
  child.stdout.on('data', (c) => { state.stdout += c.toString('utf8') })
  child.stderr.on('data', (c) => { state.stderr += c.toString('utf8') })
  return state
}

function waitForPattern (state, pattern, timeoutMs = 30000) {
  return new Promise((resolve, reject) => {
    const start = Date.now()
    const timer = setInterval(() => {
      const match = state.stdout.match(pattern)
      if (match) { clearInterval(timer); resolve(match) } else if (Date.now() - start > timeoutMs) {
        clearInterval(timer)
        reject(new Error(`timed out waiting for ${pattern}\nstdout:\n${state.stdout}\nstderr:\n${state.stderr}`))
      }
    }, 20)
  })
}

test('a peer that connects and vanishes without proving itself does not consume the receiver', slow, async (t) => {
  const testnet = await createTestnet(3)
  t.after(() => testnet.destroy())

  const tmpDir = await fs.promises.mkdtemp(path.join(os.tmpdir(), 'adhal-handshake-'))
  t.after(() => fs.rmSync(tmpDir, { recursive: true, force: true }))

  const sourcePath = path.join(tmpDir, 'source.bin')
  const outputDir = path.join(tmpDir, 'received')
  await fs.promises.mkdir(outputDir, { recursive: true })
  const payload = crypto.randomBytes(512 * 1024)
  await fs.promises.writeFile(sourcePath, payload)
  const expected = crypto.createHash('sha256').update(payload).digest('hex')

  const code = generateCode()
  const topic = topicFromNameplate(splitCode(code).nameplate)
  const receiveSwarm = createSwarm({ bootstrap: testnet.bootstrap })
  t.after(() => receiveSwarm.destroy())

  const dropped = []
  let announce
  const announced = new Promise((resolve) => { announce = resolve })

  const accepted = acceptOnce(receiveSwarm, topic, {
    ...splitCode(code),
    timeout: 60000,
    onAnnounced: () => announce(),
    onCandidateDropped: (info, reason) => dropped.push(reason)
  })
  await announced

  // Burn a candidate: connect, take the HELLO, then disappear.
  const bad = await joinAsBadPeer(testnet.bootstrap, topic)
  t.after(() => bad.swarm.destroy())
  await bad.helloSeen
  await bad.swarm.destroy()

  // The bug was that the receiver was now permanently committed to that
  // dead socket -- listener removed, timeout cleared. It must still be
  // waiting, and a genuine sender must still be able to complete a drop.
  const sendSwarm = createSwarm({ bootstrap: testnet.bootstrap })
  t.after(() => sendSwarm.destroy())

  const [rx, tx] = await Promise.all([
    accepted,
    connectOnce(sendSwarm, topic, { ...splitCode(code), timeout: 60000 })
  ])

  rx.socket.on('error', () => {})
  tx.socket.on('error', () => {})

  const [received, sent] = await Promise.all([
    receiveFile(rx.socket, outputDir, { sendKey: rx.sendKey, receiveKey: rx.receiveKey, pending: rx.pending }),
    sendFile(tx.socket, sourcePath, { sendKey: tx.sendKey, receiveKey: tx.receiveKey })
  ])

  assert.equal(sent.sha256, expected)
  assert.equal(received.sha256, expected, 'the drop completed despite the earlier dead candidate')
  assert.ok(dropped.length >= 1, `the dead candidate should have been reported, got ${JSON.stringify(dropped)}`)

  const onDisk = crypto.createHash('sha256').update(await fs.promises.readFile(received.path)).digest('hex')
  assert.equal(onDisk, expected)
})

test('a timeout reports whether it found nobody or found peers that never confirmed', () => {
  // Asserted directly rather than end to end. Driving the candidate branch
  // through a real swarm means racing a real peer's connection against a
  // real timeout: the peer has to arrive first for `candidates` to be
  // non-zero, and when the test files run in parallel it sometimes did not,
  // turning a correct implementation into a red build. The two branches are
  // pure string logic, so they are tested as such, and the CLI test below
  // covers candidates being observed and logged against a live peer.
  const none = timeoutMessage('looking for a peer', 1000, 0)
  assert.match(none, /no peer ever connected/)
  assert.doesNotMatch(none, /handshake/, 'must not blame the handshake when nothing connected')

  const some = timeoutMessage('looking for a peer', 1000, 3)
  assert.match(some, /3 peer\(s\) connected/)
  assert.match(some, /none completed the readiness handshake/)
  assert.match(some, /not a DHT one/, 'must point above the DHT, not at it')
})

test('a timeout after refused hole punches says why, and is still ERR_NO_PEER', () => {
  const refused = timeoutMessage('waiting for a peer', 1000, 0, 3)
  assert.match(refused, /refused 3 hole punch/)
  assert.match(refused, /both randomized/)
  assert.match(refused, /--relay=<key> at either end/, 'without a relay, it says how to give one')
  assert.doesNotMatch(refused, /same code/, 'the code was not the problem: the peer was found')
  assert.doesNotMatch(timeoutMessage('waiting for a peer', 1000, 0, 3, { relay: true }), /--relay=<key>/, 'not to a side that already has one')

  const err = /** @type {any} */ (timeoutError('waiting for a peer', 1000, 0, 3))
  assert.equal(err.code, 'ERR_NO_PEER', 'nothing connected, which is what the code means')
  assert.equal(err.holepunchRefused, 3)
  assert.equal(/** @type {any} */ (timeoutError('waiting for a peer', 1000, 0)).holepunchRefused, undefined)
})

test('a timeout after failed hole punches says a relay can connect the pair, unless one was given and tried', () => {
  const failed = timeoutMessage('looking for a peer', 1000, 0, 0, { failed: 4 })
  assert.match(failed, /4 hole punch\(es\) to it failed/)
  assert.match(failed, /--relay=<key> at either end/)
  assert.doesNotMatch(failed, /same code/, 'a peer was found')

  const tried = timeoutMessage('looking for a peer', 1000, 0, 0, { failed: 4, relay: true, relayAttempts: 2 })
  assert.match(tried, /relay given with --relay was tried 2 time\(s\) without connecting/)
  assert.match(tried, /--refuse-peer-relay/)
  assert.doesNotMatch(tried, /--relay=<key>/, 'it has one')
  assert.match(timeoutMessage('waiting for a peer', 1000, 0, 3, { relay: true, relayAttempts: 1 }), /both randomized, and the relay given with --relay was tried 1 time/)

  // Something connected: the punch is not the story, whatever failed on the way.
  assert.match(timeoutMessage('looking for a peer', 1000, 2, 0, { failed: 4 }), /none completed the readiness handshake/)

  const err = /** @type {any} */ (timeoutError('looking for a peer', 1000, 0, 0, { failed: 4, relay: true, relayAttempts: 2 }))
  assert.equal(err.code, 'ERR_NO_PEER')
  assert.equal(err.holepunchFailed, 4)
  assert.equal(err.relayAttempts, 2)
  const bare = /** @type {any} */ (timeoutError('looking for a peer', 1000, 0))
  assert.equal(bare.holepunchFailed, undefined)
  assert.equal(bare.relayAttempts, undefined)
})

test('the refusal watched for is hyperdht\'s own error code', () => {
  // A rename in hyperdht would otherwise turn the watch off without a sound.
  const { HOLEPUNCH_DOUBLE_RANDOMIZED_NATS } = require('hyperdht/lib/errors')
  assert.equal(HOLEPUNCH_DOUBLE_RANDOMIZED_NATS().code, HOLEPUNCH_REFUSED)
})

test('a hole punch hyperdht refuses is counted by the join that is waiting, and nothing else is', slow, async (t) => {
  const testnet = await createTestnet(3)
  t.after(() => testnet.destroy())
  const swarm = createSwarm({ bootstrap: testnet.bootstrap })
  t.after(() => swarm.destroy())

  // Hyperswarm dials through swarm.dht.connect, so a connection made there
  // and destroyed with hyperdht's error is the refusal as Hyperswarm meets it.
  const { HOLEPUNCH_DOUBLE_RANDOMIZED_NATS } = require('hyperdht/lib/errors')
  const dial = (/** @type {Error} */ err) => {
    const conn = swarm.dht.connect(crypto.randomBytes(32))
    conn.on('error', () => {})
    conn.destroy(err)
  }

  /** @type {number[]} */
  const heard = []
  const joining = connectOnce(swarm, topicFromNameplate(splitCode(generateCode()).nameplate), {
    ...splitCode(generateCode()),
    timeout: 1500,
    onHolepunchRefused: (n) => { heard.push(n) }
  })
  dial(HOLEPUNCH_DOUBLE_RANDOMIZED_NATS())
  dial(Object.assign(new Error('some other failure'), { code: 'HOLEPUNCH_ABORTED' }))
  dial(HOLEPUNCH_DOUBLE_RANDOMIZED_NATS())

  const err = /** @type {any} */ (await joining.then(() => assert.fail('nobody was there to pair with'), (e) => e))
  assert.equal(err.code, 'ERR_NO_PEER')
  assert.equal(err.holepunchRefused, 2, 'only the double-randomized refusals count')
  assert.equal(err.holepunchFailed, 1, 'and the other punch failure is counted on its own')
  assert.match(err.message, /both randomized/)
  assert.deepEqual(heard, [1, 2])

  // After the join has ended, a refusal is nobody's.
  dial(HOLEPUNCH_DOUBLE_RANDOMIZED_NATS())
  assert.deepEqual(heard, [1, 2])
})

test('a join that finds nobody says so', slow, async (t) => {
  const testnet = await createTestnet(3)
  t.after(() => testnet.destroy())

  // Deterministic: nothing is ever on this topic, so the zero-candidate
  // branch is the only one reachable regardless of timing.
  const lonely = createSwarm({ bootstrap: testnet.bootstrap })
  t.after(() => lonely.destroy())

  await assert.rejects(
    () => connectOnce(lonely, topicFromNameplate(splitCode(generateCode()).nameplate), { ...splitCode(generateCode()), timeout: 1500 }),
    /no peer ever connected/
  )
})

test('the receiver CLI reports a dropped candidate and keeps waiting', slow, async (t) => {
  const testnet = await createTestnet(3)
  t.after(() => testnet.destroy())

  const tmpDir = await fs.promises.mkdtemp(path.join(os.tmpdir(), 'adhal-handshake-cli-'))
  t.after(() => fs.rmSync(tmpDir, { recursive: true, force: true }))

  const env = {
    ...process.env,
    ADHAL_BOOTSTRAP: JSON.stringify(testnet.bootstrap), ADHAL_LAN: 'off',
    ADHAL_JOIN_TIMEOUT: '60000',
    NO_COLOR: '1'
  }

  const receiveProc = spawn(process.execPath, [SWARM_RECEIVE, '--new', tmpDir, '--yes'], { env })
  const output = captureOutput(receiveProc)
  t.after(() => { if (receiveProc.exitCode === null) receiveProc.kill() })

  const codeMatch = await waitForPattern(output, /scan the code above, or type: {2}(\S+)/)
  const topic = topicFromNameplate(splitCode(codeMatch[1]).nameplate)

  const bad = await joinAsBadPeer(testnet.bootstrap, topic)
  t.after(() => bad.swarm.destroy())
  await bad.helloSeen

  // The two lines that turn this failure from invisible into obvious.
  await waitForPattern(output, /candidate \w+\.\.\., sent HELLO, awaiting REPLY/)
  await waitForPattern(output, /dropped before proving \(.*\); still waiting/)
  assert.equal(receiveProc.exitCode, null, 'the receiver must still be running')
})

test('a connection that never receives a packet is dropped early, and not counted', async () => {
  // The dead connection hyperdht reports open (UNANSWERED_CONNECTION_MS in
  // engine/src/swarm.js): 'connection' fires, and nothing ever arrives on
  // its UDX stream. A stand-in raw stream carries the one counter the rule
  // reads. Broken on purpose: arming the rule without checking
  // packetsReceived drops the live one below too.
  assert.ok(UNANSWERED_CONNECTION_MS < 15000, 'it has to be well under the handshake deadline to be worth having')
  const { secret, nameplate } = splitCode(generateCode())
  const swarm = new FakeSwarm()
  const cap = new AttemptCap()
  /** @type {Array<{ reason: string, at: number }>} */
  const dropped = []
  const started = Date.now()
  const paired = acceptOnce(/** @type {any} */ (swarm), Buffer.alloc(32), {
    secret, nameplate, attemptCap: cap, refreshInterval: 0, timeout: 10000,
    handshakeTimeout: 5000, unansweredTimeout: 100,
    onCandidateDropped: (_info, reason) => dropped.push({ reason, at: Date.now() - started })
  })

  // Dead: its stream never receives anything.
  swarm.candidate((_far, near) => { near.rawStream = { packetsReceived: 0 } })
  await new Promise((resolve) => setTimeout(resolve, 300))
  assert.equal(dropped.length, 1, 'the dead connection was dropped')
  assert.match(dropped[0].reason, /no packet arrived from the peer within 100ms/)
  assert.ok(dropped[0].at < 1000, `dropped at ${dropped[0].at}ms, not at the 5000ms handshake deadline`)
  assert.equal(cap.attempts, 0, 'a dead connection is not a guess')

  // Live but slow to answer: packets have arrived, so only the handshake
  // deadline may drop it, and here it answers in time.
  swarm.candidate((far, near) => {
    near.rawStream = { packetsReceived: 3 }
    const responder = new Responder({ secret, nameplate })
    const reader = new MessageReader()
    let replied = false
    far.on('data', (/** @type {Buffer} */ chunk) => {
      reader.push(chunk)
      if (replied) return // CONFIRM; nothing more to say
      replied = true
      setTimeout(() => far.write(/** @type {any} */ (responder.readHello(reader)).reply), 250)
    })
  })
  const rx = await paired
  rx.stopAnswering()
  assert.equal(dropped.length, 1, 'the live connection was not dropped, though it took longer than the rule to answer')
})
