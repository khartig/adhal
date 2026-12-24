'use strict'

// LAN discovery (engine/src/lan.js; docs/LAN-DISCOVERY.md). The format and
// the tag first, then the gates of LAN-DISCOVERY.md section 6 that run on
// one machine, over multicast on loopback. Gate 4, `--no-lan`, is a CLI
// property and is tested in lan-cli.test.js.
//
// Each socket test uses its own group port, not 16708, so that it cannot
// meet a real drop on this machine, or another test file running at once.

const test = require('node:test')
const assert = require('node:assert/strict')
const dgram = require('node:dgram')
const net = require('node:net')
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
  connectionStats,
  blake2b256,
  AttemptCap,
  ERR_CONFIRMATION,
  isLan,
  lanTag,
  encodeAnnounce,
  encodeQuery,
  parseBeacon,
  lanInterfaces,
  onSubnet,
  beaconEndpoint,
  LAN_GROUP,
  LAN_PORT,
  MAX_LAN_DIALS,
  MAX_OPEN_LAN_DIALS,
  ANNOUNCE_LENGTH,
  QUERY_LENGTH,
  Initiator,
  MessageReader,
  ERR_REPLY_UNANSWERED
} = require('@ad-hal/engine')
const { slow } = require('../test-helpers/tiers')
const { FakeSwarm } = require('../test-helpers/fake-swarm')
const HyperDHT = require('hyperdht')
const { duplexPair } = require('../test-helpers/duplex-pair')

const LOOPBACK = [{ name: 'lo', address: '127.0.0.1', netmask: '255.0.0.0' }]
// Nothing listens here, so the DHT cannot be reached: the drop is offline.
const NO_DHT = [{ host: '127.0.0.1', port: 9 }]

let nextPort = 21000 + Math.floor(Math.random() * 8000)
const lanOn = () => ({ interfaces: LOOPBACK, port: nextPort++ })

// --- the format and the tag ----------------------------------------------

test('the tag is BLAKE2b-256 of lv_cat("adhal-lan-v1:tag", nameplate), and not the topic', () => {
  const label = Buffer.from('adhal-lan-v1:tag')
  const nameplate = Buffer.from('acid-acorn')
  assert.equal(label.length, 16)
  const byHand = blake2b256(Buffer.concat([Buffer.from([16]), label, Buffer.from([10]), nameplate]))
  assert.deepEqual(lanTag('acid-acorn'), byHand)
  assert.notDeepEqual(lanTag('acid-acorn'), topicFromNameplate('acid-acorn'))
  assert.notDeepEqual(lanTag('acid-acorn'), lanTag('acid-acre'))
  assert.throws(() => lanTag(''), TypeError)
})

test('the engine reproduces conformance/vectors/lan.json', () => {
  const LAN = require('../../conformance/vectors/lan.json')
  assert.equal(LAN_GROUP, LAN.group)
  assert.equal(LAN_PORT, LAN.port)
  for (const v of LAN.vectors) {
    const tag = lanTag(v.nameplate)
    assert.equal(tag.toString('hex'), v.tag)
    assert.equal(encodeAnnounce(tag, v.tcpPort).toString('hex'), v.announce)
    assert.equal(encodeQuery(tag).toString('hex'), v.query)
    assert.deepEqual(parseBeacon(Buffer.from(v.announce, 'hex')), { type: 'announce', tag, port: v.tcpPort })
  }
})

test('the wire values are the ones LAN-DISCOVERY.md section 4 chose', () => {
  assert.equal(LAN_GROUP, '239.255.65.68')
  assert.equal(LAN_PORT, 16708)
  assert.equal(MAX_LAN_DIALS, 16)
  assert.equal(MAX_OPEN_LAN_DIALS, 4)
})

test('ANNOUNCE and QUERY, byte for byte', () => {
  const tag = lanTag('acid-acorn')
  const a = encodeAnnounce(tag, 0xbeef)
  assert.equal(a.length, ANNOUNCE_LENGTH)
  assert.equal(ANNOUNCE_LENGTH, 45)
  assert.deepEqual(a, Buffer.concat([Buffer.from('adhal-lan'), Buffer.from([1, 1]), tag, Buffer.from([0xbe, 0xef])]))
  const q = encodeQuery(tag)
  assert.equal(q.length, QUERY_LENGTH)
  assert.equal(QUERY_LENGTH, 43)
  assert.deepEqual(q, Buffer.concat([Buffer.from('adhal-lan'), Buffer.from([1, 2]), tag]))
  assert.deepEqual(parseBeacon(a), { type: 'announce', tag, port: 0xbeef })
  assert.deepEqual(parseBeacon(q), { type: 'query', tag })
  assert.throws(() => encodeAnnounce(tag, 0), RangeError)
  assert.throws(() => encodeAnnounce(Buffer.alloc(31), 1), TypeError)
})

test('every datagram that is not exactly an ANNOUNCE or a QUERY is ignored', () => {
  const tag = lanTag('acid-acorn')
  const a = encodeAnnounce(tag, 4000)
  const q = encodeQuery(tag)
  const edit = (/** @type {Buffer} */ b, /** @type {number} */ i, /** @type {number} */ v) => { const c = Buffer.from(b); c[i] = v; return c }
  assert.equal(parseBeacon(a.subarray(0, 44)), null, 'one byte short')
  assert.equal(parseBeacon(Buffer.concat([a, Buffer.from([0])])), null, 'one byte long')
  assert.equal(parseBeacon(edit(a, 0, 0x41)), null, 'wrong magic')
  assert.equal(parseBeacon(edit(a, 9, 2)), null, 'version 2')
  assert.equal(parseBeacon(edit(a, 10, 3)), null, 'unknown type')
  assert.equal(parseBeacon(edit(a, 10, 2)), null, 'QUERY type at ANNOUNCE length')
  assert.equal(parseBeacon(edit(q, 10, 1)), null, 'ANNOUNCE type at QUERY length')
  assert.equal(parseBeacon(Buffer.concat([a.subarray(0, 43), Buffer.from([0, 0])])), null, 'port 0')
  assert.equal(parseBeacon(/** @type {any} */ ('adhal-lan')), null)
})

test('the default interfaces: IPv4, private or link-local, not loopback, not a tunnel', () => {
  /** @type {any} */
  const all = {
    lo0: [{ family: 'IPv4', address: '127.0.0.1', netmask: '255.0.0.0', internal: true }],
    en0: [
      { family: 'IPv4', address: '192.168.1.53', netmask: '255.255.255.0', internal: false },
      { family: 'IPv6', address: 'fe80::1', netmask: 'ffff:ffff:ffff:ffff::', internal: false }
    ],
    en1: [{ family: 'IPv4', address: '169.254.10.2', netmask: '255.255.0.0', internal: false }],
    eth0: [{ family: 'IPv4', address: '203.0.113.9', netmask: '255.255.255.0', internal: false }],
    utun3: [{ family: 'IPv4', address: '10.8.0.2', netmask: '255.255.255.0', internal: false }],
    wg0: [{ family: 'IPv4', address: '10.9.0.2', netmask: '255.255.255.0', internal: false }],
    eth1: [{ family: 'IPv4', address: '172.20.0.4', netmask: '255.255.0.0', internal: false }]
  }
  assert.deepEqual(lanInterfaces(all).map((i) => i.name), ['en0', 'en1', 'eth1'])
})

test('the default interfaces on Windows: a VPN is skipped by the product name it goes by, and ordinary adapters are not', () => {
  const lan = [{ family: 'IPv4', address: '10.1.2.3', netmask: '255.255.255.0', internal: false }]
  /** @param {string} name */
  const used = (name) => lanInterfaces(/** @type {any} */ ({ [name]: lan })).length === 1
  // The first is a name a laptop reported.
  for (const name of ['Avast SecureLine VPN WireGuard', 'OpenVPN Wintun', 'WireGuard Tunnel', 'NordLynx', 'ZeroTier One [abc]', 'CloudflareWARP', 'Tailscale']) {
    assert.equal(used(name), false, name)
  }
  for (const name of ['Wi-Fi', 'Wi-Fi 2', 'Ethernet', 'Ethernet 3', 'Local Area Connection']) assert.equal(used(name), true, name)
})

test('the default interfaces: one with no MAC address is a tunnel, whatever its name', () => {
  /** @param {string} mac */
  const used = (mac) => lanInterfaces(/** @type {any} */ ({ 'Office Network': [{ family: 'IPv4', address: '10.1.2.3', netmask: '255.255.255.0', internal: false, mac }] })).length === 1
  assert.equal(used('00:00:00:00:00:00'), false)
  assert.equal(used('02:00:5e:10:00:01'), true)
})

test('gate 3: the sender dials a beacon only as beaconEndpoint says: our tag, an ANNOUNCE, a source on our subnet, and only its port', () => {
  const tag = lanTag('acid-acorn')
  const en0 = { name: 'en0', address: '192.168.1.53', netmask: '255.255.255.0' }
  const en1 = { name: 'en1', address: '10.0.0.7', netmask: '255.255.0.0' }
  const announce = encodeAnnounce(tag, 4321)
  assert.deepEqual(beaconEndpoint(announce, { address: '192.168.1.9' }, tag, [en0, en1]), { address: '192.168.1.9', port: 4321, iface: en0 })
  assert.deepEqual(beaconEndpoint(announce, { address: '10.0.200.1' }, tag, [en0, en1]), { address: '10.0.200.1', port: 4321, iface: en1 }, 'dialed from the interface whose subnet it is on')
  assert.equal(beaconEndpoint(announce, { address: '192.168.2.9' }, tag, [en0, en1]), null, 'off every subnet')
  assert.equal(beaconEndpoint(announce, { address: '8.8.8.8' }, tag, [en0]), null)
  assert.equal(beaconEndpoint(announce, { address: '192.168.1.9' }, lanTag('acid-acre'), [en0]), null, 'another drop\'s tag')
  assert.equal(beaconEndpoint(encodeQuery(tag), { address: '192.168.1.9' }, tag, [en0]), null, 'a QUERY is not dialed')
  assert.equal(beaconEndpoint(announce, { address: '192.168.1.9' }, tag, []), null, 'no interfaces, nothing dialed')
})

test('a beacon source is dialed only on our own subnet', () => {
  const iface = { name: 'en0', address: '192.168.1.53', netmask: '255.255.255.0' }
  assert.equal(onSubnet('192.168.1.200', iface), true)
  assert.equal(onSubnet('192.168.2.1', iface), false)
  assert.equal(onSubnet('8.8.8.8', iface), false)
  assert.equal(onSubnet('not an address', iface), false)
  assert.equal(onSubnet('192.168.1.256', iface), false)
})

// --- one peer over two paths, with the order controlled -------------------
//
// Gate 6's socket test below cannot choose which of the sender's two runs
// ends first. These drive connectOnce with in-memory candidates and act
// the receiver by hand, so the order is exact: the run the receiver drops
// (the other path's) closes after reading REPLY, BEFORE the run it paired
// on confirms. That is the case `deferred` in connectOnce exists for.

/**
 * A receiver's run, played by hand: HELLO out, then the REPLY collected.
 * @param {InstanceType<typeof FakeSwarm>} swarm @param {Buffer} key @param {{ secret: string, nameplate: string }} halves
 */
function run (swarm, key, halves) {
  const [near, far] = duplexPair()
  near.on('error', () => {})
  far.on('error', () => {})
  const hs = new Initiator(halves)
  const reader = new MessageReader()
  /** @type {Promise<any>} */
  const replied = new Promise((resolve) => {
    far.on('data', (/** @type {Buffer} */ chunk) => {
      reader.push(chunk)
      const confirmed = hs.readReply(reader)
      if (confirmed) resolve(confirmed)
    })
  })
  far.write(hs.hello())
  swarm.emit('connection', near, { publicKey: key })
  return { far, near, replied }
}

const tick = () => new Promise((resolve) => setTimeout(resolve, 20))

test('gate 6: the other path\'s unanswered REPLY is held, then released when the same key confirms', async () => {
  const halves = splitCode(generateCode())
  const swarm = new FakeSwarm()
  const cap = new AttemptCap()
  const key = crypto.randomBytes(32)
  const connecting = connectOnce(/** @type {any} */ (swarm), topicFromNameplate(halves.nameplate), { ...halves, timeout: 5000, attemptCap: cap })
  const a = run(swarm, key, halves)
  const b = run(swarm, key, halves)
  const [confirmedA] = await Promise.all([a.replied, b.replied])
  assert.equal(cap.pending, 2, 'a reservation for each REPLY')
  b.near.destroy()
  await tick()
  assert.equal(cap.attempts, 0, 'not counted while the same key has a run under way')
  assert.equal(cap.pending, 2, 'held: still filling the cap')
  a.far.write(confirmedA.confirm)
  const paired = await connecting
  assert.equal(paired.socket, a.near)
  assert.equal(cap.attempts, 0)
  assert.equal(cap.pending, 0, 'released')
})

test('gate 6: a held REPLY is counted when the key\'s last run fails, so holding one run open buys no guesses', async () => {
  const halves = splitCode(generateCode())
  const swarm = new FakeSwarm()
  const cap = new AttemptCap()
  const key = crypto.randomBytes(32)
  /** @type {any[]} */
  const dropped = []
  const connecting = connectOnce(/** @type {any} */ (swarm), topicFromNameplate(halves.nameplate), {
    ...halves, timeout: 5000, attemptCap: cap,
    onCandidateDropped: (info, reason, code, counted) => dropped.push({ code, counted })
  })
  connecting.catch(() => {})
  const a = run(swarm, key, halves)
  const b = run(swarm, key, halves)
  await Promise.all([a.replied, b.replied])
  b.near.destroy()
  await tick()
  assert.equal(cap.attempts, 0)
  a.near.destroy()
  await tick()
  assert.equal(cap.attempts, 2, 'both REPLYs counted')
  assert.equal(cap.pending, 0)
  assert.deepEqual(dropped, [
    { code: ERR_REPLY_UNANSWERED, counted: true },
    { code: ERR_REPLY_UNANSWERED, counted: true }
  ])
})

test('gate 6: an unanswered REPLY from a different key is counted at once', async () => {
  const halves = splitCode(generateCode())
  const swarm = new FakeSwarm()
  const cap = new AttemptCap()
  const connecting = connectOnce(/** @type {any} */ (swarm), topicFromNameplate(halves.nameplate), { ...halves, timeout: 5000, attemptCap: cap })
  connecting.catch(() => {})
  const a = run(swarm, crypto.randomBytes(32), halves)
  const b = run(swarm, crypto.randomBytes(32), halves)
  await Promise.all([a.replied, b.replied])
  b.near.destroy()
  await tick()
  assert.equal(cap.attempts, 1)
  a.near.destroy()
  await tick()
})

// --- the gates, over loopback multicast ----------------------------------

/** @param {any} t @param {any[]} bootstrap */
function swarmFor (t, bootstrap) {
  const swarm = createSwarm({ bootstrap })
  t.after(() => swarm.destroy())
  return swarm
}

/** @param {any} t */
async function fixture (t) {
  const dir = await fs.promises.mkdtemp(path.join(os.tmpdir(), 'adhal-lan-'))
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }))
  const sourcePath = path.join(dir, 'source.bin')
  const body = crypto.randomBytes(256 * 1024)
  await fs.promises.writeFile(sourcePath, body)
  const outputDir = path.join(dir, 'rx')
  await fs.promises.mkdir(outputDir)
  return { sourcePath, outputDir, sha256: crypto.createHash('sha256').update(body).digest('hex') }
}

/** @param {any} rx @param {any} tx @param {string} sourcePath @param {string} outputDir */
function transfer (rx, tx, sourcePath, outputDir) {
  rx.socket.on('error', () => {})
  tx.socket.on('error', () => {})
  return Promise.all([
    receiveFile(rx.socket, outputDir, { sendKey: rx.sendKey, receiveKey: rx.receiveKey, caps: rx.caps, pending: rx.pending }),
    sendFile(tx.socket, sourcePath, { sendKey: tx.sendKey, receiveKey: tx.receiveKey, caps: tx.caps, pending: tx.pending })
  ])
}

/**
 * Every datagram sent to the group on `port`, for as long as the test runs.
 * @param {any} t @param {number} port
 * @returns {Promise<Buffer[]>}
 */
function captureGroup (t, port) {
  return new Promise((resolve) => {
    /** @type {Buffer[]} */
    const seen = []
    const sock = dgram.createSocket({ type: 'udp4', reuseAddr: true })
    sock.on('message', (m) => seen.push(Buffer.from(m)))
    sock.bind(port, () => {
      sock.addMembership(LAN_GROUP, '127.0.0.1')
      resolve(seen)
    })
    t.after(() => sock.close())
  })
}

test('gate 5: with no DHT, a drop pairs over the LAN, shows its code at once, and completes', slow, async (t) => {
  const { sourcePath, outputDir, sha256 } = await fixture(t)
  const halves = splitCode(generateCode())
  const topic = topicFromNameplate(halves.nameplate)
  const lan = lanOn()
  const rxSwarm = swarmFor(t, NO_DHT)
  const txSwarm = swarmFor(t, NO_DHT)
  const started = Date.now()
  /** @type {any} */
  let announcedOn = null
  let announcedAfter = Infinity
  /** @type {(v?: any) => void} */
  let ready = () => {}
  const isReady = new Promise((resolve) => { ready = resolve })
  const accepted = acceptOnce(rxSwarm, topic, {
    ...halves,
    timeout: 20000,
    lan,
    onAnnounced: (info) => { announcedOn = info; announcedAfter = Date.now() - started; ready() }
  })
  await isReady
  assert.deepEqual(announcedOn, { path: 'lan' })
  assert.ok(announcedAfter < 2000, `the code is shown within 2 s, not after the DHT gives up (${announcedAfter} ms)`)
  const [rx, tx] = await Promise.all([accepted, connectOnce(txSwarm, topic, { ...halves, timeout: 20000, lan })])
  assert.equal(isLan(rx.socket), true)
  assert.equal(isLan(tx.socket), true)
  const [received, sent] = await transfer(rx, tx, sourcePath, outputDir)
  assert.equal(sent.sha256, sha256)
  assert.equal(received.sha256, sha256)
  // What the CLIs' `connection` and the trial lines read, after the fact.
  await new Promise((resolve) => setTimeout(resolve, 50))
  for (const socket of [rx.socket, tx.socket]) {
    const stats = connectionStats(socket)
    assert.equal(stats?.lan, true)
    assert.equal(stats?.relayed, false)
    assert.equal(stats?.remoteKind, 'loopback', 'the address kind survives the close')
    assert.equal(stats?.rttMs, null)
    assert.ok((stats?.bytesSent ?? 0) > 0 && (stats?.bytesReceived ?? 0) > 0)
  }
  assert.ok((connectionStats(tx.socket)?.bytesSent ?? 0) > 256 * 1024, 'the file went this way')
})

test('gate 5: a LAN path that cannot start does not end a drop the DHT can complete', slow, async (t) => {
  const testnet = await createTestnet(3)
  t.after(() => testnet.destroy())
  const halves = splitCode(generateCode())
  const topic = topicFromNameplate(halves.nameplate)
  // An interface that does not exist on this machine: every bind fails.
  const broken = { interfaces: [{ name: 'none', address: '192.0.2.1', netmask: '255.255.255.0' }], port: nextPort++ }
  /** @type {Error[]} */
  const unavailable = []
  const rxSwarm = swarmFor(t, testnet.bootstrap)
  const txSwarm = swarmFor(t, testnet.bootstrap)
  /** @type {(v?: any) => void} */
  let ready = () => {}
  const isReady = new Promise((resolve) => { ready = resolve })
  const accepted = acceptOnce(rxSwarm, topic, {
    ...halves, timeout: 30000, lan: broken, onAnnounced: () => ready(), onLanUnavailable: (err) => unavailable.push(err)
  })
  await isReady
  const [rx, tx] = await Promise.all([accepted, connectOnce(txSwarm, topic, { ...halves, timeout: 30000, lan: broken, onLanUnavailable: (err) => unavailable.push(err) })])
  assert.equal(isLan(rx.socket), false)
  assert.equal(isLan(tx.socket), false)
  assert.equal(unavailable.length, 2, 'both sides said the LAN path was down')
  rx.socket.destroy()
  tx.socket.destroy()
})

test('gate 1: every datagram a drop sends is an ANNOUNCE or QUERY with its tag, and carries nothing else', slow, async (t) => {
  const { sourcePath, outputDir } = await fixture(t)
  const code = generateCode()
  const halves = splitCode(code)
  const topic = topicFromNameplate(halves.nameplate)
  const lan = lanOn()
  const seen = await captureGroup(t, lan.port)
  const rxSwarm = swarmFor(t, NO_DHT)
  const txSwarm = swarmFor(t, NO_DHT)
  /** @type {(v?: any) => void} */
  let ready = () => {}
  const isReady = new Promise((resolve) => { ready = resolve })
  const accepted = acceptOnce(rxSwarm, topic, { ...halves, timeout: 20000, lan, onAnnounced: () => ready() })
  await isReady
  const [rx, tx] = await Promise.all([accepted, connectOnce(txSwarm, topic, { ...halves, timeout: 20000, lan })])
  await transfer(rx, tx, sourcePath, outputDir)

  const tag = lanTag(halves.nameplate)
  assert.ok(seen.some((d) => parseBeacon(d)?.type === 'announce'), 'an ANNOUNCE was seen')
  assert.ok(seen.some((d) => parseBeacon(d)?.type === 'query'), 'a QUERY was seen')
  const forbidden = [
    Buffer.from(halves.secret), Buffer.from(code), Buffer.from(halves.nameplate), topic,
    rxSwarm.keyPair.publicKey, txSwarm.keyPair.publicKey,
    Buffer.from(os.hostname()), Buffer.from(os.userInfo().username)
  ]
  for (const d of seen) {
    const b = parseBeacon(d)
    assert.ok(b, 'only ANNOUNCE and QUERY')
    assert.deepEqual(b.tag, tag)
    for (const f of forbidden) assert.equal(d.includes(f), false, `a datagram carries ${f.length} forbidden bytes`)
  }
})

test('gate 1: two drops from one machine send beacons with nothing in common but the constants', slow, async (t) => {
  /** @type {Buffer[]} */
  const announces = []
  for (let i = 0; i < 2; i++) {
    const halves = splitCode(generateCode())
    const lan = lanOn()
    const seen = await captureGroup(t, lan.port)
    const swarm = swarmFor(t, NO_DHT)
    const ac = new AbortController()
    /** @type {(v?: any) => void} */
    let ready = () => {}
    const isReady = new Promise((resolve) => { ready = resolve })
    acceptOnce(swarm, topicFromNameplate(halves.nameplate), { ...halves, timeout: 10000, lan, signal: ac.signal, onAnnounced: () => ready() }).catch(() => {})
    await isReady
    await new Promise((resolve) => setTimeout(resolve, 100))
    ac.abort()
    const a = seen.find((d) => parseBeacon(d)?.type === 'announce')
    assert.ok(a, `drop ${i + 1} beaconed`)
    announces.push(a)
  }
  const [a, b] = announces
  assert.deepEqual(a.subarray(0, 11), b.subarray(0, 11), 'magic, version, and type: the constants')
  assert.notDeepEqual(a.subarray(11, 43), b.subarray(11, 43), 'the tags differ')
  assert.notEqual(a.readUInt16BE(43), b.readUInt16BE(43), 'the ports differ')
})

/** Whether this machine has a second loopback address (Linux, by default; not macOS). */
function hasSecondLoopback () {
  return new Promise((resolve) => {
    const s = dgram.createSocket('udp4')
    s.once('error', () => { s.close(); resolve(false) })
    s.bind(0, '127.0.0.2', () => { s.close(); resolve(true) })
  })
}

test('gate 3: a beacon from off our subnet is not dialed, on real sockets', slow, async (t) => {
  if (!(await hasSecondLoopback())) {
    t.skip('needs 127.0.0.2, which Linux has and macOS does not; beaconEndpoint\'s test covers the decision here')
    return
  }
  const halves = splitCode(generateCode())
  const tag = lanTag(halves.nameplate)
  /** @type {Array<[string, boolean]>} */
  const cases = [['255.255.255.255', false], ['255.0.0.0', true]]
  for (const [netmask, expectDial] of cases) {
    const lan = { interfaces: [{ name: 'lo', address: '127.0.0.1', netmask }], port: nextPort++ }
    let accepted = 0
    const server = net.createServer((s) => { accepted++; s.on('error', () => {}); s.destroy() })
    await new Promise((resolve) => server.listen(0, '127.0.0.2', () => resolve(undefined)))
    const forger = dgram.createSocket('udp4')
    await new Promise((resolve) => forger.bind(0, '127.0.0.2', () => resolve(undefined)))
    forger.setMulticastInterface('127.0.0.2')
    forger.setMulticastLoopback(true)
    const beacon = encodeAnnounce(tag, /** @type {any} */ (server.address()).port)
    const timer = setInterval(() => forger.send(beacon, lan.port, LAN_GROUP), 100)
    const swarm = swarmFor(t, NO_DHT)
    const ac = new AbortController()
    connectOnce(swarm, topicFromNameplate(halves.nameplate), { ...halves, timeout: 10000, lan, signal: ac.signal }).catch(() => {})
    await new Promise((resolve) => setTimeout(resolve, 1500))
    ac.abort()
    clearInterval(timer)
    forger.close()
    server.close()
    if (expectDial) assert.ok(accepted > 0, 'the control: on our subnet, it is dialed')
    else assert.equal(accepted, 0, 'a source off our /32 is not dialed')
  }
})

test('gate 5: a DHT announce that fails outright does not end a drop the LAN path is carrying', slow, async (t) => {
  const halves = splitCode(generateCode())
  const topic = topicFromNameplate(halves.nameplate)
  const lan = lanOn()
  /** A swarm whose announce fails at once, and whose lookup never finds anyone. */
  const failingSwarm = () => {
    const swarm = /** @type {any} */ (new FakeSwarm())
    swarm.keyPair = HyperDHT.keyPair()
    swarm.join = () => ({ flushed: () => Promise.reject(new Error('the announce failed')), refresh: () => Promise.resolve() })
    return swarm
  }
  // The control first: with no LAN path, that failure ends the drop.
  await assert.rejects(acceptOnce(failingSwarm(), topic, { ...halves, timeout: 10000 }), /the announce failed/)
  /** @type {any} */
  let announcedOn = null
  const accepted = acceptOnce(failingSwarm(), topic, { ...halves, timeout: 10000, lan, onAnnounced: (info) => { announcedOn = info } })
  const [rx, tx] = await Promise.all([accepted, connectOnce(failingSwarm(), topic, { ...halves, timeout: 10000, lan })])
  assert.deepEqual(announcedOn, { path: 'lan' })
  assert.equal(isLan(rx.socket), true)
  rx.socket.on('error', () => {})
  tx.socket.on('error', () => {})
  rx.socket.destroy()
  tx.socket.destroy()
})

test('gate 2: a guess over the LAN is counted, against the same cap as every other path', slow, async (t) => {
  const halves = splitCode(generateCode())
  const topic = topicFromNameplate(halves.nameplate)
  const lan = lanOn()
  const rxSwarm = swarmFor(t, NO_DHT)
  const guesserSwarm = swarmFor(t, NO_DHT)
  // 99 failures already, as if from the DHT: the LAN guess is the 100th.
  const cap = new AttemptCap({ baseDelayMs: 1, maxDelayMs: 1 })
  for (let i = 0; i < 99; i++) cap.fail()
  /** @type {any[]} */
  const dropped = []
  /** @type {(v?: any) => void} */
  let ready = () => {}
  const isReady = new Promise((resolve) => { ready = resolve })
  const accepted = acceptOnce(rxSwarm, topic, {
    ...halves,
    timeout: 20000,
    lan,
    attemptCap: cap,
    onAnnounced: () => ready(),
    onCandidateDropped: (info, reason, code, counted) => dropped.push({ lan: Boolean(info && info.lan), code, counted })
  })
  await isReady
  const wrong = { nameplate: halves.nameplate, secret: halves.secret === 'acre-acts-afar' ? 'acts-afar-acre' : 'acre-acts-afar' }
  const guessing = new AbortController()
  t.after(() => guessing.abort())
  connectOnce(guesserSwarm, topic, { ...wrong, timeout: 20000, lan, signal: guessing.signal }).catch(() => {})
  await assert.rejects(accepted, (err) => /** @type {any} */ (err).code === 'ERR_ATTEMPT_CAP')
  assert.deepEqual(dropped, [{ lan: true, code: ERR_CONFIRMATION, counted: true }])
  assert.equal(cap.attempts, 100)
})

/**
 * A forger on the LAN: `count` TCP listeners, and an ANNOUNCE with the
 * drop's tag for each, sent to the group every 100 ms. `onAccept` sees
 * each connection the sender makes to one of them.
 * @param {any} t
 * @param {{ tag: Buffer, port: number, count: number, onAccept: (sock: import('node:net').Socket) => void }} opts
 */
async function forger (t, { tag, port, count, onAccept }) {
  /** @type {import('node:net').Server[]} */
  const servers = []
  for (let i = 0; i < count; i++) {
    const server = net.createServer(onAccept)
    await new Promise((resolve) => server.listen(0, '127.0.0.1', () => resolve(undefined)))
    servers.push(server)
  }
  const sock = dgram.createSocket('udp4')
  await new Promise((resolve) => sock.bind(0, '127.0.0.1', () => resolve(undefined)))
  sock.setMulticastInterface('127.0.0.1')
  sock.setMulticastLoopback(true)
  const beacons = servers.map((s) => encodeAnnounce(tag, /** @type {any} */ (s.address()).port))
  const timer = setInterval(() => { for (const b of beacons) sock.send(b, port, LAN_GROUP) }, 100)
  t.after(() => {
    clearInterval(timer)
    sock.close()
    for (const s of servers) s.close()
  })
}

test('gate 3: forged beacons open at most 4 dials at once', slow, async (t) => {
  const halves = splitCode(generateCode())
  const topic = topicFromNameplate(halves.nameplate)
  const lan = lanOn()
  /** @type {import('node:net').Socket[]} */
  const held = []
  // Accepts and says nothing, so every dial stays open until its Noise
  // deadline. With 40 forged endpoints, only the cap limits the dials.
  await forger(t, { tag: lanTag(halves.nameplate), port: lan.port, count: 40, onAccept: (s) => { s.on('error', () => {}); held.push(s) } })
  const txSwarm = swarmFor(t, NO_DHT)
  const ac = new AbortController()
  const connecting = connectOnce(txSwarm, topic, { ...halves, timeout: 20000, lan, signal: ac.signal })
  connecting.catch(() => {})
  await new Promise((resolve) => setTimeout(resolve, 3000))
  assert.equal(held.length, MAX_OPEN_LAN_DIALS, `${held.length} dials open at once`)
  ac.abort()
  for (const s of held) s.destroy()
})

test('gate 3: forged beacons get at most 16 dials in a drop, and the cap is said once', slow, async (t) => {
  const halves = splitCode(generateCode())
  const topic = topicFromNameplate(halves.nameplate)
  const lan = lanOn()
  let accepted = 0
  // Hangs up at once, so the dials cycle as fast as beacons arrive.
  await forger(t, { tag: lanTag(halves.nameplate), port: lan.port, count: 40, onAccept: (s) => { accepted++; s.on('error', () => {}); s.destroy() } })
  const txSwarm = swarmFor(t, NO_DHT)
  /** @type {number[]} */
  const capped = []
  const ac = new AbortController()
  const connecting = connectOnce(txSwarm, topic, { ...halves, timeout: 20000, lan, signal: ac.signal, onLanDialsCapped: (n) => capped.push(n) })
  connecting.catch(() => {})
  await new Promise((resolve) => setTimeout(resolve, 3000))
  assert.equal(accepted, MAX_LAN_DIALS, `${accepted} dials in the drop`)
  assert.deepEqual(capped, [MAX_LAN_DIALS])
  ac.abort()
})

test('gate 6: a sender that reaches the receiver over both the LAN and the DHT completes, with nothing counted', slow, async (t) => {
  const testnet = await createTestnet(3)
  t.after(() => testnet.destroy())
  const { sourcePath, outputDir, sha256 } = await fixture(t)
  const halves = splitCode(generateCode())
  const topic = topicFromNameplate(halves.nameplate)
  const lan = lanOn()
  // One failure on each side, with a 1.5 s backoff, holds every HELLO and
  // REPLY back long enough for the DHT connection to arrive while the LAN
  // one is still in its handshake: both runs are under way at once.
  const rxCap = new AttemptCap({ baseDelayMs: 1500, maxDelayMs: 1500 })
  const txCap = new AttemptCap({ baseDelayMs: 1500, maxDelayMs: 1500 })
  rxCap.fail()
  txCap.fail()
  /** @type {string[]} */
  const paths = []
  /** @type {any[]} */
  const taken = []
  /** @type {any[]} */
  const dropped = []
  const rxSwarm = swarmFor(t, testnet.bootstrap)
  const txSwarm = swarmFor(t, testnet.bootstrap)
  /** @type {(v?: any) => void} */
  let ready = () => {}
  const isReady = new Promise((resolve) => { ready = resolve })
  const accepted = acceptOnce(rxSwarm, topic, {
    ...halves,
    timeout: 30000,
    lan,
    attemptCap: rxCap,
    onAnnounced: () => ready(),
    onCandidate: (info) => paths.push(info && info.lan ? 'lan' : 'dht'),
    onDropTaken: (info) => taken.push(info),
    onCandidateDropped: (info, reason, code, counted) => { if (counted) dropped.push({ side: 'rx', code }) }
  })
  await isReady
  const [rx, tx] = await Promise.all([accepted, connectOnce(txSwarm, topic, {
    ...halves,
    timeout: 30000,
    lan,
    attemptCap: txCap,
    onDropTaken: (info) => taken.push(info),
    onCandidateDropped: (info, reason, code, counted) => { if (counted) dropped.push({ side: 'tx', code }) }
  })])
  assert.ok(paths.includes('lan') && paths.includes('dht'), `both paths reached the receiver before it paired (${paths.join(', ')})`)
  const [received, sent] = await transfer(rx, tx, sourcePath, outputDir)
  assert.equal(sent.sha256, sha256)
  assert.equal(received.sha256, sha256)
  // Let the other path's run end and settle.
  await new Promise((resolve) => setTimeout(resolve, 2000))
  assert.deepEqual(taken, [], 'no ERR_DROP_TAKEN to its own peer')
  assert.deepEqual(dropped, [], 'nothing counted')
  assert.equal(rxCap.attempts, 1, 'the receiver counted nothing new')
  assert.equal(txCap.attempts, 1, 'the sender counted nothing new')
  assert.equal(txCap.pending, 0, 'and holds no reservation')
})
