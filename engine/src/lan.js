'use strict'

// LAN rendezvous v1: finding the peer on the local network, with no DHT.
// The design, its constraints, and its gates are docs/LAN-DISCOVERY.md;
// what it exposes, and to whom, is THREAT-MODEL.md section 9.
//
// What this module does, and no more: the receiver beacons on the local
// network and listens on TCP; the sender hears the beacon and dials. Each
// connection gets a Noise session (@hyperswarm/secret-stream, XX, under
// the drop's own announce keypair) and is handed to the caller exactly as
// Hyperswarm hands over a connection: (socket, peerInfo). The v2
// handshake, the attempt cap, and everything after them are ./swarm.js's,
// unchanged, so a LAN candidate is counted and declined by the same code
// as a DHT one (LAN-DISCOVERY.md section 3, "One drop, one attempt cap").
//
// ANYONE CAN SEND A BEACON (section 3 there). Nothing in a beacon is
// authenticated: its tag comes from the public nameplate, and its UDP
// source can be forged on a LAN. So a beacon can never steer the sender
// beyond what the caps below allow. The sender dials only the beacon's
// source address, only when it is on the subnet of an interface this
// process uses, at most MAX_LAN_DIALS times per drop and MAX_OPEN_LAN_DIALS
// at once, and writes nothing to the connection but the Noise handshake
// until the receiver's HELLO (./swarm.js waits for it).

const dgram = require('node:dgram')
const net = require('node:net')
const os = require('node:os')
const SecretStream = require('@hyperswarm/secret-stream')
const { lvCat } = require('./cpace')
const { blake2b256 } = require('./topic')

// The wire values, chosen on 2026-12-07 (LAN-DISCOVERY.md section 4).
// 239.255.65.68 is in RFC 2365's IPv4 Local Scope, below the top /24 that
// RFC reserves for relative assignments; 65.68 and 0x4144 = 16708 are both
// ASCII "AD". The port was unassigned in IANA's registry when chosen, and
// is below every common ephemeral range.
const LAN_GROUP = '239.255.65.68'
const LAN_PORT = 16708
const LAN_TAG_LABEL = 'adhal-lan-v1:tag'

const MAGIC = Buffer.from('adhal-lan', 'ascii')
const VERSION = 0x01
const TYPE_ANNOUNCE = 0x01
const TYPE_QUERY = 0x02
const TAG_LENGTH = 32
const QUERY_LENGTH = MAGIC.length + 2 + TAG_LENGTH // 43
const ANNOUNCE_LENGTH = QUERY_LENGTH + 2 // 45

// The receiver's beacon interval, and the least time between two unicast
// answers to one source address.
const ANNOUNCE_INTERVAL_MS = 1000
const QUERY_ANSWER_INTERVAL_MS = 1000

// LAN-DISCOVERY.md section 4, "Dialing": a real receiver is one endpoint
// per interface it beacons from, so one or two; the rest is room for a
// dial that fails because the receiver's Wi-Fi drops briefly. Four at once
// keeps a flood of forged beacons from crowding out the real one while
// those dials wait out their deadlines.
const MAX_LAN_DIALS = 16
const MAX_OPEN_LAN_DIALS = 4

// How long a LAN connection has to finish its Noise handshake. On a LAN
// that is a round trip or two; anything slower is not a peer worth a slot.
// After it opens, ./swarm.js's own handshake deadline takes over.
const LAN_NOISE_TIMEOUT_MS = 5000

// Inbound LAN connections the receiver holds at once, before their Noise
// session opens or while their v2 handshake runs. Bounds descriptors, not
// guesses: guesses are bounded by the attempt cap. A flood that fills it
// denies the LAN path, which THREAT-MODEL.md section 9.2 accepts.
const MAX_LAN_INBOUND = 32

// Interface names that are tunnels rather than a local network. A VPN's
// tunnel can carry a private address onto a network that is not local, and
// beaconing there would show the drop to whoever is on that network. Left
// open in LAN-DISCOVERY.md section 8, and settled conservatively here: they
// are skipped, until a trial shows a reason not to.
//
// macOS and Linux name an interface by its driver, so those match at the
// start. Windows shows a product's name for it, so a word anywhere in the
// name counts there: "Avast SecureLine VPN WireGuard" is one seen on a
// laptop (docs/trials/20261223). The other words are products' own names,
// not seen on a machine here. A tunnel named otherwise is caught by having
// no MAC address (NO_MAC), if it has none.
const TUNNEL_NAME = /^(utun|tun|tap|wg|ppp|ipsec|gif|stf|zt|tailscale)|vpn|wireguard|wintun|nordlynx|zerotier|cloudflarewarp/i

// What os.networkInterfaces() reports for an interface with no hardware
// address. Wi-Fi and Ethernet have one; a tunnel that carries IP packets
// has none, whatever it is called (Avast's VPN on Windows, measured). A
// TAP-style tunnel does have one, which is why the names are checked too.
const NO_MAC = '00:00:00:00:00:00'

/**
 * tag = BLAKE2b-256(lv_cat("adhal-lan-v1:tag", nameplate))
 *
 * From the nameplate alone, like the topic (./topic.js), and for the same
 * reason: THE SECRET MUST NEVER REACH THIS FUNCTION. Domain-separated from
 * the topic, so the two never share a value. It hides nothing: the
 * nameplate can be recovered from it by hashing every possible one.
 * @param {string} nameplate canonical form
 * @returns {Buffer} 32 bytes
 */
function lanTag (nameplate) {
  if (typeof nameplate !== 'string' || nameplate.length === 0) {
    throw new TypeError('nameplate must be a non-empty string')
  }
  return blake2b256(lvCat(Buffer.from(LAN_TAG_LABEL, 'utf8'), Buffer.from(nameplate, 'utf8')))
}

/** @param {number} type @param {Buffer} tag @param {number} length */
function header (type, tag, length) {
  if (!Buffer.isBuffer(tag) || tag.length !== TAG_LENGTH) throw new TypeError('tag must be 32 bytes')
  const out = Buffer.alloc(length)
  MAGIC.copy(out, 0)
  out[MAGIC.length] = VERSION
  out[MAGIC.length + 1] = type
  tag.copy(out, MAGIC.length + 2)
  return out
}

/**
 * @param {Buffer} tag
 * @param {number} port the receiver's TCP port on this interface
 * @returns {Buffer} 45 bytes
 */
function encodeAnnounce (tag, port) {
  if (!Number.isInteger(port) || port < 1 || port > 65535) throw new RangeError('port must be 1 to 65535')
  const out = header(TYPE_ANNOUNCE, tag, ANNOUNCE_LENGTH)
  out.writeUInt16BE(port, QUERY_LENGTH)
  return out
}

/**
 * @param {Buffer} tag
 * @returns {Buffer} 43 bytes
 */
function encodeQuery (tag) {
  return header(TYPE_QUERY, tag, QUERY_LENGTH)
}

/**
 * Every datagram that is not exactly an ANNOUNCE or a QUERY is ignored:
 * fixed lengths, so there is nothing to bound, and nothing is counted.
 * @param {Buffer} buf
 * @returns {{ type: 'announce', tag: Buffer, port: number } | { type: 'query', tag: Buffer } | null}
 */
function parseBeacon (buf) {
  if (!Buffer.isBuffer(buf)) return null
  if (buf.length !== ANNOUNCE_LENGTH && buf.length !== QUERY_LENGTH) return null
  if (!buf.subarray(0, MAGIC.length).equals(MAGIC)) return null
  if (buf[MAGIC.length] !== VERSION) return null
  const type = buf[MAGIC.length + 1]
  const tag = Buffer.from(buf.subarray(MAGIC.length + 2, MAGIC.length + 2 + TAG_LENGTH))
  if (type === TYPE_ANNOUNCE && buf.length === ANNOUNCE_LENGTH) {
    const port = buf.readUInt16BE(QUERY_LENGTH)
    if (port === 0) return null
    return { type: 'announce', tag, port }
  }
  if (type === TYPE_QUERY && buf.length === QUERY_LENGTH) return { type: 'query', tag }
  return null
}

/** @param {string} address @returns {number | null} */
function ipv4ToInt (address) {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(String(address))
  if (!m) return null
  const parts = m.slice(1).map(Number)
  if (parts.some((p) => p > 255)) return null
  return ((parts[0] << 24) >>> 0) + (parts[1] << 16) + (parts[2] << 8) + parts[3]
}

/**
 * @typedef {{ name: string, address: string, netmask: string }} LanInterface
 */

/**
 * Whether `address` is on `iface`'s subnet.
 * @param {string} address
 * @param {LanInterface} iface
 */
function onSubnet (address, iface) {
  const a = ipv4ToInt(address)
  const b = ipv4ToInt(iface.address)
  const mask = ipv4ToInt(iface.netmask)
  if (a === null || b === null || mask === null) return false
  return ((a & mask) >>> 0) === ((b & mask) >>> 0)
}

/**
 * The sender's whole decision about one datagram, before any cap: the
 * endpoint to dial and the interface to dial it from, or null. It must be
 * an ANNOUNCE with our tag, and its UDP source must be on the subnet of
 * one of our interfaces: a beacon names a port, never an address. The
 * socket handler in startLanSender calls this and nothing else to decide,
 * so testing it tests what the handler does.
 * @param {Buffer} msg
 * @param {{ address: string }} rinfo
 * @param {Buffer} tag
 * @param {LanInterface[]} interfaces
 * @returns {{ address: string, port: number, iface: LanInterface } | null}
 */
function beaconEndpoint (msg, rinfo, tag, interfaces) {
  const beacon = parseBeacon(msg)
  if (!beacon || beacon.type !== 'announce' || !beacon.tag.equals(tag)) return null
  const iface = interfaces.find((i) => onSubnet(rinfo.address, i))
  if (!iface) return null
  return { address: rinfo.address, port: beacon.port, iface }
}

/** @param {string} address */
function isLanAddress (address) {
  const n = ipv4ToInt(address)
  if (n === null) return false
  const a = n >>> 24
  const b = (n >>> 16) & 0xff
  return a === 10 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || (a === 169 && b === 254)
}

/**
 * The interfaces LAN discovery uses by default: IPv4 (v1 is IPv4 only),
 * up, not loopback, with a private or link-local address, and not a
 * tunnel, by name (TUNNEL_NAME) or for want of a MAC address (NO_MAC). A
 * test passes its own list, loopback included.
 * @param {ReturnType<typeof os.networkInterfaces>} [all]
 * @returns {LanInterface[]}
 */
function lanInterfaces (all = os.networkInterfaces()) {
  /** @type {LanInterface[]} */
  const out = []
  for (const [name, addrs] of Object.entries(all)) {
    if (TUNNEL_NAME.test(name) || !addrs) continue
    for (const a of addrs) {
      // Node 18.0-18.3 reported family as a number; accept both.
      const v4 = a.family === 'IPv4' || /** @type {any} */ (a.family) === 4
      if (!v4 || a.internal || a.mac === NO_MAC || !isLanAddress(a.address)) continue
      out.push({ name, address: a.address, netmask: a.netmask })
    }
  }
  return out
}

/** @param {any} t */
function unref (t) {
  if (t && typeof t.unref === 'function') t.unref()
  return t
}

/**
 * Opens the multicast socket every LAN participant listens on, joined on
 * each interface. reuseAddr, because two drops on one machine each bind
 * it, and both must hear the group.
 * @param {{ port: number, group: string, interfaces: LanInterface[] }} opts
 * @returns {Promise<import('node:dgram').Socket>}
 */
function openGroupSocket ({ port, group, interfaces }) {
  return new Promise((resolve, reject) => {
    const sock = dgram.createSocket({ type: 'udp4', reuseAddr: true })
    const onError = (/** @type {Error} */ err) => { sock.close(); reject(err) }
    sock.once('error', onError)
    sock.bind(port, () => {
      sock.removeListener('error', onError)
      let joined = 0
      for (const iface of interfaces) {
        try {
          sock.addMembership(group, iface.address)
          joined++
        } catch {}
      }
      if (joined === 0) {
        sock.close()
        reject(new Error('could not join the LAN group on any interface'))
        return
      }
      unref(sock)
      resolve(sock)
    })
  })
}

/**
 * One sending socket per interface, bound to its address. One socket per
 * interface rather than one socket and setMulticastInterface before each
 * send: dgram resolves the destination asynchronously, even for an IP
 * literal, so a later setMulticastInterface can overtake an earlier send,
 * and every datagram goes out of whichever interface was set last.
 * (Found by the probe of 2026-12-08: three sends, all out of the last.)
 * @param {LanInterface} iface
 * @returns {Promise<import('node:dgram').Socket>}
 */
function openInterfaceSocket (iface) {
  return new Promise((resolve, reject) => {
    const sock = dgram.createSocket({ type: 'udp4' })
    const onError = (/** @type {Error} */ err) => { sock.close(); reject(err) }
    sock.once('error', onError)
    sock.bind(0, iface.address, () => {
      sock.removeListener('error', onError)
      try {
        sock.setMulticastInterface(iface.address)
        sock.setMulticastTTL(1)
        // So two drops on one machine find each other, and the tests run.
        sock.setMulticastLoopback(true)
      } catch (err) {
        sock.close()
        reject(err)
        return
      }
      unref(sock)
      resolve(sock)
    })
  })
}

/** @param {any} sock */
function closeQuietly (sock) {
  if (!sock) return
  try { sock.close() } catch {}
}

/**
 * Runs a Noise session over `tcp` and calls `onOpen(stream)` once it is
 * up, or `onEnd()` if it never is or when it closes. The keypair is the
 * drop's announce keypair (THREAT-MODEL.md section 9.3): what lets
 * samePeer in ./swarm.js recognize a peer that reached us both here and
 * through the DHT.
 * @param {boolean} isInitiator
 * @param {import('node:net').Socket} tcp
 * @param {{ publicKey: Buffer, secretKey: Buffer }} keyPair
 * @param {(stream: any) => void} onOpen
 * @param {() => void} onEnd
 * @param {Set<any>} live every stream of this side, until it closes
 */
function secure (isInitiator, tcp, keyPair, onOpen, onEnd, live) {
  tcp.setNoDelay(true)
  const stream = new SecretStream(isInitiator, tcp, { keyPair })
  stream.on('error', () => {})
  lanSockets.add(stream)
  live.add(stream)
  stream.once('close', () => live.delete(stream))
  let ended = false
  const end = () => {
    if (ended) return
    ended = true
    clearTimeout(timer)
    onEnd()
  }
  const timer = unref(setTimeout(() => {
    stream.destroy(new Error(`LAN connection did not open its Noise session within ${LAN_NOISE_TIMEOUT_MS}ms`))
  }, LAN_NOISE_TIMEOUT_MS))
  stream.once('open', () => {
    clearTimeout(timer)
    // Kept now: a net.Socket forgets its remote address once it closes,
    // and connectionStats is read after the drop ends.
    lanRemotes.set(stream, tcp.remoteAddress || null)
    onOpen(stream)
  })
  stream.once('close', end)
  return stream
}

/** @type {WeakSet<object>} */
const lanSockets = new WeakSet()
/** @type {WeakMap<object, string | null>} LAN stream -> the peer's address, as it opened */
const lanRemotes = new WeakMap()

/**
 * What a LAN connection's transport can report, for connectionStats in
 * ./swarm.js: the kind of the peer's address and the bytes on the wire.
 * TCP keeps no counters like UDX's, so the rest is null. Safe after the
 * connection has closed.
 * @param {any} socket
 * @returns {{ remoteAddress: string | null, bytesSent: number, bytesReceived: number } | null}
 */
function lanTransportOf (socket) {
  if (!isLan(socket)) return null
  const tcp = socket.rawStream
  return {
    remoteAddress: lanRemotes.get(socket) ?? null,
    bytesSent: tcp && typeof tcp.bytesWritten === 'number' ? tcp.bytesWritten : 0,
    bytesReceived: tcp && typeof tcp.bytesRead === 'number' ? tcp.bytesRead : 0
  }
}

/**
 * Whether `socket` came over the LAN path (a connection this module made).
 * @param {any} socket
 */
function isLan (socket) {
  return Boolean(socket && lanSockets.has(socket))
}

/**
 * @typedef {{
 *   interfaces?: LanInterface[],
 *   port?: number,
 *   group?: string,
 *   maxDials?: number,
 *   maxOpenDials?: number,
 *   announceInterval?: number
 * }} LanOptions
 */

/**
 * The receiver's side: a TCP listener on each interface's own address
 * (never on every address, so nothing is offered on a public interface),
 * an ANNOUNCE to the group every ANNOUNCE_INTERVAL_MS, and one unicast
 * ANNOUNCE in answer to each QUERY with our tag, at most once per
 * QUERY_ANSWER_INTERVAL_MS per source address.
 *
 * Resolves once the first ANNOUNCE is out, on at least one interface.
 * Rejects if there is no usable interface, or nothing could be opened:
 * the caller treats that as the LAN path being down, not as the drop
 * failing (LAN-DISCOVERY.md section 3, "Neither path can end the other").
 *
 * @param {{
 *   keyPair: { publicKey: Buffer, secretKey: Buffer },
 *   nameplate: string,
 *   onConnection: (socket: any, peerInfo: { publicKey: Buffer, lan: true }) => void
 * } & LanOptions} opts
 * @returns {Promise<{ stopBeacons: () => void, close: () => void, destroyAll: () => void }>}
 *   `close` stops discovery and listening and leaves open connections
 *   alone, the paired one included; `destroyAll` closes those too, for
 *   when the drop's swarm is destroyed.
 */
async function startLanReceiver ({ keyPair, nameplate, onConnection, interfaces = lanInterfaces(), port = LAN_PORT, group = LAN_GROUP, announceInterval = ANNOUNCE_INTERVAL_MS }) {
  if (interfaces.length === 0) throw new Error('no local network interface to use')
  const tag = lanTag(nameplate)
  /** @type {{ iface: LanInterface, server: import('node:net').Server, sock: import('node:dgram').Socket, announce: Buffer }[]} */
  const legs = []
  let inbound = 0
  let closed = false
  /** @type {import('node:dgram').Socket | null} */
  let groupSock = null
  /** @type {NodeJS.Timeout | null} */
  let beaconTimer = null
  /** @type {Map<string, number>} */
  const answered = new Map()
  /** @type {Set<any>} */
  const live = new Set()
  const destroyAll = () => {
    close()
    for (const stream of live) stream.destroy()
  }

  const close = () => {
    if (closed) return
    closed = true
    if (beaconTimer) clearInterval(beaconTimer)
    closeQuietly(groupSock)
    for (const leg of legs) {
      closeQuietly(leg.sock)
      try { leg.server.close() } catch {}
    }
  }

  for (const iface of interfaces) {
    try {
      const server = net.createServer((tcp) => {
        tcp.on('error', () => {})
        if (closed || inbound >= MAX_LAN_INBOUND) {
          tcp.destroy()
          return
        }
        inbound++
        secure(false, tcp, keyPair, (stream) => {
          if (closed && !stream.destroyed) {
            // Closed while this one's Noise session was opening: no one is
            // listening for it any more.
            stream.destroy()
            return
          }
          onConnection(stream, { publicKey: Buffer.from(stream.remotePublicKey), lan: true })
        }, () => { inbound-- }, live)
      })
      await new Promise((resolve, reject) => {
        server.once('error', reject)
        server.listen(0, iface.address, () => { server.removeListener('error', reject); resolve(undefined) })
      })
      unref(server)
      const address = server.address()
      const tcpPort = address && typeof address === 'object' ? address.port : 0
      let sock
      try {
        sock = await openInterfaceSocket(iface)
      } catch (err) {
        server.close()
        throw err
      }
      legs.push({ iface, server, sock, announce: encodeAnnounce(tag, tcpPort) })
    } catch {
      // This interface is unusable (gone, or refused); the others may not be.
    }
  }
  if (legs.length === 0) {
    close()
    throw new Error('could not listen on any local network interface')
  }

  try {
    groupSock = await openGroupSocket({ port, group, interfaces: legs.map((l) => l.iface) })
  } catch (err) {
    close()
    throw err
  }
  groupSock.on('error', () => {})
  groupSock.on('message', (msg, rinfo) => {
    if (closed) return
    const beacon = parseBeacon(msg)
    if (!beacon || beacon.type !== 'query' || !beacon.tag.equals(tag)) return
    const leg = legs.find((l) => onSubnet(rinfo.address, l.iface))
    if (!leg) return
    const now = Date.now()
    const last = answered.get(rinfo.address)
    if (last !== undefined && now - last < QUERY_ANSWER_INTERVAL_MS) return
    // Bounded: a flood of forged sources must not grow this without end.
    if (answered.size >= 1024) answered.clear()
    answered.set(rinfo.address, now)
    leg.sock.send(leg.announce, rinfo.port, rinfo.address, () => {})
  })

  /** @returns {Promise<boolean>} whether any interface sent it */
  const beaconOnce = () => Promise.all(legs.map((leg) => new Promise((resolve) => {
    leg.sock.send(leg.announce, port, group, (err) => resolve(!err))
  }))).then((sent) => sent.some(Boolean))

  if (!(await beaconOnce())) {
    close()
    throw new Error('could not send the LAN beacon on any interface')
  }
  beaconTimer = unref(setInterval(() => { if (!closed) beaconOnce() }, announceInterval))

  return {
    // Pairing stops the periodic beacon. The listener and the answers to
    // QUERY stay until close(), so a late sender is still told the drop
    // is taken (LAN-DISCOVERY.md section 3).
    stopBeacons: () => { if (beaconTimer) clearInterval(beaconTimer); beaconTimer = null },
    close,
    destroyAll
  }
}

/**
 * The sender's side: one QUERY on each interface at the start, then every
 * ANNOUNCE with our tag is a candidate endpoint, dialed under the caps in
 * the module comment. `onDialsCapped` hears, once, the first beacon
 * ignored because MAX_LAN_DIALS are spent.
 *
 * Rejects as startLanReceiver does, and the caller treats it the same way.
 *
 * @param {{
 *   keyPair: { publicKey: Buffer, secretKey: Buffer },
 *   nameplate: string,
 *   onConnection: (socket: any, peerInfo: { publicKey: Buffer, lan: true }) => void,
 *   onDialsCapped?: (dials: number) => void
 * } & LanOptions} opts
 * @returns {Promise<{ close: () => void, destroyAll: () => void, dials: () => number }>}
 *   `close` and `destroyAll` as for startLanReceiver.
 */
async function startLanSender ({ keyPair, nameplate, onConnection, onDialsCapped, interfaces = lanInterfaces(), port = LAN_PORT, group = LAN_GROUP, maxDials = MAX_LAN_DIALS, maxOpenDials = MAX_OPEN_LAN_DIALS }) {
  if (interfaces.length === 0) throw new Error('no local network interface to use')
  const tag = lanTag(nameplate)
  const query = encodeQuery(tag)
  /** @type {{ iface: LanInterface, sock: import('node:dgram').Socket }[]} */
  const legs = []
  let closed = false
  let dials = 0
  let open = 0
  let cappedSaid = false
  /** @type {Set<string>} endpoints with a dial under way */
  const busy = new Set()
  /** @type {import('node:dgram').Socket | null} */
  let groupSock = null
  /** @type {Set<any>} */
  const live = new Set()

  const close = () => {
    if (closed) return
    closed = true
    closeQuietly(groupSock)
    for (const leg of legs) closeQuietly(leg.sock)
  }
  const destroyAll = () => {
    close()
    for (const stream of live) stream.destroy()
  }

  /** @param {Buffer} msg @param {import('node:dgram').RemoteInfo} rinfo */
  const onMessage = (msg, rinfo) => {
    if (closed) return
    // Only the beacon's source, and only on our own subnet (beaconEndpoint).
    const target = beaconEndpoint(msg, rinfo, tag, legs.map((l) => l.iface))
    if (!target) return
    if (dials >= maxDials) {
      if (!cappedSaid) {
        cappedSaid = true
        if (onDialsCapped) onDialsCapped(dials)
      }
      return
    }
    const endpoint = `${target.address}:${target.port}`
    // At the open-dial cap, or already dialing this one: the next beacon,
    // a second from now, is the retry.
    if (open >= maxOpenDials || busy.has(endpoint)) return
    dials++
    open++
    busy.add(endpoint)
    const tcp = net.connect({ host: target.address, port: target.port, localAddress: target.iface.address })
    tcp.on('error', () => {})
    secure(true, tcp, keyPair, (stream) => {
      if (closed && !stream.destroyed) {
        stream.destroy()
        return
      }
      onConnection(stream, { publicKey: Buffer.from(stream.remotePublicKey), lan: true })
    }, () => {
      open--
      busy.delete(endpoint)
    }, live)
  }

  for (const iface of interfaces) {
    try {
      const sock = await openInterfaceSocket(iface)
      // Answers to our QUERY come back unicast, to this socket.
      sock.on('message', onMessage)
      sock.on('error', () => {})
      legs.push({ iface, sock })
    } catch {}
  }
  if (legs.length === 0) {
    close()
    throw new Error('could not open a socket on any local network interface')
  }
  try {
    groupSock = await openGroupSocket({ port, group, interfaces: legs.map((l) => l.iface) })
  } catch (err) {
    close()
    throw err
  }
  groupSock.on('error', () => {})
  groupSock.on('message', onMessage)

  for (const leg of legs) leg.sock.send(query, port, group, () => {})

  return { close, destroyAll, dials: () => dials }
}

module.exports = {
  LAN_GROUP,
  LAN_PORT,
  LAN_TAG_LABEL,
  MAX_LAN_DIALS,
  MAX_OPEN_LAN_DIALS,
  ANNOUNCE_LENGTH,
  QUERY_LENGTH,
  lanTag,
  encodeAnnounce,
  encodeQuery,
  parseBeacon,
  lanInterfaces,
  onSubnet,
  beaconEndpoint,
  isLan,
  lanTransportOf,
  startLanReceiver,
  startLanSender
}
