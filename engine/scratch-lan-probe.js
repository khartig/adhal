'use strict'

// Diagnostic: can THIS machine and another one on the same network find
// and reach each other by LAN discovery, with no DHT? The check to run on
// both machines before a LAN trial (docs/LAN-DISCOVERY.md section 7).
//
//   node engine/scratch-lan-probe.js [--seconds=20 | --seconds 20] [--show-addresses]
//
// Start it on both machines within a few seconds of each other. Each one
// beacons and dials exactly as a drop does, through engine/src/lan.js,
// under a fixed probe nameplate, so the two find each other and no real
// drop does. It sends no drop data and runs no PAKE: a connection that
// opens its Noise session is the whole test. It reports:
//
//   - which interfaces LAN discovery chose (lanInterfaces)
//   - whether this machine heard its own beacon, which says multicast
//     loops back on that interface, and nothing about the network
//   - whether it reached the OTHER machine as the dialer (it heard their
//     beacon, and their listener took its TCP connection), and as the
//     listener (they heard ours, and our listener took theirs)
//
// What each failure most likely means is printed with it. Addresses are
// shown only with --show-addresses, as in the trial harnesses, since
// output gets pasted into trial records.

const os = require('node:os')
const HyperDHT = require('hyperdht')
const { startLanReceiver, startLanSender, lanInterfaces } = require('./src/lan')
const { addressKind } = require('./src/swarm')

// Not drop-code words, so no real drop can share its tag.
const PROBE_NAMEPLATE = 'adhal-lan-probe'

const USAGE = 'usage: node engine/scratch-lan-probe.js [--seconds=20 | --seconds 20] [--show-addresses]'
/** @param {string} message */
function usageError (message) {
  console.error(`scratch-lan-probe: ${message}`)
  console.error(USAGE)
  process.exit(2)
}

// Every argument is one this probe knows, or it stops: an ignored typo
// would run a probe other than the one asked for, and its output gets
// pasted into trial records. (2026-12-20: `--seconds 5` was ignored, and
// the probe ran its default 20 s.)
const argv = process.argv.slice(2)
let seconds = 20
let showAddresses = false
for (let i = 0; i < argv.length; i++) {
  const arg = argv[i]
  if (arg === '--show-addresses') {
    showAddresses = true
  } else if (arg === '--seconds' || arg.startsWith('--seconds=')) {
    const value = arg === '--seconds' ? argv[++i] : arg.slice('--seconds='.length)
    if (value === undefined) usageError('--seconds needs a number of seconds')
    seconds = Number(value)
    if (!/^\d+$/.test(value) || seconds < 1) usageError(`--seconds must be a whole number of seconds, 1 or more, not '${value}'`)
  } else if (arg === '-h' || arg === '--help') {
    console.log(USAGE)
    process.exit(0)
  } else {
    usageError(`unknown argument: '${arg}'`)
  }
}

const started = Date.now()
const at = () => `+${((Date.now() - started) / 1000).toFixed(1)}s`
const show = (/** @type {string | null | undefined} */ address) => showAddresses ? `${address}` : `a ${addressKind(address) ?? 'unknown'} address`

async function main () {
  const keyPair = HyperDHT.keyPair()
  const interfaces = lanInterfaces()
  console.log(`${at()} host ${os.platform()} ${os.release()}, node ${process.version}`)
  if (interfaces.length === 0) {
    console.log(`${at()} no interface LAN discovery would use: none is up with a private or link-local IPv4 address and a name that is not a tunnel's.`)
    console.log('        Is this machine on the network? A VPN tunnel alone is skipped on purpose (LAN-DISCOVERY.md section 8).')
    process.exitCode = 1
    return
  }
  for (const i of interfaces) console.log(`${at()} interface ${i.name}: ${show(i.address)}, netmask ${i.netmask}`)

  let heardSelf = false
  /** @type {Map<string, Set<string>>} other machines by key -> how we reached them */
  const others = new Map()
  /** @param {'dialer' | 'listener'} as */
  const onConnection = (as) => (/** @type {any} */ stream, /** @type {{ publicKey: Buffer }} */ peerInfo) => {
    const remote = stream.rawStream && stream.rawStream.remoteAddress
    if (peerInfo.publicKey.equals(keyPair.publicKey)) {
      if (!heardSelf) console.log(`${at()} heard and reached itself (${as}): multicast loops back here. Says nothing about the network`)
      heardSelf = true
    } else {
      const id = peerInfo.publicKey.toString('hex').slice(0, 12)
      const ways = others.get(id) || new Set()
      if (!ways.has(as)) console.log(`${at()} REACHED another machine (${id}...) at ${show(remote)}, as the ${as}: its Noise session opened`)
      ways.add(as)
      others.set(id, ways)
    }
    stream.on('error', () => {})
    setTimeout(() => stream.destroy(), 200)
  }

  /** @type {any} */
  let receiver = null
  /** @type {any} */
  let sender = null
  try {
    receiver = await startLanReceiver({ keyPair, nameplate: PROBE_NAMEPLATE, onConnection: onConnection('listener') })
    console.log(`${at()} beaconing, and listening for connections`)
  } catch (err) {
    console.log(`${at()} could not beacon or listen: ${/** @type {Error} */ (err).message}`)
    console.log('        On macOS, check that the terminal app is allowed under System Settings > Privacy & Security > Local Network.')
  }
  try {
    sender = await startLanSender({ keyPair, nameplate: PROBE_NAMEPLATE, onConnection: onConnection('dialer'), maxDials: 1000 })
    console.log(`${at()} listening for beacons, and dialing what it hears`)
  } catch (err) {
    console.log(`${at()} could not listen for beacons: ${/** @type {Error} */ (err).message}`)
  }

  await new Promise((resolve) => setTimeout(resolve, seconds * 1000))
  if (receiver) receiver.destroyAll()
  if (sender) sender.destroyAll()

  console.log(`\n${at()} === RESULT ===`)
  console.log(`heard itself: ${heardSelf ? 'yes' : 'no'}${heardSelf ? '' : ' (not a failure: some interfaces do not loop multicast back)'}`)
  if (others.size === 0) {
    console.log('reached another machine: NO')
    console.log('  Was the probe running on the other machine at the same time, on the same network?')
    console.log('  If both say NO: multicast is not crossing the network. Guest or "client isolation" Wi-Fi drops it, and so')
    console.log('    do some access points with multicast filtering. Or a firewall on either machine drops UDP port 16708.')
    console.log('  On macOS: allow the terminal app under Local Network, and if asked, let node accept incoming connections.')
    console.log('  On Linux: allow UDP 16708 in and TCP in on the ephemeral range (for example, check `sudo ufw status`).')
    process.exitCode = 1
    return
  }
  for (const [id, ways] of others) {
    const both = ways.has('dialer') && ways.has('listener')
    console.log(`reached ${id}...: as ${[...ways].join(' and ')}${both ? ', both ways: ready for a LAN trial' : ''}`)
    if (!ways.has('dialer')) console.log('  Not as the dialer: we never heard its beacon, or its listener refused us. Check ITS firewall for inbound TCP, and that its beacon leaves it.')
    if (!ways.has('listener')) console.log('  Not as the listener: it never reached our listener. Check THIS machine\'s firewall for inbound TCP, and that our beacon leaves here.')
    if (!both) process.exitCode = 1
  }
}

main().catch((err) => {
  console.error(err)
  process.exitCode = 1
})
