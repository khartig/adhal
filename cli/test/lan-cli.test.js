'use strict'

// LAN discovery through the CLIs: a drop with no DHT, gate 4 (`--no-lan`
// means no packet), and the ADHAL_LAN override the tests run under
// (cli/src/env.js). The engine's gates are in lan.test.js.

const test = require('node:test')
const assert = require('node:assert/strict')
const dgram = require('node:dgram')
const path = require('node:path')
const os = require('node:os')
const fs = require('node:fs')
const crypto = require('node:crypto')
const { spawn } = require('node:child_process')
const { lanTag, parseBeacon, splitCode, generateCode, LAN_GROUP } = require('@ad-hal/engine')
const { parseLanOverride, lanOption } = require('../src/env')
const { NOT_ANONYMOUS_LAN, NOT_ANONYMOUS, windowsFirewallNote } = require('../src/usage')
const { slow } = require('../test-helpers/tiers')

const REPO_ROOT = path.resolve(__dirname, '..', '..')
const RECEIVE = path.join(REPO_ROOT, 'cli', 'src', 'swarm-receive.js')
const SEND = path.join(REPO_ROOT, 'cli', 'src', 'swarm-send.js')
const NO_DHT = '[{"host":"127.0.0.1","port":9}]'
const SOCKET_SPY = path.join(__dirname, '..', 'test-helpers', 'socket-spy-preload.js')

let nextPort = 30000 + Math.floor(Math.random() * 2000)

test('ADHAL_LAN: unset is the default, "off" is --no-lan, and loopback:<port> is loopback only', () => {
  assert.equal(parseLanOverride(undefined), undefined)
  assert.equal(parseLanOverride(''), undefined)
  assert.equal(parseLanOverride('off'), false)
  assert.deepEqual(parseLanOverride('loopback:4000'), { interfaces: [{ name: 'lo', address: '127.0.0.1', netmask: '255.0.0.0' }], port: 4000 })
  for (const bad of ['on', 'OFF', 'loopback', 'loopback:0', 'loopback:65536', 'loopback:12ab', 'eth0:4000', ' off']) {
    assert.throws(() => parseLanOverride(bad), /ADHAL_LAN must be/, bad)
  }
  // The value is not echoed back.
  assert.throws(() => parseLanOverride('secret-looking-value'), (err) => !/** @type {Error} */ (err).message.includes('secret-looking-value'))
})

test('--no-lan wins over ADHAL_LAN, and ADHAL_LAN over the default', () => {
  assert.equal(lanOption([], undefined), true)
  assert.equal(lanOption(['--no-lan'], undefined), false)
  assert.equal(lanOption(['--no-lan'], 'loopback:4000'), false)
  assert.equal(lanOption([], 'off'), false)
  assert.deepEqual(lanOption([], 'loopback:4000'), parseLanOverride('loopback:4000'))
})

test('the Windows Firewall note is for Windows, with LAN discovery on', () => {
  assert.match(windowsFirewallNote(true, 'win32') || '', /allow it on private networks/)
  assert.equal(windowsFirewallNote(false, 'win32'), null)
  assert.equal(windowsFirewallNote(true, 'darwin'), null)
  assert.equal(windowsFirewallNote(true, 'linux'), null)
})

test('the receiver gives the Windows Firewall note on Windows, as a line and as a warning, and not with --no-lan', slow, async (t) => {
  const { out } = await workdir(t)
  // Only the note is told it is on Windows. Changing process.platform would
  // also change which native modules the child loads.
  const preload = path.join(out, '..', 'as-windows.js')
  await fs.promises.writeFile(preload, `const u = require(${JSON.stringify(path.join(REPO_ROOT, 'cli', 'src', 'usage.js'))})
const note = u.windowsFirewallNote
u.windowsFirewallNote = (lan) => note(lan, 'win32')
`)
  const text = windowsFirewallNote(true, 'win32')
  /** @param {string[]} args */
  const run = async (args) => {
    const env = { ...process.env, ADHAL_BOOTSTRAP: NO_DHT, ADHAL_LAN: `loopback:${nextPort++}`, ADHAL_JOIN_TIMEOUT: '1000' }
    const child = spawn(process.execPath, ['--require', preload, RECEIVE, ...args, '--new', out], { env })
    t.after(() => child.kill())
    let output = ''
    child.stdout.on('data', (d) => { output += d })
    child.stderr.on('data', (d) => { output += d })
    await new Promise((resolve) => child.on('close', resolve))
    return output
  }
  const [human, json, noLan] = await Promise.all([run([]), run(['--json']), run(['--no-lan'])])
  assert.ok(human.includes(`[swarm-receive] note: ${text}`), human)
  assert.ok(human.indexOf(String(text)) < human.indexOf('announced'), 'said before the LAN sockets open')
  const warnings = json.split('\n').filter((l) => l.startsWith('{')).map((l) => JSON.parse(l)).filter((e) => e.kind === 'windows-firewall')
  assert.deepEqual(warnings.map((w) => w.message), [text])
  assert.match(noLan, /not anonymous/, 'the control: it got as far as its notes')
  assert.ok(!noLan.includes(String(text)), noLan)
})

/**
 * Spawns a CLI with --json and resolves each event as it comes.
 * @param {string} script @param {string[]} args @param {NodeJS.ProcessEnv} env @param {string} [stdin]
 * @param {string[]} [preload] node arguments before the script, such as --require
 * @param {string} [cwd]
 */
function cli (script, args, env, stdin, preload = [], cwd = undefined) {
  const child = spawn(process.execPath, [...preload, script, '--json', ...args], { env, cwd })
  /** @type {any[]} */
  const events = []
  /** @type {Array<(e: any) => boolean>} */
  const waiters = []
  /** @type {Array<(e: any) => void>} */
  const resolvers = []
  let buf = ''
  child.stdout.on('data', (d) => {
    buf += d
    let i
    while ((i = buf.indexOf('\n')) >= 0) {
      const line = buf.slice(0, i)
      buf = buf.slice(i + 1)
      const e = JSON.parse(line)
      events.push(e)
      for (let k = waiters.length - 1; k >= 0; k--) {
        if (waiters[k](e)) { resolvers[k](e); waiters.splice(k, 1); resolvers.splice(k, 1) }
      }
    }
  })
  child.stderr.resume()
  if (stdin !== undefined) child.stdin.end(stdin)
  const exited = new Promise((resolve) => child.on('exit', resolve))
  return {
    child,
    events,
    exited,
    /** @param {(e: any) => boolean} match @returns {Promise<any>} */
    waitFor: (match) => {
      const found = events.find(match)
      if (found) return Promise.resolve(found)
      return new Promise((resolve) => { waiters.push(match); resolvers.push(resolve) })
    }
  }
}

/** @param {any} t */
async function workdir (t) {
  const dir = await fs.promises.mkdtemp(path.join(os.tmpdir(), 'adhal-lan-cli-'))
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }))
  const src = path.join(dir, 'source.bin')
  const body = crypto.randomBytes(512 * 1024)
  await fs.promises.writeFile(src, body)
  const out = path.join(dir, 'rx')
  await fs.promises.mkdir(out)
  return { src, out, sha256: crypto.createHash('sha256').update(body).digest('hex') }
}

test('a drop through the CLIs with no DHT pairs over the LAN and says so', slow, async (t) => {
  const { src, out, sha256 } = await workdir(t)
  const env = { ...process.env, ADHAL_BOOTSTRAP: NO_DHT, ADHAL_LAN: `loopback:${nextPort++}`, ADHAL_JOIN_TIMEOUT: '20000' }
  const rx = cli(RECEIVE, ['--yes', '--new', out], env)
  t.after(() => rx.child.kill())
  const announced = await rx.waitFor((e) => e.event === 'announced')
  assert.equal(announced.path, 'lan')
  assert.ok(announced.ms < 2000, `the code is ready in ${announced.ms} ms`)
  const { code } = await rx.waitFor((e) => e.event === 'code')
  const tx = cli(SEND, ['-', src], env, `${code}\n`)
  t.after(() => tx.child.kill())
  const [rxExit, txExit] = await Promise.all([rx.exited, tx.exited])
  assert.equal(rxExit, 0)
  assert.equal(txExit, 0)
  for (const side of [rx, tx]) {
    const start = side.events.find((e) => e.event === 'start')
    assert.equal(start.lan, true)
    const warning = side.events.find((e) => e.event === 'warning' && e.kind === 'not-anonymous')
    assert.equal(warning.message, NOT_ANONYMOUS_LAN)
    const paired = side.events.find((e) => e.event === 'paired')
    assert.equal(paired.lan, true)
  }
  // Unmocked: the receiver only, and on Windows only.
  const firewall = (/** @type {any} */ side) => side.events.some((/** @type {any} */ e) => e.kind === 'windows-firewall')
  assert.equal(firewall(rx), process.platform === 'win32')
  assert.equal(firewall(tx), false)
  const done = tx.events.find((e) => e.event === 'done')
  assert.equal(done.sha256, sha256)
  assert.equal(done.connection.lan, true)
  assert.equal(done.connection.remoteKind, 'loopback')
  assert.equal(crypto.createHash('sha256').update(fs.readFileSync(path.join(out, 'source.bin'))).digest('hex'), sha256)
})

test('~ in a path is the home folder on Windows, and a plain name elsewhere, through both CLIs', slow, async (t) => {
  // spawn passes ~ on as PowerShell can: no shell expands it here.
  const { src, out, sha256 } = await workdir(t)
  const cwd = path.join(out, '..', 'cwd')
  const home = path.join(out, '..', 'home')
  const expected = process.platform === 'win32' ? home : path.join(cwd, '~')
  await fs.promises.mkdir(cwd)
  await fs.promises.mkdir(home)
  await fs.promises.mkdir(expected, { recursive: true })
  await fs.promises.copyFile(src, path.join(expected, 'source.bin'))
  const env = { ...process.env, HOME: home, USERPROFILE: home, ADHAL_BOOTSTRAP: NO_DHT, ADHAL_LAN: `loopback:${nextPort++}`, ADHAL_JOIN_TIMEOUT: '20000' }
  const rx = cli(RECEIVE, ['--yes', '--new', '~/rx'], env, undefined, [], cwd)
  t.after(() => rx.child.kill())
  const { code } = await rx.waitFor((e) => e.event === 'code')
  const tx = cli(SEND, ['-', '~/source.bin'], env, `${code}\n`, [], cwd)
  t.after(() => tx.child.kill())
  assert.deepEqual(await Promise.all([rx.exited, tx.exited]), [0, 0], JSON.stringify([rx.events.at(-1), tx.events.at(-1)]))
  const received = fs.readFileSync(path.join(expected, 'rx', 'source.bin'))
  assert.equal(crypto.createHash('sha256').update(received).digest('hex'), sha256)
  assert.deepEqual(fs.readdirSync(cwd), process.platform === 'win32' ? [] : ['~'], 'no folder named ~ on Windows')
})

/**
 * Every datagram on the group at `port`, from every interface this machine
 * has, loopback included.
 * @param {any} t @param {number} port
 * @returns {Promise<Buffer[]>}
 */
function captureEverywhere (t, port) {
  return new Promise((resolve) => {
    /** @type {Buffer[]} */
    const seen = []
    const sock = dgram.createSocket({ type: 'udp4', reuseAddr: true })
    sock.on('message', (m) => seen.push(Buffer.from(m)))
    sock.on('error', () => {})
    sock.bind(port, () => {
      for (const addrs of Object.values(os.networkInterfaces())) {
        for (const a of addrs || []) {
          if (a.family !== 'IPv4') continue
          try { sock.addMembership(LAN_GROUP, a.address) } catch {}
        }
      }
      resolve(seen)
    })
    t.after(() => sock.close())
  })
}

/** @param {string} file @returns {any[]} */
const readLog = (file) => fs.existsSync(file) ? fs.readFileSync(file, 'utf8').split('\n').filter(Boolean).map((l) => JSON.parse(l)) : []

test('gate 4: with --no-lan, neither CLI sends a packet to the group or opens a LAN socket, even with ADHAL_LAN set', slow, async (t) => {
  const port = nextPort++
  const seen = await captureEverywhere(t, port)
  const { out } = await workdir(t)
  const sockets = path.join(out, '..', 'sockets.jsonl')
  const env = { ...process.env, ADHAL_BOOTSTRAP: NO_DHT, ADHAL_LAN: `loopback:${port}`, ADHAL_JOIN_TIMEOUT: '3000', ADHAL_TEST_SOCKET_LOG: sockets }
  // The code on stdin for both: with no DHT and no LAN, the receiver
  // never announces, so it never shows a code of its own.
  const code = generateCode()
  const rx = cli(RECEIVE, ['--yes', '--no-lan', '-', out], env, `${code}\n`, ['--require', SOCKET_SPY])
  // A sender too: it would QUERY.
  const tx = cli(SEND, ['--no-lan', '-', __filename], env, `${code}\n`, ['--require', SOCKET_SPY])
  await Promise.all([rx.exited, tx.exited])
  assert.deepEqual(readLog(sockets), [], 'no TCP listener, no UDP socket, no group joined')
  for (const side of [rx, tx]) {
    assert.equal(side.events.find((e) => e.event === 'start').lan, false)
    assert.equal(side.events.find((e) => e.event === 'warning' && e.kind === 'not-anonymous').message, NOT_ANONYMOUS)
    assert.equal(side.events.find((e) => e.event === 'failed').code, 'ERR_NO_PEER')
  }
  assert.equal(rx.events.some((e) => e.event === 'announced'), false, 'no LAN announce, and the DHT was never reached')
  assert.deepEqual(seen, [], `${seen.length} datagrams on the group`)
})

test('gate 4: and the same drop without --no-lan does send them (the control)', slow, async (t) => {
  const port = nextPort++
  const seen = await captureEverywhere(t, port)
  const { out } = await workdir(t)
  const sockets = path.join(out, '..', 'sockets.jsonl')
  const env = { ...process.env, ADHAL_BOOTSTRAP: NO_DHT, ADHAL_LAN: `loopback:${port}`, ADHAL_JOIN_TIMEOUT: '3000', ADHAL_TEST_SOCKET_LOG: sockets }
  const rx = cli(RECEIVE, ['--yes', '--new', out], env, undefined, ['--require', SOCKET_SPY])
  const { code } = await rx.waitFor((e) => e.event === 'code')
  await rx.exited
  const calls = readLog(sockets).map((e) => e.call)
  assert.ok(calls.includes('listen') && calls.includes('bind') && calls.includes('addMembership'), `the spy sees LAN sockets when LAN is on (${calls.join(', ')})`)
  const tag = lanTag(splitCode(code).nameplate)
  assert.ok(seen.length > 0, 'the receiver beaconed')
  for (const d of seen) assert.deepEqual(parseBeacon(d)?.tag, tag)
})
