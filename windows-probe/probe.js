// Runs adhal's engine under Bare on this machine and reports what works.
require('bare-node-runtime/global')

const engine = require('@ad-hal/engine', { with: { imports: 'bare-node-runtime/imports' } })
const createTestnet = require('hyperdht/testnet', { with: { imports: 'bare-node-runtime/imports' } })
const fs = require('bare-fs')
const path = require('bare-path')
const os = require('bare-os')
const crypto = require('bare-crypto')

// Both are made by this run, and removed at its end, so no other run or
// person can have a folder of the same name.
const id = crypto.randomBytes(6).toString('hex')
const root = path.join(os.tmpdir(), `adhal-probe-${id}`)
const outDir = path.join(process.argv[2] || root, `adhal-probe-out-${id}`)
const results = []

/** @param {'PASS' | 'FAIL' | 'NOT EXERCISED'} result */
function report (name, result, detail = '') {
  results.push(result)
  console.log(`${result}  ${name}${detail ? `  (${detail})` : ''}`)
}

// npm copies the engine, and a later `npm install` does not copy it again.
function checkEngineIsCurrent () {
  const ours = path.join(__dirname, '..', 'engine', 'src')
  const installed = path.join(__dirname, 'node_modules', '@ad-hal', 'engine', 'src')
  const read = (dir) => fs.readdirSync(dir).sort().map((name) => name + '\n' + fs.readFileSync(path.join(dir, name), 'utf8')).join('\n')
  if (read(ours) !== read(installed)) {
    throw new Error('the installed engine is not the one in ../engine. Delete node_modules and run npm install again.')
  }
}

function fileIds () {
  const dir = path.join(outDir, 'ids')
  fs.mkdirSync(dir)
  const total = 500
  let bigints = true
  let large = 0
  let exact = 0
  for (let i = 0; i < total; i++) {
    const file = path.join(dir, String(i))
    fs.writeFileSync(file, 'x')
    // A bare-fs without bigint support ignores the option and returns Numbers.
    const { ino, dev } = fs.lstatSync(file, { bigint: true })
    if (typeof ino !== 'bigint' || typeof dev !== 'bigint') bigints = false
    const ids = [ino, dev].filter((id) => Number(id) > Number.MAX_SAFE_INTEGER)
    if (ids.length > 0) large++
    // The type alone proves nothing: an id rounded to a Number and then made
    // a bigint is still wrong. One a Number cannot hold was never rounded.
    if (ids.some((id) => typeof id === 'bigint' && BigInt(Number(id)) !== id)) exact++
  }
  fs.rmSync(dir, { recursive: true, force: true })
  console.log(`bare-fs gives bigint file ids: ${bigints ? 'yes' : 'no'}`)

  const name = 'file ids can be compared'
  const found = `${large} of ${total} new files have ids too large for a Number`
  if (large === 0) report(name, 'NOT EXERCISED', `${found}, so this disk cannot show whether large ones are exact`)
  else if (!bigints) report(name, 'FAIL', `${found}, and they are rounded`)
  else if (exact > 0) report(name, 'PASS', `${found}, and ${exact} of those hold digits a Number would lose`)
  // Just past 2^53, one exact id in two happens to fit a Number, so a few
  // that all fit say nothing. Twenty that do are not chance.
  else if (large < 20) report(name, 'NOT EXERCISED', `${found}, too few to tell whether they were rounded`)
  else report(name, 'FAIL', `${found}, and every one looks rounded`)
}

async function drop (label, { lan, resume = false }) {
  const testnet = await createTestnet(3)
  // Nothing listens on this port, so a LAN drop can pair only over the LAN.
  const bootstrap = lan ? [{ host: '127.0.0.1', port: 9 }] : testnet.bootstrap
  const source = path.join(root, `${label}.bin`)
  const body = crypto.randomBytes(8 * 1024 * 1024)
  fs.writeFileSync(source, body)
  // What an interrupted transfer leaves behind: the first half, as <name>.part.
  if (resume) fs.writeFileSync(path.join(outDir, `${label}.bin.part`), body.subarray(0, body.length / 2))

  const { code, topic, nameplate, secret } = engine.resolveCode(engine.generateCode())
  const a = engine.createSwarm({ bootstrap })
  const b = engine.createSwarm({ bootstrap })
  let announced
  const ready = new Promise((resolve) => { announced = resolve })
  let lanError = null

  try {
    const accepting = engine.acceptOnce(a, topic, { nameplate, secret, lan, onAnnounced: announced, onLanUnavailable: (e) => { lanError = e } })
    accepting.catch(() => {})
    await Promise.race([ready, accepting])
    const [rx, tx] = await Promise.all([
      accepting,
      engine.connectOnce(b, topic, { nameplate, secret, lan, onLanUnavailable: (e) => { lanError = e } })
    ])
    const onLan = engine.isLan(tx.socket)
    const [, received] = await Promise.all([
      engine.sendFile(tx.socket, source, { sendKey: tx.sendKey, receiveKey: tx.receiveKey, pending: tx.pending, caps: tx.caps }),
      engine.receiveFile(rx.socket, outDir, { sendKey: rx.sendKey, receiveKey: rx.receiveKey, pending: rx.pending, caps: rx.caps })
    ])
    const same = Buffer.compare(fs.readFileSync(received.path), body) === 0
    const resumed = !resume || received.resumedFrom > 0
    report(`${label} drop`, same && resumed && onLan === lan ? 'PASS' : 'FAIL', `${same ? 'bytes match' : 'bytes differ'}, resumed from ${received.resumedFrom}, ${onLan ? 'over LAN' : 'over DHT'}${lanError ? `, LAN unavailable: ${lanError.message}` : ''}`)
    tx.socket.destroy()
    rx.socket.destroy()
  } catch (err) {
    report(`${label} drop`, 'FAIL', `${err.code || ''} ${err.message}${lanError ? `; LAN unavailable: ${lanError.message}` : ''}`)
  } finally {
    await engine.destroySwarm(a)
    await engine.destroySwarm(b)
    await testnet.destroy()
  }
}

async function main () {
  checkEngineIsCurrent()
  console.log(`bare ${Bare.version} on ${Bare.platform}-${Bare.arch}; writing under ${outDir}`)
  // Not recursive: a mistyped folder is an error, not a new folder. And only
  // what was made here is removed.
  const made = []
  try {
    for (const dir of [root, outDir]) {
      fs.mkdirSync(dir)
      made.push(dir)
    }
    fileIds()
    await drop('DHT', { lan: false })
    await drop('LAN', { lan: true })
    await drop('resumed', { lan: false, resume: true })
  } finally {
    for (const dir of made.reverse()) fs.rmSync(dir, { recursive: true, force: true })
  }
}

main().catch((err) => report('the probe', 'FAIL', err.message)).then(() => {
  const count = (result) => results.filter((r) => r === result).length
  const skipped = count('NOT EXERCISED')
  console.log(`${count('PASS')} passed, ${count('FAIL')} failed${skipped ? `, ${skipped} not exercised` : ''}`)
  Bare.exit(count('FAIL') ? 1 : 0)
})
