'use strict'

// The engine's file code as it runs under Bare, on Node.
//
// Bare is not a dependency of this repository, so what CI can check is the
// code the engine uses there (`bareRuntime` in engine/src/runtime.js) over
// Node's own files. It loads a second copy of transfer.js with that runtime
// in place of Node's, and gives it file handles without what bare-fs lacks,
// so a call that slipped past runtime.js fails here instead of under Bare.
//
// What this cannot show is that Bare itself behaves as runtime.js says.
// That was run under real Bare on 2026-12-28 (docs/ARCHITECTURE.md, "Under
// Bare").

const fs = require('node:fs')
const Module = require('node:module')

const file = require.resolve('../../engine/src/transfer.js')
const { bareRuntime } = require('../../engine/src/runtime.js')

const { O_NOFOLLOW, ...constants } = fs.constants

/** @param {fs.promises.FileHandle} handle */
function bareHandle (handle) {
  const stream = (/** @type {any} */ options) => { throw new Error(`a FileHandle stream is not safe under Bare: ${JSON.stringify(options)}`) }
  return new Proxy(handle, {
    get (target, key) {
      if (key === 'createReadStream' || key === 'createWriteStream') return stream
      if (key === 'stat') return () => target.stat()
      const value = /** @type {any} */ (target)[key]
      return typeof value === 'function' ? value.bind(target) : value
    }
  })
}

const promises = Object.create(fs.promises, {
  open: { value: async (/** @type {any[]} */ ...args) => bareHandle(await /** @type {any} */ (fs.promises.open)(...args)) }
})
const bareFs = Object.create(fs, { constants: { value: constants }, promises: { value: promises } })
const runtime = bareRuntime(process.platform, process.arch)

const loader = /** @type {any} */ (Module)
const realLoad = loader._load
const cached = require.cache[file]
delete require.cache[file]
loader._load = function (/** @type {string} */ request, /** @type {any} */ parent, /** @type {any[]} */ ...rest) {
  if (parent && parent.filename === file) {
    if (request === 'fs') return bareFs
    if (request === './runtime') return { runtime }
  }
  return realLoad.call(this, request, parent, ...rest)
}
/** @type {any} */
let transfer
try {
  transfer = require(file)
} finally {
  loader._load = realLoad
  if (cached) require.cache[file] = cached
  else delete require.cache[file]
}

/** @type {Pick<typeof import('@ad-hal/engine'), 'sendFile' | 'sendStream' | 'receiveFile'>} */
const engine = { sendFile: transfer.sendFile, sendStream: transfer.sendStream, receiveFile: transfer.receiveFile }

module.exports = { ...engine, runtime }
