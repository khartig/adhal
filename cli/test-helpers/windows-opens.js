'use strict'

// The engine's receiver as it runs on Windows, on any platform.
//
// Windows has no O_NOFOLLOW, and the engine takes a different path to open
// a partial where the constant is missing. The constant is read-only and
// cannot be mocked, so this loads a second copy of transfer.js whose `fs`
// lacks it. Everything else about that `fs` is the real one, `fs.promises`
// included, so a mock of `fs.promises` reaches both copies. On Windows the
// second copy behaves as the first does.

const fs = require('node:fs')
const Module = require('node:module')

const file = require.resolve('../../engine/src/transfer.js')
const { O_NOFOLLOW, ...constants } = fs.constants
const withoutNoFollow = Object.create(fs, { constants: { value: constants } })

const loader = /** @type {any} */ (Module)
const realLoad = loader._load
const cached = require.cache[file]
delete require.cache[file]
loader._load = function (/** @type {string} */ request, /** @type {any} */ parent, /** @type {any[]} */ ...rest) {
  if (request === 'fs' && parent && parent.filename === file) return withoutNoFollow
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

module.exports = { receiveFileAsOnWindows: /** @type {typeof import('@ad-hal/engine').receiveFile} */ (transfer.receiveFile) }
