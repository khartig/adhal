'use strict'

// Loaded into a spawned CLI with `node --require`: makes its stdout look
// like a terminal, and does one thing the moment the progress bar is first
// drawn, while the cursor still sits at the end of the bar.
// ADHAL_TEST_AT_BAR says what:
//
//   ctrl-c      presses Ctrl-C. Emitted on `process` rather than sent from
//               outside, so it always lands with the bar up, and lands the
//               same way on Windows, where child.kill('SIGINT') is
//               TerminateProcess (./interrupt.js). What it skips is the
//               operating system's delivery, which cancel.test.js covers.
//   drop-taken  tells the CLI that another peer has the code, through the
//               onDropTaken it gave the engine. A real second peer would
//               have to arrive during the transfer, which is a race.
//
// A preload, not an option in the CLIs, for the reason
// fail-punch-preload.js gives.

const crypto = require('node:crypto')
/** @type {any} */
const engine = require('@ad-hal/engine')

const action = process.env.ADHAL_TEST_AT_BAR
/** @type {((info: { publicKey: Buffer }) => void) | null} */
let onDropTaken = null

// The CLIs take these off the exports as they load, which is after this.
for (const name of ['acceptOnce', 'connectOnce']) {
  const real = engine[name]
  engine[name] = (/** @type {any} */ swarm, /** @type {any} */ topic, /** @type {any} */ options) => {
    onDropTaken = options.onDropTaken
    return real(swarm, topic, options)
  }
}

const write = process.stdout.write
let done = false

Object.defineProperty(process.stdout, 'isTTY', { value: true })
process.stdout.write = /** @type {any} */ (function (/** @type {any[]} */ ...args) {
  const ok = Reflect.apply(write, process.stdout, args)
  if (!done && String(args[0]).startsWith('\r\x1b[2K')) {
    done = true
    if (action === 'ctrl-c') process.emit('SIGINT')
    else if (action === 'drop-taken' && onDropTaken) onDropTaken({ publicKey: crypto.randomBytes(32) })
    else throw new Error(`at-bar-preload.js cannot do ${action}`)
  }
  return ok
})
