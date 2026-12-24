'use strict'

const os = require('node:os')
const path = require('node:path')

/**
 * A path from the command line, with a leading `~` made the home folder on
 * Windows. macOS and Linux shells do that before a program starts, but
 * PowerShell can pass `~` on as it is, and cmd always does, so a file
 * received into `~/Downloads` landed in a new folder named `~`.
 *
 * Windows only: elsewhere the shell has had its say, and a `~` that is
 * still here was quoted, so it names a file. On Windows, `.\~` still does.
 * `~name` is left alone, as another user's home is not looked up.
 *
 * @param {string} arg
 * @param {{ platform?: string, home?: string }} [o] for tests
 * @returns {string}
 */
function expandHome (arg, { platform = process.platform, home = os.homedir() } = {}) {
  if (platform !== 'win32' || !/^~(?:[\\/]|$)/.test(arg)) return arg
  return path.win32.join(home, arg.slice(1))
}

module.exports = { expandHome }
