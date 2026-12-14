'use strict'

// Whether this machine lets a test plant a symlink or a hard link, by
// trying it rather than by asking which OS this is.
//
// THE SKIPS THIS REPLACES WERE ASSUMPTIONS, and the tests they skipped are
// the security ones: a planted `.part` link must never be followed or
// appended to. They were skipped on every Windows machine on the grounds
// that "symlinks need privileges" and "hard-link semantics differ". The
// first is true only without Developer Mode or an elevated token -- and
// the CI runner has one, as hardening.test.js, which plants a symlink with
// no skip at all, shows by passing there. The second was never true of
// NTFS, where hard links need no privilege, and `publish()` already
// relies on `fs.link` on Windows. A skip on platform name hid the one
// place the link checks are least proven.
//
// Synchronous, because node:test reads `skip` when the test is declared.

const fs = require('node:fs')
const os = require('node:os')
const path = require('node:path')

/** @type {Record<'symlink' | 'hardlink', string | false> | null} */
let measured = null

function measure () {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'adhal-links-'))
  try {
    const target = path.join(dir, 'target')
    fs.writeFileSync(target, 'x')
    /** @param {() => void} make */
    const attempt = (make) => {
      try {
        make()
        return false
      } catch (err) {
        return /** @type {NodeJS.ErrnoException} */ (err).code || String(err)
      }
    }
    const symlink = attempt(() => fs.symlinkSync(target, path.join(dir, 'symlink'), 'file'))
    const hardlink = attempt(() => fs.linkSync(target, path.join(dir, 'hardlink')))
    return {
      symlink: symlink && `this machine refused to create a symlink (${symlink}); on Windows that needs Developer Mode or an elevated shell`,
      hardlink: hardlink && `this machine refused to create a hard link (${hardlink}) in ${os.tmpdir()}`
    }
  } finally {
    fs.rmSync(dir, { recursive: true, force: true })
  }
}

/**
 * For node:test's `skip`: false when the link can be made here, otherwise
 * the measured reason it cannot.
 * @param {'symlink' | 'hardlink'} kind
 * @returns {string | false}
 */
function cannotLink (kind) {
  measured ??= measure()
  return measured[kind]
}

module.exports = { cannotLink }
