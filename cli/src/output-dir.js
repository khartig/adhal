'use strict'

const fs = require('node:fs')

/**
 * Creates the output directory unless it is there already.
 *
 * A recursive mkdir is meant to succeed on a directory that exists, but on
 * Windows it fails with EPERM for the root of a drive, so receiving
 * straight onto a USB stick (`D:\`) was refused. So after a failure the
 * path is looked at: a directory there is all that was wanted. Anything
 * else is the mkdir's own error.
 *
 * @param {string} dir
 */
async function ensureOutputDir (dir) {
  try {
    await fs.promises.mkdir(dir, { recursive: true })
  } catch (err) {
    const stat = await fs.promises.stat(dir).catch(() => null)
    if (!stat || !stat.isDirectory()) throw err
  }
}

module.exports = { ensureOutputDir }
