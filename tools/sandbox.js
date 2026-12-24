'use strict'

// A copy of the workspace to plant bugs in.
//
// Two things here break the code on purpose: the conformance harness's
// planted-bug test (conformance/test/planted.test.js), which shows that
// each check the harness makes can fail, and the mutation runner
// (tools/mutate.js). Neither may touch the working tree. A break planted
// in place and undone with `git checkout` also discards whatever else was
// uncommitted in that file, which has happened here once, so a break goes
// into a copy, and a file is restored from the working tree's own,
// untouched version rather than from git.
//
// THE COPY. The workspace packages are copied as they are on disk,
// uncommitted changes included. Under pnpm their node_modules hold links,
// and those are made again rather than copied: a link to a copied package
// points at the copy, so cli/node_modules/@ad-hal/engine is the copy's
// engine/ and a mutant in the copy's engine/src is what the copy's tests
// load; a link to anything else points at the original. Copying a link as
// it is would do that only where it is relative, and a Windows junction is
// always absolute. The root node_modules, where the third-party packages
// live, is linked rather than copied: it is most of the size, and nothing
// here mutates it.
//
// JUNCTIONS, because Windows refuses a symlink to an ordinary user without
// Developer Mode (EPERM on the first laptop this ran on) and lets anyone
// make a junction. Elsewhere Node ignores the type and makes a symlink.

const fs = require('node:fs')
const os = require('node:os')
const path = require('node:path')

const REPO = path.resolve(__dirname, '..')

/**
 * @param {{ packages?: string[] }} [o] the top-level directories to copy.
 *   tools/ is not a package, but cli/test/cli-trials.test.js loads
 *   tools/cli-trials.js, so the CLI's suite cannot pass without it.
 */
function makeSandbox ({ packages = ['engine', 'cli', 'conformance', 'tools'] } = {}) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'adhal-sandbox-'))
  const repo = fs.realpathSync(REPO)
  /** @type {string[]} links made in the copy */
  const links = []
  /** @param {string} target @param {string} rel */
  const link = (target, rel) => {
    fs.symlinkSync(target, path.join(root, rel), 'junction')
    links.push(path.join(root, rel))
  }

  /** @type {string[]} links met while copying, relative to the repository */
  const met = []
  for (const pkg of packages) {
    fs.cpSync(path.join(repo, pkg), path.join(root, pkg), {
      recursive: true,
      filter: (src) => {
        if (!fs.lstatSync(src).isSymbolicLink()) return true
        met.push(path.relative(repo, src))
        return false
      }
    })
  }
  for (const rel of met) {
    const target = fs.realpathSync(path.join(repo, rel))
    const inRepo = path.relative(repo, target)
    link(packages.includes(inRepo.split(path.sep)[0]) ? path.join(root, inRepo) : target, rel)
  }
  // The root files the suite reads: dependency-pins.test.js checks the
  // lockfile, so a copy without it fails before any mutant is planted.
  for (const file of ['package.json', 'pnpm-workspace.yaml', 'pnpm-lock.yaml']) fs.copyFileSync(path.join(REPO, file), path.join(root, file))
  link(path.join(repo, 'node_modules'), 'node_modules')

  return {
    root,
    /** @param {string} rel a path relative to the repository root */
    path: (rel) => path.join(root, rel),
    /** @param {string} rel */
    read: (rel) => fs.readFileSync(path.join(root, rel), 'utf8'),
    /** @param {string} rel @param {string} text */
    write: (rel, text) => fs.writeFileSync(path.join(root, rel), text),
    /** Puts back the working tree's version of `rel`. @param {string} rel */
    restore: (rel) => fs.copyFileSync(path.join(REPO, rel), path.join(root, rel)),
    // The links first, so that the recursive delete has none to follow into
    // the working tree.
    dispose: () => {
      for (const l of links) fs.unlinkSync(l)
      fs.rmSync(root, { recursive: true, force: true })
    }
  }
}

module.exports = { makeSandbox, REPO }
