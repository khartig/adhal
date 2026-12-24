'use strict'

const test = require('node:test')
const assert = require('node:assert/strict')
const fs = require('node:fs')
const os = require('node:os')
const path = require('node:path')

const { ensureOutputDir } = require('../src/output-dir')

async function tmpDir (/** @type {any} */ t) {
  const dir = await fs.promises.mkdtemp(path.join(os.tmpdir(), 'adhal-output-dir-'))
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }))
  return dir
}

test('the root of a drive is an output directory', async () => {
  // On Windows this is the real failure: mkdir('D:\\', { recursive: true })
  // is EPERM though the drive is there. Found receiving onto a USB stick.
  await ensureOutputDir(path.parse(os.tmpdir()).root)
})

test('a directory that is there is accepted though mkdir says EPERM, as Windows does for a drive root', async (t) => {
  const dir = await tmpDir(t)
  t.mock.method(fs.promises, 'mkdir', async () => { throw Object.assign(new Error('EPERM'), { code: 'EPERM' }) })
  await ensureOutputDir(dir)
  await assert.rejects(ensureOutputDir(path.join(dir, 'missing')), { code: 'EPERM' }, 'one that is not there is still refused')
})

test('a missing directory is created with its parents, and a file in the way is refused', async (t) => {
  const dir = await tmpDir(t)
  const nested = path.join(dir, 'a', 'b')
  await ensureOutputDir(nested)
  assert.equal(fs.statSync(nested).isDirectory(), true)
  const file = path.join(dir, 'file')
  fs.writeFileSync(file, 'x')
  await assert.rejects(ensureOutputDir(file), { code: 'EEXIST' })
})
