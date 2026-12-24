'use strict'

const test = require('node:test')
const assert = require('node:assert/strict')

const { expandHome } = require('../src/home-path')

const windows = { platform: 'win32', home: 'C:\\Users\\Kim Lee' }

test('on Windows, a leading ~ is the home folder, with either slash', () => {
  assert.equal(expandHome('~', windows), 'C:\\Users\\Kim Lee')
  assert.equal(expandHome('~/Downloads', windows), 'C:\\Users\\Kim Lee\\Downloads')
  assert.equal(expandHome('~\\Downloads\\a b.pdf', windows), 'C:\\Users\\Kim Lee\\Downloads\\a b.pdf')
})

test('on Windows, any other ~ is part of a name', () => {
  for (const arg of ['.\\~', '~kim\\x', '~$report.docx', 'a~', 'C:\\PROGRA~1', 'x\\~\\y', '-', '']) {
    assert.equal(expandHome(arg, windows), arg)
  }
})

test('elsewhere nothing changes: the shell has expanded ~ already, or it was quoted', () => {
  for (const platform of ['darwin', 'linux']) {
    for (const arg of ['~', '~/Downloads']) assert.equal(expandHome(arg, { platform, home: '/home/kim' }), arg)
  }
})
