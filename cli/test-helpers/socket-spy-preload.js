'use strict'

// Preloaded into a CLI by lan-cli.test.js (`node --require`), to show
// LAN-DISCOVERY.md gate 4's second half: with --no-lan, the process opens
// no LAN socket at all. Records every TCP listen and every UDP bind or
// multicast join the process makes through Node's own net and dgram, one
// JSON line each, to ADHAL_TEST_SOCKET_LOG.
//
// LAN discovery is the only part of a drop that uses either module: the
// DHT runs on udx-native, which binds its own sockets below Node. So with
// --no-lan the log must be empty, and with LAN on it must not be, which
// the test checks as its control.

const fs = require('node:fs')
const net = require('node:net')
const dgram = require('node:dgram')

const log = process.env.ADHAL_TEST_SOCKET_LOG

/** @param {object} entry */
function record (entry) {
  if (log) fs.appendFileSync(log, JSON.stringify({ pid: process.pid, ...entry }) + '\n')
}

const listen = net.Server.prototype.listen
net.Server.prototype.listen = function (/** @type {any[]} */ ...args) {
  record({ call: 'listen', args: args.filter((a) => typeof a !== 'function') })
  return listen.apply(this, /** @type {any} */ (args))
}

const bind = dgram.Socket.prototype.bind
dgram.Socket.prototype.bind = function (/** @type {any[]} */ ...args) {
  record({ call: 'bind', args: args.filter((a) => typeof a !== 'function') })
  return bind.apply(this, /** @type {any} */ (args))
}

const addMembership = dgram.Socket.prototype.addMembership
dgram.Socket.prototype.addMembership = function (/** @type {string} */ group, /** @type {string} */ iface) {
  record({ call: 'addMembership', args: [group, iface] })
  return addMembership.call(this, group, iface)
}
