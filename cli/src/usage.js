'use strict'

// Every CLI's --help text, and the notices more than one of them prints.
// One file, for the reason env.js and report.js are one file each: four
// copies of a usage string drift, and the one that drifts is the one that
// is wrong about a security property.

// Q-09. Printed by both swarm CLIs when they start, and in their --help.
// ad-hal hides the file, not the people: the peer learns your address when
// it connects, and so do the DHT nodes that store and serve the topic's
// announce records. Saying so up front is cheaper than anyone assuming
// otherwise.
const NOT_ANONYMOUS = 'not anonymous: your IP address is visible to the peer, and to the DHT nodes near this drop\'s topic'
// With LAN discovery on (the default; docs/LAN-DISCOVERY.md), and what it
// adds: THREAT-MODEL.md section 9.1.
const NOT_ANONYMOUS_LAN = 'not anonymous: your IP address is visible to the peer, to the DHT nodes near this drop\'s topic, ' +
  'and, with your MAC address, to everyone on your local network (--no-lan to stop that)'
/** @param {boolean} lan */
const notAnonymous = (lan) => lan ? NOT_ANONYMOUS_LAN : NOT_ANONYMOUS

// The receiver only: the sender dials it over the LAN, and Windows Firewall
// asks once whether Node.js may accept that. Refused, it blocks Node.js
// from then on without asking again, and drops to this machine go over the
// DHT with nothing said (measured: docs/trials/20261223). Nothing here can
// see which answer was given, so this is said on every Windows receive.
const WINDOWS_FIREWALL = 'if Windows asks about Node.js, allow it on private networks. ' +
  'If it is blocked, this computer cannot receive over the local network, only over the internet'
/** @param {boolean} lan @param {string} [platform] @returns {string | null} */
const windowsFirewallNote = (lan, platform = process.platform) => lan && platform === 'win32' ? WINDOWS_FIREWALL : null

// The first time LAN discovery cannot start: the drop goes on over the DHT.
/** @param {Error} err */
const lanUnavailableNote = (err) => `LAN discovery could not start (${err.message}); looking for the peer over the DHT only`
// Once, when the sender has made all the LAN dials it may (MAX_LAN_DIALS
// in engine/src/lan.js): beacons from here on are ignored.
/** @param {number} dials */
const lanDialsCappedNote = (dials) => `dialed ${dials} local network addresses without pairing, the most a drop dials; ` +
  'more beacons for this code are being ignored, which a forger on the network could cause. Still looking over the DHT'
// Said once a drop pairs over the local network.
const PAIRED_ON_LAN = 'over the local network'

// Printed by both swarm CLIs the first time hyperdht refuses a hole punch
// because both NATs are randomized (HOLEPUNCH_REFUSED in
// engine/src/swarm.js). "A peer", not "the peer": anyone who finds the
// topic can be the one refused, so the drop keeps waiting, and says why
// it may never connect.
const DOUBLE_RANDOMIZED_NAT = 'a peer was found, but hyperdht will not hole-punch to it: this side\'s NAT and the peer\'s are both randomized, ' +
  'which a VPN at both ends usually causes. Two randomized NATs cannot connect directly. ' +
  'Still waiting, in case another peer can connect; to connect to this one, pass --relay=<key> at either end, or turn the VPN off at one end'

// The same, when this side has a relay to fall back on: Hyperswarm retries
// that peer through it (relayOnlyAfterFailedPunch in engine/src/swarm.js).
const DOUBLE_RANDOMIZED_NAT_RELAYING = 'a peer was found, but hyperdht will not hole-punch to it: this side\'s NAT and the peer\'s are both randomized, ' +
  'which a VPN at both ends usually causes. Trying the relay given with --relay instead'

// Printed by both swarm CLIs the first time a hole punch to a peer fails
// for any other reason (onHolepunchFailed in engine/src/swarm.js). Not the
// end of the drop: a later punch can work, and the peer that failed need
// not be the intended one.
const HOLEPUNCH_FAILED = 'a peer was found, but the hole punch to it failed. Still trying; ' +
  'if it keeps failing, this path cannot connect directly, and a relay can connect it: run the drop again with --relay=<key> at either end'

// The same, when this side has a relay to fall back on.
const HOLEPUNCH_FAILED_RELAYING = 'a peer was found, but the hole punch to it failed. Trying the relay given with --relay instead'

// Printed by both swarm CLIs, once, when this side stops offering its relay
// because the drop reached its cap on relay dials (relayOnlyAfterFailedPunch
// in engine/src/swarm.js, THREAT-MODEL.md section 8, gate 5).
/** @param {number} count */
const relayCapReachedNote = (count) => `the relay given with --relay was tried ${count} times without a connection that lasted, ` +
  'the most one drop tries. Still waiting for a direct connection, or one through a relay the peer names; ' +
  'if neither comes, check that the relay is running and reachable from both sides'

// Printed by both swarm CLIs when the paired connection goes through a
// relay, whichever side chose it (isRelayed in engine/src/swarm.js). Q-09's
// notice, for the relay: what its operator learns, and what it does not.
const RELAYED = 'this connection goes through a relay. Its operator sees both sides\' IP addresses and when and how much was sent, ' +
  'not the file: the drop stays end-to-end encrypted. hyperdht moves to a direct path if a hole punch succeeds later'

// Printed by both swarm CLIs the first time --refuse-peer-relay refuses
// a relay a peer named (onPeerRelayRefused in engine/src/swarm.js). "A
// peer", as above: it was refused before it proved the code.
const PEER_RELAY_REFUSED = 'a peer asked to connect through a relay it chose, and --refuse-peer-relay refused it. ' +
  'Still waiting for a direct connection; if one is not possible, this drop will not connect. Run without --refuse-peer-relay to allow it'

// Q-13. The loopback pair is a harness for tests and demos, and nothing
// about it is meant for a real drop: it listens on 127.0.0.1 only.
const TEST_ONLY = 'TEST-ONLY: the loopback harness, over 127.0.0.1. For a real drop use ad-hal-send / ad-hal-receive.'

const USAGE = {
  'swarm-receive': `Adhal receive: wait for a file from someone who has the drop code.

Usage: ad-hal-receive [--new] [outputDir]      generate a code and show it (the default)
       ad-hal-receive - [outputDir]            read a code from stdin, or type it at the prompt
       ad-hal-receive <code> [outputDir] --code-on-argv
       ad-hal-receive [-] --stdout | tar x     write the file to stdout instead

With one argument and no --new, the argument is the code, not the directory.

Options:
  --yes                   accept the offer without being asked. A risky file
                          name is still warned about.
  --stdout                write the file to stdout, and everything else to
                          stderr. The bytes are verified only if this exits 0:
                          check it (set -o pipefail). No resume.
  --json                  report the drop as JSON lines, on stdout, or on
                          stderr with --stdout. Never asks: without --yes, the
                          offer is declined. See docs/CLI-CONTRACT.md.
  --replace               overwrite an existing file of the same name
  --relay=<key>           if a hole punch to the peer fails, connect through
                          this relay, named by its public key (64 hex or 52
                          z-base-32 characters). Never used when a direct
                          connection works. Its operator sees both IP addresses.
  --refuse-peer-relay     never connect through a relay the peer names. By
                          default hyperdht follows one if the peer asks, which
                          shows your IP address to that relay's operator.
  --no-lan                do not look for the peer on the local network. By
                          default a drop is also announced there, with no
                          DHT needed, and everyone on that network can see
                          it waiting and from which address.
  --code-stdin            the same as passing - as the code
  --code-on-argv          allow a code as an argument. It is then in your shell
                          history and visible to \`ps\` for as long as the drop runs.
  --insecure-opaque-code  accept a code that is not drop-code words. This
                          removes the protection the code's secret half gives.
  --verbose               also print the DHT topic
  --help                  show this text

Each offer is shown with its name, size and SHA-256, and you are asked
before anything is written. With no terminal to ask on and no --yes, the
offer is declined.

Note: ${NOT_ANONYMOUS}.`,

  'swarm-send': `Adhal send: send a file to the receiver showing a drop code.

Usage: ad-hal-send - <file>                    read the code from stdin, or type it at the prompt
       ad-hal-send <code> <file> --code-on-argv
       ad-hal-send <code> - [--name=<name>] --code-on-argv
                                               stream stdin as the file. stdin cannot
                                               also carry the code, so it goes on argv.

Options:
  --code-stdin            the same as passing - as the code
  --code-on-argv          allow a code as an argument. It is then in your shell
                          history and visible to \`ps\` for as long as the drop runs.
  --name=<name>           what a stream is offered as (default "stdin")
  --relay=<key>           if a hole punch to the peer fails, connect through
                          this relay, named by its public key (64 hex or 52
                          z-base-32 characters). Never used when a direct
                          connection works. Its operator sees both IP addresses.
  --refuse-peer-relay     never connect through a relay the peer names. By
                          default hyperdht follows one if the peer asks, which
                          shows your IP address to that relay's operator.
  --no-lan                do not look for the peer on the local network. By
                          default a drop is also announced there, with no
                          DHT needed, and everyone on that network can see
                          it waiting and from which address.
  --json                  report the drop as JSON lines on stdout, in place of
                          these lines. See docs/CLI-CONTRACT.md.
  --insecure-opaque-code  accept a code that is not drop-code words. This
                          removes the protection the code's secret half gives.
  --verbose               also print the DHT topic
  --help                  show this text

Note: ${NOT_ANONYMOUS}.`,

  receive: `receive.js: ${TEST_ONLY}

Usage: receive.js <port> [outputDir] [--yes]
  port 0 asks the OS for a free port. The bound port and a fresh drop code
  are printed for send.js.

Options:
  --yes   accept the offer without being asked
  --help  show this text`,

  send: `send.js: ${TEST_ONLY}

Usage: send.js <port> - <file|->              read the code from stdin
       send.js <port> <code> <file|-> --code-on-argv
  A file of - streams stdin, offered as "stdin".

Options:
  --code-on-argv  allow a code as an argument (shell history, \`ps\`)
  --help          show this text`
}

/**
 * @param {keyof typeof USAGE} cli
 * @returns {string}
 */
function usage (cli) {
  return USAGE[cli]
}

module.exports = { usage, NOT_ANONYMOUS, NOT_ANONYMOUS_LAN, notAnonymous, windowsFirewallNote, lanUnavailableNote, lanDialsCappedNote, PAIRED_ON_LAN, DOUBLE_RANDOMIZED_NAT, DOUBLE_RANDOMIZED_NAT_RELAYING, HOLEPUNCH_FAILED, HOLEPUNCH_FAILED_RELAYING, RELAYED, PEER_RELAY_REFUSED, relayCapReachedNote, TEST_ONLY }
