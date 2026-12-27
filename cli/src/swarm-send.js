#!/usr/bin/env node
'use strict'

// The Hyperswarm work sender half, and the `ad-hal-send` bin. Usage: see
// --help, in ./usage.js. The code comes from stdin (`-`), or from argv only
// with --code-on-argv (./read-code.js).
//
// A filePath of '-' streams stdin instead (PROTOCOL.md section 4.3), so
// `tar c dir | swarm-send.js <code> - --name=dir.tar --code-on-argv` works: the receiver
// is offered a file of unknown length and verifies it against the digest
// that arrives when stdin ends. --name is what it is offered under
// (default "stdin"), since a pipe has no name of its own.
//
// The code may be five words (the drop code) in any casing or separator
// style, or the QR payload pasted verbatim -- 'ADHAL2:ACID-ACORN-...' --
// since that decodes to the same thing a scanner would hand a UI. See
// engine/src/resolve-code.js for how that is distinguished from an opaque secret.
//
// See swarm-receive.js for the ADHAL_BOOTSTRAP override.
//
// --json replaces the human lines with the event stream in ./events.js, on
// stdout: docs/CLI-CONTRACT.md section 3.

const { createSwarm, destroySwarm, onPeerRelayRefused, onRelayCapReached, isRelayed, connectionStats, isLan, connectOnce, sendFile, sendStream, resolveCode, displayName } = require('@ad-hal/engine')

const { createProgressReporter } = require('./progress')
const { installCancelHandler } = require('./signals')
const { describeError, relayCutNote, isCancellation } = require('./report')
const { expandHome } = require('./home-path')
const { readCode } = require('./read-code')
const { parseBootstrap, lanOption } = require('./env')
const { createEventStream, peerId, connectionField, version } = require('./events')
const { usage, notAnonymous, lanUnavailableNote, lanDialsCappedNote, PAIRED_ON_LAN, DOUBLE_RANDOMIZED_NAT, DOUBLE_RANDOMIZED_NAT_RELAYING, HOLEPUNCH_FAILED, HOLEPUNCH_FAILED_RELAYING, RELAYED, PEER_RELAY_REFUSED, relayCapReachedNote } = require('./usage')
const { relayFlag } = require('./relay-flag')


// See swarm-receive.js for why the public-DHT default is this generous.
function joinTimeout () {
  const raw = process.env.ADHAL_JOIN_TIMEOUT
  if (!raw) return 120000
  const parsed = Number(raw)
  if (!Number.isFinite(parsed) || parsed < 0) {
    throw new TypeError(`ADHAL_JOIN_TIMEOUT must be a non-negative number, got ${raw}`)
  }
  return parsed
}

// ADHAL_REFRESH_INTERVAL overrides how often we re-run our own DHT
// announce/lookup, in ms (0 disables it, leaving Hyperswarm's internal
// 10-minute schedule). See engine/src/swarm.js REFRESH_INTERVAL: the 4s
// default is validated only for two peers on one machine, and on a
// cross-ISP path a continuous re-announce is a suspect for churning
// holepunch relay state.
function refreshInterval () {
  const raw = process.env.ADHAL_REFRESH_INTERVAL
  if (raw === undefined) return undefined
  const parsed = Number(raw)
  if (!Number.isFinite(parsed) || parsed < 0) {
    throw new TypeError(`ADHAL_REFRESH_INTERVAL must be a non-negative number, got ${raw}`)
  }
  return parsed
}

async function main () {
  const argv = process.argv.slice(2)
  // `--insecure-opaque-code` opts in to non-word codes; see resolveCode. Pulled
  // out before the positionals so it can appear anywhere.
  const allowOpaque = argv.includes('--insecure-opaque-code')
  // Prints the topic hex; see the "joining topic" line.
  const verbose = argv.includes('--verbose')
  // Accepts a code as an argument; see ./read-code.js.
  const allowArgv = argv.includes('--code-on-argv')
  const refusePeerRelay = argv.includes('--refuse-peer-relay')
  const positional = argv.filter((a) => !a.startsWith('--') || a === '--code-stdin')
  const [codeArg, filePathArg] = positional
  const nameFlag = argv.find((a) => a.startsWith('--name='))
  const streamName = nameFlag ? nameFlag.slice('--name='.length) : 'stdin'

  if (argv.includes('--help')) {
    console.log(usage('swarm-send'))
    return
  }

  // The human lines, or nothing: with --json the events are the output.
  const events = argv.includes('--json') ? createEventStream({ role: 'send' }) : null
  const progress = events
    ? { onProgress: events.onProgress, close: events.flushProgress, log: () => {} }
    : createProgressReporter({ label: 'swarm-send' })
  // Through progress.log, so that a line printed while the bar is up, such
  // as a second peer having the code, gets a line of its own (./progress.js).
  const say = progress.log
  /** @type {Array<{ kind: string, message: string }>} warnings raised before `start` */
  const held = []
  const sayError = events ? () => {} : (/** @type {string} */ line) => { process.stderr.write(`${line}\n`) }
  /**
   * A failure before the drop began; see swarm-receive.js.
   * @param {string} code
   * @param {string} message
   */
  const refuse = (code, message) => {
    if (events) events.failed({ code }, message)
    else sayError(`[swarm-send] ${message}`)
    process.exitCode = 1
  }

  if (!codeArg || !filePathArg) {
    if (events) refuse('ERR_USAGE', 'a code and a file are both needed')
    else console.error(usage('swarm-send'))
    process.exitCode = 1
    return
  }
  const streaming = filePathArg === '-'
  // One stdin, two possible uses. Reading the code line first would take
  // it out of the data, and the receiver would verify a stream that
  // silently began at the second line.
  if (streaming && codeArg === '-') {
    refuse('ERR_USAGE', 'stdin can carry the code or the data, not both: when streaming, pass the code as an argument, with --code-on-argv')
    return
  }
  // Typing a file into the terminal by hand is never what was meant, and
  // the transfer would sit waiting for an EOF nobody knows to send.
  if (streaming && process.stdin.isTTY) {
    refuse('ERR_USAGE', 'refusing to stream from a terminal: pipe the data in, e.g. tar c dir | ad-hal-send <code> - --code-on-argv')
    return
  }

  let timeout, refresh
  try {
    timeout = joinTimeout()
    refresh = refreshInterval()
  } catch (err) {
    refuse('ERR_USAGE', err.message)
    return
  }

  let codeInput
  try {
    codeInput = await readCode({
      argvCode: codeArg,
      label: 'swarm-send',
      allowArgv,
      // Held, not emitted: the code is read before `start`, which the
      // contract puts first (CLI-CONTRACT.md section 3.2).
      warn: events
        ? (line) => { held.push({ kind: 'code-on-argv', message: line.replace(/^\[swarm-send\] note: /, '') }) }
        : undefined
    })
  } catch (err) {
    refuse('ERR_CODE_INVALID', err.message)
    return
  }

  // A mistyped word is reported here, before any network work, rather than
  // surfacing 120 seconds later as a peer-discovery timeout.
  let topic, code, nameplate, secret
  try {
    ({ topic, code, nameplate, secret } = resolveCode(codeInput, { allowOpaque: allowOpaque || undefined }))
  } catch (err) {
    refuse('ERR_CODE_INVALID', err.message)
    return
  }
  // Echo only the NAMEPLATE when the input needed normalizing, so a code
  // pasted as a QR payload or with odd separators visibly resolved to the
  // same rendezvous the other device is showing.
  //
  // THE SECRET IS NOT PRINTED, and that is the whole point of this line
  // having been rewritten. It used to echo the full canonical code, which
  // meant the three secret words went to stdout on exactly the inputs
  // ./read-code.js exists to protect: a pasted QR payload and a code
  // pasted out of a chat client both differ from canonical form, so
  // `swarm-send - file` -- the mode whose entire purpose is that the
  // secret never lands anywhere persistent -- wrote it into scrollback,
  // tmux and script logs, and CI output. A sender has no reason to
  // display the code at all: it is not showing it to anybody.
  if (code !== codeInput) say(`[swarm-send] code resolved to nameplate ${nameplate} (secret not shown)`)

  let bootstrap, relayThrough, lan
  try {
    bootstrap = parseBootstrap()
    relayThrough = relayFlag(argv)
    // On unless --no-lan or ADHAL_LAN=off (./env.js).
    lan = lanOption(argv)
  } catch (err) {
    refuse('ERR_USAGE', err.message)
    return
  }

  const swarm = createSwarm({ bootstrap, refusePeerRelay, relayThrough })
  // --refuse-peer-relay: never pair through a relay the peer names
  // (refusePeerRelays in engine/src/swarm.js). Said once, like the
  // refused punch: if the punch cannot connect either, this drop will not.
  onPeerRelayRefused(swarm, (refused) => {
    if (refused !== 1) return
    if (events) events.emit('warning', { kind: 'peer-relay-refused', message: PEER_RELAY_REFUSED })
    say(`[swarm-send] note: ${PEER_RELAY_REFUSED}`)
  })
  // Once, when the drop stops offering its relay: past MAX_RELAY_ATTEMPTS
  // the relay is not dialed again (THREAT-MODEL.md section 8, gate 5).
  onRelayCapReached(swarm, (count) => {
    const message = relayCapReachedNote(count)
    if (events) events.emit('warning', { kind: 'relay-attempts-capped', message, relayAttempts: count })
    say(`[swarm-send] note: ${message}`)
  })
  const cancel = installCancelHandler({ label: 'swarm-send', log: say })
  /** @type {Error | null} */
  let socketError = null
  // The paired connection, for its transport counters on the final event;
  // see swarm-receive.js.
  /** @type {any} */
  let connection = null
  if (events) {
    events.emit('start', { version, time: new Date().toISOString(), joinTimeout: timeout, refreshInterval: refresh ?? 4000, stream: streaming, relay: relayThrough !== null, refusePeerRelay, lan: lan !== false })
    events.emit('warning', { kind: 'not-anonymous', message: notAnonymous(lan !== false) })
    for (const warning of held) events.emit('warning', warning)
  }
  // See swarm-receive.js: the topic hex only on request (Q-17).
  say(`[swarm-send] joining topic${verbose ? ` ${topic.toString('hex')}` : ''} (refresh=${refresh ?? 4000}ms, timeout=${timeout}ms)`)
  // Q-09; see swarm-receive.js.
  say(`[swarm-send] note: ${notAnonymous(lan !== false)}`)

  try {
    // Set once connectOnce resolves; see swarm-receive.js.
    let paired = false
    const { socket, peerInfo, pending, sendKey, receiveKey, caps } = await connectOnce(swarm, topic, {
      // Proves the peer knows the drop secret before we transmit a byte of
      // the file to it. The topic alone is public once the receiver
      // announces -- it commits to the nameplate, which is a rendezvous
      // label and not a secret -- so without this we would hand the file to
      // whoever answered first. See engine/src/handshake.js.
      nameplate,
      secret,
      timeout,
      refreshInterval: refresh,
      // Ctrl-C while still looking for a peer. This is the likeliest
      // moment for someone to give up -- it is the part of a drop that
      // can sit for two minutes with nothing to show -- and until the failure-reporting work
      // there was no way to cancel it.
      signal: cancel.signal,
      // LAN discovery, in parallel with the DHT (docs/LAN-DISCOVERY.md).
      lan,
      onLanUnavailable: (err) => {
        const message = lanUnavailableNote(err)
        if (events) events.emit('warning', { kind: 'lan-unavailable', message })
        say(`[swarm-send] note: ${message}`)
      },
      // Once: the sender has made MAX_LAN_DIALS dials (engine/src/lan.js).
      onLanDialsCapped: (dials) => {
        const message = lanDialsCappedNote(dials)
        if (events) events.emit('warning', { kind: 'lan-dials-capped', message, lanDials: dials })
        say(`[swarm-send] note: ${message}`)
      },
      // See swarm-receive.js: without these, "connected to several peers
      // that all died before confirming" is indistinguishable from
      // "never found anyone".
      onCandidate: (info) => {
        if (events) events.emit('candidate', { peer: peerId(info) })
        say(`[swarm-send] candidate ${info.publicKey.toString('hex').slice(0, 12)}..., awaiting HELLO`)
      },
      // See swarm-receive.js: after pairing, only counted failures arrive.
      onCandidateDropped: (info, reason, code, counted) => {
        if (events) events.emit('candidate-dropped', { peer: peerId(info), code: code ?? null, counted: Boolean(counted), paired })
        const who = `candidate ${info.publicKey.toString('hex').slice(0, 12)}...`
        say(paired
          ? `[swarm-send] ${who} failed to prove the code during the transfer (${reason}); it counts toward this drop's attempt limit`
          : `[swarm-send] ${who} dropped before proving (${reason}); still looking`)
      },
      // Said once: hyperdht refuses every punch between the same two NATs,
      // so repeating it would only fill the screen.
      onHolepunchRefused: (refused) => {
        if (refused !== 1) return
        const message = relayThrough ? DOUBLE_RANDOMIZED_NAT_RELAYING : DOUBLE_RANDOMIZED_NAT
        if (events) events.emit('warning', { kind: 'double-randomized-nat', message })
        say(`[swarm-send] note: ${message}`)
      },
      // Said once, as above. The hint that a relay would connect this pair,
      // or that the relay is being tried.
      onHolepunchFailed: (failed) => {
        if (failed !== 1) return
        const message = relayThrough ? HOLEPUNCH_FAILED_RELAYING : HOLEPUNCH_FAILED
        if (events) events.emit('warning', { kind: 'holepunch-failed', message })
        say(`[swarm-send] note: ${message}`)
      },
      onDropTaken: (info) => {
        if (events) events.emit('drop-taken', { peer: peerId(info) })
        say(`[swarm-send] another receiver (${info.publicKey.toString('hex').slice(0, 12)}...) also has this code; it was told the drop is taken. If you gave the code to only one person, someone else has it.`)
      }
    })
    paired = true
    connection = socket
    // Whether it is relayed as it pairs; `done` says where it ended, since
    // hyperdht can move it onto a direct path (isRelayed).
    const relayed = isRelayed(socket)
    const onLan = isLan(socket)
    if (events) events.emit('paired', { peer: peerId(peerInfo), relayed, lan: onLan })
    say(`[swarm-send] connected to ${peerInfo.publicKey.toString('hex').slice(0, 12)}...${relayed ? ' through a relay' : ''}${onLan ? ` ${PAIRED_ON_LAN}` : ''}`)
    if (relayed) say(`[swarm-send] note: ${RELAYED}`)
    // Without a listener, a late socket-level error (e.g. after the
    // transfer completes, while tearing down) throws as an uncaught
    // exception instead of something we can handle gracefully.
    //
    // Silent once we are canceling, and that is the whole point of item
    // 5 rather than tidiness: tearing down a canceled transfer reliably
    // produces "connection reset by peer", which is byte for byte what a
    // dead hole punch looks like. Printing it right after "canceled"
    // would hand back exactly the ambiguity the CANCEL frame was added to
    // remove.
    //
    // RECORDED RATHER THAN PRINTED, because printing it immediately is
    // how a deliberate cancel ended up followed by "connection reset by
    // peer" -- byte for byte what a dead hole punch looks like, and the
    // exact ambiguity the CANCEL frame exists to remove. A socket that
    // dies while a canceled or completed transfer tears down explains
    // nothing; one that dies during a transfer that then failed for an
    // unclear reason explains a great deal, so it is reported there.
    socket.on('error', (err) => { socketError = err })

    const options = {
      // The channel keys the handshake just derived. Every frame from here
      // on is sealed under them, so authentication no longer rests on the
      // Noise session that happens to carry the bytes.
      sendKey,
      receiveKey,
      // Anything the receiver coalesced after its proof. Ordinarily
      // empty, but a CANCEL could be in there, and dropping it would lose
      // exactly the message the CANCEL frame exists to deliver.
      pending,
      signal: cancel.signal,
      onProgress: progress.onProgress,
      onAccepted: events ? (/** @type {{ resumeFrom: number }} */ a) => events.emit('accepted', a) : undefined
    }
    const result = streaming
      // The capability list the handshake negotiated: sendStream refuses
      // unless it contains "stream".
      ? await sendStream(socket, process.stdin, { ...options, name: streamName, caps })
      // caps here too: with "resume" negotiated the receiver may already
      // hold a prefix from an interrupted drop, and the file is sent from
      // there.
      : await sendFile(socket, expandHome(filePathArg), { ...options, caps })
    progress.close()
    // Our own file's name, not a peer-supplied one -- but printed
    // through the same sanitizer anyway, so there is one rule for names
    // reaching a terminal rather than one rule and an exception.
    say(`[swarm-send] done: ${displayName(result.name)}`)
    if (result.resumedFrom > 0) {
      say(`[swarm-send] resumed: the receiver already held ${result.resumedFrom} of ${result.size} bytes from an earlier attempt`)
    }
    say(`[swarm-send] sha256: ${result.sha256}`)
    // sendFile resolves only on the receiver's RESULT carrying this same
    // digest, so this line is the receiver's claim, not our hope.
    say(`[swarm-send] verified: the receiver confirmed all ${result.size} bytes with the same digest`)

    // The file is confirmed, so nothing below can lose data. This wait
    // used to be the only thing standing between "sent" and "delivered",
    // and its 5s fallback was the cause of 6 in 100 real transfers
    // failing on the receiver -- see RESULT_TIMEOUT_MS in
    // engine/src/transfer.js. It is kept as courtesy: ending cleanly
    // lets the receiver's own close wait finish now rather than by timer.
    socket.end()
    /** @type {Promise<void>} */
    const closed = new Promise((resolve) => {
      const timer = setTimeout(resolve, 5000)
      socket.once('close', () => {
        clearTimeout(timer)
        resolve()
      })
    })
    await closed
    if (events) {
      events.emit('done', {
        name: result.name,
        declaredName: result.name,
        size: result.size,
        sha256: result.sha256,
        resumedFrom: result.resumedFrom,
        ...connectionField(connection)
      })
    }
  } catch (err) {
    progress.close()
    const stats = connection ? connectionStats(connection) : null
    const cutNote = relayCutNote(err, { relayed: Boolean(stats && stats.relayed), role: 'sender', stream: streaming })
    const described = describeError(err, { paired: connection !== null })
    const message = cutNote ? `${described} ${cutNote}` : described
    const alsoSocket = socketError && !isCancellation(err) ? socketError.message : null
    if (events) {
      events.failed(err, message, { ...(alsoSocket ? { socketError: alsoSocket } : {}), ...connectionField(connection) })
    } else {
      sayError(`[swarm-send] ${message}`)
      if (alsoSocket) sayError(`[swarm-send] the socket also reported: ${alsoSocket}`)
    }
    // A cancellation already set 130/143 in the signal handler. Flattening
    // it to 1 would throw away the distinction this item is about.
    if (!cancel.cancelled()) process.exitCode = 1
  } finally {
    cancel.dispose()
    // Bounded: with no DHT to unannounce to, a plain destroy waits seconds.
    await destroySwarm(swarm)
  }
}

main()
