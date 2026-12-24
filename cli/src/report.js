'use strict'

// Turns a TransferError code into a sentence worth reading.
//
// The engine's own message already says what happened; what it cannot say
// is what the person at the terminal should do about it, because that
// depends on being a CLI. This file is that layer, and it is one file for
// the same reason cli/src/signals.js is: the alternative is the same
// mapping pasted into four transport scripts, where the copy that drifts
// is always the one nobody was looking at.
//
// The distinction each line is protecting: before the failure-reporting
// work, every one of these arrived as `error: <something>` and several
// arrived as nothing at all. "The peer canceled", "the bytes are wrong",
// and "the punch died" are three different situations with three
// different responses, and telling them apart is the whole point.
//
// Switched on `err.code`, never on the message. That is load-bearing
// rather than tidy: the messages here are free to be reworded, and
// PROTOCOL.md section 10 makes the codes the contract precisely because
// this project's own measurement harness once classified failures by
// regex-matching prose.

const { displayName, displayText } = require('@ad-hal/engine')

/** @param {any} err */
function isLocalCancellation (err) {
  return err && (err.name === 'AbortError' || err.code === 'ABORT_ERR')
}

/** @param {any} err */
function isPeerCancellation (err) {
  return err && err.code === 'ERR_CANCELLED_PEER'
}

/**
 * Either end deliberately stopped. Nothing failed, so nothing about the
 * socket's subsequent death is worth reporting.
 * @param {any} err
 */
function isCancellation (err) {
  return isLocalCancellation(err) || isPeerCancellation(err)
}

// What an interrupted, resumable receive left behind (err.partial, set by
// the engine only when it kept one). The old sentences said the partial
// was discarded, which stopped being true for every interruption once
// resume existed -- and it is the sentence that tells a person whether
// trying again costs the whole file or only the rest of it.
/** @param {any} err */
function partialNote (err) {
  if (!err.partial) return 'The partial file was discarded.'
  return `Kept ${err.partial.bytes} bytes in ${err.partial.path}: send it again, with a new code, and the transfer resumes from there.`
}

/**
 * A single line, already prefixed by the caller's label.
 *
 * ESCAPED AS A WHOLE, on the way out. The engine cleans every peer string
 * it puts into a message (notJson, validateManifest's quote,
 * sanitizeReason), and this is the backstop for the one it misses, the
 * next branch added below, and the message nobody thought of as
 * peer-controlled. A single escape at the exit is checkable in one place;
 * a rule that every branch must remember is not (Q-11).
 *
 * @param {any} err
 * @param {{ paired?: boolean }} [o] whether a peer had proved the code; only
 *   a local cancel reads differently without one, as there is no one to tell
 * @returns {string}
 */
function describeError (err, { paired = true } = {}) {
  if (!paired && err && err.code === 'ABORT_ERR') return 'canceled while looking for a peer. Nothing was transferred.'
  return displayText(describeUnescaped(err))
}

/**
 * @param {any} err
 * @returns {string}
 */
function describeUnescaped (err) {
  const code = err && err.code

  switch (code) {
    case 'ABORT_ERR':
      return `canceled${typeof err.bytes === 'number' ? ` after ${err.bytes} bytes` : ''}. The peer was told, so it will report a deliberate cancel rather than a dropped connection.`

    case 'ERR_CANCELLED_PEER':
      // Verbatim, but the engine has already capped it at 256 bytes and
      // stripped control characters -- it is a string chosen by the other
      // end and it is about to be printed into a terminal.
      return err.peerReason
        ? `the peer canceled the transfer: ${err.peerReason}`
        : 'the peer canceled the transfer.'

    case 'ERR_HASH_MISMATCH':
      if (err.reportedBy === 'receiver') {
        return `FAILED: the receiver confirmed a digest that is not the one sent (sent ${err.expected}, it reports ${err.actual}). ` +
          'An honest receiver refuses a file that does not match; this one claimed it kept it. Treat the receiving side as broken.'
      }
      return `FAILED: the received file does not match the sender's digest, so it was discarded and nothing was saved. ` +
        `Expected ${err.expected}, computed ${err.actual}. This is corruption or a bug, not a network timeout -- do not retry blindly.`

    case 'ERR_SIZE_MISMATCH':
      // A stream declares no size, so what it can overrun is this
      // receiver's own limit (ADHAL_MAX_SIZE), not a promise.
      if (typeof err.limit === 'number') {
        return `FAILED: the stream passed this receiver's ${err.limit}-byte limit, so it was stopped and nothing was saved. The sender was told. Set ADHAL_MAX_SIZE higher to take it.`
      }
      return `FAILED: the transfer did not match the size its manifest declared (${err.bytes} bytes against ${err.size}). Nothing was saved.`

    case 'ERR_UNSAFE_NAME':
      // THE OLD WORDING WAS A GUESS, AND USUALLY THE WRONG ONE. It said
      // the name "points outside the output directory" for every
      // refusal, when traversal is only one of the reasons: a NUL byte,
      // control characters, a bidi override, an over-long name, and an
      // empty one all arrive here too, and telling someone their
      // 300-character filename escaped the directory sends them looking
      // for an attack that did not happen. The engine already computes
      // the specific reason -- printing it is strictly better than
      // re-deriving a worse one here.
      return `FAILED: refused the peer's filename ${JSON.stringify(displayName(err.declaredName))}: ${err.detail || 'it is not a name we are willing to write'}. Nothing was written.`

    case 'ERR_MANIFEST_INVALID':
      return `FAILED: the peer's manifest is invalid${err.field ? ` (field: ${err.field})` : ''}. ${err.message}`

    case 'ERR_PROTOCOL':
      return `FAILED: protocol error. ${err.message}`

    case 'ERR_DECLINED':
      // Two sides of one event. The receiver declined (its own check, or
      // a person or policy through onOffer) and knows why; the sender was
      // told, and prints the receiver's sentence -- sanitized by the
      // engine, since the other end chose it.
      if (err.local) {
        return `declined the offer${err.reason ? `: ${err.reason}` : ''}. The sender was told, and nothing was written.`
      }
      return err.peerReason
        ? `the receiver declined the file: ${err.peerReason}. Nothing was sent.`
        : 'the receiver declined the file. Nothing was sent.'

    case 'ERR_CONNECTION':
      // The sender's cases. `phase` is only set there; the receiver's
      // wording below predates it and still describes the receiver.
      if (err.phase === 'offer') {
        return 'FAILED: the receiver disconnected before answering the offer. No file bytes were sent.'
      }
      if (err.phase === 'result') {
        return 'FAILED: every byte was sent, but the receiver disconnected before confirming the file. ' +
          'Whether it was saved is unknown -- check the receiver\'s output before sending again.'
      }
      if (err.phase === 'send') {
        return err.size === null
          ? `FAILED: the receiver disconnected after ${err.bytes} bytes of the stream were sent.`
          : `FAILED: the receiver disconnected after ${err.bytes} of ${err.size} bytes were sent.`
      }
      // A single-connection handshake (engine/src/stream-handshake.js).
      // The sender cannot see the receiver's confirmation check -- the
      // receiver verifies first and hangs up on a mismatch -- so from this
      // side a mistyped code looks exactly like this, and saying so is
      // what points a human at the right fix.
      if (err.phase === 'handshake') {
        return err.role === 'sender'
          ? 'FAILED: the receiver hung up during the handshake, before any file byte moved. ' +
            'The likeliest cause is a mistyped code -- check the receiver\'s output.'
          : 'FAILED: the sender hung up during the handshake, before any file byte moved.'
      }
      return `FAILED: the connection closed before the transfer finished (${err.bytes} bytes received). ${partialNote(err)}`

    case 'ERR_RECEIVER_FAILED':
      return err.peerReason
        ? `FAILED: the receiver got every byte but could not keep the file: ${err.peerReason}`
        : 'FAILED: the receiver got every byte but could not keep the file.'

    case 'ERR_STALLED':
      if (err.phase === 'result') {
        return `FAILED: ${err.message}. Check the receiver's output before sending again.`
      }
      if (err.partial) return `FAILED: ${err.message}. ${partialNote(err)}`
      return `FAILED: ${err.message}.`

    case 'ERR_ATTEMPT_CAP':
      // THE ONLY CASE IN THIS FILE THAT MEANS SOMEONE WAS GUESSING.
      // Everything else here is a fault; this one is a report, and it is
      // the reason PROTOCOL.md section 10 singles it out. Without this
      // case it would fall through to the generic `error: <message>` and
      // get the least prose of any failure -- which is precisely backwards
      // for the only outcome a human has to act on beyond retrying.
      //
      // Three things have to be said, and in this order. What happened,
      // because "burned" is not self-explanatory. That the code is spent,
      // because the instinct is to retry with it and that hands the
      // guesser its next hundred attempts. And that the handover route may
      // be the problem, because a guesser who knew the nameplate got it
      // from somewhere.
      return `FAILED: this drop was burned after ${err.attempts} failed attempts to confirm the code` +
        `${typeof err.max === 'number' ? ` (the limit is ${err.max})` : ''}. ` +
        'That is not a network problem: somebody was guessing the secret. Nothing was ' +
        'transferred. Do NOT retry with the same code -- it is spent, and reusing it ' +
        'would give them another hundred guesses. Generate a new one, and consider ' +
        'whether the way you shared the last one is how they found it.'

    case 'ERR_DROP_TAKEN':
      // Two people held the code and the other got there first. Nobody was
      // guessing -- this side proved the secret -- but one of the two
      // peers was not the one intended, and only the humans can tell
      // which. So the line says what happened and what to check, rather
      // than just "retry".
      return 'FAILED: this drop code was already used by another peer, which paired first. ' +
        'Nothing was transferred. If you expected no one else to have the code, someone ' +
        'else does: check with the other person, and use a new code rather than this one.'

    case 'EPIPE':
      // --stdout, and the reader went away: `| head` that had enough, or
      // a consumer that crashed. Reported as ERR_OUTPUT_CLOSED in --json
      // (./events.js); here it is the sentence. What it had already read
      // was never verified, which is the thing worth saying.
      return `FAILED: the program reading stdout closed it after ${typeof err.bytes === 'number' ? `${err.bytes} bytes` : 'part of the file'}, so the transfer was stopped and the sender was told. ` +
        'What it had read was never verified.'

    case 'ERR_NO_PEER':
    case 'ERR_NO_HANDSHAKE':
      // These already carry long, carefully-worded diagnostics from
      // engine/src/swarm.js. Repeating them here would only let the two
      // wordings drift apart.
      return err.message

    default:
      return `error: ${err && err.message ? err.message : String(err)}`
  }
}

// A RELAYED DROP THAT WAS CUT OFF MID-TRANSFER (THREAT-MODEL.md section 8,
// gate 5). A relay can end a connection on a limit of its own -- bytes,
// time, an idle pairing -- and from either end that looks exactly like any
// other lost path: the socket closes, or goes quiet. Nothing on the wire
// says which, so this says both, and says how to pick the drop up again.
//
// Only for failures in the middle of a transfer: an ERR_CONNECTION while
// sending, after the last byte, or on the receiver mid-file, and an
// ERR_STALLED once bytes had moved. Before the first file byte there is
// nothing to resume, and the existing sentences already say what to check.
//
// The receiver's resume advice is partialNote's, already in its sentence.
// The sender's is here: it cannot see whether the receiver kept a partial,
// and a stream (`-`) cannot resume at all.
/**
 * @param {any} err
 * @param {{ relayed: boolean, role: 'sender' | 'receiver', stream: boolean }} context
 *   `relayed` whether the paired connection went through a relay when it
 *   ended (connectionStats in engine/src/swarm.js)
 * @returns {string} the sentence to append, or '' when it does not apply
 */
function relayCutNote (err, { relayed, role, stream }) {
  if (!relayed || !err) return ''
  const midTransfer =
    (err.code === 'ERR_CONNECTION' && (err.phase === undefined || err.phase === 'send' || err.phase === 'result')) ||
    (err.code === 'ERR_STALLED' && (err.phase === 'result' || (err.phase === undefined && err.bytes > 0)))
  if (!midTransfer) return ''
  const note = 'This connection went through a relay, which can end a connection on a limit of its own, ' +
    'such as a cap on bytes or time, as well as lose it the way any path can.'
  if (role === 'sender' && !stream && err.phase === 'send') {
    return note + ' If the receiver kept the part that arrived, send the file again with a new code, ' +
      'received into the same folder, and only the rest is sent.'
  }
  return note
}

module.exports = { describeError, relayCutNote, isLocalCancellation, isPeerCancellation, isCancellation }
