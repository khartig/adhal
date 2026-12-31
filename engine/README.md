# @ad-hal/engine

The transfer engine behind [Adhal](https://github.com/khartig/adhal): drop
codes, the CPace-X25519-SHA512 handshake, the ChaCha20-Poly1305 channel,
and the manifest, consent, and chunk transfer, over Hyperswarm.

Most people want the command-line tools,
[`@ad-hal/cli`](https://www.npmjs.com/package/@ad-hal/cli). The only
official npm packages are those two. The source is
[github.com/khartig/adhal](https://github.com/khartig/adhal).

## Status

**The JavaScript API is not stable before 1.0.** The wire protocol is:
it is frozen as v2 and specified in
[`PROTOCOL.md`](https://github.com/khartig/adhal/blob/main/docs/PROTOCOL.md).

The package exports more than an application needs, because the tests and
the protocol's vectors use the internals. The entry points an application
uses are:

- `generateCode`, `resolveCode`, and `encodeQrPayload`, for the drop code;
- `createSwarm`, then `acceptOnce` on the receiving side and `connectOnce`
  on the sending side, for pairing and the handshake. `createSwarm`'s
  `relayThrough` takes a relay's key, from `parseRelayKey`. `lan: true`
  on `acceptOnce` and `connectOnce` also looks for the peer on the local
  network, as the CLI does by default from 0.2.0; it is off unless given
  ([`LAN-DISCOVERY.md`](https://github.com/khartig/adhal/blob/main/docs/LAN-DISCOVERY.md));
- `sendFile` or `sendStream`, and `receiveFile` followed by
  `closeAfterResult`, for the transfer;
- `displayName`, for showing a peer's file name safely;
- `WORDS`, from `@ad-hal/engine/wordlist` (from 0.2.5), for checking words
  as they are typed. It is a frozen array of the 7,772 lowercase words a
  code is made of, and no word starts another. That file loads nothing
  else, so a UI that cannot load the engine can use it. Still check the
  finished code with `resolveCode`. The list is EFF's, under
  [CC BY 3.0 US](https://creativecommons.org/licenses/by/3.0/us/), so an
  application that ships it has to credit EFF.

The reference callers are the CLI's
[`swarm-send.js`](https://github.com/khartig/adhal/blob/main/cli/src/swarm-send.js)
and
[`swarm-receive.js`](https://github.com/khartig/adhal/blob/main/cli/src/swarm-receive.js).

Node.js ≥ 24, on macOS, Linux, or Windows (x64).

From 0.2.3 the engine also runs under Bare, the runtime of Pear apps, on
macOS and Linux. The application has to map Node's module names. Windows
is not supported under Bare yet: saving a received file to a folder can
fail there, for some files and not others. Under Node, which the
command-line tools use, Windows is not affected. The setup and the reason
are in
[Under Bare](https://github.com/khartig/adhal/blob/main/docs/ARCHITECTURE.md#under-bare).

Adhal is not anonymous; the
[threat model](https://github.com/khartig/adhal/blob/main/docs/THREAT-MODEL.md)
says what is and is not claimed.

What changed in each version, and which versions have security fixes, is
in the [release notes](https://github.com/khartig/adhal/releases). A
version with a known vulnerability is also deprecated on npm, so
installing it prints a warning.

## License

MIT
