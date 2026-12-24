# Adhal

<img src="assets/app-icon.png" width="120" alt="Project logo" />

Adhal is a one-shot, no-account file drop between two devices. The
receiver shows a QR code or a five-word code, the sender types or scans
it, and the file goes directly between the two machines over the
Holepunch DHT, encrypted end to end. No server stores it, and no account
is involved.

The name comes from the Sumerian *ad-ḫal* (Ad-ḫal, written 𒀜𒄬), an ancient
word meaning “secret”: something kept hidden, knowledge sealed between
those who share it and no one else.

- [`docs/IMPLEMENTATION-PLAN.md`](docs/IMPLEMENTATION-PLAN.md): the
  roadmap, what is done, and what Adhal is built around
- [`docs/POSITIONING.md`](docs/POSITIONING.md): how it compares with other
  tools, and how that will be tested
- [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md): how it is built
- [`docs/PROTOCOL.md`](docs/PROTOCOL.md): the versioned wire
  specification, including what v2 claims and does not (§12)
- [`docs/THREAT-MODEL.md`](docs/THREAT-MODEL.md): what leaks, what does
  not, and the explicit non-goals
- [`SECURITY.md`](SECURITY.md): how to report a vulnerability, and
  [`docs/SECURITY-REVIEW.md`](docs/SECURITY-REVIEW.md), the status of
  every finding so far
- [`docs/history/`](docs/history/): how it got here

Built on [Holepunch](https://holepunch.to) (Hyperswarm, HyperDHT, Noise)
rather than a custom NAT-traversal stack.

## Status

**A drop works end to end, over the public DHT and across ISPs. Protocol
v2 is implemented, and a security review of it has been worked through
(W15). The wire format is frozen as v2 (W17). The command-line tools are
published on npm as `@ad-hal/cli`, and the engine they are built on as
`@ad-hal/engine`, for other programs to use. What each version changed is
in the [release notes](https://github.com/khartig/adhal/releases).**

What a drop does today:

- **The code is split.** Five words from the EFF large wordlist: a
  two-word *nameplate* that names the DHT topic and is public, and a
  three-word *secret* (~38.8 bits) that is never hashed into anything an
  observer can see. The secret is the password to a CPace PAKE, so a
  guess costs a live run against a peer that is counting, and 100 failed
  guesses burn the drop (W11; [`PROTOCOL.md`](docs/PROTOCOL.md) §2, §6).
- **Every byte after the handshake is sealed**, with ChaCha20-Poly1305
  under keys from the PAKE and the frame length authenticated, so security
  does not depend on the transport that carried the bytes (W11, W15a).
- **The receiver is asked.** Each offer is shown with its name, size, and
  SHA-256 before anything is written, and a name that would run when
  opened is warned about (W15c).
- **The file is verified, and nothing is overwritten.** The receiver
  publishes it under its name only once its digest matches, never in
  place of an existing file, and only then tells the sender it arrived
  (Stage 0, W11).
- **Streaming and resume.** `tar c dir | ad-hal-send <code> -` sends a
  stream of unknown length. An interrupted transfer resumes from what the
  receiver already holds, once the sender has proved that prefix is
  really its own (W11).

What to know before using it:

- **The code is a bearer capability.** Whoever holds it can complete the
  drop, so hand it over by a route only the intended person sees. If
  someone else with the code reaches the receiver first, you are told the
  drop was already taken, and the side that paired says someone else has
  the code (W15a).
- **Adhal is not anonymous.** Each side's IP address is visible to the
  other, and to the DHT nodes near the drop's topic. With LAN discovery
  on, the default, a waiting drop and its address are also visible to
  everyone on the local network (`--no-lan` stops that). Both CLIs say
  so when they start.
- **Windows is supported from the release after 0.2.0**, on x64, with one
  known gap: someone who can already write to the folder you receive
  into, and can create symlinks, may be able to make a receive create an
  empty file somewhere else ([`THREAT-MODEL.md`](docs/THREAT-MODEL.md)
  §10).

New in 0.2.0: LAN discovery, which finds the peer on the local network
with no DHT needed, so two machines can drop a file with no internet. It
is on by default; `--no-lan` turns it off, and with it on, everyone on
the local network can see a drop waiting and from which address. Its
six gates hold on one machine and on CI's macOS and Linux runners. In
its first real-network trial, between a Mac and a Linux machine with no
internet, drops paired over the local network: 40 of 40 on one Wi-Fi
network, and 6 of 6 over one Ethernet cable joining the two directly,
once a Linux firewall that had stopped the first attempt was reloaded.
With the internet up, all 40 of 40 drops paired over the local network,
with a median connect of 0.5 s. With `--no-lan` on both ends, the same
two machines paired over the DHT, on an internet connection that was
unreliable that week, in medians of 4.3 s and 12.5 s, and
packet captures on both saw no LAN discovery packet in 40 drops. On
guest and main Wi-Fi, isolated from each other so that only a relay
connects them, the relay paired all 40 drops and LAN discovery neither
helped nor delayed. Transfers from the Mac to Linux were lost mid-file
in 13 of 20 there, and as often with LAN discovery off: a loss on that
network path. All four of its trials have passed
([`docs/LAN-DISCOVERY.md`](docs/LAN-DISCOVERY.md) §7). The optional relay, `--relay=<key>`,
connects through a relay you name when a direct connection fails. It
left experimental on 2026-12-05: all six of its merge gates are met
([`THREAT-MODEL.md`](docs/THREAT-MODEL.md) §8), and with both NATs
randomized, two runs through it completed 39 of 40 drops each, their one
failure apiece lost on the network path. 0.1.3 is the first release
with the relay.
Any blind-relay works, Pear's `pear blind-relay start` included. A relay
host with its own limits, for a group to run itself, is a separate
project: [sluice](https://github.com/khartig/sluice), on npm as
[`sluice-relay`](https://www.npmjs.com/package/sluice-relay). What any relay host
needs from Adhal is in [`docs/RELAY-HOSTS.md`](docs/RELAY-HOSTS.md).
See the [roadmap](docs/IMPLEMENTATION-PLAN.md). For scripts, `ad-hal-receive
--stdout` writes the file to stdout, and `--json` reports a drop as one
JSON event per line: [`docs/CLI-CONTRACT.md`](docs/CLI-CONTRACT.md).

Reliability is measured, not assumed. `engine/scratch-trials.js` runs
repeated real drops and classifies every failure. On Starlink CGNAT to
Comcast (2026-09-17, 10 trials of 10 MB) it recorded **10 of 10, with a
~12.9 s median end to end**. Stated honestly, 10 of 10 gives a 95%
one-sided lower bound of 74.1%, so the defensible claim is "healthy and
comfortably usable", not "proven ≥ 75%"
([`MEASURING-TRANSFER-RELIABILITY.md`](docs/MEASURING-TRANSFER-RELIABILITY.md)).

## Quickstart

To use Adhal, install the CLI (Node.js ≥ 24, on macOS, Linux, or, after 0.2.0, Windows):

```bash
npm install --global @ad-hal/cli
```

New to Adhal? [`docs/QUICKSTART.md`](docs/QUICKSTART.md) walks through
installing it and sending a first file.

The official packages are `@ad-hal/cli` and `@ad-hal/engine`, which the
CLI depends on. Any other package that claims to be Adhal is unofficial
([`SECURITY.md`](SECURITY.md)). The rest of this section runs Adhal from
this repository, for development.

Prerequisites: Node.js ≥ 24, and [pnpm](https://pnpm.io) 12.11.2
(`corepack enable` provides it from `packageManager`).

```bash
pnpm install
pnpm test               # everything: ~500 tests, about two minutes (DHT testnets)
pnpm test:fast          # the same without network and subprocess tests: ~15 s
pnpm typecheck          # tsc --noEmit; the repo is JSDoc-typechecked
pnpm fuzz               # the fuzz harness at 100,000 iterations per target
pnpm run code           # a drop code and its QR symbol
pnpm run demo:swarm     # a drop between two local processes, over the public DHT
```

A real two-machine drop. The receiver generates the code and shows it, as
words and as a QR symbol, once it can be found:

```bash
# on the receiving machine
node cli/src/swarm-receive.js --new ~/Downloads

# on the sending machine: type the words at the prompt
node cli/src/swarm-send.js - ./report.pdf
```

These are the `ad-hal-receive` and `ad-hal-send` bins. The receiver shows
the offer and asks before writing anything; `--yes` accepts without
asking, and with no terminal and no `--yes` the offer is declined, and the
sender is told why. Both sides show progress (`ADHAL_NO_PROGRESS=1` turns
it off). Ctrl-C on either side cancels the drop, and the other side
reports a cancellation with your reason rather than a dropped connection.

- **The code** is read from the prompt or stdin (`-`), so it stays out of
  your shell history and `ps`. A code on the command line is refused
  unless you add `--code-on-argv`, which you need only when stdin carries
  the file: `tar c dir | node cli/src/swarm-send.js <code> - --name=dir.tar --code-on-argv`.
  Any casing or separator is accepted, as is a scanned QR payload, and a
  mistyped word is named before anything touches the network.
- **An existing file is never overwritten.** A name that is taken lands
  as `name (1)`, unless you pass `--replace`.
- **`--verbose`** prints the DHT topic, which is otherwise kept out of
  the logs. **`--insecure-opaque-code`** accepts an arbitrary string
  instead of a generated code. It is for diagnostics only, because such a
  string can be guessed offline by anyone watching the DHT.
- **`ADHAL_QR_WIDE=1`** draws a double-width symbol for console fonts
  that lack the half-block glyphs. **`NO_COLOR`** drops the colors, at
  the cost of relying on a light terminal background, since a QR only
  scans dark-on-light.

`--help` on either CLI lists every flag. `cli/src/send.js` and
`receive.js` are a loopback pair over `127.0.0.1` for tests, not for real
drops. See [`docs/SETUP.md`](docs/SETUP.md) for setting up a development
environment.

## Project layout

```
engine/        @ad-hal/engine      -- the protocol, the transport and the transfer
cli/           @ad-hal/cli         -- the command-line tools, their tests and test helpers
conformance/   @ad-hal/conformance -- protocol test vectors and a harness for any implementation
tools/         developer scripts: CLI trial runs, mutation testing, and its sandbox
docs/          the roadmap, architecture, protocol, threat model and history
```

`conformance/` is a private workspace package, not published to npm. Its
`vectors/` are language-neutral JSON, and its harness drives any
implementation, through an adapter, in real drops over loopback TCP;
`pnpm conformance` runs it against the engine. See
[`docs/CONFORMANCE.md`](docs/CONFORMANCE.md). `tools/` is not a package:
`cli-trials.js` and `cli-trials-run.sh` measure repeated real drops
through the CLIs between two machines (see
[`docs/TESTING.md`](docs/TESTING.md)), and `mutate.js` runs mutation
testing against the engine in a copy of the workspace made by
`sandbox.js`, never in the working tree.

`engine/` is plain JavaScript with no UI framework, so any front end can
sit on it, and `cli/` imports only from it. Every dependency is pinned to
an exact version. Holepunch's packages carry the transport, and
`@noble/curves` and `@noble/hashes` carry the PAKE. The wordlist is
vendored, so a drop code never depends on a network fetch. `cli/` adds
`qrcode-generator` to draw the symbol, and `jsqr`, test-only, to prove
the printed symbol really scans.

## License

MIT; see [`LICENSE`](LICENSE). The engine and CLI are licensed
permissively to maximize forkability. A future GUI app's license is a
separate question, not yet decided.
