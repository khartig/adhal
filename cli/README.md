# @ad-hal/cli

The command-line tools for [Adhal](https://github.com/khartig/adhal): move
a file directly between two machines with a one-shot drop code. No
account, and no server holding the bytes.

This is the official way to install Adhal. The source is
[github.com/khartig/adhal](https://github.com/khartig/adhal), and the only
official npm packages are this one and
[`@ad-hal/engine`](https://www.npmjs.com/package/@ad-hal/engine). Treat
any other package that claims to be Adhal as unofficial.

## Install

Node.js ≥ 24, on macOS, Linux, or Windows (x64).

```bash
npm install --global @ad-hal/cli
```

## Use

The receiver generates the code and shows it, as words and as a QR
symbol, once it can be found:

```bash
# on the receiving machine
ad-hal-receive --new ~/Downloads

# on the sending machine: type the words at the prompt
ad-hal-send - ./report.pdf
```

In PowerShell on Windows, `~/Downloads` works after 0.2.1. Up to 0.2.1,
write `$HOME\Downloads`, or the file lands in a new folder named `~`.

The receiver is shown the file's name, size, and SHA-256, and is asked
before anything is written. `--help` on either command lists every flag.
`ad-hal-code` prints a fresh drop code and its QR symbol.

For pipes and scripts:

```bash
# stream a directory across, and unpack it on arrival
tar c ./project | ad-hal-send <code> - --name=project.tar --code-on-argv
set -o pipefail; ad-hal-receive --stdout --yes | tar x

# one JSON event per line, for a program to read
ad-hal-receive --json --yes --new ~/Downloads
```

These are for a macOS or Linux shell. In PowerShell, don't pipe a file
into `ad-hal-send` or out of `ad-hal-receive`: it can treat the bytes as
text and damage them. Send a file by its path, and receive into a folder.

With `--stdout`, the bytes are verified only if `ad-hal-receive` exits 0,
so check it. What each exit status and event means is in
[`docs/CLI-CONTRACT.md`](https://github.com/khartig/adhal/blob/main/docs/CLI-CONTRACT.md).

## Before you use it

- **The code is a bearer capability.** Whoever holds it can complete the
  drop, so hand it over by a route only the intended person sees.
- **Adhal is not anonymous.** Each side's IP address is visible to the
  other, and to the DHT nodes near the drop's topic.
- **A drop is visible on the local network.** From 0.2.0 both commands
  also look for the peer on the local network, so two machines on one
  network can drop a file with no internet. Everyone on that network can
  then see a drop waiting, and from which address, though not the file
  or the code. `--no-lan` on both sides turns it off
  ([`LAN-DISCOVERY.md`](https://github.com/khartig/adhal/blob/main/docs/LAN-DISCOVERY.md),
  and the threat model's §9).
- **A relay sees both IP addresses.** `--relay=<key>` connects through a
  relay you name, only when a direct connection fails. The relay's
  operator sees both IP addresses, connection times, and byte counts,
  never the file: what passes through is sealed under keys from the code
  ([`THREAT-MODEL.md`](https://github.com/khartig/adhal/blob/main/docs/THREAT-MODEL.md)
  §8, where each safeguard has a test). Without it, a drop follows a relay the peer names, unless you pass
  `--refuse-peer-relay`.
- **This is 0.x.** The wire protocol is frozen at v2, but the commands and
  their flags may still change.

What changed in each version, and which versions have security fixes, is
in the [release notes](https://github.com/khartig/adhal/releases). A
version with a known vulnerability is also deprecated on npm, so
installing it prints a warning.

Report a vulnerability through the repository's
[security policy](https://github.com/khartig/adhal/blob/main/SECURITY.md),
not in a public issue.

## License

MIT
