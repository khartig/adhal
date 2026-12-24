# windows-laptop-first-drops

The first drops to and from a real Windows machine, and the first full test run on one. Done by hand with the CLIs, not with the trial harness, so there are no per-run records: one drop each way shows that it works, not how often.

Date: 2026-12-23
Commit: not recorded for either machine
Set up with: [`WINDOWS-SETUP.md`](../../../WINDOWS-SETUP.md), with Node.js from fnm

## The network

Both machines on the same home mesh network. The laptop was on Wi-Fi, which Windows had as a Private network.

## The laptop

Windows 11 25H2, x64 (`AMD64`), node v24.24.0, pnpm 12.11.2. It refuses symlinks to this user (`EPERM`).

Windows Firewall, from `Get-NetFirewallProfile`: enabled on the Domain, Private, and Public profiles, with `DefaultInboundAction` `NotConfigured`. A search of the firewall's application rules for a program path containing `node` found none. No firewall prompt appeared during either drop.

## The Mac

darwin/arm64. Its application firewall's state was not recorded for these drops.

## Drops

| Direction | Result | Path |
| --- | --- | --- |
| Windows → macOS | saved; the `sha256:` lines matched | both sides said the local network |
| macOS → Windows | paired; the hash comparison was not reported | `over the local network`, in the connection line on both sides |

## Tests on the laptop

`pnpm test`, output piped to a file:

| Package | Tests | Pass | Fail | Skipped |
| --- | --- | --- | --- | --- |
| CLI | 714 | 701 | 0 | 13 |
| Conformance | 93 | 92 | 1 | 0 |

The 13 skips are the CI runner's 7 and 6 that need a symlink. The three Ctrl-C tests are among the 7: the child shared a console with the test runner here too.

The failure was the planted-bugs test, `EPERM` from `tools/sandbox.js` making a symlink to `node_modules`: the test's own setup, before any check ran. The sandbox now makes junctions, which need no privilege. That has not been run on the laptop yet.

## Open

Why the macOS → Windows drop was not blocked. The Mac dials the laptop in that direction, and Windows' default is to block an inbound connection that no rule allows.
