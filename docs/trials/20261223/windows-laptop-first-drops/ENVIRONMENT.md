# windows-laptop-first-drops

The first drops to and from a real Windows machine, and the first full test run on one. Done by hand with the CLIs, not with the trial harness, so there are no per-run records: one drop each way shows that it works, not how often.

Date: 2026-12-23
Commit: not recorded for either machine
Set up with: [`WINDOWS-SETUP.md`](../../../WINDOWS-SETUP.md), with Node.js from fnm

## The network

Both machines on the same home mesh network. The laptop was on Wi-Fi, which Windows had as a Private network.

## The laptop

Windows 11 25H2, x64 (`AMD64`), node v24.24.0, pnpm 12.11.2. It refuses symlinks to this user (`EPERM`).

Windows Firewall, from `Get-NetFirewallProfile`: enabled on the Domain, Private, and Public profiles, with `DefaultInboundAction` `NotConfigured`; in the active policy (`-PolicyStore ActiveStore`), `Block`, with `NotifyOnListen` on. A search of the application rules for a program path containing `node` found none in either store. Avast Antivirus is registered with Windows Security as a firewall product. No firewall prompt appeared during either drop.

## The Mac

darwin/arm64. Its application firewall's state was not recorded for these drops.

## Drops

| Direction | Result | Path |
| --- | --- | --- |
| Windows → macOS | saved; the `sha256:` lines matched | both sides said the local network |
| macOS → Windows | saved; the `sha256:` lines matched | `over the local network`, in the connection line on both sides |

## Tests on the laptop

`pnpm test`, output piped to a file:

| Package | Tests | Pass | Fail | Skipped |
| --- | --- | --- | --- | --- |
| CLI | 714 | 701 | 0 | 13 |
| Conformance | 93 | 92 | 1 | 0 |

The 13 skips are the CI runner's 7 and 6 that need a symlink. The three Ctrl-C tests are among the 7: the child shared a console with the test runner here too.

The failure was the planted-bugs test, `EPERM` from `tools/sandbox.js` making a symlink to `node_modules`: the test's own setup, before any check ran. The sandbox now makes junctions, which need no privilege. With that change, the conformance package passes all 93 on the laptop.

## Again, with Avast's firewall off

The drops above ran with Avast's firewall on, and it had the home Wi-Fi marked as a safe network. The macOS → Windows drop was repeated with Avast's firewall off, its antivirus still on, and Windows Security showing Windows Firewall on. Avast stays listed as a firewall product either way.

- The first run of `swarm-receive.js` raised the Windows Security prompt, asking whether to allow Node.js on public and private networks. **Cancel** was chosen.
- The drop still went through, over the DHT: the hashes matched, and neither side said `over the local network`.
- Later drops did not raise the prompt again. Cancel had left two rules for `node.exe`, both inbound, `Block`, on the Private profile.

With those two rules removed and Avast's firewall still off, the next receive, from an ordinary PowerShell window, raised the prompt again. This time Node.js was allowed. The hashes matched, and both sides said `over the local network`.

So with Windows Firewall alone, the prompt decides: allowed, receiving works on the LAN; refused, it is blocked there and the drop falls back to the DHT. The likely reason the first drops were not blocked is that Avast's firewall, trusting that network, was filtering in place of Windows Firewall.

## Ctrl-C and interface names

One Ctrl-C in an ordinary PowerShell window, while `swarm-receive.js` waited for a peer, stopped it, and `$LASTEXITCODE` was 130. That is the case the three skipped tests could not check.

`os.networkInterfaces()` with no VPN connected: `Wi-Fi` (IPv6, IPv4) and `Loopback Pseudo-Interface 1` (both internal). With Avast's VPN connected, the same two and `Avast SecureLine VPN WireGuard` (IPv6, IPv4).

The engine these drops ran did not recognize that name as a tunnel: it knew only macOS and Linux names. It would have used the interface for LAN discovery if its IPv4 address is a private one, which was not recorded. None of these drops was run with the VPN connected. The name is recognized since. Its MAC address is all zeros, as loopback's is, and the Wi-Fi's is not; that is now checked too.

## Links at a name about to be created

Measured on 2026-12-24 with a throwaway script, not in the repository, in a temporary folder: a link to a file that does not exist was put at a name, then a file was created there three ways. Node.js v24.24.0, libuv 1.52.1.

| Link at the name | Open with `wx` | Hard link | Rename |
| --- | --- | --- | --- |
| Junction | followed: the file was created where it points | `EEXIST` | `EPERM` |
| File symlink | followed, the same | `EEXIST` | succeeded, replacing the link |
| Directory symlink | followed, the same | `EEXIST` | `EPERM` |

The symlink rows are from an elevated PowerShell window; an ordinary one refused to make them (`EPERM`). The junction row was the same in both, so following a link this way needs no elevation. Neither the hard link nor the rename created anything outside the folder.

The engine these drops ran opened its partial with `wx` at the `.part` name. Since 2026-12-24 it creates the file under a random name and hard-links it there, or renames it where there are no hard links.

## Onto an exFAT USB stick

Done on 2026-12-24, both on commit `3c626b8`. The Mac was on Starlink and the laptop on Comcast, behind an eero mesh, so the two were on different networks. The stick was formatted as exFAT on the laptop, as `F:`. exFAT has no hard links, so this is the path that renames instead.

| Direction | Received into | Result |
| --- | --- | --- |
| macOS → Windows | `F:\adhal-test` | saved; the `sha256:` lines matched; only the received file was left in the folder |
| macOS → Windows | `F:\`, the root of the drive | saved; the `sha256:` lines matched |

Each file was a `README.md`, so these show that receiving there works, not how fast it is. Both drops connected directly over the internet: on both sides, the line printed on connecting named neither the local network nor a relay.

Before `3c626b8`, receiving into the root of a drive failed at the start: `mkdir` with `recursive` gives `EPERM` for a drive root on Windows, though the drive is there and can be written to.

## Installed with npm

Done on 2026-12-24, with the two 0.2.1 packages built from the release's working tree before it was committed, copied to the laptop with Adhal and installed with `npm install --global`. The install succeeded, `ad-hal-receive --help` printed its help, and `ad-hal-receive --new .` received a file from the Mac.

Ctrl-C while the installed `ad-hal-receive` waited for a peer: the first time, it was pressed a second time before the program had exited. In a few more tries, one press was enough each time, sometimes taking a couple of seconds to exit.

## 0.2.1 from npm, with a VPN connected

Done on 2026-12-24, after 0.2.1 was released, with it installed from npm on the laptop. Avast's VPN was connected throughout. The Mac was on Starlink and the laptop on Comcast.

- Drops completed both ways, over the DHT, and the SHA-256 hashes matched.
- One Ctrl-C on the laptop, in the middle of receiving a file from the Mac, was enough to stop it. The Mac was told: it printed `[swarm-send] the peer canceled the transfer: canceled at the keyboard`.

## Canceling, overall

Reported on 2026-12-25: Ctrl-C has been tried by hand many times on the laptop while receiving, and it cancels consistently. It sometimes takes a second or two to finish, and both ends print the correct messages every time. The tries were not counted or logged one by one.

Then Ctrl-C on the laptop while it was sending to the Mac, over the local network. The cancel worked and the Mac was told, but the laptop gave the wrong reason. The Mac printed:

```
[swarm-receive] the peer canceled the transfer: canceled at the keyboard
```

The laptop printed its `canceled (SIGINT), shutting down` line, and then:

```
[swarm-send] FAILED: the receiver disconnected after 38600707 of 90894234 bytes were sent.
[swarm-send] the socket also reported: wrote ECONNRESET
```

This is a bug in the engine, not in Windows. After a cancel, the side that canceled waits up to 250 ms for its CANCEL to go out. If the other side reads it and hangs up within that time, the hang-up is reported in place of the cancel. On one Mac, with both CLIs on a local test network and Ctrl-C in the middle of a 200 MB file, it happened in 6 of 6 cancels by the sender and 6 of 6 by the receiver. When the receiver cancels, it also keeps the `.part` file, which a cancel should discard. The exit code was 130 and the other side was told each time.

Fixed on 2026-12-27, after 0.2.1. The same 12 cancels on that Mac then all reported `canceled after N bytes` on the side that canceled, and left no `.part`.

Repeated on the laptop with the fix, run from the repository, one Ctrl-C each way in the middle of a drop over the local network:

| Canceled on the laptop while | The laptop said | The Mac said |
|---|---|---|
| Sending 90894234 bytes | `canceled after 51904512 bytes. The peer was told` | `the peer canceled the transfer: canceled at the keyboard` |
| Receiving 56960605 bytes | `canceled after 18219008 bytes. The peer was told` | `the peer canceled the transfer: canceled at the keyboard` |

The receive left no `.part` file on the laptop.

## Open

- A drop over the local network with a VPN connected on the Windows side. The ones above were between different networks.
- The macOS → Windows drop, prompt refused, with no internet. With the LAN blocked and no DHT it should fail; not run.
