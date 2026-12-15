# Setting up a Windows machine to run Adhal from source

For testing Adhal on Windows. Windows is the third platform, after macOS
and Linux, and **it is not supported for security purposes yet**
([`THREAT-MODEL.md`](THREAT-MODEL.md) §10, Q-07). Use a test machine and
test files, not a machine or files you would mind exposing.

What is known so far comes from the CI Windows runner, a GitHub-hosted
`windows-latest` image, x64: the full suite passes there, with 7 tests
skipped for reasons the runner cannot provide (listed under step 6).
Nothing has been run on a Windows laptop yet. Where this guide says what
to expect, it is what the runner did, and the laptop may differ. Record
what it actually does (step 8).

## 1. Find out what the machine is

In PowerShell:

```powershell
winver
$env:PROCESSOR_ARCHITECTURE
```

`winver` opens a window with the Windows version. The architecture is
`AMD64` (x64) or `ARM64`. Either works: the native modules Adhal depends
on (`sodium-native`, `udx-native`) ship prebuilt binaries for both, so no
C++ compiler is needed. Only x64 has been run (the CI runner); ARM64 is
untested.

## 2. Install Git

```powershell
winget install --id Git.Git -e
```

Or the installer from <https://git-scm.com/download/win>. Open a new
PowerShell window afterwards so `git` is on the PATH. The installer's
line-ending setting does not matter here: the repository's
`.gitattributes` checks every file out with LF line endings regardless,
which the tests need.

## 3. Install Node.js 24

**Node.js 24 specifically**, not "the latest LTS" and not "Current".
Two reasons:

- 24 is what CI runs, so it is the version results can be compared
  against.
- Corepack, which supplies the pinned pnpm in step 4, ships with Node.js
  24 but was dropped from the Node.js distribution in version 25. On 25 or
  later, `corepack enable` is not there.

From <https://nodejs.org/en/download>, choose version 24 and the Windows
installer (`.msi`) for the architecture from step 1. Defaults are fine.
Then, in a new PowerShell window:

```powershell
node -v    # expect v24.something
```

If it prints another major version, an older Node.js is ahead of it on
the PATH. Uninstall that one (Settings > Apps) rather than working around
it.

## 4. Get pnpm through Corepack

The repository pins pnpm 12.11.2 (`packageManager` in `package.json`).
With Corepack enabled, the `pnpm` command runs exactly that version.

In a PowerShell window opened with **Run as administrator** (Corepack
writes into the Node.js install directory):

```powershell
corepack enable
```

Then, in an ordinary window:

```powershell
pnpm -v    # expect 12.11.2, once inside the repository (step 5)
```

If Corepack fails with a `Cannot find matching keyid` error, its bundled
signing keys are out of date. Install pnpm directly instead:
`npm install --global pnpm@12.11.2` ([`SETUP.md`](SETUP.md) has the same
fallback).

## 5. Get the code and install

```powershell
cd $HOME
git clone https://github.com/khartig/adhal.git
cd adhal
pnpm install
```

The repository is public, so HTTPS needs no sign-in. A path with no
spaces in it is the safer choice for a first run; the repository has not
been tested from a path with spaces.

## 6. Run the tests

```powershell
pnpm test:fast   # about 15 s on a Mac: no network, no child processes
pnpm test        # everything, a few minutes: DHT testnets, LAN, child processes
```

`pnpm test:fast` sets an environment variable with POSIX syntax
(`ADHAL_FAST=1 ...`). That works in PowerShell and cmd because the
repository turns on pnpm's built-in shell (`shellEmulator` in
`pnpm-workspace.yaml`); the CI runner runs it that way.

**Windows Firewall.** The LAN tests open a UDP socket on the local
network. The first time that happens, Windows may show a "Windows
Defender Firewall has blocked some features of this app" prompt for
Node.js. Allow it on private networks. If the prompt is dismissed, LAN
discovery stays blocked until Node.js is allowed in Windows Security >
Firewall & network protection > Allow an app through firewall. The tests
on loopback do not need it; the two-machine drops in step 7 do.

What the CI runner reports, for comparison: the CLI package passes with 7
skipped, and the conformance package passes all 93. The 7 skips are:

- three Ctrl-C tests: they need the test's child process alone in its
  console, and on the runner it is not. In an ordinary PowerShell window
  this may come out differently, and if those three run, that is a
  result worth recording;
- two tests that count open file descriptors, which Windows gives no
  way to list;
- one test that needs POSIX file permissions;
- one race test that pins `O_NOFOLLOW`, which Windows does not have. The
  check that stands in for it there is covered by another test that does
  run.

Any failure is worth recording in full (step 8): no test is known to fail
on Windows.

## 7. A drop between two machines

Two machines, each set up as above, or the Windows machine and a Mac or
Linux machine with Adhal set up per [`SETUP.md`](SETUP.md). From the
repository on each:

```powershell
# on the receiving machine: prints a code, as words and as a QR symbol
node cli\src\swarm-receive.js --new $HOME\Downloads

# on the sending machine: type the words at the prompt
node cli\src\swarm-send.js - .\some-file.pdf
```

The receiver shows the offer and asks before writing anything. Both
sides print a `sha256:` line; they should match. Ctrl-C on either side
cancels. On the same network, the drop should pair over the LAN, which
needs the firewall allowance from step 6.

## 8. What to record

Results are only comparable if they say what was run. Per run:

- Windows version (`winver`) and architecture (step 1);
- `node -v` and `pnpm -v`;
- the git commit: `git log --oneline -1`;
- the `ℹ tests / pass / fail / skipped` lines from each package's
  summary in `pnpm test`, and the full output of any failure;
- whether the firewall prompt appeared, and what was chosen.

Two findings from the Windows code review can only be settled on a real
machine, so these are worth capturing too:

- **Interface names.** LAN discovery skips VPN tunnels by interface
  name, and the list it checks (`TUNNEL_NAME` in `engine/src/lan.js`) has
  only macOS and Linux names. Windows names interfaces differently.
  Record what it reports, with and without any VPN connected:

  ```powershell
  node -e "for (const [n, a] of Object.entries(require('os').networkInterfaces())) console.log(n, a.map((x) => x.family + (x.internal ? ' internal' : '')).join(', '))"
  ```

  This prints names and address families only, no addresses.
- **The LAN probe**, the same one the macOS and Linux trials used. Run it
  on the Windows machine and on the other machine at the same time:

  ```powershell
  node engine\scratch-lan-probe.js
  ```

  By default it prints address kinds, not addresses; `--show-addresses`
  is for when the addresses themselves are needed.

Results go under `docs/trials/`, as the LAN and CLI trials do.
