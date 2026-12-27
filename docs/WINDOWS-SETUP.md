# Setting up a Windows machine to run Adhal from source

For running and testing Adhal from source on Windows. To only use it,
see [`QUICKSTART.md`](QUICKSTART.md). Windows has been supported since
2026-12-23, on x64.

What is known so far comes from the CI Windows runner, a GitHub-hosted
`windows-latest` image, x64: the full suite passes there, with 8 tests
skipped for reasons the runner cannot provide (listed under step 6).
One laptop (Windows 11 25H2, x64) has also been set up with these steps,
with Node.js from fnm (step 3). It has run the full suite and dropped a
file each way with a Mac on the same network
([the record](trials/20261223/windows-laptop-first-drops/ENVIRONMENT.md)).
Where this guide says what to expect, it is what the runner did unless it
says otherwise. Record what your machine actually does (step 8).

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

Use the ordinary Windows PowerShell or Terminal for every step, not
PowerShell ISE. ISE reports anything a program writes to stderr as a
`NativeCommandError`, even when the program worked, and it loads a
different profile file.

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

### Or install it with fnm

[fnm](https://github.com/Schniz/fnm) installs Node.js under your user
folder and can switch versions. The flags answer winget's terms prompt,
which otherwise waits for a `Y`:

```powershell
winget install --id Schniz.fnm -e --source winget --accept-source-agreements --accept-package-agreements
```

fnm needs one line in your PowerShell profile, and Windows has to allow
the profile to run. In a new window:

```powershell
Set-ExecutionPolicy -Scope CurrentUser RemoteSigned
if (!(Test-Path $PROFILE)) { New-Item -ItemType File -Path $PROFILE -Force }
Add-Content $PROFILE 'fnm env --use-on-cd --shell powershell | Out-String | Invoke-Expression'
```

`Add-Content` appends, so running it twice leaves two lines. To correct a
mistake, edit the file with `notepad $PROFILE`. Then, in another new
window:

```powershell
fnm install 24
fnm default 24
fnm use 24
node -v    # expect v24.something
```

If `fnm use` says it cannot find the necessary environment variables, the
profile line did not load: check `Get-Content $PROFILE`.

## 4. Get pnpm through Corepack

The repository pins pnpm 12.11.2 (`packageManager` in `package.json`).
With Corepack enabled, the `pnpm` command runs exactly that version.

In a PowerShell window opened with **Run as administrator** (Corepack
writes into the Node.js install directory; with fnm that is in your user
folder, so an ordinary window should do):

```powershell
corepack enable
```

Then, in an ordinary window:

```powershell
pnpm -v    # expect 12.11.2, once inside the repository (step 5)
```

Outside the repository there is no pin to follow, so Corepack offers to
download the latest pnpm instead. Answer `n`.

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
Node.js. Allow it on private networks: on the laptop, drops from a Mac
then paired over the LAN. Windows asks only once. After **Cancel** it did
not ask again, and drops to the laptop went over the DHT instead. They
still completed, but with no internet there would be no DHT to fall back
to.

To be asked again, remove the `Block` rules that Cancel left. In PowerShell
opened with **Run as administrator**, list them first:

```powershell
$rules = Get-NetFirewallApplicationFilter | Where-Object Program -like '*\node.exe' | Get-NetFirewallRule
$rules | Select-Object DisplayName, Direction, Action, Profile
```

If those are only the ones for this Node.js, remove them with
`$rules | Remove-NetFirewallRule`. `$rules` still lists them afterwards,
because it is a saved copy: run both lines again to see what is left. They
can also be deleted by hand, under Inbound Rules in `wf.msc`. With them
gone, the next receive asks again.

Another firewall product changes this. With Avast's firewall on, and the
Wi-Fi marked safe in it, no prompt appeared and drops paired over the LAN
both ways.

What the CI runner reports, for comparison: the CLI package passes with 8
skipped, and the conformance package passes all 93. The 8 skips are:

- three Ctrl-C tests: they need the test's child process alone in its
  console, and on the runner it is not. Nor was it on the laptop, with
  the output piped to a file. Ctrl-C itself works on Windows: it has been
  tried by hand on the laptop, sending and receiving. If those three run
  on yours, that is a result worth recording;
- two tests that count open file descriptors, which Windows gives no
  way to list;
- one test that needs POSIX file permissions;
- one race test that pins `O_NOFOLLOW`, which Windows does not have. The
  check that stands in for it there is covered by another test that does
  run;
- one race test for opening a new partial at its `.part` name, which is
  not done on Windows. The junction tests cover what is done instead.

A machine that does not let you create symlinks skips 5 more, each saying
so. Windows refuses symlinks to an ordinary user unless Developer Mode is
on, and the laptop refused them. Turning on Developer Mode should let
these tests run.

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
sides print a `sha256:` line; they should match. One Ctrl-C on either
side cancels, and the other side is told; exiting can take a second or
two. On the same network, the drop should pair over the LAN: the
line `connected to ...` on the sender and `connection from ...` on the
receiver then ends with `over the local network`. If it does not, see the
firewall note in step 6.

**Waiting longer for the other machine.** The receiver gives up if no
sender connects within 30 seconds, and the sender after 2 minutes. To
change that, set `ADHAL_JOIN_TIMEOUT`, in milliseconds; `0` waits
indefinitely. The `ADHAL_JOIN_TIMEOUT=0 node ...` form in the macOS and
Linux examples does not work in PowerShell. Set it first, on a line of its
own:

```powershell
$env:ADHAL_JOIN_TIMEOUT = 0
node cli\src\swarm-receive.js --new $HOME\Downloads
```

It applies to everything run in that window until you close it. To go back
to the defaults sooner:

```powershell
Remove-Item Env:ADHAL_JOIN_TIMEOUT
```

The other `ADHAL_` variables are set the same way.

## 8. What to record

Results are only comparable if they say what was run. Per run:

- Windows version (`winver`) and architecture (step 1);
- `node -v` and `pnpm -v`;
- the git commit: `git log --oneline -1`;
- the `ℹ tests / pass / fail / skipped` lines from each package's
  summary in `pnpm test`, and the full output of any failure;
- whether the firewall prompt appeared, and what was chosen.

Two things vary from one Windows machine to the next, so these are worth
capturing too:

- **Interface names.** LAN discovery skips VPN tunnels by interface
  name, and by their having no MAC address (`TUNNEL_NAME` and `NO_MAC` in
  `engine/src/lan.js`). On Windows each VPN product chooses its own name.
  Avast's is recognized both ways. Record what yours reports, with and
  without the VPN connected:

  ```powershell
  node -e "for (const [n, a] of Object.entries(require('os').networkInterfaces())) console.log(n, a.map((x) => x.family + (x.internal ? ' internal' : '') + (x.mac === '00:00:00:00:00:00' ? ' no-MAC' : '')).join(', '))"
  ```

  This prints names and address families only, no addresses.
- **The LAN probe**, the same one the macOS and Linux trials used. Run it
  on the Windows machine and on the other machine at the same time:

  ```powershell
  node engine\scratch-lan-probe.js
  ```

  By default, it prints address kinds, not addresses; `--show-addresses`
  is for when the addresses themselves are needed.

Results go under `docs/trials/`, as the LAN and CLI trials do.
