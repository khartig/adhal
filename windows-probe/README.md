# Windows probe

Runs this repository's engine under Bare on one machine: file ids, then an
8 MiB drop over a local test DHT, one over local discovery alone, and one
resumed from a partial. It does not cover two machines, the public DHT, a relay, or a
packaged app.

## 1. With the published bare-fs

```powershell
npm install
npm run probe
npm run probe -- $HOME\Downloads
```

The second run writes to the drive you would really receive onto, in a new
folder that it removes at the end. If Windows Firewall asks about `bare`,
allow it on private networks.

The first check can come out three ways:

- **FAIL:** this disk gives file ids too large for `bare-fs` to hold exactly.
  With the published `bare-fs`, that is the problem this probe looks for. The
  drops can then fail too, with `ERR_INEXACT_FILE_ID`.
- **NOT EXERCISED:** too few large ids turned up to tell. It is not a pass.
  Try a folder on a drive that has seen more use.
- **PASS:** large ids turned up, and they were exact.

npm copies the engine into `node_modules`, and running `npm install` again does
not refresh that copy. The probe stops if the copy is out of date. After
changing the engine, or rebuilding `bare-fs`:

```powershell
Remove-Item -Recurse -Force node_modules
npm install
```

## 2. With the patched bare-fs

This needs the `bigint-stats` change in a `bare-fs` checkout next to this
repository, built on this machine. The change is partly in C, and a git
checkout has no compiled files, so applying the patch is not enough. The build
needs the Visual Studio Build Tools with the "Desktop development with C++"
workload, for its headers and libraries. `bare-make` brings CMake, Ninja, and
Clang itself.

```powershell
cd ..\..\bare-fs
npm install
npx bare-make@2.2.0 generate
npx bare-make@2.2.0 build
npx bare-make@2.2.0 install
dir prebuilds\win32-x64
```

The last command must list `bare-fs.bare`. Without that file the probe stops
with `ADDON_NOT_FOUND`. Then:

```powershell
cd ..\adhal\windows-probe
Remove-Item -Recurse -Force node_modules
npm install ..\..\bare-fs
npm run probe
```

It should print `bare-fs gives bigint file ids: yes` and pass every check. If
the file id check says NOT EXERCISED, this run did not test the patch. `npm install ..\..\bare-fs` edits `package.json`; restore it with
`git checkout package.json` once this folder is committed.
