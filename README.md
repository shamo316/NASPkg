# NASPkg

NASPkg is a PS5 payload (`naspkg.elf`) that turns a jailbroken PS5 into a
file manager with one main job: **add your NAS over SMB, see your games with
their real titles and icons, and install `.pkg` files straight from the NAS**.

It runs a small web app on the console at `http://<PS5-IP>:3333`, which you
open in the PS5 browser or from your phone or PC.

**Version 1.1.** Installing from a NAS works on a PS5 on firmware 13.60. 
Kstuff-ng v1.05 > Shadowmount > nanoDNS > NASPkg
See [Status](#status-of-v11), and read [Security](#security) before using it
on a shared network.

## Features

- **NAS over SMB**: add one or more NAS boxes (IP, optional username/password,
  optional share). Guest shares work. Settings are saved on the console.
- **Game titles and icons**: `.pkg` files show the game name, title ID,
  version, type (Game / Update / Add-on), required firmware and icon, read
  from the package itself. **Games view** searches a NAS folder (and up to 4
  levels of subfolders) and shows every package as a cover grid with search.
- **Folders in Games**: each card shows which folder the package is in, and a
  folder list narrows the grid to one folder.
- **Install from the NAS**: press Install and the PS5 installer downloads the
  package from the NAS through NASPkg. No need to copy it to the console first.
- **Uninstall**: remove an installed game from the PS5's storage from its card.
  The package on the NAS stays.
- **Copy to PS5**: copy a file or a whole folder from the NAS to the console
  (for example `/data/pkg` or a USB drive), with progress and cancel.
- **Console file manager**: browse `/data`, USB and extended storage; install
  local `.pkg` files; copy, rename, delete, make folders, upload from your
  phone/PC and download to it.
- **FTP server on port 2121**: connect any FTP client to the PS5's IP,
  port 2121, with no username or password, to browse and copy files.
  SELF files download as decrypted ELF, and `SITE MTRW` remounts the system
  partitions writable.
- **Activity**: install progress as the PS5 reports it, the PS5's error if an
  install fails, an installer log, copy progress, and a Quit button.
- Shows as **naspkg.elf** in Payload Manager's Active Processes.
- **Home screen icon**: a NASPkg tile on the PS5 home screen opens the app
  in the browser.
- **Remembers your games folder**: the Games tab reopens the last folder you
  picked with "Show games in this folder".

## Quick start

1. Download `naspkg-v1.1.elf` from the
   [Releases](../../releases) page, and load it with **PS5 Payload Manager**
   (upload it as a local payload and launch it) or any ELF loader on port 9021:
   `nc -q0 <PS5-IP> 9021 < naspkg-v1.1.elf`
2. A notification shows `NASPkg v1.1 - Open http://<PS5-IP>:3333` and the FTP address
   (`<PS5-IP>` port 2121).
3. Open that address in the PS5 browser, or on your phone/PC.
4. **Add NAS** → enter the NAS IP → **Save** → pick a share → browse → **Install**.
5. Next time, just open the **NASPkg** icon on the home screen (NASPkg must be
   running; load it first, or add it to Payload Manager's Autoload).

Full guide: [docs/USAGE.md](docs/USAGE.md). Building from source:
[docs/BUILD.md](docs/BUILD.md).

## How it works

- Built with the open-source [ps5-payload-sdk](https://github.com/ps5-payload-dev/sdk)
  (the same SDK PS5 Payload Manager, websrv and ftpsrv use).
- SMB is handled by [libsmb2](https://github.com/sahlberg/libsmb2) 6.2
  (SMB2/SMB3, no kernel driver needed), cross-compiled with the SDK.
- Installs call `sceAppInstUtilInstallByPackage`, like the PKG installer
  sample in [ps5-payload-dev/websrv](https://github.com/ps5-payload-dev/websrv).
  The PS5 installer only reads local paths or HTTP URLs, so for NAS installs
  NASPkg serves the file at `http://127.0.0.1:3333/smb/<nas>/<share>/<path>`
  (with HTTP Range support) and reads it from the NAS on the fly.
- Titles and icons come from `param.sfo` and `icon0.png` inside PS4 (CUSA)
  packages, and from `param.json` and `icon0.png` in the embedded content
  header of PS5 (PPSA) packages. If they can't be read, a clean name is made
  from the file name.

## Status of v1.1

| Part | Status |
| --- | --- |
| Builds with ps5-payload-sdk + libsmb2 | Done, reproducible |
| SMB browsing, share list, guest + password login | Tested against Samba 4.19 |
| Titles, icons, Games view | Works on a PS5 with PS4 (CUSA) and PS5 (PPSA) packages |
| HTTP bridge (Range, keep-alive) | Tested; byte-exact vs. the source file |
| Copy, rename, delete, upload, download | Tested on a PC build; not yet confirmed on a PS5 |
| Install from the NAS | Works on a PS5 (13.60) since v0.6 |
| Install queue | Works on a PS5 (13.60) |
| Installed / Update available badges, Games filters | Works on a PS5 (13.60) |
| Folder on each card, folder list | Tested on a PC build; not yet confirmed on a PS5 |
| Uninstall button | Works on a PS5 (13.60) |
| Home screen icon | Works on a PS5 (13.60) |
| Remembered Games folder | Tested (page reload and server restart) |
| Encrypted NAS passwords, hidden settings folder | Works on a PS5 (13.60) |
| FTP server (port 2121) | Works on a PS5 (13.60); SELF to ELF and MTRW not separately confirmed |

## Security

NASPkg is meant for a home network you trust. Keep these in mind:

- **The web app has no login.** While NASPkg is running, anyone on the same
  network who opens `http://<PS5-IP>:3333` can browse your NAS through it,
  start installs, uninstall games, and browse, upload, rename and delete files on the PS5.
  The same goes for the **FTP server on port 2121**, which has no login
  either.
  Quit NASPkg (Activity > Quit, or Payload Manager) when you're not using it,
  and don't run it on a network shared with people you don't trust.
- **NAS passwords are encrypted** in `/data/naspkg/nas.cfg` with a random key
  made on your PS5 (`/data/naspkg/nas.key`), the same way ps5upload does it.
  The app never sends a saved password back, and its file manager and
  download links refuse to open `/data/naspkg`, so the settings and the key
  can't be fetched through NASPkg (its FTP server hides that folder too).
  Someone with another FTP payload or file manager
  on your PS5 could still copy both files, so a **guest share or a separate
  read-only NAS account** is still the safest choice.
- Web pages can send requests to NASPkg too, so avoid browsing untrusted
  sites on the PS5 or on your network while it's running.

## Ports used

| Port | Used by |
| --- | --- |
| 3333 | NASPkg web app and install bridge |
| 2121 | NASPkg FTP server (no login) |
| 8084 | PS5 Payload Manager (not touched) |
| 9021 | ELF loader (not touched) |

## Credits

- [ps5upload](https://github.com/phantomptr/ps5upload) and web-file-mgr:
  ideas and references for the home-screen icon and for installing packages
  over HTTP.
- [LibProsperoPKG](https://github.com/SvenGDK/LibProsperoPKG): reference for
  the PS5 package format.
- [ftpsrv](https://github.com/ps5-payload-dev/ftpsrv) by John Törnblom
  (GPL-3.0): reference for the FTP server; SELF to ELF and MTRW are ported
  from it (`src/ftp_ps5.c`).
- [ps5-payload-sdk](https://github.com/ps5-payload-dev/sdk) and
  [libsmb2](https://github.com/sahlberg/libsmb2), which NASPkg is built on.
- [Monocypher](https://monocypher.org) (CC0 / BSD-2-Clause, in
  `third_party/monocypher`): encrypts the saved NAS passwords.
- Built with help from AI (Claude).

## License

GPL-3.0-or-later, the same as the ps5-payload-sdk samples it builds on.
