# Changelog

## v1.1 - 2026-12-28

- **Folder on each game.** When the Games folder has subfolders, each card
  shows which one its package is in, so the same game in two folders can be
  told apart. Two packages of the same game and version in one folder also
  show their file names.
- **Folder list.** Pick a folder above the cards (or press the folder on a
  card) to show only that folder and its subfolders. It works together with
  the search box and All / Installed / Not installed, and is remembered.
- The Install dialog, Install selected and the install queue show the folder
  and file name too.

## v1.0 - 2026-12-25

- **Uninstall button.** Installed games in the Games tab have an Uninstall
  button next to Reinstall. After a confirmation it deletes the game and its
  updates from the PS5's storage through the PS5's own uninstaller. The
  package on the NAS is not touched, and saved games should stay on the PS5.
- NASPkg checks that the game is really gone before saying so, and shows the
  PS5's error code if it refuses. It won't uninstall a game that is running,
  is still installing, or was added from a folder or disk image by another
  app.

## v0.9 - 2026-12-15

- **Built-in FTP server on port 2121.** While NASPkg runs, any FTP client
  (FileZilla, WinSCP, Cyberduck, Finder's Go > Connect to Server, a phone app)
  can connect to `<PS5-IP>` port `2121` with no username or password. It
  starts with the `/` folder of the PS5.
- Supports passive and active mode (PASV, EPSV, PORT, EPRT), resuming
  transfers (REST), folder listings in both the classic and the MLSD format,
  SIZE, MDTM, make/rename/delete files and folders, and SITE CHMOD. Plain FTP
  only (no TLS); up to 16 clients at once. It restarts its listening socket
  if it stops working (rest mode, network change).
- **`/data/naspkg` stays hidden over FTP too**: it's left out of listings,
  can't be opened, downloaded, uploaded into, renamed or deleted (also by its
  `/user/data` name, other upper/lower case, `..` or links to it), and folders
  that contain it can't be renamed or deleted. Top-level folders such as
  `/data` can't be renamed or deleted, as in the web app.
- The start-up notification and the web app's header show the FTP address.
  If port 2121 is already taken (another FTP payload is running), the
  notification says so and the web app keeps working.

## v0.8 - 2026-12-11

- **Saved NAS passwords are encrypted.** NASPkg makes a random 256-bit key on
  your PS5 the first time it runs (`/data/naspkg/nas.key`) and encrypts each
  saved password with it (XChaCha20-Poly1305, via Monocypher), as ps5upload
  does for its SMB shares. A `nas.cfg` from v0.7 or older is converted
  automatically the first time v0.8 starts; nothing to re-enter.
- **The settings folder is off limits in the web app.** Console files,
  downloads (`/fs`), copy, move, rename, delete and upload all refuse
  `/data/naspkg` (also under its `/user/data` name, any upper/lower case,
  extra slashes or links to it), refuse deleting or moving a folder that
  contains it, and hide it from folder listings, the way ps5upload hides its
  saved-shares folder.
- Saved passwords are still never sent back by the app (only whether one is
  set).
- **Games filters: All, Installed, Not installed**, each with a count, above
  the game cards. "Installed" includes games where the package on the NAS is
  newer than the installed version. The choice is remembered, works together
  with the search box, and **Select all newer versions** only picks the games
  that are showing.
- **Queue fixes:**
  - If the NAS connection dropped while the queue was idle (NAS asleep,
    network blip), the next queued game failed. The queue now reconnects and
    tries once more.
  - Installing an update could end its queue item right away, because the PS5
    still reported the game's earlier finished download for the same content
    ID. Old "finished" or error states from before the install started are now
    ignored until the new download shows progress.
  - **Start next now** pressed just as a game finished could skip the next
    game too. It now applies only to the game it was pressed for.

## v0.7 - 2026-12-04

- **Install queue.** Every Install now goes into a queue, and games install
  one at a time: the next one starts when the PS5 has downloaded the current
  one from the NAS. On the Games tab, **Select games** lets you tick several
  (or **Select all newer versions**) and **Install selected**. Activity shows
  the queue with **Remove**, **Start next now** and **Clear finished**.
- **Already installed / update badges.** NASPkg reads which games are on the
  PS5 (`/user/appmeta`, plus installed patches) and marks packages
  **Installed vX**, **Update available**, **Newer version** or **Game not
  installed**. An installed game's card notes when a newer update for it is
  in the same folder, and installing something already installed asks first.
- PS5 update packages are now recognised as updates (patch flags in the
  package header).
- Install progress in Activity now counts the bytes the PS5 actually
  downloaded. Before, a PS5 package jumped to about 100% at once, because the
  PS5 reads the end of the package first.

## v0.6 - 2026-12-04

- **Fixed NAS installs refused with 0x80B2116F.** The install request
  (MetaInfo) NASPkg handed to `sceAppInstUtilInstallByPackage` used the
  commonly published six-field layout, but the PS5 reads 8 more bytes after
  the icon URL. Those bytes were leftover stack memory, which the PS5 can take
  as "install this as a patch" and refuse with 0x80B2116F. NASPkg now passes
  a 0x70-byte request with everything after the icon URL set to zero, like
  web-file-mgr (a zeroed 7th field) and ps5upload 6.3.1+ (which tracked down
  the same error on FW 13.60).

## v0.5 - 2026-12-04

- **PS5 (PPSA) packages show their real title and icon.** NASPkg now reads
  PS5-format packages (`7F FIH` header): it finds the embedded content
  header and reads `param.json` (title in the package's default language,
  title ID, content version, required firmware) and `icon0.png`. Before,
  only PS4 (CUSA) packages were read and PS5 ones showed the file name.
  The icon is also passed to the PS5 installer for PS5 packages.
- **Clean names when a title can't be read** (for example if the package's
  header is encrypted): the file name is shown without `.pkg`, brackets,
  title IDs and version tags, so `[Watch Dogs Legion]-[PPSA01488].pkg`
  shows as "Watch Dogs Legion", and the title ID found in the file name is
  shown under it.
- **Tabs reordered**: Games, Console files, Activity, NAS. NASPkg now opens
  on the **Games** tab.

## v0.4 - 2026-12-04

Install fixes, after error 0x80b21167 on a 13.60 console:

- **Installer buffer size fixed.** The PlayGo info buffer passed to
  `sceAppInstUtilInstallByPackage` was about 3 KB smaller than the 0x2700
  bytes the installer clears. Now uses the layout from the etaHEN write-up.
- **Package ID, title and icon are passed to the installer** (read from the
  package), like web-file-mgr does, instead of empty strings.
- **Short install URLs**: the PS5 now downloads from
  `http://127.0.0.1:3333/pkg/<token>.pkg` (icon at `.png`) instead of a long
  URL with spaces and brackets from the NAS file name.
- **Local installs**: `/data/...` is passed to the installer as
  `/user/data/...` (the path the installer sees).
- **Privileges**: NASPkg sets the same process authid that websrv/ftpsrv
  use before calling the installer.
- **Activity shows the PS5's own install status and error** (via
  `sceAppInstUtilGetInstallStatus` when available) and an **installer log** of
  every request the PS5 makes to NASPkg.

Other changes:

- **Install dialog** explains that the PS5 chooses the drive (Settings >
  Storage > Installation location) and shows free space on console storage
  and M.2/extended/USB drives. A per-install drive choice isn't possible:
  the PS5 installer has no such option (ps5upload confirms the same).
- **Shows as `naspkg.elf` in process lists**, including Payload Manager's
  Active Processes, so it can be closed there.
- **Quit NASPkg** button in Activity. Loading a new copy of NASPkg now stops
  the old one automatically instead of failing with "port busy".

## v0.3 - 2026-12-04

- **Home screen icon**: on start, NASPkg adds a "NASPkg" tile (title ID
  `NASP00001`) to the PS5 home screen. Opening it starts the browser at
  `http://127.0.0.1:3333/`. Plain placeholder icon for now
  (`assets/icon0.png`). Same method PS5 Payload Manager uses.
- **Games folder is remembered**: "Show games in this folder" saves that NAS
  folder, and the Games tab opens it every time (also after a restart and from
  other devices). New Refresh and Forget folder buttons.

## v0.2 - 2026-12-04

- The web app and install bridge now use port **3333** (was 8095).
  Open `http://<PS5-IP>:3333`.

## v0.1 - 2026-12-04

First version.

- Web app on port 8095: NAS, Games, Console files, Activity.
- Add/edit/remove NAS servers (SMB2/3 via libsmb2 6.2, guest or user login).
- Show game title, title ID, version, type, required firmware and icon for
  PS4-format `.pkg` files; Games view with search.
- Install `.pkg` from the NAS through a local HTTP bridge, or from console storage.
- Copy files/folders from the NAS to the console; local copy, rename,
  delete, new folder, upload, download.
- Not yet tested on PS5 hardware.
