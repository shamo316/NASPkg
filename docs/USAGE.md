# Using NASPkg v1.1

## Before you start

- A jailbroken PS5 with a payload loader. NASPkg is built for the same setup
  as **PS5 Payload Manager** (itsPLK/ps5-payload-manager).
- A NAS (Synology, QNAP, TrueNAS, Unraid, a Windows shared folder, a Mac with
  file sharing, Samba on Linux...) with SMB turned on, on the same network.
- Your PKGs on a share, for example `\\192.168.1.50\games\PS4`.

### NAS settings that matter

- **SMB2 or SMB3 must be enabled.** NASPkg does not speak SMB1.
- **Give the NAS a fixed IP** (DHCP reservation on your router). NASPkg saves
  the IP, and some PS5 setups can't resolve NAS hostnames.
- **Guest access**: leave the username blank in NASPkg. On Windows 10/11 and
  recent Synology/QNAP, guest access is often disabled; then make a normal
  user with read access to the games share and use that.
- Read-only access is enough. NASPkg never writes to or deletes from the NAS.

## Loading NASPkg

**With PS5 Payload Manager**: open Payload Manager (`http://<PS5-IP>:8084`),
upload `naspkg-v0.7.elf` as a local payload, then launch it. You can add it to
Autoload so it starts with the jailbreak.

**With an ELF loader on port 9021**: from a PC on the same network,
`nc -q0 <PS5-IP> 9021 < naspkg-v0.7.elf`.

You should see a notification: **NASPkg v0.7 - Open http://<PS5-IP>:3333**.
If it says the port is busy, NASPkg is already running.

## Opening the app

The first time NASPkg starts, it adds a **NASPkg** icon to your home screen
(you'll see "added the NASPkg icon to your home screen"). Opening that icon
starts the PS5 browser on NASPkg. The icon only works while NASPkg is running,
so load the payload first after each jailbreak, or put it in Payload Manager's
**Autoload** list.

To remove the icon, delete the NASPkg app from the home screen like any other
app. It comes back the next time NASPkg starts.

NASPkg opens on the **Games** tab. The tabs are Games, Console files,
Activity and NAS.

You can also open `http://<PS5-IP>:3333` in:

- the PS5 web browser, or
- a phone, tablet or PC on the same network (easiest for typing).

## Adding your NAS

1. **NAS** tab → **+ Add NAS**.
2. **IP address**: e.g. `192.168.1.50`. You can also paste `\\192.168.1.50\games`
   or `smb://192.168.1.50/games`; the share part is filled in for you.
3. **Username / Password**: leave blank for guest shares.
4. **Share** (optional): if set, NASPkg opens straight into it.
5. **Save**. NASPkg opens the NAS and lists its shares.

Edit or remove a NAS from the NAS list. When editing, leave the password box
empty to keep the saved password.

If the share list shows an error (some NASes block listing shares), edit the
NAS and type the share name in **Share**.

## Browsing and seeing game titles

Open a share and go into folders. Every `.pkg` shows:

- the game's **icon and title** (instead of the file name),
- a badge: **Game**, **Update** or **Add-on**,
- **title ID**, **version**, and **"needs FW x.xx"** (the firmware the package asks for).

This works for PS4 (CUSA) and PS5 (PPSA) packages. If a package's title
can't be read, NASPkg shows a clean name made from the file name (without
`.pkg`, brackets, title IDs and version tags) and the title ID from the
file name.

Press **Show games in this folder** to open the **Games** tab: a cover grid of
every package in that folder and its subfolders (4 levels deep), with a search
box that matches titles, file names and title IDs.

If that folder has subfolders, each card shows the one its package is in, for
example `PS5/Backports`. Press it, or use the folder list above the cards, to
show only that folder and its subfolders. The search box and All / Installed /
Not installed then work inside that folder. Your browser remembers the choice;
pick **All folders** to see everything again. When a folder has two packages of
the same game and version, their cards also show the file names.

NASPkg **remembers that folder**. From then on, the Games tab opens it straight
away, also after restarting NASPkg or from another device. **Refresh**
searches it again (after you add games to the NAS); **Forget folder** clears
it. Pressing "Show games in this folder" somewhere else replaces it.

## Installing a game from the NAS

Press **Install** on a package (in the folder list or the Games grid). A
dialog shows the game, its size, its folder and file name, and the free space on your drives; press
**Install** again to start.

### Choosing internal storage or the M.2 SSD

The PS5 decides where a game goes, not NASPkg: the PS5's installer has no
per-install drive option (other installers such as ps5upload work the same
way). Set it on the PS5 before installing:

**Settings > Storage > Installation location**

- **PS4 games and apps**: Console storage, M.2 SSD storage, or USB extended
  storage. Fake/homebrew PKGs are PS4 packages, so this is usually the one.
- **PS5 games and apps**: Console storage or M.2 SSD storage.

The install dialog lists the free space on console storage and on the M.2 /
extended drives so you can check there is room first.

- NASPkg asks the PS5 to install it, and you get a notification.
- The PS5 downloads the package from NASPkg, which reads it from the NAS. You
  can watch it under the PS5's **Downloads** and in NASPkg's **Activity** tab.
- **Keep NASPkg running until the install finishes.** Don't send another
  payload that restarts the loader, and don't put the PS5 in rest mode.
- Install the base game first, then its update, then add-ons.

Speed depends on your network. Wired Ethernet on both the PS5 and the NAS is
strongly recommended for large games.

### Install queue: installing several games

Every Install goes into the **install queue** (shown at the top of
**Activity**). Games install one at a time: the next one starts when the PS5
has finished downloading the current one from the NAS (the PS5 then finishes
installing it on its own). If nothing else is installing, it starts straight
away.

To queue several at once, open **Games**, press **Select games**, tick the
games (or press **Select all newer versions**), then **Install selected**.

In **Activity** you can **Remove** a game that's still waiting, press
**Start next now** to stop waiting for the current download, and **Clear
finished** to tidy the list. If the PS5 stops downloading for 20 minutes,
NASPkg marks that game failed and moves on. Packages already on the console
(Console files) start right away, because the PS5 reads those from its own
drive. The queue is kept while NASPkg runs; quitting NASPkg empties it.

### Already installed and updates

NASPkg checks which games are on the PS5 and their version (from
`/user/appmeta` and installed patches), and marks each package:

- **Installed vX**: this game is on the PS5 with the same or a newer
  version. The button says **Reinstall**, and the dialog warns that
  installing replaces it.
- **Update available**: an update package newer than what's installed.
  The button says **Install update**.
- **Newer version**: a full game package newer than the installed one.
- **Game not installed**: an update whose game isn't on the PS5 yet.
- An installed game's card also says when a newer update for it is
  on the NAS, and in which folder.

Above the cards, **All**, **Installed** and **Not installed** filter the
list, each with a count. Installed includes games where the package is newer
than the version on the PS5; packages still being read only show under All.

The summary next to **Select games** counts how many are installed and how
many are newer. Press **Refresh** after installs to update the badges.

### Uninstalling a game

An installed game's card has an **Uninstall** button next to **Reinstall**.
After you confirm, the PS5 deletes the game and its updates from its own
storage (console storage, M.2 SSD or extended storage), the same as deleting
it in Settings > Storage. The package on your NAS isn't touched. Saved games
should stay on the PS5, but back up any you can't lose first.

- Close the game first. NASPkg refuses while it's running or suspended, or
  while it's still installing.
- A big game can take a few minutes. The card shows **Uninstalling…**, then
  moves to **Not installed**.
- Games that another app added from a folder or disk image have no installed
  package; remove those with that app.
- The button is on game packages only, not on update or add-on cards.

## Copying from the NAS to the console

**Copy to PS5** on a file or folder asks for a destination folder (default
`/data/pkg`, created if needed). Progress is in **Activity**, where you can
cancel. Copied `.pkg` files can then be installed from **Console files**.

Use this if installing straight from the NAS is slow or unreliable on your
network.

## Console files

Browse `/data`, `/mnt/usb0`, `/mnt/usb1`, `/mnt/ext0`, `/mnt/ext1`, `/user`
or `/`. You can:

- **Install** a local `.pkg` (titles and icons shown here too),
- **Copy** → open the destination folder → **Paste here**,
- **Rename**, **Delete** (top-level folders such as `/data` itself are protected),
- **New folder**, **Upload** files from your phone/PC, **Download** files to it.

Be careful deleting outside `/data` and USB drives.

## FTP (port 2121)

While NASPkg runs it is also an FTP server. In any FTP client enter:

- **Host**: the PS5's IP (shown in the start-up notification and at the top
  of the web app)
- **Port**: `2121`
- **Username / password**: leave empty, or anything (anonymous works). In
  FileZilla choose *Logon Type: Anonymous* or *Normal* with any name.
- **Encryption**: plain FTP (FileZilla: *Only use plain FTP*). TLS isn't
  supported.

You start in `/`, so `/data`, `/mnt/usb0`, `/mnt/ext0` and so on are all
reachable. Uploads, downloads, resume, rename, delete, new folder and
permissions (SITE CHMOD) work. `/data/naspkg` is hidden, and top-level
folders such as `/data` can't be renamed or deleted. If the start-up
notification says port 2121 is busy, another FTP payload is running; close
it and load NASPkg again.

Extras (send them as custom/raw commands; in FileZilla:
*Server > Enter custom command*):

- **SELF mode** is on by default: system binaries in SELF format
  (`eboot.bin`, `.sprx`, `.self`) show the size of, and download as, the
  decrypted ELF inside them. Send `SITE SELF` to switch it off (raw file) or
  on again; it applies to that connection only.
- **`SITE MTRW`** remounts `/system`, `/system_ex` and `/preinst` writable
  until the next reboot. Be careful: changing or deleting files there can
  stop the PS5 from starting.

## Closing NASPkg

- **Payload Manager > Active Processes**: NASPkg is listed as **naspkg.elf**;
  close it there.
- Or **Activity > Quit NASPkg** in NASPkg itself.
- Loading NASPkg again replaces the running copy automatically.

## Where things are stored

- Remembered Games folder: `/data/naspkg/settings.cfg`.
- Home screen tile: `/user/app/NASP00001`.
- NASPkg's console log is printed to the payload loader's output (klog).
- Saved NAS list: `/data/naspkg/nas.cfg`. Passwords in it are encrypted with
  the key in `/data/naspkg/nas.key`, which NASPkg makes the first time it
  runs. If `nas.key` is deleted or lost, NASPkg can't read the saved
  passwords: the NAS entries stay, and you type each password again.
- NASPkg's own file manager and its FTP server hide `/data/naspkg` and can't open, copy or delete it, so the
  settings and key can't be read through NASPkg.
- Anyone on your home network can open NASPkg (and its FTP server) while it runs. Don't run it on
  networks you don't trust.

## Troubleshooting

| Problem | Try |
| --- | --- |
| Page doesn't open | Check the IP in the notification; make sure NASPkg is still running (load it again). |
| "Logon failure" | Wrong username/password, or guest is disabled on the NAS. |
| "Access denied" | The NAS user can't read that share/folder. |
| Can't connect at all | NAS IP, SMB2/3 enabled, NAS firewall, PS5 and NAS on the same network. |
| Share list error | Type the share name in the NAS's **Share** field. |
| No title/icon for a package | The file isn't a PS4-format package (PS5-format packages show as "PS5" without a title), or it's damaged. |
| Install fails | Open **Activity**: it shows the PS5's own status/error for the install, and **Installer log** lists every request the PS5 made. Send both with the error code. |
| Install error 0x... | Package not a valid fake/homebrew PKG for your setup, not enough space, or the installer service isn't available from the loader. Copy it to the console and try **Console files → Install** to tell NAS problems from package problems. |
| Uninstall refused or the game is still there | Close the game and try again, or delete it in Settings > Storage. The error code is also in **Activity → Installer log**. |
| No home screen icon | Check for the notification when NASPkg starts. If it says it couldn't add the icon, note the number and tell us. |
| Icon opens a page that won't load | NASPkg isn't running. Load the payload, then open the icon again. |
| FTP client can't connect | Use port 2121 and plain FTP (no TLS). If the notification said the port is busy, close the other FTP payload and load NASPkg again. If listings hang, switch the client between passive and active mode. |
| Install stalls | Check **Activity**; if the served amount stops, check the network or the NAS. Keep NASPkg running. |

Please report what happens on your console (firmware, loader, error code) so
the next version can fix it.
