# Building NASPkg

You need a Linux or macOS computer (Windows: use WSL with Ubuntu).

## 1. Install the tools

Ubuntu/Debian:

```sh
sudo apt-get install bash clang-18 lld-18 wget unzip git cmake make python3 pkg-config
```

macOS (Homebrew):

```sh
brew install llvm@18 wget cmake git python
export LLVM_CONFIG=/opt/homebrew/opt/llvm@18/bin/llvm-config
```

## 2. Install the PS5 payload SDK

```sh
wget https://github.com/ps5-payload-dev/sdk/releases/latest/download/ps5-payload-sdk.zip
sudo unzip -d /opt ps5-payload-sdk.zip
export PS5_PAYLOAD_SDK=/opt/ps5-payload-sdk
```

## 3. Build libsmb2 for the PS5 (once)

```sh
sudo -E ./scripts/build-libsmb2.sh
```

This clones libsmb2 6.2, cross-compiles it with the SDK and installs it into
`$PS5_PAYLOAD_SDK/target/user/homebrew`. (`sudo -E` is only needed because the
SDK is in `/opt`; it keeps `PS5_PAYLOAD_SDK` set.)

If you use the SDK's pacbrew packages instead, installing
`ps5-payload-libsmb2` does the same thing.

## 4. Build the payload

```sh
make
```

Output: `naspkg.elf`. The web page in `assets/index.html` and the icon in
`assets/icon0.png` are embedded into the ELF at build time, so it is the only file you need on the console.

## 5. Send it to the PS5

With an ELF loader listening on port 9021:

```sh
make test PS5_HOST=192.168.1.20
# or
nc -q0 192.168.1.20 9021 < naspkg.elf      # macOS: nc 192.168.1.20 9021 < naspkg.elf
```

Or upload `naspkg.elf` in PS5 Payload Manager and launch it from there.

## Trying it on a PC first

`Makefile.host` builds the same server for Linux/macOS (installs are only
printed), so you can test the UI and your NAS before going to the console:

```sh
# needs libsmb2 for your PC: apt install libsmb2-dev / brew install libsmb2,
# or build it from https://github.com/sahlberg/libsmb2 with cmake
make -f Makefile.host
./naspkg-host            # then open http://localhost:3333
```

Settings for the PC build go to `./naspkg-data/`.

## Source layout

| File | What it does |
| --- | --- |
| `src/main.c` | Web API routes, SMB→HTTP install bridge, local file manager |
| `src/httpd.c` | Small threaded HTTP/1.1 server (keep-alive, Range, uploads) |
| `src/smbconn.c` | libsmb2 connections and share listing |
| `src/pkginfo.c` | Reads title, title ID, version, icon from `.pkg` headers |
| `src/jobs.c` | Background copies and install progress |
| `src/config.c` | Saved NAS list (`/data/naspkg/nas.cfg`) |
| `src/platform_ps5.c` | PS5 calls: notifications, package installer, home screen tile |
| `src/platform_host.c` | PC stand-ins for the above |
| `assets/index.html` | The web app (embedded into the ELF) |
| `assets/icon0.png` | Home screen icon (512x512 PNG, embedded into the ELF) |

## HTTP API

All responses are JSON with `"ok": true/false`. `id` is a saved NAS id;
SMB `path` is `share/folder/file`.

| Method | Path | Parameters |
| --- | --- | --- |
| GET | `/api/info` | |
| GET | `/api/nas` | |
| POST | `/api/nas/save` | `id` (to edit), `name`, `host`, `user`, `pass`, `domain`, `share` |
| POST | `/api/nas/delete` | `id` |
| GET | `/api/smb/shares` | `id` |
| GET | `/api/smb/list` | `id`, `path` |
| GET | `/api/smb/scan` | `id`, `path` (finds `.pkg` files, 4 levels deep) |
| GET | `/api/smb/pkginfo` | `id`, `path` |
| GET | `/api/smb/icon` | `id`, `path` (PNG) |
| POST | `/api/smb/install` | `id`, `path` |
| POST | `/api/smb/copy` | `id`, `path`, `to` (local folder) |
| GET | `/smb/<id>/<share>/<path>` | the install bridge (Range supported) |
| GET | `/api/local/list` | `path` |
| GET | `/api/local/pkginfo`, `/api/local/icon` | `path` |
| POST | `/api/local/install` | `path` |
| POST | `/api/local/copy` | `from`, `to` (folder) |
| POST | `/api/local/rename` | `from`, `to` |
| POST | `/api/local/delete` | `path` |
| POST | `/api/local/mkdir` | `path` |
| POST | `/api/local/upload?path=` | raw file as the request body |
| GET | `/fs/<absolute path>` | download a console file |
| GET | `/api/jobs`, POST `/api/jobs/cancel` | `job` |
| GET | `/api/settings` | returns `games_nas`, `games_path` |
| POST | `/api/settings/games` | `id`, `path` (empty `id` clears) |
| POST | `/api/home-app` | re-adds the home screen tile |
| GET | `/api/storage` | free/total space of console storage, ext0/ext1, USB |
| POST | `/api/quit` | stops NASPkg |
| GET | `/pkg/<token>.pkg`, `/pkg/<token>.png` | install source the PS5 downloads from (created by `/api/smb/install`) |
