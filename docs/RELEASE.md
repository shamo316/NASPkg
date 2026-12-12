# Making a NASPkg release

A checklist for publishing a new version on GitHub.

## 1. Before you commit

- [ ] **No settings files.** Never commit `nas.cfg`, `nas.key` or
      `settings.cfg` (`nas.cfg` holds NAS passwords, `nas.key` the key that
      unlocks them). `.gitignore` already
      excludes them, but check GitHub Desktop's list of changed files anyway.
- [ ] **No builds.** `.elf` files and `release/` are ignored. Builds go on
      the GitHub Release (step 4), not in the repo.
- [ ] **No personal details** in files or screenshots: NAS IP addresses,
      usernames, share names.
- [ ] The Makefile is named `Makefile` (rename `Makefile.ps5` if it's still
      there), so `make` works for people who clone the repo.

## 2. Bump the version

- [ ] `NASPKG_VERSION` in `src/main.c`.
- [ ] The version in `README.md` (intro, Quick start, Status heading) and the
      title of `docs/USAGE.md`.
- [ ] A new section at the top of `CHANGELOG.md`.

## 3. Build

See [BUILD.md](BUILD.md). With the SDK and libsmb2 installed:

```sh
export PS5_PAYLOAD_SDK=/opt/ps5-payload-sdk
make clean && make
cp naspkg.elf naspkg-vX.Y.elf
```

- [ ] The build finishes with no errors (warnings are errors here).
- [ ] Load `naspkg-vX.Y.elf` on the PS5 and check that the notification shows
      the new version, the web app opens, and one install from the NAS works.

## 4. Publish

1. In **GitHub Desktop**: write a summary such as `NASPkg vX.Y`, press
   **Commit to main**, then **Push origin**.
2. On github.com, open the repository > **Releases** > **Draft a new
   release**.
3. **Choose a tag**: type `vX.Y` and pick "Create new tag on publish".
4. **Title**: `NASPkg vX.Y`. **Description**: paste this version's
   CHANGELOG section.
5. Drag `naspkg-vX.Y.elf` into the attachments box.
6. Press **Publish release**.
