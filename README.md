# Kee-Board

<p align="center"><img src="docs/screenshots/banner.png" width="720" alt="Kee-Board for Sailfish OS: a finger taps a key of the keyboard and a lock opens above it"></p>

Kee-Board is a layout for the default Sailfish OS keyboard that types user names, passwords and one-time codes from a KeePass database into the focused field. A small user service holds the open database, and the Kee-Board app unlocks it and edits entries. No network is used.

Kee-Board is not affiliated with KeePass, KeePassXC or Jolla.

## Help needed

- **Translations.** English and Italian have been reviewed by a native Italian speaker. French, German, Spanish and Portuguese are machine drafts and have not been reviewed. Corrections by native speakers and further languages are welcome; the files and the way to send them are described in [CONTRIBUTING.md](CONTRIBUTING.md#translations).
- **Support.** The development can be supported on [Liberapay](https://liberapay.com/mbrami76).

| Main keys | Entry panel | Other fields |
|:---:|:---:|:---:|
| <img src="docs/screenshots/layout-main.png" width="200" alt="Main keys"> | <img src="docs/screenshots/layout-panel.png" width="200" alt="Entry panel"> | <img src="docs/screenshots/layout-fields.png" width="200" alt="Other fields"> |

| Keys for the field of the app | Edit view of a new entry | Password generator |
|:---:|:---:|:---:|
| <img src="docs/screenshots/layout-appkeys.png" width="200" alt="Compact keys for the field of the app"> | <img src="docs/screenshots/layout-draft.png" width="200" alt="Edit view of a draft"> | <img src="docs/screenshots/layout-generator.png" width="200" alt="Generator"> |

## State

Version 1.0.1. Several functions have been checked on the emulator only; the state of each is in [docs/requirements.md](docs/requirements.md). No independent security audit has been made.

## Features

- Type user name, password and one-time code of the selected entry, with a hold of 1.4 s.
- Type and show the address, notes and custom fields of an entry; protected values are shown on request.
- Search inside the keyboard, with entry icons, recently used entries and entries remembered for the current app.
- Start a new entry from the keyboard and fill it by typing, from the clipboard or with the generator.
- Delete characters and type letters and numbers into the field of the app.
- Password generator in keyboard and app.
- App to browse and edit entries, with a recycle bin and conflict handling when the file changed on disk.
- Lock after a timeout and when the screen turns off or locks.
- Interface texts in English and Italian; French, German, Spanish and Portuguese as drafts.

## Requirements

- Sailfish OS 5.2 on aarch64; the i486 emulator (Sailfish OS 5.1) is used for development.
- The default Sailfish keyboard (`jolla-keyboard`).
- A KeePass database in the KDBX format, version 4, 3.1 or 3.0.

## Installation

- **RPM** from the [releases page](https://github.com/mbrami76/sfos-kee-board/releases) of the repository: `aarch64` for the phone, `i486` for the emulator. From version 1.0.1 a release carries a `SHA256SUMS` file; the downloaded files are checked before installation:

```
sha256sum -c --ignore-missing SHA256SUMS
```

- **SailfishOS:Chum**, once the package is listed there.

The package `sfos-keeboard-tools` is for diagnosis and is not needed.

## First start

1. The package is installed.
2. In the Kee-Board app the database file is chosen.
3. The database is unlocked with its master password.
4. The Kee-Board layout is enabled in the text input settings of Sailfish OS.
5. In a text field the layout is selected like any other keyboard layout.

The [user guide](docs/user-guide.md) describes every screen.

## Supported databases

KDBX 4 with Argon2d, Argon2id or AES-KDF and AES-256 or ChaCha20, and the older KDBX 3.0 and 3.1 with AES-KDF (at most 500 million rounds) and AES-256, each opened with a master password. A file is saved in its own version. Saves preserve what Kee-Board does not edit and keep the previous file as `.bak`. A backup of the database is advisable. KDBX 3 protects the integrity of a file less than KDBX 4 ([details](SECURITY.md#older-database-format-kdbx-3)).

## Limits

- No KeePass 1 files (`.kdb`), key files or hardware keys.
- No fingerprint or security-code unlock; Sailfish OS offers no way for a normal app to use them ([details](docs/design.md#limits-of-sailfish-os-authentication)).
- The vault is unlocked in the app, not in the keyboard.
- Websites and Android apps are not recognised.
- The target app and the keyboard framework keep copies of typed values.
- The full list is in [SECURITY.md](SECURITY.md).

## Application security

Kee-Board handles secrets, so the protection of them shaped the design. The main facts follow; the threat table and its limits are in [SECURITY.md](SECURITY.md), the reasons in [docs/design.md](docs/design.md), the state of each security requirement in [docs/requirements.md](docs/requirements.md). No independent security audit has been made.

**Protection**

- The decrypted database exists only in the memory of the daemon and is wiped at lock. The vault locks after an idle timeout (60 s by default), when the screen turns off and when the device locks.
- The master password is typed at every unlock and is never stored; only the derived key is held while the vault is open. No Sailfish Secrets or other stored credential is used.
- No network code is included. The daemon has no D-Bus interface: every request, reply and event, entry data included, goes over one private Unix socket (directory mode 0700, socket mode 0600) created by the user service manager, so that no other process can bind the path first. The client checks the daemon before anything is sent.
- The daemon accepts only the keyboard and the app. Callers are identified by executable, control group and bus names, never by command line or process name.
- A connection of the app gets no value and changes no entry until the master password was typed for it or the request was approved on the keyboard with a 6-digit code. Trust belongs to that connection, is never stored and ends at disconnect or lock.
- Memory hygiene:
  - The master password, keys and revealed protected values are held in wiped buffers, overwritten at release; large blocks have their own mapping that is overwritten and unmapped.
  - No Qt string type holds a password, a one-time code or a protected value.
  - A lock wipes the key, the decrypted database, the search index, the selection and unsaved drafts.
  - A save is built in wiped buffers, attachments are held in them, and the memory of the compression library is wiped on release, so that no text of the database stays in freed memory after a save and a lock, in either database format.
  - The daemon is not dumpable, and secret buffers are locked in memory where the system allows (best effort).
  - A secret shown on the keyboard is drawn from a wiped buffer and dropped after 10 s; the keyboard process restarts after a secret was typed or shown.
  - Memory scans of the daemon, with and without a save, found no test value after a lock in either database format. Swap, the memory of the key derivation and copies in other processes are not covered.
  - No secret is written to a log.
- Wrong passwords cause a delay that doubles from 1 s to 30 s.
- A value is typed one at a time, after a hold of 1.4 s, and only into the field it was requested for. A change of field cancels the typing.
- Protected values are shown only on request and for 10 s. The clipboard is never used for typing; a value copied in the app is cleared after about 20 s.

**Design choices**

- The keyboard layout holds no vault logic and no cryptography; both are in a separate daemon.
- There is no auto-type. Kee-Board does not check which website or app is on the screen, so that decision remains with the person holding the key.
- KDBX 4 is read and written behind a backend interface. What Kee-Board does not edit is preserved, and the previous file is kept as `.bak`.
- The program is not sandboxed and not intended for Harbour, because the keyboard and the daemon have to cooperate across processes.

**Tests**

- 25 host test programs with 5484 checks, all passing at the last full run. They cover the database format, the key derivation, the wire protocol, the caller table, the trust rules, the wiping of buffers and the typing rules.
- Emulator scenarios run the real daemon, socket, keyboard layout and app: lock and restart, caller identification, trust, search, saving, and the fields and keys of the keyboard. Memory scans of the daemon search for test values after a lock.
- A layout matrix of 832 cells checks the keyboard on the emulator.
- Several requirements are verified on the emulator only; [docs/requirements.md](docs/requirements.md) states which.

## Release packages

Release packages are built by the GitHub workflow of the repository from the tagged source and are not signed with GPG. The build steps are in `.github/workflows/release.yml`, and `SHA256SUMS` lists the checksum of every package of a release.

## Building

With the Sailfish SDK, from an empty build directory next to the source directory `sfos-keeboard`:

```
sfdk -c target=SailfishOS-5.1.0.11-aarch64 build ../sfos-keeboard
```

The i486 target is `SailfishOS-5.1.0.11-i486`. Host tests, in another empty directory:

```
sfdk -c target=SailfishOS-5.1.0.11-i486 build-init
sfdk -c target=SailfishOS-5.1.0.11-i486 build-shell qmake ../sfos-keeboard/sfos-keeboard.pro CONFIG+=hostbuild
sfdk -c target=SailfishOS-5.1.0.11-i486 build-shell make -j4
sfdk -c target=SailfishOS-5.1.0.11-i486 build-shell make check
```

## Documentation

| Document | Content |
|---|---|
| [User guide](docs/user-guide.md) | Use of the keyboard and the app |
| [Architecture](docs/architecture.md) | Components, transport, vault, lock |
| [Design choices](docs/design.md) | Reasons and costs, limits of Sailfish OS authentication |
| [Requirements](docs/requirements.md) | Requirements and their state |
| [Privacy](docs/privacy.md) | Stored data, clipboard, removal |
| [Security](SECURITY.md) | Reporting, protection and its limits |
| [Roadmap](docs/roadmap.md) | Other database formats, other password managers |
| [Contributing](CONTRIBUTING.md) | How to take part |
| [Credits](docs/credits.md) | Third-party components and licences |

## Support

The development can be supported on [Liberapay](https://liberapay.com/mbrami76).

## Licence

GPL-3.0-or-later, see [LICENSE](LICENSE). Third-party components are listed in [docs/credits.md](docs/credits.md).

## Development

The development of this project included generative AI tools.
