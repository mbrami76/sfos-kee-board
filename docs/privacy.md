# Privacy

Kee-Board contains no network code and collects no usage data (R-PLT-6).

## What is stored

| Data | Place | Content |
|---|---|---|
| Entries and secrets | The chosen KDBX file, and `<name>.bak`, the previous state kept at each save | Encrypted database. No secret is written anywhere else. |
| Settings | dconf, under `/apps/it.michelebrami/sfos-keeboard/` | Keyboard options, lock timeout, default user name, path of the database file, debug log switch |
| Recently used entries | `~/.local/share/it.michelebrami/sfos-keeboard/recent` (mode 0600) | At most 50 times of use with salted hashes of entry identifiers |
| Apps never remembered | `~/.config/it.michelebrami/sfos-keeboard/never-list` (mode 0600) | Program names |
| Remembered apps | Inside the database, field `KeeBoard apps` of an entry | Program names |
| Icon thumbnails | Runtime directory in memory (tmpfs) | Custom icons of entries; removed at lock and at daemon start |
| Debug log, off by default | `~/.cache/it.michelebrami/sfos-keeboard/debug.log` | Event names, states, codes and timings; no secrets |

The default user name and the database path are stored in dconf in clear and can be read by other processes of the user. The recent list and the never list can be read the same way; the never list shows which apps were marked.

## What travels

Data moves between the keyboard, the app and the daemon over the private socket only (R-SEC-3). Typed values reach the focused app, which then holds them.

## What the keyboard shows

For the current entry the keyboard receives the address, the notes and the unprotected custom fields when the other fields are opened, and shows them. A protected value, the stored password of a draft or a generated password is fetched and shown only after its eye key, and removed after 10 s, when the view closes, when the keyboard hides and at a lock. A generated password that was shown stays in the keyboard process for at most 120 s. Anyone who sees the screen, and any screenshot taken meanwhile, gets what is shown.

## Clipboard

- While the keyboard is shown and the vault is unlocked, the keyboard process looks whether the clipboard holds text, to show the clipboard icon and the paste keys. The icon and the keys reveal only that the clipboard is not empty: no text, no length, no first characters. The text is read into a copy that is overwritten at once, and nothing about it is stored, logged or sent.
- The paste keys of the edit view (title, user name, password, one-time secret) read the clipboard. After the value has been stored or found identical, and also when no answer came back for a request that was sent, the keyboard clears the clipboard and reports whether it is empty. After a refusal it stays as it is.
- The app puts a secret on the clipboard only when Copy is chosen, and clears it after about 20 s, at lock and at exit, if the clipboard still holds that value.
- Typing never uses the clipboard.

While a value is on the clipboard, other programs can read it. The icon and the clearing after a paste were checked on the emulator, not on a phone. A program that ends unexpectedly before the clearing leaves the value on the clipboard.

## Installation and removal

The package scripts act on the keyboard settings of the normal user and on the units of this package. Installation starts the socket of the daemon and does not enable the layout. An upgrade restarts the keyboard. Removal stops the daemon, takes the layout out of the keyboard settings and removes the installed files.

The database file, its backup and the files and settings in the user's home directory listed above are not removed by the package.
