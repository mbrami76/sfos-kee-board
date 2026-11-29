# Architecture

Requirement numbers refer to [requirements.md](requirements.md). The reasons behind the main choices are in [design.md](design.md).

## Components

| Part | Directory | Role |
|---|---|---|
| Core | `core/` | C++11 library without Qt: vault interface, entry model, KDBX 4 and KDBX 3 backends, search, one-time codes, password generator, atomic save, lock state, caller checks, wire protocol |
| Daemon | `daemon/` | Qt user service that holds the open vault and is the only part that reads the database |
| Client library | `client/` | C++11 client of the daemon socket, used by the app and the layout plugin |
| Layout | `layout/` | Layout of the default Sailfish keyboard (QML) and a small C++ plugin; no vault logic and no cryptography (R-SEC-4) |
| App | `app/` | Silica app: database choice, unlock, entries, editing, recycle bin, generator, settings |
| Packaging | `rpm/`, `data/` | Spec file, units, icons, desktop file |

```mermaid
flowchart LR
  subgraph kb["Keyboard process (maliit-server)"]
    L["Layout (QML)"] --> P["Plugin (C++)"]
  end
  A["Kee-Board app"] --> C["Client library"]
  P --> C
  C <-->|"private Unix socket"| D["Vault daemon"]
  D --> V["Core: vault interface"]
  V --> K[("KDBX file")]
  M["mce (system bus)"] -->|"screen and lock signals"| D
  P -->|"commit of one value"| F["Focused text field"]
```

## Transport

The daemon has one interface: a Unix stream socket in the user's runtime directory (directory mode 0700, socket mode 0600). It owns no D-Bus name and exports no object (R-SEC-3). The socket is created by the user's service manager from a socket unit, and the first connection starts the daemon. The daemon never binds a path itself.

Both ends are checked before data moves (R-SEC-6):

- The daemon reads the credentials of a connection and compares the process with a table of allowed callers: the keyboard process and the app. The comparison uses the executable, the control group, owned session-bus names and, for a booster start, the starting unit. Command line and process name are not used as proof.
- The client reads the sender credentials of the daemon's first message and the creator of the socket. If either is not as expected, nothing is written, in particular not the master password.

Messages are frames with a version byte, a type, a size cap and typed fields. A malformed message is rejected, never repaired. A connection carries one request and one reply; or a subscription that delivers state events without entry text or identifiers (to the keyboard also the requests for approval); or a session of the app, which takes one request after another.

A request for a secret value passes these gates in order: allowed caller, unlocked vault, and then, depending on the caller:

- keyboard: the entry named in the request is the selected one (R-SEL-2);
- app: the connection is trusted (R-SEC-11).

## Trust of the app

The caller table cannot tell the app from a program that imitates it well enough, so the table alone opens no value to the app. The app keeps one connection open (a session). The daemon trusts that connection only after the master password was typed for it (the unlock, or a proof on an open vault) or after the keyboard approved it. The trust lives in the daemon's record of the connection, is never stored and ends when the connection closes, at every lock and with the daemon.

For an approval the daemon draws a 6-digit code, gives it to the app and to the keyboard, and accepts Allow or Deny from the keyboard only. One request can be pending, for 30 s; a second one cancels both, and no new one is taken for 10 s (R-SEC-12).

```mermaid
sequenceDiagram
  participant A as App (session)
  participant D as Daemon
  participant K as Keyboard
  A->>D: approve
  D-->>A: code
  D-->>K: request with the same code
  K->>D: Allow or Deny
  D-->>A: approved or denied
```

## Vault interface and backends

The daemon talks to a vault interface and a neutral entry model in three tiers (R-FMT-7 to R-FMT-13):

1. identity, title, user name, password;
2. one-time password secret and parameters;
3. other fields: URL, notes, group, tags, icon, history, named fields with a protected flag.

A backend declares what it offers, is recognised by reading the start of the file and keeps its own native data. The model is a view over that data, so a save preserves what the model does not know. Two backends exist, for KDBX 4 and for KDBX 3.0 and 3.1. They share the XML tree, the work on entries and groups and the adapter to the vault interface (`core/formats/keepass`); each has its own container code: header, key derivation, block layout and inner stream cipher. A third, in-memory backend with another file format belongs to the tests, and all pass the same contract tests. A file that a backend knows by its start but cannot open is refused with the reason (R-FMT-17).

The KDBX 4 backend reads Argon2d, Argon2id and AES-KDF key derivation with AES-256 or ChaCha20 encryption. Argon2 is the reference implementation, built into the program; the other primitives come from OpenSSL, and compression from zlib.

The KDBX 3 backend reads AES-KDF with AES-256; ChaCha20 as outer cipher is refused (see [design.md](design.md#chacha20-is-refused-in-kdbx-3)). It checks the key against the stream start bytes of the header, every block of the payload against its SHA-256 and the header against the hash kept in the XML. Protected values are encrypted with Salsa20, implemented in the project from its published description because OpenSSL does not provide it. A save keeps the version and the settings of the file (R-FMT-16).

A save writes a temporary file in the same directory, flushes it, keeps the previous file as `<name>.bak` and renames the new file into place. It is refused when the file changed since it was read; the daemon then reads the file again, applies the change if nothing else touched the same part, and otherwise reports a conflict (R-FMT-3). Before a request that reads vault content, the daemon also checks whether the file changed and reads it again.

## Unlock and lock

The master password is typed in the app at each unlock and sent over the socket; the app also sends it as a proof when a connection to an already open vault asks for values (R-SEC-11). The daemon derives the composite key (32 bytes), opens the file on a worker thread and keeps the key, not the password. The key is used to save and to reload.

The vault locks on the first of: idle timeout (default 60 s), screen off or touch screen lock as signalled by `mce`, an explicit lock, a change of the database path, a file that no longer opens with the held key, or an error with the file (R-VLT-7). A lock wipes the key, the database tree, the search index, the selection, drafts that were never saved, held values and the icon cache. Wrong passwords cause a delay that doubles from 1 s to 30 s.

## Layout and typing

The layout handles its own key presses, so that no key reaches the focused field by accident. Keys that type a stored or generated value act only after a hold of 1.4 s. The compact keys and Del write into the field through the input method of the platform, inside the keyboard process; nothing of it is sent to the daemon. On a type key the plugin fetches the value from the socket into a wiped buffer and commits it to the field in one step from C++; QML receives a status only. The clipboard is never used for typing (R-TYP-2).

After a password or one-time code has been typed, the layout hides the keyboard and asks the user's service manager to restart the keyboard process (a setting, on by default), because the keyboard framework keeps copies of committed text.

A value is typed only into the field it was asked for. The input method object is the same for every field, so the plugin delivers a value only if the focus target, the active state and the hidden-text flag have not changed since the request; otherwise it wipes the value and the header says so. A store that belongs to the request completes.

## Other fields and shown values

On request the daemon lists the address, the notes and the named fields of the selected entry (`entry-fields`), with no value for a protected field. A protected value, a stored password and a generated password are fetched only to be typed or shown. A shown secret is drawn by an item of the plugin from a wiped buffer, so the layout does not hold it; the item drops it after 10 s and when it is hidden. A generated password that was shown is kept by the plugin until it is typed or stored, for at most 120 s.

## Drafts and capture

The paste keys of the edit view make the plugin read the clipboard and send the value to the daemon for the draft (the title with `set-title`); the layout learns from the plugin only whether the clipboard holds text. A different existing value is replaced only after confirmation. After a stored or identical value the clipboard is cleared. A new entry starts as a draft in daemon memory and is written to the file, tagged `draft`, when its first value is stored. The tag is removed when title, user name and password exist.

## App recognition

The layout reports the process identifier of the window in front, as given by the compositor. The daemon looks the process up itself and derives a name from it. The result only orders search results, names a draft and drives the "Remember for this app?" question; it never selects an entry or types a value.

## Packaging

Two packages are built from one spec file: `sfos-keeboard` (app, daemon, layout, units, icons, translations, licences) and `sfos-keeboard-tools` (a command-line client for tests, refused by the daemon in a normal build). Targets are aarch64 and i486. The package starts the socket unit and does not enable the layout. Removal stops the units and takes the layout out of the keyboard settings. The app is not sandboxed (`Sandboxing=Disabled`), because a confined app cannot reach the daemon socket, the shared settings or a database file outside its own directories.
