# Design choices

Each choice is given with its reason and its cost. The structure of the program is in [architecture.md](architecture.md).

## A layout of the default keyboard

**Choice.** Kee-Board is a layout of the Sailfish keyboard, not a separate keyboard and not an app that is switched to.

**Reason.** The value goes into the focused field without leaving the target app, and no other keyboard has to be maintained. No automatic return to a previous app exists on Sailfish OS.

**Cost.** The layout depends on interfaces of the keyboard that are not a stable public API, so a system update can break it. The vault cannot be unlocked from the keyboard.

## A separate daemon

**Choice.** The database is opened by one user service. Keyboard and app are clients.

**Reason.** The keyboard process is shared by every app and cannot erase its memory on demand. A separate process keeps the decrypted database out of it, gives one lock state to both clients and can wipe what it holds.

**Cost.** A protocol between processes has to be maintained, and callers have to be checked.

## A private socket instead of D-Bus

**Choice.** Every request, reply and event uses one Unix socket created by socket activation.

**Reason.** On the session bus another process of the same user can watch messages, and copies of titles and user names stayed in the memory of the bus daemon. A well-known bus name can also be claimed by another program. A socket made by the service manager exists before the daemon, cannot be bound first by another process and lets each end read the credentials of the other.

**Cost.** Framing, limits and parsers are part of the project and need their own tests.

## Caller identity from properties a process cannot set

**Choice.** Callers are recognised by executable, control group, bus names and starting unit.

**Reason.** A process can rewrite its command line and name.

**Cost.** The table follows how the keyboard and apps are started: by the stock unit through the booster, or directly where a modified unit or a drop-in does so. The platform can change this. The row for the app is the weakest one (see [SECURITY.md](../SECURITY.md)).

## Typed master password at every unlock

**Choice.** The master password is typed in the app at each unlock and stored nowhere.

**Reason.** The platform offers no way for an ordinary user process to prove who the user is or to keep a secret away from other processes of that user. The details are in the next section.

**Cost.** A long password is typed often. The timeout setting trades convenience for exposure.

## Limits of Sailfish OS authentication

Checked on Sailfish OS 5.2 (Jolla Phone 2026) and 5.1 (emulator), for a program run as the normal user. Behaviour may differ in other versions.

| Need | Finding | Consequence |
|---|---|---|
| Proof that the person holding the phone is its user | No platform facility usable by an ordinary app was found that gives this proof. The device-lock authentication (security code, fingerprint) is not open to a normal user process. | No fingerprint or security-code unlock. |
| Storage of the master password that is closed to other programs of the same user | The platform facilities examined do not give a guarantee on which this project can rely. | The master password is stored nowhere. |

For these reasons the master password is typed at every unlock (R-VLT-3, R-VLT-10), and the app is trusted only by the master password or by an approval on the keyboard (R-SEC-11, R-SEC-12), neither of which relies on the platform to verify the user. A platform interface that gives a normal process these two guarantees would change this choice.

## The KeePass format only, behind a backend interface

**Choice.** One file format, KDBX in its versions 4, 3.1 and 3.0, reached through a neutral model that knows no format.

**Reason.** The KeePass format keeps the database usable in other programs. The interface leaves room for other formats without changes to search, typing or capture. The in-memory test backend shows that the interface is not shaped after KDBX.

**Cost.** One layer of indirection. The two KDBX backends share the XML part of the format, so only a format of another family will show whether the model is complete.

## An older file stays in its version

**Choice.** A KDBX 3 file is saved as KDBX 3 with its own cipher, compression and rounds. Nothing is converted, and no element that exists only in KDBX 4 is written.

**Reason.** The file is shared with other programs, some of which may read only the older version. KeePassXC was observed to save a file as KDBX 4 once it held such an element.

**Cost.** The weaker integrity protection and key derivation of the older format stay. The group a deleted entry came from is not stored: after a lock, a restore puts the entry into the root group.

## ChaCha20 is refused in KDBX 3

**Choice.** A KDBX 3 file that declares ChaCha20 as its outer cipher is refused, and the message names the cipher. KDBX 4 files with ChaCha20 open as usual. The KDBX 3 backend writes AES-256 only.

**Reason.** ChaCha20 as outer cipher belongs to KDBX 4. The older format has no written specification: it is defined by the behaviour of KeePass 2, which writes AES-256 in it. No program is known that writes a KDBX 3 file with ChaCha20, so such a path could be tested only with files made by Kee-Board itself. A reader of unfamiliar input that no independent check covers adds attack surface for no known file.

**Cost.** A rare file made by an unknown writer does not open. Opening it in another program and saving it again as KDBX 4, or in KDBX 3 with AES-256, makes it readable.

## Preserve what is not edited

**Choice.** The backend keeps the native tree of the file and changes only the edited parts; each change keeps the former state in the entry history.

**Reason.** The same file is used by other programs. Data unknown to Kee-Board must survive a save.

## Reference Argon2 compiled in

**Reason.** Argon2 support of the system OpenSSL differs between versions; a built-in copy behaves the same on every target.

**Cost.** Updates of that code are taken over by the project.

## Wiped buffers for secrets

**Choice.** The master password, the keys, passwords, one-time codes and protected values are held in wiped buffers of the program, not in Qt string types. Titles, user names and other text that is not secret use ordinary strings.

**Reason.** A Qt string is shared between copies, is reallocated when it grows, is converted to other encodings and passes through signals and QML bindings. Each of these leaves a copy that is freed without being overwritten, and no single holder exists that could wipe it. A wiped buffer has one holder and a fixed size, is overwritten at release in a way the compiler does not remove, and is locked in memory where the system allows. A lock then removes the key and the values from memory, which was checked by memory scans with test values.

**Cost.** Code that handles a secret cannot use the convenient string functions and data binding of Qt. A shown secret is drawn by a dedicated item from the buffer, so the layout never holds it. Memory locking is best effort and does not cover the key derivation memory, swap or copies made by the text drawing of the platform ([SECURITY.md](../SECURITY.md)).

## One commit per typed value

**Choice.** A value is committed as a whole, and the keyboard process is restarted afterwards.

**Reason.** In memory scans on the emulator, typing character by character left more copies than one commit. Hiding the keyboard and restarting its process left none of the test values in that process in the scanned runs.

**Cost.** The keyboard closes after a secret and is opened again by a tap on the field. The target app keeps the value, which is where it was meant to go.

## Hold to act

**Choice.** Keys that type a stored or generated value need a hold of 1.4 s with a visible bar. Keys whose effect is visible at once and easily undone (Del, the compact keys, New entry, the paste keys, the eye keys) act on a tap.

**Reason.** A single accidental tap neither types a secret nor overwrites a value: a different value is stored only after a confirmation. A secret into a visible field also needs a confirmation.

## Shown on request

**Choice.** Protected values and passwords are hidden until an eye key is tapped, the same in every view, and hidden again after 10 s. Unprotected values are shown.

**Reason.** What is visible by default is decided by the entry: a field is protected or not. One mark for showing is found without an explanation.

**Cost.** A single accidental tap can show a secret to whoever sees the screen.

## Clipboard only for input

**Choice.** The keyboard reads the clipboard to paste a value into a draft and to tell whether it holds text, and never writes a secret to it. The app copies a secret only on request.

**Reason.** The clipboard is readable by other programs.

## Not sandboxed, not in Harbour

**Reason.** The sandbox hides the daemon socket, the shared settings and database files outside the app directories.

**Cost.** Distribution goes through SailfishOS:Chum or direct RPM installation.

## No network

**Reason.** Without network code the program adds no remote attack surface and sends no data. Synchronisation of the file is left to other tools.
