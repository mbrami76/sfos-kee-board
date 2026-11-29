# Security

## Reporting a vulnerability

A vulnerability is reported through private vulnerability reporting of the GitHub repository ("Security" tab, "Report a vulnerability"). Public issues are not used for vulnerabilities. A report contains the version, the Sailfish OS version and the steps to reproduce, with test data only: no real database, password or secret.

## Supported versions

Version 1.0 is the first release. Fixes are made for the latest version only, as a new release.

## Review status

No independent security audit has been made.

## No auto-type

Kee-Board has no auto-type: it does not send a prepared sequence (user name, Tab, password, Enter) to a window on its own, and it does not choose an entry by itself. This is deliberate. Auto-type is convenient but not safe: it picks its target by what a window or page says about itself, such as a title or an address, and a website can fake what it shows in order to receive the credentials of another one.

- One value is typed at a time, into the focused field, after a hold of the key for that value. The program adds no Tab and no Enter of its own.
- The recognition of a native app only sorts and suggests entries. Web pages are not identified.
- Kee-Board does not check which website or app is on the screen. Before a value is typed, that check, the address of the page included, is made by the person holding the key.

## What the design protects against

| Threat | Measure |
|---|---|
| Reading the database file | The KDBX encryption, the key derivation of the file and the strength of the master password |
| Other users of the device | Socket directory and files are restricted to one user |
| A process watching the session bus | Entry data and secrets do not cross the bus |
| An ordinary process of the same user asking the daemon | The caller table refuses processes other than the keyboard and the app |
| A process of the same user that passes as the app | On an open vault a connection of the app gets no value and changes no entry until the master password was typed for it or the request was approved on the keyboard (R-SEC-11, R-SEC-12) |
| Another program posing as the daemon | The client checks the daemon before it sends anything |
| Secrets left in daemon memory after lock | Wiped buffers; the database tree and index are overwritten at lock. A save is built in wiped buffers, attachments are held in them and the memory of the compression library is wiped at release. Memory scans, with and without a save, found no test value after lock, for both database formats. |
| A forgotten unlocked vault | Idle timeout and lock when the screen turns off or locks |
| Secrets in logs | No secret is logged |
| A value that arrives after the field or the app changed | The typing is cancelled and the buffer wiped (R-TYP-5) |

## What it does not protect against

The limits follow from a few principles. The same principles set the scope of security reports.

- **Code running as the user is the user.** The caller checks and the trust rules separate ordinary processes of one user from the keyboard and the app. They do not hold against a process that injects code into the daemon, the keyboard process or the app, that changes unit files or control groups, or that has root. A compromised keyboard process sees everything the keyboard handles. A compromised operating system defeats every measure.
- **The person at the screen decides.** Approval of a request on the keyboard rests on comparing the code with the one the app shows. An approval given without that comparison, a request that nobody made, and an unlocked phone in other hands are not detected, because the program has no proof of who is present. The delay after wrong passwords and the limit on simultaneous requests slow such attempts and do not stop them.
- **A value that has been handed over is out of control.** Once a value is typed, copied or shown, copies exist in the target app, the input method, the keyboard framework, the clipboard, screenshots and whatever observes the screen. This includes the master password typed in the app, which passes through the active input method. Installed keyboards and input methods are part of this path.
- **Metadata is not secret.** An imitation of the app that has not obtained trust cannot read or change a value or an entry. It can still read titles, user names and groups, lock the vault and change settings that any process of the user can write.
- **Memory protection is best effort.** Secrets are wiped where the program controls the memory. Swap, kernel buffers, key derivation memory and the copies made by the platform's text drawing are outside that control.
- **The database file is the user's.** Its confidentiality rests on the master password and the file's own encryption. Deletion, replacement and restoring an old copy by a synchronisation tool are not prevented.
- **A change inside one input field is not seen.** Typing is cancelled when the target, the state or the hidden-text state changes. A change that raises none of these, and a value already handed to the input method, cannot be caught or taken back.

### Scope of reports

In scope: a way around a measure in the table above; a secret that leaves by a path the design does not list (the session bus, a log, a file); trust or an approval obtained without the person's action; a value typed into a field other than the requested one.

Out of scope as vulnerabilities: anything that needs a condition named in the principles above, unless it also breaks a measure of the table. Such findings are still of value as hardening ideas and can be raised as ordinary issues when they reveal no secret.

## Older database format (KDBX 3)

KDBX 3.0 and 3.1 files are supported as they are. Their protection differs from KDBX 4:

- There is no message authentication code over the header and no authenticated encryption. Integrity rests on a SHA-256 hash of each data block and on a hash of the header (`HeaderHash`), both inside the encrypted part. They detect accidental damage. They do not protect against a deliberate modification by someone who has the key: such a party can write a new file with matching hashes.
- A file without the header hash is accepted, as the element is optional. A change of the unencrypted header of such a file by someone without the key is then noticed only where it breaks the decryption or the structure; a changed inner stream key makes protected values come out wrong without a message.
- The key derivation is AES-KDF. It needs no memory, so it slows guessing on special hardware much less than Argon2, and little at all with a low number of rounds. Kee-Board accepts the number the file states, up to 500 million, shows it on the start page of the app and keeps it at a save. It shows no warning.

## Known restriction on values

White space at the start and end of a value stored from the keyboard or the app is removed. A password that begins or ends with a space cannot be stored.

## Memory measurements

Statements about memory come from scans of single processes with test values, on the PC and mostly on the emulator. A scan does not cover swap, kernel buffers or other processes.
