# Roadmap

The list names directions of work. It carries no dates and no promise. Requirements and their state are in [requirements.md](requirements.md). Proposals are welcome as issues (see [CONTRIBUTING.md](../CONTRIBUTING.md)).

## Open at the first release

- Checks on the phone that are still open: lock signals, app recognition and "Remember for this app?", the paste keys and the clearing of the clipboard, the clipboard icon, the other fields and the eye keys, Del and the compact keys in the fields of other apps, Edit in app.
- Memory scans of the app after a value has been shown or copied.
- Checks on the phone of the approval on the keyboard and of the password proof.
- French, German, Spanish and Portuguese reviewed by native speakers.
- Submission to SailfishOS:Chum.

## Kee-Board itself

- Creating and renaming groups, editing of tags and custom fields, new entries from the app.
- Passphrase mode of the generator.
- Narrow displays: typing keys of at least 7 mm.
- User verification at unlock or before typing, if Sailfish OS offers an interface a normal process can rely on (see [limits](design.md#limits-of-sailfish-os-authentication)).
- A function that converts a KDBX 3 file to KDBX 4.
- Key files and hardware keys for KDBX.

## Other database formats

Formats are added as backends behind the vault interface. Two ways exist:

| Way | Meaning | Candidates |
|---|---|---|
| Import | A file or export is read once and its entries are written into a KDBX 4 database | KeePass 1 KDB, Bitwarden export (JSON or CSV), CSV exports of other password managers and browsers |
| Backend | A format is opened, searched and saved in place | Other file formats with a documented specification |

Import is the smaller step. Unencrypted export files contain every secret in clear text, so an import has to state this, never copy the file and ask for its removal afterwards.

## Interfaces to other password managers

A connection to a service or to its local client, for example **Bitwarden** and compatible servers, or another password manager with a documented interface, would be a further backend.

Conditions:

- Requirement R-PLT-6 (no network) and R-FMT-12 would have to be changed explicitly.
- A separate security review comes first: authentication, token storage, offline copy, certificate checks.
- Sailfish OS offers no safe store for a normal process, which affects the storage of access tokens.
- Network code stays out of the daemon part that holds KDBX files, or is an optional package.
- Only documented interfaces and licences compatible with GPL-3.0-or-later are used.
- Trademarks belong to their holders; no affiliation is implied.

Each backend states what it offers (one-time codes, history, writing). Features that a backend lacks are shown as unavailable (R-FMT-9).
