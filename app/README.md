# Kee-Board app

The Silica app of the project: choice of the database file, unlock and lock, entries, editing, recycle bin, password generator and settings. Title in the launcher: **Kee-Board**; package, binary and paths: `sfos-keeboard`.

- `qml/`: pages, the password entry and secret row components, the cover and the texts of the daemon's result codes (`Messages.qml`, every text through `qsTr`).
- `src/`: `VaultLink` (the daemon socket), `EntriesLink` and its list model (entries, one request at a time), `SecretInput` (a wiping buffer for the master password and for shown values), `AppSettings` (dconf, with the validation shared with the keyboard layout).
- `translations/`: one `.ts` file per language; the drafts other than English are not validated by native speakers.

The master password is typed at every unlock and is not stored. A shown value is wiped after 10 s; a copied value is cleared after about 20 s, at lock and at exit, if the clipboard still holds it (R-SEC-10). Tags, custom fields and groups are not changed by the app.

Tests: `tests/appclient`, `tests/clipguard`. Design: [../docs/architecture.md](../docs/architecture.md).
