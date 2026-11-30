# Credits and licences

Kee-Board is licensed under GPL-3.0-or-later ([LICENSE](../LICENSE)).

## Part of the build or the package

| Component | Licence | Source |
|---|---|---|
| Reference Argon2 (Daniel Dinu, Dmitry Khovratovich, Jean-Philippe Aumasson, Samuel Neves) | CC0-1.0 or Apache-2.0 | [P-H-C/phc-winner-argon2](https://github.com/P-H-C/phc-winner-argon2), commit `f57e61e19229e23c4445b85494dbf7c07de721cb`, unmodified, in `core/third_party/argon2` |
| Entry icons, taken from KeePassXC (icons8 flat-color-icons, paomedia small-n-flat, KeePassXC Team and others) | Per file: MIT, CC0-1.0 or GPL-2.0-or-later | [keepassxreboot/keepassxc](https://github.com/keepassxreboot/keepassxc), commit `cd42236540c1cfca332c0f051d981acfdacf7b4e`; list per file in [data/icons/LICENSES.md](../data/icons/LICENSES.md) |
| Icons 38, 62, 63, 64 and 65 (replacements for brand glyphs), default icon | Original work of the project | `data/icons/` |
| Key icons of the layout | Original work of the project | `layout/layouts/` |
| Launcher icon, made for the project with parts of two Openclipart drawings: "Finger Point nog" by [rduris](https://openclipart.org/artist/rduris) and "Computer keyboard key" by [PsyToolkit](https://openclipart.org/artist/PsyToolkit) | Icon: GPL-3.0-or-later; the two drawings: [CC0-1.0](https://creativecommons.org/publicdomain/zero/1.0/) ([Openclipart terms](https://openclipart.org/share)) | `data/launcher/sfos-keeboard.svg`, rendered to `data/icons/` |

The libraries Qt, OpenSSL, zlib, mlite and libsailfishapp are used from the system and are not part of the package.

## Studied for compatibility

- The KDBX file format used by KeePass. For KDBX 3: the KeePass pages [KDBX file format](https://keepass.info/help/kb/kdbx.html), [KDBX 4](https://keepass.info/help/kb/kdbx_4.html) (which names the differences to 3.1), [KDBX 4.1](https://keepass.info/help/kb/kdbx_4.1.html), [security](https://keepass.info/help/base/security.html) and the XML schema [KDBX_XML.xsd](https://keepass.info/help/download/KDBX_XML.xsd). What these leave open was established by tests with KeePassXC's command-line tool as an independent writer and reader. No code of KeePass, KeePassXC or another implementation was taken.
- The Salsa20 cipher of Daniel J. Bernstein, implemented in `core/salsa20.cpp`; the rounds and a test vector as published in [RFC 7914](https://www.rfc-editor.org/rfc/rfc7914) (with 8 rounds); the 20 rounds and the placing of key, nonce and counter are checked against the output of PyCryptodome (used only to make test values) and against KeePassXC.
- KeePassXC, as the reference for interoperability of databases and the `otp` field.
- Keepass2Android, KeePassDX and KeePassXC discussions on how apps are remembered in entries.
- The Sailfish OS keyboard and its layouts (BSD licence), for compatibility of the layout.
- The Sailfish OS platform sources on authentication, for the limits described in [design.md](design.md).

Kee-Board is not affiliated with KeePass, KeePassXC, Bitwarden or Jolla. Names and trademarks belong to their holders.
