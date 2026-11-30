# Contributing

Bug reports, translations, documentation and code are welcome. Vulnerabilities are reported as described in [SECURITY.md](SECURITY.md), not as public issues.

## Reports

An issue names the Kee-Board version, the Sailfish OS version, the device, the steps and the expected and actual result. Real databases, passwords, one-time secrets, e-mail addresses and screenshots of private data are never attached.

## Proposals

For a large change (a new backend, a change of the protocol, of a security rule or of a requirement) an issue is opened first. The [roadmap](docs/roadmap.md) and the [design choices](docs/design.md) give the background.

A pull request covers one topic. A change is accepted when:

- the host tests pass;
- changed behaviour has tests;
- the documents describe the new behaviour, including [requirements.md](docs/requirements.md);
- test data is invented (name `alex`, address `alex@example.org`).

## Build and test

The Sailfish SDK commands are in the [README](README.md#building). The host tests need neither a phone nor an emulator.

## Code style

- C++11; no Qt in `core/` and `client/`.
- Four spaces; braces and naming as in the surrounding file.
- English and ASCII in source and build files. Comments explain why. A unit that implements a requirement cites its number (`R-FMT-3`).
- Every source file starts with an SPDX licence identifier and a copyright line.
- Secrets live in the wiping types of `core/secret.h`, never in a Qt string, a QML property or a log.
- Screen sizes come from the screen or from millimetres, never from pixel counts. Touch targets are at least 9 mm (R-LAY-6).
- New dependencies need an issue first, with their licence.

## Translations

Files: `app/translations/sfos-keeboard-<language>.ts` and `layout/translations/sfos-keeboard-layout-<language>.ts`. English is the source; English and Italian have been reviewed by a native Italian speaker. French, German, Spanish and Portuguese are machine drafts, to be marked as such until a native speaker has reviewed them. Corrections by native speakers are welcome. Every message of a file is complete, and texts are checked on screen because long words may not fit.

## Licence of contributions

Kee-Board is GPL-3.0-or-later. A contribution is submitted under the same licence (inbound equals outbound), and the contributor has the right to submit it. Third-party code or assets are added only with a compatible licence, their notice and an entry in [credits](docs/credits.md).

## AI-generated code

- A pull request that includes AI-generated code, text or assets says so.
- The contributor is responsible for it and has to be able to explain it.
- Licence compatibility is checked as for any other contribution.
- The same review and test rules apply.
