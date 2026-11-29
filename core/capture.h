// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Michele Brami

// The capture rules (R-NEW-1 to R-NEW-5), as plain logic over the vault interface: what a value that
// comes from outside (the clipboard, a typed text, KeeGen) may be, and what happens when it meets the
// value an entry already has. The daemon calls these and adds the gates, the save and the events.
// Values are held in wiping buffers and compared there; a password or a TOTP secret is never copied
// into a text type that does not wipe (R-SEC-5).
#ifndef KEEBOARD_CAPTURE_H
#define KEEBOARD_CAPTURE_H

#include "lockstate.h"
#include "vault.h"

#include <string>
#include <vector>

namespace keeboard {
namespace core {

// Which value a capture request is about. The numbers are on the wire.
enum CapturePart { CapUsername = 1, CapPassword = 2, CapTotp = 3 };

// Largest accepted value per part, in bytes, before trimming; the wire carries at most
// kMaxCaptureValueBytes.
const size_t kMaxCaptureUsernameBytes = 512;
const size_t kMaxCapturePasswordBytes = 1024;
const size_t kMaxCaptureTotpBytes = 2048;
const size_t kMaxCaptureValueBytes = 4096;
// A title is at most this long and holds no control character.
const size_t kMaxTitleBytes = 512;

size_t captureLimit(int part);     // 0 for an unknown part

// What happened to a captured value. The numbers are on the wire.
enum CaptureOutcome {
    OutcomeStored = 0,       // stored in the entry (a request that is only evaluated says: to be stored)
    OutcomeSame = 1,         // the entry has this value already: nothing changed
    OutcomeDiffers = 2,      // the entry has another value: confirm to overwrite
    OutcomeEmpty = 3,        // nothing to store (empty after trimming, and no KeeGen result held)
    OutcomeOneTimeCode = 4,  // a short number: a one-time code, not a TOTP secret
    OutcomeBadTotp = 5,      // neither a Base32 secret nor an otpauth link
    OutcomeBadValue = 6,     // not valid UTF-8, or it holds a control character
    OutcomeConflict = 7,     // the entry was changed in the file in a way that conflicts
    OutcomeSaveFailed = 8,   // the file could not be written; it is as it was
    OutcomeUnsupported = 9,  // this vault cannot hold such a value (feature table)
    OutcomeGone = 10,        // the entry was deleted or moved to the recycle bin in the file
    OutcomeMoved = 11        // the entry sits in another group in the file than the change assumed
};
const char *outcomeName(int outcome);

enum Prepared { PrepOk, PrepEmpty, PrepTooLarge, PrepBadValue, PrepOneTimeCode, PrepBadTotp };

// Trims whitespace and line ends at both ends and checks the value in place. A TOTP value comes out as
// an otpauth link: a link is kept as it is, a bare Base32 secret (spaces, hyphens, lower case and
// padding are tolerated) becomes a link with the defaults of RFC 6238. A secret under 10 bytes is
// refused, and so is a number of up to 10 digits (a one-time code).
Prepared prepareValue(int part, Secret *value);

// A TOTP value (link or Base32) as parameters; false when it cannot be read or the secret is under 10 bytes.
bool totpParams(const Secret &v, TotpParams *out);
// The same secret, algorithm, digits and period.
bool sameParams(const TotpParams &a, const TotpParams &b);

struct CaptureEval {
    int outcome;                        // CaptureOutcome
    uint32_t oldLen, newLen;            // password and TOTP: characters of the password, bytes of the secret
    std::string oldText, newText;       // user names only
    Secret value;                       // what to store: the trimmed value, a link for a TOTP
    CaptureEval() : outcome(OutcomeEmpty), oldLen(0), newLen(0) {}
    ~CaptureEval() { wipeString(oldText); wipeString(newText); }
    CaptureEval(const CaptureEval &) = default;
    CaptureEval &operator=(const CaptureEval &) = default;
};

// The rules of R-NEW-2: empty stored value, store at once; same value, nothing; another value, only
// with `confirm`. `id` empty means an entry that does not exist yet (nothing stored). Reads the
// vault, never changes it.
CaptureEval evaluateCapture(const Vault &vault, const EntryId &id, int part, Secret value, bool confirm);

// Writes a prepared value (CaptureEval::value) into the entry. The vault keeps the old one in its history.
void applyCapture(Vault &vault, const EntryId &id, int part, const Secret &value);

// A comparable form of one part of an entry, for noticing a change made elsewhere: the title, the user
// name, the password or the TOTP (secret, algorithm, digits, period). Empty when the entry lacks it.
Secret partFingerprint(const Vault &vault, const EntryId &id, Part part);

// A value kept in memory for a limited time (the last KeeGen result, R-PWD-5) and wiped when the time is
// over or on request. The clock is injected so that tests need not wait.
class HeldSecret {
public:
    HeldSecret(const Clock &clock, int64_t ttlMs) : clock_(clock), ttlMs_(ttlMs), until_(0), held_(false) {}
    ~HeldSecret() { clear(); }
    void set(const Secret &value);
    // True and a copy while held and not expired; an expired value is wiped here.
    bool get(Secret *out);
    bool held() const { return held_; }
    // Milliseconds until it expires, or -1 when nothing is held.
    int64_t msLeft() const;
    // Wipes the value when its time is over; true when it did.
    bool expireIfDue();
    void clear();

private:
    const Clock &clock_;
    int64_t ttlMs_, until_;
    bool held_;
    Secret value_;
};

}  // namespace core
}  // namespace keeboard

#endif
