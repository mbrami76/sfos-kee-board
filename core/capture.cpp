// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Michele Brami

#include "capture.h"
#include "argcheck.h"
#include "totp.h"

#include <string.h>

namespace keeboard {
namespace core {

namespace {

bool isSpace(uint8_t c)
{
    return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\v' || c == '\f';
}

void trim(Secret *v)
{
    size_t b = 0, e = v->size();
    while (b < e && isSpace((*v)[b]))
        ++b;
    while (e > b && isSpace((*v)[e - 1]))
        --e;
    if (b == 0 && e == v->size())
        return;
    // Moved inside the buffer and the tail overwritten, so no copy of the untrimmed value stays.
    memmove(v->data(), v->data() + b, e - b);
    wipeMem(v->data() + (e - b), v->size() - (e - b));
    v->resize(e - b);
}

bool hasControl(const Secret &v)
{
    for (size_t i = 0; i < v.size(); ++i)
        if (v[i] < 0x20 || v[i] == 0x7f)
            return true;
    return false;
}

uint32_t codePoints(const Secret &v)
{
    uint32_t n = 0;
    for (size_t i = 0; i < v.size(); ++i)
        if ((v[i] & 0xC0) != 0x80)
            ++n;
    return n;
}

std::string str(const Secret &v) { return std::string(v.begin(), v.end()); }

// Parses an otpauth link or a bare secret; false for anything that is not a usable TOTP secret.
}  // namespace

bool totpParams(const Secret &v, TotpParams *out)
{
    std::string s = str(v);
    bool ok = true;
    try {
        *out = parseOtpValue(s);
    } catch (const Error &) {
        ok = false;
    }
    wipeString(s);
    return ok && out->secret.size() >= 10;
}

bool sameParams(const TotpParams &a, const TotpParams &b)
{
    return a.secret == b.secret && a.algorithm == b.algorithm && a.digits == b.digits && a.period == b.period;
}

size_t captureLimit(int part)
{
    switch (part) {
    case CapUsername: return kMaxCaptureUsernameBytes;
    case CapPassword: return kMaxCapturePasswordBytes;
    case CapTotp: return kMaxCaptureTotpBytes;
    default: return 0;
    }
}

const char *outcomeName(int o)
{
    static const char *const names[] = {"stored", "same", "differs", "empty", "one-time-code", "bad-totp",
                                        "bad-value", "conflict", "save-failed", "unsupported", "gone", "moved"};
    return o >= 0 && o <= OutcomeMoved ? names[o] : "unknown";
}

Prepared prepareValue(int part, Secret *value)
{
    const size_t limit = captureLimit(part);
    if (limit == 0)
        return PrepBadValue;
    if (value->size() > limit)
        return PrepTooLarge;
    trim(value);
    if (value->empty())
        return PrepEmpty;
    if (!validUtf8(reinterpret_cast<const char *>(value->data()), value->size()) || hasControl(*value))
        return PrepBadValue;
    if (part != CapTotp)
        return PrepOk;

    static const char kLink[] = "otpauth://";
    if (value->size() >= sizeof kLink - 1 && memcmp(value->data(), kLink, sizeof kLink - 1) == 0) {
        TotpParams p;
        return totpParams(*value, &p) ? PrepOk : PrepBadTotp;
    }
    // A number of up to ten digits (spaces allowed) is a one-time code.
    size_t digits = 0;
    bool numeric = true;
    for (size_t i = 0; i < value->size(); ++i) {
        const uint8_t c = (*value)[i];
        if (c >= '0' && c <= '9')
            ++digits;
        else if (c != ' ')
            numeric = false;
    }
    if (numeric && digits > 0 && digits <= 10)
        return PrepOneTimeCode;
    // A bare Base32 secret: the alphabet only, tolerating spaces, hyphens, padding and lower case.
    Secret b32;
    for (size_t i = 0; i < value->size(); ++i) {
        uint8_t c = (*value)[i];
        if (c == ' ' || c == '-' || c == '=')
            continue;
        if (c >= 'a' && c <= 'z')
            c = uint8_t(c - 'a' + 'A');
        if (!((c >= 'A' && c <= 'Z') || (c >= '2' && c <= '7')))
            return PrepBadTotp;
        b32.push_back(c);
    }
    static const char kHead[] = "otpauth://totp/KeeBoard?secret=";
    static const char kTail[] = "&period=30&digits=6&algorithm=SHA1";
    Secret link(kHead, kHead + sizeof kHead - 1);
    link.insert(link.end(), b32.begin(), b32.end());
    link.insert(link.end(), kTail, kTail + sizeof kTail - 1);
    TotpParams p;
    if (!totpParams(link, &p))
        return PrepBadTotp;
    value->swap(link);
    return PrepOk;
}

CaptureEval evaluateCapture(const Vault &vault, const EntryId &id, int part, Secret value, bool confirm)
{
    CaptureEval r;
    if (part == CapTotp && !vault.capabilities().totp) {
        r.outcome = OutcomeUnsupported;
        return r;
    }
    switch (prepareValue(part, &value)) {
    case PrepOk: break;
    case PrepEmpty: r.outcome = OutcomeEmpty; return r;
    case PrepOneTimeCode: r.outcome = OutcomeOneTimeCode; return r;
    case PrepBadTotp: r.outcome = OutcomeBadTotp; return r;
    default: r.outcome = OutcomeBadValue; return r;
    }
    bool have = false, same = false;
    if (!id.empty()) {
        if (part == CapUsername) {
            EntryInfo e = vault.info(id);
            have = !e.username.empty();
            same = have && e.username == str(value);
            if (have && !same) {
                r.oldText = e.username;
                r.newText = str(value);
            }
        } else if (part == CapPassword) {
            const Secret old = vault.password(id);
            have = !old.empty();
            same = have && old == value;
            r.oldLen = codePoints(old);
        } else {
            TotpParams stored, incoming;
            have = vault.totp(id, stored);
            totpParams(value, &incoming);
            same = have && sameParams(stored, incoming);
            r.oldLen = uint32_t(stored.secret.size());
        }
    }
    r.newLen = part == CapPassword ? codePoints(value) : 0;
    if (part == CapTotp) {
        TotpParams incoming;
        totpParams(value, &incoming);
        r.newLen = uint32_t(incoming.secret.size());
    }
    if (part == CapUsername)
        r.oldLen = r.newLen = 0;
    if (!have) {
        r.outcome = OutcomeStored;
        r.oldLen = 0;
    } else if (same) {
        r.outcome = OutcomeSame;
    } else {
        r.outcome = confirm ? OutcomeStored : OutcomeDiffers;
    }
    if (r.outcome == OutcomeStored)
        r.value.swap(value);
    if (r.outcome != OutcomeDiffers && part == CapUsername) {
        wipeString(r.oldText);
        wipeString(r.newText);
    }
    return r;
}

void applyCapture(Vault &vault, const EntryId &id, int part, const Secret &value)
{
    switch (part) {
    case CapUsername: vault.setPart(id, PartUsername, value); break;
    case CapPassword: vault.setPart(id, PartPassword, value); break;
    case CapTotp: vault.setPart(id, PartTotp, value); break;
    default: throw Error(ErrUsage, "unknown part");
    }
}

Secret partFingerprint(const Vault &vault, const EntryId &id, Part part)
{
    switch (part) {
    case PartTitle: {
        const std::string t = vault.info(id).title;
        return Secret(t.begin(), t.end());
    }
    case PartUsername: {
        const std::string t = vault.info(id).username;
        return Secret(t.begin(), t.end());
    }
    case PartPassword: return vault.password(id);
    case PartTotp: {
        TotpParams p;
        if (!vault.totp(id, p))
            return Secret();
        Secret out(p.secret.begin(), p.secret.end());
        const std::string tail = "|" + p.algorithm + "|" + std::to_string(p.digits) + "|" + std::to_string(p.period);
        out.insert(out.end(), tail.begin(), tail.end());
        return out;
    }
    case PartUrl: {
        const std::string t = vault.info(id).url;
        return Secret(t.begin(), t.end());
    }
    case PartNotes: {
        const std::string t = vault.info(id).notes;
        return Secret(t.begin(), t.end());
    }
    default: return Secret();
    }
}

void HeldSecret::set(const Secret &value)
{
    value_ = value;
    held_ = true;
    until_ = clock_.nowMs() + ttlMs_;
}

bool HeldSecret::get(Secret *out)
{
    expireIfDue();
    if (!held_)
        return false;
    *out = value_;
    return true;
}

int64_t HeldSecret::msLeft() const
{
    if (!held_)
        return -1;
    const int64_t left = until_ - clock_.nowMs();
    return left > 0 ? left : 0;
}

bool HeldSecret::expireIfDue()
{
    if (held_ && clock_.nowMs() >= until_) {
        clear();
        return true;
    }
    return false;
}

void HeldSecret::clear()
{
    // The buffer is overwritten when it is released (Secret); the vector is emptied and its storage freed.
    Secret().swap(value_);
    held_ = false;
}

}  // namespace core
}  // namespace keeboard
