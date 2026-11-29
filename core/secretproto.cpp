// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Michele Brami

#include "secretproto.h"
#include "argcheck.h"
#include "capture.h"
#include "appident.h"

#include <string.h>

#include <algorithm>

namespace keeboard {
namespace core {

namespace {

// Tags of the typed fields.
enum Tag { TagU32 = 1, TagBool = 2, TagStr = 3, TagBytes = 4, TagU16List = 5 };

void put32(Secret *out, uint32_t v)
{
    out->push_back(uint8_t(v >> 24));
    out->push_back(uint8_t(v >> 16));
    out->push_back(uint8_t(v >> 8));
    out->push_back(uint8_t(v));
}

void put16(Secret *out, unsigned v)
{
    out->push_back(uint8_t(v >> 8));
    out->push_back(uint8_t(v));
}

uint32_t get32(const uint8_t *p)
{
    return (uint32_t(p[0]) << 24) | (uint32_t(p[1]) << 16) | (uint32_t(p[2]) << 8) | p[3];
}

// Cuts a UTF-8 string to at most `max` bytes at a character boundary.
std::string clip(const std::string &s, size_t max)
{
    if (s.size() <= max)
        return s;
    size_t n = max;
    while (n > 0 && (static_cast<unsigned char>(s[n]) & 0xC0) == 0x80)
        --n;
    return s.substr(0, n);
}

// Marks are pairs of start and length in UTF-16 units; pairs that belong to cut text are dropped by
// the daemon, which knows the text. Here only the count is limited.
std::vector<uint16_t> clipMarks(const std::vector<uint16_t> &m)
{
    std::vector<uint16_t> out(m.begin(), m.begin() + std::min(m.size() & ~size_t(1), kMaxRowMarks * 2));
    return out;
}

void putRow(Writer &w, const Row &r)
{
    w.str(clip(r.id, kMaxRowId));
    w.str(clip(r.title, kMaxRowText));
    w.str(clip(r.username, kMaxRowText));
    w.str(clip(r.icon, kMaxRowId));
    w.str(clip(r.matchField, kMaxRowField));
    w.str(clip(r.matchLabel, kMaxRowText));
    w.u16list(clipMarks(r.titleMarks));
    w.u16list(clipMarks(r.usernameMarks));
    w.boolean(r.forThisApp);
    w.boolean(r.recent);
}

bool getRow(Reader &r, Row *row)
{
    return r.str(&row->id, kMaxRowId) && r.str(&row->title, kMaxRowText) && r.str(&row->username, kMaxRowText) &&
           r.str(&row->icon, kMaxRowId) && r.str(&row->matchField, kMaxRowField) &&
           r.str(&row->matchLabel, kMaxRowText) && r.u16list(&row->titleMarks, kMaxRowMarks * 2) &&
           r.u16list(&row->usernameMarks, kMaxRowMarks * 2) && r.boolean(&row->forThisApp) &&
           r.boolean(&row->recent) && (row->titleMarks.size() % 2) == 0 && (row->usernameMarks.size() % 2) == 0;
}

void putAppRow(Writer &w, const AppRow &r)
{
    w.str(clip(r.id, kMaxRowId));
    w.str(clip(r.title, kMaxRowText));
    w.str(clip(r.username, kMaxRowText));
    w.str(clip(r.group, kMaxGroupPath));
    w.str(clip(r.icon, kMaxRowId));
    w.u32(r.flags);
}

bool getAppRow(Reader &r, AppRow *row)
{
    return r.str(&row->id, kMaxRowId) && r.str(&row->title, kMaxRowText) && r.str(&row->username, kMaxRowText) &&
           r.str(&row->group, kMaxGroupPath) && r.str(&row->icon, kMaxRowId) && r.u32(&row->flags);
}

template <class T>
size_t capped(const std::vector<T> &v, size_t max) { return v.size() > max ? max : v.size(); }

void putDetail(Writer &w, const AppDetail &d)
{
    w.str(clip(d.title, kMaxRowText));
    w.str(clip(d.username, kMaxRowText));
    w.str(clip(d.url, kMaxDetailText));
    w.str(clip(d.notes, kMaxDetailNotes));
    w.str(clip(d.group, kMaxGroupPath));
    w.str(clip(d.icon, kMaxRowId));
    w.u32(d.flags);
    w.u32(d.pendingPart);
    w.u32(d.historyCount);
    w.u32(d.modifiedHigh);
    w.u32(d.modifiedLow);
    size_t n = capped(d.tags, kMaxDetailTags);
    w.u32(uint32_t(n));
    for (size_t i = 0; i < n; ++i)
        w.str(clip(d.tags[i], kMaxDetailText));
    n = capped(d.apps, kMaxDetailApps);
    w.u32(uint32_t(n));
    for (size_t i = 0; i < n; ++i)
        w.str(clip(d.apps[i], kMaxCommandBytes));
    n = capped(d.attachments, kMaxDetailAttach);
    w.u32(uint32_t(n));
    for (size_t i = 0; i < n; ++i)
        w.str(clip(d.attachments[i], kMaxDetailText));
    n = capped(d.fields, kMaxDetailFields);
    w.u32(uint32_t(n));
    for (size_t i = 0; i < n; ++i) {
        w.str(clip(d.fields[i].name, kMaxRowText));
        w.str(clip(d.fields[i].value, kMaxDetailText));
        w.boolean(d.fields[i].isProtected);
    }
}

bool getStrings(Reader &r, std::vector<std::string> *out, size_t maxCount, size_t maxLen)
{
    uint32_t n = 0;
    if (!r.u32(&n) || n > maxCount)
        return false;
    for (uint32_t i = 0; i < n; ++i) {
        std::string t;
        if (!r.str(&t, maxLen))
            return false;
        out->push_back(t);
    }
    return true;
}

bool getDetail(Reader &r, AppDetail *d)
{
    if (!r.str(&d->title, kMaxRowText) || !r.str(&d->username, kMaxRowText) || !r.str(&d->url, kMaxDetailText) ||
        !r.str(&d->notes, kMaxDetailNotes) || !r.str(&d->group, kMaxGroupPath) || !r.str(&d->icon, kMaxRowId) ||
        !r.u32(&d->flags) || !r.u32(&d->pendingPart) || !r.u32(&d->historyCount) || !r.u32(&d->modifiedHigh) ||
        !r.u32(&d->modifiedLow) || !getStrings(r, &d->tags, kMaxDetailTags, kMaxDetailText) ||
        !getStrings(r, &d->apps, kMaxDetailApps, kMaxCommandBytes) ||
        !getStrings(r, &d->attachments, kMaxDetailAttach, kMaxDetailText))
        return false;
    uint32_t n = 0;
    if (!r.u32(&n) || n > kMaxDetailFields)
        return false;
    for (uint32_t i = 0; i < n; ++i) {
        DetailField f;
        if (!r.str(&f.name, kMaxRowText) || !r.str(&f.value, kMaxDetailText) || !r.boolean(&f.isProtected))
            return false;
        d->fields.push_back(f);
    }
    return true;
}

}  // namespace

namespace {
bool isApprovalCode(const std::string &s)
{
    return s.size() == kApprovalCodeDigits && s.find_first_not_of("0123456789") == std::string::npos;
}
}  // namespace

const char *statusName(int s)
{
    static const char *const names[] = {"ok", "locked", "not-selected", "no-value", "not-authorized",
                                        "bad-request", "busy", "not-allowed", "too-large", "internal",
                                        "not-trusted"};
    return s >= 0 && s <= SecNotTrusted ? names[s] : "unknown";
}

const char *reqName(int type)
{
    switch (type) {
    case ReqState: return "state";
    case ReqLock: return "lock";
    case ReqUnlock: return "unlock";
    case ReqSearch: return "search";
    case ReqSelect: return "select";
    case ReqClearSelection: return "clear-selection";
    case ReqGetSelection: return "get-selection";
    case ReqIconPath: return "icon-path";
    case ReqRecent: return "recent";
    case ReqClearRecent: return "clear-recent";
    case ReqRebuildIndex: return "rebuild-index";
    case ReqGetInfo: return "get-info";
    case ReqSetTimeout: return "set-timeout";
    case ReqSetDatabasePath: return "set-database-path";
    case ReqEntryCount: return "entry-count";
    case ReqNewDraft: return "new-draft";
    case ReqSetTitle: return "set-title";
    case ReqUsernameChoices: return "username-choices";
    case ReqKeeGen: return "keegen";
    case ReqSetPart: return "set-part";
    case ReqUsername: return "username";
    case ReqPassword: return "password";
    case ReqTotp: return "totp";
    case ReqField: return "field";
    case ReqEntryFields: return "entry-fields";
    case ReqRememberApp: return "remember-app";
    case ReqSetAppContext: return "set-app-context";
    case ReqNeverList: return "never-list";
    case ReqNeverEdit: return "never-edit";
    case ReqRememberedApps: return "remembered-apps";
    case ReqSubscribe: return "subscribe";
    case ReqAppList: return "app-list";
    case ReqAppGet: return "app-get";
    case ReqAppGroups: return "app-groups";
    case ReqAppSet: return "app-set";
    case ReqAppAct: return "app-act";
    case ReqAppReveal: return "app-reveal";
    case ReqSession: return "session";
    case ReqProve: return "prove";
    case ReqApprove: return "approve";
    case ReqAnswerApproval: return "answer-approval";
    default: return "unknown";
    }
}

bool isSecretRequest(int type)
{
    return (type >= ReqUsername && type <= ReqSetPart) || type == ReqAppSet || type == ReqAppReveal ||
           type == ReqEntryFields;
}

bool isAppRequest(int type)
{
    return type >= ReqAppList && type <= ReqApprove;
}

bool isKeyboardRequest(int type)
{
    return type == ReqAnswerApproval;
}

bool untrustedMayUse(int type)
{
    switch (type) {
    // The state, the unlock and the ways to become trusted.
    case ReqState: case ReqLock: case ReqUnlock: case ReqSubscribe: case ReqSession: case ReqProve: case ReqApprove:
    // Lists, search, titles and icons: no value.
    case ReqSearch: case ReqRecent: case ReqGetSelection: case ReqIconPath: case ReqEntryCount: case ReqAppList:
    case ReqNeverList: case ReqRememberedApps:
    // The app's settings, which work while the vault is locked and touch no entry.
    case ReqGetInfo: case ReqSetTimeout: case ReqSetDatabasePath: case ReqClearRecent: case ReqNeverEdit:
        return true;
    default:
        return false;
    }
}

// ---- frames ----------------------------------------------------------------------------------------
ParseResult parseFrame(const uint8_t *p, size_t n, size_t maxPayload, Frame *out, size_t *consumed)
{
    // Bad bytes are reported as early as they are seen.
    if (n >= 1 && p[0] != 'K')
        return ParseBad;
    if (n >= 2 && p[1] != kProtoVersion)
        return ParseBad;
    if (n >= 3 && p[2] == 0)
        return ParseBad;
    if (n >= 4 && p[3] != 0)
        return ParseBad;
    if (n >= 12 && get32(p + 8) > maxPayload)
        return ParseBad;
    if (n < kFrameHeaderBytes)
        return ParseNeedMore;
    const size_t len = get32(p + 8);
    if (n < kFrameHeaderBytes + len)
        return ParseNeedMore;
    out->type = p[2];
    out->seq = get32(p + 4);
    out->payload = p + kFrameHeaderBytes;
    out->length = len;
    *consumed = kFrameHeaderBytes + len;
    return ParseOk;
}

void encodeFrame(int type, uint32_t seq, const uint8_t *payload, size_t n, Secret *out)
{
    out->clear();
    out->reserve(kFrameHeaderBytes + n);
    out->push_back('K');
    out->push_back(kProtoVersion);
    out->push_back(uint8_t(type));
    out->push_back(0);
    put32(out, seq);
    put32(out, uint32_t(n));
    if (n)
        out->insert(out->end(), payload, payload + n);
}

// ---- typed fields ----------------------------------------------------------------------------------
void Writer::u32(uint32_t v)
{
    out_->push_back(TagU32);
    put32(out_, v);
}

void Writer::boolean(bool v)
{
    out_->push_back(TagBool);
    out_->push_back(v ? 1 : 0);
}

void Writer::str(const std::string &s)
{
    const size_t n = s.size() > 65535 ? 65535 : s.size();
    out_->push_back(TagStr);
    put16(out_, unsigned(n));
    out_->insert(out_->end(), s.begin(), s.begin() + n);
}

void Writer::bytes(const uint8_t *p, size_t n)
{
    out_->push_back(TagBytes);
    put32(out_, uint32_t(n));
    if (n)
        out_->insert(out_->end(), p, p + n);
}

void Writer::u16list(const std::vector<uint16_t> &v)
{
    const size_t n = v.size() > 65535 ? 65535 : v.size();
    out_->push_back(TagU16List);
    put16(out_, unsigned(n));
    for (size_t i = 0; i < n; ++i)
        put16(out_, v[i]);
}

bool Reader::need(size_t n)
{
    if (!ok_ || n > n_ - pos_)
        ok_ = false;
    return ok_;
}

bool Reader::u32(uint32_t *v)
{
    if (!need(5) || p_[pos_] != TagU32) {
        ok_ = false;
        return false;
    }
    *v = get32(p_ + pos_ + 1);
    pos_ += 5;
    return true;
}

bool Reader::boolean(bool *v)
{
    if (!need(2) || p_[pos_] != TagBool || p_[pos_ + 1] > 1) {
        ok_ = false;
        return false;
    }
    *v = p_[pos_ + 1] == 1;
    pos_ += 2;
    return true;
}

bool Reader::str(std::string *s, size_t maxLen)
{
    if (!need(3) || p_[pos_] != TagStr) {
        ok_ = false;
        return false;
    }
    const size_t len = (size_t(p_[pos_ + 1]) << 8) | p_[pos_ + 2];
    if (len > maxLen || !need(3 + len) || !validUtf8(reinterpret_cast<const char *>(p_ + pos_ + 3), len)) {
        ok_ = false;
        return false;
    }
    s->assign(reinterpret_cast<const char *>(p_ + pos_ + 3), len);
    pos_ += 3 + len;
    return true;
}

bool Reader::bytes(Secret *b, size_t maxLen)
{
    if (!need(5) || p_[pos_] != TagBytes) {
        ok_ = false;
        return false;
    }
    const size_t len = get32(p_ + pos_ + 1);
    if (len > maxLen || !need(5 + len)) {
        ok_ = false;
        return false;
    }
    b->assign(p_ + pos_ + 5, p_ + pos_ + 5 + len);
    pos_ += 5 + len;
    return true;
}

bool Reader::u16list(std::vector<uint16_t> *v, size_t maxCount)
{
    if (!need(3) || p_[pos_] != TagU16List) {
        ok_ = false;
        return false;
    }
    const size_t count = (size_t(p_[pos_ + 1]) << 8) | p_[pos_ + 2];
    if (count > maxCount || !need(3 + count * 2)) {
        ok_ = false;
        return false;
    }
    v->clear();
    for (size_t i = 0; i < count; ++i)
        v->push_back(uint16_t((unsigned(p_[pos_ + 3 + i * 2]) << 8) | p_[pos_ + 4 + i * 2]));
    pos_ += 3 + count * 2;
    return true;
}

// ---- requests --------------------------------------------------------------------------------------
bool encodeRequest(const Request &req, uint32_t seq, Secret *out)
{
    Secret body;
    Writer w(&body);
    switch (req.type) {
    case ReqState: case ReqLock: case ReqClearSelection: case ReqGetSelection: case ReqClearRecent:
    case ReqRebuildIndex: case ReqGetInfo: case ReqEntryCount: case ReqSubscribe: case ReqUsernameChoices:
    case ReqNeverList: case ReqRememberedApps: case ReqAppGroups: case ReqSession: case ReqApprove:
        break;
    case ReqProve:
        if (req.password.empty() || req.password.size() > kMaxPasswordBytes)
            return false;
        w.bytes(req.password.data(), req.password.size());
        break;
    case ReqAnswerApproval:
        if (req.number == 0)
            return false;
        w.u32(req.number);
        w.boolean(req.allow);
        break;
    case ReqAppList:
        if (req.flags > kListBin || req.query.size() > kMaxQueryBytes || req.number < 1 || req.number > kMaxRows)
            return false;
        w.u32(req.flags);
        w.str(req.query);
        w.u32(req.offset);
        w.u32(req.number);
        break;
    case ReqAppGet:
        if (req.id.empty() || req.id.size() > kMaxIdBytes)
            return false;
        w.str(req.id);
        break;
    case ReqAppSet:
        if (req.id.empty() || req.id.size() > kMaxIdBytes || req.number < AppTitle || req.number > AppNotes ||
            req.value.size() > kMaxAppValueBytes)
            return false;
        w.str(req.id);
        w.u32(req.number);
        w.bytes(req.value.data(), req.value.size());
        break;
    case ReqAppAct:
        if (req.flags < AppOpMove || req.flags > AppOpKeepTheirs || req.id.size() > kMaxIdBytes ||
            req.name.size() > kMaxGroupPath)
            return false;
        w.u32(req.flags);
        w.str(req.id);
        w.u32(req.number);
        w.str(req.name);
        break;
    case ReqAppReveal:
        if (req.id.empty() || req.id.size() > kMaxIdBytes || req.number < RevealPassword || req.number > RevealField ||
            req.name.size() > kMaxIdBytes)
            return false;
        w.str(req.id);
        w.u32(req.number);
        w.str(req.name);
        break;
    case ReqSetAppContext:
        if (req.flags == 0)
            return false;
        w.u32(req.number);
        w.u32(req.flags);
        break;
    case ReqRememberApp:
        if (req.number < kAppAdd || req.number > kAppRemove || req.id.empty() || req.id.size() > kMaxIdBytes ||
            req.name.size() > kMaxCommandBytes)
            return false;
        w.u32(req.number);
        w.str(req.id);
        w.str(req.name);
        break;
    case ReqNeverEdit:
        if (req.number < kAppAdd || req.number > kAppRemove || req.name.size() > kMaxCommandBytes)
            return false;
        w.u32(req.number);
        w.str(req.name);
        break;
    case ReqNewDraft:
        if (req.title.size() > kMaxTitleBytes || req.app.size() > kMaxAppBytes)
            return false;
        w.str(req.title);
        w.str(req.app);
        break;
    case ReqSetTitle:
        if (req.id.empty() || req.id.size() > kMaxIdBytes || req.title.size() > kMaxTitleBytes)
            return false;
        w.str(req.id);
        w.str(req.title);
        break;
    case ReqKeeGen:
        if (req.id.size() > kMaxIdBytes)
            return false;
        w.u32(req.number);
        w.u32(req.flags);
        w.boolean(req.store);
        w.boolean(req.confirm);
        w.str(req.id);
        break;
    case ReqSetPart:
        if (req.id.empty() || req.id.size() > kMaxIdBytes || req.number < CapUsername || req.number > CapTotp ||
            req.value.size() > kMaxCaptureValueBytes)
            return false;
        w.str(req.id);
        w.u32(req.number);
        w.bytes(req.value.data(), req.value.size());
        w.boolean(req.confirm);
        break;
    case ReqUnlock:
        if (req.password.empty() || req.password.size() > kMaxPasswordBytes)
            return false;
        w.bytes(req.password.data(), req.password.size());
        break;
    case ReqSearch:
        if (req.query.size() > kMaxQueryBytes || req.app.size() > kMaxAppBytes)
            return false;
        w.str(req.query);
        w.str(req.app);
        w.u32(req.number);
        break;
    case ReqSelect: case ReqIconPath:
        if (req.id.empty() || req.id.size() > kMaxIdBytes)
            return false;
        w.str(req.id);
        break;
    case ReqRecent: case ReqSetTimeout:
        w.u32(req.number);
        break;
    case ReqSetDatabasePath:
        if (req.path.size() > kMaxPathBytes)
            return false;
        w.str(req.path);
        break;
    case ReqUsername: case ReqPassword: case ReqTotp: case ReqEntryFields:
        if (req.id.empty() || req.id.size() > kMaxIdBytes)
            return false;
        w.str(req.id);
        break;
    case ReqField:
        if (req.id.empty() || req.id.size() > kMaxIdBytes || req.name.empty() || req.name.size() > kMaxIdBytes)
            return false;
        w.str(req.id);
        w.str(req.name);
        break;
    default:
        return false;
    }
    if (body.size() > kMaxRequestPayload)
        return false;
    encodeFrame(req.type, seq, body.data(), body.size(), out);
    return true;
}

bool decodeRequest(const Frame &f, Request *out)
{
    Reader r(f.payload, f.length);
    Request q;
    q.type = f.type;
    switch (f.type) {
    case ReqState: case ReqLock: case ReqClearSelection: case ReqGetSelection: case ReqClearRecent:
    case ReqRebuildIndex: case ReqGetInfo: case ReqEntryCount: case ReqSubscribe: case ReqUsernameChoices:
    case ReqNeverList: case ReqRememberedApps: case ReqAppGroups: case ReqSession: case ReqApprove:
        break;
    case ReqProve:
        if (!r.bytes(&q.password, kMaxPasswordBytes) || q.password.empty())
            return false;
        break;
    case ReqAnswerApproval:
        if (!r.u32(&q.number) || q.number == 0 || !r.boolean(&q.allow))
            return false;
        break;
    case ReqAppList:
        if (!r.u32(&q.flags) || q.flags > kListBin || !r.str(&q.query, kMaxQueryBytes) || !r.u32(&q.offset) ||
            !r.u32(&q.number) || q.number < 1 || q.number > kMaxRows || checkSearchArgs(q.query, "", int(q.number)) != ResultOk)
            return false;
        break;
    case ReqAppGet:
        if (!r.str(&q.id, kMaxIdBytes) || checkEntryId(q.id) != ResultOk)
            return false;
        break;
    case ReqAppSet:
        if (!r.str(&q.id, kMaxIdBytes) || checkEntryId(q.id) != ResultOk || !r.u32(&q.number) || q.number < AppTitle ||
            q.number > AppNotes || !r.bytes(&q.value, kMaxAppValueBytes))
            return false;
        break;
    case ReqAppAct: {
        uint32_t op = 0;
        if (!r.u32(&op) || op < AppOpMove || op > AppOpKeepTheirs || !r.str(&q.id, kMaxIdBytes) || !r.u32(&q.number) ||
            !r.str(&q.name, kMaxGroupPath))
            return false;
        q.flags = op;
        // Which fields each operation has: nothing else is accepted.
        if (op == AppOpEmptyBin ? !q.id.empty() : checkEntryId(q.id) != ResultOk)
            return false;
        const bool keep = op == AppOpKeepMine || op == AppOpKeepTheirs;
        if (keep ? (q.number < AppTitle || q.number > AppNotes) : q.number != 0)
            return false;
        if (op == AppOpMove ? (q.name.empty() || checkEntryId(q.name) != ResultOk)
            : op == AppOpIcon ? (!q.name.empty() && checkEntryId(q.name) != ResultOk)
            : (op == AppOpAddApp || op == AppOpRemoveApp) ? !validCommandName(q.name)
            : !q.name.empty())
            return false;
        break;
    }
    case ReqAppReveal:
        if (!r.str(&q.id, kMaxIdBytes) || checkEntryId(q.id) != ResultOk || !r.u32(&q.number) || q.number < RevealPassword ||
            q.number > RevealField || !r.str(&q.name, kMaxIdBytes) ||
            (q.number == RevealField ? checkEntryId(q.name) != ResultOk : !q.name.empty()))
            return false;
        break;
    case ReqSetAppContext:
        // A zero pid says "no app"; a zero sequence is never valid (the order of the reports).
        if (!r.u32(&q.number) || !r.u32(&q.flags) || q.flags == 0)
            return false;
        break;
    case ReqRememberApp:
        // An add names no app (the daemon uses the one it recognised); a remove names one, validly.
        if (!r.u32(&q.number) || q.number < kAppAdd || q.number > kAppRemove || !r.str(&q.id, kMaxIdBytes) ||
            checkEntryId(q.id) != ResultOk || !r.str(&q.name, kMaxCommandBytes) ||
            (q.number == kAppAdd ? !q.name.empty() : !validCommandName(q.name)))
            return false;
        break;
    case ReqNeverEdit:
        if (!r.u32(&q.number) || q.number < kAppAdd || q.number > kAppRemove || !r.str(&q.name, kMaxCommandBytes) ||
            (q.number == kAppAdd ? !q.name.empty() : !validCommandName(q.name)))
            return false;
        break;
    case ReqNewDraft:
        if (!r.str(&q.title, kMaxTitleBytes) || !r.str(&q.app, kMaxAppBytes))
            return false;
        break;
    case ReqSetTitle:
        if (!r.str(&q.id, kMaxIdBytes) || checkEntryId(q.id) != ResultOk || !r.str(&q.title, kMaxTitleBytes))
            return false;
        break;
    case ReqKeeGen:
        if (!r.u32(&q.number) || !r.u32(&q.flags) || !r.boolean(&q.store) || !r.boolean(&q.confirm) ||
            !r.str(&q.id, kMaxIdBytes) || (!q.id.empty() && checkEntryId(q.id) != ResultOk))
            return false;
        break;
    case ReqSetPart:
        // The size of the value for its part, and its content, are the service's to judge.
        if (!r.str(&q.id, kMaxIdBytes) || checkEntryId(q.id) != ResultOk || !r.u32(&q.number) ||
            q.number < CapUsername || q.number > CapTotp || !r.bytes(&q.value, kMaxCaptureValueBytes) ||
            !r.boolean(&q.confirm))
            return false;
        break;
    case ReqUnlock:
        // Only the size is checked here; the content is checked by the service (checkPassword).
        if (!r.bytes(&q.password, kMaxPasswordBytes) || q.password.empty())
            return false;
        break;
    case ReqSearch:
        if (!r.str(&q.query, kMaxQueryBytes) || !r.str(&q.app, kMaxAppBytes) || !r.u32(&q.number))
            return false;
        break;
    case ReqSelect: case ReqIconPath:
        if (!r.str(&q.id, kMaxIdBytes) || q.id.empty())
            return false;
        break;
    case ReqRecent: case ReqSetTimeout:
        if (!r.u32(&q.number))
            return false;
        break;
    case ReqSetDatabasePath:
        if (!r.str(&q.path, kMaxPathBytes))
            return false;
        break;
    case ReqUsername: case ReqPassword: case ReqTotp: case ReqEntryFields:
        if (!r.str(&q.id, kMaxIdBytes) || checkEntryId(q.id) != ResultOk)
            return false;
        break;
    case ReqField:
        if (!r.str(&q.id, kMaxIdBytes) || !r.str(&q.name, kMaxIdBytes) || checkEntryId(q.id) != ResultOk ||
            checkEntryId(q.name) != ResultOk)
            return false;
        break;
    default:
        return false;
    }
    if (!r.done())
        return false;
    out->type = q.type;
    out->id = q.id;
    out->name = q.name;
    out->query = q.query;
    out->app = q.app;
    out->path = q.path;
    out->number = q.number;
    out->password.swap(q.password);
    out->title = q.title;
    out->value.swap(q.value);
    out->confirm = q.confirm;
    out->store = q.store;
    out->offset = q.offset;
    out->flags = q.flags;
    out->allow = q.allow;
    return true;
}

// ---- replies ---------------------------------------------------------------------------------------
void encodeReply(int reqType, uint32_t seq, const Response &resp, Secret *out)
{
    Secret body;
    Writer w(&body);
    int status = resp.status;
    uint32_t kind = resp.kind, extra = resp.extra;
    size_t valueLen = resp.value.size();
    if (isSecretRequest(reqType)) {
        if (valueLen > kMaxSecretValueBytes) {
            status = SecTooLarge;
        }
        if (status != SecOk) {
            kind = KindNone;
            extra = 0;
            valueLen = 0;
        }
    }
    const bool putValue = reqType != ReqKeeGen || status == SecOk;
    w.u32(uint32_t(status));
    const bool ok = status == 0;
    switch (reqType) {
    case ReqState:
        if (ok) {
            w.u32(resp.state);
            w.u32(resp.reason);
        }
        break;
    case ReqSearch: case ReqRecent:
        if (ok) {
            const size_t n = resp.rows.size() > kMaxRows ? kMaxRows : resp.rows.size();
            w.u32(uint32_t(n));
            for (size_t i = 0; i < n; ++i)
                putRow(w, resp.rows[i]);
        }
        break;
    case ReqGetSelection:
        if (ok) {
            w.boolean(resp.present);
            if (resp.present) {
                w.str(clip(resp.id, kMaxRowId));
                w.str(clip(resp.title, kMaxRowText));
                w.str(clip(resp.username, kMaxRowText));
                w.boolean(resp.hasTotp);
                w.boolean(resp.draft);
                w.boolean(resp.saved);
                w.boolean(resp.hasUsername);
                w.boolean(resp.hasPassword);
                w.boolean(resp.pending);
                w.boolean(resp.pendingConflict);
            }
        }
        break;
    case ReqNewDraft:
        if (ok)
            w.str(clip(resp.id, kMaxRowId));
        break;
    case ReqUsernameChoices:
        if (ok) {
            w.str(clip(resp.text, kMaxRowText));
            const size_t n = resp.choices.size() > kMaxChoices ? kMaxChoices : resp.choices.size();
            w.u32(uint32_t(n));
            for (size_t i = 0; i < n; ++i)
                w.str(clip(resp.choices[i], kMaxRowText));
        }
        break;
    case ReqSetPart: case ReqKeeGen:
        if (ok) {
            w.u32(resp.outcome);
            w.u32(resp.flags);
            w.u32(resp.oldLen);
            w.u32(resp.newLen);
            w.str(clip(resp.oldText, kMaxRowText));
            w.str(clip(resp.newText, kMaxRowText));
            if (reqType == ReqKeeGen)
                w.bytes(resp.value.data(), putValue ? valueLen : 0);
        }
        break;
    case ReqAppList:
        if (ok) {
            const size_t n = capped(resp.appRows, kMaxRows);
            w.u32(resp.number);
            w.u32(uint32_t(n));
            for (size_t i = 0; i < n; ++i)
                putAppRow(w, resp.appRows[i]);
        }
        break;
    case ReqAppGet:
        if (ok)
            putDetail(w, resp.detail);
        break;
    case ReqEntryFields:
        if (ok) {
            const size_t n = capped(resp.fields, kMaxEntryFields);
            w.u32(uint32_t(n));
            for (size_t i = 0; i < n; ++i) {
                w.str(clip(resp.fields[i].name, kMaxRowText));
                w.str(resp.fields[i].isProtected ? std::string() : clip(resp.fields[i].value, kMaxDetailText));
                w.boolean(resp.fields[i].isProtected);
            }
        }
        break;
    case ReqAppGroups:
        if (ok) {
            const size_t n = capped(resp.groupRows, kMaxGroupRows);
            w.u32(uint32_t(n));
            for (size_t i = 0; i < n; ++i) {
                w.str(clip(resp.groupRows[i].path, kMaxGroupPath));
                w.str(clip(resp.groupRows[i].icon, kMaxRowId));
                w.boolean(resp.groupRows[i].isBin);
            }
        }
        break;
    case ReqAppSet: case ReqAppAct:
        if (ok) {
            w.u32(resp.outcome);
            w.u32(resp.flags);
            w.u32(resp.oldLen);
            w.u32(resp.newLen);
            w.str(clip(resp.oldText, kMaxRowText));
            w.str(clip(resp.newText, kMaxRowText));
            if (reqType == ReqAppAct)
                w.u32(resp.number);
        }
        break;
    case ReqSetAppContext:
        if (ok) {
            w.boolean(resp.present);
            w.str(clip(resp.text, kMaxDisplayBytes));
            w.boolean(resp.neverApp);
        }
        break;
    case ReqNeverList:
        if (ok) {
            const size_t n = resp.names.size() > kMaxNames ? kMaxNames : resp.names.size();
            w.u32(uint32_t(n));
            for (size_t i = 0; i < n; ++i)
                w.str(clip(resp.names[i], kMaxCommandBytes));
        }
        break;
    case ReqRememberedApps:
        if (ok) {
            const size_t n = resp.links.size() > kMaxLinks ? kMaxLinks : resp.links.size();
            w.u32(resp.number);
            w.u32(uint32_t(n));
            for (size_t i = 0; i < n; ++i) {
                w.str(clip(resp.links[i].id, kMaxRowId));
                w.str(clip(resp.links[i].title, kMaxRowText));
                w.str(clip(resp.links[i].command, kMaxCommandBytes));
                w.str(clip(resp.links[i].display, kMaxDisplayBytes));
            }
        }
        break;
    case ReqIconPath:
        if (ok)
            w.str(clip(resp.text, kMaxPathBytes));
        break;
    case ReqGetInfo:
        if (ok) {
            w.str(clip(resp.text, 64));
            w.u32(resp.number);
            w.str(clip(resp.path, kMaxPathBytes));
            w.str(clip(resp.backend, 64));
            w.str(clip(resp.format, 32));
            w.str(clip(resp.rounds, 20));
        }
        break;
    case ReqEntryCount:
        if (ok)
            w.u32(resp.number);
        break;
    case ReqApprove:
        if (ok) {
            w.u32(resp.number);
            w.str(clip(resp.text, kApprovalCodeDigits));
            w.u32(resp.extra);
            w.boolean(resp.present);
        }
        break;
    case ReqUsername: case ReqPassword: case ReqTotp: case ReqField: case ReqAppReveal:
        if (ok) {
            w.u32(kind);
            w.u32(extra);
            w.bytes(resp.value.data(), valueLen);
        }
        break;
    default:     // lock, unlock, select, clear-selection, clear-recent, rebuild-index, set-*, subscribe
        break;
    }
    encodeFrame(MsgReply, seq, body.data(), body.size(), out);
}

bool decodeReply(int reqType, const Frame &f, Response *out)
{
    if (f.type != MsgReply)
        return false;
    Reader r(f.payload, f.length);
    Response x;
    uint32_t status = 0;
    if (!r.u32(&status) || status > 255)
        return false;
    x.status = int(status);
    const bool ok = status == 0;
    switch (reqType) {
    case ReqState:
        if (ok && (!r.u32(&x.state) || !r.u32(&x.reason)))
            return false;
        break;
    case ReqSearch: case ReqRecent:
        if (ok) {
            uint32_t n = 0;
            if (!r.u32(&n) || n > kMaxRows)
                return false;
            for (uint32_t i = 0; i < n; ++i) {
                Row row;
                if (!getRow(r, &row))
                    return false;
                x.rows.push_back(row);
            }
        }
        break;
    case ReqGetSelection:
        if (ok) {
            if (!r.boolean(&x.present))
                return false;
            if (x.present && (!r.str(&x.id, kMaxRowId) || !r.str(&x.title, kMaxRowText) ||
                              !r.str(&x.username, kMaxRowText) || !r.boolean(&x.hasTotp) || !r.boolean(&x.draft) ||
                              !r.boolean(&x.saved) || !r.boolean(&x.hasUsername) || !r.boolean(&x.hasPassword) ||
                              !r.boolean(&x.pending) || !r.boolean(&x.pendingConflict)))
                return false;
        }
        break;
    case ReqNewDraft:
        if (ok && !r.str(&x.id, kMaxRowId))
            return false;
        break;
    case ReqUsernameChoices:
        if (ok) {
            uint32_t n = 0;
            if (!r.str(&x.text, kMaxRowText) || !r.u32(&n) || n > kMaxChoices)
                return false;
            for (uint32_t i = 0; i < n; ++i) {
                std::string c;
                if (!r.str(&c, kMaxRowText))
                    return false;
                x.choices.push_back(c);
            }
        }
        break;
    case ReqSetPart: case ReqKeeGen:
        if (ok) {
            if (!r.u32(&x.outcome) || !r.u32(&x.flags) || !r.u32(&x.oldLen) || !r.u32(&x.newLen) ||
                !r.str(&x.oldText, kMaxRowText) || !r.str(&x.newText, kMaxRowText) || x.outcome > OutcomeMoved)
                return false;
            if (reqType == ReqKeeGen && !r.bytes(&x.value, kMaxSecretValueBytes))
                return false;
        }
        break;
    case ReqAppList:
        if (ok) {
            uint32_t n = 0;
            if (!r.u32(&x.number) || !r.u32(&n) || n > kMaxRows)
                return false;
            for (uint32_t i = 0; i < n; ++i) {
                AppRow row;
                if (!getAppRow(r, &row))
                    return false;
                x.appRows.push_back(row);
            }
        }
        break;
    case ReqAppGet:
        if (ok && !getDetail(r, &x.detail))
            return false;
        break;
    case ReqEntryFields:
        if (ok) {
            uint32_t n = 0;
            if (!r.u32(&n) || n > kMaxEntryFields)
                return false;
            for (uint32_t i = 0; i < n; ++i) {
                DetailField f;
                if (!r.str(&f.name, kMaxRowText) || !r.str(&f.value, kMaxDetailText) || !r.boolean(&f.isProtected))
                    return false;
                x.fields.push_back(f);
            }
        }
        break;
    case ReqAppGroups:
        if (ok) {
            uint32_t n = 0;
            if (!r.u32(&n) || n > kMaxGroupRows)
                return false;
            for (uint32_t i = 0; i < n; ++i) {
                GroupRow g;
                if (!r.str(&g.path, kMaxGroupPath) || !r.str(&g.icon, kMaxRowId) || !r.boolean(&g.isBin))
                    return false;
                x.groupRows.push_back(g);
            }
        }
        break;
    case ReqAppSet: case ReqAppAct:
        if (ok) {
            if (!r.u32(&x.outcome) || !r.u32(&x.flags) || !r.u32(&x.oldLen) || !r.u32(&x.newLen) ||
                !r.str(&x.oldText, kMaxRowText) || !r.str(&x.newText, kMaxRowText) || x.outcome > OutcomeMoved)
                return false;
            if (reqType == ReqAppAct && !r.u32(&x.number))
                return false;
        }
        break;
    case ReqSetAppContext:
        if (ok && (!r.boolean(&x.present) || !r.str(&x.text, kMaxDisplayBytes) || !r.boolean(&x.neverApp)))
            return false;
        break;
    case ReqNeverList:
        if (ok) {
            uint32_t n = 0;
            if (!r.u32(&n) || n > kMaxNames)
                return false;
            for (uint32_t i = 0; i < n; ++i) {
                std::string c;
                if (!r.str(&c, kMaxCommandBytes))
                    return false;
                x.names.push_back(c);
            }
        }
        break;
    case ReqRememberedApps:
        if (ok) {
            uint32_t n = 0;
            if (!r.u32(&x.number) || !r.u32(&n) || n > kMaxLinks)
                return false;
            for (uint32_t i = 0; i < n; ++i) {
                AppLink l;
                if (!r.str(&l.id, kMaxRowId) || !r.str(&l.title, kMaxRowText) || !r.str(&l.command, kMaxCommandBytes) ||
                    !r.str(&l.display, kMaxDisplayBytes))
                    return false;
                x.links.push_back(l);
            }
        }
        break;
    case ReqIconPath:
        if (ok && !r.str(&x.text, kMaxPathBytes))
            return false;
        break;
    case ReqGetInfo:
        if (ok && (!r.str(&x.text, 64) || !r.u32(&x.number) || !r.str(&x.path, kMaxPathBytes) ||
                   !r.str(&x.backend, 64) || !r.str(&x.format, 32) || !r.str(&x.rounds, 20)))
            return false;
        break;
    case ReqEntryCount:
        if (ok && !r.u32(&x.number))
            return false;
        break;
    case ReqApprove:
        if (ok && (!r.u32(&x.number) || !r.str(&x.text, kApprovalCodeDigits) || !r.u32(&x.extra) ||
                   !r.boolean(&x.present) || (!x.text.empty() && !isApprovalCode(x.text))))
            return false;
        break;
    case ReqUsername: case ReqPassword: case ReqTotp: case ReqField: case ReqAppReveal:
        if (ok) {
            if (!r.u32(&x.kind) || !r.u32(&x.extra) || !r.bytes(&x.value, kMaxSecretValueBytes) || x.kind > KindTotp)
                return false;
        }
        break;
    default:
        break;
    }
    if (!r.done())
        return false;
    out->status = x.status;
    out->state = x.state;
    out->reason = x.reason;
    out->rows.swap(x.rows);
    out->present = x.present;
    out->id = x.id;
    out->title = x.title;
    out->username = x.username;
    out->hasTotp = x.hasTotp;
    out->text = x.text;
    out->number = x.number;
    out->path = x.path;
    out->backend = x.backend;
    out->format = x.format;
    out->rounds = x.rounds;
    out->kind = x.kind;
    out->extra = x.extra;
    out->value.swap(x.value);
    out->draft = x.draft;
    out->saved = x.saved;
    out->hasUsername = x.hasUsername;
    out->hasPassword = x.hasPassword;
    out->pending = x.pending;
    out->pendingConflict = x.pendingConflict;
    out->neverApp = x.neverApp;
    out->outcome = x.outcome;
    out->flags = x.flags;
    out->oldLen = x.oldLen;
    out->newLen = x.newLen;
    out->oldText = x.oldText;
    out->newText = x.newText;
    out->choices = x.choices;
    out->names = x.names;
    out->links = x.links;
    out->appRows = x.appRows;
    out->fields = x.fields;
    out->groupRows = x.groupRows;
    out->detail = x.detail;
    return true;
}

void encodeError(uint32_t seq, int secretStatus, Secret *out)
{
    Secret body;
    Writer w(&body);
    w.u32(uint32_t(secretStatus));
    encodeFrame(MsgError, seq, body.data(), body.size(), out);
}

bool decodeError(const Frame &f, int *secretStatus)
{
    if (f.type != MsgError)
        return false;
    Reader r(f.payload, f.length);
    uint32_t s = 0;
    if (!r.u32(&s) || !r.done() || s == SecOk || s > SecNotTrusted)
        return false;
    *secretStatus = int(s);
    return true;
}

void encodeEvent(const Event &e, Secret *out)
{
    Secret body;
    Writer w(&body);
    w.u32(uint32_t(e.kind));
    if (e.kind == EvState) {
        w.u32(e.state);
        w.u32(e.reason);
    } else if (e.kind == EvSelection) {
        w.boolean(e.present);
    } else if (e.kind == EvApprovalRequest) {
        w.u32(e.serial);
        w.str(e.code);
        w.u32(e.seconds);
    } else if (e.kind == EvApproval) {
        w.u32(e.serial);
        w.u32(e.outcome);
    }
    // EvDraft and EvReloaded have no field.
    encodeFrame(MsgEvent, 0, body.data(), body.size(), out);
}

bool decodeEvent(const Frame &f, Event *out)
{
    if (f.type != MsgEvent)
        return false;
    Reader r(f.payload, f.length);
    uint32_t kind = 0;
    Event e;
    if (!r.u32(&kind))
        return false;
    e.kind = int(kind);
    if (kind == EvState) {
        if (!r.u32(&e.state) || !r.u32(&e.reason) || e.state > 2 || e.reason > 5)
            return false;
    } else if (kind == EvSelection) {
        if (!r.boolean(&e.present))
            return false;
    } else if (kind == EvApprovalRequest) {
        if (!r.u32(&e.serial) || e.serial == 0 || !r.str(&e.code, kApprovalCodeDigits) || !isApprovalCode(e.code) ||
            !r.u32(&e.seconds))
            return false;
    } else if (kind == EvApproval) {
        if (!r.u32(&e.serial) || e.serial == 0 || !r.u32(&e.outcome) || e.outcome < ApprovalApproved ||
            e.outcome > ApprovalCancelled)
            return false;
    } else if (kind == EvDraft || kind == EvReloaded) {
        // nothing more
    } else {
        return false;
    }
    if (!r.done())
        return false;
    *out = e;
    return true;
}

void encodeHello(Secret *out)
{
    encodeFrame(MsgHello, 0, 0, 0, out);
}

bool decodeHello(const Frame &f)
{
    return f.type == MsgHello && f.length == 0 && f.seq == 0;
}

}  // namespace core
}  // namespace keeboard
