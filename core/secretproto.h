// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Michele Brami

// The wire protocol of the daemon's private socket (docs/daemon-api.md). Plain C++: the daemon, the
// client library, kbctl and the tests share it. Every parser is bounded: a frame has a hard size cap,
// a string has a cap, a list has a cap, and a hostile or buggy peer cannot make a reader allocate or
// read beyond them.
//
// Frame (12 bytes header, then the payload):
//   0   'K'
//   1   version, 6 (a frame of another version is bad: client and daemon of one package speak the same one)
//   2   type: a request (1 to 40), or a reply, error, event or hello (0x80 and up)
//   3   flags, 0
//   4   u32 big endian: sequence number; a reply carries the one of its request; events and hello 0
//   8   u32 big endian: payload length, at most the cap for the direction
// Payload: typed fields, each a tag byte and its value (see Writer and Reader). A message has a fixed
// list of fields; a missing, extra or mistyped field makes the message bad.
//
// Modes: one request and one reply per connection; `subscribe`: the connection stays open and the
// daemon pushes small events (no entry text, no entry id); or `session` (the app only): the connection
// stays open, takes one request at a time and carries the trust the user gave it (R-SEC-11). The daemon sends a hello frame first, which
// the client uses to check who it is talking to (the kernel attaches the sender's credentials to it).
#ifndef KEEBOARD_SECRETPROTO_H
#define KEEBOARD_SECRETPROTO_H

#include "secret.h"

#include <stddef.h>
#include <stdint.h>
#include <string>
#include <vector>

namespace keeboard {
namespace core {

const uint8_t kProtoVersion = 6;
const size_t kFrameHeaderBytes = 12;
// Caps of the payload per direction. The longest request is a database path (4096) or a master
// password (1024); the longest reply is a list of 100 rows or a secret value (64 KiB).
const size_t kMaxRequestPayload = 8192;
const size_t kMaxReplyPayload = 256 * 1024;
const size_t kMaxSecretValueBytes = 65536;
// Row limits (per field, in bytes of UTF-8) and the highest row count.
const size_t kMaxRowId = 256;
const size_t kMaxRowText = 512;       // title, user name, label
const size_t kMaxRowField = 32;       // name of the matched field
const size_t kMaxRowMarks = 32;       // pairs of start and length per text
const size_t kMaxRows = 100;
const size_t kMaxChoices = 3;         // user names offered besides the default one (R-NEW-10)
const size_t kMaxNames = 200;         // names of the never list in one reply
const size_t kMaxLinks = 100;         // remembered-app pairs in one reply
// The app's entry replies (T11).
const size_t kMaxGroupRows = 200;     // groups in one reply
const size_t kMaxGroupPath = 512;
const size_t kMaxDetailNotes = 16384; // notes shown by app-get; a longer text is cut and flagged
const size_t kMaxDetailText = 512;    // url, field values, tag, attachment name in app-get
const size_t kMaxDetailFields = 64, kMaxDetailTags = 32, kMaxDetailApps = 16, kMaxDetailAttach = 16;
const size_t kMaxAppValueBytes = 4096;    // the value of app-set, before trimming
const size_t kMaxEntryFields = kMaxDetailFields + 2;     // entry-fields: the named fields, URL and notes

enum MsgType {
    ReqState = 1, ReqLock = 2, ReqUnlock = 3, ReqSearch = 4, ReqSelect = 5, ReqClearSelection = 6,
    ReqGetSelection = 7, ReqIconPath = 8, ReqRecent = 9, ReqClearRecent = 10, ReqRebuildIndex = 11,
    ReqGetInfo = 12, ReqSetTimeout = 13, ReqSetDatabasePath = 14, ReqEntryCount = 15,
    // The secret requests (T5, T5b).
    ReqUsername = 20, ReqPassword = 21, ReqTotp = 22, ReqField = 23,
    // Drafts and capture (T9): the first three answer with a result code, the last two with a secret status.
    ReqNewDraft = 16, ReqSetTitle = 17, ReqUsernameChoices = 18,
    ReqKeeGen = 24, ReqSetPart = 25,
    // App recognition and remembered apps (T12). Result codes in the reply, like the first group.
    ReqRememberApp = 19, ReqSetAppContext = 26, ReqNeverList = 27, ReqNeverEdit = 28, ReqRememberedApps = 29,
    ReqSubscribe = 30,
    // The app's entry requests (T11, only the app's caller row may send them): list, one entry, the groups, a
    // change of one part, any other change, a secret shown on request.
    ReqAppList = 31, ReqAppGet = 32, ReqAppGroups = 33, ReqAppSet = 34, ReqAppAct = 35, ReqAppReveal = 36,
    // Trust of the app's connection (R-SEC-11): the long-lived connection, the password proof and the request
    // for approval on the keyboard (the app only, the last two on a session), and the keyboard's answer.
    ReqSession = 37, ReqProve = 38, ReqApprove = 39, ReqAnswerApproval = 40,
    // The other properties of the selected entry (R-SEL-12): URL, notes and named fields. The value of a
    // protected field is left out; it comes with `field`, one at a time.
    ReqEntryFields = 41,
    MsgReply = 0x80, MsgError = 0x81, MsgEvent = 0x82, MsgHello = 0x83
};

// Status of the secret requests. Errors say nothing about entries: no title, no name, no id.
// An error frame (MsgError) carries one of these for any request.
enum SecretStatus {
    SecOk = 0,
    SecLocked = 1,          // the vault is locked
    SecNotSelected = 2,     // nothing is selected, or the request names another entry
    SecNoValue = 3,         // the selected entry has no such value
    SecNotAuthorized = 4,   // not used any more; the number is kept
    SecBadRequest = 5,      // malformed or oversized request, bad field name
    SecBusy = 6,            // rate limit after failed requests, or too many connections
    SecNotAllowed = 7,      // the caller is not on the allow-list
    SecTooLarge = 8,        // the value is larger than the channel carries
    SecInternal = 9,        // the vault failed; it is locked now
    SecNotTrusted = 10      // the app's connection has no proof and no approval yet (R-SEC-11)
};

enum SecretKind { KindNone = 0, KindText = 1, KindTotp = 2 };

const char *statusName(int status);
const char *reqName(int type);
// True for the secret requests: the four that return a value, `keegen` and `set-part` (their reply status
// is a SecretStatus; for the others it is a Result).
bool isSecretRequest(int type);
// True for the requests that only the app may send: its entry requests (list, get, groups, set, act, reveal),
// session, prove and approve.
bool isAppRequest(int type);
// True for the requests that only the keyboard may send: the answer to an approval request.
bool isKeyboardRequest(int type);
// True for what a connection of the app may ask before it is trusted (R-SEC-11). Everything that is not
// named here needs trust, so a new request is closed until somebody decides otherwise.
bool untrustedMayUse(int type);

enum ParseResult { ParseOk, ParseNeedMore, ParseBad };

struct Frame {
    int type;
    uint32_t seq;
    const uint8_t *payload;     // points into the buffer that was parsed
    size_t length;
};

// Parses the frame at the start of the buffer. ParseNeedMore while the bytes so far are a valid start;
// ParseBad as soon as the magic, the version, the flags or the length are wrong (the length is judged
// against `maxPayload` before any payload byte arrives). On ParseOk, *consumed is the frame size.
ParseResult parseFrame(const uint8_t *p, size_t n, size_t maxPayload, Frame *out, size_t *consumed);
void encodeFrame(int type, uint32_t seq, const uint8_t *payload, size_t n, Secret *out);

// ---- typed fields ----------------------------------------------------------------------------------
class Writer {
public:
    explicit Writer(Secret *out) : out_(out) {}
    void u32(uint32_t v);
    void boolean(bool v);
    void str(const std::string &s);                  // u16 length: at most 65535 bytes
    void bytes(const uint8_t *p, size_t n);          // u32 length
    void u16list(const std::vector<uint16_t> &v);    // u16 count
private:
    Secret *out_;
};

class Reader {
public:
    Reader(const uint8_t *p, size_t n) : p_(p), n_(n), pos_(0), ok_(true) {}
    // Each read fails (and keeps failing) when the next field has another type, is cut off or is over
    // the given cap; a string must be valid UTF-8 without NUL.
    bool u32(uint32_t *v);
    bool boolean(bool *v);
    bool str(std::string *s, size_t maxLen);
    bool bytes(Secret *b, size_t maxLen);
    bool u16list(std::vector<uint16_t> *v, size_t maxCount);
    bool ok() const { return ok_; }
    // True when every field was read and nothing is left.
    bool done() const { return ok_ && pos_ == n_; }
private:
    bool need(size_t n);
    const uint8_t *p_;
    size_t n_, pos_;
    bool ok_;
};

// ---- messages --------------------------------------------------------------------------------------
struct Request {
    int type;
    std::string id;         // select, icon-path (the reference), secret requests
    std::string name;       // field
    std::string query, app; // search
    std::string path;       // set-database-path
    uint32_t number;        // search and recent: limit; set-timeout: seconds; set-part: the part (CapturePart);
                            // keegen: the length; set-app-context: the pid; remember-app, never-edit: the
                            // operation (kAppAdd, kAppRemove)
    Secret password;        // unlock; wiped on release
    std::string title;      // new-draft, set-title
    Secret value;           // set-part; wiped on release
    bool confirm;           // set-part, keegen
    bool store;             // keegen: store the result in the current entry
    uint32_t offset;        // app-list: the first row
    uint32_t flags;         // keegen: character classes (kKeeGen* in keegen.h); set-app-context: the sequence number
    bool allow;             // answer-approval (`number` is the serial of the request)
    Request() : type(0), number(0), confirm(false), store(false), offset(0), flags(0), allow(false) {}
};

// Builds the whole frame of a request. False when a field is over its cap (nothing is built).
bool encodeRequest(const Request &req, uint32_t seq, Secret *out);
// Reads the request in a frame; false for a wrong type, a missing or extra field, or a value over its cap.
// The checks of content that need the vault (existence of a file, entries) are the service's.
bool decodeRequest(const Frame &f, Request *out);

// The operations of remember-app and never-edit: add the focused app (the daemon knows it; the request names
// none), remove a name.
const uint32_t kAppAdd = 1, kAppRemove = 2;

struct AppLink {
    std::string id, title, command, display;     // an entry and an app it remembers
};

// What the app asks of the daemon (T11). The numbers are on the wire.
enum AppPart { AppTitle = 1, AppUsername = 2, AppPassword = 3, AppTotp = 4, AppUrl = 5, AppNotes = 6 };
enum AppOp {
    AppOpMove = 1,          // name: the group path
    AppOpIcon = 2,          // name: "builtin:<n>", "custom:<id>" or empty
    AppOpAddApp = 3,        // name: a command name
    AppOpRemoveApp = 4,     // name: a command name
    AppOpDelete = 5,        // to the recycle bin
    AppOpRestore = 6,
    AppOpPurge = 7,         // delete for good (an entry of the bin)
    AppOpEmptyBin = 8,      // no id
    AppOpKeepMine = 9,      // after a conflict: store the value the daemon holds; number: the part
    AppOpKeepTheirs = 10    // after a conflict: drop the value the daemon holds; number: the part
};
enum RevealKind { RevealPassword = 1, RevealTotp = 2, RevealField = 3 };
// app-list modes (Request::flags).
const uint32_t kListEntries = 0, kListBin = 1;
// Bits of AppRow::flags and AppDetail::flags.
enum AppFlag {
    FlagHasTotp = 1, FlagHasPassword = 2, FlagInBin = 4, FlagNotesCut = 8, FlagPending = 16, FlagPendingConflict = 32,
    FlagCanMove = 64, FlagCanIcon = 128, FlagCanBin = 256, FlagCanApps = 512, FlagHistory = 1024, FlagDraft = 2048
};

struct AppRow {
    std::string id, title, username, group, icon;
    uint32_t flags;
    AppRow() : flags(0) {}
};

struct GroupRow {
    std::string path, icon;
    bool isBin;
    GroupRow() : isBin(false) {}
};

struct DetailField {
    std::string name, value;     // the value of a protected field is empty
    bool isProtected;
    DetailField() : isProtected(false) {}
};

// One entry as the app shows it: no secret. The password, the TOTP and protected fields come only with app-reveal.
struct AppDetail {
    std::string title, username, url, notes, group, icon;
    uint32_t flags, pendingPart, historyCount;
    uint32_t modifiedHigh, modifiedLow;                  // Unix time, high and low 32 bits
    std::vector<std::string> tags, apps, attachments;
    std::vector<DetailField> fields;
    AppDetail() : flags(0), pendingPart(0), historyCount(0), modifiedHigh(0), modifiedLow(0) {}
};

struct Row {
    std::string id, title, username, icon, matchField, matchLabel;
    std::vector<uint16_t> titleMarks, usernameMarks;
    bool forThisApp, recent;
    Row() : forThisApp(false), recent(false) {}
};

// What the daemon answers. `status` is a core::Result for the requests of the first group and a
// SecretStatus for the secret requests. Only the fields of the request are used.
struct Response {
    int status;
    uint32_t state, reason;          // state: LockState and LockReason numbers
    std::vector<Row> rows;           // search, recent
    bool present;                    // get-selection
    std::string id, title, username; // get-selection
    bool hasTotp;
    std::string text;                // icon-path: the file; get-info: the version
    uint32_t number;                 // get-info: the timeout; entry-count
    std::string path, backend;       // get-info
    // get-info: the format with its version ("KDBX 3.1") and the AES-KDF rounds as decimal digits (empty
    // for another key derivation); both empty while locked
    std::string format, rounds;
    uint32_t kind, extra;            // secret requests: SecretKind; seconds left of a TOTP code
    Secret value;                    // secret requests, keegen; wiped on release
    // get-selection, after hasTotp: the current entry is a draft; it is saved in the database; it has a
    // user name, a password; a value is held after a conflict on disk. Booleans only.
    bool draft, saved, hasUsername, hasPassword, pending, pendingConflict;
    bool neverApp;                       // set-app-context: the recognised app is on the never list
    // set-part and keegen: a CaptureOutcome, flags (bit 0: the overwrite cannot be undone, the vault
    // keeps no history), and for "differs" the user names (old and new) or the lengths.
    uint32_t outcome, flags, oldLen, newLen;
    std::string oldText, newText;
    std::vector<std::string> choices;   // username-choices: at most kMaxChoices; `text` is the default one
    std::vector<std::string> names;     // never-list: at most kMaxNames command names
    std::vector<AppLink> links;         // remembered-apps: at most kMaxLinks; `number` is the total
    std::vector<AppRow> appRows;        // app-list: at most kMaxRows; `number` is the total
    std::vector<GroupRow> groupRows;    // app-groups: at most kMaxGroupRows
    AppDetail detail;                   // app-get
    std::vector<DetailField> fields;    // entry-fields: at most kMaxEntryFields
    Response()
        : status(0), state(0), reason(0), present(false), hasTotp(false), number(0), kind(0), extra(0),
          draft(false), saved(false), hasUsername(false), hasPassword(false), pending(false), pendingConflict(false),
          neverApp(false), outcome(0), flags(0),
          oldLen(0), newLen(0) {}
};

// A reply frame for the request type. A value over the cap is replaced by SecTooLarge, a row list
// is cut to the cap. Fields that do not belong to the request are not written.
void encodeReply(int reqType, uint32_t seq, const Response &r, Secret *out);
bool decodeReply(int reqType, const Frame &f, Response *out);

// An error frame (any request): refused before it was served.
void encodeError(uint32_t seq, int secretStatus, Secret *out);
bool decodeError(const Frame &f, int *secretStatus);

// EvDraft: the current entry changed in a way that get-selection shows (a draft started, was saved, got a
// title or a value, lost its draft tag, or was discarded). It carries nothing else.
// EvReloaded: the daemon read the database file again because it changed on disk (no field): lists and the
// entry panel refresh. Added with protocol version 5, with the lock reason key-changed (state events carry 0 to 5).
// EvApprovalRequest (keyboard subscribers only): an app asks for access; the serial, the code and the seconds
// left. EvApproval (keyboard subscribers and the session of the app that asked): how a request ended.
enum EventKind { EvState = 1, EvSelection = 2, EvDraft = 3, EvReloaded = 4, EvApprovalRequest = 5, EvApproval = 6 };
// How an approval request ended. TwoRequests: a second one arrived while one was pending; neither is approved.
// Cancelled (keyboard only in practice): the app's connection closed or the vault locked.
enum ApprovalOutcome {
    ApprovalApproved = 1, ApprovalDenied = 2, ApprovalExpired = 3, ApprovalTwoRequests = 4, ApprovalCancelled = 5
};
const size_t kApprovalCodeDigits = 6;
struct Event {
    int kind;
    uint32_t state, reason;     // EvState
    bool present;               // EvSelection: an entry is selected (never which one)
    uint32_t serial;            // EvApprovalRequest, EvApproval: which request
    uint32_t seconds;           // EvApprovalRequest: left to answer
    uint32_t outcome;           // EvApproval: an ApprovalOutcome
    std::string code;           // EvApprovalRequest: six digits
    Event() : kind(0), state(0), reason(0), present(false), serial(0), seconds(0), outcome(0) {}
};
void encodeEvent(const Event &e, Secret *out);
bool decodeEvent(const Frame &f, Event *out);

void encodeHello(Secret *out);
bool decodeHello(const Frame &f);

}  // namespace core
}  // namespace keeboard

#endif
