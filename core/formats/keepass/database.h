// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Michele Brami

// What the KeePass containers (KDBX 3 and KDBX 4) have in common: the XML tree with its entries,
// groups and recycle bin, and the protected values, which stay encrypted under an inner stream.
// A backend adds the container: header, key derivation, block layout and the stream cipher.
#pragma once
#include <map>
#include <set>
#include "model.h"
#include "xml.h"

namespace keeboard {
namespace kpxml {
using namespace core;

struct EntryView {
    Node *node;
    std::string uuid, title, username, url, notes, tags, groupPath, groupIcon;
    bool inRecycleBin, expired;
    EntryView() : node(0), inRecycleBin(false), expired(false) {}
    ~EntryView()
    {
        wipeString(uuid);
        wipeString(title);
        wipeString(username);
        wipeString(url);
        wipeString(notes);
        wipeString(tags);
        wipeString(groupPath);
        wipeString(groupIcon);
    }
    EntryView(const EntryView &) = default;
    EntryView &operator=(const EntryView &) = default;
};

class XmlDatabase {
public:
    XmlDatabase() {}
    XmlDatabase(XmlDatabase &&) = default;
    XmlDatabase &operator=(XmlDatabase &&) = default;
    virtual ~XmlDatabase() {}

    // The composite key of a password-only database: SHA-256 of SHA-256 of the password. It is what
    // the key derivation starts from, so a caller can keep it instead of the password.
    static Secret compositeKey(const Secret &password);
    // Re-keys every random value and returns the file in the format it was read in.
    virtual Bytes saveWithKey(const Secret &compositeKey) = 0;
    Bytes save(const Secret &password) { return saveWithKey(compositeKey(password)); }
    // Name of the container and its version, and what the interface shows about it.
    virtual FormatInfo formatInfo() const = 0;

    Node &root() { return *doc_; }
    // To be called once the bytes of a save are safely on disk: the next change to an entry keeps
    // a history copy again.
    void markSaved() { historied_.clear(); }
    std::vector<EntryView> entries();                 // every entry, depth first
    Node *findEntry(const std::string &titleOrUuid);
    std::string fieldText(Node *entry, const std::string &key);   // unprotected value
    Secret reveal(Node *valueNode) const;             // decrypts one protected value
    Secret field(Node *entry, const std::string &key);
    // Replaces a field, copies the old entry into History (R-NEW-5) and stamps the time.
    void setField(Node *entry, const std::string &key, const Secret &value, bool protect);
    // Removes the String with this key (and the white space before it); false and no change when there is none.
    // Keeps a history copy like setField.
    bool removeField(Node *entry, const std::string &key);
    // Time of the last modification as Unix seconds, 0 when absent.
    int64_t entryModified(Node *entry);
    // Icon of an entry or group node: "custom:<uuid>", "builtin:<n>" or empty.
    static std::string iconOf(Node *n);
    // Decoded image of a custom icon of Meta/CustomIcons, empty when absent.
    Bytes customIconData(const std::string &uuid);
    // Replaces the tag list (separated by ";") with a history copy and a time stamp.
    void setTags(Node *entry, const std::string &tags);
    // Adds an empty entry (empty Title, UserName, Password, URL and Notes, a fresh UUID, times of now)
    // to the group at `groupPath` (parts separated by "/", the first one the name of the root group;
    // empty: the root group). ErrNotFound for an unknown group, ErrUsage for the recycle bin. The
    // entry has no history until the next save: there is no earlier state to keep.
    Node *createEntry(const std::string &groupPath, std::string *uuid);
    // ---- structure and the recycle bin (T11). Everything else of the tree is left as it is. ----
    struct GroupView {
        std::string path, icon;
        bool isBin;
        GroupView() : isBin(false) {}
    };
    std::vector<GroupView> groups();
    // Moves the entry node to the group at `groupPath`: no history (KeePass keeps none for a move), the
    // time of the location change is stamped. ErrNotFound, ErrUsage (bin, or an entry that is in the bin).
    bool moveEntry(Node *entry, const std::string &groupPath);   // false: already there
    // "builtin:<n>", "custom:<uuid>" of an icon in Meta, or empty. History copy and time stamp as setField.
    bool setIcon(Node *entry, const std::string &icon);   // false: nothing changed
    // Into the recycle bin (created when the file has none; ErrUnsupported when the file turned the bin off),
    // with PreviousParentGroup and the location time. ErrUsage when the entry is in the bin already.
    void deleteToBin(Node *entry);
    // Out of the bin to the previous parent group, or the root group when that is gone or in the bin.
    void restoreEntry(Node *entry);
    // Removes an entry of the bin for good and records it in DeletedObjects, as KeePass does.
    void deletePermanently(Node *entry);
    // Removes every entry and group inside the bin; returns the number of entries.
    size_t emptyBin();
    std::string plainXml() const;                     // whole XML with protected values in clear: tests only

    uint64_t protectedValueCount() const;

protected:
    // True for an element whose text is encrypted with the inner stream.
    virtual bool isProtected(const Node &n) const
    {
        return n.type == Node::Element && n.name == "Value" && n.hasAttr("Protected", "True");
    }
    // XORs `n` bytes with the inner stream of the raw key `key`, starting `offset` bytes into it.
    virtual void streamXor(const Secret &key, uint64_t offset, const uint8_t *in, uint8_t *out, size_t n) const = 0;
    // After parsing: takes the ciphertext of every protected value out of the tree, in document order.
    void collectProtected()
    {
        uint64_t off = 0;
        collectProtected(*doc_, off);
    }
    // For a new database: the plain text of every protected element becomes a fresh value.
    void protectPlainValues(Node &n);
    // Whether the place an entry in the recycle bin came from may be written into the file
    // (PreviousParentGroup, an element of KDBX 4.1). Without it the place is known while the file is open.
    virtual bool storesPreviousParent() const { return true; }
    // Encrypts every protected value again under a new random inner key of `keyBytes` bytes.
    void rekey(size_t keyBytes);

    Secret innerKey_;                     // raw inner stream key
    std::unique_ptr<Node> doc_;
    std::set<const Node *> historied_;    // entries whose pre-change state is kept, or that are new
    std::map<const Node *, std::string> previousParents_;   // group UUIDs, when the file does not hold them

private:
    void collectProtected(Node &n, uint64_t &off);
    void walk(Node &group, const std::string &path, bool bin, std::vector<EntryView> &out);
    // Copies the entry into its History unless this entry already has the copy of its state at the
    // last save: one history copy per entry and per save, however many fields change.
    void keepHistory(Node *entry);
    Node *findGroup(const std::string &path, bool *inBin);
    Node *rootGroup();
    Node *metaNode();
    Node *binGroup();
    Node *groupByUuid(Node *from, const std::string &uuid);
    Node *parentOf(Node *from, const Node *child);
    bool underBin(Node *entry);
    std::string nowText();
    void stampLocation(Node *entry);
    void recordDeleted(const std::string &uuid, const std::string &now);
    void collectBin(Node *group, std::vector<Node *> &entries, std::vector<Node *> &groups);
    std::unique_ptr<Node> detach(Node *parent, Node *child);
    void setChildBefore(Node *parent, const std::string &name, const std::string &text,
                        const std::vector<std::string> &before);

};

}  // namespace kpxml
}  // namespace keeboard
