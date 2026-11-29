// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Michele Brami

#include "database.h"
#include <algorithm>
#include <cstdio>
#include <ctime>

namespace keeboard {
namespace kpxml {
using namespace core;

namespace {

void put64(Bytes &b, uint64_t v) { for (int k = 0; k < 8; k++) b.push_back((v >> (8 * k)) & 0xff); }

uint64_t le(const Bytes &d) {
    uint64_t v = 0;
    for (size_t k = 0; k < d.size() && k < 8; k++) v |= (uint64_t)d[k] << (8 * k);
    return v;
}

int64_t parseTime(const std::string &t, bool &ok) {
    ok = true;
    if (t.find('T') != std::string::npos) {
        int y, mo, d, h, mi, s;
        if (sscanf(t.c_str(), "%d-%d-%dT%d:%d:%d", &y, &mo, &d, &h, &mi, &s) == 6) {
            struct tm tmv;
            memset(&tmv, 0, sizeof tmv);
            tmv.tm_year = y - 1900; tmv.tm_mon = mo - 1; tmv.tm_mday = d;
            tmv.tm_hour = h; tmv.tm_min = mi; tmv.tm_sec = s;
            return (int64_t)timegm(&tmv);
        }
        ok = false;
        return 0;
    }
    try {
        Bytes b = base64Decode(t);
        if (b.size() != 8) { ok = false; return 0; }
        return (int64_t)le(b) - 62135596800LL;
    } catch (const Error &) { ok = false; return 0; }
}

std::string formatTimeLike(const std::string &old, time_t now) {
    if (old.find('T') != std::string::npos || old.empty()) {
        char buf[32];
        struct tm tmv;
        gmtime_r(&now, &tmv);
        strftime(buf, sizeof buf, "%Y-%m-%dT%H:%M:%SZ", &tmv);
        return buf;
    }
    Bytes b;
    put64(b, (uint64_t)((int64_t)now + 62135596800LL));
    return base64Encode(b);
}

}  // namespace

void XmlDatabase::protectPlainValues(Node &n) {
    if (isProtected(n)) {
        std::string t = n.text();
        std::unique_ptr<ProtData> p(new ProtData());
        p->isFresh = true;
        p->fresh.assign(t.begin(), t.end());
        n.kids.clear();
        n.prot = std::move(p);
        return;
    }
    for (size_t i = 0; i < n.kids.size(); i++) protectPlainValues(*n.kids[i]);
}

Secret XmlDatabase::compositeKey(const Secret &password) {
    return sha256(sha256(password));
}

void XmlDatabase::collectProtected(Node &n, uint64_t &off) {
    if (isProtected(n)) {
        std::unique_ptr<ProtData> p(new ProtData());
        p->cipher = base64Decode(n.text());
        p->offset = off;
        off += p->cipher.size();
        n.kids.clear();
        n.prot = std::move(p);
        return;
    }
    for (size_t i = 0; i < n.kids.size(); i++) collectProtected(*n.kids[i], off);
}

Secret XmlDatabase::reveal(Node *v) const {
    if (!v->prot) return Secret();
    if (v->prot->isFresh) return v->prot->fresh;
    Secret out(v->prot->cipher.size());
    if (!out.empty()) streamXor(innerKey_, v->prot->offset, v->prot->cipher.data(), out.data(), out.size());
    return out;
}

uint64_t XmlDatabase::protectedValueCount() const {
    uint64_t c = 0;
    std::vector<const Node *> st(1, doc_.get());
    while (!st.empty()) {
        const Node *n = st.back(); st.pop_back();
        if (n->prot) c++;
        for (size_t i = 0; i < n->kids.size(); i++) st.push_back(n->kids[i].get());
    }
    return c;
}

void XmlDatabase::rekey(size_t keyBytes) {
    // The old key stays in innerKey_ while nodes are converted, then is replaced.
    Secret fresh(keyBytes);
    randomBytes(fresh.data(), keyBytes);
    // reveal() reads innerKey_, so convert into a temporary tree of plaintexts first.
    // document order traversal
    struct Rec { static void go(Node *n, std::vector<Node *> &o) {
        if (n->prot) { o.push_back(n); return; }
        for (size_t i = 0; i < n->kids.size(); i++) go(n->kids[i].get(), o);
    } };
    std::vector<Node *> order;
    Rec::go(doc_.get(), order);
    uint64_t off = 0;
    for (size_t i = 0; i < order.size(); i++) {
        Secret plain = reveal(order[i]);
        Bytes c(plain.size());
        if (!c.empty()) streamXor(fresh, off, plain.data(), c.data(), c.size());
        order[i]->prot->cipher = c;  // not decryptable under the old key anymore: fix below
        order[i]->prot->offset = off;
        order[i]->prot->isFresh = true;   // keep plaintext until the key swap is done
        order[i]->prot->fresh = plain;
        off += c.size();
    }
    innerKey_ = fresh;
    for (size_t i = 0; i < order.size(); i++) {
        order[i]->prot->isFresh = false;
        order[i]->prot->fresh = Secret();
    }
}

// ---- model helpers --------------------------------------------------------------------

// "custom:<uuid>" when a custom icon is set, else "builtin:<n>", else empty.
std::string XmlDatabase::iconOf(Node *n) {
    if (Node *cu = n->child("CustomIconUUID")) {
        // KeePass writes an all-zero UUID when no custom icon is set.
        if (!cu->text().empty() && cu->text() != "AAAAAAAAAAAAAAAAAAAAAA==") return "custom:" + cu->text();
    }
    if (Node *ic = n->child("IconID")) return "builtin:" + ic->text();
    return "";
}

Bytes XmlDatabase::customIconData(const std::string &uuid) {
    Node *kf = doc_->child("KeePassFile");
    Node *meta = kf ? kf->child("Meta") : 0;
    Node *icons = meta ? meta->child("CustomIcons") : 0;
    if (!icons) return Bytes();
    std::vector<Node *> v = icons->children("Icon");
    for (size_t i = 0; i < v.size(); i++) {
        Node *u = v[i]->child("UUID"), *d = v[i]->child("Data");
        if (u && d && u->text() == uuid) return base64Decode(d->text());
    }
    return Bytes();
}

void XmlDatabase::walk(Node &group, const std::string &path, bool bin, std::vector<EntryView> &out) {
    const std::string groupIcon = iconOf(&group);
    Node *name = group.child("Name");
    std::string here = path.empty() ? (name ? name->text() : "") : path + "/" + (name ? name->text() : "");
    for (size_t i = 0; i < group.kids.size(); i++) {
        Node *k = group.kids[i].get();
        if (k->type != Node::Element) continue;
        if (k->name == "Entry") {
            EntryView e;
            e.node = k;
            Node *u = k->child("UUID");
            e.uuid = u ? u->text() : "";
            e.title = fieldText(k, "Title");
            e.username = fieldText(k, "UserName");
            e.url = fieldText(k, "URL");
            e.notes = fieldText(k, "Notes");
            Node *tg = k->child("Tags");
            e.tags = tg ? tg->text() : "";
            e.groupPath = here;
            e.groupIcon = groupIcon;
            e.inRecycleBin = bin;
            e.expired = false;
            if (Node *t = k->child("Times")) {
                Node *ex = t->child("Expires"), *et = t->child("ExpiryTime");
                bool ok;
                if (ex && ex->text() == "True" && et) {
                    int64_t when = parseTime(et->text(), ok);
                    e.expired = ok && when < (int64_t)time(0);
                }
            }
            out.push_back(e);
        } else if (k->name == "Group") {
            Node *gu = k->child("UUID");
            std::string recycle;
            if (Node *meta = doc_->child("KeePassFile") ? doc_->child("KeePassFile")->child("Meta") : 0)
                if (Node *rb = meta->child("RecycleBinUUID")) recycle = rb->text();
            bool isBin = bin || (gu && !recycle.empty() && gu->text() == recycle);
            walk(*k, here, isBin, out);
        }
    }
}

std::vector<EntryView> XmlDatabase::entries() {
    std::vector<EntryView> out;
    Node *kf = doc_->child("KeePassFile");
    Node *root = kf ? kf->child("Root") : 0;
    if (!root) throw Error(ErrFormat, "no Root element");
    Node *g = root->child("Group");
    if (g) walk(*g, "", false, out);
    return out;
}

Node *XmlDatabase::findEntry(const std::string &key) {
    std::vector<EntryView> v = entries();
    for (size_t i = 0; i < v.size(); i++)
        if (!v[i].inRecycleBin && (v[i].title == key || v[i].uuid == key)) return v[i].node;
    return 0;
}

static Node *stringValue(Node *entry, const std::string &key) {
    std::vector<Node *> s = entry->children("String");
    for (size_t i = 0; i < s.size(); i++) {
        Node *k = s[i]->child("Key");
        if (k && k->text() == key) return s[i]->child("Value");
    }
    return 0;
}

std::string XmlDatabase::fieldText(Node *entry, const std::string &key) {
    Node *v = stringValue(entry, key);
    return v && !v->prot ? v->text() : "";
}

Secret XmlDatabase::field(Node *entry, const std::string &key) {
    Node *v = stringValue(entry, key);
    if (!v) return Secret();
    if (v->prot) return reveal(v);
    std::string t = v->text();
    return Secret(t.begin(), t.end());
}

// Copies the entry into its History, without the history it already has (R-NEW-5).
static void addHistory(Node *entry) {
    std::unique_ptr<Node> copy = entry->clone();
    for (size_t i = 0; i < copy->kids.size(); i++)
        if (copy->kids[i]->type == Node::Element && copy->kids[i]->name == "History") { copy->kids.erase(copy->kids.begin() + i); break; }
    Node *hist = entry->child("History");
    if (!hist) {
        std::unique_ptr<Node> h(new Node(Node::Element));
        h->name = "History";
        hist = h.get();
        appendLikeSiblings(*entry, std::move(h));
    }
    appendLikeSiblings(*hist, std::move(copy));

}

// Stamps the modification time.
static void touch(Node *entry) {
    if (Node *t = entry->child("Times")) {
        Node *lm = t->child("LastModificationTime");
        if (lm) lm->setText(formatTimeLike(lm->text(), time(0)));
    }
}

void XmlDatabase::keepHistory(Node *entry) {
    if (historied_.count(entry)) return;
    addHistory(entry);
    historied_.insert(entry);
}

void XmlDatabase::setField(Node *entry, const std::string &key, const Secret &value, bool protect) {
    keepHistory(entry);

    Node *v = stringValue(entry, key);
    const bool existed = v != 0;
    if (!v) {
        std::unique_ptr<Node> s(new Node(Node::Element)), k(new Node(Node::Element)), val(new Node(Node::Element));
        s->name = "String"; k->name = "Key"; val->name = "Value";
        k->setText(key);
        if (protect) { val->attrs.push_back(std::make_pair("Protected", "True")); val->quotes += '"'; }
        v = val.get();
        appendLikeSiblings(*s, std::move(k));
        appendLikeSiblings(*s, std::move(val));
        // new strings go before History to keep the usual element order
        Node *h = entry->child("History");
        size_t at = entry->kids.size();
        for (size_t i = 0; i < entry->kids.size(); i++) if (entry->kids[i].get() == h) { at = i; break; }
        if (at < entry->kids.size() && at > 0 && entry->kids[at - 1]->type == Node::Text) at--;
        entry->kids.insert(entry->kids.begin() + at, std::move(s));
        if (at > 0 && entry->kids[at - 1]->type == Node::Text) {
            std::unique_ptr<Node> ws(new Node(Node::Text));
            ws->raw = entry->kids[at - 1]->raw;
            entry->kids.insert(entry->kids.begin() + at, std::move(ws));
        }
    }
    // an existing field keeps its protection; a new one follows the caller
    const bool prot = existed ? (v->prot.get() != 0 || v->hasAttr("Protected", "True")) : protect;
    if (prot) {
        v->kids.clear();
        v->prot.reset(new ProtData());
        v->prot->isFresh = true;
        v->prot->fresh = value;
        v->selfClosed = false;
    } else {
        std::string text(value.begin(), value.end());
        v->setText(text);
        wipeString(text);
    }

    touch(entry);
}

bool XmlDatabase::removeField(Node *entry, const std::string &key) {
    size_t at = entry->kids.size();
    for (size_t i = 0; i < entry->kids.size(); i++) {
        Node *s = entry->kids[i].get();
        if (s->type != Node::Element || s->name != "String") continue;
        Node *k = s->child("Key");
        if (k && k->text() == key) { at = i; break; }
    }
    if (at == entry->kids.size()) return false;
    keepHistory(entry);
    // The indentation that led to the String goes with it, so the file keeps its shape.
    if (at > 0 && entry->kids[at - 1]->type == Node::Text) {
        entry->kids.erase(entry->kids.begin() + at);
        entry->kids.erase(entry->kids.begin() + (at - 1));
    } else {
        entry->kids.erase(entry->kids.begin() + at);
    }
    touch(entry);
    return true;
}

std::string XmlDatabase::plainXml() const {
    std::unique_ptr<Node> c = doc_->clone();
    struct R { static void go(Node &n, const XmlDatabase &db) {
        if (n.prot) {
            Secret p = db.reveal(&n);
            n.prot.reset();
            n.kids.clear();
            if (!p.empty()) {
                std::unique_ptr<Node> t(new Node(Node::Text));
                t->raw = xmlEncode(std::string(p.begin(), p.end()));
                n.kids.push_back(std::move(t));
            }
            return;
        }
        for (size_t i = 0; i < n.kids.size(); i++) go(*n.kids[i], db);
    } };
    R::go(*c, *this);
    std::string out;
    xmlSerialize(*c, out);
    return out;
}

int64_t XmlDatabase::entryModified(Node *entry) {
    Node *t = entry->child("Times");
    Node *lm = t ? t->child("LastModificationTime") : 0;
    bool ok = false;
    int64_t v = lm ? parseTime(lm->text(), ok) : 0;
    return ok ? v : 0;
}

void XmlDatabase::setTags(Node *entry, const std::string &tags) {
    keepHistory(entry);
    Node *tg = entry->child("Tags");
    if (!tg) {
        std::unique_ptr<Node> n(new Node(Node::Element));
        n->name = "Tags";
        // Tags come before Times in the usual element order.
        size_t at = entry->kids.size();
        for (size_t i = 0; i < entry->kids.size(); i++)
            if (entry->kids[i]->type == Node::Element && entry->kids[i]->name == "Times") { at = i; break; }
        if (at > 0 && entry->kids[at - 1]->type == Node::Text) at--;
        tg = n.get();
        entry->kids.insert(entry->kids.begin() + at, std::move(n));
        if (at > 0 && entry->kids[at - 1]->type == Node::Text) {
            std::unique_ptr<Node> ws(new Node(Node::Text));
            ws->raw = entry->kids[at - 1]->raw;
            entry->kids.insert(entry->kids.begin() + at, std::move(ws));
        }
    }
    tg->selfClosed = false;
    tg->setText(tags);
    touch(entry);
}

Node *XmlDatabase::findGroup(const std::string &path, bool *inBin) {
    Node *kf = doc_->child("KeePassFile");
    Node *root = kf ? kf->child("Root") : 0;
    Node *g = root ? root->child("Group") : 0;
    if (!g) throw Error(ErrFormat, "no root group");
    std::string recycle;
    if (Node *meta = kf->child("Meta"))
        if (Node *rb = meta->child("RecycleBinUUID")) recycle = rb->text();
    *inBin = false;
    if (path.empty()) return g;
    std::vector<std::string> parts;
    std::string cur;
    for (size_t i = 0; i <= path.size(); i++) {
        if (i == path.size() || path[i] == '/') { parts.push_back(cur); cur.clear(); }
        else cur += path[i];
    }
    Node *name = g->child("Name");
    if (!name || name->text() != parts[0]) throw Error(ErrNotFound, "no such group");
    for (size_t i = 1; i < parts.size(); i++) {
        Node *next = 0;
        std::vector<Node *> kids = g->children("Group");
        for (size_t k = 0; k < kids.size(); k++) {
            Node *n = kids[k]->child("Name");
            if (n && n->text() == parts[i]) { next = kids[k]; break; }
        }
        if (!next) throw Error(ErrNotFound, "no such group");
        g = next;
        Node *u = g->child("UUID");
        if (u && !recycle.empty() && u->text() == recycle) *inBin = true;
    }
    return g;
}

Node *XmlDatabase::createEntry(const std::string &groupPath, std::string *uuidOut) {
    bool inBin = false;
    Node *group = findGroup(groupPath, &inBin);
    if (inBin) throw Error(ErrUsage, "no new entry in the recycle bin");
    uint8_t raw[16];
    randomBytes(raw, 16);
    const std::string uuid = base64Encode(View(raw, 16));
    // The time format of the file (text or binary) is taken from an entry that is there.
    std::string sample;
    std::vector<EntryView> all = entries();
    for (size_t i = 0; i < all.size() && sample.empty(); i++)
        if (Node *t = all[i].node->child("Times"))
            if (Node *c = t->child("CreationTime")) sample = c->text();
    const std::string now = formatTimeLike(sample, time(0));
    const std::string xml =
        "<Entry><UUID>" + uuid + "</UUID><IconID>0</IconID><Tags></Tags><Times>"
        "<CreationTime>" + now + "</CreationTime><LastModificationTime>" + now + "</LastModificationTime>"
        "<LastAccessTime>" + now + "</LastAccessTime><ExpiryTime>" + now + "</ExpiryTime>"
        "<Expires>False</Expires><UsageCount>0</UsageCount><LocationChanged>" + now + "</LocationChanged></Times>"
        "<String><Key>Title</Key><Value></Value></String><String><Key>UserName</Key><Value></Value></String>"
        "<String><Key>Password</Key><Value Protected=\"True\"></Value></String>"
        "<String><Key>URL</Key><Value></Value></String><String><Key>Notes</Key><Value></Value></String>"
        "<AutoType><Enabled>True</Enabled><DataTransferObfuscation>0</DataTransferObfuscation></AutoType></Entry>";
    std::unique_ptr<Node> parsed = xmlParse(reinterpret_cast<const uint8_t *>(xml.data()), xml.size());
    std::unique_ptr<Node> entry;
    for (size_t i = 0; i < parsed->kids.size(); i++)
        if (parsed->kids[i]->type == Node::Element) { entry = std::move(parsed->kids[i]); break; }
    if (!entry) throw Error(ErrFormat, "entry template");
    Node *raw_ = entry.get();
    appendLikeSiblings(*group, std::move(entry));
    historied_.insert(raw_);
    if (uuidOut) *uuidOut = uuid;
    return raw_;
}

// ---- structure and the recycle bin (T11) ----------------------------------------------------

Node *XmlDatabase::rootGroup() {
    Node *kf = doc_->child("KeePassFile");
    Node *root = kf ? kf->child("Root") : 0;
    Node *g = root ? root->child("Group") : 0;
    if (!g) throw Error(ErrFormat, "no root group");
    return g;
}

Node *XmlDatabase::metaNode() {
    Node *kf = doc_->child("KeePassFile");
    return kf ? kf->child("Meta") : 0;
}

Node *XmlDatabase::groupByUuid(Node *from, const std::string &uuid) {
    Node *u = from->child("UUID");
    if (u && u->text() == uuid) return from;
    std::vector<Node *> k = from->children("Group");
    for (size_t i = 0; i < k.size(); i++)
        if (Node *f = groupByUuid(k[i], uuid)) return f;
    return 0;
}

Node *XmlDatabase::binGroup() {
    Node *meta = metaNode();
    Node *rb = meta ? meta->child("RecycleBinUUID") : 0;
    if (!rb || rb->text().empty() || rb->text() == "AAAAAAAAAAAAAAAAAAAAAA==") return 0;
    return groupByUuid(rootGroup(), rb->text());
}

Node *XmlDatabase::parentOf(Node *from, const Node *child) {
    for (size_t i = 0; i < from->kids.size(); i++)
        if (from->kids[i].get() == child) return from;
    std::vector<Node *> k = from->children("Group");
    for (size_t i = 0; i < k.size(); i++)
        if (Node *f = parentOf(k[i], child)) return f;
    return 0;
}

bool XmlDatabase::underBin(Node *entry) {
    Node *bin = binGroup();
    if (!bin) return false;
    // The entry is under the bin when the bin's subtree holds it.
    return parentOf(bin, entry) != 0;
}

std::string XmlDatabase::nowText() {
    std::string sample;
    std::vector<EntryView> all = entries();
    for (size_t i = 0; i < all.size() && sample.empty(); i++)
        if (Node *t = all[i].node->child("Times"))
            if (Node *c = t->child("CreationTime")) sample = c->text();
    return formatTimeLike(sample, time(0));
}

std::unique_ptr<Node> XmlDatabase::detach(Node *parent, Node *child) {
    size_t at = parent->kids.size();
    for (size_t i = 0; i < parent->kids.size(); i++)
        if (parent->kids[i].get() == child) { at = i; break; }
    if (at == parent->kids.size()) throw Error(ErrNotFound, "not in this group");
    std::unique_ptr<Node> out = std::move(parent->kids[at]);
    // The indentation that led to the node goes with it, so the file keeps its shape.
    if (at > 0 && parent->kids[at - 1]->type == Node::Text) {
        parent->kids.erase(parent->kids.begin() + at);
        parent->kids.erase(parent->kids.begin() + (at - 1));
    } else {
        parent->kids.erase(parent->kids.begin() + at);
    }
    return out;
}

// Sets the text of a direct child, creating it before the child `before` (or last) with the indentation of its neighbour.
void XmlDatabase::setChildBefore(Node *parent, const std::string &name, const std::string &text,
                              const std::vector<std::string> &before) {
    Node *c = parent->child(name);
    if (!c) {
        std::unique_ptr<Node> n(new Node(Node::Element));
        n->name = name;
        size_t at = parent->kids.size();
        for (size_t i = 0; i < parent->kids.size(); i++)
            if (parent->kids[i]->type == Node::Element &&
                std::find(before.begin(), before.end(), parent->kids[i]->name) != before.end()) { at = i; break; }
        if (at == parent->kids.size()) {
            c = n.get();
            appendLikeSiblings(*parent, std::move(n));
        } else {
            if (at > 0 && parent->kids[at - 1]->type == Node::Text) at--;
            c = n.get();
            parent->kids.insert(parent->kids.begin() + at, std::move(n));
            if (at > 0 && parent->kids[at - 1]->type == Node::Text) {
                std::unique_ptr<Node> ws(new Node(Node::Text));
                ws->raw = parent->kids[at - 1]->raw;
                parent->kids.insert(parent->kids.begin() + at, std::move(ws));
            }
        }
    }
    c->selfClosed = false;
    c->setText(text);
}

void XmlDatabase::stampLocation(Node *entry) {
    Node *t = entry->child("Times");
    if (!t) return;
    Node *lc = t->child("LocationChanged");
    const std::string now = lc ? formatTimeLike(lc->text(), time(0)) : nowText();
    setChildBefore(t, "LocationChanged", now, std::vector<std::string>());
}

std::vector<XmlDatabase::GroupView> XmlDatabase::groups() {
    std::vector<GroupView> out;
    struct W { static void go(XmlDatabase &db, Node *g, const std::string &path, bool bin, std::vector<GroupView> &o) {
        Node *name = g->child("Name");
        const std::string here = path.empty() ? (name ? name->text() : "") : path + "/" + (name ? name->text() : "");
        GroupView v;
        v.path = here;
        v.icon = iconOf(g);
        v.isBin = bin;
        o.push_back(v);
        Node *rb = 0;
        if (Node *m = db.metaNode()) rb = m->child("RecycleBinUUID");
        std::vector<Node *> k = g->children("Group");
        for (size_t i = 0; i < k.size(); i++) {
            Node *u = k[i]->child("UUID");
            const bool isBin = bin || (u && rb && !rb->text().empty() && u->text() == rb->text());
            go(db, k[i], here, isBin, o);
        }
    } };
    W::go(*this, rootGroup(), "", false, out);
    return out;
}

bool XmlDatabase::moveEntry(Node *entry, const std::string &groupPath) {
    bool inBin = false;
    Node *target = findGroup(groupPath, &inBin);
    if (inBin || target == binGroup()) throw Error(ErrUsage, "use delete to move an entry to the recycle bin");
    if (underBin(entry)) throw Error(ErrUsage, "restore the entry first");
    Node *from = parentOf(rootGroup(), entry);
    if (!from) throw Error(ErrNotFound, "no such entry");
    if (from == target) return false;
    std::unique_ptr<Node> n = detach(from, entry);
    appendLikeSiblings(*target, std::move(n));
    stampLocation(entry);
    return true;
}

bool XmlDatabase::setIcon(Node *entry, const std::string &icon) {
    std::string builtin, custom;
    if (icon.empty()) {
        builtin = "0";
    } else if (icon.compare(0, 8, "builtin:") == 0) {
        builtin = icon.substr(8);
        if (builtin.empty() || builtin.size() > 2 || builtin.find_first_not_of("0123456789") != std::string::npos ||
            atoi(builtin.c_str()) > 68)
            throw Error(ErrUsage, "bad built-in icon");
        builtin = std::to_string(atoi(builtin.c_str()));
    } else if (icon.compare(0, 7, "custom:") == 0) {
        custom = icon.substr(7);
        if (!customIconData(custom).size()) throw Error(ErrNotFound, "no such custom icon");
    } else {
        throw Error(ErrUsage, "bad icon");
    }
    const std::string now = iconOf(entry);
    if (!custom.empty() ? now == icon : (now == "builtin:" + builtin || (builtin == "0" && now.empty())))
        return false;
    keepHistory(entry);
    // After the id, before the colours and the rest: the order KeePass writes.
    std::vector<std::string> afterIcon, afterCustom;
    const char *names[] = {"CustomIconUUID", "ForegroundColor", "BackgroundColor", "OverrideURL", "Tags", "Times"};
    for (int i = 0; i < 6; i++) { afterIcon.push_back(names[i]); if (i) afterCustom.push_back(names[i]); }
    if (custom.empty()) {
        setChildBefore(entry, "IconID", builtin, afterIcon);
        if (Node *cu = entry->child("CustomIconUUID")) detach(entry, cu);
    } else {
        if (!entry->child("IconID")) setChildBefore(entry, "IconID", "0", afterIcon);
        setChildBefore(entry, "CustomIconUUID", custom, afterCustom);
    }
    touch(entry);
    return true;
}

void XmlDatabase::recordDeleted(const std::string &uuid, const std::string &now) {
    Node *kf = doc_->child("KeePassFile");
    Node *root = kf ? kf->child("Root") : 0;
    if (!root) throw Error(ErrFormat, "no Root element");
    Node *del = root->child("DeletedObjects");
    if (!del) {
        std::unique_ptr<Node> n(new Node(Node::Element));
        n->name = "DeletedObjects";
        del = n.get();
        appendLikeSiblings(*root, std::move(n));
    }
    del->selfClosed = false;
    const std::string xml = "<DeletedObject><UUID>" + uuid + "</UUID><DeletionTime>" + now + "</DeletionTime></DeletedObject>";
    std::unique_ptr<Node> parsed = xmlParse(reinterpret_cast<const uint8_t *>(xml.data()), xml.size());
    for (size_t i = 0; i < parsed->kids.size(); i++)
        if (parsed->kids[i]->type == Node::Element) {
            appendLikeSiblings(*del, std::move(parsed->kids[i]));
            break;
        }
}

void XmlDatabase::deleteToBin(Node *entry) {
    Node *meta = metaNode();
    if (meta) {
        Node *en = meta->child("RecycleBinEnabled");
        if (en && en->text() == "False") throw Error(ErrUnsupported, "the recycle bin is switched off in this database");
    }
    if (underBin(entry)) throw Error(ErrUsage, "the entry is in the recycle bin already");
    Node *from = parentOf(rootGroup(), entry);
    if (!from) throw Error(ErrNotFound, "no such entry");
    Node *bin = binGroup();
    if (!bin) {
        if (!meta) throw Error(ErrUnsupported, "no Meta element for a recycle bin");
        uint8_t raw[16];
        randomBytes(raw, 16);
        const std::string uuid = base64Encode(View(raw, 16));
        const std::string now = nowText();
        const std::string xml =
            "<Group><UUID>" + uuid + "</UUID><Name>Recycle Bin</Name><Notes></Notes><IconID>43</IconID><Times>"
            "<CreationTime>" + now + "</CreationTime><LastModificationTime>" + now + "</LastModificationTime>"
            "<LastAccessTime>" + now + "</LastAccessTime><ExpiryTime>" + now + "</ExpiryTime>"
            "<Expires>False</Expires><UsageCount>0</UsageCount><LocationChanged>" + now + "</LocationChanged></Times>"
            "<IsExpanded>False</IsExpanded><DefaultAutoTypeSequence></DefaultAutoTypeSequence>"
            "<EnableAutoType>null</EnableAutoType><EnableSearching>null</EnableSearching>"
            "<LastTopVisibleEntry>AAAAAAAAAAAAAAAAAAAAAA==</LastTopVisibleEntry></Group>";
        std::unique_ptr<Node> parsed = xmlParse(reinterpret_cast<const uint8_t *>(xml.data()), xml.size());
        std::unique_ptr<Node> g;
        for (size_t i = 0; i < parsed->kids.size(); i++)
            if (parsed->kids[i]->type == Node::Element) { g = std::move(parsed->kids[i]); break; }
        if (!g) throw Error(ErrFormat, "bin template");
        bin = g.get();
        // Groups come before the entries of a group in the usual order: insert before the first Entry.
        Node *root = rootGroup();
        size_t at = root->kids.size();
        for (size_t i = 0; i < root->kids.size(); i++)
            if (root->kids[i]->type == Node::Element && root->kids[i]->name == "Entry") { at = i; break; }
        if (at == root->kids.size()) {
            appendLikeSiblings(*root, std::move(g));
        } else {
            if (at > 0 && root->kids[at - 1]->type == Node::Text) at--;
            root->kids.insert(root->kids.begin() + at, std::move(g));
            if (at > 0 && root->kids[at - 1]->type == Node::Text) {
                std::unique_ptr<Node> ws(new Node(Node::Text));
                ws->raw = root->kids[at - 1]->raw;
                root->kids.insert(root->kids.begin() + at, std::move(ws));
            }
        }
        std::vector<std::string> beforeChanged(1, "RecycleBinChanged");
        setChildBefore(meta, "RecycleBinUUID", uuid, beforeChanged);
        if (Node *ch = meta->child("RecycleBinChanged")) ch->setText(formatTimeLike(ch->text(), time(0)));
    }
    Node *fromUuid = from->child("UUID");
    const std::string prev = fromUuid ? fromUuid->text() : "";
    std::unique_ptr<Node> n = detach(from, entry);
    appendLikeSiblings(*bin, std::move(n));
    if (!prev.empty()) {
        if (storesPreviousParent())
            setChildBefore(entry, "PreviousParentGroup", prev, std::vector<std::string>(1, "Times"));
        else
            previousParents_[entry] = prev;
    }
    stampLocation(entry);
}

void XmlDatabase::restoreEntry(Node *entry) {
    if (!underBin(entry)) throw Error(ErrUsage, "the entry is not in the recycle bin");
    Node *bin = binGroup();
    Node *from = parentOf(rootGroup(), entry);
    if (!from) throw Error(ErrNotFound, "no such entry");
    Node *target = 0;
    {
        std::string u;
        if (Node *pp = entry->child("PreviousParentGroup"))
            u = pp->text();
        else if (previousParents_.count(entry))
            u = previousParents_[entry];
        if (!u.empty() && u != "AAAAAAAAAAAAAAAAAAAAAA==") {
            Node *g = groupByUuid(rootGroup(), u);
            // Not the bin itself, and not a group inside it.
            if (g && g != bin && !groupByUuid(bin, u)) target = g;
        }
    }
    if (!target) target = rootGroup();
    std::unique_ptr<Node> n = detach(from, entry);
    appendLikeSiblings(*target, std::move(n));
    if (Node *pp = entry->child("PreviousParentGroup")) detach(entry, pp);
    previousParents_.erase(entry);
    stampLocation(entry);
}

void XmlDatabase::deletePermanently(Node *entry) {
    if (!underBin(entry)) throw Error(ErrUsage, "only an entry of the recycle bin is deleted for good");
    Node *from = parentOf(rootGroup(), entry);
    if (!from) throw Error(ErrNotFound, "no such entry");
    Node *u = entry->child("UUID");
    const std::string uuid = u ? u->text() : "";
    previousParents_.erase(entry);
    detach(from, entry);
    if (!uuid.empty()) recordDeleted(uuid, nowText());
}

void XmlDatabase::collectBin(Node *group, std::vector<Node *> &entries, std::vector<Node *> &groups) {
    std::vector<Node *> e = group->children("Entry");
    entries.insert(entries.end(), e.begin(), e.end());
    std::vector<Node *> g = group->children("Group");
    for (size_t i = 0; i < g.size(); i++) {
        collectBin(g[i], entries, groups);
        groups.push_back(g[i]);
    }
}

size_t XmlDatabase::emptyBin() {
    Node *bin = binGroup();
    if (!bin) return 0;
    std::vector<Node *> es, gs;
    collectBin(bin, es, gs);
    for (size_t i = 0; i < es.size(); i++) previousParents_.erase(es[i]);
    const std::string now = nowText();
    for (size_t i = 0; i < es.size(); i++) {
        Node *p = parentOf(bin, es[i]);
        Node *u = es[i]->child("UUID");
        const std::string uuid = u ? u->text() : "";
        detach(p ? p : bin, es[i]);
        if (!uuid.empty()) recordDeleted(uuid, now);
    }
    for (size_t i = 0; i < gs.size(); i++) {
        Node *p = parentOf(bin, gs[i]);
        Node *u = gs[i]->child("UUID");
        const std::string uuid = u ? u->text() : "";
        detach(p ? p : bin, gs[i]);
        if (!uuid.empty()) recordDeleted(uuid, now);
    }
    return es.size();
}

}  // namespace kpxml
}  // namespace keeboard
