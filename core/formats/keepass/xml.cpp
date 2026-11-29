// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Michele Brami

#include "xml.h"
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <cstdlib>
#include <cstring>

namespace keeboard {
namespace kpxml {

Node::~Node()
{
    wipeString(name);
    wipeString(quotes);
    wipeString(raw);
    for (size_t i = 0; i < attrs.size(); ++i) {
        wipeString(attrs[i].first);
        wipeString(attrs[i].second);
    }
}
using namespace core;

std::unique_ptr<Node> Node::clone() const {
    std::unique_ptr<Node> c(new Node(type));
    c->name = name; c->attrs = attrs; c->quotes = quotes; c->raw = raw; c->selfClosed = selfClosed;
    if (prot) c->prot.reset(new ProtData(*prot));
    for (size_t i = 0; i < kids.size(); i++) c->kids.push_back(kids[i]->clone());
    return c;
}

Node *Node::child(const std::string &n) const {
    for (size_t i = 0; i < kids.size(); i++)
        if (kids[i]->type == Element && kids[i]->name == n) return kids[i].get();
    return 0;
}

std::vector<Node *> Node::children(const std::string &n) const {
    std::vector<Node *> v;
    for (size_t i = 0; i < kids.size(); i++)
        if (kids[i]->type == Element && kids[i]->name == n) v.push_back(kids[i].get());
    return v;
}

std::string Node::text() const {
    std::string s;
    for (size_t i = 0; i < kids.size(); i++)
        if (kids[i]->type == Text) s += kids[i]->raw;
    return xmlDecode(s);
}

void Node::setText(const std::string &s) {
    kids.clear();
    selfClosed = s.empty();
    if (!s.empty()) {
        std::unique_ptr<Node> t(new Node(Text));
        t->raw = xmlEncode(s);
        kids.push_back(std::move(t));
    }
}

bool Node::hasAttr(const std::string &n, const std::string &v) const {
    for (size_t i = 0; i < attrs.size(); i++)
        if (attrs[i].first == n && xmlDecode(attrs[i].second) == v) return true;
    return false;
}

void Node::setAttr(const std::string &n, const std::string &v) {
    for (size_t i = 0; i < attrs.size(); i++)
        if (attrs[i].first == n) { attrs[i].second = xmlEncode(v); return; }
    attrs.push_back(std::make_pair(n, xmlEncode(v)));
    quotes += '"';
}

static void putUtf8(std::string &o, unsigned long cp) {
    if (cp < 0x80) o += (char)cp;
    else if (cp < 0x800) { o += (char)(0xC0 | (cp >> 6)); o += (char)(0x80 | (cp & 63)); }
    else if (cp < 0x10000) { o += (char)(0xE0 | (cp >> 12)); o += (char)(0x80 | ((cp >> 6) & 63)); o += (char)(0x80 | (cp & 63)); }
    else { o += (char)(0xF0 | (cp >> 18)); o += (char)(0x80 | ((cp >> 12) & 63)); o += (char)(0x80 | ((cp >> 6) & 63)); o += (char)(0x80 | (cp & 63)); }
}

std::string xmlDecode(const std::string &r) {
    std::string o;
    for (size_t i = 0; i < r.size(); i++) {
        if (r[i] != '&') { o += r[i]; continue; }
        size_t e = r.find(';', i);
        if (e == std::string::npos) throw Error(ErrFormat, "bad XML entity");
        std::string ent = r.substr(i + 1, e - i - 1);
        if (ent == "amp") o += '&';
        else if (ent == "lt") o += '<';
        else if (ent == "gt") o += '>';
        else if (ent == "quot") o += '"';
        else if (ent == "apos") o += '\'';
        else if (ent.size() > 1 && ent[0] == '#') {
            unsigned long cp = ent[1] == 'x' ? strtoul(ent.c_str() + 2, 0, 16) : strtoul(ent.c_str() + 1, 0, 10);
            putUtf8(o, cp);
        } else throw Error(ErrFormat, "unknown XML entity");
        i = e;
    }
    return o;
}

std::string xmlEncode(const std::string &s) {
    std::string o;
    for (size_t i = 0; i < s.size(); i++) {
        switch (s[i]) {
        case '&': o += "&amp;"; break;
        case '<': o += "&lt;"; break;
        case '>': o += "&gt;"; break;
        case '"': o += "&quot;"; break;
        case '\r': o += "&#13;"; break;
        default: o += s[i];
        }
    }
    return o;
}

namespace {
struct Parser {
    const char *s;
    size_t n, i;
    Parser(const uint8_t *d, size_t len) : s(reinterpret_cast<const char *>(d)), n(len), i(0) {}

    bool starts(const char *lit) const { size_t l = strlen(lit); return i + l <= n && memcmp(s + i, lit, l) == 0; }
    [[noreturn]] void fail(const char *m) { throw Error(ErrFormat, std::string("XML: ") + m); }

    void skipUntil(const char *end, std::string &raw) {
        size_t l = strlen(end);
        const void *hit = memmem(s + i, n - i, end, l);
        if (!hit) fail("unterminated markup");
        size_t e = (size_t)(static_cast<const char *>(hit) - (s + i));
        raw.assign(s + i, e + l);
        i += e + l;
    }

    void parseContent(Node &parent, bool top) {
        while (i < n) {
            if (s[i] == '<') {
                if (starts("</")) { if (top) fail("stray end tag"); return; }
                if (starts("<!--") || starts("<?") || starts("<![CDATA[")) {
                    std::unique_ptr<Node> o(new Node(Node::Other));
                    skipUntil(starts("<!--") ? "-->" : starts("<?") ? "?>" : "]]>", o->raw);
                    parent.kids.push_back(std::move(o));
                } else if (starts("<!")) {
                    fail("DOCTYPE not supported");
                } else {
                    parent.kids.push_back(parseElement());
                }
            } else {
                size_t e = i;
                while (e < n && s[e] != '<') e++;
                std::unique_ptr<Node> t(new Node(Node::Text));
                t->raw.assign(s + i, e - i);
                i = e;
                parent.kids.push_back(std::move(t));
            }
        }
    }

    static bool nameChar(char c) {
        return isalnum((unsigned char)c) || c == '_' || c == '-' || c == ':' || c == '.' || (unsigned char)c >= 0x80;
    }

    std::unique_ptr<Node> parseElement() {
        i++;  // '<'
        std::unique_ptr<Node> el(new Node(Node::Element));
        size_t b = i;
        while (i < n && nameChar(s[i])) i++;
        if (i == b) fail("empty tag name");
        el->name.assign(s + b, i - b);
        for (;;) {
            size_t ws = i;
            while (i < n && isspace((unsigned char)s[i])) i++;
            if (i >= n) fail("unterminated tag");
            if (s[i] == '>') { i++; break; }
            if (s[i] == '/' && i + 1 < n && s[i + 1] == '>') { i += 2; el->selfClosed = true; return el; }
            if (i == ws) fail("bad attribute");
            size_t ab = i;
            while (i < n && nameChar(s[i])) i++;
            std::string an(s + ab, i - ab);
            if (an.empty() || i >= n || s[i] != '=') fail("bad attribute");
            i++;
            if (i >= n || (s[i] != '"' && s[i] != '\'')) fail("bad attribute quote");
            char q = s[i++];
            size_t vb = i;
            while (i < n && s[i] != q) i++;
            if (i >= n) fail("unterminated attribute");
            el->attrs.push_back(std::make_pair(an, std::string(s + vb, i - vb)));
            el->quotes += q;
            i++;
        }
        parseContent(*el, false);
        if (!starts("</")) fail("missing end tag");
        i += 2;
        size_t b2 = i;
        while (i < n && s[i] != '>') i++;
        if (i >= n || std::string(s + b2, i - b2) != el->name) fail("mismatched end tag");
        i++;
        return el;
    }
};

inline void put(std::string &o, const std::string &s) { o += s; }
inline void put(Secret &o, const std::string &s) { o.insert(o.end(), s.begin(), s.end()); }
inline void put(std::string &o, const char *s) { o += s; }
inline void put(Secret &o, const char *s) { o.insert(o.end(), s, s + strlen(s)); }
inline void put(std::string &o, char c) { o += c; }
inline void put(Secret &o, char c) { o.push_back(static_cast<uint8_t>(c)); }

template <class Out> void serializeNode(const Node &n, Out &o) {
    if (n.type != Node::Element) { put(o, n.raw); return; }
    put(o, '<'); put(o, n.name);
    for (size_t i = 0; i < n.attrs.size(); i++) { char q = i < n.quotes.size() ? n.quotes[i] : '"'; put(o, ' '); put(o, n.attrs[i].first); put(o, '='); put(o, q); put(o, n.attrs[i].second); put(o, q); }
    bool hasProt = n.prot.get() != 0;
    if (n.kids.empty() && (!hasProt || n.prot->cipher.empty()) && n.selfClosed) { put(o, "/>"); return; }
    put(o, '>');
    if (hasProt) put(o, base64Encode(n.prot->cipher));
    else for (size_t i = 0; i < n.kids.size(); i++) serializeNode(*n.kids[i], o);
    put(o, "</"); put(o, n.name); put(o, '>');
}

template <class Out> void serializeDocument(const Node &n, Out &out) {
    if (n.name == "#doc") {
        for (size_t i = 0; i < n.kids.size(); i++) serializeNode(*n.kids[i], out);
    } else serializeNode(n, out);
}
}  // namespace

std::unique_ptr<Node> xmlParse(const uint8_t *d, size_t len) {
    Parser p(d, len);
    std::unique_ptr<Node> doc(new Node(Node::Element));
    doc->name = "#doc";
    p.parseContent(*doc, true);
    return doc;
}

void xmlSerialize(const Node &n, std::string &out) { serializeDocument(n, out); }
void xmlSerialize(const Node &n, Secret &out) { serializeDocument(n, out); }

static bool blank(const Node &n) {
    return n.type == Node::Text && n.raw.find_first_not_of(" \t\r\n") == std::string::npos;
}

void appendLikeSiblings(Node &parent, std::unique_ptr<Node> child) {
    std::string indent, closing;
    bool haveClosing = !parent.kids.empty() && blank(*parent.kids.back());
    if (haveClosing) closing = parent.kids.back()->raw;
    for (size_t i = 0; i < parent.kids.size(); i++)
        if (blank(*parent.kids[i]) && i + 1 < parent.kids.size() && parent.kids[i + 1]->type == Node::Element) {
            indent = parent.kids[i]->raw;
            break;
        }
    parent.selfClosed = false;
    if (haveClosing && !indent.empty()) {
        std::unique_ptr<Node> c = std::move(parent.kids.back());
        parent.kids.pop_back();
        std::unique_ptr<Node> ws(new Node(Node::Text));
        ws->raw = indent;
        parent.kids.push_back(std::move(ws));
        parent.kids.push_back(std::move(child));
        parent.kids.push_back(std::move(c));
    } else {
        parent.kids.push_back(std::move(child));
    }
}

}  // namespace kpxml
}  // namespace keeboard
