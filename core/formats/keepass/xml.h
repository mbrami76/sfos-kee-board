// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Michele Brami

// Minimal XML tree (shared by the KeePass backends) that keeps every byte it does not edit: unknown elements, attribute
// order, whitespace, escapes and self-closing tags survive parse and serialise unchanged.
#pragma once
#include <memory>
#include <string>
#include <utility>
#include <vector>
#include "crypto.h"

namespace keeboard {
namespace kpxml {
using namespace core;

struct ProtData {      // a Protected="True" value, kept encrypted until asked for
    Bytes cipher;      // ciphertext under the inner stream of the open database
    uint64_t offset;   // position of this value in that stream
    Secret fresh;      // new plaintext not yet encrypted (used when `isFresh`)
    bool isFresh;
    ProtData() : offset(0), isFresh(false) {}
};

struct Node {
    enum Type { Element, Text, Other };  // Other: comment, declaration, CDATA, kept raw
    Type type;
    std::string name;                                  // element name
    std::vector<std::pair<std::string, std::string> > attrs;  // raw (escaped) values
    std::string quotes;                                // quote character of each attribute
    std::vector<std::unique_ptr<Node> > kids;
    std::string raw;                                   // Text and Other: raw source text
    bool selfClosed;
    std::unique_ptr<ProtData> prot;

    explicit Node(Type t = Element) : type(t), selfClosed(false) {}
    // The text of the tree is the database in clear (titles, user names, notes, plain fields): it is
    // overwritten when the node goes (R-SEC-5).
    ~Node();
    std::unique_ptr<Node> clone() const;

    Node *child(const std::string &n) const;
    std::vector<Node *> children(const std::string &n) const;
    std::string text() const;                // decoded text of an element without protection
    void setText(const std::string &s);      // encodes
    bool hasAttr(const std::string &n, const std::string &v) const;
    void setAttr(const std::string &n, const std::string &v);
};

std::string xmlDecode(const std::string &raw);
std::string xmlEncode(const std::string &s);

// Parses a document; the result is a pseudo element "#doc" holding all top level nodes.
std::unique_ptr<Node> xmlParse(const uint8_t *data, size_t n);
// `valueText` supplies the text of Protected values (base64 of the ciphertext).
void xmlSerialize(const Node &n, std::string &out);
// The same into a wiped buffer: no copy of the text stays behind when the buffer grows.
void xmlSerialize(const Node &n, Secret &out);

// Appends a child after the existing ones and copies the surrounding indentation style.
void appendLikeSiblings(Node &parent, std::unique_ptr<Node> child);

}  // namespace kpxml
}  // namespace keeboard
