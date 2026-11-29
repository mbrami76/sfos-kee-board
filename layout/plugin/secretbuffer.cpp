// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Michele Brami

#include "secretbuffer.h"
#include "capture.h"

#include <QByteArray>
#include <openssl/crypto.h>

using namespace keeboard::core;

SecretBuffer::SecretBuffer(QObject *parent) : QObject(parent), m_count(0)
{
    m_bytes.reserve(kMaxCaptureValueBytes + 8);
}

SecretBuffer::~SecretBuffer()
{
    wipeMem(m_bytes.data(), m_bytes.capacity());
}

Secret SecretBuffer::take()
{
    Secret out;
    out.swap(m_bytes);
    m_bytes.reserve(kMaxCaptureValueBytes + 8);
    if (m_count != 0) {
        m_count = 0;
        emit lengthChanged();
    }
    return out;
}

bool SecretBuffer::append(const QString &piece)
{
    QByteArray u = piece.toUtf8();
    const size_t n = size_t(u.size());
    const bool ok = n > 0 && m_bytes.size() + n <= kMaxCaptureValueBytes;
    if (ok) {
        int added = 0;
        for (size_t i = 0; i < n; ++i) {
            const uint8_t c = uint8_t(u.constData()[i]);
            m_bytes.push_back(c);
            if ((c & 0xC0) != 0x80)
                ++added;                  // the first byte of a code point
        }
        m_count += added;
        emit lengthChanged();
    }
    OPENSSL_cleanse(u.data(), size_t(u.size()));
    return ok;
}

void SecretBuffer::backspace()
{
    if (m_bytes.empty())
        return;
    // A code point is a first byte and its continuation bytes: remove the whole sequence.
    while (!m_bytes.empty()) {
        const uint8_t c = m_bytes.back();
        wipeMem(&m_bytes.back(), 1);
        m_bytes.pop_back();
        if ((c & 0xC0) != 0x80)
            break;
    }
    --m_count;
    emit lengthChanged();
}

void SecretBuffer::clear()
{
    wipeMem(m_bytes.data(), m_bytes.capacity());
    m_bytes.clear();
    if (m_count != 0) {
        m_count = 0;
        emit lengthChanged();
    }
}
