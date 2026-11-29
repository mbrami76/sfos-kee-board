// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Michele Brami

// QML type SecretBuffer (module it.michelebrami.keeboard): the characters of a hand-typed secret, held in
// C++ in a wiping buffer (R-NEW-13, R-SEC-5). QML can append a character, delete the last one and clear the
// buffer, and sees the number of characters; it never reads them. The buffer goes to the daemon through
// DaemonClient::captureFrom(), which takes the bytes and leaves the buffer empty. Clearing and destruction
// overwrite the memory, and the buffer is allocated once for the longest value, so growing never leaves a
// stale copy in a freed block.
#ifndef KEEBOARD_SECRETBUFFER_H
#define KEEBOARD_SECRETBUFFER_H

#include <QObject>
#include <QString>

#include "secret.h"

class SecretBuffer : public QObject
{
    Q_OBJECT
    // Characters (code points) held. This and the mask are all QML gets.
    Q_PROPERTY(int length READ length NOTIFY lengthChanged)

public:
    explicit SecretBuffer(QObject *parent = 0);
    ~SecretBuffer();

    int length() const { return m_count; }
    // The bytes (UTF-8), for the code that sends them; never exposed to QML.
    const keeboard::core::Secret &bytes() const { return m_bytes; }
    // Hands the bytes over and leaves the buffer empty.
    keeboard::core::Secret take();

    // False when the character would take the value past the largest value the daemon accepts.
    Q_INVOKABLE bool append(const QString &piece);
    Q_INVOKABLE void backspace();
    Q_INVOKABLE void clear();

signals:
    void lengthChanged();

private:
    keeboard::core::Secret m_bytes;
    int m_count;
};

#endif
