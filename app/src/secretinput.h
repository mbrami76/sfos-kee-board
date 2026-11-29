// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Michele Brami

// QML type SecretInput: a masked text input whose characters never exist as a QString (R-SEC-5, R-VLT-2).
// The platform keyboard delivers committed text to the item through the input method interface; the item
// converts it to UTF-8 straight into a wiping buffer and keeps nothing else. QML sees the number of
// characters (to draw the mask) and nothing more, except while the user asks to see the text: reveal() then
// draws them itself, one character at a time, when the user asks to see the text (so the whole text is never
// one string, in QML or in C++). take() hands the bytes to the code that sends them and leaves the item empty.
#ifndef KEEBOARD_APP_SECRETINPUT_H
#define KEEBOARD_APP_SECRETINPUT_H

#include <QColor>
#include <QFont>
#include <QQuickPaintedItem>
#include <QString>
#include <QTimer>

#include "secret.h"

class SecretInput : public QQuickPaintedItem
{
    Q_OBJECT
    Q_PROPERTY(int length READ length NOTIFY lengthChanged)
    // false: one dot per character; true: the characters, drawn one by one.
    Q_PROPERTY(bool revealed READ revealed WRITE setRevealed NOTIFY revealedChanged)
    Q_PROPERTY(QFont font READ font WRITE setFont NOTIFY fontChanged)
    Q_PROPERTY(QColor textColor READ textColor WRITE setTextColor NOTIFY textColorChanged)
    // A read-only item shows what load() gave it and takes no input (the reveal of a secret, T11).
    Q_PROPERTY(bool readOnly READ readOnly WRITE setReadOnly NOTIFY readOnlyChanged)
    // After this many milliseconds the content is wiped (0: never). Restarted by load().
    Q_PROPERTY(int wipeAfterMs READ wipeAfterMs WRITE setWipeAfterMs NOTIFY wipeAfterMsChanged)
public:
    explicit SecretInput(QQuickItem *parent = 0);
    void paint(QPainter *painter) override;
    ~SecretInput();

    int length() const { return m_count; }
    // Hands the bytes over and leaves the input empty.
    keeboard::core::Secret take();
    const keeboard::core::Secret &bytes() const { return m_bytes; }

    Q_INVOKABLE void clear();
    // Replaces the content with the bytes (a revealed secret), counts the characters and starts the wipe timer.
    // False, and the item is left empty, for more bytes than the item holds (the caller says "too long to show").
    bool load(keeboard::core::Secret &&value);
    static size_t maxBytes();
    // Test and keyboard-less paths: the same as a commit of the platform keyboard.
    Q_INVOKABLE bool append(const QString &piece);
    Q_INVOKABLE void backspace();
    bool revealed() const { return m_revealed; }
    void setRevealed(bool on);
    QFont font() const { return m_font; }
    void setFont(const QFont &f);
    QColor textColor() const { return m_color; }
    bool readOnly() const { return m_readOnly; }
    void setReadOnly(bool on);
    int wipeAfterMs() const { return m_wipeMs; }
    void setWipeAfterMs(int ms);
    void setTextColor(const QColor &c);

signals:
    void lengthChanged();
    void revealedChanged();
    void fontChanged();
    void textColorChanged();
    void readOnlyChanged();
    void wipeAfterMsChanged();
    // The content went away by itself (the timer).
    void wiped();
    void accepted();

protected:
    void inputMethodEvent(QInputMethodEvent *event) override;
    void keyPressEvent(QKeyEvent *event) override;
    QVariant inputMethodQuery(Qt::InputMethodQuery query) const override;
    void focusInEvent(QFocusEvent *event) override;
    void mousePressEvent(QMouseEvent *event) override;
    void mouseReleaseEvent(QMouseEvent *event) override;

private:
    keeboard::core::Secret m_bytes;
    int m_count;
    bool m_revealed;
    QFont m_font;
    QColor m_color;
    bool m_readOnly;
    int m_wipeMs;
    QTimer m_wipeTimer;
};

#endif
