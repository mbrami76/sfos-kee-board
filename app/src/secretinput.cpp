// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Michele Brami

#include "secretinput.h"

#include <QByteArray>
#include <QGuiApplication>
#include <QInputMethod>
#include <QInputMethodEvent>
#include <QKeyEvent>
#include <QPainter>
#include <vector>

using namespace keeboard::core;

namespace {
// The longest master password the daemon accepts (docs/daemon-api.md).
const size_t kMaxBytes = 1024;
}

SecretInput::SecretInput(QQuickItem *parent) : QQuickPaintedItem(parent), m_count(0), m_revealed(false), m_color(Qt::black), m_readOnly(false), m_wipeMs(0)
{
    m_wipeTimer.setSingleShot(true);
    connect(&m_wipeTimer, &QTimer::timeout, this, [this]() {
        clear();
        emit wiped();
    });
    // Reserved once, so that growing never leaves a stale copy in a freed block.
    m_bytes.reserve(kMaxBytes + 8);
    setFlag(ItemAcceptsInputMethod, true);
    setFlag(ItemIsFocusScope, true);
    setActiveFocusOnTab(true);
    setAcceptedMouseButtons(Qt::LeftButton);
}

SecretInput::~SecretInput()
{
    wipeMem(m_bytes.data(), m_bytes.capacity());
}

Secret SecretInput::take()
{
    m_wipeTimer.stop();
    Secret out;
    out.swap(m_bytes);
    m_bytes.reserve(kMaxBytes + 8);
    if (m_count != 0) {
        m_count = 0;
        // Without a repaint the old characters or dots stay on the screen, under the label of the empty field.
        update();
        emit lengthChanged();
    }
    return out;
}

size_t SecretInput::maxBytes()
{
    return kMaxBytes;
}

bool SecretInput::load(Secret &&value)
{
    clear();
    if (value.size() > kMaxBytes) {
        wipeMem(value.data(), value.size());
        return false;
    }
    m_bytes.swap(value);
    wipeMem(value.data(), value.capacity());
    int n = 0;
    for (size_t i = 0; i < m_bytes.size(); ++i)
        if ((m_bytes[i] & 0xC0) != 0x80)
            ++n;
    m_count = n;
    update();
    emit lengthChanged();
    if (m_wipeMs > 0)
        m_wipeTimer.start(m_wipeMs);
    return true;
}

void SecretInput::setReadOnly(bool on)
{
    if (on == m_readOnly)
        return;
    m_readOnly = on;
    emit readOnlyChanged();
}

void SecretInput::setWipeAfterMs(int ms)
{
    if (ms == m_wipeMs)
        return;
    m_wipeMs = ms < 0 ? 0 : ms;
    if (m_wipeMs == 0)
        m_wipeTimer.stop();
    emit wipeAfterMsChanged();
}

bool SecretInput::append(const QString &piece)
{
    if (m_readOnly)
        return false;
    QByteArray u = piece.toUtf8();
    const size_t n = size_t(u.size());
    bool ok = n > 0 && m_bytes.size() + n <= kMaxBytes;
    if (ok) {
        int added = 0;
        for (size_t i = 0; i < n; ++i) {
            const uint8_t c = uint8_t(u.constData()[i]);
            m_bytes.push_back(c);
            if ((c & 0xC0) != 0x80)
                ++added;
        }
        m_count += added;
        update();
        emit lengthChanged();
    }
    wipeMem(u.data(), size_t(u.size()));
    return ok;
}

void SecretInput::backspace()
{
    if (m_readOnly || m_bytes.empty())
        return;
    while (!m_bytes.empty()) {
        const uint8_t c = m_bytes.back();
        wipeMem(&m_bytes.back(), 1);
        m_bytes.pop_back();
        if ((c & 0xC0) != 0x80)
            break;
    }
    --m_count;
    update();
    emit lengthChanged();
}

void SecretInput::clear()
{
    m_wipeTimer.stop();
    wipeMem(m_bytes.data(), m_bytes.capacity());
    m_bytes.clear();
    if (m_count != 0) {
        m_count = 0;
        update();
        emit lengthChanged();
    }
}

void SecretInput::setRevealed(bool on)
{
    if (on == m_revealed)
        return;
    m_revealed = on;
    update();
    emit revealedChanged();
}

void SecretInput::setFont(const QFont &f)
{
    m_font = f;
    update();
    emit fontChanged();
}

void SecretInput::setTextColor(const QColor &c)
{
    m_color = c;
    update();
    emit textColorChanged();
}

// Draws the mask, or the characters one by one: a string of the whole password never exists here. Each
// character is a one-character string that is overwritten after it was measured and drawn. When the text is
// wider than the item the beginning is left out, so the end (where the user is typing) stays visible.
void SecretInput::paint(QPainter *p)
{
    if (m_bytes.empty())
        return;
    p->setFont(m_font);
    p->setPen(m_color);
    const QFontMetricsF fm(m_font);
    std::vector<size_t> starts;
    for (size_t i = 0; i < m_bytes.size(); ++i)
        if ((m_bytes[i] & 0xC0) != 0x80)
            starts.push_back(i);
    std::vector<qreal> widths(starts.size());
    qreal total = 0;
    for (size_t k = 0; k < starts.size(); ++k) {
        QString g = m_revealed
            ? QString::fromUtf8(reinterpret_cast<const char *>(&m_bytes[starts[k]]),
                                int((k + 1 < starts.size() ? starts[k + 1] : m_bytes.size()) - starts[k]))
            : QString(QChar(0x25CF));
        widths[k] = fm.width(g);
        total += widths[k];
        g.fill(QLatin1Char('\0'));
    }
    size_t first = 0;
    while (first + 1 < starts.size() && total > width()) {
        total -= widths[first];
        ++first;
    }
    const qreal y = (height() + fm.ascent() - fm.descent()) / 2;
    qreal x = 0;
    for (size_t k = first; k < starts.size(); ++k) {
        QString g = m_revealed
            ? QString::fromUtf8(reinterpret_cast<const char *>(&m_bytes[starts[k]]),
                                int((k + 1 < starts.size() ? starts[k + 1] : m_bytes.size()) - starts[k]))
            : QString(QChar(0x25CF));
        p->drawText(QPointF(x, y), g);
        x += widths[k];
        g.fill(QLatin1Char('\0'));
    }
}

void SecretInput::inputMethodEvent(QInputMethodEvent *event)
{
    if (m_readOnly) {
        event->accept();
        return;
    }
    // The hints below switch the preedit text off, but a keyboard may still send one: it is ignored, and
    // only the committed text counts. A replacement of earlier text is a deletion.
    if (event->replacementLength() > 0 && event->replacementStart() < 0) {
        for (int i = 0; i < event->replacementLength() && i < -event->replacementStart(); ++i)
            backspace();
    }
    if (!event->commitString().isEmpty()) {
        QString piece = event->commitString();
        append(piece);
        // Overwrite the temporary string in place; the event's own copy belongs to the framework.
        piece.fill(QLatin1Char('\0'));
    }
    event->accept();
}

void SecretInput::keyPressEvent(QKeyEvent *event)
{
    if (m_readOnly) {
        event->ignore();
        return;
    }
    switch (event->key()) {
    case Qt::Key_Backspace:
        backspace();
        event->accept();
        return;
    case Qt::Key_Return:
    case Qt::Key_Enter:
        emit accepted();
        event->accept();
        return;
    default:
        break;
    }
    // A hardware or emulated key that carries a printable character.
    const QString t = event->text();
    if (!t.isEmpty() && t.at(0).isPrint()) {
        append(t);
        event->accept();
        return;
    }
    QQuickPaintedItem::keyPressEvent(event);
}

QVariant SecretInput::inputMethodQuery(Qt::InputMethodQuery query) const
{
    switch (query) {
    case Qt::ImEnabled:
        return true;
    case Qt::ImHints:
        // No predictive text, no automatic capitals, no suggestions, no cut and paste, hidden text, sensitive.
        return int(Qt::ImhHiddenText | Qt::ImhSensitiveData | Qt::ImhNoPredictiveText | Qt::ImhNoAutoUppercase |
                   Qt::ImhPreferLatin);
    case Qt::ImSurroundingText:
        // The keyboard must not learn or see the text.
        return QString();
    case Qt::ImCursorPosition:
    case Qt::ImAnchorPosition:
        return 0;
    case Qt::ImCursorRectangle:
        return QRectF(0, 0, width(), height());
    default:
        return QQuickPaintedItem::inputMethodQuery(query);
    }
}

void SecretInput::focusInEvent(QFocusEvent *event)
{
    QQuickPaintedItem::focusInEvent(event);
    if (!m_readOnly && QGuiApplication::inputMethod())
        QGuiApplication::inputMethod()->show();
}

void SecretInput::mousePressEvent(QMouseEvent *event)
{
    if (m_readOnly) {
        event->ignore();
        return;
    }
    forceActiveFocus();
    event->accept();
}

void SecretInput::mouseReleaseEvent(QMouseEvent *event)
{
    if (m_readOnly) {
        event->ignore();
        return;
    }
    if (QGuiApplication::inputMethod())
        QGuiApplication::inputMethod()->show();
    event->accept();
}
