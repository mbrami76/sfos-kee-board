// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Michele Brami

#include "secretlabel.h"

#include <QFont>
#include <QFontMetrics>
#include <QPainter>
#include <openssl/crypto.h>

SecretLabel::SecretLabel(QQuickItem *parent) : QQuickPaintedItem(parent), m_color(Qt::white)
{
    m_timer.setSingleShot(true);
    m_timer.setInterval(10000);          // as the app removes a shown value (R-SEC-10)
    connect(&m_timer, &QTimer::timeout, this, &SecretLabel::clear);
}

void SecretLabel::setColor(const QColor &c)
{
    if (c == m_color)
        return;
    m_color = c;
    emit colorChanged();
    update();
}

void SecretLabel::setMaximumPixelSize(int s)
{
    if (s == m_max)
        return;
    m_max = s;
    emit sizesChanged();
    update();
}

void SecretLabel::setMinimumPixelSize(int s)
{
    if (s == m_min)
        return;
    m_min = s;
    emit sizesChanged();
    update();
}

void SecretLabel::showSecret(const uint8_t *utf8, size_t n)
{
    if (!isVisible())
        return;
    m_value.assign(utf8, utf8 + n);
    m_timer.start();
    emit shownChanged();
    update();
}

void SecretLabel::clear()
{
    ++m_ticket;                          // an answer on its way is not shown any more
    m_timer.stop();
    if (m_value.empty())
        return;
    keeboard::core::Secret gone;
    gone.swap(m_value);                  // wiped when it is released
    emit shownChanged();
    update();                            // draws the empty item over the old picture
}

void SecretLabel::itemChange(ItemChange change, const ItemChangeData &data)
{
    if (change == ItemVisibleHasChanged && !data.boolValue)
        clear();
    QQuickPaintedItem::itemChange(change, data);
}

void SecretLabel::paint(QPainter *painter)
{
    if (m_value.empty())
        return;
    // The one string that holds the value; overwritten before it goes.
    QString text = QString::fromUtf8(reinterpret_cast<const char *>(m_value.data()), int(m_value.size()));
    const QRect box(0, 0, int(width()), int(height()));
    const int flags = Qt::AlignLeft | Qt::AlignVCenter | Qt::TextWrapAnywhere;
    QFont font(QStringLiteral("monospace"));
    font.setStyleHint(QFont::Monospace);
    int size = m_max;
    for (;; size -= 2) {
        font.setPixelSize(size > m_min ? size : m_min);
        const QRect need = QFontMetrics(font).boundingRect(box, flags, text);
        if (size <= m_min || (need.height() <= box.height() && need.width() <= box.width()))
            break;
    }
    painter->setFont(font);
    painter->setPen(m_color);
    painter->setClipRect(box);
    const bool over = QFontMetrics(font).boundingRect(box, flags, text).height() > box.height();
    painter->drawText(box, over ? int(Qt::AlignLeft | Qt::AlignTop | Qt::TextWrapAnywhere) : flags, text);
    OPENSSL_cleanse(const_cast<QChar *>(text.constData()), size_t(text.size()) * sizeof(QChar));
}
