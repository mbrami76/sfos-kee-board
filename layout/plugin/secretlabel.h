// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Michele Brami

// QML type SecretLabel (module it.michelebrami.keeboard): a secret that was asked for, drawn from a wiped
// buffer (R-SEL-13, R-PWD-6). QML decides when it is asked for and when it goes, and never reads it. It goes
// after ten seconds, with clear(), when the item is hidden and when it is destroyed.
#ifndef KEEBOARD_SECRETLABEL_H
#define KEEBOARD_SECRETLABEL_H

#include <QColor>
#include <QQuickPaintedItem>
#include <QTimer>

#include "daemonclient.h"
#include "secret.h"

class SecretLabel : public QQuickPaintedItem, public SecretSink
{
    Q_OBJECT
    Q_PROPERTY(bool shown READ shown NOTIFY shownChanged)
    Q_PROPERTY(QColor color READ color WRITE setColor NOTIFY colorChanged)
    // The largest and the smallest text size; a long value is drawn smaller until it fits, then cut.
    Q_PROPERTY(int maximumPixelSize READ maximumPixelSize WRITE setMaximumPixelSize NOTIFY sizesChanged)
    Q_PROPERTY(int minimumPixelSize READ minimumPixelSize WRITE setMinimumPixelSize NOTIFY sizesChanged)

public:
    explicit SecretLabel(QQuickItem *parent = 0);

    bool shown() const { return !m_value.empty(); }
    QColor color() const { return m_color; }
    void setColor(const QColor &c);
    int maximumPixelSize() const { return m_max; }
    void setMaximumPixelSize(int s);
    int minimumPixelSize() const { return m_min; }
    void setMinimumPixelSize(int s);

    int secretTicket() const override { return m_ticket; }
    void showSecret(const uint8_t *utf8, size_t n) override;
    Q_INVOKABLE void clear();

    void paint(QPainter *painter) override;

signals:
    void shownChanged();
    void colorChanged();
    void sizesChanged();

protected:
    void itemChange(ItemChange change, const ItemChangeData &data) override;

private:
    keeboard::core::Secret m_value;
    QTimer m_timer;
    QColor m_color;
    int m_max = 32, m_min = 12;
    int m_ticket = 0;
};

#endif
