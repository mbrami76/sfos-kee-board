// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Michele Brami

// Screen and touch-lock signals of mce on the system bus (R-VLT-7). If mce is missing the daemon
// keeps running and falls back to the idle timeout.
#ifndef KEEBOARD_MCEWATCHER_H
#define KEEBOARD_MCEWATCHER_H

#include <QObject>
#include <QString>

namespace keeboard {

class MceWatcher : public QObject {
    Q_OBJECT
public:
    explicit MceWatcher(QObject *parent = 0);
    // Connects the signals and reads the current state once. False when mce cannot be used.
    bool start();
    bool available() const { return available_; }

signals:
    void displayStatus(const QString &status);    // "on", "dimmed", "off"
    void tklockMode(const QString &mode);         // "locked", "unlocked"
    void initialState(const QString &display, const QString &tklock);
    void unavailable(const QString &why);

private slots:
    void onDisplay(const QString &status) { emit displayStatus(status); }
    void onTklock(const QString &mode) { emit tklockMode(mode); }
    void onInitialReply();

private:
    bool available_;
    QString initialDisplay_, initialTklock_;
    int pending_;
};

}  // namespace keeboard

#endif
