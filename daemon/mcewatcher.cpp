// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Michele Brami

#include "mcewatcher.h"

#include <QDBusConnection>
#include <QDBusConnectionInterface>
#include <QDBusMessage>
#include <QDBusPendingCall>
#include <QDBusPendingCallWatcher>
#include <QDBusPendingReply>

namespace keeboard {

namespace {
const char *const kService = "com.nokia.mce";
const char *const kSignalPath = "/com/nokia/mce/signal";
const char *const kSignalIface = "com.nokia.mce.signal";
const char *const kRequestPath = "/com/nokia/mce/request";
const char *const kRequestIface = "com.nokia.mce.request";
}

MceWatcher::MceWatcher(QObject *parent) : QObject(parent), available_(false), pending_(0) {}

bool MceWatcher::start()
{
    QDBusConnection bus = QDBusConnection::systemBus();
    if (!bus.isConnected()) {
        emit unavailable(QStringLiteral("no system bus"));
        return false;
    }
    // Connect first: if mce starts later the signals still arrive.
    bus.connect(kService, kSignalPath, kSignalIface, QStringLiteral("display_status_ind"), this,
                SLOT(onDisplay(QString)));
    bus.connect(kService, kSignalPath, kSignalIface, QStringLiteral("tklock_mode_ind"), this,
                SLOT(onTklock(QString)));
    if (!bus.interface()->isServiceRegistered(kService)) {
        emit unavailable(QStringLiteral("mce is not on the system bus"));
        return false;
    }
    available_ = true;
    const char *methods[] = {"get_display_status", "get_tklock_mode"};
    for (int i = 0; i < 2; ++i) {
        QDBusMessage m = QDBusMessage::createMethodCall(kService, kRequestPath, kRequestIface,
                                                        QString::fromLatin1(methods[i]));
        QDBusPendingCallWatcher *w = new QDBusPendingCallWatcher(bus.asyncCall(m), this);
        w->setProperty("which", i);
        ++pending_;
        connect(w, SIGNAL(finished(QDBusPendingCallWatcher *)), this, SLOT(onInitialReply()));
    }
    return true;
}

void MceWatcher::onInitialReply()
{
    QDBusPendingCallWatcher *w = qobject_cast<QDBusPendingCallWatcher *>(sender());
    if (!w)
        return;
    QDBusPendingReply<QString> r = *w;
    (w->property("which").toInt() == 0 ? initialDisplay_ : initialTklock_) = r.isValid() ? r.value() : QString();
    w->deleteLater();
    if (--pending_ == 0)
        emit initialState(initialDisplay_, initialTklock_);
}

}  // namespace keeboard
