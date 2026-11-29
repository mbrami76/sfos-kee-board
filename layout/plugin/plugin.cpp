// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Michele Brami

// QML module it.michelebrami.keeboard. The module name and path are fixed by installed layouts.
#include <QCoreApplication>
#include <QLocale>
#include <QQmlExtensionPlugin>
#include <QTranslator>
#include <qqml.h>

#include "daemonclient.h"
#include "secretbuffer.h"
#include "secretlabel.h"

class KeeboardPlugin : public QQmlExtensionPlugin
{
    Q_OBJECT
    Q_PLUGIN_METADATA(IID "org.qt-project.Qt.QQmlExtensionInterface")
public:
    void registerTypes(const char *uri) Q_DECL_OVERRIDE
    {
        Q_ASSERT(QLatin1String(uri) == QLatin1String("it.michelebrami.keeboard"));
        qmlRegisterType<DaemonClient>(uri, 1, 0, "DaemonClient");
        qmlRegisterType<SecretBuffer>(uri, 1, 0, "SecretBuffer");
        qmlRegisterType<SecretLabel>(uri, 1, 0, "SecretLabel");
    }

    // The layout is loaded by the keyboard host, which knows nothing about this package's strings: the
    // module installs the layout's translation file once, before the layout's components are created, so
    // that qsTr() in the layout files finds it. No file for the language means the English source text.
    void initializeEngine(QQmlEngine *engine, const char *uri) Q_DECL_OVERRIDE
    {
        Q_UNUSED(engine);
        Q_UNUSED(uri);
        static QTranslator *translator = 0;
        if (translator || !QCoreApplication::instance())
            return;
        translator = new QTranslator(QCoreApplication::instance());
        if (translator->load(QLocale(), QStringLiteral("sfos-keeboard-layout"), QStringLiteral("-"),
                             QStringLiteral("/usr/share/sfos-keeboard/translations")))
            QCoreApplication::installTranslator(translator);
    }
};

#include "plugin.moc"
