// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Michele Brami

#include <sailfishapp.h>

#include <MDConfItem>
#include <QGuiApplication>
#include <QLocale>
#include <QQmlContext>
#include <QQuickView>
#include <QScopedPointer>
#include <QTranslator>
#include <QtQml>

#include "appsettings.h"
#include "secretinput.h"
#include "settings_mlite.h"
#include "entrieslink.h"
#include "vaultlink.h"

int main(int argc, char *argv[])
{
    QScopedPointer<QGuiApplication> app(SailfishApp::application(argc, argv));
    app->setApplicationName(QStringLiteral("sfos-keeboard"));
    app->setApplicationDisplayName(QStringLiteral("Kee-Board"));

    QTranslator translator;
    if (translator.load(QLocale(), QStringLiteral("sfos-keeboard"), QStringLiteral("-"),
                        SailfishApp::pathTo(QStringLiteral("translations")).toLocalFile()))
        app->installTranslator(&translator);

    qmlRegisterType<SecretInput>("it.michelebrami.keeboardapp", 1, 0, "SecretInput");
    qmlRegisterUncreatableType<EntriesLink>("it.michelebrami.keeboardapp", 1, 0, "EntriesLink", QStringLiteral("one instance"));
    qmlRegisterUncreatableType<VaultLink>("it.michelebrami.keeboardapp", 1, 0, "VaultLink", QStringLiteral("one instance"));

    keeboard::MliteSettings store;
    AppSettings settings(&store, SailfishApp::pathTo(QStringLiteral("KeeSettings.js")).toLocalFile());
    // Only for the first-run suggestion; nothing is written there.
    settings.setLayoutsProvider([]() {
        MDConfItem item(QStringLiteral("/sailfish/text_input/enabled_layouts"));
        return item.value(QVariant()).toStringList();
    });
    VaultLink vault;
    EntriesLink entries(&vault);
    QObject::connect(app.data(), &QGuiApplication::aboutToQuit, &entries, &EntriesLink::aboutToQuit);
    QObject::connect(app.data(), &QGuiApplication::applicationStateChanged, &entries, [&entries](Qt::ApplicationState st) {
        entries.appActive(st == Qt::ApplicationActive);
    });

    QScopedPointer<QQuickView> view(SailfishApp::createView());
    view->rootContext()->setContextProperty(QStringLiteral("vault"), &vault);
    view->rootContext()->setContextProperty(QStringLiteral("entries"), &entries);
    view->rootContext()->setContextProperty(QStringLiteral("appSettings"), &settings);
    view->setSource(SailfishApp::pathTo(QStringLiteral("qml/sfos-keeboard.qml")));
    vault.start();
    view->showFullScreen();
    return app->exec();
}
