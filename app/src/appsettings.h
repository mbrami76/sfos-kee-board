// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Michele Brami

// The settings page's side of dconf (R-SET-1, R-SET-2, docs/settings.md). Reads on open, writes on change.
// The rules for the layout's keys are not written a second time: the validation is the layout's own file
// KeeSettings.js, evaluated here, so the app and the keyboard accept exactly the same values. The rules for
// the daemon's keys are the daemon's own (core/argcheck). Nothing here holds a secret.
#ifndef KEEBOARD_APP_APPSETTINGS_H
#define KEEBOARD_APP_APPSETTINGS_H

#include <QJSEngine>
#include <QJSValue>
#include <QObject>
#include <QStringList>
#include <QVariant>

#include <functional>

#include "settings.h"

class AppSettings : public QObject
{
    Q_OBJECT
    Q_PROPERTY(QString arrangement READ arrangement NOTIFY changed)
    Q_PROPERTY(QStringList accentLanguages READ accentLanguages NOTIFY changed)
    Q_PROPERTY(QString listSide READ listSide NOTIFY changed)
    Q_PROPERTY(bool clearKeyboardAfterSecret READ clearKeyboardAfterSecret NOTIFY changed)
    Q_PROPERTY(int timeoutSeconds READ timeoutSeconds NOTIFY changed)
    Q_PROPERTY(QString defaultUsername READ defaultUsername NOTIFY changed)
    // The list of apps marked "never remember" (R-SEL-10). The daemon keeps none yet (T12): always empty.
    // The last options of KeeGen (R-PWD-4): the same keys the keyboard's panel keeps, so both start from the same.
    Q_PROPERTY(int keegenLength READ keegenLength NOTIFY changed)
    Q_PROPERTY(int keegenFlags READ keegenFlags NOTIFY changed)
    Q_PROPERTY(bool ready READ ready CONSTANT)

public:
    // The store is not owned. `validationScript` is the path of KeeSettings.js.
    AppSettings(keeboard::SettingsStore *store, const QString &validationScript, QObject *parent = 0);

    bool ready() const { return m_ready; }
    // The list of enabled layouts of the system, only for the first-run suggestion (read only). Tests set it.
    void setLayoutsProvider(std::function<QStringList()> p) { m_provider = p; }
    void setLocaleName(const QString &n) { m_locale = n; }

    QString arrangement() const;
    QStringList accentLanguages() const;
    QString listSide() const;
    bool clearKeyboardAfterSecret() const;
    int timeoutSeconds() const;
    QString defaultUsername() const;
    int keegenLength() const;
    // The wire flags (1 lower, 2 upper, 4 digits, 8 symbols, 16 no look-alike); no class at all means all four.
    int keegenFlags() const;

    // Each setter returns false and writes nothing when the value is not one the layout (or the daemon)
    // would accept; a value that equals the current one is not written again.
    Q_INVOKABLE bool setArrangement(const QString &v);
    // `code` is one of de fr es it pt; the last language cannot be switched off.
    Q_INVOKABLE bool setAccentLanguage(const QString &code, bool on);
    Q_INVOKABLE bool setListSide(const QString &v);
    Q_INVOKABLE bool setClearKeyboardAfterSecret(bool on);
    Q_INVOKABLE bool setTimeoutSeconds(int seconds);
    Q_INVOKABLE bool setDefaultUsername(const QString &name);
    // Writes the options; false (and nothing written) for a length outside 8 to 64 or no character class.
    Q_INVOKABLE bool setKeegen(int length, bool lower, bool upper, bool digits, bool symbols, bool noLookAlike);
    Q_INVOKABLE bool accentEnabled(const QString &code) const;
    // The choices the page offers, from the same tables the validation uses.
    Q_INVOKABLE QStringList arrangements() const;
    Q_INVOKABLE QStringList languages() const;
    Q_INVOKABLE bool validUsername(const QString &name) const;

signals:
    void changed();

private slots:
    void onStoreChanged(const QString &key);

private:
    QJSValue call(const char *fn, const QJSValueList &args) const;
    QVariant raw(const char *key) const;
    QJSValue jsRaw(const char *key) const;
    QJSValue suggestion() const;

    keeboard::SettingsStore *m_store;
    mutable QJSEngine m_js;
    bool m_ready;
    std::function<QStringList()> m_provider;
    QString m_locale;
};

#endif
