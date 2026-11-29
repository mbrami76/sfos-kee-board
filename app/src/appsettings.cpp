// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Michele Brami

#include "appsettings.h"

#include "argcheck.h"

#include <QFile>
#include <QLocale>
#include <QRegularExpression>

using namespace keeboard;

namespace {
const char *const kArrangement = "keyboard-arrangement";
const char *const kAccents = "accent-languages";
const char *const kSide = "list-side";
const char *const kClear = "clear-keyboard-after-secret";
const char *const kTimeout = "timeout-seconds";
const char *const kUsername = "default-username";
const int kDefaultTimeout = 60;
}  // namespace

AppSettings::AppSettings(SettingsStore *store, const QString &validationScript, QObject *parent)
    : QObject(parent), m_store(store), m_ready(false), m_locale(QLocale::system().name())
{
    QFile f(validationScript);
    if (f.open(QIODevice::ReadOnly)) {
        QString src = QString::fromUtf8(f.readAll());
        // The library pragma is for the QML loader only.
        src.replace(QRegularExpression(QStringLiteral("^\\.pragma library$"), QRegularExpression::MultilineOption), QString());
        const QJSValue r = m_js.evaluate(src, validationScript);
        m_ready = !r.isError();
    }
    connect(m_store, SIGNAL(changed(QString)), this, SLOT(onStoreChanged(QString)));
}

void AppSettings::onStoreChanged(const QString &)
{
    emit changed();
}

QJSValue AppSettings::call(const char *fn, const QJSValueList &args) const
{
    if (!m_ready)
        return QJSValue(QString());
    QJSValue f = m_js.globalObject().property(QString::fromLatin1(fn));
    return f.call(args);
}

QVariant AppSettings::raw(const char *key) const
{
    return m_store->value(QString::fromLatin1(key), QVariant());
}

// What the layout would see: an unset key is undefined, the stored value keeps its type.
QJSValue AppSettings::jsRaw(const char *key) const
{
    const QVariant v = raw(key);
    if (!v.isValid() || v.isNull())
        return QJSValue(QJSValue::UndefinedValue);
    return m_js.toScriptValue(v);
}

QJSValue AppSettings::suggestion() const
{
    const QStringList layouts = m_provider ? m_provider() : QStringList();
    return call("suggest", QJSValueList() << m_js.toScriptValue(layouts) << QJSValue(m_locale));
}

QString AppSettings::arrangement() const
{
    return call("arrangement", QJSValueList() << jsRaw(kArrangement) << suggestion().property(QStringLiteral("arrangement"))).toString();
}

QStringList AppSettings::accentLanguages() const
{
    const QString s = call("accents", QJSValueList() << jsRaw(kAccents) << suggestion().property(QStringLiteral("accents"))).toString();
    return s.split(QLatin1Char(','), QString::SkipEmptyParts);
}

QString AppSettings::listSide() const
{
    return call("side", QJSValueList() << jsRaw(kSide)).toString();
}

bool AppSettings::clearKeyboardAfterSecret() const
{
    return call("flag", QJSValueList() << jsRaw(kClear) << QJSValue(true)).toBool();
}

int AppSettings::timeoutSeconds() const
{
    // The daemon's rule: whole seconds 0 to 86400; a bad stored value means the default.
    const QVariant v = raw(kTimeout);
    bool ok = false;
    const int n = v.toInt(&ok);
    return ok && v.type() == QVariant::Int && core::checkTimeout(n) == core::ResultOk ? n : kDefaultTimeout;
}

int AppSettings::keegenLength() const
{
    return call("keegenLength", QJSValueList() << jsRaw("keegen-length")).toInt();
}

int AppSettings::keegenFlags() const
{
    auto f = [this](const char *key, bool def) { return call("flag", QJSValueList() << jsRaw(key) << QJSValue(def)); };
    return call("keegenFlags", QJSValueList() << f("keegen-lower", true) << f("keegen-upper", true)
                                              << f("keegen-digits", true) << f("keegen-symbols", true)
                                              << f("keegen-no-lookalike", false)).toInt();
}

bool AppSettings::setKeegen(int length, bool lower, bool upper, bool digits, bool symbols, bool noLookAlike)
{
    if (!m_ready || length < 8 || length > 64 || !(lower || upper || digits || symbols))
        return false;
    m_store->setValue(QStringLiteral("keegen-length"), length);
    m_store->setValue(QStringLiteral("keegen-lower"), lower);
    m_store->setValue(QStringLiteral("keegen-upper"), upper);
    m_store->setValue(QStringLiteral("keegen-digits"), digits);
    m_store->setValue(QStringLiteral("keegen-symbols"), symbols);
    m_store->setValue(QStringLiteral("keegen-no-lookalike"), noLookAlike);
    return true;
}

QString AppSettings::defaultUsername() const
{
    const QVariant v = raw(kUsername);
    if (v.type() != QVariant::String)
        return QString();
    const QString s = v.toString();
    return validUsername(s) ? s : QString();
}

bool AppSettings::validUsername(const QString &name) const
{
    return core::checkTitle(name.toUtf8().toStdString(), true) == core::ResultOk;
}

QStringList AppSettings::arrangements() const
{
    return m_js.globalObject().property(QStringLiteral("ARRANGEMENTS")).toVariant().toStringList();
}

QStringList AppSettings::languages() const
{
    return m_js.globalObject().property(QStringLiteral("ACCENT_LANGUAGES")).toVariant().toStringList();
}

bool AppSettings::setArrangement(const QString &v)
{
    // Only a value that the layout accepts as it is (the fallback is empty, so a bad value shows).
    const QString ok = call("arrangement", QJSValueList() << QJSValue(v) << QJSValue(QString())).toString();
    if (!m_ready || ok.isEmpty())
        return false;
    if (raw(kArrangement).toString() != ok)
        m_store->setValue(QString::fromLatin1(kArrangement), ok);
    return true;
}

bool AppSettings::accentEnabled(const QString &code) const
{
    return accentLanguages().contains(code);
}

bool AppSettings::setAccentLanguage(const QString &code, bool on)
{
    if (!m_ready || !languages().contains(code))
        return false;
    QStringList cur = accentLanguages();
    if (on == cur.contains(code))
        return true;
    if (on)
        cur << code;
    else
        cur.removeAll(code);
    if (cur.isEmpty())
        return false;       // no accent language at all would be read back as the suggestion
    QStringList ordered;
    const QStringList all = languages();
    for (int i = 0; i < all.size(); ++i)
        if (cur.contains(all[i]))
            ordered << all[i];
    const QString joined = ordered.join(QLatin1Char(','));
    const QString back = call("accents", QJSValueList() << QJSValue(joined) << QJSValue(QString())).toString();
    if (back != joined)
        return false;
    m_store->setValue(QString::fromLatin1(kAccents), joined);
    return true;
}

bool AppSettings::setListSide(const QString &v)
{
    const QString t = v.trimmed().toLower();
    if (t != QLatin1String("left") && t != QLatin1String("right"))
        return false;
    if (call("side", QJSValueList() << QJSValue(t)).toString() != t)
        return false;
    m_store->setValue(QString::fromLatin1(kSide), t);
    return true;
}

bool AppSettings::setClearKeyboardAfterSecret(bool on)
{
    m_store->setValue(QString::fromLatin1(kClear), on);
    return true;
}

bool AppSettings::setTimeoutSeconds(int seconds)
{
    if (core::checkTimeout(seconds) != core::ResultOk)
        return false;
    m_store->setValue(QString::fromLatin1(kTimeout), seconds);
    return true;
}

bool AppSettings::setDefaultUsername(const QString &name)
{
    if (!validUsername(name))
        return false;
    m_store->setValue(QString::fromLatin1(kUsername), name);
    return true;
}
