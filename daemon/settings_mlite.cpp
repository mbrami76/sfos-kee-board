// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Michele Brami

#include "settings_mlite.h"

#include <MDConfItem>

namespace keeboard {

namespace {
const char *const kRoot = "/apps/it.michelebrami/sfos-keeboard/";
}

MliteSettings::MliteSettings(QObject *parent) : SettingsStore(parent) {}

MDConfItem *MliteSettings::item(const QString &key) const
{
    MDConfItem *i = items_.value(key);
    if (!i) {
        i = new MDConfItem(QString::fromLatin1(kRoot) + key, const_cast<MliteSettings *>(this));
        i->setProperty("settingKey", key);
        connect(i, SIGNAL(valueChanged()), this, SLOT(onItemChanged()));
        items_.insert(key, i);
    }
    return i;
}

QVariant MliteSettings::value(const QString &key, const QVariant &defaultValue) const
{
    return item(key)->value(defaultValue);
}

void MliteSettings::setValue(const QString &key, const QVariant &value)
{
    item(key)->set(value);
}

void MliteSettings::onItemChanged()
{
    emit changed(sender()->property("settingKey").toString());
}

}  // namespace keeboard
