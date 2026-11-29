// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Michele Brami

#ifndef KEEBOARD_SETTINGS_MLITE_H
#define KEEBOARD_SETTINGS_MLITE_H

#include "settings.h"

class MDConfItem;

namespace keeboard {

// dconf through mlite5 (MDConfItem), which every Sailfish target ships.
class MliteSettings : public SettingsStore {
    Q_OBJECT
public:
    explicit MliteSettings(QObject *parent = 0);
    QVariant value(const QString &key, const QVariant &defaultValue) const;
    void setValue(const QString &key, const QVariant &value);

private slots:
    void onItemChanged();

private:
    MDConfItem *item(const QString &key) const;
    mutable QHash<QString, MDConfItem *> items_;
};

}  // namespace keeboard

#endif
