# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Michele Brami

# Compiles the .ts files in TRANSLATIONS to .qm with lrelease and installs them in the shared translations
# directory of the package. The files are only read: updating them from the sources is the job of
# `lupdate -no-obsolete` run by hand (tools/check-translations.py fails when they are out of date), so a build
# from an exported tree never rewrites a source file. The including project sets TRANSLATIONS (paths
# relative to its own directory).
for(t, TRANSLATIONS) {
    I18N_TS_IN += $${_PRO_FILE_PWD_}/$$t
    I18N_TS_OUT += $${OUT_PWD}/translations/$$basename(t)
}
qm.files = $$replace(I18N_TS_OUT, \.ts, .qm)
qm.path = /usr/share/sfos-keeboard/translations
qm.CONFIG += no_check_exist
qm.commands = mkdir -p translations && cp -f $$I18N_TS_IN $${OUT_PWD}/translations/ && lrelease -silent $$I18N_TS_OUT
INSTALLS += qm
