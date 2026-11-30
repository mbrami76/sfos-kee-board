# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Michele Brami

# Compiles the .ts files in TRANSLATIONS to .qm with lrelease and installs them in the shared translations
# directory of the package. The files are only read: updating them from the sources is the job of
# `lupdate -no-obsolete` run by hand (tools/check-translations.py fails when they are out of date), so a build
# from an exported tree never rewrites a source file. The including project sets TRANSLATIONS (paths
# relative to its own directory).
# In a build inside the source tree a file can already be at the place of its copy, and cp fails on a file
# copied onto itself, so only the files that are elsewhere are copied.
for(t, TRANSLATIONS) {
    ts_in = $$clean_path($${_PRO_FILE_PWD_}/$$t)
    ts_out = $$clean_path($${OUT_PWD}/translations/$$basename(t))
    !equals(ts_in, $$ts_out): I18N_TS_COPY += $$ts_in
    I18N_TS_OUT += $$ts_out
}
qm.files = $$replace(I18N_TS_OUT, \.ts, .qm)
qm.path = /usr/share/sfos-keeboard/translations
qm.CONFIG += no_check_exist
qm.commands = mkdir -p translations
!isEmpty(I18N_TS_COPY): qm.commands += && cp -f $$I18N_TS_COPY $${OUT_PWD}/translations/
qm.commands += && lrelease -silent $$I18N_TS_OUT
INSTALLS += qm
