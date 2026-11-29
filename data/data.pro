# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Michele Brami

# Files the package installs besides the programs. Later tasks add the user unit, the D-Bus
# activation file and the layout files here.
TEMPLATE = aux

license.path = /usr/share/licenses/sfos-keeboard
license.files = $$PWD/../LICENSE

argon2license.path = /usr/share/licenses/sfos-keeboard/argon2
argon2license.files = $$PWD/../core/third_party/argon2/LICENSE

desktop.path = /usr/share/applications
desktop.files = sfos-keeboard.desktop

icon86.path = /usr/share/icons/hicolor/86x86/apps
icon86.files = icons/86x86/sfos-keeboard.png
icon108.path = /usr/share/icons/hicolor/108x108/apps
icon108.files = icons/108x108/sfos-keeboard.png
icon128.path = /usr/share/icons/hicolor/128x128/apps
icon128.files = icons/128x128/sfos-keeboard.png
icon172.path = /usr/share/icons/hicolor/172x172/apps
icon172.files = icons/172x172/sfos-keeboard.png

# Built-in icons (R-ICN-1, R-ICN-2): one file per KeePass index (0 to 68) and the default icon, rendered
# from data/icons/source with Inkscape (128 x 128 pixels); the build engine has no SVG rasteriser.
defaulticon.path = /usr/share/sfos-keeboard/icons
defaulticon.files = icons/png/default.png
builtin.path = /usr/share/sfos-keeboard/icons/builtin
builtin.files = $$files($$PWD/icons/png/builtin/*.png)
iconlicenses.path = /usr/share/licenses/sfos-keeboard/icons
iconlicenses.files = icons/LICENSES.md icons/SOURCE.txt
iconlicmit.path = /usr/share/licenses/sfos-keeboard/icons/licenses/MIT
iconlicmit.files = icons/licenses/MIT/LICENSE
iconliccc0.path = /usr/share/licenses/sfos-keeboard/icons/licenses/CC0-1.0
iconliccc0.files = icons/licenses/CC0-1.0/LICENSE
iconlicgpl.path = /usr/share/licenses/sfos-keeboard/icons/licenses/GPL-2.0-or-later
iconlicgpl.files = icons/licenses/GPL-2.0-or-later/LICENSE

INSTALLS += defaulticon builtin iconlicenses iconlicmit iconliccc0 iconlicgpl license argon2license desktop icon86 icon108 icon128 icon172
