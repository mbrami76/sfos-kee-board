# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Michele Brami

Name:       sfos-keeboard
Summary:    Passwords and one-time codes in the keyboard
# The only place that holds the version; common.pri reads it for builds outside rpmbuild.
Version:    1.0.1
Release:    1
# The Sailfish OS package lint only accepts this spelling (GPL-3.0-or-later in the source files).
License:    GPLv3+
# URL and Packager are set when the public repository and its identity exist (the publishing steps in
# docs/workflow/github-and-release.md). They stay out of the package until then; no address is invented.
# URL:        https://github.com/<account>/sfos-keeboard
# Packager:   <name> <address>
Source0:    %{name}-%{version}.tar.bz2

# Shared libraries (Qt, openssl, zlib, mlite, libsailfishapp) are found by rpm from the binaries. What
# rpm cannot see are the QML imports and the package that owns the layout directory:
#   app:    Sailfish.Silica, Sailfish.Pickers, QtQuick.Window 2
#   layout: com.jolla.keyboard and com.meego.maliitquick (both come with the keyboard host),
#           Nemo.DBus, Nemo.Configuration, QtQuick.Window 2
# Each name exists in the Sailfish OS 5.1 emulator image and in the Sailfish OS 5.2 package set of the phone.
Requires:   sailfishsilica-qt5
Requires:   sailfish-components-pickers-qt5
Requires:   jolla-keyboard
Requires:   nemo-qml-plugin-dbus-qt5
Requires:   nemo-qml-plugin-configuration-qt5
Requires:   qt5-qtdeclarative-import-window2
BuildRequires:  pkgconfig(sailfishapp) >= 1.0.2
BuildRequires:  pkgconfig(Qt5Quick)
BuildRequires:  pkgconfig(Qt5Qml)
BuildRequires:  pkgconfig(Qt5DBus)
BuildRequires:  pkgconfig(Qt5Gui)
BuildRequires:  pkgconfig(mlite5)
BuildRequires:  pkgconfig(openssl)
BuildRequires:  pkgconfig(zlib)
# lrelease compiles the translations (i18n.pri).
BuildRequires:  qt5-qttools-linguist

# The Chum metadata block goes last in this description, inside %%if 0%%{?_chum}, when the package is
# submitted (title, type, categories, icon, screenshots, links, rating fields). Its fields are listed in
# docs/workflow/github-and-release.md, section "SailfishOS:Chum"; it is filled in with the other public
# identity details and not before.
%description
Kee-Board types user names, passwords and one-time codes from a KeePass database
into the focused field. It adds a layout to the default Sailfish OS keyboard, a
background service that holds the opened database, and an app to browse and
edit the database. The layout is not switched on by the package: select it in
the keyboard settings.

The app runs unsandboxed. Kee-Board uses no network and collects no data.

%package tools
Summary:    Kee-Board command-line client for tests and diagnosis
Requires:   %{name} = %{version}-%{release}

%description tools
kbctl talks to the vault daemon from a shell, for tests and diagnosis. It reads
a typed password from standard input, so it is kept out of the main package.

%prep
%setup -q -n %{name}-%{version}

%build
# rpmbuild --define 'debug_tools 1' makes the test build for the emulator: the daemon accepts kbctl as
# a caller, kbctl gets `type-test` and the tools package the test helpers. Packages for users omit it.
%qmake5 KEEBOARD_VERSION=%{version} %{?debug_tools:CONFIG+=debug_tools}
make %{?_smp_mflags}

%install
rm -rf %{buildroot}
%qmake5_install
# The SDK build keeps the debug information; the packages carry none.
%{__strip} --strip-unneeded %{buildroot}%{_bindir}/%{name} %{buildroot}%{_bindir}/%{name}-daemon \
    %{buildroot}%{_bindir}/kbctl %{buildroot}%{_libdir}/qt5/qml/it/michelebrami/keeboard/libkeeboardplugin.so

# The layout is not enabled by the package: the user selects it in the keyboard settings (R-LAY-1).
# Removal takes it out of the keyboard settings first, then rpm removes the files (the QML plugin
# included), then the keyboard host is restarted and the settings are written once more, because the
# keyboard host rewrites the active layout itself. An upgrade only restarts the keyboard host: the
# plugin file is replaced by a new file and a rename (rpm does that), and the running host keeps the old
# library mapped until the restart.
%preun
if [ "$1" = 0 ]; then
    # The daemon and its socket stop first: nothing may hold the files or the socket path.
    /usr/libexec/%{name}/daemon-units.sh stop || :
    /usr/libexec/%{name}/layout-reset.sh leave || :
    # The script is removed with the files; the last step runs from a copy.
    cp /usr/libexec/%{name}/layout-reset.sh /run/%{name}-layout-reset.sh 2>/dev/null || :
fi

%post
# The socket unit is enabled by the link in the package; this makes the running session start it, and
# stops a daemon of an earlier version so that the next connection starts the new one.
/usr/libexec/%{name}/daemon-units.sh start || :
if [ "$1" -ge 2 ]; then
    /usr/libexec/%{name}/layout-reset.sh restart-only || :
fi

%postun
if [ "$1" = 0 ] && [ -x /run/%{name}-layout-reset.sh ]; then
    /run/%{name}-layout-reset.sh restart || :
    rm -f /run/%{name}-layout-reset.sh
fi

# The units of the vault daemon (usr/lib/systemd/user/sfos-keeboard-daemon.socket and .service):
#  - The command line of the daemon, the ExecStart= line of the service, must never change between
#    versions.
#  - The package ships the link that enables the socket, never one that starts the service: the daemon
#    runs only when something connects to its socket (no WantedBy= for the service, no Restart=).
#  - The socket directory is 0700 and the socket 0600; both units live in the user's manager only.
%files
%defattr(-,root,root,-)
%dir /usr/share/licenses/%{name}
%license /usr/share/licenses/%{name}/LICENSE
%dir /usr/share/licenses/%{name}/icons
%dir /usr/share/licenses/%{name}/icons/licenses
%license /usr/share/licenses/%{name}/icons/LICENSES.md
%license /usr/share/licenses/%{name}/icons/SOURCE.txt
%dir /usr/share/licenses/%{name}/icons/licenses/MIT
%license /usr/share/licenses/%{name}/icons/licenses/MIT/LICENSE
%dir /usr/share/licenses/%{name}/icons/licenses/CC0-1.0
%license /usr/share/licenses/%{name}/icons/licenses/CC0-1.0/LICENSE
%dir /usr/share/licenses/%{name}/icons/licenses/GPL-2.0-or-later
%license /usr/share/licenses/%{name}/icons/licenses/GPL-2.0-or-later/LICENSE
%dir /usr/share/licenses/%{name}/argon2
%license /usr/share/licenses/%{name}/argon2/LICENSE
%{_bindir}/%{name}
%{_bindir}/%{name}-daemon
/usr/lib/systemd/user/%{name}-daemon.service
/usr/lib/systemd/user/%{name}-daemon.socket
%dir /usr/lib/systemd/user/sockets.target.wants
/usr/lib/systemd/user/sockets.target.wants/%{name}-daemon.socket
%dir /usr/libexec/%{name}
%attr(0755,root,root) /usr/libexec/%{name}/daemon-units.sh
%{_datadir}/%{name}/
%{_datadir}/applications/%{name}.desktop
# The package owns the directories above the module too, so that removal leaves none behind.
%dir %{_libdir}/qt5/qml/it
%dir %{_libdir}/qt5/qml/it/michelebrami
%{_libdir}/qt5/qml/it/michelebrami/keeboard/
/usr/share/maliit/plugins/com/jolla/layouts/keeboard.qml
/usr/share/maliit/plugins/com/jolla/layouts/KeeCompactKeyboard.qml
/usr/share/maliit/plugins/com/jolla/layouts/KeeEntryPanel.qml
/usr/share/maliit/plugins/com/jolla/layouts/KeeDraftPanel.qml
/usr/share/maliit/plugins/com/jolla/layouts/KeeGenPanel.qml
/usr/share/maliit/plugins/com/jolla/layouts/KeeApprovalPanel.qml
/usr/share/maliit/plugins/com/jolla/layouts/KeeChip.qml
/usr/share/maliit/plugins/com/jolla/layouts/KeeKey.qml
/usr/share/maliit/plugins/com/jolla/layouts/KeeRepeat.qml
/usr/share/maliit/plugins/com/jolla/layouts/KeeHoldArea.qml
/usr/share/maliit/plugins/com/jolla/layouts/KeeAskBar.qml
/usr/share/maliit/plugins/com/jolla/layouts/KeeFieldsPanel.qml
/usr/share/maliit/plugins/com/jolla/layouts/KeeInput.js
/usr/share/maliit/plugins/com/jolla/layouts/KeeSettings.js
/usr/share/maliit/plugins/com/jolla/layouts/Kee*.svg
/usr/share/maliit/plugins/com/jolla/layouts/layouts_keeboard.conf
/usr/libexec/%{name}/layout-reset.sh
%{_datadir}/icons/hicolor/*/apps/%{name}.png

%files tools
%defattr(-,root,root,-)
%{_bindir}/kbctl
%{?debug_tools:%{_bindir}/kbspoof}
%{?debug_tools:%{_bindir}/kbclaim}
%{?debug_tools:%{_bindir}/kbsquat}
%{?debug_tools:%{_bindir}/kbfakesrv}
%{?debug_tools:%{_bindir}/kbimitate}

%changelog
* Mon Nov 30 2026 Michele Brami <info@michelebrami.it> - 1.0.1-1
- New launcher icon; no other change to the program. The package also builds inside the source
  tree, and the release workflow builds the packages from the tagged source again. The documents
  state which translations are reviewed: English and Italian.

* Sun Nov 29 2026 Michele Brami <info@michelebrami.it> - 1.0.0-1
- First release. Keyboard layout for the default Sailfish OS keyboard, with a vault service that
  opens KDBX 4 and KDBX 3.0 and 3.1 databases (a file is saved in its own version) and types user
  names, passwords and one-time codes into the focused field. The app connection of the vault
  service is trusted only after the master password was typed for it or the request was approved
  on the keyboard. The keyboard shows the other fields of an entry and has compact keys for the
  fields of other apps. An app browses and edits entries, with built-in icons and a recycle bin.
  Texts in English, Italian, French, German, Spanish and Portuguese (all but English unvalidated).
