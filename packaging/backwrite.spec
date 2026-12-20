Name:           backwrite
Version:        0.1.0
Release:        1%{?dist}
Summary:        Backwrite local database control plane desktop app
License:        Apache-2.0
BuildArch:      x86_64
Source0:        bw
Source1:        backwrite-studio.sh
Source2:        backwrite.desktop
Source3:        backwrite.svg
Requires:       python3
Requires:       python3-gobject
Requires:       python3-cairo
Requires:       gtk3
Requires:       webkit2gtk4.1
Requires:       coreutils
AutoReqProv:    no

%global debug_package %{nil}
%global __os_install_post %{nil}

%description
Backwrite desktop application. Starts the local Backwrite control plane and
opens the Studio in a dedicated application window.

%prep

%build

%install
install -Dm755 %{SOURCE0} %{buildroot}%{_libexecdir}/backwrite/bw
install -Dm755 %{SOURCE1} %{buildroot}%{_bindir}/backwrite-studio
install -Dm644 %{SOURCE2} %{buildroot}%{_datadir}/applications/backwrite.desktop
install -Dm644 %{SOURCE3} %{buildroot}%{_datadir}/icons/hicolor/scalable/apps/backwrite.svg

%files
%{_libexecdir}/backwrite/bw
%{_bindir}/backwrite-studio
%{_datadir}/applications/backwrite.desktop
%{_datadir}/icons/hicolor/scalable/apps/backwrite.svg

%changelog
* Sun Dec 20 2026 Backwrite <noreply@backwrite.dev> - 0.1.0-1
- Release desktop app package with local control plane.
