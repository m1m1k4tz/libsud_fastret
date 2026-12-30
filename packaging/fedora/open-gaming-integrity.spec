%global debug_package %{nil}

Name:           open-gaming-integrity
Version:        1.0.0
Release:        1%{?dist}
Summary:        Open Linux SUD Acceleration, EpicGames/eac-ebpf Broker & TPM2 Attestation Stack

License:        MIT AND GPL-2.0-only
URL:            https://github.com/m1m1k4tz/open-gaming-integrity
Source0:        %{name}-%{version}.tar.gz

BuildRequires:  gcc
BuildRequires:  clang
BuildRequires:  make
BuildRequires:  bpftool
BuildRequires:  libbpf-devel
BuildRequires:  elfutils-libelf-devel
BuildRequires:  openssl-devel
BuildRequires:  tpm2-tss-devel
BuildRequires:  systemd-rpm-macros

Requires(pre):  systemd-sysusers

%description
Clean-room Linux x86-64 Syscall User Dispatch (SUD) fast-return runtime,
out-of-process EpicGames/eac-ebpf BPF LSM attestation broker (sud-attestd),
and MIT-licensed vendor client/verifier SDKs (libogi_client, libogi_verify).

%package devel
Summary:        Development headers and pkg-config files for open-gaming-integrity
Requires:       %{name}%{?_isa} = %{version}-%{release}
Requires:       openssl-devel

%description devel
MIT-licensed C/C++17 headers, static/shared SDK libraries, and pkg-config
descriptors for integrating third-party Linux anti-cheat runtimes and backends.

%prep
%autosetup

%build
%make_build all tools daemon

%install
make install DESTDIR=%{buildroot} PREFIX=%{_prefix} LIBDIR=%{_libdir} \
             BINDIR=%{_bindir} SBINDIR=%{_sbindir} \
             SYSTEMDDIR=%{_unitdir} SYSUSERSDIR=%{_sysusersdir}

%post
%systemd_post sud-attestd.socket sud-attestd.service

%preun
%systemd_preun sud-attestd.socket sud-attestd.service

%postun
%systemd_postun_with_restart sud-attestd.socket sud-attestd.service

%files
%license LICENSE
%doc README.md SECURITY.md docs/VENDOR_INTEGRATION.md
%{_bindir}/sud-attest-check
%{_bindir}/sud-attest-verify
%{_sbindir}/sud-attestd
%{_libdir}/libsud_fastret.so
%{_libdir}/libogi_client.so.1
%{_unitdir}/sud-attestd.service
%{_unitdir}/sud-attestd.socket
%{_sysusersdir}/ogi.conf

%files devel
%{_includedir}/ogi/
%{_libdir}/libogi_client.so
%{_libdir}/libogi_client.a
%{_libdir}/libogi_verify.a
%{_libdir}/pkgconfig/ogi-client.pc
%{_libdir}/pkgconfig/ogi-verify.pc

%changelog
* Tue Dec 29 2026 open-gaming-integrity contributors <alexanderjarnold@icloud.com> - 1.0.0-1
- Initial Fedora RPM packaging for open-gaming-integrity and devel subpackage

