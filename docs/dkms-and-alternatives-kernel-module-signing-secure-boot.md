---
title: "Out-of-Tree Kernel Modules: DKMS and Alternatives"
subtitle: "Building, Packaging, Signing, and Secure Boot"
date: 2026-12-03
lang: en-US
---

An out-of-tree module must be rebuilt (or proven compatible) for each kernel, then signed with a key that kernel trusts. DKMS, akmods, kmodtool, weak-modules, module-assistant, SUSE KMPs, and native packages are seven ways to automate these two steps. They differ in where the build happens (on the target host or centrally, on a build server), and therefore in where the signing key lives. Upstream integration eliminates the problem.

# 1. The Problem and Overview

Linux has no stable ABI for modules. A `.ko` built for `6.8.0-49-generic` is rejected by `6.8.0-50-generic` as soon as its `vermagic` string or the CRCs of the symbols it imports differ. A second constraint applies when signing is required (Secure Boot, `module.sig_enforce=1`): the module must be signed with a key the kernel knows. Every kernel update therefore raises two questions: who rebuilds, and who signs?

There are two broad families of answers:

- **Building on the host** (DKMS, akmods, module-assistant): the driver sources are installed and rebuilt locally for each new kernel. This is simple, but every machine needs a compiler and the kernel headers, and the signing key lives **on the host**.
- **Building centrally** (kmodtool/kmod RPM, weak-modules, KMP, native packages, vendor prebuilt modules): the module is built and signed once in CI, then distributed as a binary. This is reproducible and the key stays in an HSM, but you need one binary per kernel, unless kABI compatibility applies.

| Mechanism | Distributions | Where it builds | Trigger | Signing | Private key | Strength | Limitation |
|---|---|---|---|---|---|---|---|
| **DKMS** | all (Debian, Ubuntu, Fedora, EPEL, Arch, SUSE) | host | kernel or headers installation, boot (`dkms.service`) | automatic (DKMS ≥ 3.0), local MOK | on the host (`/var/lib/dkms/mok.key`) | universal, zero intervention | compiler in production, possible silent failure |
| **akmods** | Fedora, RHEL, Rocky, Alma (RPM Fusion, EPEL) | host, as RPM | kernel installation, boot (`akmods.service`) | automatic if `kmodgenca` created the key | on the host (`/etc/pki/akmods/private/`) | produces real RPMs, traceable with `rpm -q` | Fedora/RHEL only |
| **kmodtool** | Fedora, RHEL, Rocky | build server (or via akmods) | `rpmbuild` | in the `.spec` | CI / HSM | RPM Fusion packaging standard | one RPM per kernel |
| **weak-modules** | RHEL, Rocky, Alma (SUSE: `weak-modules2`) | no rebuild | `%posttrans` of the kernel and the kmod | unchanged (signature independent of the version) | build server | one binary for an entire minor release (kABI) | only the symbols in the kABI list |
| **module-assistant** | Debian (legacy) | host | manual (`m-a a-i`) | none | — | simple | abandoned, no signing support |
| **KMP** | SUSE, openSUSE | build server (OBS) | `rpmbuild` in OBS | `pesign-obs-integration`, `-ueficert` subpackage | OBS / SUSE (SolidDriver) | integrated with SUSE flavors and kABI | SUSE tooling |
| **Native RPM/DEB packages** | all | build server (CI) | pipeline | `sign-file` after strip | HSM | full control, reproducible | you maintain it yourself |
| **Vendor prebuilt** (Ubuntu `linux-modules-nvidia-*`, RHEL kmods) | Ubuntu, RHEL | vendor build system | kernel update | vendor key, built into the kernel | vendor | no MOK | limited catalog |
| **Upstream integration** | all | kernel build | kernel release | ephemeral build key | destroyed after the build | nothing left to do | delay, quality requirements, and GPL license |

The rest of this document first describes what the kernel checks (sections 2 and 3), then each mechanism with its sequence diagram and commands (sections 4 to 10). Key management (section 11), troubleshooting (section 12), and choosing a mechanism (section 13) follow.

# 2. Fundamentals and Algorithms

At load time (`finit_module()` → `load_module()`), the kernel applies four checks in this order: signature, `vermagic`, symbol CRCs (modversions), then policy (lockdown, taints). The first three determine whether a module built elsewhere can be reused, and therefore which mechanism from section 1 fits.

![Figure 2.1: Checks applied by the kernel when loading a module.](diagrams/fig-2-1-module-load-checks.svg)

## 2.1 vermagic

`vermagic` is a `.modinfo` string built by `include/linux/vermagic.h`: the kernel release followed by the options that change the ABI (`SMP`, `preempt`, `mod_unload`, `modversions`, architecture options). For example: `6.8.0-49-generic SMP preempt mod_unload modversions`. When both the module and the kernel carry CRCs (modversions), `same_magic()` **ignores the release** and compares only the options. The real compatibility criterion then becomes the symbol CRCs, which is what makes weak-modules possible (section 6).

```sh
modinfo -F vermagic mydrv.ko
uname -r; cat /proc/version
```

## 2.2 modversions: The CRC Algorithm

With `CONFIG_MODVERSIONS=y`, each exported symbol (`EXPORT_SYMBOL`, `EXPORT_SYMBOL_GPL`) receives a CRC that summarizes its **type**, not its code:

1. `genksyms` reads the preprocessed C and recursively expands the symbol's signature: return type, parameters, and the full definition of every `struct`, `union`, and `enum` it reaches.
2. The expanded text goes through a CRC-32, stored in the kernel's `__kcrctab` and listed in `Module.symvers` (`0x1b2a7c3e  printk  vmlinux  EXPORT_SYMBOL`). Since Linux 6.14, `gendwarfksyms` can compute the same CRC from DWARF (required for Rust).
3. When a module is built, `modpost` writes the (expected CRC, name) pair for each imported symbol into the `__versions` section.
4. At load time, `check_version()` compares each expected CRC with the exported CRC. A single mismatch is enough for rejection: `disagrees about version of symbol X`, error `ENOEXEC` ("Exec format error").

Adding a field to a structure used by a symbol therefore changes its CRC, even if the function itself did not change. Conversely, fixing the body of a function changes nothing.

```sh
modprobe --dump-modversions mydrv.ko | head         # CRCs expected by the module
zcat /boot/symvers-$(uname -r).gz | grep -w printk  # RHEL/Fedora: exported CRCs
grep -w printk /usr/src/linux-headers-$(uname -r)/Module.symvers   # Debian/Ubuntu
```

## 2.3 kABI: The Stability Promise

| Distribution | What is stable | Where to see it | Consequence |
|---|---|---|---|
| RHEL / Rocky / Alma | CRCs of the symbols on the *stablelist* for an entire major release (RHEL 9.0 → 9.x) | `/lib/modules/kabi-current/kabi_stablelist_x86_64` (package `kernel-abi-stablelists`) | a kmod that uses only these symbols is reused by weak-modules |
| SLES | kABI maintained within a Service Pack, checked when the kernel is built | SUSE kABI reference files | KMP reused by `weak-modules2` |
| Debian / Ubuntu | ABI identified by the package name (`6.1.0-18`, `6.8.0-49`): an ABI change changes the name | `linux-image-<abi>-<flavor>` | rebuild for each ABI: DKMS or per-ABI packages |
| Fedora, Arch, mainline | none | — | rebuild for each kernel |

The `ksc` tool (*kernel symbol checker*, RHEL) lists the symbols outside the stablelist that a module uses: `ksc -k mydrv.ko`.

## 2.4 Signing: Signature and Verification Algorithms

**Signing** (`scripts/sign-file`, OpenSSL CMS):

1. The module (already stripped) is read as is; *h* = SHA-256, SHA-384, or SHA-512 of the entire file.
2. A **detached** CMS `SignedData` is built with no encapsulated content, no certificate (`CMS_NOCERTS`), and no signed attributes (`CMS_NOATTR`). The signature therefore covers *h* directly: RSA PKCS#1 v1.5 over `DigestInfo(h)`, or ECDSA P-256/P-384 (Linux ≥ 5.13).
3. The signer is identified by `issuerAndSerialNumber` (default) or `subjectKeyIdentifier` (option `-k`).
4. The following are appended to the file: the DER of the CMS, then `struct module_signature` (12 bytes: `algo=0`, `hash=0`, `id_type=2` = `PKEY_ID_PKCS7`, `signer_len=0`, `key_id_len=0`, 3 padding bytes, `sig_len` as a 32-bit big-endian value), then the string `~Module signature appended~\n` (28 bytes).

**Verification** (`kernel/module/signing.c`, `crypto/asymmetric_keys/`):

1. `module_sig_check()` looks for the magic string at the end of the file, but only if no force flag was passed. It then reads `module_signature`, checks `id_type`, and isolates the CMS: the signed content is everything that precedes it.
2. `verify_pkcs7_signature(..., VERIFY_USE_SECONDARY_KEYRING, VERIFYING_MODULE_SIGNATURE)` parses the message (`pkcs7_parse_message`) and supplies the detached data to it.
3. `pkcs7_verify()` recomputes *h* and compares it with the digest in the `SignerInfo`. A blacklisted digest (`.blacklist`, dbx) causes rejection.
4. `pkcs7_validate_trust()` looks up the public key identified by the issuer and serial number (or the SKID) in `.secondary_trusted_keys`. This keyring includes `.builtin_trusted_keys` and `.machine`.
5. `public_key_verify_signature()` performs the RSA or ECDSA verification. On success, `sig_ok = true`. Otherwise: `ENODATA` (unsigned), `ENOKEY` (unknown key), `ENOPKG` (missing algorithm), or `EKEYREJECTED` / `EBADMSG` (invalid signature).

| Parameter | Accepted values |
|---|---|
| Key | RSA 2048 to 4096 bits; ECDSA NIST P-256 / P-384 (Linux ≥ 5.13, `CONFIG_MODULE_SIG_KEY_TYPE_ECDSA`) |
| Digest | SHA-256, SHA-384, SHA-512 (SHA-224 and SHA-1 removed from recent kernels) |
| Certificate | X.509 v3; `extendedKeyUsage=codeSigning` recommended (required for MOK keys by some distribution kernels) |
| Certificate dates | not checked: an expired certificate remains valid for modules |

## 2.5 Keyrings and Taints

| Keyring | Contents | Populated by |
|---|---|---|
| `.builtin_trusted_keys` | kernel build key + certificates from `CONFIG_SYSTEM_TRUSTED_KEYS` | kernel build |
| `.secondary_trusted_keys` | keys added at runtime, accepted only if signed by a trusted key | `keyctl padd`; links to `.builtin` and `.machine` |
| `.machine` (≥ 5.18) | MOK keys (only CAs with `CONFIG_INTEGRITY_CA_MACHINE_KEYRING`, ≥ 6.4) | shim via `MokListRT`, at boot |
| `.platform` | UEFI `db` certificates (and MOK on kernels without `.machine`) | firmware, at boot; used for kexec, and for modules only through a distribution patch |
| `.blacklist` | revoked digests and certificates (`dbx`, `MokListXRT`, `CONFIG_SYSTEM_BLACKLIST_HASH_LIST`) | boot |

| Letter | Bit | Meaning |
|---|--:|---|
| `P` | 0 | non-GPL module loaded |
| `F` | 1 | forced load (`modprobe -f`) |
| `O` | 12 | out-of-tree module (no `intree=Y` in `.modinfo`): all DKMS, akmods, and third-party KMP modules |
| `E` | 13 | unsigned module or module signed with an unknown key, loaded without enforcement |
| `K` | 15 | livepatch |

```sh
keyctl list %:.builtin_trusted_keys; keyctl list %:.machine; keyctl list %:.platform
t=$(cat /proc/sys/kernel/tainted); for b in 0 1 12 13 15; do (( t>>b & 1 )) && echo "bit $b"; done
cat /sys/module/mydrv/taint            # e.g., OE
```

# 3. Secure Boot or Not, Signed or Unsigned Kernel and Drivers

Module signing is a kernel mechanism, independent of UEFI: it also works with legacy BIOS or in a VM. Secure Boot adds three things: a kernel known to be authentic, lockdown enabled by default, and MOK (shim) to add your own keys without rebuilding the kernel. Without Secure Boot, you can still require signatures, but root can modify what will run at the next boot.

## 3.1 Case Matrix

| Secure Boot | Kernel | Module | Load result | Typical message |
|---|---|---|---|---|
| enabled | distribution-signed | signed, known key (distribution, MOK, vendor) | loaded (taint `O` if out of tree) | — |
| enabled | distribution-signed | unsigned or unknown key (DKMS without an enrolled MOK) | **rejected** | `modprobe: ERROR: could not insert 'mydrv': Key was rejected by service` (Ubuntu, Fedora, and RHEL force `sig_enforce` under Secure Boot) or `Operation not permitted` + `Lockdown: modprobe: unsigned module loading is restricted` (lockdown only) |
| enabled | unsigned (home-built) | — | **does not boot** | shim: `Verification failed: (0x1A) Security Violation`; GRUB: `bad shim signature` |
| enabled | home-built, signed with a MOK or `db` key | signed with the key built into this kernel or with a MOK | loaded | — |
| enabled, `mokutil --disable-validation` | any | any | loaded, taint `E` | `shim: Booting in insecure mode` |
| disabled / BIOS | any | unsigned | loaded, taint `E` (unless `MODULE_SIG_FORCE`) | `module verification failed: signature and/or required key missing - tainting kernel` |
| disabled / BIOS + `module.sig_enforce=1` | any | unsigned or MOK key (no shim, hence no MOK) | **rejected** | `Loading of unsigned module is rejected` |
| disabled + `lockdown=integrity` | any | unsigned | **rejected** | `Lockdown: insmod: unsigned module loading is restricted` |

```sh
mokutil --sb-state                                 # SecureBoot enabled / disabled
cat /sys/kernel/security/lockdown                  # none [integrity] confidentiality
cat /sys/module/module/parameters/sig_enforce      # Y / N
dmesg | grep -iE 'secureboot|lockdown|module verification|X.509'
```

## 3.2 Boot Chain and Loading a Signed Driver

![Figure 3.1: Boot chain and loading of a signed driver under Secure Boot.](diagrams/fig-3-1-boot-chain.svg)

## 3.3 Enrolling a MOK

MOK lets you add a key without touching the firmware. Physical presence (or an IPMI/iLO console) at reboot is the safeguard: a remote root user can *request* enrollment but cannot *confirm* it.

![Figure 3.2: Enrolling a MOK with mokutil, shim, and MokManager.](diagrams/fig-3-2-mok-enrollment.svg)

```sh
sudo mokutil --import /var/lib/dkms/mok.pub        # enrollment request
mokutil --list-new                                 # pending
sudo mokutil --revoke-import                       # cancel before reboot
mokutil --list-enrolled | grep -A2 Subject         # after confirmation
sudo mokutil --delete mok.der                      # remove (confirmed at reboot)
sudo mokutil --mokx --import revoked.der           # MOKX revocation list
sudo mokutil --disable-validation                  # not recommended: shim no longer enforces anything
```

# 4. DKMS

**DKMS** (*Dynamic Kernel Module Support*, Dell 2003, now `dkms-project/dkms`) keeps a driver's sources on the host and automatically rebuilds it for every kernel whose headers are installed. Since version 3.0, it also signs modules with a local MOK. It is the most widely used tool: NVIDIA, VirtualBox, ZFS, v4l2loopback, Wi-Fi drivers.

## 4.1 Directory Layout and States

| Path | Role |
|---|---|
| `/usr/src/<module>-<version>/` | sources + `dkms.conf` (installed by the `<module>-dkms` package) |
| `/var/lib/dkms/<module>/<version>/source` | link to the sources |
| `/var/lib/dkms/<module>/<version>/<kver>/<arch>/module/` | `.ko` files built (and signed) for this kernel |
| `/var/lib/dkms/<module>/<version>/build/make.log` | build log, the first place to look on failure |
| `/lib/modules/<kver>/updates/dkms/` (Debian, Ubuntu) or `/lib/modules/<kver>/extra/` (Fedora, RHEL) | installed destination, takes precedence over the kernel tree through `depmod` |
| `/etc/dkms/framework.conf`, `/etc/dkms/framework.conf.d/*.conf` | global configuration, including the signing keys |
| `/var/lib/dkms/mok.key`, `/var/lib/dkms/mok.pub` | MOK generated by DKMS (Ubuntu: `/var/lib/shim-signed/mok/MOK.priv`, `MOK.der`) |

A module/version pair goes through three states **per kernel**: `added` (sources registered), `built` (compiled, signed), `installed` (copied into `/lib/modules`, `depmod` done).

![Figure 4.1: DKMS states of a module/version pair for a given kernel.](diagrams/fig-4-1-dkms-states.svg)

## 4.2 dkms.conf

```sh
# /usr/src/mydrv-1.4.2/dkms.conf
PACKAGE_NAME="mydrv"
PACKAGE_VERSION="1.4.2"
BUILT_MODULE_NAME[0]="mydrv"
BUILT_MODULE_LOCATION[0]="src/"
DEST_MODULE_LOCATION[0]="/updates/dkms"      # ignored by DKMS 3 on some distributions
MAKE[0]="make -C ${kernel_source_dir} M=${dkms_tree}/${PACKAGE_NAME}/${PACKAGE_VERSION}/build/src modules"
CLEAN="make -C ${kernel_source_dir} M=${dkms_tree}/${PACKAGE_NAME}/${PACKAGE_VERSION}/build/src clean"
AUTOINSTALL="yes"                            # rebuilt for every new kernel
BUILD_EXCLUSIVE_KERNEL="^6\."                # do not attempt 5.x kernels
BUILD_EXCLUSIVE_CONFIG="CONFIG_PCI"          # requires this kernel option
PRE_BUILD="scripts/configure.sh"
POST_INSTALL="scripts/post-install.sh"
```

## 4.3 Kernel Update: The Complete Workflow

The trigger depends on the distribution. Debian and Ubuntu use `/etc/kernel/postinst.d/dkms` and `/etc/kernel/header_postinst.d/dkms`. Fedora and RHEL use the `kernel-install` plugin `/usr/lib/kernel/install.d/40-dkms.install`. Everywhere, `dkms.service` (`dkms autoinstall`) catches up at boot on anything that was missed.

![Figure 4.2: Kernel update with DKMS, from package upgrade to module load.](diagrams/fig-4-2-dkms-kernel-update.svg)

Watch out: a build failure does not block the kernel update. You then reboot into a kernel without the driver (black screen with NVIDIA, ZFS pool not imported). The countermeasure is to monitor `dkms status`. You can also add a `/etc/kernel/postinst.d/zz-check-dkms` hook that exits with an error if `dkms status -k <kver>` does not show `installed`, which makes the kernel installation fail.

## 4.4 Automatic Signing

```sh
# /etc/dkms/framework.conf.d/signing.conf
mok_signing_key="/var/lib/dkms/mok.key"
mok_certificate="/var/lib/dkms/mok.pub"
sign_file="/lib/modules/${kernelver}/build/scripts/sign-file"
# DKMS 2.x (RHEL 8 / EPEL): sign_tool="/etc/dkms/sign_helper.sh"
#   #!/bin/sh
#   /lib/modules/"$1"/build/scripts/sign-file sha512 /root/mok.priv /root/mok.der "$2"

sudo dkms generate_mok                    # creates the key pair if missing (otherwise at the first build)
openssl x509 -inform DER -in /var/lib/dkms/mok.pub -noout -subject -enddate
sudo mokutil --import /var/lib/dkms/mok.pub
# Ubuntu: shim-signed manages the key and the enrollment (debconf dialog)
sudo update-secureboot-policy --new-key
sudo update-secureboot-policy --enroll-key
```

The private key is stored in cleartext on disk and is readable by root. Across a fleet, this scheme means that a compromised root account can sign a rootkit that the kernel will accept. For sensitive servers, prefer packages built and signed in CI (section 9), or at the very least one MOK key per machine.

## 4.5 Commands

```sh
sudo apt install dkms linux-headers-$(uname -r)       # dnf install dkms kernel-devel-$(uname -r)
sudo cp -r mydrv-1.4.2 /usr/src/
sudo dkms add     mydrv/1.4.2
sudo dkms build   mydrv/1.4.2 -k $(uname -r)
sudo dkms install mydrv/1.4.2 -k $(uname -r)
dkms status                                            # mydrv/1.4.2, 6.8.0-49-generic, x86_64: installed
sudo dkms autoinstall -k 6.8.0-50-generic              # all AUTOINSTALL modules for this kernel
sudo dkms uninstall mydrv/1.4.2 -k 6.8.0-49-generic
sudo dkms remove  mydrv/1.4.2 --all
modinfo -F signer mydrv                                # DKMS module signing key
cat /var/lib/dkms/mydrv/1.4.2/build/make.log          # cause of a failure
```

DKMS 3 removed `mkdeb`, `mkrpm`, and `mkdriverdisk`. To distribute a prebuilt driver, use native packages (section 9).

# 5. akmods and kmodtool (Fedora, RHEL, Rocky)

**akmods** is the RPM equivalent of DKMS. The `akmod-<driver>` package installs an **SRPM** instead of raw sources. For each new kernel, akmods rebuilds this SRPM into a real binary package `kmod-<driver>-<kver>`, then installs it with rpm. The module is therefore known to `rpm -q`, verifiable with `rpm -V`, and removed cleanly. **kmodtool** is the `.spec` generator on which RPM Fusion's `kmod-*` packages rely: with it, a single spec produces either the akmod or prebuilt kmods for specific kernels.

## 5.1 How akmods Works

| Item | Location |
|---|---|
| Driver SRPM | `/usr/src/akmods/<driver>-kmod-<ver>.src.rpm` and the link `<driver>-kmod.latest` |
| Triggers | `akmods.service` at boot (before the display manager), `kernel-install` plugin when a kernel is installed, `akmods-shutdown.service` |
| Build | `akmodsbuild` as the unprivileged user `akmods`, via `rpmbuild --rebuild --define 'kernels <kver>'` |
| Cache and logs | `/var/cache/akmods/<driver>/` (produced `.rpm` files, `<ver>-for-<kver>.log`) |
| Signing key | `/etc/pki/akmods/private/private_key.priv`, `/etc/pki/akmods/certs/public_key.der` (created by `kmodgenca`) |

![Figure 5.1: akmods rebuilding a kmod RPM when a new kernel is installed.](diagrams/fig-5-1-akmods-workflow.svg)

```sh
sudo dnf install akmods mokutil openssl
sudo kmodgenca -a                              # creates the local key (-f to regenerate it)
sudo mokutil --import /etc/pki/akmods/certs/public_key.der
sudo reboot                                    # MokManager: Enroll MOK

sudo dnf install akmod-nvidia                  # RPM Fusion: the most common example
sudo akmods --force --kernels $(uname -r)      # rebuild now
sudo akmods --akmod nvidia                     # a single driver
rpm -qa 'kmod-*'                               # generated kmods
journalctl -b -u akmods
modinfo -F signer nvidia                       # name of the local akmods certificate
```

Differences from DKMS: akmods produces a real package (tracked, uninstallable, inventoried), builds as an unprivileged user, and works only on the Fedora/RHEL family. The key stays on the host, as with DKMS.

## 5.2 kmodtool: One Spec, Two Modes

The `buildforkernels` variable selects the mode: `akmod` produces the `akmod-*` package (embedded SRPM), while `current` or `newest` builds centrally for specific kernels. The `%{?akmod_install}` macro does the rest.

```spec
# mydrv-kmod.spec (RPM Fusion template)
%if 0%{?fedora}
%global buildforkernels akmod
%endif
%global debug_package %{nil}
Name:           mydrv-kmod
Version:        1.4.2
Release:        1%{?dist}
Summary:        mydrv driver
License:        GPL-2.0-only
Source0:        mydrv-%{version}.tar.gz
BuildRequires:  kmodtool
%{expand:%(kmodtool --target %{_target_cpu} --kmodname %{name} %{?buildforkernels:--%{buildforkernels}} %{?kernels:--for-kernels "%{?kernels}"} 2>/dev/null) }

%description
mydrv driver, kmod package.

%prep
%{?kmodtool_check}
kmodtool --target %{_target_cpu} --kmodname %{name} %{?buildforkernels:--%{buildforkernels}} %{?kernels:--for-kernels "%{?kernels}"} 2>/dev/null
%setup -q -c
for kernel_version in %{?kernel_versions}; do
  cp -a mydrv-%{version} _kmod_build_${kernel_version%%___*}
done

%build
for kernel_version in %{?kernel_versions}; do
  make %{?_smp_mflags} -C "${kernel_version##*___}" M=${PWD}/_kmod_build_${kernel_version%%___*} modules
done

%install
for kernel_version in %{?kernel_versions}; do
  install -D -m 0755 _kmod_build_${kernel_version%%___*}/mydrv.ko \
    %{buildroot}%{kmodinstdir_prefix}/${kernel_version%%___*}/%{kmodinstdir_postfix}/mydrv.ko
done
%{?akmod_install}
```

```sh
rpmbuild -ba mydrv-kmod.spec                                               # akmod mode (Fedora)
rpmbuild -ba --define 'kernels 6.11.5-300.fc41.x86_64' mydrv-kmod.spec     # prebuilt kmod
```

In prebuilt mode, signing happens in the spec after the strip (section 9.2) with the CI key. No key is then left on the hosts at all.

# 6. weak-modules and kABI (RHEL, Rocky, Alma)

**weak-modules** avoids rebuilding. A `kmod-<driver>` package built once against the RHEL 9.4 kernel is reused as is by all subsequent RHEL 9.x kernels, provided that every symbol it imports has the same CRC. The same binary, with the **same signature**, is simply linked into `/lib/modules/<new>/weak-updates/`. The signature does not depend on the kernel version, so nothing needs to be re-signed: the key just has to remain trusted. SUSE has the equivalent, `weak-modules2`, for its KMPs (section 8).

## 6.1 The Compatibility Algorithm

1. **Trigger**: the `%posttrans` of a new kernel calls `weak-modules --add-kernel <kver>`. The `%post` of a `kmod-*` package calls `weak-modules --add-modules` with the list of its `.ko` files.
2. **Inventory**: for each module in the `extra/` directories of the other installed kernels, the tool reads the imported symbols and their expected CRCs (`__versions` section).
3. **Comparison**: each (symbol, CRC) pair is looked up in the target kernel's `/boot/symvers-<kver>.gz`. A missing symbol or a different CRC makes the module incompatible.
4. **Global validation**: the candidate links are placed in a temporary tree, then `depmod -aeE symvers` checks it for unresolved symbols. This also covers dependencies between third-party modules.
5. **Precedence**: if a newer version of the same module already exists for this kernel (`extra/`, `updates/`), no link is created.
6. **Application**: symbolic links in `weak-updates/`, `depmod` for the target kernel, then regeneration of the initramfs (`dracut`) if the module is included in it.

RPM provides the same guarantee at the package level. The kernel provides one `Provides: kernel(printk) = 0x1b2a7c3e` per exported symbol, and the kmod declares `Requires: kernel(printk) = 0x1b2a7c3e`. These dependencies are generated automatically (`find-provides.ksyms`, `find-requires.ksyms`), so `dnf` refuses to install a kmod that is incompatible with all the installed kernels.

![Figure 6.1: weak-modules reusing a kABI-compatible kmod for a new RHEL kernel.](diagrams/fig-6-1-weak-modules.svg)

## 6.2 Building a kABI-Compatible kmod

```spec
# mydrv.spec (RHEL kmod package, kernel-rpm-macros macros)
Name:           mydrv
Version:        1.4.2
Release:        1%{?dist}
Summary:        mydrv driver (kABI kmod)
License:        GPL-2.0-only
Source0:        mydrv-%{version}.tar.gz
BuildRequires:  kernel-devel kernel-abi-stablelists kernel-rpm-macros elfutils-libelf-devel
%kernel_module_package -n mydrv

%description
mydrv driver.

%prep
%setup -q

%build
for flavor in %flavors_to_build; do
  rm -rf obj/$flavor; cp -r src obj/$flavor
  make -C %{kernel_source $flavor} M=$PWD/obj/$flavor modules
done

%install
export INSTALL_MOD_PATH=%{buildroot} INSTALL_MOD_DIR=extra/%{name}
for flavor in %flavors_to_build; do
  make -C %{kernel_source $flavor} M=$PWD/obj/$flavor modules_install
done
```

```sh
ksc -k mydrv.ko                                       # symbols outside the stablelist = risk
grep -c . /lib/modules/kabi-current/kabi_stablelist_x86_64
rpm -q --requires kmod-mydrv | grep '^kernel('        # generated CRC dependencies
rpm -q --provides kernel-core | grep 'kernel(printk)'
sudo weak-modules --add-kernel 5.14.0-503.11.1.el9_5.x86_64 --dry-run --verbose
ls -l /lib/modules/$(uname -r)/weak-updates/
```

On the signing side, a kmod signed with its own key (CI + MOK) remains valid from one kernel to the next. The kmods from Red Hat's *Driver Update Program* and its partners are signed with a dedicated Red Hat key built into RHEL kernels: they load without a MOK. Limitation: as soon as a symbol in use leaves the stablelist or changes, the link is no longer created and the driver disappears at reboot. A new build is then required; detect this by monitoring `ls weak-updates`.

# 7. module-assistant (Debian, Legacy)

**module-assistant** (`m-a`) is the Debian tool that predates DKMS. A `<driver>-source` package drops an archive into `/usr/src/`, and `m-a` builds it for the running kernel. From it, `m-a` produces a `<driver>-modules-<kver>` package that it installs with `dpkg`. There is neither automatic rebuilding when the kernel changes nor signing. Almost no compatible `*-source` packages remain; DKMS has replaced it in Debian. If you still have to use it, you must sign by hand (section 11.3) and repeat the operation for each ABI.

![Figure 7.1: Building and installing a driver with module-assistant.](diagrams/fig-7-1-module-assistant.svg)

```sh
sudo apt install module-assistant
sudo m-a prepare                            # headers + build tools
sudo m-a update; m-a list | head            # known *-source packages
sudo m-a a-i mydrv-source                   # build + install (auto-install)
sudo m-a build mydrv-source                 # build the .deb without installing it
ls /usr/src/mydrv-modules-*.deb
# Under Secure Boot: sign before loading
sudo /usr/lib/linux-kbuild-6.1/scripts/sign-file sha256 MOK.priv MOK.der \
     /lib/modules/$(uname -r)/updates/mydrv.ko
```

# 8. Kernel Module Packages (SUSE, openSUSE)

A **KMP** is a prebuilt module RPM per kernel *flavor* (`default`, `rt`, `azure`, `64kb`...). It is built in the Open Build Service (OBS) with the `%suse_kernel_module_package` macro, and its modules are signed there with the OBS project key. A `-ueficert` subpackage ships the certificate and requests its MOK enrollment at install time. As on RHEL, compatibility across kernels of the same Service Pack relies on the kABI: `ksym(default:printk) = <crc>` dependencies and `weak-updates` links created by `weak-modules2`. Partners in the **SUSE SolidDriver** program have their KMPs signed by SUSE, which makes them acceptable without a MOK.

## 8.1 Complete Workflow

![Figure 8.1: Complete KMP workflow, from the OBS build to module loading on SLES.](diagrams/fig-8-1-kmp-workflow.svg)

## 8.2 Spec File and Commands

```spec
# mydrv.spec (KMP)
Name:            mydrv
Version:         1.4.2
Release:         0
Summary:         mydrv driver
License:         GPL-2.0-only
Source0:         mydrv-%{version}.tar.xz
Source1:         mydrv-signing.crt         # public certificate for -ueficert
BuildRequires:   %kernel_module_package_buildreqs
BuildRequires:   pesign-obs-integration
%suse_kernel_module_package -c %{SOURCE1} -x rt

%description
mydrv driver.

%prep
%setup -q
set -- *; mkdir source; mv "$@" source/; mkdir obj

%build
for flavor in %flavors_to_build; do
  rm -rf obj/$flavor; cp -r source obj/$flavor
  make -C %{kernel_source $flavor} modules M=$PWD/obj/$flavor
done

%install
export INSTALL_MOD_PATH=%{buildroot} INSTALL_MOD_DIR=updates
for flavor in %flavors_to_build; do
  make -C %{kernel_source $flavor} modules_install M=$PWD/obj/$flavor
done
```

```bash
osc build openSUSE_Leap_15.6 x86_64 mydrv.spec         # local OBS-style build
rpm -qp --provides mydrv-kmp-default-*.rpm | head
rpm -qp --requires mydrv-kmp-default-*.rpm | grep ksym
# Re-sign an existing KMP with your own key (pesign-obs-integration tool)
/usr/lib/rpm/pesign/modsign-repackage -c mydrv-signing.crt -k mydrv-signing.key mydrv-kmp-default-*.rpm
zypper in mydrv-kmp-default mydrv-ueficert
ls /etc/uefi/certs/; mokutil --list-new
ls -l /lib/modules/$(uname -r)/weak-updates/
```

On SLES, the MOK enrollment triggered by the packages may ask for the root password in MokManager instead of a temporary password. Plan for console access at the first reboot.

# 9. Native RPM/DEB Packages and Prebuilt Modules

Building your own RPM or DEB packages in CI is the only approach where **no private key ever touches the servers**. The build is reproducible, signing goes through an HSM, and deployment goes through the package manager. The trade-off is one build per target kernel (or per minor release with the kABI) and an internal repository. It is also the only mode suited to in-house livepatches, which target an exact kernel build.

## 9.1 CI Pipeline with an HSM

![Figure 9.1: CI pipeline with an HSM, from the release tag to a verified module on the server.](diagrams/fig-9-1-ci-hsm-pipeline.svg)

```bash
# Signing through an HSM or token (OpenSSL + libp11 / pkcs11 provider)
export KBUILD_SIGN_PIN="$(cat /run/secrets/hsm_pin)"      # read by sign-file
/usr/src/kernels/$KVER/scripts/sign-file sha256 \
  'pkcs11:token=build-hsm;object=module-signing;type=private' \
  /etc/pki/monorg/module-signing.der mydrv.ko
```

## 9.2 RPM: Sign After Stripping

`rpmbuild` strips binaries (`find-debuginfo`, `brp-strip`) **after** `%install`, which would erase a signature applied in `%install`. The Fedora and RHEL `kernel.spec` works around this by redefining `__spec_install_post` so that signing happens last:

```spec
%global kver 5.14.0-503.11.1.el9_5.x86_64
%global __spec_install_post \
  %{?__debug_package:%{__debug_install_post}} \
  %{__arch_install_post} \
  %{__os_install_post} \
  find %{buildroot} -name '*.ko' -exec /usr/src/kernels/%{kver}/scripts/sign-file \
       sha256 %{_mod_key} %{_mod_crt} {} \\; \
%{nil}
Requires: kernel-uname-r = %{kver}                   # or the generated ksym Requires (kABI)
```

```bash
rpmbuild -bb --define "_mod_key pkcs11:token=build-hsm;object=module-signing" \
             --define "_mod_crt /etc/pki/monorg/module-signing.der" mydrv.spec
rpmsign --addsign RPMS/x86_64/mydrv-modules-*.rpm
rpm2cpio RPMS/x86_64/mydrv-modules-*.rpm | cpio -idm && modinfo -F signer ./lib/modules/*/extra/mydrv.ko
```

## 9.3 DEB: Sign After dh_strip

```makefile
# debian/control
Package: mydrv-modules-6.1.0-20-amd64
Depends: linux-image-6.1.0-20-amd64

# debian/rules
KVER := 6.1.0-20-amd64
KBUILD := /usr/lib/linux-kbuild-6.1
%:
	dh $@
override_dh_auto_build:
	$(MAKE) -C /lib/modules/$(KVER)/build M=$(CURDIR)/src modules
override_dh_auto_install:
	install -D -m 0644 src/mydrv.ko debian/mydrv-modules-$(KVER)/lib/modules/$(KVER)/updates/mydrv.ko
override_dh_strip:
	dh_strip
	find debian/mydrv-modules-$(KVER) -name '*.ko' -exec \
	  $(KBUILD)/scripts/sign-file sha256 "$(MOD_KEY)" $(MOD_CRT) {} \;
```

```bash
MOD_KEY='pkcs11:token=build-hsm;object=module-signing' MOD_CRT=/etc/pki/monorg/module-signing.der \
  dpkg-buildpackage -b -us -uc
debsign -k <GPG key> ../mydrv-modules_1.4.2_amd64.changes             # or repository signing (aptly publish)
```

## 9.4 Prebuilt Modules Signed by the Vendor

This is the ideal case when it exists: the distribution vendor builds and signs the driver with a key that its kernels already trust. There is no MOK, no compiler, and no DKMS.

| Distribution | Packages | Key | Command |
|---|---|---|---|
| Ubuntu | `linux-modules-nvidia-<branch>-<flavor>` (*Linux Restricted Modules*), ZFS built into the kernel package | Canonical, compiled into the kernel | `ubuntu-drivers list`, `sudo ubuntu-drivers install nvidia:550-server` (prebuilt preferred, DKMS as fallback) |
| RHEL | kmods from the *Driver Update Program* | Red Hat, compiled into the kernel | `dnf install kmod-<driver>` |
| SLES | SolidDriver KMP | SUSE | `zypper in <driver>-kmp-default` |
| Hardware vendor repositories (NVIDIA, Mellanox, etc.) | kmods prebuilt per kernel | hardware vendor key | enroll the published certificate as a MOK if it is not a distribution vendor key |

# 10. Upstream Integration

A driver merged into the kernel tree has none of the previous problems. It is built with every kernel and signed with the build's ephemeral key (`CONFIG_MODULE_SIG_ALL`). It does not taint the kernel with `O`, needs neither a MOK nor the kABI, and internal API changes are fixed by the people who make them. The price is the delay (a kernel cycle lasts about 9 to 10 weeks, plus the time to reach the distributions), a demanding review, and a GPL-2.0-compatible license.

![Figure 10.1: Upstream integration path, from patch submission to the server.](diagrams/fig-10-1-upstream-integration.svg)

```bash
./scripts/checkpatch.pl --strict -g HEAD~5..HEAD
./scripts/get_maintainer.pl drivers/net/ethernet/monorg/
git format-patch -v2 --cover-letter -o out/ origin/master
git send-email --to=<list> --cc=<maintainers> out/*.patch
modinfo -F intree mydrv        # Y once merged
```

Until the driver is merged, the approaches are often combined: `drivers/staging/` for a driver that is not yet polished, and DKMS or native packages for kernels that are already deployed.

# 11. Keys and Signing: Generation, MOK, sign-file, UEFI, PKI

Whatever the mechanism, the rule is the same. An X.509 key pair signs the modules; its certificate must reach a kernel trusted keyring, either through MOK, by being compiled into the kernel, or by being added under an already trusted CA. The only thing that changes from one mechanism to another is where the private key lives.

## 11.1 Generating the Module Signing Key

```bash
cat > modsign.cnf <<'EOF'
[ req ]
default_bits       = 4096
distinguished_name = dn
prompt             = no
x509_extensions    = ext
[ dn ]
O = MonOrg
CN = MonOrg kernel module signing 2026
[ ext ]
basicConstraints       = critical,CA:FALSE
keyUsage               = digitalSignature
# codeSigning + "module signing only" OID, recommended by the RHEL documentation
extendedKeyUsage       = codeSigning, 1.3.6.1.4.1.2312.16.1.2
subjectKeyIdentifier   = hash
authorityKeyIdentifier = keyid
EOF

# RSA 4096 (compatible with all kernels)
openssl req -x509 -new -nodes -utf8 -sha256 -days 3650 -config modsign.cnf \
  -keyout modsign.key -outform DER -out modsign.der
# ECDSA P-384 (Linux >= 5.13 with CONFIG_MODULE_SIG_KEY_TYPE_ECDSA on the build side, ECDSA verification required)
openssl req -x509 -new -nodes -sha384 -days 3650 -config modsign.cnf \
  -newkey ec -pkeyopt ec_paramgen_curve:secp384r1 -keyout modsign-ec.key -outform DER -out modsign-ec.der

chmod 0400 modsign.key
openssl x509 -inform DER -in modsign.der -noout -text | grep -A1 -E 'Serial|Extended Key'
openssl x509 -inform DER -in modsign.der -out modsign.pem      # PEM for CONFIG_SYSTEM_TRUSTED_KEYS
```

| Choice | Recommendation |
|---|---|
| Algorithm | RSA 4096 for compatibility; ECDSA P-384 if all target kernels can verify it |
| Digest | SHA-256 or SHA-512 (`sign-file sha512`) |
| Validity | the kernel does not check the date; a planned rotation (year in the CN) makes revocation easier |
| Storage | HSM or PKCS#11 token in CI; never the same key as for Secure Boot (`db`) |
| Scope | one key per fleet in CI, or one per machine with DKMS/akmods |

## 11.2 Making the Certificate Known to the Kernel

| Path | Command | Prerequisites | When |
|---|---|---|---|
| MOK | `mokutil --import modsign.der` + confirmation at the console | shim (Secure Boot) | distribution kernel |
| Compiled into the kernel | `CONFIG_SYSTEM_TRUSTED_KEYS="certs/monorg.pem"` | build your own kernel | in-house kernel, with or without Secure Boot |
| Inserted into the image after the fact | `scripts/insert-sys-cert -b vmlinux -c monorg.der` | `CONFIG_SYSTEM_EXTRA_CERTIFICATE=y` (reserved space) | add a key without recompiling, then re-sign the image |
| Under a trusted CA | `keyctl padd asymmetric "" %:.secondary_trusted_keys < leaf.der` | `CONFIG_SECONDARY_TRUSTED_KEYRING`, leaf signed by an already trusted key | rotate leaves without a reboot |

## 11.3 Signing Manually with sign-file

The order is always the same: **compile → strip → sign → compress**. A `strip` or `objcopy` after signing removes the signature, since the signature lives outside the ELF.

```bash
KVER=$(uname -r)
SF=/lib/modules/$KVER/build/scripts/sign-file
# sign-file [-dp] <hash> <key | pkcs11:URI> <PEM/DER cert> <module> [<dest>]
# sign-file -s <signature.p7s> <hash> <cert> <module> [<dest>]
#    -d: only produces <module>.p7s (detached signature)   -p: also keeps the .p7s

strip --strip-debug mydrv.ko                  # also removes any previous signature
$SF sha512 modsign.key modsign.der mydrv.ko
kmodsign sha512 modsign.key modsign.der mydrv.ko      # Ubuntu (sbsigntool package), equivalent

# Compressed modules: sign the decompressed content
xz -d mydrv.ko.xz && $SF sha512 modsign.key modsign.der mydrv.ko && xz --check=crc32 --lzma2=dict=1MiB mydrv.ko
zstd -d --rm mydrv.ko.zst && $SF sha512 modsign.key modsign.der mydrv.ko && zstd -q --rm mydrv.ko

# Detached signature: key on an isolated workstation, module on the build machine
$SF -d sha512 modsign.key modsign.der mydrv.ko       # -> mydrv.ko.p7s
$SF -s mydrv.ko.p7s sha512 modsign.der mydrv.ko

# Self-built kernel: signing is automatic
make -C /path/linux M=$PWD modules modules_install INSTALL_MOD_STRIP=1   # CONFIG_MODULE_SIG_ALL=y, key certs/signing_key.pem
```

Verification, without and with loading:

```bash
modinfo -F signer mydrv.ko; modinfo -F sig_key mydrv.ko; modinfo -F sig_hashalgo mydrv.ko
openssl x509 -inform DER -in modsign.der -noout -serial        # = sig_key
tail -c 28 mydrv.ko | od -c | head -2                           # ~Module signature appended~\n
S=/lib/modules/$KVER/build/scripts
perl $S/extract-module-sig.pl -s mydrv.ko > mydrv.p7s           # CMS block
perl $S/extract-module-sig.pl -0 mydrv.ko > mydrv.body          # module without its signature
openssl cms -cmsout -print -inform DER -in mydrv.p7s | grep -A4 issuerAndSerialNumber
openssl cms -verify -binary -inform DER -in mydrv.p7s -content mydrv.body \
  -certfile <(openssl x509 -inform DER -in modsign.der) -nointern -noverify -out /dev/null
sudo insmod mydrv.ko && dmesg | tail -3                         # no "module verification failed"
```

## 11.4 Custom UEFI Keys

Replacing PK, KEK, and db lets you sign everything that boots yourself: kernel, UKI, bootloader. That is not enough for modules. The kernel copies the db certificates into `.platform`, and upstream this keyring is used only for kexec, not for modules. The module certificate must therefore also be in MOK (with shim) or compiled into the kernel, which is then signed with the db key.

![Figure 11.1: Custom UEFI key hierarchy and the module signing certificate.](diagrams/fig-11-1-uefi-key-hierarchy.svg)

```bash
# With sbctl (the simplest option): firmware in Setup Mode
sudo sbctl status
sudo sbctl create-keys
sudo sbctl enroll-keys --microsoft             # keep Microsoft: GPU/NIC option ROMs, shim, Windows
sudo sbctl sign -s /boot/vmlinuz-$(uname -r)
sudo sbctl verify
# With efitools: PK.auth, KEK.auth, db.auth (sign-efi-sig-list), then efi-updatevar db, KEK, PK
# Sign a kernel or a UKI
sbsign --key db.key --cert db.crt --output vmlinuz.signed vmlinuz && sbverify --cert db.crt vmlinuz.signed
```

Precautions: back up the original variables (`efi-readvar`), keep the Microsoft certificates (the 2011 CAs expire in 2026 and are replaced by the 2023 CAs: keep both), and test first on a machine whose keys you can reset from the firmware setup.

## 11.5 Enterprise PKI

The firmware and shim validate a real X.509 chain: a CA in `db` or in MOK covers every binary it has signed. The kernel, however, does not walk a chain for a module, because `sign-file` includes no certificate in the signature. On the kernel side, a CA serves only to **authorize adding** leaf certificates to `.secondary_trusted_keys`.

![Figure 11.2: Enterprise PKI for Secure Boot and kernel module signing.](diagrams/fig-11-2-enterprise-pki.svg)

```bash
# At boot (early systemd unit or initramfs): load the leaves that are currently valid
for c in /etc/pki/kernel/leaf/*.der; do
  keyctl padd asymmetric "" %:.secondary_trusted_keys < "$c" || echo "rejected: $c"
done
keyctl list %:.secondary_trusted_keys
# Revocation: hash or certificate on a blocklist
sudo mokutil --mokx --import revoked-leaf.der              # through shim, confirmed at reboot
# or at kernel build time: CONFIG_SYSTEM_BLACKLIST_HASH_LIST="certs/blacklist.hashes"
```

Sections 11.6 to 11.11 expand this into a practical guide: where the key is actually stored (11.6), a full external-PKI deployment on Linux (11.7), the DER format itself (11.8), the tooling (11.9), the legacy-versus-Secure-Boot trust model (11.10), and the known weaknesses (11.11).

## 11.6 Where the MOK Key Is Stored: the DER Certificate and Its Private Key

A signing key pair has two halves, and they go to very different places. `mokutil --import modsign.der` enrols **only the public certificate**; the **private key** (`modsign.key`) is what signs modules and is the asset to protect.

![Figure 11.3: the key pair splits in two — the public DER goes into a shim UEFI variable, the private key stays on the signer.](diagrams/fig-11-3-mok-key-storage.svg)

**The public DER has a fixed home.** `mokutil` does not touch `db`. It writes an authenticated UEFI variable owned by shim:

| Stage | UEFI variable (GUID `605dab50-…`) | Meaning |
|---|---|---|
| pending import | `MokNew` (+ `MokAuth` password hash) | request MokManager applies at the next reboot |
| enrolled | `MokList` → runtime `MokListRT` | trusted MOK certificates |
| blacklist | `MokListX` → `MokListXRT` | revoked certs/hashes (MOKX) |
| trust flag | `MokListTrustedRT` | tells the kernel the MOK list may populate `.machine` |

```bash
ls /sys/firmware/efi/efivars/ | grep -i mok        # MokListRT-…, MokListXRT-…, MokListTrustedRT-…
mokutil --list-enrolled | grep -i subject          # read the enrolled certs
```

At boot, shim copies `MokListRT` into the kernel’s **`.machine`** keyring **iff** `CONFIG_INTEGRITY_MACHINE_KEYRING=y` **and** `MokListTrustedRT` is present; `.machine` is then linked into `.secondary_trusted_keys`, so modules signed by a MOK key verify. Without that config/variable the MOK cert falls back to **`.platform`**, which module verification never consults (it is used only for kexec). This is why a MOK key that “is enrolled” can still be rejected for modules on some kernels — check `CONFIG_INTEGRITY_MACHINE_KEYRING` and, on kernels that expose it, `mokutil --trust-mok`.

**The private key is the real storage decision.** From weakest to strongest:

| Storage | Where the private key lives | Exposure if the host is compromised | Effort | Best for |
|---|---|---|---|---|
| Plain file `0400` root | build host disk | full (root reads it) | none | single machine, DKMS/akmods default |
| Encrypted at rest | LUKS / `age` / `gpg`, decrypted to `tmpfs` to sign | key exposed only while signing | low | laptops, small fleets |
| TPM-sealed | sealed to the TPM/PCR state; unseals only on that host | bound to the machine; not portable | medium | per-host, anti-exfiltration |
| PKCS#11 token | YubiKey PIV / Nitrokey; key never leaves the device | PIN-gated; key not extractable | medium | engineers, CI runners |
| HSM / Cloud KMS | network HSM or KMS behind a PKCS#11 URI | inside a FIPS boundary; audited | high | fleet CI, high-value key |
| Air-gapped signer | isolated workstation; detached signatures only | never touches CI/build host | high | release signing |

Commands for the three that need more than a file:

```bash
# PKCS#11 token / HSM: sign-file takes a pkcs11: URI instead of a key file
# (kernel sign-file must be built against OpenSSL with PKCS#11/engine support)
export PKCS11_URI="pkcs11:manufacturer=Yubico;object=modsign;type=private"
$SF sha512 "$PKCS11_URI" modsign.der mydrv.ko
p11tool --list-all                                   # discover token objects (gnutls)

# TPM-sealed key (systemd-creds): seal on the trusted host, unseal at sign time
systemd-creds --with-key=tpm2 encrypt modsign.key modsign.key.cred
systemd-creds --with-key=tpm2 decrypt modsign.key.cred /dev/shm/modsign.key   # tmpfs only

# Air-gapped / detached: private key never leaves the isolated workstation
# on the isolated signer (holds modsign.key):
$SF -d sha512 modsign.key modsign.der mydrv.ko       # -> mydrv.ko.p7s  (detached)
# on the build/CI host (never sees the key):
$SF -s mydrv.ko.p7s sha512 modsign.der mydrv.ko      # attach the signature
```

**Blast radius vs. operational cost.** DKMS/akmods generate a **per-machine** key (compromise of one host leaks one key, but you enrol *N* keys). CI uses **one fleet key** in an HSM (one enrolment, but that key signs everything — protect it hardest). Never reuse the Secure Boot `db` key as the module signing key, and keep a separate key per rotation year (the year in the CN makes revocation legible).

## 11.7 External PKI (Certificate Chain): When It Fits and How to Deploy It on Linux

A certificate chain (root → intermediate → leaf) is the natural way to manage signing at scale: rotate leaves without re-enrolling, delegate to teams or driver vendors, and audit issuance. Whether it *works* depends on **which of two trust planes** does the checking.

![Figure 11.4: two trust planes — shim walks the X.509 chain; the kernel module keyring does not.](diagrams/fig-11-4-pki-trust-planes.svg)

**Plane A — firmware / shim (boots shim, GRUB, `vmlinuz`, a UKI).** This plane validates a **full X.509 chain**. A CA placed in `db` (via KEK) or in MOK covers *every* binary that CA — or an intermediate beneath it — has signed. An external PKI fits here natively: enrol the CA once, then sign bootloaders/kernels/UKIs with short-lived leaves and rotate them freely. **STANDARD** (Authenticode chain validation in UEFI).

**Plane B — kernel module keyring.** `sign-file` embeds **no certificate** in the signature (only an issuer+serial / SKID reference), so the signing certificate must itself be **present** in a trusted keyring. The kernel does **not** walk a chain the way shim does — but `.secondary_trusted_keys` is a **restricted** keyring: it will accept a *new* certificate **iff that certificate is validly signed by a key already trusted** (in `.builtin_trusted_keys`, `.secondary_trusted_keys`, or the linked `.machine`). That single rule is what lets a PKI drive module signing:

1. Put the **CA** (anchor) in a trusted keyring — compiled in, or via MOK → `.machine`.
2. Load each **leaf** certificate into `.secondary_trusted_keys` at boot; the restricted keyring validates it against the CA.
3. Sign modules with the **leaf** key.

So **yes, an external PKI is suitable for both planes.** Two deployment models:

- **Model 1 — CA built into the kernel** (`CONFIG_SYSTEM_TRUSTED_KEYS="certs/monorg-ca.pem"`). Requires building your own kernel; best for an in-house kernel. Leaves signed by the CA are added to `.secondary` at runtime.
- **Model 2 — CA via MOK → `.machine`, distribution kernel.** Enrol the **CA** (not a leaf) with `mokutil --import ca.der`. On a kernel with `CONFIG_INTEGRITY_MACHINE_KEYRING` (ideally `CONFIG_INTEGRITY_CA_MACHINE_KEYRING`, so only CA certs enter `.machine`) and `MokListTrustedRT`, the CA lands in `.machine`, linked into `.secondary`, and leaves validate against it — **without recompiling a kernel**. **EXPERIMENTAL:** exact behaviour varies by kernel version/config; on some 6.x kernels a MOK key must itself be the CA that signed the leaf, or the leaf must be enrolled directly. Test on the target kernel.

**Building the PKI with OpenSSL (three tiers):**

```bash
# --- Root CA (offline; ideally on an HSM / air-gapped host) ---
cat > root.cnf <<'EOF'
[req]
distinguished_name=dn
prompt=no
x509_extensions=v3_ca
[dn]
O=MonOrg
CN=MonOrg Root CA 2026
[v3_ca]
basicConstraints=critical,CA:TRUE
keyUsage=critical,keyCertSign,cRLSign
subjectKeyIdentifier=hash
EOF
openssl req -x509 -new -nodes -newkey rsa:4096 -sha256 -days 7300 \
  -config root.cnf -keyout root.key -out root.crt

# --- Intermediate "kernel signing CA" (signed by the root) ---
cat > inter.cnf <<'EOF'
[req]
distinguished_name=dn
prompt=no
req_extensions=v3_int
[dn]
O=MonOrg
CN=MonOrg Kernel Signing CA 2026
[v3_int]
basicConstraints=critical,CA:TRUE,pathlen:0
keyUsage=critical,keyCertSign,cRLSign
subjectKeyIdentifier=hash
EOF
openssl req -new -nodes -newkey rsa:4096 -sha256 -config inter.cnf -keyout inter.key -out inter.csr
openssl x509 -req -in inter.csr -CA root.crt -CAkey root.key -CAcreateserial \
  -days 3650 -sha256 -extfile inter.cnf -extensions v3_int -out inter.crt

# --- Leaf module-signing cert (signed by the intermediate) ---
cat > leaf.cnf <<'EOF'
[req]
distinguished_name=dn
prompt=no
req_extensions=v3_leaf
[dn]
O=MonOrg
CN=MonOrg module signing leaf 2026
[v3_leaf]
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
# codeSigning + the kernel "module signing only" OID
extendedKeyUsage=codeSigning,1.3.6.1.4.1.2312.16.1.2
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid
EOF
openssl req -new -nodes -newkey rsa:4096 -sha256 -config leaf.cnf -keyout leaf.key -out leaf.csr
openssl x509 -req -in leaf.csr -CA inter.crt -CAkey inter.key -CAcreateserial \
  -days 400 -sha256 -extfile leaf.cnf -extensions v3_leaf -out leaf.crt

# Verify the chain, then produce the DER artefacts the kernel/shim want
openssl verify -CAfile <(cat inter.crt root.crt) leaf.crt         # leaf.crt: OK
openssl x509 -in inter.crt -outform DER -out inter.der            # enrol this via MOK (the anchor)
openssl x509 -in leaf.crt  -outform DER -out leaf.der             # load into .secondary at boot
```

**Deploy it:**

```bash
# 1) Enrol the CA anchor (intermediate) so shim AND .machine trust the chain
sudo mokutil --import inter.der                     # confirm at the console on reboot
#    (firmware plane alternative: put the CA in db via KEK with efi-updatevar/sbvarsign)

# 2) At boot, load the currently-valid leaves into the restricted secondary keyring
for c in /etc/pki/kernel/leaf/*.der; do
  keyctl padd asymmetric "" %:.secondary_trusted_keys < "$c" \
    || echo "rejected (not signed by a trusted CA): $c"
done
keyctl list %:.secondary_trusted_keys

# 3) Sign modules with the LEAF key (public leaf cert as the -cert argument)
$SF sha512 leaf.key leaf.der mydrv.ko
```

**Rotation.** Issue a new leaf from the intermediate, ship it to `/etc/pki/kernel/leaf/`, re-sign modules — **no re-enrolment, no reboot**. Rotate the intermediate by enrolling a new one via MOK and retiring the old once nothing is signed by it.

**Revocation — the important caveat.** The kernel does **not** consult CRL, OCSP, or certificate *expiry* for modules. Revoke by blocklist, not by the PKI:

```bash
sudo mokutil --mokx --import revoked-leaf.der        # boot plane (shim) + module keyring blacklist
# or, at kernel build time, by hash:
#   CONFIG_SYSTEM_BLACKLIST_HASH_LIST="certs/blacklist.hashes"
```

**When a PKI is worth it:** a fleet, several teams or third-party driver vendors, scheduled rotation, and an audit trail of issuance. **When it is overkill:** a single machine or a homelab — one self-signed MOK key (§11.1) is simpler and just as safe for one host.

## 11.8 The DER Key Format: Generation, Inspection, Verification

`mokutil` wants a certificate in **DER**; `sign-file` accepts PEM **or** DER. Knowing the format removes most “wrong file” errors.

**What DER is.** DER (Distinguished Encoding Rules) is a canonical, binary **TLV** (tag-length-value) encoding of an ASN.1 structure. An X.509 certificate is the ASN.1 `Certificate` sequence:

```
Certificate ::= { tbsCertificate, signatureAlgorithm, signatureValue }
  tbsCertificate ::= { version, serialNumber, signature, issuer, validity,
                       subject, subjectPublicKeyInfo, extensions }
```

**PEM is just base64(DER)** wrapped in `-----BEGIN CERTIFICATE-----`. The *certificate* is DER either way; the envelope differs. (A `.key` private key is a separate ASN.1 object — PKCS#8 / `PrivateKeyInfo` — not an X.509 cert.)

| Extension | Typical content | PEM header | DER? | Used by |
|---|---|---|---|---|
| `.der` / `.crt` (DER) | one certificate, binary | — | yes | `mokutil --import`, UEFI |
| `.pem` / `.crt` (PEM) | base64 cert | `BEGIN CERTIFICATE` | no | `CONFIG_SYSTEM_TRUSTED_KEYS`, `sign-file` |
| `.key` | private key (PKCS#8) | `BEGIN PRIVATE KEY` | can be either | `sign-file`, keep secret |
| `.p7s` | CMS/PKCS#7 signature | `BEGIN PKCS7` | DER (detached) | module signature block |

**Generate** (as in §11.1): `openssl req -x509 … -outform DER -out modsign.der` emits the DER cert directly. **Convert** between forms without regenerating:

```bash
openssl x509 -inform PEM -in modsign.pem -outform DER -out modsign.der   # PEM -> DER (for MOK)
openssl x509 -inform DER -in modsign.der -outform PEM -out modsign.pem   # DER -> PEM (for kernel config)
```

**Inspect** — read the fields, the raw ASN.1, and the fingerprint:

```bash
openssl x509 -inform DER -in modsign.der -noout -text              # full human-readable cert
openssl x509 -inform DER -in modsign.der -noout -serial -subject -issuer -dates
openssl x509 -inform DER -in modsign.der -noout -fingerprint -sha256
openssl x509 -inform DER -in modsign.der -noout -purpose | grep -i code   # EKU sanity
openssl asn1parse -inform DER -in modsign.der | head                # raw TLV (SEQUENCE, INTEGER serial, …)
```

**Verify it is fit for purpose** before enrolling/signing:

```bash
# A module-signing LEAF must be CA:FALSE, keyUsage digitalSignature,
# EKU codeSigning + 1.3.6.1.4.1.2312.16.1.2 (module signing only).
openssl x509 -inform DER -in leaf.der -noout -ext basicConstraints,keyUsage,extendedKeyUsage
openssl verify -CAfile chain.pem leaf.crt                          # chain validity (PKI)

# Tie a loaded/signed artefact back to this certificate:
openssl x509 -inform DER -in modsign.der -noout -serial            # serial =
modinfo -F sig_key mydrv.ko                                        #   = the module's sig_key
mokutil --test-key modsign.der                                     # is THIS cert already enrolled?
mokutil --list-enrolled | openssl x509 -noout -fingerprint -sha256 2>/dev/null   # compare fingerprints
```

A key failure mode: enrolling a DER whose fingerprint does not match the certificate that actually signed the module. `modinfo -F sig_key` (the signer’s serial) versus the enrolled cert’s serial is the fastest way to catch it.

## 11.9 Linux Tooling for Secure Boot, MOK and Signing

The ecosystem is a handful of specialised tools; knowing which touches which variable or keyring saves hours.

| Tool (package) | Acts on | What it does |
|---|---|---|
| `mokutil` (mokutil) | shim MOK variables | import/list/delete MOK and MOKX certs, set MOK password, `--sb-state`, `--timeout`, `--reset`, list `pk/kek/db/dbx` |
| `sbctl` (sbctl) | PK/KEK/db (modern) | create and enrol a full key set in Setup Mode, sign EFI binaries, `status`/`verify` — the simplest custom-key path |
| `sbsign`/`sbverify`/`kmodsign` (sbsigntool) | PE/EFI binaries, modules | sign/verify `vmlinuz`, GRUB, UKIs; `kmodsign` signs `.ko` on Ubuntu |
| `efitools` (efitools) | UEFI variables | `efi-readvar`, `efi-updatevar`, `sign-efi-sig-list`, `KeyTool.efi`, `hashtool.efi` |
| `pesign` (pesign) | PE/EFI via NSS db | RHEL/Fedora signing, including through an HSM-backed NSS database |
| `sign-file`, `extract-module-sig.pl` (kernel `scripts/`) | `.ko` modules | append/extract the CMS module signature |
| `keyctl` (keyutils) | kernel keyrings | list/add keys to `.secondary_trusted_keys`, inspect `.machine`, `.platform`, `.blacklist` |
| `efibootmgr` (efibootmgr) | UEFI boot entries | manage/inspect `BootOrder`, the `shimx64.efi` entry |
| `efivar` / efivarfs | `/sys/firmware/efi/efivars` | low-level read/write of UEFI variables |
| `openssl` / `gnutls` (`p11tool`) | certs, keys, PKCS#11 | generate/inspect/convert certs; drive tokens/HSMs |
| `opensc`, `yubico-piv-tool`, `softhsm2` | PKCS#11 modules | expose a token/HSM to `sign-file`/OpenSSL |
| `dbxtool`, `fwupdmgr` (fwupd) | `dbx` revocation | apply UEFI revocation updates (LVFS); check current `dbx` |
| `tpm2-tools`, `systemd-creds` | TPM | measured boot, seal/unseal keys to PCR state |
| `ukify`, `bootctl` (systemd) | UKIs, systemd-boot | build and install signed Unified Kernel Images |
| `chipsec` | firmware | audit SPI flash, Secure Boot config, known-vuln checks |

Minimal routines:

```bash
mokutil --sb-state; mokutil --list-enrolled              # is SB on, what is trusted
sudo sbctl status; sudo sbctl verify                     # custom-key status / what is signed
efi-readvar -v db > db.backup; efi-readvar -v PK          # back up / read UEFI keys
sudo dbxtool --list ; fwupdmgr get-updates               # current revocations / available dbx update
keyctl list %:.platform; keyctl list %:.machine          # firmware (db) keys / MOK keys (root)
```

## 11.10 Legacy Boot vs. Secure Boot: Where Trust Is (and Isn’t) Checked

The full phase-by-phase boot chain is in §14; this is the **trust/verification** view — what key checks what at each hand-off. The three regimes:

| Hand-off | Legacy BIOS / CSM | UEFI, Secure Boot **off** | UEFI, Secure Boot **on** |
|---|---|---|---|
| Firmware → first loader | MBR/VBR run unconditionally | EFI app loaded by path, **no check** | EFI binary verified against `PK`→`KEK`→`db` (allow) / `dbx` (deny) |
| → shim | n/a | n/a | shim is signed by Microsoft’s UEFI CA (in `db`) |
| shim → GRUB / kernel | no verification | no verification | shim verifies against its built-in cert **+ MOK** (`MokListRT`) |
| kernel → modules | optional (`sig_enforce`) | optional (`module.sig_enforce=1`) | enforced via lockdown; checked against `.builtin`/`.secondary`/`.machine` |
| initramfs | never verified | never verified | **not verified** unless a signed **UKI** |
| measured boot (TPM) | — | PCRs may still extend | PCRs 0–7 record firmware/keys/loader; 8–9 the kernel/cmdline |

Reading the table: **legacy boot establishes no chain of trust at all** — any code in the path runs, and module signing (if enabled) is the *only* integrity check, with nothing anchoring the kernel itself. **Secure Boot off** is the same for the boot path but on UEFI. **Secure Boot on** builds a chain: firmware trusts `db`, `db` trusts shim, shim trusts MOK, the kernel trusts its keyrings, and the kernel enforces module signatures through lockdown. The chain still **stops at the kernel+modules unless you sign the initramfs** (a UKI) — the single biggest gap (§11.11).

```bash
# Which regime am I in?
[ -d /sys/firmware/efi ] && echo UEFI || echo "Legacy/BIOS"
mokutil --sb-state                                   # SecureBoot enabled / disabled
cat /sys/kernel/security/lockdown                    # [none] integrity confidentiality
cat /proc/sys/kernel/module_sig_enforce 2>/dev/null  # 1 = unsigned modules refused
```

## 11.11 Security Flaws and Attack Surface

Secure Boot raises the bar; it is not a safe. The weaknesses fall into **structural limits** (true by design) and **named vulnerabilities** (patched by `dbx`/SBAT, but telling).

**Structural limits — SECURITY WARNING:**

- **The initramfs is not signed** (unless you ship a UKI). An *evil-maid* attacker edits the initramfs to capture the LUKS passphrase or load a rootkit; Secure Boot never checks it. **Fix:** Unified Kernel Image (signed kernel + initramfs + cmdline), and TPM-measured boot (`systemd-cryptenroll --tpm2`).
- **Enrolling a key trusts everything it signs — forever.** MOK enrolment’s only gate is **physical presence** (confirm in MokManager at the console). A MOK password or an automated enrolment path weakens that; a leaked signing key signs any module/kernel until revoked.
- **No CRL/OCSP/expiry for modules.** The kernel ignores certificate validity dates and revocation lists for module signatures. A leaked **module-signing key cannot be revoked by expiry** — only by `dbx`/MOKX or a build-time hash blocklist, and `dbx` space is limited.
- **`db` keys don’t help modules.** `db`/KEK land in `.platform`, used only for kexec. Custom UEFI keys sign the *kernel*, not modules (§11.4).
- **`sig_enforce` is often off when Secure Boot is off.** Distro kernels then *load* unsigned modules (only a taint). Integrity depends on Secure Boot turning on lockdown.
- **Rollback.** An old, vulnerable, **validly signed** bootloader/kernel stays trusted until explicitly revoked — the mechanism BootHole abused. **SBAT** adds generation-based revocation so a whole class of old loaders can be refused without exhausting `dbx`.
- **Lockdown is not a sandbox.** Historically, kexec, hibernate, some BPF paths and `/dev/mem` have been avenues to load unsigned code; keep the kernel current.

**Named vulnerabilities (illustrative, all addressed via updates + `dbx`/SBAT):**

- **BootHole — CVE-2020-10713.** A buffer overflow in GRUB2’s parsing of `grub.cfg` let an attacker run code in the boot path and bypass Secure Boot; the response added certificates and ~150 image hashes to `dbx` (consuming a large share of its storage) and drove SBAT adoption.
- **shim — CVE-2023-40547** (and sibling 2023 shim CVEs). A buffer overflow in shim’s HTTP-boot path (CVSS ≈ 9.8) allowed pre-kernel code execution; fixed in shim 15.8 with `dbx`/SBAT revocation of the old shims. “Forgotten” older signed shims remain a supply-chain risk.
- **LogoFAIL.** Image-parsing flaws in UEFI firmware; because the **logo parser runs before** Secure Boot verification, a malicious boot logo yields a persistent bootkit that Secure Boot never gets to block — a firmware-update issue, not fixable by `dbx` alone.
- **PKfail — CVE-2024-8105.** Hundreds of device models shipped with **AMI test Platform Keys**, and at least one private half leaked publicly. An attacker with that key can sign `db`/`dbx` updates and defeat Secure Boot on affected hardware. **Check your PK** is a production key, not a `DO NOT TRUST`/`DO NOT SHIP` test key:

```bash
efi-readvar -v PK | grep -i -E 'do not trust|do not ship|test'   # red flag if matched
mokutil --pk                                                     # inspect the Platform Key
```

**Physical and side channels:** firmware setup can clear/reset `PK` (dropping to Setup Mode) unless a firmware password is set; DMA-capable ports can bypass OS defences (enable IOMMU/DMA protection); a reset CMOS may disable Secure Boot.

**Mitigation checklist:** ship **UKIs** (sign the initramfs) and bind disk unlock to the **TPM**; set a **firmware/BIOS password** and disable CSM; keep **shim/GRUB/firmware patched** and apply **`dbx`/SBAT** updates (`fwupdmgr`); enrol **CAs, not bare leaves**, and keep the signing key in an **HSM/token**; turn on **lockdown** (`module.sig_enforce=1`) and verify `db` holds no **test keys** (PKfail); enable **IOMMU** and **measured boot** (monitor PCRs). Secure Boot is one layer — pair it with measured boot and disk encryption for an actual guarantee.


# 12. Troubleshooting

Most failures come down to three causes: missing headers (no build), key not enrolled (signature rejected), or a different ABI (vermagic/CRC rejected). The `modprobe` message and the end of `dmesg` are almost always enough to tell which.

| Message | Where | Cause | Fix |
|---|---|---|---|
| `Key was rejected by service` | modprobe | module unsigned or key unknown, signature required | `mokutil --list-enrolled`; enroll the DKMS/akmods key; check `modinfo -F signer` |
| `Loading of unsigned module is rejected` / `Loading of module with unavailable key is rejected` | dmesg | same, as seen by the kernel | same |
| `Lockdown: modprobe: unsigned module loading is restricted` | dmesg | lockdown without `sig_enforce` | sign and enroll |
| `module verification failed: signature and/or required key missing - tainting kernel` | dmesg | unsigned, signature not required | no functional impact, but `E` taint: sign for compliance |
| `Exec format error` + `disagrees about version of symbol X` | modprobe, dmesg | different CRC: module built for another kernel | `dkms autoinstall -k $(uname -r)`, `akmods --force`, new kmod |
| `version magic '6.8.0-49-generic ...' should be '6.8.0-50-generic ...'` | dmesg | different vermagic (without modversions, or different options) | rebuild for this kernel |
| `Unknown symbol X (err -2)` | dmesg | symbol missing from the kernel, or dependent module not loaded | `depmod -a`, load the dependency, check the API |
| `Error! Your kernel headers for kernel X cannot be found` | dkms | missing headers | `apt install linux-headers-X` / `dnf install kernel-devel-X` |
| `Bad return status for module build on kernel: X` | dkms | build error (API changed, different GCC) | read `/var/lib/dkms/<m>/<v>/build/make.log`; newer driver version |
| `Building only for X` / `BUILD_EXCLUSIVE directive does not match` | dkms | kernel excluded by `dkms.conf` | expected, or adjust `BUILD_EXCLUSIVE_*` |
| `Failed to build kmod` / log in `/var/cache/akmods/` | akmods | same as DKMS | `akmods --force --kernels X`, read the log |
| link missing in `weak-updates/` | RHEL | CRC outside the stablelist changed | `weak-modules --add-kernel X --dry-run --verbose`, rebuild the kmod |
| `Verification failed: (0x1A) Security Violation` | shim screen | kernel or bootloader not signed by a known key | sign with MOK/db, or boot a distribution kernel |
| MokManager does not appear after `mokutil --import` | boot | boot without shim, or request lost | `mokutil --list-new`, redo the import, check `efibootmgr -v` (shimx64.efi entry) |

```bash
# One-pass diagnostics
uname -r; mokutil --sb-state; cat /sys/kernel/security/lockdown
modinfo -F vermagic mydrv; modinfo -F signer mydrv; modinfo -n mydrv
dkms status 2>/dev/null; rpm -qa 'kmod-*' 2>/dev/null
keyctl list %:.machine 2>/dev/null; mokutil --list-enrolled | grep -i subject
sudo modprobe -v mydrv; dmesg | tail -20
```

# 13. Choosing a Mechanism

Short recommendation: aim for upstream. In the meantime, use a prebuilt module from the vendor if one exists, then packages built and signed in CI (kABI kmod on RHEL/SUSE, per-ABI packages on Debian/Ubuntu). DKMS or akmods remain the choice for workstations and small fleets, accepting a key on the host.

![Figure 13.1: Decision tree for choosing an out-of-tree module mechanism.](diagrams/fig-13-1-mechanism-decision-tree.svg)

| Criterion | DKMS | akmods | kmod + weak-modules | KMP | Native CI packages | Vendor prebuilt | Upstream |
|---|---|---|---|---|---|---|---|
| Compiler on the host | yes | yes | no | no | no | no | no |
| Private key on the host | yes | yes | no | no | no | no | no |
| Rebuild for every kernel | yes (automatic) | yes (automatic) | no (kABI) | no (kABI) | yes (in CI) | vendor | no |
| MOK required under Secure Boot | yes | yes | yes (except DUP) | yes (except SolidDriver) | yes (except in-house kernel) | no | no |
| Package traceability | low (`dkms status`) | RPM | RPM | RPM | RPM/DEB | RPM/DEB | kernel |
| Risk of rebooting without the driver | medium | medium | low (`weak-updates` monitoring) | low | low (shared transaction) | low | none |

Common best practices:

1. Install kernel N+1 and module N+1 in the **same transaction**, and do not reboot if the module is missing (hook or monitoring).
2. Keep kernel N in the boot menu so you can roll back.
3. Use a module key separate from the Secure Boot key (db), with a planned rotation.
4. Monitor the taint (`/proc/sys/kernel/tainted`): an `E` in production signals an unverified module.
5. Document MOK enrollment in the server installation procedure, because it requires console access.

# 14. Complete Linux Boot Chain, With and Without Secure Boot

A Linux boot goes through eight phases, from power-on to user login. Secure Boot adds none. It adds a **signature check at each handoff** (firmware → shim → GRUB → kernel → modules), and the kernel extends it to the last module loaded. *Measured boot* (TPM) is independent and can be active in both cases. It blocks nothing: it **records** a hash of each stage in the PCR registers. DKMS and akmods modules come into play twice: in the initramfs (phase 6) and when systemd loads them (phase 7).

## 14.1 The Eight Phases

| Phase | What happens | Legacy BIOS | UEFI without Secure Boot | UEFI + Secure Boot | TPM measurement (PCR) |
|---|---|---|---|---|---|
| 1. Power-on | *Power Good*, CPU reset to vector `0xFFFFFFF0`; before that, the security microcontroller (Intel CSME + Boot Guard, AMD PSP) verifies the beginning of the firmware | same (hardware root of trust if enabled by the manufacturer) | same | same | PCR 0 (firmware code) |
| 2. Firmware and POST | UEFI: SEC → PEI (RAM init) → DXE (drivers); BIOS: POST | POST, BIOS interrupts | DXE drivers, NVRAM variables | same + **option ROMs verified against db/dbx** | PCR 0, 1 (configuration) |
| 3. Device discovery | PCIe, USB, NVMe/SATA enumeration, GPU/NIC option ROMs, ACPI and SMBIOS tables | INT 13h | UEFI protocols (Block IO, Simple File System) | same, unsigned ROM = ignored | PCR 2, 3 (option ROMs) |
| 4. Boot device selection | boot order | BIOS order, reads the MBR (446 bytes) | `BootNext`, `BootOrder`, `BootXXXX` entries (NVRAM), fallback `\EFI\BOOT\BOOTX64.EFI` on the ESP | same, **each .efi verified (Authenticode)** | PCR 4 (launched binary), PCR 5 (GPT, boot variables) |
| 5. Bootloader | GRUB reads its configuration, loads `vmlinuz` and the initramfs, passes the command line | MBR → `core.img` → GRUB | `grubx64.efi` or systemd-boot, or EFI stub kernel / UKI launched directly | **shim** (Microsoft-signed) → GRUB (distribution CA or MOK) → kernel verified through `shim_lock` | PCR 4 (shim, GRUB, kernel), PCR 7 (Secure Boot policy), PCR 8/9 (GRUB commands, files read) |
| 6. Kernel and initramfs | decompression, `start_kernel()`, keyrings, initramfs mount, `/init`, LUKS unlock, root mount, `switch_root` | no lockdown | lockdown depending on configuration | **lockdown integrity**, MOK → `.machine`, dbx → `.blacklist`, **initramfs modules verified** | PCR 9 (initrd), PCR 11 (UKI), PCR 10 (IMA) |
| 7. systemd (PID 1) | generators, `default.target` → `sysinit` → `basic` → `multi-user` / `graphical`, services, `systemd-modules-load`, udev | unsigned modules accepted (taint E) | same except `sig_enforce` | **each module verified**: DKMS/akmods without MOK = rejected | PCR 10 (IMA, if policy) |
| 8. User login | `getty` → `login` → PAM → `systemd-logind` → shell (`/etc/profile`, `~/.bash_profile`, `~/.bashrc`); or graphical display manager, or `sshd` | identical | identical | identical | — |

The widely shared "Linux Boot Process Explained" figure follows these steps, but simplifies three of them. GRUB reads `/boot/grub2/grub.cfg` (RHEL/Fedora, where `/etc/grub2.cfg` is only a symlink) or `/boot/grub/grub.cfg` (Debian/Ubuntu). It does not "load libraries": it loads the kernel and the **initramfs**, a stage missing from the figure even though that is where the root filesystem, LVM, and LUKS are mounted. Finally, `systemd-logind` is a service, not a file, and the shell scripts run only after PAM authentication.

## 14.2 From CPU Reset to the Kernel, With Secure Boot

**a) Firmware: from reset to bootloader selection**

![Figure 14.1: Firmware stage, from CPU reset to bootloader selection, with Secure Boot.](diagrams/fig-14-1-firmware-to-bootloader.svg)

**b) Bootloader: from shim to the kernel**

![Figure 14.2: Bootloader stage, from shim to the kernel, with Secure Boot.](diagrams/fig-14-2-shim-to-kernel.svg)

systemd-boot or UKI variant: the Boot Manager directly launches `systemd-bootx64.efi`, or a UKI signed by a `db` key. The kernel, the initramfs, and the command line then form a single PE that is verified and measured (PCR 11). The command line can no longer be edited at boot.

## 14.3 Without Secure Boot and in Legacy BIOS Mode

The steps are the same, but no signature is checked. The firmware launches any `.efi`, GRUB loads any kernel, and the command line can be edited from the menu (`e`). Any protection can therefore be bypassed by anyone with access to the console or the disk. In legacy BIOS mode, the bootloader initially fits in the 446 bytes of the MBR.

![Figure 14.3: Boot paths in legacy BIOS, UEFI without Secure Boot, and UEFI with Secure Boot.](diagrams/fig-14-3-boot-without-secure-boot.svg)

## 14.4 UEFI Boot Manager Algorithm

1. **`BootNext`**: if the variable exists, the firmware tries the `BootXXXX` entry it points to, then clears it (one-time boot).
2. **`BootOrder`**: for each number in the list, it reads `BootXXXX` (attributes, description, device path, optional data) and skips entries without `LOAD_OPTION_ACTIVE`.
3. **Path resolution**: disk and partition (GPT GUID), then the file on the ESP (`\EFI\debian\shimx64.efi`). A short path (file only) is searched for on all devices.
4. **`LoadImage`**: under Secure Boot, the Authenticode hash must be in `db` (or the image must be signed by a `db` certificate) and must be neither in `dbx` nor revoked by SBAT. Otherwise the entry fails (`Security Violation`) and the firmware moves on to the next one.
5. **`StartImage`**: if the image returns control (bootloader failure), the firmware moves on to the next entry.
6. **Fallback**: default removable-media path `\EFI\BOOT\BOOTX64.EFI` on each device, then network boot (PXE, HTTP Boot) depending on the firmware, then the setup menu or "No bootable device".

```bash
efibootmgr -v                               # BootCurrent, BootOrder, entries and paths
sudo efibootmgr -n 0004                     # BootNext: boot once from 0004
sudo efibootmgr -o 0003,0001,0004           # change BootOrder
sudo efibootmgr -c -d /dev/nvme0n1 -p 1 -L "Linux shim" -l '\EFI\debian\shimx64.efi'
[ -d /sys/firmware/efi ] && echo UEFI || echo BIOS
mokutil --sb-state; bootctl status          # Secure Boot state, bootloader, ESP
sudo dmesg | grep -iE 'secure ?boot|efi: |lockdown'
cat /proc/cmdline
```

## 14.5 From the Kernel to the Root Filesystem: start_kernel and initramfs

Kernel initialization algorithm (`init/main.c`), summarized:

1. **EFI stub / decompression**: retrieves the memory map and the command line, calls `ExitBootServices`, decompresses the image, and switches to 64-bit mode.
2. **`start_kernel()`**: `setup_arch()` (memory map, ACPI, CPU topology), memory allocators, scheduler, interrupts, clocks, console.
3. **Security**: LSM initialization (lockdown, SELinux or AppArmor). The kernel creates `.builtin_trusted_keys` and loads the UEFI certificates: db into `.platform`, MokListRT into `.machine`, dbx and MokListXRT into `.blacklist`. IMA is initialized (PCR 10).
4. **`rest_init()` → `kernel_init()`**: SMP (other cores), extraction of the initramfs (cpio archive) into the in-memory rootfs, execution of the built-in drivers' initcalls.
5. **First process**: `run_init_process("/init")` (or `rdinit=`), which becomes **PID 1** in the initramfs.

![Figure 14.4: From the kernel to the root filesystem: start_kernel, initramfs, and switch_root.](diagrams/fig-14-4-kernel-to-root.svg)

Consequence for out-of-tree drivers: a module needed at boot (storage, ZFS root, graphics driver with *early KMS*) must be **in the initramfs and signed**. DKMS (`REMAKE_INITRD`, or the dracut and initramfs-tools hooks) and akmods regenerate the initramfs after the build. Otherwise, under Secure Boot, the machine stops in the initramfs emergency shell.

## 14.6 systemd: Target Graph

At boot, systemd first runs the **generators** (`systemd-fstab-generator`, `systemd-cryptsetup-generator`, `systemd-getty-generator`), which turn `/etc/fstab`, `/etc/crypttab`, and the console into units. It then resolves `default.target` (a symlink to `graphical.target` or `multi-user.target`). The `Requires=` and `Wants=` dependencies define what to start; `After=` and `Before=` define the order. systemd builds a **job transaction** and starts in parallel everything the ordering allows. Socket activation lets it start even more before the services are ready.

![Figure 14.5: systemd target graph.](diagrams/fig-14-5-systemd-targets.svg)

## 14.7 User Login

![Figure 14.6: Login sequence, from getty to the shell prompt.](diagrams/fig-14-6-login.svg)

`~/.bashrc` is read directly only by an interactive **non**-login shell (graphical terminal). In a login shell, it is read only if `~/.bash_profile` sources it, which the distributions' default files do.

## 14.8 Where Out-of-Tree Modules and Signing Come into Play

| Moment | Who loads the module | Check under Secure Boot | Typical failure |
|---|---|---|---|
| Initramfs (phase 6) | udev or `modprobe` in the initramfs | signature against `.builtin`, `.secondary`, `.machine` | root filesystem not found, dracut emergency shell (`dracut-emergency`) |
| sysinit (phase 7) | `systemd-udevd`, `systemd-modules-load` | same | failed service, `Key was rejected by service` in the journal |
| multi-user (phase 7) | `dkms.service`, `akmods.service` rebuild then load | same; a rebuilt module is signed with the local MOK | MOK not enrolled: build OK, loading rejected |
| On demand | manual `modprobe`, hotplug | same | same |

## 14.9 Measured Boot: What Each PCR Contains

| PCR | Measured by | Contents |
|---:|---|---|
| 0 | firmware | firmware code (SRTM) |
| 1 | firmware | firmware and motherboard configuration |
| 2, 3 | firmware | option ROMs and their configuration |
| 4 | firmware, shim | launched EFI binaries: shim, GRUB, systemd-boot, kernel |
| 5 | firmware | GPT table, boot variables |
| 7 | firmware, shim | Secure Boot policy: state, PK, KEK, db, dbx, certificates that validated each image, MOK |
| 8 | GRUB | executed commands, kernel command line |
| 9 | GRUB, EFI stub | files read: `grub.cfg`, `vmlinuz`, `initrd` |
| 10 | kernel (IMA) | files and modules measured by the IMA policy |
| 11 | systemd-stub | UKI sections (kernel, initrd, cmdline), boot phases |

TPM-bound disk encryption (`systemd-cryptenroll --tpm2-device=auto --tpm2-pcrs=7`) unseals the key only if the measured chain is unchanged. Binding to PCR 7 (Secure Boot policy) survives kernel updates. Binding to PCRs 4, 8, and 9 is stricter, but breaks with every new kernel.

## 14.10 Observing the Boot Process

```bash
systemd-analyze                              # firmware + loader + kernel + initrd + user space
systemd-analyze blame | head                 # slowest services
systemd-analyze critical-chain               # critical chain up to default.target
systemd-analyze plot > boot.svg              # full timeline
systemctl get-default; systemctl list-dependencies multi-user.target
journalctl -b -o short-monotonic | head -50  # current boot, timestamps since reset
journalctl -b -1 -p err                      # errors from the previous boot
lsinitrd | grep -E 'mydrv|nvidia'            # RHEL/Fedora: initramfs contents
lsinitramfs /boot/initrd.img-$(uname -r) | grep mydrv   # Debian/Ubuntu
sudo tpm2_pcrread sha256:0,4,7,8,9,11        # PCR values
sudo tpm2_eventlog /sys/kernel/security/tpm0/binary_bios_measurements | less
systemd-analyze pcrs                         # systemd >= 255
sudo head /sys/kernel/security/ima/ascii_runtime_measurements
```

# 15. Secure Boot from a Pentest / Hardening Perspective

Secure Boot is a *chain* of trust, and a chain fails at its weakest link. This section takes the attacker's view — enumerate the chain, find the link that is not actually enforced — and turns it into a complete, prioritized list of everything to secure. It assumes an **authorized assessment** of a machine you own or are contracted to test.

![Figure 15.1: Secure Boot defense in depth — each layer, the control that holds it, and the attack it blocks.](diagrams/fig-15-1-secureboot-hardening.svg)

## 15.1 Assessment methodology

A Secure Boot review answers six questions, top to bottom of the chain:

1. **Is the root of trust real?** Is the firmware itself verified (Boot Guard/PSB), patched, and is the Platform Key a production key (not a leaked test key, PKfail)?
2. **Is the key hierarchy sound?** Who owns `PK`/`KEK`/`db`; is `dbx`/SBAT current; are only CAs (not bare leaves) enrolled in MOK?
3. **Is every stage actually verified?** shim → GRUB → kernel → modules, with no stage silently skipped.
4. **Is enforcement on?** lockdown level, `module.sig_enforce`, signed kexec, no unsigned hibernate resume.
5. **Is the measured/signed surface complete?** Is the **initramfs** signed (UKI), and is disk unlock bound to the TPM with a PCR policy?
6. **Is the machine physically and operationally hardened?** BIOS password, GRUB password, enrolment path, monitoring/attestation.

## 15.2 Enumeration: read the current posture

```bash
# --- regime and enforcement ---
[ -d /sys/firmware/efi ] && echo UEFI || echo Legacy
mokutil --sb-state                                   # SecureBoot enabled?
cat /sys/kernel/security/lockdown                     # [none]/integrity/confidentiality
cat /proc/sys/kernel/module_sig_enforce 2>/dev/null   # 1 = unsigned modules refused
cat /proc/sys/kernel/tainted; grep -o 'E\|O' /proc/sys/kernel/tainted 2>/dev/null

# --- key hierarchy and revocation ---
mokutil --pk; mokutil --kek; mokutil --db | openssl x509 -noout -subject 2>/dev/null
efi-readvar -v PK | grep -iE 'do not trust|do not ship|test'   # PKfail red flag
mokutil --list-enrolled                               # what MOK trusts (CA vs bare leaf?)
mokutil --list-sbat-revocations; sudo dbxtool --list | wc -l   # SBAT / dbx coverage
fwupdmgr get-updates 2>/dev/null                      # pending firmware/dbx updates

# --- is the initramfs signed (UKI) or loose? ---
ls /boot/EFI/Linux/*.efi 2>/dev/null && echo "UKI present" || echo "loose kernel+initramfs"
sbverify --list /boot/vmlinuz-$(uname -r) 2>/dev/null # is the kernel signed?

# --- measured boot ---
ls /sys/class/tpm/tpm0 && tpm2_pcrread sha256:0,4,7,11,14 2>/dev/null
systemd-analyze pcrs 2>/dev/null                      # PCR 11 (UKI), 14 (MOK)

# --- firmware audit (authorized hosts only) ---
sudo chipsec_main -m common.secureboot.variables 2>/dev/null   # SB vars, write protection
```

Interpreting the output is the assessment: `SecureBoot disabled`, `lockdown [none]`, `module_sig_enforce 0`, a `DO NOT TRUST` PK, a **bare leaf** in MOK, a **loose initramfs**, or an empty `dbx` are each a finding.

## 15.3 Attack tree: how Secure Boot is defeated (and the control that stops it)

| # | Attack path | Precondition | Control that blocks it |
|---|---|---|---|
| 1 | **Disable Secure Boot / clear PK** in firmware setup | physical access, no BIOS password | BIOS/firmware password; chassis intrusion; Setup-Mode alerting |
| 2 | **Edit the GRUB cmdline** (`init=/bin/sh`, `rd.break`) for a root shell | console access, no GRUB password | GRUB password on edit/shell; lockdown; UKI (immutable cmdline) |
| 3 | **Tamper the initramfs** to capture the LUKS key / plant a rootkit | offline disk access | **UKI** (signed initramfs+cmdline) + TPM-measured boot |
| 4 | **Rollback** to an old signed-but-vulnerable shim/GRUB/kernel (BootHole) | the old binary still trusted | `dbx` + **SBAT** generation revocation |
| 5 | **Reuse a "forgotten" vendor shim** signed by the MS CA | any such shim is trusted | SBAT revocation; monitor signed-shim inventory |
| 6 | **Pre-verification firmware exploit** (LogoFAIL image parser) | malicious logo/update | firmware updates; signed firmware; Boot Guard |
| 7 | **Sign malicious `db`/`dbx`** with a leaked Platform Key (PKfail) | affected hardware/test PK | replace the test PK with a real one; firmware update |
| 8 | **Load an unsigned/rogue kernel module** | `sig_enforce` off, or a leaked signing key | lockdown + `sig_enforce`; key in HSM; MOKX revocation |
| 9 | **Lockdown bypass** via kexec, hibernate resume, `/dev/mem`, some BPF | integrity lockdown but a gap left open | confidentiality lockdown; signed kexec; disable hibernate |
| 10 | **Enrol an attacker key via MOK** | automated/unattended enrolment, MOK password known | require physical-presence enrolment; protect the MOK password |
| 11 | **DMA / cold-boot** to read keys or inject code | DMA port, no IOMMU | IOMMU/DMA protection; memory encryption; disable unused ports |
| 12 | **Evil-maid on measured boot** (relock to attacker state) | offline access + weak PCR policy | seal to PCR 7 + 11 + 14; remote attestation |

## 15.4 The complete hardening checklist — everything to secure

Organized by layer, strongest-leverage items first within each.

**A. Firmware (the root of trust).**

- [ ] Set a **BIOS/firmware administrator password**; lock firmware setup.
- [ ] **Disable CSM/legacy boot** (no unverified fallback path).
- [ ] **Disable unused boot sources**: network/PXE/HTTP boot, USB boot (or require the password), option-ROM execution you do not need.
- [ ] Keep **firmware updated** (`fwupdmgr`); enable **Boot Guard / AMD PSB** verified-firmware where available.
- [ ] Enable **SPI-flash write protection** (BIOS region) so a compromised OS cannot reflash.
- [ ] Verify the **Platform Key is a production key** — not an AMI `DO NOT TRUST`/`DO NOT SHIP` test key (PKfail).
- [ ] Enable **IOMMU / DMA protection** (Thunderbolt security level, kernel DMA protection).

**B. Secure Boot key hierarchy.**

- [ ] Own `PK`/`KEK`/`db` (custom keys via `sbctl`) **or** deliberately keep Microsoft's — and back up the originals (`efi-readvar`).
- [ ] Keep **both the 2011 and 2023 Microsoft CAs** if you rely on vendor option ROMs / shim (the 2011 CAs are being retired).
- [ ] Apply **`dbx` and SBAT** revocations and keep them current; budget for limited `dbx` storage.
- [ ] In MOK, enrol **CAs, not bare leaves** (so rotation does not need re-enrolment, §11.7); set a **MOK password**.
- [ ] Use a **separate key per purpose and per rotation** (never reuse the `db` key to sign modules).

**C. shim and bootloader.**

- [ ] Run a **patched shim** (≥ 15.8 for CVE-2023-40547) and keep **SBAT level current**; inventory any other MS-signed shims that could be reused.
- [ ] Set a **GRUB password** for editing entries and the GRUB shell; **sign `grub.cfg`** where the distro supports it.
- [ ] Prefer **systemd-boot + UKIs** to shrink the attack surface (no scriptable config in the boot path).

**D. Kernel.**

- [ ] Turn on **lockdown** (`lockdown=confidentiality` for the strongest mode; `integrity` at minimum). Secure Boot auto-enables it on most distros.
- [ ] Enforce module signatures: **`module.sig_enforce=1`** / `CONFIG_MODULE_SIG_FORCE`.
- [ ] Require **signed kexec** (`kexec_file_load` only; block `kexec_load`).
- [ ] **Disable hibernation** (or sign/encrypt the resume image) — the resume path loads a full memory image and has been a lockdown bypass.
- [ ] Consider **IMA/EVM appraisal** for runtime file integrity beyond modules.
- [ ] Keep the kernel current (lockdown bypasses are patched over time).

**E. initramfs, command line and disk (the biggest gap).**

- [ ] Ship a **Unified Kernel Image (UKI)** so the **initramfs and kernel command line are signed** — without this, Secure Boot does not cover an evil-maid initramfs edit.
- [ ] Bind **LUKS unlock to the TPM** with a **PCR policy** (`systemd-cryptenroll --tpm2-pcrs=7+11+14`), so tampering changes the PCRs and the disk will not auto-unlock.
- [ ] Add **anti-rollback** (SBAT, and a TPM counter if your stack supports it).

**F. Module signing keys (ref. §11.6–11.7).**

- [ ] Keep the **private key in an HSM/PKCS#11 token**, or use **air-gapped detached signing**; never a plaintext fleet key on a build host.
- [ ] Plan **rotation** (leaf per year) and **revocation** (MOKX / blacklist hash — remember the kernel ignores expiry/CRL for modules).

**G. Operations, monitoring and supply chain.**

- [ ] Restrict **physical access**; enable **chassis intrusion** detection.
- [ ] Gate **MOK enrolment** on physical presence; audit who can enrol.
- [ ] **Monitor**: kernel taints (`E`/`O`), unexpected `mokutil --list-new`, `dmesg` signature rejections, and **PCR drift**; wire these to the SIEM.
- [ ] Use **remote attestation** (TPM quotes over PCR 0–7, 11, 14) to prove a fleet booted the expected chain.
- [ ] Vet **third-party/DKMS driver keys**: each enrolled key is a trust decision; prefer vendor modules signed under your PKI.

## 15.5 Priorities: the highest-value controls

If only a few things can be done, do these — they close the widest gaps for the least effort:

1. **Ship UKIs + TPM-sealed LUKS (PCR 7+11+14).** Closes the single largest hole (unsigned initramfs / evil-maid) and ties integrity to the hardware.
2. **BIOS password + GRUB password + disable CSM.** Stops the trivial local bypasses (disable SB, `init=/bin/sh`).
3. **lockdown=confidentiality + `sig_enforce` + no unsigned kexec/hibernate.** Makes "signed" actually mean enforced.
4. **Patch firmware/shim and apply `dbx`/SBAT.** Neutralizes BootHole/shim-class rollback and known bypasses.
5. **Verify the PK is not a test key (PKfail); move the module key into an HSM/token.** Protects the roots of each trust domain.

Secure Boot alone proves only that *signed* code booted; it says nothing about the initramfs, the running configuration, or physical tampering. Paired with **measured boot, disk encryption and attestation**, it becomes a real integrity guarantee — which is the whole point of this chapter's PKI, storage and enforcement work.


# 16. Glossary and Sources

| Term | Definition |
|---|---|
| akmod / kmod | RPM package containing an SRPM rebuilt on the host (`akmod-*`) / binary module package for one kernel or one kABI (`kmod-*`). |
| Authenticode | PKCS#7 signature of a PE/COFF executable (shim, GRUB, vmlinuz, UKI), verified by the firmware and shim. |
| DKMS | *Dynamic Kernel Module Support*: rebuilds and signs out-of-tree modules on the host for every new kernel. |
| Flavor | Kernel variant of the same version (`default`, `rt`, `azure`, `64kb`), each with its own KMP. |
| HSM / PKCS#11 | Hardware security module and its standard interface; `sign-file` uses it through a `pkcs11:` URI. |
| kABI | Subset of symbols whose CRC the vendor guarantees for a major release (RHEL) or a Service Pack (SLES). |
| Keyrings | `.builtin_trusted_keys`, `.secondary_trusted_keys`, `.machine`, `.platform`, `.blacklist`: keys the kernel uses to verify modules and kexec. |
| KMP | SUSE *Kernel Module Package*, built in OBS per flavor, signed with the project key. |
| kmodtool | Spec file generator for `kmod-*` / `akmod-*` packages (RPM Fusion). |
| Lockdown | LSM that, under Secure Boot, notably forbids unsigned modules; `integrity` and `confidentiality` modes. |
| MOK | *Machine Owner Key*: key added to shim with `mokutil --import`, confirmed at reboot in MokManager, visible to the kernel in `.machine`. |
| module-assistant | Legacy Debian tool that builds `*-modules` packages from `*-source` packages. |
| modversions | Per-symbol CRC mechanism (`__versions`, `Module.symvers`) that replaces the strict release comparison. |
| PK / KEK / db / dbx | Secure Boot key hierarchy: Platform Key, Key Exchange Keys, allowed signatures, revocations. |
| sign-file / kmodsign | Tools that append to a `.ko` the CMS signature, `struct module_signature`, and `~Module signature appended~`. |
| Symbol CRC | CRC-32 hash of the type of an exported symbol (genksyms), compared at load time when `CONFIG_MODVERSIONS=y`. |
| Taint `O` / `E` | Bits 12 and 13 of `/proc/sys/kernel/tainted`: out-of-tree module / unsigned module or module with an unknown key. |
| UKI | *Unified Kernel Image*: kernel, initramfs, and command line in a single signed PE. |
| vermagic | Version and ABI options string of a module, compared with the kernel's. |
| weak-modules | RHEL tool (and `weak-modules2` on SUSE) that reuses a kABI-compatible module for a new kernel through `weak-updates/`. |

Sources (consulted in their reference version, without online retrieval for this document):

- Kernel documentation: `admin-guide/module-signing.rst`, `kbuild/modules.rst`, `security/keys/`, `admin-guide/LSM` (lockdown); sources `scripts/sign-file.c`, `kernel/module/signing.c`, `kernel/module/version.c`, `scripts/genksyms/`
- DKMS: `dkms-project/dkms` repository, `dkms(8)` man page
- akmods, kmodtool: RPM Fusion, `akmods` and `kmodtool` packages (Fedora)
- RHEL: "Managing, monitoring and updating the kernel" documentation (module signing, kABI, kmods), `weak-modules`, `ksc`
- SUSE: "Kernel Module Packages Manual", `pesign-obs-integration`, SolidDriver program
- Debian: `module-assistant(8)`, Debian Wiki SecureBoot; Ubuntu: `shim-signed`, `ubuntu-drivers`
- UEFI Specification § 32 (Secure Boot), shim (`rhboot/shim`: MOK, SBAT), efitools, sbsigntools, sbctl
- Companion document: *Linux Kernel Live Patching (Livepatch)*, sections 13 to 15
