#ifndef SUD_POSTURE_H
#define SUD_POSTURE_H

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <unistd.h>

#include "sud_attest_ipc.h"
#include "../src/sud_trampoline_abi.h"

#ifndef PR_SET_SYSCALL_USER_DISPATCH
#define PR_SET_SYSCALL_USER_DISPATCH 59
#endif
#ifndef PR_SYS_DISPATCH_OFF
#define PR_SYS_DISPATCH_OFF 0
#endif
#ifndef PR_SYS_DISPATCH_EXCLUSIVE_ON
#define PR_SYS_DISPATCH_EXCLUSIVE_ON 1
#endif

enum sud_check_level {
    SUD_CHECK_PASS = 0,
    SUD_CHECK_WARN = 1,
    SUD_CHECK_FAIL = 2,
};

enum sud_distro_kind {
    SUD_DISTRO_UNKNOWN = 0,
    SUD_DISTRO_FEDORA_WORKSTATION,
    SUD_DISTRO_FEDORA_ATOMIC,
    SUD_DISTRO_BAZZITE,
    SUD_DISTRO_STEAMOS,
    SUD_DISTRO_UBUNTU_DEBIAN,
    SUD_DISTRO_CACHYOS_ARCH,
};

struct sud_check_result {
    const char          *id;
    const char          *name;
    enum sud_check_level level;
    uint32_t             posture_bit;
    char                 detail[192];
    char                 remediation[256];
};

#define SUD_POSTURE_BASELINE_COUNT 8
#define SUD_POSTURE_ADVISORY_COUNT 3

struct sud_posture_report {
    enum sud_distro_kind    distro_kind;
    bool                    is_immutable;
    char                    distro_name[96];
    uint32_t                posture_mask;
    struct sud_check_result checks[SUD_POSTURE_BASELINE_COUNT];
    struct sud_check_result advisory[SUD_POSTURE_ADVISORY_COUNT];
};

static inline ssize_t sud_read_small_file(const char *path, char *buf, size_t cap)
{
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        return -1;
    }
    ssize_t n = read(fd, buf, cap > 0 ? cap - 1 : 0);
    close(fd);
    if (n < 0) {
        return -1;
    }
    buf[n] = '\0';
    while (n > 0 && (buf[n - 1] == '\n' || buf[n - 1] == '\r')) {
        buf[--n] = '\0';
    }
    return n;
}

static inline bool sud_path_exists(const char *path)
{
    struct stat st;
    return stat(path, &st) == 0;
}

static inline bool sud_dir_has_entries(const char *path)
{
    DIR *d = opendir(path);
    if (!d) {
        return false;
    }
    struct dirent *de;
    bool found = false;
    while ((de = readdir(d)) != NULL) {
        if (strcmp(de->d_name, ".") != 0 && strcmp(de->d_name, "..") != 0) {
            found = true;
            break;
        }
    }
    closedir(d);
    return found;
}

static inline bool sud_find_efivar(const char *prefix, uint8_t *out, size_t cap, ssize_t *out_len)
{
    const char *dir = "/sys/firmware/efi/efivars";
    DIR *d = opendir(dir);
    if (!d) {
        return false;
    }
    size_t plen = strlen(prefix);
    struct dirent *de;
    bool ok = false;
    while ((de = readdir(d)) != NULL) {
        if (strncmp(de->d_name, prefix, plen) == 0) {
            char path[512];
            snprintf(path, sizeof(path), "%s/%s", dir, de->d_name);
            int fd = open(path, O_RDONLY | O_CLOEXEC);
            if (fd >= 0) {
                ssize_t n = read(fd, out, cap);
                close(fd);
                if (n > 0) {
                    if (out_len) {
                        *out_len = n;
                    }
                    ok = true;
                }
            }
            break;
        }
    }
    closedir(d);
    return ok;
}

static inline void sud_detect_distro(struct sud_posture_report *rep)
{
    char buf[4096];
    rep->distro_kind = SUD_DISTRO_UNKNOWN;
    rep->is_immutable = sud_path_exists("/run/ostree-booted") || sud_path_exists("/run/bootc");
    snprintf(rep->distro_name, sizeof(rep->distro_name), "Linux (unknown)");

    if (sud_read_small_file("/etc/os-release", buf, sizeof(buf)) <= 0) {
        return;
    }

    char id[64] = {0};
    char pretty[96] = {0};
    char variant_id[64] = {0};

    char *saveptr = NULL;
    for (char *line = strtok_r(buf, "\n", &saveptr); line; line = strtok_r(NULL, "\n", &saveptr)) {
        const char *val = NULL;
        char *dst = NULL;
        size_t dst_sz = 0;
        if (strncmp(line, "ID=", 3) == 0) {
            val = line + 3; dst = id; dst_sz = sizeof(id);
        } else if (strncmp(line, "PRETTY_NAME=", 12) == 0) {
            val = line + 12; dst = pretty; dst_sz = sizeof(pretty);
        } else if (strncmp(line, "VARIANT_ID=", 11) == 0) {
            val = line + 11; dst = variant_id; dst_sz = sizeof(variant_id);
        }
        if (val && dst) {
            if (*val == '"') {
                val++;
            }
            size_t len = strlen(val);
            while (len > 0 && (val[len - 1] == '"' || val[len - 1] == '\r')) {
                len--;
            }
            if (len >= dst_sz) {
                len = dst_sz - 1;
            }
            memcpy(dst, val, len);
            dst[len] = '\0';
        }
    }

    if (pretty[0]) {
        snprintf(rep->distro_name, sizeof(rep->distro_name), "%s", pretty);
    } else if (id[0]) {
        snprintf(rep->distro_name, sizeof(rep->distro_name), "%s", id);
    }

    if (strcmp(id, "bazzite") == 0) {
        rep->distro_kind = SUD_DISTRO_BAZZITE;
        rep->is_immutable = true;
    } else if (strcmp(id, "steamos") == 0) {
        rep->distro_kind = SUD_DISTRO_STEAMOS;
        rep->is_immutable = true;
    } else if (strcmp(id, "fedora") == 0) {
        if (rep->is_immutable ||
            strcmp(variant_id, "silverblue") == 0 ||
            strcmp(variant_id, "kinoite") == 0 ||
            strcmp(variant_id, "sway-atomic") == 0) {
            rep->distro_kind = SUD_DISTRO_FEDORA_ATOMIC;
            rep->is_immutable = true;
        } else {
            rep->distro_kind = SUD_DISTRO_FEDORA_WORKSTATION;
        }
    } else if (strcmp(id, "ubuntu") == 0 || strcmp(id, "debian") == 0 ||
               strcmp(id, "pop") == 0 || strcmp(id, "linuxmint") == 0) {
        rep->distro_kind = SUD_DISTRO_UBUNTU_DEBIAN;
    } else if (strcmp(id, "cachyos") == 0 || strcmp(id, "arch") == 0 ||
               strcmp(id, "endeavouros") == 0) {
        rep->distro_kind = SUD_DISTRO_CACHYOS_ARCH;
    }
}

static inline void sud_format_karg_hint(const struct sud_posture_report *rep,
                                        const char *karg, char *out, size_t cap)
{
    switch (rep->distro_kind) {
    case SUD_DISTRO_FEDORA_WORKSTATION:
        snprintf(out, cap, "sudo grubby --update-kernel=ALL --args=\"%s\" && sudo reboot", karg);
        break;
    case SUD_DISTRO_FEDORA_ATOMIC:
    case SUD_DISTRO_BAZZITE:
        snprintf(out, cap, "sudo rpm-ostree kargs --append-if-missing=\"%s\" && systemctl reboot", karg);
        break;
    case SUD_DISTRO_STEAMOS:
        snprintf(out, cap, "Add \"%s\" to /etc/default/grub (SteamOS read-only root requires steamos-readonly disable) and run update-grub", karg);
        break;
    case SUD_DISTRO_UBUNTU_DEBIAN:
        snprintf(out, cap, "Add \"%s\" to GRUB_CMDLINE_LINUX_DEFAULT in /etc/default/grub, then run: sudo update-grub && sudo reboot", karg);
        break;
    case SUD_DISTRO_CACHYOS_ARCH:
        snprintf(out, cap, "Add \"%s\" to /etc/kernel/cmdline (or /etc/default/grub) and regenerate boot entries (sudo sdboot-manage gen)", karg);
        break;
    default:
        snprintf(out, cap, "Add kernel parameter \"%s\" to bootloader configuration and reboot", karg);
        break;
    }
}

static inline void sud_dummy_trampoline(void) {}

static inline void sud_collect_posture(struct sud_posture_report *rep)
{
    memset(rep, 0, sizeof(*rep));
    sud_detect_distro(rep);

    /* 1. UEFI Secure Boot + enrolled distro CA keys */
    {
        struct sud_check_result *c = &rep->checks[0];
        c->id = "secure_boot";
        c->name = "UEFI Secure Boot & DB Keys";
        c->posture_bit = SUD_POSTURE_SECURE_BOOT;
        uint8_t sb[16] = {0};
        uint8_t db[64] = {0};
        ssize_t sb_len = 0, db_len = 0;
        bool has_sb = sud_find_efivar("SecureBoot-", sb, sizeof(sb), &sb_len);
        bool has_db = sud_find_efivar("db-", db, sizeof(db), &db_len);
        if (has_sb && sb_len >= 5 && sb[sb_len - 1] == 1) {
            if (has_db && db_len > 4) {
                c->level = SUD_CHECK_PASS;
                rep->posture_mask |= c->posture_bit;
                snprintf(c->detail, sizeof(c->detail), "Secure Boot enabled (db variable enrolled)");
            } else {
                c->level = SUD_CHECK_WARN;
                snprintf(c->detail, sizeof(c->detail), "Secure Boot enabled, but UEFI db variable not readable");
                snprintf(c->remediation, sizeof(c->remediation), "Verify EFI variable access or enroll distro CA keys in UEFI firmware");
            }
        } else if (!sud_path_exists("/sys/firmware/efi")) {
            c->level = SUD_CHECK_FAIL;
            snprintf(c->detail, sizeof(c->detail), "System not booted in UEFI mode (/sys/firmware/efi absent)");
            snprintf(c->remediation, sizeof(c->remediation), "Enable UEFI boot and Secure Boot in firmware settings");
        } else {
            c->level = SUD_CHECK_FAIL;
            snprintf(c->detail, sizeof(c->detail), "UEFI Secure Boot disabled or Setup Mode active");
            snprintf(c->remediation, sizeof(c->remediation), "Enable Secure Boot in UEFI firmware and enroll distro signing keys (mokutil --sb-state)");
        }
    }

    /* 2. TPM 2.0 device + TCG binary event log */
    {
        struct sud_check_result *c = &rep->checks[1];
        c->id = "tpm2";
        c->name = "TPM 2.0 & TCG Event Log";
        c->posture_bit = SUD_POSTURE_TPM2;
        char ver[32] = {0};
        bool has_dev = sud_path_exists("/dev/tpmrm0");
        bool is_v2 = (sud_read_small_file("/sys/class/tpm/tpm0/tpm_version_major", ver, sizeof(ver)) > 0 &&
                      strcmp(ver, "2") == 0);
        bool has_log = sud_path_exists("/sys/kernel/security/tpm0/binary_bios_measurements");
        if (has_dev && is_v2 && has_log) {
            c->level = SUD_CHECK_PASS;
            rep->posture_mask |= c->posture_bit;
            snprintf(c->detail, sizeof(c->detail), "/dev/tpmrm0 active (TPM 2.0) + TCG binary event log present");
        } else if (has_dev && is_v2) {
            c->level = SUD_CHECK_WARN;
            snprintf(c->detail, sizeof(c->detail), "/dev/tpmrm0 active (TPM 2.0), but binary_bios_measurements not visible");
            snprintf(c->remediation, sizeof(c->remediation), "Ensure securityfs is mounted at /sys/kernel/security and check root permissions");
        } else {
            c->level = SUD_CHECK_FAIL;
            snprintf(c->detail, sizeof(c->detail), "TPM 2.0 device (/dev/tpmrm0) not detected");
            snprintf(c->remediation, sizeof(c->remediation), "Enable fTPM/dTPM 2.0 in UEFI firmware (or attach swtpm in VM testing)");
        }
    }

    /* 3. Kernel Lockdown mode */
    {
        struct sud_check_result *c = &rep->checks[2];
        c->id = "lockdown";
        c->name = "Kernel Lockdown Mode";
        c->posture_bit = SUD_POSTURE_LOCKDOWN;
        char buf[128] = {0};
        if (sud_read_small_file("/sys/kernel/security/lockdown", buf, sizeof(buf)) > 0) {
            if (strstr(buf, "[integrity]") || strstr(buf, "[confidentiality]")) {
                c->level = SUD_CHECK_PASS;
                rep->posture_mask |= c->posture_bit;
                snprintf(c->detail, sizeof(c->detail), "Active: %s", buf);
            } else {
                c->level = SUD_CHECK_FAIL;
                snprintf(c->detail, sizeof(c->detail), "Lockdown not enforced (%s)", buf);
                sud_format_karg_hint(rep, "lockdown=integrity", c->remediation, sizeof(c->remediation));
            }
        } else {
            c->level = SUD_CHECK_FAIL;
            snprintf(c->detail, sizeof(c->detail), "/sys/kernel/security/lockdown unavailable");
            sud_format_karg_hint(rep, "lockdown=integrity", c->remediation, sizeof(c->remediation));
        }
    }

    /* 4. Active LSM stack (bpf + lockdown) */
    {
        struct sud_check_result *c = &rep->checks[3];
        c->id = "lsm_bpf";
        c->name = "Active LSM Stack (bpf + lockdown)";
        c->posture_bit = SUD_POSTURE_LSM_BPF;
        char buf[256] = {0};
        if (sud_read_small_file("/sys/kernel/security/lsm", buf, sizeof(buf)) > 0) {
            bool has_bpf = false, has_lockdown = false;
            char copy[256];
            snprintf(copy, sizeof(copy), "%s", buf);
            char *sp = NULL;
            for (char *tok = strtok_r(copy, ",", &sp); tok; tok = strtok_r(NULL, ",", &sp)) {
                if (strcmp(tok, "bpf") == 0) {
                    has_bpf = true;
                } else if (strcmp(tok, "lockdown") == 0) {
                    has_lockdown = true;
                }
            }
            if (has_bpf && has_lockdown) {
                c->level = SUD_CHECK_PASS;
                rep->posture_mask |= c->posture_bit;
                snprintf(c->detail, sizeof(c->detail), "Active LSMs: %s", buf);
            } else {
                c->level = SUD_CHECK_FAIL;
                snprintf(c->detail, sizeof(c->detail), "Missing %s in LSM stack (%s)",
                         (!has_bpf && !has_lockdown) ? "bpf and lockdown" :
                         (!has_bpf ? "bpf" : "lockdown"), buf);
                sud_format_karg_hint(rep, "lsm=landlock,lockdown,yama,integrity,selinux,bpf",
                                     c->remediation, sizeof(c->remediation));
            }
        } else {
            c->level = SUD_CHECK_FAIL;
            snprintf(c->detail, sizeof(c->detail), "/sys/kernel/security/lsm unavailable");
            sud_format_karg_hint(rep, "lsm=lockdown,bpf", c->remediation, sizeof(c->remediation));
        }
    }

    /* 5. Kernel module signature enforcement */
    {
        struct sud_check_result *c = &rep->checks[4];
        c->id = "sig_enforce";
        c->name = "Kernel Module Signature Enforcement";
        c->posture_bit = SUD_POSTURE_SIG_ENFORCE;
        char buf[32] = {0};
        if (sud_read_small_file("/sys/module/module/parameters/sig_enforce", buf, sizeof(buf)) > 0) {
            if (buf[0] == 'Y' || buf[0] == '1') {
                c->level = SUD_CHECK_PASS;
                rep->posture_mask |= c->posture_bit;
                snprintf(c->detail, sizeof(c->detail), "module.sig_enforce=%s", buf);
            } else {
                c->level = SUD_CHECK_FAIL;
                snprintf(c->detail, sizeof(c->detail), "module.sig_enforce=%s (unsigned modules allowed)", buf);
                sud_format_karg_hint(rep, "module.sig_enforce=1", c->remediation, sizeof(c->remediation));
            }
        } else {
            c->level = SUD_CHECK_WARN;
            snprintf(c->detail, sizeof(c->detail), "sig_enforce parameter absent (non-modular kernel or CONFIG_MODULE_SIG=n)");
            sud_format_karg_hint(rep, "module.sig_enforce=1", c->remediation, sizeof(c->remediation));
        }
    }

    /* 6. Disabled kexec */
    {
        struct sud_check_result *c = &rep->checks[5];
        c->id = "kexec_disabled";
        c->name = "kexec Disabled";
        c->posture_bit = SUD_POSTURE_NO_KEXEC;
        char buf[32] = {0};
        if (sud_read_small_file("/proc/sys/kernel/kexec_load_disabled", buf, sizeof(buf)) > 0) {
            if (strcmp(buf, "1") == 0) {
                c->level = SUD_CHECK_PASS;
                rep->posture_mask |= c->posture_bit;
                snprintf(c->detail, sizeof(c->detail), "kernel.kexec_load_disabled=1");
            } else {
                c->level = SUD_CHECK_FAIL;
                snprintf(c->detail, sizeof(c->detail), "kernel.kexec_load_disabled=%s", buf);
                snprintf(c->remediation, sizeof(c->remediation),
                         "echo 'kernel.kexec_load_disabled = 1' | sudo tee /etc/sysctl.d/99-sud-attest.conf && sudo sysctl --system");
            }
        } else {
            c->level = SUD_CHECK_PASS;
            rep->posture_mask |= c->posture_bit;
            snprintf(c->detail, sizeof(c->detail), "CONFIG_KEXEC not enabled (kexec_load_disabled sysctl absent)");
        }
    }

    /* 7. Active IOMMU with DMA passthrough disabled */
    {
        struct sud_check_result *c = &rep->checks[6];
        c->id = "iommu_strict";
        c->name = "IOMMU Active (DMA Passthrough Disabled)";
        c->posture_bit = SUD_POSTURE_IOMMU_STRICT;
        bool has_iommu = sud_dir_has_entries("/sys/class/iommu");
        char cmdline[2048] = {0};
        sud_read_small_file("/proc/cmdline", cmdline, sizeof(cmdline));
        bool pt_enabled = (strstr(cmdline, "iommu.passthrough=1") != NULL ||
                           strstr(cmdline, "iommu=pt") != NULL);
        bool pt_explicit_off = (strstr(cmdline, "iommu.passthrough=0") != NULL);
        if (has_iommu && !pt_enabled) {
            c->level = SUD_CHECK_PASS;
            rep->posture_mask |= c->posture_bit;
            snprintf(c->detail, sizeof(c->detail), "IOMMU groups present (%s)",
                     pt_explicit_off ? "iommu.passthrough=0" : "passthrough not enabled");
        } else if (has_iommu && pt_enabled) {
            c->level = SUD_CHECK_FAIL;
            snprintf(c->detail, sizeof(c->detail), "IOMMU present, but DMA passthrough enabled in /proc/cmdline");
            sud_format_karg_hint(rep, "iommu.passthrough=0", c->remediation, sizeof(c->remediation));
        } else {
            c->level = SUD_CHECK_FAIL;
            snprintf(c->detail, sizeof(c->detail), "/sys/class/iommu is empty (VT-d / AMD-Vi disabled or virtualized)");
            sud_format_karg_hint(rep, "intel_iommu=on amd_iommu=on iommu.passthrough=0",
                                 c->remediation, sizeof(c->remediation));
        }
    }

    /* 8. Stage 2 SUD kernel support check (PR_SYS_DISPATCH_TRAMPOLINE_ON vs Stage 1) */
    {
        struct sud_check_result *c = &rep->checks[7];
        c->id = "sud_stage2";
        c->name = "Syscall User Dispatch (Stage 2 Trampoline)";
        c->posture_bit = SUD_POSTURE_SUD_STAGE2;
        volatile char sel = 0;
        struct sud_trampoline_tls cfg;
        memset(&cfg, 0, sizeof(cfg));
        cfg.flags = PR_SYS_DISPATCH_EXCLUSIVE_ON;
        cfg.selector_ptr = &sel;
        cfg.trampoline_rip = (uint64_t)(uintptr_t)&sud_dummy_trampoline;

        if (prctl(PR_SET_SYSCALL_USER_DISPATCH, PR_SYS_DISPATCH_TRAMPOLINE_ON,
                  0UL, 0UL, (unsigned long)(uintptr_t)&cfg) == 0) {
            prctl(PR_SET_SYSCALL_USER_DISPATCH, PR_SYS_DISPATCH_OFF, 0UL, 0UL, 0UL);
            c->level = SUD_CHECK_PASS;
            rep->posture_mask |= c->posture_bit;
            snprintf(c->detail, sizeof(c->detail), "PR_SYS_DISPATCH_TRAMPOLINE_ON (Stage 2 SYSRETQ) supported");
        } else if (prctl(PR_SET_SYSCALL_USER_DISPATCH, PR_SYS_DISPATCH_EXCLUSIVE_ON,
                         0UL, 0UL, (unsigned long)(uintptr_t)&sel) == 0) {
            prctl(PR_SET_SYSCALL_USER_DISPATCH, PR_SYS_DISPATCH_OFF, 0UL, 0UL, 0UL);
            c->level = SUD_CHECK_WARN;
            snprintf(c->detail, sizeof(c->detail),
                     "Stage 1 SIGSYS SUD supported (Stage 2 PR_SYS_DISPATCH_TRAMPOLINE_ON not present)");
            snprintf(c->remediation, sizeof(c->remediation),
                     "libsud_fastret works in Stage 1 mode today; apply kernel/0001..0003 RFC v4 patches for Stage 2");
        } else {
            c->level = SUD_CHECK_FAIL;
            snprintf(c->detail, sizeof(c->detail), "CONFIG_SYSCALL_USER_DISPATCH unavailable (errno=%d)", errno);
            snprintf(c->remediation, sizeof(c->remediation), "Boot Linux 5.11+ with CONFIG_SYSCALL_USER_DISPATCH=y");
        }
    }

    /* Advisory 1: kernel.perf_event_paranoid >= 2 (blocks unprivileged perf side-channels) */
    {
        struct sud_check_result *c = &rep->advisory[0];
        c->id = "perf_event_paranoid";
        c->name = "Perf Event Side-Channel Hardening";
        c->posture_bit = SUD_POSTURE_PERF_HARDENED;
        char buf[32] = {0};
        if (sud_read_small_file("/proc/sys/kernel/perf_event_paranoid", buf, sizeof(buf)) > 0) {
            int val = atoi(buf);
            if (val >= 2) {
                c->level = SUD_CHECK_PASS;
                rep->posture_mask |= c->posture_bit;
                snprintf(c->detail, sizeof(c->detail), "kernel.perf_event_paranoid=%d (>= 2)", val);
            } else {
                c->level = SUD_CHECK_WARN;
                snprintf(c->detail, sizeof(c->detail),
                         "kernel.perf_event_paranoid=%d (unprivileged perf profiling allowed)", val);
                snprintf(c->remediation, sizeof(c->remediation),
                         "echo 'kernel.perf_event_paranoid = 2' | sudo tee -a /etc/sysctl.d/99-sud-attest.conf && sudo sysctl --system");
            }
        } else {
            c->level = SUD_CHECK_WARN;
            snprintf(c->detail, sizeof(c->detail), "kernel.perf_event_paranoid sysctl unavailable");
        }
    }

    /* Advisory 2: kernel.yama.ptrace_scope >= 1 (restricts cross-process ptrace/process_vm_readv) */
    {
        struct sud_check_result *c = &rep->advisory[1];
        c->id = "yama_ptrace_scope";
        c->name = "Yama Ptrace Scope";
        c->posture_bit = SUD_POSTURE_YAMA_PTRACE;
        char buf[32] = {0};
        if (sud_read_small_file("/proc/sys/kernel/yama/ptrace_scope", buf, sizeof(buf)) > 0) {
            int val = atoi(buf);
            if (val >= 1) {
                c->level = SUD_CHECK_PASS;
                rep->posture_mask |= c->posture_bit;
                snprintf(c->detail, sizeof(c->detail), "kernel.yama.ptrace_scope=%d (>= 1)", val);
            } else {
                c->level = SUD_CHECK_WARN;
                snprintf(c->detail, sizeof(c->detail),
                         "kernel.yama.ptrace_scope=0 (classic unrestricted same-UID ptrace)");
                snprintf(c->remediation, sizeof(c->remediation),
                         "echo 'kernel.yama.ptrace_scope = 1' | sudo tee -a /etc/sysctl.d/99-sud-attest.conf && sudo sysctl --system");
            }
        } else {
            c->level = SUD_CHECK_WARN;
            snprintf(c->detail, sizeof(c->detail), "Yama LSM not active (/proc/sys/kernel/yama/ptrace_scope absent)");
            sud_format_karg_hint(rep, "lsm=landlock,lockdown,yama,integrity,selinux,bpf",
                                 c->remediation, sizeof(c->remediation));
        }
    }

    /* Advisory 3: kernel.unprivileged_bpf_disabled >= 1 */
    {
        struct sud_check_result *c = &rep->advisory[2];
        c->id = "unprivileged_bpf_disabled";
        c->name = "Unprivileged BPF Disabled";
        c->posture_bit = SUD_POSTURE_UNPRIV_BPF_OFF;
        char buf[32] = {0};
        if (sud_read_small_file("/proc/sys/kernel/unprivileged_bpf_disabled", buf, sizeof(buf)) > 0) {
            int val = atoi(buf);
            if (val >= 1) {
                c->level = SUD_CHECK_PASS;
                rep->posture_mask |= c->posture_bit;
                snprintf(c->detail, sizeof(c->detail), "kernel.unprivileged_bpf_disabled=%d (>= 1)", val);
            } else {
                c->level = SUD_CHECK_WARN;
                snprintf(c->detail, sizeof(c->detail),
                         "kernel.unprivileged_bpf_disabled=0 (unprivileged BPF enabled)");
                snprintf(c->remediation, sizeof(c->remediation),
                         "echo 'kernel.unprivileged_bpf_disabled = 1' | sudo tee -a /etc/sysctl.d/99-sud-attest.conf && sudo sysctl --system");
            }
        } else {
            c->level = SUD_CHECK_WARN;
            snprintf(c->detail, sizeof(c->detail), "kernel.unprivileged_bpf_disabled sysctl unavailable");
        }
    }
}

#endif /* SUD_POSTURE_H */
