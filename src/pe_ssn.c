/* src/pe_ssn.c */
#define _GNU_SOURCE
#include "pe_ssn.h"

#include <fcntl.h>
#include <string.h>
#include <unistd.h>

struct sud_ssn_table g_ssn_table = {
    .nt_query_performance_counter = DEFAULT_SSN_NtQueryPerformanceCounter,
    .nt_delay_execution           = DEFAULT_SSN_NtDelayExecution,
    .nt_yield_execution           = DEFAULT_SSN_NtYieldExecution,
    .nt_query_system_time         = DEFAULT_SSN_NtQuerySystemTime,
    .nt_query_information_process = DEFAULT_SSN_NtQueryInformationProcess,
    .discovered_from_pe           = false,
};

/* 0 = uninitialized, 1 = scanning, 2 = initialized */
volatile int g_ssn_init_state = 0;

static inline uint16_t rd_u16(const uint8_t *p)
{
    uint16_t v;
    memcpy(&v, p, sizeof(v));
    return v;
}

static inline uint32_t rd_u32(const uint8_t *p)
{
    uint32_t v;
    memcpy(&v, p, sizeof(v));
    return v;
}

static inline char ascii_lower(char c)
{
    return (c >= 'A' && c <= 'Z') ? (char)(c + ('a' - 'A')) : c;
}

static bool path_ends_with_ntdll(const char *s, size_t len)
{
    static const char suffix[] = "ntdll.dll";
    const size_t slen = sizeof(suffix) - 1;
    if (len < slen) {
        return false;
    }
    if (len > slen) {
        char prev = s[len - slen - 1];
        if (prev != '/' && prev != '\\') {
            return false;
        }
    }
    for (size_t i = 0; i < slen; i++) {
        if (ascii_lower(s[len - slen + i]) != suffix[i]) {
            return false;
        }
    }
    return true;
}

/*
 * Extract Win64/Wine syscall number from an exported Nt* stub:
 *   4C 8B D1       mov r10, rcx
 *   B8 XX XX 00 00 mov eax, <ssn>
 *   ...
 *   0F 05          syscall
 */
static bool extract_stub_ssn(const uint8_t *stub, size_t avail, uint32_t *out_ssn)
{
    if (avail < 8) {
        return false;
    }

    /* Fast path: exact canonical `mov r10, rcx; mov eax, imm32` */
    if ((stub[0] == 0x4c && stub[1] == 0x8b && stub[2] == 0xd1 && stub[3] == 0xb8) ||
        (stub[0] == 0x49 && stub[1] == 0x89 && stub[2] == 0xca && stub[3] == 0xb8)) {
        uint32_t ssn = rd_u32(stub + 4);
        if (ssn < 0x1000U) {
            *out_ssn = ssn;
            return true;
        }
    }

    /* Secondary scan: tolerate minor prologue variants before `mov eax, imm32` + `syscall` */
    size_t limit = (avail > 24) ? 24 : avail;
    for (size_t i = 0; i + 7 <= limit; i++) {
        if (stub[i] == 0xb8) {
            uint32_t ssn = rd_u32(stub + i + 1);
            if (ssn >= 0x1000U) {
                continue;
            }
            for (size_t j = i + 5; j + 2 <= limit; j++) {
                if (stub[j] == 0x0f && stub[j + 1] == 0x05) {
                    *out_ssn = ssn;
                    return true;
                }
            }
        }
    }

    return false;
}

static inline bool pe_name_eq(const char *name, size_t max_nlen,
                              const char *expected, size_t expected_len)
{
    return (max_nlen > expected_len) &&
           (name[expected_len] == '\0') &&
           (memcmp(name, expected, expected_len) == 0);
}

bool sud_ssn_parse_pe_image(const uint8_t *base, size_t max_size, struct sud_ssn_table *out)
{
    if (!base || !out || max_size < 0x100) {
        return false;
    }

    /* DOS header ("MZ") */
    if (base[0] != 'M' || base[1] != 'Z') {
        return false;
    }
    uint32_t e_lfanew = rd_u32(base + 0x3c);
    if (e_lfanew < 0x40 || (size_t)e_lfanew + 0x108 > max_size) {
        return false;
    }

    /* PE\0\0 signature + AMD64 COFF header + PE32+ Optional Header */
    const uint8_t *nt = base + e_lfanew;
    if (rd_u32(nt) != 0x00004550U) {
        return false;
    }
    uint16_t machine = rd_u16(nt + 4);
    uint16_t opt_hdr_size = rd_u16(nt + 20);
    uint16_t opt_magic = rd_u16(nt + 24);
    if (machine != 0x8664U || opt_magic != 0x020bU || opt_hdr_size < 120U) {
        return false;
    }
    if ((size_t)e_lfanew + 24U + (size_t)opt_hdr_size > max_size) {
        return false;
    }

    uint32_t size_of_image = rd_u32(nt + 24 + 56);
    if (size_of_image > 0 && (size_t)size_of_image < max_size) {
        max_size = (size_t)size_of_image;
    }

    uint32_t num_rva_and_sizes = rd_u32(nt + 24 + 108);
    if (num_rva_and_sizes == 0) {
        return false;
    }

    uint32_t export_rva = rd_u32(nt + 24 + 112);
    if (export_rva == 0 || (size_t)export_rva + 40 > max_size) {
        return false;
    }

    const uint8_t *exp = base + export_rva;
    uint32_t num_funcs   = rd_u32(exp + 20);
    uint32_t num_names   = rd_u32(exp + 24);
    uint32_t funcs_rva   = rd_u32(exp + 28);
    uint32_t names_rva   = rd_u32(exp + 32);
    uint32_t ords_rva    = rd_u32(exp + 36);

    if (num_names == 0 || num_funcs == 0 || num_names > 65536 || num_funcs > 65536) {
        return false;
    }
    if ((size_t)funcs_rva + (size_t)num_funcs * 4 > max_size ||
        (size_t)names_rva + (size_t)num_names * 4 > max_size ||
        (size_t)ords_rva  + (size_t)num_names * 2 > max_size) {
        return false;
    }

    struct sud_ssn_table parsed = {
        .nt_query_performance_counter = DEFAULT_SSN_NtQueryPerformanceCounter,
        .nt_delay_execution           = DEFAULT_SSN_NtDelayExecution,
        .nt_yield_execution           = DEFAULT_SSN_NtYieldExecution,
        .nt_query_system_time         = DEFAULT_SSN_NtQuerySystemTime,
        .nt_query_information_process = DEFAULT_SSN_NtQueryInformationProcess,
        .discovered_from_pe           = false,
    };

    int matched = 0;
    for (uint32_t i = 0; i < num_names; i++) {
        uint32_t name_rva = rd_u32(base + names_rva + (size_t)i * 4);
        if (name_rva == 0 || (size_t)name_rva >= max_size) {
            continue;
        }
        const char *name = (const char *)(base + name_rva);
        size_t max_nlen = max_size - (size_t)name_rva;
        if (max_nlen <= 16 || name[0] != 'N' || name[1] != 't') {
            continue;
        }

        uint32_t *slot = NULL;
        if (pe_name_eq(name, max_nlen, "NtQueryPerformanceCounter", 25)) {
            slot = &parsed.nt_query_performance_counter;
        } else if (pe_name_eq(name, max_nlen, "NtDelayExecution", 16)) {
            slot = &parsed.nt_delay_execution;
        } else if (pe_name_eq(name, max_nlen, "NtYieldExecution", 16)) {
            slot = &parsed.nt_yield_execution;
        } else if (pe_name_eq(name, max_nlen, "NtQuerySystemTime", 17)) {
            slot = &parsed.nt_query_system_time;
        } else if (pe_name_eq(name, max_nlen, "NtQueryInformationProcess", 25)) {
            slot = &parsed.nt_query_information_process;
        } else {
            continue;
        }

        uint16_t ord = rd_u16(base + ords_rva + (size_t)i * 2);
        if (ord >= num_funcs) {
            continue;
        }
        uint32_t func_rva = rd_u32(base + funcs_rva + (size_t)ord * 4);
        if (func_rva == 0 || (size_t)func_rva >= max_size) {
            continue;
        }

        uint32_t ssn = 0;
        if (extract_stub_ssn(base + func_rva, max_size - (size_t)func_rva, &ssn)) {
            *slot = ssn;
            matched++;
        }
    }

    if (matched > 0) {
        parsed.discovered_from_pe = true;
        *out = parsed;
        return true;
    }
    return false;
}

static bool parse_hex_u64(const char **p, uint64_t *out)
{
    const char *s = *p;
    uint64_t v = 0;
    bool any = false;
    while (*s) {
        char c = *s;
        uint64_t d;
        if (c >= '0' && c <= '9') {
            d = (uint64_t)(c - '0');
        } else if (c >= 'a' && c <= 'f') {
            d = (uint64_t)(c - 'a' + 10);
        } else if (c >= 'A' && c <= 'F') {
            d = (uint64_t)(c - 'A' + 10);
        } else {
            break;
        }
        v = (v << 4) | d;
        any = true;
        s++;
    }
    *p = s;
    *out = v;
    return any;
}

static bool try_parse_candidate(uint64_t cand_start, uint64_t cand_end,
                                struct sud_ssn_table *out)
{
    if (!cand_start || cand_end <= cand_start) {
        return false;
    }
    size_t mapped_span = (size_t)(cand_end - cand_start);
    if (mapped_span > (64U * 1024U * 1024U)) {
        mapped_span = 64U * 1024U * 1024U;
    }
    const uint8_t *base = (const uint8_t *)(uintptr_t)cand_start;
    return sud_ssn_parse_pe_image(base, mapped_span, out);
}

static bool scan_proc_maps_for_ntdll(struct sud_ssn_table *out)
{
    int fd = open("/proc/self/maps", O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        return false;
    }

    char buf[4096];
    char line[512];
    size_t line_len = 0;
    bool found = false;

    /*
     * Track contiguous readable VMAs starting at an ntdll.dll PE header so we
     * never read past mapped memory even if an untrusted PE claims a larger
     * SizeOfImage than the actual mapped regions.
     */
    uint64_t cand_start = 0;
    uint64_t cand_end = 0;

    for (;;) {
        ssize_t n = read(fd, buf, sizeof(buf));
        if (n <= 0) {
            break;
        }
        for (ssize_t i = 0; i < n && !found; i++) {
            char c = buf[i];
            if (c != '\n') {
                if (line_len + 1 < sizeof(line)) {
                    line[line_len++] = c;
                }
                continue;
            }
            line[line_len] = '\0';

            const char *p = line;
            uint64_t start = 0, end = 0, file_off = 0;
            if (parse_hex_u64(&p, &start) && *p == '-') {
                p++;
                if (parse_hex_u64(&p, &end) && *p == ' ') {
                    p++;
                    bool readable = (*p == 'r');
                    /* Skip perms field */
                    while (*p && *p != ' ') p++;
                    while (*p == ' ') p++;
                    /* File offset */
                    bool got_off = parse_hex_u64(&p, &file_off);
                    /* Skip dev + inode */
                    while (*p && *p != ' ') p++;
                    while (*p == ' ') p++;
                    while (*p && *p != ' ') p++;
                    while (*p == ' ') p++;
                    while (*p && *p != ' ') p++;
                    while (*p == ' ') p++;

                    size_t path_len = strlen(p);
                    if (cand_start != 0) {
                        if (readable && start == cand_end && end > start &&
                            (end - cand_start) <= (64U * 1024U * 1024U)) {
                            cand_end = end;
                        } else {
                            if (try_parse_candidate(cand_start, cand_end, out)) {
                                found = true;
                            }
                            cand_start = 0;
                            cand_end = 0;
                        }
                    }

                    if (!found && cand_start == 0 &&
                        readable && got_off && file_off == 0 &&
                        end > start && (end - start) >= 0x1000 &&
                        path_ends_with_ntdll(p, path_len)) {
                        cand_start = start;
                        cand_end = end;
                    }
                }
            }
            line_len = 0;
        }
        if (found) {
            break;
        }
    }

    if (!found && cand_start != 0) {
        found = try_parse_candidate(cand_start, cand_end, out);
    }

    close(fd);
    return found;
}

void sud_ssn_init_once(void)
{
    int expected = 0;
    if (!__atomic_compare_exchange_n(&g_ssn_init_state, &expected, 1,
                                     false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
        /* Another thread is scanning or already finished; wait briefly if in progress */
        while (__atomic_load_n(&g_ssn_init_state, __ATOMIC_ACQUIRE) == 1) {
            __asm__ volatile("pause" ::: "memory");
        }
        return;
    }

    struct sud_ssn_table parsed;
    if (scan_proc_maps_for_ntdll(&parsed)) {
        g_ssn_table = parsed;
    }

    __atomic_store_n(&g_ssn_init_state, 2, __ATOMIC_RELEASE);
}

int sud_fastret_load_pe_ssn(const void *pe_base, size_t pe_size)
{
    struct sud_ssn_table parsed;
    if (!sud_ssn_parse_pe_image((const uint8_t *)pe_base, pe_size, &parsed)) {
        return -1;
    }
    g_ssn_table = parsed;
    __atomic_store_n(&g_ssn_init_state, 2, __ATOMIC_RELEASE);
    return 0;
}

void sud_fastret_reset_default_ssn(void)
{
    g_ssn_table.nt_query_performance_counter = DEFAULT_SSN_NtQueryPerformanceCounter;
    g_ssn_table.nt_delay_execution           = DEFAULT_SSN_NtDelayExecution;
    g_ssn_table.nt_yield_execution           = DEFAULT_SSN_NtYieldExecution;
    g_ssn_table.nt_query_system_time         = DEFAULT_SSN_NtQuerySystemTime;
    g_ssn_table.nt_query_information_process = DEFAULT_SSN_NtQueryInformationProcess;
    g_ssn_table.discovered_from_pe           = false;
    __atomic_store_n(&g_ssn_init_state, 2, __ATOMIC_RELEASE);
}
