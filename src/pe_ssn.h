/* src/pe_ssn.h */
#ifndef SUD_FASTRET_PE_SSN_H
#define SUD_FASTRET_PE_SSN_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* Default Windows 10/11 (22H2/23H2) x64 Direct Syscall Numbers (pure timing/scheduling only) */
#define DEFAULT_SSN_NtQueryPerformanceCounter 0x0031U
#define DEFAULT_SSN_NtDelayExecution          0x0034U
#define DEFAULT_SSN_NtYieldExecution          0x0046U
#define DEFAULT_SSN_NtQuerySystemTime         0x005aU
/* Observed passively ONLY to detect ProcessInstrumentationCallback (class 0x28); never fast-pathed */
#define DEFAULT_SSN_NtSetInformationProcess   0x001cU

struct sud_ssn_table {
    uint32_t nt_query_performance_counter;
    uint32_t nt_delay_execution;
    uint32_t nt_yield_execution;
    uint32_t nt_query_system_time;
    uint32_t nt_set_information_process;
    bool     discovered_from_pe;
};

extern struct sud_ssn_table g_ssn_table;
extern volatile int g_ssn_init_state;

/* Lock-free lazy one-time scanner for Wine's mapped 64-bit ntdll.dll PE image */
void sud_ssn_init_once(void);

/* Parse a 64-bit PE image in memory and extract Nt* SSNs into *out */
bool sud_ssn_parse_pe_image(const uint8_t *base, size_t max_size, struct sud_ssn_table *out);

/* Public helper (also used by tests) to override g_ssn_table from an in-memory PE image */
int sud_fastret_load_pe_ssn(const void *pe_base, size_t pe_size);

/* Reset g_ssn_table back to Win10/11 defaults (used by tests) */
void sud_fastret_reset_default_ssn(void);

#endif /* SUD_FASTRET_PE_SSN_H */
