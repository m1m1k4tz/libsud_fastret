#define _GNU_SOURCE
#include <stdbool.h>
#include <stdio.h>
#include <string.h>

#include "../include/sud_posture.h"

static const char *level_str(enum sud_check_level lv)
{
    switch (lv) {
    case SUD_CHECK_PASS: return "pass";
    case SUD_CHECK_WARN: return "warn";
    default:             return "fail";
    }
}

static const char *level_tag(enum sud_check_level lv)
{
    switch (lv) {
    case SUD_CHECK_PASS: return "PASS";
    case SUD_CHECK_WARN: return "WARN";
    default:             return "FAIL";
    }
}

static void print_json_escaped(const char *s)
{
    putchar('"');
    for (; *s; s++) {
        unsigned char ch = (unsigned char)*s;
        if (ch == '"' || ch == '\\') {
            putchar('\\');
            putchar((char)ch);
        } else if (ch == '\n') {
            fputs("\\n", stdout);
        } else if (ch == '\r') {
            fputs("\\r", stdout);
        } else if (ch == '\t') {
            fputs("\\t", stdout);
        } else if (ch < 0x20) {
            printf("\\u%04x", ch);
        } else {
            putchar((char)ch);
        }
    }
    putchar('"');
}

static void print_json(const struct sud_posture_report *rep)
{
    int pass_cnt = 0, warn_cnt = 0, fail_cnt = 0;
    for (int i = 0; i < SUD_POSTURE_BASELINE_COUNT; i++) {
        if (rep->checks[i].level == SUD_CHECK_PASS) pass_cnt++;
        else if (rep->checks[i].level == SUD_CHECK_WARN) warn_cnt++;
        else fail_cnt++;
    }

    printf("{\n");
    printf("  \"distro\": ");
    print_json_escaped(rep->distro_name);
    printf(",\n");
    printf("  \"immutable\": %s,\n", rep->is_immutable ? "true" : "false");
    printf("  \"posture_mask\": \"0x%03x\",\n", rep->posture_mask);
    printf("  \"baseline_mask\": \"0x%02x\",\n", rep->posture_mask & SUD_POSTURE_BASELINE_MASK);
    printf("  \"summary\": { \"pass\": %d, \"warn\": %d, \"fail\": %d, \"total\": %d },\n",
           pass_cnt, warn_cnt, fail_cnt, SUD_POSTURE_BASELINE_COUNT);
    printf("  \"checks\": [\n");
    for (int i = 0; i < SUD_POSTURE_BASELINE_COUNT; i++) {
        const struct sud_check_result *c = &rep->checks[i];
        printf("    {\n");
        printf("      \"id\": "); print_json_escaped(c->id); printf(",\n");
        printf("      \"name\": "); print_json_escaped(c->name); printf(",\n");
        printf("      \"status\": "); print_json_escaped(level_str(c->level)); printf(",\n");
        printf("      \"detail\": "); print_json_escaped(c->detail); printf(",\n");
        printf("      \"remediation\": "); print_json_escaped(c->remediation); printf("\n");
        printf("    }%s\n", (i == SUD_POSTURE_BASELINE_COUNT - 1) ? "" : ",");
    }
    printf("  ],\n");
    printf("  \"advisory\": [\n");
    for (int i = 0; i < SUD_POSTURE_ADVISORY_COUNT; i++) {
        const struct sud_check_result *c = &rep->advisory[i];
        printf("    {\n");
        printf("      \"id\": "); print_json_escaped(c->id); printf(",\n");
        printf("      \"name\": "); print_json_escaped(c->name); printf(",\n");
        printf("      \"status\": "); print_json_escaped(level_str(c->level)); printf(",\n");
        printf("      \"detail\": "); print_json_escaped(c->detail); printf(",\n");
        printf("      \"remediation\": "); print_json_escaped(c->remediation); printf("\n");
        printf("    }%s\n", (i == SUD_POSTURE_ADVISORY_COUNT - 1) ? "" : ",");
    }
    printf("  ]\n");
    printf("}\n");
}

static void print_human(const struct sud_posture_report *rep)
{
    int pass_cnt = 0, warn_cnt = 0, fail_cnt = 0;

    printf("open-gaming-integrity / EAC Linux v2 Pre-Flight Check\n");
    printf("Distro    : %s (%s)\n",
           rep->distro_name,
           rep->is_immutable ? "immutable/atomic" : "mutable");
    printf("Posture   : 0x%03x (baseline=0x%02x)\n\n",
           rep->posture_mask, rep->posture_mask & SUD_POSTURE_BASELINE_MASK);

    for (int i = 0; i < SUD_POSTURE_BASELINE_COUNT; i++) {
        const struct sud_check_result *c = &rep->checks[i];
        if (c->level == SUD_CHECK_PASS) pass_cnt++;
        else if (c->level == SUD_CHECK_WARN) warn_cnt++;
        else fail_cnt++;

        printf("[%s] %d. %s\n", level_tag(c->level), i + 1, c->name);
        printf("       %s\n", c->detail);
        if (c->level != SUD_CHECK_PASS && c->remediation[0] != '\0') {
            printf("       Fix: %s\n", c->remediation);
        }
    }

    printf("\nAdvisory Hardening Checks:\n");
    for (int i = 0; i < SUD_POSTURE_ADVISORY_COUNT; i++) {
        const struct sud_check_result *c = &rep->advisory[i];
        printf("[%s] A%d. %s\n", level_tag(c->level), i + 1, c->name);
        printf("       %s\n", c->detail);
        if (c->level != SUD_CHECK_PASS && c->remediation[0] != '\0') {
            printf("       Fix: %s\n", c->remediation);
        }
    }

    printf("\nSummary: %d pass, %d warn, %d fail (of %d baseline checks)\n",
           pass_cnt, warn_cnt, fail_cnt, SUD_POSTURE_BASELINE_COUNT);
}

int main(int argc, char **argv)
{
    bool json = false;
    bool strict = false;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--json") == 0) {
            json = true;
        } else if (strcmp(argv[i], "--strict") == 0) {
            strict = true;
        } else if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0) {
            printf("Usage: %s [--json] [--strict]\n", argv[0]);
            return 0;
        } else {
            fprintf(stderr, "Unknown option: %s\nUsage: %s [--json] [--strict]\n",
                    argv[i], argv[0]);
            return 2;
        }
    }

    struct sud_posture_report rep;
    sud_collect_posture(&rep);

    if (json) {
        print_json(&rep);
    } else {
        print_human(&rep);
    }

    if (strict) {
        for (int i = 0; i < 8; i++) {
            if (rep.checks[i].level == SUD_CHECK_FAIL) {
                return 1;
            }
        }
    }
    return 0;
}
