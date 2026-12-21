// Unless explicitly stated otherwise all files in this repository are
// dual-licensed under the Apache-2.0 License or BSD-3-Clause License.
//
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026 Datadog, Inc.

// Unit test of src/destructor_gate.c with a fake runtime. The gate object is
// compiled with its runtime registration and malloc/free redirected to the
// functions below (see CMakeLists.txt), so the test can play the runtime's part
// at exit, make registration fail, and check that every record is freed.
//
// Usage: destructor_gate_test SCENARIO. The gate's state is global and
// one-shot, so each scenario runs in its own process.

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "ddwaf.h"

#define CHECK(cond)                                                                                \
    do {                                                                                           \
        if (!(cond)) {                                                                             \
            fprintf(stderr, "%s:%d: check failed: %s\n", __FILE__, __LINE__, #cond);               \
            exit(1);                                                                               \
        }                                                                                          \
    } while (0)

// The gate's entry points for the compiler's destructor registrations.
#if defined(_WIN32)
int __cdecl dd_atx(void(__cdecl *fn)(void));
#  define REGISTER(fn) dd_atx(fn)
#  define DESTRUCTOR(name) static void __cdecl name(void)
#else
int ddwaf_gate_cxa_atexit(void (*fn)(void *), void *obj, void *dso_handle);
#  define REGISTER(fn) ddwaf_gate_cxa_atexit(fn, NULL, NULL)
#  define DESTRUCTOR(name) static void name(__attribute__((unused)) void *arg)
#endif

static char calls[16];
static int live_records;
static int runtime_registrations;
static int fail_runtime_registration;

static void record_call(int id) { calls[strlen(calls)] = (char)('0' + id); }

DESTRUCTOR(first) { record_call(1); }
DESTRUCTOR(nested) { record_call(3); }
DESTRUCTOR(second)
{
    record_call(2);
    CHECK(REGISTER(nested) == 0); // registered by a destructor: runs next
}

static void run_runtime(void);

// The runtime would run first(), then second() and nested().
static void test_order(void)
{
    CHECK(REGISTER(first) == 0);
    CHECK(REGISTER(second) == 0);
    CHECK(runtime_registrations == 1); // one dispatcher for all destructors
    run_runtime();
    CHECK(strcmp(calls, "231") == 0);
    CHECK(live_records == 0);
}

static void test_skip(void)
{
    CHECK(REGISTER(first) == 0);
    ddwaf_skip_destructors();
    run_runtime();
    CHECK(strcmp(calls, "") == 0);
    CHECK(live_records == 0);
}

static void test_run(void)
{
    CHECK(REGISTER(first) == 0);
    CHECK(REGISTER(second) == 0);
    ddwaf_run_destructors();
    CHECK(strcmp(calls, "231") == 0);
    CHECK(live_records == 0);
    ddwaf_run_destructors(); // once only, also at exit
    run_runtime();
    CHECK(strcmp(calls, "231") == 0);
}

static void test_registration_failure(void)
{
    fail_runtime_registration = 1;
    CHECK(REGISTER(first) != 0);
    CHECK(REGISTER(second) != 0);
    CHECK(runtime_registrations == 1); // not retried
    CHECK(live_records == 0);
}

int main(int argc, char **argv)
{
    static const struct {
        const char *name;
        void (*fn)(void);
    } tests[] = {{"order", test_order}, {"skip", test_skip}, {"run", test_run},
        {"registration_failure", test_registration_failure}};

    for (size_t i = 0; argc == 2 && i < sizeof(tests) / sizeof(tests[0]); i++) {
        if (strcmp(argv[1], tests[i].name) == 0) {
            tests[i].fn();
            printf("ok: destructor gate: %s\n", tests[i].name);
            return 0;
        }
    }
    fprintf(stderr, "usage: %s order|skip|run|registration_failure\n", argv[0]);
    return 2;
}

// The fake runtime: it keeps the gate's dispatcher until run_runtime().

void *gate_test_malloc(size_t size)
{
    live_records++;
    return malloc(size);
}

void gate_test_free(void *ptr)
{
    if (ptr != NULL) {
        live_records--;
    }
    free(ptr);
}

#if defined(_WIN32)

static _onexit_t dispatcher;

_onexit_t gate_test_onexit(_onexit_t fn)
{
    runtime_registrations++;
    if (fail_runtime_registration) {
        return NULL;
    }
    dispatcher = fn;
    return fn;
}

static void run_runtime(void) { dispatcher(); }

#else

static void (*dispatcher)(void *);
static void *dispatcher_arg;

int __real___cxa_atexit(void (*fn)(void *), void *obj, void *dso_handle)
{
    (void)dso_handle;
    runtime_registrations++;
    if (fail_runtime_registration) {
        return -1;
    }
    dispatcher = fn;
    dispatcher_arg = obj;
    return 0;
}

static void run_runtime(void) { dispatcher(dispatcher_arg); }

#endif
