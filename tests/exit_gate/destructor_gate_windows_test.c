// Unless explicitly stated otherwise all files in this repository are
// dual-licensed under the Apache-2.0 License or BSD-3-Clause License.
//
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026 Datadog, Inc.

// Tests the Windows gate against the real CRT callback table. Each scenario
// runs in a child process; a check registered first observes callback order and
// live gate allocations after the CRT has executed the scenario's callbacks.
// Only the failure and early-callback cases replace an _onexit operation.
// The gate object is compiled with malloc/free/_onexit redirected to the hooks
// below; the rest of the executable uses the normal CRT functions.

#include <windows.h>

#include <stdatomic.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "ddwaf.h"

extern int __cdecl dd_atx(void(__cdecl *fn)(void));

static _Atomic int allocations;
static bool fail_next_registration;
static bool execute_next_registration_early;
static int observed_order[4];
static unsigned observed_count;
static int expected_order[4];
static unsigned expected_count;
static _onexit_t early_callback;
static unsigned dispatcher_attempts;
static unsigned expected_attempts = 1;

static void test_callback_order(void);
static void test_skipped_destruction(void);
static void test_explicit_destruction(void);
static void test_skip_then_explicit_destruction(void);
static void test_nested_registration(void);
static void test_registration_failure(void);
static void test_callback_during_registration(void);
static void test_registration_after_teardown(void);
static bool run_child(const char *executable, unsigned scenario);
static void check_after_callbacks(void);
static void expect_order(const int *order, unsigned count);
static void record_call(int id);
static void first_destructor(void);
static void second_destructor(void);
static void application_callback(void);
static void nested_destructor(void);
static void register_nested_destructor(void);
static void register_after_teardown(void);
static DWORD WINAPI run_early_callback(void *arg);

static const struct {
    const char *name;
    void (*run)(void);
} tests[] = {
    {"callback order", test_callback_order},
    {"skipped destruction", test_skipped_destruction},
    {"explicit destruction", test_explicit_destruction},
    {"skip then explicit destruction", test_skip_then_explicit_destruction},
    {"nested registration", test_nested_registration},
    {"registration failure", test_registration_failure},
    {"callback during registration", test_callback_during_registration},
    {"registration after teardown", test_registration_after_teardown},
};

int main(int argc, char **argv)
{
    SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX);
    _set_abort_behavior(0, _WRITE_ABORT_MSG | _CALL_REPORTFAULT);
    if (argc == 2) {
        unsigned scenario = (unsigned)atoi(argv[1]);
        if (scenario >= sizeof(tests) / sizeof(tests[0])) {
            return 2;
        }
        if (atexit(check_after_callbacks) != 0) {
            abort();
        }
        tests[scenario].run();
        return 0;
    }

    char executable[MAX_PATH];
    DWORD length = GetModuleFileNameA(NULL, executable, sizeof(executable));
    if (length == 0 || length == sizeof(executable)) {
        return 2;
    }
    for (unsigned i = 0; i < sizeof(tests) / sizeof(tests[0]); i++) {
        if (!run_child(executable, i)) {
            fprintf(stderr, "Windows destructor gate: %s failed\n", tests[i].name);
            return 1;
        }
    }
    puts("Windows destructor gate: all checks passed");
    return 0;
}

void *gate_test_malloc(size_t size)
{
    void *ptr = malloc(size);
    if (ptr != NULL) {
        atomic_fetch_add(&allocations, 1);
    }
    return ptr;
}

void gate_test_free(void *ptr)
{
    if (ptr != NULL) {
        atomic_fetch_sub(&allocations, 1);
    }
    free(ptr);
}

_onexit_t __cdecl gate_test_onexit(_onexit_t fn)
{
    dispatcher_attempts++;
    if (fail_next_registration) {
        fail_next_registration = false;
        return NULL;
    }
    if (execute_next_registration_early) {
        execute_next_registration_early = false;
        early_callback = fn;
        HANDLE thread = CreateThread(NULL, 0, run_early_callback, NULL, 0, NULL);
        if (thread == NULL) {
            abort();
        }
        // Force the dispatcher to finish before registration returns. It
        // must not wait for an individual record to be published.
        if (WaitForSingleObject(thread, 10000) != WAIT_OBJECT_0) {
            abort();
        }
        CloseHandle(thread);
        return fn;
    }
    return _onexit(fn);
}

static void test_callback_order(void)
{
    const int expected[] = {2, 3, 1};
    expect_order(expected, 3);
    if (dd_atx(first_destructor) != 0) {
        abort();
    }
    if (atexit(application_callback) != 0) {
        abort();
    }
    if (dd_atx(second_destructor) != 0) {
        abort();
    }
}

static void test_skipped_destruction(void)
{
    const int expected[] = {2};
    expect_order(expected, 1);
    if (dd_atx(first_destructor) != 0) {
        abort();
    }
    if (atexit(application_callback) != 0) {
        abort();
    }
    if (dd_atx(second_destructor) != 0) {
        abort();
    }
    ddwaf_skip_destructors();
}

static void test_explicit_destruction(void)
{
    const int expected[] = {3, 1, 2};
    expect_order(expected, 3);
    if (dd_atx(first_destructor) != 0) {
        abort();
    }
    if (atexit(application_callback) != 0) {
        abort();
    }
    if (dd_atx(second_destructor) != 0) {
        abort();
    }

    ddwaf_run_destructors();
    ddwaf_run_destructors();
    if (observed_count != 2 || atomic_load(&allocations) != 0) {
        abort();
    }
}

static void test_skip_then_explicit_destruction(void)
{
    const int expected[] = {3, 1, 2};
    expect_order(expected, 3);
    if (dd_atx(first_destructor) != 0) {
        abort();
    }
    if (atexit(application_callback) != 0) {
        abort();
    }
    if (dd_atx(second_destructor) != 0) {
        abort();
    }

    ddwaf_skip_destructors();
    ddwaf_run_destructors();
    ddwaf_run_destructors();
    if (observed_count != 2 || atomic_load(&allocations) != 0) {
        abort();
    }
}

static void test_nested_registration(void)
{
    const int expected[] = {2, 3, 4, 1};
    expect_order(expected, 4);
    if (dd_atx(first_destructor) != 0) {
        abort();
    }
    if (atexit(application_callback) != 0) {
        abort();
    }
    if (dd_atx(register_nested_destructor) != 0) {
        abort();
    }
}

static void test_registration_failure(void)
{
    const int expected[] = {1};
    expect_order(expected, 1);
    expected_attempts = 2;
    fail_next_registration = true;
    if (dd_atx(second_destructor) == 0 || atomic_load(&allocations) != 0) {
        abort();
    }
    if (dd_atx(first_destructor) != 0) {
        abort();
    }
}

static void test_callback_during_registration(void)
{
    execute_next_registration_early = true;
    if (dd_atx(first_destructor) == 0 || dd_atx(second_destructor) == 0 || observed_count != 0 ||
        atomic_load(&allocations) != 0) {
        abort();
    }
}

static void test_registration_after_teardown(void)
{
    const int expected[] = {3, 1, 2};
    expect_order(expected, 3);
    if (atexit(register_after_teardown) != 0) {
        abort();
    }
    if (dd_atx(first_destructor) != 0) {
        abort();
    }
    if (dd_atx(second_destructor) != 0) {
        abort();
    }
}

static bool run_child(const char *executable, unsigned scenario)
{
    char command[MAX_PATH * 2];
    snprintf(command, sizeof(command), "\"%s\" %u", executable, scenario);
    STARTUPINFOA startup = {0};
    startup.cb = sizeof(startup);
    PROCESS_INFORMATION process;
    if (!CreateProcessA(
            executable, command, NULL, NULL, FALSE, 0, NULL, NULL, &startup, &process)) {
        return false;
    }
    bool ok = false;
    if (WaitForSingleObject(process.hProcess, 30000) == WAIT_OBJECT_0) {
        DWORD status;
        ok = GetExitCodeProcess(process.hProcess, &status) && status == 0;
    } else {
        TerminateProcess(process.hProcess, 1);
        WaitForSingleObject(process.hProcess, INFINITE);
    }
    CloseHandle(process.hThread);
    CloseHandle(process.hProcess);
    return ok;
}

static void check_after_callbacks(void)
{
    if (dispatcher_attempts != expected_attempts || atomic_load(&allocations) != 0 ||
        observed_count != expected_count ||
        memcmp(observed_order, expected_order, expected_count * sizeof(int)) != 0) {
        fprintf(stderr, "Windows destructor gate: %d live records, %u callbacks (expected %u)\n",
            atomic_load(&allocations), observed_count, expected_count);
        abort();
    }
}

static void expect_order(const int *order, unsigned count)
{
    expected_count = count;
    memcpy(expected_order, order, count * sizeof(int));
}

static void record_call(int id)
{
    if (observed_count == sizeof(observed_order) / sizeof(observed_order[0])) {
        abort();
    }
    observed_order[observed_count++] = id;
}

static void first_destructor(void) { record_call(1); }
static void second_destructor(void) { record_call(3); }
static void application_callback(void) { record_call(2); }
static void nested_destructor(void) { record_call(4); }

static void register_nested_destructor(void)
{
    record_call(3);
    if (dd_atx(nested_destructor) != 0) {
        abort();
    }
}

static void register_after_teardown(void)
{
    if (dd_atx(nested_destructor) == 0 || atomic_load(&allocations) != 0) {
        abort();
    }
    record_call(2);
}

static DWORD WINAPI run_early_callback(void *arg)
{
    (void)arg;
    early_callback();
    return 0;
}
