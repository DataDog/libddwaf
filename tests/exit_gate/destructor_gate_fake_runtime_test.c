// Unless explicitly stated otherwise all files in this repository are
// dual-licensed under the Apache-2.0 License or BSD-3-Clause License.
//
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026 Datadog, Inc.

// Tests the real gate with a fake CRT callback table. The table stores one
// dispatcher for the library and any application callbacks registered directly.
// Each scenario runs in a child process to reset the gate's global state.
// Allocation hooks and unique payloads check reclamation and exactly-once calls;
// condition variables force registrations to overlap runtime teardown.

#include <pthread.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/wait.h>
#include <unistd.h>

#include "ddwaf.h"

extern int __wrap___cxa_atexit(void (*fn)(void *), void *obj, void *dso);
extern void *__real_malloc(size_t size);
extern void __real_free(void *ptr);

enum {
    REGISTRATION_THREADS = 2,
    REGISTRATIONS_PER_THREAD = 1024,
    TOTAL_REGISTRATIONS = REGISTRATION_THREADS * REGISTRATIONS_PER_THREAD
};

struct registration_payload {
    unsigned id;
    int result;
    _Atomic unsigned calls;
};

static struct {
    void (*fn)(void *);
    void *obj;
} callbacks[16];
static unsigned count;
static pthread_mutex_t runtime_lock = PTHREAD_MUTEX_INITIALIZER;
static _Atomic int allocations;
static _Atomic int calls;
static _Atomic unsigned dispatcher_attempts;
static _Atomic unsigned successful_dispatchers;
static void *dispatcher_dso;
static bool fail_registration;
static bool fail_next_allocation;
static bool call_immediately;
static int order[3];
static struct registration_payload payloads[TOTAL_REGISTRATIONS];
static bool overlap_teardown;
static _Thread_local bool pause_next_allocation;
static pthread_mutex_t pause_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t pause_condition = PTHREAD_COND_INITIALIZER;
static unsigned paused_registrations;
static bool dispatcher_active;
static bool resume_teardown;

static void test_single_dispatcher(void);
static void test_callback_order(void);
static void test_explicit_destruction(void);
static void test_skipped_destruction(void);
static void test_registration_failure(void);
static void test_allocation_failure(void);
static void test_nested_registration(void);
static void test_explicit_nested_registration(void);
static void test_dispatcher_finishes_during_registration(void);
static void test_registration_after_teardown(void);
static void test_concurrent_registration(void);
static void test_registration_during_teardown(void);
static void register_destructor(int id);
static void run_all(void);
static void count_call(void *arg);
static void register_nested_destructor(void *arg);
static void count_unique_call(void *arg);
static void hold_dispatcher_open(void *arg);
static void pause_allocation(void);
static void initialize_payloads(void);
static void *register_many(void *arg);
static void *run_runtime(void *arg);

int main(void)
{
    const struct {
        const char *name;
        void (*run)(void);
    } tests[] = {
        {"single dispatcher", test_single_dispatcher},
        {"grouped callback order", test_callback_order},
        {"explicit destruction", test_explicit_destruction},
        {"skipped destruction", test_skipped_destruction},
        {"registration failure", test_registration_failure},
        {"allocation failure", test_allocation_failure},
        {"nested registration", test_nested_registration},
        {"explicit nested registration", test_explicit_nested_registration},
        {"dispatcher finishes during registration", test_dispatcher_finishes_during_registration},
        {"registration after teardown", test_registration_after_teardown},
        {"concurrent registration", test_concurrent_registration},
        {"registration during teardown", test_registration_during_teardown},
    };
    for (size_t i = 0; i < sizeof(tests) / sizeof(tests[0]); i++) {
        pid_t pid = fork();
        if (pid < 0) {
            abort();
        }
        if (pid == 0) {
            alarm(30);
            tests[i].run();
            if (atomic_load(&allocations) != 0 || count != 0 ||
                atomic_load(&successful_dispatchers) != 1) {
                fprintf(stderr, "%s left records/callbacks or registered multiple dispatchers\n",
                    tests[i].name);
                abort();
            }
            exit(0);
        }
        int status;
        if (waitpid(pid, &status, 0) != pid || !WIFEXITED(status) || WEXITSTATUS(status) != 0) {
            fprintf(stderr, "destructor gate (fake runtime): %s failed\n", tests[i].name);
            return 1;
        }
    }
    puts("destructor gate (fake runtime): all checks passed");
    return 0;
}

void *__wrap_malloc(size_t size)
{
    if (fail_next_allocation) {
        fail_next_allocation = false;
        return NULL;
    }
    void *ptr = __real_malloc(size);
    if (ptr != NULL) {
        atomic_fetch_add(&allocations, 1);
    }
    if (pause_next_allocation) {
        pause_next_allocation = false;
        pause_allocation();
    }
    return ptr;
}

void __wrap_free(void *ptr)
{
    if (ptr != NULL) {
        atomic_fetch_sub(&allocations, 1);
    }
    __real_free(ptr);
}

int __real___cxa_atexit(void (*fn)(void *), void *obj, void *dso)
{
    if (fn != count_call) {
        atomic_fetch_add(&dispatcher_attempts, 1);
        if (fail_registration) {
            return -1;
        }
        if (obj != NULL) {
            abort();
        }
        dispatcher_dso = dso;
        atomic_fetch_add(&successful_dispatchers, 1);
    }
    if (call_immediately) {
        fn(obj);
        return 0;
    }
    pthread_mutex_lock(&runtime_lock);
    if (count == sizeof(callbacks) / sizeof(callbacks[0])) {
        abort();
    }
    callbacks[count].fn = fn;
    callbacks[count++].obj = obj;
    pthread_mutex_unlock(&runtime_lock);
    return 0;
}

static void test_single_dispatcher(void)
{
    char dso;
    if (__wrap___cxa_atexit(count_call, (void *)(intptr_t)1, &dso) != 0) {
        abort();
    }
    register_destructor(2);
    register_destructor(3);
    if (atomic_load(&dispatcher_attempts) != 1 || count != 1 || dispatcher_dso != &dso) {
        abort();
    }
    run_all();
    if (atomic_load(&calls) != 3 || order[0] != 3 || order[1] != 2 || order[2] != 1) {
        abort();
    }
}

static void test_callback_order(void)
{
    register_destructor(1);
    if (__real___cxa_atexit(count_call, (void *)(intptr_t)2, NULL) != 0) {
        abort();
    }
    register_destructor(3);
    if (count != 2) {
        abort();
    }
    run_all();
    if (atomic_load(&calls) != 3 || order[0] != 2 || order[1] != 3 || order[2] != 1) {
        abort();
    }
}

static void test_explicit_destruction(void)
{
    register_destructor(1);
    register_destructor(3);
    ddwaf_run_destructors();
    ddwaf_run_destructors();
    if (atomic_load(&calls) != 2 || atomic_load(&allocations) != 0 || count != 1) {
        abort();
    }
    run_all();
    if (atomic_load(&calls) != 2 || order[0] != 3 || order[1] != 1) {
        abort();
    }
}

static void test_skipped_destruction(void)
{
    register_destructor(1);
    register_destructor(3);
    ddwaf_skip_destructors();
    run_all();
    if (atomic_load(&calls) != 0) {
        abort();
    }
}

static void test_registration_failure(void)
{
    fail_registration = true;
    if (__wrap___cxa_atexit(count_call, NULL, NULL) == 0 || count != 0 ||
        atomic_load(&allocations) != 0) {
        abort();
    }
    fail_registration = false;
    register_destructor(1);
    // Once installed, the dispatcher needs no further CRT registrations.
    fail_registration = true;
    register_destructor(3);
    if (atomic_load(&dispatcher_attempts) != 2 || count != 1) {
        abort();
    }
    run_all();
    if (atomic_load(&calls) != 2 || order[0] != 3 || order[1] != 1) {
        abort();
    }
}

static void test_allocation_failure(void)
{
    fail_next_allocation = true;
    if (__wrap___cxa_atexit(count_call, NULL, NULL) == 0 || count != 0 ||
        atomic_load(&allocations) != 0) {
        abort();
    }
    register_destructor(1);
    run_all();
    if (atomic_load(&calls) != 1) {
        abort();
    }
}

static void test_nested_registration(void)
{
    register_destructor(1);
    if (__wrap___cxa_atexit(register_nested_destructor, (void *)(intptr_t)3, NULL) != 0) {
        abort();
    }
    run_all();
    if (atomic_load(&calls) != 3 || order[0] != 3 || order[1] != 2 || order[2] != 1) {
        abort();
    }
}

static void test_explicit_nested_registration(void)
{
    register_destructor(1);
    if (__wrap___cxa_atexit(register_nested_destructor, (void *)(intptr_t)3, NULL) != 0) {
        abort();
    }
    ddwaf_run_destructors();
    if (atomic_load(&calls) != 3 || atomic_load(&allocations) != 0 || order[0] != 3 ||
        order[1] != 2 || order[2] != 1) {
        abort();
    }
    run_all();
    if (atomic_load(&calls) != 3) {
        abort();
    }
}

static void test_dispatcher_finishes_during_registration(void)
{
    call_immediately = true;
    if (__wrap___cxa_atexit(count_call, NULL, NULL) == 0 || atomic_load(&calls) != 0 ||
        atomic_load(&allocations) != 0) {
        abort();
    }
    if (__wrap___cxa_atexit(count_call, NULL, NULL) == 0 ||
        atomic_load(&dispatcher_attempts) != 1) {
        abort();
    }
}

static void test_registration_after_teardown(void)
{
    register_destructor(1);
    run_all();
    if (__wrap___cxa_atexit(count_call, NULL, NULL) == 0 || atomic_load(&calls) != 1 ||
        atomic_load(&allocations) != 0 || count != 0) {
        abort();
    }
}

static void test_concurrent_registration(void)
{
    initialize_payloads();
    pthread_t threads[REGISTRATION_THREADS];
    for (unsigned i = 0; i < REGISTRATION_THREADS; i++) {
        if (pthread_create(
                &threads[i], NULL, register_many, &payloads[i * REGISTRATIONS_PER_THREAD]) != 0) {
            abort();
        }
    }
    for (unsigned i = 0; i < REGISTRATION_THREADS; i++) {
        if (pthread_join(threads[i], NULL) != 0) {
            abort();
        }
    }
    if (count != 1 || atomic_load(&dispatcher_attempts) != 1) {
        abort();
    }
    run_all();
    for (unsigned i = 0; i < TOTAL_REGISTRATIONS; i++) {
        if (payloads[i].result != 0 || atomic_load(&payloads[i].calls) != 1) {
            abort();
        }
    }
}

static void test_registration_during_teardown(void)
{
    initialize_payloads();
    overlap_teardown = true;
    if (__wrap___cxa_atexit(hold_dispatcher_open, NULL, NULL) != 0) {
        abort();
    }
    pthread_t runtime;
    if (pthread_create(&runtime, NULL, run_runtime, NULL) != 0) {
        abort();
    }
    pthread_mutex_lock(&pause_lock);
    while (!dispatcher_active) { pthread_cond_wait(&pause_condition, &pause_lock); }
    pthread_mutex_unlock(&pause_lock);

    pthread_t threads[REGISTRATION_THREADS];
    for (unsigned i = 0; i < REGISTRATION_THREADS; i++) {
        if (pthread_create(
                &threads[i], NULL, register_many, &payloads[i * REGISTRATIONS_PER_THREAD]) != 0) {
            abort();
        }
    }
    pthread_mutex_lock(&pause_lock);
    while (paused_registrations != REGISTRATION_THREADS) {
        pthread_cond_wait(&pause_condition, &pause_lock);
    }
    // Both producers have one accepted record and are inside another
    // registration's allocation. Release them and the dispatcher together.
    resume_teardown = true;
    pthread_cond_broadcast(&pause_condition);
    pthread_mutex_unlock(&pause_lock);

    for (unsigned i = 0; i < REGISTRATION_THREADS; i++) {
        if (pthread_join(threads[i], NULL) != 0) {
            abort();
        }
        if (payloads[i * REGISTRATIONS_PER_THREAD].result != 0) {
            abort();
        }
    }
    if (pthread_join(runtime, NULL) != 0) {
        abort();
    }
    for (unsigned i = 0; i < TOTAL_REGISTRATIONS; i++) {
        unsigned expected = payloads[i].result == 0 ? 1 : 0;
        if (atomic_load(&payloads[i].calls) != expected) {
            abort();
        }
    }
    if (atomic_load(&dispatcher_attempts) != 1) {
        abort();
    }
}

static void register_destructor(int id)
{
    if (__wrap___cxa_atexit(count_call, (void *)(intptr_t)id, NULL) != 0) {
        abort();
    }
}

static void run_all(void)
{
    for (;;) {
        pthread_mutex_lock(&runtime_lock);
        if (count == 0) {
            pthread_mutex_unlock(&runtime_lock);
            return;
        }
        void (*fn)(void *) = callbacks[--count].fn;
        void *obj = callbacks[count].obj;
        pthread_mutex_unlock(&runtime_lock);
        fn(obj);
    }
}

static void count_call(void *arg)
{
    int i = atomic_fetch_add(&calls, 1);
    if (i < 3) {
        order[i] = (int)(intptr_t)arg;
    }
}

static void register_nested_destructor(void *arg)
{
    count_call(arg);
    register_destructor(2);
}

static void initialize_payloads(void)
{
    for (unsigned i = 0; i < TOTAL_REGISTRATIONS; i++) {
        payloads[i].id = i;
        payloads[i].result = -1;
        atomic_init(&payloads[i].calls, 0);
    }
}

static void count_unique_call(void *arg)
{
    struct registration_payload *payload = arg;
    if (payload == NULL || payload->id >= TOTAL_REGISTRATIONS ||
        payload != &payloads[payload->id] || atomic_fetch_add(&payload->calls, 1) != 0) {
        abort();
    }
    atomic_fetch_add(&calls, 1);
}

static void *register_many(void *arg)
{
    struct registration_payload *batch = arg;
    for (unsigned i = 0; i < REGISTRATIONS_PER_THREAD; i++) {
        pause_next_allocation = overlap_teardown && i == 1;
        batch[i].result = __wrap___cxa_atexit(count_unique_call, &batch[i], NULL);
    }
    return NULL;
}

static void hold_dispatcher_open(void *arg)
{
    (void)arg;
    pthread_mutex_lock(&pause_lock);
    dispatcher_active = true;
    pthread_cond_broadcast(&pause_condition);
    while (!resume_teardown) { pthread_cond_wait(&pause_condition, &pause_lock); }
    pthread_mutex_unlock(&pause_lock);
}

static void pause_allocation(void)
{
    pthread_mutex_lock(&pause_lock);
    paused_registrations++;
    pthread_cond_broadcast(&pause_condition);
    while (!resume_teardown) { pthread_cond_wait(&pause_condition, &pause_lock); }
    pthread_mutex_unlock(&pause_lock);
}

static void *run_runtime(void *arg)
{
    (void)arg;
    run_all();
    return NULL;
}
