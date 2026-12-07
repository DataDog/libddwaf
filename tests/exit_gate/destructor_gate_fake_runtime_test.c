// Unless explicitly stated otherwise all files in this repository are
// dual-licensed under the Apache-2.0 License or BSD-3-Clause License.
//
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026 Datadog, Inc.

// Tests destructor_gate.c in isolation with a fake libc callback registry.
// This executable implements __real___cxa_atexit: it stores the gate's thunks
// in callbacks[], and run_one() invokes them under test control.
//
// Scenarios check callback order, exactly-once destruction, and record
// reclamation when destruction is explicit or skipped, registration fails,
// callbacks run before registration returns, or threads register callbacks
// while others execute them. malloc/free wrappers count live gate records.
// Each scenario runs in a child process to reset the gate's global state.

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
    _Atomic unsigned calls;
};

static struct {
    void (*fn)(void *);
    void *obj;
} callbacks[4096];
static int count;
static pthread_mutex_t runtime_lock = PTHREAD_MUTEX_INITIALIZER;
static _Atomic int allocations;
static _Atomic int calls;
static bool fail_registration;
static bool call_immediately;
static unsigned callbacks_before_registration;
static int order[3];
static struct registration_payload payloads[TOTAL_REGISTRATIONS];
static bool synchronize_registration;
static pthread_mutex_t pause_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t pause_condition = PTHREAD_COND_INITIALIZER;
static unsigned paused_registrations;
static bool release_registrations;

static void test_callback_order(void);
static void test_explicit_destruction(void);
static void test_skipped_destruction(void);
static void test_registration_failure(void);
static void test_callback_before_registration_returns(void);
static void test_callback_removes_record_from_middle(void);
static void test_concurrent_registration_and_execution(void);
static void register_destructor(int id);
static void run_all(void);
static bool run_one(void);
static void count_call(void *arg);
static void count_unique_call(void *arg);
static void pause_registration_return(void);
static void *register_many(void *arg);

int main(void)
{
    const struct {
        const char *name;
        void (*run)(void);
    } tests[] = {
        {"callback order", test_callback_order},
        {"explicit destruction", test_explicit_destruction},
        {"skipped destruction", test_skipped_destruction},
        {"registration failure", test_registration_failure},
        {"callback before registration returns", test_callback_before_registration_returns},
        {"callback removes record from middle", test_callback_removes_record_from_middle},
        {"concurrent registration and execution", test_concurrent_registration_and_execution},
    };

    for (size_t i = 0; i < sizeof(tests) / sizeof(tests[0]); i++) {
        pid_t pid = fork();
        if (pid < 0) {
            abort();
        }
        if (pid == 0) {
            alarm(30);
            tests[i].run();
            if (atomic_load(&allocations) != 0 || count != 0) {
                fprintf(stderr, "%s left live records or runtime callbacks\n", tests[i].name);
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
    void *ptr = __real_malloc(size);
    if (ptr != NULL) {
        atomic_fetch_add(&allocations, 1);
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
    (void)dso;
    if (fail_registration) {
        return -1;
    }
    if (call_immediately) {
        fn(obj);
        return 0;
    }
    for (unsigned i = 0; i < callbacks_before_registration; i++) {
        if (!run_one()) {
            abort();
        }
    }
    pthread_mutex_lock(&runtime_lock);
    if (count == 4096) {
        abort();
    }
    callbacks[count].fn = fn;
    callbacks[count++].obj = obj;
    pthread_mutex_unlock(&runtime_lock);
    if (synchronize_registration) {
        pause_registration_return();
    }
    return 0;
}

static void test_callback_order(void)
{
    register_destructor(1);
    // An application callback interleaved between library callbacks.
    if (__real___cxa_atexit(count_call, (void *)(intptr_t)2, NULL) != 0) {
        abort();
    }
    register_destructor(3);
    if (atomic_load(&allocations) != 2) {
        abort();
    }

    run_all();
    if (atomic_load(&calls) != 3 || order[0] != 3 || order[1] != 2 || order[2] != 1) {
        abort();
    }
}

static void test_explicit_destruction(void)
{
    register_destructor(1);
    register_destructor(3);

    ddwaf_run_destructors();
    ddwaf_run_destructors();
    // Destructors run once, but the runtime still owns their records.
    if (atomic_load(&calls) != 2 || atomic_load(&allocations) != 2) {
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
    register_destructor(1);
    fail_registration = true;

    if (__wrap___cxa_atexit(count_call, (void *)(intptr_t)3, NULL) == 0) {
        abort();
    }
    // Only the first registration's record and callback should remain.
    if (atomic_load(&allocations) != 1 || count != 1 || atomic_load(&calls) != 0) {
        abort();
    }

    run_all();
    if (atomic_load(&calls) != 1 || order[0] != 1) {
        abort();
    }
}

static void test_callback_before_registration_returns(void)
{
    register_destructor(1);
    call_immediately = true;

    register_destructor(3);
    // The second record has already been consumed before its registrar returns.
    if (atomic_load(&allocations) != 1 || atomic_load(&calls) != 1 || order[0] != 3) {
        abort();
    }

    run_all();
    if (atomic_load(&calls) != 2 || order[1] != 1) {
        abort();
    }
}

static void test_callback_removes_record_from_middle(void)
{
    register_destructor(1);
    register_destructor(2);
    callbacks_before_registration = 2;

    // The gate's list is 3 -> 2 -> 1 while registration 3 is in progress.
    // Execute 2, then 1, before the runtime accepts 3. Removing 2 must repair
    // both neighbors, so that removing 1 next still leaves 3 intact.
    register_destructor(3);
    if (atomic_load(&allocations) != 1 || atomic_load(&calls) != 2 || order[0] != 2 ||
        order[1] != 1) {
        abort();
    }

    run_all();
    if (atomic_load(&calls) != 3 || order[2] != 3) {
        abort();
    }
}

static void test_concurrent_registration_and_execution(void)
{
    for (unsigned i = 0; i < TOTAL_REGISTRATIONS; i++) {
        payloads[i].id = i;
        atomic_init(&payloads[i].calls, 0);
    }
    synchronize_registration = true;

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
    pthread_mutex_unlock(&pause_lock);

    // Both producers are still inside their first registration call. Execute
    // those callbacks now, forcing reclamation before either call returns.
    run_all();
    if (atomic_load(&calls) != REGISTRATION_THREADS) {
        abort();
    }
    for (unsigned i = 0; i < REGISTRATION_THREADS; i++) {
        if (atomic_load(&payloads[i * REGISTRATIONS_PER_THREAD].calls) != 1) {
            abort();
        }
    }

    pthread_mutex_lock(&pause_lock);
    release_registrations = true;
    pthread_cond_broadcast(&pause_condition);
    pthread_mutex_unlock(&pause_lock);

    while (atomic_load(&calls) != TOTAL_REGISTRATIONS) { run_one(); }

    for (unsigned i = 0; i < REGISTRATION_THREADS; i++) {
        if (pthread_join(threads[i], NULL) != 0) {
            abort();
        }
    }
    for (unsigned i = 0; i < TOTAL_REGISTRATIONS; i++) {
        if (atomic_load(&payloads[i].calls) != 1) {
            abort();
        }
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
    while (run_one()) {}
}

static bool run_one(void)
{
    pthread_mutex_lock(&runtime_lock);
    if (count == 0) {
        pthread_mutex_unlock(&runtime_lock);
        return false;
    }
    void (*fn)(void *) = callbacks[--count].fn;
    void *obj = callbacks[count].obj;
    pthread_mutex_unlock(&runtime_lock);
    fn(obj);
    return true;
}

static void count_call(void *arg)
{
    int i = atomic_fetch_add(&calls, 1);
    if (i < 3) {
        order[i] = (int)(intptr_t)arg;
    }
}

static void *register_many(void *arg)
{
    struct registration_payload *batch = arg;
    for (unsigned i = 0; i < REGISTRATIONS_PER_THREAD; i++) {
        if (__wrap___cxa_atexit(count_unique_call, &batch[i], NULL) != 0) {
            abort();
        }
    }
    return NULL;
}

static void count_unique_call(void *arg)
{
    struct registration_payload *payload = arg;
    if (payload == NULL || payload->id >= TOTAL_REGISTRATIONS ||
        payload != &payloads[payload->id]) {
        abort();
    }
    if (atomic_fetch_add(&payload->calls, 1) != 0) {
        abort();
    }
    atomic_fetch_add(&calls, 1);
}

static void pause_registration_return(void)
{
    pthread_mutex_lock(&pause_lock);
    if (!release_registrations) {
        paused_registrations++;
        pthread_cond_broadcast(&pause_condition);
        while (!release_registrations) { pthread_cond_wait(&pause_condition, &pause_lock); }
    }
    pthread_mutex_unlock(&pause_lock);
}
