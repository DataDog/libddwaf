// Unless explicitly stated otherwise all files in this repository are
// dual-licensed under the Apache-2.0 License or BSD-3-Clause License.
//
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026 Datadog, Inc.

// Exercises ddwaf_skip_destructors / ddwaf_run_destructors around exit() (and,
// on Linux, dlclose()). See run_exit_gate_tests.sh (Linux) and
// run_exit_gate_tests.ps1 (Windows) for the scenarios.
//
// Usage: exit_gate_harness [options]
//   --lib PATH        dlopen() PATH (only in the dlopen build of the harness,
//                     on Linux)
//   --skip            call ddwaf_skip_destructors() right after loading
//   --run             call ddwaf_run_destructors() before exiting (the WAF
//                     objects are destroyed first; incompatible with --threads)
//   --dlclose         dlclose() the library before exiting (dlopen build only)
//   --probe           at exit, after the library's destructors would have run,
//                     check whether the WAF still works (in a forked child on
//                     Linux); prints "PROBE alive" or "PROBE destroyed ..."
//   --threads N       N threads keep using the WAF while main calls exit()
//   --delay-us D      wait up to D us (random) before exit() (with --threads;
//                     millisecond granularity on Windows)
//   --slow-ms S       an atexit handler registered before loading the library
//                     sleeps S ms, so that the threads keep running after the
//                     library's destructors (as when a host's teardown runs)
//   --seed N          seed for --delay-us
//
// A crash prints "CRASH ..." and exits with 128 + signal (Linux) or 3
// (Windows).

#if !defined(_WIN32)
#  define _GNU_SOURCE
#endif

#include <signal.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#if defined(_WIN32)
#  include <windows.h>
#else
#  include <dlfcn.h>
#  include <pthread.h>
#  include <sys/wait.h>
#  include <unistd.h>
#endif

#include "ddwaf.h"

#ifdef EXIT_GATE_HARNESS_DLOPEN
// The ddwaf functions used, resolved with dlsym().
#  define DDWAF_FUNCTIONS(X)                                                                       \
      X(ddwaf_builder_init)                                                                        \
      X(ddwaf_builder_add_or_update_config)                                                        \
      X(ddwaf_builder_build_instance)                                                              \
      X(ddwaf_builder_destroy)                                                                     \
      X(ddwaf_destroy)                                                                             \
      X(ddwaf_context_init)                                                                        \
      X(ddwaf_context_eval)                                                                        \
      X(ddwaf_context_destroy)                                                                     \
      X(ddwaf_get_default_allocator)                                                               \
      X(ddwaf_object_from_json)                                                                    \
      X(ddwaf_object_destroy)                                                                      \
      X(ddwaf_object_find)                                                                         \
      X(ddwaf_object_get_size)                                                                     \
      X(ddwaf_skip_destructors)                                                                    \
      X(ddwaf_run_destructors)

static struct {
#  define DECLARE_FN(name) __typeof__(&name) name;
    DDWAF_FUNCTIONS(DECLARE_FN)
} waf;

#  define WAF(name) waf.name
#else
// Linked with the library (on Windows, ddwaf.dll through its import library).
#  define WAF(name) name
#endif

static const char ruleset_json[] =
    "{\"version\":\"2.2\",\"metadata\":{\"rules_version\":\"1.0.0\"},"
    "\"rules\":["
    "{\"id\":\"rasp-sqli\",\"name\":\"sqli\","
    "\"tags\":{\"type\":\"sql_injection\",\"category\":\"exploit\",\"module\":\"rasp\"},"
    "\"conditions\":[{\"operator\":\"sqli_detector@v2\",\"parameters\":{"
    "\"resource\":[{\"address\":\"server.db.statement\"}],"
    "\"params\":[{\"address\":\"server.request.query\"}],"
    "\"db_type\":[{\"address\":\"server.db.system\"}]}}]},"
    "{\"id\":\"ua\",\"name\":\"ua\",\"tags\":{\"type\":\"scanner\",\"category\":\"attack\"},"
    "\"conditions\":[{\"operator\":\"match_regex\",\"parameters\":{"
    "\"inputs\":[{\"address\":\"server.request.headers.no_cookies\","
    "\"key_path\":[\"user-agent\"]}],"
    "\"regex\":\"^arachni\"}}],\"transformers\":[\"lowercase\"],\"on_match\":[\"block\"]}],"
    "\"processors\":[{\"id\":\"fp-header\",\"generator\":\"http_header_fingerprint\","
    "\"parameters\":{\"mappings\":[{\"headers\":[{\"address\":"
    "\"server.request.headers.no_cookies\"}],\"output\":\"_dd.appsec.fp.http.header\"}]},"
    "\"evaluate\":true,\"output\":true}]}";

static const char input_json[] =
    "{\"server.db.statement\":\"SELECT * FROM users WHERE id = 1 OR 1=1 -- \","
    "\"server.db.system\":\"mysql\","
    "\"server.request.query\":{\"id\":[\"1 OR 1=1 -- \"]},"
    "\"server.request.headers.no_cookies\":{\"user-agent\":\"Arachni/v1\","
    "\"accept\":\"*/*\",\"host\":\"example.com\",\"x-forwarded-for\":\"1.2.3.4\"}}";

static ddwaf_handle handle;
static atomic_int warmed_up;
static int slow_ms;

static void install_crash_handlers(void);
static void *load_library(const char *path);
static bool unload_library(void *dl, const char *path);
static ddwaf_handle build_instance(void);
static int evaluate(ddwaf_handle h);
static void start_worker(void);
static void sleep_us(long us);
static unsigned default_seed(void);
static void probe_at_exit(void);
static void slow_teardown(void);

int main(int argc, char **argv)
{
    const char *lib = NULL;
    bool skip = false;
    bool run = false;
    bool do_dlclose = false;
    bool probe = false;
    int nthreads = 0;
    long delay_us = 0;
    unsigned seed = default_seed();

    for (int i = 1; i < argc; i++) {
        const char *arg = argv[i];
        const char *val = i + 1 < argc ? argv[i + 1] : NULL;
        if (strcmp(arg, "--lib") == 0 && val != NULL) {
            lib = val;
            i++;
        } else if (strcmp(arg, "--skip") == 0) {
            skip = true;
        } else if (strcmp(arg, "--run") == 0) {
            run = true;
        } else if (strcmp(arg, "--dlclose") == 0) {
            do_dlclose = true;
        } else if (strcmp(arg, "--probe") == 0) {
            probe = true;
        } else if (strcmp(arg, "--threads") == 0 && val != NULL) {
            nthreads = atoi(val);
            i++;
        } else if (strcmp(arg, "--delay-us") == 0 && val != NULL) {
            delay_us = atol(val);
            i++;
        } else if (strcmp(arg, "--slow-ms") == 0 && val != NULL) {
            slow_ms = atoi(val);
            i++;
        } else if (strcmp(arg, "--seed") == 0 && val != NULL) {
            seed = (unsigned)atol(val);
            i++;
        } else {
            fprintf(stderr, "unknown or incomplete option: %s\n", arg);
            return 2;
        }
    }
    if ((run && nthreads > 0) || (do_dlclose && (nthreads > 0 || probe))) {
        fprintf(stderr, "incompatible options\n");
        return 2;
    }

    install_crash_handlers();

    // Registered before the library is loaded, so these run after the
    // destructors that libddwaf registers when loaded or used.
    if (probe) {
        atexit(probe_at_exit);
    }
    if (slow_ms > 0) {
        atexit(slow_teardown);
    }

    void *dl = load_library(lib);
    if (skip) {
        WAF(ddwaf_skip_destructors)();
    }

    handle = build_instance();
    if (handle == NULL || evaluate(handle) != DDWAF_MATCH) {
        fprintf(stderr, "the WAF doesn't work\n");
        return 2;
    }

    if (nthreads > 0) {
        for (int i = 0; i < nthreads; i++) { start_worker(); }
        while (atomic_load(&warmed_up) < nthreads) { sleep_us(100); }
        srand(seed);
        if (delay_us > 0) {
            sleep_us(rand() % delay_us);
        }
        exit(0);
    }

    if (!probe) {
        WAF(ddwaf_destroy)(handle);
        handle = NULL;
    }
    if (run) {
        WAF(ddwaf_run_destructors)();
    }
    if (do_dlclose && !unload_library(dl, lib)) {
        return 2;
    }
    printf("EXIT\n");
    fflush(stdout);
    exit(0);
}

// Goes through the builder and the rule parser (transformers, default
// actions).
static ddwaf_handle build_instance(void)
{
    ddwaf_allocator alloc = WAF(ddwaf_get_default_allocator)();
    ddwaf_object ruleset;
    if (!WAF(ddwaf_object_from_json)(&ruleset, ruleset_json, sizeof(ruleset_json) - 1, alloc)) {
        return NULL;
    }
    ddwaf_builder builder = WAF(ddwaf_builder_init)();
    ddwaf_handle h = NULL;
    if (WAF(ddwaf_builder_add_or_update_config)(builder, "rules", 5, &ruleset, NULL)) {
        h = WAF(ddwaf_builder_build_instance)(builder);
    }
    WAF(ddwaf_builder_destroy)(builder);
    WAF(ddwaf_object_destroy)(&ruleset, alloc);
    return h;
}

// Goes through the RASP SQLi detector (mysql tokenizer) and the header
// fingerprint processor.
static int evaluate(ddwaf_handle h)
{
    ddwaf_allocator alloc = WAF(ddwaf_get_default_allocator)();
    ddwaf_context ctx = WAF(ddwaf_context_init)(h, alloc);
    ddwaf_object input;
    ddwaf_object result;
    if (!WAF(ddwaf_object_from_json)(&input, input_json, sizeof(input_json) - 1, alloc)) {
        WAF(ddwaf_context_destroy)(ctx);
        return -1;
    }
    int rc = WAF(ddwaf_context_eval)(ctx, &input, alloc, &result, (uint64_t)10 * 1000 * 1000);
    if (rc == DDWAF_MATCH) {
        const ddwaf_object *events = WAF(ddwaf_object_find)(&result, "events", 6);
        const ddwaf_object *attrs = WAF(ddwaf_object_find)(&result, "attributes", 10);
        if (events == NULL || WAF(ddwaf_object_get_size)(events) != 2 || attrs == NULL ||
            WAF(ddwaf_object_find)(attrs, "_dd.appsec.fp.http.header", 25) == NULL) {
            rc = -1;
        }
    }
    if (rc == DDWAF_OK || rc == DDWAF_MATCH || rc == -1) {
        WAF(ddwaf_object_destroy)(&result, alloc);
    }
    WAF(ddwaf_context_destroy)(ctx);
    return rc;
}

static void worker_loop(void)
{
    for (bool first = true;; first = false) {
        evaluate(handle);
        ddwaf_handle h = build_instance();
        if (h != NULL) {
            WAF(ddwaf_destroy)(h);
        }
        if (first) {
            atomic_fetch_add(&warmed_up, 1);
        }
    }
}

// Whether the WAF, both a new instance and the one built by main, works.
static bool waf_works(void)
{
    ddwaf_handle h = build_instance();
    return h != NULL && evaluate(h) == DDWAF_MATCH && evaluate(handle) == DDWAF_MATCH;
}

static void slow_teardown(void) { sleep_us((long)slow_ms * 1000); }

#if defined(_WIN32)

static LONG WINAPI on_exception(EXCEPTION_POINTERS *info)
{
    char buf[64];
    const int n =
        snprintf(buf, sizeof(buf), "CRASH code=0x%08lx\n", info->ExceptionRecord->ExceptionCode);
    DWORD written;
    WriteFile(GetStdHandle(STD_ERROR_HANDLE), buf, (DWORD)n, &written, NULL);
    TerminateProcess(GetCurrentProcess(), 3);
    return EXCEPTION_EXECUTE_HANDLER;
}

static void on_abort(int sig)
{
    (void)sig;
    DWORD written;
    WriteFile(GetStdHandle(STD_ERROR_HANDLE), "CRASH abort\n", 12, &written, NULL);
    TerminateProcess(GetCurrentProcess(), 3);
}

static void install_crash_handlers(void)
{
    // No error dialogs: report and exit instead.
    SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX);
    SetUnhandledExceptionFilter(on_exception);
    signal(SIGABRT, on_abort);
    _set_abort_behavior(0, _WRITE_ABORT_MSG | _CALL_REPORTFAULT);
}

static void *load_library(const char *path)
{
    (void)path;
    return NULL;
}

static bool unload_library(void *dl, const char *path)
{
    (void)dl;
    (void)path;
    fprintf(stderr, "--dlclose is not supported on Windows\n");
    return false;
}

static DWORD WINAPI worker(LPVOID arg)
{
    (void)arg;
    worker_loop();
    return 0;
}

static void start_worker(void) { CloseHandle(CreateThread(NULL, 0, worker, NULL, 0, NULL)); }

static void sleep_us(long us) { Sleep((DWORD)((us + 999) / 1000)); }

static unsigned default_seed(void)
{
    return (unsigned)time(NULL) ^ (unsigned)GetCurrentProcessId();
}

// No fork(): the check runs in this process, an access violation (the usual
// way the WAF fails once its static objects are destroyed) counting as a
// failure.
static void probe_at_exit(void)
{
    fflush(stdout);
    DWORD code = 0;
    bool ok = false;
    __try {
        ok = waf_works();
    } __except (code = GetExceptionCode(), EXCEPTION_EXECUTE_HANDLER) {
        ok = false;
    }
    if (ok) {
        printf("PROBE alive\n");
    } else {
        printf("PROBE destroyed code=0x%08lx\n", code);
    }
    fflush(stdout);
}

#else

static void on_crash(int sig)
{
    char buf[64];
    const int n = snprintf(buf, sizeof(buf), "CRASH sig=%d\n", sig);
    if (write(STDERR_FILENO, buf, (size_t)n) < 0) {}
    _exit(128 + sig);
}

static void install_crash_handlers(void)
{
    signal(SIGSEGV, on_crash);
    signal(SIGBUS, on_crash);
    signal(SIGABRT, on_crash);
    signal(SIGILL, on_crash);
    signal(SIGFPE, on_crash);
}

static void *load_library(const char *path)
{
#  ifdef EXIT_GATE_HARNESS_DLOPEN
    if (path == NULL) {
        fprintf(stderr, "--lib is required\n");
        exit(2);
    }
    void *dl = dlopen(path, RTLD_NOW | RTLD_LOCAL);
    if (dl == NULL) {
        fprintf(stderr, "dlopen: %s\n", dlerror());
        exit(2);
    }
#    define LOAD_FN(name) *(void **)&waf.name = dlsym(dl, #name);
    DDWAF_FUNCTIONS(LOAD_FN)
    return dl;
#  else
    (void)path;
    return NULL;
#  endif
}

static bool unload_library(void *dl, const char *path)
{
#  ifdef EXIT_GATE_HARNESS_DLOPEN
    if (dlclose(dl) != 0) {
        fprintf(stderr, "dlclose: %s\n", dlerror());
        return false;
    }
    printf(
        "DLCLOSE %s\n", dlopen(path, RTLD_NOW | RTLD_NOLOAD) == NULL ? "unloaded" : "still loaded");
    return true;
#  else
    (void)dl;
    (void)path;
    fprintf(stderr, "--dlclose needs the dlopen build\n");
    return false;
#  endif
}

static void *worker(void *arg)
{
    (void)arg;
    worker_loop();
    return NULL;
}

static void start_worker(void)
{
    pthread_t tid;
    pthread_create(&tid, NULL, worker, NULL);
}

static void sleep_us(long us) { usleep((useconds_t)us); }

static unsigned default_seed(void) { return (unsigned)time(NULL) ^ (unsigned)getpid(); }

static void probe_at_exit(void)
{
    fflush(stdout);
    const pid_t pid = fork();
    if (pid == 0) {
        signal(SIGSEGV, SIG_DFL);
        signal(SIGBUS, SIG_DFL);
        signal(SIGABRT, SIG_DFL);
        signal(SIGILL, SIG_DFL);
        signal(SIGFPE, SIG_DFL);
        _exit(waf_works() ? 0 : 1);
    }
    int status = 0;
    waitpid(pid, &status, 0);
    if (WIFEXITED(status) && WEXITSTATUS(status) == 0) {
        printf("PROBE alive\n");
    } else if (WIFSIGNALED(status)) {
        printf("PROBE destroyed sig=%d\n", WTERMSIG(status));
    } else {
        printf("PROBE destroyed status=%d\n", WEXITSTATUS(status));
    }
    fflush(stdout);
}

#endif
