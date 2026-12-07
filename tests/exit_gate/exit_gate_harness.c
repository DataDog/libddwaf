// Unless explicitly stated otherwise all files in this repository are
// dual-licensed under the Apache-2.0 License or BSD-3-Clause License.
//
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026 Datadog, Inc.

// Exercises ddwaf_skip_destructors / ddwaf_run_destructors with the real
// library around exit() and, in the dlopen build, dlclose(). See
// run_exit_gate_tests.sh (Linux) and run_exit_gate_tests.ps1 (Windows).
//
// Usage: exit_gate_harness [--lib PATH] [--skip] [--run] [--dlclose] [--race]
//   --lib PATH  the library to dlopen() (dlopen build only)
//   --skip      call ddwaf_skip_destructors() right after loading
//   --run       destroy the WAF instance, then call ddwaf_run_destructors()
//   --dlclose   dlclose() the library before exiting (dlopen build only)
//   --race      exit() while 4 threads keep using the WAF, and keep exiting
//               for a while after the library's destructors would have run
//
// Exits with 0 if nothing crashed.

#include <stdatomic.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if defined(_WIN32)
#  include <windows.h>
#else
#  include <dlfcn.h>
#  include <pthread.h>
#  include <unistd.h>
#endif

#include "ddwaf.h"

#ifdef EXIT_GATE_HARNESS_DLOPEN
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
      X(ddwaf_skip_destructors)                                                                    \
      X(ddwaf_run_destructors)

static struct {
#  define DECLARE_FN(name) __typeof__(&name) name;
    DDWAF_FUNCTIONS(DECLARE_FN)
} waf;
#  define WAF(name) waf.name
#else
#  define WAF(name) name
#endif

// Goes through regular expressions, the SQLi detector and a fingerprint
// processor, which use the library's static objects.
static const char ruleset_json[] =
    "{\"version\":\"2.2\",\"metadata\":{\"rules_version\":\"1.0.0\"},\"rules\":["
    "{\"id\":\"sqli\",\"name\":\"sqli\",\"tags\":{\"type\":\"sql_injection\","
    "\"category\":\"exploit\",\"module\":\"rasp\"},\"conditions\":[{\"operator\":"
    "\"sqli_detector@v2\",\"parameters\":{\"resource\":[{\"address\":\"server.db.statement\"}],"
    "\"params\":[{\"address\":\"server.request.query\"}],"
    "\"db_type\":[{\"address\":\"server.db.system\"}]}}]},"
    "{\"id\":\"ua\",\"name\":\"ua\",\"tags\":{\"type\":\"scanner\",\"category\":\"attack\"},"
    "\"conditions\":[{\"operator\":\"match_regex\",\"parameters\":{\"inputs\":[{\"address\":"
    "\"server.request.headers.no_cookies\",\"key_path\":[\"user-agent\"]}],"
    "\"regex\":\"^arachni\"}}],\"transformers\":[\"lowercase\"]}],"
    "\"processors\":[{\"id\":\"fp\",\"generator\":\"http_header_fingerprint\",\"parameters\":"
    "{\"mappings\":[{\"headers\":[{\"address\":\"server.request.headers.no_cookies\"}],"
    "\"output\":\"_dd.appsec.fp.http.header\"}]},\"evaluate\":true,\"output\":true}]}";

static const char input_json[] =
    "{\"server.db.statement\":\"SELECT * FROM users WHERE id = 1 OR 1=1 -- \","
    "\"server.db.system\":\"mysql\",\"server.request.query\":{\"id\":[\"1 OR 1=1 -- \"]},"
    "\"server.request.headers.no_cookies\":{\"user-agent\":\"Arachni/v1\",\"accept\":\"*/*\"}}";

#define RACE_THREADS 4

static ddwaf_handle handle;
static atomic_int warmed_up;

static void *load_library(const char *path);
static void unload_library(void *dl);
static ddwaf_handle build_instance(void);
static int evaluate(ddwaf_handle h);
static void start_worker(void);
static void sleep_ms(int ms);
static void slow_teardown(void);

int main(int argc, char **argv)
{
    const char *lib = NULL;
    bool skip = false, run = false, do_dlclose = false, race = false;
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--lib") == 0 && i + 1 < argc) {
            lib = argv[++i];
        } else if (strcmp(argv[i], "--skip") == 0) {
            skip = true;
        } else if (strcmp(argv[i], "--run") == 0) {
            run = true;
        } else if (strcmp(argv[i], "--dlclose") == 0) {
            do_dlclose = true;
        } else if (strcmp(argv[i], "--race") == 0) {
            race = true;
        } else {
            fprintf(stderr, "bad option: %s\n", argv[i]);
            return 2;
        }
    }

    // Registered before the library is loaded, so that it runs after the
    // library's destructors, while the threads are still running.
    if (race) {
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

    if (race) {
        for (int i = 0; i < RACE_THREADS; i++) { start_worker(); }
        while (atomic_load(&warmed_up) < RACE_THREADS) { sleep_ms(1); }
        exit(0);
    }

    WAF(ddwaf_destroy)(handle);
    if (run) {
        WAF(ddwaf_run_destructors)();
    }
    if (do_dlclose) {
        unload_library(dl);
    }
    exit(0);
}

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

static int evaluate(ddwaf_handle h)
{
    ddwaf_allocator alloc = WAF(ddwaf_get_default_allocator)();
    ddwaf_context ctx = WAF(ddwaf_context_init)(h, alloc);
    ddwaf_object input;
    ddwaf_object result;
    int rc = -1;
    if (WAF(ddwaf_object_from_json)(&input, input_json, sizeof(input_json) - 1, alloc)) {
        rc = WAF(ddwaf_context_eval)(ctx, &input, alloc, &result, (uint64_t)10 * 1000 * 1000);
        if (rc == DDWAF_OK || rc == DDWAF_MATCH) {
            WAF(ddwaf_object_destroy)(&result, alloc);
        }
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

static void slow_teardown(void) { sleep_ms(20); }

#if defined(_WIN32)

static DWORD WINAPI worker(LPVOID arg)
{
    (void)arg;
    worker_loop();
    return 0;
}

static void start_worker(void) { CloseHandle(CreateThread(NULL, 0, worker, NULL, 0, NULL)); }

static void sleep_ms(int ms) { Sleep((DWORD)ms); }

// A crash must fail the run rather than open an error dialog.
static LONG WINAPI on_crash(EXCEPTION_POINTERS *info)
{
    (void)info;
    TerminateProcess(GetCurrentProcess(), 3);
    return EXCEPTION_EXECUTE_HANDLER;
}

static void *load_library(const char *path)
{
    (void)path;
    SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX);
    SetUnhandledExceptionFilter(on_crash);
    return NULL;
}

static void unload_library(void *dl) { (void)dl; }

#else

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

static void sleep_ms(int ms) { usleep((useconds_t)ms * 1000); }

static void *load_library(const char *path)
{
#  ifdef EXIT_GATE_HARNESS_DLOPEN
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

static void unload_library(void *dl)
{
    if (dl == NULL || dlclose(dl) != 0) {
        fprintf(stderr, "dlclose failed\n");
        exit(2);
    }
}

#endif
