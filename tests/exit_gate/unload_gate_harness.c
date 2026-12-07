// Unless explicitly stated otherwise all files in this repository are
// dual-licensed under the Apache-2.0 License or BSD-3-Clause License.
//
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026 Datadog, Inc.

// Load and unload the DSO built from unload_gate_fixture.cpp and the real gate.
// Observe compiler-generated C++ destructor calls and live gate allocations
// through host-owned counters that remain valid after the DSO is unloaded.

#define _GNU_SOURCE

#include <stdio.h>
#include <stdlib.h>

#include <dlfcn.h>
#include <sys/wait.h>
#include <unistd.h>

#include "unload_gate_observations.h"

static struct observations out;
static int mode;

static void run_mode(const char *path);
static void check_at_exit(void);

int main(int argc, char **argv)
{
    if (argc != 2) {
        fprintf(stderr, "usage: %s FIXTURE_SO\n", argv[0]);
        return 2;
    }
    for (mode = 0; mode < 4; mode++) {
        pid_t pid = fork();
        if (pid < 0) {
            abort();
        }
        if (pid == 0) {
            alarm(30);
            run_mode(argv[1]);
            exit(0);
        }
        int status;
        if (waitpid(pid, &status, 0) != pid || !WIFEXITED(status) || WEXITSTATUS(status) != 0) {
            return 1;
        }
    }
    puts("unload gate: all checks passed");
    return 0;
}

static void run_mode(const char *path)
{
    // On musl, dlclose retains the DSO and its callbacks. Observe their
    // eventual execution at exit, after the thunks registered by dlopen.
    if (atexit(check_at_exit) != 0) {
        abort();
    }
    for (int i = 0; i < 32; i++) {
        out = (struct observations){0};
        void *dl = dlopen(path, RTLD_NOW | RTLD_LOCAL);
        if (dl == NULL) {
            fprintf(stderr, "dlopen: %s\n", dlerror());
            abort();
        }
        void (*observe)(struct observations *) = dlsym(dl, "observe");
        void (*skip)(void) = dlsym(dl, "ddwaf_skip_destructors");
        void (*run)(void) = dlsym(dl, "ddwaf_run_destructors");
        if (observe == NULL || skip == NULL || run == NULL) {
            abort();
        }
        observe(&out);
        if (out.allocations == 0) {
            abort();
        }
        if (mode & 1) {
            skip();
        }
        if (mode & 2) {
            run();
            run();
            // Explicit destruction owns the records and reclaims them now.
            if (out.allocations != 0 || out.callbacks != 3) {
                abort();
            }
        }
        if (dlclose(dl) != 0) {
            abort();
        }
        void *retained = dlopen(path, RTLD_NOW | RTLD_NOLOAD);
        if (retained != NULL) {
            dlclose(retained);
#ifdef __GLIBC__
            fprintf(stderr, "test DSO unexpectedly remained loaded on glibc\n");
            abort();
#endif
            // Keep out alive until exit, when the runtime owns cleanup.
            if (!(mode & 2) && out.allocations == 0) {
                abort();
            }
            break;
        }
        int expected = mode == 1 ? 0 : 3;
        if (out.allocations != 0 || out.callbacks != expected) {
            fprintf(stderr, "mode %d, iteration %d: %d allocations, %d callbacks (expected %d)\n",
                mode, i, out.allocations, out.callbacks, expected);
            abort();
        }
        if (expected == 3 && (out.order[0] != 2 || out.order[1] != 3 || out.order[2] != 1)) {
            abort();
        }
    }
}

static void check_at_exit(void)
{
    if (out.allocations != 0 || out.callbacks != (mode == 1 ? 0 : 3)) {
        abort();
    }
    if (mode != 1 && (out.order[0] != 2 || out.order[1] != 3 || out.order[2] != 1)) {
        abort();
    }
}
