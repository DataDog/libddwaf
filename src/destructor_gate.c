// Unless explicitly stated otherwise all files in this repository are
// dual-licensed under the Apache-2.0 License or BSD-3-Clause License.
//
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026 Datadog, Inc.

#include "destructor_gate.h"
#include "ddwaf.h"

// The destructors of the library's static objects are registered at runtime,
// by code that the compiler emits for every static object with a non-trivial
// destructor: with __cxa_atexit on Linux, with atexit with MSVC. They run at
// exit(), even while other threads are still using the objects, or when the
// library is unloaded.
//
// The gate intercepts these registrations, by renaming the library's
// references to the registration function:
//
// - On Linux, references to __cxa_atexit become __wrap___cxa_atexit, and
//   __real___cxa_atexit becomes __cxa_atexit (the linker's --wrap convention).
//   libddwaf.so is linked with -Wl,--wrap=__cxa_atexit; for libddwaf.a, the
//   build applies the same renaming to the library's objects with objcopy.
//   This covers the bundled C++ runtime too.
// - With MSVC (Windows), only ddwaf_static.lib is gated: the build renames
//   atexit to dd_atx in its objects (cmake/coff_rename_syms.ps1); the gate
//   itself registers with the CRT through _onexit, which atexit wraps, so that
//   it needs no renaming back, and the renaming can safely be applied twice.
//   ddwaf.dll needs no gate: its static objects are destroyed when the process
//   detaches the DLL, and by then ExitProcess has terminated the other threads.
//   In objects that aren't renamed (ddwaf.dll, the tests), the gate is unused.
//
// Each destructor is recorded, and the real registration function is handed a
// thunk instead, so that the runtime still runs the entries in the same order
// and at the same time as before, and the thunk decides whether the destructor
// runs.
//
// The gate itself must not have static objects with non-trivial destructors:
// all of its state is plain C data, accessed with C11 atomics.

#if defined(__linux__) || defined(_MSC_VER)

#  include <stdatomic.h>
#  include <stdbool.h>
#  include <stdlib.h>

#  if defined(__linux__)
typedef void (*destructor_fn)(void *);
#  else
typedef void(__cdecl *destructor_fn)(void);
#  endif

struct gated_destructor {
    destructor_fn fn;
    // fn's argument (Linux only: atexit handlers take none).
    void *obj;
    // The previous registration, i.e. the next one to run.
    struct gated_destructor *next;
    // Set by whoever runs the destructor (or skips it for good).
    _Atomic bool done;
};

// Most recent registration first.
static struct gated_destructor *_Atomic registrations = NULL;
static _Atomic bool skip = false;

static struct gated_destructor *record_registration(destructor_fn fn, void *obj);
static struct gated_destructor *claim_newest_pending(void);
static void call_destructor(const struct gated_destructor *rec);

void ddwaf_skip_destructors(void) { atomic_store_explicit(&skip, true, memory_order_release); }

void ddwaf_run_destructors(void)
{
    ddwaf_skip_destructors();

    // Restart from the newest registration after each destructor: one of them
    // may register new entries, which must run before the older ones, as the
    // runtime would run them.
    struct gated_destructor *rec;
    while ((rec = claim_newest_pending()) != NULL) { call_destructor(rec); }
}

#  if defined(__linux__)

// Defined by the linker's --wrap convention, as the real __cxa_atexit. Anything
// that links this object without the renaming fails to link, instead of
// silently bypassing the gate: the libddwaf_objects target adds
// -Wl,--wrap=__cxa_atexit to the link of its consumers (cmake/objects.cmake).
extern int __real___cxa_atexit(destructor_fn fn, void *obj, void *dso);
extern char __dso_handle __attribute__((visibility("hidden")));

static void run_gated_destructor(void *arg);

__attribute__((visibility("hidden"))) int __wrap___cxa_atexit(
    destructor_fn fn, void *obj, void *dso)
{
    struct gated_destructor *rec = record_registration(fn, obj);
    if (rec == NULL) {
        return __real___cxa_atexit(fn, obj, dso);
    }

    // Registered with the same DSO handle, so that libc still removes the
    // entry (running it) at dlclose().
    const int rc = __real___cxa_atexit(run_gated_destructor, rec, dso);
    if (rc != 0) {
        // libc won't run it, so ddwaf_run_destructors must not either.
        atomic_store_explicit(&rec->done, true, memory_order_relaxed);
    }
    return rc;
}

int ddwaf_register_ungated_destructor(void (*fn)(void *), void *obj)
{
    return __real___cxa_atexit(fn, obj, &__dso_handle);
}

// The thunk registered with libc in place of each destructor.
static void run_gated_destructor(void *arg)
{
    struct gated_destructor *rec = arg;
    if (atomic_load_explicit(&skip, memory_order_acquire)) {
        return;
    }
    if (atomic_exchange_explicit(&rec->done, true, memory_order_acq_rel)) {
        return;
    }
    rec->fn(rec->obj);
}

static void call_destructor(const struct gated_destructor *rec) { rec->fn(rec->obj); }

#  else // _MSC_VER

static int real_atexit(_onexit_t fn);
static int __cdecl run_newest_gated_destructor(void);

// Where the atexit calls of ddwaf_static.lib's objects go. The name is at most
// 7 characters long (8 with the underscore that x86 prepends), so that it fits,
// like atexit, in the symbol table entry itself: this lets
// cmake/coff_rename_syms.ps1 rename atexit in place.
int __cdecl dd_atx(destructor_fn fn)
{
    struct gated_destructor *rec = record_registration(fn, NULL);
    if (rec == NULL) {
        return real_atexit((_onexit_t)fn);
    }

    const int rc = real_atexit(run_newest_gated_destructor);
    if (rc != 0) {
        // The CRT won't call the thunk for it, so ddwaf_run_destructors must
        // not run it either.
        atomic_store_explicit(&rec->done, true, memory_order_relaxed);
    }
    return rc;
}

// The thunk registered with the CRT in place of each destructor. atexit
// handlers take no argument, so the thunk can't be told which destructor it
// stands for. But the CRT calls the thunks in the reverse order of their
// registration, which is the order of the records whose destructors haven't
// run, so each call runs the newest one. The order is only uncertain between
// destructors registered concurrently, by different threads, whose relative
// order doesn't matter.
static int __cdecl run_newest_gated_destructor(void)
{
    if (atomic_load_explicit(&skip, memory_order_acquire)) {
        return 0;
    }
    struct gated_destructor *rec = claim_newest_pending();
    if (rec != NULL) {
        rec->fn();
    }
    return 0;
}

// What atexit does (the CRT's atexit calls _onexit, casting the function the
// same way); the call can't be to atexit, which is renamed to dd_atx.
static int real_atexit(_onexit_t fn) { return _onexit(fn) == NULL ? -1 : 0; }

static void call_destructor(const struct gated_destructor *rec) { rec->fn(); }

#  endif

// Records a registration as the newest one; NULL if out of memory.
static struct gated_destructor *record_registration(destructor_fn fn, void *obj)
{
    // Never freed: the runtime may call its thunk until exit or unload, and
    // ddwaf_run_destructors may need it at any time before that.
    struct gated_destructor *rec = malloc(sizeof(*rec));
    if (rec == NULL) {
        return NULL;
    }

    rec->fn = fn;
    rec->obj = obj;
    atomic_init(&rec->done, false);
    rec->next = atomic_load_explicit(&registrations, memory_order_relaxed);
    while (!atomic_compare_exchange_weak_explicit(
        &registrations, &rec->next, rec, memory_order_release, memory_order_relaxed)) {}
    return rec;
}

// Returns the newest registration whose destructor hasn't run, after marking
// it as done, or NULL if there is none.
static struct gated_destructor *claim_newest_pending(void)
{
    struct gated_destructor *rec = atomic_load_explicit(&registrations, memory_order_acquire);
    while (rec != NULL && atomic_exchange_explicit(&rec->done, true, memory_order_acq_rel)) {
        rec = rec->next;
    }
    return rec;
}

#else

void ddwaf_skip_destructors(void) {}

void ddwaf_run_destructors(void) {}

#endif
