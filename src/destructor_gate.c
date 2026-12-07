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
// runs. The thunk unlinks and frees its record before invoking the destructor.
// Explicit destruction keeps the records until those runtime thunks consume
// them, including when the destructor has already run or is skipped.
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

struct destructor_call {
    destructor_fn fn;
    // fn's argument (Linux only: atexit handlers take none).
    void *obj;
};

struct gated_destructor {
    struct destructor_call call;
    struct gated_destructor *prev;
    struct gated_destructor *next;
    bool done;
};

// Most recent registration first; all list access is protected by this lock.
static struct gated_destructor *registrations = NULL;
static atomic_flag registrations_lock = ATOMIC_FLAG_INIT;
static _Atomic bool skip = false;

static struct gated_destructor *allocate_registration(destructor_fn fn, void *obj);
static void link_registration(struct gated_destructor *rec);
static void unlink_registration(struct gated_destructor *rec);
static bool claim_newest_pending(struct destructor_call *call);
static void call_destructor(const struct destructor_call *call);
static void lock_registrations(void);
static void unlock_registrations(void);

void ddwaf_skip_destructors(void) { atomic_store_explicit(&skip, true, memory_order_release); }

void ddwaf_run_destructors(void)
{
    ddwaf_skip_destructors();

    // Restart from the newest registration after each destructor: one of them
    // may register new entries, which must run before the older ones, as the
    // runtime would run them.
    struct destructor_call call;
    while (claim_newest_pending(&call)) { call_destructor(&call); }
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
    struct gated_destructor *rec = allocate_registration(fn, obj);
    if (rec == NULL) {
        return __real___cxa_atexit(fn, obj, dso);
    }

    // Publish before registering: libc may invoke the thunk on another thread
    // before __real___cxa_atexit returns. On success, only the thunk owns rec.
    lock_registrations();
    link_registration(rec);
    unlock_registrations();

    // Registered with the same DSO handle, so that libc still removes the
    // entry (running it) at dlclose().
    const int rc = __real___cxa_atexit(run_gated_destructor, rec, dso);
    if (rc != 0) {
        // No thunk will run for a failed registration.
        lock_registrations();
        unlink_registration(rec);
        unlock_registrations();
        free(rec);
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
    lock_registrations();
    struct destructor_call call = rec->call;
    const bool run = !rec->done && !atomic_load_explicit(&skip, memory_order_acquire);
    unlink_registration(rec);
    unlock_registrations();
    free(rec);
    if (run) {
        call_destructor(&call);
    }
}

static void call_destructor(const struct destructor_call *call) { call->fn(call->obj); }

#  else // _MSC_VER

static int real_atexit(_onexit_t fn);
static int __cdecl run_newest_gated_destructor(void);

// Where the atexit calls of ddwaf_static.lib's objects go. The name is at most
// 7 characters long (8 with the underscore that x86 prepends), so that it fits,
// like atexit, in the symbol table entry itself: this lets
// cmake/coff_rename_syms.ps1 rename atexit in place.
int __cdecl dd_atx(destructor_fn fn)
{
    struct gated_destructor *rec = allocate_registration(fn, NULL);
    if (rec == NULL) {
        return real_atexit((_onexit_t)fn);
    }

    const int rc = real_atexit(run_newest_gated_destructor);
    if (rc == 0) {
        // The thunk has no argument: publish only successful registrations,
        // so an earlier thunk can't consume a record whose registration fails.
        lock_registrations();
        link_registration(rec);
        unlock_registrations();
    } else {
        free(rec);
    }
    return rc;
}

// The thunk registered with the CRT in place of each destructor. atexit
// handlers take no argument, so the thunk can't be told which destructor it
// stands for. Each call consumes the newest record, even when its destructor
// is skipped or has already run explicitly. The order is only uncertain between
// destructors registered concurrently, by different threads, whose relative
// order doesn't matter.
static int __cdecl run_newest_gated_destructor(void)
{
    // A thunk may run before its registering thread has published the record.
    // Never hold the list lock while calling the CRT: it may hold its own
    // termination lock while invoking us.
    struct gated_destructor *rec;
    for (;;) {
        lock_registrations();
        rec = registrations;
        if (rec != NULL) {
            break;
        }
        unlock_registrations();
    }
    struct destructor_call call = rec->call;
    const bool run = !rec->done && !atomic_load_explicit(&skip, memory_order_acquire);
    unlink_registration(rec);
    unlock_registrations();
    free(rec);
    if (run) {
        call_destructor(&call);
    }
    return 0;
}

// What atexit does (the CRT's atexit calls _onexit, casting the function the
// same way); the call can't be to atexit, which is renamed to dd_atx.
static int real_atexit(_onexit_t fn) { return _onexit(fn) == NULL ? -1 : 0; }

static void call_destructor(const struct destructor_call *call) { call->fn(); }

#  endif

static struct gated_destructor *allocate_registration(destructor_fn fn, void *obj)
{
    struct gated_destructor *rec = malloc(sizeof(*rec));
    if (rec == NULL) {
        return NULL;
    }

    rec->call.fn = fn;
    rec->call.obj = obj;
    rec->done = false;
    return rec;
}

// Called with the list lock held.
static void link_registration(struct gated_destructor *rec)
{
    rec->prev = NULL;
    rec->next = registrations;
    if (registrations != NULL) {
        registrations->prev = rec;
    }
    registrations = rec;
}

// Linux callbacks carry their record, which needn't be the head when
// registrations on different threads reach libc in a different order.
// Called with the list lock held.
static void unlink_registration(struct gated_destructor *rec)
{
    if (rec->prev != NULL) {
        rec->prev->next = rec->next;
    } else {
        registrations = rec->next;
    }
    if (rec->next != NULL) {
        rec->next->prev = rec->prev;
    }
}

// Claim a pending destructor, retaining its record for the runtime's thunk.
// Copy under the lock so no caller retains a record that a thunk could free.
static bool claim_newest_pending(struct destructor_call *call)
{
    lock_registrations();
    struct gated_destructor *rec = registrations;
    while (rec != NULL && rec->done) {
        rec = rec->next;
    }
    const bool found = rec != NULL;
    if (found) {
        rec->done = true;
        *call = rec->call;
    }
    unlock_registrations();
    return found;
}

static void lock_registrations(void)
{
    while (atomic_flag_test_and_set_explicit(&registrations_lock, memory_order_acquire)) {}
}

static void unlock_registrations(void)
{
    atomic_flag_clear_explicit(&registrations_lock, memory_order_release);
}

#else

void ddwaf_skip_destructors(void) {}

void ddwaf_run_destructors(void) {}

#endif
