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
// The first intercepted registration installs one runtime dispatcher. All
// destructors go on our own stack and run newest first, including destructors
// registered by another destructor. This preserves order within the gated
// library, but groups its destructors at the first registration's position in
// the runtime's callback table, changing interleaving with application callbacks.
// Explicit destruction drains the same stack. The runtime holds no pointers
// to individual records, so either path can pop and free them immediately.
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
#  if defined(__linux__)
    void *obj; // atexit handlers (Windows) take no argument
#  endif
};

struct gated_destructor {
    struct destructor_call call;
    struct gated_destructor *next;
};

// Whether the runtime dispatcher has been registered with the runtime.
// REGISTRATION_FAILED is final: later registrations fail without retrying.
enum dispatcher_state { UNREGISTERED, REGISTERING, REGISTERED, REGISTRATION_FAILED };

// Who runs the destructors: ddwaf_run_destructors, or the runtime (libc on
// Linux, the CRT on Windows) at exit or unload.
enum run_mode { EXPLICIT, RUNTIME_INITIATED };

// The list and runtime_finished are protected by registrations_lock.
static struct gated_destructor *registrations = NULL;
static _Atomic bool registrations_lock = false;
static _Atomic enum dispatcher_state registration_state = UNREGISTERED;
static bool runtime_finished = false;
static _Atomic bool skip = false;

// The functions below that return int return 0 on success, and nonzero (the
// runtime's own error, or -1) if the destructor won't run.
//
// dso_handle is the DSO handle passed to __cxa_atexit, which the Itanium C++
// ABI types as void *; it is unused (NULL) on Windows.
static int record_registration(struct destructor_call call, void *dso_handle);
static int ensure_runtime_dispatcher(void *dso_handle);
static int register_runtime_dispatcher(void *dso_handle);
static void run_registered_destructors(enum run_mode mode);
static void call_destructor(const struct destructor_call *call);
static void lock_registrations(void);
static void unlock_registrations(void);

void ddwaf_skip_destructors(void) { atomic_store_explicit(&skip, true, memory_order_release); }

void ddwaf_run_destructors(void)
{
    ddwaf_skip_destructors();

    run_registered_destructors(EXPLICIT);
}

#  if defined(__linux__)

// Defined by the linker's --wrap convention, as the real __cxa_atexit. Anything
// that links this object without the renaming fails to link, instead of
// silently bypassing the gate: the libddwaf_objects target adds
// -Wl,--wrap=__cxa_atexit to the link of its consumers (cmake/objects.cmake).
extern int __real___cxa_atexit(destructor_fn fn, void *obj, void *dso);
extern char __dso_handle __attribute__((visibility("hidden")));

static void run_gated_destructors(void *arg);

__attribute__((visibility("hidden"))) int __wrap___cxa_atexit(
    destructor_fn fn, void *obj, void *dso_handle)
{
    return record_registration((struct destructor_call){.fn = fn, .obj = obj}, dso_handle);
}

int ddwaf_register_ungated_destructor(void (*fn)(void *), void *obj)
{
    return __real___cxa_atexit(fn, obj, &__dso_handle);
}

static int register_runtime_dispatcher(void *dso_handle)
{
    // Keep the first registration's DSO handle so dlclose runs the dispatcher.
    return __real___cxa_atexit(run_gated_destructors, NULL, dso_handle);
}

static void run_gated_destructors(void *arg)
{
    (void)arg;
    run_registered_destructors(RUNTIME_INITIATED);
}

static void call_destructor(const struct destructor_call *call) { call->fn(call->obj); }

#  else // _MSC_VER

static int real_atexit(_onexit_t fn);
static int __cdecl run_gated_destructors(void);

// Where the atexit calls of ddwaf_static.lib's objects go. The name is at most
// 7 characters long (8 with the underscore that x86 prepends), so that it fits,
// like atexit, in the symbol table entry itself: this lets
// cmake/coff_rename_syms.ps1 rename atexit in place.
int __cdecl dd_atx(destructor_fn fn)
{
    return record_registration((struct destructor_call){.fn = fn}, NULL);
}

static int register_runtime_dispatcher(void *dso_handle)
{
    (void)dso_handle;
    return real_atexit(run_gated_destructors);
}

static int __cdecl run_gated_destructors(void)
{
    run_registered_destructors(RUNTIME_INITIATED);
    return 0;
}

// What atexit does (the CRT's atexit calls _onexit, casting the function the
// same way); the call can't be to atexit, which is renamed to dd_atx.
static int real_atexit(_onexit_t fn) { return _onexit(fn) == NULL ? -1 : 0; }

static void call_destructor(const struct destructor_call *call) { call->fn(); }

#  endif

static int record_registration(struct destructor_call call, void *dso_handle)
{
    struct gated_destructor *rec = malloc(sizeof(*rec));
    if (rec == NULL) {
        return -1;
    }

    rec->call = call;
    int rc = ensure_runtime_dispatcher(dso_handle);
    if (rc != 0) {
        free(rec);
        return rc;
    }

    lock_registrations();
    if (runtime_finished) {
        // The dispatcher may finish while another thread is registering.
        // Reject late records rather than leave them with no future consumer.
        unlock_registrations();
        free(rec);
        return -1;
    }
    rec->next = registrations;
    registrations = rec;
    unlock_registrations();
    return 0;
}

static int ensure_runtime_dispatcher(void *dso_handle)
{
    for (;;) {
        enum dispatcher_state state =
            atomic_load_explicit(&registration_state, memory_order_acquire);
        if (state == REGISTERED) {
            return 0;
        }
        if (state == REGISTRATION_FAILED) {
            return -1;
        }
        if (state == UNREGISTERED &&
            atomic_compare_exchange_weak_explicit(&registration_state, &state, REGISTERING,
                memory_order_acq_rel, memory_order_acquire)) {
            // Never hold our list lock when entering the CRT: Windows may
            // invoke the dispatcher while holding its termination lock.
            int rc = register_runtime_dispatcher(dso_handle);
            atomic_store_explicit(&registration_state, rc == 0 ? REGISTERED : REGISTRATION_FAILED,
                memory_order_release);
            return rc;
        }
    }
}

static void run_registered_destructors(enum run_mode mode)
{
    for (;;) {
        lock_registrations();
        struct gated_destructor *rec = registrations;
        if (rec == NULL) {
            if (mode == RUNTIME_INITIATED) {
                runtime_finished = true;
            }
            unlock_registrations();
            return;
        }
        registrations = rec->next;
        struct destructor_call call = rec->call;
        bool run = mode == EXPLICIT || !atomic_load_explicit(&skip, memory_order_acquire);
        unlock_registrations();
        free(rec);
        if (run) {
            call_destructor(&call);
        }
    }
}

static void lock_registrations(void)
{
    while (atomic_exchange_explicit(&registrations_lock, true, memory_order_acquire)) {}
}

static void unlock_registrations(void)
{
    atomic_store_explicit(&registrations_lock, false, memory_order_release);
}

#else

void ddwaf_skip_destructors(void) {}

void ddwaf_run_destructors(void) {}

#endif
