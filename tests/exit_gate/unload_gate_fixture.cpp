// Unless explicitly stated otherwise all files in this repository are
// dual-licensed under the Apache-2.0 License or BSD-3-Clause License.
//
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026 Datadog, Inc.

// A test DSO with compiler-generated destructor registrations. The real gate
// intercepts them, and malloc/free wrappers report its live records to the host
// executable, whose observations survive unloading this DSO.

#include <cstdlib>

#include "unload_gate_observations.h"

extern "C" void *__real_malloc(size_t size);
extern "C" void __real_free(void *ptr);

namespace {

int allocations;
struct observations *observed;

struct counted_object {
    int id;
    bool register_another;
    ~counted_object();
};

counted_object first{1, false};
counted_object second{2, true};

counted_object::~counted_object()
{
    if (observed->callbacks == 3) {
        std::abort();
    }
    observed->order[observed->callbacks++] = id;
    if (register_another) {
        static counted_object nested{3, false};
        (void)nested;
    }
}

} // namespace

extern "C" void observe(struct observations *out)
{
    observed = out;
    observed->allocations = allocations;
}

extern "C" void *__wrap_malloc(size_t size)
{
    void *ptr = __real_malloc(size);
    if (ptr != nullptr) {
        allocations++;
        if (observed != nullptr) {
            observed->allocations = allocations;
        }
    }
    return ptr;
}

extern "C" void __wrap_free(void *ptr)
{
    if (ptr != nullptr) {
        allocations--;
        if (observed != nullptr) {
            observed->allocations = allocations;
        }
    }
    __real_free(ptr);
}
