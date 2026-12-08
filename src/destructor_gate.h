// Unless explicitly stated otherwise all files in this repository are
// dual-licensed under the Apache-2.0 License or BSD-3-Clause License.
//
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026 Datadog, Inc.

#ifndef DDWAF_DESTRUCTOR_GATE_H
#define DDWAF_DESTRUCTOR_GATE_H

#ifdef __cplusplus
extern "C" {
#endif

#ifdef __linux__
// Registers fn(obj) to run at exit, or when the library is unloaded, like the
// destructor of a static object, but bypassing the gate of destructor_gate.c:
// ddwaf_skip_destructors and ddwaf_run_destructors don't affect it. Only for
// cleanups that must run even when the library is unloaded after
// ddwaf_skip_destructors, and that are safe while other threads use the WAF.
int ddwaf_register_ungated_destructor(void (*fn)(void *), void *obj)
    __attribute__((visibility("hidden")));
#endif

#ifdef __cplusplus
}
#endif

#endif // DDWAF_DESTRUCTOR_GATE_H
