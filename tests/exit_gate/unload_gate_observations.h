// Unless explicitly stated otherwise all files in this repository are
// dual-licensed under the Apache-2.0 License or BSD-3-Clause License.
//
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026 Datadog, Inc.

#ifndef UNLOAD_GATE_OBSERVATIONS_H
#define UNLOAD_GATE_OBSERVATIONS_H

struct observations {
    int allocations;
    int callbacks;
    int order[3];
};

#endif
