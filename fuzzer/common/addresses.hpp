// Unless explicitly stated otherwise all files in this repository are
// dual-licensed under the Apache-2.0 License or BSD-3-Clause License.
//
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2025 Datadog, Inc.

#pragma once

#include "address_registry.hpp"

// Registry of the addresses of the fuzzed conditions, standing in for the
// registry of the builder
inline ddwaf::address_registry &fuzzer_addresses()
{
    static ddwaf::address_registry registry;
    return registry;
}
