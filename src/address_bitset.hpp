// Unless explicitly stated otherwise all files in this repository are
// dual-licensed under the Apache-2.0 License or BSD-3-Clause License.
//
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2025 Datadog, Inc.

#pragma once

#include <cstdint>
#include <memory>

#include "bitset.hpp"
#include "context_allocator.hpp"
#include "target_address.hpp"

namespace ddwaf {

// Set of target indexes (see basic_bitset), for use outside of a context, e.g.
// by the ruleset and the objects it's built from
using address_bitset = basic_bitset<std::allocator<uint64_t>, target_index>;

namespace memory {

// Set of target indexes allocated with the context allocator, i.e. from the
// memory resource of the current context, for the state of a context
using address_bitset = basic_bitset<context_allocator<uint64_t>, target_index>;

} // namespace memory

} // namespace ddwaf
