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

// Sets of target indexes (see basic_bitset)

// Bitset allocated with the context allocator, i.e. from the memory resource
// of the current context, for the state of a context
using address_bitset = basic_bitset<memory::context_allocator<uint64_t>, target_index>;

// Bitset allocated with the standard allocator, for use outside of a context,
// where no context memory resource is available, e.g. by the ruleset and the
// objects it's built from
using std_address_bitset = basic_bitset<std::allocator<uint64_t>, target_index>;

} // namespace ddwaf
