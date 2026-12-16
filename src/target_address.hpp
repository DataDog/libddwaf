// Unless explicitly stated otherwise all files in this repository are
// dual-licensed under the Apache-2.0 License or BSD-3-Clause License.
//
// This product includes software developed at Datadog
// (https://www.datadoghq.com/). Copyright 2024 Datadog, Inc.

#pragma once

#include <cstdint>

namespace ddwaf {

// Dense identifier of an address, assigned by the address_registry of the
// builder in registration order, starting at 0. An address keeps its id for
// the lifetime of the builder, so ids are shared by every ruleset it builds.
using target_index = uint32_t;

} // namespace ddwaf
