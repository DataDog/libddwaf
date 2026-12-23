// Unless explicitly stated otherwise all files in this repository are
// dual-licensed under the Apache-2.0 License or BSD-3-Clause License.
//
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2025 Datadog, Inc.

#pragma once

#include <string_view>

#include "address_bitset.hpp"
#include "address_registry.hpp"
#include "log.hpp"

namespace ddwaf {

// Warns if waf.context.event is among the addresses of a component other than a
// postprocessor. The address is registered once the preprocessors, filters and
// rules of the batch have been evaluated, and it doesn't cause any of them to be
// evaluated later. They can only read it if they're evaluated in a later batch
// for another reason.
inline void warn_if_context_event(
    const address_bitset &addresses, std::string_view component, std::string_view id)
{
    if (addresses.test(address_registry::context_event_index)) {
        DDWAF_WARN("{} '{}' references {}, which is only meant for postprocessors and doesn't "
                   "cause it to be evaluated",
            component, id, address_registry::context_event_address);
    }
}

} // namespace ddwaf
