// Unless explicitly stated otherwise all files in this repository are
// dual-licensed under the Apache-2.0 License or BSD-3-Clause License.
//
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2021 Datadog, Inc.
#include <cassert>
#include <cstddef>
#include <string_view>

#include "log.hpp"
#include "object.hpp"
#include "object_store.hpp"
#include "target_address.hpp"

namespace ddwaf {

void object_store::apply(map_view batch, bool mark_new)
{
    const auto size = batch.size();
    for (std::size_t i = 0; i < size; ++i) {
        auto [key_obj, value] = batch.at(i);
        if (key_obj.empty()) {
            continue;
        }

        auto key = key_obj.as<std::string_view>();
        auto target = table_->find(key);
        if (!target.has_value()) {
            DDWAF_DEBUG("Ignoring unknown target '{}'", key);
            continue;
        }
        register_target(*target, key, value, mark_new);
    }
}

void object_store::register_target(
    target_index target, std::string_view key, object_view value, bool mark_new)
{
    // The ids of the addresses of the ruleset, which is all the library
    // registers, are those of its address table
    assert(target < targets_.size());

    if (targets_[target].has_value()) {
        DDWAF_DEBUG("Replacing target '{}' in object store", key);
    } else {
        DDWAF_DEBUG("Inserting target '{}' into object store", key);
        ++target_count_;
    }

    targets_[target] = value;
    if (mark_new) {
        latest_batch_.set(target);
    }
}

} // namespace ddwaf
