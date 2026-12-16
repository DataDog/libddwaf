// Unless explicitly stated otherwise all files in this repository are
// dual-licensed under the Apache-2.0 License or BSD-3-Clause License.
//
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2025 Datadog, Inc.

#include <memory>
#include <mutex>
#include <string_view>
#include <vector>

#include "address_registry.hpp"
#include "address_table.hpp"
#include "object.hpp"
#include "object_store.hpp"
#include "target_address.hpp"

#include "common/base_utils.hpp"

namespace ddwaf {

namespace {

std::mutex &registry_mutex()
{
    static std::mutex mtx;
    return mtx;
}

} // namespace

target_index get_target_index(std::string_view address)
{
    const std::lock_guard lock{registry_mutex()};
    return test::global_address_registry().register_address(address);
}

namespace test {

address_registry &global_address_registry()
{
    static address_registry registry;
    return registry;
}

std::shared_ptr<const address_table> global_address_table()
{
    const std::lock_guard lock{registry_mutex()};

    // The registry is append-only, so the last snapshot is only outdated if
    // it grew. The previous ones are retained, as stores may still use them.
    static std::vector<std::shared_ptr<const address_table>> tables;
    const auto &registry = global_address_registry();
    if (tables.empty() || tables.back()->size() != registry.size()) {
        tables.emplace_back(std::make_shared<const address_table>(registry.snapshot()));
    }
    return tables.back();
}

object_store make_store() { return object_store{*global_address_table()}; }

object_view get_target(const object_store &store, std::string_view address)
{
    const std::lock_guard lock{registry_mutex()};
    const auto target = global_address_registry().find(address);
    return target.has_value() ? store.get_target(*target) : object_view{};
}

} // namespace test

} // namespace ddwaf
