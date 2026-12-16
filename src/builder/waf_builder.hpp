// Unless explicitly stated otherwise all files in this repository are
// dual-licensed under the Apache-2.0 License or BSD-3-Clause License.
//
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2021 Datadog, Inc.

#pragma once

#include <memory>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "address_registry.hpp"
#include "builder/ruleset_builder.hpp"
#include "configuration/common/raw_configuration.hpp"
#include "configuration/configuration_manager.hpp"
#include "re2.h"
#include "ruleset_info.hpp"
#include "waf.hpp"

namespace ddwaf {

class waf_builder {
public:
    waf_builder() = default;
    ~waf_builder() = default;
    waf_builder(waf_builder &&) = delete;
    waf_builder(const waf_builder &) = delete;
    waf_builder &operator=(waf_builder &&) = delete;
    waf_builder &operator=(const waf_builder &) = delete;

    bool add_or_update(const std::string &path, raw_configuration &root, ruleset_info &info)
    {
        return cfg_mgr_.add_or_update(path, root, info);
    }

    bool remove(const std::string &path) { return cfg_mgr_.remove(path); }

    ddwaf::waf build()
    {
        auto [global_config, current_changes] = cfg_mgr_.consolidate();
        auto ruleset = rbuilder_.build(global_config, current_changes, registry_);
        return waf{std::move(ruleset)};
    }

    std::vector<std::string_view> get_filtered_config_paths(re2::RE2 &filter) const
    {
        return cfg_mgr_.get_filtered_config_paths(filter);
    }

    std::vector<std::string_view> get_config_paths() const { return cfg_mgr_.get_config_paths(); }

protected:
    // Ids of the addresses known to the parsers, for the lifetime of the
    // builder; it must be declared before the configuration manager using it
    address_registry registry_;
    configuration_manager cfg_mgr_{registry_};
    ruleset_builder rbuilder_;
};

} // namespace ddwaf
