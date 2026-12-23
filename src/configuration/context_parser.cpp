// Unless explicitly stated otherwise all files in this repository are
// dual-licensed under the Apache-2.0 License or BSD-3-Clause License.
//
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2025 Datadog, Inc.

#include <string>
#include <unordered_map>
#include <utility>

#include "configuration/common/configuration.hpp"
#include "configuration/common/configuration_collector.hpp"
#include "configuration/common/parser_exception.hpp"
#include "configuration/common/raw_configuration.hpp"
#include "configuration/context_parser.hpp"
#include "log.hpp"
#include "ruleset_info.hpp"

namespace ddwaf {

void parse_context(const raw_configuration::map &context, configuration_collector &cfg,
    ruleset_info::section_info &info)
{
    context_spec spec;
    for (const auto &[key, value] : context) {
        try {
            if (key == "language") {
                spec.language = static_cast<std::string>(value);
            } else if (key == "language_version") {
                spec.language_version = static_cast<std::string>(value);
            } else if (key == "dependencies") {
                spec.dependencies =
                    static_cast<std::unordered_map<std::string, std::string>>(value);
            } else {
                DDWAF_WARN("Unknown context key '{}'", key);
                info.add_failed(key, parser_error_severity::error, "unknown context key");
                continue;
            }
            DDWAF_DEBUG("Parsed context key '{}'", key);
            info.add_loaded(key);
        } catch (const parsing_exception &e) {
            // Includes bad_cast, e.g. a non-string language or dependency version
            DDWAF_WARN("Failed to parse context key '{}': {}", key, e.what());
            info.add_failed(key, e.severity(), e.what());
        }
    }

    cfg.set_context(std::move(spec));
}

} // namespace ddwaf
