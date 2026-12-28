// Unless explicitly stated otherwise all files in this repository are
// dual-licensed under the Apache-2.0 License or BSD-3-Clause License.
//
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2025 Datadog, Inc.

#pragma once

#include "configuration/common/configuration_collector.hpp"
#include "configuration/common/raw_configuration.hpp"
#include "ruleset_info.hpp"

namespace ddwaf {

// Parses the static context section. Each supported key (language,
// language_version, dependencies) is reported as loaded or failed in the
// section diagnostics; unknown keys and invalid types are reported as failed
// without affecting the remaining keys. The context is always set, even if
// some or all of its keys are invalid.
void parse_context(const raw_configuration::map &context, configuration_collector &cfg,
    ruleset_info::section_info &info);

} // namespace ddwaf
