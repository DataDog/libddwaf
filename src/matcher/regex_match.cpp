// Unless explicitly stated otherwise all files in this repository are
// dual-licensed under the Apache-2.0 License or BSD-3-Clause License.
//
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2021 Datadog, Inc.

#include <algorithm>
#include <cstddef>
#include <memory>
#include <string>
#include <string_view>
#include <utility>

#include "configuration/common/parser_exception.hpp"
#include "dynamic_string.hpp"
#include "matcher/base.hpp"
#include "matcher/regex_match.hpp"
#include "re2.h"

namespace ddwaf::matcher {

regex_match::regex_match(const std::string &regex_str, std::size_t minLength, bool case_sensitive)
    : min_length(minLength)
{
    constexpr unsigned regex_max_mem = 512 * 1024;

    re2::RE2::Options options;
    options.set_max_mem(regex_max_mem);
    options.set_log_errors(false);
    options.set_case_sensitive(case_sensitive);

    regex = std::make_unique<re2::RE2>(regex_str, options);

    // Large programs leave too little of the budget for the DFA cache, which
    // makes RE2 fall back to the much slower NFA on every search. Recompile
    // those with a budget proportional to the program size.
    if (regex->ok()) {
        constexpr int64_t bytes_per_inst = 640;
        constexpr int64_t max_budget = 8 * 1024 * 1024;
        auto wanted = std::min<int64_t>(regex->ProgramSize() * bytes_per_inst, max_budget);
        if (wanted > options.max_mem()) {
            options.set_max_mem(wanted);
            regex = std::make_unique<re2::RE2>(regex_str, options);
        }
    }

    if (!regex->ok()) {
        throw parsing_error("invalid regular expression: " + regex->error_arg());
    }
}

std::pair<match_result, dynamic_string> regex_match::match_impl(std::string_view pattern) const
{
    if (pattern.size() < min_length || pattern.empty()) {
        return {match_result::no_match, {}};
    }

    std::string_view match;
    if (!regex->Match(pattern, 0, pattern.size(), RE2::UNANCHORED, &match, 1)) {
        return {match_result::no_match, {}};
    }

    return {match_result::match, match};
}

} // namespace ddwaf::matcher
