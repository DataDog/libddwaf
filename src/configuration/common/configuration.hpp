// Unless explicitly stated otherwise all files in this repository are
// dual-licensed under the Apache-2.0 License or BSD-3-Clause License.
//
// This product includes software developed at Datadog
// (https://www.datadoghq.com/). Copyright 2024 Datadog, Inc.

#pragma once

#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <type_traits>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

#include "action_mapper.hpp"
#include "exclusion/common.hpp"
#include "exclusion/object_filter.hpp"
#include "expression.hpp"
#include "indexed_multivector.hpp"
#include "obfuscator.hpp"
#include "processor/base.hpp"
#include "rule.hpp"
#include "scanner.hpp"
#include "utils.hpp"

namespace ddwaf {

struct rule_spec {
    bool enabled;
    rule_flags flags;
    core_rule::source_type source;
    std::string name;
    std::unordered_map<std::string, std::string> tags;
    std::shared_ptr<expression> expr;
    std::vector<std::string> actions;
    std::vector<rule_attribute> attributes;
    // Conditions of the rule whose targets are all static context addresses
    // (context.*). These are evaluated once, at build time, against the static
    // context; they are kept apart from `expr`, which only contains the
    // conditions evaluated at request time. A null or empty expression means
    // that the rule doesn't depend on the static context.
    std::shared_ptr<expression> context_expr;
};

enum class reference_type : uint8_t { none, id, tags };

struct reference_spec {
    reference_type type;
    std::string ref_id;
    std::unordered_map<std::string, std::string> tags;
};

struct rule_override_spec {
    reference_type type;
    std::optional<bool> enabled;
    std::optional<std::vector<std::string>> actions;
    std::vector<reference_spec> targets;
    std::unordered_map<std::string, std::string> tags;
};

struct rule_filter_spec {
    std::shared_ptr<expression> expr;
    std::vector<reference_spec> targets;
    filter_mode on_match;
    std::string custom_action;
};

struct input_filter_spec {
    std::shared_ptr<expression> expr;
    std::shared_ptr<object_filter> filter;
    std::vector<reference_spec> targets;
};

enum class processor_type : uint8_t {
    extract_schema,
    http_endpoint_fingerprint,
    http_network_fingerprint,
    http_header_fingerprint,
    session_fingerprint,
    jwt_decode,
    uri_parse,
};

struct processor_spec {
    processor_type type;
    std::shared_ptr<expression> expr;
    std::vector<processor_mapping> mappings;
    struct {
        std::vector<reference_spec> include;
        std::vector<reference_spec> exclude;
    } scanners;
    bool evaluate{false};
    bool output{true};
};

struct processor_override_spec {
    std::vector<reference_spec> targets;
    struct {
        std::vector<reference_spec> include;
        std::vector<reference_spec> exclude;
    } scanners;
};

enum class data_type : uint8_t { unknown, data_with_expiration, ip_with_expiration };

struct data_spec {
    using value_type = std::pair<std::string, uint64_t>;
    data_type type{data_type::unknown};
    indexed_multivector<std::string, value_type> values;
};

// Static, process-level context provided by the tracer at build time. Rule
// conditions targeting only context.* addresses are evaluated against it when
// the ruleset is built.
struct context_spec {
    std::optional<std::string> language;
    std::optional<std::string> language_version;
    std::optional<std::unordered_map<std::string, std::string>> dependencies;
};

struct action_spec {
    action_type type;
    std::string type_str;
    std::unordered_map<std::string, scalar_type> parameters;
};

enum class change_set : uint16_t {
    none = 0,
    rules = 1,
    custom_rules = 2,
    rule_overrides = 4,
    filters = 8,
    rule_data = 16,
    processors = 32,
    processor_overrides = 64,
    scanners = 128,
    actions = 256,
    exclusion_data = 512,
    obfuscator = 1024,
    context = 2048,
};

// NOLINTBEGIN(clang-analyzer-optin.core.EnumCastOutOfRange)
constexpr change_set operator|(change_set lhs, change_set rhs)
{
    return static_cast<change_set>(static_cast<std::underlying_type_t<change_set>>(lhs) |
                                   static_cast<std::underlying_type_t<change_set>>(rhs));
}

constexpr change_set &operator|=(change_set &lhs, change_set rhs) { return lhs = lhs | rhs; }

constexpr change_set operator&(change_set lhs, change_set rhs)
{
    return static_cast<change_set>(static_cast<std::underlying_type_t<change_set>>(lhs) &
                                   static_cast<std::underlying_type_t<change_set>>(rhs));
}

constexpr change_set &operator&=(change_set &lhs, change_set rhs) { return lhs = lhs & rhs; }

constexpr bool contains(change_set set, change_set opt) { return (set & opt) != change_set::none; }
// NOLINTEND(clang-analyzer-optin.core.EnumCastOutOfRange)

// The configuration_change_spec structure contains the IDs of all elements
// introduced by the given configuration. This can be used later on to remove
// the contents from the global configuration.
struct configuration_change_spec {
    [[nodiscard]] bool empty() const { return content == change_set::none; }

    // Specifies the contents of the configuration
    change_set content{change_set::none};
    // Rule IDs
    std::unordered_set<std::string> base_rules;
    std::unordered_set<std::string> user_rules;
    // Rule data IDs consist of a pair containing the data ID and a given unique
    // ID for the given data spec.
    std::vector<std::pair<std::string, std::string>> rule_data;
    // Rule override IDs consisting of a unique ID auto-generated for each override
    std::unordered_set<std::string> rule_overrides_by_id;
    std::unordered_set<std::string> rule_overrides_by_tags;
    // Filter IDs
    std::unordered_set<std::string> rule_filters;
    std::unordered_set<std::string> input_filters;
    // Exclusion data IDs consist of a pair containing the data ID and a given
    // unique ID for the given data spec.
    std::vector<std::pair<std::string, std::string>> exclusion_data;
    // Processor IDs
    std::unordered_set<std::string> processors;
    // Processor  override IDs consisting of a unique ID auto-generated for each override
    std::unordered_set<std::string> processor_overrides;
    // Scanner IDs
    std::unordered_set<std::string> scanners;
    // Action IDs
    std::unordered_set<std::string> actions;
};

// The configuration spec is a global configuration structure which is generated
// from all the partial configurations. Each item in this configuration has its
// own unique ID which is mapped to the independent configuration so that it can
// be later removed as needed.
struct configuration_spec {
    // Obtained from 'rules'
    std::unordered_map<std::string, rule_spec> base_rules;
    // Obtained from 'custom_rules'
    std::unordered_map<std::string, rule_spec> user_rules;
    // Obtained from 'rules_data', depends on base_rules_
    std::unordered_map<std::string, data_spec> rule_data;
    // Obtained from 'rules_override'
    // The distinction is only necessary due to the restriction that
    // overrides by ID are to be considered a priority over overrides by tags
    std::unordered_map<std::string, rule_override_spec> rule_overrides_by_id;
    std::unordered_map<std::string, rule_override_spec> rule_overrides_by_tags;
    // Obtained from 'exclusions'
    std::unordered_map<std::string, rule_filter_spec> rule_filters;
    std::unordered_map<std::string, input_filter_spec> input_filters;
    // Obtained from 'exclusion_data', depends on exclusions_
    std::unordered_map<std::string, data_spec> exclusion_data;
    // Obtained from 'processors'
    std::unordered_map<std::string, processor_spec> processors;
    // Obtained from 'processor_override'
    std::unordered_map<std::string, processor_override_spec> processor_overrides;
    // Obtained from 'scanners'
    std::unordered_map<std::string, scanner> scanners;
    // Obtained from 'actions'
    std::unordered_map<std::string, action_spec> actions;
    // Obtained from 'obfuscator'
    std::shared_ptr<match_obfuscator> obfuscator;
    // Obtained from 'context', a null pointer means no context was provided
    std::shared_ptr<const context_spec> context;
};

} // namespace ddwaf
