// Unless explicitly stated otherwise all files in this repository are
// dual-licensed under the Apache-2.0 License or BSD-3-Clause License.
//
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2021 Datadog, Inc.

#pragma once

#include "address_bitset.hpp"
#include "address_table.hpp"
#include "context_allocator.hpp"
#include "object.hpp"
#include "target_address.hpp"
#include <algorithm>
#include <memory>
#include <string_view>
#include <utility>

namespace ddwaf {

// Stores the targets of a context or subcontext, indexed by their ids.
class object_store {
public:
    // The table must not be null
    explicit object_store(std::shared_ptr<const address_table> table)
        : table_(std::move(table)), latest_batch_(table_->size()), targets_(table_->size())
    {}

    ~object_store() = default;
    object_store(const object_store &other) = delete;
    object_store &operator=(const object_store &other) = delete;
    object_store(object_store &&) = default;
    object_store &operator=(object_store &&) = default;

    // Take ownership of an input object so that views into it remain valid for
    // the lifetime of the store; returns a view over the stored object. This
    // registers no targets.
    object_view insert(owned_object &&input)
    {
        return input_objects_.emplace_back(std::move(input));
    }

    // Set the targets of a batch, a map of addresses to values: each value
    // becomes the target of its address, replacing the previous one, if any.
    // Addresses unknown to the address table are ignored, as no component of
    // the ruleset can read them.
    //
    // When mark_new is true, the addresses are also added to the new-target
    // set, which determines the rules to evaluate.
    //
    // Only views of the values are stored, so the map must be backed by storage
    // that outlives the store (e.g. an object owned via insert, or caller-owned
    // input).
    void apply(map_view batch, bool mark_new = true);

    // Own and apply a single batch as a self-contained unit: the previous
    // new-target set is reset first, then the batch is applied as new. An empty
    // batch only performs the reset. Returns false if the object is not a map.
    bool insert_and_apply(owned_object &&input)
    {
        const object_view view = insert(std::move(input));
        if (!view.is_map()) {
            return false;
        }
        return insert_and_apply(map_view{view});
    }

    bool insert_and_apply(map_view input)
    {
        clear_latest_batch();
        apply(input, /*mark_new=*/true);
        return true;
    }

    // Own and register a single derived target (e.g. produced by a processor),
    // flagging it as new. Unlike insert_and_apply this does not reset the
    // new-target set, since derived targets accumulate within the current batch.
    bool insert_and_apply(target_index target, std::string_view key, owned_object &&input)
    {
        register_target(target, key, insert(std::move(input)), /*mark_new=*/true);
        return true;
    }

    // Reset the new-target set at a batch boundary so the next batch can
    // identify newly-provided addresses; the targets themselves are retained.
    void clear_latest_batch() { latest_batch_.reset(); }

    [[nodiscard]] object_view get_target(target_index target) const
    {
        if (target < targets_.size()) {
            return targets_[target];
        }
        return nullptr;
    }

    [[nodiscard]] bool has_target(target_index target) const
    {
        return get_target(target).has_value();
    }
    [[nodiscard]] bool is_new_target(const target_index target) const
    {
        return latest_batch_.test(target);
    }
    [[nodiscard]] bool has_new_targets() const { return latest_batch_.any(); }
    // The indexes of the targets registered as new in the current batch
    [[nodiscard]] const memory::address_bitset &new_targets() const { return latest_batch_; }
    // Not efficient, but used for testing only
    [[nodiscard]] bool empty() const
    {
        return std::none_of(
            targets_.begin(), targets_.end(), [](object_view v) { return v.has_value(); });
    }

    // An object store created from an upstream store assumes that the original
    // store retains ownership and will outlive this store, therefore only the
    // targets are copied.
    static object_store from_upstream_store(const object_store &upstream)
    {
        return object_store{upstream_tag{}, upstream};
    }

private:
    struct upstream_tag {};

    // Copies the targets of the upstream store, but none of its input objects
    object_store(upstream_tag /*unused*/, const object_store &upstream)
        : table_(upstream.table_), latest_batch_(upstream.latest_batch_),
          targets_(upstream.targets_)
    {}

    // Register a single resolved target, optionally flagging it as new. Shared
    // by apply and insert_and_apply. The target must be in the address table.
    void register_target(
        target_index target, std::string_view key, object_view value, bool mark_new);

    // Shared with the ruleset, never null unless the store has been moved from
    std::shared_ptr<const address_table> table_;
    memory::list<owned_object> input_objects_;
    // Targets registered in the current batch, by index
    memory::address_bitset latest_batch_;
    // Targets by id, an empty view standing for an absent target. It has a slot
    // for every id up to the largest in the address table, but with a few dozen
    // addresses, that's smaller than a map of the targets of a typical request,
    // and cheaper to look up and to copy into subcontexts.
    memory::vector<object_view> targets_;
};

} // namespace ddwaf
