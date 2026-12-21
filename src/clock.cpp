// Unless explicitly stated otherwise all files in this repository are
// dual-licensed under the Apache-2.0 License or BSD-3-Clause License.
//
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2021 Datadog, Inc.

#include <atomic>
#include <cerrno>
#include <chrono>
#ifdef __linux__

// NOLINTNEXTLINE(cppcoreguidelines-macro-usage)
#  define _GNU_SOURCE 1
#  include <ctime>

#  include "clock.hpp"
#  include "log.hpp"

namespace ddwaf {

// glibc and musl serve clock_gettime from the vDSO, without a syscall; CI
// checks that with the shipped library (docker/libddwaf/smoketest).
monotonic_clock::time_point monotonic_clock::now() noexcept
{
    struct timespec ts {};
    // NOLINTNEXTLINE(misc-include-cleaner)
    const int ret = ::clock_gettime(CLOCK_MONOTONIC, &ts);
    if (ret < 0) {
        bool expected = false;
        if (warning_issued.compare_exchange_strong(expected, true)) {
            DDWAF_ERROR("clock_gettime failed. Errno {}", errno);
        }
        return time_point(std::chrono::seconds(0));
    }
    return time_point(std::chrono::seconds(ts.tv_sec) + std::chrono::nanoseconds(ts.tv_nsec));
}

// NOLINTNEXTLINE(fuchsia-statically-constructed-objects)
std::atomic_bool monotonic_clock::warning_issued{};

} // namespace ddwaf
#endif
