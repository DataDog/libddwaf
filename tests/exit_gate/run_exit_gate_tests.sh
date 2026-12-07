#!/usr/bin/env bash
# Unless explicitly stated otherwise all files in this repository are
# dual-licensed under the Apache-2.0 License or BSD-3-Clause License.
#
# This product includes software developed at Datadog (https://www.datadoghq.com/).
# Copyright 2026 Datadog, Inc.

# Runs exit_gate_harness.c scenarios on Linux.
#
# Usage: run_exit_gate_tests.sh DLOPEN_HARNESS LIBDDWAF_SO STATIC_HARNESS

set -u

d=("$1" --lib "$2")
static_harness=$3
failures=0

# check NAME RUNS COMMAND...: every run must exit with 0.
check() {
    local name=$1 runs=$2 failed=0
    shift 2
    for ((i = 0; i < runs; i++)); do
        "$@" >/dev/null 2>&1 || failed=$((failed + 1))
    done
    if [[ $failed -ne 0 ]]; then
        echo "FAIL: $name ($failed/$runs runs failed)"
        failures=$((failures + 1))
    else
        echo "ok: $name"
    fi
}

check "dlopen: run, dlclose" 1 "${d[@]}" --run --dlclose
check "dlopen: skip, dlclose" 1 "${d[@]}" --skip --dlclose
check "dlopen: skip, run, dlclose" 1 "${d[@]}" --skip --run --dlclose
check "static: run, then exit" 1 "$static_harness" --run
check "dlopen: skip, exit while threads run the WAF" 20 "${d[@]}" --skip --race
check "static: skip, exit while threads run the WAF" 20 "$static_harness" --skip --race

[[ $failures -eq 0 ]] && echo "all checks passed"
exit $((failures != 0))
