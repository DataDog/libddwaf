#!/usr/bin/env bash
# Unless explicitly stated otherwise all files in this repository are
# dual-licensed under the Apache-2.0 License or BSD-3-Clause License.
#
# This product includes software developed at Datadog (https://www.datadoghq.com/).
# Copyright 2026 Datadog, Inc.

# Checks ddwaf_skip_destructors / ddwaf_run_destructors (src/destructor_gate.c)
# around exit() and dlclose().
#
# Usage: run_exit_gate_tests.sh DLOPEN_HARNESS LIBDDWAF_SO DIRECT_HARNESS STATIC_HARNESS
#
# RACE_RUNS (default 20) sets the number of runs of the exit race scenarios.

set -u

dlopen_harness=$1
lib=$2
direct_harness=$3
static_harness=$4
race_runs=${RACE_RUNS:-20}

failures=0

# expect NAME EXPECTED_STATUS EXPECTED_OUTPUT_REGEX COMMAND...
expect() {
    local name=$1 status=$2 regex=$3
    shift 3
    local out rc
    out=$("$@" 2>&1)
    rc=$?
    if [[ $rc -ne $status ]] || ! grep -Eq "$regex" <<<"$out"; then
        echo "FAIL: $name (status $rc, expected $status; output must match '$regex')"
        sed 's/^/    /' <<<"$out"
        failures=$((failures + 1))
    else
        echo "ok: $name"
    fi
}

# race NAME MAX_CRASHES COMMAND...
race() {
    local name=$1 max=$2
    shift 2
    local crashes=0 i rc
    for ((i = 0; i < race_runs; i++)); do
        "$@" --seed "$i" >/dev/null 2>&1
        rc=$?
        if [[ $rc -ne 0 ]]; then
            crashes=$((crashes + 1))
        fi
    done
    if [[ $crashes -gt $max ]]; then
        echo "FAIL: $name ($crashes/$race_runs runs crashed, at most $max allowed)"
        failures=$((failures + 1))
    else
        echo "ok: $name ($crashes/$race_runs runs crashed)"
    fi
}

d=("$dlopen_harness" --lib "$lib")

# Without ddwaf_skip_destructors, the destructors run at exit, as before.
expect "dlopen: destructors run at exit by default" 0 '^PROBE destroyed' "${d[@]}" --probe
expect "dlopen: skip, then exit" 0 '^PROBE alive' "${d[@]}" --skip --probe
expect "dlopen: run, then exit" 0 '^EXIT' "${d[@]}" --run
expect "dlopen: run, destructors ran before exit" 0 '^PROBE destroyed' "${d[@]}" --run --probe
expect "dlopen: skip, run, then exit" 0 '^EXIT' "${d[@]}" --skip --run
expect "dlopen: dlclose, then exit" 0 '^EXIT' "${d[@]}" --dlclose
expect "dlopen: skip, dlclose, then exit" 0 '^EXIT' "${d[@]}" --skip --dlclose
expect "dlopen: run, dlclose, then exit" 0 '^EXIT' "${d[@]}" --run --dlclose
expect "dlopen: skip, run, dlclose, then exit" 0 '^EXIT' "${d[@]}" --skip --run --dlclose

# For linked libraries the dispatcher is registered before main's probe.
# Even later function-local statics are destroyed by that earlier dispatcher,
# so the probe runs first unless destruction is requested explicitly.
for variant in direct static; do
    h=$direct_harness
    [[ $variant == static ]] && h=$static_harness
    expect "$variant: application probe runs before the destructor batch" 0 '^PROBE alive' "$h" --probe
    expect "$variant: skip, then exit" 0 '^PROBE alive' "$h" --skip --probe
    expect "$variant: run, then exit" 0 '^EXIT' "$h" --run
    expect "$variant: run, destructors ran before exit" 0 '^PROBE destroyed' "$h" --run --probe
done

# Other threads keep using the WAF while main exits.
race "dlopen: skip, exit while threads run the WAF" 0 \
    "${d[@]}" --skip --threads 4 --delay-us 3000 --slow-ms 20
race "direct: skip, exit while threads run the WAF" 0 \
    "$direct_harness" --skip --threads 4 --delay-us 3000 --slow-ms 20
race "static: skip, exit while threads run the WAF" 0 \
    "$static_harness" --skip --threads 4 --delay-us 3000 --slow-ms 20

if [[ $failures -ne 0 ]]; then
    echo "$failures check(s) failed"
    exit 1
fi
echo "all checks passed"
