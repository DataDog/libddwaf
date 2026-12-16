#!/bin/sh
# Unless explicitly stated otherwise all files in this repository are
# dual-licensed under the Apache-2.0 License or BSD-3-Clause License.
#
# This product includes software developed at Datadog (https://www.datadoghq.com/).
# Copyright 2026 Datadog, Inc.

# Runs COMMAND under strace, and fails if it fails or if it makes any
# clock_gettime syscall: libddwaf's timer must get the time from the vDSO,
# whichever libc the library is loaded with.
#
# Usage: no_clock_syscall.sh COMMAND [ARGS...]

trace=$(mktemp)
strace -f -o "$trace" -e trace=clock_gettime "$@"
rc=$?
if grep -q 'clock_gettime(' "$trace"; then
    echo "clock_gettime made syscalls instead of using the vDSO:" >&2
    grep 'clock_gettime(' "$trace" >&2
    rc=1
fi
rm -f "$trace"
exit $rc
