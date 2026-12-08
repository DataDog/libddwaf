# Unless explicitly stated otherwise all files in this repository are
# dual-licensed under the Apache-2.0 License or BSD-3-Clause License.
#
# This product includes software developed at Datadog (https://www.datadoghq.com/).
# Copyright 2026 Datadog, Inc.

# Checks ddwaf_skip_destructors / ddwaf_run_destructors (src/destructor_gate.c)
# around exit() on Windows; the counterpart of run_exit_gate_tests.sh.
#
# Usage: run_exit_gate_tests.ps1 -DllHarness EXE -StaticHarness EXE
#
# RACE_RUNS (default 20) sets the number of runs of the exit race scenarios.

param(
    [Parameter(Mandatory = $true)][string]$DllHarness,
    [Parameter(Mandatory = $true)][string]$StaticHarness
)

$ErrorActionPreference = 'Stop'

$raceRuns = if ($env:RACE_RUNS) { [int]$env:RACE_RUNS } else { 20 }
$script:failures = 0

# Runs EXE with ARGS; returns its exit status ('HANG' after the timeout) and
# its output, on one line.
function Invoke-Harness([string]$exe, [string]$argv, [int]$timeoutMs = 60000) {
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $exe
    $psi.Arguments = $argv
    $psi.UseShellExecute = $false
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $p = [System.Diagnostics.Process]::Start($psi)
    $out = $p.StandardOutput.ReadToEndAsync()
    $err = $p.StandardError.ReadToEndAsync()
    if (-not $p.WaitForExit($timeoutMs)) {
        $p.Kill()
        $p.WaitForExit()
        return @{ rc = 'HANG'; out = '' }
    }
    $text = ($out.Result + $err.Result).Trim() -replace "`r?`n", ' | '
    return @{ rc = $p.ExitCode; out = $text }
}

# Expects status 0 and output matching REGEX.
function Test-Expect([string]$name, [string]$regex, [string]$exe, [string]$argv) {
    $r = Invoke-Harness $exe $argv
    if ($r.rc -ne 0 -or $r.out -notmatch $regex) {
        Write-Output "FAIL: $name (status $($r.rc), expected 0; output must match '$regex')"
        Write-Output "    $($r.out)"
        $script:failures++
    } else {
        Write-Output "ok: $name"
    }
}

# Allows at most MAX runs that crash or hang.
function Test-Race([string]$name, [int]$max, [string]$exe, [string]$argv) {
    $crashes = 0
    for ($i = 0; $i -lt $raceRuns; $i++) {
        $r = Invoke-Harness $exe "$argv --seed $i"
        if ($r.rc -ne 0) {
            $crashes++
        }
    }
    if ($crashes -gt $max) {
        Write-Output "FAIL: $name ($crashes/$raceRuns runs crashed, at most $max allowed)"
        $script:failures++
    } else {
        Write-Output "ok: $name ($crashes/$raceRuns runs crashed)"
    }
}

# ddwaf.dll isn't gated, and needn't be: its static objects are destroyed when
# the process detaches it, after ExitProcess has terminated the other threads,
# and after the program's own atexit handlers.
Test-Expect 'dll: alive in the atexit handlers' '^EXIT \| PROBE alive$' $DllHarness '--probe'
Test-Expect 'dll: skip, then exit' '^EXIT \| PROBE alive$' $DllHarness '--skip --probe'
Test-Expect 'dll: run, then exit' '^EXIT$' $DllHarness '--run'
Test-Expect 'dll: skip, run, then exit' '^EXIT$' $DllHarness '--skip --run'

# The single dispatcher is registered before main's probe, which therefore
# runs before the static library's destructor batch.
Test-Expect 'static: application probe runs before the destructor batch' '^EXIT \| PROBE alive' $StaticHarness '--probe'
Test-Expect 'static: skip, then exit' '^EXIT \| PROBE alive$' $StaticHarness '--skip --probe'
Test-Expect 'static: run, then exit' '^EXIT$' $StaticHarness '--run'
Test-Expect 'static: run, destructors ran before exit' '^EXIT \| PROBE destroyed' $StaticHarness '--run --probe'
Test-Expect 'static: skip, run, then exit' '^EXIT$' $StaticHarness '--skip --run'

# Other threads keep using the WAF while main exits.
Test-Race 'dll: exit while threads run the WAF' 0 `
    $DllHarness '--threads 4 --delay-us 3000 --slow-ms 20'
Test-Race 'static: skip, exit while threads run the WAF' 0 `
    $StaticHarness '--skip --threads 4 --delay-us 3000 --slow-ms 20'

if ($script:failures -ne 0) {
    Write-Output "$($script:failures) check(s) failed"
    exit 1
}
Write-Output 'all checks passed'
