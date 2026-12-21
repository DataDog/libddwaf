# Unless explicitly stated otherwise all files in this repository are
# dual-licensed under the Apache-2.0 License or BSD-3-Clause License.
#
# This product includes software developed at Datadog (https://www.datadoghq.com/).
# Copyright 2026 Datadog, Inc.

# Runs exit_gate_harness.c scenarios on Windows.
#
# Usage: run_exit_gate_tests.ps1 -DllHarness EXE -StaticHarness EXE

param(
    [Parameter(Mandatory = $true)][string]$DllHarness,
    [Parameter(Mandatory = $true)][string]$StaticHarness
)

$ErrorActionPreference = 'Stop'
$script:failures = 0

# Every run must exit with 0 within a minute.
function Test-Runs([string]$name, [int]$runs, [string]$exe, [string]$argv) {
    $failed = 0
    for ($i = 0; $i -lt $runs; $i++) {
        $p = Start-Process -FilePath $exe -ArgumentList $argv -NoNewWindow -PassThru
        $null = $p.Handle # without it, ExitCode stays empty
        if (-not $p.WaitForExit(60000)) {
            $p.Kill()
            $failed++
        } elseif ($p.ExitCode -ne 0) {
            $failed++
        }
    }
    if ($failed -ne 0) {
        Write-Output "FAIL: $name ($failed/$runs runs failed)"
        $script:failures++
    } else {
        Write-Output "ok: $name"
    }
}

Test-Runs 'dll: run, then exit' 1 $DllHarness '--run'
Test-Runs 'static: run, then exit' 1 $StaticHarness '--run'
Test-Runs 'static: skip, run, then exit' 1 $StaticHarness '--skip --run'
# ddwaf.dll needs no gate: ExitProcess terminates the other threads before the
# DLL's static objects are destroyed.
Test-Runs 'dll: exit while threads run the WAF' 20 $DllHarness '--race'
Test-Runs 'static: skip, exit while threads run the WAF' 20 $StaticHarness '--skip --race'

if ($script:failures -ne 0) {
    exit 1
}
Write-Output 'all checks passed'
