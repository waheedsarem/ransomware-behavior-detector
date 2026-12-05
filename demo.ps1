<#
.SYNOPSIS
Walk through the three dashboard risk levels in class.

.DESCRIPTION
First start the detector in a separate PowerShell window from this repository:

    New-Item -ItemType Directory -Force demo-sandbox
    .\.venv\Scripts\python.exe -m detector --watch .\demo-sandbox

Open http://127.0.0.1:5050 in Chrome. Then run .\demo.ps1 in another terminal.
The demo uses only disposable fixtures. It pauses between scenarios so you
can show the dashboard before moving on.
#>
[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
$python = Join-Path $PSScriptRoot '.venv\Scripts\python.exe'
$watch = Join-Path $PSScriptRoot 'demo-sandbox'

if (!(Test-Path -LiteralPath $python -PathType Leaf)) {
    throw 'Create the Python environment and install requirements.txt as shown in the README.'
}
if (!(Test-Path -LiteralPath $watch -PathType Container)) {
    throw 'Create demo-sandbox and start the detector as shown in Get-Help .\demo.ps1.'
}

Push-Location -LiteralPath $PSScriptRoot
try {
    $steps = @(
        @{ Scenario = 'normal'; Title = 'Normal (low risk)'; Explain = 'One ordinary edit appears in Event history. Normal activity creates no alert.' }
        @{ Scenario = 'bulk-copy'; Title = 'Suspicious'; Explain = 'Rapid file writes alone contribute 2 points. Open the Suspicious entry in Recent alerts.' }
        @{ Scenario = 'entropy-burst'; Title = 'High risk'; Explain = 'Rapid file writes and rising entropy contribute 2 points each. Expand the 4-point High risk alert to show the affected files.' }
    )
    foreach ($step in $steps) {
        Write-Host ""
        Write-Host $step.Title
        Write-Host $step.Explain
        Read-Host 'Return to Normal in the dashboard, then press Enter to run this step' | Out-Null
        & $python -m detector.demo $step.Scenario --watch $watch
        if ($LASTEXITCODE -ne 0) {
            throw "The $($step.Scenario) demo failed with exit code $LASTEXITCODE."
        }
    }
    Write-Host ''
    Write-Host 'Recent alerts keeps the results after the current score returns to Normal.'
}
finally {
    Pop-Location
}
