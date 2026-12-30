#requires -Version 5.1
<#
.SYNOPSIS
  Launch the XHS 9.57.0 Pure-Protocol Web Console (zero ADB / zero Frida / zero Unicorn).

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File app-web\start.ps1
  powershell -ExecutionPolicy Bypass -File app-web\start.ps1 -Port 8787
#>
param(
    [string]$BindHost = "127.0.0.1",
    [int]$Port = 8787
)

$RepoRoot = Split-Path -Parent $PSScriptRoot
$VenvPy = Join-Path $RepoRoot ".venv\Scripts\python.exe"

if (Test-Path -LiteralPath $VenvPy) {
    $Py = $VenvPy
    $ModeLabel = "Local .venv"
} else {
    $Py = "python"
    $ModeLabel = "System Python"
}

$Server = Join-Path $PSScriptRoot "server.py"
Write-Host "Starting XHS Pure Console [$ModeLabel] on http://${BindHost}:${Port} ..."
& $Py -X utf8 $Server --host $BindHost --port $Port
