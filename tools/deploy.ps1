# Optional Windows deploy wrapper for ActiveTrackingLantern (GPL-3.0).
# Requires Arcane Lantern's zve1-open-gate-test kit (set $env:KIT_DIR or pass -KitDir).
# Replug the USB cable between separate sessions (e.g. send -> poll).
#
# Usage:
#   $env:KIT_DIR = "C:\path\to\zve1-open-gate-test\windows"
#   .\tools\deploy.ps1 dry                         # check payload size & SHA-256 (no USB)
#   .\tools\deploy.ps1 send                        # upload & load payload/takeover_probe.so
#   .\tools\deploy.ps1 send payload\af_inspect.so  # upload another payload
#   .\tools\deploy.ps1 poll                        # read result file (fresh session)
#   .\tools\deploy.ps1 clear                       # delete result file on camera RAM disk
#   .\tools\deploy.ps1 remove                      # remove leftover matching libJit.so
#
# If PowerShell blocks script execution:
#   powershell -ExecutionPolicy Bypass -File .\tools\deploy.ps1 send
param(
    [Parameter(Position = 0)]
    [ValidateSet("dry", "send", "poll", "clear", "remove")]
    [string]$Mode = "dry",

    [Parameter(Position = 1)]
    [string]$Lib = "",

    [string]$KitDir = $env:KIT_DIR,

    [string]$FirmwareShown = "2.02",

    [string]$ResultPath = "../../tmp_wbshd/zve1_takeover_result.txt",

    [string[]]$AllowSha256 = @()
)
$ErrorActionPreference = "Stop"

$Here = Split-Path -Parent $MyInvocation.MyCommand.Path
$RepoRoot = Split-Path -Parent $Here
$Harness = Join-Path $Here "deploy_with_kit.py"

if (-not $KitDir) {
    $SearchRoots = @(
        (Join-Path $HOME "re"),
        (Join-Path $HOME "Downloads"),
        (Join-Path $HOME "Documents"),
        (Join-Path $HOME "Desktop"),
        (Split-Path -Parent $RepoRoot)
    )
    foreach ($root in $SearchRoots) {
        if (-not (Test-Path $root)) { continue }
        $kitDirs = Get-ChildItem -Path $root -Directory -Filter "zve1-open-gate-test*" -ErrorAction SilentlyContinue
        foreach ($m in $kitDirs) {
            $cand = Join-Path $m.FullName "windows"
            if (Test-Path (Join-Path $cand ".venv\Scripts\python.exe")) {
                $KitDir = $cand
                Write-Host "Auto-detected KIT_DIR: $KitDir"
                break
            }
        }
        if ($KitDir) { break }
    }
}

if (-not $KitDir) {
    throw "KIT_DIR is not set and could not be auto-detected. Set `$env:KIT_DIR or pass -KitDir 'C:\path\to\zve1-open-gate-test\windows'."
}

$Kit = (Resolve-Path $KitDir).Path
$Py = Join-Path $Kit ".venv\Scripts\python.exe"

if (-not $Lib) {
    $Lib = Join-Path $RepoRoot "payload\takeover_probe.so"
}
elseif (-not [IO.Path]::IsPathRooted($Lib)) {
    $Lib = Join-Path (Get-Location) $Lib
}

if (-not (Test-Path $Py)) { throw "Kit Python venv not found: $Py" }
if (-not (Test-Path $Harness)) { throw "Harness not found: $Harness" }
if ($Mode -in @("dry", "send") -and -not (Test-Path $Lib)) {
    throw "Payload not found: $Lib (build it first with .\payload\build.ps1)"
}
if (Test-Path $Lib) {
    $Lib = (Resolve-Path $Lib).Path
}

$ArgsList = @("-I", "-B", $Harness, "--kit-dir", $Kit, "--lib", $Lib, "--result", $ResultPath)
foreach ($sha in $AllowSha256) {
    if ($sha) { $ArgsList += @("--allow-sha256", $sha) }
}

switch ($Mode) {
    "dry"    { $ArgsList += @("--send") }
    "send"   { $ArgsList += @("--send", "--go", "--firmware-shown", $FirmwareShown) }
    "poll"   { $ArgsList += @("--poll", "--go", "--firmware-shown", $FirmwareShown) }
    "clear"  { $ArgsList += @("--clear", "--go", "--firmware-shown", $FirmwareShown) }
    "remove" { $ArgsList += @("--remove-lib", "--go", "--firmware-shown", $FirmwareShown) }
}

Push-Location $Kit
try {
    & $Py @ArgsList
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
}
finally {
    Pop-Location
}
