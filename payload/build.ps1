# Cross-compile Sony ZV-E1 (aarch64 Linux, glibc 2.25, -nostdlib) payloads on Windows using Zig.
#
# Examples:
#   .\build.ps1                                                                   # STAGE=1 read-only
#   .\build.ps1 -Stage 4 -GimbalMac "aa:bb:cc:dd:ee:ff" -C2Toggle -ActiveTrackMenu -RunSeconds 1800
#   .\build.ps1 -Target af_inspect
param(
    [ValidateSet("probe", "af_inspect")]
    [string]$Target = "probe",
    [int]$Stage = 1,
    [string]$GimbalMac = "",
    [int]$RunSeconds = 1800,
    [switch]$C2Toggle,
    [switch]$ActiveTrackMenu,
    [switch]$SendPing,
    [switch]$SkipDisc
)
$ErrorActionPreference = "Stop"

$Zig = if ($env:ZIG) { $env:ZIG } else { "zig" }
$Here = Split-Path -Parent $MyInvocation.MyCommand.Path
Push-Location $Here
try {
    if ($Target -eq "af_inspect") {
        & $Zig cc --target=aarch64-linux-gnu.2.25 -shared -fPIC -nostdlib -ffreestanding -fno-builtin `
            -fno-stack-protector -Os -s -Wall -Wno-unused-function af_inspect.c -o af_inspect.so
        if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
        $sz = (Get-Item "af_inspect.so").Length
        if ($sz -gt 65520) { throw "af_inspect.so is $sz bytes (exceeds 65520-byte SET_FILE2 limit)" }
        Write-Host "Built af_inspect.so ($sz bytes)"
        return
    }

    $Flags = @("-DSTAGE=$Stage", "-DRUN_SECONDS=$RunSeconds")
    if ($Stage -ge 3) {
        if (-not $GimbalMac) {
            throw "Specify -GimbalMac 'aa:bb:cc:dd:ee:ff' for Stage >= 3"
        }
        $Parts = $GimbalMac.Split(":")
        if ($Parts.Count -ne 6) { throw "Invalid MAC format: $GimbalMac (expected aa:bb:cc:dd:ee:ff)" }
        for ($i = 0; $i -lt 6; $i++) {
            $Flags += "-DMAC$i=0x$($Parts[$i])"
        }
    }
    if ($C2Toggle)    { $Flags += "-DC2_TOGGLE=1" }
    if ($ActiveTrackMenu) { $Flags += "-DACTIVE_TRACK_MENU=1" }
    if ($SendPing)    { $Flags += "-DSEND_PING=1" }
    if ($SkipDisc)    { $Flags += "-DSKIP_DISC=1" }

    & $Zig cc --target=aarch64-linux-gnu.2.25 -shared -fPIC -nostdlib -ffreestanding -fno-builtin `
        -fno-stack-protector -Os -s -Wall -Wextra -Werror -Wno-unused-function `
        @Flags takeover_probe.c -o takeover_probe.so
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

    $sz = (Get-Item "takeover_probe.so").Length
    if ($sz -gt 65520) { throw "takeover_probe.so is $sz bytes (exceeds 65520-byte SET_FILE2 limit)" }
    Write-Host "Built STAGE=$Stage -> takeover_probe.so ($sz bytes)"
}
finally {
    Pop-Location
}
