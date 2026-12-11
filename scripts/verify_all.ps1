param(
    [switch]$SkipDiff
)

$ErrorActionPreference = "Stop"

function Resolve-MoonBin {
    if ($env:MOON_BIN -and (Test-Path $env:MOON_BIN)) {
        return $env:MOON_BIN
    }
    if ($env:MOON_HOME -and (Test-Path (Join-Path $env:MOON_HOME "bin\moon.exe"))) {
        return (Join-Path $env:MOON_HOME "bin\moon.exe")
    }
    $cmd = Get-Command moon.exe -ErrorAction SilentlyContinue
    if ($cmd) {
        return $cmd.Source
    }
    $defaultBin = Join-Path $HOME ".moon\bin\moon.exe"
    if (Test-Path $defaultBin) {
        return $defaultBin
    }
    throw "Unable to locate moon.exe (set MOON_BIN or MOON_HOME, or add moon to PATH)"
}

$Moon = Resolve-MoonBin

$RepoRoot = Split-Path -Parent $PSScriptRoot
Push-Location $RepoRoot

$Failures = 0

function Run-Check {
    param(
        [string]$Label,
        [string[]]$CmdArgs
    )
    Write-Host "[RUN ] $Label"
    & $Moon @CmdArgs
    if ($LASTEXITCODE -ne 0) {
        Write-Host "[FAIL] $Label (exit $LASTEXITCODE)" -ForegroundColor Red
        $script:Failures += 1
    } else {
        Write-Host "[PASS] $Label" -ForegroundColor Green
    }
}

try {
    Run-Check "moon fmt --check" @("fmt", "--check")
    Run-Check "moon check native --deny-warn" @("check", "--target", "native", "--deny-warn")
    Run-Check "moon check js --deny-warn" @("check", "--target", "js", "--deny-warn")
    Run-Check "moon check wasm-gc --deny-warn" @("check", "--target", "wasm-gc", "--deny-warn")
    Run-Check "moon test native --deny-warn" @("test", "--target", "native", "--deny-warn")
    Run-Check "moon test js --deny-warn" @("test", "--target", "js", "--deny-warn")
    Run-Check "moon test wasm-gc --deny-warn" @("test", "--target", "wasm-gc", "--deny-warn")
    Run-Check "moon build" @("build")
    Run-Check "moon info" @("info")

    foreach ($t in @("native", "js", "wasm-gc")) {
        Run-Check "CLI version ($t)" @("run", "cmd/main", "--target", $t, "--", "version")
        Run-Check "CLI help ($t)" @("run", "cmd/main", "--target", $t, "--", "help")
    }

    $Examples = @(
        "basic_codec",
        "bitlist_bitvector",
        "beacon_header_root",
        "sparse_large_list",
        "single_merkle_proof",
        "multi_merkle_proof",
        "path_to_gindex",
        "union_and_nested",
        "stable_and_progressive",
        "adversarial_malformed"
    )
    foreach ($ex in $Examples) {
        Run-Check "example $ex" @("run", "examples/$ex")
    }

    if (-not $SkipDiff) {
        Write-Host "[RUN ] Python remerkleable differential oracle"
        python scripts/diff_remerkleable.py
        if ($LASTEXITCODE -ne 0) {
            Write-Host "[FAIL] diff_remerkleable.py (exit $LASTEXITCODE)" -ForegroundColor Red
            $Failures += 1
        } else {
            Write-Host "[PASS] diff_remerkleable.py" -ForegroundColor Green
        }
    }

    Write-Host "[RUN ] LOC counter"
    python scripts/count_code.py
} finally {
    Pop-Location
}

if ($Failures -gt 0) {
    Write-Host "Verification completed with $Failures failure(s)." -ForegroundColor Red
    exit 1
}
Write-Host "All verification gates passed." -ForegroundColor Green
exit 0
