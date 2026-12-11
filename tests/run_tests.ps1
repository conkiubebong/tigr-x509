# Builds and runs every test of tigr-x509 natively (Ed25519 is far too slow in `daomai run`).
# Needs daomai (PATH or $env:DAOMAI). Dependencies are taken from sibling checkouts
# (../tigr-asn1, ../tigr-sha256, ../tigr-ed25519, ../tigr-bytesutil) or, if absent,
# from `daomai install` modules/ in the repository root.
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root
$daomai = if ($env:DAOMAI) { $env:DAOMAI } else { 'daomai' }
$parent = Split-Path -Parent $root
$paths = @('--path', '.', '--path', 'tests')
foreach ($p in 'tigr-asn1', 'tigr-sha256', 'tigr-ed25519', 'tigr-ed25519\ed25519_impl\exports', 'tigr-bytesutil', 'tigr-bytesutil\bytes_utils\exports', 'tigr-p256', 'tigr-hmac') {
    $full = Join-Path $parent $p
    if (Test-Path $full) { $paths += @('--path', $full) }
}
New-Item -ItemType Directory -Force work\bin | Out-Null
$failed = 0
foreach ($test in 'test_api', 'test_corpus', 'test_chains', 'test_p256') {
    & $daomai build "tests/$test.tg" @paths --release -o "work/bin/$test.exe"
    if ($LASTEXITCODE -ne 0) { $failed++; continue }
    & "work/bin/$test.exe"
    if ($LASTEXITCODE -ne 0) { $failed++ }
}
if ($failed -gt 0) { Write-Error "$failed test program(s) failed"; exit 1 }
'all tigr-x509 tests passed'
