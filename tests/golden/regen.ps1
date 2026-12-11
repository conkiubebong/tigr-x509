# Regenerates tests/corpus: certificates from Go, rcgen, openssl and this module, the
# mutants, and the canonical dumps recorded from Go and Rust.
# Needs: go, cargo (set RUSTUP_HOME/CARGO_HOME), WSL with openssl, and daomai (DAOMAI env var).
# Usage: powershell -NoProfile -File tests/golden/regen.ps1
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
Set-Location $root
$env:GODEBUG = 'x509usepolicies=1'
$target = if ($env:CARGO_TARGET_DIR) { $env:CARGO_TARGET_DIR } else { Join-Path $root 'work\rust-target' }
$env:CARGO_TARGET_DIR = $target
$daomai = if ($env:DAOMAI) { $env:DAOMAI } else { 'daomai' }
$parent = Split-Path -Parent $root
$paths = @('--path', '.', '--path', 'tests')
foreach ($p in 'tigr-asn1', 'tigr-sha256', 'tigr-ed25519', 'tigr-ed25519\ed25519_impl\exports', 'tigr-bytesutil', 'tigr-bytesutil\bytes_utils\exports') { $paths += @('--path', (Join-Path $parent $p)) }

Push-Location tests/golden/rust; cargo build --release; Pop-Location
go run tests/golden/gen_go_certs.go tests/corpus
& "$target\release\gen_rcgen.exe" | Set-Content tests/corpus/rust_certs.hex -Encoding ascii
wsl -d Debian -- bash -c "cd /mnt/$($root.Substring(0,1).ToLower())/$($root.Substring(3).Replace('\','/')) && bash tests/golden/gen_openssl.sh > tests/corpus/openssl_certs.hex"
& $daomai run @paths tests/gen_tigr_certs.tg
go run tests/golden/gen_mutants.go tests/corpus
go run tests/golden/gen_chains.go tests/corpus
& "$target\release\verify_chains.exe" tests/corpus/chains.tsv | Set-Content tests/corpus/chains.rust.tsv -Encoding ascii
foreach ($set in 'go_certs', 'rust_certs', 'openssl_certs', 'tigr_certs', 'mutants') {
    go run tests/golden/dump_go.go "tests/corpus/$set.hex" | Set-Content "tests/corpus/$set.go.tsv" -Encoding ascii
    & "$target\release\dump.exe" "tests/corpus/$set.hex" | Set-Content "tests/corpus/$set.rust.tsv" -Encoding ascii
}
'regenerated'

