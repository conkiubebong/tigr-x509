# tigr-x509

X.509 certificates for Tigr: parse them, build and verify chains, check host names, and generate Ed25519 certificates (a self-signed one for a local TLS endpoint, or a small private CA). Import name: `x509`. It is built on `tigr-asn1` (DER and PEM), `tigr-ed25519` and `tigr-sha256`.

## Install

```sh
daomai install tigr-bytesutil-0.1.5
daomai install tigr-sha256
daomai install tigr-ed25519
daomai install tigr-asn1
daomai install tigr-x509
```

## Use

```python
from x509 import generate_local_tls_certificate, parse_certificate_pem, verify_chain, VerifyOptions
from asn1 import utf8_encode

# 32 random bytes from a cryptographic source: Tigr has none built in, so the caller supplies the seed
seed = my_secure_random_32_bytes()
lc = generate_local_tls_certificate(seed, ["localhost", "127.0.0.1", "::1"], now_unix, 365)
# lc.cert_pem and lc.key_pem (PKCS#8, secret) are what a TLS server loads

cert = parse_certificate_pem(utf8_encode(lc.cert_pem))
opts = VerifyOptions(now_unix, [cert], [])      # trust this certificate
opts.dns_name = "localhost"
result = verify_chain(cert, opts)
print(result.ok, result.kind, result.error)
```

Parsing and everything that does not sign or verify works without Ed25519. Build tests and programs natively (`daomai build --release`): Ed25519 under `daomai run` is about 100 times slower.

## What it does

| Area | API |
| --- | --- |
| Parse | `parse_certificate(der)`, `parse_certificate_pem(bytes)`, `parse_certificates_pem(bytes)`, `Certificate` fields (version, serial, names, validity as Unix seconds, public key, signature, extensions) and the decoded extensions: basic constraints, key usage (`KU_*` bits), extended key usage, subject alternative names (DNS, email, URI, IP), subject and authority key id, name constraints (DNS, IP, email, URI), CRL distribution points, AIA (OCSP, CA issuers), certificate policies, unhandled critical extensions |
| Names | `Name`, `name_string` (Go's RFC 2253 text), `names_equal` (RFC 5280 7.1 matching), `encode_name`, `parse_ip`, `format_ip`, `ip_in_network` |
| Verify | `verify_chain(leaf, VerifyOptions) -> VerifyResult`, `verify_hostname(cert, host)`, `check_signature_from(cert, issuer)` |
| Generate | `generate_local_tls_certificate`, `generate_self_signed(seed, CertParams)`, `issue_certificate(params, subject_key, issuer_name, issuer_seed, issuer_key_id)` for a private CA, `certificate_pem` |
| Keys | `ed25519_public_key`, `ed25519_sign`, `ed25519_spki`, PKCS#8 `ed25519_private_key_der/pem` and the parsers (RFC 8410) |

`verify_chain` follows Go's `Certificate.Verify` and RFC 5280 section 6: validity period, issuer and subject linkage (also by key identifiers), signatures, CA flag and `keyCertSign`, `pathLenConstraint`, name constraints for DNS, IP, email and URI names, extended key usage down the chain, unhandled critical extensions, host name or IP match against the SANs only (no common name), wildcard as one whole left label. It backtracks over candidates with the same subject, so cross-signed and decoy intermediates work. It returns a result instead of raising; `kind` is one of `expired`, `not_yet_valid`, `name_mismatch`, `not_authorized_to_sign`, `too_many_intermediates`, `incompatible_usage`, `name_constraint`, `unknown_authority`, `bad_signature`, `unsupported_signature`, `unhandled_critical`.

## Design

* Sans-IO and offset based: certificates are `list[int]` DER; nothing reads files or clocks. The caller passes `now` and the random seed.
* Errors: `X509Error` for malformed input and invalid builder arguments; verification returns a `VerifyResult`.
* The parser mirrors the structure and the accept/reject rules of Go's `crypto/x509` parser, because that parser has been exercised by the whole Internet. Where this module is stricter than Go it says so (below).
* The generator always uses Ed25519 (RFC 8410) and adds only what a TLS peer needs: basic constraints, key usage, extended key usage, SAN, subject key id (RFC 7093 truncated SHA-256) and authority key id. rcgen's default for a local endpoint is ECDSA P-256; Tigr has no ECDSA signer yet, and Ed25519 certificates are accepted by rustls-webpki, Go and OpenSSL (verified, see Tests).

## Limits (honest list)

* Signatures: only Ed25519 can be checked or made. ECDSA and RSA certificates parse and chain, but a link signed with them reports `unsupported_signature` unless `VerifyOptions.allow_unverified_signatures` is set (then the link is trusted without a signature check; do not do that for real trust decisions). No RSA or ECDSA primitives exist in the Tigr ecosystem yet.
* An EC public key is checked for curve, type and length but not for lying on the curve (Go does; it needs big number arithmetic). On the mutated corpus that is the only case where Go rejects and this parser accepts (23 of 1176).
* Stricter than Go: trailing bytes inside the certificate SEQUENCE and a non-context class tag in a SAN are errors here; Go skips them. Extension values must be exactly one element.
* Differences from rustls-webpki, by design: trust anchors are checked as certificates (validity, CA flag, pathLen, key usage, as Go does), `anyExtendedKeyUsage` is honored, email name constraints are enforced, bracketed IPv6 hosts are accepted.
* No revocation (CRL, OCSP), no certificate policy processing, no directoryName constraints, no RSA-PSS or SHA-1 handling, no CSR or PKCS#12.
* `generate_*` takes the seed from the caller. Tigr's runtime has only a non-cryptographic `random`, so the caller must supply 32 random bytes from a system source.
* Targets: Windows x64 (everything). Linux x64: parsing, names, chain structure and the differential corpus test build and pass (cross-built, run in WSL Debian); anything that signs or verifies Ed25519 does not build for Linux yet because `tigr-ed25519`'s SHA-512 uses `u64` rotation which the Linux back end rejects (compiler gap, see report).

## Tests

```sh
powershell -NoProfile -ExecutionPolicy Bypass -File tests/run_tests.ps1   # sibling checkouts of the dependencies, daomai on PATH or $env:DAOMAI
```

* `tests/test_api.tg`: 49 checks (IP text, RFC 8032 and RFC 8410 vectors, names, host matching, generation, PEM, verification outcomes, builder errors).
* `tests/test_corpus.tg`: 1274 certificates parsed and compared field by field with Go 1.27.4 `crypto/x509` and Rust `x509-parser` 0.18.1: 93 valid ones made by Go (60, five key types, chains, name constraints, odd names), rcgen 0.14.12 (12), OpenSSL 3.5.7 (15), and this module (11), plus 1176 mutants (bit flips, truncations, insertions, trailing bytes). Result: every valid certificate agrees with both on every comparable field; on mutants 288 accepted by both, 960 rejected by both, 3 stricter than Go, 0 more lenient than Go except the 23 off-curve points. Also run once (not committed) on the 85 certificates of the Windows root stores: all agree with Go and Rust (Go and this parser reject the same one).
* `tests/test_chains.tg`: 85 chain scenarios (expiry, CA flag, pathLen, EKU, name constraints, key usage, critical extensions, bad signatures, decoy and cross-signed issuers, IP and wildcard names, 13 built by this module). Same accept/reject decision as Go in 85 of 85 (the reason differs once); 9 deliberate differences from rustls-webpki are listed by the test.
* Interoperability of the generated certificates: accepted by Go `Verify`, rustls-webpki and `openssl verify -purpose sslserver -verify_hostname` (OpenSSL 3.5.7, WSL).
* Regenerate the recorded data: `tests/golden/regen.ps1` (needs Go, cargo, WSL openssl).

## Performance

Native release build, Windows x64: parse 0.054 ms per 373 byte certificate (6.6 MB/s); generate a self-signed certificate 53 ms (key derivation, SHA-256 ids, one signature); verify a leaf plus CA chain 25 ms (one Ed25519 verification); a chain that only needs the trust anchor 0.007 ms.

## Origin

* The parser structure and its acceptance rules, the name string format, host matching and the chain verification rules follow Go `crypto/x509` (Go 1.27.4, BSD-3-Clause, https://go.dev; license in `LICENSE-UPSTREAM`). Code was re-expressed in Tigr, not copied mechanically.
* Studied for behavior and used as differential oracles: Rust `x509-parser` 0.18.1 (MIT OR Apache-2.0, https://github.com/rusticata/x509-parser), `rcgen` 0.14.12 (MIT OR Apache-2.0, https://github.com/rustls/rcgen; the generator covers what DaoMaiViewPhone's core uses it for), `rustls-webpki` 0.103.17 (ISC, https://github.com/rustls/webpki). No code from them is included.
* Specifications: RFC 5280, RFC 8410, RFC 7093, RFC 6125 and X.690.
