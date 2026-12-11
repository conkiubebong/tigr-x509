# tigr-x509

X.509 certificate parsing, chain verification, and generation (self-signed, CSR-free, Ed25519 and P-256) for Tigr. Works on Windows and Linux.

## Install

```
daomai install tigr-x509
```

## Quick start

```tigr
import x509

# Parse a PEM certificate and inspect it
cert: x509.Certificate = x509.parse_certificate_pem(pem_bytes)
print(x509.certificate_summary(cert))
print(x509.fingerprint_sha256(cert))

# Verify a chain against a trusted root
opts: x509.VerifyOptions = x509.VerifyOptions()
opts.dns_name = "example.com"
result: x509.VerifyResult = x509.verify_chain([leaf, intermediate], [root], opts)

# Generate a self-signed certificate (Ed25519)
params: x509.CertParams = x509.CertParams()
params.subject_cn = "My CA"
pem: str = x509.generate_self_signed(params)

# Generate a local TLS identity ready for use in tests (P-256)
tls: x509.LocalTlsCertificate = x509.generate_local_tls_certificate_p256(["localhost"], [])
```

## API

### `parse_certificate(der: list[int]) -> Certificate`
Parse a DER-encoded certificate. Raises `X509Error` on malformed input.

### `parse_certificate_pem(data: list[int]) -> Certificate`
Parse the first `CERTIFICATE` block from PEM bytes. Raises `X509Error` if none is found.

### `parse_certificates_pem(data: list[int]) -> list[Certificate]`
Parse all `CERTIFICATE` blocks from PEM bytes, in order.

### `verify_chain(chain: list[Certificate], roots: list[Certificate], opts: VerifyOptions) -> VerifyResult`
Verify a certificate chain against a set of trust anchors.

### `verify_hostname(cert: Certificate, name: str) -> bool`
Check whether `name` matches the certificate's SAN or CN.

### `generate_self_signed(params: CertParams) -> str`
Generate a self-signed Ed25519 certificate and return the PEM string.

### `generate_self_signed_p256(params: CertParams) -> str`
Generate a self-signed P-256 certificate and return the PEM string.

### `issue_certificate(params: CertParams) -> str`
Issue a certificate signed by the given issuer key (Ed25519).

### `issue_certificate_p256(params: CertParams) -> str`
Issue a certificate signed by the given issuer key (P-256).

### `generate_local_tls_certificate(dns_names: list[str], ip_addresses: list[str]) -> LocalTlsCertificate`
Generate a CA and a leaf TLS certificate (Ed25519) for local use.

### `generate_local_tls_certificate_p256(dns_names: list[str], ip_addresses: list[str]) -> LocalTlsCertificate`
Same but using P-256.

### `fingerprint_sha256(cert: Certificate) -> str`
Lowercase hex SHA-256 of the DER encoding of `cert`.

### `certificate_summary(cert: Certificate) -> str`
Multi-line text of the main certificate fields, for logs and diagnostics.

### `Certificate`
Parsed certificate: `version`, `serial_hex`, `issuer`, `subject`, `not_before`, `not_after`, `dns_names`, `ip_addresses`, `is_ca`, `raw`, and more.

### `X509Error`
Exception raised for malformed ASN.1/DER/PEM input.

### `VerifyOptions`
Options for `verify_chain`: `dns_name`, `ip_address`, `current_time`.

### `VerifyResult`
Outcome of `verify_chain`: `ok`, `error`.

### `CertParams`
Builder for certificate generation fields.

### `LocalTlsCertificate`
Holds the generated CA and leaf certificate/key pair.

## Platform support

| Platform | Status |
|----------|--------|
| Windows x64 | ✅ |
| Linux x64 | ✅ |
| Android ARM64 | ❌ |

## License
MIT or Apache-2.0 — see LICENSE files.
