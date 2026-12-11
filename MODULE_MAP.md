# Module map

## Capabilities

Distribution `tigr-x509` exposes `import x509`.

| Capability | Public API | Verified targets |
| --- | --- | --- |
| Parse certificates (DER, PEM) with extensions | `parse_certificate`, `parse_certificate_pem`, `parse_certificates_pem`, `Certificate` | windows-x64 (linux-x64 parse only) |
| Names, IP text | `Name`, `name_string`, `names_equal`, `encode_name`, `parse_ip`, `format_ip` | windows-x64 |
| Chain and host verification | `verify_chain`, `VerifyOptions`, `VerifyResult`, `verify_hostname` | windows-x64 |
| Generate Ed25519 certificates and keys | `generate_local_tls_certificate`, `generate_self_signed`, `issue_certificate`, `ed25519_private_key_pem` | windows-x64, linux-x64 |
| Generate ECDSA P-256 certificates and keys (since v0.1.1) | `generate_local_tls_certificate_p256`, `generate_self_signed_p256`, `issue_certificate_p256`, `p256_private_key_pem` | windows-x64, linux-x64 |

## Source ownership

| Path | Owns |
| --- | --- |
| `x509/_cert.tg` | `Certificate`, `parse_certificate`, extension parsing |
| `x509/_name.tg` | `Name`, `X509Error`, name text and encoding |
| `x509/_verify.tg` | chain building and validation, host matching, name constraints |
| `x509/_build.tg` | `CertParams`, certificate generation (Ed25519 and, since v0.1.1, P-256) |
| `x509/_key.tg` | Ed25519 and P-256 keys, PKCS#8/SEC1, signature checks |
| `x509/_ip.tg`, `_oid.tg`, `_api.tg` | IP text, OID and key usage constants, PEM conveniences |
| `tests/` | tests, recorded corpus (`tests/corpus`) and generators (`tests/golden`) |

## Dependencies

- `tigr-asn1` (`asn1`, `pem`): DER reading and writing, PEM.
- `tigr-ed25519` (`ed25519_api`): Ed25519 sign and verify; it needs `tigr-bytesutil`.
- `tigr-sha256` (`sha256`): key identifiers and fingerprints; needs `tigr-bytesutil`.
- `tigr-p256` (`p256`), since v0.1.1: ECDSA P-256 signing for certificate issuance (`p256_sign`, `p256_public_key`); it needs `tigr-hmac` (RFC 6979 nonce) and `tigr-sha256`. `check_signature` still does not verify ECDSA (see README Limits); this is issuance only.
