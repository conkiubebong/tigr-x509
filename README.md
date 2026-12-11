# tigr-x509

ASN.1 DER, PEM and X.509 certificates for Tigr: parse and build certificates and generate self-signed ones.

**Status: not released yet.** The repository holds the name and the standard layout. Nothing is published, so daomai install tigr-x509 does not work until the first release.

## Planned scope

- ASN.1 DER reading and writing of the types certificates use.
- PEM encoding and decoding.
- X.509 certificate parsing and self-signed certificate generation (for a local TLS endpoint).

## Import

```python
import x509
```
