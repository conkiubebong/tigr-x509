//go:build ignore

// Generates certificates with Go's crypto/x509 into tests/corpus/go_certs.hex
// (one "name<TAB>derhex" per line). Run: go run tests/golden/gen_go_certs.go tests/corpus
package main

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"fmt"
	"math/big"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

var out strings.Builder

func emit(name string, der []byte) {
	out.WriteString(name + "\t" + hex.EncodeToString(der) + "\n")
}

type keyPair struct {
	name string
	priv crypto.Signer
}

func keys() []keyPair {
	_, ed, _ := ed25519.GenerateKey(rand.Reader)
	p256, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	p384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	p521, _ := ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	r, _ := rsa.GenerateKey(rand.Reader, 2048)
	return []keyPair{{"ed25519", ed}, {"p256", p256}, {"p384", p384}, {"p521", p521}, {"rsa2048", r}}
}

var t0 = time.Date(2024, 1, 2, 3, 4, 5, 0, time.UTC)

func mk(tmpl, parent *x509.Certificate, pub crypto.PublicKey, signer crypto.Signer) *x509.Certificate {
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, pub, signer)
	if err != nil {
		panic(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		panic(err)
	}
	return c
}

func main() {
	dir := os.Args[1]
	oidDC := asn1.ObjectIdentifier{0, 9, 2342, 19200300, 100, 1, 25}
	oidEmail := asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 1}
	ip6, _ := url.Parse("https://example.com/path")
	uri2, _ := url.Parse("spiffe://trust.example/workload/1")
	for _, k := range keys() {
		base := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "min"}, NotBefore: t0, NotAfter: t0.Add(24 * time.Hour)}
		c := mk(base, base, k.priv.Public(), k.priv)
		emit(k.name+"_minimal", c.Raw)

		full := &x509.Certificate{
			SerialNumber: new(big.Int).SetBytes([]byte{0x80, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19}),
			Subject: pkix.Name{Country: []string{"US", "DE"}, Organization: []string{"Acme Ünicode, Inc.", "Second+Org"}, OrganizationalUnit: []string{"Eng #1"}, Locality: []string{"San José"}, Province: []string{"CA"},
				StreetAddress: []string{"1 Main St"}, PostalCode: []string{"95000"}, SerialNumber: "SN-42", CommonName: " lead and trail ",
				ExtraNames: []pkix.AttributeTypeAndValue{{Type: oidDC, Value: "example"}, {Type: oidEmail, Value: "a@example.com"}}},
			NotBefore: t0, NotAfter: time.Date(2051, 1, 1, 0, 0, 0, 0, time.UTC),
			KeyUsage:    x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment | x509.KeyUsageDataEncipherment,
			ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageCodeSigning, x509.ExtKeyUsageEmailProtection, x509.ExtKeyUsageTimeStamping, x509.ExtKeyUsageOCSPSigning},
			UnknownExtKeyUsage: []asn1.ObjectIdentifier{{1, 2, 3, 4, 5}},
			DNSNames:           []string{"example.com", "*.example.com", "xn--bcher-kva.example"}, IPAddresses: []net.IP{net.ParseIP("192.0.2.1"), net.ParseIP("2001:db8::1"), net.ParseIP("::1")},
			EmailAddresses: []string{"admin@example.com"}, URIs: []*url.URL{ip6, uri2},
			CRLDistributionPoints: []string{"http://crl.example/a.crl", "http://crl2.example/b.crl"}, OCSPServer: []string{"http://ocsp.example"}, IssuingCertificateURL: []string{"http://ca.example/ca.der"},
			PolicyIdentifiers: []asn1.ObjectIdentifier{{2, 23, 140, 1, 2, 1}, {1, 2, 3, 4}}, SubjectKeyId: []byte{1, 2, 3, 4, 5}, BasicConstraintsValid: true,
		}
		emit(k.name+"_full", mk(full, full, k.priv.Public(), k.priv).Raw)

		ca := &x509.Certificate{SerialNumber: big.NewInt(77), Subject: pkix.Name{CommonName: "CA", Organization: []string{"Org"}}, NotBefore: t0, NotAfter: t0.Add(1000 * time.Hour),
			IsCA: true, BasicConstraintsValid: true, MaxPathLen: 1, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign}
		emit(k.name+"_ca_pathlen1", mk(ca, ca, k.priv.Public(), k.priv).Raw)
		ca0 := *ca
		ca0.MaxPathLen = 0
		ca0.MaxPathLenZero = true
		emit(k.name+"_ca_pathlen0", mk(&ca0, &ca0, k.priv.Public(), k.priv).Raw)
		cau := *ca
		cau.MaxPathLen = -1
		emit(k.name+"_ca_unlimited", mk(&cau, &cau, k.priv.Public(), k.priv).Raw)

		nc := *ca
		nc.PermittedDNSDomains = []string{"example.com", ".internal.example"}
		nc.ExcludedDNSDomains = []string{"bad.example.com"}
		_, n1, _ := net.ParseCIDR("10.0.0.0/8")
		_, n2, _ := net.ParseCIDR("2001:db8::/32")
		_, n3, _ := net.ParseCIDR("10.9.0.0/16")
		nc.PermittedIPRanges = []*net.IPNet{n1, n2}
		nc.ExcludedIPRanges = []*net.IPNet{n3}
		nc.PermittedEmailAddresses = []string{"example.com", "a@b.example"}
		nc.ExcludedEmailAddresses = []string{".evil.example"}
		nc.PermittedURIDomains = []string{".example.com"}
		nc.ExcludedURIDomains = []string{"evil.example.com"}
		nc.PermittedDNSDomainsCritical = true
		emit(k.name+"_name_constraints", mk(&nc, &nc, k.priv.Public(), k.priv).Raw)

		crit := *base
		crit.ExtraExtensions = []pkix.Extension{{Id: asn1.ObjectIdentifier{1, 2, 3, 4, 5, 6}, Critical: true, Value: []byte{5, 0}}, {Id: asn1.ObjectIdentifier{1, 2, 3, 4, 5, 7}, Value: []byte{5, 0}}}
		emit(k.name+"_unhandled_critical", mk(&crit, &crit, k.priv.Public(), k.priv).Raw)

		old := *base
		old.NotBefore = time.Date(1949, 12, 31, 23, 59, 59, 0, time.UTC)
		old.NotAfter = time.Date(2049, 12, 31, 23, 59, 59, 0, time.UTC)
		emit(k.name+"_time_edges", mk(&old, &old, k.priv.Public(), k.priv).Raw)

		sanOnly := &x509.Certificate{SerialNumber: big.NewInt(5), NotBefore: t0, NotAfter: t0.Add(time.Hour), DNSNames: []string{"only.example"}}
		emit(k.name+"_empty_subject_san", mk(sanOnly, sanOnly, k.priv.Public(), k.priv).Raw)
	}

	// chains: root -> intermediate -> leaf for each key type
	for _, k := range keys() {
		root := &x509.Certificate{SerialNumber: big.NewInt(100), Subject: pkix.Name{CommonName: "Root " + k.name, Organization: []string{"Chain Org"}}, NotBefore: t0, NotAfter: t0.Add(5000 * time.Hour),
			IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign, SubjectKeyId: []byte{1, 1, 1}}
		rc := mk(root, root, k.priv.Public(), k.priv)
		emit(k.name+"_chain_root", rc.Raw)
		_, ikey, _ := ed25519.GenerateKey(rand.Reader)
		var ipriv crypto.Signer = ikey
		if k.name != "ed25519" {
			ipriv = k.priv
		}
		inter := &x509.Certificate{SerialNumber: big.NewInt(101), Subject: pkix.Name{CommonName: "Inter " + k.name}, NotBefore: t0, NotAfter: t0.Add(4000 * time.Hour),
			IsCA: true, BasicConstraintsValid: true, MaxPathLen: 0, MaxPathLenZero: true, KeyUsage: x509.KeyUsageCertSign, SubjectKeyId: []byte{2, 2, 2}}
		ic := mk(inter, rc, ipriv.Public(), k.priv)
		emit(k.name+"_chain_inter", ic.Raw)
		leaf := &x509.Certificate{SerialNumber: big.NewInt(102), Subject: pkix.Name{CommonName: "leaf.example"}, NotBefore: t0, NotAfter: t0.Add(3000 * time.Hour),
			DNSNames: []string{"leaf.example", "*.leaf.example"}, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
		lc := mk(leaf, ic, ipriv.Public(), ipriv)
		emit(k.name+"_chain_leaf", lc.Raw)
	}
	fmt.Println("go certificates written")
	os.WriteFile(filepath.Join(dir, "go_certs.hex"), []byte(out.String()), 0o644)
}
