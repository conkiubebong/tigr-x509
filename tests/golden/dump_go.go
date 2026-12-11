//go:build ignore

// Prints the canonical certificate dump of Go's crypto/x509 for every
// "name<TAB>derhex" line of the input file; one "name<TAB>result" line each.
// Run: go run tests/golden/dump_go.go tests/corpus/go_certs.hex > out.tsv
package main

import (
	"bufio"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"fmt"
	"math/big"
	"net"
	"os"
	"strings"
)

func h(b []byte) string {
	if len(b) == 0 {
		return "-"
	}
	return hex.EncodeToString(b)
}

func esc(s string) string {
	var sb strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] >= 0x7f {
			sb.WriteString(fmt.Sprintf("\\x%02x", s[i]))
		} else {
			sb.WriteByte(s[i])
		}
	}
	return sb.String()
}

func list(s []string) string {
	if len(s) == 0 {
		return "-"
	}
	t := make([]string, len(s))
	for i := range s {
		t[i] = esc(s[i])
	}
	return strings.Join(t, ",")
}

func hexList(s []string) string { return list(s) }

func rdn(raw []byte) string {
	var seq pkix.RDNSequence
	if _, err := asn1.Unmarshal(raw, &seq); err != nil {
		return "?"
	}
	return hex.EncodeToString([]byte(seq.String()))
}

func serialHex(n *big.Int) string {
	if n.Sign() == 0 {
		return "0"
	}
	return fmt.Sprintf("%x", n)
}

func ipRanges(r []*net.IPNet) string {
	out := []string{}
	for _, n := range r {
		out = append(out, hex.EncodeToString(n.IP)+"/"+hex.EncodeToString(n.Mask))
	}
	return list(out)
}

func dump(der []byte) string {
	c, err := x509.ParseCertificate(der)
	if err != nil {
		if strings.Contains(err.Error(), "not on curve") {
			return "ERR-curve"
		}
		return "ERR"
	}
	f := []string{}
	add := func(k, v string) { f = append(f, k+"="+v) }
	add("v", fmt.Sprint(c.Version))
	add("serial", serialHex(c.SerialNumber))
	var sigAlg struct {
		Algorithm asn1.ObjectIdentifier
		Params    asn1.RawValue `asn1:"optional"`
	}
	asn1.Unmarshal(c.RawSignatureAlgorithm, &sigAlg)
	add("sigalg", sigAlg.Algorithm.String())
	add("issuer", h(c.RawIssuer))
	add("subject", h(c.RawSubject))
	add("issuer_str", rdn(c.RawIssuer))
	add("subject_str", rdn(c.RawSubject))
	add("nb", fmt.Sprint(c.NotBefore.Unix()))
	add("na", fmt.Sprint(c.NotAfter.Unix()))
	var spki struct {
		Algorithm pkix.AlgorithmIdentifier
		Key       asn1.BitString
	}
	asn1.Unmarshal(c.RawSubjectPublicKeyInfo, &spki)
	add("keyalg", spki.Algorithm.Algorithm.String())
	add("pub", h(spki.Key.Bytes))
	add("sig", h(c.Signature))
	hasExt := map[string]*pkix.Extension{}
	exts := []string{}
	for i := range c.Extensions {
		e := &c.Extensions[i]
		hasExt[e.Id.String()] = e
		crit := "N"
		if e.Critical {
			crit = "C"
		}
		exts = append(exts, e.Id.String()+":"+crit)
	}
	if c.BasicConstraintsValid {
		ca := "F"
		if c.IsCA {
			ca = "T"
		}
		add("ca", ca)
		add("pathlen", fmt.Sprint(c.MaxPathLen))
	} else {
		add("ca", "-")
		add("pathlen", "-")
	}
	if hasExt["2.5.29.15"] != nil {
		add("ku", fmt.Sprint(int(c.KeyUsage)))
	} else {
		add("ku", "-")
	}
	if e := hasExt["2.5.29.37"]; e != nil {
		var oids []asn1.ObjectIdentifier
		asn1.Unmarshal(e.Value, &oids)
		s := []string{}
		for _, o := range oids {
			s = append(s, o.String())
		}
		add("eku", list(s))
	} else {
		add("eku", "-")
	}
	add("dns", list(c.DNSNames))
	add("email", list(c.EmailAddresses))
	uris := []string{}
	for _, u := range c.URIs {
		uris = append(uris, u.String())
	}
	add("uri", list(uris))
	ips := []string{}
	for _, ip := range c.IPAddresses {
		b := []byte(ip)
		if len(b) == 16 && ip.To4() != nil {
			b = ip.To4()
		}
		ips = append(ips, hex.EncodeToString(b))
	}
	add("ip", hexList(ips))
	add("ski", h(c.SubjectKeyId))
	add("aki", h(c.AuthorityKeyId))
	add("exts", list(exts))
	un := []string{}
	for _, o := range c.UnhandledCriticalExtensions {
		un = append(un, o.String())
	}
	add("unhandled", list(un))
	add("pd", list(c.PermittedDNSDomains))
	add("ed", list(c.ExcludedDNSDomains))
	add("pi", ipRanges(c.PermittedIPRanges))
	add("ei", ipRanges(c.ExcludedIPRanges))
	add("pe", list(c.PermittedEmailAddresses))
	add("ee", list(c.ExcludedEmailAddresses))
	add("pu", list(c.PermittedURIDomains))
	add("eu", list(c.ExcludedURIDomains))
	add("crl", list(c.CRLDistributionPoints))
	add("ocsp", list(c.OCSPServer))
	add("issuers", list(c.IssuingCertificateURL))
	pol := []string{}
	for _, p := range c.Policies {
		pol = append(pol, p.String())
	}
	add("policies", list(pol))
	return strings.Join(f, ";")
}

func main() {
	f, err := os.Open(os.Args[1])
	if err != nil {
		panic(err)
	}
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		line := sc.Text()
		if line == "" {
			continue
		}
		parts := strings.SplitN(line, "\t", 2)
		der, err := hex.DecodeString(parts[1])
		res := "ERR"
		if err == nil {
			res = dump(der)
		}
		fmt.Println(parts[0] + "\t" + res)
	}
}
