//go:build ignore

// Builds Ed25519 certificate chain scenarios and records Go's crypto/x509
// Verify verdict for each: tests/corpus/chains.tsv (scenarios) and
// tests/corpus/chains.go.tsv (verdicts).
// Run: go run tests/golden/gen_chains.go tests/corpus
package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"
)

type node struct {
	cert *x509.Certificate
	key  ed25519.PrivateKey
}

var serial int64 = 1000
var base = time.Date(2024, 1, 2, 3, 4, 5, 0, time.UTC)

func newKey() (ed25519.PublicKey, ed25519.PrivateKey) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	return pub, priv
}

// issue signs tmpl with parent (nil parent = self-signed).
func issue(tmpl *x509.Certificate, parent *node) *node {
	serial++
	tmpl.SerialNumber = big.NewInt(serial)
	if tmpl.NotBefore.IsZero() {
		tmpl.NotBefore = base
	}
	if tmpl.NotAfter.IsZero() {
		tmpl.NotAfter = base.Add(10000 * time.Hour)
	}
	pub, priv := newKey()
	var p *x509.Certificate = tmpl
	signer := priv
	if parent != nil {
		p = parent.cert
		signer = parent.key
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, p, pub, signer)
	if err != nil {
		panic(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		panic(err)
	}
	return &node{c, priv}
}

func ca(name string, pathlen int, mods ...func(*x509.Certificate)) *x509.Certificate {
	t := &x509.Certificate{Subject: pkix.Name{CommonName: name}, IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign}
	if pathlen >= 0 {
		t.MaxPathLen = pathlen
		t.MaxPathLenZero = pathlen == 0
	} else {
		t.MaxPathLen = -1
	}
	for _, m := range mods {
		m(t)
	}
	return t
}

func leaf(name string, dns []string, mods ...func(*x509.Certificate)) *x509.Certificate {
	t := &x509.Certificate{Subject: pkix.Name{CommonName: name}, DNSNames: dns, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	for _, m := range mods {
		m(t)
	}
	return t
}

type scenario struct {
	name   string
	now    time.Time
	dns    string
	usage  string
	roots  []*x509.Certificate
	inters []*x509.Certificate
	leaf   *x509.Certificate
}

func hexList(cs []*x509.Certificate) string {
	if len(cs) == 0 {
		return "-"
	}
	s := []string{}
	for _, c := range cs {
		s = append(s, hex.EncodeToString(c.Raw))
	}
	return strings.Join(s, ",")
}

func kindOf(err error) string {
	if err == nil {
		return "OK"
	}
	var ci x509.CertificateInvalidError
	if errors.As(err, &ci) {
		switch ci.Reason {
		case x509.Expired:
			return "ERR:expired"
		case x509.NotAuthorizedToSign:
			return "ERR:not_authorized_to_sign"
		case x509.TooManyIntermediates:
			return "ERR:too_many_intermediates"
		case x509.IncompatibleUsage, x509.CANotAuthorizedForExtKeyUsage:
			return "ERR:incompatible_usage"
		case x509.CANotAuthorizedForThisName, x509.NameConstraintsWithoutSANs, x509.UnconstrainedName, x509.TooManyConstraints:
			return "ERR:name_constraint"
		case x509.NameMismatch:
			return "ERR:name_mismatch"
		}
		return "ERR:other"
	}
	var ua x509.UnknownAuthorityError
	if errors.As(err, &ua) {
		return "ERR:unknown_authority"
	}
	var he x509.HostnameError
	if errors.As(err, &he) {
		return "ERR:name_mismatch"
	}
	var uc x509.UnhandledCriticalExtension
	if errors.As(err, &uc) {
		return "ERR:unhandled_critical"
	}
	return "ERR:other"
}

func usageOf(u string) []x509.ExtKeyUsage {
	switch u {
	case "client":
		return []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	case "any":
		return []x509.ExtKeyUsage{x509.ExtKeyUsageAny}
	}
	return []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
}

func main() {
	dir := os.Args[1]
	var sc []scenario
	add := func(name string, dns string, usage string, roots, inters []*node, l *node, mods ...func(*scenario)) {
		s := scenario{name: name, now: base.Add(100 * time.Hour), dns: dns, usage: usage, leaf: l.cert}
		for _, r := range roots {
			s.roots = append(s.roots, r.cert)
		}
		for _, i := range inters {
			s.inters = append(s.inters, i.cert)
		}
		for _, m := range mods {
			m(&s)
		}
		sc = append(sc, s)
	}
	at := func(t time.Time) func(*scenario) { return func(s *scenario) { s.now = t } }

	root := issue(ca("Root", -1), nil)
	inter := issue(ca("Inter", -1), root)
	lf := issue(leaf("leaf.example", []string{"leaf.example", "*.wild.example"}), inter)
	add("ok_3level", "leaf.example", "server", []*node{root}, []*node{inter}, lf)
	add("ok_wildcard", "a.wild.example", "server", []*node{root}, []*node{inter}, lf)
	add("wildcard_two_labels", "a.b.wild.example", "server", []*node{root}, []*node{inter}, lf)
	add("wildcard_bare", "wild.example", "server", []*node{root}, []*node{inter}, lf)
	add("wrong_host", "other.example", "server", []*node{root}, []*node{inter}, lf)
	add("case_insensitive_host", "LEAF.Example", "server", []*node{root}, []*node{inter}, lf)
	add("trailing_dot_host", "leaf.example.", "server", []*node{root}, []*node{inter}, lf)
	add("no_host_check", "", "server", []*node{root}, []*node{inter}, lf)
	add("missing_intermediate", "leaf.example", "server", []*node{root}, nil, lf)
	add("no_roots", "leaf.example", "server", nil, []*node{inter}, lf)
	add("intermediate_as_root", "leaf.example", "server", []*node{inter}, nil, lf)
	add("leaf_as_root", "leaf.example", "server", []*node{lf}, nil, lf)
	add("client_usage_requested", "leaf.example", "client", []*node{root}, []*node{inter}, lf)
	add("any_usage_requested", "leaf.example", "any", []*node{root}, []*node{inter}, lf)
	add("before_validity", "leaf.example", "server", []*node{root}, []*node{inter}, lf, at(base.Add(-time.Hour)))
	add("after_validity", "leaf.example", "server", []*node{root}, []*node{inter}, lf, at(base.Add(20000*time.Hour)))

	short := issue(leaf("short", []string{"short.example"}, func(c *x509.Certificate) { c.NotAfter = base.Add(10 * time.Hour) }), inter)
	add("leaf_expired", "short.example", "server", []*node{root}, []*node{inter}, short)
	shortInter := issue(ca("ShortInter", -1, func(c *x509.Certificate) { c.NotAfter = base.Add(10 * time.Hour) }), root)
	l2 := issue(leaf("l2", []string{"l2.example"}), shortInter)
	add("intermediate_expired", "l2.example", "server", []*node{root}, []*node{shortInter}, l2)
	shortRoot := issue(ca("ShortRoot", -1, func(c *x509.Certificate) { c.NotAfter = base.Add(10 * time.Hour) }), nil)
	l3 := issue(leaf("l3", []string{"l3.example"}), shortRoot)
	add("root_expired", "l3.example", "server", []*node{shortRoot}, nil, l3)

	notCA := issue(&x509.Certificate{Subject: pkix.Name{CommonName: "NotCA"}, BasicConstraintsValid: true, IsCA: false, KeyUsage: x509.KeyUsageCertSign}, root)
	l4 := issue(leaf("l4", []string{"l4.example"}), notCA)
	add("intermediate_not_ca", "l4.example", "server", []*node{root}, []*node{notCA}, l4)
	noBC := issue(&x509.Certificate{Subject: pkix.Name{CommonName: "NoBC"}, KeyUsage: x509.KeyUsageCertSign}, root)
	l5 := issue(leaf("l5", []string{"l5.example"}), noBC)
	add("intermediate_no_basic_constraints", "l5.example", "server", []*node{root}, []*node{noBC}, l5)

	root0 := issue(ca("Root0", 0), nil)
	i0 := issue(ca("I0", -1), root0)
	l6 := issue(leaf("l6", []string{"l6.example"}), i0)
	add("pathlen0_root_with_intermediate", "l6.example", "server", []*node{root0}, []*node{i0}, l6)
	l6b := issue(leaf("l6b", []string{"l6b.example"}), root0)
	add("pathlen0_root_direct_leaf", "l6b.example", "server", []*node{root0}, nil, l6b)
	rootP1 := issue(ca("RootP1", 1), nil)
	ia := issue(ca("IA", -1), rootP1)
	ib := issue(ca("IB", -1), ia)
	l7 := issue(leaf("l7", []string{"l7.example"}), ib)
	add("pathlen1_two_intermediates", "l7.example", "server", []*node{rootP1}, []*node{ia, ib}, l7)
	ic := issue(ca("IC", 0), rootP1)
	l8 := issue(leaf("l8", []string{"l8.example"}), ic)
	add("pathlen_inter0_leaf_ok", "l8.example", "server", []*node{rootP1}, []*node{ic}, l8)
	id := issue(ca("ID", 0), ic)
	l9 := issue(leaf("l9", []string{"l9.example"}), id)
	add("pathlen_inter0_with_child_inter", "l9.example", "server", []*node{rootP1}, []*node{ic, id}, l9)

	// extended key usage
	lc := issue(leaf("lc", []string{"lc.example"}, func(c *x509.Certificate) { c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth} }), inter)
	add("leaf_client_only_server_requested", "lc.example", "server", []*node{root}, []*node{inter}, lc)
	add("leaf_client_only_client_requested", "lc.example", "client", []*node{root}, []*node{inter}, lc)
	lany := issue(leaf("lany", []string{"lany.example"}, func(c *x509.Certificate) { c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageAny} }), inter)
	add("leaf_any_eku", "lany.example", "server", []*node{root}, []*node{inter}, lany)
	lnoeku := issue(leaf("lnoeku", []string{"lnoeku.example"}, func(c *x509.Certificate) { c.ExtKeyUsage = nil }), inter)
	add("leaf_no_eku", "lnoeku.example", "server", []*node{root}, []*node{inter}, lnoeku)
	interSrv := issue(ca("InterServer", -1, func(c *x509.Certificate) { c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth} }), root)
	ls := issue(leaf("ls", []string{"ls.example"}, func(c *x509.Certificate) {
		c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}
	}), interSrv)
	add("inter_eku_server_leaf_both", "ls.example", "server", []*node{root}, []*node{interSrv}, ls)
	add("inter_eku_server_client_requested", "ls.example", "client", []*node{root}, []*node{interSrv}, ls)
	interCli := issue(ca("InterClient", -1, func(c *x509.Certificate) { c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth} }), root)
	lsc := issue(leaf("lsc", []string{"lsc.example"}), interCli)
	add("inter_eku_client_leaf_server", "lsc.example", "server", []*node{root}, []*node{interCli}, lsc)

	// name constraints
	_, net10, _ := net.ParseCIDR("10.0.0.0/8")
	_, net1099, _ := net.ParseCIDR("10.9.0.0/16")
	ncPermit := issue(ca("NCPermit", -1, func(c *x509.Certificate) {
		c.PermittedDNSDomains = []string{"example.com"}
		c.PermittedDNSDomainsCritical = true
		c.PermittedIPRanges = []*net.IPNet{net10}
		c.PermittedEmailAddresses = []string{"example.com"}
	}), root)
	ncIn := issue(leaf("in", []string{"www.example.com", "example.com"}, func(c *x509.Certificate) { c.IPAddresses = []net.IP{net.ParseIP("10.1.2.3")} }), ncPermit)
	add("nc_permitted_ok", "www.example.com", "server", []*node{root}, []*node{ncPermit}, ncIn)
	ncOutDNS := issue(leaf("out", []string{"www.example.org"}), ncPermit)
	add("nc_dns_outside", "www.example.org", "server", []*node{root}, []*node{ncPermit}, ncOutDNS)
	ncOutIP := issue(leaf("outip", []string{"www.example.com"}, func(c *x509.Certificate) { c.IPAddresses = []net.IP{net.ParseIP("192.168.0.1")} }), ncPermit)
	add("nc_ip_outside", "www.example.com", "server", []*node{root}, []*node{ncPermit}, ncOutIP)
	ncEmail := issue(leaf("em", []string{"www.example.com"}, func(c *x509.Certificate) { c.EmailAddresses = []string{"bob@example.com"} }), ncPermit)
	add("nc_email_ok", "www.example.com", "server", []*node{root}, []*node{ncPermit}, ncEmail)
	ncEmailBad := issue(leaf("emb", []string{"www.example.com"}, func(c *x509.Certificate) { c.EmailAddresses = []string{"bob@example.net"} }), ncPermit)
	add("nc_email_outside", "www.example.com", "server", []*node{root}, []*node{ncPermit}, ncEmailBad)
	ncSub := issue(leaf("sub", []string{"a.b.example.com"}), ncPermit)
	add("nc_subdomain_ok", "a.b.example.com", "server", []*node{root}, []*node{ncPermit}, ncSub)
	ncExclude := issue(ca("NCExclude", -1, func(c *x509.Certificate) {
		c.ExcludedDNSDomains = []string{"bad.example.com"}
		c.ExcludedIPRanges = []*net.IPNet{net1099}
		c.PermittedDNSDomainsCritical = true
	}), root)
	exOK := issue(leaf("exok", []string{"good.example.com"}, func(c *x509.Certificate) { c.IPAddresses = []net.IP{net.ParseIP("10.1.1.1")} }), ncExclude)
	add("nc_exclude_ok", "good.example.com", "server", []*node{root}, []*node{ncExclude}, exOK)
	exBad := issue(leaf("exbad", []string{"x.bad.example.com"}), ncExclude)
	add("nc_exclude_dns_hit", "x.bad.example.com", "server", []*node{root}, []*node{ncExclude}, exBad)
	exBadIP := issue(leaf("exbadip", []string{"good.example.com"}, func(c *x509.Certificate) { c.IPAddresses = []net.IP{net.ParseIP("10.9.9.9")} }), ncExclude)
	add("nc_exclude_ip_hit", "good.example.com", "server", []*node{root}, []*node{ncExclude}, exBadIP)
	ncDot := issue(ca("NCDot", -1, func(c *x509.Certificate) { c.PermittedDNSDomains = []string{".example.com"}; c.PermittedDNSDomainsCritical = true }), root)
	dotApex := issue(leaf("dotapex", []string{"example.com"}), ncDot)
	add("nc_leading_dot_apex", "example.com", "server", []*node{root}, []*node{ncDot}, dotApex)
	dotSub := issue(leaf("dotsub", []string{"www.example.com"}), ncDot)
	add("nc_leading_dot_sub", "www.example.com", "server", []*node{root}, []*node{ncDot}, dotSub)
	// constraint on the root itself
	ncRoot := issue(ca("NCRoot", -1, func(c *x509.Certificate) { c.PermittedDNSDomains = []string{"corp.example"}; c.PermittedDNSDomainsCritical = true }), nil)
	rl1 := issue(leaf("rl1", []string{"a.corp.example"}), ncRoot)
	add("nc_on_root_ok", "a.corp.example", "server", []*node{ncRoot}, nil, rl1)
	rl2 := issue(leaf("rl2", []string{"a.other.example"}), ncRoot)
	add("nc_on_root_violated", "a.other.example", "server", []*node{ncRoot}, nil, rl2)

	// critical unknown extension
	crit := issue(leaf("crit", []string{"crit.example"}, func(c *x509.Certificate) {
		c.ExtraExtensions = []pkix.Extension{{Id: []int{1, 2, 3, 4, 9}, Critical: true, Value: []byte{5, 0}}}
	}), inter)
	add("leaf_unhandled_critical", "crit.example", "server", []*node{root}, []*node{inter}, crit)
	critInter := issue(ca("CritInter", -1, func(c *x509.Certificate) {
		c.ExtraExtensions = []pkix.Extension{{Id: []int{1, 2, 3, 4, 9}, Critical: true, Value: []byte{5, 0}}}
	}), root)
	lci := issue(leaf("lci", []string{"lci.example"}), critInter)
	add("intermediate_unhandled_critical", "lci.example", "server", []*node{root}, []*node{critInter}, lci)

	// key usage that forbids certificate signing (Go ignores keyUsage, this module and webpki do not)
	noSign := issue(ca("NoSign", -1, func(c *x509.Certificate) { c.KeyUsage = x509.KeyUsageDigitalSignature }), root)
	lns := issue(leaf("lns", []string{"lns.example"}), noSign)
	add("ca_without_keycertsign", "lns.example", "server", []*node{root}, []*node{noSign}, lns)

	// signature problems
	bad := *lf.cert
	rawBad := append([]byte{}, bad.Raw...)
	rawBad[len(rawBad)-5] ^= 0x01
	badCert, err := x509.ParseCertificate(rawBad)
	if err != nil {
		panic(err)
	}
	add("tampered_signature", "leaf.example", "server", []*node{root}, []*node{inter}, &node{cert: badCert})
	rawTbs := append([]byte{}, lf.cert.Raw...)
	rawTbs[len(rawTbs)-100] ^= 0x01
	if tc, err := x509.ParseCertificate(rawTbs); err == nil {
		add("tampered_tbs", "leaf.example", "server", []*node{root}, []*node{inter}, &node{cert: tc})
	}
	// two intermediates with the same subject: decoy first, real second
	decoy := issue(ca("Inter", -1), nil)
	add("same_subject_decoy_first", "leaf.example", "server", []*node{root}, []*node{decoy, inter}, lf)
	add("same_subject_real_first", "leaf.example", "server", []*node{root}, []*node{inter, decoy}, lf)
	// decoy root with the same name as the real root
	decoyRoot := issue(ca("Root", -1), nil)
	add("decoy_root_only", "leaf.example", "server", []*node{decoyRoot}, []*node{inter}, lf)
	add("decoy_root_and_real", "leaf.example", "server", []*node{decoyRoot, root}, []*node{inter}, lf)
	// cross-signing: inter2 has the same key as inter but is issued by another root
	root2 := issue(ca("Root2", -1), nil)
	cross := &x509.Certificate{SerialNumber: big.NewInt(9999), Subject: inter.cert.Subject, NotBefore: base, NotAfter: base.Add(10000 * time.Hour), IsCA: true, BasicConstraintsValid: true, MaxPathLen: -1, KeyUsage: x509.KeyUsageCertSign}
	crossDER, _ := x509.CreateCertificate(rand.Reader, cross, root2.cert, inter.key.Public(), root2.key)
	crossCert, _ := x509.ParseCertificate(crossDER)
	add("cross_signed_other_root", "leaf.example", "server", []*node{root2}, []*node{crossCert2(crossCert), inter}, lf)
	// self-signed leaf
	ss := issue(leaf("ss", []string{"ss.example"}), nil)
	add("self_signed_not_trusted", "ss.example", "server", []*node{root}, nil, ss)
	add("self_signed_trusted", "ss.example", "server", []*node{ss}, nil, ss)
	// root without basic constraints
	plainRoot := issue(&x509.Certificate{Subject: pkix.Name{CommonName: "PlainRoot"}}, nil)
	lpr := issue(leaf("lpr", []string{"lpr.example"}), plainRoot)
	add("root_without_basic_constraints", "lpr.example", "server", []*node{plainRoot}, nil, lpr)
	// SAN absent, CN only
	cn := issue(&x509.Certificate{Subject: pkix.Name{CommonName: "cn-only.example"}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}, inter)
	add("cn_only_no_san", "cn-only.example", "server", []*node{root}, []*node{inter}, cn)
	// IP SAN
	ipl := issue(&x509.Certificate{Subject: pkix.Name{CommonName: "ip"}, IPAddresses: []net.IP{net.ParseIP("192.0.2.5"), net.ParseIP("2001:db8::5")}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}, inter)
	add("ip_v4_match", "192.0.2.5", "server", []*node{root}, []*node{inter}, ipl)
	add("ip_v4_mismatch", "192.0.2.6", "server", []*node{root}, []*node{inter}, ipl)
	add("ip_v6_match", "2001:db8::5", "server", []*node{root}, []*node{inter}, ipl)
	add("ip_v6_bracketed", "[2001:db8::5]", "server", []*node{root}, []*node{inter}, ipl)
	add("ip_v6_long_form", "2001:0db8:0:0:0:0:0:5", "server", []*node{root}, []*node{inter}, ipl)
	add("ip_as_dns", "ip", "server", []*node{root}, []*node{inter}, ipl)
	// deep chain
	prev := root
	var chain []*node
	for i := 0; i < 5; i++ {
		n := issue(ca(fmt.Sprintf("Deep%d", i), -1), prev)
		chain = append(chain, n)
		prev = n
	}
	deepLeaf := issue(leaf("deep", []string{"deep.example"}), prev)
	add("deep_5_intermediates", "deep.example", "server", []*node{root}, chain, deepLeaf)

	// certificates built by this module (tests/gen_tigr_certs.tg), if present
	if data, err := os.ReadFile(filepath.Join(dir, "tigr_certs.hex")); err == nil {
		tc := map[string]*x509.Certificate{}
		for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
			p := strings.SplitN(strings.TrimSpace(line), "\t", 2)
			der, _ := hex.DecodeString(p[1])
			c, err := x509.ParseCertificate(der)
			if err != nil {
				panic(p[0] + ": " + err.Error())
			}
			tc[p[0]] = c
		}
		tn := time.Unix(1704164645+1000, 0)
		addT := func(name string, now time.Time, dns, usage string, roots, inters []*x509.Certificate, l *x509.Certificate) {
			sc = append(sc, scenario{name: name, now: now, dns: dns, usage: usage, roots: roots, inters: inters, leaf: l})
		}
		lt := tc["tigr_local_tls"]
		addT("tigr_local_tls_localhost", tn, "localhost", "server", []*x509.Certificate{lt}, nil, lt)
		addT("tigr_local_tls_ipv4", tn, "127.0.0.1", "server", []*x509.Certificate{lt}, nil, lt)
		addT("tigr_local_tls_ipv6", tn, "::1", "server", []*x509.Certificate{lt}, nil, lt)
		addT("tigr_local_tls_other_host", tn, "example.org", "server", []*x509.Certificate{lt}, nil, lt)
		addT("tigr_local_tls_untrusted", tn, "localhost", "server", nil, nil, lt)
		addT("tigr_local_tls_expired", time.Unix(1704164645+400*86400, 0), "localhost", "server", []*x509.Certificate{lt}, nil, lt)
		tca, tleaf := tc["tigr_ca_constraints"], tc["tigr_leaf"]
		addT("tigr_leaf_ok", tn, "www.example.com", "server", []*x509.Certificate{tca}, nil, tleaf)
		addT("tigr_leaf_wildcard", tn, "x.example.com", "server", []*x509.Certificate{tca}, nil, tleaf)
		addT("tigr_leaf_client_usage", tn, "", "client", []*x509.Certificate{tca}, nil, tleaf)
		addT("tigr_leaf_wrong_host", tn, "www.example.net", "server", []*x509.Certificate{tca}, nil, tleaf)
		addT("tigr_leaf_ca_not_trusted", tn, "www.example.com", "server", nil, []*x509.Certificate{tca}, tleaf)
		addT("tigr_ca_self_trusted", tn, "", "any", []*x509.Certificate{tca}, nil, tca)
		for _, pn := range []string{"dns", "wild", "ip", "email", "uri"} {
			addT("tigr_probe_"+pn, tn, "", "server", []*x509.Certificate{tca}, nil, tc["tigr_probe_"+pn])
		}
		so := tc["tigr_san_only"]
		addT("tigr_san_only_ok", tn, "only-san.example", "server", []*x509.Certificate{so}, nil, so)
	}

	var scen, verdict strings.Builder
	for _, s := range sc {
		roots := x509.NewCertPool()
		for _, r := range s.roots {
			roots.AddCert(r)
		}
		inters := x509.NewCertPool()
		for _, i := range s.inters {
			inters.AddCert(i)
		}
		_, err := s.leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: inters, DNSName: s.dns, CurrentTime: s.now, KeyUsages: usageOf(s.usage)})
		dns := s.dns
		if dns == "" {
			dns = "-"
		}
		scen.WriteString(fmt.Sprintf("%s\t%d\t%s\t%s\t%s\t%s\t%s\n", s.name, s.now.Unix(), dns, s.usage, hexList(s.roots), hexList(s.inters), hex.EncodeToString(s.leaf.Raw)))
		verdict.WriteString(fmt.Sprintf("%s\t%s\n", s.name, kindOf(err)))
	}
	os.WriteFile(filepath.Join(dir, "chains.tsv"), []byte(scen.String()), 0o644)
	os.WriteFile(filepath.Join(dir, "chains.go.tsv"), []byte(verdict.String()), 0o644)
	fmt.Println(len(sc), "scenarios")
}

func crossCert2(c *x509.Certificate) *node { return &node{cert: c} }
