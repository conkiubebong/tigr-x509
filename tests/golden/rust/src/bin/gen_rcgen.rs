// Certificates made with rcgen, one "name<TAB>derhex" line each, to stdout.
use rcgen::*;
use rcgen::string::Ia5String;
use std::net::IpAddr;

fn emit(name: &str, der: &[u8]) {
    println!("{}\t{}", name, hex::encode(der));
}

fn ia5(s: &str) -> Ia5String {
    Ia5String::try_from(s.to_string()).unwrap()
}

fn main() {
    let algs: Vec<(&str, &'static SignatureAlgorithm)> = vec![
        ("ed25519", &PKCS_ED25519),
        ("p256", &PKCS_ECDSA_P256_SHA256),
        ("p384", &PKCS_ECDSA_P384_SHA384),
    ];
    for (n, alg) in &algs {
        // generate_simple_self_signed is what DaoMaiViewPhone's core uses
        let key = KeyPair::generate_for(alg).unwrap();
        let params = CertificateParams::new(vec!["localhost".to_string(), "127.0.0.1".to_string(), "::1".to_string()]).unwrap();
        emit(&format!("rcgen_{}_simple", n), params.self_signed(&key).unwrap().der());

        let mut p = CertificateParams::default();
        p.distinguished_name = DistinguishedName::new();
        p.distinguished_name.push(DnType::CommonName, "rcgen full");
        p.distinguished_name.push(DnType::OrganizationName, "Acme \u{00dc}nicode");
        p.distinguished_name.push(DnType::CountryName, "US");
        p.distinguished_name.push(DnType::OrganizationalUnitName, "Eng");
        p.distinguished_name.push(DnType::LocalityName, "Springfield");
        p.distinguished_name.push(DnType::StateOrProvinceName, "IL");
        p.subject_alt_names = vec![
            SanType::DnsName(ia5("a.example")),
            SanType::DnsName(ia5("*.b.example")),
            SanType::IpAddress("192.0.2.7".parse::<IpAddr>().unwrap()),
            SanType::IpAddress("2001:db8::7".parse::<IpAddr>().unwrap()),
            SanType::Rfc822Name(ia5("me@example.com")),
            SanType::URI(ia5("https://example.com/x")),
        ];
        p.not_before = date_time_ymd(2024, 1, 2);
        p.not_after = date_time_ymd(2034, 1, 2);
        p.serial_number = Some(SerialNumber::from(vec![0x7f, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19]));
        p.key_usages = vec![KeyUsagePurpose::DigitalSignature, KeyUsagePurpose::KeyEncipherment];
        p.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth, ExtendedKeyUsagePurpose::ClientAuth];
        emit(&format!("rcgen_{}_full", n), p.self_signed(&key).unwrap().der());

        // chain: CA -> leaf
        let ca_key = KeyPair::generate_for(alg).unwrap();
        let mut cap = CertificateParams::default();
        cap.distinguished_name.push(DnType::CommonName, "rcgen CA");
        cap.is_ca = IsCa::Ca(BasicConstraints::Constrained(1));
        cap.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        cap.not_before = date_time_ymd(2024, 1, 2);
        cap.not_after = date_time_ymd(2034, 1, 2);
        cap.name_constraints = Some(NameConstraints {
            permitted_subtrees: vec![GeneralSubtree::DnsName("example.com".to_string()), GeneralSubtree::IpAddress(CidrSubnet::from_addr_prefix("10.0.0.0".parse::<IpAddr>().unwrap(), 8))],
            excluded_subtrees: vec![GeneralSubtree::DnsName("bad.example.com".to_string())],
        });
        let ca = cap.self_signed(&ca_key).unwrap();
        let issuer = Issuer::new(cap.clone(), &ca_key);
        emit(&format!("rcgen_{}_ca", n), ca.der());
        let leaf_key = KeyPair::generate_for(alg).unwrap();
        let mut lp = CertificateParams::new(vec!["www.example.com".to_string()]).unwrap();
        lp.distinguished_name.push(DnType::CommonName, "www.example.com");
        lp.not_before = date_time_ymd(2024, 1, 2);
        lp.not_after = date_time_ymd(2025, 1, 2);
        let leaf = lp.signed_by(&leaf_key, &issuer).unwrap();
        emit(&format!("rcgen_{}_leaf", n), leaf.der());
    }
}
