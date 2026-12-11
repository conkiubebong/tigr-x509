// Canonical certificate dump of the Rust x509-parser crate, same format as
// tests/golden/dump_go.go. Fields x509-parser does not expose in a comparable
// form print "?". Usage: dump <file with "name<TAB>derhex" lines>
use std::io::{BufRead, BufReader};
use x509_parser::prelude::*;

fn h(b: &[u8]) -> String {
    if b.is_empty() {
        "-".to_string()
    } else {
        hex::encode(b)
    }
}

fn list(v: Vec<String>) -> String {
    if v.is_empty() {
        "-".to_string()
    } else {
        v.join(",")
    }
}

fn dump(der: &[u8]) -> String {
    let (rem, cert) = match parse_x509_certificate(der) {
        Ok(v) => v,
        Err(_) => return "ERR".to_string(),
    };
    if !rem.is_empty() {
        return "ERR".to_string();
    }
    let mut f: Vec<String> = Vec::new();
    f.push(format!("v={}", cert.version().0 + 1));
    let serial = hex::encode(cert.raw_serial());
    let serial = serial.trim_start_matches('0');
    f.push(format!("serial={}", if serial.is_empty() { "0" } else { serial }));
    f.push(format!("sigalg={}", cert.signature_algorithm.algorithm.to_id_string()));
    f.push(format!("issuer={}", h(cert.issuer().as_raw())));
    f.push(format!("subject={}", h(cert.subject().as_raw())));
    f.push("issuer_str=?".to_string());
    f.push("subject_str=?".to_string());
    f.push(format!("nb={}", cert.validity().not_before.timestamp()));
    f.push(format!("na={}", cert.validity().not_after.timestamp()));
    let spki = cert.public_key();
    f.push(format!("keyalg={}", spki.algorithm.algorithm.to_id_string()));
    f.push(format!("pub={}", h(&spki.subject_public_key.data)));
    f.push(format!("sig={}", h(&cert.signature_value.data)));
    let mut ca = "-".to_string();
    let mut pathlen = "-".to_string();
    let mut ku = "-".to_string();
    let mut dns = vec![];
    let mut email = vec![];
    let mut uri = vec![];
    let mut ip = vec![];
    let mut ski = "-".to_string();
    let mut aki = "-".to_string();
    let mut exts = vec![];
    for e in cert.extensions() {
        exts.push(format!("{}:{}", e.oid.to_id_string(), if e.critical { "C" } else { "N" }));
        match e.parsed_extension() {
            ParsedExtension::BasicConstraints(bc) => {
                ca = if bc.ca { "T".into() } else { "F".into() };
                pathlen = match bc.path_len_constraint {
                    Some(n) => n.to_string(),
                    None => "-1".into(),
                };
            }
            ParsedExtension::KeyUsage(k) => ku = k.flags.to_string(),
            ParsedExtension::SubjectAlternativeName(san) => {
                for g in &san.general_names {
                    match g {
                        GeneralName::DNSName(s) => dns.push(s.to_string()),
                        GeneralName::RFC822Name(s) => email.push(s.to_string()),
                        GeneralName::URI(s) => uri.push(s.to_string()),
                        GeneralName::IPAddress(b) => ip.push(hex::encode(b)),
                        _ => {}
                    }
                }
            }
            ParsedExtension::SubjectKeyIdentifier(k) => ski = h(k.0),
            ParsedExtension::AuthorityKeyIdentifier(a) => {
                if let Some(k) = &a.key_identifier {
                    aki = h(k.0);
                }
            }
            _ => {}
        }
    }
    f.push(format!("ca={}", ca));
    f.push(format!("pathlen={}", pathlen));
    f.push(format!("ku={}", ku));
    f.push("eku=?".to_string());
    f.push(format!("dns={}", list(dns)));
    f.push(format!("email={}", list(email)));
    f.push(format!("uri={}", list(uri)));
    f.push(format!("ip={}", list(ip)));
    f.push(format!("ski={}", ski));
    f.push(format!("aki={}", aki));
    f.push(format!("exts={}", list(exts)));
    for k in ["unhandled", "pd", "ed", "pi", "ei", "pe", "ee", "pu", "eu", "crl", "ocsp", "issuers", "policies"] {
        f.push(format!("{}=?", k));
    }
    f.join(";")
}

fn main() {
    let path = std::env::args().nth(1).expect("input file");
    let file = std::fs::File::open(path).expect("open");
    for line in BufReader::new(file).lines() {
        let line = line.unwrap();
        if line.is_empty() {
            continue;
        }
        let mut parts = line.splitn(2, '\t');
        let name = parts.next().unwrap();
        let der = hex::decode(parts.next().unwrap_or("")).unwrap_or_default();
        println!("{}\t{}", name, dump(&der));
    }
}
