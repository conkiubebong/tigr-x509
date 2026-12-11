// Verdicts of rustls-webpki for the scenarios of tests/corpus/chains.tsv.
// Usage: verify_chains <chains.tsv>; prints "name<TAB>OK" or "name<TAB>ERR:<kind>".
use pki_types::{CertificateDer, ServerName, UnixTime};
use std::io::{BufRead, BufReader};
use std::time::Duration;
use webpki::{anchor_from_trusted_cert, EndEntityCert, KeyUsage, ALL_VERIFICATION_ALGS};

fn certs(field: &str) -> Vec<Vec<u8>> {
    if field == "-" {
        return vec![];
    }
    field.split(',').map(|h| hex::decode(h).unwrap()).collect()
}

fn main() {
    let path = std::env::args().nth(1).expect("chains file");
    for line in BufReader::new(std::fs::File::open(path).unwrap()).lines() {
        let line = line.unwrap();
        if line.is_empty() {
            continue;
        }
        let f: Vec<&str> = line.split('\t').collect();
        let (name, now, dns, usage) = (f[0], f[1].parse::<u64>().unwrap(), f[2], f[3]);
        let roots = certs(f[4]);
        let inters = certs(f[5]);
        let leaf = hex::decode(f[6]).unwrap();
        let verdict = (|| -> Result<(), String> {
            let leaf_der = CertificateDer::from(leaf.as_slice());
            let ee = EndEntityCert::try_from(&leaf_der).map_err(|e| format!("ERR:parse {:?}", e))?;
            let root_ders: Vec<CertificateDer> = roots.iter().map(|r| CertificateDer::from(r.as_slice())).collect();
            let mut anchors = Vec::new();
            for r in &root_ders {
                anchors.push(anchor_from_trusted_cert(r).map_err(|e| format!("ERR:anchor {:?}", e))?);
            }
            let inter_ders: Vec<CertificateDer> = inters.iter().map(|r| CertificateDer::from(r.as_slice())).collect();
            let ku = match usage {
                "client" => KeyUsage::client_auth(),
                "server" => KeyUsage::server_auth(),
                _ => return Err("SKIP".to_string()),
            };
            let time = UnixTime::since_unix_epoch(Duration::from_secs(now));
            ee.verify_for_usage(ALL_VERIFICATION_ALGS, &anchors, &inter_ders, time, ku, None, None)
                .map_err(|e| format!("ERR:{:?}", e))?;
            if dns != "-" {
                let sn = ServerName::try_from(dns).map_err(|e| format!("ERR:servername {:?}", e))?;
                ee.verify_is_valid_for_subject_name(&sn).map_err(|e| format!("ERR:{:?}", e))?;
            }
            Ok(())
        })();
        match verdict {
            Ok(()) => println!("{}\tOK", name),
            Err(e) => println!("{}\t{}", name, e),
        }
    }
}