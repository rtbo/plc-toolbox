use std::env;
use std::fs;
use std::process;

use x509_parser::extensions::{GeneralName, ParsedExtension};
use x509_parser::prelude::*;

fn extract_san_entries(cert: &X509Certificate<'_>) -> (Vec<String>, Vec<String>, Vec<String>) {
    let mut uris = Vec::new();
    let mut dns_names = Vec::new();
    let mut ips = Vec::new();

    if let Ok(Some(san_ext)) = cert.subject_alternative_name() {
        for name in &san_ext.value.general_names {
            match name {
                GeneralName::URI(uri) => uris.push((*uri).to_string()),
                GeneralName::DNSName(dns) => dns_names.push((*dns).to_string()),
                GeneralName::IPAddress(bytes) => {
                    if bytes.len() == 4 {
                        ips.push(format!(
                            "{}.{}.{}.{}",
                            bytes[0], bytes[1], bytes[2], bytes[3]
                        ));
                    } else if bytes.len() == 16 {
                        let mut parts = Vec::with_capacity(8);
                        for chunk in bytes.chunks_exact(2) {
                            let val = u16::from_be_bytes([chunk[0], chunk[1]]);
                            parts.push(format!("{:x}", val));
                        }
                        ips.push(parts.join(":"));
                    } else {
                        ips.push(format!("{bytes:02x?}"));
                    }
                }
                _ => {}
            }
        }
    }

    (uris, dns_names, ips)
}

fn print_opcua_cert_info(der_bytes: &[u8]) -> Result<(), String> {
    let (_, cert) = X509Certificate::from_der(der_bytes)
        .map_err(|e| format!("Failed to decode X.509 DER: {e}"))?;

    println!("=== CERTIFICATE X.509 (OPC UA) ===");
    println!("  Version        : v{}", cert.version().0 + 1);
    println!("  Serial Number  : {}", cert.raw_serial_as_string());
    println!("  Subject        : {}", cert.subject());
    if let Some(subject_uid) = &cert.subject_uid {
        println!("  Subject UID    : {:?}", subject_uid);
    }
    println!("  Issuer         : {}", cert.issuer());
    if let Some(issuer_uid) = &cert.issuer_uid {
        println!("  Issuer UID     : {:?}", issuer_uid);
    }
    println!(
        "  Self-signed    : {}",
        if cert.subject() == cert.issuer() {
            "Yes"
        } else {
            "No"
        }
    );
    println!("  Valid from     : {}", cert.validity().not_before);
    println!("  Valid until    : {}", cert.validity().not_after);

    if let Some(sig_oid) = cert.signature_algorithm.algorithm.to_id_string().into() {
        if let Some(iter) = cert.signature_algorithm.algorithm.iter() {
            let sig_desc = asn1_rs::Oid::from(
                &iter.collect::<Vec<_>>(),
            )
            .ok();
            let _ = sig_desc;
        }
        println!(
            "  Algo signature : {} ({sig_oid})",
            cert.signature_algorithm.algorithm
        );
    }

    // Critical SAN fields in OPC UA (notably Application URI: urn:...)
    let (uris, dns_names, ips) = extract_san_entries(&cert);
    println!("\n=== SUBJECT ALTERNATIVE NAME (SAN) ===");
    if uris.is_empty() {
        println!("  URI : (none)");
    } else {
        for uri in uris {
            println!("  URI : {uri}");
        }
    }
    for dns in dns_names {
        println!("  DNS : {dns}");
    }
    for ip in ips {
        println!("  IP  : {ip}");
    }

    // KeyUsage and ExtendedKeyUsage (useful for checking OPC UA capabilities)
    println!("\n=== KEY USAGES ===");
    if let Ok(Some(ku_ext)) = cert.key_usage() {
        println!("  Digital Signature : {}", ku_ext.value.digital_signature());
        println!("  Non Repudiation   : {}", ku_ext.value.non_repudiation());
        println!("  Key Encipherment  : {}", ku_ext.value.key_encipherment());
        println!("  Data Encipherment : {}", ku_ext.value.data_encipherment());
        println!("  Key Agreement     : {}", ku_ext.value.key_agreement());
        println!("  Key Cert Sign     : {}", ku_ext.value.key_cert_sign());
        println!("  CRL Sign          : {}", ku_ext.value.crl_sign());
        println!("  Encipher Only     : {}", ku_ext.value.encipher_only());
        println!("  Decipher Only     : {}", ku_ext.value.decipher_only());
    }

    println!("\n=== EXTENDED KEY USAGES ===");
    if let Ok(Some(eku_ext)) = cert.extended_key_usage() {
        println!("  EKU TLS Web Server Auth : {}", eku_ext.value.server_auth);
        println!("  EKU TLS Web Client Auth : {}", eku_ext.value.client_auth);
        for oid in &eku_ext.value.other {
            println!("  EKU Other OID           : {oid}");
        }
    }

    println!("\n=== ADDITIONAL EXTENSIONS ===");
    // Raw / parsed additional extensions
    for ext in cert.iter_extensions() {
        if let ParsedExtension::BasicConstraints(bc) = ext.parsed_extension() {
            println!("  BasicConstraints (CA)   : {}", bc.ca);
        }
    }

    // Extraction of public key (SubjectPublicKeyInfo)
    let spki = cert.public_key();
    println!("\n=== PUBLIC KEY (SubjectPublicKeyInfo) ===");
    let pubkey = spki.parsed();
    if let Ok(pubkey) = pubkey {
        let algo_name = match pubkey {
            x509_parser::public_key::PublicKey::RSA(_) => "RSA",
            x509_parser::public_key::PublicKey::EC(_) => "EC",
            _ => "Unknown",
        };
        println!("  Algorithm OID           : {} ({})", spki.algorithm.algorithm, algo_name);
        println!("  Key size                : {} bits", pubkey.key_size());
    } else {
        println!("  Failed to parse public key: {:?}", pubkey);
        let pubkey_bits =
            spki.subject_public_key.data.len() * 8 - spki.subject_public_key.unused_bits as usize;
    
        println!("  Algorithm OID           : {}", spki.algorithm.algorithm);
        println!("  Total SPKI bytes        : {} bytes", spki.raw.len());
        println!(
            "  Raw key bytes           : {} bytes",
            spki.subject_public_key.data.len()
        );
        println!("  Useful bits (approx)    : {} bits", pubkey_bits);
    }
    

    Ok(())
}

fn main() {
    let mut args = env::args();
    let prog_name = args.next().unwrap_or_else(|| "ua-cert-info".to_string());
    let Some(path) = args.next() else {
        eprintln!("Usage: {} <certificate.der>", prog_name);
        process::exit(1);
    };

    let bytes = match fs::read(&path) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("Failed to read '{path}': {e}");
            process::exit(1);
        }
    };

    if let Err(err) = print_opcua_cert_info(&bytes) {
        eprintln!("{err}");
        process::exit(1);
    }
}
