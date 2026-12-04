//! RFC 3161 interoperability against the OpenSSL `ts` command.
//!
//! The test is skipped when `openssl` is not installed. It generates a
//! throwaway CA and TSA certificate, feeds our DER request to `openssl ts
//! -reply`, parses the real CMS token and asks OpenSSL to verify the token.

use pqc_dkg_signer::{
    build_timestamp_request, verify_timestamp_reply, verify_timestamp_with_openssl,
};
use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, CustomExtension, DnType, IsCa, KeyPair,
    KeyUsagePurpose, SerialNumber,
};
use sha2::{Digest, Sha256};
use std::fs;
use std::process::Command;

const POLICY: &str = "1.3.6.1.4.1.13769.1.1";

#[test]
fn openssl_accepts_our_request_and_we_parse_its_token() {
    let openssl = std::env::var("OPENSSL_BIN").unwrap_or_else(|_| "openssl".to_string());
    match Command::new(&openssl).arg("version").output() {
        Ok(output) if output.status.success() => {
            eprintln!("using {}", String::from_utf8_lossy(&output.stdout).trim());
        }
        Ok(output) => panic!(
            "{openssl} version failed: {}",
            String::from_utf8_lossy(&output.stderr)
        ),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            eprintln!("skipping OpenSSL RFC 3161 interoperability test: openssl not found");
            return;
        }
        Err(error) => panic!("could not run {openssl}: {error}"),
    }

    let dir = tempfile::tempdir().expect("temp dir");
    write_tsa_material(dir.path());
    let config = format!(
        "[ tsa ]\n\
         default_tsa = tsa_config\n\
         \n\
         [ tsa_config ]\n\
         dir = .\n\
         serial = ./tsa.serial\n\
         crypto_device = builtin\n\
         signer_cert = ./tsa.pem\n\
         certs = ./ca.pem\n\
         signer_key = ./tsa.key\n\
         signer_digest = sha256\n\
         default_policy = {POLICY}\n\
         digests = sha256\n\
         accuracy = secs:1\n\
         ordering = yes\n\
         tsa_name = yes\n\
         ess_cert_id_chain = yes\n\
         ess_cert_id_alg = sha256\n"
    );
    fs::write(dir.path().join("tsa.cnf"), config).expect("write TSA config");
    fs::write(dir.path().join("tsa.serial"), "01\n").expect("write serial");

    let data = b"openssl rfc3161 interoperability\n";
    fs::write(dir.path().join("data.bin"), data).expect("write data");
    let imprint: [u8; 32] = Sha256::digest(data).into();
    let nonce = 42;
    fs::write(
        dir.path().join("request.tsq"),
        build_timestamp_request(&imprint, nonce),
    )
    .expect("write request");

    let reply = Command::new(&openssl)
        .current_dir(dir.path())
        .args([
            "ts",
            "-reply",
            "-config",
            "tsa.cnf",
            "-queryfile",
            "request.tsq",
            "-out",
            "reply.tsr",
        ])
        .output()
        .expect("run openssl ts -reply");
    assert!(
        reply.status.success(),
        "openssl rejected our request: {}{}",
        String::from_utf8_lossy(&reply.stdout),
        String::from_utf8_lossy(&reply.stderr)
    );

    let response = fs::read(dir.path().join("reply.tsr")).expect("read reply");
    let parsed = verify_timestamp_reply(&response, &imprint, Some(nonce))
        .expect("our parser accepts the OpenSSL token");
    assert!(parsed.granted());
    assert_eq!(parsed.status, 0);
    assert!(parsed
        .token
        .as_deref()
        .is_some_and(|token| !token.is_empty()));
    let info = parsed.tst_info.as_ref().expect("TSTInfo");
    assert_eq!(info.imprint, imprint);
    assert_eq!(info.nonce, Some(nonce));
    assert_eq!(info.policy, POLICY);
    assert!(!info.gen_time.is_empty());

    let verify = Command::new(&openssl)
        .current_dir(dir.path())
        .args([
            "ts",
            "-verify",
            "-in",
            "reply.tsr",
            "-data",
            "data.bin",
            "-CAfile",
            "ca.pem",
        ])
        .output()
        .expect("run openssl ts -verify");
    assert!(
        verify.status.success(),
        "openssl rejected its own token: {}{}",
        String::from_utf8_lossy(&verify.stdout),
        String::from_utf8_lossy(&verify.stderr)
    );

    verify_timestamp_with_openssl(
        &openssl,
        &dir.path().join("reply.tsr"),
        &dir.path().join("data.bin"),
        &dir.path().join("ca.pem"),
    )
    .expect("helper verifies the CMS token and TSA chain");

    fs::write(dir.path().join("wrong.bin"), b"different data\n").expect("write wrong data");
    assert!(verify_timestamp_with_openssl(
        &openssl,
        &dir.path().join("reply.tsr"),
        &dir.path().join("wrong.bin"),
        &dir.path().join("ca.pem"),
    )
    .is_err());
}

fn write_tsa_material(dir: &std::path::Path) {
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).expect("CA params");
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![
        KeyUsagePurpose::KeyCertSign,
        KeyUsagePurpose::CrlSign,
        KeyUsagePurpose::DigitalSignature,
    ];
    ca_params
        .distinguished_name
        .push(DnType::CommonName, "PQC Test TSA CA");
    let ca_key = KeyPair::generate().expect("CA key");
    let ca = CertifiedIssuer::self_signed(ca_params, ca_key).expect("CA certificate");

    let mut params = CertificateParams::new(Vec::<String>::new()).expect("TSA params");
    params
        .distinguished_name
        .push(DnType::CommonName, "PQC Test TSA");
    params.is_ca = IsCa::ExplicitNoCa;
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    // RFC 3161 requires a critical timeStamping EKU. rcgen's built-in EKU
    // extension is non-critical, so write the extension explicitly.
    let mut timestamping_eku = CustomExtension::from_oid_content(
        &[2, 5, 29, 37],
        vec![
            0x30, 0x0a, 0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x08,
        ],
    );
    timestamping_eku.set_criticality(true);
    params.custom_extensions = vec![timestamping_eku];
    params.serial_number = Some(SerialNumber::from(1u64));
    let tsa_key = KeyPair::generate().expect("TSA key");
    let tsa = params.signed_by(&tsa_key, &*ca).expect("TSA certificate");

    fs::write(dir.join("ca.pem"), ca.pem()).expect("write CA");
    fs::write(dir.join("tsa.pem"), tsa.pem()).expect("write TSA cert");
    fs::write(dir.join("tsa.key"), tsa_key.serialize_pem()).expect("write TSA key");
}
