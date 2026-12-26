use std::{
    fs,
    io::{BufRead, BufReader, Read, Write},
    net::TcpListener,
    process::Command,
    thread,
};

use rta_core::{
    chain_kernel::{
        derive_account_id, sign_passkey_tx_for_chain, CosePasskeyAlg, SystemPrimitivePayload,
    },
    pq_vetkd::{TransportKeyRef, VetKdIdentityScope},
    threshold::GatewayOrder,
    wire_codec::{AdmissionResponse, WireFormat},
};

#[test]
fn invalid_order_arguments_never_submit_a_signed_order() {
    let sk = p256::ecdsa::SigningKey::from_slice(&[7; 32]).unwrap();
    let pk = sk.verifying_key().to_sec1_point(false);
    let owner = derive_account_id(CosePasskeyAlg::Es256Classical, pk.as_bytes(), 0);
    let order = GatewayOrder {
        request: sign_passkey_tx_for_chain(
            "order-test",
            owner,
            "test-key",
            1,
            SystemPrimitivePayload::DeriveVetKdByKey {
                app_read_deps: vec![],
                master_key_id: [1; 32].into(),
                sub_identity: "public".into(),
                scope: VetKdIdentityScope::TimeLockUnixSec {
                    unlock_unix_secs: 1,
                },
                transport: TransportKeyRef::PublicDeterministic,
            },
            None,
            Some(&sk),
        ),
        fee: None,
    };
    let bytes = cbor2::to_canonical_vec(&order).unwrap();
    let path =
        std::env::temp_dir().join(format!("qtn-threshold-order-{}.cbor", std::process::id()));
    fs::write(&path, &bytes).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let url = format!("http://{addr}");
    let server = thread::spawn(move || {
        let mut posts = 0;
        for incoming in listener.incoming() {
            let mut stream = incoming.unwrap();
            let mut reader = BufReader::new(&stream);
            let mut line = String::new();
            if reader.read_line(&mut line).unwrap() == 0 {
                break;
            }
            assert!(line.starts_with("POST /chain/threshold/order "));
            let mut length = None;
            let mut content_type = None;
            let mut accept = None;
            loop {
                line.clear();
                assert!(reader.read_line(&mut line).unwrap() > 0);
                if line == "\r\n" {
                    break;
                }
                if let Some((key, value)) = line.split_once(':') {
                    if key.eq_ignore_ascii_case("Content-Length") {
                        length = Some(value.trim().parse::<usize>().unwrap());
                    } else if key.eq_ignore_ascii_case("Content-Type") {
                        content_type = Some(value.trim().to_string());
                    } else if key.eq_ignore_ascii_case("Accept") {
                        accept = Some(value.trim().to_string());
                    }
                }
            }
            assert_eq!(content_type.as_deref(), Some("application/cbor"));
            assert_eq!(accept.as_deref(), Some("application/cbor"));
            let mut body = vec![0; length.unwrap()];
            reader.read_exact(&mut body).unwrap();
            assert_eq!(body, bytes);
            posts += 1;
            let reply = WireFormat::Cbor
                .encode(&AdmissionResponse {
                    accepted: true,
                    ..Default::default()
                })
                .unwrap();
            write!(
                stream,
                "HTTP/1.1 202 Accepted\r\nContent-Type: application/cbor\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                reply.len()
            )
            .unwrap();
            stream.write_all(&reply).unwrap();
        }
        posts
    });
    let run = |extra: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_rta-cli"))
            .args(["threshold", "order", "--url", &url, "--cbor-file"])
            .arg(&path)
            .args(extra)
            .output()
            .unwrap()
    };
    for extra in [
        &["--aggregate-out", "agg.cbor"][..],
        &["--delivery-out=p.json"],
        &["--validator-keys", "keys.json"],
        &["--chain-id", "foreign"],
        &["--call-id", "1"],
        &["--dev"],
        &["--aggregate-out"],
        &["--typo"],
        &["--url="],
        &["--cbor-file", "another.cbor"],
        &["--format", "cbor", "--format=json"],
        &["stray"],
    ] {
        let output = run(extra);
        assert!(
            !output.status.success() && output.stdout.is_empty(),
            "{extra:?}"
        );
    }
    let good = run(&[]);
    assert!(
        good.status.success(),
        "{}",
        String::from_utf8_lossy(&good.stderr)
    );
    let result: serde_json::Value = serde_json::from_slice(&good.stdout).unwrap();
    assert_eq!(result["response"]["accepted"], true);
    // EOF wakes the recorder after the control request has received its response.
    drop(std::net::TcpStream::connect(addr).unwrap());
    assert_eq!(server.join().unwrap(), 1);
    fs::remove_file(path).unwrap();
}
