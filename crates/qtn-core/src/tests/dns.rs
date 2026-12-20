use super::*;

#[test]
fn test_p2p_ssrf_ip_guard_and_rfc1035_dns01_txt_query() {
    use crate::p2p_node::{
        is_private_or_loopback_ip, is_safe_acme_dns_identifier, query_dns_txt_records,
    };
    use std::net::{IpAddr, UdpSocket};

    assert!(is_private_or_loopback_ip("127.0.0.1".parse::<IpAddr>().unwrap()));
    assert!(is_private_or_loopback_ip("10.0.0.5".parse::<IpAddr>().unwrap()));
    assert!(is_private_or_loopback_ip("172.16.1.1".parse::<IpAddr>().unwrap()));
    assert!(is_private_or_loopback_ip("192.168.1.10".parse::<IpAddr>().unwrap()));
    assert!(is_private_or_loopback_ip("169.254.169.254".parse::<IpAddr>().unwrap()));
    assert!(is_private_or_loopback_ip("100.64.0.1".parse::<IpAddr>().unwrap()));
    assert!(is_private_or_loopback_ip("::1".parse::<IpAddr>().unwrap()));
    assert!(is_private_or_loopback_ip("::ffff:127.0.0.1".parse::<IpAddr>().unwrap()));
    assert!(is_private_or_loopback_ip("fc00::1".parse::<IpAddr>().unwrap()));
    assert!(!is_private_or_loopback_ip("1.1.1.1".parse::<IpAddr>().unwrap()));
    assert!(!is_private_or_loopback_ip("2606:4700:4700::1111".parse::<IpAddr>().unwrap()));

    assert!(is_safe_acme_dns_identifier("*.dmsg.net"));
    assert!(!is_safe_acme_dns_identifier("*.com"));
    assert!(!is_safe_acme_dns_identifier("*.*.dmsg.net"));

    // Minimal local UDP DNS server replying with a compressed TXT RR
    let srv = UdpSocket::bind("127.0.0.1:0").unwrap();
    let srv_addr = srv.local_addr().unwrap();
    let expected_txt = "qtn-dns01-digest-token-abc123XYZ";
    let handle = std::thread::spawn(move || {
        let mut buf = [0u8; 512];
        let (n, peer) = srv.recv_from(&mut buf).unwrap();
        let mut resp = Vec::new();
        resp.extend_from_slice(&buf[0..2]); // TxID
        resp.extend_from_slice(&0x8180u16.to_be_bytes()); // QR=1 RD=1 RA=1 NOERROR
        resp.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
        resp.extend_from_slice(&1u16.to_be_bytes()); // ANCOUNT=1
        resp.extend_from_slice(&0u16.to_be_bytes());
        resp.extend_from_slice(&0u16.to_be_bytes());
        resp.extend_from_slice(&buf[12..n]); // Echo Question
        resp.extend_from_slice(&[0xC0, 0x0C]); // Name compression pointer to offset 12
        resp.extend_from_slice(&16u16.to_be_bytes()); // TXT
        resp.extend_from_slice(&1u16.to_be_bytes()); // IN
        resp.extend_from_slice(&60u32.to_be_bytes()); // TTL
        let rdlen = (1 + expected_txt.len()) as u16;
        resp.extend_from_slice(&rdlen.to_be_bytes());
        resp.push(expected_txt.len() as u8);
        resp.extend_from_slice(expected_txt.as_bytes());
        srv.send_to(&resp, peer).unwrap();
    });

    let records =
        query_dns_txt_records(&srv_addr.to_string(), "_acme-challenge.dmsg.net").unwrap();
    handle.join().unwrap();
    assert_eq!(records, vec![expected_txt.to_string()]);
}

#[test]
fn test_dns_hardening_cname_tc_fallback_and_rfc8659_caa() {
    use crate::p2p_node::{
        check_caa_issuance, evaluate_caa_rrset, query_dns_txt_records, CaaProperty,
        CAA_ISSUER_DOMAIN, DNS_TYPE_CAA, DNS_TYPE_CNAME, DNS_TYPE_TXT,
    };
    let txt = |s: &str| [vec![s.len() as u8], s.as_bytes().to_vec()].concat();
    let caa = |flags: u8, tag: &str, value: &str| {
        [vec![flags, tag.len() as u8], tag.as_bytes().to_vec(), value.as_bytes().to_vec()].concat()
    };
    let cname = |target: &str| {
        let mut out = Vec::new();
        for l in target.split('.') {
            out.push(l.len() as u8);
            out.extend_from_slice(l.as_bytes());
        }
        out.push(0);
        out
    };
    let mut zone: BTreeMap<(String, u16), Vec<(String, u16, Vec<u8>)>> = BTreeMap::new();
    zone.insert(
        ("_acme-challenge.cname.test".into(), DNS_TYPE_TXT),
        vec![
            ("_acme-challenge.cname.test".into(), DNS_TYPE_CNAME, cname("target.test")),
            ("target.test".into(), DNS_TYPE_TXT, txt("good")),
            ("unrelated.test".into(), DNS_TYPE_TXT, txt("injected")),
        ],
    );
    zone.insert(("spoof.test".into(), DNS_TYPE_TXT), vec![("spoof.test".into(), DNS_TYPE_TXT, txt("genuine"))]);
    zone.insert(("big.test".into(), DNS_TYPE_TXT), vec![("big.test".into(), DNS_TYPE_TXT, txt("via-tcp"))]);
    zone.insert(("caa.test".into(), DNS_TYPE_CAA), vec![("caa.test".into(), DNS_TYPE_CAA, caa(0, "issue", "quantumtrust.network"))]);
    zone.insert(("caa-param.test".into(), DNS_TYPE_CAA), vec![("caa-param.test".into(), DNS_TYPE_CAA, caa(0, "issue", "quantumtrust.network; accounturi=https://ca.example/acct/1"))]);
    zone.insert(("deny.test".into(), DNS_TYPE_CAA), vec![("deny.test".into(), DNS_TYPE_CAA, caa(0, "issue", "other-ca.example"))]);
    zone.insert(
        ("wild.test".into(), DNS_TYPE_CAA),
        vec![
            ("wild.test".into(), DNS_TYPE_CAA, caa(0, "issue", "quantumtrust.network")),
            ("wild.test".into(), DNS_TYPE_CAA, caa(0, "issuewild", ";")),
        ],
    );
    zone.insert(("crit.test".into(), DNS_TYPE_CAA), vec![("crit.test".into(), DNS_TYPE_CAA, caa(128, "tbs", "x"))]);
    zone.insert(("iodef.test".into(), DNS_TYPE_CAA), vec![("iodef.test".into(), DNS_TYPE_CAA, caa(0, "iodef", "mailto:sec@iodef.test"))]);
    let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let r = spawn_mock_dns(zone, stop.clone()).to_string();

    // CNAME chain is followed; records owned by unrelated names are ignored.
    assert_eq!(query_dns_txt_records(&r, "_acme-challenge.cname.test").unwrap(), vec!["good"]);
    // Forged datagrams (wrong txid, wrong echoed question) are skipped, not trusted.
    assert_eq!(query_dns_txt_records(&r, "spoof.test").unwrap(), vec!["genuine"]);
    // Truncated UDP answers are retried over TCP.
    assert_eq!(query_dns_txt_records(&r, "big.test").unwrap(), vec!["via-tcp"]);
    // RFC 8659: tree climbing, issue / issuewild, critical flags, fail-closed lookups.
    check_caa_issuance(&r, "www.caa.test", CAA_ISSUER_DOMAIN).unwrap();
    check_caa_issuance(&r, "none.test", CAA_ISSUER_DOMAIN).unwrap();
    check_caa_issuance(&r, "iodef.test", CAA_ISSUER_DOMAIN).unwrap();
    check_caa_issuance(&r, "wild.test", CAA_ISSUER_DOMAIN).unwrap();
    for (dom, what) in [
        ("deny.test", "CAA_FORBIDDEN"),
        ("a.b.deny.test", "CAA_FORBIDDEN"),
        ("*.wild.test", "CAA_FORBIDDEN"),
        ("crit.test", "CAA_FORBIDDEN"),
        ("caa-param.test", "CAA_FORBIDDEN"),
        ("fail.test", "CAA_LOOKUP_FAILED"),
    ] {
        let err = check_caa_issuance(&r, dom, CAA_ISSUER_DOMAIN).unwrap_err();
        assert!(err.contains(what), "{dom}: {err}");
    }
    assert!(check_caa_issuance("", "x.test", CAA_ISSUER_DOMAIN)
        .unwrap_err()
        .contains("CAA_LOOKUP_FAILED"));
    stop.store(true, std::sync::atomic::Ordering::SeqCst);

    let prop = |tag: &str, value: &str| CaaProperty {
        critical: false,
        tag: tag.into(),
        value: value.into(),
    };
    assert!(evaluate_caa_rrset(&[prop("issue", "QuantumTrust.Network")], false, CAA_ISSUER_DOMAIN).is_ok());
    assert!(evaluate_caa_rrset(&[prop("issue", "quantumtrust.network;")], false, CAA_ISSUER_DOMAIN).is_ok());
    assert!(evaluate_caa_rrset(&[prop("issue", "quantumtrust.network; validationmethods=dns-01")], false, CAA_ISSUER_DOMAIN).is_err());
    assert!(evaluate_caa_rrset(&[prop("issue", "quantumtrust.network; account=1")], false, CAA_ISSUER_DOMAIN).is_err());
    assert!(evaluate_caa_rrset(&[prop("issue", "quantumtrust.network; ;")], false, CAA_ISSUER_DOMAIN).is_err());
    assert!(evaluate_caa_rrset(&[prop("issue", ";")], false, CAA_ISSUER_DOMAIN).is_err());
    assert!(evaluate_caa_rrset(&[prop("issuewild", "other.example")], false, CAA_ISSUER_DOMAIN).is_ok());
    assert!(evaluate_caa_rrset(&[prop("issue", "quantumtrust.network")], true, CAA_ISSUER_DOMAIN).is_ok());
}
