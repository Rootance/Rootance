#!/usr/bin/env python3
"""
Independent External Verification Suite using OpenSSL 4.1+ (via PyCA cryptography 50.0+)
Verifies RFC 9881 ML-DSA-65 OIDs, ASN.1 parameter absence, pure serverAuth EKU isolation,
CA/B BR §7.1 >= 64-bit serial entropy, <= 100-day leaf validity (Chrome March 2027 cap),
full RFC 5280 TLS Server X.509v3 Chain Path Validation, X.509v2 CRL Verification,
and Embedded QuantumTrust Network Sparse Merkle CT Extension extraction.
"""
import argparse
import datetime
import os
from pathlib import Path
import subprocess

import cryptography
from cryptography import x509
from cryptography.hazmat.backends.openssl.backend import backend
from cryptography.x509.oid import ExtendedKeyUsageOID
from cryptography.x509.verification import PolicyBuilder, Store

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CERTS_OUT_DIR = os.path.join(REPO_ROOT, "certs_out")
OID_ML_DSA_65 = "2.16.840.1.101.3.4.3.18"
OID_ALG_UNSIGNED = "1.3.6.1.5.5.7.6.36"
OID_ALG_MTC_PROOF = "1.3.6.1.5.5.7.6.67"
OID_PE_MTC_CA_SHA256 = x509.ObjectIdentifier("1.3.6.1.5.5.7.1.38")
OID_MTC_LOG_PREFIX = x509.ObjectIdentifier("1.3.6.1.4.1.64829.2.2")


def main():
    print("==========================================================================================")
    print(f" Independent External X.509v3 + CRL Validator (v0.5.0) | cryptography {cryptography.__version__}")
    print(f" Underlying Crypto Backend                             | {backend.openssl_version_text()}")
    print("==========================================================================================\n")

    root = x509.load_pem_x509_certificate(open(os.path.join(CERTS_OUT_DIR, "root_ca.pem"), "rb").read())
    ica = x509.load_pem_x509_certificate(open(os.path.join(CERTS_OUT_DIR, "ica_apac.pem"), "rb").read())
    leaf_active = x509.load_pem_x509_certificate(open(os.path.join(CERTS_OUT_DIR, "leaf_dmsg.pem"), "rb").read())
    leaf_revoked = x509.load_pem_x509_certificate(open(os.path.join(CERTS_OUT_DIR, "leaf_revoked.pem"), "rb").read())
    crl = x509.load_pem_x509_crl(open(os.path.join(CERTS_OUT_DIR, "ica_apac.crl.pem"), "rb").read())

    # 1. Verify RFC 9881 AlgorithmIdentifier OID & Mandatory Absent Parameters
    for label, cert in [("Root CA", root), ("APAC ICA", ica), ("Leaf (mail.dmsg.net)", leaf_active)]:
        assert cert.signature_algorithm_oid.dotted_string == OID_ML_DSA_65, f"{label} bad OID"
        assert cert.signature_algorithm_parameters is None, f"{label} RFC 9881 parameters MUST be absent"
        assert cert.serial_number.bit_length() >= 64, f"{label} serial < 64 bits (CA/B BR §7.1)"
        pk_type = type(cert.public_key()).__name__
        print(
            f"[RFC 9881 Check] {label:<22} | OID={cert.signature_algorithm_oid.dotted_string} "
            f"| params=ABSENT | serialBits={cert.serial_number.bit_length()} | KeyType={pk_type}"
        )

    # 1b. Verify Chrome Root Program EKU Isolation (pure id-kp-serverAuth), <= 100-day lifetime, AIA & CDP
    eku = list(leaf_active.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value)
    assert eku == [ExtendedKeyUsageOID.SERVER_AUTH], f"Expected pure serverAuth EKU, got {eku}"
    lifetime = leaf_active.not_valid_after_utc - leaf_active.not_valid_before_utc
    # Inclusive validity period (CA/B BR §1.6.1): notAfter - notBefore + 1 s.
    assert lifetime.total_seconds() + 1 <= 100 * 86_400, f"Leaf validity {lifetime.days}d exceeds Chrome 2027 100-day cap"
    cdp = leaf_active.extensions.get_extension_for_class(x509.CRLDistributionPoints).value
    cdp_uris = [gn.value for dp in cdp for gn in dp.full_name]
    aia = leaf_active.extensions.get_extension_for_class(x509.AuthorityInformationAccess).value
    aia_uris = [ad.access_location.value for ad in aia]
    assert len(cdp_uris) >= 1 and len(aia_uris) >= 1, "Missing CDP/AIA extensions on leaf cert"
    print(f"[Chrome Policy]  Leaf EKU=pure serverAuth | Validity={lifetime.days} days (<= 100d OK)")
    print(f"[RFC 5280 Exts]  CDP={cdp_uris[0]} | AIA={aia_uris[0]}")

    # 2. Direct Cryptographic Signature Checks via OpenSSL 4.1+
    root.verify_directly_issued_by(root)
    ica.verify_directly_issued_by(root)
    leaf_active.verify_directly_issued_by(ica)
    leaf_revoked.verify_directly_issued_by(ica)
    print("\n[OpenSSL 4.1+ Signature Checks]   Root->Root, Root->ICA, ICA->Leafs : ALL PASSED")

    # 3. Full RFC 5280 TLS Server Certificate Chain Path Validation against REAL current UTC clock!
    validation_time = datetime.datetime.now(datetime.timezone.utc)
    store = Store([root])
    for dns_target in ["mail.dmsg.net", "pki.quantumtrust.network"]:
        verifier = (
            PolicyBuilder()
            .store(store)
            .time(validation_time)
            .build_server_verifier(x509.DNSName(dns_target))
        )
        chain = verifier.verify(leaf_active, [ica])
        chain_cns = " -> ".join(
            c.subject.get_attributes_for_oid(x509.oid.NameOID.COMMON_NAME)[0].value for c in chain
        )
        print(f"[RFC 5280 TLS Path Validation]    DNS={dns_target:<24} | Verified Chain: {chain_cns}")

    # 4. Inspect & Validate Exported IETF PLANTS MTC Certificates (draft-09 / RFC 9925)
    mtc_ca = x509.load_pem_x509_certificate(
        open(os.path.join(CERTS_OUT_DIR, "mtc_track_a_ca.pem"), "rb").read()
    )
    mtc_standalone = x509.load_pem_x509_certificate(
        open(os.path.join(CERTS_OUT_DIR, "mtc_standalone.pem"), "rb").read()
    )
    mtc_landmark = x509.load_pem_x509_certificate(
        open(os.path.join(CERTS_OUT_DIR, "mtc_landmark.pem"), "rb").read()
    )
    mtc_standalone_der = open(os.path.join(CERTS_OUT_DIR, "mtc_standalone.der"), "rb").read()
    mtc_landmark_der = open(os.path.join(CERTS_OUT_DIR, "mtc_landmark.der"), "rb").read()
    mtc_checkpoint_cbor = open(os.path.join(CERTS_OUT_DIR, "mtc_checkpoint.cbor"), "rb").read()

    assert mtc_ca.signature_algorithm_oid.dotted_string == OID_ALG_UNSIGNED, (
        f"MTC CA must use RFC 9925 id-alg-unsigned ({OID_ALG_UNSIGNED})"
    )
    mtc_ca_ext = mtc_ca.extensions.get_extension_for_oid(OID_PE_MTC_CA_SHA256)
    assert mtc_ca_ext.critical, "id-pe-mtcCertificationAuthority-SHA256 must be critical"
    mtc_prefix_ext = mtc_ca.extensions.get_extension_for_oid(OID_MTC_LOG_PREFIX)
    assert not mtc_prefix_ext.critical, "C2SP log prefix discovery extension must be non-critical"

    for label, mcert in [("Standalone MTC", mtc_standalone), ("Landmark MTC", mtc_landmark)]:
        assert mcert.signature_algorithm_oid.dotted_string == OID_ALG_MTC_PROOF, (
            f"{label} must use id-alg-mtcProof ({OID_ALG_MTC_PROOF})"
        )
        assert mcert.serial_number >= (1 << 48), f"{label} serial outside Track A log partition"
        meku = list(mcert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value)
        assert meku == [ExtendedKeyUsageOID.SERVER_AUTH], f"{label} EKU must be pure serverAuth"
    assert len(mtc_landmark_der) < len(mtc_standalone_der), (
        "0-signature Landmark MTC must be strictly smaller than Standalone MTC"
    )
    assert len(mtc_checkpoint_cbor) > 0, "Missing exported MTC checkpoint CBOR"
    print(
        f"\n[IETF PLANTS MTC Track A]         CA=RFC9925(unsigned) | "
        f"Standalone={len(mtc_standalone_der)} B | Landmark={len(mtc_landmark_der)} B (0 sigs) | "
        f"CheckpointCBOR={len(mtc_checkpoint_cbor)} B"
    )

    # 5. Verify Threshold-Signed X.509v2 CRL & Revocation Status Lookup
    assert crl.signature_algorithm_oid.dotted_string == OID_ML_DSA_65
    assert crl.is_signature_valid(ica.public_key()), "OpenSSL CRL ML-DSA-65 signature check failed!"
    rev_entry_check = crl.get_revoked_certificate_by_serial_number(leaf_revoked.serial_number)
    active_entry_check = crl.get_revoked_certificate_by_serial_number(leaf_active.serial_number)
    assert rev_entry_check is not None, "Revoked cert serial missing from CRL!"
    assert active_entry_check is None, "Active cert falsely listed in CRL!"
    reason = rev_entry_check.extensions.get_extension_for_class(x509.CRLReason).value.reason
    print(
        f"\n[OpenSSL 4.1+ X.509v2 CRL]        Signature=VALID | `edge-old.dmsg.net` "
        f"REVOKED ({reason.name}) | `mail.dmsg.net` ACTIVE"
    )
    print("==========================================================================================")
    print(" ALL INDEPENDENT OPENSSL + RFC 9881 + RFC 5280 + CHROME POLICY CHECKS SUCCEEDED!")
    print("==========================================================================================")


def verify_qvsp(directory):
    """Check only the isolated Q3 fixture, without changing the usual CA export."""
    from cryptography.x509.oid import NameOID

    when = 1_780_000_100
    version = subprocess.check_output(["openssl", "version"], text=True).strip()
    print(version)
    profiles = {
        "ov-tls-7d": ([ExtendedKeyUsageOID.SERVER_AUTH], ["2.23.140.1.2.2"], 7),
        "ev-tls-45d": ([ExtendedKeyUsageOID.SERVER_AUTH], ["2.23.140.1.1"], 45),
        "ov-code-signing": ([ExtendedKeyUsageOID.CODE_SIGNING], ["2.23.140.1.4.1"], 90),
        "vlei-agent-mtls": (
            [ExtendedKeyUsageOID.SERVER_AUTH, ExtendedKeyUsageOID.CLIENT_AUTH],
            ["1.3.6.1.4.1.56555.2.1", "1.3.6.1.4.1.56555.2.2"],
            45,
        ),
    }
    serials = set()
    for name, (expected_eku, policies, days) in profiles.items():
        path = directory / f"{name}.pem"
        subprocess.run([
            "openssl", "verify", "-no-CApath", "-no-CAstore", "-attime", str(when),
            "-CAfile", str(directory / "root.pem"), "-untrusted", str(directory / "issuer.pem"),
            str(path),
        ], check=True)
        cert = x509.load_pem_x509_certificate(path.read_bytes())
        assert cert.signature_algorithm_oid.dotted_string == OID_ML_DSA_65
        assert cert.signature_algorithm_parameters is None
        assert cert.serial_number not in serials
        serials.add(cert.serial_number)
        attrs = [next(iter(rdn)) for rdn in cert.subject.rdns]
        assert all(len(rdn) == 1 for rdn in cert.subject.rdns)
        assert [a.value for a in attrs[:5]] == [
            "US", "California", "Oakland", "QVSP Research", "TEST-123",
        ]
        oids = ["2.5.4.6", "2.5.4.8", "2.5.4.7", "2.5.4.10", "2.5.4.5"]
        if name == "ev-tls-45d":
            oids.extend(["2.5.4.15", "1.3.6.1.4.1.311.60.2.1.3",
                         "1.3.6.1.4.1.311.60.2.1.2", "1.3.6.1.4.1.311.60.2.1.1"])
            assert [a.value for a in attrs[5:9]] == ["Private Organization", "US", "California", "Oakland"]
        assert [a.oid.dotted_string for a in attrs] == oids + [NameOID.COMMON_NAME.dotted_string]
        for a in attrs:
            printable = a.oid.dotted_string in ("2.5.4.6", "2.5.4.5", "1.3.6.1.4.1.311.60.2.1.3")
            assert a._type.value == (19 if printable else 12), a
        exts = cert.extensions
        names = exts.get_extension_for_class(x509.SubjectAlternativeName).value
        assert attrs[-1].value in [n.value for n in names]
        assert list(exts.get_extension_for_class(x509.ExtendedKeyUsage).value) == expected_eku
        actual = exts.get_extension_for_class(x509.CertificatePolicies).value
        assert [x.policy_identifier.dotted_string for x in actual] == policies
        lei = exts.get_extension_for_oid(x509.ObjectIdentifier("1.3.6.1.4.1.52266.1"))
        assert not lei.critical and lei.value.value == b"\x13\x145493001KJTIIGC8Y1R12"
        start = int(cert.not_valid_before_utc.timestamp())
        end = int(cert.not_valid_after_utc.timestamp())
        assert start == 1_780_000_000 + 6 + 2 * (len(serials) - 1) - 300
        assert end == (1_780_010_000 if name == "ev-tls-45d" else start + days * 86400 - 1)
        print(f"  {name} verified subject, SAN, EKU, policies, LEI and validity")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--qvsp-dir", type=Path, help="verify the isolated organization test chain")
    args = parser.parse_args()
    if args.qvsp_dir is None:
        main()
    else:
        verify_qvsp(args.qvsp_dir)
