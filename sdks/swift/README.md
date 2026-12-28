# PQAuth for Swift

This Apple-platform package uses CryptoKit to derive the Level 1 and Level 2 inputs to ML-DSA-65, the blinded site tag and the site-specific subject. It accepts a 16-byte account ID and the exact registered HTTPS origin. Integers are big-endian. Keep the derived `SymmetricKey` local and load each independent Level 2 seed from its own verified envelope.

Run `swift test --package-path sdks/swift -j 1` from the repository root. The test compares all four outputs against [the shared fixture](../pq-auth-vectors.json). The [Rust mobile feature](../rust/README.md#mobile-bridge) provides UniFFI exports for checking both ML-DSA-65 public keys. No app entitlements, hardware attestation or biometric prompts are needed for this vector test.

See [PQ-Auth](../../docs/verifiable-records-reference.md#pq-auth-device-login-and-recovery) and [中文技术文档](../../docs/verifiable-records-reference.zh-CN.md#pq-auth-设备登录与恢复) for recovery and deployment assumptions.
