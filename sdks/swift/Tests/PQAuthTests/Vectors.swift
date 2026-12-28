import XCTest
import PQAuth

private func hex(_ data: Data) -> String {
    data.map { String(format: "%02x", $0) }.joined()
}

final class Vectors: XCTestCase {
    func testInterop() throws {
        let url = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
            .appendingPathComponent("../../../pq-auth-vectors.json")
        let expected = try JSONDecoder().decode([String:String].self, from: Data(contentsOf: url))
        let site = try Site(chain: "rta-test", account: Data(0..<16), generation: 7,
            origin: "https://app.example.test", persona: 0x01020304, siteEpoch: 0x0102030405060708)
        let root = Data(0..<96)
        XCTAssertEqual(try hex(site.blindTag(root: root)), expected["blind"])
        XCTAssertEqual(try site.subject(root: root), expected["sub"])
        XCTAssertEqual(try site.level1(root: root).withUnsafeBytes { hex(Data($0)) }, expected["l1"])
        XCTAssertEqual(try site.level2(siteSeed: Data(96..<128)).withUnsafeBytes { hex(Data($0)) }, expected["l2"])
        XCTAssertThrowsError(try site.level2(siteSeed: root))
        XCTAssertThrowsError(try site.level1(root: Data()))
    }

    func testPqCtapSyncCrossLanguageVectors() throws {
        let seq = { (n: Int, start: UInt8) -> Data in
            Data((0..<n).map { start &+ UInt8($0) })
        }
        let qr = try PqCtapSyncQrPayload(
            sessionId: seq(16, 0x10),
            ekSha256: seq(32, 0x30),
            qrSecret: seq(32, 0x50)
        )
        let expectedUri = "rta-pqsync://v1/ARAREhMUFRYXGBkaGxwdHh8wMTIzNDU2Nzg5Ojs8PT4_QEFCQ0RFRkdISUpLTE1OT1BRUlNUVVZXWFlaW1xdXl9gYWJjZGVmZ2hpamtsbW5v"
        XCTAssertEqual(qr.toUri(), expectedUri)
        XCTAssertEqual(try PqCtapSyncQrPayload.fromUri(expectedUri), qr)

        let kemSs = seq(32, 0x70)
        let ctSha256 = seq(32, 0x90)
        let (key, nonce) = try PqCtapSyncCrypto.deriveKeyAndNonce(
            kemSharedSecret: kemSs, qr: qr, ctSha256: ctSha256
        )
        XCTAssertEqual(
            key.withUnsafeBytes { hex(Data($0)) },
            "e8be37c2b70ddf9af3f7088b66c5d275121c6b741cce5f910fbb9730e93a7c5f"
        )
        XCTAssertEqual(hex(nonce), "c3c30da3c23f48f923adc1e0")

        let bundle = try PqCtapSyncBundle(
            chain: "rta-test",
            account: seq(16, 1),
            activeGen: 7,
            rootSecret: seq(96, 0),
            level2Sites: [try PqCtapSyncLevel2Site(blindTag: seq(32, 0xA0), siteSeed: seq(32, 0xC0))]
        )
        let sealed = try PqCtapSyncCrypto.sealWithKemSecret(
            kemSharedSecret: kemSs, qr: qr, ctSha256: ctSha256, bundle: bundle
        )
        XCTAssertEqual(
            hex(sealed),
            "31c52bc02493d2c43acc793b97766237e6cf00eb216bb4785e9a9ed554e92a2a9833cd4ae9a3ce18462889ad4ee1994d0a9e816b2337e50fa0b570fd31afcb6e5096ac5f60be8afc5edc5ef66648e273854d3aab10b185aa998721b4f1c743a6854711f8cdb6839ea624fdccc4d98f4321ebfbf6016abb45a49e9e8ffeccfb0f79d4fa9e85d3e45bbbc838e4111f975f2a7b56d9b7080bdde650d7ad018c0437cc7eb8ed990d61a9a65fa5e8e720f46aef11b1c128d3e7ae7f74ffaf732ddc769ce8825145efa1c4a9ed5c06006e6b9a2c7020b8"
        )
        let opened = try PqCtapSyncCrypto.openWithKemSecret(
            kemSharedSecret: kemSs, qr: qr, ctSha256: ctSha256, ciphertextAndTag: sealed
        )
        XCTAssertEqual(opened, bundle)

        var tampered = sealed
        tampered[0] ^= 0xFF
        XCTAssertThrowsError(try PqCtapSyncCrypto.openWithKemSecret(
            kemSharedSecret: kemSs, qr: qr, ctSha256: ctSha256, ciphertextAndTag: tampered
        ))
    }
}
