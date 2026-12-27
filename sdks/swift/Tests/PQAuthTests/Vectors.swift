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
        let site = try Site(chain: "qtn-test", account: Data(0..<16), generation: 7,
            origin: "https://app.example.test", persona: 0x01020304, siteEpoch: 0x0102030405060708)
        let root = Data(0..<96)
        XCTAssertEqual(try hex(site.blindTag(root: root)), expected["blind"])
        XCTAssertEqual(try site.subject(root: root), expected["sub"])
        XCTAssertEqual(try site.level1(root: root).withUnsafeBytes { hex(Data($0)) }, expected["l1"])
        XCTAssertEqual(try site.level2(siteSeed: Data(96..<128)).withUnsafeBytes { hex(Data($0)) }, expected["l2"])
        XCTAssertThrowsError(try site.level2(siteSeed: root))
        XCTAssertThrowsError(try site.level1(root: Data()))
    }
}
