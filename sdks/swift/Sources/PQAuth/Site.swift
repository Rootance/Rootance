import Foundation
import CryptoKit

public enum SiteError: Error { case invalidContext, invalidMaterial }

private func bigEndian<T: FixedWidthInteger>(_ v: T) -> Data {
    withUnsafeBytes(of: v.bigEndian) { Data($0) }
}

private func utf8(_ text: String) -> Data { Data(text.utf8) }

/// The caller pins the registered HTTPS origin and loads the same persona and
/// epoch on each device. Keep the derived key local to the signing provider.
public struct Site {
    private let chain: Data
    private let account: Data
    private let generation: UInt64
    private let origin: Data
    private let short: Data
    private let long: Data

    public init(chain: String, account: Data, generation: UInt64, origin: String,
                persona: UInt32, siteEpoch: UInt64) throws {
        guard account.count == 16, account.prefix(12).contains(where: { $0 != 0 }),
              !chain.isEmpty, chain.utf8.count <= 128, !chain.contains("|"), generation > 0,
              let url = URLComponents(string: origin), let host = url.host,
              host.utf8.count <= 253, host.contains("."), host == host.lowercased(),
              host.split(separator: ".", omittingEmptySubsequences: false).allSatisfy({
                  (1...63).contains($0.utf8.count) && $0.first != "-" && $0.last != "-" &&
                  $0.utf8.allSatisfy { (97...122).contains($0) || (48...57).contains($0) || $0 == 45 }
              }),
              host.split(separator: ".").last?.utf8.contains(where: { (97...122).contains($0) }) == true,
              url.port != 443, (1...65535).contains(url.port ?? 443),
              origin == "https://" + host + (url.port.map { ":" + String($0) } ?? "")
        else { throw SiteError.invalidContext }
        self.chain = utf8(chain)
        self.account = account
        self.generation = generation
        self.origin = utf8(origin)
        self.short = utf8(origin + "|") + bigEndian(persona)
        self.long = short + utf8("|") + bigEndian(siteEpoch)
    }

    public func blindTag(root: Data) throws -> Data {
        guard root.count == 96 else { throw SiteError.invalidMaterial }
        let salt = SymmetricKey(data: root.dropFirst(32).prefix(32))
        return Data(HMAC<SHA256>.authenticationCode(for: utf8("RTA-PQAUTH-BLIND-V1|") + long, using: salt))
    }

    public func subject(root: Data) throws -> String {
        guard root.count == 96 else { throw SiteError.invalidMaterial }
        let key = SymmetricKey(data: root.suffix(32))
        let mac = HMAC<SHA256>.authenticationCode(for: utf8("RTA-PQAUTH-SUB-V2|") + short, using: key)
        return Data(mac).base64EncodedString().replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: "")
    }

    public func level1(root: Data) throws -> SymmetricKey {
        guard root.count == 96 else { throw SiteError.invalidMaterial }
        let salt = utf8("RTA-PQAUTH-L1-SALT-V1|") + chain + utf8("|") + account + bigEndian(generation)
        return HKDF<SHA512>.deriveKey(inputKeyMaterial: SymmetricKey(data: root.prefix(32)),
            salt: salt, info: utf8("RTA-PQAUTH-SITE-L1-V1|") + long, outputByteCount: 32)
    }

    public func level2(siteSeed: Data) throws -> SymmetricKey {
        guard siteSeed.count == 32 else { throw SiteError.invalidMaterial }
        return HKDF<SHA512>.deriveKey(inputKeyMaterial: SymmetricKey(data: siteSeed),
            salt: utf8("RTA-PQAUTH-L2-SALT-V1|") + chain,
            info: utf8("RTA-PQAUTH-SITE-L2-V1|") + origin, outputByteCount: 32)
    }
}
