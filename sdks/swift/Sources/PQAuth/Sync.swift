import Foundation
import CryptoKit

public enum PqCtapSyncError: Error {
    case invalidQrPayload
    case invalidBundle
    case aeadFailure
}

private func be64(_ v: UInt64) -> Data {
    withUnsafeBytes(of: v.bigEndian) { Data($0) }
}

private func be16(_ v: UInt16) -> Data {
    withUnsafeBytes(of: v.bigEndian) { Data($0) }
}

private func b64UrlEncode(_ data: Data) -> String {
    data.base64EncodedString()
        .replacingOccurrences(of: "+", with: "-")
        .replacingOccurrences(of: "/", with: "_")
        .replacingOccurrences(of: "=", with: "")
}

private func b64UrlDecode(_ text: String) throws -> Data {
    guard !text.isEmpty,
          text.utf8.allSatisfy({
              (65...90).contains($0) || (97...122).contains($0) ||
              (48...57).contains($0) || $0 == 45 || $0 == 95
          })
    else { throw PqCtapSyncError.invalidQrPayload }
    var padded = text
        .replacingOccurrences(of: "-", with: "+")
        .replacingOccurrences(of: "_", with: "/")
    let rem = padded.count % 4
    if rem != 0 {
        padded += String(repeating: "=", count: 4 - rem)
    }
    guard let decoded = Data(base64Encoded: padded),
          b64UrlEncode(decoded) == text
    else { throw PqCtapSyncError.invalidQrPayload }
    return decoded
}

/// Out-of-band physical QR proximity payload (`rta-pqsync://v1/<base64url_81B>`, `RFC-005` §6.1).
public struct PqCtapSyncQrPayload: Equatable {
    public static let uriPrefix = "rta-pqsync://v1/"
    public let sessionId: Data
    public let ekSha256: Data
    public let qrSecret: Data

    public init(sessionId: Data, ekSha256: Data, qrSecret: Data) throws {
        guard sessionId.count == 16, sessionId.contains(where: { $0 != 0 }),
              ekSha256.count == 32, ekSha256.contains(where: { $0 != 0 }),
              qrSecret.count == 32, qrSecret.contains(where: { $0 != 0 })
        else { throw PqCtapSyncError.invalidQrPayload }
        self.sessionId = sessionId
        self.ekSha256 = ekSha256
        self.qrSecret = qrSecret
    }

    public func toUri() -> String {
        var raw = Data([1])
        raw.append(sessionId)
        raw.append(ekSha256)
        raw.append(qrSecret)
        return Self.uriPrefix + b64UrlEncode(raw)
    }

    public static func fromUri(_ uri: String) throws -> PqCtapSyncQrPayload {
        guard uri.hasPrefix(uriPrefix) else { throw PqCtapSyncError.invalidQrPayload }
        let rawBytes = [UInt8](try b64UrlDecode(String(uri.dropFirst(uriPrefix.count))))
        guard rawBytes.count == 81, rawBytes[0] == 1 else {
            throw PqCtapSyncError.invalidQrPayload
        }
        return try PqCtapSyncQrPayload(
            sessionId: Data(rawBytes[1..<17]),
            ekSha256: Data(rawBytes[17..<49]),
            qrSecret: Data(rawBytes[49..<81])
        )
    }
}

public struct PqCtapSyncLevel2Site: Equatable {
    public let blindTag: Data
    public let siteSeed: Data

    public init(blindTag: Data, siteSeed: Data) throws {
        guard blindTag.count == 32, siteSeed.count == 32 else {
            throw PqCtapSyncError.invalidBundle
        }
        self.blindTag = blindTag
        self.siteSeed = siteSeed
    }
}

/// Encrypted root secret (`96 B`) and Level-2 site bundle transferred over `PQ-CTAP-Sync`.
public struct PqCtapSyncBundle: Equatable {
    public let chain: String
    public let account: Data
    public let activeGen: UInt64
    public let rootSecret: Data
    public let level2Sites: [PqCtapSyncLevel2Site]

    public init(chain: String, account: Data, activeGen: UInt64,
                rootSecret: Data, level2Sites: [PqCtapSyncLevel2Site] = []) throws {
        let chainBytes = Data(chain.utf8)
        guard !chainBytes.isEmpty, chainBytes.count <= 128, !chain.contains("|"),
              account.count == 16, account.prefix(12).contains(where: { $0 != 0 }),
              activeGen > 0, rootSecret.count == 96, level2Sites.count <= 256
        else { throw PqCtapSyncError.invalidBundle }
        self.chain = chain
        self.account = account
        self.activeGen = activeGen
        self.rootSecret = rootSecret
        self.level2Sites = level2Sites
    }

    public func encodePlaintext() -> Data {
        let chainBytes = Data(chain.utf8)
        var out = Data()
        out.reserveCapacity(124 + chainBytes.count + level2Sites.count * 64)
        out.append(1)
        out.append(UInt8(chainBytes.count))
        out.append(chainBytes)
        out.append(account)
        out.append(be64(activeGen))
        out.append(rootSecret)
        out.append(be16(UInt16(level2Sites.count)))
        for entry in level2Sites {
            out.append(entry.blindTag)
            out.append(entry.siteSeed)
        }
        return out
    }

    public static func decodePlaintext(_ raw: Data) throws -> PqCtapSyncBundle {
        let bytes = [UInt8](raw)
        guard bytes.count >= 124, bytes[0] == 1 else { throw PqCtapSyncError.invalidBundle }
        let chainLen = Int(bytes[1])
        guard (1...128).contains(chainLen), bytes.count >= 2 + chainLen + 122,
              let chain = String(bytes: bytes[2..<(2 + chainLen)], encoding: .utf8)
        else { throw PqCtapSyncError.invalidBundle }
        var pos = 2 + chainLen
        let account = Data(bytes[pos..<(pos + 16)])
        pos += 16
        var gen: UInt64 = 0
        for b in bytes[pos..<(pos + 8)] { gen = (gen << 8) | UInt64(b) }
        pos += 8
        let rootSecret = Data(bytes[pos..<(pos + 96)])
        pos += 96
        let l2Count = (Int(bytes[pos]) << 8) | Int(bytes[pos + 1])
        pos += 2
        guard l2Count <= 256, bytes.count == pos + l2Count * 64 else {
            throw PqCtapSyncError.invalidBundle
        }
        var sites: [PqCtapSyncLevel2Site] = []
        sites.reserveCapacity(l2Count)
        for _ in 0..<l2Count {
            sites.append(try PqCtapSyncLevel2Site(
                blindTag: Data(bytes[pos..<(pos + 32)]),
                siteSeed: Data(bytes[(pos + 32)..<(pos + 64)])
            ))
            pos += 64
        }
        return try PqCtapSyncBundle(
            chain: chain, account: account, activeGen: gen,
            rootSecret: rootSecret, level2Sites: sites
        )
    }
}

/// Apple `CryptoKit` (`HKDF<SHA512>` + `ChaChaPoly`) `PQ-CTAP-Sync` AEAD engine,
/// wire-compatible with Rust (`rta-core`) and TypeScript (`@rootance/pq-auth`).
public enum PqCtapSyncCrypto {
    public static func deriveKeyAndNonce(
        kemSharedSecret: Data,
        qr: PqCtapSyncQrPayload,
        ctSha256: Data
    ) throws -> (SymmetricKey, Data) {
        guard kemSharedSecret.count == 32, ctSha256.count == 32 else {
            throw PqCtapSyncError.aeadFailure
        }
        let ikm = SymmetricKey(data: kemSharedSecret + qr.qrSecret)
        let salt = Data("RTA-PQAUTH-SYNC-SALT-V1|".utf8) + qr.sessionId + qr.ekSha256 + ctSha256
        let okm = HKDF<SHA512>.deriveKey(
            inputKeyMaterial: ikm,
            salt: salt,
            info: Data("RTA-PQAUTH-SYNC-V1".utf8),
            outputByteCount: 44
        )
        let okmBytes = okm.withUnsafeBytes { [UInt8]($0) }
        return (SymmetricKey(data: Data(okmBytes[0..<32])), Data(okmBytes[32..<44]))
    }

    public static func aad(for qr: PqCtapSyncQrPayload) -> Data {
        Data("RTA-PQAUTH-SYNC-AAD-V1|".utf8) + qr.sessionId + qr.ekSha256
    }

    public static func sealWithKemSecret(
        kemSharedSecret: Data,
        qr: PqCtapSyncQrPayload,
        ctSha256: Data,
        bundle: PqCtapSyncBundle
    ) throws -> Data {
        let (key, nonceBytes) = try deriveKeyAndNonce(
            kemSharedSecret: kemSharedSecret, qr: qr, ctSha256: ctSha256
        )
        let nonce = try ChaChaPoly.Nonce(data: nonceBytes)
        let box = try ChaChaPoly.seal(
            bundle.encodePlaintext(),
            using: key,
            nonce: nonce,
            authenticating: aad(for: qr)
        )
        var out = Data()
        out.reserveCapacity(box.ciphertext.count + box.tag.count)
        out.append(box.ciphertext)
        out.append(box.tag)
        return out
    }

    public static func openWithKemSecret(
        kemSharedSecret: Data,
        qr: PqCtapSyncQrPayload,
        ctSha256: Data,
        ciphertextAndTag: Data
    ) throws -> PqCtapSyncBundle {
        guard ciphertextAndTag.count >= 140 else { throw PqCtapSyncError.aeadFailure }
        let (key, nonceBytes) = try deriveKeyAndNonce(
            kemSharedSecret: kemSharedSecret, qr: qr, ctSha256: ctSha256
        )
        let nonce = try ChaChaPoly.Nonce(data: nonceBytes)
        let ctBytes = [UInt8](ciphertextAndTag)
        let split = ctBytes.count - 16
        let ct = Data(ctBytes[0..<split])
        let tag = Data(ctBytes[split..<ctBytes.count])
        let box = try ChaChaPoly.SealedBox(nonce: nonce, ciphertext: ct, tag: tag)
        let pt = try ChaChaPoly.open(box, using: key, authenticating: aad(for: qr))
        return try PqCtapSyncBundle.decodePlaintext(pt)
    }
}
