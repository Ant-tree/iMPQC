// iMPQC.swift
// Swift wrappers around liboqs for ML-KEM-768 (FIPS 203) and ML-DSA-44 (FIPS 204).
import Foundation
import COQSBridge

public enum PQCError: Error {
    case unsupportedAlgorithm
    case invalidInputLength
    case operationFailed
}

// Runs `body` with a non-null pointer to the bytes of `data`.
// An empty `Data` yields a nil `baseAddress`, so a one-byte stand-in is used;
// callers always pass the real length (0 for empty) to the C functions.
private func withInputPointer<R>(
    _ data: Data,
    _ body: (UnsafePointer<UInt8>) throws -> R
) rethrows -> R {
    if data.isEmpty {
        var standIn: UInt8 = 0
        return try withUnsafePointer(to: &standIn) { try body($0) }
    }
    return try data.withUnsafeBytes { raw in
        try body(raw.bindMemory(to: UInt8.self).baseAddress!)
    }
}

// Overwrites sensitive bytes in place once they are no longer needed.
private func zeroize(_ data: inout Data) {
    guard !data.isEmpty else { return }
    data.resetBytes(in: 0 ..< data.count)
}

public enum MLKEM768 {
    public static let publicKeyLength = Int(kem_mlkem768_public_key_length())
    public static let secretKeyLength = Int(kem_mlkem768_secret_key_length())
    public static let ciphertextLength = Int(kem_mlkem768_ciphertext_length())
    public static let sharedSecretLength = Int(kem_mlkem768_shared_secret_length())

    public static func keypair() throws -> (publicKey: Data, secretKey: Data) {
        guard publicKeyLength > 0, secretKeyLength > 0 else { throw PQCError.unsupportedAlgorithm }
        var publicKey = Data(count: publicKeyLength)
        var secretKey = Data(count: secretKeyLength)
        let rc = publicKey.withUnsafeMutableBytes { pub in
            secretKey.withUnsafeMutableBytes { sec in
                kem_mlkem768_keypair(
                    pub.bindMemory(to: UInt8.self).baseAddress!,
                    sec.bindMemory(to: UInt8.self).baseAddress!
                )
            }
        }
        guard rc == 0 else { throw PQCError.operationFailed }
        return (publicKey, secretKey)
    }

    public static func encapsulate(publicKey: Data) throws -> (ciphertext: Data, sharedSecret: Data) {
        guard ciphertextLength > 0, sharedSecretLength > 0 else { throw PQCError.unsupportedAlgorithm }
        guard publicKey.count == publicKeyLength else { throw PQCError.invalidInputLength }
        var ciphertext = Data(count: ciphertextLength)
        var sharedSecret = Data(count: sharedSecretLength)
        let rc = withInputPointer(publicKey) { pub in
            ciphertext.withUnsafeMutableBytes { ct in
                sharedSecret.withUnsafeMutableBytes { ss in
                    kem_mlkem768_encap(
                        pub,
                        ct.bindMemory(to: UInt8.self).baseAddress!,
                        ss.bindMemory(to: UInt8.self).baseAddress!
                    )
                }
            }
        }
        guard rc == 0 else { throw PQCError.operationFailed }
        return (ciphertext, sharedSecret)
    }

    public static func decapsulate(secretKey: Data, ciphertext: Data) throws -> Data {
        guard sharedSecretLength > 0 else { throw PQCError.unsupportedAlgorithm }
        guard secretKey.count == secretKeyLength else { throw PQCError.invalidInputLength }
        guard ciphertext.count == ciphertextLength else { throw PQCError.invalidInputLength }
        var sharedSecret = Data(count: sharedSecretLength)
        let rc = withInputPointer(secretKey) { sec in
            withInputPointer(ciphertext) { ct in
                sharedSecret.withUnsafeMutableBytes { ss in
                    kem_mlkem768_decap(sec, ct, ss.bindMemory(to: UInt8.self).baseAddress!)
                }
            }
        }
        guard rc == 0 else { throw PQCError.operationFailed }
        return sharedSecret
    }
}

public enum MLDSA44 {
    public static let publicKeyLength = Int(dsa_mldsa44_public_key_length())
    public static let secretKeyLength = Int(dsa_mldsa44_secret_key_length())
    public static let signatureMaxLength = Int(dsa_mldsa44_signature_max_length())

    public static func keypair() throws -> (publicKey: Data, secretKey: Data) {
        guard publicKeyLength > 0, secretKeyLength > 0 else { throw PQCError.unsupportedAlgorithm }
        var publicKey = Data(count: publicKeyLength)
        var secretKey = Data(count: secretKeyLength)
        let rc = publicKey.withUnsafeMutableBytes { pub in
            secretKey.withUnsafeMutableBytes { sec in
                dsa_mldsa44_keypair(
                    pub.bindMemory(to: UInt8.self).baseAddress!,
                    sec.bindMemory(to: UInt8.self).baseAddress!
                )
            }
        }
        guard rc == 0 else { throw PQCError.operationFailed }
        return (publicKey, secretKey)
    }

    public static func sign(secretKey: Data, message: Data) throws -> Data {
        guard signatureMaxLength > 0 else { throw PQCError.unsupportedAlgorithm }
        guard secretKey.count == secretKeyLength else { throw PQCError.invalidInputLength }
        var signature = Data(count: signatureMaxLength)
        var signatureLength = signature.count
        let rc = withInputPointer(secretKey) { sec in
            withInputPointer(message) { msg in
                signature.withUnsafeMutableBytes { sig in
                    dsa_mldsa44_sign(
                        sec,
                        msg, message.count,
                        sig.bindMemory(to: UInt8.self).baseAddress!, &signatureLength
                    )
                }
            }
        }
        guard rc == 0 else { throw PQCError.operationFailed }
        signature.count = signatureLength
        return signature
    }

    public static func verify(publicKey: Data, message: Data, signature: Data) -> Bool {
        guard publicKey.count == publicKeyLength else { return false }
        let rc = withInputPointer(publicKey) { pub in
            withInputPointer(message) { msg in
                withInputPointer(signature) { sig in
                    dsa_mldsa44_verify(pub, msg, message.count, sig, signature.count)
                }
            }
        }
        return rc == 0
    }
}

// Simple entry to exercise the wrappers from an app or a test.
public func runPQC() {
    let message = Data("hello pqc".utf8)

    do {
        let dsaKeys = try MLDSA44.keypair()
        var dsaSecret = dsaKeys.secretKey
        defer { zeroize(&dsaSecret) }

        let signature = try MLDSA44.sign(secretKey: dsaSecret, message: message)
        let signatureValid = MLDSA44.verify(
            publicKey: dsaKeys.publicKey,
            message: message,
            signature: signature
        )
        print("ML-DSA-44 verify:", signatureValid)

        let kemKeys = try MLKEM768.keypair()
        var kemSecret = kemKeys.secretKey
        defer { zeroize(&kemSecret) }

        let encapsulation = try MLKEM768.encapsulate(publicKey: kemKeys.publicKey)
        var senderSecret = encapsulation.sharedSecret
        var receiverSecret = try MLKEM768.decapsulate(
            secretKey: kemSecret,
            ciphertext: encapsulation.ciphertext
        )
        defer { zeroize(&senderSecret); zeroize(&receiverSecret) }

        print("ML-KEM-768 shared secret equal:", senderSecret == receiverSecret)
    } catch {
        print("PQC error:", error)
    }
}
