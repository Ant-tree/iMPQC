//
//  iMPQCTests.swift
//  iMPQCTests
//
//  Created by hyunseok on 9/5/25.
//

import XCTest
@testable import iMPQC

final class iMPQCTests: XCTestCase {

    func testMLKEM768RoundTripProducesEqualSecret() throws {
        let keys = try MLKEM768.keypair()
        let encapsulation = try MLKEM768.encapsulate(publicKey: keys.publicKey)
        let recovered = try MLKEM768.decapsulate(
            secretKey: keys.secretKey,
            ciphertext: encapsulation.ciphertext
        )
        XCTAssertEqual(encapsulation.sharedSecret, recovered)
        XCTAssertEqual(recovered.count, MLKEM768.sharedSecretLength)
    }

    func testMLDSA44SignAndVerifySucceeds() throws {
        let message = Data("hello pqc".utf8)
        let keys = try MLDSA44.keypair()
        let signature = try MLDSA44.sign(secretKey: keys.secretKey, message: message)
        XCTAssertTrue(
            MLDSA44.verify(publicKey: keys.publicKey, message: message, signature: signature)
        )
    }

    func testMLDSA44RejectsTamperedMessage() throws {
        let keys = try MLDSA44.keypair()
        let signature = try MLDSA44.sign(secretKey: keys.secretKey, message: Data("hello pqc".utf8))
        XCTAssertFalse(
            MLDSA44.verify(
                publicKey: keys.publicKey,
                message: Data("goodbye pqc".utf8),
                signature: signature
            )
        )
    }

    func testMLDSA44HandlesEmptyMessage() throws {
        let keys = try MLDSA44.keypair()
        let signature = try MLDSA44.sign(secretKey: keys.secretKey, message: Data())
        XCTAssertTrue(
            MLDSA44.verify(publicKey: keys.publicKey, message: Data(), signature: signature)
        )
    }
}
