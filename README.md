# iMPQC

An iOS framework that wraps [liboqs](https://github.com/open-quantum-safe/liboqs)
to provide post-quantum cryptography primitives in Swift.

## Algorithms
- ML-KEM-768 (FIPS 203) key encapsulation
- ML-DSA-44 (FIPS 204) digital signatures

Both are exposed through a small C bridge (`OQSBridge`) and ergonomic Swift
wrappers (`MLKEM768`, `MLDSA44`).

## Layout
- `iMPQC/` — framework sources: `OQSBridge.h/.c` (C bridge), `iMPQC.swift`
  (Swift wrappers), `iMPQC.h` (umbrella header).
- `iMPQCTests/` — XCTest suite.
- `Frameworks/liboqs.xcframework` — prebuilt static liboqs (device + simulator).
- `Vendors/oqs-headers` — liboqs headers for reference.

## Build and test
Open `iMPQC.xcodeproj` in Xcode and run the `iMPQC` scheme, or from the
command line:

```bash
xcodebuild test -project iMPQC.xcodeproj -scheme iMPQC \
  -destination 'platform=iOS Simulator,name=iPhone 16'
```

## Usage
```swift
let keys = try MLKEM768.keypair()
let encapsulation = try MLKEM768.encapsulate(publicKey: keys.publicKey)
let shared = try MLKEM768.decapsulate(secretKey: keys.secretKey,
                                      ciphertext: encapsulation.ciphertext)

let signingKeys = try MLDSA44.keypair()
let signature = try MLDSA44.sign(secretKey: signingKeys.secretKey,
                                 message: Data("hello pqc".utf8))
let ok = MLDSA44.verify(publicKey: signingKeys.publicKey,
                        message: Data("hello pqc".utf8),
                        signature: signature)
```

## Note
Secret keys and shared secrets are sensitive. Store them in the Keychain and
derive session keys with HKDF; the wrappers zeroize transient secrets after use.
