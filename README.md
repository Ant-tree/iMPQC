# iMPQC

A Swift Package that wraps [liboqs](https://github.com/open-quantum-safe/liboqs)
to provide post-quantum cryptography primitives for iOS.

## Algorithms
- ML-KEM-768 (FIPS 203) key encapsulation
- ML-DSA-44 (FIPS 204) digital signatures

liboqs ships as a prebuilt static `binaryTarget` (`liboqs.xcframework`, device +
simulator), so consumers do not build liboqs themselves — Swift Package Manager
downloads the package, links the prebuilt library, and compiles only the thin
Swift/C glue (once, then cached).

## Install (Swift Package Manager)
In Xcode: File > Add Package Dependencies, then enter

```
https://github.com/Ant-tree/iMPQC
```

and pick a version (for example "Up to Next Major" from `1.0.0`).

Or in a `Package.swift`:

```swift
.package(url: "https://github.com/Ant-tree/iMPQC", from: "1.0.0")
```

and add `"iMPQC"` to your target's dependencies.

## Usage
```swift
import iMPQC
import Foundation

// Key encapsulation (ML-KEM-768)
let kem = try MLKEM768.keypair()
let enc = try MLKEM768.encapsulate(publicKey: kem.publicKey)
let shared = try MLKEM768.decapsulate(secretKey: kem.secretKey,
                                      ciphertext: enc.ciphertext)
// enc.sharedSecret == shared

// Signatures (ML-DSA-44)
let dsa = try MLDSA44.keypair()
let message = Data("hello pqc".utf8)
let signature = try MLDSA44.sign(secretKey: dsa.secretKey, message: message)
let ok = MLDSA44.verify(publicKey: dsa.publicKey,
                        message: message,
                        signature: signature)
```

## Layout
- `Sources/COQSBridge/` — C bridge over liboqs (`OQSBridge.c`, `include/OQSBridge.h`).
- `Sources/iMPQC/` — Swift wrappers (`MLKEM768`, `MLDSA44`).
- `Tests/iMPQCTests/` — XCTest suite.
- `Frameworks/liboqs.xcframework` — prebuilt static liboqs.

## Test
```bash
xcodebuild test -scheme iMPQC \
  -destination 'platform=iOS Simulator,name=iPhone 16'
```
(The `liboqs.xcframework` carries iOS slices only, so build for an iOS
destination; a plain `swift build` on macOS has no matching slice.)

## Note
Secret keys and shared secrets are sensitive. Store them in the Keychain and
derive session keys with HKDF; the wrappers zeroize transient secrets after use.
