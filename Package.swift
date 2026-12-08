// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "iMPQC",
    platforms: [
        .iOS(.v15)
    ],
    products: [
        .library(
            name: "iMPQC",
            targets: ["iMPQC"]
        )
    ],
    targets: [
        .binaryTarget(
            name: "liboqs",
            path: "Frameworks/liboqs.xcframework"
        ),
        .target(
            name: "COQSBridge",
            dependencies: ["liboqs"]
        ),
        .target(
            name: "iMPQC",
            dependencies: ["COQSBridge"]
        ),
        .testTarget(
            name: "iMPQCTests",
            dependencies: ["iMPQC"]
        )
    ]
)
