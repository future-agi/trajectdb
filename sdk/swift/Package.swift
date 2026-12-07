// swift-tools-version: 6.0
// TrajectDB Edge SwiftPM Package Manifest (v1.10.0 — iOS 15+ / macOS 13+ / visionOS 1+).
//
// Build the XCFramework first via:
//   ./scripts/build_edge_targets.sh --xcframework
// which stages `sdk/swift/TrajectEdgeFFI.xcframework` containing staticlib `libtrajectdb.a`
// + `trajectdb_edge.h` + `module.modulemap` for arm64 iOS, iOS Simulator, macOS, and visionOS.

import PackageDescription

let package = Package(
    name: "TrajectEdge",
    platforms: [
        .iOS(.v15),
        .macOS(.v13),
        .visionOS(.v1),
    ],
    products: [
        .library(
            name: "TrajectEdge",
            targets: ["TrajectEdge"]
        ),
    ],
    targets: [
        .binaryTarget(
            name: "TrajectEdgeFFI",
            path: "TrajectEdgeFFI.xcframework"
        ),
        .target(
            name: "TrajectEdge",
            dependencies: ["TrajectEdgeFFI"],
            path: ".",
            exclude: [
                "Package.swift",
                "TrajectEdgeFFI.xcframework",
            ],
            sources: [
                "TrajectEdge.swift",
            ],
            swiftSettings: [
                .swiftLanguageMode(.v6),
            ]
        ),
    ],
    swiftLanguageModes: [.v6]
)
