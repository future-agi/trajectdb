// swift-tools-version: 5.9
// TrajectDB Edge SwiftPM Package Manifest (iOS 15+ / macOS 13+).
//
// Build the XCFramework first via:
//   ./scripts/build_edge_targets.sh --xcframework
// which stages `sdk/swift/TrajectEdgeFFI.xcframework` containing staticlib `libtrajectdb.a`
// + `trajectdb_edge.h` + `module.modulemap` for arm64 iOS, iOS Simulator, and macOS.

import PackageDescription

let package = Package(
    name: "TrajectEdge",
    platforms: [
        .iOS(.v15),
        .macOS(.v13),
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
            ]
        ),
    ]
)
