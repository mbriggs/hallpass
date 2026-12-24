// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "Hallpass",
    platforms: [.macOS(.v14)],
    targets: [
        .target(name: "HallpassCore"),
        .executableTarget(name: "Hallpass", dependencies: ["HallpassCore"], path: "Sources/HallpassApp"),
        .testTarget(name: "HallpassCoreTests", dependencies: ["HallpassCore"]),
    ]
)
