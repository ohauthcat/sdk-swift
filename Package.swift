// swift-tools-version:5.9
import PackageDescription

let package = Package(
    name: "OhAuthCat",
    platforms: [.iOS(.v15), .macOS(.v12)],
    products: [
        .library(name: "OhAuthCat", targets: ["OhAuthCat"])
    ],
    targets: [
        .target(name: "OhAuthCat", path: "Sources/OhAuthCat"),
        .testTarget(name: "OhAuthCatTests", dependencies: ["OhAuthCat"], path: "Tests/OhAuthCatTests"),
        // Skipped unless OHAUTHCAT_LAB names a running test lab.
        .testTarget(name: "OhAuthCatLiveTests", dependencies: ["OhAuthCat"], path: "Tests/OhAuthCatLiveTests"),
    ]
)
