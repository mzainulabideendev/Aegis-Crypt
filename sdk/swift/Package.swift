// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "AegisCrypt",
    platforms: [.macOS(.v12), .iOS(.v15)],
    products: [.library(name: "AegisCrypt", targets: ["AegisCrypt"])],
    targets: [
        .systemLibrary(name: "CAegisCrypt", path: "Sources/CAegisCrypt"),
        .target(name: "AegisCrypt", dependencies: ["CAegisCrypt"]),
        .testTarget(name: "AegisCryptTests", dependencies: ["AegisCrypt", "CAegisCrypt"])
    ]
)
