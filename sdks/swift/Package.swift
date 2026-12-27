// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "PQAuth",
    platforms: [.iOS(.v15), .macOS(.v12)],
    products: [.library(name: "PQAuth", targets: ["PQAuth"])],
    targets: [.target(name: "PQAuth"), .testTarget(name: "PQAuthTests", dependencies: ["PQAuth"])]
)
