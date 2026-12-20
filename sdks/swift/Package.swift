// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "PQII",
    platforms: [.iOS(.v15), .macOS(.v12)],
    products: [.library(name: "PQII", targets: ["PQII"])],
    targets: [.target(name: "PQII"), .testTarget(name: "PQIITests", dependencies: ["PQII"])]
)
