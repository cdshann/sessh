// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "SesshKit",
    platforms: [
        .macOS(.v14)
    ],
    products: [
        .library(name: "SesshCore", targets: ["SesshCore"]),
        .library(name: "SesshSecurity", targets: ["SesshSecurity"]),
        .library(name: "SesshAgent", targets: ["SesshAgent"]),
    ],
    targets: [
        .target(
            name: "SesshCore"
        ),
        .target(
            name: "SesshSecurity",
            dependencies: ["SesshCore"],
            linkerSettings: [
                .linkedLibrary("bsm")
            ]
        ),
        .target(
            name: "SesshAgent",
            dependencies: ["SesshCore", "SesshSecurity"]
        ),
        .testTarget(
            name: "SesshCoreTests",
            dependencies: ["SesshCore"]
        ),
        .testTarget(
            name: "SesshAgentTests",
            dependencies: ["SesshCore", "SesshSecurity", "SesshAgent"]
        ),
    ]
)
