// swiftc Sources/ModelFit.swift tests/local-models/FitTests.swift -o /tmp/model-fit && /tmp/model-fit
import Foundation
@main struct FitTests {
    static func main() {
        for (ram, cores, disk, expected) in [
            (8,4,30,"qwen3:0.6b"), (16,8,40,"qwen3:4b"), (32,10,40,"qwen3:14b"),
            (64,12,60,"qwen3:30b"), (64,12,6,"qwen3:0.6b"), (16,8,3,"none")
        ] {
            let fit = ModelFit(silicon:true, cores:cores, ram:ram, disk:Double(disk))
            let actual = fit.recommended(installed:[]) ?? "none"
            print(ram, cores, disk, actual)
            precondition(actual == expected)
        }
        let limited = ModelFit(silicon:true, cores:8, ram:16, disk:nil)
        precondition(limited.recommended(installed:[]) == nil)
        precondition(limited.recommended(installed:["qwen3:4b"]) == "qwen3:4b")
    }
}
