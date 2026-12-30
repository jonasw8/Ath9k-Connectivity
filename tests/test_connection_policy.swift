import Foundation

@main
struct PolicyTests {
    static func main() {
        let raw = "quoted\"\\value"
        let mixed = "quoted\"#\\value"
        precondition(ConnectionPolicy.literal(mixed) == "71756f74656422235c76616c7565")
        precondition(ConnectionPolicy.psk(mixed) == nil)
        let simulated = String(repeating: "ab", count: 32)
        precondition(ConnectionPolicy.psk(mixed, derive: { simulated }) == simulated)
        precondition(ConnectionPolicy.literal(raw) == "\"" + raw + "\"")
        precondition(ConnectionPolicy.psk(raw) == ConnectionPolicy.literal(raw))
        for bad in ["injected\nfield", "tab\tfield", "a\u{0}b", "ends\r", "x\u{7f}"] {
            precondition(ConnectionPolicy.literal(bad) == nil)
        }
        let hex = String(repeating: "01bC", count: 16)
        precondition(ConnectionPolicy.psk(hex) == hex)
        precondition(ConnectionPolicy.psk(hex + "a") == nil)
        precondition(ConnectionPolicy.psk("g" + String(hex.dropFirst())) == nil)
        precondition(ConnectionPolicy.psk("1234567") == nil)
        precondition(ConnectionPolicy.psk("12345678") == "\"12345678\"")
        precondition(ConnectionPolicy.psk(String(repeating: "é", count: 32)) == nil)
        precondition(ConnectionPolicy.manualLimit(nil, legacy: true) == 40)
        precondition(ConnectionPolicy.manualLimit(20, legacy: true) == 20)
        precondition(ConnectionPolicy.manualLimit(20, legacy: false) == 20)
        precondition(ConnectionPolicy.manualLimit(16, legacy: true) == 16)
        var levels = ["requestedPowerLimitTwiceDb":20,"effectivePowerLimitTwiceDb":10,
                      "descriptorPowerLimitTwiceDb":8]
        precondition(ConnectionPolicy.powerLevels(levels)?.effective == 10)
        levels["descriptorPowerLimitTwiceDb"] = 11
        precondition(ConnectionPolicy.powerLevels(levels) == nil)
        precondition(ConnectionPolicy.powerLevels([:]) == nil)
        let ssid = Data([0, 255, 65])
        func keys(_ mode: Int, _ id: String = "") -> [CredentialKey] {
            CredentialKey.lookup(ssid: ssid, security: mode, identity: id)
        }
        precondition(keys(0).isEmpty && keys(4).isEmpty)
        precondition(keys(1)[0].service.hasSuffix(".wpa2") && keys(1)[0].account == ssid.base64EncodedString())
        for mode in [1, 3] {
            precondition(keys(mode)[0] == keys(mode, "alice")[0])
            precondition(keys(mode, "alice").last?.account == ssid.base64EncodedString() + ":\(mode):alice")
        }
        precondition(keys(4, "alice").count == 1 && keys(4, "alice") != keys(4, "bob"))
        precondition(keys(3)[0] != keys(1)[0])
        print("App connection policies passed")
    }
}
