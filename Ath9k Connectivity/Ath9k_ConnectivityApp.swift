import AppKit

@main
@MainActor
enum Ath9k_ConnectivityApp {
    static func main() {
        let application = NSApplication.shared
        let delegate = ConnectivityAppDelegate()
        application.delegate = delegate
        application.setActivationPolicy(.accessory)
        withExtendedLifetime(delegate) {
            application.run()
        }
    }
}
