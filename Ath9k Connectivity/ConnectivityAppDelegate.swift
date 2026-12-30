import AppKit
import Foundation
import Sparkle
import SwiftUI

@MainActor
final class ConnectivityAppDelegate: NSObject, NSApplicationDelegate, NSPopoverDelegate {
    let model = NetworkModel()
    private var item: NSStatusItem?
    private let popover = NSPopover()
    private var preferencesWindow: NSWindow?
    private lazy var updaterController: SPUStandardUpdaterController? = {
        let bundle = Bundle.main
        guard let feed = bundle.object(forInfoDictionaryKey: "SUFeedURL") as? String,
              let url = URL(string: feed), url.scheme == "https", url.host != nil,
              let publicKey = bundle.object(forInfoDictionaryKey: "SUPublicEDKey") as? String,
              Data(base64Encoded: publicKey)?.count == 32 else { return nil }
        return SPUStandardUpdaterController(startingUpdater: true, updaterDelegate: nil, userDriverDelegate: nil)
    }()

    func applicationDidFinishLaunching(_ notification: Notification) {
        _ = updaterController
        installMainMenu()
        let item = NSStatusBar.system.statusItem(withLength: NSStatusItem.variableLength)
        self.item = item
        if let button = item.button {
            button.target = self
            button.action = #selector(togglePopover(_:))
            button.title = "9K"
            button.font = .systemFont(ofSize: 10, weight: .semibold)
            button.imagePosition = .imageLeading
            button.setAccessibilityLabel("Ath9k Connectivity")
        }
        updateIcon(false)

        popover.behavior = .transient
        popover.delegate = self
        model.onLinkChange = { [weak self] connected in self?.updateIcon(connected) }
        model.start()
        showPopover()
    }

    func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows flag: Bool) -> Bool {
        if preferencesWindow?.isVisible == true {
            preferencesWindow?.makeKeyAndOrderFront(nil)
        } else {
            showPopover()
        }
        return false
    }

    private func updateIcon(_ connected: Bool) {
        guard let button = item?.button else { return }
        let state = connected ? localized("Connected") : localized("No connection")
        let glyph = NSImage(systemSymbolName: connected ? "wifi" : "wifi.slash", accessibilityDescription: state)
        let image = glyph?.withSymbolConfiguration(.init(pointSize: 12, weight: .medium))
        image?.isTemplate = true
        button.image = image
        button.toolTip = "Ath9k Connectivity · " + state
        button.setAccessibilityValue(state)
    }

    @objc private func togglePopover(_ sender: Any?) {
        if popover.isShown {
            popover.performClose(sender)
        } else {
            showPopover()
        }
    }

    private func showPopover() {
        guard !popover.isShown, let button = item?.button else { return }
        let content = ContentView(model: model, openSettings: { [weak self] tab in self?.showSettings(tab) },
                                  checkForUpdates: { [weak self] in self?.checkForUpdates(nil) })
        popover.contentViewController = NSHostingController(rootView: content)
        popover.contentSize = ContentView.panelSize
        activate()
        popover.show(relativeTo: button.bounds, of: button, preferredEdge: .minY)
        model.poll()
    }

    func popoverDidClose(_ notification: Notification) {
        // Closing the panel disposes of any unsent password and manual form.
        if !popover.isShown { popover.contentViewController = nil }
    }

    private func showSettings(_ tab: NetworkSettingsTab) {
        model.settingsTab = tab
        if preferencesWindow == nil {
            let settings = NetworkSettingsView(model: model)
            let window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 480, height: 440),
                                  styleMask: [.titled, .closable, .resizable],
                                  backing: .buffered, defer: false)
            window.contentViewController = NSHostingController(rootView: settings)
            window.setContentSize(NSSize(width: 480, height: 440))
            window.contentMinSize = NSSize(width: 440, height: 360)
            window.title = localized("Ath9k Settings")
            window.tabbingMode = .disallowed
            window.isReleasedWhenClosed = false
            window.center()
            preferencesWindow = window
        }

        popover.performClose(nil)
        activate()
        preferencesWindow?.makeKeyAndOrderFront(nil)
    }

    @objc private func openPreferences(_ sender: Any?) {
        showSettings(.general)
    }

    @objc private func checkForUpdates(_ sender: Any?) {
        popover.performClose(sender)
        activate()
        if let updaterController {
            updaterController.checkForUpdates(sender)
        } else {
            let alert = NSAlert()
            alert.messageText = localized("Updates are unavailable in this build.")
            alert.informativeText = localized("Install an Ath9k Connectivity release configured for GitHub updates.")
            alert.runModal()
        }
    }

    private func activate() {
        if #available(macOS 14.0, *) {
            NSApp.activate()
        } else {
            NSApp.activate(ignoringOtherApps: true)
        }
    }

    private func installMainMenu() {
        let main = NSMenu()
        let appItem = NSMenuItem()
        main.addItem(appItem)
        let appMenu = NSMenu(title: "Ath9k Connectivity")
        appItem.submenu = appMenu
        appMenu.addItem(withTitle: localized("Ath9k Settings…"), action: #selector(openPreferences(_:)), keyEquivalent: ",").target = self
        appMenu.addItem(withTitle: localized("Check for Updates…"), action: #selector(checkForUpdates(_:)), keyEquivalent: "").target = self
        appMenu.addItem(.separator())
        appMenu.addItem(withTitle: localized("Quit Ath9k Connectivity"), action: #selector(NSApplication.terminate(_:)), keyEquivalent: "q").target = NSApp

        let editItem = NSMenuItem()
        main.addItem(editItem)
        let edit = NSMenu(title: localized("Edit"))
        editItem.submenu = edit
        edit.addItem(withTitle: localized("Cut"), action: #selector(NSText.cut(_:)), keyEquivalent: "x")
        edit.addItem(withTitle: localized("Copy"), action: #selector(NSText.copy(_:)), keyEquivalent: "c")
        edit.addItem(withTitle: localized("Paste"), action: #selector(NSText.paste(_:)), keyEquivalent: "v")
        edit.addItem(withTitle: localized("Select All"), action: #selector(NSText.selectAll(_:)), keyEquivalent: "a")
        NSApp.mainMenu = main
    }

    func applicationWillTerminate(_ notification: Notification) {
        model.stop()
    }
}
