import Foundation

// Raw helper output stays in a bounded C parser and is never written to disk.
// FileHandle callbacks run outside MainActor; every parser access is locked.
final class AuthenticatorOutput: @unchecked Sendable {
    private let lock = NSLock()
    private var state = Ath9kAuthDiagnostic()

    init() { Ath9kAuthDiagnosticReset(&state) }

    func consume(_ data: Data) {
        lock.lock()
        defer { lock.unlock() }
        data.withUnsafeBytes { bytes in
            Ath9kAuthDiagnosticFeed(&state, bytes.baseAddress, bytes.count)
        }
    }

    var authenticated: Bool {
        lock.lock(); defer { lock.unlock() }
        return state.authenticated != 0 && state.cause == 0
    }

    var summary: String {
        lock.lock()
        defer { lock.unlock() }
        let detail = localized(String(cString: Ath9kAuthDiagnosticDetail(&state)))
        if (1...4).contains(state.cause) {
            return detail + " " + localized("Stage %u, IOKit %@.", state.cause, String(format: "0x%08x", state.ioStatus))
        }
        if state.cause != 0 { return detail }
        var progress = localized(String(cString: Ath9kAuthDiagnosticState(&state)))
        if state.identity == 1 { progress += " " + localized("Driver MAC verified.") }
        progress += " " + localized("Scans %u. Auth requested %u, queued %u, responses %u. Association responses %u.",
                           state.scans, state.authRequests, state.authReady, state.authResponses, state.associationResponses)
        if state.longestScanMs != 0 {
            progress += " " + localized("Longest scan took %u ms.", state.longestScanMs)
        }
        if state.longestRadioPreparationMs != 0 {
            progress += " " + localized("Longest radio preparation took %u ms.", state.longestRadioPreparationMs)
        }
        if state.longestAuthAndAssociationMs != 0 {
            progress += " " + localized("Longest authentication and association took %u ms.", state.longestAuthAndAssociationMs)
        }
        if state.saeCommitRequests != 0 || state.saeConfirmRequests != 0 {
            progress += " " + localized("SAE Commit requested %u, ACK %u, no ACK %u. Confirm requested %u, ACK %u, no ACK %u. Retries %u.",
                               state.saeCommitRequests, state.saeCommitACK, state.saeCommitNoACK,
                               state.saeConfirmRequests, state.saeConfirmACK, state.saeConfirmNoACK, state.saeRetries)
            if state.saeLastRXTransaction != 0 {
                progress += " " + localized("Last SAE response was transaction %u with status %u.",
                                   state.saeLastRXTransaction, state.saeLastRXStatus)
            }
        }
        if state.operation != 0 {
            progress += " " + localized("Last failure was operation %u, IOKit %@.", state.operation - 1,
                                          String(format: "0x%08x", state.operationStatus))
        }
        return progress
    }
}
