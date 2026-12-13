import AppKit
import Foundation
import Observation
import ServiceManagement
import SesshAgent
import SesshCore
import SesshSecurity

@MainActor
@Observable
final class AgentController {
    private static let allowSSHAddKey = "sessh.policy.allowSSHAddList"
    private static let blockForwardingKey = "sessh.policy.blockAgentForwarding"
    private static let requireUserAuthKey = "sessh.policy.requireUserAuthPayload"
    private static let maxAuditEntries = 50

    private let keyProvider = LocalSecureEnclaveProvider()
    private var server: SSHAgentServer?

    private(set) var identities: [SSHIdentityDescriptor] = []
    private(set) var isRunning = false
    private(set) var isBusy = false
    private(set) var auditEvents: [AuditEvent] = []
    private(set) var errorMessage: String?
    private(set) var toastMessage: String?

    var selectedProtection: KeyProtectionPolicy = .userPresence

    var allowSSHAddList: Bool {
        didSet {
            UserDefaults.standard.set(allowSSHAddList, forKey: Self.allowSSHAddKey)
            syncPolicy()
        }
    }

    var blockAgentForwarding: Bool {
        didSet {
            UserDefaults.standard.set(blockAgentForwarding, forKey: Self.blockForwardingKey)
            syncPolicy()
        }
    }

    var requireUserAuthPayload: Bool {
        didSet {
            UserDefaults.standard.set(requireUserAuthPayload, forKey: Self.requireUserAuthKey)
            syncPolicy()
        }
    }

    var launchAtLogin: Bool {
        get { SMAppService.mainApp.status == .enabled }
        set {
            do {
                if newValue {
                    try SMAppService.mainApp.register()
                } else {
                    try SMAppService.mainApp.unregister()
                }
            } catch {
                errorMessage = "Login item update failed: \(error.localizedDescription)"
            }
        }
    }

    var socketPath: String {
        SSHAgentServer.defaultSocketURL().path
    }

    var primaryIdentity: SSHIdentityDescriptor? {
        identities.first
    }

    var menuBarIconName: String {
        if isRunning && primaryIdentity != nil {
            return "key.fill"
        }
        if isRunning {
            return "key"
        }
        return "key.slash"
    }

    var isSecureEnclaveAvailable: Bool {
        LocalSecureEnclaveProvider.isHardwareAvailable
    }

    init() {
        let defaults = UserDefaults.standard
        self.allowSSHAddList = defaults.object(forKey: Self.allowSSHAddKey) as? Bool ?? true
        self.blockAgentForwarding = defaults.object(forKey: Self.blockForwardingKey) as? Bool ?? true
        self.requireUserAuthPayload = defaults.object(forKey: Self.requireUserAuthKey) as? Bool ?? true

        let agent = SSHAgentServer(
            socketURL: SSHAgentServer.defaultSocketURL(),
            identityProvider: keyProvider,
            peerVerifier: PlatformSSHPeerVerifier(allowSSHAddList: true),
            policy: currentPolicy(),
            onAuditEvent: { [weak self] event in
                Task { @MainActor [weak self] in
                    self?.recordAudit(event)
                }
            }
        )
        self.server = agent

        startServer()
        Task { await refreshIdentities() }
    }

    func toggleServer() {
        if isRunning {
            stopServer()
        } else {
            startServer()
        }
    }

    func startServer() {
        guard let server, !server.isRunning else { return }
        errorMessage = nil
        do {
            try server.start()
            isRunning = server.isRunning
        } catch {
            errorMessage = error.localizedDescription
            isRunning = false
        }
    }

    func stopServer() {
        server?.stop()
        isRunning = false
    }

    func refreshIdentities() async {
        do {
            identities = try await keyProvider.listIdentities()
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    func generateKey() async {
        isBusy = true
        errorMessage = nil
        defer { isBusy = false }

        do {
            let created = try await keyProvider.generateKey(protection: selectedProtection)
            identities = [created]
            showToast("Generated new Secure Enclave key")
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    func deleteKey() async {
        isBusy = true
        errorMessage = nil
        defer { isBusy = false }

        do {
            try await keyProvider.deleteKeys()
            identities = []
            showToast("Deleted Secure Enclave key")
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    func copyPublicKey() {
        guard let line = primaryIdentity?.publicKey.authorizedKeysLine else { return }
        copyToPasteboard(line, confirmation: "Copied OpenSSH public key")
    }

    func copySSHConfigSnippet() {
        let snippet = """
        Host *
            IdentityAgent "\(socketPath)"
        """
        copyToPasteboard(snippet, confirmation: "Copied ~/.ssh/config snippet")
    }

    func copyExportCommand() {
        copyToPasteboard("export SSH_AUTH_SOCK=\"\(socketPath)\"", confirmation: "Copied export command")
    }

    func clearAuditLog() {
        auditEvents.removeAll()
    }

    // MARK: - Private

    private func currentPolicy() -> AgentPolicy {
        AgentPolicy(
            allowSSHAddList: allowSSHAddList,
            blockAgentForwarding: blockAgentForwarding,
            requireUserAuthPayload: requireUserAuthPayload
        )
    }

    private func syncPolicy() {
        server?.policy = currentPolicy()
    }

    private func recordAudit(_ event: AuditEvent) {
        auditEvents.insert(event, at: 0)
        if auditEvents.count > Self.maxAuditEntries {
            auditEvents.removeLast(auditEvents.count - Self.maxAuditEntries)
        }
    }

    private func copyToPasteboard(_ text: String, confirmation: String) {
        let pb = NSPasteboard.general
        pb.clearContents()
        pb.setString(text, forType: .string)
        showToast(confirmation)
    }

    private func showToast(_ message: String) {
        toastMessage = message
        Task { [weak self] in
            try? await Task.sleep(for: .seconds(2.5))
            if self?.toastMessage == message {
                self?.toastMessage = nil
            }
        }
    }
}
