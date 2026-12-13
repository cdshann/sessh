import AppKit
import SesshAgent
import SesshSecurity
import SwiftUI

struct MenuBarView: View {
    @Bindable var controller: AgentController
    @State private var confirmDelete = false
    @State private var confirmRotate = false

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            headerSection
            Divider()
            keySection
            Divider()
            sshConfigSection
            Divider()
            policySection
            Divider()
            auditSection
            Divider()
            footerSection
        }
        .padding(14)
        .frame(width: 400)
    }

    // MARK: - Sections

    private var headerSection: some View {
        HStack {
            VStack(alignment: .leading, spacing: 2) {
                HStack(spacing: 6) {
                    Text("SEssh")
                        .font(.headline)
                    Circle()
                        .fill(controller.isRunning ? Color.green : Color.secondary)
                        .frame(width: 8, height: 8)
                    Text(controller.isRunning ? "Running" : "Stopped")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                Text("Secure Enclave SSH Agent (/usr/bin/ssh only)")
                    .font(.caption2)
                    .foregroundStyle(.secondary)
            }

            Spacer()

            Button(controller.isRunning ? "Stop" : "Start") {
                controller.toggleServer()
            }
            .controlSize(.small)
        }
    }

    private var keySection: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text("Secure Enclave Key")
                .font(.subheadline.weight(.semibold))

            if let error = controller.errorMessage {
                Text(error)
                    .font(.caption)
                    .foregroundStyle(.red)
                    .textSelection(.enabled)
            }

            if let toast = controller.toastMessage {
                Text(toast)
                    .font(.caption)
                    .foregroundStyle(.green)
            }

            if let identity = controller.primaryIdentity {
                VStack(alignment: .leading, spacing: 4) {
                    HStack {
                        Text(identity.publicKey.algorithm)
                            .font(.caption.monospaced())
                        Spacer()
                        Text(identity.protection.displayName)
                            .font(.caption2)
                            .padding(.horizontal, 6)
                            .padding(.vertical, 2)
                            .background(.quaternary, in: Capsule())
                    }

                    Text(identity.publicKey.sha256Fingerprint)
                        .font(.caption2.monospaced())
                        .foregroundStyle(.secondary)
                        .textSelection(.enabled)
                }
                .padding(8)
                .background(.quaternary.opacity(0.5), in: RoundedRectangle(cornerRadius: 6))

                HStack(spacing: 8) {
                    Button("Copy Public Key") {
                        controller.copyPublicKey()
                    }
                    .controlSize(.small)

                    Spacer()

                    Button("Rotate") {
                        confirmRotate = true
                    }
                    .controlSize(.small)
                    .disabled(controller.isBusy)

                    Button("Delete", role: .destructive) {
                        confirmDelete = true
                    }
                    .controlSize(.small)
                    .disabled(controller.isBusy)
                }
                .confirmationDialog("Delete Secure Enclave Key?", isPresented: $confirmDelete) {
                    Button("Delete Key", role: .destructive) {
                        Task { await controller.deleteKey() }
                    }
                } message: {
                    Text("This permanently deletes the hardware key from the Secure Enclave.")
                }
                .confirmationDialog("Rotate Secure Enclave Key?", isPresented: $confirmRotate) {
                    Button("Replace with New Key", role: .destructive) {
                        Task { await controller.generateKey() }
                    }
                } message: {
                    Text("Generates a new key using '\(controller.selectedProtection.displayName)' and deletes the current one.")
                }
            } else {
                if !controller.isSecureEnclaveAvailable {
                    Text("Secure Enclave hardware was not detected on this Mac.")
                        .font(.caption)
                        .foregroundStyle(.orange)
                }

                Picker("Protection", selection: $controller.selectedProtection) {
                    ForEach(KeyProtectionPolicy.allCases) { policy in
                        Text(policy.displayName).tag(policy)
                    }
                }
                .controlSize(.small)

                Button {
                    Task { await controller.generateKey() }
                } label: {
                    Text(controller.isBusy ? "Generating…" : "Generate Secure Enclave Key")
                        .frame(maxWidth: .infinity)
                }
                .buttonStyle(.borderedProminent)
                .controlSize(.small)
                .disabled(controller.isBusy || !controller.isSecureEnclaveAvailable)
            }
        }
    }

    private var sshConfigSection: some View {
        VStack(alignment: .leading, spacing: 6) {
            Text("SSH Socket")
                .font(.subheadline.weight(.semibold))

            Text(controller.socketPath)
                .font(.caption2.monospaced())
                .foregroundStyle(.secondary)
                .lineLimit(1)
                .truncationMode(.middle)
                .textSelection(.enabled)

            HStack(spacing: 8) {
                Button("Copy ~/.ssh/config") {
                    controller.copySSHConfigSnippet()
                }
                .controlSize(.small)

                Button("Copy export SSH_AUTH_SOCK") {
                    controller.copyExportCommand()
                }
                .controlSize(.small)
            }
        }
    }

    private var policySection: some View {
        VStack(alignment: .leading, spacing: 6) {
            Text("Policy")
                .font(.subheadline.weight(.semibold))

            Toggle("Allow /usr/bin/ssh-add -L (list only)", isOn: $controller.allowSSHAddList)
                .toggleStyle(.checkbox)
                .font(.caption)

            Toggle("Block SSH agent forwarding (ssh -A)", isOn: $controller.blockAgentForwarding)
                .toggleStyle(.checkbox)
                .font(.caption)

            Toggle("Require SSH userauth payload", isOn: $controller.requireUserAuthPayload)
                .toggleStyle(.checkbox)
                .font(.caption)

            Toggle("Launch at login", isOn: $controller.launchAtLogin)
                .toggleStyle(.checkbox)
                .font(.caption)
        }
    }

    private var auditSection: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack {
                Text("Recent Activity")
                    .font(.subheadline.weight(.semibold))
                Spacer()
                if !controller.auditEvents.isEmpty {
                    Button("Clear") {
                        controller.clearAuditLog()
                    }
                    .buttonStyle(.plain)
                    .font(.caption)
                    .foregroundStyle(.secondary)
                }
            }

            if controller.auditEvents.isEmpty {
                Text("No connections yet.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            } else {
                ScrollView {
                    LazyVStack(alignment: .leading, spacing: 6) {
                        ForEach(controller.auditEvents) { event in
                            HStack(alignment: .top, spacing: 6) {
                                Image(systemName: icon(for: event.kind))
                                    .foregroundStyle(color(for: event.kind))
                                    .font(.caption)
                                    .frame(width: 14)

                                VStack(alignment: .leading, spacing: 1) {
                                    Text(event.detail)
                                        .font(.caption2)
                                        .fixedSize(horizontal: false, vertical: true)
                                        .textSelection(.enabled)
                                    HStack(spacing: 4) {
                                        Text(event.timestamp, format: .dateTime.hour().minute().second())
                                        if let peer = event.peer {
                                            Text("• \(peer)")
                                        }
                                    }
                                    .font(.caption2)
                                    .foregroundStyle(.secondary)
                                }
                            }
                        }
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                }
                .frame(height: 150)
            }
        }
    }

    private var footerSection: some View {
        HStack {
            Text("Signing restricted to com.apple.ssh")
                .font(.caption2)
                .foregroundStyle(.secondary)
            Spacer()
            Button("Quit") {
                controller.stopServer()
                NSApplication.shared.terminate(nil)
            }
            .controlSize(.small)
        }
    }

    private func icon(for kind: AuditEvent.Kind) -> String {
        switch kind {
        case .signAllowed: return "checkmark.shield.fill"
        case .peerRejected, .signDenied: return "xmark.shield.fill"
        case .identitiesListed: return "key.fill"
        case .sessionBound: return "link"
        case .serverStarted: return "play.circle.fill"
        case .serverStopped: return "stop.circle.fill"
        }
    }

    private func color(for kind: AuditEvent.Kind) -> Color {
        switch kind {
        case .signAllowed, .serverStarted: return .green
        case .peerRejected, .signDenied: return .red
        case .identitiesListed, .sessionBound: return .blue
        case .serverStopped: return .secondary
        }
    }
}
