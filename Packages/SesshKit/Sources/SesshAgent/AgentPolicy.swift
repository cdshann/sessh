import Foundation

/// Runtime security policy evaluated by `SSHAgentServer`.
public struct AgentPolicy: Sendable, Equatable {
    /// Allows macOS platform `/usr/bin/ssh-add` (`com.apple.ssh-add`) to list public keys (`ssh-add -L`).
    /// Cryptographic signing (`SIGN_REQUEST`) is ALWAYS restricted to `/usr/bin/ssh` (`com.apple.ssh`).
    public var allowSSHAddList: Bool

    /// Rejects forwarded sessions (`ssh -A`) signaled via OpenSSH's `session-bind@openssh.com` extension.
    public var blockAgentForwarding: Bool

    /// Requires `SIGN_REQUEST` payloads to parse as a valid RFC 4252 §7 `SSH_MSG_USERAUTH_REQUEST`
    /// matching the requested public key (prevents blind signing of arbitrary data).
    public var requireUserAuthPayload: Bool

    public init(
        allowSSHAddList: Bool = true,
        blockAgentForwarding: Bool = true,
        requireUserAuthPayload: Bool = true
    ) {
        self.allowSSHAddList = allowSSHAddList
        self.blockAgentForwarding = blockAgentForwarding
        self.requireUserAuthPayload = requireUserAuthPayload
    }
}
