<p align="center">
  <img src="docs/images/icon.png" width="112" height="112" alt="SEssh App Icon">
</p>

<h1 align="center">SEssh</h1>

<p align="center">
  <strong>Secure Enclave SSH agent for macOS that restricts signing strictly to Apple’s platform <code>/usr/bin/ssh</code> binary.</strong>
</p>

<p align="center">
  NIST P-384 (<code>ecdsa-sha2-nistp384</code>) · Hardware Touch ID · Kernel Audit-Token Peer Verification · Zero Dependencies
</p>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/images/menubar-dark.png">
    <source media="(prefers-color-scheme: light)" srcset="docs/images/menubar-light.png">
    <img src="docs/images/menubar-dark.png" width="420" alt="SEssh Menu Bar Popover">
  </picture>
</p>

---

## Security Model

SEssh enforces hardware-backed SSH authentication across four layers:

1. **Hardware-Isolated P-384 Key (Secure Enclave + Data Protection Keychain)**
   * Generates a **NIST P-384 (`secp384r1`)** private key inside Apple’s Secure Enclave (`kSecAttrTokenIDSecureEnclave`) — raw key material never leaves hardware.
   * Persisted in the macOS **Data Protection Keychain** (`kSecUseDataProtectionKeychain`) scoped exclusively to SEssh’s signed `keychain-access-groups` entitlement, so no other local process running as your user can access the key handle directly.
   * Hardware `SecAccessControl` enforces `ThisDeviceOnly` plus optional **Touch ID / Password** (`.userPresence`) or **Touch ID Only** (`.biometryCurrentSet`) on every signature.

2. **Kernel-Verified Platform Binary Enforcement (`LOCAL_PEERTOKEN` + `SecCode`)**
   * On every `accept()`, SEssh reads the connecting process’s kernel-attested `audit_token_t` (`SOL_LOCAL` / `LOCAL_PEERTOKEN`) — immune to PID-reuse races.
   * Verifies same-user EUID, resolves the live `SecCode` via `kSecGuestAttributeAudit`, validates against Apple’s designated requirement, and checks live dynamic status flags (`SecCodeStatus.valid`, `.platform`, and `!debugged`):
     * **`com.apple.ssh` (`/usr/bin/ssh`):** Allowed to list keys, bind sessions, and sign.
     * **`com.apple.ssh-add` (`/usr/bin/ssh-add`):** Optional read-only public-key listing (`-L` / `-l`); **`SIGN_REQUEST` is always denied** (including `ssh-add -T`).
     * **All other processes** (including Homebrew `ssh`, scripts, `nc`, or injected/debugged binaries): Rejected immediately before reading a single byte.

3. **Minimal, Read/Sign-Only Agent Protocol**
   * Supports only `REQUEST_IDENTITIES`, `SIGN_REQUEST`, and OpenSSH’s `session-bind@openssh.com` extension. All key-mutation and lock commands are rejected.
   * **Anti-Forwarding:** Inspects `session-bind@openssh.com` and blocks forwarded agent sessions (`ssh -A`) by default.

4. **Strict Payload Inspection (No Blind Signing)**
   * Parses every `SIGN_REQUEST` buffer and requires a valid `ecdsa-sha2-nistp384` `SSH_MSG_USERAUTH_REQUEST` (supporting both standard `"publickey"` and OpenSSH `"publickey-hostbound-v00@openssh.com"`), surfacing the target SSH username in the Touch ID prompt and audit log.

---

## Architecture

```text
/usr/bin/ssh (com.apple.ssh, CS_PLATFORM_BINARY)
        │  AF_UNIX (0700 dir, 0600 socket)
        ▼
┌────────────────────────────────────────────────────────┐
│                      SEssh.app                         │
│  1. PlatformSSHPeerVerifier (LOCAL_PEERTOKEN + SecCode)│
│  2. SSHAgentServer (read/sign-only + session-bind)     │
│  3. AuthRequestInspector (P-384 userauth validation)   │
│  4. SSHIdentityProvider ──► LocalSecureEnclaveProvider │
│         (future: ManagedAppIdentityProvider / MDA)     │
└───────────────────────────┬────────────────────────────┘
                            ▼
             Apple Secure Enclave (ECDSA P-384)
```

### Repository Layout

| Path | Description |
| :--- | :--- |
| `Packages/SesshKit/Sources/SesshCore` | RFC 4251 binary codec, P-384 ANSI X9.63 ↔ OpenSSH key & DER signature encoding, agent protocol framing, `SSH_MSG_USERAUTH_REQUEST` inspector |
| `Packages/SesshKit/Sources/SesshSecurity` | `PlatformSSHPeerVerifier`, `SSHIdentityProvider` protocol, and `LocalSecureEnclaveProvider` |
| `Packages/SesshKit/Sources/SesshAgent` | Async `AF_UNIX` socket server, policy evaluation, and `AuditEvent` stream |
| `Packages/SesshKit/Tests` | Swift Testing unit tests and real socket + `/usr/bin/ssh-add` integration tests |
| `SesshApp` / `Sessh.xcodeproj` | Lightweight `LSUIElement` SwiftUI menu bar app (`MenuBarExtra`) with Data Protection Keychain entitlements |
| `scripts/install.sh` | One-command Release build, `/Applications/SEssh.app` install, and LaunchServices refresh |

---

## Requirements

* Apple Silicon Mac with Secure Enclave (P-384 hardware key support).
* macOS 14+ (Xcode 16+ / Swift 6).
* An **Apple Development** (or **Developer ID Application**) signing certificate in Xcode for Data Protection Keychain entitlements.

---

## Getting Started

### 1. Configure Signing
1. Open `Sessh.xcodeproj` in Xcode.
2. Select the **SEssh** target → **Signing & Capabilities**.
3. Choose your **Team** and set your **Bundle Identifier** (e.g., `com.<yourdomain>.sessh`).

### 2. Build & Install Locally
Quit Xcode, then run the install script to build a signed Release copy into `/Applications/SEssh.app` and launch it:

```bash
./scripts/install.sh
```

*(Alternatively, press `⌘R` in Xcode for debug runs.)*

### 3. Generate a Key & Wire Up SSH
1. Click the **key icon** in the macOS menu bar → **Generate Secure Enclave Key** (defaults to **Touch ID or Password**).
2. Click **Copy Public Key** and add the `ecdsa-sha2-nistp384` line to `~/.ssh/authorized_keys` on your remote host.
3. Click **Copy ~/.ssh/config** and add it to `~/.ssh/config`:
   ```sshconfig
   Host *
       IdentityAgent "/Users/<you>/Library/Application Support/sessh/agent.sock"
   ```
4. Enable **Launch at login** in the menu bar popover so SEssh persists across reboots.

---

## Verifying Behavior

```bash
SOCK="$HOME/Library/Application Support/sessh/agent.sock"

# 1. List public keys via platform ssh-add (allowed by default, read-only)
SSH_AUTH_SOCK="$SOCK" /usr/bin/ssh-add -L

# 2. Verify ssh-add cannot request signatures (denied and logged)
SSH_AUTH_SOCK="$SOCK" /usr/bin/ssh-add -L > /tmp/sessh.pub
SSH_AUTH_SOCK="$SOCK" /usr/bin/ssh-add -T /tmp/sessh.pub

# 3. Verify non-platform processes are rejected immediately on accept()
nc -U "$SOCK"

# 4. Authenticate with macOS platform ssh (prompts Touch ID if configured)
/usr/bin/ssh -v user@host
```

### Running the Test Suite

```bash
swift test --package-path Packages/SesshKit
```

---

## Roadmap

* **ManagedApp & Managed Device Attestation (MDA):** Add `ManagedAppIdentityProvider` (`ManagedAppIdentitiesProvider` + `ManagedAppConfigurationProvider`) to consume MDM/DDM-provisioned ACME P-384 identities (`HardwareBound = true`, `Attest = true`) without changing the agent or peer-verification layers.
* **Short-Lived SSH Certificates:** Support `ecdsa-sha2-nistp384-cert-v01@openssh.com` minted via mTLS from an internal SSH CA (e.g., `step-ca`) so remote Linux hosts can cryptographically verify Secure Enclave attestation via standard `TrustedUserCAKeys`.
