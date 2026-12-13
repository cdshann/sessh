# SEssh

A macOS Secure Enclave SSH agent (`SSH_AUTH_SOCK`) that restricts cryptographic operations strictly to the Apple platform `/usr/bin/ssh` binary.

## Architecture

- **`Packages/SesshKit`** — Local Swift Package containing:
  - **`SesshCore`** — RFC 4251 binary codec, P-384 ANSI X9.63 ↔ OpenSSH (`ecdsa-sha2-nistp384`) key formatting, ASN.1 DER ↔ OpenSSH ECDSA signature conversion, read/sign-only SSH agent framing, `session-bind@openssh.com` parsing, and `SSH_MSG_USERAUTH_REQUEST` inspection.
  - **`SesshSecurity`** — `PlatformSSHPeerVerifier` (`LOCAL_PEERTOKEN` `audit_token_t` + `SecCodeCopyGuestWithAttributes` + `SecCodeCheckValidity` against `identifier "com.apple.ssh" and anchor apple` + `CS_VALID` / `CS_PLATFORM_BINARY` / `!CS_DEBUGGED`), `SSHIdentityProvider` protocol, and `LocalSecureEnclaveProvider` (ECDSA P-384 in Secure Enclave + Data Protection Keychain).
  - **`SesshAgent`** — `AF_UNIX` socket server enforcing per-binary permissions (`com.apple.ssh` may list, session-bind, and sign; `com.apple.ssh-add` is list-only when enabled; all other processes are rejected on `accept()`).
- **`SesshApp` / `Sessh.xcodeproj`** — Lightweight `LSUIElement` SwiftUI menu bar app wrapping `SesshKit`, with Data Protection Keychain entitlements (`SesshApp/Sessh.entitlements`).

## Getting Started

1. Open `Sessh.xcodeproj` in Xcode.
2. Select the **SEssh** target → **Signing & Capabilities**:
   - Choose your **Team** (with your `Apple Development` certificate).
   - Set a unique **Bundle Identifier** (e.g., `com.<yourdomain>.sessh`).
3. Build and run (`⌘R`), or install standalone to `/Applications/SEssh.app` via `./scripts/install.sh`. A key icon appears in the macOS menu bar.
4. Click the menu bar icon → **Generate Secure Enclave Key** (defaults to Touch ID / password on every sign).
5. Click **Copy Public Key** and add it to `~/.ssh/authorized_keys` on your target host (or GitHub/bastion).
6. Click **Copy ~/.ssh/config** and add it to `~/.ssh/config`:
   ```sshconfig
   Host *
       IdentityAgent "/Users/<you>/Library/Application Support/sessh/agent.sock"
   ```

## Verifying Behavior

- **List keys (allowed by default):**
  ```bash
  SSH_AUTH_SOCK="$HOME/Library/Application Support/sessh/agent.sock" /usr/bin/ssh-add -L
  ```
- **Test non-signing enforcement on `ssh-add` (denied):**
  ```bash
  SSH_AUTH_SOCK="$HOME/Library/Application Support/sessh/agent.sock" /usr/bin/ssh-add -T <(SSH_AUTH_SOCK="$HOME/Library/Application Support/sessh/agent.sock" /usr/bin/ssh-add -L)
  ```
- **Authenticate with platform SSH (allowed, prompts Touch ID if configured):**
  ```bash
  /usr/bin/ssh -v user@host
  ```
- **Test unauthorized peer rejection (immediately closed & logged in Recent Activity):**
  ```bash
  nc -U "$HOME/Library/Application Support/sessh/agent.sock"
  ```

## Running Tests

```bash
swift test --package-path Packages/SesshKit
```
