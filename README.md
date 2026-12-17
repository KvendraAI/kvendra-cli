# kvendra

[![CI](https://github.com/KvendraAI/kvendra-cli/actions/workflows/ci.yml/badge.svg)](https://github.com/KvendraAI/kvendra-cli/actions/workflows/ci.yml)
[![E2E Smoke](https://github.com/KvendraAI/kvendra-cli/actions/workflows/e2e-smoke.yml/badge.svg)](https://github.com/KvendraAI/kvendra-cli/actions/workflows/e2e-smoke.yml)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)
[![Crates.io](https://img.shields.io/crates/v/kvendra.svg)](https://crates.io/crates/kvendra)

**The harness for advanced engineering.**

Local capability broker and credential vault for coding agents. Your agent runs git, GitHub, npm, PyPI, AWS, HTTP and shell operations through it, under a signed allowlist, and gets the result, not the token.

| Capability | What it gives you |
|---|---|
| **Capability broker** | 7 primitives (git, GitHub, npm, PyPI, AWS, HTTP, shell) plus a marked escape hatch, served to your agent as an MCP server over stdio. |
| **Signed allowlists** | Each credential profile has an allowlist signed with an HMAC sub-key. An operation outside it is refused (fail-closed). |
| **Credential vault** | Argon2id + AES-256-GCM on your machine. The agent gets the operation's result, not the token. |
| **Consent for destructive ops** | Writes, pushes and destroys in the catalog ask first, with an OS dialog on macOS. |
| **Audit log** | HMAC-chained, with verification. |
| **Local variables** | `{{lvr:key}}` values that differ per machine, resolved by the broker. |
| **Recovery** | A 12-word phrase recovers a forgotten master password (vaults created with 0.9.0 or later). |

Built in Rust. Open source under Apache-2.0. Repository: [`KvendraAI/kvendra-cli`](https://github.com/KvendraAI/kvendra-cli).

## Status: Alpha — try it and tell us what breaks

The `kvendra` CLI is in **alpha**. It works and we use it daily, but it is
early: expect rough edges, the CLI surface and on-disk formats may still change,
and we are actively hardening it. **Please try it and report what you find** —
open an [issue](https://github.com/KvendraAI/kvendra-cli/issues) for bugs and
ideas, and email **security@kvendra.ai** for anything security-sensitive (see
[SECURITY.md](SECURITY.md)). Your reports directly shape the roadmap.

We are candid about the security model rather than trusting a slogan. Before you
rely on the vault, read **[what protection you have and what does
not](docs/security/protection-levels.md)** and the
[0.6.4 security advisory](docs/security/advisory-cli-0.6.4.md). Short version:
your encrypted files are safe at rest and your AI agent never holds the
plaintext, but a process that has fully taken over your user account while the
vault is unlocked can read what you can. Raising protection past that (hardware
keys, remote broker) is on the roadmap and will be opt-in.

## Do I need the CLI?

**Optional on Pro:** without it, the skills that only use the knowledge base work
as usual. **Required on Team.** When installed, the skills run git, cloud and
package operations through it, with your credentials kept in a local vault.

## What's in the box

- `kvendra` command-line tool for workspace, KB, skills, and pipeline operations.
- MCP capability broker (stdio server) for Claude Code and other MCP clients.
- Local credential vault (Argon2id + AES-256-GCM, client-side): your agent gets the result of an operation, not the token.
- OAuth device flow plus API token authentication.
- Local-first operations with sync to the platform.

## Install

### One line (macOS and Linux)

```bash
curl -fsSL https://raw.githubusercontent.com/KvendraAI/kvendra-cli/main/install.sh | sh
kvendra --version
```

The script picks the binary for your OS and CPU from the latest GitHub Release, checks
its sha256 and installs it in `~/.local/bin` (set `KVENDRA_INSTALL_DIR` to change it, or
`KVENDRA_VERSION=v0.9.1` to pin a version). No Rust toolchain needed.

### With `cargo install`

```bash
cargo install --locked kvendra          # from crates.io
# or track the latest main:
cargo install --locked --git https://github.com/KvendraAI/kvendra-cli kvendra
kvendra --version
```

Works on **macOS, Linux, and Windows** (msvc). All structural security
features work cross-platform:

- Capability-based MCP broker (7 primitives + escape hatch)
- Local credential vault (Argon2id + AES-256-GCM)
- Allowlist YAML signed with HMAC sub-key (`kvendra/allowlist-hmac/v1`)
- Audit log HMAC-chained with verification (`kvendra/audit-hmac/v1`)
- Transport separation (CLI=TTY, MCP=approval)
- Catalog destructive ops with consent gate (modal macOS, dialog Windows/Linux)

### Pre-built binaries (GitHub Releases)

Every `v*` tag builds binaries for macOS (arm64, x86_64), Linux (x86_64, arm64; glibc,
needs `libdbus-1` for the optional keychain) and Windows (x86_64), each with a `.sha256`
and a `kvendra-<tag>-checksums.txt`. Download the unsigned binary for your platform from
the [latest release](https://github.com/KvendraAI/kvendra-cli/releases/latest):

- **macOS**: Gatekeeper may show a warning ("unidentified developer").
  Bypass with `xattr -d com.apple.quarantine kvendra` or via System
  Settings → Privacy & Security → "Open anyway".
- **Windows**: SmartScreen may show "Unknown publisher". Click "More info"
  → "Run anyway".
- **Linux**: `chmod +x kvendra && ./kvendra --version`.

### What's included (0.9.1)

- ✓ Capability-based MCP broker (7 primitives + escape hatch)
- ✓ Local credential vault (Argon2id + AES-256-GCM)
- ✓ Allowlist YAML signed with HMAC sub-key, enforced **fail-closed**
- ✓ Audit log HMAC-chained with verification
- ✓ Transport separation (CLI=TTY, MCP=approval)
- ✓ Catalog destructive ops with consent gate
- ✓ Broker capabilities manifest (`kvendra capabilities`) + break-glass bypass
- ✓ Local variables (`{{lvr:key}}`) for per-machine values, resolved by the broker
- ✓ `kvendra secret show-allowlist` to inspect a profile's signed allowlist
- ✓ Silent token refresh for `kvendra login --pro`
- ✓ Forgotten-password recovery with the 12-word phrase (`kvendra recover`) and
  password change (`kvendra passwd`) — vaults created with 0.9.0 or later only
  (see [protection levels](docs/security/protection-levels.md))
- ✓ Hundreds of tests plus an adversarial security suite, multi-OS CI (Ubuntu / macOS / Windows)

### Not yet shipped (on the roadmap)

- **Hardware-backed keys** (Secure Enclave / TPM / FIDO2), **ephemeral scoped
  credentials**, **server-assisted unlock** and a **remote broker** — the
  layered vault-hardening roadmap. All opt-in; the
  default stays software-only (`master_password_cache = "ram-only"` with a
  consent modal on each destructive op). See
  [what protects you and what does not](docs/security/protection-levels.md).
- **Signed / notarized releases, Homebrew formula** — future; today the binary
  is unsigned (Gatekeeper/SmartScreen bypass steps below).

For the full install guide and platform-specific notes, see
[`docs/install.md`](docs/install.md). For the security model and trust
narrative, see [`docs/security.md`](docs/security.md).

## Non-interactive use (CI / scripts)

The vault subcommands prompt by default but accept the master password and
related material from environment variables for unattended use. The names
below are the canonical ones honoured by the binary; older drafts of the
docs referenced `KVENDRA_UNLOCK_PASSWORD` / `KVENDRA_RECOVER_MNEMONIC` /
`KVENDRA_RECOVER_NEW_PASSWORD` — those names were never wired and are NOT
recognised. Use the table:

| Subcommand | Env var | Purpose |
|---|---|---|
| `kvendra init` | `KVENDRA_INIT_PASSWORD` | Master password for fresh vault |
| `kvendra init` | `KVENDRA_INIT_CONFIRM_CODE` | Pre-confirmation numeric code |
| `kvendra unlock` | `KVENDRA_PASSWORD` | Master password to unlock the session |
| `kvendra recover` | `KVENDRA_RECOVERY_MNEMONIC` | 12-word recovery phrase (testing/CI only) |
| `kvendra recover` | `KVENDRA_NEW_PASSWORD` | New master password (testing/CI only) |
| `kvendra passwd` | `KVENDRA_PASSWORD` + `KVENDRA_NEW_PASSWORD` | Current and new master password (testing/CI only; both are required, otherwise a real terminal is) |
| `kvendra mcp serve` | `KVENDRA_MCP_PASSWORD` | Master password for embedded unlock |
| `kvendra audit --verify` | `KVENDRA_PASSWORD` | Master password for cross-process verify |
| any subcommand | `KVENDRA_HOME` | Override `~/.kvendra/` for testing/sandboxing |

`kvendra audit --verify` also accepts `--password-stdin` (recommended for
scripts: pipe the password on stdin, no env var pollution).

The recovery phrase and the master password are secrets of the same weight:
never put the real ones in a CI environment. `kvendra recover` only works on
vaults created with Kvendra 0.9.0 or later (they carry `recovery.blob`); on an
older vault it refuses without changing anything.

## Cross-platform session model

`kvendra unlock` runs **in your own terminal** (iTerm, Terminal.app,
gnome-terminal, Windows Terminal — never inside an MCP client like Claude
Code or Cursor). It unwraps the vault key with your password (Argon2id) and writes a
session blob to `~/.kvendra/sessions/active.blob` encrypted with a
machine-bound wrap key + HMAC sidecar + TTL. Every subsequent
`kvendra mcp serve` subprocess reads the blob to install the derived
key — the master password never enters the MCP client's transcript or
the LLM's context.

```bash
# Once per working session (default TTL: 4h)
$ kvendra unlock
Enter the master password (will not echo):
Vault unlocked. Session TTL: 4h (expires 2026-05-18 18:30:00 UTC).

# Now use Claude Code / Cursor / your MCP client normally.

# When the TTL approaches, refresh it (re-authenticates with the master
# password — v0.6.4, finding A1):
$ kvendra unlock --extend

# When you're done, terminate the session (also deletes the blob):
$ kvendra lock
Session terminated. Active blob removed.

# Inspect at any time:
$ kvendra session info
```

Same pattern as `aws sso login`, `gcloud auth login`, `gh auth login`,
`op signin`. The blob is machine-bound (hostname + uid +
`kvendra_home_canonical`), so copying it to another machine fails the
load check immediately. The HMAC sidecar detects tamper, and the TTL
gates the *next* `mcp serve` start.

### Anti-captured-env defense

`kvendra unlock` refuses to run inside an MCP client subprocess. Three
layers, evaluated in order:

1. **`/dev/tty` (POSIX) / `CONIN$` (Windows)** — direct open. A captured
   subprocess has no controlling terminal, so this fails with `ENXIO`
   and the command stops before the password prompt.
2. **Triple `isatty(stdin/stdout/stderr)` + foreground process group
   match** — defence in depth.
3. **Parent ancestry walk** — flags known MCP client binaries
   (`claude`, `cursor`, `cline`, `continue`) in the error message so
   you know exactly why the command refused.

If you ever see `kvendra unlock: no controlling terminal detected.`
inside Claude Code, that's the guard doing its job. Open a real
terminal and run `kvendra unlock` there instead.

### Configuring TTL

The `[session]` block of `~/.kvendra/config.toml`:

```toml
[session]
default_ttl_seconds = 14400   # 4h (default)
max_ttl_seconds     = 86400   # 24h (default; hard cap accepted by --ttl)
renew_on_activity   = false   # absolute TTL by default (sudo-style available)
```

The hard ceiling is 7 days (`MAX_CONFIGURABLE_TTL_SECONDS`); anything
larger is rejected with a clear error.

## MCP transport — approval gate

When the broker runs under MCP transport (spawned by Claude Code, Cursor,
Cline, ...), every destructive op (write / push / destroy in the catalog)
goes through a consent gate before dispatch. The gate uses an OS-mediated
modal dialog on **macOS** (`osascript display dialog`) — no `/dev/tty`
interaction, mitigating the TTY-hijack pattern.
On **Linux / Windows** presence-gated approval is not yet available, so
interactive confirmation fails closed; run with `KVENDRA_APPROVAL_MODE=silent`
there (documented residual H3).

The default `master_password_cache = "ram-only"` keeps the master
password in process memory only after `kvendra unlock` (or the
`KVENDRA_MCP_PASSWORD` env var path used by IDE/Desktop clients today).
The consent gate is designed so that no automated path can bypass it
silently.

**Touch ID-protected MCP password storage** (every read gated by the OS
biometric prompt) requires a signed binary (Apple Developer ID) and is still
**on the roadmap**. Current releases (0.8.0) ship unsigned and use the
consent-modal path on macOS.

For the security model, see [`docs/security.md`](docs/security.md), and for
plain-language expectations read [what protects you and what does
not](docs/security/protection-levels.md) and the
[0.6.4 advisory](docs/security/advisory-cli-0.6.4.md).

## Links

- Site: [kvendra.com](https://kvendra.com)
- Org: [github.com/KvendraAI](https://github.com/KvendraAI)
- Contact: hello@kvendra.ai

## License

Apache-2.0 — see [LICENSE](./LICENSE).

Copyright 2026 Kvendra.
