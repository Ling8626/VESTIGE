# Security Policy

## Supported Versions

| Version | Supported |
| :--- | :---: |
| `2.2.x` | Yes |
| `2.1.2` | Yes |

## Reporting a Vulnerability

If you discover a security vulnerability in **VESTIGE / Synapse-Core**, please do **not** open a public GitHub issue with exploit details.

Instead, report it privately using either of these channels:
1. **GitHub Security Advisories**: Open a private advisory at `https://github.com/Ling8626/VESTIGE/security/advisories`.
2. **Email**: Contact the maintainer directly at `even2512191@gmail.com`.

Please include steps to reproduce, affected module/interface, and potential impact. You should receive an acknowledgment within 72 hours.

## Security Model & Trust Boundaries

VESTIGE (Synapse-Core `v2.1.2`) is engineered as a **local-first, single-owner cognitive memory system**:

1. **Loopback-Only Local HTTP/Explorer Services**:
   - `rest_api.py` and `explorer_api.py` strictly enforce `127.0.0.1` loopback binding (`validate_bind_host`) and refuse `0.0.0.0`, `::`, or LAN addresses.
   - Every HTTP route requires `Authorization: Bearer <token>`, validates the `Host` header against a loopback allowlist (DNS Rebinding protection), rejects wildcard `*` CORS origins, and strips/blocks client-injected privilege fields.
   - `web_explorer/` runs with zero external CDNs, zero `.innerHTML` / `.outerHTML` / `eval`, and zero `localStorage` / `sessionStorage` (session tokens remain strictly in browser memory).
2. **Credential Firewall**:
   - All write paths pass through `CredentialFirewall` to block plaintext API keys, Bearer tokens, PEM private keys, and high-risk credential patterns from entering authoritative Markdown memory nodes.
3. **Per-Record Envelope Encryption (`vault_secret`)**:
   - Secret records use per-record HKDF-SHA256 subkeys + AES-256-GCM authenticated encryption, with Master Key wrapping via macOS Keychain or offline Recovery Key.
   - Locked vaults degrade gracefully to opaque stubs; `vault_secret` plaintext is unconditionally excluded from FTS5, `sqlite-vec` vectors, HTTP REST/Explorer routes, and MCP tools.
4. **Honest Same-Process SDK Boundary**:
   - `MemoryOS` (Python Native SDK) authenticates via server-side `CallerRegistry` and issues module-private `VerifiedCaller` capability objects. Because it runs in the same Python process as the caller, it provides cooperative governance and ACL parity rather than OS-level memory isolation against arbitrary untrusted code executing in the same interpreter.
   - For untrusted or third-party agent hosts, prefer process-isolated **MCP** (`synapse-mcp --caller-profile <profile>`) or loopback **REST** with least-privilege caller profiles.

## Operator Security Responsibilities

- **Never expose local ports to LAN or the public internet**: Do not reverse-proxy `127.0.0.1:8765` / `8766` onto public interfaces without your own TLS + network authentication layer.
- **Never commit real vault credentials**: Keep `vault.yaml` (`chmod 600`), `vault_keys.json`, Bearer tokens, and Recovery Keys strictly outside Git repositories.
- **Keep code and vault physically separated**: Never nest your Memory-Vault inside the code repository (`VaultPathGuard.assert_code_vault_separated`).
- **Keep `vault.yaml` hash-only**: Store only 64-hex SHA-256 hashes (`token_sha256`), never plaintext tokens.
