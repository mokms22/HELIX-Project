# Security Policy

## Supported versions

| Version | File | Status |
|---|---|---|
| V12.1 | `HELIX_V12_1.py` | Supported |
| V12.0 | `HELIX_V12.py` | Historical, not supported |
| V11.12, V10.6 | `legacy/` | Archived, not supported |
| V5.2, V4 | `legacy/` | Detection engines, archived, not supported |

## Reporting a vulnerability

Please **do not** open a public GitHub issue for a security vulnerability.

Instead, contact the maintainer privately with:

- A short description of the issue and its impact.
- The affected file/version and, if possible, a minimal reproduction.
- Any relevant logs, but **remove personal data, bot tokens, MQTT credentials, and GPS
  coordinates** first.

If this project is published on GitHub, use the repository's private security advisory feature
("Security" → "Advisories" → "Report a vulnerability") when available.

## Scope and threat model

HELIX is a local research prototype. Its security layers are designed for:

- Detecting accidental corruption or silent tampering of inter-process packets.
- Providing an authenticated, tamper-evident local audit trail.
- Rejecting simple static-photo and replay attacks against the camera input.
- Authenticating control commands within the local process.

They are **not** designed for:

- Network-level zero-trust or remote attestation.
- Protection against an attacker with root/administrator access to the host.
- Production-grade presentation-attack detection.
- Certified ISO/SAE 21434 compliance.
- Distributed ledger or blockchain guarantees.

The per-session HMAC key is shared by all local processes and is held in memory. The AES-256-GCM
forensic key is stored in a local key file (`helix_session.key`); filesystem permissions are part
of the security boundary. Protect the host and the runtime directory accordingly.

## Secret handling

- Never commit `.env`, `config.json`, `helix_session.key`, `*.db`, `*.log`, or generated JSON
  evidence files.
- Set Telegram and MQTT credentials through environment variables.
- Earlier V12, V11, and V10 development files contained an embedded Telegram bot token. This
  release removes it from both V12 files and from the legacy archive. If you used an earlier build,
  revoke the token with BotFather and issue a new one.
- If a secret is exposed, rotate it immediately. Removing it from the current commit is not enough;
  it remains in Git history and in any copies.

## Data privacy

Runtime artifacts can contain driver images, facial measurements, behavioural profiles, and GPS
coordinates. Treat them as personal data:

- Keep the runtime directory on an encrypted volume when appropriate.
- Restrict file permissions to the operating user.
- Define a retention period and delete old sessions.
- Obtain informed consent before enabling Telegram, GPS, or long-term profiling.
