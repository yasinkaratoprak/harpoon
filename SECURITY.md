# Security Policy

Harpoon is a tool that sits between a browser and the web, holds a local root CA and stores captured
traffic. A bug in it can expose the person using it, so security reports are welcome and are handled
before feature work.

## Supported versions

Harpoon is pre-release. Only the latest commit on `main` (and, once releases exist, the latest
release) receives security fixes.

| Version | Supported |
| ------- | --------- |
| `main` / latest release | Yes |
| Anything older | No |

## Reporting a vulnerability

Please do **not** open a public issue for a security problem.

Report it privately through GitHub: open the repository's **Security** tab and choose
**Report a vulnerability** (GitHub private vulnerability reporting). Include:

- the Harpoon commit or version,
- your OS and JDK version,
- steps to reproduce, and what an attacker gains,
- any proof-of-concept traffic or files (remove real credentials and third-party data first).

You can expect an acknowledgement within a week. Once a fix is ready, the report is credited in
the changelog and the advisory unless you prefer to stay anonymous.

## Scope

In scope:

- the proxy, SOCKS and PAC listeners (for example anything reachable from a non-loopback address),
- the root CA and leaf certificate handling, and the storage of `ca.p12` / `ca.pass`,
- project storage, archives and backups,
- the extension loader and approval flow,
- the remote OOB collector (`OobServerMain`) and its API,
- the AI assistant's redaction and audit log.

Out of scope:

- findings that need an attacker who can already run code as your user,
- a malicious extension behaving maliciously after you approved it (extensions are not sandboxed by design; see the README),
- vulnerabilities in the targets you test with Harpoon.

## Known open items

The internal review in [`docs/security-review-2026-11-03.md`](docs/security-review-2026-11-03.md)
lists every finding and its status.
