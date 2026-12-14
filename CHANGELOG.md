# Changelog

All notable changes to Harpoon are listed here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added
- `SECURITY.md`, `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, issue and pull request templates.
- `.editorconfig` and `.gitattributes` (LF everywhere, CRLF for `.bat`).

### Fixed
- README: local OOB listener defaults are UDP 8853 / TCP 8888, not 53 / 8080.
- README: the proxy listener port is configurable, the interface is not (always `127.0.0.1`).
- README: Token Analyzer description now matches what it computes.
- README and Scope tab: scope rules accept IPv6 addresses and IPv6 CIDRs, not only IPv4.
- Security review: SR-12 notes the later `setup-java` bump.

## [0.1.0] - 2026-11-28

### Added
- First public version: intercepting proxy (HTTP/1.1, HTTP/2, WebSocket), history, Requester,
  Fuzzer, Token Analyzer, Decoder, Diff, Scope and Scope Guard, rewrite and map rules, site map,
  crawler, passive and active scanner with `.hcheck.json` custom checks, extensions, OOB
  (local and remote collector), session macros, access-control matrix, JWT, GraphQL, OpenAPI,
  HAR, SARIF and DefectDojo export, reports, headless plan runner and AI assistant.

[Unreleased]: https://github.com/yasinkaratoprak/harpoon/compare/6d5d01e...HEAD
