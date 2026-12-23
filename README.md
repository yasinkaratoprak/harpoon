# Harpoon

[![Build and Test](https://github.com/yasinkaratoprak/harpoon/actions/workflows/build.yml/badge.svg)](https://github.com/yasinkaratoprak/harpoon/actions/workflows/build.yml)
[![Security](https://github.com/yasinkaratoprak/harpoon/actions/workflows/security.yml/badge.svg)](https://github.com/yasinkaratoprak/harpoon/actions/workflows/security.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
![Java 25](https://img.shields.io/badge/Java-25-orange.svg)

A local-first, single-user web pentesting proxy written in **Java 25**, **JavaFX 27**, and **Netty 4.2**, designed for authorized security assessments and manual penetration testing.

Harpoon intercepts, decrypts, logs, modifies, replays, and fuzzes HTTP/1.1, HTTP/2, and WebSocket traffic between your browser or HTTP client and the target server using its own locally generated Certificate Authority (CA). It organizes 37 top-level tools into five color-coded functional categories (plus on-demand Mutation Matrix and WebSocket Replay workspaces), backed by SQLite, asynchronous workers, and byte-exact protocol decoders.

> [!IMPORTANT]
> **Project status: early development (v0.1.0, pre-release).** There are no published releases or prebuilt installers yet; build from source as described below. Interfaces, file formats and project-folder layouts may still change without migration. Features are covered by automated tests, but most have not yet been used on real engagements; expect rough edges and please report issues.

> [!WARNING]
> **Authorized use only.** Harpoon intercepts traffic and can send large numbers of crafted requests. Use it only against systems you own or have explicit written permission to test. You are responsible for complying with applicable laws and the rules of engagement of your assessment.

> [!NOTE]
> For internal pipeline sequence diagrams, threading guarantees, storage schemas, extension APIs, and developer guides, see the [Architecture Documentation](docs/ARCHITECTURE.md).

---

## Requirements

- **JDK 25** (for example Eclipse Temurin 25). Gradle itself is provided by the included wrapper (`./gradlew`); no separate Gradle installation is needed. JavaFX is downloaded as a Gradle dependency.
- macOS, Linux or Windows. CI builds and tests on Linux, macOS and Windows (JDK 25).
- Optional: a Chromium-family browser for the Browser (CDP) tools, and Firefox's `certutil` for automatic CA import into a disposable Firefox profile.

```bash
git clone https://github.com/yasinkaratoprak/harpoon.git
cd harpoon
./gradlew run
```

If your default `java` is older than 25, point Gradle at a JDK 25 installation, e.g. `JAVA_HOME=/path/to/jdk-25 ./gradlew run`.

---

## Quick Start & Running Harpoon

```bash
./gradlew run           # Desktop UI application
./gradlew core          # Headless proxy only (listens on 127.0.0.1:18080 by default)
./gradlew test          # Unit and core protocol test suite
./gradlew uiTest        # Headless JavaFX UI smoke tests (runs in CI without a display server)
./gradlew perfTest      # Performance benchmark and UI stall tests (results in build/reports/perf.txt)
./gradlew streamingTest # 1 GiB streaming transfer test with strict heap limits and leak detection
```

- **`./gradlew run`**: Opens the project picker dialog to create or open a project folder (or launch a temporary in-memory session), initializes background services, binds the proxy listener, and displays the main desktop interface.
- **`./gradlew core`**: Executes the proxy engine in headless mode without loading JavaFX (ideal for scripting, headless integration testing, or background pipelines). Pass an optional port argument (e.g. `./gradlew core --args="8888"`).
- **Default Listener**: The desktop proxy binds to `127.0.0.1:8080` by default. The port can be changed under **Config → Settings**.
- **Testing a phone, tablet or VM**: In **Settings → Proxy listener**, choose *All network interfaces (0.0.0.0)* and press Apply. Harpoon asks you to confirm, then accepts connections only from the listed client addresses (by default private networks: `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `fc00::/7`, `fe80::/10`; loopback is always allowed). Other clients are disconnected before anything is read. A warning bar stays at the top of the window while the proxy is reachable from the network, and Harpoon goes back to loopback on the next start. Install the exported CA on the device to see its HTTPS traffic; the PAC file names the address the device connected to. Export the root CA certificate from **Settings** or the **Setup Wizard** to configure browser and system trust.

---

## Packaging Native Installers

Pushing a version tag (`vX.Y.Z`) runs the [release workflow](.github/workflows/release.yml), which builds the fat jar, a `.deb`, `.dmg` and `.msi`, an SBOM and a `SHA256SUMS.txt`, and attaches them to a draft GitHub release. You can also build an installer locally for your own platform with the JDK's bundled `jpackage` utility (via Shadow Jar). Installers are unsigned, so macOS Gatekeeper and Windows SmartScreen will warn when you open them:

```bash
./gradlew jpackage
```

Installers are generated under `build/jpackage/`:
- **Linux**: Produces a `.deb` package (installs to `/opt/harpoon`, bundles a dedicated runtime, registers a `.desktop` menu launcher under Network).
- **macOS**: Produces a `.dmg` disk image (`Harpoon-<version>.dmg`).
- **Windows**: Produces a `.msi` Windows installer package with Start-menu and desktop shortcuts (needs the [WiX Toolset](https://wixtoolset.org/) on `PATH`).

---

## Where Data Lives

Harpoon operates strictly local-first. Data is partitioned across two directory scopes:

### 1. Global Directory (`~/.harpoon/`)
Shared across all projects on your local workstation (POSIX directory permissions `0700`, secret files `0600`):
- `ca.p12` & `ca.pass` — Root Certificate Authority PKCS#12 keystore and generated password (`CertAuthority`).
- `upstream-proxy.pass` — Upstream HTTP/SOCKS5 proxy authentication credentials (`UpstreamProxySecretStore`).
- `oob-api-key.pass` — Remote OOB VPS collector Bearer API token (`OobApiKeyStore`).
- `tls-secrets/` — Passwords for per-host TLS PKCS#12 client keystores, keyed by project path and host.
- `logs/` — Rotating diagnostics and error logs with automated secret redaction (`DiagnosticsLogger`).

### 2. Project Directory (`<project folder>/`)
Selected per assessment in the startup project picker:
- `history.db` — SQLite request and response transaction history in WAL mode (`HistoryStore`).
- `bodies/` — Spooled large message bodies exceeding the threshold (default 1 MiB) with chunk metadata (`BodyStore`).
- `scope.txt` — Target scope definitions (domains, `*.wildcards`, IPv4/IPv6 addresses, CIDRs, exclusions) (`Scope`).
- `rewrite.txt` — Rewrite Rules regex and literal substitution rules (`RewriteRules`).
- `session.txt` — Macro request sequences and session handling rules (`SessionRules`).
- `annotations.txt` — Color-coded highlights and audit notes attached to transaction IDs (`Annotations`).
- `notebook.txt` — Notebook entries for bookmarked requests (`Notebook`).
- `savedfilters.txt` — Named, persistent History filter presets (`SavedFilters`).
- `hosts.txt` — Per-project static DNS hostname-to-IP overrides.
- `maprules.json` — Map Local, Map Remote, and Mock Response rules (`MapRules`).
- `cookies.json` — Observed and edited Cookie Jar state (`CookieJar`).
- `tls-profiles.json` — Per-host TLS parameters (versions, ALPN, SNI, client certs, validation) (`TlsProfiles`).
- `ws-sessions.json` — Saved WebSocket replay sessions and frame sequences (`WebSocketReplayWorkspace`).
- `checklist.json` — Project progress for the OWASP Web Security Testing Guide (`WstgChecklist`).
- `requester.db` — Saved Requester request collections and execution records (`RequesterCollections`).
- `environments.json` — Named environments and variable dictionaries (`EnvironmentStore`).
- `scans.db` — Active scan job queue and profile states.
- `findings.db` — Issue findings repository with lifecycle tracking and evidence.
- `checks/` — User-provided declarative checks (`*.hcheck.json`); see **Custom Checks** below.
- `audit.db` — Append-only audit of scope guard decisions (host and port only). A row names the History entry a tool request started from (`entry_id`) or the proxied flow (`flow_id`, matched to its entry in `flow_entry`); SQLite triggers refuse UPDATE and DELETE.
- `actions.db` — Append-only audit of policy-gated actions (every request, approval decision and outcome); SQLite triggers refuse UPDATE and DELETE.
- `backups/` — Owner-only rotating ZIP backups taken automatically prior to destructive actions.

UI geometry, active theme (Dark/Light), typography, and recent projects are persisted in Java Preferences (`Preferences.userRoot().node("com/harpoon")`).

---

## Comprehensive Feature Guide

Harpoon organizes its 37 top-level tools into five color-coded groups, plus on-demand workspaces (Mutation Matrix, WebSocket Replay) and utility windows:

```
+-------------------------------------------------------------------------------------------------------------+
|                                        HARPOON WORKSPACE TABS                                               |
+-------------------+-------------------+-------------------+-----------------------+-------------------------+
|  Traffic (Blue)   |  Attack (Red)     |  Recon (Green)    |  Analysis (Amber)     |  Config (Gray)          |
+-------------------+-------------------+-------------------+-----------------------+-------------------------+
|  HTTP History     |  Requester        |  Site Map         |  AI Assistant         |  Scope                  |
|  Imported (HAR)   |  Fuzzer           |  Crawler          |  Inspector            |  Scope Guard            |
|  Intercept        |  Token Analyzer   |  Notebook         |  Decoder & Presets    |  Rewrite Rules          |
|  WebSocket        |  Access Control   |  Logger           |  Diff                 |  Map Rules              |
|  Live Streams     |  Identity Matrix  |  Checklist (WSTG) |  JWT Analyzer         |  Session Rules & Macros |
|  Browser (CDP)    |  Collections      |                   |  Issues (Workbench)   |  Cookie Jar & Editor    |
|                   |                   |                   |  Scans (Job Queue)    |  Environments & Vars    |
|                   |                   |                   |  Checks (.hcheck)     |  Extensions (v1 & v2)   |
|                   |                   |                   |  GraphQL Workbench    |  Out-of-Band (OOB)      |
|                   |                   |                   |  OpenAPI Importer     |  Settings (+ TLS)       |
+-------------------+-------------------+-------------------+-----------------------+-------------------------+
```

---

### 1. Traffic (Blue)

- **HTTP History**: Complete, high-performance transaction log for HTTP/1.1 and HTTP/2 requests and responses backed by SQLite (WAL mode).
  - *Large Body Spooling*: Payloads larger than 1 MiB stream directly to the `bodies/` directory, preserving memory while caching a 64 KiB inline preview.
  - *Advanced Query DSL*: Filter transactions dynamically using expressions (e.g. `status == 200 and host contains "api" and ms > 300`).
  - *Display Decoding*: Automatic, display-only decoding for gzip, deflate, **Brotli (`br`)**, and **Zstandard (`zstd`)**.
  - *Context Menu Actions*: Send to Requester (`Ctrl/Cmd+R`), Fuzzer (`Ctrl/Cmd+I`), Diff, Access Control, WebSocket Replay, Target Certificate inspector, or Export as HAR.
  - *Bookmarks & Tags*: Color-code entries and assign custom tags.
- **Imported**: An isolated workspace for imported HAR 1.2 traffic archives. Imported entries remain isolated from live capture and passive scanning, preventing noise on engagement databases. Includes SHA-256 deduplication and selective export.
- **Intercept**: Real-time traffic interception. Hold in-flight requests and responses before they reach the target or client; view and edit raw headers and bodies, forward, or drop them (dropped requests are recorded with status `DROPPED`).
- **WebSocket**: Full-duplex WebSocket frame inspector and live manipulator (`WebSocketTunnel`).
  - *Live Stream Log*: Inspect incoming and outgoing text, binary, ping, pong, and close frames.
  - *Compression*: Supports `permessage-deflate` decompression and display.
  - *Interception*: Hold, edit, forward, or drop individual frames in either direction.
  - *Live Injection*: Send custom text or binary frames into active client-server connections.
- **Live Streams**: Real-time monitor for streaming HTTP responses (e.g. Server-Sent Events / SSE) running at 5 Hz. Preserves split UTF-8 character boundaries and holds up to 64 live stream previews.
- **Browser**: Integrated Chromium browser management via Chrome DevTools Protocol (CDP).
  - *Console & Network Logs*: Collects client-side browser console warnings/errors and network traffic.
  - *Browser State Inspector*: Inspect cookies, `localStorage`, and `sessionStorage` directly from an attached browser tab.
  - *postMessage & CSP Evidence*: Opt in per in-scope tab to capture messages sent to or received by its top-level window and replay supported messages. CSP violations can produce informational findings when a matching recent page response exists in History. Reload after enabling; cross-origin frames and messages sent to other windows are not captured.

---

### 2. Attack (Red)

- **Requester**: Multi-tab manual request replay engine with live response timing and status indicators.
  - *Raw H1 Pane*: Dedicated byte-exact raw HTTP/1.1 socket sender that completely bypasses normal HTTP normalization, enabling precise testing for HTTP request smuggling, header splitting, and desync vulnerabilities.
  - *HTTP/2 Expert Pane*: Low-level HTTP/2 frame inspector and pseudo-header editor on a dedicated multiplexed connection.
  - *Target Certificate Inspection*: View the cached TLS certificate chain for the target without initiating new handshakes.
  - *cURL Import*: Paste any raw `curl` command directly into a new Requester tab.
- **Mutation Matrix**: Automated baseline-versus-mutation testing for detecting input anomalies, parsing quirks, and behavioral variances.
  - *Preset Probes*: Header add/remove/duplicate/case mutations, path/query encoding probes (percent, double-percent, `%u00XX`), slash/dot traversal probes, and verb substitution.
  - *Paired Controls*: Sends an unaltered control request after each mutation to verify baseline stability.
  - *Fingerprinting*: Hashes full wire bodies using SHA-256 and records monotonic nanosecond durations.
  - *CSV Export*: Exports comparison metadata with automated spreadsheet formula injection guards.
- **Fuzzer**: High-throughput parameter fuzzer supporting four attack types:
  - *Single*: One payload list; each position is tested on its own, one at a time.
  - *Uniform*: One payload list; the same payload is placed in every position at once.
  - *Parallel*: One list per position, advanced together (row N uses the Nth payload of every list).
  - *Cartesian*: One list per position; every combination of payloads is sent (capped at 60,000 requests).
  - *Payload Transforms*: Chain prefix, suffix, hash (MD5, SHA-1, SHA-256), and encoding rules.
  - *Attack Management*: Save attack definitions to disk and export attack results.
- **Token Analyzer**: Entropy analysis of session IDs, CSRF tokens, and nonces. Calculates per-character-position Shannon entropy across a captured sample and gives a LOW / MEDIUM / HIGH verdict for the estimated effective bits. Also runs the FIPS 140-2 monobit, poker, runs and long-run tests on the first 20,000 bits taken from the changing character positions (decimal, hex, alphanumeric and Base64 tokens); with too few samples it says how many are needed. Passing is evidence, not proof: a hashed counter passes too.
- **Access Control**: Automated privilege escalation and IDOR auditor. Replays baseline authenticated requests across different user sessions to detect authorization bypasses.
- **Identity Matrix**: Role-based access control (RBAC) matrix that maps user privileges across endpoints to uncover horizontal and vertical access violations.
- **Collections**: Saved, ordered collections of Requester requests. Run collections sequentially or with bounded concurrency, and verify step assertions.

---

### 3. Recon (Green)

- **Site Map**: Hierarchical tree viewer displaying all discovered hosts, directories, and endpoints. Features quick context actions to add to scope, re-scan, fuzz, or export subtrees as HAR.
- **Crawler**: Scope-aware web crawler that spiders targets within defined scope boundaries and feeds discovered endpoints into the analysis pipeline. In-scope redirects are followed; form targets are listed but never submitted.
- **Notebook**: Central engagement vault for bookmarking interesting transactions with custom titles, markdown notes, and audit references.
- **Logger**: Complete chronological trace of all proxy and tool activity. Filter by component, highlight with custom colors, and attach analytical notes.
- **Checklist**: Built-in OWASP Web Security Testing Guide (WSTG v4.2) tracker. Track testing progress per category, link relevant history IDs as evidence, and maintain testing coverage per engagement.

---

### 4. Analysis (Amber)

- **Inspector**: Structured breakdown of requests and responses into parsed query parameters, headers, cookies, and body sections.
- **Decoder**: Multi-stage transform tool supporting chaining of URL, HTML, Base64, Hex, Gzip, and Hash encodings/decodings. Includes **Encoding Normalization Presets** for rapid payload generation.
- **Diff**: Off-thread side-by-side text diff tool comparing requests or responses at character and line granularity.
- **JWT**: Interactive JSON Web Token analyzer:
  - Decode headers, claims, and signatures.
  - Tamper with claims and re-sign tokens using HMAC secrets or RSA private keys.
  - Scope-guarded JWKS fetching to safely verify remote public keys.
- **Issues (Findings Workbench)**: Real-time vulnerability findings repository populated by background scanners and manual testing:
  - *Finding Lifecycle*: Track findings through statuses (`Open`, `Confirmed`, `False Positive`, `Resolved`).
  - *Vulnerability Classification*: Built-in offline calculators for **CVSS v3.1** and **CVSS v4.0** with full vector generation, plus comprehensive **CWE** and **OWASP Top 10** catalog mappings.
  - *Reporting*: Generate standalone, self-contained HTML and Markdown assessment reports.
  - *Standard Formats*: Export findings to **SARIF 2.1.0** (for GitHub Code Scanning) and **DefectDojo Generic Findings**.
- **Passive checks** (no extra traffic) cover missing or ineffective security headers, cookie flags, version headers,
  leaked secrets, error details (stack traces, PHP/.NET/SQL errors), directory listings, password forms and Basic
  authentication over plain HTTP, session tokens in URLs, and scripts or frames loaded over HTTP by an HTTPS page.
- **Scans (Job Queue)**: Central scheduler for active vulnerability scans. Configure scan profiles, concurrency, request delays, and pause/resume jobs.
- **Checks (Custom Rules)**: List, enable/disable and validate declarative `.hcheck.json` checks (the three bundled examples plus anything in your `checks/` folders), and run the enabled ones against the selected History rows with results in Issues. See **Custom Checks** below.
- **GraphQL Workbench**: Specialized GraphQL security testing tool:
  - Automatically detects GraphQL endpoints in proxied traffic.
  - Performs schema introspection (`__schema`).
  - Interactive schema browser for queries, mutations, and types.
  - Visual query builder with variable extraction.
- **OpenAPI Importer**: Import OpenAPI 3.0 and 3.1 specifications in JSON or YAML format (from local files or URLs). Automatically generates request templates with mock values, populates the Site Map, and dispatches to Requester or Fuzzer.

---

### 5. Config (Gray)

- **Scope**: Define target scope boundaries using domains, wildcard prefixes (`*.example.com`), IPv4 and IPv6 addresses, and CIDR blocks (`10.0.0.0/24`, `2001:db8::/32`). Explicitly exclude out-of-scope targets.
- **Scope Guard**: Centralized safety gate enforcing scope boundaries across all manual and automated tools. Out-of-scope requests are blocked or require explicit user confirmation.
- **Rewrite Rules**: Live regex and literal replacement rules applied to proxied HTTP request/response headers, bodies, and WebSocket frames.
- **Map Rules**: Advanced request interception and diversion:
  - *Map Local*: Intercept remote requests and serve responses from local files or directories.
  - *Map Remote*: Redirect requests matching specific patterns to an alternate remote destination. Map rules apply to
    traffic through the proxy; requests sent from Requester, Fuzzer and the scanners go to the target you give them.
  - *Mock Responses*: Synthesize custom HTTP status codes, headers, and bodies without reaching the network.
- **Session Rules & Macros**: Automated session maintenance. Define macros (ordered request sequences with variable extraction) that trigger on session expiration (e.g. 401/403 or login redirect) to re-authenticate and automatically retry the failed request.
- **Cookie Jar**: Observed cookie vault automatically populated from `Set-Cookie` and `Cookie` headers across proxied traffic. View and edit cookies per domain/path, and optionally synchronize the jar with Requester sends.
- **Environments**: Named variable environments (e.g. `Development`, `Staging`, `Production`). Use `{{variable}}` syntax in requests with automatic secret masking.
- **Extensions**: Dynamic extension runtime supporting `.java` source extensions:
  - Implements `HarpoonExtension` or `HarpoonExtensionV2`.
  - Compiled in-memory on the fly via `ScriptCompiler`.
  - Not sandboxed: extension code runs with all of the application's privileges, so only load code you trust. Hooks run on bounded worker threads with a per-hook deadline (250 ms by default, fail-open), with error logging and automatic quarantine on repeated failures.
- **Out-of-Band (OOB)**: Out-of-band interaction testing for SSRF, Blind SQLi, and blind command execution:
  - *Local OOB Server*: Integrated DNS (UDP 8853 by default) and HTTP (TCP 8888 by default) listener for local labs. Ports, base domain and answer IP are editable in the OOB tab; the listener is started from that tab, not at application start.
  - *Remote OOB Client*: Connect to your standalone VPS collector (`harpoon-oob-collector.jar`) over HTTPS with a pinned certificate and a Bearer API key.
- **TLS Profiles** (opened from **Settings → Manage TLS profiles**): Per-host TLS settings stored in `tls-profiles.json`:
  - Set TLS versions (TLS 1.2, TLS 1.3), ordered ALPN protocols, and custom SNI.
  - Configure PKCS#12 client certificates for mutual TLS (mTLS) authentication.
  - Opt-in target certificate validation (disabled globally by default).
- **Settings**:
  - Configure the proxy listen port and address (`127.0.0.1` by default; all interfaces only after you confirm, limited to an allowed client list).
  - *Isolated Browser Launcher*: Launch an installed Chromium-family browser or Firefox with a disposable profile and the local proxy. Firefox attempts a profile-local CA import with `certutil` and provides manual instructions if unavailable. Chromium's optional CA SPKI error bypass is off by default and weakens certificate verification; without it, CA trust must be configured separately.
  - *Capture Policy*: Toggle between recording all traffic or in-scope traffic only.
  - *SOCKS5 Listener & PAC Endpoint*: Opt-in local SOCKS5 proxy listener with optional authentication and dynamic `/proxy.pac` endpoint.
  - *DNS Overrides & Network Shaping*: Set custom IP mappings for hostnames and simulate network throttling (3G, 4G, High Latency).
  - Theme switching (Dark / Light) and typography adjustments.
  - Export root CA certificates in PEM and DER formats.
  - Upstream proxy chaining (Direct, HTTP, or SOCKS5 with authentication).

---

## Custom Checks (`.hcheck.json`)

Harpoon runs a small, versioned, **declarative** check format — no scripting, no code execution. A check only
*describes* what to look for; the scanner evaluates it. This keeps custom detection safe and reviewable (there is no
file, browser, or non-HTTP protocol access, and no workflows).

**Where checks come from.** Only files you provide — there is no download or marketplace:

- Three bundled, non-destructive examples ship on the classpath: a weak-CSP (`unsafe-inline`) header-value policy, a
  debug-banner / stack-trace leak, and an open-redirect parameter reflection (using the inert `harpoon.invalid` canary).
- `*.hcheck.json` files in the project's `checks/` folder, and in `~/.harpoon/checks/`.

A file with the same `id` as an earlier one replaces it (project over bundled, `~/.harpoon` over both); the Checks
tab says so in the Status column. Only regular files up to 256 KiB are read.

Use **Analysis → Checks** to list them, toggle each on or off (remembered per project in `custom-checks.json`),
**Validate / reload** (precise `file: path: reason` errors for anything malformed), and **Run enabled checks on the
selected History row** (passive checks read the stored response and send no traffic; active checks re-send only for
in-scope hosts). A run shows its progress and request count and can be ended with **Stop**; anything that did not run
is listed with the reason.

**In scan jobs (opt-in).** Tick **Also run the enabled custom checks** when you queue a scan, or set
`"customChecks": true` on a plan's `passive-scan` / `active-scan` step. Passive checks then read the stored response of
each target. Active checks run only in a job that sends traffic, and only if they are marked `"safe": true` and the
target is `GET`/`HEAD`, whatever the profile allows; their requests count against the job's request budget and pass its
rate limit, scope check, pause and cancel on top of the check's own `rate`. `{{oob}}` checks need a profile that waits
for callbacks (OAST, Aggressive) and a running OOB listener; the CLI has none and skips them. Custom checks are not part
of the live passive scanner.

**State-changing runs are opt-in.** By default an active check runs only if it is marked `"safe": true` *and* the
selected request is `GET` or `HEAD`: re-sending a `POST`/`PUT`/`DELETE` repeats its effect whatever the check injects.
Tick **Allow state-changing runs** to lift both limits for the next run.

### Format

```json
{
  "format": 1,
  "id": "open-redirect-reflection",
  "name": "Open redirect (parameter reflected into Location)",
  "severity": "medium",            // high | medium | low | info
  "confidence": "firm",            // tentative | firm | certain (optional)
  "tags": ["active", "redirect"],
  "type": "active",                // passive | active
  "safe": true,                    // required true to run in the default profile
  "evidence": "Short note shown on the finding.",
  "rate": { "requestsPerSecond": 4, "maxRequests": 40 },   // active only; 0.2-10 per second, at most 200 requests
  "active": {
    "mutation": "https://canary.harpoon.invalid/hc",       // value injected at each query/form point
    "control": "{{value}}",                                 // benign value the matcher must NOT match
    "repeat": 1,                                             // rounds that must agree (1-5)
    "match": { "header": "Location", "matches": "(?i)^(?:https?:)?//canary\\.harpoon\\.invalid(?:[/?#]|$)" }
  }
}
```

- A **passive** check instead carries `"passive": { "match": <matcher> }` and is evaluated against an observed response.
- An **active** check injects `mutation` at each query/form insertion point and raises a finding only when the matcher
  holds for the mutation but **not** for the `control` — a built-in differential that rejects always-true conditions.
- Value placeholders in `mutation`/`control`: `{{value}}` (the original value), `{{random}}` (a fresh token),
  `{{oob}}` (a fresh out-of-band URL, mutation only). They are filled in one pass, so a target value that happens to
  contain `{{…}}` stays plain text.
- `{{oob}}` goes together with the `{ "oob": true }` matcher, which holds when the target called that URL back. The
  engine waits up to 3 s per probe and 30 s per run for the callback; with no OOB listener running the check is skipped.
- `safe` must be the JSON boolean `true` for the default profile; mark a check unsafe if its mutation could change
  state, and the user must opt in to run it.
- `rate.requestsPerSecond` (0.2–10, default 5) and `rate.maxRequests` (1–200, default 60) bound one check on one
  request; a file cannot raise the ceilings. `repeat` is 1–5, at most 20 insertion points are probed, each request has
  a 30 s limit, and one regex evaluation has 500 ms on at most 1 MiB of body — a slow or runaway pattern aborts that
  check with a message instead of hanging the run.
- The finding's evidence is the baseline plus the mutated request that was actually sent and its response.
- Unknown fields are an error, not ignored: the loader names the field and, for the capabilities listed below, says
  that they are unsupported.

### Matchers

A matcher is a JSON object; combine them with `and` / `or` / `not`. Text matching is on the **decoded** body.

| Matcher | Example | Meaning |
|---|---|---|
| `status` | `{ "status": 200 }` or `{ "status": "2xx" }` or `{ "status": {"min":500,"max":599} }` | status code / class |
| `word` | `{ "word": "root:x:0:0", "in": "body" }` | case-insensitive substring (`in`: `body` \| `headers` \| `any`) |
| `regex` | `{ "regex": "(?i)traceback", "in": "body" }` | regular expression (use `(?i)` for case-insensitive) |
| `header` | `{ "header": "Location", "matches": "(?i)canary" }` | header present, and value matches (omit `matches` for presence only) |
| `lengthDiff` | `{ "lengthDiff": { "op": "gt", "value": 100 } }` | body-length difference from baseline (`op`: `gt`/`gte`/`lt`/`lte`/`eq`/`neq`) |
| `timeDiff` | `{ "timeDiff": { "ms": 4000 } }` | response at least N ms slower than baseline (1–20000) |
| `oob` | `{ "oob": true }` | the target called back the `{{oob}}` URL (active only) |
| `and`/`or` | `{ "and": [ {…}, {…} ] }` | all / any of the sub-matchers |
| `not` | `{ "not": { … } }` | negation |

**Explicitly unsupported** (by design): code execution, headless/browser steps, file or non-HTTP network protocols,
and multi-request workflows. Nuclei YAML import is out of scope.

---

## Headless Automation (`harpoon run`)

A real command-line mode runs a saved **plan** headlessly and exits with deterministic codes and artifacts, for CI.
It reuses the same engines as the UI and **loads no JavaFX classes**, so it runs without a display. (`com.harpoon.CoreMain`,
the bare proxy, is unchanged.)

```bash
./gradlew cli --args="run --plan plan.json --project ./assessment --fail-on high"
# or from the fat jar:
java -cp build/libs/harpoon.jar com.harpoon.cli.Main run --plan plan.json --temp-project
```

Flags: `--plan <file>` (required), `--project <dir>` or `--temp-project`, `--fail-on <high|medium|low|info>`,
`--auto-approve <TYPE,TYPE>` (action types the plan's `action` steps may run, e.g. `ADD_NOTE,CREATE_REQUESTER_TAB`;
an unknown name is a usage error), `--dry-run` (print the resolved plan and exit).

### Plan format

Ordered steps with an optional per-step `timeoutMs` (cooperative, enforced at request boundaries, and **scoped to
that one step**: a step that times out ends with status `timeout` and later steps still run), a global
`requestBudget`, and an optional `failOn`. The plan is a **strict contract**: `requestBudget` must be a non-negative
integer (`0` = unlimited) and `timeoutMs`/`maxPages`/`maxDepth`/`ms` must be integers — a string or a fraction is a
plan error (exit `2`), never a silent default. So are a key the plan, step or `target` does not have (a misspelled
`maxPage`) and a scope rule that is not a domain, `*.domain`, IP address or CIDR block.

```json
{
  "requestBudget": 500,
  "failOn": "high",
  "steps": [
    { "type": "scope", "rules": ["app.example.com"] },
    { "type": "import", "format": "har", "file": "traffic.har" },
    { "type": "crawl", "url": "https://app.example.com/", "maxPages": 50, "maxDepth": 3 },
    { "type": "passive-scan" },
    { "type": "active-scan", "profile": "safe-active" },
    { "type": "export", "format": "sarif", "file": "findings.sarif" },
    { "type": "action", "action": "ADD_NOTE", "target": { "id": 12 }, "params": { "text": "review", "mode": "append" } },
    { "type": "action", "action": "CREATE_REQUESTER_TAB", "target": { "host": "app.example.com", "method": "GET", "path": "/login" } },
    { "type": "wait", "ms": 1000 }
  ]
}
```

- `crawl` ends with status `error` (exit `3`) when its start page cannot be fetched, with the reason in `detail`; pages
  that fail later are skipped.
- `import` supports `har` and `openapi` (3.0/3.1, JSON or YAML). An OpenAPI import turns each operation into one
  request for the scan steps, using the document's examples; required values without an example get a visible
  placeholder. The target is the document's first absolute `http(s)` server URL, or `"server": "https://…"` on the
  step. Nothing is sent by the import itself, and `safe-active` still scans only `GET`/`HEAD`.
- `passive-scan` and `active-scan` take an optional `"customChecks": true` (a JSON boolean) that also runs the enabled
  custom checks from the bundled set, `<project>/checks/` and `~/.harpoon/checks/`; see **Custom Checks**. A check file
  that does not load is reported as a `warning` event.
- `export` supports `json`, `csv` and `sarif` (SARIF 2.1.0). `active-scan` takes a built-in scan `profile`.
  A **relative** `file` is resolved against the project folder and must stay inside it; `../escape` is a step error.
  An **absolute** `file` is allowed and written as-is (CI often wants a fixed path). With `--temp-project` a relative
  export is written inside the throwaway folder and therefore removed with it at the end of the run — a `warning`
  event (and a stderr note) says so; use an absolute path to keep the artifact.
- `requestBudget` is shared across `crawl` and `active-scan`. When it is spent the run keeps going but the step that
  hit the wall ends with status `budget-exhausted` and `plan.end` carries `budgetExhausted: true`; this is reported,
  not an error, so the exit code is unchanged.
- `--temp-project` creates a throwaway project folder (holding the run's generated CA private key, `ca.p12`/`ca.pass`)
  and **deletes it recursively when the run ends**.
- `action` asks the action dispatcher as the `CLI` actor, so it passes policy, scope, caps, approval and the
  `actions.db` audit like every other caller. A headless run has nobody to ask: an action runs only if its type is
  listed in `--auto-approve`, otherwise it is denied, the step ends with status `denied` and the run exits `3`.
  `target` selects a stored history entry by `id`, or the first exchange matching `host` (+ optional `method`/`path`).
  `ADD_NOTE` (`text`, optional `color`, `mode` `replace`/`append`) writes to the project's `annotations.txt`;
  `CREATE_REQUESTER_TAB` (optional `collection`, default `CLI`, and `name`) saves the request in `requester.db`.
  Actions that send traffic stay unavailable: no actor holds `traffic:execute`.
- A `SIGINT`/`SIGTERM` stops traffic at the next request boundary, then lets the remaining non-traffic steps
  (passive-scan, export) finish so whatever artifacts the plan reached are still written and `plan.end` is still
  emitted. An interrupted run ends with status `cancelled` and exit `3`. The shutdown waits for this to complete
  (up to ~30 s) before the JVM halts.

### Exit codes

| Code | Meaning |
|---|---|
| `0` | Ran to completion; no finding at or above `--fail-on`. |
| `1` | Policy breach — a finding at or above `--fail-on` exists. |
| `2` | Usage or plan/config error (nothing ran). |
| `3` | Runtime error during the run, an `action` step that was denied or failed, or a run **cancelled** by SIGINT/SIGTERM (partial artifacts are still written). |

### NDJSON progress (stdout)

Progress is one JSON object per line on **stdout**; a human-readable log goes to **stderr**. Every event has
`event` and `ts` (epoch ms); other fields depend on the event:

| `event` | Fields | Emitted |
|---|---|---|
| `plan.start` | `steps`, `project`, `requestBudget`, `failOn` | once at start |
| `step.start` | `index`, `type` | before each step |
| `finding` | `severity`, `title`, `host`, `path` | per new finding |
| `artifact` | `path`, `format`, `findings` | when an export file is written |
| `warning` | `step`, `detail` | a non-fatal note (e.g. a relative export under `--temp-project`) |
| `action` | `action`, `actor`, `status` (`EXECUTED`/`DENIED_…`/`NOT_WIRED`/`FAILED`), `auditId`, `detail` | per `action` step |
| `step.end` | `index`, `type`, `status` (`ok`/`timeout`/`budget-exhausted`/`cancelled`/`denied`/`error`), `detail` | after each step |
| `plan.end` | `status` (`ok`/`fail-on`/`error`/`cancelled`), `exit`, `requests`, `budgetExhausted`, `findings` (counts by severity) | once at end |
| `plan.resolved` | `project`, `failOn`, `requestBudget`, `autoApprove`, `steps` (each with its fully resolved fields: scope `rules`, import `format`/`file`, crawl `url`/`maxPages`/`maxDepth`, passive-scan `customChecks`, active-scan `profile`/`customChecks`, export `format`/`file`, wait `ms`, action `action`/`target`/`params`/`autoApproved`) | `--dry-run` only |

---

## Dedicated Workspaces & Advanced Utilities

### WebSocket Replay Workspace

Open any captured WebSocket connection in **History → WebSocket Replay…** or launch a new workspace from the **WebSocket** tab.
- Operates on a dedicated connection completely independent of the browser.
- Configure custom destinations, TLS profiles, and origin-form GET handshakes with custom headers and cookies.
- Compose and transmit UTF-8 text frames or binary payloads (with editable hex views).
- Build automated frame sequences with configurable inter-frame delays (50 ms to 60 s).
- Save and reload named replay sessions in `ws-sessions.json`.

### Project Archives & Automated Backups

- **Project Archives (`.harpoonproj`)**:
  - Export or import projects via **File → Export project… / Import project… / Restore from backup…**.
  - Creates a portable ZIP archive containing all project databases, flat files, and `manifest.json` (recording format version, Harpoon version, file sizes, and SHA-256 hashes).
  - *Optional Encryption*: Protect archives with **AES-256-GCM** using PBKDF2-HMAC-SHA256 (600,000 iterations). Format header `HPENC001` with authenticated header data (AAD).
  - Uses the SQLite Online Backup API to create consistent snapshots without copying live WAL/SHM sidecars.
- **Rotating Backups**:
  - Automatically takes a snapshot before destructive actions (history clearing, finding deletion, macro removal).
  - Configurable retention (1–50 backups, default 5) stored in the project's `backups/` directory.

### Interoperability & Data Interchange

- **HAR 1.2 Import & Export**: Import HTTP archives into the **Imported** tab with SHA-256 deduplication. Export selected or all History entries. Harpoon preserves raw wire bytes and binary payloads using private fields `_harpoonWireBodyBase64` and `_harpoonBodyBase64`.
- **OpenAPI 3.0 / 3.1**: Import API definitions from JSON or YAML files/URLs, generate interactive request templates, and map endpoints to the Site Map.
- **SARIF 2.1.0 & DefectDojo**: Export security findings into standard JSON formats for GitHub Code Scanning, CI/CD gates, or enterprise vulnerability management platforms.
- **Copy as Code**: Right-click any request in History, Requester, or Site Map and copy it as:
  - `cURL` command
  - Python (`requests`)
  - JavaScript (`fetch`)
  - PowerShell (`Invoke-RestMethod`)

### Security Assessment Reports

Generate professional vulnerability assessment reports directly from **Issues → Generate report**:
- **Formats**: Self-contained HTML or GitHub Flavored Markdown.
- **Content**: Executive severity summary, vulnerability descriptions, affected instances, CVSS/CWE/OWASP classifications, evidence excerpts, and remediation guidance.
- **Security & Privacy**: Automatically redacts credentials, Authorization headers, and query parameters by default. An explicit toggle allows including original evidence excerpts.
- **Zero External Dependencies**: HTML reports include inline CSS, require no external fonts or CDN assets, and enforce a strict Content Security Policy (CSP).

---

## Standalone Remote OOB Collector (VPS Deployment)

For targets that cannot reach your testing workstation's local IP address, run Harpoon's OOB collector on an external VPS. It is a separate jar (`harpoon-oob-collector.jar`, built by `./gradlew oobCollectorJar` and attached to each release) that needs only Java 25: no JavaFX, no Netty.

1. **DNS delegation**:
   Point a dedicated subdomain at your VPS:
   - `NS` record: `oob.yourdomain.tld` -> `ns1.yourdomain.tld`
   - `A` record: `ns1.yourdomain.tld` -> `<VPS_PUBLIC_IP>`
2. **Run the collector on the VPS**:
   ```bash
   umask 077
   openssl rand -hex 24 > ~/.harpoon-oob-key
   java -jar harpoon-oob-collector.jar oob.yourdomain.tld 53 8080 <VPS_PUBLIC_IP> \
     --api-key-file ~/.harpoon-oob-key
   ```
   - UDP 53 answers DNS queries for `*.oob.yourdomain.tld`.
   - TCP 8080 takes plain HTTP callbacks on `/oob/<token>` (that is what targets call).
   - TCP 8443 serves the bearer-protected `/api/*` over **HTTPS** with a self-signed certificate that the collector creates on first start and keeps in `~/.harpoon-oob/` (change with `--api-port` and `--tls-dir`).
   - The key can also come from the `HARPOON_OOB_API_KEY` environment variable. Passing it as a fifth argument still works but prints a warning, because other users can read it with `ps`.
   - On start the collector prints the **Collector API URL** and the certificate's **SHA-256 fingerprint**.
3. **Connect from Harpoon**:
   In **Config → OOB → Remote Collector**, enter the printed API URL (`https://<VPS_PUBLIC_IP>:8443`), the API key and the certificate fingerprint, then click **Connect**. Harpoon trusts exactly that certificate, so no domain or public CA is needed, and a machine in the middle cannot read the key or the collected interactions. Scanners then use the remote domain in their payloads.

Allow inbound UDP 53 and TCP 8080 from anywhere, and TCP 8443 only from your own address if you can.

> [!NOTE]
> Behind a TLS-terminating reverse proxy with a public certificate, start the collector with `--plain-api` (API on the plain HTTP port, bound where only the proxy reaches it) and connect to the proxy's `https://` address with the fingerprint field empty. Harpoon refuses a plain `http://` API address on another machine unless you tick **Allow plain HTTP**, because that sends the API key in clear text.

---

## Command Palette & Keyboard Shortcuts

Press **`Ctrl/Cmd+Shift+P`** from any screen to open the **Command Palette**, allowing quick navigation and execution of all menu actions and commands.

### Key Shortcuts

| Shortcut | Context | Action |
| :--- | :--- | :--- |
| **`Ctrl/Cmd+Shift+P`** | Anywhere | Open Command Palette |
| **`Ctrl/Cmd+R`** | History / Site Map / Logger | Send selected entry to Requester |
| **`Ctrl/Cmd+I`** | History / Site Map | Send selected entry to Fuzzer |
| **`Ctrl/Cmd+Enter`** | Requester | Send active request |
| **`Ctrl/Cmd+T`** | Requester / Fuzzer | Open a new request or attack tab |
| **`Ctrl/Cmd+W`** | Requester / Fuzzer | Close the active request or attack tab |
| **`Ctrl/Cmd+F`** | Body Viewer / Editor | Find text in body editor |
| **`Enter`** / **`Shift+Enter`** | Search field | Find next / previous match |
| **`Escape`** | Search field | Clear search and return focus to editor |

A complete cheat sheet is available under **Help → Keyboard shortcuts**.

---

## Architecture & Core Design Invariants

- **Verbatim Wire Fidelity**: `RawHttp.parseRequest` and `RawHttp.parseResponse` never normalize, re-format, or sanitize HTTP headers or body framing. Manual pentesting, smuggling probes, and desync tests rely on raw byte preservation.
- **Non-Blocking UI & Worker Threading**: SQLite queries, disk operations, scanner loops, and diff computations run on dedicated background daemon thread pools. UI updates are dispatched asynchronously via `Platform.runLater`.
- **Target TLS Verification**: Target TLS certificates are intentionally not validated by default (`InsecureTrustManagerFactory`), enabling seamless testing against internal, expired, or self-signed testing targets. Specific validation policies can be enabled per-host in **TLS Profiles**.
- **Scope-Bound & Safe by Default**: Automated scanners and fuzzers strictly observe configured scope rules, enforce rate limits, and provide immediate cancellation controls.
- **Privacy & Secret Redaction**: Credentials, tokens, and Authorization values are masked by default in logs, diagnostic exports, and reports unless explicitly overridden.

---

## Technical Specifications & Operating Limits

- **Message Aggregation Ceiling**: 64 MiB (`Upstream.MAX_BODY`) for aggregated requests and responses on the standard Netty pipeline.
- **Streaming Threshold**: Responses larger than 1 MiB automatically spool to `bodies/` on disk, bounded by a configurable project disk quota (default 5 GiB).
- **Display Truncation**: Decompressed message bodies exceeding 8 MiB in the UI `BodyPane` display a bounded preview to prevent UI stalls, while retaining the complete raw bytes for export and replay.
- **WebSocket Frames**: Individual frames are capped at 8 MiB (`MAX_FRAME_PAYLOAD`). WebSocket replay sequences support up to 1,000 frames or 4 MiB.
- **Supported Protocols**: HTTP/1.1 and HTTP/2 over TLS (ALPN negotiated), plain HTTP, and WebSocket (RFC 6455). HTTP/3 (QUIC) is not supported.
- **Extension Security**: Custom `.java` extensions execute with standard JVM permissions; load only extensions you have reviewed and trust.

---

## License

Harpoon is open-source software licensed under the [MIT License](LICENSE).

### Third-party material

Bundled resources keep their own licenses:

| Material | Location | License |
| --- | --- | --- |
| Inter font | `src/main/resources/fonts/Inter-*.ttf` | SIL Open Font License 1.1 ([OFL-Inter.txt](src/main/resources/fonts/OFL-Inter.txt)) |
| JetBrains Mono font | `src/main/resources/fonts/JetBrainsMono-*.ttf` | SIL Open Font License 1.1 ([OFL-JetBrainsMono.txt](src/main/resources/fonts/OFL-JetBrainsMono.txt)) |
| CWE catalog snapshot | `src/main/resources/com/harpoon/core/classify/cwe.tsv` | MITRE CWE Terms of Use ([CWE-LICENSE.txt](src/main/resources/com/harpoon/core/classify/CWE-LICENSE.txt)) |
| CVSS v4.0 lookup data | `src/main/resources/com/harpoon/core/classify/cvss40-lookup.properties` | BSD-2-Clause, FIRST ([FIRST-LICENSE.txt](src/main/resources/com/harpoon/core/classify/FIRST-LICENSE.txt)) |
| OWASP WSTG v4.2 test-case titles | `src/main/resources/wstg-4.2.json` | CC BY-SA 4.0, © OWASP Foundation ([source](https://github.com/OWASP/wstg/tree/v4.2)) |

Sources and retrieval dates for the classification data are listed in [SOURCES.md](src/main/resources/com/harpoon/core/classify/SOURCES.md). Harpoon is an independent project and is not affiliated with or endorsed by MITRE, FIRST, OWASP, or the vendors of other web security tools.
