# Harpoon security review — 2026-11-03

Scope: the whole application at commit `20d24a7` (main), reviewed as a tool that handles hostile input (target
responses, WebSocket frames, imported files and project folders) and sensitive material (captured credentials, the
local CA key, upstream-proxy and OOB secrets). Threat model: one owner on their own machine, testing systems they are
authorised to test; adversaries are the targets under test, other hosts on the same network, a person on the network
path, and the author of a project folder or extension file the owner opens.

Method: every finding below was traced end to end in the code. Two were also confirmed with a throwaway test that is
not committed (marked *confirmed by test*). Descriptions explain the flaw and the fix, not how to exploit it. No
application code was changed by this review.

Severity = likelihood × impact in that threat model. Effort: S (< ½ day), M (1–3 days), L (> 3 days).

## Status on 2026-11-10

The review itself changed no code. The findings were re-checked against `main` on 2026-11-10 and most were fixed
then; the text of each finding below is kept as written on 2026-11-03, so its file:line references describe the code
of that day.

| ID | Status | What changed |
|----|--------|--------------|
| SR-01 | Fixed | Approvals live in `~/.harpoon/extension-approvals.txt` (owner-only), keyed by path + SHA-256. A manifest entry without a local approval is listed as "Needs approval" and is never compiled. Since 2026-11-11 a locally approved but disabled (or quarantined) entry is also listed without being compiled; Enable / Re-enable reads the file once, re-checks hash and approval, and compiles those bytes. |
| SR-02 | Fixed (2026-12-14) | The collector serves `/api/*` over HTTPS (TLS 1.3) on its own port with a self-signed EC certificate kept owner-only on the VPS, and prints its SHA-256 fingerprint; the client pins that fingerprint and does not follow redirects. Plain `http://` to a non-loopback collector is refused unless the user ticks "Allow plain HTTP" (for a reverse-proxy setup, `--plain-api`). The key comes from `HARPOON_OOB_API_KEY` or `--api-key-file`; a key on the command line still works with a warning. |
| SR-03 | Fixed | The CSP `<meta>` is always at offset 0; external `href` / `xlink:href` on non-link elements and URLs hidden behind character references are blanked. WebView network behaviour is still not verified on a display. |
| SR-04 | Fixed earlier | History is paged (`HistoryStore.page` / `pageNewest`); `MainApp` no longer calls `loadAll()` on the JavaFX thread. |
| SR-05 | Fixed | Rewrite Rules runs on a step-budgeted `CharSequence`; a runaway pattern leaves the message unchanged. The stage still runs on the event loop, now bounded. |
| SR-06 | Fixed | Tokens are 16 characters from `SecureRandom`. |
| SR-07 | Fixed | The project folder is created 0700 and tightened to 0700 when an existing project is opened. |
| SR-08 | Fixed | The bytes that are hashed are the bytes that are compiled (one read). |
| SR-09 | Fixed (2026-11-11) | Session-rule retries run on at most 8 threads, and concurrent refreshes for the same rule and target (host, port, TLS) share one macro run: a value extracted less than 2 s before a trigger is reused, a failed run fails only the responses that triggered while it ran and is not kept. Each request is still retried at most once. |
| SR-10 | Fixed (2026-11-11) | The local OOB listener has a per-project "accept from" list (IPv4/IPv6 addresses and CIDRs, parsed by `Scope`; `oob-accept.properties`). DNS and HTTP events from other sources are dropped and counted in the OOB tab, never recorded; an empty list keeps the old accept-anyone default, and one click fills it from the Scope's IP rules plus loopback. The tab shows the bound address, and a loopback-only Scope binds the listener to loopback. |
| SR-11 | Fixed (2026-11-11) | A new CA has path length 0 and is valid for two years; leaves never outlive it. Settings shows the CA's SHA-256 fingerprint and validity, recommends regenerating an old (no path length) or soon-expiring CA, and offers "Regenerate CA…" (new key, certificate and password; previous files kept as `.bak`; cached leaves dropped). Existing CAs are still not reissued without the owner's action. |
| SR-12 | Fixed (2026-11-11) | Every `uses:` in `build.yml` is a full commit SHA with a version comment (`checkout` v7.0.1, `setup-java` v6.1.0 at review time, since bumped to v6.3.0 by Dependabot, `upload-artifact` v7.0.2), each checked against the action's repository; `.github/dependabot.yml` proposes weekly `github-actions` updates. |
| SR-13 | Fixed | The error goes through the redacting logger. |
| SR-14 | Fixed (2026-11-11) | `IssueExport.toJson` builds the same keys in the same order and writes them with `Json.writeIndented`; the hand-written escaping is gone. `writeIndented` now escapes a lone surrogate as `\uXXXX`, so such text survives a UTF-8 file. |
| SR-15 | Fixed | The three executors use daemon threads. |

## Summary

| ID | Title | Severity | Effort |
|----|-------|----------|--------|
| SR-01 | A project folder's `extensions.json` loads and runs extension code at project open, without a prompt | High | M |
| SR-02 | Remote OOB collector API key travels in clear text on every poll | Medium | M |
| SR-03 | The Render view's CSP can end up inside an HTML comment; SVG `href` URLs survive the sanitiser | Medium | S |
| SR-04 | Opening a project loads every History body into memory on the JavaFX thread | Medium | M |
| SR-05 | Rewrite Rules regexes run unbounded on the Netty event loop | Low | S |
| SR-06 | OOB tokens come from `ThreadLocalRandom` | Low | S |
| SR-07 | Project folders and their databases are created with the default umask | Low | S |
| SR-08 | Extension approval hashes the file, then compiles a second read of it | Low | S |
| SR-09 | Session-rule retries run on an unbounded cached thread pool | Low | S |
| SR-10 | The local OOB listener accepts events from any LAN host | Low | S |
| SR-11 | Local CA has no path-length constraint, a 10-year lifetime and no rotation command | Low | S |
| SR-12 | GitHub Actions are pinned to major tags, not commit SHAs | Low | S |
| SR-13 | WebSocket session-rule errors go to `System.err`, bypassing the redacting logger | Info | S |
| SR-14 | Issue JSON export uses a hand-written JSON writer | Info | S |
| SR-15 | Stand-alone scanner, access-check and token analyzer runs use non-daemon executors | Info | S |

---

## Findings

### SR-01 — A project folder's `extensions.json` loads and runs extension code at project open, without a prompt
**Severity: High** — likelihood low (the owner has to open a project folder someone else prepared), impact critical
(arbitrary code runs as the owner, with no dialog).

Evidence:
- `core/Engine.java:98` calls `extensions.restoreInBackground(null)` while the project is being opened.
- `core/ExtensionManager.java:325-345` (`restore()`) reads `extensions.json` **from the project folder**. For each
  entry it hashes the referenced `.java` file and compares that hash with the one **stored in the same manifest**. If
  they match, it calls `compile(file, hash, e.enabled())` and restores the approved capabilities from the manifest.
- `core/ExtensionManager.java:595-596` → `ScriptCompiler.compileAndLoadAny`. Then `core/ScriptCompiler.java:153`
  calls `Class.forName(name, true, loader)`, which runs static initialisers, and `:159` calls the constructor. Both
  run whatever the entry's `enabled` flag says.
- *Confirmed by test*: a manifest entry with `"enabled": false` and a matching SHA-256 ran the class's static
  initialiser during `restore()`. The extension was then listed as `DISABLED` / `approved`.

Abuse in the real threat model: project folders get handed over between testers, kept on shared drives and restored
from archives. The manifest is data that came with the folder. Its hash only proves that the manifest matches the
file, not that the owner ever approved it. The only obstacle is that the entry stores an absolute path. That is not a
security boundary: shared mounts, the same layout on two machines, or a path the folder's author knows all satisfy it.
Capability approvals (`ADD_ISSUE`, `READ_SCOPE`) travel the same way.

Fix sketch:
- Keep approvals outside the project: an owner-only file in `~/.harpoon`, written with `CertAuthority.writePrivate`,
  keyed by canonical path + SHA-256 + capability set. Alternatively, MAC the manifest with a per-install key stored there.
- On open, an entry without a local approval becomes "needs approval" and is never compiled.
- Never instantiate a disabled extension. Compile and initialise only when it is enabled and approved.
- Show a one-time dialog listing the extensions a newly opened project wants to load.

Effort: M.

### SR-02 — Remote OOB collector API key travels in clear text on every poll
**Severity: Medium** — likelihood medium (any network on the path from the owner to their VPS, such as hotel or
conference Wi-Fi), impact medium (OOB events disclosed or deleted, collector key reusable).

Evidence:
- `OobServerMain.java:73` turns on the bearer-protected `/api/` on `core/OobServer.java:140`, a plain
  `com.sun.net.httpserver.HttpServer`. The collector has no TLS option.
- `core/RemoteOobClient.java:205` sends `Authorization: Bearer <apiKey>` on every request. `:88` polls every 3 s
  (`POLL_SECONDS`, `:36`).
- `ui/OobTab.java:346-348` only adds "⚠ plain HTTP (HTTPS recommended)" to the status line. The supported deployment
  cannot do HTTPS, so the recommendation cannot be followed.

Abuse: an on-path observer picks up the long-lived key within seconds. They can then read the event stream (target
host names, tokens, timing of the test), delete events (`DELETE /api/events`) so real interactions are missed, or
inject a false picture.

Fix sketch, in order of preference:
1. Add TLS to `OobServerMain` (an `HttpsServer` with a self-signed key generated on first start) and have the OOB tab
   pin its SHA-256 fingerprint. This fits the "TLS not verified" stance because it is an explicit pin, not CA trust.
2. Until then, refuse `http://` to a non-loopback collector unless the owner confirms each session. Document an SSH
   tunnel (`ssh -L`) as the recommended transport.
3. Rotate the key from the OOB tab.

Effort: M.

### SR-03 — The Render view's CSP can end up inside an HTML comment; SVG `href` URLs survive the sanitiser
**Severity: Medium** — likelihood medium ("Render" on a hostile response is a normal action), impact low to medium
(the tester's machine fetches remote or internal URLs outside Harpoon's Scope and scope guard; leaks the tester's IP
and the time they looked).

Evidence:
- `ui/BodyPane.java:561-574` (`sanitizeHtmlForRender`) inserts the CSP `<meta>` right after the first match of
  `HEAD_OPEN` (`:73`, `(?i)<head\b[^>]*>`). The regex does not know about comments, so when the first `<head` text
  sits inside an HTML comment, the CSP is written into the comment and has no effect.
- `EXTERNAL_ATTR_URL` (`:69-70`) only strips `src|srcset|poster|background`. SVG `href` / `xlink:href` on resource
  elements, and URLs whose scheme is written with character references, are left alone.
- *Confirmed by test*: for such a document the sanitiser output kept a remote SVG image reference, and the CSP
  `<meta>` was inside the comment. Not verified: that the JavaFX WebView then actually fetches it (no display in this
  environment). JavaScript is off, popups are refused and navigation is cancelled (`:135-149`), so the exposure is
  limited to passive sub-resource loads.

Abuse: a hostile target serves a page whose render view loads a tracking URL or a GET to an internal address. That
traffic is made by the WebView's own network stack, not through Harpoon's proxy, Scope or ScopeGuard.

Fix sketch:
- Always put the CSP `<meta>` at offset 0 of the document, before any content. A `<meta>` in "before head" mode is
  placed in the implicit `<head>`, so it always applies. Drop the `HEAD_OPEN` branch.
- Also strip `href`/`xlink:href` with external URLs on non-anchor elements, and decode character references before
  matching.
- Optionally block all non-`data:` loads at the WebEngine level, for example with a `URLStreamHandler` / user-agent
  stylesheet guard, so the CSP is not the only line of defence.

Effort: S.

### SR-04 — Opening a project loads every History body into memory on the JavaFX thread
**Severity: Medium** — likelihood medium (long engagements and large downloads through the proxy), impact medium
(the project freezes or hits OutOfMemoryError on open, so the evidence cannot be reached in the UI).

Evidence:
- `ui/MainApp.java:317` runs `engine.history.loadAll()` inside `start(Stage)` (`:83`), which is the JavaFX thread.
- `core/HistoryStore.java:75-90` blocks on the future, and `:198-206` runs `SELECT * FROM messages` and keeps every
  request and response BLOB.
- Bodies may be up to 64 MiB each (`core/Upstream.java:47`, `core/ProxyServer.java:84`, `:223`). On a project with
  a few hundred large responses this takes many seconds of a frozen window, or exhausts the heap. A hostile target
  controls response sizes.

Fix sketch:
- Load metadata only (`id, ts, tls, host, port, method, path, status, duration`, plus sizes) on a background thread,
  and fetch bodies on demand when a row is selected.
- Keep a bounded LRU of decoded bodies.
- Run the initial passive scan streaming from the database instead of from the in-memory list.

Effort: M.

### SR-05 — Rewrite Rules regexes run unbounded on the Netty event loop
**Severity: Low** — needs a user-written pattern with catastrophic backtracking plus a target response that triggers it.
Impact: one Netty event loop stalls, and every proxied connection on it with it.

Evidence:
- `core/RequestPipeline.java:109` (request) and `:137` (response) call `RewriteRules.apply…` synchronously. For proxy
  traffic this runs on the thread that completed the upstream future, which is a Netty event loop.
- `core/RewriteRule.java:90-108` only guards against `StackOverflowError`. Exponential backtracking that does not
  overflow the stack runs until it finishes.
- The query language already has a step-budgeted `CharSequence` (`query/QueryParser.java:494-509`), but it is not used
  here.

Fix sketch: wrap the input in the same budgeted `CharSequence` (abort and leave the message unchanged when the budget
is spent, then flag the rule in the Rewrite Rules tab), and/or hop the rewrite stage to a small bounded executor
like the extension hooks.

Effort: S.

### SR-06 — OOB tokens come from `ThreadLocalRandom`
**Severity: Low** — the impact is forged or confused OOB interactions (false findings). It needs an adversary who sees
some tokens (the target does, by design) and can reach the collector.

Evidence: `core/OobTokens.java:3,16-19` produces 12 characters (~62 bits) from `ThreadLocalRandom`, which is not a
cryptographic generator. Tokens are the only thing linking an interaction to a probe (`OobServer.java:365`, `:489`).

Fix sketch: use one `SecureRandom` instance and 16 or more characters.

Effort: S.

### SR-07 — Project folders and their databases are created with the default umask
**Severity: Low** — matters on a shared or multi-user machine. Impact: other local users can read captured cookies,
tokens and passwords.

Evidence:
- `core/HistoryStore.java:51` and `ui/ProjectChooser.java:120` call `Files.createDirectories` with default permissions.
  SQLite then creates `history.db`, `findings.db`, `audit.db` and the other databases with the process umask
  (typically 0644), and directories with 0755.
- By contrast the CA, logs and secret stores are 0600/0700 (`core/CertAuthority.java:220-274`,
  `core/DiagnosticsLogger.java:63`).

Fix sketch: create project directories with `CertAuthority.createPrivateDir` (0700). That alone protects the contents;
also tighten existing project directories when they are opened.

Effort: S.

### SR-08 — Extension approval hashes the file, then compiles a second read of it
**Severity: Low** — only someone who can already write the user's files can exploit it.

Evidence: `core/ExtensionManager.java:295-296` and `:336-341` compute the SHA-256 from the path. Then
`core/ScriptCompiler.java:84` reads the file again to compile. A change between the two reads is loaded under the old
approval.

Fix sketch: read the bytes once, hash those bytes, and compile the same bytes (pass the source string to the
compiler).

Effort: S.

### SR-09 — Session-rule retries run on an unbounded cached thread pool
**Severity: Low** — needs session rules and a target that triggers them on many concurrent responses. Impact: thread
growth and one macro run per triggered response (traffic amplification).

Evidence: `core/SessionAwareSender.java:28` uses `newCachedThreadPool`. Every triggered response runs a blocking macro
plus a retry on it (`:56-68`, `:86-110`).

Fix sketch:
- Use a bounded executor.
- Collapse concurrent refreshes for the same rule and host into one macro run (single-flight), then retry the waiters
  with its result.

Effort: S.

### SR-10 — The local OOB listener accepts events from any LAN host
**Severity: Low** — the impact is fake or noisy interactions. Combined with SR-06 this could produce false findings.

Evidence:
- `ui/MainApp.java:70-79` picks the LAN address, and `core/OobServer.java:117-140` binds DNS and HTTP there.
- In local mode there is no authentication (documented at `:30-32`), by design: the target must be able to reach it.

Fix sketch:
- Show the bound address and an "accept from" CIDR in the OOB tab (default: the current Scope's IPv4/IPv6 ranges plus
  loopback), and drop events from other sources.
- Bind to loopback when the scope contains only loopback targets.

Effort: S.

### SR-11 — Local CA has no path-length constraint, a 10-year lifetime and no rotation command
**Severity: Low** — matters only if `ca.p12` leaks. Impact: anyone with it can impersonate any site in the browser that
trusts it, for up to 10 years.

Evidence: `core/CertAuthority.java:350` (valid for 3650 days) and `:354` (`new BasicConstraints(true)` with no
`pathLen`). The only recovery path is "delete ca.p12 and ca.pass" in an error message (`:131`, `:149`, `:167`).

Fix sketch:
- Use `new BasicConstraints(0)`.
- Shorten the lifetime to 1–2 years.
- Add Settings → "Regenerate CA…" that explains that the old certificate must be removed from the browser.

Effort: S.

### SR-12 — GitHub Actions are pinned to major tags, not commit SHAs
**Severity: Low** — a supply-chain risk to the CI build only. The workflow has `permissions: contents: read`.

Evidence: `.github/workflows/build.yml:18,21,38,49` use `actions/checkout@v7`, `actions/setup-java@v6` and
`actions/upload-artifact@v7`.

Fix sketch: pin each action to a full commit SHA with a version comment, and let Dependabot propose updates.

Effort: S.

### SR-13 — WebSocket session-rule errors go to `System.err`, bypassing the redacting logger
**Severity: Info** — exception messages normally carry only host and port, but they bypass `DiagnosticsRedactor`.

Evidence: `core/WebSocketSessionRules.java:64`.

Fix: log through SLF4J like `SessionAwareSender` does, so the message is redacted.

Effort: S.

### SR-14 — Issue JSON export uses a hand-written JSON writer
**Severity: Info** — the escaping is correct (quotes, backslash and control characters), but it is a second JSON
writer next to `core/Json`.

Evidence: `core/IssueExport.java:11-37`, `:120-140`.

Fix: build the same structure as a `Map` and serialise it with `Json.writeIndented`.

Effort: S.

### SR-15 — Stand-alone scanner, access-check and token analyzer runs use non-daemon executors
**Severity: Info** — closing the window during a run can keep the JVM alive until the run notices the closed event loop.

Evidence: `core/ActiveScanner.java:134`, `core/AccessControlChecker.java:101`, `core/TokenAnalyzerEngine.java:100`
(`Executors.newSingleThreadExecutor()` with the default thread factory). The Scans queue already uses daemon workers.

Fix: use a daemon thread factory, or cancel the handles on shutdown.

Effort: S.

---

## Reviewed, no issue found

- **Proxy listener**: binds 127.0.0.1 only (`ui/MainApp.java:431`, `ui/SettingsTab.java:111`, the field is labelled
  "127.0.0.1 only").
  - Origin-form requests are refused with 400 (`core/ProxyServer.java:129-133`), so a DNS-rebound page reaching the
    port gets nothing back.
  - No CA-download or admin endpoint is served.
- **CDP (browser tab)**: both the configured host and every `webSocketDebuggerUrl` the endpoint reports must be
  loopback (`browser/CdpTargets.java:57-59`, `:71-79`, `browser/CdpClient.java:29`).
- **Secret files**: `ca.p12`, `ca.pass`, the upstream-proxy password and the OOB API key are written through
  `CertAuthority.writePrivate`, which creates the temp file 0600 and moves it atomically into a 0700 directory
  (`core/CertAuthority.java:220-274`, `core/UpstreamProxySecretStore.java:57`, `core/OobApiKeyStore.java:53`).
  - The logs directory is private (`core/DiagnosticsLogger.java:63`).
  - `UpstreamProxyConfig` has no `toString` that could print the password.
- **Logs and exports**:
  - `DiagnosticsLogger` redacts Authorization, Cookie and Set-Cookie headers, bearer tokens, JWTs, common credential
    parameters, PEM keys and well-known service tokens (`core/DiagnosticsRedactor.java:15-74`).
  - `SecretScanner` masks the values it reports (`:102-106`).
  - Issue and finding exports contain no raw evidence bytes.
  - The environment export leaves out secret values.
- **CSV injection**: every CSV export applies the `=+-@` / tab / CR guard (`IssueExport.csvCell`, used by
  `FuzzerResultExport`, `AuditLog.toCsv` and the findings CSV; `EnvironmentStore.csv`).
- **SQLite**:
  - Every value is a bound parameter.
  - Dynamic SQL only concatenates constant identifiers (`core/FindingStore.java:311`, `:400`, `:418`) or
    `PRAGMA user_version` numbers.
  - `audit.db` refuses UPDATE and DELETE with triggers.
- **Paths**:
  - Attachment names are sanitised and the target path must stay under `evidence/` (`core/FindingStore.java:277-285`).
  - Attachments are only listed, never opened by Harpoon.
  - Temporary projects come from `Files.createTempDirectory` (0700), and cleanup uses `Files.walk`, which does not
    follow symlinks (`ui/MainApp.java:637-652`).
- **Extension compilation**: `ScriptCompiler` compiles in a fresh `createTempDirectory` (0700), loads classes from
  memory and deletes the directory in `finally` (`core/ScriptCompiler.java:113-173`).
- **Parsers**:
  - XML pretty-printing disallows DOCTYPE and uses secure processing (`core/PrettyPrint.java:381-388`).
  - StAX has DTDs and external entities off (`core/insert/InsertionPoints.java:597-600`).
  - JSON goes through the bounded `core/Json` (8 MiB, depth 64, duplicate detection).
  - No Java serialisation or `XMLDecoder` anywhere.
- **Decompression and size caps**:
  - Display decompression reads at most 8 MiB (`core/RawHttp.java:186`, `:280-281`).
  - Decoder gzip is capped at 32 MiB (`core/Decoder.java:24`, `:519-526`).
  - WebSocket frames are capped at 8 MiB (`core/WebSocketTunnel.java:75`).
  - JSON pretty output is capped at 32 MiB (`core/PrettyPrint.java:43`).
- **Bounded lists**:
  - Logger keeps 2,000 entries (`ui/LoggerTab.java:52`).
  - WebSocket keeps 5,000 frames (`ui/WebSocketTab.java:47`).
  - Fuzzer stops at 50,000 combinations (`ui/FuzzerTab.java:536`).
  - OOB events are capped per token and in total (`core/OobServer.java:46`, `:274-298`).
  - The CA context cache is bounded (`core/CertAuthority.java:300-302`).
- **OOB DNS**: answers only names under its own base domain, with responses about the size of the query, so it is no
  open resolver or amplifier (`core/OobServer.java:322-374`).
- **Remote OOB API auth**: constant-time key comparison (`core/OobServer.java:553-564`). Transport is covered by SR-02.
- **WebView**: JavaScript disabled, popups refused, and any load Harpoon did not start is cancelled
  (`ui/BodyPane.java:135-149`). The CSP placement gap is SR-03.
- **Untrusted data stays data**: scope only changes through explicit user actions (`ui/ScopeTab.java:95`,
  `ui/SiteMapTab.java:91`, `ui/HistoryTab.java:173`). No response, frame or import path writes scope or settings.
- **Scope enforcement** (new in `20d24a7`): all target traffic passes `ScopeGuard` in `Upstream.send` and
  `WebSocketTunnel`. Untagged senders count as tool traffic, and the audit trail is append-only.
- **Build**:
  - The Gradle wrapper pins `distributionSha256Sum` with `validateDistributionUrl=true`.
  - The CI token is read-only.
  - Dependencies are exact versions.

## By design / accepted

- **Trust-all upstream TLS** is limited to target connections: `core/Upstream.java:88` and
  `core/WebSocketTunnel.java:178`, both through `InsecureTrustManagerFactory`.
  - It is not used for the remote OOB client, which uses JDK default trust (`core/RemoteOobClient.java:41`).
  - The local CA is never added to the JVM trust store, and nothing turns trust-all on for other clients.
- **Extensions are unsandboxed Java** with the owner's privileges. The trust decision is the owner's approval, which is
  why SR-01 matters.
- **History stores full traffic, including credentials, in plain text**, because replay needs the exact bytes. The
  mitigation is the folder permissions in SR-07.
- **The proxy has no authentication** (loopback only; single-user model).
- **The local OOB listener is unauthenticated** so targets can reach it; it only records data. See SR-10 for narrowing
  who may add events.

## Not verified

- Dependency versions (Jackson 2.22.4, Netty 4.2.19.Final, BouncyCastle 1.86, sqlite-jdbc 3.53.4.0, JavaFX 27.0.1,
  Shadow 8.3.5, javafx-plugin 0.1.0) were not checked against an advisory database. Run OSV-Scanner or OWASP
  dependency-check in CI.
- WebView network behaviour for SR-03 (no display available).
- Windows/macOS file-permission behaviour; POSIX was reviewed.

## Top 5 fixes, in suggested order

1. **SR-01**: keep extension approvals in `~/.harpoon` (owner-only), never compile or instantiate an extension from a
   project manifest without a local approval, and never instantiate disabled ones.
2. **SR-03**: put the Render CSP at offset 0 and strip external `href`/`xlink:href` after decoding character
   references. Small change, removes a passive request path that bypasses Scope.
3. **SR-02**: TLS with a pinned fingerprint for the OOB collector, refuse plain HTTP to non-loopback collectors until
   then, and add key rotation.
4. **SR-04**: load History metadata off the JavaFX thread and fetch bodies on demand.
5. **SR-05**: step-budget Rewrite Rules regexes and move the rewrite stage off the event loop. SR-06 (`SecureRandom`)
   is a one-line quick win worth doing alongside it.
