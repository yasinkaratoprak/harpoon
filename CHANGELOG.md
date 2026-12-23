# Changelog

All notable changes to Harpoon are listed here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added
- Passive scan: error details (stack traces, PHP/.NET/SQL errors), directory listings, password forms and Basic authentication over HTTP, session tokens in URLs and mixed active content. A `--fail-on` run may report more than before.
- Scan jobs and CLI plans can run the enabled custom checks (checkbox in the scan dialog, `"customChecks": true` on a scan step); active ones only when marked safe, on GET/HEAD, within the job's request budget.
- Requester: a Cancel button for a request that is waiting for its response.
- A notice in the window when collections, tags or environments cannot be saved.

### Fixed
- Requester keeps every exchange when you go back and send again, and names findings and saved requests after the tab.
- Ports outside 1-65535 are refused with a message; they could leave Requester and Fuzzer unusable. An invalid upstream proxy is no longer saved.
- Fuzzer sends requests over 400,000 characters complete, and opens results in Requester with the target that was attacked.
- Intercept and WebSocket: "Forward all" and switching off now send your edits.
- Local/Mock rules: the Enabled box, Remove, Up and Down work after a rule was switched on or off.
- Cookie jar, Collections, OOB, Extensions and the audit trail keep selection, form or sort order while they update.
- JWT shows the decoded header unchanged, search finds the right text after an edit, and Clear in Diff stops a running comparison.
- AI assistant, OOB and OpenAPI show the actual reason of an error.
- Empty tables and trees say what to do next; scan states are readable in the light theme.
- Backups and Clear history finish while the project keeps recording traffic.
- A project above the archive limits is refused at once instead of after copying gigabytes to the temporary folder.
- Opening the same old project from two places at once no longer breaks History, findings or the audit trail.
- Saving findings stays fast in projects with thousands of them.
- A backlog of large messages no longer exhausts memory and loses History entries.
- History keeps working after an error in a single read or write, and closing Harpoon during a long write no longer loses queued entries.
- Responses whose header lines end with a bare LF are accepted instead of answered with 502.
- A WebSocket target that cannot be reached or fails the handshake is answered with 502 and the reason.
- Active scan: fewer false findings for encoded reflections, pages that mention SQL, WAF delays and block pages, and `Location` headers without a redirect status.
- Active scan: finds script-context reflections, more database errors, directory traversal behind common filters and scheme-relative open redirects.
- Active scan, custom checks and access control tests no longer send `If-None-Match` or `If-Modified-Since` from the recorded request, which hid findings behind a 304.
- Access control test and identity matrix: login forms are recognised, a sign-in link is no longer taken for a refusal, and session rules that log the recorded user in do not affect the result.
- Session macros: tokens with `+`, `&` or HTML entities reach the server unchanged, and a login that extracts nothing no longer overwrites the credential.
- Session rules replace the credential in every matching header line, and a slow login macro no longer holds back responses of other hosts.
- OAuth2: a refresh answered with an HTML error page falls back to client credentials.
- Cookie jar: cookies typed for `bücher.example` or `example.com.` are sent, and requests with bare LF line endings keep their body.
- A cookie jar, extension list or OAuth secrets file that cannot be read is no longer replaced by an empty one; a damaged file is kept with `.corrupt-` in its name.
- Extensions: reloading an edited extension keeps its settings, and a project's extension list can no longer grant a capability the extension does not ask for.
- OOB: URLs show the loopback address when the configured one is not on this computer.
- DNS overrides and network shaping are saved in one step, so they are never read half-written.
- Passive scan: more directory listings and stack traces are recognised, and words and paths are no longer reported as secrets.
- Crawler: follows meta refresh and lists forms with an unquoted action.
- Token Analyzer: repeated tokens lower the entropy estimate.
- Fuzzer: number ranges near the limits of 64-bit integers, cartesian attacks with an empty payload set and markers that span lines work; payload rules can be moved during an attack, and attack names with a colon can be saved on Windows.
- Pasted curl commands may contain host names with an underscore and Windows line breaks.
- Mutation Matrix: the CSV export no longer cuts the header column.
- Raw requester: late bytes of the previous response are no longer shown as the next one, and a `100 Continue` between two writes no longer cuts off a slow final response.
- HTTP/2 expert view: server settings from several SETTINGS frames are merged.
- Collections: a request sent at the moment Cancel is pressed is cancelled too.
- Browser crawler: URLs with characters such as `{ } | [ ]`, non-ASCII start URLs and hosts with an underscore are crawled instead of blocked.
- Browser crawler: redirects and frames no longer use up the page limit, and a page skipped during a long delay no longer stops the crawl.
- Browser state: stored items named `key`, `length` and similar are read and kept in snapshots.
- Browser launcher: Firefox on Windows is tracked until it closes, so its profile is not deleted while it runs.
- `harpoon run` exits with 3 after Ctrl+C or SIGTERM and after an out-of-memory error, as documented; `crawl` accepts hosts with an underscore.
- Actions: nothing runs after the project is closed, and every action has its own `auditId` in `actions.db`.
- Project archives: export refuses files whose names differ only by case, because such an archive could not be restored.
- Request bodies keep their CRLF line breaks (multipart, chunked, binary) when a message is opened as text, also after an edit in Requester.
- A bracketed IPv6 address with a port is refused as a scope rule, proxy client or listen address instead of becoming a different address.
- Scope rules with a trailing dot, which never matched, are reported as invalid.
- A one-shot scope override lets exactly one request through, also with concurrent sends.
- WebSocket: no `Origin` header is added to upgrades sent without one, `client_no_context_takeover` and repeated protocol or extension headers are handled, and frames still waiting are sent before a tunnel closes.
- Intercept no longer holds a message whose breakpoint check ends after Intercept was switched off.
- Repeated identical `Content-Length` headers are updated together; conflicting ones are sent as written.
- Large UTF-8 responses stay readable when the display is cut at 8 MiB.
- Map Remote keeps the slash after a replaced prefix; mocked 1xx, 204 and 304 responses have no body.
- HTTPS interception works for IPv6 hosts with a zone, and latency shaping no longer piles up timers.
- Findings added while a project is still loading, right after "clear", or after a failed write are no longer lost.
- Audit trail: rows that could not be written are counted as lost, and closing a project no longer leaves `audit.db` open.
- HAR import: decoded request bodies are no longer sent with the `Content-Encoding`, `Transfer-Encoding` and length of the encoded ones, IPv6 hosts match recorded ones, and `http/1.1` is written as `HTTP/1.1`. URLs of IPv6 hosts are shown and exported with brackets.
- OpenAPI import: repeated YAML aliases can no longer fill the memory, and a media type with line breaks cannot add headers.
- GraphQL: plain HTTP requests with `{ }` in the query can be opened.
- **Open browser** in History and Intercept (also in the command palette): starts a browser with a temporary profile that uses Harpoon's proxy. The browsers Harpoon starts now trust its certificate by themselves (Firefox when `certutil` is installed).
- The command palette opens more than once per session.
- Tunnels no longer hang when a client sends its first bytes together with CONNECT or the SOCKS5 connect request.
- A target's early answer (413, 401) to a large upload reaches the client instead of a 502.
- Header and body filters search rows that arrive later in full and in the background, so matches beyond the preview are found.
- Editing a value in the JSON tree no longer changes other numbers in the body.
- Token Analyzer sends letters such as ş and ğ as UTF-8 instead of `?`.
- Access Control, Identity Matrix, Token Analyzer and Fuzzer keep CR and control characters of a request body.
- OpenAPI: selecting an operation keeps the server URL you typed (another document clears it), an outdated edited preview is no longer silently replaced, and searching keeps the current operation and its edits.
- Intercept and held WebSocket frames: an edit changes only what was edited. CR and control characters stay, and WebSocket payloads that are not UTF-8 are edited as hex.
- "Copy as cURL" sends the captured request: bodies that start with `@` (curl read a local file), `[]` and `{}` in URLs, dot segments, HEAD and empty headers.
- Cancelling the name prompt of a scan no longer starts the scan, and cancelling "Import OpenAPI…" no longer causes an error.
- OOB: switching between the local listener and a remote collector clears the addresses of the old one.
- Requester: back and forward also update the Raw and HTTP/2 views, so a request no longer goes to the host of another entry, and the Hex tab shows the bytes that will be sent.
- The error page in the browser says in plain words when a site cannot be reached, its name is unknown, or the request was cancelled.
- "Clear history" while older rows are still loading no longer brings deleted rows back.
- Intercept: the auto-forward time is taken on Enter or when the field is left, not after each digit.
- Fuzzer: a saved attack cannot be loaded into a running one.
- Checks: one request that cannot be read is skipped and no longer ends the run.
- GraphQL: all operations of a large schema are listed.
- Diff: a text shown shortened is read-only, so an edit no longer drops its hidden rest.
- Environments: a value is masked as soon as it is marked secret, and a double-click asks for it once.
- The body of the HTTP/2 editor can be changed in Raw only; what was typed in Pretty or Hex was lost.
- AI prompts and the diagnostics log mask passwords and tokens in nested JSON to their end, also when they contain quotes or backslashes.
- Notes proposed by the AI assistant keep `*` and backticks.
- Checks with out-of-band callbacks no longer stop waiting for them when the requests themselves take long.
- WebSocket replay never sends a second close frame, also when the server answers the first one at once.
- Checklist: changing the status or the linked entries keeps a note that is not saved yet, and the filter works in Turkish.
- Findings: the same CWE or OWASP category can be given to several findings in a row.
- Browser state: "Clear area" clears only the origin named in the question, a late answer is not shown for another tab, and selecting a row no longer reveals a masked value.
- The diagnostics log works in folders with `%` in their name, and masks tokens with long (RSA) signatures.
- A backup no longer locks the project while it starts, which could lose History entries on a slow disk.
- Clear history removes the stored bodies on Windows also while one of them is open, and reading an entry just before it no longer fails.
- Opening a project whose body files are missing reports an error instead of waiting forever, and a full disk no longer leaves partial body files behind.
- Remote OOB collectors under a path (`https://host/oob`) are reached there, also with an upper-case scheme.
- A request edited in Intercept is recorded in History with its new method, path and content, also when it fails, and Map Local, Map Remote and Mock rules look at the edited request.
- A tunnel (`CONNECT`) or WebSocket opened right behind another request on the same connection no longer hangs.
- HTTP/2 targets: a failed request is repeated once at most, not twice, and a request that finds its connection closed uses a new one.
- Large HTTPS downloads no longer reach the browser with parts swapped, and a slow client no longer makes the response pile up in memory.
- HTTP/2 targets may send more than 64 KiB ahead; many parallel downloads no longer fail with 502.
- Slow uploads and paused downloads are no longer cut off after 60 seconds, and quiet event streams stay open.
- Trailers are passed on, and 304 and HEAD answers no longer get `Content-Length: 0`, when responses are held for rules.
- WebSocket handshakes are recorded with the target's answer; large refusals no longer close the connection.
- `Upgrade: h2c` is no longer forwarded.
- CLI: unknown plan keys and malformed scope rules are errors (exit 2); a crawl whose start page cannot be fetched is an error (exit 3).
- Slow regular expressions on responses (Fuzzer, Token Analyzer, macros) are stopped after 500 ms.
- Crawler and Scans keep the selected row while a job runs.
- Decoder: Clear also empties the input. Scope tester: IPv6 addresses are understood. Error messages no longer say "null".
- OOB: a connection that never finishes its request no longer blocks other callbacks or the collector API.
- OOB: DNS lookups with labels in front of the token (`$(whoami).<token>.<domain>`) are recorded and answered.
- Extensions: an extension whose one hook always fails is quarantined even when its other hooks succeed, and a burst of parallel requests no longer quarantines a working one.
- Extensions: a static initialiser that throws is reported as a load failure and no longer stops the other extensions from loading.
- Extensions: reloading a file whose extension name changed replaces the old version instead of running both.
- Extensions: the project's extension list stays complete when it is saved while extensions are still loading, and an extension still compiling when the project closes is not started.
- OpenAPI: `deepObject` parameters without `explode`, 3.1 type lists such as `["array","null"]` and arrays in form bodies are serialized correctly.
- Markdown reports: a line of equals signs in finding text no longer creates a heading.
- Log and AI preview redaction masks long, heavily escaped values completely.
- A CONNECT or SOCKS5 tunnel whose client sends nothing is closed after 30 seconds.
- "Password form over HTTP" is no longer reported because of another form on the page.
- Environment files that are only temporarily unreadable are left in place; changes are not saved until the project is opened again.
- Requester collections: opening a new or old project file from two places at once no longer loses the saved collections of one of them.
- HAR: header bytes survive export and import when the URL contains non-ASCII text.
- Passive scans still queued are finished when the application closes, and clearing findings also drops queued ones.
- The diagnostics log file is closed when the last engine using it closes, so a closed project folder can be moved or deleted on Windows.
- A SQLite store whose database cannot be opened (for example a corrupt file) now closes the connection, so the file can be set aside.
- Rule, note and scope files are written with LF line endings on every OS.
- The browser crawler retries the DevTools connection while a slow browser is still starting, instead of failing after one 5 second handshake.
- An engine that fails to start (for example on a corrupt `history.db`) closes the diagnostics log and everything else it had opened.
- `ws://` and plain HTTP inside a CONNECT tunnel are proxied and recorded instead of dropped.
- Raw non-ASCII bytes in a request path or query reach HTTP/1.1 targets unchanged.
- Proxied requests without a body no longer gain a `content-length: 0` header.
- Header names and values that break the HTTP grammar (`X[]: 1`) pass through the proxy instead of giving a 400 or 502.
- A malformed upstream response is reported as an error, not as an empty response.
- History and the cookie jar use the final response when the server sends a 1xx first.
- An answer sent before the upload is read (413, 401) reaches the browser instead of hanging.
- A rule that makes a message unsendable gives a 502 instead of a hanging browser.
- HTTP/2 header lists up to 64 KiB are accepted from browsers and targets.
- Requests above a target's HTTP/2 stream limit wait instead of failing.
- Crawler: links resolve like in a browser (`&amp;`, `?query`, `<base>`, unquoted, spaces, non-ASCII), in-scope redirects are followed, and a form target that is also linked is visited.
- Secret scan: finds secrets in JSON, temporary AWS keys and fine-grained GitHub tokens; no AWS false positive inside base64.
- Active scan: probes always go into the right parameter.
- Active scan: the traversal check requests real system files and ignores soft-404 pages.
- Active scan: a target that does not answer is reported as an error instead of clean; the CLI honours the profile's skip pattern and body limit.
- Passive scan: ineffective HSTS and X-Frame-Options values are reported, a CSP in a meta element counts, and redirects, 304s and deleted cookies are no longer flagged.
- Fuzzer: a response regex that fails no longer leaves the run unfinished, and Stop sends no further request.
- Access control and Identity Matrix: every header line of an overridden name is replaced.
- Tables sort numbers by value and findings by severity; Issues, WebSocket, Crawler, Access Control and Collections results keep their sort order as rows arrive.
- Issues and Notebook keep the selection and unsaved text when new findings or notes arrive.
- Closing a Fuzzer, Requester or Mutation Matrix tab stops its attack, raw connection or run, also with Ctrl/Cmd+W and "Close tab".
- Fuzzer sends the selected environment's values, allows one attack per tab, and reports when an attack was stopped.
- Site Map keeps collapsed hosts collapsed and shows the latest exchange after reopening a large project.
- Dialogs open in front of the window they belong to and follow the theme.
- Passive and secret scanning of live traffic no longer blocks the window.
- The Crawler lists the pages of crawls that finish quickly.
- The JSON editor is available for a body typed into the request.
- Hints, the Fuzzer result filter and Access Control's Remove buttons are readable in small windows.
- HAR import accepts archives as Chrome and Firefox write them: HTTP/2 and HTTP/3 entries become requests that can be sent again, and WebSocket entries, unescaped URL characters and odd sizes no longer reject the file.
- HAR export no longer stops at a br, zstd, damaged or empty compressed body, or at a URL with payload characters.
- Pasted curl commands may contain empty headers (`Name;`), empty bodies and unescaped URL characters.
- Requester collections and tags are no longer overwritten when their database is locked, and are saved again after a corrupt one is moved aside.
- A damaged environments file is kept aside instead of being overwritten.
- Project files are replaced in one step, so a crash cannot truncate them, and failed saves are logged. These files are now readable by their owner only.
- One message that cannot be stored no longer drops the other History entries written with it.
- `body:` and `header:` queries find non-ASCII text such as Turkish letters, in any case.
- Diagnostics logs and AI previews mask credentials in JSON, nested JSON and XML elements.
- CLI: `crawl` keeps the query of its start URL, and NDJSON output is ASCII-safe in any locale.

### Changed
- CI: the Windows job now fails the build like Linux and macOS.
- Active scan: a reflected parameter is MEDIUM only when markup characters work where they land; encoded, non-HTML and header-only reflections are LOW.

## [0.1.0] - 2026-12-14

### Added
- First public version: intercepting proxy (HTTP/1.1, HTTP/2, WebSocket), history, Requester,
  Fuzzer, Token Analyzer, Decoder, Diff, Scope and Scope Guard, rewrite and map rules, site map,
  crawler, passive and active scanner with `.hcheck.json` custom checks, extensions, OOB
  (local and remote collector), session macros, access-control matrix, JWT, GraphQL, OpenAPI,
  HAR, SARIF and DefectDojo export, reports, headless plan runner and AI assistant.
- `SECURITY.md`, `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, issue and pull request templates.
- `.editorconfig` and `.gitattributes` (LF everywhere, CRLF for `.bat`).
- CI: Linux, macOS and Windows matrix, Gradle wrapper validation, JaCoCo coverage summary.
- Security workflow: CodeQL, OSV-Scanner on a CycloneDX SBOM, gitleaks.
- Weekly `perfTest` and `streamingTest` runs.
- Release workflow: tag push builds the jar, `.deb`/`.dmg`/`.msi`, SBOM and checksums into a draft release.
- Dependabot now also updates Gradle dependencies.
- `jpackage`: Linux icon, Windows menu/shortcut/directory-chooser options.
- `harpoon-oob-collector.jar` (`./gradlew oobCollectorJar`): the remote OOB collector without JavaFX or Netty, attached to releases.
- CLI: `import` with `"format": "openapi"` now loads the operations (it was skipped with a warning); an optional `server` field picks the base URL.
- OOB tab: certificate fingerprint field and an explicit "Allow plain HTTP" option for the remote collector.
- Token Analyzer: FIPS 140-2 monobit, poker, runs and long-run tests on the collected samples.
- Settings: the proxy can listen on all network interfaces for testing a phone, tablet or VM. It is off by default, needs a confirmation, admits only an allowed client list (private networks by default) and shows a warning bar while on; it resets to loopback on restart.

### Changed
- Each new local CA gets its own name, `Harpoon CA <date> <tag>`, so roots can be told apart in a trust store. Existing roots keep theirs.
- The per-host certificate cache drops the least recently used host when full, instead of emptying itself.
- Exports and project archives take the version from the build instead of a literal in the code.
- Failed listeners, broken intercept rules and failed saves of map rules, cookies and secrets are now logged instead of silently ignored.
- Test classes named after old fix rounds are renamed or split by behaviour; the short TLS, streaming and WebSocket notes are now part of `docs/ARCHITECTURE.md`.
- Shadow plugin 8.3.5 → 9.6.1; the Gradle 9 `archives` workaround is gone.

### Security
- SR-02: the remote OOB collector serves its API over HTTPS with a self-signed certificate whose fingerprint the client pins; plain HTTP to a remote collector needs an explicit opt-in. The API key is read from `HARPOON_OOB_API_KEY` or `--api-key-file` instead of the command line.
- Values taken from traffic (host names, macro names, error text) are escaped before they are logged, so a crafted request cannot add fake log lines (CodeQL `java/log-injection`).
- An extension's quarantine and the reason logged for it are now read under one lock (CodeQL `java/toctou-race-condition`).

### Fixed
- Active scan, time-based SQLi: the single `OR SLEEP(5)` payload (MySQL only, ran once per row and widened the result set) is replaced by single-shot `AND` payloads for MySQL, PostgreSQL and SQL Server, in string and numeric contexts. The finding names the engine and context.
- Active scan, error-based SQLi: also tries a double quote, and knows more database error messages.
- Passive scan: a CSP `frame-ancestors` directive counts as clickjacking protection; cookies without `SameSite` (info) or with `SameSite=None` (low) are reported; cookies being deleted are not reported.
- README: local OOB listener defaults are UDP 8853 / TCP 8888, not 53 / 8080.
- README: the proxy listener port is configurable, the interface is not (always `127.0.0.1`).
- README: Token Analyzer description now matches what it computes.
- README and Scope tab: scope rules accept IPv6 addresses and IPv6 CIDRs, not only IPv4.
- Security review: SR-12 notes the later `setup-java` bump.

[Unreleased]: https://github.com/yasinkaratoprak/harpoon/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/yasinkaratoprak/harpoon/releases/tag/v0.1.0
