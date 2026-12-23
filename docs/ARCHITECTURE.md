# Harpoon Architecture Guide

Harpoon is a local-first, single-user HTTP/HTTPS pentesting proxy written in Java 25, JavaFX 27, and Netty 4.2. It intercepts, records, replays, and analyzes web application traffic for authorized security assessments.

This document details Harpoon's system architecture, request processing pipeline, threading guarantees, storage formats, extension workflows, and testing patterns.

For the project overview, build commands, and quick-start instructions, see [README.md](../README.md).

---

## 1. Component Map

The following diagram illustrates how incoming browser traffic flows through Harpoon's proxy core, extension points, dispatch engines, background workers, and UI presentations.

```
+----------------------------------------------------------------------------------------------------+
|                                           Browser / Client                                         |
+----------------------------------------------------------------------------------------------------+
                                      |                     ^
                     HTTP / HTTPS     |                     |    HTTP / WebSocket Responses
                     CONNECT / WS     v                     |
+----------------------------------------------------------------------------------------------------+
|                                            CORE RUNTIME                                            |
|                                                                                                    |
|  +--------------------+   +---------------------------------------------------------------------+  |
|  |   CertAuthority    |   |                             ProxyServer                             |  |
|  |  (~/.harpoon/ca)   |-->|   - ClientHandler (CONNECT MITM, HTTP/1.1 & HTTP/2 ALPN, Upgrade)   |  |
|  |  On-demand leaf CA |   |   - RawHttp wire transformations & stale length refresh             |  |
|  +--------------------+   +---------------------------------------------------------------------+  |
|                                     |                                   ^                          |
|                                     | (Normal HTTP)                     | (HTTP Upstream Responses)|
|                                     v                                   |                          |
|  +----------------------------------------------------------------------------------------------+  |
|  |                                Request Pipeline & Interception                               |  |
|  |   RewriteRules (applyRequest)  -->  ExtensionManager  -->  InterceptManager                  |  |
|  +----------------------------------------------------------------------------------------------+  |
|                                     |                                   ^                          |
|                                     v                                   |                          |
|  +----------------------------------------------------------------------------------------------+  |
|  |                            SessionAwareSender (RequestSender)                                |  |
|  |   - Evaluates SessionRules triggers against response                                         |  |
|  |   - Executes Macro sequences on worker pool (harpoon-session) & injects values                |  |
|  |   - Dispatches via Upstream (retries at most once)                                           |  |
|  +----------------------------------------------------------------------------------------------+  |
|                                     |                                   ^                          |
|                                     v                                   |                          |
|  +----------------------------------------------------------------------------------------------+  |
|  |                                     Upstream (Netty)                                         |  |
|  |   - HTTP/1.1 HttpClientCodec or pooled HTTP/2 stream multiplexing (H2Key)                   |  |
|  |   - Upstream proxy handler: HttpProxyHandler / Socks5ProxyHandler with auth                  |  |
|  |   - Remote DNS via NoopAddressResolverGroup when upstream proxy is active                    |  |
|  |   - InsecureTrustManagerFactory by default (opt-in per-host validation via TLS Profiles)       |  |
|  +----------------------------------------------------------------------------------------------+  |
|                                     |                                   ^                          |
+-------------------------------------|-----------------------------------|--------------------------+
                                      |                                   |
                                      v                                   |
+----------------------------------------------------------------------------------------------------+
|                             Target Server / Upstream Proxy (Optional)                              |
+----------------------------------------------------------------------------------------------------+

+----------------------------------------------------------------------------------------------------+
|                                      WEBSOCKET SUBSYSTEM                                           |
|                                                                                                    |
|  WebSocketTunnel.bridge:                                                                           |
|    Browser <-----------------------> WebSocketTunnel <---------------------> Target Server         |
|                                            |                                                       |
|                     +----------------------+----------------------+                                |
|                     v                                             v                                |
|        WebSocketInterceptManager                         WebSocketSessionRules                     |
|        (C2S / S2C live hold & drop)                 (S2C content macro triggers &                  |
|                                                      C2S {{variable}} injection)                   |
+----------------------------------------------------------------------------------------------------+

+----------------------------------------------------------------------------------------------------+
|                                    PERSISTENCE & BACKGROUND ENGINES                                |
|                                                                                                    |
|  HistoryStore:                                     Engines & Tools:                                |
|    - history.db (SQLite WAL mode)                    - ActiveScanner (manual audit + OOB triggers) |
|    - Single-threaded queue (history-writer)          - PassiveScanner & SecretScanner              |
|                                                      - CrawlerEngine (scoped page discovery)       |
|  Project Flat Files:                                 - FuzzerEngine (4 attack modes)             |
|    - scope.txt (Scope engine)                        - TokenAnalyzerEngine (token randomness)          |
|    - rewrite.txt (Rewrite Rules)                   - AccessControlChecker (privilege audits)     |
|    - session.txt (Macros & Session Rules)            - OobServer / RemoteOobClient                 |
|    - annotations.txt (Logger notes & colors)                                                       |
|    - notebook.txt (Saved requests vault)                                                          |
+----------------------------------------------------------------------------------------------------+

+----------------------------------------------------------------------------------------------------+
|                                      JAVAFX USER INTERFACE (MainApp)                               |
|                                                                                                    |
|   Traffic (Blue)   |   Attack (Red)    |    Recon (Green)   |   Analysis (Amber) |  Config (Gray)  |
|   ---------------- |   --------------- |    --------------- |   ---------------- |  -------------  |
|   HistoryTab       |   RequesterTab     |    SiteMapTab      |   AiAssistantTab   |  ScopeTab       |
|   ImportedTab      |   FuzzerTab     |    CrawlerTab      |   InspectorTab     |  ScopeGuardTab  |
|   InterceptTab     |   TokenAnalyzerTab    |    NotebookTab    |   DecoderTab       |  RewriteRulesTab|
|   WebSocketTab     |   AccessControlTab|    LoggerTab       |   DiffTab      |  MapRulesTab    |
|   LiveStreamsTab   |   IdentityMatrixTab|   ChecklistTab    |   JwtTab           |  SessionRulesTab|
|   BrowserTab       |   CollectionsTab  |                    |   IssuesTab        |  CookieJarTab   |
|                    |   (+ Mutation     |                    |   ScansTab         |  EnvironmentsTab|
|   (+ WS Replay     |    Matrix child)  |                    |   CustomChecksTab  |  ExtensionsTab  |
|    child tab)      |                   |                    |   GraphQlTab       |  OobTab         |
|                    |                   |                    |   OpenApiTab       |  TlsProfilesTab |
|                    |                   |                    |                    |  SettingsTab    |
+----------------------------------------------------------------------------------------------------+
```

---

## 2. Life of a Proxied Request

Every request intercepted by `ProxyServer` follows a deterministic lifecycle. Below is the precise path for plain HTTP, HTTPS MITM, and WebSocket upgrades.

### 2.1 CONNECT Handshake and Dynamic TLS MITM

When a browser connects via HTTPS:
1. **CONNECT Target Parsing**: The browser sends `CONNECT host:port HTTP/1.1`. `ProxyServer.ClientHandler.connect` parses the target authority (supporting IPv4, IPv6 brackets `[::1]`, and default port 443).
2. **200 Connection Established**: `ProxyServer` writes `HTTP/1.1 200 Connection Established` to the client.
3. **Pipeline Swap**: The initial `HttpServerCodec` and `HttpObjectAggregator` are removed from the pipeline.
4. **TLS or Plain**: The first byte from the client decides. A TLS handshake record (`0x16`) continues below; anything else is plain HTTP inside the tunnel (this is how browsers open `ws://` through a proxy) and gets the same request handling without TLS.
5. **Server SSL Context**: `CertAuthority.serverContext(hostName)` generates or retrieves a cached leaf certificate signed by Harpoon's local root CA (`~/.harpoon/ca.p12`). A Netty `SslHandler` is placed onto the pipeline.
6. **ALPN Protocol Negotiation**: `ApplicationProtocolNegotiationHandler` negotiates the protocol:
   - **HTTP/2 (`h2`)**: Installs `Http2FrameCodecBuilder.forServer()`, `Http2MultiplexHandler`, and per-stream pipelines with `Http2StreamFrameToHttpObjectCodec`, `HttpObjectAggregator(Upstream.MAX_BODY)`, and a dedicated `ClientHandler(hostName, portNumber, true)`.
   - **HTTP/1.1 (`http/1.1`)**: Installs `HttpServerCodec(16384, 32768, 8192)`, `HttpObjectAggregator(Upstream.MAX_BODY)`, and a `ClientHandler(hostName, portNumber, true)`.

### 2.2 Plain HTTP Proxy Requests

For plain HTTP (`host == null` in `ClientHandler`):
1. `ProxyServer.parseAbsoluteProxyUri(req.uri())` decomposes the absolute URI (e.g. `http://example.com/api?q=1`) into target host, port, scheme, and origin-form URI (`/api?q=1`).
2. The request URI is rewritten to origin form before processing.

### 2.3 Execution Pipeline (Step-by-Step Order)

Once the request is aggregated into a `FullHttpRequest`, `ProxyServer.process` executes the pipeline in this exact order:

```mermaid
flowchart TD
    A["Raw Client Bytes (rawWire)"] --> B["RewriteRules.applyRequest"]
    B --> C["ExtensionManager.applyRequest"]
    C --> D["RawHttp.refreshStaleContentLength"]
    D --> E{"InterceptManager.submitRequest"}
    E -- Dropped --> F["recordDropped (STATUS_DROPPED)\nClose Client Channel"]
    E -- Forwarded / Edited --> MR{"MapRules match or\nLive Stream?"}
    MR -- Map Local / Mock / Map Remote --> MResp["applyMapRule (Mock / Local / Remote)"]
    MR -- Streaming --> SResp["streamResponse (chunked live relay)"]
    MR -- Normal --> G["SessionAwareSender.send"]
    G --> H["Upstream.send (HTTP/1.1 or H2 Stream)"]
    H --> I["Target Response Wire (res)"]
    I --> J{"SessionRule Triggered?"}
    J -- Yes --> K["Run Macro on Worker Thread\nInject Value\nRetry Upstream.send (At most once)"]
    J -- No --> L["Return Response"]
    K --> L
    L --> M["RewriteRules.applyResponse"]
    M --> N["ExtensionManager.applyResponse"]
    N --> O["RawHttp.refreshStaleContentLength"]
    O --> RB{"InterceptManager.submitResponse\n(Response Breakpoint)"}
    RB --> P["Record Entry to HistoryStore\n(History, SiteMap, Logger, Scanners)"]
    P --> Q["RawHttp.parseResponse\nWrite to Client"]
```

1. **Request Rewrite Rules**: `RewriteRules.applyRequest(rawWire)` applies regex/literal substitution rules to headers and request bodies.
2. **Request Extensions**: `ExtensionManager.applyRequest(...)` invokes loaded `HarpoonExtension` plugins in registration order.
3. **Stale Length Refresh**: `RawHttp.refreshStaleContentLength(rawWire, modifiedWire)` checks if body length changed while `Content-Length` was left untouched. If so, updates `Content-Length` to avoid HTTP desync.
4. **Request Interception**: `InterceptManager.submitRequest(host, port, tls, wire, client)`:
   - If Intercept is enabled and matches the scope/rule, the request is held in `InterceptTab` for manual editing, forwarding, or dropping (and can optionally request holding the response).
   - **If dropped (`finalWire == null`)**: `ProxyServer.recordDropped` records the request into `HistoryStore` with `status = Entry.STATUS_DROPPED (-1)` and duration, then closes the client channel. The target is never contacted.
5. **Map Rules & Streaming Dispatch**: `ProxyServer.forward` checks `MapRules.match(...)` (serving `MOCK_RESPONSE` or `MAP_LOCAL` locally, or diverting `MAP_REMOTE` through the scope-guarded sender) and `canStream(...)` (streaming chunked/SSE responses via `streamResponse`) before normal buffered upstream dispatch.
6. **Session-Aware Dispatch**: `SessionAwareSender.send(...)` sends the request through `Upstream`:
   - If no session rules exist, passes straight to `Upstream.send`.
   - When response arrives, evaluates enabled `SessionRule`s matching the target host and response trigger (status code or regex).
   - If a rule matches, runs the associated `Macro` (ordered HTTP sequence) on the dedicated `worker` thread pool, extracts the token, injects it into the original request wire, and retries the request through `Upstream.send` exactly once.
7. **Upstream Target Transmission**: `Upstream.send(host, port, tls, requestWire)`:
   - If TLS, looks up or creates an HTTP/2 parent connection via `H2Key(host, port, proxyConfig)`.
   - If HTTP/2 is negotiated via ALPN, allocates an independent stream using `Http2StreamChannelBootstrap`.
   - If target selects HTTP/1.1, falls back to a dedicated pipeline with `HttpClientCodec`, `ReadTimeoutHandler(60s)`, and `HttpObjectAggregator(MAX_BODY)`.
   - If upstream proxy is enabled, wraps connection in `HttpProxyHandler` or `Socks5ProxyHandler` and delegates DNS resolution to the proxy via `NoopAddressResolverGroup`.
   - Retries connection failures at most once for idempotent/safe methods (`GET`, `HEAD`, `OPTIONS`).
8. **Response Rewrite Rules & Extensions**: `RequestPipeline.prepareResponse` applies `RewriteRules.applyResponse(res)`, `ExtensionManager.applyResponse(...)`, and `RawHttp.refreshStaleContentLength(...)`.
9. **Response Interception**: `InterceptManager.submitResponse(...)` holds the response in `InterceptTab` when a response breakpoint matches or the request opted to hold its response.
10. **Persistence & Fan-Out**: `ProxyServer.record(...)` creates an immutable `Entry` record and passes it to `engine.history.add(e, onEntry)`:
    - `HistoryStore` persists the record to SQLite `messages` / `meta` tables (spooling large bodies to `bodies/`) in the background.
    - `MainApp.recordEntry` fans out the persisted `Entry` (with its assigned database `id`) to `HistoryTab`, `SiteMapTab`, `LoggerTab`, `PassiveScanner`, and `SecretScanner`.
11. **Client Response**: `RawHttp.parseResponse(resWire)` writes the response back to the client channel. If connection is not keep-alive, closes channel after flush.

### 2.4 WebSocket Lifecycle

1. **Upgrade Detection**: When an HTTP request includes `Upgrade: websocket`, `ProxyServer.handleWebSocketUpgrade` routes it to `buildFinalUpgradeWire`.
2. **Upgrade Preprocessing**: rewrite rules, extensions, and `InterceptManager` are applied to the upgrade request itself before it touches the wire.
3. **WebSocket Bridge**: `WebSocketTunnel.bridge` connects to the target server, performs client handshake (`WebSocketClientHandshaker`), completes server handshake (`WebSocketServerHandshaker`), and attaches full-duplex relays.
4. **Frame Processing**:
   - Both C2S (client to server) and S2C (server to client) frames pass through `WebSocketInterceptManager` (permitting live hold, modification, or drop).
   - Text and binary data frames pass through `RewriteRules` and `ExtensionManager`.
   - S2C frames are inspected by `WebSocketSessionRules`: if a content rule triggers, its macro runs asynchronously, and the extracted value is substituted into subsequent C2S frames via `{{variableName}}`.
   - Frames are mirrored to `WebSocketTab` via `Engine.setWsFrameListener`.

---

## 3. Threading Model and Concurrency

Harpoon strictly segregates execution across three execution models to guarantee responsive UI interactions and deterministic network I/O.

### 3.1 Execution Realms

| Realm | Implementation | Responsibilities | Blocking Policy |
| :--- | :--- | :--- | :--- |
| **JavaFX Application Thread** | JavaFX UI Toolkit | Scene graph rendering, user input, table updates, tab switching. | **NEVER BLOCK**. Network I/O, database queries, diff computations, and rule compilation must run off-thread. Batch updates via `Platform.runLater`. |
| **Netty Event Loops** | `MultiThreadIoEventLoopGroup(NioIoHandler.newFactory())` | Non-blocking socket I/O, TLS handshakes, HTTP parsing, HTTP/2 multiplexing, WebSocket frame relay. | **NEVER BLOCK**. No database access, no file I/O, no thread sleep, no `CompletableFuture.join()`. |
| **Background Worker Pools** | Specialized Daemon Executors | SQLite batch writing, session macros, diff generation, scanner fuzzing, crawling, debounced disk auto-save. | Blocking I/O permitted. Dedicated thread names for clear stack traces. |

### 3.2 Purposeful Blocking Calls (`join()`, `sleep()`, `get()`)

Harpoon avoids arbitrary blocking. Where synchronous blocking or delays occur, they are strictly scoped to background worker threads for specific protocol and rate-limiting reasons:

1. **Session Macro Retries (`SessionAwareSender.java:99`)**:
   - `upstream.send(host, port, tls, newRequest).join()`
   - *Reason*: Session handling rules require the refreshed request to complete synchronously within the retry step.
   - *Safety*: Executes inside `SessionAwareSender.worker` (cached thread pool named `harpoon-session`), never on a Netty event loop or FX thread.
2. **Macro Step Sequencing (`Macro.java:66, 147`)**:
   - `upstream.send(host, port, tls, requestWire).join()` and `Thread.sleep(ms)`
   - *Reason*: A macro is an ordered chain of interdependent HTTP requests where step $N+1$ depends on headers or tokens extracted from step $N$. Steps are paced with a ~200 ms inter-request sleep.
   - *Safety*: Runs only on background worker threads.
3. **Crawler Pacing (`CrawlerEngine.java:213, 158`)**:
   - `upstream.send(...).join()` and `Thread.sleep(ms)`
   - *Reason*: The web crawler processes discovered URLs serially with a configurable pacing delay to prevent target server denial-of-service.
   - *Safety*: Runs on dedicated `crawler-worker` daemon thread.
4. **Active Scanner Checks (`ActiveScanner.java:344, 422`)**:
   - `upstream.send(...).join()` and `Thread.sleep(ms)`
   - *Reason*: Active vulnerability probes (SQL injection, path traversal, command injection, SSRF/OOB) must be sent sequentially per insertion point with rate-limiting pauses.
   - *Safety*: Runs on `active-scanner` background pool.
5. **Token Analyzer Token Sampling (`TokenAnalyzerEngine.java:133, 153`)**:
   - `upstream.send(...).join()` and `Thread.sleep(ms)`
   - *Reason*: Token randomness analysis requires collecting hundreds of sample tokens sequentially without overflowing target connection pools.
   - *Safety*: Runs on `token analyzer-worker` daemon thread.
6. **Access Control Role Audit (`AccessControlChecker.java:314, 320`)**:
   - `upstream.send(...).join()` and `Thread.sleep(ms)`
   - *Reason*: Replays baseline requests across candidate roles serially to prevent concurrency races on target user sessions.
   - *Safety*: Runs on `access-control-checker` background thread.
7. **History Store Bulk Load (`HistoryStore.java:77`)**:
   - `future.get()`
   - *Reason*: When `HistoryStore.loadAll()` is called, the caller synchronously waits for all pending insert operations in `ConcurrentLinkedQueue ops` to drain before loading records.
   - *Safety*: Called during project initialization; in `MainApp`, initial passive scanning of loaded entries is delegated to a separate background thread (`harpoon-initial-passive-scan`).
8. **Daemon CLI Keep-Alive (`CoreMain.java:14`, `OobServerMain.java:84`)**:
   - `Thread.currentThread().join()`
   - *Reason*: Headless CLI processes use this to prevent the main JVM entry thread from terminating while background Netty and server threads continue running.

---

## 4. Storage Architecture and Directory Layout

Harpoon stores configuration and engagement data strictly on the local filesystem across two distinct scopes.

```
~/.harpoon/                                  <-- Shared Global Directory (POSIX 0700)
├── ca.p12                                   <-- Root CA PKCS#12 keystore (0600)
├── ca.pass                                  <-- Random 32-char password for ca.p12 (0600)
├── ca.p12.bak / ca.pass.bak                 <-- Previous CA after "Regenerate CA…" (0600), replaced by the next one
├── .ca.lock                                 <-- Inter-process initialization lock
├── upstream-proxy.pass                      <-- Upstream proxy password (0600)
├── oob-api-key.pass                         <-- Remote OOB collector Bearer key (0600)
├── tls-secrets/                             <-- Per-host client keystore passwords (0600)
├── logs/                                    <-- Rotating redacted diagnostics logs (0700 / 0600)
├── checks/                                  <-- User global declarative checks (*.hcheck.json)
└── extension-approvals.json                 <-- Approved extension source hashes

<project-folder>/                            <-- Engagement-Specific Directory
├── history.db                               <-- SQLite message history & meta index (WAL mode)
├── bodies/                                  <-- Spooled message bodies > 1 MiB (BodyStore)
├── scope.txt                                <-- Target scope rules
├── rewrite.txt                              <-- rewrite rules
├── session.txt                              <-- Macros & Session handling rules
├── annotations.txt                          <-- Logger highlights & notes
├── notebook.txt                            <-- Saved requests / Notebook vault
├── savedfilters.txt                         <-- Named History filter presets
├── hosts.txt                                <-- Static DNS hostname-to-IP overrides
├── maprules.json                            <-- Map Local / Map Remote / Mock rules
├── cookies.json                             <-- Observed & edited Cookie Jar state
├── tls-profiles.json                        <-- Per-host TLS settings
├── ws-sessions.json                         <-- Saved WebSocket replay sessions
├── checklist.json                           <-- OWASP WSTG v4.2 checklist progress
├── requester.db                              <-- Saved Requester collections (SQLite)
├── environments.json                        <-- Named environments & variables
├── scans.db                                 <-- Active scan job queue (SQLite)
├── findings.db                              <-- Issue findings repository (SQLite)
├── checks/                                  <-- Project declarative checks (*.hcheck.json)
├── audit.db                                 <-- Append-only scope guard audit (SQLite)
├── actions.db                               <-- Append-only action policy audit (SQLite)
└── backups/                                 <-- Rotating pre-destructive ZIP backups
```

### 4.1 Global State: `~/.harpoon/`

The global directory (`Engine.defaultDataDir()`) is shared across all projects. On POSIX platforms, the directory permissions are forced to `0700` (`rwx------`) and secret files are forced to `0600` (`rw-------`).

- **`ca.p12` & `ca.pass`**: PKCS#12 keystore holding the self-signed 2048-bit RSA root certificate (`ALIAS = "harpoon-ca"`) generated by `CertAuthority.java`. `ca.pass` contains a cryptographically random password (`SecureRandom`). A new root is valid for two years with path length 0, and leaf certificates never outlive it. Settings shows its SHA-256 fingerprint and validity and offers "Regenerate CA…", which writes a new key, certificate and password and keeps the previous pair as `ca.p12.bak` / `ca.pass.bak`.
- **`upstream-proxy.pass`**: Stored by `UpstreamProxySecretStore.java`. Holds plaintext password for chained HTTP or SOCKS5 upstream proxies with owner-only file permissions.
- **`oob-api-key.pass`**: Stored by `OobApiKeyStore.java`. Holds the Bearer API key used by `RemoteOobClient` to poll events from a self-hosted `OobServerMain` VPS instance.

> [!IMPORTANT]
> Secrets (passwords, API keys) are **never** stored in Java Preferences or project files. They reside strictly in owner-readable files under `~/.harpoon/`.

### 4.2 Project Files: `<project folder>/`

Each testing engagement resides in a user-selected folder (`ProjectChooser.java`).

- **`history.db`**: Managed by `HistoryStore.java`. SQLite database configured with:
  ```sql
  PRAGMA journal_mode=WAL;
  PRAGMA synchronous=NORMAL;
  CREATE TABLE IF NOT EXISTS messages (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts INTEGER NOT NULL,
    tls INTEGER NOT NULL,
    host TEXT NOT NULL,
    port INTEGER NOT NULL,
    method TEXT,
    path TEXT,
    status INTEGER,
    request BLOB,
    response BLOB,
    duration INTEGER
  );
  ```
  Writes are batched up to 500 records (`MAX_BATCH_SIZE`) on the `history-writer` thread.
- **`scope.txt`**: Managed by `Scope.java`. Plaintext file listing target rules, one per line. Formats include domain (`example.com`, matching subdomains too), wildcard (`*.example.com`), exact IPv4 (`192.168.1.1`), IPv4 CIDR (`10.0.0.0/24`), and exclusion prefix (`!admin.example.com`).
- **`rewrite.txt`**: Managed by `RewriteRules.java`. rewrite rules for request/response headers and bodies with regex support.
- **`session.txt`**: Managed by `SessionRules.java`. JSON serialization of configured `Macro` definitions and `SessionRule` conditions.
- **`annotations.txt`**: Managed by `Annotations.java`. Maps history entry IDs to highlight colors and review notes. Debounced background auto-save.
- **`notebook.txt`**: Managed by `Notebook.java`. Stores saved requests with title, notes, and raw wire bytes. Debounced background auto-save.

### 4.3 Java Preferences

User UI preferences (`Preferences.userRoot().node("com/harpoon")`) persist non-secret desktop state:
- UI Theme (`Theme.DARK` vs `Theme.LIGHT`).
- Typography (font family, font size).
- Last selected project folder.
- Proxy bind port (default 8080).
- Upstream proxy settings (mode, host, port, username — password excluded).
- Remote OOB collector URL (API key excluded).

---

## 5. Developer Guide: How to Extend Harpoon

### 5.1 How to Add a New UI Tab

Follow the pattern of `HistoryTab` and `SessionRulesTab`:

1. **Create the Tab Class**: Extend `javafx.scene.control.Tab`.
   ```java
   package com.harpoon.ui;

   import com.harpoon.core.Engine;
   import javafx.scene.control.Tab;

   public final class MyFeatureTab extends Tab {
       public MyFeatureTab(Engine engine) {
           super("My Feature");
           setClosable(false);
           // Construct controls using Ui helpers:
           // setContent(new BorderPane(...));
       }
   }
   ```
2. **Wire in `MainApp.java`**:
   - Instantiate your tab inside `MainApp.start(Stage stage)`.
   - Pass required dependencies (`engine`, callbacks for cross-tab communication such as `sendToRequester`, `sendToDecoder`).
   - Group it into one of the 5 categories (`trafficGroup`, `attackGroup`, `reconGroup`, `analysisGroup`, `configGroup`) using `groupTab(...)`.
3. **Register in Smoke Tests**: Add your tab to `UiSmokeTest.buildAllTabs()`:
   ```java
   list.add(new MyFeatureTab(engine));
   ```
   Update the tab count assertion in `UiSmokeTest.everyTabBuildsAndTheSceneRendersInBothThemes()` (`assertEquals(42, tabs.size())`). This automatically subjects your tab to theme validation and the minimum 960x600 truncation guard test.

### 5.2 How to Add a Context Action

Context actions allow users to send requests between tabs (e.g. History -> Requester -> Fuzzer -> Decoder).

1. In the source tab (e.g. `HistoryTab.java` or `SiteMapTab.java`), declare a `MenuItem`:
   ```java
   MenuItem myAction = new MenuItem("Send to My Feature");
   myAction.setOnAction(a -> {
       Entry sel = table.getSelectionModel().getSelectedItem();
       if (sel != null) {
           sendToMyFeature.accept(sel);
       }
   });
   ```
2. Add the item to the `ContextMenu`:
   ```java
   table.setContextMenu(new ContextMenu(..., myAction));
   ```
3. Add optional keyboard shortcuts via `table.addEventFilter(KeyEvent.KEY_PRESSED, ev -> ...)` using `ev.isControlDown() || ev.isMetaDown()`.
4. Pass the handler `Consumer<Entry>` or `Consumer<String>` into the tab's constructor from `MainApp.java`.

### 5.3 How to Add a Persistent Store

To persist new structured data:
- **Never modify `history.db`** unless the task specifically targets `HistoryStore`.
- **For Structured Relational Data**: Create a new SQLite database inside `<project folder>/` (e.g. `mydata.db`):
  - Open via `DriverManager.getConnection("jdbc:sqlite:" + path)`.
  - Enable WAL mode: `PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL;`.
  - Create table with `CREATE TABLE IF NOT EXISTS`.
  - Track schema versions using `PRAGMA user_version`.
  - Process writes on a single background worker thread to prevent database locking.
- **For Plaintext / JSON Configurations**: Follow `Annotations.java` or `Scope.java`:
  - Provide `loadOrCreate(Path)` and `save(Path)`.
  - Use debounced background writes (`bindAutoSave`) to ensure disk I/O does not block the UI thread.
  - Project archive/export utilities must discover files dynamically, rather than hard-coding filenames.

### 5.4 How to Add a Setting

- **Non-Sensitive Setting** (toggle, timeout, layout):
  - Read/write via `Preferences.userRoot().node("com/harpoon")`.
  - Add control to `SettingsTab.java`.
  - Provide sensible defaults when preference key is absent.
- **Sensitive Credential** (token, password, key):
  - **Never** write to `Preferences`.
  - Store in a dedicated file in `~/.harpoon/<feature>.pass`.
  - Enforce `0600` permissions on POSIX using `PosixFilePermissions.fromString("rw-------")`.

---

## 6. Testing Infrastructure

Harpoon's test suite guarantees protocol accuracy, UI layout stability, and headless execution in CI environments.

### 6.1 `test` vs `uiTest` Tasks

```bash
./gradlew test          # Runs standard unit and protocol tests (excludes @Tag("ui"))
./gradlew uiTest        # Runs headless JavaFX smoke tests (@Tag("ui"))
```

- **`test`**: Tests core logic, ALPN negotiation, HTTP wire serialization, Rewrite Rules, session rules, SQLite history operations, and scanner heuristics.
- **`uiTest`**: Configured in `build.gradle.kts` to execute in an isolated JVM:
  - `-Dglass.platform=Headless`: Forces JavaFX to run on its embedded headless platform (no X11, Wayland, or xvfb required).
  - `-Dprism.order=sw`: Forces JavaFX Prism software rasterizer.
  - `-Duser.home=${buildDir}/ui-test-home`: Isolates `~/.harpoon` and Java Preferences from the host machine.
  - `--enable-native-access=ALL-UNNAMED`: Permitted JVM args for Java 25.

### 6.2 The Truncation Guard Test

`UiSmokeTest.noControlIsTruncatedAtTheMinimumWindowSize()` enforces Harpoon's visual contract:
- The minimum supported window dimension is **960x600**.
- The test instantiates all tabs via `buildAllTabs()`, applies both dark and light themes (`Theme.values()`), renders them at 960x600, and walks the node hierarchy (`walkForTruncation`).
- It checks that no button, checkbox, label, or table header has its text clipped or truncated with `…` (i.e. `actualWidth + 2 < prefWidth(-1)`).
- **Rule**: If controls do not fit horizontally at 960px width, enclose them in wrapping `FlowPane` containers, use `Region.USE_PREF_SIZE`, or utilize `Ui.placeholder` / `Ui.labeled` / `Ui.titled` helpers.

### 6.3 Headless UI Snapshotting

Because JavaFX runs with software rendering (`-Dprism.order=sw`), UI components can be rendered into offscreen raster images without a physical display:
```java
WritableImage image = node.snapshot(new SnapshotParameters(), null);
```
This enables regression testing of rendered visual states and charts in automated headless test runners.

---

## 7. Hard Architectural Invariants

The following engineering rules must never be violated in any pull request or refactoring:

1. **`RawHttp.parseRequest` and `parseResponse` Must Stay Verbatim**:
   - Harpoon is a pentest tool. Requester, Fuzzer, and active probes intentionally craft malformed `Content-Length` headers, conflicting `Transfer-Encoding`, and invalid protocol lines (e.g. for HTTP request smuggling and parser desync).
   - `RawHttp.parseRequest` and `parseResponse` preserve wire bytes exactly as provided.
   - The only place where stale `Content-Length` is recalculated is in `RawHttp.refreshStaleContentLength`, which is used strictly by `ProxyServer` when automated Rewrite Rules or extensions modify a proxy body.
2. **Never Block the JavaFX Application Thread**:
   - Never perform socket I/O, database writes, Myers text diffs (`DiffTab`), or script compilation on the FX thread.
   - Always dispatch UI mutations from background threads using `Platform.runLater`.
3. **JavaFX CSS Limitations**:
   - JavaFX CSS does not support `-fx-min-width: use_pref_size`.
   - Set `setMinWidth(Region.USE_PREF_SIZE)` explicitly in Java code.
4. **Single-User, Local-First Product Constraints**:
   - Zero vendor-hosted cloud dependencies, no automatic telemetry, no remote auto-updaters.
   - Target TLS certificates are intentionally not validated by default (`InsecureTrustManagerFactory`), allowing seamless testing of staging and lab environments.
   - Attack traffic must remain strictly user-initiated, rate-bounded, visible, and cancellable.

---

## 8. Verified Technical Limitations

The following limitations are verified directly in the codebase:

1. **64 MiB Maximum HTTP Aggregation (`Upstream.MAX_BODY = 64 * 1024 * 1024`)**:
   - Both `ProxyServer` and `Upstream` enforce a 64 MiB limit on aggregated HTTP requests and responses via Netty's `HttpObjectAggregator`. Requests or responses exceeding this threshold cannot be aggregated into a single `FullHttpRequest`/`FullHttpResponse`.
2. **Paged History Window Loading (`HistoryOpen` / `HistoryLoader`)**:
   - On project open, `MainApp` loads only the newest window (`HistoryLoader.DEFAULT_WINDOW`) of lightweight metadata/previews off-thread (`HistoryOpen.start`) and pages older entries on demand via `HistoryStore.pageOldestBounded`.
   - `HistoryStore.loadAll()` remains for legacy callers/benchmarks and loads all historical rows into heap memory, which causes high memory pressure on multi-hundred-thousand-entry projects.
3. **No HTTP/3 (QUIC) Support**:
   - `ProxyServer` and `Upstream` support HTTP/1.1 and HTTP/2 over TLS via Netty ALPN negotiation. HTTP/3 (QUIC) is not implemented.
4. **WebSocket Frame Payload Ceiling & Compression**:
   - `WebSocketTunnel.MAX_FRAME_PAYLOAD` limits individual WebSocket frames to 8 MiB (8,388,608 bytes).
   - `permessage-deflate` is negotiated independently per leg via `WsDeflate` when enabled in Settings so relays, History, and rules inspect plaintext; when disabled (`allowExtensions=false`), extensions are not negotiated.
   - Handshake responses (HTTP 101 Switching Protocols) are handled by Netty internals and are not individually recorded in `history.db`.
5. **Display Body Truncation (`RawHttp.MAX_DISPLAY_BODY = 8 * 1024 * 1024`)**:
   - When viewing decompressed responses in UI `BodyPane` editors, bodies exceeding 8 MiB are truncated for display to prevent freezing the JavaFX thread during text rendering. This limit applies only to UI rendering (`decodeBody=true`) and does not truncate wire data during replay.
6. **Unsandboxed Extensions (`ExtensionManager`, `ScriptCompiler`)**:
   - Extensions loaded as `.java` files are compiled on the fly with the JDK's `JavaCompiler` and execute with full JVM permissions within the Harpoon process. Only execute trusted extension scripts.

## 9. Feature Notes

These notes cover three features in more detail than the sections above: per-host TLS profiles, streamed response
bodies and the WebSocket replay workspace, and how they fit together.

### 9.1 TLS Profiles

TLS profiles are project settings in `tls-profiles.json`. Open Settings → Manage TLS profiles to add an exact host or wildcard suffix. Exact hosts win; longer wildcard suffixes win over shorter ones. Profiles support TLS 1.2, TLS 1.3, ordered ALPN, SNI, a PKCS#12 client identity and optional platform trust plus hostname validation. Validation stays off by default. HTTP/2-only profiles fail if ALPN does not negotiate h2; WebSocket upgrades require HTTP/1.1.

Passwords live in owner-only files under the global `tls-secrets/` directory, keyed by project path and host pattern. They are absent from project JSON and diagnostics. Blank password edits keep the existing password; removing a profile removes its password. Moving a project requires re-entering its passwords. Client keystores remain at the user-selected path and are not copied into the project. Contexts are prepared on a worker and atomically published. Saving settings closes pooled HTTP/2 connections, so new traffic uses the new settings. Active WebSocket tunnels keep their established TLS session.

History's Target certificate action and Requester's Target certificate button show the last chain observed for that target in this run, including subject, issuer, SANs, validity and SHA-256 fingerprints. This cache is bounded to 256 targets; viewing it makes no network request. It is not a historical certificate snapshot. The dedicated byte-exact HTTP/1.1 and HTTP/2 expert senders retain their own TLS implementations; profiles apply to normal Upstream and WebSocketTunnel traffic.

### 9.2 Streamed Response Bodies

Ordinary proxy responses stream immediately over a dedicated HTTP/1.1 upstream connection. HTTPS applies the shared per-host TLS profile (including client certificates and optional validation), with trust-all remaining the default; HTTP and SOCKS upstream proxies and the central scope guard are shared with Upstream. Downstream clients may use HTTP/1.1 or HTTP/2. No request is retried automatically on this path. The stream closes its dedicated connection when complete. Socket reads are limited to 64 KiB and wait for both the disk worker and downstream flush, so slow disks or clients apply backpressure.

HTTP/2-only TLS profiles, response rewrite rules, enabled extensions, applicable session rules or enabled interception select the existing aggregate path, with the existing 64 MiB limit. This conservative decision is made once per message; settings changed during a stream apply to the next message. Request bodies still use the existing request pipeline and its aggregation limit; this feature streams responses. Requester's send model is unchanged.

History spools messages above 1 MiB to the project's `bodies/` directory; Settings exposes the threshold and a shared disk quota (default 5 GiB). Captures keep a 64 KiB preview. Raw wire files retain chunk extensions, trailers and framing exactly; `.chunks` files contain the original chunk sizes as big-endian 64-bit integers, including the terminal zero. Chunk metadata is also bounded during capture and moves to disk if there are many tiny chunks. Small messages retain their wire framing inline. Quota exhaustion closes the stream with a visible failed status; it never silently truncates a completed record. Partial files are removed after cancellation and at the next open. Completed captures and their metadata count against the same quota.

History schema v3 adds nullable request/response references while retaining bounded previews in the original BLOB columns. Legacy `get`, `pageNewest(withBodies=true)` and `loadAll` readers materialize from disk on the history worker. The History loader uses the explicit preview API, and send-to actions load complete messages asynchronously. Materializing APIs intentionally allocate full byte arrays; use BodyStore.open/export for very large messages. The History body toolbar can load a larger display (capped at 8 MiB) or explicitly save the complete raw message with secrets without loading it into memory. The export button names this opt-in so credentials are never included by an ambiguous save action. RawHttp.parseRequest/parseResponse are unchanged.

Traffic → Live responses displays the latest 64 KiB of UTF-8 SSE events at 5 Hz, preserving split UTF-8 characters. The stream list is bounded to 64 previews. Cancel stream closes the connection and removes its unfinished capture. Clear history cancels active streams and deletes owned body files after the existing backup operation; temporary-project cleanup already recursively discovers and deletes this directory. Body files contain the same sensitive raw traffic as history.db and are stored in the project with owner-only directory access.

Validation: `./gradlew test uiTest streamingTest --offline`. The separate streamingTest transfers a real synthetic 1 GiB download through Engine/ProxyServer with `-Xmx128m` and paranoid Netty leak detection; it is excluded from ordinary test. Tests also cover quota failure, clear/cancel races, exact chunk/trailer reload, migration and live SSE display/cancellation.

### 9.3 WebSocket Replay

Open a captured upgrade in History → WebSocket Replay, or choose New replay workspace in the WebSocket tab. Opening, importing and loading templates never connect or send frames. Edit the explicit host/port/TLS destination and the origin-form GET handshake, including Origin, cookies, Authorization and custom headers, then click Connect / reconnect. Netty owns the key/version/Upgrade headers and validates the upgrade response. Compression extensions remain disabled. Replay shares URI/header policy, upstream TLS and HTTP/SOCKS proxy configuration with the live tunnel; its connection is independent of the browser. The live interception and relay path is unchanged.

Messages offers UTF-8 and editable hexadecimal payloads, text/binary/ping/pong/close frames, an ordered sequence and a delay before each frame. Binary bytes are retained exactly. A close payload may be empty or start with a two-byte network-order code followed by a UTF-8 reason. The receive log includes both directions and all control frames; incoming pings are acknowledged automatically. Select a received frame to view it with BodyPane or copy its bytes to the composer. Fragment continuations are visible but cannot be composed separately.

Every connection and manual frame checks the central scope guard as Requester traffic, including frames sent after a scope change. There are no retry/reconnect loops. Connections are limited to one attempt per 250 ms and manual sends to 20 frames/second. Sequences enforce at least 50 ms between frames, honor delays up to 60 seconds, and can be cancelled. Disconnect, tab close and Engine shutdown release connections and pending sequences. Writes and handshakes have 15-second deadlines. A frame is limited to 512 KiB (also keeping its base64 encoding within the shared JSON string limit); sequences are limited to 1000 frames / 4 MiB. The receive queue and displayed log each retain at most 1000 frames / 8 MiB and refresh in batches at 5 Hz. Large received payloads have a bounded display preview; copying retains their complete captured bytes.

Named templates and sequences live in owner-only `ws-sessions.json`, schema version 1, using the existing bounded Json codec. There are at most 100 named sessions, and the document is limited to 8 MiB. Ordinary saves mask recognized credentials in the handshake and text payloads. The explicit Save credentials and text secrets checkbox keeps them when the user requests it; binary payloads are preserved. Loading a template disconnects the old connection and requires an explicit Connect. Project-file I/O runs on virtual workers; target frames cannot change a template, destination or settings.

Validation: `./gradlew test uiTest --offline`. Local echo-server tests cover editable Origin/cookies, text and binary round trips, ping/pong, exact close codes, reconnect, scope changes, cancellation, invalid controls/UTF-8 and saved-session reload/redaction. The replay workspace is registered in both-theme and 960×600 UI smoke checks. No external browser or remote target is required for these checks.

### 9.4 How They Work Together

This note describes how per-host TLS profiles, streamed response bodies and WebSocket replay work together. Streaming HTTP responses, normal Upstream sends, browser WebSocket tunnels and replay connections all use the same TlsContexts policy and client identity. Streaming and replay propagate the profile name and a sanitized failure reason. Viewing a cached certificate never connects to the target.

The response streaming transport uses a dedicated HTTP/1.1 connection. A TLS profile that requires HTTP/2 selects the existing aggregate sender, as do response rewrite/extension/session/intercept consumers; that path retains the 64 MiB limit. Default traffic still streams, including TLS traffic with a compatible per-host client certificate. The dedicated raw HTTP/1.1 and HTTP/2 expert senders retain their own TLS implementations.

CombinedTlsTransportTest runs a local mutual-TLS origin and proves that the same PKCS#12 identity works for streamed HTTP and binary WebSocket replay. It then turns validation on and proves both transports reject the self-signed origin with a profile-specific error. Feature-specific tests cover the rest of the behavior; all three new workspaces/settings are registered in the combined 960×600 and both-theme smoke tests.

Run `./gradlew test uiTest streamingTest --offline` with JDK 25. No external target, browser, new dependency or display is needed. Sections 9.1 to 9.3 give the storage formats, controls and bounds.
