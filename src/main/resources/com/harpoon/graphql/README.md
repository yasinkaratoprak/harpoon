GraphQL workbench
=================

Sources checked 2026-11-02:
- GraphQL introspection: https://graphql.org/learn/introspection/
- Queries, selection sets, aliases and variables: https://graphql.org/learn/queries/
- Passive endpoint signals and standard introspection:
  https://portswigger.net/web-security/graphql
- Jackson release metadata (latest stable Jackson 2.x: 2.22.4):
  https://repo.maven.apache.org/maven2/com/fasterxml/jackson/core/jackson-databind/maven-metadata.xml

The bundled introspection query uses the standard __schema/FullType/InputValue/
TypeRef shape. It retrieves type definitions, fields, arguments, input fields,
enums and possible union/interface types. Type wrappers are queried eight levels
deep. Unsupported/truncated wrappers fail validation rather than guessing types.
No GraphQL runtime/library is required. Subscriptions are outside this feature.

Usage
-----
Select an entry in HTTP History → Open in GraphQL workbench, or use GraphQL in
Requester. Selection and passive detection do not send any requests. Detection is
a heuristic, limited to 256 KiB wire messages; false positives/negatives are
possible and the action also supports manually selected endpoints.

Add the endpoint host explicitly in Scope. Run introspection asks for confirmation,
sends one POST, displays the request/response, and saves the parsed schema.
Run alias probe asks separately; it compares a __typename baseline with 1–20
aliases. This is informational evidence only, without automatic vulnerability
classification, escalation, mutation execution, or limit searching. JSON/HTML
rejections remain visible evidence. There are at most two requests per second,
including across cancelled/restarted operations. Cancel interrupts waits, cancels
the future and shuts down the isolated transport's sockets. Traffic already
received by a server cannot be undone.

The transport reuses Harpoon Upstream, including the configured upstream proxy
and intentionally permissive target TLS behavior. It bypasses SessionAwareSender
so no automatic session macros or additional requests can run. Authorization,
Cookie and X-* headers from the selected request stay in memory and are used
only for the selected endpoint. Requests use freshly built Host/Content-Length
framing and do not reuse compression/framing headers or follow redirects.

Open a saved schema for offline browsing. Select fields under Query selections
or Mutation selections (Ctrl/Cmd-click for multiple). Build creates a draft with
null placeholder variables; edit them in the request editor or Requester before
sending. Selecting a composite field alone adds __typename. Nested selections
merge under their parent. Query and mutation selection are separate and explicit.
JSON batching creates an array of 1–20 drafts; transfer to Requester or Fuzzer
only opens a reviewable request and never sends it from the workbench.

Schema trees show up to 200 matching type definitions and 100 matching fields
per type, 50 arguments per displayed field, and three operation field levels
(up to 1,000 operation fields); narrow the search for large schemas. Descriptions
remain plain text. Enum, input and argument type information is searchable.

Persistence and limits
----------------------
graphql-schemas.db is separate from history.db, inside the project directory.
It uses WAL, CREATE TABLE IF NOT EXISTS and PRAGMA user_version=1; newer store
versions are rejected. Snapshots are upserted by host/port/TLS/path, with a UTC
fetched-at timestamp. Open/delete and all database/JSON/schema work run on workers.

No authentication headers, cookies, URL query parameters, literal argument
schema defaults, arbitrary response extensions, or raw traffic are stored in the
schema database. A reopened schema therefore needs a fresh History/Requester
selection to use original credentials or URL query parameters. Default presence
is retained; default literal values are deliberately omitted. The typed subset
can be reloaded without fetching from the target. Schema descriptions and names
are retained, so treat schema files as project data. Existing CA storage is unchanged.

Json uses one ObjectMapper, strict duplicate/trailing-token detection, an 8 MiB
document cap, nesting depth 64, string length 1,000,000 and number length 1,000.
Schema parsing validates GraphQL names, collection kinds, roots, unique members
and type wrappers. Up to 5,000 types and 30,000 output fields are accepted.
Parser/network failures never copy target bodies or secret values into error
messages. Raw request/response viewers intentionally show the selected exchange.

Dependency added: com.fasterxml.jackson.core:jackson-databind:2.22.4, Apache-2.0.
Resolved jars: databind 1,714,464 bytes; core 2.22.4 599,548 bytes;
annotations 2.22 84,211 bytes. Total 2,398,223 bytes (~2.29 MiB), uncompressed jars.
No other dependencies were added and no jars are vendored.

Validation uses fixture requests/responses, a realistic introspection schema,
exact query/mutation syntax expectations, persistence/reopen/migration tests,
scope and cancellation tests, and a loopback TCP cancellation test. Headless
JavaFX tests cover passive History detection, the History action, saved schema
loading, selection/build/Requester transfer, and layout in both themes at 960×600.
Real remote endpoints and authentication providers are not required by these tests.
