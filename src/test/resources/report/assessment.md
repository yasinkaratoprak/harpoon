# Assessment &lt;demo&gt;

As of: 2026-11-03

## Executive summary

This assessment includes 2 finding(s) across 2 host(s). Counts include all selected lifecycle statuses.

| Severity | Findings |
| --- | ---: |
| High | 1 |
| Medium | 0 |
| Low | 0 |
| Info | 1 |

Masked report: credential fields and query values are redacted; evidence bodies are omitted. Excerpts are limited to 4096 characters per message.

## Finding 7: Reflected &lt;input&gt; &amp; "quotes"

Severity: High \| Confidence: CERTAIN \| Status: CONFIRMED
Rule: reflected\-input

### Description

Untrusted &lt;script&gt;alert\('description'\)&lt;/script&gt; is reflected\.
Verify the output context\.

### Affected instances

- api\.example/search \| History \#13
- app\.example/search?q=\[REDACTED\] \| Insertion point: query \| Parameter: q \| History \#12

### Evidence

#### finding/7/evidence/3

Captured: 2026\-11\-03T00:00:00Z \| Duration: 15 ms

Request:

~~~text
GET /search?q=[REDACTED] HTTP/1.1
Host: app.example
Authorization: [REDACTED]
Cookie: [REDACTED]
X-API-Key: [REDACTED]

[Body omitted in masked report]
~~~

Response:

~~~text
HTTP/1.1 200 OK
X-Proof: <script>alert('header')</script>
Content-Type: text/html

[Body omitted in masked report]
~~~

### Remediation

Encode &lt; and &gt;; avoid document\.write\(\)\.

## Finding 2: Review headers

Severity: Info \| Confidence: FIRM \| Status: ACCEPTED
Rule: manual\-note

### Description

Not provided\.

### Affected instances

- app\.example/

### Evidence

No evidence captured.

### Remediation

Not provided\.

