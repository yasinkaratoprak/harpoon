Bundled offline classification snapshots — retrieved 2026-11-02

CVSS 3.1: https://www.first.org/cvss/v3.1/specification-document
Sections 6, 7.1–7.5 and Appendix A. Base, Temporal and Environmental scores.
Worked examples: https://www.first.org/cvss/v3.1/examples (27 examples).

CVSS 4.0: https://www.first.org/cvss/v4.0/specification-document
Sections 7 and 8.1–8.3. Base, Threat, Environmental; supplemental metrics retained
without affecting scores. MacroVector scores and highest-vector data ported from
https://github.com/FIRSTdotorg/cvss-v4-calculator
commit c5b0d409ae9f57c44264c6ce5f27d89298e1d32a (BSD-2-Clause).
FIRST-LICENSE.txt must accompany redistribution. No runtime JavaScript dependency.

Worked examples: https://www.first.org/cvss/v4.0/examples (document version 1.9).
45 published vector/score pairs agree with the reference calculator and the §7
ordering rules. Eight prose scores on that page disagree with its vectors/reference
(e.g. Lenovo ThnkPwn: table 8.4, prose 9.3; Intel DCI: reference 7.0, prose 8.6).
Two additional example vectors place E/CR/IR/AR after modified metrics, contrary to
§7's ordering rule. These ten entries are excluded from first40.tsv rather than
changing the algorithm or weakening vector validation to reproduce editorial errors.
reference40.tsv adds 1,024 deterministic full-metric vectors evaluated by FIRST's
reference calculator, including modified safety metrics and supplemental values.
These fixtures are regression oracles, not worked examples.

CWE: https://cwe.mitre.org/data/xml/cwec_latest.xml.zip
Snapshot cwec_v5.0.xml, catalog date 2026-10-28; all Weakness id/name entries.
Edition 5.0 is stored with a user selection. Categories/views are not weaknesses.
MITRE CWE Terms of Use (bundled as CWE-LICENSE.txt): https://cwe.mitre.org/about/termsofuse.html
Copyright © The MITRE Corporation. CWE content is used with attribution;
Harpoon is not endorsed by MITRE. Names are preserved without modification.

OWASP 2021: https://top10.owasp.org/2021/
OWASP 2025: https://github.com/OWASP/Top10/blob/master/2025/docs/en/0x00_2025-Introduction.md
Copyright OWASP Foundation and contributors. CC BY 3.0:
https://creativecommons.org/licenses/by/3.0/
Extracted category identifiers/names; no inferred CWE-to-OWASP crosswalk.
An A02:2021 selection remains Cryptographic Failures; A02:2025 is independently
Security Misconfiguration. The stored id and edition are never silently relabeled.

The existing Issues list is session-only. Classification is attached to Issue and
included in JSON/CSV exports; this change does not introduce a project store.
No dependencies were added, no background traffic, updates or severity inference.
