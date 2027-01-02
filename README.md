# Ayamil Security Intelligence Suite

**Defensive evidence workspace · Python · Local GUI · v1.0.0-rc4**

A dedicated engineering console for reviewing **one organization domain you own or have explicit permission to assess**. The suite combines a Python analysis backend, an accessible local browser GUI and redacted, session-only reports. It is not a vulnerability scanner, address/email discovery service, phishing verdict service, or security certification.

## Actual application screenshots

### Redacted report history (rc4)

![Actual local session report with redacted fact summaries, limits and retention status](docs/screenshots/report-history-desktop.jpg)

<img src="docs/screenshots/report-history-mobile.jpg" width="390" alt="Actual mobile report history with redacted facts and retained-review status">

### Snapshot drift review (rc2)

![Actual local snapshot drift analysis with synthetic evidence](docs/screenshots/snapshot-drift-desktop.jpg)

The original domain, URL and mobile screenshots below are from the initial rc1 design, retained as a reference. These are runtime screenshots from the Python loopback GUI using **only the bundled synthetic examples** (`example.test`, `sample.invalid`, and RFC documentation-address syntax). They are not mockups, and they do not represent a real organization or network.

### Domain evidence workspace

![Actual local domain intelligence GUI, synthetic evidence](docs/screenshots/domain-desktop.jpg)

### URL string & spoofing review

![Actual local URL string analysis with synthetic example](docs/screenshots/url-desktop.jpg)

### Mobile layout

<img src="docs/screenshots/mail-mobile.jpg" width="390" alt="Actual mobile layout, synthetic SPF and DMARC evidence">

## Install and run

Python 3.11 or 3.12 recommended. From the downloaded project directory:

```bash
python -m venv .venv
```

Linux / macOS:

```bash
. .venv/bin/activate
python -m pip install -r requirements.txt
python run.py
```

Windows PowerShell (no execution-policy change needed):

```powershell
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe run.py
```

Open the exact printed URL: **http://127.0.0.1:8765/**. Use `--port 8766` if needed. Ctrl+C stops the service. The GUI is local-loopback-only, never binds to LAN/public interfaces, and uses no external scripts, fonts or telemetry. Dependency installation may require an approved package source. The analyzer itself works offline by default.

For real authorized offline evidence, set the scope first, read the declaration, explicitly confirm scope authorization and provide the bounded evidence. To practice with synthetic evidence, select **Load synthetic example** (this chooses the synthetic scope), confirm its authorization, then select **Run evidence review**. Navigate modules in the left sidebar. **Evidence report** shows redacted facts, finding counts, findings and the limitations of each retained review. JSON and standalone HTML are explicit exports. Changing the scope clears the previous raw input, pending read, selected file, expected digest, local detail, reports, review numbering and authorization; set the scope before importing evidence. Module switches and Clear input invalidate pending local reads and remove current input/output; editing the evidence or loading another input invalidates older reads. Reset clears browser-local session data; restart clears an active public lookup lock. Browser reload also clears results. Reports are not automatically saved. See the [local workflow guide](docs/LOCAL-WORKFLOW.md).

## Implemented modules

| Module | Evidence accepted | What the tool checks | Not performed |
| --- | --- | --- | --- |
| Domain intelligence | One structured DNS/RDAP/hosting snapshot | Capture age, record counts, declared resolver-validation flag, registration expiry and parsed hosting data | Whois contacts, IP lookup, location proof, DNSSEC chain validation |
| Public DNS / RDAP | Explicit opt-in single public organization domain | Four bounded fixed-provider DNS queries and optional exact `.com` or `.net` registry summary | Asset connections, subdomain discovery, registrar/contact lookups, recursive SPF, arbitrary URL requests |
| Mail authentication | Same snapshot; SPF, DMARC, supplied DKIM public record strings | Basic policy qualifiers/tags, duplicate declarations, DKIM key parsing and short RSA key review | Selector discovery, account enumeration, actual delivery or signature verification |
| Message headers | Header block only | From/Reply-To domain scope, counts, claimed SPF/DKIM/DMARC outcomes | Email body, contact extraction, account enrichment, authentication of header assertions |
| URL & spoofing | One HTTP(S) string | Authority, explicit port, scheme, IDNA/mixed-script clues, literal IP, scope | Opening/fetching URLs, redirects, DNS, reputation or safe/unsafe verdict |
| TLS certificate | Single public X.509 PEM certificate | Validity dates, SAN match incl. one-label wildcard, key metadata | Handshake, chain-of-trust, revocation or signature verification |
| HTTP headers | Pasted response header block | Basic HSTS, CSP, framing, MIME, referrer, permissions and cookie flag cues | Network request, application test, complete policy evaluation |
| SHA-256 verification | One explicitly selected file up to 1 MiB and expected digest | SHA-256 byte comparison | File scanning, malware or provenance verdict |
| Manifest comparison | Two lists of logical labels and SHA-256 declarations (max 128 each) | Counts of added, removed and changed declarations | Filesystem reads, directory scans, repair or origin verification |
| Exact indicator match | One candidate + max 128 user-provided same-type indicators | Exact canonical domain, IPv4/IPv6, SHA-256 comparison | Threat feed fetch, reputation, fuzzy patterns, bulk enrichment |
| Snapshot drift | Exactly two manually prepared snapshots of the same explicitly authorized scope | 13 fixed DNS/mail/RDAP/hosting fields, declaration differences and evidence coverage gaps | External lookup, finding hidden data, policy equivalence, actual changes or security verdicts |
| Evidence report | Completed redacted local results | JSON and standalone HTML export, explicit download | Cloud sync, automatic transmission, persistent database |

### Bounded local review history (rc4)

The console retains only the **latest 30 completed redacted reviews** in memory. Failed or canceled reviews are excluded. The metric cards count retained reviews and their findings, not all-time outcomes. Evidence report shows retained capacity, total completed since a scope/history reset and the number of oldest reviews automatically discarded by this limit. Clear reports, changing the scope and Reset session reset the review numbering and retention counters. Clear input alone does not remove completed redacted history.

The JSON export keeps schema version 1 and its existing `reviews` array, with an additive `history` object: `limit`, `retained_reviews`, `completed_reviews_since_clear`, `discarded_by_limit`. The HTML export and report screen show the same retention and evidence limitations; Boolean facts are rendered Yes/No and missing facts as Not supplied. JSON preserves native Boolean/null values. No raw payload, local detail, filename or digest is added to the report.

Finding labels intentionally mean **observed**, **review**, **attention**, or **unknown**. “Observed” is an evidence statement, not a pass/certification. Empty or unavailable evidence is distinguished from proof of safety. User-provided sources can be stale, incomplete or forged.

### Optional public lookup mode (disabled by default)

```bash
python run.py --enable-public-lookup
```

The public module requires explicit confirmation of ownership/authorization **and** acknowledgement of provider disclosure. It sends the selected public domain (plus its fixed `_dmarc` authentication name) to [Google Public DNS](https://developers.google.com/speed/public-dns/docs/doh/json) as a maximum of four queries (MX, TXT, DMARC TXT, CAA). If you additionally check RDAP consent, an exact two-label `.com`/`.net` domain may be sent to the fixed [Verisign domain RDAP endpoint](https://www1.verisign.com/news-insights/registration-data-access-protocol/help/). Other TLDs use offline snapshot import for RDAP. No arbitrary provider, target URL, proxy, follow-redirect, bulk input, arbitrary record type, private/reserved scope, nameserver/IP lookup or third-party contact fields. Public providers receive normal connection information; DNS EDNS client subnet is disabled. Responses are bounded at 256 KiB each with a 4-second socket timeout, exact-owner filtering, one domain locked per launcher instance, 60-second minimum between lookup starts, and no automatic retries. Contact entities, raw targets, hostnames, statuses, diagnostic messages and values are not exposed or retained by the suite. Live external traffic has **not** been tested; the provider integration was exercised with synthetic mocked responses only. Errors/unavailable responses remain unknown, never a fabricated result.

## Input formats

These are **bounded, manual evidence formats**, not unrestricted RDAP or packet dumps. Export/review approved source data and copy only permitted fields. Example JSON (dates are examples, use the actual capture date):

```json
{
  "domain": "example.test",
  "captured_on": "2026-12-30",
  "dns": {
    "mx_count": 2,
    "caa_count": 1,
    "dnssec_validated": true,
    "spf": ["v=spf1 -all"],
    "dmarc": ["v=DMARC1; p=none; pct=100"],
    "dkim": []
  },
  "rdap": {"registered_on": "2020-01-01", "expires_on": "2035-01-01", "statuses": ["client transfer prohibited"]},
  "hosting": {"ip": "192.0.2.1", "asn": 64512, "registry": "unknown", "country_code": "ZZ"}
}
```

`rdap`, `hosting` and individual DNS fields are optional; record counts range 0–100 and `dnssec_validated` is Boolean/null. Use no contact names, confidential identifiers, credentials or personal data. Snapshot domain must match the authorized scope. The **Mail authentication** module uses the same format. All text evidence is bounded; malformed input receives a safe static diagnostic.

Manifest format (two supplied declaration lists, not directories):

```json
{"baseline": [{"label": "demo", "sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}], "candidate": [{"label": "demo", "sha256": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}]}
```

Exact indicator example:

```json
{"type":"domain","candidate":"sample.invalid","indicators":["sample.invalid","example.test"]}
```

### Snapshot drift review (offline)

Use the same snapshot schema shown above for **both** `baseline` and `candidate`, as one JSON object:

```json
{
  "baseline": {"domain":"example.test","captured_on":"2026-12-29","dns":{"mx_count":2,"spf":["v=spf1 -all"],"dmarc":[]}},
  "candidate": {"domain":"example.test","captured_on":"2026-12-30","dns":{"mx_count":1,"spf":["v=spf1 ~all"]}}
}
```

Dates are illustrative; replace them with approved actual capture dates (not future dates). The candidate date must be on or after the baseline; both domain names must match the single authorized scope. Same-day chronological ordering and original source provenance cannot be authenticated.

The 13 fixed comparisons cover MX count, CAA count, DNSSEC assertion, SPF, DMARC and DKIM supplied records; declared registration/expiration dates and status records; and the four supplied hosting metadata fields. The module separates **changed**, **unchanged**, **coverage gained**, **coverage lost**, and **unavailable in both snapshots**. Missing or null evidence is not a removal or negative assertion. An explicit empty list or zero count is supplied evidence. Lists are exact unordered multisets, so rearrangement is ignored but duplicate changes are retained; dates and IP syntax are canonicalized. No raw domain, address, ASN, record values, date strings or other identifiers are included in counts or findings. Changed declarations are review cues, not an assessment of policy strength, live configuration, compromise or vulnerability. No new network or filesystem access is involved; report generation uses the existing local session and redacted export.

Message/HTTP module samples are available directly in the GUI. The bundled TLS certificate is a self-signed synthetic public certificate; no private key is included, and its chain is not trusted by the suite. For file integrity, use your trusted expected SHA-256 obtained separately through an authorized source. A hash can match malicious data too; it is not a malware check.

## Local privacy and threat model

- Scope is explicit, not inferred. This tool is for your own or authorized organization evidence; do not use it for third-party contact/identity tracking, private or unauthorized network reconnaissance, exploit testing, credential or leak collection.
- Raw input remains in the browser and passes through the Python loopback analyzer in memory. In rc4, late completion or failure of a superseded local file/certificate-example read cannot repopulate the active workspace or overwrite newer evidence. This is UI isolation, not secure memory erasure. Raw input is not logged, automatically written to disk, transmitted to external services, or included in reports. The only optional outbound path is the bounded domain-name lookup described above; all other analyzers never use network I/O. The browser uses same-origin requests and memory only; browser extensions, OS memory, crash dumps, downloaded reports and trusted device access remain your responsibility.
- Reports deliberately omit domain, address, IP, URL, header, cookie, names, path, label, raw evidence, file names and digest values; SHA-256/fingerprint are displayed separately as local-only detail. Review an export before sharing; the aggregate facts can still be sensitive in context.
- No public/LAN listener. Strict Host/Origin checks, fixed route table, bounded JSON body, unique-key parsing, no CORS, CSP, no-cache and frame protection reduce exposure. Use on a trusted local machine, not as a multi-user production application or remote security boundary. No arbitrary file paths or directory browsing are accepted by the server.
- No account/password search, breach lookup, leak databases, social identification, hidden data collection, automated remediation, port scan, endpoint probing or attack features. If breach exposure evidence is needed, acquire only an authorized official verified-domain export independently and retain it separately; this release does not ingest breach data.

## Verification

```bash
python -m unittest discover -s tests -v
```

The suite includes analyzer, malformed-input, redaction, scope, exact matching, rate/consent checks, mocked public provider and loopback HTTP tests. An optional actual browser QA runner is included:

```bash
python -m pip install playwright
python -m playwright install chromium
python tests/browser_qa.py
```

Or set `CHROMIUM_PATH` to an installed Chromium executable. Browser QA uses only synthetic input, no outbound provider requests; the public path is tested with injected fake responses. It exercises every offline module at desktop and mobile sizes, verifies export redaction, authorization resets, offline public mode, and captures genuine screenshots in `docs/screenshots/`. Do not replace the synthetic fixtures with confidential real data when publishing screenshots.

Recorded rc4 local checks: 87 unit/integration tests and 59 GUI scenarios using only synthetic evidence, cryptography 50.0.0. The new GUI cases use deterministic delayed synthetic file/example reads, scope and input reset, rejected imports, stale digest-result clearing, retained-history eviction, redaction and matching JSON/HTML report semantics. The optional GUI runner supports SCREENSHOT_DIR for an isolated capture directory. CI is included for Windows/Linux and Python 3.11/3.12. CI status is separate from local results; no live public lookup performance or production reliability claim is made.

## Release history

- **1.0.0-rc4** — Prevents stale local-read completion from repopulating newer scope or module; clears input, authorization, review details and history on scope changes; reports complete redacted facts/findings/limits and explicit 30-review retention accounting. Adds 20 synthetic GUI scenarios and real report screenshots. No provider, network, evidence analyzer or target scope changes.
- **1.0.0-rc3** — Offline domain and email DNS counts distinguish unavailable evidence (null) from explicitly empty declarations (zero). Neither establishes real DNS absence; reasons are redacted.
- **1.0.0-rc2** — Adds bounded offline snapshot drift review, redacted comparison results, a synthetic GUI example, chronology and missing-evidence checks, and 23 new unit/loopback tests. Existing provider mode remains opt-in and unchanged.
- **1.0.0-rc1** — Initial local defensive evidence workspace.

## Repository layout

```text
run.py                  # local launcher
suite/analyze.py        # deterministic bounded evidence analyzers
suite/live.py           # optional fixed-provider bounded lookup
suite/server.py         # loopback server and request boundary
static/                # local HTML/CSS/JS GUI and icon
fixtures/              # synthetic public certificate
 tests/                # unit/integration and actual browser QA
 docs/LOCAL-WORKFLOW.md # offline use and report retention guide
 docs/screenshots/     # genuine synthetic runtime captures
 .github/workflows/    # unit test matrix
```

Built by Ayamil Defense, the defensive engineering initiative of [Ayamil Coders](https://ayamilcoders.com/). This release candidate is publicly visible for review; no open-source license grant is assumed or made by this README.
