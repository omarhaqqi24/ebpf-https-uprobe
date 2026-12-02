# eBPF HTTPS WAF pre-filter

The SSL_read uretprobe reads decrypted plaintext into a per-CPU scratch buffer.
eBPF incrementally parses HTTP/1.1 request boundaries, performs signature
matching, and updates verdicts. A separate raw-event ring buffer copies each
available plaintext chunk to Go for request logging and log correlation.

## Rules

Put one YAML file per rule in rules/. Files are strictly validated as a whole before maps are populated. Schema v2 separates metadata, match, and action.type (detect or block). Schema v0/v1 remain supported through a compatibility adapter: their signatures keep implicit OR semantics, and missing legacy action defaults to detect. New boolean and matcher features require schema v2. Rule IDs and signature IDs are labels only; vulnerability and severity are metadata and do not affect matching or enforcement.

A v2 match expression is one predicate or a nested all/any group. Limits are depth 4, 64 AST nodes, 32 predicates, and 16 compiled DNF clauses. Predicates use field and matcher. Fields include http_header_value, http_body_parameter, and http_body_form_value; header names are normalized to lowercase, while decoded form parameter names are exact and case-sensitive. Generic form-value groups partition matcher compilation only; every configured group inspects each decoded value.

Structured matcher sequences support literal, repeat, bounded wildcard, optional, any_of, and alternation. Structured matching is case-sensitive by default; set matcher.case_sensitive: false for ASCII case-insensitive matching. Repeats allow min >= 0, optional max <= 64 (omitted means unbounded); wildcard requires a finite maximum. Optional and alternation nesting is limited to depth 4, token nodes to 64, any_of/alternation to 2..8 branches, NFA construction to 2048 nodes, and each scoped DFA to 576 states. Rules exceeding a limit fail loading with an error.

For application/x-www-form-urlencoded, raw & and the first raw = delimit fields before decoding. Names and values then decode percent-hex escapes (either case) and + to space once, including across SSL_read chunks; encoded %26 and %3D remain data. Malformed or truncated escapes make inspection incomplete and cannot produce a clean allow verdict. http_body_parameter selects by decoded name; http_body_form_value scans every decoded value. The eBPF parser supports HTTP/1.1 and Content-Length; chunked transfer encoding and HTTP/2 remain unsupported. Literal patterns remain ASCII and are limited to 24 bytes.

The current runtime supports at most 32 rules, 32 total signatures, and 16 structured scopes (including up to 13 generic form-value groups). Disabled rules are validated but not evaluated. The OJS XSS rules cover bounded patterns for inline scripts, event handlers, external scripts, srcdoc content, base URLs, and selected decimal/hex numeric character references; each rule action is configured in YAML. They are byte-pattern heuristics over decoded form values, not an HTML tokenizer, JavaScript parser, or browser-equivalent context evaluator; they can miss variants and can flag benign content. Validate and tune them for the application before enabling block actions.

## Detection and request identity

The eBPF scanner reports predicate bits to a bounded generic rule evaluator. The evaluator accumulates predicate matches within the current request, evaluates compiled boolean clauses, and derives matched_rules and blocking_rules from each matched rule's YAML action. Predicate state resets at every request boundary. Unparsed or unattributed signature telemetry does not claim a rule match.

The versioned request_verdicts_v2 map carries matched-rule and blocking-rule bitsets. Nginx rejects only when blocking_rules is nonzero and verdict correlation, inspection, and tracking are reliable. In observe mode it logs would-block decisions while allowing the request.

## HTTP logging

Go reassembles raw_events by (TGID, SSL pointer, read_sequence, chunk_index)
and parses a logging copy of HTTP/1.1 requests framed by Content-Length. The
eBPF parser independently tracks those boundaries for scope selection and
verdicts. It preserves header
order and duplicates and supports multiple requests per read. Kernel request
events and parsed requests are joined only by (TGID, SSL pointer,
request_sequence). A gap, truncation, unsupported framing, or unknown
correlation is reported as incomplete/unsupported; the parser does not infer
request boundaries from timestamps or URIs.

The logger creates logs/requests.jsonl and logs/malicious.log at startup.
Requests contain parsed method, URI, version, ordered headers, and a body when
present. Valid UTF-8 bodies are logged as text; other bodies are Base64.
Sensitive headers and common password/token/secret/API-key fields in JSON or
form bodies are redacted in a logging copy. Generic body redaction can miss
application-specific secrets or redact harmless fields. Detection always uses
the original plaintext.

malicious.log has one text line per correlated malicious request. If events
cannot be correlated, the detection is retained with unknown sequence and
request metadata may be unavailable. Files are buffered, created with 0600
permissions in a 0700 directory, and rotated at about 64 MiB with five backups.

The raw ring buffer uses a fixed 4096-byte payload per event and a 16 MiB
capacity. Raw-event drops are counted separately and never block or change
eBPF inspection/enforcement. A lost chunk makes Go correlation unknown. Each
SSL_read is processed by eBPF in up to four 4096-byte chunks (16 KiB);
larger results and user-memory read failures are marked capture-incomplete.
The eBPF scanner examines up to 15 KiB per SSL_read in bounded steps; any
additional returned plaintext marks the request incomplete. The parser supports
HTTP/1.1 with a single valid Content-Length; chunked
transfer encoding, HTTP/2, and malformed framing remain unsupported.
Go caps an individual buffered stream/request at 16 MiB; larger bodies are
logged as incomplete rather than buffered without limit. When the host enforces
RLIMIT_MEMLOCK, launch with a limit large enough for the BPF maps, including the
16 MiB raw ring buffer.

Run with ./ssl-sniffer -rules ./rules. Set EBPF_WAF_RULES_DIR to choose a
different rule directory.

## Request-level enforcement prototype

The standalone module in nginx/ reads verdicts from the pinned map and can
apply HTTP-level rejection after the request body has been buffered. observe
is the default; reject returns HTTP 403 only for a reliable, complete verdict with at least one matched rule whose YAML action is `block`. Rules with `action.type: detect` are logged and never trigger rejection.

This prototype correlates TLS HTTP/1.1 requests using Nginx's per-connection
request count and the same SSL* exposed by its public headers. Chunked
requests, HTTP/2, and incomplete or uncertain tracking follow the configured
fallback. Keep HTTP/2 disabled on protected routes until the eBPF parser
supports it. See nginx/README.md for build, permissions, configuration, and
validation details. The live OJS Nginx configuration has not been changed or
reloaded.
