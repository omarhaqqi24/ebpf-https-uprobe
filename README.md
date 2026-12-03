# eBPF HTTPS WAF pre-filter

The SSL_read uretprobe reads decrypted plaintext into a per-CPU scratch buffer.
eBPF incrementally parses HTTP/1.1 request boundaries, runs one token-based matcher
pipeline for every rule predicate, and updates rule-driven verdicts. A separate
raw-event ring buffer copies available plaintext chunks to Go for request logging
and correlation.

## Rules

Each YAML file in rules/ defines one rule. All rule files use the same strict
format: metadata, a match expression, and an explicit action.type of detect or
block. The loader rejects unknown fields, missing actions, obsolete keys, and
multiple YAML documents. Rule IDs, predicate IDs, vulnerability, severity, and
description are labels or metadata; they do not control matching or enforcement.

Every predicate has an id, a field, and matcher.tokens. A single literal token
matches an exact non-empty ASCII byte sequence. Repeat, wildcard, optional,
alternation, and any_of tokens compose more complex byte sequences. Case
sensitivity defaults to true; false enables ASCII case-insensitive matching.
The matcher does not perform Unicode case folding, regex backtracking, HTML
decoding, or URL decoding unless the selected field scope explicitly does so.

Logical expressions use nested all (AND) and any (OR) groups. Limits are
expression depth 4, 64 expression nodes, 32 predicates, and 16 compiled DNF
clauses. Matcher limits are nesting depth 4, 64 token nodes, 2..8 branches for
alternation and any_of, repeat/wildcard maximum 64 when bounded, 2,048 NFA
nodes per compiled scope, and 576 DFA states per scope. A repeat without max
retains its finite-state unbounded-repeat behavior; wildcard requires a finite
maximum. Invalid or over-budget rules fail loading.

Supported fields are:
- http_request: every decrypted plaintext byte delivered to the existing
  incremental HTTP inspection path, including request lines, headers, and
  bodies, and bytes read while the parser is recovering from malformed framing.
  The former global matcher ran before parser-state dispatch, so this scope
  retains that raw-byte coverage. Bytes are unmodified; percent and HTML entity
  decoding are not applied. A match outside a reliably framed request is
  uncorrelated and cannot produce a clean allow verdict.
- http_header_value: the selected header value; header names are normalized to
  lowercase and configured names are lowercase-normalized.
- http_body_parameter: the selected form parameter by its decoded, exact,
  case-sensitive name.
- http_body_form_value: every decoded value in an
  application/x-www-form-urlencoded body. An optional group partitions matcher
  compilation only; it does not select a parameter.

Form data is split using raw & and the first raw =, then percent escapes are
decoded once and + becomes space, including when encoded input crosses SSL_read
chunks. Encoded %26 and %3D remain data. Malformed escapes make inspection
incomplete. The eBPF parser supports HTTP/1.1 with Content-Length. Chunked
transfer encoding and HTTP/2 are unsupported. The scanner is bounded to 15 KiB
per SSL_read and flags excess or incomplete inspection.

The runtime supports at most 32 rules, 32 predicates, and 16 field scopes,
including up to 13 generic form-value groups. Disabled rules are validated but
do not contribute matches. A detect action reports a matched rule without
blocking. A block action reports the rule and adds it to the blocking verdict.
The OJS XSS rules are bounded byte-pattern heuristics over decoded form values,
not an HTML tokenizer, JavaScript parser, or browser-equivalent context
evaluator; they can miss variants and flag benign content.

## Detection and request identity

The eBPF scanner reports predicate bits to a bounded generic rule evaluator.
It accumulates predicate matches within the request, evaluates compiled boolean
clauses, and derives matched_rules and blocking_rules from each rule's action.
Predicate state resets at every request boundary. External event/log fields
named signatures remain for compatibility and contain predicate labels; there
is no separate signature matching path.

The versioned request_verdicts_v2 map carries matched-rule and blocking-rule
bitsets. Nginx rejects only when blocking_rules is nonzero and verdict
correlation, inspection, and tracking are reliable. In observe mode it logs
would-block decisions while allowing the request.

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
