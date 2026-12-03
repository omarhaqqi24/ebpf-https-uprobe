package main

import (
	"encoding/binary"
	"fmt"
	"github.com/cilium/ebpf"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestRuleFilesUseUnifiedMatcherAndRuleActions(t *testing.T) {
	rules, predicates, configs, err := loadRules("rules")
	if err != nil {
		t.Fatal(err)
	}
	if len(rules) != 10 || len(predicates) != 29 || len(configs) != 10 {
		t.Fatalf("rules=%d predicates=%d configs=%d", len(rules), len(predicates), len(configs))
	}
	byID := map[string]runtimeRule{}
	for i, r := range rules {
		byID[r.ID] = configs[i]
	}
	if byID["OJS-FILE-001"].Action != 0 || byID["OJS-TRAVERSAL-001"].Action != 1 {
		t.Fatalf("migrated actions changed: %+v %+v", byID["OJS-FILE-001"], byID["OJS-TRAVERSAL-001"])
	}
	for _, r := range rules {
		if r.CompiledExpression == nil || len(r.Predicates) == 0 {
			t.Errorf("rule %s did not compile canonical predicates", r.ID)
		}
	}
	for _, file := range mustGlob(t, "rules/*.yaml") {
		b, e := os.ReadFile(file)
		if e != nil {
			t.Fatal(e)
		}
		text := string(b)
		if strings.Contains(text, "schema_version:") || strings.Contains(text, "signatures:") {
			t.Errorf("active rule %s still uses an obsolete top-level key", file)
		}
	}
}
func mustGlob(t *testing.T, pattern string) []string {
	t.Helper()
	f, e := filepath.Glob(pattern)
	if e != nil {
		t.Fatal(e)
	}
	return f
}

func TestMigratedHttpRequestLiteralCoverage(t *testing.T) {
	rules, _, _, err := loadRules("rules")
	if err != nil {
		t.Fatal(err)
	}
	trans, err := buildScopedTransitions(rules)
	if err != nil {
		t.Fatal(err)
	}
	ids, err := scopeIDMap(rules)
	if err != nil {
		t.Fatal(err)
	}
	id := ids[scopeKey{"http_request", ""}]
	if id == 0 {
		t.Fatal("http_request scope not registered")
	}
	var base uint32
	predicateBit := map[string]uint32{}
	for _, r := range rules {
		for _, p := range r.Predicates {
			predicateBit[r.ID+"/"+p.ID] = uint32(1) << base
			base++
		}
	}
	check := func(rule, predicate, raw string, want bool) {
		got := scanTransitions(trans, id, []byte(raw))&predicateBit[rule+"/"+predicate] != 0
		if got != want {
			t.Errorf("%s/%s input %q got=%t want=%t", rule, predicate, raw, got, want)
		}
	}
	for _, p := range []struct{ id, raw string }{
		{"TEXT-X-PHP", "text/x-php"}, {"EMBED-TAG", "<embed"}, {"BASE64-ATTR-DOUBLE-QUOTED", `encoding="base64"`}, {"BASE64-ATTR-SINGLE-QUOTED", "encoding='base64'"},
	} {
		check("OJS-FILE-001", p.id, p.raw, true)
	}
	traversal := []struct{ id, raw string }{
		{"TRAVERSAL-RAW", "../"}, {"TRAVERSAL-BACKSLASH", `..\`}, {"TRAVERSAL-XML-DECIMAL-RAW-SLASH", "&#46;&#46;/"}, {"TRAVERSAL-XML-DECIMAL-ENCODED-SLASH", "&#46;&#46;&#47;"}, {"TRAVERSAL-XML-HEX-RAW-SLASH", "&#x2e;&#x2e;/"}, {"TRAVERSAL-XML-HEX-ENCODED-SLASH", "&#x2e;&#x2e;&#x2f;"}, {"TRAVERSAL-RAW-DOT-DECIMAL-SLASH", "..&#47;"}, {"TRAVERSAL-RAW-DOT-HEX-SLASH", "..&#x2f;"}, {"TRAVERSAL-NAMED-ENTITIES", "&dot;&dot;&slash;"}, {"TRAVERSAL-UPPER-HEX", "&#x2E;&#x2E;&#x2F;"},
	}
	for _, p := range traversal {
		check("OJS-TRAVERSAL-001", p.id, p.raw, true)
	}
	check("OJS-TRAVERSAL-001", "TRAVERSAL-RAW", "..%2f", false)
	check("OJS-TRAVERSAL-001", "TRAVERSAL-RAW", "../", true)
}
func TestHTTPParserCompleteCombinedAndPartial(t *testing.T) {
	input := []byte("GET /one HTTP/1.1\r\nHost: example.test\r\nX-Repeat: a\r\nX-Repeat: b\r\n\r\nPOST /two HTTP/1.1\r\nContent-Length: 4\r\nContent-Type: text/plain\r\n\r\ndata")
	parsed, consumed, bad := parseHTTPRequests(input, 1, time.Unix(0, 0).UTC(), true)
	if bad || len(parsed) != 2 || consumed != len(input) {
		t.Fatalf("parse count=%d consumed=%d bad=%t", len(parsed), consumed, bad)
	}
	if parsed[0].Sequence != 1 || len(parsed[0].Headers) != 3 || parsed[0].Headers[1].Value != "a" || parsed[0].Headers[2].Value != "b" {
		t.Fatalf("headers=%+v", parsed[0])
	}
	if parsed[1].Sequence != 2 || string(parsed[1].Body) != "data" || !parsed[1].Complete {
		t.Fatalf("POST=%+v", parsed[1])
	}
	prefix := input[:len(input)-2]
	partial, n, bad := parseHTTPRequests(prefix, 1, time.Now(), true)
	if len(partial) != 1 || n == 0 || bad {
		t.Fatalf("partial second request: count=%d consumed=%d bad=%t", len(partial), n, bad)
	}
}
func TestHTTPParserRejectsUnsupportedAndDuplicateLength(t *testing.T) {
	for _, raw := range [][]byte{[]byte("POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n"), []byte("POST / HTTP/1.1\r\nContent-Length: 1\r\ncontent-length: 1\r\n\r\na"), []byte("POST / HTTP/1.1\r\nContent-Length: +1\r\n\r\na")} {
		_, _, bad := parseHTTPRequests(raw, 1, time.Now(), true)
		if !bad {
			t.Errorf("unsupported/malformed input accepted: %q", raw)
		}
	}
}
func TestHTTPParserNoHeadersAndTruncatedBody(t *testing.T) {
	get := []byte("GET / HTTP/1.1\r\n\r\n")
	parsed, n, bad := parseHTTPRequests(get, 1, time.Now(), true)
	if bad || len(parsed) != 1 || n != len(get) {
		t.Fatalf("GET parse=%d/%d bad=%t", len(parsed), n, bad)
	}
	body := []byte("POST /upload HTTP/1.1\r\nContent-Length: 4\r\n\r\nab")
	parsed, _, bad = parseHTTPRequests(body, 1, time.Now(), true)
	if bad || len(parsed) != 0 {
		t.Fatalf("truncated body returned complete")
	}
	partial := parsePartialHTTPRequest(body, 1, time.Now(), "capture_truncated")
	if partial.Complete || string(partial.Body) != "ab" || partial.ExpectedBody != 4 {
		t.Fatalf("partial=%+v", partial)
	}
}
func TestEventAndMapABI(t *testing.T) {
	tests := []struct {
		name      string
		got, want int
	}{{"request event", binary.Size(RequestEvent{}), 368}, {"raw event", binary.Size(RawChunkEvent{}), 4160}, {"verdict", binary.Size(RequestVerdictValue{}), 48}, {"predicate config", binary.Size(runtimePredicate{}), 8}, {"matcher transition", binary.Size(runtimeAutomatonTransition{}), 8}, {"rule config", binary.Size(runtimeRule{}), 72}, {"counters", binary.Size(RequestCounters{}), 120}}
	for _, tc := range tests {
		if tc.got != tc.want {
			t.Errorf("%s size=%d want=%d", tc.name, tc.got, tc.want)
		}
	}
}
func TestKernelBPFStartupMaps(t *testing.T) {
	if os.Getenv("EBPF_WAF_KERNEL_TEST") != "1" {
		t.Skip("set EBPF_WAF_KERNEL_TEST=1 to load BPF without attaching probes")
	}
	spec, err := loadBpf()
	if err != nil {
		t.Fatal(err)
	}
	objs := bpfObjects{}
	if err := spec.LoadAndAssign(&objs, nil); err != nil {
		t.Fatalf("load BPF collection: %v", err)
	}
	defer objs.Close()
	if objs.ScopeRegistry.KeySize() != uint32(binary.Size(runtimeScopeKey{})) || objs.ScopeRegistry.ValueSize() != 4 {
		t.Fatalf("scope registry ABI=%d/%d", objs.ScopeRegistry.KeySize(), objs.ScopeRegistry.ValueSize())
	}
	if err := applyRules("rules", objs.PredicateConfigs, objs.RuleConfigs, objs.ScopedTransitions, objs.ScopeRegistry, objs.FormValueScopeIds); err != nil {
		t.Fatalf("load maps: %v", err)
	}
	key := uint32(0)
	fd := uint32(objs.SslParseStep.FD())
	if err := objs.ParserPrograms.Update(&key, fd, ebpf.UpdateAny); err != nil {
		t.Fatalf("install parser tail-call program: %v", err)
	}
}
func TestXSSAndNumericReferenceRegression(t *testing.T) {
	rules, predicates, _, err := loadRules("rules")
	if err != nil {
		t.Fatal(err)
	}
	trans, err := buildScopedTransitions(rules)
	if err != nil {
		t.Fatal(err)
	}
	ids, err := scopeIDMap(rules)
	if err != nil {
		t.Fatal(err)
	}
	base := make([]uint32, len(rules))
	var n uint32
	for i := range rules {
		base[i] = n
		n += uint32(len(rules[i].Predicates))
	}
	if int(n) != len(predicates) {
		t.Fatalf("predicate indexing mismatch %d/%d", n, len(predicates))
	}
	evalBody := func(body string) []string {
		var decoder formDecoder
		b := []byte(body)
		for i := 0; i < len(b); i += 5 {
			end := i + 5
			if end > len(b) {
				end = len(b)
			}
			if decoder.Feed(b[i:end]) != nil {
				return nil
			}
		}
		fields, e := decoder.Finish()
		if e != nil {
			return nil
		}
		var matched uint32
		for _, field := range fields {
			for k, id := range ids {
				if k.Type != "http_body_form_value" {
					continue
				}
				var state uint32
				for _, ch := range field.Value {
					tr := trans[(id*maxScopedStates+state)*256+uint32(ch)]
					state = tr.NextState
					matched |= tr.Predicates
				}
			}
		}
		var got []string
		for i, r := range rules {
			if !strings.HasPrefix(r.ID, "OJS-XSS-") {
				continue
			}
			local := (matched >> base[i]) & ((uint32(1) << len(r.Predicates)) - 1)
			if EvaluateCompiledExpression(r.CompiledExpression, local) {
				got = append(got, r.ID)
			}
		}
		return got
	}
	positives := []struct{ rule, body string }{{"OJS-XSS-001", "title=%3Cscript%3Ealert%28%22hi%22%29%3C%2Fscript%3E"}, {"OJS-XSS-001", "x=%3CSCRIPT%3Ealert%281%29%3C%2FSCRIPT%3E"}, {"OJS-XSS-002", "x=onerror%3Dfetch%28x%29"}, {"OJS-XSS-002", "x=onerror%3D%22fetch%28x%29"}, {"OJS-XSS-002", "x=ontoggle%3Dfetch%28x%29"}, {"OJS-XSS-002", "x=ontoggle%3D%22fetch%28x%29"}, {"OJS-XSS-002", "x=onload%3D%22new+Image%28%29.src%3Dx"}, {"OJS-XSS-002", "x=onload%3D%22document.location"}, {"OJS-XSS-003", "x=%3Cscript+src%3D%27https%3A%2F%2Fa.test%2Fx.js%27%3E"}, {"OJS-XSS-003", "x=%3Cscript+src%3D%2F%2Fa.test%2Fx.js%3E"}, {"OJS-XSS-004", "x=%3Ciframe+srcdoc%3D%27%26lt%3Bscript%26gt%3B%27%3E"}, {"OJS-XSS-004", "x=%3Ciframe+srcdoc%3D%22%3Cscript%3E"}, {"OJS-XSS-005", "x=%3Cbase+href%3D%2F%2Fa.test%2F%3E"}, {"OJS-XSS-005", "x=%3Cbase+href%3D%27https%3A%2F%2Fa.test%2F%27%3E"}}
	for i, tc := range positives {
		t.Run(fmt.Sprintf("xss_%02d", i), func(t *testing.T) {
			got := evalBody(tc.body)
			for _, id := range got {
				if id == tc.rule {
					return
				}
			}
			t.Fatalf("expected %s, got %v", tc.rule, got)
		})
	}
	decimals := []string{"35", "38", "47", "58", "59", "60", "62", "63"}
	hexes := []string{"23", "26", "2f", "3a", "3b", "3c", "3e", "3f"}
	for _, v := range decimals {
		if got := evalBody("x=%26%23" + v + "%3B"); !contains(got, "OJS-XSS-006-numeric-character-reference") {
			t.Errorf("decimal entity %s missed: %v", v, got)
		}
	}
	for _, v := range hexes {
		if got := evalBody("x=%26%23x" + v + "%3B"); !contains(got, "OJS-XSS-006-numeric-character-reference") {
			t.Errorf("hex entity %s missed: %v", v, got)
		}
	}
	for _, body := range []string{"x=ordinary+text+and+%3Cp%3Ebenign%3C%2Fp%3E", "x=%3Cscript%3Econst+a+%3D+1%3B%3C%2Fscript%3E", "x=%3Cimg+src%3Dx%3E", "x=fetch%28%27%2Fapi%27%29", "x=%3Ciframe+srcdoc%3D%27hello%27%3E", "x=%3Cbase+href%3D%27relative%2F%27%3E", "x=onerror%3Deval%28x%29"} {
		if got := evalBody(body); len(got) != 0 {
			t.Errorf("benign input matched %v", got)
		}
	}
}
func contains(values []string, want string) bool {
	for _, v := range values {
		if v == want {
			return true
		}
	}
	return false
}
