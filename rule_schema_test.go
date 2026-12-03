package main

import (
	"strings"
	"testing"
)

func testLeaf(id string) RuleExpression {
	x := "x"
	f := RuleScope{Type: "http_body_parameter", Name: "p"}
	return RuleExpression{ID: id, Field: &f, Matcher: &Matcher{Tokens: []MatcherToken{{Literal: &x}}}}
}
func TestUnifiedExpressionAndStrictDecoder(t *testing.T) {
	a, b, c := testLeaf("A"), testLeaf("B"), testLeaf("C")
	e, err := CompileRuleExpression(RuleExpression{All: []RuleExpression{a, {Any: []RuleExpression{b, c}}}})
	if err != nil || len(e.Clauses) != 2 || e.Clauses[0] != 3 || e.Clauses[1] != 5 {
		t.Fatalf("expression=%+v err=%v", e, err)
	}
	valid := "id: TEST\nname: test\nenabled: true\naction: {type: detect}\nmatch:\n  any:\n    - id: P\n      field: {type: http_body_parameter, name: q}\n      matcher: {tokens: [{literal: x}]}\n"
	r, err := decodeRule([]byte(valid))
	if err != nil || r.ID != "TEST" || len(r.Predicates) != 1 {
		t.Fatalf("rule=%+v err=%v", r, err)
	}
	for _, bad := range []string{strings.Replace(valid, "id: TEST", "schema_version: 2\nid: TEST", 1), strings.Replace(valid, "match:\n", "signatures: []\nmatch:\n", 1), strings.Replace(valid, "matcher: {tokens: [{literal: x}]}", "pattern: x", 1), valid + "---\nid: SECOND\n"} {
		if _, err := decodeRule([]byte(bad)); err == nil {
			t.Errorf("accepted invalid %q", bad)
		}
	}
}
func TestUnifiedMatcherWildcardExclude(t *testing.T) {
	s := func(v string) *string { return &v }
	n := func(v int) *int { return &v }
	m := &Matcher{Tokens: []MatcherToken{{Literal: s("A")}, {Wildcard: &RepeatToken{Min: n(0), Max: n(4), Exclude: []string{"<", ">"}}}, {Alternation: [][]MatcherToken{{{Literal: s("B")}}, {{Literal: s("C")}}}}}}
	f := RuleScope{Type: "http_body_parameter", Name: "p"}
	on := true
	r := RuleFile{ID: "R", Name: "R", Enabled: &on, Predicates: []RulePredicate{{ID: "P", Field: f, Matcher: m}}}
	tr, err := buildScopedTransitions([]RuleFile{r})
	if err != nil {
		t.Fatal(err)
	}
	ids, _ := scopeIDMap([]RuleFile{r})
	id := ids[scopeKey{"http_body_parameter", "p"}]
	match := func(v string) bool { return scanTransitions(tr, id, []byte(v))&1 != 0 }
	for _, v := range []string{"AB", "A12B", "AC"} {
		if !match(v) {
			t.Errorf("miss %q", v)
		}
	}
	for _, v := range []string{"A<B", "A>B", "A12345B", "AD"} {
		if match(v) {
			t.Errorf("false hit %q", v)
		}
	}
}
func TestUnifiedScopeValidationAndCaseFold(t *testing.T) {
	for _, s := range []RuleScope{{Type: "http_request"}, {Type: "http_header_value", Name: "X-Test"}, {Type: "http_body_parameter", Name: "q"}, {Type: "http_body_form_value", Group: "g"}} {
		if err := validateRuleScope(&s); err != nil {
			t.Errorf("%+v: %v", s, err)
		}
	}
	for _, s := range []RuleScope{{Type: "http_request", Name: "x"}, {Type: "http_header_value", Group: "x"}, {Type: "http_body_form_value", Name: "x"}} {
		if err := validateRuleScope(&s); err == nil {
			t.Errorf("accepted %+v", s)
		}
	}
	x := "Ab"
	fold := false
	m := &Matcher{CaseSensitive: &fold, Tokens: []MatcherToken{{Literal: &x}}}
	f := RuleScope{Type: "http_body_parameter", Name: "p"}
	on := true
	r := RuleFile{ID: "F", Name: "F", Enabled: &on, Predicates: []RulePredicate{{ID: "p", Field: f, Matcher: m}}}
	tr, _ := buildScopedTransitions([]RuleFile{r})
	ids, _ := scopeIDMap([]RuleFile{r})
	if scanTransitions(tr, ids[scopeKey{"http_body_parameter", "p"}], []byte("aB"))&1 == 0 {
		t.Fatal("case fold failed")
	}
}
func TestFormDecoderStreamingRegression(t *testing.T) {
	raw := []byte("csrf=x&title%5Ben_US%5D=%3Cscript%3Ealert(%22halo+lee%22)%3C%2Fscript%3E")
	var d formDecoder
	for i := 0; i < len(raw); i += 3 {
		end := i + 3
		if end > len(raw) {
			end = len(raw)
		}
		if err := d.Feed(raw[i:end]); err != nil {
			t.Fatal(err)
		}
	}
	f, err := d.Finish()
	if err != nil || len(f) != 2 || string(f[1].Name) != "title[en_US]" || string(f[1].Value) != "<script>alert(\"halo lee\")</script>" {
		t.Fatalf("%+v err=%v", f, err)
	}
}

func scanTransitions(transitions map[uint32]runtimeAutomatonTransition, scopeID uint32, input []byte) uint32 {
	var state, matched uint32
	for _, b := range input {
		tr := transitions[(scopeID*maxScopedStates+state)*256+uint32(b)]
		state = tr.NextState
		matched |= tr.Predicates
	}
	return matched
}

func TestAllMatcherOperatorsAndCaseDefaults(t *testing.T) {
	str := func(v string) *string { return &v }
	num := func(v int) *int { return &v }
	fold := false
	cases := []struct {
		name    string
		matcher *Matcher
		yes, no []string
	}{
		{"literal-default-sensitive", &Matcher{Tokens: []MatcherToken{{Literal: str("Ab")}}}, []string{"Ab"}, []string{"ab"}},
		{"repeat-bounded", &Matcher{Tokens: []MatcherToken{{Literal: str("A")}, {Repeat: &RepeatToken{Chars: []string{"x"}, Min: num(1), Max: num(2)}}, {Literal: str("B")}}}, []string{"AxB", "AxxB"}, []string{"AB", "AxxxB", "AxyB"}},
		{"repeat-unbounded", &Matcher{Tokens: []MatcherToken{{Literal: str("A")}, {Repeat: &RepeatToken{Chars: []string{"x"}, Min: num(0)}}, {Literal: str("B")}}}, []string{"AB", "AxxxB"}, []string{"AxC"}},
		{"optional", &Matcher{Tokens: []MatcherToken{{Literal: str("A")}, {Optional: []MatcherToken{{Literal: str("x")}}}, {Literal: str("B")}}}, []string{"AB", "AxB"}, []string{"AxxB"}},
		{"alternation", &Matcher{Tokens: []MatcherToken{{Alternation: [][]MatcherToken{{{Literal: str("http://")}}, {{Literal: str("https://")}}}}}}, []string{"http://", "https://"}, []string{"ftp://"}},
		{"any-of", &Matcher{Tokens: []MatcherToken{{AnyOf: []MatcherToken{{Literal: str("alert(")}, {Literal: str("eval(")}}}}}, []string{"alert(", "eval("}, []string{"prompt("}},
		{"ascii-fold", &Matcher{CaseSensitive: &fold, Tokens: []MatcherToken{{Literal: str("Ab")}}}, []string{"Ab", "aB", "AB"}, []string{"Ac"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := validateMatcherTokens(tc.matcher); err != nil {
				t.Fatal(err)
			}
			for _, s := range tc.yes {
				if !matches(t, tc.matcher, s) {
					t.Errorf("missed %q", s)
				}
			}
			for _, s := range tc.no {
				if matches(t, tc.matcher, s) {
					t.Errorf("unexpected match %q", s)
				}
			}
		})
	}
}

func TestMatcherDepthAndNodeLimits(t *testing.T) {
	str := func(v string) *string { return &v }
	m := &Matcher{Tokens: []MatcherToken{{Literal: str("x")}}}
	for i := 0; i < maxMatcherDepth; i++ {
		m = &Matcher{Tokens: []MatcherToken{{Optional: m.Tokens}}}
	}
	if err := validateMatcherTokens(m); err == nil {
		t.Fatal("accepted matcher beyond nesting limit")
	}
	tokens := make([]MatcherToken, maxMatcherNodes+1)
	for i := range tokens {
		tokens[i] = MatcherToken{Literal: str("x")}
	}
	if err := validateMatcherTokens(&Matcher{Tokens: tokens}); err == nil {
		t.Fatal("accepted matcher beyond token-node limit")
	}
}

func TestRuleActionValidationAndRequiredFields(t *testing.T) {
	base := "id: R\nname: rule\nenabled: true\nmatch:\n  id: P\n  field: {type: http_request}\n  matcher: {tokens: [{literal: x}]}\n"
	for _, tc := range []struct{ text, action string }{{base + "action: {type: detect}\n", "detect"}, {base + "action: {type: block}\n", "block"}} {
		r, err := decodeRule([]byte(tc.text))
		if err != nil || r.Action.Type != tc.action {
			t.Fatalf("action %s: rule=%+v err=%v", tc.action, r, err)
		}
	}
	for _, bad := range []string{base, "name: missing-id\n" + base, "id: R\nenabled: true\naction: {type: block}\nmatch: {}\n", strings.Replace(base, "name: rule", "name: rule\nseverity: urgent", 1)} {
		if _, err := decodeRule([]byte(bad)); err == nil {
			t.Errorf("accepted invalid required/metadata fields: %s", bad)
		}
	}
}

func matches(t *testing.T, matcher *Matcher, input string) bool {
	t.Helper()
	enabled := true
	field := RuleScope{Type: "http_body_parameter", Name: "p"}
	rule := RuleFile{ID: "test", Name: "test", Enabled: &enabled, Predicates: []RulePredicate{{ID: "test-p", Field: field, Matcher: matcher}}}
	transitions, err := buildScopedTransitions([]RuleFile{rule})
	if err != nil {
		t.Fatal(err)
	}
	scopes, err := scopeIDMap([]RuleFile{rule})
	if err != nil {
		t.Fatal(err)
	}
	return scanTransitions(transitions, scopes[scopeKey{"http_body_parameter", "p"}], []byte(input))&1 != 0
}

func TestMatcherCompilerComplexityCaps(t *testing.T) {
	enabled := true
	field := RuleScope{Type: "http_body_parameter", Name: "p"}
	repeat := maxRepeatMax
	tokens := make([]MatcherToken, 32)
	for i := range tokens {
		tokens[i] = MatcherToken{Wildcard: &RepeatToken{Min: &repeat, Max: &repeat}}
	}
	nfaRule := RuleFile{ID: "nfa", Name: "nfa", Enabled: &enabled, Predicates: []RulePredicate{{ID: "nfa-p", Field: field, Matcher: &Matcher{Tokens: tokens}}}}
	if _, err := buildScopedTransitions([]RuleFile{nfaRule}); err == nil {
		t.Fatal("accepted NFA over the configured node cap")
	}

	long := strings.Repeat("x", maxScopedStates)
	literal := &Matcher{Tokens: []MatcherToken{{Literal: &long}}}
	dfaRule := RuleFile{ID: "dfa", Name: "dfa", Enabled: &enabled, Predicates: []RulePredicate{{ID: "dfa-p", Field: field, Matcher: literal}}}
	if _, err := buildScopedTransitions([]RuleFile{dfaRule}); err == nil {
		t.Fatal("accepted DFA over the configured state cap")
	}
}

func TestPredicateAndTokenValidationFailures(t *testing.T) {
	a, b := testLeaf("same"), testLeaf("same")
	if _, err := CompileRuleExpression(RuleExpression{Any: []RuleExpression{a, b}}); err == nil {
		t.Fatal("accepted duplicate predicate IDs")
	}
	str := func(v string) *string { return &v }
	zero, two := 0, 2
	bad := []MatcherToken{
		{},
		{Literal: str("")},
		{Literal: str("é")},
		{Literal: str("x"), Repeat: &RepeatToken{Chars: []string{"x"}, Min: &zero}},
		{Repeat: &RepeatToken{Min: &zero}},
		{Wildcard: &RepeatToken{Min: &two, Max: &zero}},
	}
	for i, token := range bad {
		if err := validateMatcherTokens(&Matcher{Tokens: []MatcherToken{token}}); err == nil {
			t.Errorf("accepted invalid token case %d: %+v", i, token)
		}
	}
}
