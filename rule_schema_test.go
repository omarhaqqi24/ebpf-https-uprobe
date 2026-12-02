package main

import (
	"strings"
	"testing"
)

func testLeaf(id string) RuleExpression {
	token := "x"
	return RuleExpression{ID: id, Field: &RuleScope{Type: "http_body_parameter", Name: "p"}, Matcher: &StructuredMatcher{Tokens: []MatcherToken{{Literal: &token}}}}
}

func TestCompileNestedRuleExpressionsToDNF(t *testing.T) {
	a, b, c := testLeaf("A"), testLeaf("B"), testLeaf("C")
	expr, err := CompileRuleExpression(RuleExpression{All: []RuleExpression{a, {Any: []RuleExpression{b, c}}}})
	if err != nil {
		t.Fatal(err)
	}
	if len(expr.Clauses) != 2 || expr.Clauses[0] != 3 || expr.Clauses[1] != 5 {
		t.Fatalf("A AND (B OR C) clauses=%v, want [3 5]", expr.Clauses)
	}
	for _, tc := range []struct {
		matched uint32
		want    bool
	}{{1, false}, {3, true}, {5, true}, {7, true}} {
		if got := EvaluateCompiledExpression(expr, tc.matched); got != tc.want {
			t.Errorf("matched=%03b got=%t want=%t", tc.matched, got, tc.want)
		}
	}
}

func TestCompileAlternatingConjunctionsToDNF(t *testing.T) {
	leaves := []RuleExpression{testLeaf("A"), testLeaf("B"), testLeaf("C"), testLeaf("D")}
	ab := RuleExpression{All: []RuleExpression{leaves[0], leaves[1]}}
	cd := RuleExpression{All: []RuleExpression{leaves[2], leaves[3]}}
	expr, err := CompileRuleExpression(RuleExpression{Any: []RuleExpression{ab, cd}})
	if err != nil {
		t.Fatal(err)
	}
	if len(expr.Clauses) != 2 || expr.Clauses[0] != 3 || expr.Clauses[1] != 12 {
		t.Fatalf("(A AND B) OR (C AND D) clauses=%v", expr.Clauses)
	}
	for _, tc := range []struct {
		matched uint32
		want    bool
	}{{1, false}, {3, true}, {12, true}, {5, false}} {
		if got := EvaluateCompiledExpression(expr, tc.matched); got != tc.want {
			t.Errorf("matched=%04b got=%t want=%t", tc.matched, got, tc.want)
		}
	}
}

func TestSchemaV2StrictDecodeAndValidation(t *testing.T) {
	enabled := true
	_ = enabled
	valid := `schema_version: 2
id: TEST
name: test
severity: high
enabled: true
action:
  type: detect
match:
  any:
    - id: A
      field: {type: http_body_parameter, name: p}
      matcher:
        tokens: [{literal: x}]
`
	rule, expr, err := decodeSchemaV2([]byte(valid))
	if err != nil {
		t.Fatal(err)
	}
	if rule.ID != "TEST" || len(expr.PredicateIDs) != 1 || expr.Clauses[0] != 1 {
		t.Fatalf("unexpected compiled schema: %+v %+v", rule, expr)
	}
	if _, _, err := decodeSchemaV2([]byte(strings.Replace(valid, "type: detect", "type: block\nunknown: true", 1))); err == nil {
		t.Fatal("unknown field accepted")
	}
	if _, _, err := decodeSchemaV2([]byte(strings.Replace(valid, "type: detect", "type: deny", 1))); err == nil {
		t.Fatal("invalid action accepted")
	}
}

func TestExpressionComplexityLimits(t *testing.T) {
	expr := testLeaf("leaf")
	for i := 0; i < maxExprDepth; i++ {
		expr = RuleExpression{All: []RuleExpression{expr}}
	}
	if _, err := CompileRuleExpression(expr); err == nil {
		t.Fatal("over-depth expression accepted")
	}
	branches := make([]RuleExpression, maxExprClauses+1)
	for i := range branches {
		branches[i] = testLeaf("p" + string(rune('a'+i)))
	}
	if _, err := CompileRuleExpression(RuleExpression{Any: branches}); err == nil {
		t.Fatal("over-clause expression accepted")
	}
}

func TestStructuredMatcherV2Operators(t *testing.T) {
	str := func(s string) *string { return &s }
	num := func(n int) *int { return &n }
	matcher := &StructuredMatcher{CaseSensitive: func() *bool { v := false; return &v }(), Tokens: []MatcherToken{
		{Literal: str("A")},
		{Wildcard: &RepeatToken{Min: num(1), Max: num(3)}},
		{Optional: []MatcherToken{{Literal: str("Z")}}},
		{AnyOf: []MatcherToken{{Literal: str("END")}, {Literal: str("STOP")}}},
	}}
	if err := validateMatcherTokens(matcher); err != nil {
		t.Fatal(err)
	}
	rule := RuleFile{ID: "M", Action: RuleAction{Type: "block"}, Enabled: func() *bool { v := true; return &v }(), Signatures: []RuleSignature{{ID: "P", Matcher: matcher, Scope: &RuleScope{Type: "http_body_parameter", Name: "p"}}}}
	trans, err := buildScopedTransitions([]RuleFile{rule})
	if err != nil {
		t.Fatal(err)
	}
	ids, _ := scopeIDMap([]RuleFile{rule})
	id := ids[scopeKey{"http_body_parameter", "p"}]
	matches := func(input string) bool {
		state := uint32(0)
		var bits uint32
		for _, b := range []byte(input) {
			tr := trans[(id*maxScopedStates+state)*256+uint32(b)]
			state = tr.NextState
			bits |= tr.Matches
		}
		return bits&1 != 0
	}
	for _, input := range []string{"aXEND", "aXYZSTOP", "a12STOP", "aXYZEND"} {
		if !matches(input) {
			t.Errorf("expected matcher to accept %q", input)
		}
	}
	for _, input := range []string{"aEND", "a1234END", "aXNOPE", "aXzNOPE"} {
		if matches(input) {
			t.Errorf("expected matcher to reject %q", input)
		}
	}
}
func TestMatcherTokenValidationLimits(t *testing.T) {
	n := 1
	tooLong := maxRepeatMax + 1
	tests := []struct {
		name  string
		token MatcherToken
	}{
		{"unbounded wildcard", MatcherToken{Wildcard: &RepeatToken{Min: &n}}},
		{"over-bound wildcard", MatcherToken{Wildcard: &RepeatToken{Min: &n, Max: &tooLong}}},
		{"single branch alternation", MatcherToken{Alternation: [][]MatcherToken{{{Literal: func() *string { s := "x"; return &s }()}}}}},
		{"single any_of", MatcherToken{AnyOf: []MatcherToken{{Literal: func() *string { s := "x"; return &s }()}}}},
		{"empty optional", MatcherToken{Optional: []MatcherToken{}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := validateMatcherTokens(&StructuredMatcher{Tokens: []MatcherToken{tt.token}}); err == nil {
				t.Fatal("invalid matcher accepted")
			}
		})
	}
}

func TestSchemaV2DecodesAnyOfCaseInsensitive(t *testing.T) {
	yamlRule := `schema_version: 2
id: ANYOF
name: any of and folded
enabled: true
action: {type: detect}
match:
  field: {type: http_body_parameter, name: q}
  matcher:
    case_sensitive: false
    tokens:
      - any_of:
          - {literal: alpha}
          - {literal: beta}
`
	rule, compiled, err := decodeSchemaV2([]byte(yamlRule))
	if err != nil {
		t.Fatal(err)
	}
	if rule.ID != "ANYOF" || len(compiled.PredicateIDs) != 1 {
		t.Fatalf("unexpected decode: %+v", rule)
	}
	r := ruleFileFromSchemaV2(rule, compiled)
	trans, err := buildScopedTransitions([]RuleFile{r})
	if err != nil {
		t.Fatal(err)
	}
	ids, _ := scopeIDMap([]RuleFile{r})
	id := ids[scopeKey{"http_body_parameter", "q"}]
	matched := func(s string) bool {
		st := uint32(0)
		var bits uint32
		for _, b := range []byte(s) {
			tr := trans[(id*maxScopedStates+st)*256+uint32(b)]
			st = tr.NextState
			bits |= tr.Matches
		}
		return bits&1 != 0
	}
	if !matched("ALPHA") || !matched("BeTa") || matched("gamma") {
		t.Fatal("any_of/case-insensitive decoding or matching failed")
	}
}
func TestScopedMatcherNFAComplexityLimit(t *testing.T) {
	min, max := 0, maxRepeatMax
	tokens := make([]MatcherToken, 32)
	for i := range tokens {
		tokens[i] = MatcherToken{Wildcard: &RepeatToken{Min: &min, Max: &max}}
	}
	enabled := true
	rule := RuleFile{ID: "NFA", Enabled: &enabled, Signatures: []RuleSignature{{ID: "P", Scope: &RuleScope{Type: "http_body_parameter", Name: "q"}, Matcher: &StructuredMatcher{Tokens: tokens}}}}
	if _, err := buildScopedTransitions([]RuleFile{rule}); err == nil {
		t.Fatal("over-budget NFA accepted")
	}
}

func TestFormDecoderEncodedNameValueAndStreaming(t *testing.T) {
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
	fields, err := d.Finish()
	if err != nil {
		t.Fatal(err)
	}
	if len(fields) != 2 || string(fields[1].Name) != "title[en_US]" || string(fields[1].Value) != "<script>alert(\"halo lee\")</script>" {
		t.Fatalf("decoded fields=%+v", fields)
	}
}
func TestFormDecoderRawDelimitersOnePassAndHexCase(t *testing.T) {
	var d formDecoder
	if err := d.Feed([]byte("a%26b=x%26y%3Dz%2526q&c=%2b+%3d")); err != nil {
		t.Fatal(err)
	}
	fields, err := d.Finish()
	if err != nil {
		t.Fatal(err)
	}
	if len(fields) != 2 || string(fields[0].Name) != "a&b" || string(fields[0].Value) != "x&y=z%26q" || string(fields[1].Value) != "+ =" {
		t.Fatalf("raw boundaries/double decode incorrect: %+v", fields)
	}
	var upper formDecoder
	if err := upper.Feed([]byte("%5B%2f%41")); err != nil {
		t.Fatal(err)
	}
	got, err := upper.Finish()
	if err != nil || len(got) != 1 || string(got[0].Name) != "[/A" {
		t.Fatalf("uppercase hex failed: %+v %v", got, err)
	}
}
func TestFormDecoderRejectsMalformedAndTruncatedEscapes(t *testing.T) {
	for _, raw := range []string{"x=%", "x=%G0", "x=%0G"} {
		var d formDecoder
		if err := d.Feed([]byte(raw)); err == nil {
			if _, err = d.Finish(); err == nil {
				t.Errorf("accepted malformed form %q", raw)
			}
		}
	}
}
