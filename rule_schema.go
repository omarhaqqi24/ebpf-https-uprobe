package main

import (
	"fmt"
	"io"
	"strings"

	"gopkg.in/yaml.v3"
)

const (
	maxExprDepth       = 4
	maxExprNodes       = 64
	maxExprPredicates  = 32
	maxExprClauses     = 16
	maxMatcherDepth    = 4
	maxAlternatives    = 8
	maxMatcherNodes    = 64
	maxScopedNFAStates = 2048
)

type RuleExpression struct {
	ID      string             `yaml:"id,omitempty"`
	All     []RuleExpression   `yaml:"all,omitempty"`
	Any     []RuleExpression   `yaml:"any,omitempty"`
	Field   *RuleScope         `yaml:"field,omitempty"`
	Matcher *StructuredMatcher `yaml:"matcher,omitempty"`
}

type schemaV2Rule struct {
	SchemaVersion int            `yaml:"schema_version"`
	ID            string         `yaml:"id"`
	Name          string         `yaml:"name"`
	Description   string         `yaml:"description"`
	Vulnerability string         `yaml:"vulnerability"`
	Tags          []string       `yaml:"tags"`
	Severity      string         `yaml:"severity"`
	Enabled       *bool          `yaml:"enabled"`
	Match         RuleExpression `yaml:"match"`
	Action        RuleAction     `yaml:"action"`
}

type CompiledExpression struct {
	Root         RuleExpression
	PredicateIDs []string
	Fields       []RuleScope
	Clauses      []uint32
}

// decodeSchemaV2 strictly decodes, validates, and compiles a schema-v2 rule.
func decodeSchemaV2(data []byte) (schemaV2Rule, *CompiledExpression, error) {
	var rule schemaV2Rule
	dec := yaml.NewDecoder(strings.NewReader(string(data)))
	dec.KnownFields(true)
	if err := dec.Decode(&rule); err != nil {
		return rule, nil, err
	}
	var extra any
	if err := dec.Decode(&extra); err == nil {
		return rule, nil, fmt.Errorf("multiple YAML documents are not allowed")
	} else if err != io.EOF {
		return rule, nil, err
	}
	if rule.SchemaVersion != 2 {
		return rule, nil, fmt.Errorf("schema_version must be 2")
	}
	if rule.ID == "" || rule.Name == "" {
		return rule, nil, fmt.Errorf("id and name are required")
	}
	if rule.Enabled == nil {
		return rule, nil, fmt.Errorf("enabled is required")
	}
	if rule.Action.Type != "detect" && rule.Action.Type != "block" {
		return rule, nil, fmt.Errorf("action.type must be detect or block")
	}
	if rule.Severity != "" && rule.Severity != "low" && rule.Severity != "medium" && rule.Severity != "high" && rule.Severity != "critical" {
		return rule, nil, fmt.Errorf("invalid severity %q", rule.Severity)
	}
	compiled, err := CompileRuleExpression(rule.Match)
	if err != nil {
		return rule, nil, err
	}
	return rule, compiled, nil
}

// CompileRuleExpression validates a bounded boolean AST and compiles it to DNF.
func CompileRuleExpression(root RuleExpression) (*CompiledExpression, error) {
	compiled := &CompiledExpression{Root: root}
	nodes := 0
	ids := map[string]bool{}
	var visit func(*RuleExpression, int) ([]uint32, error)
	visit = func(e *RuleExpression, depth int) ([]uint32, error) {
		nodes++
		if nodes > maxExprNodes {
			return nil, fmt.Errorf("expression exceeds %d nodes", maxExprNodes)
		}
		if depth > maxExprDepth {
			return nil, fmt.Errorf("expression exceeds depth %d", maxExprDepth)
		}
		groups := 0
		if e.All != nil {
			groups++
		}
		if e.Any != nil {
			groups++
		}
		if groups > 1 {
			return nil, fmt.Errorf("expression node cannot contain both all and any")
		}
		if groups == 1 {
			if e.Field != nil || e.Matcher != nil {
				return nil, fmt.Errorf("logical group cannot also define a predicate")
			}
			children := e.All
			isAll := true
			if e.Any != nil {
				children = e.Any
				isAll = false
			}
			if len(children) == 0 {
				return nil, fmt.Errorf("all/any group must contain at least one child")
			}
			result := []uint32{}
			for i := range children {
				child, err := visit(&children[i], depth+1)
				if err != nil {
					return nil, err
				}
				if isAll {
					if len(result) == 0 {
						result = child
					} else {
						product := make([]uint32, 0, len(result)*len(child))
						for _, a := range result {
							for _, b := range child {
								product = append(product, a|b)
								if len(product) > maxExprClauses {
									return nil, fmt.Errorf("DNF exceeds %d clauses", maxExprClauses)
								}
							}
						}
						result = product
					}
				} else {
					result = append(result, child...)
					if len(result) > maxExprClauses {
						return nil, fmt.Errorf("DNF exceeds %d clauses", maxExprClauses)
					}
				}
			}
			return result, nil
		}
		if e.Field == nil || e.Matcher == nil {
			return nil, fmt.Errorf("predicate requires field and matcher")
		}
		if err := validateRuleScope(e.Field); err != nil {
			return nil, err
		}

		if len(e.Matcher.Tokens) == 0 {
			return nil, fmt.Errorf("matcher tokens must not be empty")
		}
		if len(compiled.PredicateIDs) >= maxExprPredicates {
			return nil, fmt.Errorf("expression exceeds %d predicates", maxExprPredicates)
		}
		id := strings.TrimSpace(e.ID)
		if id == "" {
			id = fmt.Sprintf("predicate-%02d", len(compiled.PredicateIDs))
		}
		if ids[id] {
			return nil, fmt.Errorf("duplicate predicate id %q", id)
		}
		ids[id] = true
		if err := validateMatcherTokens(e.Matcher); err != nil {
			return nil, fmt.Errorf("predicate %s: %w", id, err)
		}
		index := len(compiled.PredicateIDs)
		compiled.PredicateIDs = append(compiled.PredicateIDs, id)
		field := *e.Field
		if field.Type == "http_header_value" {
			field.Name = strings.ToLower(field.Name)
		}
		compiled.Fields = append(compiled.Fields, field)
		return []uint32{uint32(1) << index}, nil
	}
	dnf, err := visit(&compiled.Root, 1)
	if err != nil {
		return nil, err
	}
	if len(dnf) == 0 {
		return nil, fmt.Errorf("expression has no clauses")
	}
	compiled.Clauses = dnf
	return compiled, nil
}

// EvaluateCompiledExpression is a simple reference evaluator used by tests and tooling.
func EvaluateCompiledExpression(expr *CompiledExpression, matched uint32) bool {
	if expr == nil {
		return false
	}
	for _, clause := range expr.Clauses {
		if matched&clause == clause {
			return true
		}
	}
	return false
}

func validateMatcherTokens(m *StructuredMatcher) error {
	if m == nil || len(m.Tokens) == 0 {
		return fmt.Errorf("matcher tokens must not be empty")
	}
	nodes := 0
	var validate func([]MatcherToken, int) error
	validate = func(tokens []MatcherToken, depth int) error {
		if depth > maxMatcherDepth {
			return fmt.Errorf("matcher nesting exceeds %d", maxMatcherDepth)
		}
		if len(tokens) == 0 {
			return fmt.Errorf("matcher sequence must not be empty")
		}
		for i, t := range tokens {
			nodes++
			if nodes > maxMatcherNodes {
				return fmt.Errorf("matcher exceeds %d tokens", maxMatcherNodes)
			}
			kinds := 0
			if t.Literal != nil {
				kinds++
			}
			if t.Repeat != nil {
				kinds++
			}
			if t.Wildcard != nil {
				kinds++
			}
			if t.Optional != nil {
				kinds++
			}
			if t.Alternation != nil {
				kinds++
			}
			if t.AnyOf != nil {
				kinds++
			}
			if kinds != 1 {
				return fmt.Errorf("token %d must define exactly one matcher operator", i)
			}
			if t.Literal != nil && (*t.Literal == "" || !isASCII(*t.Literal)) {
				return fmt.Errorf("token %d literal must be non-empty ASCII", i)
			}
			if t.Repeat != nil || t.Wildcard != nil {
				rt := t.Repeat
				if rt == nil {
					rt = t.Wildcard
				}
				if t.Wildcard != nil && rt.Max == nil {
					return fmt.Errorf("token %d wildcard requires a finite max", i)
				}
				if rt.Min == nil || *rt.Min < 0 {
					return fmt.Errorf("token %d requires non-negative min", i)
				}
				if t.Repeat != nil && len(rt.Chars) == 0 {
					return fmt.Errorf("token %d repeat requires chars", i)
				}
				if rt.Max != nil && (*rt.Max < *rt.Min || *rt.Max > maxRepeatMax) {
					return fmt.Errorf("token %d max must be >= min and <= %d", i, maxRepeatMax)
				}
				if t.Wildcard != nil && len(rt.Chars) > 0 {
					return fmt.Errorf("token %d wildcard cannot combine chars and exclude", i)
				}
				if t.Repeat != nil && len(rt.Exclude) > 0 {
					return fmt.Errorf("token %d repeat cannot use exclude", i)
				}
				excluded := map[byte]bool{}
				for _, ch := range rt.Exclude {
					if len(ch) != 1 || ch[0] > 127 || excluded[ch[0]] {
						return fmt.Errorf("token %d wildcard exclude must contain distinct ASCII bytes", i)
					}
					excluded[ch[0]] = true
				}
				seen := map[byte]bool{}
				for _, ch := range rt.Chars {
					if len(ch) != 1 || ch[0] > 127 || seen[ch[0]] {
						return fmt.Errorf("token %d chars must be distinct ASCII bytes", i)
					}
					seen[ch[0]] = true
				}
			}
			if t.Optional != nil {
				if err := validate(t.Optional, depth+1); err != nil {
					return err
				}
			}
			if t.Alternation != nil {
				if len(t.Alternation) < 2 || len(t.Alternation) > maxAlternatives {
					return fmt.Errorf("token %d alternation must have 2..%d branches", i, maxAlternatives)
				}
				for _, branch := range t.Alternation {
					if err := validate(branch, depth+1); err != nil {
						return err
					}
				}
			}
			if t.AnyOf != nil {
				if len(t.AnyOf) < 2 || len(t.AnyOf) > maxAlternatives {
					return fmt.Errorf("token %d any_of must have 2..%d alternatives", i, maxAlternatives)
				}
				for _, alternative := range t.AnyOf {
					if err := validate([]MatcherToken{alternative}, depth+1); err != nil {
						return err
					}
				}
			}
		}
		return nil
	}
	return validate(m.Tokens, 1)
}

func ruleFileFromSchemaV2(v schemaV2Rule, compiled *CompiledExpression) RuleFile {
	r := RuleFile{SchemaVersion: 2, ID: v.ID, Name: v.Name, Description: v.Description, Vulnerability: v.Vulnerability, Tags: v.Tags, Severity: v.Severity, Enabled: v.Enabled, Action: v.Action, CompiledExpression: compiled}
	index := 0
	var collect func(RuleExpression)
	collect = func(e RuleExpression) {
		if e.Field != nil && e.Matcher != nil {
			id := strings.TrimSpace(e.ID)
			if id == "" {
				id = compiled.PredicateIDs[index]
			}
			field := *e.Field
			r.Signatures = append(r.Signatures, RuleSignature{ID: id, Matcher: e.Matcher, Scope: &field})
			index++
			return
		}
		for _, child := range e.All {
			collect(child)
		}
		for _, child := range e.Any {
			collect(child)
		}
	}
	collect(v.Match)
	return r
}

func validateRuleScope(scope *RuleScope) error {
	if scope == nil {
		return fmt.Errorf("field is required")
	}
	if scope.Type == "http_body_form_value" {
		if scope.Name != "" {
			return fmt.Errorf("http_body_form_value does not take a parameter name")
		}
		if len(scope.Group) > maxScopeName || !isASCII(scope.Group) {
			return fmt.Errorf("form-value group must be at most %d ASCII bytes", maxScopeName)
		}
		return nil
	}
	if scope.Group != "" {
		return fmt.Errorf("group is only supported for http_body_form_value")
	}
	if (scope.Type != "http_header_value" && scope.Type != "http_body_parameter") || scope.Name == "" || len(scope.Name) > maxScopeName || !isASCII(scope.Name) {
		return fmt.Errorf("field must use a supported type and an ASCII name of 1..%d bytes", maxScopeName)
	}
	return nil
}
func normalizeRuleScope(scope *RuleScope) {
	if scope != nil && scope.Type == "http_header_value" {
		scope.Name = strings.ToLower(scope.Name)
	}
}
