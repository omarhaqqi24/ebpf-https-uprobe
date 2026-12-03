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
	ID      string           `yaml:"id,omitempty"`
	All     []RuleExpression `yaml:"all,omitempty"`
	Any     []RuleExpression `yaml:"any,omitempty"`
	Field   *RuleScope       `yaml:"field,omitempty"`
	Matcher *Matcher         `yaml:"matcher,omitempty"`
}

type CompiledExpression struct {
	Root         RuleExpression
	PredicateIDs []string
	Fields       []RuleScope
	Predicates   []RulePredicate
	Clauses      []uint32
}

// decodeRule decodes and validates the single canonical rule format.
func decodeRule(data []byte) (RuleFile, error) {
	dec := yaml.NewDecoder(strings.NewReader(string(data)))
	dec.KnownFields(true)
	var rule RuleFile
	if err := dec.Decode(&rule); err != nil {
		return rule, err
	}
	var extra any
	if err := dec.Decode(&extra); err == nil {
		return rule, fmt.Errorf("multiple YAML documents are not allowed")
	} else if err != io.EOF {
		return rule, err
	}
	rule.ID = strings.TrimSpace(rule.ID)
	rule.Name = strings.TrimSpace(rule.Name)
	if rule.ID == "" {
		return rule, fmt.Errorf("id is required")
	}
	if rule.Name == "" {
		return rule, fmt.Errorf("name is required")
	}
	if rule.Enabled == nil {
		return rule, fmt.Errorf("enabled is required")
	}
	if rule.Action.Type != "detect" && rule.Action.Type != "block" {
		return rule, fmt.Errorf("action.type must be explicit and must be detect or block")
	}
	sev := strings.ToLower(strings.TrimSpace(rule.Severity))
	if sev != "" && sev != "low" && sev != "medium" && sev != "high" && sev != "critical" {
		return rule, fmt.Errorf("invalid severity %q", rule.Severity)
	}
	compiled, err := CompileRuleExpression(rule.Match)
	if err != nil {
		return rule, err
	}
	rule.CompiledExpression = compiled
	rule.Predicates = append([]RulePredicate(nil), compiled.Predicates...)
	for i := range rule.Predicates {
		normalizeRuleScope(&rule.Predicates[i].Field)
	}
	return rule, nil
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
			if e.ID != "" {
				return nil, fmt.Errorf("logical group cannot define predicate id")
			}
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
			return nil, fmt.Errorf("predicate id is required")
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
		compiled.Predicates = append(compiled.Predicates, RulePredicate{ID: id, Field: field, Matcher: e.Matcher})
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

func validateMatcherTokens(m *Matcher) error {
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

func validateRuleScope(scope *RuleScope) error {
	if scope == nil {
		return fmt.Errorf("field is required")
	}
	switch scope.Type {
	case "http_header_value", "http_body_parameter":
		if scope.Group != "" {
			return fmt.Errorf("%s does not accept group", scope.Type)
		}
		if scope.Name == "" || len(scope.Name) > maxScopeName || !isASCII(scope.Name) {
			return fmt.Errorf("%s requires an ASCII name of 1..%d bytes", scope.Type, maxScopeName)
		}
	case "http_body_form_value":
		if scope.Name != "" {
			return fmt.Errorf("http_body_form_value does not take a parameter name")
		}
		if len(scope.Group) > maxScopeName || !isASCII(scope.Group) {
			return fmt.Errorf("form-value group must be at most %d ASCII bytes", maxScopeName)
		}
	case "http_request":
		if scope.Name != "" || scope.Group != "" {
			return fmt.Errorf("http_request does not accept name or group")
		}
	default:
		return fmt.Errorf("unsupported field type %q", scope.Type)
	}
	return nil
}
func normalizeRuleScope(scope *RuleScope) {
	if scope != nil && scope.Type == "http_header_value" {
		scope.Name = strings.ToLower(scope.Name)
	}
}
