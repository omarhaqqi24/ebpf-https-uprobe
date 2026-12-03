package main

import (
	"fmt"
	"log"
	"os"
	"path/filepath"
	"sort"

	"github.com/cilium/ebpf"
)

const (
	maxRuntimePredicates = 32
	maxRuntimeRules      = 32
	maxScopes            = 16
	maxScopeName         = 64
	maxFormValueScopes   = 13
	maxRepeatMax         = 64
	maxScopedStates      = 576
)

type RuleFile struct {
	Tags               []string            `yaml:"tags"`
	Action             RuleAction          `yaml:"action"`
	ID                 string              `yaml:"id"`
	Name               string              `yaml:"name"`
	Vulnerability      string              `yaml:"vulnerability"`
	Description        string              `yaml:"description"`
	Enabled            *bool               `yaml:"enabled"`
	Severity           string              `yaml:"severity"`
	Match              RuleExpression      `yaml:"match"`
	Predicates         []RulePredicate     `yaml:"-"`
	CompiledExpression *CompiledExpression `yaml:"-"`
}
type RuleAction struct {
	Type string `yaml:"type"`
}
type RuleScope struct {
	Type  string `yaml:"type"`
	Name  string `yaml:"name,omitempty"`
	Group string `yaml:"group,omitempty"`
}
type RulePredicate struct {
	ID      string    `yaml:"id"`
	Field   RuleScope `yaml:"field"`
	Matcher *Matcher  `yaml:"matcher"`
}
type Matcher struct {
	CaseSensitive *bool          `yaml:"case_sensitive,omitempty"`
	Tokens        []MatcherToken `yaml:"tokens"`
}
type MatcherToken struct {
	Literal     *string          `yaml:"literal,omitempty"`
	Repeat      *RepeatToken     `yaml:"repeat,omitempty"`
	Wildcard    *RepeatToken     `yaml:"wildcard,omitempty"`
	Optional    []MatcherToken   `yaml:"optional,omitempty"`
	Alternation [][]MatcherToken `yaml:"alternation,omitempty"`
	AnyOf       []MatcherToken   `yaml:"any_of,omitempty"`
}
type RepeatToken struct {
	Chars   []string `yaml:"chars,omitempty"`
	Exclude []string `yaml:"exclude,omitempty"`
	Min     *int     `yaml:"min"`
	Max     *int     `yaml:"max"`
}

type runtimePredicate struct {
	RuleIndex uint32
	Enabled   uint8
	Pad       [3]byte
}
type runtimeRule struct {
	PredicateMask uint32
	Enabled       uint8
	Action        uint8
	ClauseCount   uint8
	Pad           uint8
	ClauseMasks   [maxExprClauses]uint32
}
type runtimeAutomatonTransition struct {
	NextState  uint32
	Predicates uint32
}

var predicateLabels = map[uint32]string{}
var ruleLabels = map[uint32]string{}
var ruleSeverities = map[uint32]string{}

func loadRules(dir string) ([]RuleFile, []runtimePredicate, []runtimeRule, error) {
	predicateLabels = map[uint32]string{}
	ruleLabels = map[uint32]string{}
	ruleSeverities = map[uint32]string{}
	files, err := filepath.Glob(filepath.Join(dir, "*.yaml"))
	if err != nil {
		return nil, nil, nil, err
	}
	more, err := filepath.Glob(filepath.Join(dir, "*.yml"))
	if err != nil {
		return nil, nil, nil, err
	}
	files = append(files, more...)
	sort.Strings(files)
	if len(files) == 0 {
		return nil, nil, nil, fmt.Errorf("no YAML rule files found in %s", dir)
	}
	rules := make([]RuleFile, 0, len(files))
	predicates := make([]runtimePredicate, 0, maxRuntimePredicates)
	runtimeRules := make([]runtimeRule, 0, maxRuntimeRules)
	seenRules := map[string]bool{}
	seenPredicateIDs := map[string]bool{}
	for _, file := range files {
		data, err := os.ReadFile(file)
		if err != nil {
			return nil, nil, nil, fmt.Errorf("%s: %w", file, err)
		}
		rule, err := decodeRule(data)
		if err != nil {
			return nil, nil, nil, fmt.Errorf("%s: %w", file, err)
		}
		if seenRules[rule.ID] {
			return nil, nil, nil, fmt.Errorf("%s: duplicate rule id %q", file, rule.ID)
		}
		for _, pred := range rule.Predicates {
			if seenPredicateIDs[pred.ID] {
				return nil, nil, nil, fmt.Errorf("%s rule %s: duplicate predicate id %q", file, rule.ID, pred.ID)
			}
			seenPredicateIDs[pred.ID] = true
		}
		if len(predicates)+len(rule.Predicates) > maxRuntimePredicates {
			return nil, nil, nil, fmt.Errorf("%s: total predicates exceed %d", file, maxRuntimePredicates)
		}
		if len(rules) >= maxRuntimeRules {
			return nil, nil, nil, fmt.Errorf("%s: exceeds %d rules", file, maxRuntimeRules)
		}
		if len(rule.Predicates) == 0 {
			return nil, nil, nil, fmt.Errorf("%s rule %s: match must contain predicates", file, rule.ID)
		}
		seenRules[rule.ID] = true
		ruleIndex := uint32(len(rules))
		predicateBase := uint32(len(predicates))
		rules = append(rules, rule)
		rr := runtimeRule{Enabled: 1}
		if !*rule.Enabled {
			rr.Enabled = 0
		}
		if rule.Action.Type == "block" {
			rr.Action = 1
		}
		for pi, predicate := range rule.Predicates {
			predIndex := predicateBase + uint32(pi)
			bit := uint32(1) << predIndex
			pred := runtimePredicate{RuleIndex: ruleIndex, Enabled: 1}
			if !*rule.Enabled {
				pred.Enabled = 0
			}
			predicates = append(predicates, pred)
			rr.PredicateMask |= bit
			predicateLabels[bit] = rule.ID + "/" + predicate.ID
		}
		compiled := rule.CompiledExpression
		if len(compiled.Clauses) > maxExprClauses {
			return nil, nil, nil, fmt.Errorf("%s rule %s: expression exceeds %d clauses", file, rule.ID, maxExprClauses)
		}
		rr.ClauseCount = uint8(len(compiled.Clauses))
		for ci, localMask := range compiled.Clauses {
			var globalMask uint32
			for pi := range rule.Predicates {
				if localMask&(uint32(1)<<uint(pi)) != 0 {
					globalMask |= uint32(1) << (predicateBase + uint32(pi))
				}
			}
			rr.ClauseMasks[ci] = globalMask
		}
		runtimeRules = append(runtimeRules, rr)
		ruleLabels[1<<ruleIndex] = rule.ID
		ruleSeverities[1<<ruleIndex] = rule.Severity
	}
	return rules, predicates, runtimeRules, nil
}

func asciiLower(b byte) byte {
	if b >= 'A' && b <= 'Z' {
		return b + ('a' - 'A')
	}
	return b
}

func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] > 0x7f {
			return false
		}
	}
	return true
}

type scopeKey struct {
	Type string
	Name string
}
type runtimeScopeKey struct {
	PrefixLen uint32
	Kind      uint8
	NameLen   uint8
	Pad       uint16
	Name      [maxScopeName]byte
}

func scopeRegistryName(scope *RuleScope) string {
	if scope == nil {
		return ""
	}
	if scope.Type == "http_body_form_value" {
		return scope.Group
	}
	return scope.Name
}

func makeRuntimeScopeKey(k scopeKey) runtimeScopeKey {
	var v runtimeScopeKey
	switch k.Type {
	case "http_header_value":
		v.Kind = 1
	case "http_body_form_value":
		v.Kind = 3
	case "http_request":
		v.Kind = 4
	default:
		v.Kind = 2
	}
	v.NameLen = uint8(len(k.Name))
	v.PrefixLen = uint32((4 + len(k.Name)) * 8)
	copy(v.Name[:], k.Name)
	return v
}
func scopeIDMap(rules []RuleFile) (map[scopeKey]uint32, error) {
	keys := map[scopeKey]bool{}
	for _, r := range rules {
		if r.Enabled != nil && *r.Enabled {
			for _, pred := range r.Predicates {
				scope := &pred.Field
				if pred.Matcher != nil {
					keys[scopeKey{scope.Type, scopeRegistryName(scope)}] = true
				}
			}
		}
	}
	ordered := make([]scopeKey, 0, len(keys))
	for k := range keys {
		ordered = append(ordered, k)
	}
	sort.Slice(ordered, func(i, j int) bool {
		if ordered[i].Type != ordered[j].Type {
			return ordered[i].Type < ordered[j].Type
		}
		return ordered[i].Name < ordered[j].Name
	})
	if len(ordered) > maxScopes {
		return nil, fmt.Errorf("configured structured scopes exceed %d", maxScopes)
	}
	ids := make(map[scopeKey]uint32, len(ordered))
	for i, k := range ordered {
		ids[k] = uint32(i + 1)
	}
	return ids, nil
}
func buildScopedTransitions(rules []RuleFile) (map[uint32]runtimeAutomatonTransition, error) {
	ids, err := scopeIDMap(rules)
	if err != nil {
		return nil, err
	}
	type node struct {
		edge   map[byte][]int
		eps    []int
		output runtimeAutomatonTransition
	}
	out := map[uint32]runtimeAutomatonTransition{}
	for scope, id := range ids {
		nodes := []node{{edge: map[byte][]int{}}}
		roots := []int{}
		for ri, r := range rules {
			if r.Enabled == nil || !*r.Enabled {
				continue
			}
			base := uint32(0)
			for j := 0; j < ri; j++ {
				base += uint32(len(rules[j].Predicates))
			}
			for si, pred := range r.Predicates {
				sigScope := &pred.Field
				if pred.Matcher == nil || sigScope.Type != scope.Type || scopeRegistryName(sigScope) != scope.Name {
					continue
				}
				root := len(nodes)
				roots = append(roots, root)
				nodes = append(nodes, node{edge: map[byte][]int{}})
				cur := root
				caseSensitive := true
				if pred.Matcher.CaseSensitive != nil {
					caseSensitive = *pred.Matcher.CaseSensitive
				}
				var compileSequence func(int, []MatcherToken, int) (int, error)
				compileSequence = func(from int, tokens []MatcherToken, depth int) (int, error) {
					if depth > maxMatcherDepth {
						return 0, fmt.Errorf("matcher nesting exceeds %d", maxMatcherDepth)
					}
					current := from
					addEdge := func(src, dst int, b byte, fold bool) {
						nodes[src].edge[b] = append(nodes[src].edge[b], dst)
						if fold && b >= 'a' && b <= 'z' {
							nodes[src].edge[b-('a'-'A')] = append(nodes[src].edge[b-('a'-'A')], dst)
						}
						if fold && b >= 'A' && b <= 'Z' {
							nodes[src].edge[b+('a'-'A')] = append(nodes[src].edge[b+('a'-'A')], dst)
						}
					}
					for _, tok := range tokens {
						if tok.Literal != nil {
							for _, b := range []byte(*tok.Literal) {
								next := len(nodes)
								nodes = append(nodes, node{edge: map[byte][]int{}})
								addEdge(current, next, b, !caseSensitive)
								current = next
							}
							continue
						}
						repeat := tok.Repeat
						wildcard := tok.Wildcard != nil
						if wildcard {
							repeat = tok.Wildcard
						}
						if repeat != nil {
							set := func(src, dst int) {
								if wildcard {
									excluded := [256]bool{}
									for _, ch := range repeat.Exclude {
										b := ch[0]
										excluded[b] = true
										if !caseSensitive && b >= 'A' && b <= 'Z' {
											excluded[b+('a'-'A')] = true
										}
										if !caseSensitive && b >= 'a' && b <= 'z' {
											excluded[b-('a'-'A')] = true
										}
									}
									for v := 0; v < 256; v++ {
										if !excluded[byte(v)] {
											nodes[src].edge[byte(v)] = append(nodes[src].edge[byte(v)], dst)
										}
									}
								} else {
									for _, ch := range repeat.Chars {
										addEdge(src, dst, ch[0], !caseSensitive)
									}
								}
							}
							for n := 0; n < *repeat.Min; n++ {
								next := len(nodes)
								nodes = append(nodes, node{edge: map[byte][]int{}})
								set(current, next)
								current = next
							}
							if repeat.Max == nil {
								loop := len(nodes)
								nodes = append(nodes, node{edge: map[byte][]int{}})
								nodes[current].eps = append(nodes[current].eps, loop)
								set(current, current)
								current = loop
							} else {
								for n := *repeat.Min; n < *repeat.Max; n++ {
									next := len(nodes)
									nodes = append(nodes, node{edge: map[byte][]int{}})
									nodes[current].eps = append(nodes[current].eps, next)
									set(current, next)
									current = next
								}
								exit := len(nodes)
								nodes = append(nodes, node{edge: map[byte][]int{}})
								nodes[current].eps = append(nodes[current].eps, exit)
								current = exit
							}
							continue
						}
						if tok.Optional != nil {
							join := len(nodes)
							nodes = append(nodes, node{edge: map[byte][]int{}})
							nodes[current].eps = append(nodes[current].eps, join)
							branch, err := compileSequence(current, tok.Optional, depth+1)
							if err != nil {
								return 0, err
							}
							nodes[branch].eps = append(nodes[branch].eps, join)
							current = join
							continue
						}
						alternatives := tok.Alternation
						if tok.AnyOf != nil {
							alternatives = make([][]MatcherToken, 0, len(tok.AnyOf))
							for _, alternative := range tok.AnyOf {
								alternatives = append(alternatives, []MatcherToken{alternative})
							}
						}
						if alternatives != nil {
							join := len(nodes)
							nodes = append(nodes, node{edge: map[byte][]int{}})
							for _, alternative := range alternatives {
								branch := len(nodes)
								nodes = append(nodes, node{edge: map[byte][]int{}})
								nodes[current].eps = append(nodes[current].eps, branch)
								finish, err := compileSequence(branch, alternative, depth+1)
								if err != nil {
									return 0, err
								}
								nodes[finish].eps = append(nodes[finish].eps, join)
							}
							current = join
						}
					}
					return current, nil
				}
				finish, err := compileSequence(cur, pred.Matcher.Tokens, 1)
				if err != nil {
					return nil, err
				}
				cur = finish
				if len(nodes) > maxScopedNFAStates {
					return nil, fmt.Errorf("scope %s/%s matcher exceeds %d NFA nodes", scope.Type, scope.Name, maxScopedNFAStates)
				}
				nodes[cur].output.Predicates = 1 << (base + uint32(si))
			}
		}
		if len(roots) == 0 {
			continue
		}
		closure := func(a []bool) {
			for again := true; again; {
				again = false
				for i, on := range a {
					if on {
						for _, n := range nodes[i].eps {
							if !a[n] {
								a[n] = true
								again = true
							}
						}
					}
				}
			}
		}
		key := func(a []bool) string {
			b := make([]byte, len(a))
			for i, v := range a {
				if v {
					b[i] = 1
				}
			}
			return string(b)
		}
		start := make([]bool, len(nodes))
		for _, r := range roots {
			start[r] = true
		}
		closure(start)
		sets := [][]bool{start}
		sid := map[string]int{key(start): 0}
		for st := 0; st < len(sets); st++ {
			for v := 0; v < 256; v++ {
				next := make([]bool, len(nodes))
				for i, on := range sets[st] {
					if on {
						for _, n := range nodes[i].edge[byte(v)] {
							next[n] = true
						}
					}
				}
				for _, r := range roots {
					next[r] = true
				}
				closure(next)
				k := key(next)
				n, ok := sid[k]
				if !ok {
					if len(sets) >= maxScopedStates {
						return nil, fmt.Errorf("scope %s/%s matcher exceeds %d states", scope.Type, scope.Name, maxScopedStates)
					}
					n = len(sets)
					sid[k] = n
					sets = append(sets, next)
				}
				tr := runtimeAutomatonTransition{NextState: uint32(n)}
				for i, on := range next {
					if on {
						tr.Predicates |= nodes[i].output.Predicates
					}
				}
				mapKey := (id*maxScopedStates+uint32(st))*256 + uint32(v)
				out[mapKey] = tr
			}
		}
	}
	return out, nil
}

func applyRules(dir string, predicateMap, configs, scoped, scopes, formValueScopes *ebpf.Map) error {
	rules, predicates, ruleConfigs, err := loadRules(dir)
	if err != nil {
		return err
	}
	scopedCompiled, err := buildScopedTransitions(rules)
	if err != nil {
		return err
	}
	scopeIDs, err := scopeIDMap(rules)
	if err != nil {
		return err
	}
	if len(scopedCompiled) > maxScopes*maxScopedStates*256 {
		return fmt.Errorf("scoped transition count exceeds configured capacity")
	}
	for scope, id := range scopeIDs {
		key := makeRuntimeScopeKey(scope)
		if err := scopes.Update(&key, id, ebpf.UpdateAny); err != nil {
			return fmt.Errorf("loading scope %s/%s: %w", scope.Type, scope.Name, err)
		}
	}
	formIDs, err := formValueScopeIDs(rules, scopeIDs)
	if err != nil {
		return err
	}
	for i := uint32(0); i < maxFormValueScopes; i++ {
		var id uint32
		if int(i) < len(formIDs) {
			id = formIDs[i]
		}
		if err := formValueScopes.Update(&i, id, ebpf.UpdateAny); err != nil {
			return fmt.Errorf("loading generic form-value scope %d: %w", i, err)
		}
	}
	for key, value := range scopedCompiled {
		if err := scoped.Update(key, value, ebpf.UpdateAny); err != nil {
			return fmt.Errorf("loading matcher transition %d: %w", key, err)
		}
	}
	for i := uint32(0); i < maxRuntimePredicates; i++ {
		var v runtimePredicate
		if int(i) < len(predicates) {
			v = predicates[i]
		}
		if err := predicateMap.Update(i, v, ebpf.UpdateAny); err != nil {
			return fmt.Errorf("loading predicate index %d: %w", i, err)
		}
	}
	for i := uint32(0); i < maxRuntimeRules; i++ {
		var v runtimeRule
		if int(i) < len(ruleConfigs) {
			v = ruleConfigs[i]
		}
		if err := configs.Update(i, v, ebpf.UpdateAny); err != nil {
			return fmt.Errorf("loading rule index %d: %w", i, err)
		}
	}
	log.Printf("loaded eBPF rules=%d predicates=%d scopes=%d", len(rules), len(predicates), len(scopeIDs))
	return nil
}

func formValueScopeIDs(rules []RuleFile, ids map[scopeKey]uint32) ([]uint32, error) {
	keys := make([]scopeKey, 0)
	for _, r := range rules {
		if r.Enabled == nil || !*r.Enabled {
			continue
		}
		for _, pred := range r.Predicates {
			sc := &pred.Field
			if sc.Type == "http_body_form_value" {
				k := scopeKey{sc.Type, scopeRegistryName(sc)}
				if _, ok := ids[k]; ok {
					keys = append(keys, k)
				}
			}
		}
	}
	seen := map[scopeKey]bool{}
	uniq := keys[:0]
	for _, k := range keys {
		if !seen[k] {
			seen[k] = true
			uniq = append(uniq, k)
		}
	}
	sort.Slice(uniq, func(i, j int) bool { return uniq[i].Name < uniq[j].Name })
	if len(uniq) > maxFormValueScopes {
		return nil, fmt.Errorf("generic form-value scope groups exceed %d", maxFormValueScopes)
	}
	out := make([]uint32, 0, len(uniq))
	for _, k := range uniq {
		out = append(out, ids[k])
	}
	return out, nil
}
