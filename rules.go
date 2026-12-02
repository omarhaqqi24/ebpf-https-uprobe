package main

import (
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/cilium/ebpf"
	"gopkg.in/yaml.v3"
)

const (
	maxRuntimeSignatures = 32
	maxRuntimeRules      = 32
	maxPatternBytes      = 24
	maxScopes            = 16
	maxScopeName         = 64
	maxFormValueScopes   = 13
	maxRepeatMax         = 64
	maxScopedStates      = 576
)

type RuleFile struct {
	SchemaVersion      int                 `yaml:"schema_version"`
	Tags               []string            `yaml:"tags"`
	Action             RuleAction          `yaml:"action"`
	ID                 string              `yaml:"id"`
	Name               string              `yaml:"name"`
	Vulnerability      string              `yaml:"vulnerability"`
	Description        string              `yaml:"description"`
	Enabled            *bool               `yaml:"enabled"`
	Severity           string              `yaml:"severity"`
	Match              RuleMatch           `yaml:"match"`
	Signatures         []RuleSignature     `yaml:"signatures"`
	CompiledExpression *CompiledExpression `yaml:"-"`
}
type RuleMatch struct {
	Scope *RuleScope       `yaml:"scope"`
	All   []RuleExpression `yaml:"all,omitempty"`
	Any   []RuleExpression `yaml:"any,omitempty"`
}
type RuleAction struct {
	Type string `yaml:"type"`
}
type RuleScope struct {
	Type  string `yaml:"type"`
	Name  string `yaml:"name,omitempty"`
	Group string `yaml:"group,omitempty"`
}
type RuleSignature struct {
	ID            string             `yaml:"id"`
	Pattern       string             `yaml:"pattern"`
	CaseSensitive *bool              `yaml:"case_sensitive"`
	Matcher       *StructuredMatcher `yaml:"matcher"`
	Scope         *RuleScope         `yaml:"-"`
}
type StructuredMatcher struct {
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

type runtimeSignature struct {
	RuleIndex     uint32
	Enabled       uint8
	CaseSensitive uint8
	PatternLen    uint8
	Pad           uint8
	Pattern       [maxPatternBytes]byte
}
type runtimeRule struct {
	SignatureMask uint32
	Enabled       uint8
	Action        uint8
	ClauseCount   uint8
	Pad           uint8
	ClauseMasks   [maxExprClauses]uint32
}
type runtimeAutomatonTransition struct {
	NextState     uint32
	Matches       uint32
	Rules         uint32
	BlockingRules uint32
}
type automatonNode struct {
	next   map[byte]int
	fail   int
	output runtimeAutomatonTransition
}

var signatureLabels = map[uint32]string{}
var ruleLabels = map[uint32]string{}
var ruleSeverities = map[uint32]string{}

func loadRules(dir string) ([]RuleFile, []runtimeSignature, []runtimeRule, error) {
	signatureLabels = map[uint32]string{}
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
	runtimeSigs := make([]runtimeSignature, 0, maxRuntimeSignatures)
	runtimeRules := make([]runtimeRule, 0, maxRuntimeRules)
	seenRules := map[string]bool{}
	seenSignatures := map[string]bool{}
	for _, file := range files {
		data, err := os.ReadFile(file)
		if err != nil {
			return nil, nil, nil, fmt.Errorf("%s: %w", file, err)
		}
		var marker struct {
			SchemaVersion int `yaml:"schema_version"`
		}
		if err := yaml.Unmarshal(data, &marker); err != nil {
			return nil, nil, nil, fmt.Errorf("%s: %w", file, err)
		}
		var rule RuleFile
		if marker.SchemaVersion == 2 {
			v2, compiled, err := decodeSchemaV2(data)
			if err != nil {
				return nil, nil, nil, fmt.Errorf("%s: %w", file, err)
			}
			rule = ruleFileFromSchemaV2(v2, compiled)
		} else {
			if marker.SchemaVersion != 0 && marker.SchemaVersion != 1 {
				return nil, nil, nil, fmt.Errorf("%s: unsupported schema_version %d", file, marker.SchemaVersion)
			}
			dec := yaml.NewDecoder(strings.NewReader(string(data)))
			dec.KnownFields(true)
			if err := dec.Decode(&rule); err != nil {
				return nil, nil, nil, fmt.Errorf("%s: %w", file, err)
			}
			var extra any
			if err := dec.Decode(&extra); err == nil {
				return nil, nil, nil, fmt.Errorf("%s: multiple YAML documents are not allowed", file)
			} else if err != io.EOF {
				return nil, nil, nil, fmt.Errorf("%s: %w", file, err)
			}
			if len(rule.Match.All) > 0 || len(rule.Match.Any) > 0 {
				return nil, nil, nil, fmt.Errorf("%s: schema v1 does not support boolean groups; use schema v2", file)
			}
			for _, legacySig := range rule.Signatures {
				if legacySig.Matcher != nil && (legacySig.Matcher.CaseSensitive != nil || matcherHasV2Tokens(legacySig.Matcher.Tokens)) {
					return nil, nil, nil, fmt.Errorf("%s: new structured matcher operators require schema v2", file)
				}
			}
		}
		rule.ID = strings.TrimSpace(rule.ID)
		rule.Name = strings.TrimSpace(rule.Name)
		rule.Vulnerability = strings.TrimSpace(rule.Vulnerability)
		if rule.ID == "" || seenRules[rule.ID] {
			return nil, nil, nil, fmt.Errorf("%s: id is empty or duplicated: %q", file, rule.ID)
		}
		if rule.Name == "" {
			return nil, nil, nil, fmt.Errorf("%s: name is required", file)
		}
		if rule.SchemaVersion != 0 && rule.SchemaVersion != 1 && rule.SchemaVersion != 2 {
			return nil, nil, nil, fmt.Errorf("%s: unsupported schema_version %d", file, rule.SchemaVersion)
		}
		if rule.SchemaVersion == 2 && rule.Action.Type != "detect" && rule.Action.Type != "block" {
			return nil, nil, nil, fmt.Errorf("%s: schema v2 action.type must be detect or block", file)
		}
		if rule.SchemaVersion == 0 && rule.Action.Type == "" {
			rule.Action.Type = "detect"
		}
		if rule.Action.Type != "detect" && rule.Action.Type != "block" {
			return nil, nil, nil, fmt.Errorf("%s: action.type must be detect or block", file)
		}
		severity := strings.ToLower(strings.TrimSpace(rule.Severity))
		if severity != "" && severity != "low" && severity != "medium" && severity != "high" && severity != "critical" {
			return nil, nil, nil, fmt.Errorf("%s: severity must be low, medium, high, critical, or omitted", file)
		}
		if rule.Enabled == nil {
			return nil, nil, nil, fmt.Errorf("%s: enabled is required", file)
		}
		if rule.Match.Scope != nil {
			normalizeRuleScope(rule.Match.Scope)
		}
		for i := range rule.Signatures {
			sc := rule.Signatures[i].Scope
			if sc == nil {
				sc = rule.Match.Scope
				rule.Signatures[i].Scope = sc
			}
			if rule.Signatures[i].Matcher != nil {
				if sc == nil {
					return nil, nil, nil, fmt.Errorf("%s: structured matcher requires a field scope", file)
				}
				if err := validateRuleScope(sc); err != nil {
					return nil, nil, nil, fmt.Errorf("%s: %w", file, err)
				}
				normalizeRuleScope(sc)
			}
		}
		if len(rule.Signatures) == 0 || len(rule.Signatures) > maxRuntimeSignatures {
			return nil, nil, nil, fmt.Errorf("%s: signatures must contain 1..%d items", file, maxRuntimeSignatures)
		}
		if len(rules) >= maxRuntimeRules {
			return nil, nil, nil, fmt.Errorf("%s: exceeds %d rules", file, maxRuntimeRules)
		}
		seenRules[rule.ID] = true
		ruleIndex := uint32(len(rules))
		rules = append(rules, rule)
		rr := runtimeRule{Enabled: 1}
		if !*rule.Enabled {
			rr.Enabled = 0
		}
		if rule.Action.Type == "block" {
			rr.Action = 1
		}
		localIDs := map[string]bool{}
		signatureBase := uint32(len(runtimeSigs))
		for _, item := range rule.Signatures {
			sigID := strings.TrimSpace(item.ID)
			if sigID == "" || localIDs[sigID] || seenSignatures[sigID] {
				return nil, nil, nil, fmt.Errorf("%s: signature id is empty or duplicated: %q", file, sigID)
			}
			localIDs[sigID] = true
			seenSignatures[sigID] = true
			if (item.Pattern == "") == (item.Matcher == nil) {
				return nil, nil, nil, fmt.Errorf("%s: signature %s must define exactly one of pattern or matcher", file, sigID)
			}
			pat := []byte(item.Pattern)
			if item.Matcher == nil {
				if len(pat) == 0 || len(pat) > maxPatternBytes {
					return nil, nil, nil, fmt.Errorf("%s: signature %s pattern length invalid", file, sigID)
				}
				for _, b := range pat {
					if b > 0x7f {
						return nil, nil, nil, fmt.Errorf("%s: pattern must be ASCII", file)
					}
				}
			} else if item.Scope == nil || len(item.Matcher.Tokens) == 0 {
				return nil, nil, nil, fmt.Errorf("%s: structured matcher needs a field scope for %s", file, sigID)
			} else {
				if err := validateMatcherTokens(item.Matcher); err != nil {
					return nil, nil, nil, fmt.Errorf("%s: signature %s: %w", file, sigID, err)
				}
			}
			if len(runtimeSigs) >= maxRuntimeSignatures {
				return nil, nil, nil, fmt.Errorf("%s: exceeds %d total signatures", file, maxRuntimeSignatures)
			}
			cs := true
			if item.CaseSensitive != nil {
				cs = *item.CaseSensitive
			}
			sigIndex := uint32(len(runtimeSigs))
			bit := uint32(1) << sigIndex
			rs := runtimeSignature{RuleIndex: ruleIndex, Enabled: 1, PatternLen: uint8(len(pat)), CaseSensitive: 1}
			if !*rule.Enabled {
				rs.Enabled = 0
			}
			if !cs {
				rs.CaseSensitive = 0
			}
			for i, b := range pat {
				rs.Pattern[len(pat)-1-i] = b
			}
			runtimeSigs = append(runtimeSigs, rs)
			rr.SignatureMask |= bit
			label := rule.ID + "/" + sigID
			signatureLabels[bit] = label

		}
		if rule.CompiledExpression != nil {
			if len(rule.CompiledExpression.Clauses) > maxExprClauses {
				return nil, nil, nil, fmt.Errorf("%s: expression exceeds %d clauses", file, maxExprClauses)
			}
			rr.ClauseCount = uint8(len(rule.CompiledExpression.Clauses))
			for ci, localMask := range rule.CompiledExpression.Clauses {
				var globalMask uint32
				for pi := range rule.Signatures {
					if localMask&(uint32(1)<<uint(pi)) != 0 {
						globalMask |= uint32(1) << (signatureBase + uint32(pi))
					}
				}
				rr.ClauseMasks[ci] = globalMask
			}
		} else {
			for pi := range rule.Signatures {
				rr.ClauseMasks[pi] = uint32(1) << (signatureBase + uint32(pi))
				rr.ClauseCount++
			}
		}
		runtimeRules = append(runtimeRules, rr)
		ruleLabels[1<<ruleIndex] = rule.ID
		ruleSeverities[1<<ruleIndex] = rule.Severity
	}
	return rules, runtimeSigs, runtimeRules, nil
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
			for _, sig := range r.Signatures {
				scope := sig.Scope
				if scope == nil {
					scope = r.Match.Scope
				}
				if sig.Matcher != nil && scope != nil {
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
				base += uint32(len(rules[j].Signatures))
			}
			for si, sig := range r.Signatures {
				sigScope := sig.Scope
				if sigScope == nil {
					sigScope = r.Match.Scope
				}
				if sig.Matcher == nil || sigScope == nil || sigScope.Type != scope.Type || scopeRegistryName(sigScope) != scope.Name {
					continue
				}
				root := len(nodes)
				roots = append(roots, root)
				nodes = append(nodes, node{edge: map[byte][]int{}})
				cur := root
				caseSensitive := true
				if sig.Matcher.CaseSensitive != nil {
					caseSensitive = *sig.Matcher.CaseSensitive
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
									for v := 0; v < 256; v++ {
										nodes[src].edge[byte(v)] = append(nodes[src].edge[byte(v)], dst)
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
				finish, err := compileSequence(cur, sig.Matcher.Tokens, 1)
				if err != nil {
					return nil, err
				}
				cur = finish
				if len(nodes) > maxScopedNFAStates {
					return nil, fmt.Errorf("scope %s/%s matcher exceeds %d NFA nodes", scope.Type, scope.Name, maxScopedNFAStates)
				}
				nodes[cur].output.Matches = 1 << (base + uint32(si))
				nodes[cur].output.Rules = 1 << uint32(ri)
				if r.Action.Type == "block" {
					nodes[cur].output.BlockingRules |= 1 << uint32(ri)
				}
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
						tr.Matches |= nodes[i].output.Matches
						tr.Rules |= nodes[i].output.Rules
						tr.BlockingRules |= nodes[i].output.BlockingRules
					}
				}
				mapKey := (id*maxScopedStates+uint32(st))*256 + uint32(v)
				out[mapKey] = tr
			}
		}
	}
	return out, nil
}

func applyRules(dir string, patterns, configs, transitions, scoped, scopes, formValueScopes *ebpf.Map) error {
	rules, sigs, ruleConfigs, err := loadRules(dir)
	if err != nil {
		return err
	}
	compiled, err := buildAutomatonTransitions(rules)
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
			return fmt.Errorf("loading scoped transition %d: %w", key, err)
		}
	}
	for key, value := range compiled {
		if err := transitions.Update(key, value, ebpf.UpdateAny); err != nil {
			return fmt.Errorf("loading automaton transition %d: %w", key, err)
		}
	}
	for i := uint32(0); i < maxRuntimeSignatures; i++ {
		var v runtimeSignature
		if int(i) < len(sigs) {
			v = sigs[i]
		}
		if err := patterns.Update(i, v, ebpf.UpdateAny); err != nil {
			return fmt.Errorf("loading signature index %d: %w", i, err)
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
	log.Printf("loaded eBPF rules=%d signatures=%d structured_scopes=%d", len(rules), len(sigs), len(scopeIDs))
	return nil
}

func buildAutomatonTransitions(rules []RuleFile) (map[uint32]runtimeAutomatonTransition, error) {
	transitions := make(map[uint32]runtimeAutomatonTransition)
	for mode := 0; mode < 2; mode++ {
		nodes := []automatonNode{{next: make(map[byte]int)}}
		sigIndex := uint32(0)
		for ruleIndex, rule := range rules {
			ruleEnabled := rule.Enabled != nil && *rule.Enabled
			for _, signature := range rule.Signatures {
				if signature.Matcher != nil {
					sigIndex++
					continue
				}
				caseSensitive := signature.CaseSensitive == nil || *signature.CaseSensitive
				if ruleEnabled && caseSensitive == (mode == 0) {
					state := 0
					for _, char := range []byte(signature.Pattern) {
						if mode == 1 {
							char = asciiLower(char)
						}
						next, ok := nodes[state].next[char]
						if !ok {
							if len(nodes) >= 512 {
								return nil, fmt.Errorf("rule set exceeds 512 states in the signature automaton")
							}
							next = len(nodes)
							nodes[state].next[char] = next
							nodes = append(nodes, automatonNode{next: make(map[byte]int)})
						}
						state = next
					}
					nodes[state].output.Matches |= uint32(1) << sigIndex
					nodes[state].output.Rules |= uint32(1) << uint32(ruleIndex)
					if rule.Action.Type == "block" {
						nodes[state].output.BlockingRules |= uint32(1) << uint32(ruleIndex)
					}

				}
				sigIndex++
			}
		}

		queue := make([]int, 0, len(nodes))
		for _, child := range nodes[0].next {
			nodes[child].fail = 0
			queue = append(queue, child)
		}
		for head := 0; head < len(queue); head++ {
			state := queue[head]
			for char, child := range nodes[state].next {
				failure := nodes[state].fail
				for failure != 0 {
					if _, ok := nodes[failure].next[char]; ok {
						break
					}
					failure = nodes[failure].fail
				}
				if fallback, ok := nodes[failure].next[char]; ok && fallback != child {
					nodes[child].fail = fallback
				}
				failOutput := nodes[nodes[child].fail].output
				nodes[child].output.Matches |= failOutput.Matches
				nodes[child].output.Rules |= failOutput.Rules
				nodes[child].output.BlockingRules |= failOutput.BlockingRules
				queue = append(queue, child)
			}
		}

		for state := range nodes {
			for value := 0; value < 256; value++ {
				char := byte(value)
				next := state
				for next != 0 {
					if _, ok := nodes[next].next[char]; ok {
						break
					}
					next = nodes[next].fail
				}
				if child, ok := nodes[next].next[char]; ok {
					next = child
				}
				output := nodes[next].output
				if next == 0 && len(nodes[0].next) > 0 {
					if child, ok := nodes[0].next[char]; ok {
						next = child
						output = nodes[next].output
					}
				}
				if next == 0 && output.Matches == 0 {
					continue
				}
				mapState := uint32(state)
				if mode == 1 {
					mapState += 512
				}
				key := mapState*256 + uint32(value)
				output.NextState = uint32(next)
				transitions[key] = output
			}
		}
	}
	return transitions, nil
}

func matcherHasV2Tokens(tokens []MatcherToken) bool {
	for _, token := range tokens {
		if token.Wildcard != nil || token.Optional != nil || token.Alternation != nil || token.AnyOf != nil {
			return true
		}
		if matcherHasV2Tokens(token.Optional) {
			return true
		}
		for _, branch := range token.Alternation {
			if matcherHasV2Tokens(branch) {
				return true
			}
		}
	}
	return false
}

func formValueScopeIDs(rules []RuleFile, ids map[scopeKey]uint32) ([]uint32, error) {
	keys := make([]scopeKey, 0)
	for _, r := range rules {
		if r.Enabled == nil || !*r.Enabled {
			continue
		}
		for _, sig := range r.Signatures {
			sc := sig.Scope
			if sc == nil {
				sc = r.Match.Scope
			}
			if sc != nil && sc.Type == "http_body_form_value" {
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
