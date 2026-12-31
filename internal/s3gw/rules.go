package s3gw

import "strings"

// Rule grants read/write/delete/list access to keys under Prefix, or to the
// single key Prefix when Exact is set. Delete defaults to Write when omitted so
// existing policies keep their behavior; set delete explicitly to separate
// overwrite from delete permission. List defaults to Read when omitted so
// legacy policies keep their behavior; set list explicitly to separate object
// reads from missing-key 403/404 fidelity and bucket listing.
type Rule struct {
	Prefix string `json:"prefix"`
	Exact  bool   `json:"exact,omitempty"`
	Read   bool   `json:"read"`
	Write  bool   `json:"write"`
	Delete *bool  `json:"delete,omitempty"`
	List   *bool  `json:"list,omitempty"`
}

// Credential is one gateway access key and its prefix policy.
type Credential struct {
	Secret string `json:"secret"`
	Rules  []Rule `json:"rules"`
}

func normalizeRulePrefix(prefix string) (string, error) {
	return normalizeKey(prefix)
}

func matchPrefix(prefix, key string, exact bool) bool {
	if exact {
		return prefix != "" && key == prefix
	}
	if prefix == "" {
		return true
	}
	if strings.HasSuffix(prefix, "/") {
		return strings.HasPrefix(key, prefix)
	}
	return key == prefix || strings.HasPrefix(key, prefix+"/")
}
func checkRead(credential Credential, key string) bool {
	return checkRule(credential, key, func(rule Rule) bool { return rule.Read })
}

func checkWrite(credential Credential, key string) bool {
	return checkRule(credential, key, func(rule Rule) bool { return rule.Write })
}

func checkDelete(credential Credential, key string) bool {
	return checkRule(credential, key, func(rule Rule) bool {
		if rule.Delete != nil {
			return *rule.Delete
		}
		return rule.Write
	})
}

func ruleAllowsList(rule Rule) bool {
	if rule.List != nil {
		return *rule.List
	}
	return rule.Read
}

func checkList(credential Credential, key string) bool {
	return checkRule(credential, key, ruleAllowsList)
}

func checkRule(credential Credential, key string, allowed func(Rule) bool) bool {
	normalizedKey, err := normalizeKey(key)
	if err != nil {
		return false
	}
	for _, rule := range credential.Rules {
		if !allowed(rule) {
			continue
		}
		prefix, prefixErr := normalizeRulePrefix(rule.Prefix)
		if prefixErr != nil {
			continue
		}
		if matchPrefix(prefix, normalizedKey, rule.Exact) {
			return true
		}
	}
	return false
}

func hasReadRule(credential Credential) bool {
	return hasRule(credential, func(rule Rule) bool { return rule.Read })
}

func hasListRule(credential Credential) bool {
	return hasRule(credential, ruleAllowsList)
}

func hasRule(credential Credential, allowed func(Rule) bool) bool {
	for _, rule := range credential.Rules {
		if !allowed(rule) {
			continue
		}
		prefix, err := normalizeRulePrefix(rule.Prefix)
		if err != nil || (rule.Exact && prefix == "") {
			continue
		}
		return true
	}
	return false
}
