package filesvc

import (
	"path"
	"strings"
	"unicode/utf8"
)

// ignoreRule is one gitignore pattern. client.py implements the same rules for
// transfers from the relay; TestIgnoreRulesMatchClient compares the two.
type ignoreRule struct {
	pattern   string
	negated   bool
	directory bool // trailing slash: matches directories only
	anchored  bool // contains a slash: matches from the root, not any name
}

type ignoreRules []ignoreRule

// parseIgnore reads patterns in order; the last one that matches decides.
func parseIgnore(patterns []string) (rules ignoreRules) {
	for _, p := range patterns {
		p = strings.TrimRight(strings.TrimPrefix(p, "\ufeff"), "\r\n")
		// Trailing spaces are dropped unless escaped, as in git.
		for strings.HasSuffix(p, " ") && !strings.HasSuffix(p, `\ `) {
			p = p[:len(p)-1]
		}
		if strings.TrimSpace(p) == "" || strings.HasPrefix(p, "#") {
			continue
		}
		var r ignoreRule
		p, r.negated = strings.CutPrefix(p, "!")
		r.directory = strings.HasSuffix(p, "/")
		r.anchored = strings.Contains(strings.TrimRight(p, "/"), "/")
		r.pattern = strings.Trim(p, "/")
		rules = append(rules, r)
	}
	return rules
}

// matches reports whether the rule covers rel, itself or through one of the
// directories above it.
func (r ignoreRule) matches(rel string, dir bool) bool {
	for end := 0; end < len(rel); end++ {
		if next := strings.IndexByte(rel[end:], '/'); next >= 0 {
			end += next
		} else {
			end = len(rel)
		}
		if r.directory && end == len(rel) && !dir {
			continue
		}
		name := rel[:end]
		if !r.anchored {
			name = path.Base(name)
		}
		if globMatch(r.pattern, name) {
			return true
		}
	}
	return false
}

func (rules ignoreRules) excluded(rel string, dir bool) bool {
	for i := len(rules) - 1; i >= 0; i-- {
		if rules[i].matches(rel, dir) {
			return !rules[i].negated
		}
	}
	return false
}

// prunable reports that no later "!" rule can re-include anything below the
// excluded directory rel, so that it need not be read at all.
func (rules ignoreRules) prunable(rel string) bool {
	for i := len(rules) - 1; i >= 0; i-- {
		if rules[i].negated && rules[i].reaches(rel) {
			return false
		}
		if !rules[i].negated && rules[i].matches(rel, true) {
			return true
		}
	}
	return false
}

// reaches reports whether the pattern could match something below dir.
func (r ignoreRule) reaches(dir string) bool {
	if !r.anchored {
		return true
	}
	parts, names := strings.Split(r.pattern, "/"), strings.Split(dir, "/")
	for i, name := range names {
		if i == len(parts) {
			return false
		}
		if strings.Contains(parts[i], "**") {
			return true
		}
		if !globMatch(parts[i], name) {
			return false
		}
	}
	return len(parts) > len(names)
}

func excluded(rel string, dir bool, patterns []string) bool {
	return parseIgnore(patterns).excluded(rel, dir)
}

// globMatch implements *, ?, **, character classes and backslash escapes.
// Only ** crosses a path separator.
func globMatch(pattern, name string) bool {
	for pattern != "" {
		switch pattern[0] {
		case '*':
			if rest, ok := strings.CutPrefix(pattern, "**"); ok {
				if after, ok := strings.CutPrefix(rest, "/"); ok {
					// "**/" stands for any number of directories, including none.
					for {
						if globMatch(after, name) {
							return true
						}
						_, below, ok := strings.Cut(name, "/")
						if !ok {
							return false
						}
						name = below
					}
				}
				for i := range len(name) + 1 {
					if globMatch(rest, name[i:]) {
						return true
					}
				}
				return false
			}
			for i := range len(name) + 1 {
				if globMatch(pattern[1:], name[i:]) {
					return true
				}
				if i < len(name) && name[i] == '/' {
					return false
				}
			}
			return false
		case '?':
			_, n := utf8.DecodeRuneInString(name)
			if n == 0 || name[0] == '/' {
				return false
			}
			pattern, name = pattern[1:], name[n:]
			continue
		case '[':
			if class, rest, ok := cutClass(pattern); ok {
				r, n := utf8.DecodeRuneInString(name)
				if n == 0 || r == '/' || !class.contains(r) {
					return false
				}
				pattern, name = rest, name[n:]
				continue
			}
			return false
		case '\\':
			if len(pattern) > 1 {
				pattern = pattern[1:]
			}
		}
		if name == "" || name[0] != pattern[0] {
			return false
		}
		pattern, name = pattern[1:], name[1:]
	}
	return name == ""
}

type charClass struct {
	body    []rune
	negated bool
}

// cutClass splits a leading [class] off pattern. A "]" directly after the
// opening belongs to the class. Without a closing one the pattern matches
// nothing, as in git.
func cutClass(pattern string) (class charClass, rest string, ok bool) {
	body := pattern[1:]
	if strings.HasPrefix(body, "!") || strings.HasPrefix(body, "^") {
		class.negated, body = true, body[1:]
	}
	if body == "" {
		return class, "", false
	}
	end := strings.IndexByte(body[1:], ']')
	if end < 0 {
		return class, "", false
	}
	class.body = []rune(body[:end+1])
	return class, body[end+2:], true
}

func (c charClass) contains(r rune) bool {
	for i := 0; i < len(c.body); i++ {
		if i+2 < len(c.body) && c.body[i+1] == '-' {
			if c.body[i] <= r && r <= c.body[i+2] {
				return !c.negated
			}
			i += 2
		} else if c.body[i] == r {
			return !c.negated
		}
	}
	return c.negated
}
