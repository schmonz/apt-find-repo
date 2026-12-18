package finder

import (
	"bufio"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"unicode"
)

const maxSourceLineBytes = 64 * 1024

var (
	deb822FieldLineRe = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9-]*:(?:[ \t]|$)`)
	sourceOptionKeyRe = regexp.MustCompile(`^[a-z][a-z0-9-]*$`)
	sourceTokenRe     = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+/-]*$`)
)

var forbiddenSourceOptions = map[string]bool{
	"trusted":                     true,
	"allow-insecure":              true,
	"allow-weak":                  true,
	"allow-downgrade-to-insecure": true,
	"check-valid-until":           true,
	"check-date":                  true,
	"valid-until-min":             true,
	"valid-until-max":             true,
	"date-max-future":             true,
}

var allowedOneLineOptions = map[string]bool{
	"arch":           true,
	"lang":           true,
	"target":         true,
	"pdiffs":         true,
	"by-hash":        true,
	"signed-by":      true,
	"inrelease-path": true,
	"snapshot":       true,
}

var ignoredDeb822Fields = map[string]bool{
	"signed-by":                true,
	"by-hash":                  true,
	"languages":                true,
	"targets":                  true,
	"pdiffs":                   true,
	"inrelease-path":           true,
	"snapshot":                 true,
	"description":              true,
	"x-repolib-name":           true,
	"x-repolib-id":             true,
	"x-repolib-default-mirror": true,
}

// Source represents one structured binary APT repository source.
type Source struct {
	URI           string
	Suite         string
	Components    []string
	Architectures []string
}

// Render formats the source as a single deb822 stanza using keyPath for Signed-By.
// It returns an empty string if any field or keyPath is invalid or contains control characters.
func (s Source) Render(keyPath string) string {
	if !isValidLocalKeyPath(keyPath) {
		return ""
	}
	if err := validateSourceURI(s.URI); err != nil {
		return ""
	}
	if err := validateSourceSuiteAndComponents(s.Suite, s.Components); err != nil {
		return ""
	}
	archs, err := normalizeArchitectures(s.Architectures)
	if err != nil {
		return ""
	}

	var sb strings.Builder
	sb.WriteString("Types: deb\n")
	sb.WriteString("URIs: ")
	sb.WriteString(s.URI)
	sb.WriteByte('\n')
	sb.WriteString("Suites: ")
	sb.WriteString(s.Suite)
	sb.WriteByte('\n')
	if len(s.Components) > 0 {
		sb.WriteString("Components: ")
		sb.WriteString(strings.Join(s.Components, " "))
		sb.WriteByte('\n')
	}
	if len(archs) > 0 {
		sb.WriteString("Architectures: ")
		sb.WriteString(strings.Join(archs, " "))
		sb.WriteByte('\n')
	}
	sb.WriteString("Signed-By: ")
	sb.WriteString(keyPath)
	sb.WriteByte('\n')
	return sb.String()
}

// parseSources parses one-line or deb822 APT source text into individual binary Source candidates.
// Disabled stanzas, source-only entries, and entries excluding sys.Architecture are omitted.
// Malformed, unsafe, placeholder, unresolved, or trust-overriding inputs return an error.
func parseSources(text string, sys SystemInfo) ([]Source, error) {
	lines, err := scanBoundedLines(text)
	if err != nil {
		return nil, err
	}

	targetArch := strings.ToLower(strings.TrimSpace(sys.Architecture))
	if isDeb822Source(text) || startsWithDeb822Field(lines) {
		return parseDeb822Sources(lines, targetArch)
	}
	return parseOneLineSources(lines, targetArch)
}

func scanBoundedLines(text string) ([]string, error) {
	scanner := bufio.NewScanner(strings.NewReader(text))
	scanner.Buffer(make([]byte, 0, 4*1024), maxSourceLineBytes)

	var lines []string
	for scanner.Scan() {
		line := scanner.Text()
		if hasControlChars(line) {
			return nil, fmt.Errorf("source contains control characters")
		}
		lines = append(lines, line)
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("scan source lines: %w", err)
	}
	return lines, nil
}

func startsWithDeb822Field(lines []string) bool {
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if hasASCIIPrefixFold(trimmed, "deb ") || hasASCIIPrefixFold(trimmed, "deb\t") ||
			hasASCIIPrefixFold(trimmed, "deb-src ") || hasASCIIPrefixFold(trimmed, "deb-src\t") {
			return false
		}
		return deb822FieldLineRe.MatchString(trimmed)
	}
	return false
}

func parseOneLineSources(lines []string, targetArch string) ([]Source, error) {
	var sources []Source
	var pending string

	for _, raw := range lines {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			if pending != "" {
				return nil, fmt.Errorf("unterminated line continuation")
			}
			continue
		}
		if pending == "" && strings.HasPrefix(trimmed, "#") {
			continue
		}

		if pending != "" {
			if len(pending)+1+len(trimmed) > maxSourceLineBytes {
				return nil, fmt.Errorf("continued source line exceeds %d bytes", maxSourceLineBytes)
			}
			pending += " " + trimmed
		} else {
			pending = trimmed
		}

		if strings.HasSuffix(pending, "\\") {
			pending = strings.TrimRight(strings.TrimSuffix(pending, "\\"), " \t")
			continue
		}

		line := stripInlineComment(pending)
		pending = ""
		if line == "" {
			continue
		}

		src, keep, err := parseOneLineEntry(line, targetArch)
		if err != nil {
			return nil, err
		}
		if keep {
			sources = append(sources, src)
		}
	}

	if pending != "" {
		return nil, fmt.Errorf("unterminated line continuation")
	}
	return sources, nil
}

func stripInlineComment(line string) string {
	for i := 0; i < len(line); i++ {
		if line[i] == '#' && (i == 0 || line[i-1] == ' ' || line[i-1] == '\t') {
			return strings.TrimSpace(line[:i])
		}
	}
	return strings.TrimSpace(line)
}

func parseOneLineEntry(line, targetArch string) (Source, bool, error) {
	idx := strings.IndexAny(line, " \t")
	if idx < 0 {
		return Source{}, false, fmt.Errorf("invalid source line %q", line)
	}
	entryType := strings.ToLower(line[:idx])
	if entryType != "deb" && entryType != "deb-src" {
		return Source{}, false, fmt.Errorf("unsupported source type %q", entryType)
	}

	rest := strings.TrimLeft(line[idx:], " \t")
	var archs []string
	if strings.HasPrefix(rest, "[") {
		end := strings.IndexByte(rest, ']')
		if end < 0 {
			return Source{}, false, fmt.Errorf("unterminated options bracket")
		}
		optStr := rest[1:end]
		rest = rest[end+1:]
		if rest == "" || (rest[0] != ' ' && rest[0] != '\t') {
			return Source{}, false, fmt.Errorf("missing whitespace after options bracket")
		}
		var err error
		archs, err = parseOneLineOptions(optStr)
		if err != nil {
			return Source{}, false, err
		}
		rest = strings.TrimLeft(rest, " \t")
	}

	// Skip source-only entries after checking options for trust overrides.
	if entryType == "deb-src" {
		return Source{}, false, nil
	}

	fields := strings.Fields(rest)
	if len(fields) < 2 {
		return Source{}, false, fmt.Errorf("source line missing URI or suite")
	}
	uri := fields[0]
	suite := fields[1]
	components := dedupPreserveOrder(fields[2:])

	if err := validateSourceURI(uri); err != nil {
		return Source{}, false, err
	}
	if err := validateSourceSuiteAndComponents(suite, components); err != nil {
		return Source{}, false, err
	}
	if !archMatches(archs, targetArch) {
		return Source{}, false, nil
	}

	return Source{
		URI:           uri,
		Suite:         suite,
		Components:    components,
		Architectures: archs,
	}, true, nil
}

func parseOneLineOptions(optStr string) ([]string, error) {
	seen := make(map[string]bool)
	var archs []string

	for _, tok := range strings.Fields(optStr) {
		key, val, ok := strings.Cut(tok, "=")
		if !ok || key == "" || val == "" {
			return nil, fmt.Errorf("invalid source option %q", tok)
		}
		key = strings.ToLower(key)
		if !sourceOptionKeyRe.MatchString(key) {
			return nil, fmt.Errorf("invalid source option key %q", key)
		}
		if forbiddenSourceOptions[key] {
			return nil, fmt.Errorf("forbidden source option %q", key)
		}
		if !allowedOneLineOptions[key] {
			return nil, fmt.Errorf("unsupported source option %q", key)
		}
		if seen[key] {
			return nil, fmt.Errorf("duplicate source option %q", key)
		}
		seen[key] = true

		if hasUnresolvedExpr(val) || hasPlaceholder(val) {
			return nil, fmt.Errorf("invalid value for option %q", key)
		}
		if key == "arch" {
			parts := strings.Split(val, ",")
			var err error
			archs, err = normalizeArchitectures(parts)
			if err != nil {
				return nil, err
			}
		}
	}

	return archs, nil
}

func parseDeb822Sources(lines []string, targetArch string) ([]Source, error) {
	var sources []Source
	var fields map[string]string
	var lastKey string

	flush := func() error {
		if len(fields) == 0 {
			return nil
		}
		stanzaSources, err := buildDeb822Sources(fields, targetArch)
		fields = nil
		lastKey = ""
		if err != nil {
			return err
		}
		sources = append(sources, stanzaSources...)
		return nil
	}

	for _, line := range lines {
		if strings.TrimSpace(line) == "" {
			if err := flush(); err != nil {
				return nil, err
			}
			continue
		}
		if strings.HasPrefix(line, "#") {
			continue
		}
		if line[0] == ' ' || line[0] == '\t' {
			if lastKey == "" {
				return nil, fmt.Errorf("unexpected folded line without field")
			}
			cont := strings.TrimSpace(line)
			if fields[lastKey] == "" {
				if len(cont) > maxSourceLineBytes {
					return nil, fmt.Errorf("deb822 field %q exceeds %d bytes", lastKey, maxSourceLineBytes)
				}
				fields[lastKey] = cont
			} else {
				if len(fields[lastKey])+1+len(cont) > maxSourceLineBytes {
					return nil, fmt.Errorf("deb822 field %q exceeds %d bytes", lastKey, maxSourceLineBytes)
				}
				fields[lastKey] += " " + cont
			}
			continue
		}

		if !deb822FieldLineRe.MatchString(line) {
			return nil, fmt.Errorf("invalid deb822 line %q", line)
		}
		key, val, _ := strings.Cut(line, ":")
		key = strings.ToLower(strings.TrimSpace(key))
		val = strings.TrimSpace(val)
		if fields == nil {
			fields = make(map[string]string)
		}
		if _, exists := fields[key]; exists {
			return nil, fmt.Errorf("duplicate deb822 field %q", key)
		}
		fields[key] = val
		lastKey = key
	}

	if err := flush(); err != nil {
		return nil, err
	}
	return sources, nil
}

func buildDeb822Sources(fields map[string]string, targetArch string) ([]Source, error) {
	for key := range fields {
		if forbiddenSourceOptions[key] {
			return nil, fmt.Errorf("forbidden deb822 field %q", key)
		}
		switch key {
		case "types", "uris", "suites", "components", "architectures", "enabled":
		default:
			if !ignoredDeb822Fields[key] {
				return nil, fmt.Errorf("unsupported deb822 field %q", key)
			}
		}
	}

	if signedBy, ok := fields["signed-by"]; ok && signedBy != "" {
		if hasUnresolvedExpr(signedBy) || hasPlaceholder(signedBy) {
			return nil, fmt.Errorf("invalid value for Signed-By")
		}
	}

	if enabledVal, ok := fields["enabled"]; ok {
		enabled, err := parseAPTBool(enabledVal)
		if err != nil {
			return nil, fmt.Errorf("invalid Enabled value %q: %w", enabledVal, err)
		}
		if !enabled {
			return nil, nil
		}
	}

	typesRaw, ok := fields["types"]
	if !ok || typesRaw == "" {
		return nil, fmt.Errorf("deb822 stanza missing Types")
	}
	hasDeb := false
	for _, t := range strings.Fields(typesRaw) {
		switch strings.ToLower(t) {
		case "deb":
			hasDeb = true
		case "deb-src":
		default:
			return nil, fmt.Errorf("unsupported deb822 type %q", t)
		}
	}
	if !hasDeb {
		return nil, nil
	}

	uris := dedupPreserveOrder(strings.Fields(fields["uris"]))
	if len(uris) == 0 {
		return nil, fmt.Errorf("deb822 stanza missing URIs")
	}
	for _, uri := range uris {
		if err := validateSourceURI(uri); err != nil {
			return nil, err
		}
	}

	suites := dedupPreserveOrder(strings.Fields(fields["suites"]))
	if len(suites) == 0 {
		return nil, fmt.Errorf("deb822 stanza missing Suites")
	}

	components := dedupPreserveOrder(strings.Fields(fields["components"]))
	for _, suite := range suites {
		if err := validateSourceSuiteAndComponents(suite, components); err != nil {
			return nil, err
		}
	}

	var archs []string
	if strings.TrimSpace(fields["architectures"]) != "" {
		archRaw, err := splitDeb822Architectures(fields["architectures"])
		if err != nil {
			return nil, err
		}
		archs, err = normalizeArchitectures(archRaw)
		if err != nil {
			return nil, err
		}
	}
	if !archMatches(archs, targetArch) {
		return nil, nil
	}

	var result []Source
	for _, uri := range uris {
		for _, suite := range suites {
			result = append(result, Source{
				URI:           uri,
				Suite:         suite,
				Components:    slices.Clone(components),
				Architectures: slices.Clone(archs),
			})
		}
	}
	return result, nil
}

func parseAPTBool(val string) (bool, error) {
	switch strings.ToLower(strings.TrimSpace(val)) {
	case "yes", "true", "1":
		return true, nil
	case "no", "false", "0":
		return false, nil
	default:
		return false, fmt.Errorf("expected yes/no")
	}
}

func validateSourceURI(rawURI string) error {
	if rawURI == "" || hasControlChars(rawURI) || strings.ContainsAny(rawURI, " \t") {
		return fmt.Errorf("invalid source URI %q", rawURI)
	}
	if hasUnresolvedExpr(rawURI) || hasPlaceholder(rawURI) {
		return fmt.Errorf("unresolved or placeholder URI %q", rawURI)
	}
	u, err := url.Parse(rawURI)
	if err != nil {
		return fmt.Errorf("parse source URI %q: %w", rawURI, err)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return fmt.Errorf("unsupported URI scheme %q", u.Scheme)
	}
	if u.Host == "" || u.Hostname() == "" {
		return fmt.Errorf("source URI %q missing host", rawURI)
	}
	if u.User != nil {
		return fmt.Errorf("source URI %q must not contain userinfo", rawURI)
	}
	if strings.Contains(rawURI, "#") {
		return fmt.Errorf("source URI %q must not contain fragment", rawURI)
	}
	return nil
}

func validateSourceSuiteAndComponents(suite string, components []string) error {
	if err := validateSourceSuite(suite); err != nil {
		return err
	}
	if strings.HasSuffix(suite, "/") {
		if len(components) > 0 {
			return fmt.Errorf("flat suite %q must not specify components", suite)
		}
		return nil
	}
	if len(components) == 0 {
		return fmt.Errorf("suite %q requires at least one component", suite)
	}
	for _, comp := range components {
		if err := validateSourceToken(comp, "component"); err != nil {
			return err
		}
	}
	return nil
}

func validateSourceSuite(suite string) error {
	if suite == "/" || suite == "./" {
		return nil
	}
	return validateSourceToken(suite, "suite")
}

func validateSourceToken(tok, kind string) error {
	if tok == "" || hasControlChars(tok) || strings.ContainsAny(tok, " \t") {
		return fmt.Errorf("invalid %s %q", kind, tok)
	}
	if hasUnresolvedExpr(tok) || hasPlaceholder(tok) {
		return fmt.Errorf("unresolved or placeholder %s %q", kind, tok)
	}
	if !sourceTokenRe.MatchString(tok) {
		return fmt.Errorf("invalid %s %q", kind, tok)
	}
	if strings.Contains(tok, "//") {
		return fmt.Errorf("invalid %s %q", kind, tok)
	}
	for _, seg := range strings.Split(tok, "/") {
		if seg == "." || seg == ".." {
			return fmt.Errorf("invalid path segment in %s %q", kind, tok)
		}
	}
	return nil
}

func splitDeb822Architectures(raw string) ([]string, error) {
	var out []string
	for _, field := range strings.Fields(raw) {
		for _, tok := range strings.Split(field, ",") {
			if tok == "" {
				return nil, fmt.Errorf("empty architecture token in %q", raw)
			}
			out = append(out, tok)
		}
	}
	return out, nil
}

func normalizeArchitectures(raw []string) ([]string, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	var out []string
	seen := make(map[string]bool)
	for _, tok := range raw {
		if hasControlChars(tok) || hasUnresolvedExpr(tok) || hasPlaceholder(tok) {
			return nil, fmt.Errorf("invalid architecture %q", tok)
		}
		arch := strings.ToLower(tok)
		if !validArchRe.MatchString(arch) {
			return nil, fmt.Errorf("invalid architecture %q", tok)
		}
		if !seen[arch] {
			seen[arch] = true
			out = append(out, arch)
		}
	}
	return out, nil
}

func archMatches(archs []string, targetArch string) bool {
	if len(archs) == 0 || targetArch == "" {
		return true
	}
	return slices.Contains(archs, targetArch)
}

func isValidLocalKeyPath(keyPath string) bool {
	if keyPath == "" || strings.TrimSpace(keyPath) != keyPath || strings.ContainsAny(keyPath, " \t") || hasControlChars(keyPath) || hasUnresolvedExpr(keyPath) {
		return false
	}
	if strings.Contains(keyPath, "://") {
		return false
	}
	return true
}

func hasControlChars(s string) bool {
	for _, r := range s {
		if r != '\t' && unicode.IsControl(r) {
			return true
		}
	}
	return false
}

func hasUnresolvedExpr(s string) bool {
	return strings.ContainsAny(s, "$`<>{}*?\\[]")
}

func hasPlaceholder(s string) bool {
	upper := strings.ToUpper(s)
	if strings.Contains(upper, "YOUR_") || strings.Contains(upper, "_HERE") {
		return true
	}
	switch strings.ToLower(s) {
	case "placeholder", "codename", "distro", "distribution",
		"ubuntu_codename", "version_codename", "release_name",
		"changeme", "tbd", "todo", "fixme":
		return true
	}
	return false
}

func dedupPreserveOrder(items []string) []string {
	if len(items) == 0 {
		return nil
	}
	seen := make(map[string]bool, len(items))
	out := make([]string, 0, len(items))
	for _, item := range items {
		if !seen[item] {
			seen[item] = true
			out = append(out, item)
		}
	}
	return out
}
