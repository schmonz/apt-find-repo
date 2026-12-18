package finder

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/PuerkitoBio/goquery"
)

// Evidence holds the APT repository clues collected from one instruction group.
type Evidence struct {
	Keys    []string
	Lists   []string
	Scripts []string
	PPAs    []string
	Sources []Source

	keyPaths   map[string][]string
	sourceKeys map[string]string
}

func (e *Evidence) addKey(keyURL, localPath string) {
	if !isSafeEvidenceURL(keyURL) || !isValidGPGURL(keyURL) || isRPMKeyURL(keyURL) {
		return
	}
	e.Keys = dedupAppend(e.Keys, keyURL)
	if localPath != "" {
		clean := cleanLocalPath(localPath)
		if clean != "" {
			if e.keyPaths == nil {
				e.keyPaths = make(map[string][]string)
			}
			e.keyPaths[keyURL] = dedupAppend(e.keyPaths[keyURL], clean)
		}
	}
}

func (e *Evidence) addList(listURL string) {
	if !isSafeEvidenceURL(listURL) {
		return
	}
	e.Lists = dedupAppend(e.Lists, listURL)
}

func (e *Evidence) addScript(scriptURL string) {
	if !isSafeEvidenceURL(scriptURL) {
		return
	}
	e.Scripts = dedupAppend(e.Scripts, scriptURL)
}

func (e *Evidence) addPPA(ppa string) {
	if ppa == "" || hasUnresolvedExpr(ppa) {
		return
	}
	e.PPAs = dedupAppend(e.PPAs, ppa)
}

func (e *Evidence) addSource(src Source, signedBy string) {
	key := sourceIdentity(src)
	for _, existing := range e.Sources {
		if sourceIdentity(existing) == key {
			if signedBy != "" {
				if e.sourceKeys == nil {
					e.sourceKeys = make(map[string]string)
				}
				if _, ok := e.sourceKeys[key]; !ok {
					e.sourceKeys[key] = cleanLocalPath(signedBy)
				}
			}
			return
		}
	}
	e.Sources = append(e.Sources, src)
	if signedBy != "" {
		if e.sourceKeys == nil {
			e.sourceKeys = make(map[string]string)
		}
		e.sourceKeys[key] = cleanLocalPath(signedBy)
	}
}

func (e Evidence) empty() bool {
	return len(e.Keys) == 0 && len(e.Lists) == 0 && len(e.Scripts) == 0 && len(e.PPAs) == 0 && len(e.Sources) == 0
}

func (e Evidence) selfContained() bool {
	return len(e.Keys) > 0 && (len(e.Sources) > 0 || len(e.Lists) > 0)
}

func mergeEvidence(base, extra Evidence) Evidence {
	out := Evidence{
		Keys:    slices.Clone(base.Keys),
		Lists:   slices.Clone(base.Lists),
		Scripts: slices.Clone(base.Scripts),
		PPAs:    slices.Clone(base.PPAs),
		Sources: slices.Clone(base.Sources),
	}
	if len(base.keyPaths) > 0 {
		out.keyPaths = make(map[string][]string, len(base.keyPaths))
		for k, paths := range base.keyPaths {
			out.keyPaths[k] = slices.Clone(paths)
		}
	}
	if len(base.sourceKeys) > 0 {
		out.sourceKeys = make(map[string]string, len(base.sourceKeys))
		for k, v := range base.sourceKeys {
			out.sourceKeys[k] = v
		}
	}

	for _, k := range extra.Keys {
		out.Keys = dedupAppend(out.Keys, k)
	}
	for k, paths := range extra.keyPaths {
		if out.keyPaths == nil {
			out.keyPaths = make(map[string][]string)
		}
		for _, p := range paths {
			out.keyPaths[k] = dedupAppend(out.keyPaths[k], p)
		}
	}
	for _, l := range extra.Lists {
		out.Lists = dedupAppend(out.Lists, l)
	}
	for _, s := range extra.Scripts {
		out.Scripts = dedupAppend(out.Scripts, s)
	}
	for _, p := range extra.PPAs {
		out.PPAs = dedupAppend(out.PPAs, p)
	}
	for _, src := range extra.Sources {
		sb := ""
		if extra.sourceKeys != nil {
			sb = extra.sourceKeys[sourceIdentity(src)]
		}
		out.addSource(src, sb)
	}
	return out
}

func dedupAppend(dst []string, val string) []string {
	if slices.Contains(dst, val) {
		return dst
	}
	return append(dst, val)
}

func sourceIdentity(s Source) string {
	return s.URI + "\x00" + s.Suite + "\x00" + strings.Join(s.Components, " ") + "\x00" + strings.Join(s.Architectures, " ")
}

func cleanLocalPath(p string) string {
	p = strings.TrimSpace(p)
	if p == "" || hasUnresolvedExpr(p) || strings.Contains(p, "://") {
		return ""
	}
	return path.Clean(p)
}

var (
	keyTokenRe         = regexp.MustCompile(`https?://[^\s<>"'\\]+`)
	keySuffixRe        = regexp.MustCompile(`(?:\.(?:gpg|asc|key)|/gpgkey|/gpg|/public_key)$`)
	ppaRe              = regexp.MustCompile(`ppa:([a-zA-Z0-9][a-zA-Z0-9._-]*)/([a-zA-Z0-9][a-zA-Z0-9._-]*)`)
	heredocRe          = regexp.MustCompile(`<<-?\s*['"]?([A-Za-z_][A-Za-z0-9_-]*)['"]?`)
	debLineRe          = regexp.MustCompile(`\bdeb[ \t]+(?:\[[^\]]+\][ \t]+)?https?://[^\s'"]+(?:[ \t]+(?:\./|[a-zA-Z0-9][a-zA-Z0-9._-]*))+`)
	continuationRe     = regexp.MustCompile(`\\\r?\n[ \t]*`)
	wsRe               = regexp.MustCompile(`[ \t]+`)
	dpkgArchTemplateRe = regexp.MustCompile(`\$\(\s*dpkg\s+--print-architecture\s*\)|` + "`" + `\s*dpkg\s+--print-architecture\s*` + "`")
	lsbCodeTemplateRe  = regexp.MustCompile(`\$\(\s*lsb_release\s+(?:-cs|-sc)\s*\)|` + "`" + `\s*lsb_release\s+(?:-cs|-sc)\s*` + "`")
	dockerOSRelRe      = regexp.MustCompile(`\$\(\s*(?:\.|source)\s+/etc/os-release\s*&&\s*echo\s+"?\$\{UBUNTU_CODENAME:-\$VERSION_CODENAME\}"?\s*\)`)
	trackVarRe         = regexp.MustCompile(`\$\{TRACK\}|\$TRACK\b`)
	osVarRe            = regexp.MustCompile(`\$\{OS\}|\$OS\b`)
	versionVarRe       = regexp.MustCompile(`\$\{VERSION\}|\$VERSION\b`)
	htmlPrefixRe       = regexp.MustCompile(`(?is)^(?:<!doctype\s+html|<html\b|<head\b|<body\b|<main\b|<article\b|<section\b|<div\b|<pre\b|<code\b|<ol\b|<ul\b|<p\b|<h[1-6]\b)`)
	htmlCloseRe        = regexp.MustCompile(`(?is)</(?:html|body|pre|code|div|section|article|main)>`)
	nonAPTCmdRe        = regexp.MustCompile(`(?im)(?:^|[;&|]\s*)(?:sudo\s+|run0\s+)?(?:rpm|rpmkeys|rpm-ostree|yum|yum-config-manager|dnf|zypper|pacman|pacman-key)\b|/etc/yum\.repos\.d/|/etc/zypp/|/etc/pacman\.conf|\bbaseurl=|\bgpgkey=`)
	aptMarkerRe        = regexp.MustCompile(`(?im)(?:^|[;&|\s])(?:apt|apt-get|add-apt-repository)\b|(?:^|[\s'"])deb[ \t]+(?:\[|https?://)|(?:^|\n)Types:[ \t]*deb\b|signed-by=|/etc/apt/|/usr/share/keyrings/|ppa:`)
	signedByOptRe      = regexp.MustCompile(`(?i)\bsigned-by=([^\s\]]+)`)
)

// extract collects APT repository evidence grouped by instruction context from HTML or plain text.
// Scripts and styles are excluded from HTML. No shell commands or JavaScript are executed.
func extract(body []byte, sys SystemInfo) []Evidence {
	if len(bytes.TrimSpace(body)) == 0 {
		return nil
	}
	if !looksLikeHTML(body) {
		ev := extractText(string(body), sys)
		if ev.empty() {
			return nil
		}
		return []Evidence{ev}
	}

	doc, err := goquery.NewDocumentFromReader(bytes.NewReader(body))
	if err != nil {
		return nil
	}
	doc.Find("script, style").Remove()

	var groups []Evidence
	groupIdx := make(map[any]int)

	addToGroup := func(container any, ev Evidence) {
		if ev.empty() {
			return
		}
		if ev.selfContained() {
			groups = append(groups, ev)
			return
		}
		if idx, ok := groupIdx[container]; ok {
			groups[idx] = mergeEvidence(groups[idx], ev)
			return
		}
		groupIdx[container] = len(groups)
		groups = append(groups, ev)
	}

	doc.Find("pre, code, a[href]").Each(func(_ int, s *goquery.Selection) {
		if goquery.NodeName(s) == "code" && s.ParentsFiltered("pre, code").Length() > 0 {
			return
		}
		container := nearestGroupContainer(s)
		if goquery.NodeName(s) == "a" {
			href, ok := s.Attr("href")
			if !ok {
				return
			}
			addToGroup(container, extractHrefEvidence(strings.TrimSpace(href)))
			return
		}

		ev := extractText(s.Text(), sys)
		addToGroup(container, ev)
	})

	return groups
}

func looksLikeHTML(body []byte) bool {
	trimmed := bytes.TrimSpace(body)
	if bytes.HasPrefix(trimmed, []byte("#!")) {
		return false
	}
	sample := trimmed
	if len(sample) > 4096 {
		sample = sample[:4096]
	}
	if htmlPrefixRe.Match(sample) {
		return true
	}
	return htmlCloseRe.Match(trimmed)
}

func nearestGroupContainer(s *goquery.Selection) any {
	for cur := s.Parent(); cur.Length() > 0; cur = cur.Parent() {
		name := goquery.NodeName(cur)
		switch name {
		case "section", "article", "main", "body":
			return cur.Nodes[0]
		case "div":
			if role, _ := cur.Attr("role"); strings.EqualFold(role, "tabpanel") {
				return cur.Nodes[0]
			}
			if cls, ok := cur.Attr("class"); ok && hasContainerClass(cls) {
				return cur.Nodes[0]
			}
		}
	}
	return nil
}

func hasContainerClass(classAttr string) bool {
	for _, tok := range strings.Fields(classAttr) {
		lower := strings.ToLower(tok)
		if lower == "tab-pane" || lower == "tabpanel" || lower == "article" || strings.Contains(lower, "tabpanel") {
			return true
		}
	}
	return false
}

func extractHrefEvidence(raw string) Evidence {
	var ev Evidence
	if !isSafeEvidenceURL(raw) {
		return ev
	}
	u, err := url.Parse(raw)
	if err != nil {
		return ev
	}
	lowerPath := strings.ToLower(u.Path)
	switch {
	case strings.HasSuffix(lowerPath, ".list"), strings.HasSuffix(lowerPath, ".sources"):
		ev.addList(raw)
	case keySuffixRe.MatchString(u.Path):
		ev.addKey(raw, "")
	case strings.HasSuffix(lowerPath, ".sh") && !strings.Contains(lowerPath, "/blob/"):
		ev.addScript(raw)
	}
	return ev
}

func extractText(raw string, sys SystemInfo) Evidence {
	var ev Evidence
	normalized := strings.ReplaceAll(raw, "\r\n", "\n")
	normalized = strings.ReplaceAll(normalized, "\r", "\n")
	if isNonAPTBlock(normalized) {
		return ev
	}

	joined := continuationRe.ReplaceAllString(normalized, " ")
	lines := strings.Split(joined, "\n")
	localFiles := make(map[string][]string)

	for i := 0; i < len(lines); i++ {
		line := strings.TrimSpace(lines[i])
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}

		// Handle heredocs before splitting commands so multi-line stanzas stay intact.
		if m := heredocRe.FindStringSubmatch(line); m != nil {
			delim := m[1]
			var bodyLines []string
			j := i + 1
			for j < len(lines) && strings.TrimSpace(lines[j]) != delim {
				bodyLines = append(bodyLines, lines[j])
				j++
			}
			i = j
			if !isNonAPTHeredocTarget(line) {
				heredocBody := substituteTemplates(strings.Join(bodyLines, "\n"), sys)
				extractSourcesFromPayload(heredocBody, sys, &ev)
			}
			continue
		}

		// Recognize a standalone deb822 stanza starting with any known deb822 source field.
		if isDeb822StartLine(line) {
			var stanzaLines []string
			j := i
			for j < len(lines) {
				rawLine := lines[j]
				t := strings.TrimSpace(rawLine)
				if t == "" {
					break
				}
				if !strings.HasPrefix(t, "#") && rawLine[0] != ' ' && rawLine[0] != '\t' && !deb822FieldLineRe.MatchString(t) {
					break
				}
				stanzaLines = append(stanzaLines, rawLine)
				j++
			}
			if j < len(lines) && strings.TrimSpace(lines[j]) != "" {
				i = j - 1
			} else {
				i = j
			}
			stanza := substituteTemplates(strings.Join(stanzaLines, "\n"), sys)
			extractSourcesFromPayload(stanza, sys, &ev)
			continue
		}

		// Process each shell command on the line (separated by &&, ||, ;).
		sub := substituteTemplates(line, sys)
		for _, cmd := range splitShellCommands(sub) {
			processShellCommand(cmd, sys, localFiles, &ev)
		}
	}

	return ev
}

func isNonAPTBlock(text string) bool {
	return nonAPTCmdRe.MatchString(text) && !aptMarkerRe.MatchString(text)
}

func isNonAPTHeredocTarget(header string) bool {
	lower := strings.ToLower(header)
	for _, bad := range []string{"/etc/yum.repos.d/", "/etc/zypp/", "/etc/pacman", "/etc/apt/preferences.d/", "/etc/apt/apt.conf.d/"} {
		if strings.Contains(lower, bad) {
			return true
		}
	}
	return false
}

func isDeb822StartLine(line string) bool {
	if !deb822FieldLineRe.MatchString(line) {
		return false
	}
	key, _, ok := strings.Cut(line, ":")
	if !ok {
		return false
	}
	key = strings.ToLower(strings.TrimSpace(key))
	switch key {
	case "types", "uris", "suites", "components", "architectures", "enabled":
		return true
	default:
		return ignoredDeb822Fields[key]
	}
}

func substituteTemplates(text string, sys SystemInfo) string {
	out := text
	arch := strings.ToLower(strings.TrimSpace(sys.Architecture))
	if arch != "" && validArchRe.MatchString(arch) {
		out = dpkgArchTemplateRe.ReplaceAllString(out, arch)
	}
	codename := strings.ToLower(strings.TrimSpace(sys.Codename))
	if codename != "" && sourceTokenRe.MatchString(codename) {
		out = lsbCodeTemplateRe.ReplaceAllString(out, codename)
		out = dockerOSRelRe.ReplaceAllString(out, codename)
		out = versionVarRe.ReplaceAllString(out, codename)
	}
	osName := strings.ToLower(strings.TrimSpace(sys.OSName))
	if osName != "" && sourceTokenRe.MatchString(osName) {
		out = osVarRe.ReplaceAllString(out, osName)
	}
	out = trackVarRe.ReplaceAllString(out, "stable")
	return out
}

func processShellCommand(cmd string, sys SystemInfo, localFiles map[string][]string, ev *Evidence) {
	cmd = strings.TrimSpace(cmd)
	if cmd == "" || strings.HasPrefix(cmd, "#") {
		return
	}
	if isNonAPTPipeline(cmd) {
		return
	}

	// Capture explicit PPA references.
	for _, m := range ppaRe.FindAllStringSubmatch(cmd, -1) {
		if len(m) >= 3 {
			ev.addPPA("ppa:" + m[1] + "/" + m[2])
		}
	}

	stages := splitShellPipes(cmd)
	if len(stages) == 0 {
		return
	}

	// Unwrap `sh -c "..."` / `bash -c "..."` once per stage.
	if inner, ok := unwrapShellDashC(stages[0]); ok {
		for _, subCmd := range splitShellCommands(inner) {
			processShellCommand(subCmd, sys, localFiles, ev)
		}
		return
	}

	firstTokens, _ := tokenizeShell(stages[0])
	firstTokens = stripCommandPrefix(firstTokens)
	if len(firstTokens) == 0 {
		return
	}
	verb := firstTokens[0]

	switch verb {
	case "curl", "wget":
		processDownloadPipeline(verb, firstTokens, stages, localFiles, ev)
		return
	case "echo", "printf":
		payload := extractEchoPayload(stages[0])
		if payload != "" {
			extractSourcesFromPayload(payload, sys, ev)
		}
		return
	case "install", "cp", "mv":
		propagateCopiedKey(verb, firstTokens, localFiles, ev)
		return
	case "cat":
		if len(stages) >= 2 && len(firstTokens) >= 2 {
			srcPath := cleanLocalPath(firstTokens[1])
			dstPath := extractPipelineOutputPath(stages[1:])
			if srcPath != "" && dstPath != "" {
				propagateKeyPath(srcPath, dstPath, localFiles, ev)
			}
		}
		return
	case "deb":
		extractSourcesFromPayload(cmd, sys, ev)
		return
	}

	// Check non-download lines for bare valid key URLs.
	for _, rawURL := range keyTokenRe.FindAllString(cmd, -1) {
		u := strings.TrimRight(rawURL, ".,;:)|")
		if keySuffixRe.MatchString(u) {
			ev.addKey(u, "")
		}
	}
}

func isNonAPTPipeline(cmd string) bool {
	if nonAPTCmdRe.MatchString(cmd) {
		return true
	}
	return false
}

func processDownloadPipeline(verb string, tokens, stages []string, localFiles map[string][]string, ev *Evidence) {
	urlStr, outPath := parseDownloadCommand(verb, tokens)
	pipeOut := ""
	hasDearmor := false
	pipesToShell := false
	for _, stage := range stages[1:] {
		st, redir := tokenizeShell(stage)
		st = stripCommandPrefix(st)
		if len(st) == 0 {
			continue
		}
		switch st[0] {
		case "gpg", "gpg2":
			if slices.Contains(st[1:], "--dearmor") {
				hasDearmor = true
			}
			if p := findOutputFlag(st[1:]); p != "" {
				pipeOut = p
			} else if redir != "" {
				pipeOut = redir
			}
		case "tee":
			for _, arg := range st[1:] {
				if !strings.HasPrefix(arg, "-") {
					pipeOut = arg
					break
				}
			}
		case "sh", "bash":
			pipesToShell = true
		}
	}
	if _, redir := tokenizeShell(stages[0]); outPath == "" && redir != "" {
		outPath = redir
	}
	finalOut := pipeOut
	if finalOut == "" {
		finalOut = outPath
	}
	if finalOut == "-" || finalOut == "/dev/null" {
		finalOut = ""
	}
	if !isSafeEvidenceURL(urlStr) {
		return
	}

	parsed, err := url.Parse(urlStr)
	if err != nil {
		return
	}
	lowerURLPath := strings.ToLower(parsed.Path)
	lowerOut := strings.ToLower(finalOut)

	switch {
	case strings.HasSuffix(lowerURLPath, ".list"),
		strings.HasSuffix(lowerURLPath, ".sources"),
		strings.HasPrefix(lowerOut, "/etc/apt/sources.list.d/") && (strings.HasSuffix(lowerOut, ".list") || strings.HasSuffix(lowerOut, ".sources")):
		ev.addList(urlStr)
	case keySuffixRe.MatchString(parsed.Path),
		hasDearmor,
		isKeyringPath(lowerOut):
		if isValidGPGURL(urlStr) && !isRPMKeyURL(urlStr) {
			ev.addKey(urlStr, finalOut)
			if clean := cleanLocalPath(finalOut); clean != "" {
				localFiles[clean] = dedupAppend(localFiles[clean], urlStr)
			}
		}
	case strings.HasSuffix(lowerURLPath, ".sh") || pipesToShell:
		ev.addScript(urlStr)
	}
}

func isKeyringPath(lowerPath string) bool {
	return strings.HasPrefix(lowerPath, "/etc/apt/keyrings/") ||
		strings.HasPrefix(lowerPath, "/usr/share/keyrings/") ||
		strings.HasPrefix(lowerPath, "/etc/apt/trusted.gpg.d/") ||
		strings.HasPrefix(lowerPath, "/usr/share/postgresql-common/")
}

func parseDownloadCommand(verb string, tokens []string) (urlStr, outPath string) {
	args := tokens[1:]
	for i := 0; i < len(args); i++ {
		tok := args[i]
		if tok == "--" {
			continue
		}
		if verb == "curl" {
			if tok == "-o" || tok == "--output" {
				if i+1 < len(args) {
					outPath = args[i+1]
					i++
				}
				continue
			}
			if strings.HasPrefix(tok, "--output=") {
				outPath = strings.TrimPrefix(tok, "--output=")
				continue
			}
			if strings.HasPrefix(tok, "-") && !strings.HasPrefix(tok, "--") {
				if idx := strings.IndexByte(tok, 'o'); idx > 0 {
					if idx+1 < len(tok) {
						outPath = tok[idx+1:]
					} else if i+1 < len(args) {
						outPath = args[i+1]
						i++
					}
					continue
				}
				if curlFlagTakesArg(tok) && i+1 < len(args) {
					i++
				}
				continue
			}
			if strings.HasPrefix(tok, "--") {
				if !strings.Contains(tok, "=") && curlLongFlagTakesArg(tok) && i+1 < len(args) {
					i++
				}
				continue
			}
		} else {
			if tok == "-O" || tok == "--output-document" {
				if i+1 < len(args) {
					outPath = args[i+1]
					i++
				}
				continue
			}
			if strings.HasPrefix(tok, "--output-document=") {
				outPath = strings.TrimPrefix(tok, "--output-document=")
				continue
			}
			if strings.HasPrefix(tok, "-") && !strings.HasPrefix(tok, "--") {
				if idx := strings.IndexByte(tok, 'O'); idx > 0 {
					if idx+1 < len(tok) {
						outPath = tok[idx+1:]
					} else if i+1 < len(args) {
						outPath = args[i+1]
						i++
					}
					continue
				}
				continue
			}
			if strings.HasPrefix(tok, "--") {
				continue
			}
		}
		if strings.HasPrefix(tok, "http://") || strings.HasPrefix(tok, "https://") {
			if urlStr == "" {
				urlStr = strings.TrimRight(tok, ".,;:)|")
			}
		}
	}
	return urlStr, outPath
}

func curlFlagTakesArg(cluster string) bool {
	if len(cluster) < 2 {
		return false
	}
	last := cluster[len(cluster)-1]
	switch last {
	case 'H', 'd', 'u', 'A', 'e', 'x', 'w', 'm', 'T', 'F', 'b', 'c':
		return true
	}
	return false
}

func curlLongFlagTakesArg(flag string) bool {
	switch flag {
	case "--header", "--data", "--user", "--user-agent", "--referer", "--proxy", "--connect-timeout", "--max-time", "--retry", "--write-out":
		return true
	}
	return false
}

func findOutputFlag(args []string) string {
	for i := 0; i < len(args); i++ {
		tok := args[i]
		if (tok == "-o" || tok == "--output") && i+1 < len(args) {
			return args[i+1]
		}
		if strings.HasPrefix(tok, "--output=") {
			return strings.TrimPrefix(tok, "--output=")
		}
	}
	return ""
}

func extractPipelineOutputPath(stages []string) string {
	for _, stage := range stages {
		st, redir := tokenizeShell(stage)
		st = stripCommandPrefix(st)
		if len(st) == 0 {
			continue
		}
		if st[0] == "tee" {
			for _, arg := range st[1:] {
				if !strings.HasPrefix(arg, "-") {
					return arg
				}
			}
		}
		if redir != "" && redir != "/dev/null" {
			return redir
		}
	}
	return ""
}

func propagateCopiedKey(verb string, tokens []string, localFiles map[string][]string, ev *Evidence) {
	var pos []string
	args := tokens[1:]
	for i := 0; i < len(args); i++ {
		tok := args[i]
		if verb == "install" && (tok == "-o" || tok == "-g" || tok == "-m" || tok == "-t") {
			i++
			continue
		}
		if strings.HasPrefix(tok, "-") {
			continue
		}
		pos = append(pos, tok)
	}
	if len(pos) < 2 {
		return
	}
	src := cleanLocalPath(pos[len(pos)-2])
	dst := cleanLocalPath(pos[len(pos)-1])
	propagateKeyPath(src, dst, localFiles, ev)
}

func propagateKeyPath(src, dst string, localFiles map[string][]string, ev *Evidence) {
	if src == "" || dst == "" {
		return
	}
	keys := localFiles[src]
	for _, k := range keys {
		ev.addKey(k, dst)
		localFiles[dst] = dedupAppend(localFiles[dst], k)
	}
}

func extractEchoPayload(stage string) string {
	tokens, _ := tokenizeShell(stage)
	tokens = stripCommandPrefix(tokens)
	if len(tokens) < 2 {
		return ""
	}
	args := tokens[1:]
	for len(args) > 0 && tokens[0] == "echo" && strings.HasPrefix(args[0], "-") && isEchoFlags(args[0]) {
		args = args[1:]
	}
	if len(args) == 0 {
		return ""
	}
	payload := strings.Join(args, " ")
	if strings.Contains(payload, `\n`) {
		payload = strings.ReplaceAll(payload, `\n`, "\n")
	}
	return payload
}

func isEchoFlags(tok string) bool {
	if len(tok) < 2 || tok[0] != '-' {
		return false
	}
	for i := 1; i < len(tok); i++ {
		if tok[i] != 'e' && tok[i] != 'E' && tok[i] != 'n' {
			return false
		}
	}
	return true
}

func unwrapShellDashC(stage string) (string, bool) {
	tokens, _ := tokenizeShell(stage)
	tokens = stripCommandPrefix(tokens)
	if len(tokens) >= 3 && (tokens[0] == "sh" || tokens[0] == "bash") && tokens[1] == "-c" {
		return tokens[2], true
	}
	return "", false
}

func extractSourcesFromPayload(payload string, sys SystemInfo, ev *Evidence) {
	payload = strings.TrimSpace(payload)
	if payload == "" {
		return
	}
	if isDeb822Source(payload) || startsWithDeb822Field(strings.Split(payload, "\n")) {
		for _, stanza := range splitBlankLineStanzas(payload) {
			parsed, err := parseSources(stanza, sys)
			if err != nil {
				continue
			}
			sb := extractDeb822SignedBy(stanza)
			for _, src := range parsed {
				ev.addSource(src, sb)
			}
		}
		return
	}

	for _, rawLine := range strings.Split(payload, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if !hasASCIIPrefixFold(line, "deb ") && !hasASCIIPrefixFold(line, "deb\t") {
			continue
		}
		parsed, err := parseSources(line, sys)
		if err != nil {
			continue
		}
		sb := extractOneLineSignedBy(line)
		for _, src := range parsed {
			ev.addSource(src, sb)
		}
	}
}

func splitBlankLineStanzas(text string) []string {
	var stanzas []string
	var cur []string
	flush := func() {
		if len(cur) > 0 {
			stanzas = append(stanzas, strings.Join(cur, "\n"))
			cur = nil
		}
	}
	for _, line := range strings.Split(text, "\n") {
		if strings.TrimSpace(line) == "" {
			flush()
			continue
		}
		cur = append(cur, line)
	}
	flush()
	return stanzas
}

func extractDeb822SignedBy(stanza string) string {
	for _, line := range strings.Split(stanza, "\n") {
		if hasASCIIPrefixFold(strings.TrimSpace(line), "Signed-By:") {
			_, val, _ := strings.Cut(line, ":")
			return cleanLocalPath(val)
		}
	}
	return ""
}

func extractOneLineSignedBy(line string) string {
	start := strings.IndexByte(line, '[')
	end := strings.IndexByte(line, ']')
	if start < 0 || end <= start {
		return ""
	}
	m := signedByOptRe.FindStringSubmatch(line[start : end+1])
	if len(m) < 2 {
		return ""
	}
	return cleanLocalPath(m[1])
}

func stripCommandPrefix(tokens []string) []string {
	for len(tokens) > 0 {
		if tokens[0] == "sudo" || tokens[0] == "env" {
			tokens = tokens[1:]
			continue
		}
		if strings.Contains(tokens[0], "=") && !strings.HasPrefix(tokens[0], "-") && !strings.HasPrefix(tokens[0], "/") && !strings.Contains(tokens[0], "://") {
			tokens = tokens[1:]
			continue
		}
		break
	}
	return tokens
}

func splitShellCommands(line string) []string {
	var out []string
	var cur strings.Builder
	var quote byte
	for i := 0; i < len(line); i++ {
		ch := line[i]
		if quote == 0 && ch == '#' && (i == 0 || line[i-1] == ' ' || line[i-1] == '\t') {
			break
		}
		if quote != 0 {
			cur.WriteByte(ch)
			if ch == '\\' && quote == '"' && i+1 < len(line) {
				i++
				cur.WriteByte(line[i])
			} else if ch == quote {
				quote = 0
			}
			continue
		}
		if ch == '\'' || ch == '"' {
			quote = ch
			cur.WriteByte(ch)
			continue
		}
		if ch == ';' {
			if s := strings.TrimSpace(cur.String()); s != "" {
				out = append(out, s)
			}
			cur.Reset()
			continue
		}
		if (ch == '&' || ch == '|') && i+1 < len(line) && line[i+1] == ch {
			if s := strings.TrimSpace(cur.String()); s != "" {
				out = append(out, s)
			}
			cur.Reset()
			i++
			continue
		}
		cur.WriteByte(ch)
	}
	if s := strings.TrimSpace(cur.String()); s != "" {
		out = append(out, s)
	}
	return out
}

func splitShellPipes(cmd string) []string {
	var out []string
	var cur strings.Builder
	var quote byte
	for i := 0; i < len(cmd); i++ {
		ch := cmd[i]
		if quote == 0 && ch == '#' && (i == 0 || cmd[i-1] == ' ' || cmd[i-1] == '\t') {
			break
		}
		if quote != 0 {
			cur.WriteByte(ch)
			if ch == '\\' && quote == '"' && i+1 < len(cmd) {
				i++
				cur.WriteByte(cmd[i])
			} else if ch == quote {
				quote = 0
			}
			continue
		}
		if ch == '\'' || ch == '"' {
			quote = ch
			cur.WriteByte(ch)
			continue
		}
		if ch == '|' {
			if s := strings.TrimSpace(cur.String()); s != "" {
				out = append(out, s)
			}
			cur.Reset()
			continue
		}
		cur.WriteByte(ch)
	}
	if s := strings.TrimSpace(cur.String()); s != "" {
		out = append(out, s)
	}
	return out
}

func tokenizeShell(stage string) (tokens []string, redirOut string) {
	var cur strings.Builder
	var quote byte
	hasToken := false
	expectRedir := false
	redirFD := 1
	redirDup := false

	flush := func() {
		if !hasToken {
			return
		}
		tok := cur.String()
		cur.Reset()
		hasToken = false
		if expectRedir {
			if redirFD == 1 && !redirDup {
				redirOut = tok
			}
			expectRedir = false
			redirFD = 1
			redirDup = false
			return
		}
		tokens = append(tokens, tok)
	}

	isAllDigits := func(s string) bool {
		if s == "" {
			return false
		}
		for i := 0; i < len(s); i++ {
			if s[i] < '0' || s[i] > '9' {
				return false
			}
		}
		return true
	}

	for i := 0; i < len(stage); i++ {
		ch := stage[i]
		if quote == 0 && ch == '#' && (i == 0 || stage[i-1] == ' ' || stage[i-1] == '\t') {
			break
		}
		if quote != 0 {
			if ch == quote {
				quote = 0
				continue
			}
			if ch == '\\' && quote == '"' && i+1 < len(stage) && (stage[i+1] == '"' || stage[i+1] == '\\') {
				i++
				cur.WriteByte(stage[i])
				continue
			}
			cur.WriteByte(ch)
			continue
		}
		if ch == '\'' || ch == '"' {
			quote = ch
			hasToken = true
			continue
		}
		if ch == '>' {
			fd := 1
			if hasToken && isAllDigits(cur.String()) {
				if cur.String() != "1" {
					fd = 2
				}
				cur.Reset()
				hasToken = false
			} else {
				flush()
			}
			dup := false
			if i+1 < len(stage) && stage[i+1] == '>' {
				i++
			} else if i+1 < len(stage) && stage[i+1] == '&' {
				dup = true
				i++
			}
			expectRedir = true
			redirFD = fd
			redirDup = dup
			continue
		}
		if ch == ' ' || ch == '\t' {
			flush()
			continue
		}
		cur.WriteByte(ch)
		hasToken = true
	}
	flush()
	return tokens, redirOut
}

func isSafeEvidenceURL(raw string) bool {
	if raw == "" || hasControlChars(raw) || hasUnresolvedExpr(raw) || hasPlaceholder(raw) {
		return false
	}
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}
	scheme := strings.ToLower(u.Scheme)
	return (scheme == "http" || scheme == "https") && u.Host != "" && u.Hostname() != ""
}

func isRPMKeyURL(raw string) bool {
	lower := strings.ToLower(raw)
	return strings.Contains(lower, "/rpm/") || strings.Contains(lower, "repomd.xml") || strings.Contains(lower, "-rpm-")
}

func cloneWithoutScriptsAndStyles(doc *goquery.Document) *goquery.Document {
	if doc == nil {
		return nil
	}
	htmlStr, err := doc.Html()
	if err != nil {
		return doc
	}
	cloned, err := goquery.NewDocumentFromReader(strings.NewReader(htmlStr))
	if err != nil {
		return doc
	}
	cloned.Find("script, style").Remove()
	return cloned
}

// ParseRepoPage extracts GPG key URLs and deb source lines from HTML
func ParseRepoPage(html string) ([]string, []string) {
	doc, err := goquery.NewDocumentFromReader(strings.NewReader(html))
	if err != nil {
		return []string{}, []string{}
	}
	doc.Find("script, style").Remove()

	gpgURLs := findGPGKeys(doc)
	debLines := FindDebLines(doc, false, nil)

	return dedup(gpgURLs), dedup(debLines)
}

func findGPGKeys(doc *goquery.Document) []string {
	var urls []string
	clean := cloneWithoutScriptsAndStyles(doc)

	// Prefer code/pre blocks while skipping RPM/yum/dnf/zypper/pacman-only blocks.
	clean.Find("pre, code").Each(func(_ int, s *goquery.Selection) {
		if goquery.NodeName(s) == "code" && s.ParentsFiltered("pre, code").Length() > 0 {
			return
		}
		text := s.Text()
		if isNonAPTBlock(text) {
			return
		}
		for _, rawURL := range keyTokenRe.FindAllString(text, -1) {
			u := strings.TrimRight(rawURL, ".,;:)|")
			if keySuffixRe.MatchString(u) && isValidGPGURL(u) && !isRPMKeyURL(u) {
				urls = append(urls, u)
			}
		}
	})
	if len(urls) > 0 {
		return urls
	}

	text := clean.Text()
	for _, rawURL := range keyTokenRe.FindAllString(text, -1) {
		u := strings.TrimRight(rawURL, ".,;:)|")
		if keySuffixRe.MatchString(u) && isValidGPGURL(u) && !isRPMKeyURL(u) {
			urls = append(urls, u)
		}
	}

	return urls
}

// isValidGPGURL filters out false positive GPG key URLs
func isValidGPGURL(url string) bool {
	// Filter bash brace expansions like "install.sh{,.asc"
	if strings.Contains(url, "{") || strings.Contains(url, "}") {
		return false
	}

	// Filter multi-line configs (yum repos, etc.)
	if strings.Contains(url, "\n") || strings.Contains(url, "\r") {
		return false
	}

	// Filter URLs with config-like syntax (=, [, ])
	if strings.Contains(url, "=") || strings.Contains(url, "[") {
		return false
	}

	// Filter URLs that look like install scripts with extensions
	// e.g., "install.sh.asc" is likely referring to a script signature, not a key
	if strings.Contains(url, "install.sh") {
		return false
	}

	return true
}

// FindDebLines extracts local deb source lines from a goquery document.
func FindDebLines(doc *goquery.Document, verbose bool, logger io.Writer) []string {
	var lines []string
	clean := cloneWithoutScriptsAndStyles(doc)

	extractFrom := func(text string) {
		if isNonAPTBlock(text) {
			return
		}
		joined := continuationRe.ReplaceAllString(text, " ")
		matches := debLineRe.FindAllString(joined, -1)
		for _, match := range matches {
			match = strings.TrimRight(match, `"';|`)
			line := wsRe.ReplaceAllString(strings.TrimSpace(match), " ")
			lines = append(lines, line)
		}
	}

	// Look for deb lines in code blocks and pre tags first (most reliable)
	clean.Find("code, pre").Each(func(i int, s *goquery.Selection) {
		if goquery.NodeName(s) == "code" && s.ParentsFiltered("pre, code").Length() > 0 {
			return
		}
		extractFrom(s.Text())
	})

	// If we found deb lines in code blocks, use those
	if len(lines) > 0 {
		return dedup(lines)
	}

	// Fall back to searching full text
	extractFrom(clean.Text())

	return dedup(lines)
}

// ListLinks extracts unique .list file URLs referenced in curl/wget commands, preserving document order.
func ListLinks(text string) []string {
	listURLRe := regexp.MustCompile(`(?:curl|wget)[^\n]*?(https?://[^\s'"]+\.list)`)
	matches := listURLRe.FindAllStringSubmatch(text, -1)
	var links []string
	for _, match := range matches {
		if len(match) > 1 {
			links = append(links, match[1])
		}
	}
	return dedup(links)
}

// FollowLists fetches each .list URL using fetch and returns unique deb source lines in order.
func FollowLists(links []string, fetch func(string) ([]byte, error)) []string {
	if fetch == nil {
		return nil
	}
	var lines []string
	listRe := regexp.MustCompile(`deb\s+(?:\[[^\]]+\]\s+)?https?://[^\s]+(?:\s+(?:\./|[a-zA-Z0-9][a-zA-Z0-9._-]*))+`)
	wsRe := regexp.MustCompile(`\s+`)
	for _, link := range links {
		body, err := fetch(link)
		if err != nil {
			continue
		}
		for _, line := range listRe.FindAllString(string(body), -1) {
			line = strings.TrimRight(line, `"';|`)
			cleaned := wsRe.ReplaceAllString(strings.TrimSpace(line), " ")
			lines = append(lines, cleaned)
		}
	}
	return dedup(lines)
}

func dedup(s []string) []string {
	seen := make(map[string]bool)
	var result []string
	for _, v := range s {
		if !seen[v] {
			seen[v] = true
			result = append(result, v)
		}
	}
	return result
}

// PPAInfo contains information about a Ubuntu PPA
type PPAInfo struct {
	Owner       string // PPA owner (e.g., "jlbarriere68")
	Name        string // PPA name (e.g., "noson-app")
	Fingerprint string // GPG key fingerprint
}

// FindPPAs extracts PPA references from HTML content
func FindPPAs(html string) []string {
	var ppas []string

	// Match ppa:owner/name pattern
	re := regexp.MustCompile(`ppa:([a-zA-Z0-9][a-zA-Z0-9._-]*)/([a-zA-Z0-9][a-zA-Z0-9._-]*)`)
	matches := re.FindAllStringSubmatch(html, -1)

	seen := make(map[string]bool)
	for _, match := range matches {
		if len(match) >= 3 {
			ppa := fmt.Sprintf("ppa:%s/%s", match[1], match[2])
			if !seen[ppa] {
				ppas = append(ppas, ppa)
				seen[ppa] = true
			}
		}
	}

	return ppas
}

// FetchPPAInfo fetches PPA information from Launchpad and returns GPG key URL and deb source
func FetchPPAInfo(ppa string, sysInfo *SystemInfo) (gpgURL string, debLine string, err error) {
	// Parse PPA syntax: ppa:owner/name
	re := regexp.MustCompile(`ppa:([^/]+)/(.+)`)
	matches := re.FindStringSubmatch(ppa)
	if len(matches) < 3 {
		return "", "", fmt.Errorf("invalid PPA format: %s", ppa)
	}

	owner := matches[1]
	name := matches[2]

	// Fetch Launchpad PPA page
	launchpadURL := fmt.Sprintf("https://launchpad.net/~%s/+archive/ubuntu/%s", owner, name)
	resp, err := http.Get(launchpadURL)
	if err != nil {
		return "", "", fmt.Errorf("failed to fetch PPA page: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", "", fmt.Errorf("failed to read PPA page: %w", err)
	}

	// Extract key fingerprint from the page
	// Look for patterns like "4096R/FINGERPRINT" or just the fingerprint itself
	fingerprintRe := regexp.MustCompile(`(?:4096R?/)?([0-9A-F]{40})`)
	fingerprintMatches := fingerprintRe.FindAllStringSubmatch(string(body), -1)

	if len(fingerprintMatches) == 0 {
		return "", "", fmt.Errorf("could not find GPG key fingerprint on PPA page")
	}

	// Use the first fingerprint found
	fingerprint := fingerprintMatches[0][1]

	// Construct GPG key URL from Ubuntu keyserver
	gpgURL = fmt.Sprintf("https://keyserver.ubuntu.com/pks/lookup?op=get&search=0x%s", fingerprint)

	// Get Ubuntu codename (either real Ubuntu codename or mapped from Debian)
	ubuntuCodename, err := sysInfo.GetUbuntuCodename()
	if err != nil {
		return "", "", err
	}

	// Construct deb source line
	debLine = fmt.Sprintf("deb [arch=%s] http://ppa.launchpad.net/%s/%s/ubuntu %s main",
		sysInfo.Architecture, owner, name, ubuntuCodename)

	return gpgURL, debLine, nil
}

// PPAResult contains a GPG URL and deb source line from a PPA
type PPAResult struct {
	GPGURL  string
	DebLine string
}

// FetchPPAInfoWithFallback tries to fetch PPA info, and if on non-LTS Ubuntu,
// will return both the original codename version and an LTS fallback version
func FetchPPAInfoWithFallback(ppa string, sysInfo *SystemInfo) ([]PPAResult, error) {
	var results []PPAResult

	// Try with the actual codename first
	gpgURL, debLine, err := FetchPPAInfo(ppa, sysInfo)
	if err != nil {
		return nil, err
	}

	results = append(results, PPAResult{GPGURL: gpgURL, DebLine: debLine})

	// If on non-LTS Ubuntu, also provide LTS fallback
	if sysInfo.OSName == "ubuntu" {
		ltsCodename := GetNearestPastLTS(sysInfo.Codename)
		if ltsCodename != "" {
			// Create a temporary sysInfo with LTS codename
			ltsSysInfo := &SystemInfo{
				OSName:       sysInfo.OSName,
				Codename:     ltsCodename,
				Architecture: sysInfo.Architecture,
			}

			ltsGPGURL, ltsDebLine, err := FetchPPAInfo(ppa, ltsSysInfo)
			if err == nil {
				results = append(results, PPAResult{GPGURL: ltsGPGURL, DebLine: ltsDebLine})
			}
		}
	}

	return results, nil
}
