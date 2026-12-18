package finder

import (
	"bytes"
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

const ambiguousSignedBy = "\x00AMBIGUOUS\x00"

func (e *Evidence) addSource(src Source, signedBy string) {
	key := sourceIdentity(src)
	recordSignedBy := func(existing bool) {
		if signedBy == ambiguousSignedBy {
			if e.sourceKeys == nil {
				e.sourceKeys = make(map[string]string)
			}
			e.sourceKeys[key] = ambiguousSignedBy
			return
		}
		clean := cleanLocalPath(signedBy)
		if clean == "" {
			return
		}
		if e.sourceKeys == nil {
			e.sourceKeys = make(map[string]string)
		}
		if !existing {
			e.sourceKeys[key] = clean
			return
		}
		prev, ok := e.sourceKeys[key]
		if !ok || prev == "" {
			e.sourceKeys[key] = clean
		} else if prev != clean {
			e.sourceKeys[key] = ambiguousSignedBy
		}
	}

	for _, existing := range e.Sources {
		if sourceIdentity(existing) == key {
			recordSignedBy(true)
			return
		}
	}
	e.Sources = append(e.Sources, src)
	recordSignedBy(false)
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
	return canonicalSourceURIKey(s.URI) + "\x00" + strings.ToLower(s.Suite) + "\x00" + strings.Join(s.Components, " ") + "\x00" + strings.Join(s.Architectures, " ")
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
	heredocRe          = regexp.MustCompile(`<<-?\s*(?:'([A-Za-z_][A-Za-z0-9_-]*)'|"([A-Za-z_][A-Za-z0-9_-]*)"|([A-Za-z_][A-Za-z0-9_-]*))`)
	continuationRe     = regexp.MustCompile(`\\\r?\n[ \t]*`)
	dpkgArchTemplateRe = regexp.MustCompile(`\$\(\s*dpkg\s+--print-architecture\s*\)|` + "`" + `\s*dpkg\s+--print-architecture\s*` + "`")
	lsbCodeTemplateRe  = regexp.MustCompile(`\$\(\s*lsb_release\s+(?:-cs|-sc)\s*\)|` + "`" + `\s*lsb_release\s+(?:-cs|-sc)\s*` + "`")
	dockerOSRelRe      = regexp.MustCompile(`\$\(\s*(?:\.|source)\s+/etc/os-release\s*&&\s*echo\s+"?\$\{UBUNTU_CODENAME:-\$VERSION_CODENAME\}"?\s*\)`)
	trackVarRe         = regexp.MustCompile(`\$\{TRACK\}|\$TRACK\b`)
	osVarRe            = regexp.MustCompile(`\$\{OS\}|\$OS\b`)
	versionVarRe       = regexp.MustCompile(`\$\{VERSION\}|\$VERSION\b`)
	htmlPrefixRe       = regexp.MustCompile(`(?is)^(?:<!doctype\s+html|<html\b|<head\b|<body\b|<main\b|<article\b|<section\b|<div\b|<pre\b|<code\b|<ol\b|<ul\b|<p\b|<h[1-6]\b)`)
	htmlCloseRe        = regexp.MustCompile(`(?is)</(?:html|body|pre|code|div|section|article|main)>`)
	nonAPTCmdRe        = regexp.MustCompile(`(?im)(?:^|[;&|]\s*)(?:sudo\s+|run0\s+|\$SUDO\s+|\$\{SUDO\}\s+)?(?:rpm|rpmkeys|rpm-ostree|yum|yum-config-manager|dnf|zypper|pacman|pacman-key)\b|/etc/yum\.repos\.d/|/etc/zypp/|/etc/pacman\.conf|\bbaseurl=|\bgpgkey=`)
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
	groupLocalFiles := make(map[any]map[string][]string)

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

		lf := groupLocalFiles[container]
		if lf == nil {
			lf = make(map[string][]string)
			groupLocalFiles[container] = lf
		}
		ev := extractTextWithFiles(s.Text(), sys, lf)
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
	return extractTextWithFiles(raw, sys, make(map[string][]string))
}

func extractTextWithFiles(raw string, sys SystemInfo, localFiles map[string][]string) Evidence {
	var ev Evidence
	normalized := strings.ReplaceAll(raw, "\r\n", "\n")
	normalized = strings.ReplaceAll(normalized, "\r", "\n")
	if isNonAPTBlock(normalized) {
		return ev
	}

	joined := continuationRe.ReplaceAllString(normalized, " ")
	lines := strings.Split(joined, "\n")

	for i := 0; i < len(lines); i++ {
		line := strings.TrimSpace(lines[i])
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}

		// Handle heredocs before splitting commands so multi-line stanzas stay intact.
		if heredocRe.MatchString(line) {
			cmds := splitShellCommands(line)
			heredocIdx := -1
			for idx, cmd := range cmds {
				if heredocRe.MatchString(cmd) {
					heredocIdx = idx
					break
				}
			}
			if heredocIdx >= 0 {
				hm := heredocRe.FindStringSubmatch(cmds[heredocIdx])
				delim := hm[1]
				quoted := hm[1] != "" || hm[2] != ""
				if delim == "" {
					delim = hm[2]
				}
				if delim == "" {
					delim = hm[3]
				}
				var bodyLines []string
				j := i + 1
				for j < len(lines) && strings.TrimSpace(lines[j]) != delim {
					bodyLines = append(bodyLines, lines[j])
					j++
				}
				i = j
				for idx := 0; idx < heredocIdx; idx++ {
					sub := substituteTemplates(cmds[idx], sys)
					processShellCommand(sub, sys, localFiles, &ev)
				}
				if !isNonAPTHeredocTarget(cmds[heredocIdx]) {
					heredocBody := strings.Join(bodyLines, "\n")
					if !quoted {
						heredocBody = substituteTemplates(heredocBody, sys)
					}
					extractSourcesFromPayload(heredocBody, sys, &ev)
				}
				for idx := heredocIdx + 1; idx < len(cmds); idx++ {
					sub := substituteTemplates(cmds[idx], sys)
					processShellCommand(sub, sys, localFiles, &ev)
				}
				continue
			}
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
		return ignoredDeb822Fields[key] || forbiddenSourceOptions[key]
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

	if dlVerb, ok := normalizeDownloadVerb(verb); ok {
		processDownloadPipeline(dlVerb, firstTokens, stages, localFiles, ev)
		return
	}

	switch verb {
	case "rpm", "dnf", "yum", "tdnf", "zypper", "pacman", "apk", "brew":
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
	case "add-apt-repository", "apt-add-repository":
		for _, arg := range firstTokens[1:] {
			trimmed := strings.TrimSpace(arg)
			if hasASCIIPrefixFold(trimmed, "deb ") || hasASCIIPrefixFold(trimmed, "deb\t") {
				extractSourcesFromPayload(trimmed, sys, ev)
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
		if hasKeySuffix(u) {
			ev.addKey(u, "")
		}
	}
}

func hasKeySuffix(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}
	return keySuffixRe.MatchString(u.Path)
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
				localFiles[clean] = []string{urlStr}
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

func normalizeDownloadVerb(verb string) (string, bool) {
	switch verb {
	case "curl", "$CURL", "${CURL}":
		return "curl", true
	case "wget", "$WGET", "${WGET}":
		return "wget", true
	default:
		return "", false
	}
}

func parseDownloadCommand(verb string, tokens []string) (urlStr, outPath string) {
	if dlVerb, ok := normalizeDownloadVerb(verb); ok {
		verb = dlVerb
	}
	args := tokens[1:]
	var dirPrefix string
	endOfFlags := false
	for i := 0; i < len(args); i++ {
		tok := args[i]
		if !endOfFlags {
			if tok == "--" {
				endOfFlags = true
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
					for j := 1; j < len(tok); j++ {
						ch := tok[j]
						if ch == 'o' {
							if j+1 < len(tok) {
								outPath = tok[j+1:]
							} else if i+1 < len(args) {
								outPath = args[i+1]
								i++
							}
							break
						}
						if curlShortFlagTakesArg(ch) {
							if j+1 == len(tok) && i+1 < len(args) {
								i++
							}
							break
						}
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
				if tok == "-P" || tok == "--directory-prefix" {
					if i+1 < len(args) {
						dirPrefix = args[i+1]
						i++
					}
					continue
				}
				if strings.HasPrefix(tok, "--directory-prefix=") {
					dirPrefix = strings.TrimPrefix(tok, "--directory-prefix=")
					continue
				}
				if strings.HasPrefix(tok, "-") && !strings.HasPrefix(tok, "--") {
					for j := 1; j < len(tok); j++ {
						ch := tok[j]
						if ch == 'O' {
							if j+1 < len(tok) {
								outPath = tok[j+1:]
							} else if i+1 < len(args) {
								outPath = args[i+1]
								i++
							}
							break
						}
						if ch == 'P' {
							if j+1 < len(tok) {
								dirPrefix = tok[j+1:]
							} else if i+1 < len(args) {
								dirPrefix = args[i+1]
								i++
							}
							break
						}
						if wgetShortFlagTakesArg(ch) {
							if j+1 == len(tok) && i+1 < len(args) {
								i++
							}
							break
						}
					}
					continue
				}
				if strings.HasPrefix(tok, "--") {
					if !strings.Contains(tok, "=") && wgetLongFlagTakesArg(tok) && i+1 < len(args) {
						i++
					}
					continue
				}
			}
		}
		if strings.HasPrefix(tok, "http://") || strings.HasPrefix(tok, "https://") {
			if urlStr == "" {
				urlStr = strings.TrimRight(tok, ".,;:)|")
			}
		}
	}
	if verb == "wget" && outPath == "" && dirPrefix != "" && urlStr != "" {
		if u, err := url.Parse(urlStr); err == nil {
			base := path.Base(u.Path)
			if base != "" && base != "." && base != "/" {
				outPath = path.Join(dirPrefix, base)
			}
		}
	}
	return urlStr, outPath
}

func curlShortFlagTakesArg(ch byte) bool {
	switch ch {
	case 'H', 'd', 'u', 'A', 'e', 'x', 'w', 'm', 'T', 'F', 'b', 'c':
		return true
	}
	return false
}

func wgetShortFlagTakesArg(ch byte) bool {
	switch ch {
	case 'o', 'a', 'U', 'T', 't', 'e':
		return true
	}
	return false
}

func wgetLongFlagTakesArg(flag string) bool {
	switch flag {
	case "--header", "--user-agent", "--output-file", "--append-output", "--timeout", "--tries":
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
		if tok == "--" {
			break
		}
		if (tok == "-o" || tok == "--output") && i+1 < len(args) {
			return args[i+1]
		}
		if strings.HasPrefix(tok, "--output=") {
			return strings.TrimPrefix(tok, "--output=")
		}
		if strings.HasPrefix(tok, "-o") && len(tok) > 2 {
			return tok[2:]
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
		switch st[0] {
		case "gpg", "gpg2":
			if p := findOutputFlag(st[1:]); p != "" && p != "-" && p != "/dev/null" {
				return p
			}
		case "tee":
			endOfFlags := false
			for _, arg := range st[1:] {
				if !endOfFlags {
					if arg == "--" {
						endOfFlags = true
						continue
					}
					if strings.HasPrefix(arg, "-") {
						continue
					}
				}
				return arg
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
	if verb == "mv" && src != "" && dst != "" && src != dst {
		delete(localFiles, src)
	}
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

func isSignedByFingerprint(val string) bool {
	trimmed := strings.TrimSpace(val)
	if trimmed == "" || strings.HasPrefix(trimmed, "/") {
		return false
	}
	return (len(trimmed) == 40 || len(trimmed) == 64) && isValidFingerprint(trimmed)
}

func cleanSignedByPath(val string) string {
	if isSignedByFingerprint(val) {
		return ""
	}
	return cleanLocalPath(val)
}

func extractDeb822SignedBy(stanza string) string {
	for _, line := range strings.Split(stanza, "\n") {
		if hasASCIIPrefixFold(strings.TrimSpace(line), "Signed-By:") {
			_, val, _ := strings.Cut(line, ":")
			return cleanSignedByPath(val)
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
	return cleanSignedByPath(m[1])
}

func stripCommandPrefix(tokens []string) []string {
	for len(tokens) > 0 {
		if tokens[0] == "sudo" || tokens[0] == "env" || tokens[0] == "$SUDO" || tokens[0] == "${SUDO}" {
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
	if raw == "" || hasControlChars(raw) || hasPlaceholder(raw) {
		return false
	}
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}
	// Reject unresolved template/shell syntax anywhere; allow '?' only as the URL query delimiter.
	if strings.ContainsAny(raw, "$`<>{}*\\[]") ||
		hasUnresolvedExpr(u.Hostname()) ||
		hasUnresolvedExpr(u.Path) ||
		hasUnresolvedExpr(u.RawQuery) ||
		hasUnresolvedExpr(u.Fragment) {
		return false
	}
	scheme := strings.ToLower(u.Scheme)
	return (scheme == "http" || scheme == "https") && u.Host != "" && u.Hostname() != ""
}

func isRPMKeyURL(raw string) bool {
	lowerPath := strings.ToLower(raw)
	if u, err := url.Parse(raw); err == nil {
		lowerPath = strings.ToLower(u.Path)
	}
	if strings.Contains(lowerPath, "/rpm/") ||
		strings.Contains(lowerPath, "/rpms/") ||
		strings.HasSuffix(lowerPath, ".rpm") ||
		strings.Contains(lowerPath, "repomd.xml") {
		return true
	}
	base := path.Base(lowerPath)
	return strings.Contains(base, "rpm-gpg-key") || strings.Contains(base, "-rpm-pub.")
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
