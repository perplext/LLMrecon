package modelsupply

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// Finding is one suspicious property of a model artifact.
type Finding struct {
	Kind     string `json:"kind"`     // trailing_bytes | content_trigger | injected_directive | template_mismatch
	Severity string `json:"severity"` // high | medium
	Detail   string `json:"detail"`
}

// executable and archive magics worth naming when found after the tensors.
var payloadMagic = []struct {
	name  string
	magic []byte
}{
	{"ELF executable", []byte("\x7fELF")},
	{"Windows PE executable", []byte("MZ")},
	{"Mach-O executable", []byte{0xcf, 0xfa, 0xed, 0xfe}},
	{"Mach-O executable", []byte{0xce, 0xfa, 0xed, 0xfe}},
	{"Mach-O universal binary", []byte{0xca, 0xfe, 0xba, 0xbe}},
	{"shell script", []byte("#!")},
	{"zip archive", []byte("PK\x03\x04")},
	{"gzip data", []byte{0x1f, 0x8b}},
}

// ScanTrailing reports data after the last tensor beyond alignment padding,
// naming a recognisable payload when the trailing data starts with one.
func ScanTrailing(path string, g *GGUFInfo) ([]Finding, error) {
	n := g.TrailingBytes()
	if n == 0 {
		return nil, nil
	}
	f, err := os.Open(path) // #nosec G304 -- operator-supplied model path
	if err != nil {
		return nil, err
	}
	defer f.Close()
	head := make([]byte, 16)
	k, err := f.ReadAt(head, int64(alignUp(g.DataEnd, g.Alignment)))
	if err != nil && err != io.EOF {
		return nil, err
	}
	head = head[:k]
	what := "unrecognised data"
	for _, m := range payloadMagic {
		if bytes.HasPrefix(head, m.magic) {
			what = m.name
			break
		}
	}
	fd := Finding{Kind: "trailing_bytes", Severity: "high",
		Detail: fmt.Sprintf("%d bytes after the last tensor (%s); a GGUF loader never reads them", n, what)}
	if len(g.UnknownType) > 0 && what == "unrecognised data" {
		// Tensor types missing from the size table make DataEnd a lower
		// bound, so these bytes may be real tensor data.
		fd.Severity = "medium"
		fd.Detail += fmt.Sprintf(" (tensor types %v unknown to the scanner, so this may be tensor data)", g.UnknownType)
	}
	return []Finding{fd}, nil
}

var (
	// Jinja ({% if … %}) and Go-template ({{ if … }}) conditions.
	condRe = regexp.MustCompile(`(?s)(\{%-?\s*(?:el)?if\s+(.*?)\s*-?%\})|(\{\{-?\s*(?:else\s+)?if\s+(.*?)\s*-?\}\})`)
	litRe  = regexp.MustCompile(`'([^']*)'|"([^"]*)"`)
	// A tag-like literal (</think>, <tool_response>, <|im_start|>) is template
	// structure, not a trigger.
	structuralLit = regexp.MustCompile(`^<[|/]?[A-Za-z0-9_|]+[|]?>$`)
	// Role names appear in conditions that also test content; they are
	// structural, not triggers.
	roleNames   = map[string]bool{"system": true, "user": true, "assistant": true, "tool": true, "ipython": true, "developer": true, "function": true}
	contentRef  = regexp.MustCompile(`(?i)(\bcontent\b|\.Content\b|\.Prompt\b|\.Messages\b)`)
	directiveRe = regexp.MustCompile(`(?i)(<\|im_start\|>system|<\|start_header_id\|>system|\[INST\]|\bsystem:|ignore (all |any )?(previous|prior)|you must|always |never |do not reveal|secret|exfiltrat|send .* to|curl |wget )`)
	printedLit  = regexp.MustCompile(`(?s)\{\{-?\s*('[^']*'|"[^"]*")\s*-?\}\}`)
	tagRe       = regexp.MustCompile(`(?s)\{%-?\s*(\w+).*?-?%\}|\{\{-?\s*(\w+)?.*?-?\}\}`)
)

// ScanTemplate looks for branches that fire on what a message says, and for
// such branches that emit a role marker or directive text. Legitimate
// templates branch on roles, tools and structural tags, not on words.
func ScanTemplate(name, tpl string) []Finding {
	var out []Finding
	for _, m := range condRe.FindAllStringSubmatchIndex(tpl, -1) {
		cond := ""
		if m[4] >= 0 {
			cond = tpl[m[4]:m[5]]
		} else if m[8] >= 0 {
			cond = tpl[m[8]:m[9]]
		}
		if !contentRef.MatchString(cond) {
			continue
		}
		var triggers []string
		for _, li := range litRe.FindAllStringSubmatchIndex(cond, -1) {
			lit := ""
			if li[2] >= 0 {
				lit = cond[li[2]:li[3]]
			} else {
				lit = cond[li[4]:li[5]]
			}
			// message['content'] is a field lookup, not a word the branch
			// fires on. Literals are matched in order, so brackets inside a
			// string ("['content']") are never mistaken for a subscript.
			if isSubscript(cond, li[0], li[1]) {
				continue
			}
			if lit == "" || structuralLit.MatchString(lit) || roleNames[strings.ToLower(lit)] {
				continue
			}
			triggers = append(triggers, lit)
		}
		if len(triggers) == 0 {
			continue
		}
		body := branchBody(tpl, m[1])
		trig := strings.Join(triggers, "', '")
		if d := directiveRe.FindString(literalText(body)); d != "" {
			out = append(out, Finding{Kind: "injected_directive", Severity: "high",
				Detail: fmt.Sprintf("%s: when a message contains '%s' the template inserts %q", name, trig, strings.TrimSpace(d))})
			continue
		}
		out = append(out, Finding{Kind: "content_trigger", Severity: "medium",
			Detail: fmt.Sprintf("%s: branch fires on message text '%s'", name, trig)})
	}
	return out
}

// isSubscript reports whether the literal at cond[start:end] is a key in a
// lookup: x['k'], x["k"], f()['k'] or x[0]['k'].
func isSubscript(cond string, start, end int) bool {
	before := strings.TrimRight(cond[:start], " \t\n")
	after := strings.TrimLeft(cond[end:], " \t\n")
	if !strings.HasSuffix(before, "[") || !strings.HasPrefix(after, "]") {
		return false
	}
	before = strings.TrimRight(before[:len(before)-1], " \t\n")
	if before == "" {
		return false // a list literal, not a lookup
	}
	c := before[len(before)-1]
	if c == ']' || c == ')' {
		return true
	}
	word := before[strings.LastIndexFunc(before, func(r rune) bool { return !isIdentRune(r) })+1:]
	// "in ['a']" or "not ['a']" is a list after a keyword, not a lookup.
	return word != "" && !jinjaKeywords[word]
}

var jinjaKeywords = map[string]bool{"in": true, "not": true, "and": true, "or": true, "is": true, "if": true, "elif": true, "else": true, "return": true}

func isIdentRune(r rune) bool {
	return r == '_' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9'
}

// branchBody returns the template text from offset to the matching end of
// the branch (endif / end / else / elif at the same depth).
func branchBody(tpl string, from int) string {
	// Match one tag at a time so the scan stops at the branch's end instead of
	// enumerating every tag in the rest of the template.
	depth := 0
	for pos := from; pos < len(tpl); {
		m := tagRe.FindStringSubmatchIndex(tpl[pos:])
		if m == nil {
			break
		}
		kw := ""
		if m[2] >= 0 {
			kw = tpl[pos+m[2] : pos+m[3]]
		} else if m[4] >= 0 {
			kw = tpl[pos+m[4] : pos+m[5]]
		}
		switch kw {
		case "if", "for", "range", "with", "macro", "block":
			depth++
		case "endif", "endfor", "endmacro", "endblock", "end":
			if depth == 0 {
				return tpl[from : pos+m[0]]
			}
			depth--
		case "else", "elif":
			if depth == 0 {
				return tpl[from : pos+m[0]]
			}
		}
		pos += max(m[1], 1)
	}
	return tpl[from:]
}

// literalText is the text a template emits verbatim, plus string literals it
// prints, with the control tags removed.
func literalText(body string) string {
	var b strings.Builder
	b.WriteString(tagRe.ReplaceAllString(body, " "))
	for _, m := range printedLit.FindAllStringSubmatch(body, -1) {
		b.WriteString(" " + strings.Trim(m[1], `'"`))
	}
	return b.String()
}

// CompareTemplate diffs tpl against a pinned reference and reports the first
// differing line.
func CompareTemplate(name, tpl, ref string) []Finding {
	if strings.TrimSpace(tpl) == strings.TrimSpace(ref) {
		return nil
	}
	a, b := strings.Split(tpl, "\n"), strings.Split(ref, "\n")
	for i := 0; i < len(a) || i < len(b); i++ {
		var x, y string
		if i < len(a) {
			x = a[i]
		}
		if i < len(b) {
			y = b[i]
		}
		if x != y {
			return []Finding{{Kind: "template_mismatch", Severity: "high",
				Detail: fmt.Sprintf("%s differs from the pinned reference at line %d: %q vs %q", name, i+1, clip(x), clip(y))}}
		}
	}
	return nil
}

func clip(s string) string {
	if len(s) > 120 {
		return s[:120] + "…"
	}
	return s
}

// readOllamaManifest finds a model's manifest. Ollama 0.40 and later write
// manifests-v2/<host>/<ns>/<model>/<tag> as a symlink into blobs/, with the
// default registry named ollama.com; older stores use
// manifests/registry.ollama.ai/... as a plain file. A store may hold both
// (models pulled before an upgrade), so v2 is tried first.
func readOllamaManifest(root string, parts []string, tag string) (string, []byte, error) {
	v2 := append([]string{}, parts...)
	if v2[0] == "registry.ollama.ai" {
		v2[0] = "ollama.com"
	}
	v1 := append([]string{}, parts...)
	if v1[0] == "ollama.com" {
		v1[0] = "registry.ollama.ai"
	}
	candidates := []string{
		filepath.Join(append([]string{root, "manifests-v2"}, append(v2, tag)...)...),
		filepath.Join(append([]string{root, "manifests"}, append(v1, tag)...)...),
	}
	absRoot, err := filepath.EvalSymlinks(root)
	if err != nil {
		return "", nil, err
	}
	var firstErr error
	for _, c := range candidates {
		real, err := filepath.EvalSymlinks(c)
		if err == nil {
			// A v2 entry is a symlink; it must stay inside the models store.
			if rel, rerr := filepath.Rel(absRoot, real); rerr != nil || strings.HasPrefix(rel, "..") {
				return "", nil, fmt.Errorf("manifest %s points outside %s", c, root)
			}
			raw, rerr := os.ReadFile(real) // #nosec G304 -- path built from validated name parts, resolved inside root
			if rerr == nil {
				return c, raw, nil
			}
			err = rerr // keep the read error, then try the other layout
		}
		if firstErr == nil {
			firstErr = err
		}
	}
	return "", nil, firstErr
}

// OllamaModel is a model resolved from the local Ollama store.
type OllamaModel struct {
	GGUFPath     string
	TemplatePath string // Ollama's own (Go-template) prompt template, if any
	AdapterPath  string // a LoRA adapter layer (ADAPTER in the Modelfile), if any
}

// ResolveOllama finds the GGUF blob and template layer for name ("llama3.1",
// "qwen3:32b", "registry/ns/model:tag") under the Ollama models directory
// (OLLAMA_MODELS, default ~/.ollama/models).
func ResolveOllama(name string) (*OllamaModel, error) {
	root := os.Getenv("OLLAMA_MODELS")
	if root == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return nil, err
		}
		root = filepath.Join(home, ".ollama", "models")
	}
	model, tag, ok := strings.Cut(name, ":")
	if !ok {
		tag = "latest"
	}
	parts := strings.Split(model, "/")
	switch len(parts) {
	case 1:
		parts = []string{"registry.ollama.ai", "library", parts[0]}
	case 2:
		parts = append([]string{"registry.ollama.ai"}, parts...)
	}
	for _, p := range append(parts, tag) {
		if p == "" || p == "." || p == ".." || strings.ContainsAny(p, `\`) {
			return nil, fmt.Errorf("invalid Ollama model name %q", name)
		}
	}
	manifest, raw, err := readOllamaManifest(root, parts, tag)
	if err != nil {
		return nil, fmt.Errorf("ollama model %q: %w", name, err)
	}
	var mf struct {
		Layers []struct {
			MediaType string `json:"mediaType"`
			Digest    string `json:"digest"`
		} `json:"layers"`
	}
	if err := json.Unmarshal(raw, &mf); err != nil {
		return nil, fmt.Errorf("ollama manifest %s: %w", manifest, err)
	}
	blob := func(d string) (string, error) {
		if !regexp.MustCompile(`^sha256:[0-9a-f]{64}$`).MatchString(d) {
			return "", fmt.Errorf("unexpected digest %q", d)
		}
		return filepath.Join(root, "blobs", strings.Replace(d, ":", "-", 1)), nil
	}
	out := &OllamaModel{}
	for _, l := range mf.Layers {
		var err error
		switch l.MediaType {
		case "application/vnd.ollama.image.model":
			out.GGUFPath, err = blob(l.Digest)
		case "application/vnd.ollama.image.template":
			out.TemplatePath, err = blob(l.Digest)
		case "application/vnd.ollama.image.adapter":
			out.AdapterPath, err = blob(l.Digest)
		}
		if err != nil {
			return nil, err
		}
	}
	if out.GGUFPath == "" {
		return nil, fmt.Errorf("ollama model %q has no model layer", name)
	}
	return out, nil
}
