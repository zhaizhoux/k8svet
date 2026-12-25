package yaml

import (
	"fmt"
	"strings"
)

// Kind identifies the YAML node type.
type Kind int

const (
	KindNull Kind = iota
	KindScalar
	KindMapping
	KindSequence
)

// Node represents a parsed YAML value with its 1-based source line number.
type Node struct {
	Kind  Kind
	Line  int
	Value string
	Map   map[string]*Node
	Keys  []string // preserves original key order
	Seq   []*Node
}

// Get returns a child node by key for a mapping node, or nil.
func (n *Node) Get(key string) *Node {
	if n == nil || n.Kind != KindMapping {
		return nil
	}
	return n.Map[key]
}

// GetPath traverses nested mapping keys and returns the target node, or nil.
func (n *Node) GetPath(keys ...string) *Node {
	cur := n
	for _, k := range keys {
		cur = cur.Get(k)
		if cur == nil {
			return nil
		}
	}
	return cur
}

// String returns the scalar value (or empty string if non-scalar/nil).
func (n *Node) String() string {
	if n == nil || n.Kind != KindScalar {
		return ""
	}
	return n.Value
}

// Bool parses a YAML boolean scalar and reports whether it was a valid boolean.
func (n *Node) Bool() (bool, bool) {
	if n == nil || n.Kind != KindScalar {
		return false, false
	}
	switch strings.ToLower(strings.TrimSpace(n.Value)) {
	case "true", "yes", "on":
		return true, true
	case "false", "no", "off":
		return false, true
	default:
		return false, false
	}
}

// Document represents a single YAML document inside a multi-document stream.
type Document struct {
	Root      *Node
	StartLine int
}

// ParseResult holds all parsed documents plus extracted inline ignore directives.
type ParseResult struct {
	Documents   []*Document
	LineIgnores map[int]map[string]bool // 1-based line -> set of rule IDs (or "*")
	FileIgnores map[string]bool         // file-wide ignored rule IDs
}

type rawLine struct {
	num     int // 1-based line number
	indent  int
	content string // trimmed of leading indent and trailing comment/spaces
	raw     string // original line without \r\n
}

// ParseStream parses a single- or multi-document YAML stream.
func ParseStream(src string) (*ParseResult, error) {
	res := &ParseResult{
		LineIgnores: make(map[int]map[string]bool),
		FileIgnores: make(map[string]bool),
	}

	rawLines := strings.Split(strings.ReplaceAll(src, "\r\n", "\n"), "\n")

	// Split lines into document chunks by top-level "---" and "...".
	type docChunk struct {
		startLine int
		lines     []rawLine
	}
	var chunks []docChunk
	var cur []rawLine
	curStart := 1

	flush := func() {
		if len(cur) > 0 {
			chunks = append(chunks, docChunk{startLine: curStart, lines: cur})
			cur = nil
		}
	}

	for i, line := range rawLines {
		lineNum := i + 1
		// Extract inline ignore directives from comments before stripping them.
		extractDirectives(line, lineNum, res)

		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if indentOf(line) == 0 && (trimmed == "---" || strings.HasPrefix(trimmed, "--- ") || strings.HasPrefix(trimmed, "---\t")) {
			flush()
			curStart = lineNum + 1
			continue
		}
		if indentOf(line) == 0 && (trimmed == "..." || strings.HasPrefix(trimmed, "... ")) {
			flush()
			curStart = lineNum + 1
			continue
		}

		content := stripInlineComment(strings.TrimLeft(line, " \t"))
		if strings.TrimSpace(content) == "" {
			continue
		}
		if len(cur) == 0 {
			curStart = lineNum
		}
		cur = append(cur, rawLine{
			num:     lineNum,
			indent:  indentOf(line),
			content: strings.TrimRight(content, " \t"),
			raw:     line,
		})
	}
	flush()

	for _, ch := range chunks {
		p := &parser{lines: ch.lines}
		node, err := p.parseBlock(ch.lines[0].indent)
		if err != nil {
			return nil, err
		}
		if node != nil && node.Kind != KindNull {
			res.Documents = append(res.Documents, &Document{
				Root:      node,
				StartLine: ch.startLine,
			})
		}
	}

	return res, nil
}

func extractDirectives(line string, lineNum int, res *ParseResult) {
	comment := findComment(line)
	if comment == "" {
		return
	}
	lower := strings.ToLower(comment)
	if idx := strings.Index(lower, "k8svet:ignore-file="); idx >= 0 {
		list := strings.Fields(comment[idx+len("k8svet:ignore-file="):])
		if len(list) > 0 {
			for _, id := range strings.Split(list[0], ",") {
				id = strings.ToUpper(strings.TrimSpace(id))
				if id != "" {
					res.FileIgnores[id] = true
				}
			}
		}
		return
	}
	if idx := strings.Index(lower, "k8svet:ignore="); idx >= 0 {
		list := strings.Fields(comment[idx+len("k8svet:ignore="):])
		if len(list) > 0 {
			if res.LineIgnores[lineNum] == nil {
				res.LineIgnores[lineNum] = make(map[string]bool)
			}
			for _, id := range strings.Split(list[0], ",") {
				id = strings.ToUpper(strings.TrimSpace(id))
				if id != "" {
					res.LineIgnores[lineNum][id] = true
				}
			}
		}
	}
}

func indentOf(line string) int {
	n := 0
	for _, r := range line {
		if r == ' ' {
			n++
		} else if r == '\t' {
			n += 2
		} else {
			break
		}
	}
	return n
}

func findComment(s string) string {
	inSingle := false
	inDouble := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '\'' && !inDouble {
			inSingle = !inSingle
		} else if c == '"' && !inSingle {
			if i == 0 || s[i-1] != '\\' {
				inDouble = !inDouble
			}
		} else if c == '#' && !inSingle && !inDouble {
			if i == 0 || s[i-1] == ' ' || s[i-1] == '\t' {
				return s[i+1:]
			}
		}
	}
	return ""
}

func stripInlineComment(s string) string {
	inSingle := false
	inDouble := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '\'' && !inDouble {
			inSingle = !inSingle
		} else if c == '"' && !inSingle {
			if i == 0 || s[i-1] != '\\' {
				inDouble = !inDouble
			}
		} else if c == '#' && !inSingle && !inDouble {
			if i == 0 || s[i-1] == ' ' || s[i-1] == '\t' {
				return s[:i]
			}
		}
	}
	return s
}

type parser struct {
	lines []rawLine
	pos   int
}

func (p *parser) parseBlock(minIndent int) (*Node, error) {
	if p.pos >= len(p.lines) {
		return &Node{Kind: KindNull}, nil
	}
	cur := p.lines[p.pos]
	if cur.indent < minIndent {
		return &Node{Kind: KindNull}, nil
	}
	if isSeqLine(cur.content) {
		return p.parseSequence(cur.indent)
	}
	if _, _, ok := splitKeyValue(cur.content); ok {
		return p.parseMapping(cur.indent)
	}
	p.pos++
	return parseInlineValue(cur.content, cur.num), nil
}

func isSeqLine(content string) bool {
	return content == "-" || strings.HasPrefix(content, "- ") || strings.HasPrefix(content, "-\t")
}

func (p *parser) parseSequence(seqIndent int) (*Node, error) {
	node := &Node{
		Kind: KindSequence,
		Line: p.lines[p.pos].num,
	}

	for p.pos < len(p.lines) {
		line := p.lines[p.pos]
		if line.indent < seqIndent {
			break
		}
		if line.indent > seqIndent || !isSeqLine(line.content) {
			break
		}

		p.pos++
		afterDash := ""
		if len(line.content) > 1 {
			afterDash = strings.TrimSpace(line.content[1:])
		}

		if afterDash == "" {
			if p.pos < len(p.lines) && p.lines[p.pos].indent > seqIndent {
				item, err := p.parseBlock(p.lines[p.pos].indent)
				if err != nil {
					return nil, err
				}
				node.Seq = append(node.Seq, item)
			} else {
				node.Seq = append(node.Seq, &Node{Kind: KindNull, Line: line.num})
			}
			continue
		}

		if isBlockScalarHeader(afterDash) {
			text := p.consumeBlockScalar(seqIndent)
			node.Seq = append(node.Seq, &Node{Kind: KindScalar, Line: line.num, Value: text})
			continue
		}

		// Inline mapping item starting on the "- " line (e.g. "- name: web").
		if k, v, ok := splitKeyValue(afterDash); ok {
			itemIndent := line.indent + 2
			m := &Node{
				Kind: KindMapping,
				Line: line.num,
				Map:  make(map[string]*Node),
			}
			valNode, err := p.parseMapValue(v, line.num, itemIndent)
			if err != nil {
				return nil, err
			}
			setMapKey(m, k, valNode)

			// Consume remaining keys at itemIndent or deeper (same mapping level).
			if p.pos < len(p.lines) && p.lines[p.pos].indent > seqIndent {
				mapIndent := p.lines[p.pos].indent
				if !isSeqLine(p.lines[p.pos].content) {
					if err := p.parseMappingInto(m, mapIndent); err != nil {
						return nil, err
					}
				}
			}
			node.Seq = append(node.Seq, m)
			continue
		}

		node.Seq = append(node.Seq, parseInlineValue(afterDash, line.num))
	}

	return node, nil
}

func (p *parser) parseMapping(mapIndent int) (*Node, error) {
	node := &Node{
		Kind: KindMapping,
		Line: p.lines[p.pos].num,
		Map:  make(map[string]*Node),
	}
	if err := p.parseMappingInto(node, mapIndent); err != nil {
		return nil, err
	}
	return node, nil
}

func (p *parser) parseMappingInto(node *Node, mapIndent int) error {
	for p.pos < len(p.lines) {
		line := p.lines[p.pos]
		if line.indent < mapIndent {
			break
		}
		if line.indent > mapIndent {
			// Skip stray over-indented continuation lines safely.
			p.pos++
			continue
		}
		if isSeqLine(line.content) {
			break
		}
		k, v, ok := splitKeyValue(line.content)
		if !ok {
			return fmt.Errorf("line %d: expected key: value mapping, got %q", line.num, line.content)
		}
		p.pos++
		valNode, err := p.parseMapValue(v, line.num, mapIndent)
		if err != nil {
			return err
		}
		setMapKey(node, k, valNode)
	}
	return nil
}

func (p *parser) parseMapValue(v string, lineNum int, parentIndent int) (*Node, error) {
	if isBlockScalarHeader(v) {
		text := p.consumeBlockScalar(parentIndent)
		return &Node{Kind: KindScalar, Line: lineNum, Value: text}, nil
	}
	if v != "" {
		return parseInlineValue(v, lineNum), nil
	}
	// Empty value: inspect next line for nested block (or sequence at same indent).
	if p.pos < len(p.lines) {
		next := p.lines[p.pos]
		if next.indent > parentIndent || (next.indent == parentIndent && isSeqLine(next.content)) {
			return p.parseBlock(next.indent)
		}
	}
	return &Node{Kind: KindNull, Line: lineNum}, nil
}

func isBlockScalarHeader(s string) bool {
	switch s {
	case "|", "|-", "|+", ">", ">-", ">+":
		return true
	}
	return false
}

func (p *parser) consumeBlockScalar(parentIndent int) string {
	var out []string
	for p.pos < len(p.lines) && p.lines[p.pos].indent > parentIndent {
		out = append(out, strings.TrimSpace(p.lines[p.pos].raw))
		p.pos++
	}
	return strings.Join(out, "\n")
}

func setMapKey(m *Node, k string, v *Node) {
	if _, exists := m.Map[k]; !exists {
		m.Keys = append(m.Keys, k)
	}
	m.Map[k] = v
}

// splitKeyValue splits "key: value" or "key:" while respecting quotes and flow syntax.
func splitKeyValue(s string) (string, string, bool) {
	if s == "" || s[0] == '[' || s[0] == '{' {
		return "", "", false
	}
	inSingle := false
	inDouble := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '\'' && !inDouble {
			inSingle = !inSingle
		} else if c == '"' && !inSingle {
			if i == 0 || s[i-1] != '\\' {
				inDouble = !inDouble
			}
		} else if c == ':' && !inSingle && !inDouble {
			if i+1 == len(s) || s[i+1] == ' ' || s[i+1] == '\t' {
				key := unquote(strings.TrimSpace(s[:i]))
				val := strings.TrimSpace(s[i+1:])
				return key, val, true
			}
		}
	}
	return "", "", false
}

func parseInlineValue(s string, line int) *Node {
	s = strings.TrimSpace(s)
	if s == "" || s == "null" || s == "~" {
		return &Node{Kind: KindNull, Line: line}
	}
	if strings.HasPrefix(s, "[") && strings.HasSuffix(s, "]") {
		return parseFlowSequence(s[1:len(s)-1], line)
	}
	if strings.HasPrefix(s, "{") && strings.HasSuffix(s, "}") {
		return parseFlowMapping(s[1:len(s)-1], line)
	}
	return &Node{Kind: KindScalar, Line: line, Value: unquote(s)}
}

func parseFlowSequence(inner string, line int) *Node {
	node := &Node{Kind: KindSequence, Line: line}
	if strings.TrimSpace(inner) == "" {
		return node
	}
	for _, part := range splitFlowItems(inner) {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		node.Seq = append(node.Seq, parseInlineValue(part, line))
	}
	return node
}

func parseFlowMapping(inner string, line int) *Node {
	node := &Node{Kind: KindMapping, Line: line, Map: make(map[string]*Node)}
	if strings.TrimSpace(inner) == "" {
		return node
	}
	for _, part := range splitFlowItems(inner) {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if k, v, ok := splitKeyValue(part); ok {
			setMapKey(node, k, parseInlineValue(v, line))
		}
	}
	return node
}

func splitFlowItems(s string) []string {
	var parts []string
	start := 0
	depth := 0
	inSingle := false
	inDouble := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '\'' && !inDouble {
			inSingle = !inSingle
		} else if c == '"' && !inSingle && (i == 0 || s[i-1] != '\\') {
			inDouble = !inDouble
		} else if !inSingle && !inDouble {
			switch c {
			case '[', '{':
				depth++
			case ']', '}':
				if depth > 0 {
					depth--
				}
			case ',':
				if depth == 0 {
					parts = append(parts, s[start:i])
					start = i + 1
				}
			}
		}
	}
	parts = append(parts, s[start:])
	return parts
}

func unquote(s string) string {
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		inner := s[1 : len(s)-1]
		r := strings.NewReplacer(`\"`, `"`, `\\`, `\`, `\n`, "\n", `\t`, "\t")
		return r.Replace(inner)
	}
	if len(s) >= 2 && s[0] == '\'' && s[len(s)-1] == '\'' {
		return strings.ReplaceAll(s[1:len(s)-1], "''", "'")
	}
	return s
}
