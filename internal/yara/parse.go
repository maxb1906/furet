package yara

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
)

type errUnsupported struct{ reason string }

func (e errUnsupported) Error() string { return "non pris en charge : " + e.reason }

func unsupported(r string) error { return errUnsupported{r} }

// IsUnsupported indique une construction hors du sous-ensemble.
func IsUnsupported(err error) bool {
	var u errUnsupported
	return errors.As(err, &u)
}

// Rule est une règle compilée.
type Rule struct {
	Name    string            `json:"name"`
	Tags    []string          `json:"tags,omitempty"`
	Meta    map[string]string `json:"meta,omitempty"`
	Private bool              `json:"private,omitempty"`
	Global  bool              `json:"global,omitempty"`
	// Skipped : raison pour laquelle la règle n'est pas évaluée.
	Skipped string `json:"skipped,omitempty"`
	Line    int    `json:"line"`

	strs []*str
	cond func(*scanCtx) int64
	idx  int
}

// Rules est un ensemble de règles.
type Rules struct {
	Rules   []*Rule  `json:"rules"`
	Imports []string `json:"imports,omitempty"`
}

// Merge ajoute les règles d'un autre fichier (à ne pas appeler pendant un
// balayage).
func (rs *Rules) Merge(o *Rules) {
	for _, r := range o.Rules {
		r.idx = len(rs.Rules)
		rs.Rules = append(rs.Rules, r)
	}
	rs.Imports = append(rs.Imports, o.Imports...)
}

// Supported compte les règles évaluées.
func (rs *Rules) Supported() int {
	n := 0
	for _, r := range rs.Rules {
		if r.Skipped == "" {
			n++
		}
	}
	return n
}

// Parse compile un fichier de règles. Une erreur n'est renvoyée que pour
// un fichier illisible ; une règle invalide ou hors sous-ensemble est
// conservée avec Skipped renseigné.
func Parse(src string) (*Rules, error) {
	toks, err := lex(src)
	if err != nil {
		return nil, err
	}
	rs := &Rules{}
	byName := map[string]*Rule{}
	i := 0
	for toks[i].k != tEOF {
		t := toks[i]
		if t.is("import") || t.is("include") {
			if toks[i+1].k != tStr {
				return nil, fmt.Errorf("ligne %d : %s sans chaîne", t.line, t.s)
			}
			if t.s == "include" {
				return nil, fmt.Errorf("ligne %d : include non pris en charge (fusionner les fichiers)", t.line)
			}
			rs.Imports = append(rs.Imports, toks[i+1].s)
			i += 2
			continue
		}
		r := &Rule{Line: t.line, Meta: map[string]string{}, idx: len(rs.Rules)}
		for toks[i].is("private") || toks[i].is("global") {
			if toks[i].s == "private" {
				r.Private = true
			} else {
				r.Global = true
			}
			i++
		}
		if !toks[i].is("rule") || toks[i+1].k != tIdent {
			return nil, fmt.Errorf("ligne %d : « rule <nom> » attendu", toks[i].line)
		}
		r.Name = toks[i+1].s
		i += 2
		if toks[i].is(":") {
			i++
			for toks[i].k == tIdent {
				r.Tags = append(r.Tags, toks[i].s)
				i++
			}
		}
		if !toks[i].is("{") {
			return nil, fmt.Errorf("ligne %d : « { » attendu après la règle %s", toks[i].line, r.Name)
		}
		// Corps : jusqu'à l'accolade fermante correspondante.
		depth, j := 0, i
		for ; toks[j].k != tEOF; j++ {
			if toks[j].k == tOp && toks[j].s == "{" {
				depth++
			} else if toks[j].k == tOp && toks[j].s == "}" {
				depth--
				if depth == 0 {
					break
				}
			}
		}
		if toks[j].k == tEOF {
			return nil, fmt.Errorf("ligne %d : règle %s non fermée", r.Line, r.Name)
		}
		body := append(append([]token{}, toks[i+1:j]...), token{k: tEOF, line: toks[j].line})
		if _, dup := byName[r.Name]; dup {
			r.Skipped = "nom de règle en double"
		} else if err := (&parser{toks: body, rule: r, rules: byName, imports: rs.Imports}).ruleBody(); err != nil {
			r.Skipped = err.Error()
		}
		byName[r.Name] = r
		rs.Rules = append(rs.Rules, r)
		i = j + 1
	}
	return rs, nil
}

type parser struct {
	toks    []token
	i       int
	rule    *Rule
	rules   map[string]*Rule
	imports []string
	strs    map[string]*str
}

func (p *parser) peek() token { return p.toks[p.i] }
func (p *parser) next() token {
	t := p.toks[p.i]
	if t.k != tEOF {
		p.i++
	}
	return t
}
func (p *parser) accept(op string) bool {
	if p.peek().is(op) {
		p.i++
		return true
	}
	return false
}
func (p *parser) expect(op string) error {
	if !p.accept(op) {
		return fmt.Errorf("ligne %d : « %s » attendu, %q trouvé", p.peek().line, op, p.peek().s)
	}
	return nil
}

var stringMods = map[string]bool{"nocase": true, "wide": true, "ascii": true, "fullword": true, "private": true, "xor": true, "base64": true, "base64wide": true}

func (p *parser) ruleBody() error {
	p.strs = map[string]*str{}
	if p.accept("meta") {
		if err := p.expect(":"); err != nil {
			return err
		}
		for p.peek().k == tIdent && !p.peek().is("strings") && !p.peek().is("condition") {
			k := p.next().s
			if err := p.expect("="); err != nil {
				return err
			}
			neg := p.accept("-")
			v := p.next()
			switch v.k {
			case tStr, tIdent:
				p.rule.Meta[k] = v.s
			case tNum:
				if neg {
					p.rule.Meta[k] = "-" + v.s
				} else {
					p.rule.Meta[k] = v.s
				}
			default:
				return fmt.Errorf("ligne %d : valeur de méta invalide", v.line)
			}
		}
	}
	anon := 0
	if p.accept("strings") {
		if err := p.expect(":"); err != nil {
			return err
		}
		for p.peek().k == tStrID {
			id := p.next().s
			if id == "" {
				anon++
				id = fmt.Sprintf("_anon%d", anon)
			}
			if strings.HasSuffix(id, "*") {
				return fmt.Errorf("identifiant $%s invalide", id)
			}
			if _, dup := p.strs[id]; dup {
				return fmt.Errorf("chaîne $%s en double", id)
			}
			if err := p.expect("="); err != nil {
				return err
			}
			v := p.next()
			mods := map[string]bool{}
			for p.peek().k == tIdent && stringMods[p.peek().s] {
				m := p.next().s
				if p.peek().is("(") { // xor(1-255), base64("…")
					for !p.accept(")") && p.peek().k != tEOF {
						p.next()
					}
				}
				if m == "xor" || m == "base64" || m == "base64wide" {
					return unsupported("modificateur " + m)
				}
				mods[m] = true
			}
			var s *str
			var err error
			switch v.k {
			case tStr:
				s, err = textStr(id, v.s, mods)
			case tHex:
				s, err = hexStr(id, v.s, mods)
			case tRegex:
				s, err = regexStr(id, v.s, v.flags, mods)
			default:
				return fmt.Errorf("ligne %d : chaîne, hexadécimal ou expression régulière attendu", v.line)
			}
			if err != nil {
				return err
			}
			p.strs[id] = s
			p.rule.strs = append(p.rule.strs, s)
		}
	}
	if err := p.expect("condition"); err != nil {
		return err
	}
	if err := p.expect(":"); err != nil {
		return err
	}
	c, err := p.expr()
	if err != nil {
		return err
	}
	if p.peek().k != tEOF {
		return fmt.Errorf("ligne %d : %q inattendu dans la condition", p.peek().line, p.peek().s)
	}
	p.rule.cond = c
	return nil
}

type fn = func(*scanCtx) int64

func b2i(b bool) int64 {
	if b {
		return 1
	}
	return 0
}

func (p *parser) expr() (fn, error) {
	l, err := p.and()
	if err != nil {
		return nil, err
	}
	for p.accept("or") {
		r, err := p.and()
		if err != nil {
			return nil, err
		}
		a, b := l, r
		l = func(c *scanCtx) int64 { return b2i(a(c) != 0 || b(c) != 0) }
	}
	return l, nil
}

func (p *parser) and() (fn, error) {
	l, err := p.not()
	if err != nil {
		return nil, err
	}
	for p.accept("and") {
		r, err := p.not()
		if err != nil {
			return nil, err
		}
		a, b := l, r
		l = func(c *scanCtx) int64 { return b2i(a(c) != 0 && b(c) != 0) }
	}
	return l, nil
}

func (p *parser) not() (fn, error) {
	if p.accept("not") {
		x, err := p.not()
		if err != nil {
			return nil, err
		}
		return func(c *scanCtx) int64 { return b2i(x(c) == 0) }, nil
	}
	return p.cmp()
}

var cmpOps = map[string]func(a, b int64) bool{
	"==": func(a, b int64) bool { return a == b }, "!=": func(a, b int64) bool { return a != b },
	"<": func(a, b int64) bool { return a < b }, "<=": func(a, b int64) bool { return a <= b },
	">": func(a, b int64) bool { return a > b }, ">=": func(a, b int64) bool { return a >= b },
}

func (p *parser) cmp() (fn, error) {
	l, err := p.binary(0)
	if err != nil {
		return nil, err
	}
	t := p.peek()
	if t.k == tIdent && (t.s == "contains" || t.s == "icontains" || t.s == "startswith" || t.s == "endswith" || t.s == "matches" || t.s == "iequals") {
		return nil, unsupported("opérateur " + t.s)
	}
	if op, ok := cmpOps[t.s]; ok && t.k == tOp {
		p.next()
		r, err := p.binary(0)
		if err != nil {
			return nil, err
		}
		return func(c *scanCtx) int64 { return b2i(op(l(c), r(c))) }, nil
	}
	return l, nil
}

var levels = [][]string{{"|"}, {"^"}, {"&"}, {"<<", ">>"}, {"+", "-"}, {"*", "\\", "%"}}

func (p *parser) binary(lv int) (fn, error) {
	if lv == len(levels) {
		return p.unary()
	}
	l, err := p.binary(lv + 1)
	if err != nil {
		return nil, err
	}
	for {
		t := p.peek()
		if t.k != tOp {
			return l, nil
		}
		found := false
		for _, op := range levels[lv] {
			if t.s == op {
				found = true
			}
		}
		if !found {
			return l, nil
		}
		// « 50% of » : le % appartient au quantificateur.
		if t.s == "%" && p.toks[p.i+1].is("of") {
			return l, nil
		}
		p.next()
		r, err := p.binary(lv + 1)
		if err != nil {
			return nil, err
		}
		a, b, op := l, r, t.s
		l = func(c *scanCtx) int64 {
			x, y := a(c), b(c)
			switch op {
			case "|":
				return x | y
			case "^":
				return x ^ y
			case "&":
				return x & y
			case "<<":
				return x << uint64(y&63)
			case ">>":
				return x >> uint64(y&63)
			case "+":
				return x + y
			case "-":
				return x - y
			case "*":
				return x * y
			case "\\":
				if y == 0 {
					return 0
				}
				return x / y
			default:
				if y == 0 {
					return 0
				}
				return x % y
			}
		}
	}
}

func (p *parser) unary() (fn, error) {
	if p.accept("-") {
		x, err := p.unary()
		if err != nil {
			return nil, err
		}
		return func(c *scanCtx) int64 { return -x(c) }, nil
	}
	if p.accept("~") {
		x, err := p.unary()
		if err != nil {
			return nil, err
		}
		return func(c *scanCtx) int64 { return ^x(c) }, nil
	}
	return p.primary()
}

// set lit « them » ou « ($a, $b*) ».
func (p *parser) set() ([]*str, error) {
	if p.accept("them") {
		if len(p.rule.strs) == 0 {
			return nil, errors.New("« them » sans chaîne")
		}
		return p.rule.strs, nil
	}
	if err := p.expect("("); err != nil {
		return nil, err
	}
	var out []*str
	for {
		t := p.next()
		if t.k != tStrID {
			if t.k == tIdent {
				return nil, unsupported("ensemble de règles dans « of »")
			}
			return nil, fmt.Errorf("ligne %d : $chaîne attendue dans l'ensemble", t.line)
		}
		if strings.HasSuffix(t.s, "*") {
			pre := strings.TrimSuffix(t.s, "*")
			n := 0
			for _, s := range p.rule.strs {
				if strings.HasPrefix(s.id, pre) {
					out = append(out, s)
					n++
				}
			}
			if n == 0 {
				return nil, fmt.Errorf("$%s ne désigne aucune chaîne", t.s)
			}
		} else {
			s, ok := p.strs[t.s]
			if !ok {
				return nil, fmt.Errorf("chaîne $%s non définie", t.s)
			}
			out = append(out, s)
		}
		if p.accept(")") {
			return out, nil
		}
		if err := p.expect(","); err != nil {
			return nil, err
		}
	}
}

// of construit « N of ensemble » (need(len) donne le seuil).
func (p *parser) of(need func(c *scanCtx, n int) int64) (fn, error) {
	if !p.accept("of") {
		return nil, fmt.Errorf("ligne %d : « of » attendu", p.peek().line)
	}
	set, err := p.set()
	if err != nil {
		return nil, err
	}
	if p.peek().is("in") || p.peek().is("at") {
		return nil, unsupported("« of … in/at »")
	}
	return func(c *scanCtx) int64 {
		want := need(c, len(set))
		got := int64(0)
		for _, s := range set {
			if len(c.hits(s)) > 0 {
				got++
				if want > 0 && got >= want {
					return 1
				}
			}
		}
		if want == 0 {
			return b2i(got == 0) // none of
		}
		return b2i(got >= want)
	}, nil
}

func (p *parser) strRef(id string, line int) (*str, error) {
	if id == "" || strings.HasSuffix(id, "*") {
		return nil, unsupported("$ anonyme ou joker hors d'un ensemble (boucle for)")
	}
	s, ok := p.strs[id]
	if !ok {
		return nil, fmt.Errorf("ligne %d : chaîne $%s non définie", line, id)
	}
	return s, nil
}

func (p *parser) index() (fn, error) {
	if !p.accept("[") {
		return func(*scanCtx) int64 { return 1 }, nil
	}
	x, err := p.expr()
	if err != nil {
		return nil, err
	}
	return x, p.expect("]")
}

var intFuncs = map[string]struct {
	size   int
	signed bool
	be     bool
}{
	"uint8": {1, false, false}, "uint16": {2, false, false}, "uint32": {4, false, false},
	"int8": {1, true, false}, "int16": {2, true, false}, "int32": {4, true, false},
	"uint8be": {1, false, true}, "uint16be": {2, false, true}, "uint32be": {4, false, true},
	"int8be": {1, true, true}, "int16be": {2, true, true}, "int32be": {4, true, true},
}

func (p *parser) primary() (fn, error) {
	t := p.next()
	switch t.k {
	case tNum:
		v := t.n
		if p.peek().is("%") && p.toks[p.i+1].is("of") {
			p.next()
			return p.of(func(_ *scanCtx, n int) int64 { return (v*int64(n) + 99) / 100 })
		}
		if p.peek().is("of") {
			return p.of(func(*scanCtx, int) int64 { return v })
		}
		return func(*scanCtx) int64 { return v }, nil
	case tStrID:
		s, err := p.strRef(t.s, t.line)
		if err != nil {
			return nil, err
		}
		if p.accept("at") {
			at, err := p.binary(0)
			if err != nil {
				return nil, err
			}
			return func(c *scanCtx) int64 {
				o := at(c)
				for _, h := range c.hits(s) {
					if int64(h.off) == o {
						return 1
					}
				}
				return 0
			}, nil
		}
		if p.accept("in") {
			if err := p.expect("("); err != nil {
				return nil, err
			}
			lo, err := p.binary(0)
			if err != nil {
				return nil, err
			}
			if err := p.expect(".."); err != nil {
				return nil, err
			}
			hi, err := p.binary(0)
			if err != nil {
				return nil, err
			}
			if err := p.expect(")"); err != nil {
				return nil, err
			}
			return func(c *scanCtx) int64 {
				a, b := lo(c), hi(c)
				for _, h := range c.hits(s) {
					if int64(h.off) >= a && int64(h.off) <= b {
						return 1
					}
				}
				return 0
			}, nil
		}
		return func(c *scanCtx) int64 { return b2i(len(c.hits(s)) > 0) }, nil
	case tCount:
		s, err := p.strRef(t.s, t.line)
		if err != nil {
			return nil, err
		}
		if p.peek().is("in") {
			return nil, unsupported("« #a in »")
		}
		return func(c *scanCtx) int64 { return int64(len(c.hits(s))) }, nil
	case tOffset, tLength:
		s, err := p.strRef(t.s, t.line)
		if err != nil {
			return nil, err
		}
		ix, err := p.index()
		if err != nil {
			return nil, err
		}
		off := t.k == tOffset
		return func(c *scanCtx) int64 {
			h := c.hits(s)
			i := ix(c)
			if i < 1 || int(i) > len(h) {
				return -1 // indéfini
			}
			if off {
				return int64(h[i-1].off)
			}
			return int64(h[i-1].n)
		}, nil
	case tOp:
		if t.s == "(" {
			x, err := p.expr()
			if err != nil {
				return nil, err
			}
			return x, p.expect(")")
		}
	case tIdent:
		switch t.s {
		case "true":
			return func(*scanCtx) int64 { return 1 }, nil
		case "false":
			return func(*scanCtx) int64 { return 0 }, nil
		case "filesize":
			return func(c *scanCtx) int64 { return int64(len(c.data)) }, nil
		case "any":
			return p.of(func(*scanCtx, int) int64 { return 1 })
		case "all":
			return p.of(func(_ *scanCtx, n int) int64 { return int64(n) })
		case "none":
			return p.of(func(*scanCtx, int) int64 { return 0 })
		case "for":
			return nil, unsupported("boucle « for »")
		case "entrypoint":
			return nil, unsupported("entrypoint")
		}
		if f, ok := intFuncs[t.s]; ok {
			if err := p.expect("("); err != nil {
				return nil, err
			}
			x, err := p.expr()
			if err != nil {
				return nil, err
			}
			if err := p.expect(")"); err != nil {
				return nil, err
			}
			return func(c *scanCtx) int64 { return readInt(c.data, x(c), f.size, f.signed, f.be) }, nil
		}
		if p.peek().is(".") {
			return nil, unsupported("module " + t.s)
		}
		if r, ok := p.rules[t.s]; ok {
			if r.Skipped != "" {
				return nil, unsupported("dépend de la règle ignorée " + t.s)
			}
			return func(c *scanCtx) int64 { return b2i(c.results[r.idx]) }, nil
		}
		for _, m := range p.imports {
			if m == t.s {
				return nil, unsupported("module " + t.s)
			}
		}
		return nil, fmt.Errorf("ligne %d : identifiant inconnu %q", t.line, t.s)
	case tStr:
		return nil, unsupported("chaîne littérale dans la condition")
	}
	return nil, fmt.Errorf("ligne %d : %q inattendu", t.line, t.s)
}

func readInt(d []byte, off int64, size int, signed, be bool) int64 {
	if off < 0 || off+int64(size) > int64(len(d)) {
		return -1 << 62 // indéfini : aucune comparaison ordinaire ne réussit
	}
	b := d[off : off+int64(size)]
	var u uint64
	switch size {
	case 1:
		u = uint64(b[0])
	case 2:
		if be {
			u = uint64(binary.BigEndian.Uint16(b))
		} else {
			u = uint64(binary.LittleEndian.Uint16(b))
		}
	default:
		if be {
			u = uint64(binary.BigEndian.Uint32(b))
		} else {
			u = uint64(binary.LittleEndian.Uint32(b))
		}
	}
	if signed {
		switch size {
		case 1:
			return int64(int8(u))
		case 2:
			return int64(int16(u))
		default:
			return int64(int32(u))
		}
	}
	return int64(u)
}

// Évaluation.

type scanCtx struct {
	data    []byte
	lower   []byte
	cache   map[*str][]hit
	results []bool
}

func (c *scanCtx) lowered() []byte {
	if c.lower == nil {
		c.lower = lowerASCII(c.data)
	}
	return c.lower
}

func (c *scanCtx) hits(s *str) []hit {
	if h, ok := c.cache[s]; ok {
		return h
	}
	h := s.search(c)
	c.cache[s] = h
	return h
}

// Match est une règle satisfaite.
type Match struct {
	Rule    string            `json:"rule"`
	Tags    []string          `json:"tags,omitempty"`
	Meta    map[string]string `json:"meta,omitempty"`
	Strings []StringMatch     `json:"strings,omitempty"`
}

// StringMatch est une chaîne trouvée (première occurrence et nombre).
type StringMatch struct {
	ID     string `json:"id"`
	Offset int    `json:"offset"`
	Count  int    `json:"count"`
	Data   string `json:"data"` // extrait imprimable
}

// Scan évalue les règles sur des données.
func (rs *Rules) Scan(data []byte) []Match {
	c := &scanCtx{data: data, cache: map[*str][]hit{}, results: make([]bool, len(rs.Rules))}
	for i, r := range rs.Rules {
		if r.Skipped == "" {
			c.results[i] = r.cond(c) != 0
		}
	}
	for i, r := range rs.Rules {
		if r.Global && r.Skipped == "" && !c.results[i] {
			return nil
		}
	}
	var out []Match
	for i, r := range rs.Rules {
		if !c.results[i] || r.Private {
			continue
		}
		m := Match{Rule: r.Name, Tags: r.Tags, Meta: r.Meta}
		for _, s := range r.strs {
			h, ok := c.cache[s]
			if !ok || len(h) == 0 || s.private {
				continue
			}
			end := min(h[0].off+h[0].n, h[0].off+32)
			m.Strings = append(m.Strings, StringMatch{ID: "$" + s.id, Offset: h[0].off, Count: len(h), Data: printable(data[h[0].off:end])})
		}
		out = append(out, m)
	}
	return out
}

func printable(b []byte) string {
	b = bytes.Clone(b)
	for i, c := range b {
		if c < 0x20 || c > 0x7e {
			b[i] = '.'
		}
	}
	return string(b)
}
