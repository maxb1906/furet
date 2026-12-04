package yara

import (
	"bytes"
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

var highByte = regexp.MustCompile(`\\x[89a-fA-F][0-9a-fA-F]`)

// maxMatches limite les correspondances conservées par chaîne.
const maxMatches = 1000

type hit struct{ off, n int }

// str est une chaîne compilée d'une règle.
type str struct {
	id       string
	private  bool
	search   func(c *scanCtx) []hit
	nocase   bool
	fullword bool
}

func lowerASCII(b []byte) []byte {
	out := make([]byte, len(b))
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			c += 32
		}
		out[i] = c
	}
	return out
}

func alnum(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

func wideOf(s []byte) []byte {
	out := make([]byte, 0, 2*len(s))
	for _, c := range s {
		out = append(out, c, 0)
	}
	return out
}

// textStr compile une chaîne texte.
func textStr(id, s string, mods map[string]bool) (*str, error) {
	ascii := mods["ascii"] || !mods["wide"]
	var pats [][]byte
	if ascii {
		pats = append(pats, []byte(s))
	}
	if mods["wide"] {
		pats = append(pats, wideOf([]byte(s)))
	}
	if len(s) == 0 {
		return nil, fmt.Errorf("$%s : chaîne vide", id)
	}
	st := &str{id: id, private: mods["private"], nocase: mods["nocase"], fullword: mods["fullword"]}
	for i, p := range pats {
		if st.nocase {
			pats[i] = lowerASCII(p)
		}
	}
	st.search = func(c *scanCtx) []hit {
		data := c.data
		if st.nocase {
			data = c.lowered()
		}
		var hits []hit
		for pi, p := range pats {
			wide := mods["wide"] && (!ascii || pi == 1)
			for off := 0; len(hits) < maxMatches; {
				j := bytes.Index(data[off:], p)
				if j < 0 {
					break
				}
				at := off + j
				off = at + 1
				if st.fullword && !boundary(c.data, at, len(p), wide) {
					continue
				}
				hits = append(hits, hit{at, len(p)})
			}
		}
		return hits
	}
	return st, nil
}

func boundary(d []byte, at, n int, wide bool) bool {
	if wide {
		if at >= 2 && alnum(d[at-2]) && d[at-1] == 0 {
			return false
		}
		if at+n+1 < len(d) && alnum(d[at+n]) && d[at+n+1] == 0 {
			return false
		}
		return true
	}
	if at > 0 && alnum(d[at-1]) {
		return false
	}
	return at+n >= len(d) || !alnum(d[at+n])
}

// regexStr compile une expression régulière (RE2 : pas de références
// arrière ni d'assertions avant/arrière ; octets \x80-\xFF non pris en
// charge car RE2 travaille en UTF-8).
func regexStr(id, pat, flags string, mods map[string]bool) (*str, error) {
	if mods["wide"] {
		return nil, unsupported("expression régulière « wide »")
	}
	if highByte.MatchString(pat) {
		return nil, unsupported("expression régulière avec octet ≥ 0x80")
	}
	pre := ""
	if strings.Contains(flags, "i") || mods["nocase"] {
		pre += "i"
	}
	if strings.Contains(flags, "s") {
		pre += "s"
	}
	if pre != "" {
		pat = "(?" + pre + ")" + pat
	}
	re, err := regexp.Compile(pat)
	if err != nil {
		return nil, unsupported("expression régulière non RE2 : " + err.Error())
	}
	st := &str{id: id, private: mods["private"], fullword: mods["fullword"]}
	st.search = func(c *scanCtx) []hit {
		var hits []hit
		for _, m := range re.FindAllIndex(c.data, maxMatches) {
			if st.fullword && !boundary(c.data, m[0], m[1]-m[0], false) {
				continue
			}
			hits = append(hits, hit{m[0], m[1] - m[0]})
		}
		return hits
	}
	return st, nil
}

// Motifs hexadécimaux.

type hexNode struct {
	jump     bool
	min, max int // saut ; max < 0 : illimité
	val      byte
	mask     byte
	alts     [][]hexNode
}

func parseHex(s string) ([]hexNode, error) {
	s = strings.NewReplacer(" ", "", "\t", "", "\n", "", "\r", "").Replace(s)
	nodes, rest, err := hexSeq(s)
	if err != nil {
		return nil, err
	}
	if rest != "" {
		return nil, fmt.Errorf("hexadécimal : %q inattendu", rest)
	}
	if len(nodes) == 0 || nodes[0].jump || nodes[len(nodes)-1].jump {
		return nil, fmt.Errorf("hexadécimal : saut en début ou fin")
	}
	return nodes, nil
}

func hexNib(c byte) (v, m byte, ok bool) {
	switch {
	case c == '?':
		return 0, 0, true
	case c >= '0' && c <= '9':
		return c - '0', 0xF, true
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, 0xF, true
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10, 0xF, true
	}
	return 0, 0, false
}

func hexSeq(s string) ([]hexNode, string, error) {
	var out []hexNode
	for len(s) > 0 {
		switch s[0] {
		case '|', ')':
			return out, s, nil
		case '~':
			return nil, "", unsupported("négation hexadécimale ~")
		case '[':
			e := strings.IndexByte(s, ']')
			if e < 0 {
				return nil, "", fmt.Errorf("hexadécimal : saut non fermé")
			}
			r := s[1:e]
			n := hexNode{jump: true}
			lo, hi, rng := strings.Cut(r, "-")
			var err error
			if lo != "" {
				if n.min, err = strconv.Atoi(lo); err != nil {
					return nil, "", fmt.Errorf("saut %q", r)
				}
			}
			switch {
			case !rng:
				n.max = n.min
			case hi == "":
				n.max = -1
			default:
				if n.max, err = strconv.Atoi(hi); err != nil || n.max < n.min {
					return nil, "", fmt.Errorf("saut %q", r)
				}
			}
			out = append(out, n)
			s = s[e+1:]
		case '(':
			s = s[1:]
			n := hexNode{}
			for {
				alt, rest, err := hexSeq(s)
				if err != nil {
					return nil, "", err
				}
				n.alts = append(n.alts, alt)
				if rest == "" {
					return nil, "", fmt.Errorf("hexadécimal : alternative non fermée")
				}
				s = rest[1:]
				if rest[0] == ')' {
					break
				}
			}
			out = append(out, n)
		default:
			if len(s) < 2 {
				return nil, "", fmt.Errorf("hexadécimal : octet incomplet")
			}
			hv, hm, ok1 := hexNib(s[0])
			lv, lm, ok2 := hexNib(s[1])
			if !ok1 || !ok2 {
				return nil, "", fmt.Errorf("hexadécimal : %q invalide", s[:2])
			}
			out = append(out, hexNode{val: hv<<4 | lv, mask: hm<<4 | lm})
			s = s[2:]
		}
	}
	return out, "", nil
}

// matchHex renvoie la fin de la plus courte correspondance commençant à pos.
func matchHex(nodes []hexNode, d []byte, pos int) (int, bool) {
	if len(nodes) == 0 {
		return pos, true
	}
	n := nodes[0]
	switch {
	case n.jump:
		hi := n.max
		if hi < 0 || pos+hi > len(d) {
			hi = len(d) - pos
		}
		for k := n.min; k <= hi; k++ {
			if e, ok := matchHex(nodes[1:], d, pos+k); ok {
				return e, true
			}
		}
		return 0, false
	case n.alts != nil:
		for _, a := range n.alts {
			if e, ok := matchHex(a, d, pos); ok {
				if e2, ok := matchHex(nodes[1:], d, e); ok {
					return e2, true
				}
			}
		}
		return 0, false
	default:
		if pos >= len(d) || d[pos]&n.mask != n.val&n.mask {
			return 0, false
		}
		return matchHex(nodes[1:], d, pos+1)
	}
}

func hexStr(id, body string, mods map[string]bool) (*str, error) {
	for m := range mods {
		if m != "private" {
			return nil, unsupported("modificateur " + m + " sur une chaîne hexadécimale")
		}
	}
	nodes, err := parseHex(body)
	if err != nil {
		return nil, err
	}
	first := nodes[0]
	st := &str{id: id, private: mods["private"]}
	st.search = func(c *scanCtx) []hit {
		var hits []hit
		d := c.data
		for pos := 0; pos < len(d) && len(hits) < maxMatches; pos++ {
			if !first.jump && first.alts == nil && first.mask == 0xFF {
				j := bytes.IndexByte(d[pos:], first.val)
				if j < 0 {
					break
				}
				pos += j
			}
			if e, ok := matchHex(nodes, d, pos); ok {
				hits = append(hits, hit{pos, e - pos})
			}
		}
		return hits
	}
	return st, nil
}
