// Package yara est un sous-ensemble du langage de règles YARA, en Go pur
// (libyara exigerait CGO). Pris en charge : chaînes texte (nocase, wide,
// ascii, fullword, private), hexadécimales (jokers, demi-octets, sauts,
// alternatives), expressions régulières (moteur RE2 de Go) ; conditions
// booléennes, arithmétiques et de comparaison, any/all/none/N/N% of,
// #a, @a[i], !a[i], $a at, $a in, filesize, uintXX/intXX(be), références
// à d'autres règles, règles private et global. Les règles qui utilisent un
// module (pe, math…), « for … : », xor ou base64 sont ignorées et listées
// avec la raison.
package yara

import (
	"fmt"
	"strconv"
	"strings"
)

type kind int

const (
	tEOF kind = iota
	tIdent
	tStrID  // $a, $a*, $
	tCount  // #a
	tOffset // @a
	tLength // !a
	tNum
	tStr
	tHex
	tRegex
	tOp
)

type token struct {
	k     kind
	s     string // texte (identifiant, chaîne décodée, motif)
	n     int64
	flags string // drapeaux d'une expression régulière
	line  int
}

func (t token) is(op string) bool { return (t.k == tOp || t.k == tIdent) && t.s == op }

func isIdent(c byte, first bool) bool {
	return c == '_' || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (!first && c >= '0' && c <= '9')
}

var ops = []string{"..", "==", "!=", "<=", ">=", "<<", ">>", "{", "}", "(", ")", "[", "]", ":", "=", ",", "<", ">", "+", "-", "*", "\\", "%", "&", "|", "^", "~", "."}

func lex(src string) ([]token, error) {
	var out []token
	line := 1
	i := 0
	n := len(src)
	errf := func(f string, a ...any) error { return fmt.Errorf("ligne %d : %s", line, fmt.Sprintf(f, a...)) }
	for i < n {
		c := src[i]
		switch {
		case c == '\n':
			line++
			i++
			continue
		case c == ' ' || c == '\t' || c == '\r':
			i++
			continue
		case strings.HasPrefix(src[i:], "//"):
			for i < n && src[i] != '\n' {
				i++
			}
			continue
		case strings.HasPrefix(src[i:], "/*"):
			e := strings.Index(src[i+2:], "*/")
			if e < 0 {
				return nil, errf("commentaire non fermé")
			}
			line += strings.Count(src[i:i+2+e], "\n")
			i += e + 4
			continue
		}
		start := line
		prevEq := len(out) > 0 && out[len(out)-1].is("=")
		switch {
		case c == '{' && prevEq:
			e := strings.IndexByte(src[i:], '}')
			if e < 0 {
				return nil, errf("chaîne hexadécimale non fermée")
			}
			body := src[i+1 : i+e]
			line += strings.Count(body, "\n")
			out = append(out, token{k: tHex, s: body, line: start})
			i += e + 1
		case c == '"':
			s, l, err := unquote(src[i:])
			if err != nil {
				return nil, errf("%v", err)
			}
			out = append(out, token{k: tStr, s: s, line: start})
			i += l
		case c == '/':
			j := i + 1
			var b strings.Builder
			for ; j < n && src[j] != '/'; j++ {
				if src[j] == '\\' && j+1 < n {
					if src[j+1] == '/' {
						b.WriteByte('/')
					} else {
						b.WriteByte('\\')
						b.WriteByte(src[j+1])
					}
					j++
					continue
				}
				if src[j] == '\n' {
					return nil, errf("expression régulière non fermée")
				}
				b.WriteByte(src[j])
			}
			if j >= n {
				return nil, errf("expression régulière non fermée")
			}
			j++
			f := j
			for j < n && (src[j] == 'i' || src[j] == 's') {
				j++
			}
			out = append(out, token{k: tRegex, s: b.String(), flags: src[f:j], line: start})
			i = j
		case c == '$' || c == '#' || c == '@' || (c == '!' && i+1 < n && isIdent(src[i+1], true)):
			j := i + 1
			for j < n && isIdent(src[j], false) {
				j++
			}
			if c == '$' && j < n && src[j] == '*' {
				j++
			}
			k := map[byte]kind{'$': tStrID, '#': tCount, '@': tOffset, '!': tLength}[c]
			out = append(out, token{k: k, s: src[i+1 : j], line: start})
			i = j
		case c >= '0' && c <= '9':
			j := i
			for j < n && (isIdent(src[j], false)) {
				j++
			}
			lit := src[i:j]
			mult := int64(1)
			switch {
			case strings.HasSuffix(lit, "KB"):
				mult, lit = 1024, lit[:len(lit)-2]
			case strings.HasSuffix(lit, "MB"):
				mult, lit = 1024*1024, lit[:len(lit)-2]
			}
			v, err := strconv.ParseInt(lit, 0, 64)
			if err != nil {
				return nil, errf("nombre invalide %q", src[i:j])
			}
			out = append(out, token{k: tNum, n: v * mult, s: src[i:j], line: start})
			i = j
		case isIdent(c, true):
			j := i
			for j < n && isIdent(src[j], false) {
				j++
			}
			out = append(out, token{k: tIdent, s: src[i:j], line: start})
			i = j
		default:
			found := false
			for _, op := range ops {
				if strings.HasPrefix(src[i:], op) {
					out = append(out, token{k: tOp, s: op, line: start})
					i += len(op)
					found = true
					break
				}
			}
			if !found {
				return nil, errf("caractère inattendu %q", c)
			}
		}
	}
	return append(out, token{k: tEOF, line: line}), nil
}

// unquote décode une chaîne YARA ("…" avec \n \t \r \\ \" \xNN).
func unquote(s string) (string, int, error) {
	var b strings.Builder
	for i := 1; i < len(s); i++ {
		c := s[i]
		switch c {
		case '"':
			return b.String(), i + 1, nil
		case '\n':
			return "", 0, fmt.Errorf("chaîne non fermée")
		case '\\':
			if i+1 >= len(s) {
				return "", 0, fmt.Errorf("échappement incomplet")
			}
			i++
			switch s[i] {
			case 'n':
				b.WriteByte('\n')
			case 't':
				b.WriteByte('\t')
			case 'r':
				b.WriteByte('\r')
			case '\\', '"':
				b.WriteByte(s[i])
			case 'x':
				if i+2 >= len(s) {
					return "", 0, fmt.Errorf("\\x incomplet")
				}
				v, err := strconv.ParseUint(s[i+1:i+3], 16, 8)
				if err != nil {
					return "", 0, fmt.Errorf("\\x invalide")
				}
				b.WriteByte(byte(v))
				i += 2
			default:
				return "", 0, fmt.Errorf("échappement inconnu \\%c", s[i])
			}
		default:
			b.WriteByte(c)
		}
	}
	return "", 0, fmt.Errorf("chaîne non fermée")
}
