// Package ioc lit les listes d'indicateurs : empreintes MD5, SHA-1,
// SHA-256 (type déduit de la longueur) et noms de fichiers ; un par ligne,
// commentaires « # », libellé facultatif après une tabulation ou « ; ».
package ioc

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"strings"
)

// Set est un ensemble d'indicateurs (clé → libellé).
type Set struct {
	MD5, SHA1, SHA256 map[string]string
	Names             map[string]string // nom de fichier en minuscules
	Ignored           []string          // lignes non comprises
}

// New crée un ensemble vide.
func New() *Set {
	return &Set{MD5: map[string]string{}, SHA1: map[string]string{}, SHA256: map[string]string{}, Names: map[string]string{}}
}

// Len compte les indicateurs.
func (s *Set) Len() int { return len(s.MD5) + len(s.SHA1) + len(s.SHA256) + len(s.Names) }

// Hashes indique la présence d'empreintes (le hachage est alors nécessaire).
func (s *Set) Hashes() bool { return len(s.MD5)+len(s.SHA1)+len(s.SHA256) > 0 }

func isHex(s string) bool {
	for _, c := range s {
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

// Read ajoute les indicateurs d'un flux ; src sert de libellé par défaut.
func (s *Set) Read(r io.Reader, src string) error {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	n := 0
	for sc.Scan() {
		n++
		line := strings.TrimSpace(strings.TrimPrefix(sc.Text(), "\xEF\xBB\xBF"))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		val, label, ok := strings.Cut(line, "\t")
		if !ok {
			val, label, _ = strings.Cut(line, ";")
		}
		val, label = strings.TrimSpace(val), strings.TrimSpace(label)
		if label == "" {
			label = fmt.Sprintf("%s:%d", src, n)
		}
		low := strings.ToLower(val)
		switch {
		case strings.HasPrefix(low, "nom:") || strings.HasPrefix(low, "name:"):
			_, nm, _ := strings.Cut(val, ":")
			s.Names[strings.ToLower(strings.TrimSpace(nm))] = label
		case isHex(low) && len(low) == 32:
			s.MD5[low] = label
		case isHex(low) && len(low) == 40:
			s.SHA1[low] = label
		case isHex(low) && len(low) == 64:
			s.SHA256[low] = label
		case !strings.ContainsAny(val, `\/:*?"<>| `) && strings.Contains(val, "."):
			s.Names[low] = label
		default:
			if len(s.Ignored) < 100 {
				s.Ignored = append(s.Ignored, fmt.Sprintf("%s:%d : %s", src, n, val))
			}
		}
	}
	return sc.Err()
}

// Load ajoute un fichier d'indicateurs.
func (s *Set) Load(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	return s.Read(f, path)
}

// Hit est une correspondance d'empreinte ou de nom.
type Hit struct {
	Kind  string `json:"kind"` // md5 | sha1 | sha256 | nom
	Value string `json:"value"`
	Label string `json:"label"`
}

// Match compare un fichier à l'ensemble.
func (s *Set) Match(name, md5, sha1, sha256 string) []Hit {
	var out []Hit
	if l, ok := s.Names[strings.ToLower(name)]; ok {
		out = append(out, Hit{"nom", name, l})
	}
	for _, c := range []struct {
		k, v string
		m    map[string]string
	}{{"md5", md5, s.MD5}, {"sha1", sha1, s.SHA1}, {"sha256", sha256, s.SHA256}} {
		if l, ok := c.m[c.v]; ok && c.v != "" {
			out = append(out, Hit{c.k, c.v, l})
		}
	}
	return out
}
