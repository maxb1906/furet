package yara

import (
	"strings"
	"testing"
)

const rules = `
import "pe"
/* règles de test */
rule Texte : malware test {
    meta:
        author = "furet"
        score = 80
        negatif = -1
    strings:
        $a = "Invoke-Mimikatz" nocase
        $b = "evil" wide ascii
        $c = "cmd" fullword
    condition:
        $a or ($b and #c >= 2)
}
rule MZ {
    strings:
        $mz = { 4D 5A }
        $x = { 4D 5A ?? 00 [1-3] ( 50 45 | 4E 45 ) }
    condition:
        $mz at 0 and $x and uint16(0) == 0x5A4D and filesize < 1MB
}
rule Regex {
    strings:
        $r = /https?:\/\/[a-z]+\.example\/x[0-9]{2}/ nocase
        $s = /secret/
    condition:
        any of them and @r[1] > 0 and !r[1] == 23
}
rule Quantif {
    strings:
        $p1 = "alpha"
        $p2 = "beta"
        $p3 = "gamma"
        $q = "zzz"
    condition:
        2 of ($p*) and none of ($q) and 50% of them
}
private rule Base { condition: filesize > 10 }
rule Ref { condition: Base and MZ }
global rule G { condition: true }
rule Module { condition: pe.number_of_sections > 2 }
rule Boucle { strings: $a = "x" condition: for any i in (1..#a) : (@a[i] > 0) }
rule Xor { strings: $a = "x" xor condition: $a }
rule Syntaxe { condition: $nope }
rule Plage { strings: $a = "beta" condition: $a in (0..20) and int8(0) == 77 and uint32be(0) == 0x4D5A9000 }
`

func TestParse(t *testing.T) {
	rs, err := Parse(rules)
	if err != nil {
		t.Fatal(err)
	}
	skipped := map[string]string{}
	for _, r := range rs.Rules {
		if r.Skipped != "" {
			skipped[r.Name] = r.Skipped
		}
	}
	for _, n := range []string{"Module", "Boucle", "Xor", "Syntaxe"} {
		if skipped[n] == "" {
			t.Errorf("%s aurait dû être ignorée", n)
		}
	}
	if len(skipped) != 4 {
		t.Errorf("ignorées : %v", skipped)
	}
	if rs.Rules[0].Meta["score"] != "80" || rs.Rules[0].Meta["negatif"] != "-1" || rs.Rules[0].Tags[1] != "test" {
		t.Errorf("méta %+v", rs.Rules[0])
	}
	if !IsUnsupported(errUnsupported{"x"}) {
		t.Fatal()
	}
}

func names(ms []Match) string {
	var s []string
	for _, m := range ms {
		s = append(s, m.Rule)
	}
	return strings.Join(s, ",")
}

func TestScan(t *testing.T) {
	rs, _ := Parse(rules)
	pe := append([]byte("MZ\x90\x00\x00\x00PE\x00\x00"), []byte(" alpha beta https://www.EXAMPLE/x42 ")...)
	if got := names(rs.Scan(pe)); got != "MZ,Regex,Quantif,Ref,G,Plage" {
		t.Fatalf("PE : %s", got)
	}
	txt := []byte("powershell INVOKE-MIMIKATZ; e\x00v\x00i\x00l\x00 cmd /c cmd.exe xcmd")
	ms := rs.Scan(txt)
	if got := names(ms); got != "Texte,G" {
		t.Fatalf("texte : %s", got)
	}
	if ms[0].Strings[0].ID != "$a" || ms[0].Strings[0].Offset != 11 {
		t.Fatalf("%+v", ms[0].Strings)
	}
	// fullword : « xcmd » ne compte pas → #c == 2 (« cmd » et « cmd.exe »)
	if got := names(rs.Scan([]byte("e\x00v\x00i\x00l\x00 cmd xcmd"))); got != "G" {
		t.Fatalf("fullword : %s", got)
	}
	// Global faux → aucune correspondance.
	rs2, _ := Parse(`global rule G { condition: filesize > 100 } rule T { condition: true }`)
	if len(rs2.Scan([]byte("court"))) != 0 {
		t.Fatal("global")
	}
}

func TestHex(t *testing.T) {
	cases := map[string][]string{ // motif → [correspond, ne correspond pas]
		"4D 5A":                {"xxMZ", "MX"},
		"4? 5A":                {"AZ", "QZ"},
		"41 [2] 42":            {"A..B", "A.B"},
		"41 [1-] 42":           {"A.....B", "AB"},
		"41 ( 42 | 43 44 ) 45": {"ACDE", "ACE"},
		"41 ?? ?3 44":          {"Ax3D", "AxxD"},
	}
	for pat, c := range cases {
		s, err := hexStr("h", pat, nil)
		if err != nil {
			t.Fatalf("%s : %v", pat, err)
		}
		for i, d := range c {
			ctx := &scanCtx{data: []byte(d), cache: map[*str][]hit{}}
			if got := len(ctx.hits(s)) > 0; got != (i == 0) {
				t.Errorf("%s sur %q : %v", pat, d, got)
			}
		}
	}
	for _, bad := range []string{"[2] 41", "4", "41 (42", "41 [3-1] 42", "GG"} {
		if _, err := hexStr("h", bad, nil); err == nil {
			t.Errorf("%q accepté", bad)
		}
	}
}

func TestLexErrors(t *testing.T) {
	for _, bad := range []string{`rule a { condition: "x }`, `rule a { /* `, `rule a { condition: true`, `include "x.yar"`, `rule { condition: true }`} {
		if _, err := Parse(bad); err == nil {
			t.Errorf("%q accepté", bad)
		}
	}
}

func TestMerge(t *testing.T) {
	a, _ := Parse(`rule A { condition: filesize > 3 }`)
	b, _ := Parse(`rule B { condition: true } rule C { condition: B and filesize < 3 }`)
	a.Merge(b)
	if got := names(a.Scan([]byte("ab"))); got != "B,C" {
		t.Fatal(got)
	}
}
