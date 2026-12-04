package ioc

import (
	"strings"
	"testing"
)

func TestRead(t *testing.T) {
	s := New()
	in := "# liste CERT\n" +
		"44D88612FEA8A8F36DE82E1278ABB02F\tEICAR\n" +
		"3395856ce81f2b7382dee72602f798b642f14140\n" +
		"275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f;EICAR256\n" +
		"mimikatz.exe\n" +
		"nom: Rapport Final.docm\n" +
		"n'importe quoi\n"
	if err := s.Read(strings.NewReader(in), "cert.txt"); err != nil {
		t.Fatal(err)
	}
	if len(s.MD5) != 1 || len(s.SHA1) != 1 || len(s.SHA256) != 1 || len(s.Names) != 2 || len(s.Ignored) != 1 || s.Len() != 5 {
		t.Fatalf("%+v", s)
	}
	h := s.Match("MIMIKATZ.EXE", "44d88612fea8a8f36de82e1278abb02f", "", "")
	if len(h) != 2 || h[1].Label != "EICAR" || h[0].Kind != "nom" {
		t.Fatalf("%+v", h)
	}
	if s.Match("rapport final.docm", "", "", "")[0].Label != "cert.txt:6" {
		t.Fatal("libellé par défaut")
	}
}
