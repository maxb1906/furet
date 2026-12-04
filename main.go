// Furet — recherche d'indicateurs de compromission en lecture seule :
// empreintes MD5/SHA-1/SHA-256, noms de fichiers et règles YARA (sous-
// ensemble en Go pur) sur les dossiers à risque et les exécutables des
// processus en cours. Aucune quarantaine, aucune suppression, aucun réseau.
package main

import (
	"context"
	"embed"
	"encoding/csv"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/maxb1906/furet/internal/ioc"
	"github.com/maxb1906/furet/internal/proc"
	"github.com/maxb1906/furet/internal/scan"
	"github.com/maxb1906/furet/internal/yara"
	"github.com/maxb1906/socle/v2/cli"
	i18n "github.com/maxb1906/socle/v2/i18n/named"
	"github.com/maxb1906/socle/v2/suite"
)

var version = "dev"

//go:embed locales/*.json
var locales embed.FS

func t3(fr, nl, en string) suite.Text { return suite.T3(fr, nl, en) }

func list(s string) []string {
	var out []string
	for _, x := range strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ';' || r == '\n' }) {
		if x = strings.TrimSpace(x); x != "" {
			out = append(out, x)
		}
	}
	return out
}

func newTool() *cli.Tool {
	t := &cli.Tool{
		Name: "furet", Title: t3("Furet", "Furet", "Furet"), Version: version, Schema: "furet/1",
		Bundle: cli.NewBundle(i18n.Sub(locales, "locales")),
		Suite: &cli.SuiteSpec{Domain: "ioc", Scope: suite.ScopeMachine, Profiles: []cli.SuiteProfile{{
			Profile: suite.Profile{ID: "recherche", Label: t3("Recherche d'IOC (empreintes, YARA)", "IOC-zoektocht (hashes, YARA)", "IOC search (hashes, YARA)"),
				Admin: suite.AdminRecommended, Remote: true, DurationS: 900,
				Params:    map[string]any{"ioc": []string{}, "regles": []string{}, "chemins": []string{}, "processus": true, "taille_max_mo": 64, "delai_min": 60},
				Footprint: t3("Lecture seule ; charge disque en priorité basse ; aucun fichier modifié.", "Alleen lezen; schijfbelasting met lage prioriteit.", "Read-only; low-priority disk load; no file modified.")},
			Command: "scan",
			Args: func(r *suite.Request) []string {
				a := []string{"--ioc", strings.Join(r.ParamList("ioc"), ","), "--rules", strings.Join(r.ParamList("regles"), ","),
					"--path", strings.Join(r.ParamList("chemins"), ","), "--max-size", r.Param("taille_max_mo", "64"), "--timeout", r.Param("delai_min", "60")}
				if r.ParamBool("processus", true) {
					a = append(a, "--processes")
				}
				return a
			},
		}}},
	}
	t.Commands = []*cli.Command{
		{Name: "scan", Output: true, Risk: cli.RiskNone, Admin: suite.AdminRecommended, Run: runScan,
			Desc: t3("Recherche les IOC et règles YARA (lecture seule)", "Zoekt IOC's en YARA-regels (alleen-lezen)", "Searches for IOCs and YARA rules (read-only)"),
			Flags: []cli.FlagSpec{
				{Name: "ioc", Kind: "string", Desc: t3("fichiers d'IOC (séparés par des virgules)", "IOC-bestanden (komma's)", "IOC files (comma-separated)")},
				{Name: "rules", Kind: "string", Desc: t3("fichiers de règles .yar (virgules)", ".yar-bestanden (komma's)", ".yar files (comma-separated)")},
				{Name: "path", Kind: "string", Desc: t3("dossiers ou fichiers (défaut : dossiers à risque)", "mappen of bestanden (standaard: risicomappen)", "folders or files (default: risky folders)")},
				{Name: "processes", Kind: "bool", Desc: t3("ajouter les exécutables des processus en cours", "uitvoerbare bestanden van lopende processen toevoegen", "add running processes' executables")},
				{Name: "max-size", Kind: "int", Desc: t3("taille maximale pour YARA, en Mo (défaut 64)", "maximale grootte voor YARA, in MB (standaard 64)", "max size for YARA, in MB (default 64)")},
				{Name: "depth", Kind: "int", Desc: t3("profondeur maximale (0 : illimitée)", "maximale diepte (0: onbeperkt)", "max depth (0: unlimited)")},
				{Name: "timeout", Kind: "int", Desc: t3("délai maximal en minutes (défaut 60)", "maximale duur in minuten (standaard 60)", "time limit in minutes (default 60)")},
			}},
		{Name: "check-rules", Args: "<fichier.yar>…", Output: true, Risk: cli.RiskNone, Admin: suite.AdminNo, Run: runCheck,
			Desc: t3("Vérifie des règles YARA : prises en charge ou ignorées (raison)", "Controleert YARA-regels: ondersteund of genegeerd (reden)", "Checks YARA rules: supported or skipped (reason)")},
		{Name: "hash", Args: "<fichier>…", Risk: cli.RiskNone, Admin: suite.AdminNo, Run: runHash,
			Desc: t3("Empreintes MD5, SHA-1, SHA-256", "MD5-, SHA-1-, SHA-256-hashes", "MD5, SHA-1, SHA-256 hashes")},
	}
	return t
}

// defaultRoots : dossiers où se logent habituellement les charges.
func defaultRoots() []string {
	if runtime.GOOS != "windows" {
		return []string{"/tmp", "/var/tmp", "/dev/shm", "/home", "/root", "/etc/cron.d", "/etc/systemd/system"}
	}
	sys := os.Getenv("SystemDrive")
	if sys == "" {
		sys = "C:"
	}
	return []string{sys + `\Users`, sys + `\ProgramData`, os.Getenv("SystemRoot") + `\Temp`, os.Getenv("SystemRoot") + `\System32\Tasks`}
}

func loadRules(files []string) (*yara.Rules, []suite.Gap, error) {
	all := &yara.Rules{}
	var gaps []suite.Gap
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			return nil, nil, err
		}
		rs, err := yara.Parse(string(b))
		if err != nil {
			return nil, nil, fmt.Errorf("%s : %w", f, err)
		}
		for _, r := range rs.Rules {
			if r.Skipped != "" {
				gaps = append(gaps, suite.Gap{Reason: suite.GapSkipped, Impact: t3("Règle "+r.Name+" ignorée : "+r.Skipped, "Regel "+r.Name+" genegeerd: "+r.Skipped, "Rule "+r.Name+" skipped: "+r.Skipped)})
			}
		}
		all.Merge(rs) // références entre règles : résolues par fichier
	}
	return all, gaps, nil
}

func runScan(c *cli.Context) (*cli.Outcome, error) {
	set := ioc.New()
	for _, f := range list(c.Opts.String("ioc")) {
		if err := set.Load(f); err != nil {
			return nil, err
		}
	}
	ruleFiles := list(c.Opts.String("rules"))
	oc := &cli.Outcome{Profile: "recherche"}
	var rules *yara.Rules
	if len(ruleFiles) > 0 {
		rs, gaps, err := loadRules(ruleFiles)
		if err != nil {
			return nil, err
		}
		rules, oc.Gaps = rs, gaps
	}
	nRules := 0
	if rules != nil {
		nRules = rules.Supported()
	}
	if set.Len() == 0 && nRules == 0 {
		oc.Status = suite.StatusWarn
		oc.Gaps = append(oc.Gaps, suite.Gap{Reason: suite.GapSkipped, Impact: t3("Aucun indicateur ni règle utilisable : rien n'a été recherché.", "Geen bruikbare indicator of regel: er is niets gezocht.", "No usable indicator or rule: nothing was searched.")})
		oc.Summary = []suite.Text{t3("Aucun IOC fourni.", "Geen IOC opgegeven.", "No IOC given.")}
		return oc, nil
	}
	for _, l := range set.Ignored {
		c.Logf("ligne ignorée : %s", l)
	}
	roots := list(c.Opts.String("path"))
	if len(roots) == 0 {
		roots = defaultRoots()
	}
	var procs []proc.Image
	if c.Opts.Bool("processes") {
		var err error
		if procs, err = proc.List(); err != nil {
			oc.Gaps = append(oc.Gaps, suite.Gap{Reason: suite.GapUnavailable, Impact: t3("Processus non listés : "+err.Error(), "Processen niet opgesomd: "+err.Error(), "Processes not listed: "+err.Error())})
		}
		noPath := 0
		for _, p := range procs {
			if p.Path != "" {
				roots = append(roots, p.Path)
			} else {
				noPath++
			}
		}
		if noPath > 0 {
			oc.Gaps = append(oc.Gaps, suite.Gap{Reason: suite.GapUnavailable, Impact: t3(fmt.Sprintf("%d processus protégés : image non lue (droits)", noPath), fmt.Sprintf("%d beschermde processen: image niet gelezen", noPath), fmt.Sprintf("%d protected processes: image not read", noPath))})
		}
	}
	proc.Background()
	timeout := time.Duration(c.Opts.Int("timeout", 60)) * time.Minute
	ctx, cancel := context.WithTimeout(c, timeout)
	defer cancel()
	opts := scan.Options{IOC: set, Rules: rules, MaxSize: int64(c.Opts.Int("max-size", 64)) << 20, MaxDepth: c.Opts.Int("depth", 0), Workers: 2,
		OnFile: func(n int64) {
			if n%500 == 0 {
				c.Logf("%d fichiers examinés", n)
			}
		}}
	c.Logf("Recherche : %d indicateur(s), %d règle(s), %d racine(s)", set.Len(), nRules, len(roots))
	results, st := scan.Run(ctx, roots, opts)
	sort.Slice(results, func(i, j int) bool { return results[i].Path < results[j].Path })
	byPath := map[string]proc.Image{}
	for _, p := range procs {
		byPath[strings.ToLower(p.Path)] = p
	}
	hint := t3("Ne pas supprimer : isoler le poste, préserver les preuves (Scellé) et analyser le fichier.", "Niet verwijderen: isoleer de computer, bewaar bewijs (Scellé) en analyseer het bestand.", "Do not delete: isolate the machine, preserve evidence (Scellé) and analyse the file.")
	var rows [][]string
	for _, r := range results {
		running := ""
		if p, ok := byPath[strings.ToLower(r.Path)]; ok {
			running = fmt.Sprintf(" — processus en cours %s (PID %d)", p.Name, p.PID)
		}
		for _, h := range r.IOC {
			id := "ioc." + h.Kind
			oc.Findings = append(oc.Findings, suite.Finding{ID: id, Severity: suite.SevCritical, Ref: "artefacts/correspondances.csv",
				Title:  t3("IOC "+h.Label+" : "+r.Path+running, "IOC "+h.Label+": "+r.Path+running, "IOC "+h.Label+": "+r.Path+running),
				Params: map[string]string{"path": r.Path, "kind": h.Kind, "value": h.Value, "sha256": r.SHA256, "size": fmt.Sprint(r.Size)}, Hint: hint})
			rows = append(rows, []string{r.Path, h.Kind, h.Label, h.Value, r.MD5, r.SHA1, r.SHA256, fmt.Sprint(r.Size), running})
		}
		for _, m := range r.Yara {
			var ss []string
			for _, s := range m.Strings {
				ss = append(ss, fmt.Sprintf("%s@%d×%d", s.ID, s.Offset, s.Count))
			}
			oc.Findings = append(oc.Findings, suite.Finding{ID: "ioc.yara:" + m.Rule, Severity: suite.SevCritical, Ref: "artefacts/correspondances.csv",
				Title:  t3("Règle YARA "+m.Rule+" : "+r.Path+running, "YARA-regel "+m.Rule+": "+r.Path+running, "YARA rule "+m.Rule+": "+r.Path+running),
				Params: map[string]string{"path": r.Path, "rule": m.Rule, "tags": strings.Join(m.Tags, ","), "strings": strings.Join(ss, " "), "sha256": r.SHA256}, Hint: hint})
			rows = append(rows, []string{r.Path, "yara", m.Rule, strings.Join(ss, " "), r.MD5, r.SHA1, r.SHA256, fmt.Sprint(r.Size), running})
		}
	}
	if len(rows) > 0 {
		if p, err := c.Out.Artefact("correspondances.csv"); err == nil {
			if f, err := os.Create(p); err == nil {
				f.WriteString("\xEF\xBB\xBF")
				w := csv.NewWriter(f)
				w.Comma = ';'
				w.Write([]string{"chemin", "type", "indicateur", "valeur", "md5", "sha1", "sha256", "taille", "processus"})
				w.WriteAll(rows)
				f.Close()
			}
		}
	}
	if st.Unreadable > 0 {
		oc.Gaps = append(oc.Gaps, suite.Gap{Reason: suite.GapUnavailable, Impact: t3(fmt.Sprintf("%d élément(s) illisible(s) (droits, verrou)", st.Unreadable), fmt.Sprintf("%d onleesbare item(s)", st.Unreadable), fmt.Sprintf("%d unreadable item(s)", st.Unreadable))})
	}
	if st.TooLarge > 0 && nRules > 0 {
		oc.Gaps = append(oc.Gaps, suite.Gap{Reason: suite.GapSkipped, Impact: t3(fmt.Sprintf("%d fichier(s) au-delà de la taille maximale : règles YARA non appliquées", st.TooLarge), fmt.Sprintf("%d bestand(en) boven de maximale grootte: YARA niet toegepast", st.TooLarge), fmt.Sprintf("%d file(s) above max size: YARA not applied", st.TooLarge))})
	}
	switch {
	case len(oc.Findings) > 0:
		oc.Status = suite.StatusFail
	case st.Partial:
		oc.Status = suite.StatusPartial
	case len(oc.Gaps) > 0:
		oc.Status = suite.StatusWarn
	}
	if st.Partial {
		oc.Gaps = append(oc.Gaps, suite.Gap{Reason: suite.GapTimeout, Impact: t3("Délai atteint ou interruption : balayage incomplet.", "Tijdslimiet bereikt: scan onvolledig.", "Time limit reached: scan incomplete.")})
	}
	oc.Data = map[string]any{"stats": st, "results": results, "roots": roots}
	oc.Summary = []suite.Text{t3(fmt.Sprintf("%d fichier(s) examiné(s), %d correspondance(s).", st.Files, len(rows)), fmt.Sprintf("%d bestand(en) onderzocht, %d treffer(s).", st.Files, len(rows)), fmt.Sprintf("%d file(s) examined, %d match(es).", st.Files, len(rows)))}
	oc.Report = scanDoc(rows, st, set.Len(), nRules)
	return oc, nil
}

func runCheck(c *cli.Context) (*cli.Outcome, error) {
	if len(c.Opts.Args) == 0 {
		return nil, errors.New("fichier .yar attendu")
	}
	rs, gaps, err := loadRules(c.Opts.Args)
	if err != nil {
		return nil, err
	}
	var b strings.Builder
	for _, r := range rs.Rules {
		st := "OK"
		if r.Skipped != "" {
			st = "ignorée : " + r.Skipped
		}
		fmt.Fprintf(&b, "%-40s %s\n", r.Name, st)
	}
	oc := &cli.Outcome{Text: b.String(), Data: rs, Gaps: gaps,
		Summary: []suite.Text{t3(fmt.Sprintf("%d règle(s), %d prise(s) en charge.", len(rs.Rules), rs.Supported()), fmt.Sprintf("%d regel(s), %d ondersteund.", len(rs.Rules), rs.Supported()), fmt.Sprintf("%d rule(s), %d supported.", len(rs.Rules), rs.Supported()))}}
	if len(gaps) > 0 {
		oc.Status = suite.StatusWarn
	}
	return oc, nil
}

func runHash(c *cli.Context) (*cli.Outcome, error) {
	if len(c.Opts.Args) == 0 {
		return nil, errors.New("fichier attendu")
	}
	var b strings.Builder
	var data []map[string]string
	for _, p := range c.Opts.Args {
		f, err := os.Open(p)
		if err != nil {
			return nil, err
		}
		m, s1, s2, _, err := scan.Hashes(f)
		f.Close()
		if err != nil {
			return nil, err
		}
		fmt.Fprintf(&b, "%s\n  MD5     %s\n  SHA-1   %s\n  SHA-256 %s\n", filepath.Base(p), m, s1, s2)
		data = append(data, map[string]string{"path": p, "md5": m, "sha1": s1, "sha256": s2})
	}
	return &cli.Outcome{Text: b.String(), Data: data}, nil
}

func main() { os.Exit(newTool().Main(os.Args[1:])) }
