package main

import (
	"fmt"

	"github.com/maxb1906/furet/internal/scan"
	"github.com/maxb1906/socle/v2/cli/page"
)

func scanDoc(rows [][]string, st scan.Stats, nIOC, nRules int) *page.Document {
	verdict := "Aucune correspondance"
	if len(rows) > 0 {
		verdict = fmt.Sprintf("%d correspondance(s) : isoler le poste et analyser", len(rows))
	}
	var tab [][]string
	for _, r := range rows {
		tab = append(tab, []string{r[0], r[1], r[2], r[3], r[6], r[8]})
	}
	return &page.Document{Title: "Recherche d'indicateurs de compromission", Verdict: verdict, Sections: []page.Section{
		{ID: "portee", Title: "Portée", Blocks: []page.Block{{KV: [][2]string{
			{"Indicateurs", fmt.Sprint(nIOC)}, {"Règles YARA évaluées", fmt.Sprint(nRules)},
			{"Fichiers examinés", fmt.Sprint(st.Files)}, {"Illisibles", fmt.Sprint(st.Unreadable)},
			{"Trop grands pour YARA", fmt.Sprint(st.TooLarge)}, {"Complet", fmt.Sprint(!st.Partial)}}}}},
		{ID: "correspondances", Title: "Correspondances", Blocks: []page.Block{{Table: &page.Table{
			Headers: []string{"Chemin", "Type", "Indicateur", "Détail", "SHA-256", "Processus"}, Rows: tab}}}},
	}}
}
