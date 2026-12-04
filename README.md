# Furet

**Recherche d'indicateurs de compromission en lecture seule — suite [Établi](https://github.com/maxb1906/etabli) (réponse à incident).**

Nom provisoire (autres propositions : Sonde, Tarière). Cadrage : `docs/cadrages/furet.md` de l'espace des pistes.

- **IOC** : fichiers texte, un indicateur par ligne (`#` commentaire, libellé après tabulation ou `;`) — MD5, SHA-1, SHA-256
  (type déduit de la longueur), noms de fichiers (`mimikatz.exe` ou `nom: Rapport final.docm`).
- **Règles YARA**, sous-ensemble en Go pur (pas de libyara) : chaînes texte (`nocase wide ascii fullword private`),
  hexadécimales (`??`, demi-octets, `[n-m]`, alternatives), expressions régulières (moteur RE2), conditions `and/or/not`,
  arithmétique, `any/all/none/N/N% of (them|$a*)`, `#a`, `@a[i]`, `!a[i]`, `$a at`, `$a in (a..b)`, `filesize`,
  `uintXX/intXX(be)`, références entre règles, `private`/`global`. **Ignorées et signalées** : modules (`pe`, `math`…),
  `for … :`, `xor`, `base64`, regex avec octets ≥ 0x80 ou non RE2 — `furet check-rules regles.yar` liste la raison.
- **Portée** par défaut : `Users`, `ProgramData`, `Windows\Temp`, `System32\Tasks` + exécutables des processus en cours
  (`--processes`). Priorité basse ; taille maximale pour YARA (64 Mo) ; délai (60 min) → résultat `partial`.

Aucune quarantaine, aucune suppression, aucun réseau. Chaque correspondance est un constat **critique** (`ioc.sha256`,
`ioc.nom`, `ioc.yara:<règle>`) avec chemin, empreintes et processus éventuel ; détail dans `artefacts/correspondances.csv`.

```bat
furet scan --ioc cert-be.txt --rules regles.yar --processes
furet scan --ioc hashes.txt --path D:\Partages --max-size 256
furet check-rules regles.yar
furet hash suspect.exe
```

Codes : 0 (rien trouvé), 1 (lacunes : règles ignorées, fichiers illisibles), 2 (**correspondance**), 3, 5 (délai).
Profil console `recherche` (distant autorisé ; paramètres `ioc`, `regles`, `chemins`, `processus`, `taille_max_mo`,
`delai_min`). Licence GPL-3.0.
