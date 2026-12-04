# Recette Furet (VM Windows 10/11 ; Defender désactivé le temps du test EICAR)

| # | Cas | Attendu |
|---|---|---|
| 1 | Fichier EICAR dans `%USERPROFILE%\Downloads`, IOC SHA-256 | constat critique `ioc.sha256`, code 2 |
| 2 | `--processes` avec un exécutable copié et lancé depuis `%TEMP%` dont l'empreinte est dans la liste | constat avec « processus en cours … (PID) » |
| 3 | Processus protégés (lsass, PPL) sans élévation puis élevé | lacune « image non lue » qui diminue en administrateur |
| 4 | Règles publiques (signature-base, partie sans modules) | `check-rules` : liste des règles ignorées avec raison ; pas de plantage |
| 5 | Fichier verrouillé (base Outlook ouverte, ntuser.dat) | compté illisible, balayage poursuivi |
| 6 | Volume de 200 Go | priorité basse (Gestionnaire des tâches : E/S « faible »), `--timeout 5` → code 5 `partial` |
| 7 | Dates d'accès | vérifier que la lecture ne modifie que LastAccessTime (Windows le met à jour au plus 1 fois/heure) ; noter dans le rapport d'incident |
| 8 | Console : profil `recherche` sur 3 postes en parallèle | résultats regroupés, rien d'écrit sur les cibles hors dossier de sortie |
