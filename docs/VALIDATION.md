# Recette V3.1 — preuves de fonctionnement

## Exécution locale confirmée

Résultats transmis par l'équipe le 5 décembre 2026 après mise à jour au commit [87ad358](https://github.com/aminebenkhaled-meca/bouclier_cyber/commit/87ad3584282e3457f44e73484460db1641767bc3).

| Mesure | Résultat |
|---|---:|
| Version | 3.1.0-rc.1 |
| Commande | npm test |
| Tests | 38 |
| Réussis | 38 |
| Échecs | 0 |
| Annulés / ignorés / todo | 0 / 0 / 0 |
| Durée rapportée | 446.4718 ms |

![Synthèse de la recette](validation.svg)

### Périmètre des tests

| Famille | Couverture rapportée |
|---|---|
| Adaptateurs publics et sécurité des routes | SIREN, DNS, destinations, redirections et icônes |
| Diagnostic et risques | Couverture, données manquantes, signaux SPF/DMARC, fermeture/réouverture |
| Conformité et préparation | ReCyF, 20 objectifs, 152 identifiants, orientation NIS2, questionnaire |
| Assistant et confidentialité | Signaux déterministes, pression au paiement, IA désactivée par défaut, codes fixes |
| Calculs et parcours | Matrice de risque, impact financier, PDF test, routes V3, parcours guidé et restauration du contexte |

[Relevé de la sortie du terminal](test-run-2026-12-05.txt). Ce résultat est une recette locale communiquée, pas un rapport d'audit ou une validation réseau en production.

## Captures de la véritable interface

[Galerie](screenshots/README.md). Le script prend sept PNG en ouvrant réellement la V3.1 dans Chromium, en cliquant sur les contrôles du parcours, et en vérifiant leurs résultats. Il enregistre également le commit, la version, l'horodatage et le navigateur dans un manifeste. Les captures n'utilisent ni entreprise réelle ni donnée privée.

```powershell
npm install --no-save --package-lock=false playwright
npm run capture:demo
```

Microsoft Edge est utilisé s'il est disponible. Sinon installer Chromium : `npx playwright install chromium`, puis relancer la capture. Le script démarre et arrête son propre serveur local sur un port libre. Il n'effectue aucun push automatique.

Après réussite, relire la galerie et committer `README.md` et `docs/screenshots/`.

## Recette réseau et production

Le déploiement Cloudflare e63b59e7 a réussi avant la récupération de la V3.1. Il ne valide donc pas la V3.1. Exécuter séparément `npm run test:live` et redéployer la version courante. Vérifier la version affichée, les API et les parcours réels autorisés. Les captures de laboratoire ne constituent pas une preuve de fonctionnement de toutes les API live, du LLM optionnel ou d'une conformité réglementaire.

## Activation Workers AI en production

Après le déploiement [ae7d4509](https://ae7d4509.bouclier-cyber.pages.dev/), l'équipe a exécuté :

```powershell
Invoke-RestMethod "https://bouclier-cyber.pages.dev/api/ai/explain?signals=bank,urgency"
```

Résultat communiqué : available=True, model=@cf/meta/llama-3.3-70b-instruct-fp8-fast, explication non vide. La colonne explication était tronquée dans le terminal. La configuration et le modèle sont dans le commit 4b92d29. Test API distinct des six contrôles réseau et des 38 tests précédents. La vérification navigateur de l'IA et la limitation des requêtes restent à compléter.

## Mode démo prérempli

Un test d'interaction avec API simulées vérifie le préremplissage, l'absence d'appel au démarrage, la transition explicite vers Meca Industrie, la validation des quatre réponses, l'analyse de l'e-mail (9/13), la suspension du paiement, la checklist, le Passeport et la restauration sans écriture locale. La recette hors ligne demeure disponible sur #demo-lab. La suite Node et la recette navigateur doivent être relancées sur le nouveau commit.
