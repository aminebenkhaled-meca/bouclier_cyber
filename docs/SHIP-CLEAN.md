# Ship Clean — audit qualité indépendant

Outil : [Better Call Régis](https://vca.bettercallregis.com/login), proposé par Diag n'Grow lors de Vibe Coding Arena II. Audit de Bouclier lui-même, distinct du diagnostic cyber des PME.

## Référence communiquée le 5 décembre 2026 à 22h36

| Indicateur | Valeur du relevé fourni |
|---|---:|
| Bugs affichés | 0 |
| Mauvaises pratiques | 62 |
| Bloquantes | 0 |
| Critiques (maintenabilité) | 5 |
| Majeures | 48 |
| Mineures | 9 |

Le relevé ne permet pas de conclure à l'absence de vulnérabilités : les autres onglets sécurité ne sont pas visibles. Les cinq critiques sont des complexités cognitives 21, 19, 24, 29 et 64, pour un seuil de 15. La roadmap de 22h41 contient neuf familles de règles ; aucun élément n'était déclaré résolu dans ce relevé.

## Correctifs apportés (à confirmer par Régis)

| Règle | Intervention |
|---|---|
| Complexité cognitive | Routage API décomposé ; évaluation par famille SPF/DMARC/web ; registre de risques et règles de signaux factorisés |
| Accolades | Conditions explicites dans les fonctions auditées |
| Ternaires imbriqués | Niveaux de risque, état du registre, plafonds financiers et règles de signaux explicités |
| Regex | RegExp.exec pour DMARC et domaines de message ; classe DKIM simplifiée |
| Constructeurs, Set, Object.hasOwn | Normalisation dans les fichiers signalés |
| Exceptions ignorées | Traitement explicite de l'indisponibilité et commentaires sur les replis |

Les modifications ne constituent pas une résolution validée par Régis. 36101 comparaisons isolées avant/après des règles métier ont conservé les sorties. Le routage API a été vérifié syntaxiquement ; la recette Node, la couverture et le navigateur doivent être relancés. Le mutation testing n'est pas attesté.

## Reproductibilité

```bash
npm test
npm run test:coverage
npm run test:live
npm run capture:demo
```

Lancer ensuite un nouvel audit sur le commit publié, régénérer la feuille de route et corriger les écarts restants sans désactiver les règles. Garder les secrets hors Git ; ne jamais publier les exports bruts contenant des comptes ou adresses personnelles.

Selon l'atelier Ship Clean, p. 18–20, les audits notés sont lancés le dimanche 6 décembre 2026 de 11 h à 13 h. Objectif : zéro critique et zéro majeure, puis traitement des mineures ; résultat réel à mesurer, pas de 100 % annoncé d'avance.
