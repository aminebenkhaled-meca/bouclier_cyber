# Mode démo Cyberéo — données prêtes à tester

Ouvrir [Mode démo](https://bouclier-cyber.pages.dev/#demo-guide) ou le bouton **Mode démo**. SIREN 448113514 et domaine ferest-energies.fr préremplis et modifiables. FEREST Énergies est un exemple public ; aucune faiblesse ni situation de fraude ne lui est attribuée. Ne lancer le diagnostic qu'avec l'autorisation demandée par le formulaire. Ce domaine est hors périmètre des contrôles web directs ; les données HTTPS restent inconnues.

1. Confirmer l'autorisation, lancer le diagnostic, consulter les observations et cliquer **Passer au cas fictif**.
2. Le contexte bascule vers Meca Industrie, entreprise fictive. Quatre réponses internes sont préremplies, les autres inconnues. Modifier si souhaité, cliquer **Valider les réponses fictives**, puis passer à l'assistant.
3. L'e-mail fictif est déjà saisi. Cliquer **Analyser maintenant**, puis **Explication IA** si souhaité. Le message de référence produit 9/13 avec les règles actuelles, sans verdict automatique. L'IA n'est pas une condition pour continuer.
4. La facture de 24 850 EUR, les deux IBAN de test et les domaines sont préremplis. Cliquer **Vérifier le paiement**, lire le résultat, puis passer à la simulation d'incident.
5. Le paiement est supposé parti uniquement dans le scénario fictif. Cocher la première action de la checklist.
6. Consulter le Passeport du scénario et terminer. Quitter restaure le contexte initial. Le diagnostic de démo et les données simulées ne sont pas ajoutés à l'historique réel.

Le [jeu de données JSON](demo-ferest.json) est intégré via `public/demo-data.mjs`, pas importé par l'utilisateur. Aucune requête SIREN/DNS ne part au démarrage avant validation. Les données privées restent locales ; seuls les codes de signaux sont transmis si l'utilisateur demande l'explication IA. Aucun virement réel.

## Secours hors ligne

[Démo entièrement fictive](https://bouclier-cyber.pages.dev/#demo-lab) : conserve le parcours classique en six étapes, sans appels de diagnostic. Le bouton **Démo hors ligne** est disponible à la première étape réelle. Le script de captures utilise ce mode ; les captures précédentes restent des preuves du parcours fictif de leur commit.

Battle : 1 min problème et solution, 2 min démo. Finale : ajouter marché, positionnement, modèle économique et équipe.

Pour un test local : `npm start`, puis `http://localhost:3000/#demo-guide` ou `#demo-lab`. Le serveur local n'a pas le binding Workers AI.
