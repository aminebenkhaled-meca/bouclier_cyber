# Bouclier — Cyber Workspace

Vibe Check · Vibe Coding Arena II · Arena 3 / Shield the Business.

Prototype indépendant de cybersécurité défensive pour TPE/PME. Quatre piliers : prévention, sensibilisation, détection et réaction. Inspiré du NIST CSF 2.0, sans certification ni prétention de couverture complète.

## Démarrer en local

Node.js 22+ ; aucune dépendance npm externe pour cette première version.

```sh
npm start
```

Ouvrir http://localhost:3000. Le laboratoire Codiva est disponible sans Internet ni clé. Pour une analyse réelle, le serveur doit pouvoir joindre les API publiques. Le serveur local n'est pas destiné à une exposition directe sur Internet.

```sh
npm test
```

## Déploiement envisagé

Cloudflare Pages : connecter le dépôt GitHub, aucun build nécessaire, répertoire de sortie `public`, Pages Functions dans `functions/`. Ou utiliser Wrangler : `npx wrangler pages deploy public --project-name bouclier-cyber`. Vérifier que les Functions sont incluses et tester `/api/company` et `/api/diagnostic` après déploiement. Configurer les quotas avant ouverture publique. Le déploiement n'a pas été effectué ni testé ici. Utiliser l'URL de production vérifiée pour le QR code. En interne, utiliser Node derrière un reverse proxy HTTPS, avec contrôle d'accès et quotas.

## Démonstration

- Codiva Cyber Lab : données simulées, aucune modification du DNS de production.
- EuraTechnologies : fiche issue du JSON communiqué par l'équipe et résultats DNS communiqués, non actualisés. Aucune donnée personnelle de dirigeants stockée.
- Carte interactive : sélectionner les nœuds pour voir les preuves.
- Fraud Guard : charger le cas fictif, analyser, puis « J’ai déjà payé » pour transférer le contexte au centre d'urgence.
- Academy : trois quiz ; plan d'action et passeport imprimable/export JSON.
- Mode réel : requêtes SIREN et DNS côté serveur uniquement, vers deux hôtes fixes. Pas de connexion directe à la cible.

## Limites / avant publication

Cette version ne réalise pas de vérification HTTPS/TLS/HTTP réelle, de validation complète SPF/DMARC (héritage compris), de vérification DKIM, de lecture PDF/EML ou d'analyse IA. Ces résultats sont non vérifiés en mode réel. IBAN : contrôle MOD97 et longueurs pour un ensemble limité de pays. Comparaison exacte des domaines, pas de détection avancée des homographes. Pas de surveillance continue ni de verdict juridique NIS2. Les données restent en mémoire de session ; aucun stockage permanent. Le score est expérimental et ne s'affiche pas si la couverture pondérée est inférieure à 50 %.

17Cyber : inscription effectuée selon l'équipe, lien officiel opérationnel dans l'interface, widget à intégrer après réception du code. Les marques institutionnelles sont représentées par des monogrammes neutres ; aucun partenariat revendiqué.

Avant ouverture publique : rate limiting distribué/WAF, tests des API réelles, politique de confidentialité, vérification du widget, recette mobile et navigateur, analyse CybeDefend, QR code. Voir docs/ROADMAP.md.
