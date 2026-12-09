<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="public/cybereo-logo-dark.svg">
  <img src="public/cybereo-logo-light.svg" width="320" alt="Cyberéo">
</picture>

**Le copilote cybersécurité des PME sans expert sécurité interne.**

Les règles détectent. L’IA explique. L’humain décide.

Diagnostic numérique sur données publiques, suivi des risques, préparation NIS2/RGPD et ReCyF, analyse de contenus suspects, aide à la réaction et Passeport Cyber.

![Version](https://img.shields.io/badge/V3.1-release_candidate-087f73)

[Application publique](https://bouclier-cyber.pages.dev/) · [Mode démo prêt à tester](https://bouclier-cyber.pages.dev/#demo-guide) · [Démo hors ligne](https://bouclier-cyber.pages.dev/#demo-lab) · [Architecture](docs/ARCHITECTURE.md) · [Business](docs/BUSINESS.md)

</div>

Cyberéo est le nouveau nom de Bouclier Cyber. L’adresse de déploiement et les identifiants internes sont conservés pour préserver les liens et les données locales. La version publique peut différer de cette branche jusqu’au prochain déploiement.

## Quatre piliers

![Piliers](docs/pillars.svg)

Détection : carte numérique et risques. Prévention : protections et contrôle des paiements. Conformité : orientation NIS2/RGPD et ReCyF. Accompagnement : assistant, urgence et Passeport Cyber.

## Démonstration interactive

![Parcours](docs/sequence.svg)

Le **mode démo** préremplit le diagnostic de FEREST Énergies (SIREN 448113514, domaine ferest-energies.fr), modifiable et lancé uniquement après autorisation. Après le résultat public, il bascule vers une entreprise fictive indépendante : préparation, e-mail, RIB de 24 850 €, urgence et Passeport. Les réponses et documents sont déjà saisis ; les calculs se déclenchent sur les actions de l'utilisateur. Aucun paiement ni enregistrement de simulation dans un dossier réel. Quitter restaure l'espace initial. [Instructions et limites](docs/DEMO.md) · [Données JSON](docs/demo-ferest.json). Le parcours entièrement fictif reste disponible via `#demo-lab` (diagramme et captures historiques ci-dessous).

## Validation et captures

[![38 tests réussis sur 38 — recette locale](docs/validation.svg)](docs/VALIDATION.md)

[Résultats et périmètre des tests](docs/VALIDATION.md) · [Sortie du terminal](docs/test-run-2026-12-05.txt)

<!-- capture-gallery:start -->

Captures de la recette navigateur V3.1.0-rc.1, scénario fictif, actions réellement exécutées.

<table>
<tr><td width="50%" valign="top"><b>Identité numérique et diagnostic</b><br><a href="docs/screenshots/01-diagnostic.png"><img src="docs/screenshots/01-diagnostic.png" alt="Identité numérique et diagnostic"></a></td><td width="50%" valign="top"><b>Preuve technique DMARC</b><br><a href="docs/screenshots/02-preuve-dmarc.png"><img src="docs/screenshots/02-preuve-dmarc.png" alt="Preuve technique DMARC"></a></td></tr>
<tr><td width="50%" valign="top"><b>Préparation et conformité</b><br><a href="docs/screenshots/03-prevention.png"><img src="docs/screenshots/03-prevention.png" alt="Préparation et conformité"></a></td><td width="50%" valign="top"><b>Analyse de l'e-mail suspect</b><br><a href="docs/screenshots/04-assistant.png"><img src="docs/screenshots/04-assistant.png" alt="Analyse de l'e-mail suspect"></a></td></tr>
<tr><td width="50%" valign="top"><b>Contrôle du RIB et suspension</b><br><a href="docs/screenshots/05-fraude-rib.png"><img src="docs/screenshots/05-fraude-rib.png" alt="Contrôle du RIB et suspension"></a></td><td width="50%" valign="top"><b>Checklist d'urgence</b><br><a href="docs/screenshots/06-urgence.png"><img src="docs/screenshots/06-urgence.png" alt="Checklist d'urgence"></a></td></tr>
<tr><td width="50%" valign="top"><b>Passeport Cyber</b><br><a href="docs/screenshots/07-passeport.png"><img src="docs/screenshots/07-passeport.png" alt="Passeport Cyber"></a></td></tr>
</table>

[Galerie complète et provenance](docs/screenshots/README.md)

<!-- capture-gallery:end -->

## Architecture

![Architecture](docs/architecture.svg)

![Sécurité](docs/security.svg)

## Intégrations

| Source | Rôle | Type |
|---|---|---|
| <img src="docs/icons/api.svg" width="30" alt=""> **[Recherche d’entreprises](https://recherche-entreprises.api.gouv.fr/docs/)** | Identité légale par SIREN | API publique |
| <img src="docs/icons/google.svg" width="27" alt=""> **[Google Public DNS](https://developers.google.com/speed/public-dns/docs/doh/json)** | SPF (includes suivis), DMARC (héritage, autorisation des rapports), MX, NS, domaines sosies et autres réponses DNS | API DoH |
| <img src="docs/icons/reference.svg" width="30" alt=""> **[HTTP / HTTPS](https://developer.mozilla.org/fr/docs/Web/HTTP)** | Requêtes HEAD (GET sans lecture du contenu si HEAD est refusé) sur tout domaine public ; chaque hôte doit résoudre vers des adresses publiques ; 12 contrôles par minute et par adresse | Contrôle direct |
| <img src="docs/icons/mozilla.svg" width="27" alt=""> **[PDF.js](https://mozilla.github.io/pdf.js/)** | Lecture de PDF textuels dans le navigateur | Bibliothèque locale à l'exécution |
| <img src="docs/icons/jsdelivr.svg" width="27" alt=""> **[jsDelivr](https://www.jsdelivr.com/)** | Distribution de PDF.js et worker | CDN |
| <img src="docs/icons/cloudflare.svg" width="27" alt=""> **[Cloudflare Pages](https://developers.cloudflare.com/pages/)** | Interface publique et API serveur | Hébergement |
| <img src="docs/icons/help.svg" width="30" alt=""> **[17Cyber](https://17cyber.gouv.fr/)** | Orientation en cas d'incident | Lien officiel |
| <img src="docs/icons/reference.svg" width="30" alt=""> **[ANSSI / MesServicesCyber](https://messervices.cyber.gouv.fr/)** | Bonnes pratiques et accompagnement | Références officielles |
| <img src="docs/icons/privacy.svg" width="30" alt=""> **[CNIL](https://www.cnil.fr/)** | Protection des données et démarches | Référence officielle |
| <img src="docs/icons/cloudflare.svg" width="27" alt=""> [Workers AI / Llama 3.3 70B](https://developers.cloudflare.com/workers-ai/) | Explication des signaux prédéfinis | API testée en production |

## Intelligence artificielle — activée en production

```mermaid
flowchart LR
 A["E-mail / texte privé"] --> B["Règles locales"]
 B --> C["Signaux + score + actions"]
 C -->|"Codes autorisés uniquement"| D["Pages Functions"]
 D --> E["Workers AI · Llama 3.3 70B"]
 E --> F["Explication"]
 C --> F
 F --> G["Décision humaine"]
```

Le modèle `@cf/meta/llama-3.3-70b-instruct-fp8-fast` utilise le binding `AI` et `ENABLE_AI=true` dans [wrangler.toml](wrangler.toml). Le test PowerShell communiqué par l'équipe après [le déploiement ae7d4509](https://ae7d4509.bouclier-cyber.pages.dev/) a renvoyé `available: True`, le modèle attendu et une explication. Le LLM ne reçoit ni les e-mails bruts, ni les factures, ni les IBAN. Les règles restent disponibles en cas d'erreur IA. [Relevé de validation](docs/VALIDATION.md).

## Méthodes

15 contrôles externes, dont huit propriétés pondérées dans l'indice observable. SPF : includes et redirection suivis (10 lectures DNS au plus), comptage des recherches DNS selon la RFC 7208 (au-delà de 10 : SPF invalide), includes sans SPF, `ptr` et consigne finale. DMARC : syntaxe, `pct`, `sp`, alignement, rapports `rua` et autorisation des destinataires externes (RFC 7489, 7.1) ; sans DMARC direct sur un sous-domaine, la politique du domaine organisationnel est lue. Domaines sosies : jusqu'à 36 variantes (extension, tiret, lettre ressemblante, inversée ou manquante) vérifiées par requêtes NS, puis MX pour celles qui existent ; sites non visités, 4 recherches par minute et par adresse, hors indice. Assistant : analyse locale de l'en-tête d'un e-mail (Authentication-Results, Received-SPF, From, Reply-To, Return-Path, Received) qui distingue usurpation d'adresse, compte probablement compromis et domaine sosie ; rien n'est envoyé. Couverture et intervalle séparés ; en dessous de 60 % de couverture, l'interface affiche le nombre de propriétés notées au lieu d'un score. DKIM est recherché sur 16 sélecteurs courants quand aucun n'est fourni ; DNSSEC sans enregistrement DS est signalé « non activé » ; CAA, MTA-STS et TLS-RPT sont affichés comme bonnes pratiques avancées, hors indice. Criticité = impact × vraisemblance indicative sur 25. 14 questions internes déclaratives et 152 identifiants ReCyF répartis en 20 objectifs. Orientation juridique non certifiante. Les documents et IBAN restent locaux ; l'IA ne reçoit que des codes prédéfinis.

## Installation

```bash
git clone https://github.com/aminebenkhaled-meca/bouclier_cyber.git
cd bouclier_cyber
git switch main
npm test
npm start
```

http://localhost:3000/#demo-guide — test réseau séparé : `npm run test:live`.

## Limites

Pas d'audit exhaustif, de certification, de surveillance automatique ou de stockage serveur sécurisé. OCR natif ou transcription ; pas de réputation URL externe. Workers AI est configuré en production ; quotas et limitation des requêtes à renforcer. 17Cyber est un lien officiel, widget non activé. Aucun partenariat institutionnel revendiqué.

[Sources](docs/SOURCES.md) · [Recette](docs/DEMO.md) · [Méthode](docs/V3.md) · [Roadmap](docs/ROADMAP.md)
