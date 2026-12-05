# Bouclier Cyber
**Un expert cyber, sans équipe cyber.** — Vibe Check · Vibe Coding Arena II · Arena 3 / Shield the Business

[Application publique](https://bouclier-cyber.pages.dev/) · [Architecture](docs/ARCHITECTURE.md) · [Business & positionnement](docs/BUSINESS.md) · [Démo et recette](docs/DEMO.md) · [Sources](docs/SOURCES.md)

## Le problème
Une petite structure sans RSSI doit gérer son exposition Internet, les changements de RIB et les incidents avec peu de moyens. Bouclier rassemble les preuves, les explique en français courant et propose le prochain geste.

## Quatre piliers
| Prévenir | Sensibiliser | Détecter | Réagir |
|---|---|---|---|
| SIREN, domaine, DNS, HTTP, carte numérique | Microformations | Factures, IBAN, référentiel fournisseur | Checklist, preuves, assistance 17Cyber |

## Architecture
```mermaid
flowchart TD
 U[Dirigeant ou jury] --> UI[Interface web responsive]
 UI --> ID[Identité et diagnostic]
 UI --> F[Fraud Guard local]
 UI --> A[Academy]
 UI --> R[Centre urgence]
 ID --> API[Cloudflare Pages Functions]
 API --> GOV[API Recherche entreprises]
 API --> DNS[Google DNS DoH]
 API --> WEB[HEAD HTTP HTTPS - périmètre fixe]
 API --> ICON[Favicons - liste fixe]
 F --> PDF[PDF.js - lecture navigateur]
 F --> REG[Référentiel fictif / RIB manuel]
 ID --> E[Preuves et actions]
 E --> P[Passeport Cyber]
 F --> R
 R --> CY[17Cyber - lien officiel]
```
## Exécution
Node.js 22+ : `npm start` puis http://localhost:3000 ; `npm test` pour la recette automatisée.
Cloudflare Pages : branche main, dossier public, aucune commande de build. Depuis la racine : `npx wrangler pages deploy public --project-name=bouclier-cyber --branch=main`.
## Transparence
Identité légale obtenue via le registre public en direct, domaine confirmé par utilisateur : aucune preuve automatique de propriété. Les trois fournisseurs de démonstration sont fictifs, les IBAN sont des exemples de test mathématique et ne doivent jamais servir à un paiement. Aucun historique bancaire national n'est accessible. Les documents restent dans le navigateur. Les favicons identifient les sources, sans partenariat ni certification. Les contrôles DNS et HTTP ne constituent pas un pentest. DKIM nécessite un sélecteur. Les dates de certificat, l'héritage DMARC complet, la validation récursive SPF, le widget 17Cyber et les quotas distribués restent à finaliser.
