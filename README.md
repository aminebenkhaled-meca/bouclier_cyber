<div align="center">

<img src="public/shield.svg" width="88" alt="Bouclier">

# BOUCLIER
### Cybersecurity workspace for small businesses
**Un expert cyber, sans équipe cyber.**

[![Live demo](https://img.shields.io/badge/Démo-ouvrir%20Bouclier-087f73)](https://bouclier-cyber.pages.dev/)
![Arena](https://img.shields.io/badge/Vibe%20Coding%20Arena%20II-Shield%20the%20Business-142b36)
![Release](https://img.shields.io/badge/version-1.0%20RC-087f73)

[Tester le produit](https://bouclier-cyber.pages.dev/) · [Démonstration](docs/DEMO.md) · [Architecture](docs/ARCHITECTURE.md) · [Business](docs/BUSINESS.md)

</div>

---

## 01 / The problem

**Une petite entreprise doit prendre des décisions de cybersécurité sans disposer d'une équipe dédiée.**

Sophie, dirigeante fictive d'une PME industrielle de 12 salariés, reçoit une facture de 24 850 €. Le fournisseur annonce un changement de RIB. Comment vérifier avant de payer ? Et comment savoir si sa propre messagerie expose ses clients à une tentative d'usurpation ?

Bouclier relie ces situations dans un espace de travail unique : des données observables, une explication compréhensible et un prochain geste concret.

## 02 / The product

| Pilier | Question utilisateur | Fonctionnalité |
| :--- | :--- | :--- |
| **Prévenir** | Où suis-je exposé ? | Identité SIREN, carte numérique, diagnostic externe |
| **Sensibiliser** | Quels réflexes adopter ? | Microformations interactives |
| **Détecter** | Puis-je payer cette facture ? | Import PDF texte, TXT, EML, IBAN et référentiel |
| **Réagir** | Que faire maintenant ? | Checklist d'urgence, export et orientation 17Cyber |

Le **Passeport Cyber** rassemble les constats et leurs limites dans un rapport partageable. Ce n'est pas une certification.

## 03 / Live demo — trois minutes

```mermaid
flowchart LR
 A["1 · SIREN + domaine"] --> B["2 · Diagnostic réel"]
 B --> C["3 · Preuves + actions"]
 C --> D["4 · Facture fournisseur"]
 D --> E{"RIB différent ?"}
 E -->|Oui| F["Suspendre et contre-appeler"]
 E -->|Non| G["Contrôles habituels"]
 F --> H["Centre urgence / 17Cyber"]
```

| Temps | Démonstration |
|---|---|
| 0:00–1:00 | Sophie, son problème, notre proposition |
| 1:00–1:35 | Diagnostic réel EuraTechnologies : SIREN **538862277**, domaine **euratechnologies.com**, sous réserve d'autorisation |
| 1:35–2:00 | Identité numérique, source DNS et recommandation |
| 2:00–2:35 | MecaNord Démo : facture habituelle puis RIB modifié |
| 2:35–3:00 | Centre d'urgence et accès public pour le jury |

**Important :** choisir « Diagnostic EuraTechnologies », confirmer l'autorisation et lancer l'analyse. Le mode archive ne contient que trois preuves historiques ; le laboratoire est fictif. Aucun virement réel ne doit être effectué.

## 04 / Engineering — real data, explainable rules

```mermaid
flowchart TB
 subgraph Browser["Navigateur — données de session"]
 UI["Interface Bouclier"] --> ENGINE["Règles et preuves"]
 UI --> DOC["PDF.js / extraction locale"]
 DOC --> PAY["MOD97 + comparaison fournisseur"]
 PAY --> INCIDENT["Centre urgence"]
 ENGINE --> REPORT["Passeport Cyber"]
 end
 subgraph Backend["Cloudflare Pages Functions / Node.js"]
 API["API Bouclier"] --> LEGAL["Recherche entreprises"]
 API --> DNS["Google DNS over HTTPS"]
 API --> WEB["HTTP HEAD — domaines autorisés"]
 API --> ASSET["PDF.js / icônes — sources fixes"]
 end
 UI -->|"SIREN + domaine"| API
 API -->|"Résultats datés"| ENGINE
 INCIDENT --> HELP["17Cyber — lien officiel"]
 classDef green fill:#d8f4ec,stroke:#087f73,color:#12352f
 class ENGINE,PAY,REPORT green
```

| Source / technologie | Utilisation réelle |
|---|---|
| [Recherche d'entreprises](https://recherche-entreprises.api.gouv.fr/docs/) | API REST, recherche exacte par SIREN |
| [Google Public DNS](https://developers.google.com/speed/public-dns/docs/doh/json) | DNS over HTTPS, résultats et statuts |
| [HTTP](https://developer.mozilla.org/fr/docs/Web/HTTP) | Requêtes HEAD non intrusives, périmètre fixe |
| [PDF.js](https://mozilla.github.io/pdf.js/) | Lecture locale des PDF textuels |
| [Cloudflare Pages](https://developers.cloudflare.com/pages/) | Hébergement et fonctions serveur |
| [17Cyber](https://17cyber.gouv.fr/), [ANSSI](https://cyber.gouv.fr/), [CNIL](https://www.cnil.fr/) | Liens et références officielles, pas des API connectées |

### Périmètre des 14 critères

| Messagerie | DNS et infrastructure | Web |
|---|---|---|
| SPF, DMARC, DKIM, MX, MTA-STS, TLS-RPT | NS, A/AAAA, CAA, DNSSEC | HTTPS/TLS, HSTS, CSP, en-têtes HTTP |

Les résultats disponibles ne sont pas un score de conformité. Une absence observée est une information ; une erreur réseau n'est pas une preuve d'absence. DKIM requiert un sélecteur. L'expiration TLS, la validation récursive SPF et l'héritage DMARC complet restent hors validation exhaustive.

## 05 / Fraud Guard — supplier trust

Trois références fictives préchargées : MecaNord, ElecNord et LogiNord. Deux scénarios par fournisseur : facture habituelle et coordonnées modifiées. Les IBAN de test ont une structure mathématiquement valide, mais ne constituent pas une preuve de compte bancaire ou de titulaire.

Les documents restent dans le navigateur. Les références réelles seront alimentées à terme par un référentiel privé approuvé (ERP/CSV), jamais par apprentissage automatique depuis une facture suspecte.

## 06 / Market & business

Cible : TPE/PME sans RSSI. Positionnement : relier diagnostic, prévention, paiement et réaction dans un seul parcours. Alternatives et complémentarités : Internet.nl, MonAideCyber, 17Cyber, solutions spécialisées de sécurisation des paiements. Hypothèse commerciale : diagnostic gratuit, abonnement pour suivi et référentiel privé, offre B2B avec connecteurs ERP. Aucun prix ou chiffre de traction validé à ce stade.

[Business et concurrence](docs/BUSINESS.md)

## 07 / Run locally

Prérequis : Node.js 22+, Git, accès Internet pour les contrôles réels.

```bash
git clone https://github.com/aminebenkhaled-meca/bouclier_cyber.git
cd bouclier_cyber
npm test
npm start
```

Ouvrir http://localhost:3000. Dans un second terminal :

```bash
npm run test:live
```

La commande vérifie six endpoints locaux avec appels externes réels : SIREN, DNS, HTTPS, icône, PDF.js et worker PDF. Elle affiche les échecs au lieu de les masquer. Les tests unitaires utilisent des réponses simulées et ne prouvent pas la disponibilité Internet.

### Deploy

Cloudflare Pages : branche main, dossier public, build vide. Déploiement manuel depuis la racine :

```bash
npx wrangler pages deploy public --project-name=bouclier-cyber --branch=main
```

## 08 / Repository map

| Fichier | Responsabilité |
|---|---|
| public/app.js | Parcours, règles, visualisations, analyse locale |
| lib/api.mjs | Connecteurs publics et contrôles réseau bornés |
| server.mjs | Serveur Node.js local |
| functions/ | Adaptateur Cloudflare Pages |
| tests/ | Tests automatisés |
| scripts/smoke-live.mjs | Recette des intégrations réelles |
| [Architecture](docs/ARCHITECTURE.md) | Diagrammes et frontières de confiance |
| [Sources](docs/SOURCES.md) | Références et statut des intégrations |
| [Démo](docs/DEMO.md) | Scénario et recette |
| [Business](docs/BUSINESS.md) | Marché, positionnement et modèle |

## 09 / Trust & limitations

Produit indépendant, sans affiliation institutionnelle revendiquée. Aucun pentest, accès à la messagerie ou transfert de facture à une IA externe. Le lien entre SIREN et domaine est confirmé par l'utilisateur, pas certifié automatiquement. Le widget 17Cyber, les quotas distribués et la recette complète en production restent à finaliser. Les favicons servent à identifier les sources ; aucun partenariat n'est sous-entendu.

---

<div align="center">

**Vibe Check · Vibe Coding Arena II · Arena 3**

Prévenir · Sensibiliser · Détecter · Réagir

</div>
