# Bouclier Cyber — V3 RC

**Le copilote cybersécurité des TPE et PME sans RSSI.** Détecter, prioriser, expliquer et guider.

[Application publique](https://bouclier-cyber.pages.dev/) (version effectivement déployée) · [Architecture et recette V3](docs/V3.md)

| Pilier | Usage |
|---|---|
| Détection | Identité numérique, diagnostic externe, suivi des risques |
| Prévention | 14 protections prioritaires, actions et corrections |
| Conformité | Orientation NIS2/RGPD, exigences clients, préparation ReCyF |
| Accompagnement | Assistant, fraude au RIB, centre d’urgence, 17Cyber |

Le Passeport Cyber regroupe les résultats et déclarations. Aucune certification ni surveillance automatique.

## Installation

```bash
npm test
npm start
```

Tester le diagnostic sur un domaine autorisé, puis les onglets Conformité, Assistant, Urgence et Passeport. Les exemples sont fictifs. L’OCR natif dépend du navigateur ; l’IA Workers AI est optionnelle et nécessite un binding.

## Documentation antérieure et architecture

Les sections suivantes documentent l’architecture d’origine et les intégrations conservées. Les anciens écrans et barèmes ne décrivent pas exactement la V3.

<div align="center">

<img src="public/shield.svg" width="92" alt="Bouclier">

# Bouclier Cyber

**La cybersécurité accessible aux TPE et PME sans responsable sécurité interne.**

Comprendre son exposition. Former ses équipes. Vérifier avant de payer. Réagir au bon moment.

[![Application](https://img.shields.io/badge/Essayer-Bouclier-087f73)](https://bouclier-cyber.pages.dev/)
![Version](https://img.shields.io/badge/MVP-1.0%20RC-142b36)
![Cible](https://img.shields.io/badge/Cible-TPE%20%2F%20PME-2875cf)

[Application](https://bouclier-cyber.pages.dev/) · **[Démo interactive guidée](https://bouclier-cyber.pages.dev/#demo-guide)** · [Architecture](docs/ARCHITECTURE.md) · [Business](docs/BUSINESS.md) · [Scénario](docs/DEMO.md) · [Sources](docs/SOURCES.md)

</div>

## Version 2 — branche de développement

Score déclaré avec couverture, 14 questions PME, registre de risques chiffré, simulation financière et assistant hybride optionnel. [Méthode et activation AI](docs/V2.md).

[Socle du copilote cyber](docs/V2.md) : registre des risques, historique local, préparation ReCyF et assistant de règles. Fonctionnalités serveur récurrentes encore à développer.

## Notre mission

Une PME sans RSSI doit prendre des décisions de sécurité avec peu de moyens et sans maîtriser les termes techniques. Bouclier transforme les constats observables en actions compréhensibles, sans remplacer un professionnel de la sécurité.

**Notre cible :** les TPE et PME françaises, en particulier leurs dirigeants et responsables administratifs ou achats, sans équipe cyber dédiée.

## Quatre piliers, un seul espace de travail

![Quatre piliers de Bouclier](docs/pillars.svg)

| Pilier | Valeur pour la PME |
|---|---|
| **Prévention** | Identifier les risques visibles, les prestataires et les mesures à examiner. |
| **Sensibilisation** | Apprendre les bons réflexes à travers des microformations. |
| **Détection** | Vérifier les coordonnées bancaires reçues par rapport à une référence approuvée. |
| **Réaction** | Agir rapidement, conserver les preuves et contacter les services compétents. |

Le **Passeport Cyber** relie les constats, les mesures internes déclarées et les actions. Il ne constitue pas une certification.

## Une journée dans une PME

Sophie, dirigeante fictive d'une PME de mécanique de 12 personnes, veut protéger son entreprise sans recruter de RSSI. Elle découvre son exposition grâce à son SIREN et son domaine, sensibilise son équipe à la fraude, puis contrôle une facture de 24 850 € dont les coordonnées bancaires ont changé. Si un paiement est déjà parti, le centre d'urgence lui indique les premières démarches.

[![Démarrer la démonstration guidée](https://img.shields.io/badge/DÉMO_INTERACTIVE-6_étapes_·_sans_compte-087f73?style=for-the-badge)](https://bouclier-cyber.pages.dev/#demo-guide)

Le mode guidé utilise la véritable interface et le moteur de règles, avec une PME et des coordonnées bancaires fictives. Un diagnostic réseau réel est disponible séparément. Aucun virement n'est exécuté.

![Séquence de bout en bout](docs/sequence.svg)

Pour reproduire le diagnostic réel : SIREN **538862277**, domaine **euratechnologies.com** (avec autorisation), ou votre propre domaine. La fiche entreprise provient d'une API publique ; le rattachement du domaine est déclaré, non certifié. Les factures et les trois fournisseurs du laboratoire sont fictifs. Ne jamais effectuer de virement de test.

## Architecture technique

![Architecture générale](docs/architecture.svg)

[Architecture détaillée](docs/ARCHITECTURE.md) · [Séquence](docs/sequence.svg) · [Sécurité](docs/security.svg)

### Services et intégrations

| Source | Rôle | Type |
|---|---|---|
| <img src="docs/icons/api.svg" width="30" alt=""> **[Recherche d’entreprises](https://recherche-entreprises.api.gouv.fr/docs/)** | Identité légale par SIREN | API publique |
| <img src="docs/icons/google.svg" width="27" alt=""> **[Google Public DNS](https://developers.google.com/speed/public-dns/docs/doh/json)** | SPF, DMARC, MX, NS et autres réponses DNS | API DoH |
| <img src="docs/icons/reference.svg" width="30" alt=""> **[HTTP / HTTPS](https://developer.mozilla.org/fr/docs/Web/HTTP)** | Requêtes HEAD sur les domaines autorisés | Contrôle direct |
| <img src="docs/icons/mozilla.svg" width="27" alt=""> **[PDF.js](https://mozilla.github.io/pdf.js/)** | Lecture de PDF textuels dans le navigateur | Bibliothèque locale à l'exécution |
| <img src="docs/icons/jsdelivr.svg" width="27" alt=""> **[jsDelivr](https://www.jsdelivr.com/)** | Distribution de PDF.js et worker | CDN |
| <img src="docs/icons/cloudflare.svg" width="27" alt=""> **[Cloudflare Pages](https://developers.cloudflare.com/pages/)** | Interface publique et API serveur | Hébergement |
| <img src="docs/icons/help.svg" width="30" alt=""> **[17Cyber](https://17cyber.gouv.fr/)** | Orientation en cas d'incident | Lien officiel |
| <img src="docs/icons/reference.svg" width="30" alt=""> **[ANSSI / MesServicesCyber](https://messervices.cyber.gouv.fr/)** | Bonnes pratiques et accompagnement | Références officielles |
| <img src="docs/icons/privacy.svg" width="30" alt=""> **[CNIL](https://www.cnil.fr/)** | Protection des données et démarches | Référence officielle |

Les logos techniques sont issus de Simple Icons. Les services publics sont représentés par des pictogrammes neutres lorsque les droits d'utilisation des logotypes ne sont pas établis. Aucune affiliation ou approbation institutionnelle n'est revendiquée.

### 14 critères de diagnostic

| Messagerie | Domaine & infrastructure | Site Internet |
|---|---|---|
| SPF, DMARC, DKIM, MX, MTA-STS, TLS-RPT | NS, A/AAAA, CAA, DNSSEC | HTTPS/TLS, HSTS, CSP, en-têtes HTTP |

Les résultats observés, les anomalies et les contrôles non confirmés sont distincts. Les vérifications web directes sont réservées aux domaines autorisés ; DKIM requiert un sélecteur. L'expiration TLS, la validation récursive SPF et l'héritage DMARC complet ne sont pas vérifiés exhaustivement.

## Sécurité et confidentialité

![Frontières de confiance](docs/security.svg)

Les factures et IBAN sont traités dans le navigateur. Les API servent à récupérer des données publiques et des ressources techniques. Le référentiel fournisseur du MVP comprend trois entrées fictives, sans accès bancaire ni vérification du titulaire. Le contrôle mathématique et la comparaison ne garantissent pas la légitimité d'un paiement.

## Positionnement et évolution

Bouclier réunit dans une même expérience les contrôles techniques, la sensibilisation, le contrôle fournisseur et l'orientation en cas d'incident. Internet.nl, MonAideCyber, 17Cyber et les solutions spécialisées de paiement sont des alternatives ou compléments, pas des partenaires revendiqués.

Hypothèse commerciale : diagnostic gratuit ; offre PME avec suivi, référentiel privé et rapports ; offre B2B avec connecteurs ERP. Ces fonctionnalités commerciales restent à développer et valider. NIS2 peut constituer une pression contractuelle indirecte via les donneurs d'ordre ; aucune conclusion de conformité automatique n'est revendiquée.

[Business et positionnement](docs/BUSINESS.md)

## Installation et recette

<p><img src="docs/icons/nodedotjs.svg" width="25" alt="Node.js"> &nbsp; Node.js 22+ &nbsp; <img src="docs/icons/javascript.svg" width="25" alt="JavaScript"> &nbsp; JavaScript natif</p>

```bash
git clone https://github.com/aminebenkhaled-meca/bouclier_cyber.git
cd bouclier_cyber
npm test
npm start
```

Ouvrir http://localhost:3000. Dans un second terminal, exécuter `npm run test:live` pour vérifier les six intégrations réseau. Les tests unitaires ne prouvent pas la disponibilité des sources réelles.

Déploiement depuis la racine :

```bash
npx wrangler pages deploy public --project-name=bouclier-cyber --branch=main
```

| Fichier | Responsabilité |
|---|---|
| `public/app.js` | Interface, règles, visualisations, analyse locale |
| `lib/api.mjs` | Connecteurs publics et contrôles bornés |
| `server.mjs`, `functions/` | Exécution locale et Cloudflare |
| `tests/`, `scripts/smoke-live.mjs` | Recette automatisée et tests réseau |
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | Diagrammes et frontières de confiance |
| [docs/SOURCES.md](docs/SOURCES.md) | Sources et statuts des intégrations |
| [docs/DEMO.md](docs/DEMO.md) | Scénario et recette |
| [docs/BUSINESS.md](docs/BUSINESS.md) | Marché et modèle économique |

**État du MVP :** le dernier test réel communiqué avant les correctifs a confirmé SIREN, DNS (10/10 réponses), HTTPS et les deux ressources PDF.js ; la récupération d'icône avait échoué. Les corrections suivantes, les parcours navigateur et les quotas distribués restent à valider. Le widget 17Cyber n'est pas encore intégré.

---

<div align="center">

**Vibe Check · Vibe Coding Arena II · Arena 3 — Shield the Business**

</div>

### Carte d’identité numérique

La vue d’ensemble et la page Identité numérique affichent les huit contrôles principaux autour de l’entreprise. Les six contrôles complémentaires sont accessibles dans les détails. Chaque nœud ouvre la signification, le résultat et la preuve technique. Les couleurs décrivent des signaux observés, pas une certification.
