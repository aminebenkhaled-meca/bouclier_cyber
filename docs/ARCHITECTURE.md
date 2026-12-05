# Architecture technique

![Architecture Bouclier Cyber](architecture.svg)

Le navigateur exécute les règles et conserve les données de session. Le serveur fournit les données publiques et les ressources fixes. Les documents financiers ne sont pas transmis au serveur.

## Parcours complet de la PME

![Séquence de bout en bout](sequence.svg)

## Frontières de confiance

![Sécurité des données](security.svg)

## Séquence technique des appels
```mermaid
sequenceDiagram
 participant U as Dirigeant de PME
 participant B as Navigateur
 participant C as Pages Functions
 participant G as Recherche entreprises
 participant D as Google DNS
 U->>B: SIREN + domaine confirmé + sélecteur facultatif
 par Identité
 B->>C: GET /api/company
 C->>G: Recherche SIREN exact
 G-->>C: Fiche légale
 and DNS
 B->>C: GET /api/diagnostic
 C->>D: TXT MX NS A AAAA CAA DS
 D-->>C: Réponses DNS / statuts
 and Web
 B->>C: GET /api/web
 C-->>B: HEAD HTTPS HTTP périmètre fixe
 end
 C-->>B: Résultats / erreurs / date
 B->>B: Règles, preuves, couverture, actions
 U->>B: Facture PDF texte / EML / TXT
 B->>B: Extraction locale + MOD97 + comparaison
 B-->>U: Vérification indépendante ou suspension
```
## Données
SIREN : recherche exacte dans API publique, champs minimisés, pas de dirigeants. Domaine : déclaré, pas déduit du SIREN. DNS : réponses brutes et statut. 14 critères : SPF, DMARC, DKIM, MX, NS, A/AAAA, CAA, DNSSEC, HTTPS/TLS, HSTS, CSP, HTTP headers, MTA-STS, TLS-RPT. La couverture documentaire inclut les informations, la couverture pondérée mesure seulement le barème évalué. Absence, erreur, observation et conformité ne sont pas synonymes.
## Sécurité
URLs de sources fixes ; requêtes web limitées à une liste de domaines, avec au plus deux redirections HTTPS dans la même famille de domaine autorisée. Pas de scan de ports. CSP, validation des paramètres, fichiers limités à 5 Mo et 15 pages, PDF.js avec eval désactivé. Pas d'envoi de facture au serveur. Favicons via liste fixe et proxy image ; aucun domaine arbitraire. Quotas distribués, vérification des droits sur marques et validation de la chaîne TLS détaillée restent nécessaires avant exploitation commerciale.
## Évolution interne
ERP/CSV fournisseur approuvé avec double validation, historique des changements, journal signé, SSO et isolation par organisation. Ne jamais apprendre un nouveau RIB automatiquement depuis une facture suspecte.
