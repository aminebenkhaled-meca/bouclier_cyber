# Roadmap — prochaines intégrations

## P0 avant publication
- Tester Cloudflare Pages Functions en production et les API SIREN/DNS. Appliquer rate limiting au niveau Cloudflare, quotas globaux, timeout et politique de confidentialité. Ne pas exposer les routes publiques avant ces vérifications.
- Valider les parcours mobiles avec le jury, l'accessibilité et le QR code de l'URL finale.
- Compléter SPF (syntaxe, recherche DNS, multiples records) et DMARC (syntaxe, héritage via domaine organisationnel, politique et rapports). Ne jamais conseiller de rejet strict sans validation des sources d'envoi.
- Revoir le score avec un professionnel cyber ; afficher couverture et états non vérifiés.
- Scanner le dépôt avec CybeDefend, conserver les résultats, corriger les alertes pertinentes.

## P1
- TLS/HTTPS, HSTS, CSP et autres en-têtes : service isolé Node ou API de contrôle autorisée. Cloudflare Workers ne fournissent pas toutes les capacités node:tls d'un serveur. Protection SSRF, IP validée et épinglée, redirections contrôlées avant toute connexion directe.
- DKIM avec sélecteur connu, DNSSEC, CAA, RDAP, MTA-STS, TLS-RPT, CNAME, SOA. Distinguer preuves, indices et inconnues.
- Fraud Guard : PDF texte local, extraction facultative Claude avec consentement et schéma de sortie, EML, tldts, Levenshtein, contrôles Unicode, IBAN international, SIREN fournisseur. Aucun verdict de propriété bancaire.
- 17Cyber widget officiel après réception du code et validation CSP/confidentialité. Sources ANSSI, CNIL et Cybermalveillance avec attribution. NIS2 : pré-évaluation et exigences des donneurs d'ordre, pas d'avis juridique définitif.
- Passeport client expurgé, version expert, historique avant/après, simulateur, Supplier Trust, délais d'urgence conditionnels et modèles de documents validés.

## P2
- Hébergement interne, SSO, base métier et chiffrement selon besoin, connecteurs ERP/messagerie, surveillance autorisée, AI Firewall.

Principes : aucune attaque, aucun scan intrusif, aucune modification DNS de production, aucun secret dans GitHub. Les règles détectent, l'IA explique, l'humain décide.
