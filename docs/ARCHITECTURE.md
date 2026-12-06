# Architecture V3.1

![Architecture](architecture.svg)

![Séquence](sequence.svg)

![Sécurité](security.svg)

Le navigateur exécute les règles et stocke les données locales. Pages Functions expose les routes company, diagnostic, web, pdfjs, icon et ai/explain. Les sources DNS et SIREN sont publiques ; les contrôles web directs sont limités au périmètre autorisé. L'IA sur demande reçoit uniquement des codes de signaux prédéfinis ; Workers AI / Llama 3.3 70B est activé et testé via l'API en production. Le mode démo isole son état temporaire du registre réel. Aucun stockage serveur privé ni surveillance planifiée.
