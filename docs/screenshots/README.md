# Galerie de recette navigateur

Les PNG V3.1 ne sont pas encore générés. Pour les produire, exécuter depuis la racine `npm install --no-save --package-lock=false playwright`, puis `npm run capture:demo`. Edge est utilisé si disponible ; sinon `npx playwright install chromium`.

Le script ouvre la véritable application, exécute les étapes du scénario fictif et enregistre sept captures ainsi qu'un manifeste de provenance. Il met à jour la galerie et le README uniquement après les vérifications. Aucune capture ancienne ou fictivement reconstituée n'est présentée comme une recette V3.1.
