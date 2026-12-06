export const DEMO_DATA = {
  "schema": "cybereo-demo-v2",
  "diagnostic": {
    "company": "FEREST Énergies",
    "siren": "448113514",
    "domain": "ferest-energies.fr",
    "selector": "",
    "source": "https://annuaire-entreprises.data.gouv.fr/entreprise/448113514"
  },
  "simulation": {
    "company": "Meca Industrie · Démo",
    "preparation": {
      "inventory": "yes",
      "backup": "yes",
      "restore": "no",
      "crisis": "no"
    },
    "email": "From: comptabilite@mecan0rd.example\nReply-To: paiement@example.net\nTo: achats@meca-industrie.example\nSubject: [SIMULATION] Modification urgente du RIB - Facture DEMO-2026-042\n\nEXEMPLE FICTIF - Aucun paiement réel.\n\nBonjour,\nMerci de régler aujourd’hui la facture DEMO-2026-042 de 24 850 EUR. Nouveau RIB : notre compte bancaire a changé.\nMerci de procéder au virement en urgence sur le nouvel IBAN : LT121000011101001000.\n\nCordialement,\nService comptabilité - MecaNord Démo",
    "payment": {
      "supplier": "meca",
      "old": "FR7630006000011234567890189",
      "new": "LT121000011101001000",
      "known": "mecanord.example",
      "sender": "mecan0rd.example",
      "amount": "24850",
      "message": "Merci de payer en urgence aujourd’hui. Nouveau RIB.",
      "fixture": true
    },
    "invoice": "FACTURE FICTIVE — DEMO-2026-042\nFournisseur : MecaNord Démo\nClient : Meca Industrie (fictive)\nMontant TTC : 24 850 EUR\nNouvel IBAN : LT121000011101001000\nExpéditeur : mecan0rd.example\nMerci de payer en urgence aujourd’hui. Nouveau RIB.\nEXEMPLE DE TEST — NE PAS PAYER.",
    "document": "PROCEDURE INTERNE FICTIVE - MECA INDUSTRIE\nLes sauvegardes sont réalisées quotidiennement. Le prestataire informatique est identifié. Le test de restauration n'est pas documenté. Les accès utilisateurs sont à revoir. Il n'existe pas de procédure formalisée de gestion des incidents.\nJeu de test, sans lien avec FEREST Énergies."
  }
};
