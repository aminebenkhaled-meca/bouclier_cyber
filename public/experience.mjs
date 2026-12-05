// Bouclier V3: indice experimental des proprietes publiques observees.
export const OBS_VERSION='observable-3.0';
export const OBS_WEIGHTS={spf:20,dmarc:30,dkim:10,https:15,hsts:5,csp:5,headers:10,dnssec:5};
export function signal(c){
 if(!c||c.status==='unknown')return {value:null,label:'À vérifier'};
 const raw=String(c.raw||'');const out=(value,label)=>({value,label});
 if(c.key==='spf'){
  const lines=raw.split('\n').map(l=>l.trim()).filter(l=>/^v=spf1(?:\s|$)/i.test(l));
  if(c.status==='bad'||lines.length>1||/Aucun SPF publié/i.test(raw))return out(0,'Anomalie de publication');
  if(lines.length===1){if(/\s-all(?:\s|$)/i.test(lines[0]))return out(1,'Politique stricte publiée');if(/\s~all(?:\s|$)/i.test(lines[0]))return out(.5,'Politique souple publiée');if(/\s[+?]?all(?:\s|$)/i.test(lines[0]))return out(0,'Politique permissive publiée');}
  return out(null,'Politique à examiner');
 }
 if(c.key==='dmarc'){
  const lines=raw.split('\n').map(l=>l.trim()).filter(l=>/^v=DMARC1(?:;|$)/i.test(l));
  if(c.status==='bad'||lines.length>1)return out(0,'Anomalie de publication');
  if(lines.length===1){const p=lines[0].match(/(?:^|;)\s*p\s*=\s*(reject|quarantine|none)\s*(?:;|$)/i)?.[1]?.toLowerCase();const pct=lines[0].match(/(?:^|;)\s*pct\s*=\s*(\d+)/i);if(!p)return out(null,'Politique à examiner');if(p==='none')return out(0,'Mode observation');if(pct&&Number(pct[1])!==100)return out(.5,'Application partielle publiée');return out(p==='reject'?1:.5,p==='reject'?'Rejet publié':'Quarantaine publiée');}
  return out(null,'Héritage à vérifier');
 }
 if(c.key==='dkim'){if(/(?:^|;)\s*p\s*=\s*[A-Za-z0-9+/]{20,}/i.test(raw))return out(1,'Clé publiée pour le sélecteur');return out(null,'Signature à confirmer');}
 if(c.key==='https')return /Connexion HTTPS acceptée/i.test(raw)||c.status==='pass'?out(1,'Connexion HTTPS observée'):out(null,'Connexion à confirmer');
 if(c.key==='hsts')return /max-age\s*=\s*[1-9]\d*/i.test(raw)?out(1,'HSTS présent'):['warn','bad'].includes(c.status)?out(0,'HSTS absent ou désactivé'):out(null,'HSTS à vérifier');
 if(c.key==='csp')return ['warn','bad'].includes(c.status)?out(0,'CSP absente sur la réponse'):c.status==='pass'||(c.status==='info'&&raw.trim()&&!/absent|non vérifié|inexploitable/i.test(raw))?out(1,'CSP présente (efficacité non évaluée)'):out(null,'CSP à vérifier');
 if(c.key==='headers')return c.status==='pass'?out(1,'En-têtes ciblés observés'):['warn','bad'].includes(c.status)?out(.5,'En-têtes à examiner'):out(null,'En-têtes à vérifier');
 if(c.key==='dnssec')return c.status==='pass'?out(1,'Réponse authentifiée observée'):out(null,'Chaîne DNSSEC à confirmer');
 return out(null,'Information technique');
}
export function observableIndex(checks=[]){const rows=Object.entries(OBS_WEIGHTS).map(([key,weight])=>({key,weight,...signal(checks.find(c=>c.key===key))}));const known=rows.filter(x=>x.value!==null),coverage=known.reduce((n,x)=>n+x.weight,0),points=known.reduce((n,x)=>n+x.weight*x.value,0);return {version:OBS_VERSION,score:coverage?Math.round(points/coverage*100):null,coverage,lower:Math.round(points),upper:Math.round(points+100-coverage),rows,favorable:known.filter(x=>x.value===1).length,partial:known.filter(x=>x.value===.5).length,adverse:known.filter(x=>x.value===0).length,evaluated:known.length,total:rows.length};}
export const INCIDENTS={
 fraud:['Fraude au virement','Appelez immédiatement votre banque','Demandez si un rappel du virement est possible.',['Appeler la banque pour tenter un rappel du virement.','Appeler le fournisseur via son numéro habituel.','Conserver les e-mails, factures et preuves de paiement.','Contacter l’assureur et vérifier les conditions de plainte.','Solliciter 17Cyber et déposer plainte si applicable.']],
 email:['Messagerie compromise','Contacter le prestataire depuis un appareil sain','Ne poursuivez pas vos échanges sur un compte potentiellement compromis.',['Alerter le prestataire depuis un appareil sain.','Faire sécuriser le compte et révoquer les sessions suspectes.','Vérifier les règles de transfert avec le prestataire.','Prévenir les contacts concernés et préserver les preuves.']],
 phish:['Phishing','Interrompre l’échange','Ne cliquez pas et ne communiquez aucun secret.',['Ne pas ouvrir le lien ou la pièce jointe.','Vérifier l’expéditeur par un canal indépendant.','Si des identifiants ont été saisis, alerter le prestataire.','Conserver le message et solliciter 17Cyber si nécessaire.']],
 ransom:['Rançongiciel','Isoler les équipements touchés du réseau','Préservez les preuves et ne réinstallez pas avant expertise.',['Isoler les équipements touchés du réseau.','Contacter le prestataire spécialisé depuis un appareil sain.','Préserver les preuves et les sauvegardes.','Organiser la continuité d’activité.']],
 data:['Fuite de données','Limiter la fuite et alerter le responsable','Identifier les données et qualifier le risque pour les personnes.',['Limiter la fuite et conserver les preuves.','Identifier les données et personnes concernées.','Évaluer le risque avec le responsable du traitement.','Déterminer les notifications applicables.']],
 site:['Site compromis','Contacter le prestataire web','Limiter l’exposition et préserver les journaux.',['Contacter l’hébergeur et le prestataire web.','Limiter l’exposition et préserver les journaux.','Vérifier les comptes administratifs avec le prestataire.','Faire contrôler la remise en service.']],
 lost:['Appareil perdu ou volé','Prévenir le responsable informatique','Faire sécuriser les accès et qualifier les données accessibles.',['Alerter le responsable informatique.','Faire révoquer les sessions et appliquer les mesures prévues.','Identifier les données accessibles.','Documenter et qualifier les obligations.']]
};
export function incidentProgress(key,done=[]){const total=(INCIDENTS[key]||INCIDENTS.fraud)[3].length,n=new Set(done.filter(i=>Number.isInteger(i)&&i>=0&&i<total)).size;return {n,total,percent:Math.round(n/total*100)};}
export function scopeAdvice(q={}){if(q.sector==='yes'&&q.size==='medium')return 'Vérification NIS2 prioritaire : secteur et taille potentiellement concernés. Confirmer activités, seuils et groupe.';if(q.sector==='no'&&q.size==='small'&&q.special==='no')return 'Hors périmètre direct plausible selon vos réponses. À confirmer avec le service officiel.';return 'Applicabilité NIS2 à confirmer : le SIREN seul ne permet pas de trancher.';}
export function documentHints(t=''){return [['Sauvegardes',/sauvegard|backup/i,'ReCyF 13.1 : vérifier procédures et responsabilités'],['Restauration',/restaur|recovery/i,'ReCyF 13.2 : vérifier le compte rendu du test'],['Accès',/habilitat|authentifi|mot de passe|mfa/i,'ReCyF 10 : vérifier les accès'],['Gestion des incidents',/incident|crise|alerte/i,'ReCyF 12 et 14 : vérifier procédures et contacts'],['Prestataires',/prestataire|fournisseur|sous.traitant/i,'ReCyF 3 : vérifier les engagements']].map(([label,re,action])=>({label,found:re.test(t),action}));}
export function samplePdf(){const stream='BT /F1 14 Tf 50 780 Td (EXEMPLE FICTIF - Nouveau RIB urgent) Tj ET';const objs=['<< /Type /Catalog /Pages 2 0 R >>','<< /Type /Pages /Kids [3 0 R] /Count 1 >>','<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>','<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>','<< /Length '+stream.length+' >>\nstream\n'+stream+'\nendstream'];let s='%PDF-1.4\n',o=[];for(let i=0;i<objs.length;i++){o.push(s.length);s+=(i+1)+' 0 obj\n'+objs[i]+'\nendobj\n'}const x=s.length;return s+'xref\n0 6\n0000000000 65535 f \n'+o.map(n=>String(n).padStart(10,'0')+' 00000 n \n').join('')+'trailer\n<< /Size 6 /Root 1 0 R >>\nstartxref\n'+x+'\n%%EOF\n';}
