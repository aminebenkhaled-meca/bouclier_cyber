// Bouclier V3: indice experimental des proprietes publiques observees.
import {effectiveDmarc} from './mailauth.mjs';
export const OBS_VERSION='observable-3.0';
export const OBS_WEIGHTS={spf:20,dmarc:30,dkim:10,https:15,hsts:5,csp:5,headers:10,dnssec:5};
const observation=(value,label)=>({value,label});
const needsReview=c=>c.status==='warn'||c.status==='bad';
function policyLines(raw,re){return raw.split('\n').map(l=>l.trim()).filter(l=>re.test(l));}
function spfSignal(c,raw){
 const lines=policyLines(raw,/^v=spf1(?:\s|$)/i);
 if(/SPF invalide/i.test(raw)){return observation(0,'SPF invalide');}
 if(c.status==='bad'||lines.length>1||/Aucun SPF publié/i.test(raw)){return observation(0,'Anomalie de publication');}
 if(lines.length!==1){return observation(null,'Politique à examiner');}
 const line=lines[0];
 if(/\s-all(?:\s|$)/i.test(line)){return observation(1,'Politique stricte publiée');}
 if(/\s~all(?:\s|$)/i.test(line)){return observation(.5,'Politique souple publiée');}
 if(/\s[+?]?all(?:\s|$)/i.test(line)){return observation(0,'Politique permissive publiée');}
 return observation(null,'Politique à examiner');
}
function dmarcPolicy(line){
 const p=/(?:^|;)\s*p\s*=\s*(reject|quarantine|none)\s*(?:;|$)/i.exec(line)?.[1]?.toLowerCase();
 const pct=/(?:^|;)\s*pct\s*=\s*(\d+)/i.exec(line);
 if(!p){return observation(null,'Politique à examiner');}
 if(p==='none'){return observation(0,'Mode observation');}
 if(pct&&Number(pct[1])!==100){return observation(.5,'Application partielle publiée');}
 if(p==='reject'){return observation(1,'Rejet publié');}
 return observation(.5,'Quarantaine publiée');
}
function dmarcSignal(c,raw){
 if(/Aucun DMARC publié/i.test(raw)){return observation(0,'Aucune politique publiée');}
 const lines=policyLines(raw,/^v=DMARC1(?:;|$)/i);
 if(/DMARC invalide/i.test(raw)){return observation(0,'DMARC invalide');}
 if(c.status==='bad'||lines.length>1){return observation(0,'Anomalie de publication');}
 const e=effectiveDmarc(raw);
 if(e.inherited){return dmarcPolicy('v=DMARC1; p='+e.policy+'; pct='+e.pct);}
 if(lines.length===1){return dmarcPolicy(lines[0]);}
 return observation(null,'Héritage à vérifier');
}
function dkimSignal(c,raw){
 if(/(?:^|;)\s*p\s*=\s*[a-z0-9+/]{20,}/i.test(raw)){return observation(1,'Clé publiée pour le sélecteur');}
 if(/Clé révoquée/i.test(raw)){return observation(0,'Clé révoquée');}
 if(/sélecteurs courants/i.test(raw)){return observation(null,'Aucune clé sur les sélecteurs courants');}
 return observation(null,'Signature à confirmer');
}
function httpsSignal(c,raw){
 if(c.status==='bad'){return observation(0,'HTTPS indisponible');}
 if(c.status==='warn'){return observation(.5,'HTTPS sans redirection depuis HTTP');}
 if(/Connexion HTTPS acceptée/i.test(raw)||c.status==='pass'){return observation(1,'Connexion HTTPS observée');}
 return observation(null,'Connexion à confirmer');
}
function hstsSignal(c,raw){
 if(/max-age\s*=\s*[1-9]\d*/i.test(raw)){return observation(1,'HSTS présent');}
 if(needsReview(c)){return observation(0,'HSTS absent ou désactivé');}
 return observation(null,'HSTS à vérifier');
}
function cspSignal(c,raw){
 if(needsReview(c)){return observation(0,'CSP absente sur la réponse');}
 const observed=c.status==='info'&&raw.trim()&&!/absent|non vérifié|inexploitable/i.test(raw);
 if(c.status==='pass'||observed){return observation(1,'CSP présente (efficacité non évaluée)');}
 return observation(null,'CSP à vérifier');
}
function headerSignal(c){
 if(c.status==='pass'){return observation(1,'En-têtes ciblés observés');}
 if(needsReview(c)){return observation(.5,'En-têtes à examiner');}
 return observation(null,'En-têtes à vérifier');
}
function dnssecSignal(c,raw){
 if(c.status==='pass'){return observation(1,'Réponse authentifiée observée');}
 if(/Aucun enregistrement DS/i.test(raw)){return observation(0,'DNSSEC non activé');}
 return observation(null,'Chaîne DNSSEC à confirmer');
}
// Bonnes pratiques avancées, hors indice : affichées sans peser sur le score.
function publishedSignal(present,absent){
 return (c,raw)=>{
  if(c.status==='pass'){return observation(1,present);}
  if(/Sans objet/i.test(raw)){return observation(null,'Sans objet');}
  if(c.status==='info'){return observation(.5,absent);}
  return observation(null,'Information technique');
 };
}
function lookalikeSignal(c){
 if(c.status==='pass'){return observation(1,'Aucun sosie repéré');}
 if(c.status==='warn'){return observation(0,'Sosie avec messagerie');}
 if(c.status==='info'){return observation(null,'Domaines proches enregistrés');}
 return observation(null,'Information technique');
}
const signalRules=new Map([['lookalike',lookalikeSignal],['spf',spfSignal],['dmarc',dmarcSignal],['dkim',dkimSignal],['https',httpsSignal],['hsts',hstsSignal],['csp',cspSignal],['headers',headerSignal],['dnssec',dnssecSignal],['caa',publishedSignal('Autorités de certification restreintes','Aucune restriction publiée')],['mta',publishedSignal('MTA-STS publié','MTA-STS non publié')],['tlsrpt',publishedSignal('Rapports TLS publiés','TLS-RPT non publié')]]);
export function signal(c){
 if(!c||c.status==='unknown'){return observation(null,'À vérifier');}
 const rule=signalRules.get(c.key);
 if(rule){return rule(c,String(c.raw||''));}
 return observation(null,'Information technique');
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
export function scopeAdvice(q={}){
 if(q.sector==='yes'&&q.size==='medium'){return 'Vérification NIS2 prioritaire : secteur et taille potentiellement concernés. Confirmer activités, seuils et groupe.';}
 if(q.sector==='no'&&q.size==='small'&&q.special==='no'){return 'Hors périmètre direct plausible selon vos réponses. À confirmer avec le service officiel.';}
 return 'Applicabilité NIS2 à confirmer : le SIREN seul ne permet pas de trancher.';
}
export function documentHints(t=''){return [['Sauvegardes',/sauvegard|backup/i,'ReCyF 13.1 : vérifier procédures et responsabilités'],['Restauration',/restaur|recovery/i,'ReCyF 13.2 : vérifier le compte rendu du test'],['Accès',/habilitat|authentifi|mot de passe|mfa/i,'ReCyF 10 : vérifier les accès'],['Gestion des incidents',/incident|crise|alerte/i,'ReCyF 12 et 14 : vérifier procédures et contacts'],['Prestataires',/prestataire|fournisseur|sous.traitant/i,'ReCyF 3 : vérifier les engagements']].map(([label,re,action])=>({label,found:re.test(t),action}));}
export function samplePdf(){const stream='BT /F1 14 Tf 50 780 Td (EXEMPLE FICTIF - Nouveau RIB urgent) Tj ET';const objs=['<< /Type /Catalog /Pages 2 0 R >>','<< /Type /Pages /Kids [3 0 R] /Count 1 >>','<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>','<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>','<< /Length '+stream.length+' >>\nstream\n'+stream+'\nendstream'];let s='%PDF-1.4\n',o=[];for(let i=0;i<objs.length;i++){o.push(s.length);s+=(i+1)+' 0 obj\n'+objs[i]+'\nendobj\n'}const x=s.length;return s+'xref\n0 6\n0000000000 65535 f \n'+o.map(n=>String(n).padStart(10,'0')+' 00000 n \n').join('')+'trailer\n<< /Size 6 /Root 1 0 R >>\nstartxref\n'+x+'\n%%EOF\n';}
