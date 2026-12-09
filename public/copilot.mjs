// Bouclier v2: deterministic, conservative evaluation of public observations.
import {effectiveDmarc} from './mailauth.mjs';
export const MODEL_VERSION='external-2.0';
export const WEIGHTS={spf:20,dmarc:30,dkim:10,dnssec:5,https:15,hsts:5,csp:5,headers:10};
const SCORED_STATUS=new Set(['pass','bad','warn']);
const MAIL_RISK_KEYS=new Set(['spf','dmarc']);
const PROVISIONAL_KEYS=new Set(['dkim','dnssec','https','csp','headers']);
const OBSERVED_WEB_KEYS=new Set(['hsts','headers','csp']);
function isWarning(c){return c.status==='bad'||c.status==='warn';}
export function score(checks){
 let total=0,known=0,points=0;
 for(const [key,w] of Object.entries(WEIGHTS)){
  total+=w;
  const c=checks.find(x=>x.key===key);
  if(!c||!SCORED_STATUS.has(c.status)||c.provisional){continue;}
  known+=w;
  if(c.status==='pass'){points+=w;}
 }
 return {version:MODEL_VERSION,coverage:Math.round(known/total*100),observed:known?Math.round(points/known*100):null,score:known/total>=.8?Math.round(points/known*100):null,lower:Math.round(points/total*100),upper:Math.round((points+total-known)/total*100)};
}
function normalizeCheck(c){
 const raw=String(c.raw||'');
 if(c.key==='dmarc'&&c.status==='info'&&/Aucun DMARC direct/i.test(raw)){return {...c,status:'warn',provisional:true};}
 const spfReview=c.key==='spf'&&c.status==='warn'&&!/Aucun SPF publié|\s\+all(?:\s|$)/i.test(raw);
 const dmarcReview=c.key==='dmarc'&&c.status==='warn'&&!/\bp\s*=\s*none\b/i.test(raw);
 return {...c,provisional:PROVISIONAL_KEYS.has(c.key)||spfReview||dmarcReview};
}
export function normalize(checks){return checks.map(normalizeCheck);}
function legacyOpenRisk(old,c,at){
 let status='open',severity='modérée';
 if(old&&old.status!=='resolved'&&old.status!=='declared'){status=old.status;}
 if(!c.provisional&&MAIL_RISK_KEYS.has(c.key)){severity='élevée';}
 return {key:c.key,status,first:old?.first||at,last:at,raw:c.raw,provisional:!!c.provisional,severity};
}
export function reconcile(previous,checks,at){
 const next={...previous};
 for(const c of checks){
  const old=next[c.key];
  if(isWarning(c)){next[c.key]=legacyOpenRisk(old,c,at);}
  else if(old&&c.status==='pass'&&!c.provisional){next[c.key]={...old,status:'resolved',last:at,raw:c.raw};}
 }
 return next;
}
export function analyzeText(value){
 const t=String(value||'');
 const flags=[];
 if(/urgent|immédiat|aujourd.hui|dernière chance/i.test(t)){flags.push('Pression temporelle');}
 if(/nouveau\s+(rib|compte)|chang\w*\s+(de\s+)?(rib|banque|coordonnées bancaires)/i.test(t)){flags.push('Modification bancaire annoncée');}
 if(/mot de passe|code de vérification|code sms/i.test(t)){flags.push('Mention de données d’authentification');}
 if(/https?:\/\/[^\s]+/i.test(t)){flags.push('Lien présent : destination non visitée et réputation non vérifiée');}
 return {flags,level:flags.length?'Vérification nécessaire':'Aucun signal simple détecté — sécurité non établie',actions:['Ne pas cliquer ni payer avant vérification indépendante.','Contacter l’expéditeur via un canal déjà connu.','Conserver les preuves ; contacter 17Cyber si un incident est confirmé.']};
}

export const RECYF=[[1,"Recensement des systèmes d’information",7,"Gouvernance"],[2,"Cadre de gouvernance de la sécurité numérique",8,"Gouvernance"],[3,"Maîtrise de l’écosystème",11,"Gouvernance"],[4,"Sécurité numérique et ressources humaines",12,"Gouvernance"],[5,"Maîtrise des systèmes d’information",13,"Protection"],[6,"Maîtrise des accès physiques",15,"Protection"],[7,"Sécurisation de l’architecture des SI",16,"Protection"],[8,"Sécurisation des accès distants",18,"Protection"],[9,"Protection contre les codes malveillants",19,"Protection"],[10,"Gestion des identités et des accès",20,"Protection"],[11,"Maîtrise de l’administration",22,"Protection"],[12,"Identification et réaction aux incidents",24,"Défense"],[13,"Continuité et reprise d’activité",26,"Résilience"],[14,"Réaction aux crises d’origine cyber",27,"Résilience"],[15,"Exercices, tests et entraînements",29,"Résilience"],[16,"Approche par les risques",30,"Gouvernance"],[17,"Audit de la sécurité des SI",32,"Gouvernance"],[18,"Sécurisation de la configuration",34,"Protection"],[19,"Administration depuis des ressources dédiées",35,"Protection"],[20,"Supervision de la sécurité",37,"Défense"]];

// Metadata transcribed from the provided ReCyF v2.5 working draft, pages 7–38. No full PDF redistributed.
export const MEASURES=[{"id":"1.1-EI/EE","page":7,"objective":1,"ei":true,"ee":true,"ambiguous":false},{"id":"1.2-EI/EE","page":7,"objective":1,"ei":true,"ee":true,"ambiguous":false},{"id":"1.3-EI/EE","page":7,"objective":1,"ei":true,"ee":true,"ambiguous":false},{"id":"2.A.1-EI/EE","page":8,"objective":2,"ei":true,"ee":true,"ambiguous":false},{"id":"2.A.2-EE","page":9,"objective":2,"ei":false,"ee":true,"ambiguous":false},{"id":"2.A.3-EI/EE","page":9,"objective":2,"ei":true,"ee":true,"ambiguous":false},{"id":"2.B.1-EI/EE","page":9,"objective":2,"ei":true,"ee":true,"ambiguous":false},{"id":"2.B.2-EI/EE","page":9,"objective":2,"ei":true,"ee":true,"ambiguous":false},{"id":"2.B.3-EI/EE","page":9,"objective":2,"ei":true,"ee":true,"ambiguous":false},{"id":"2.B.4-EI/EE","page":9,"objective":2,"ei":true,"ee":true,"ambiguous":false},{"id":"2.B.5-EI/EE","page":9,"objective":2,"ei":true,"ee":true,"ambiguous":false},{"id":"2.C.1-EI/EE","page":10,"objective":2,"ei":true,"ee":true,"ambiguous":false},{"id":"2.C.2-EI/EE","page":10,"objective":2,"ei":true,"ee":true,"ambiguous":false},{"id":"2.C.3-EI/EE","page":10,"objective":2,"ei":true,"ee":true,"ambiguous":false},{"id":"3.A.1-EI/EE","page":11,"objective":3,"ei":true,"ee":true,"ambiguous":false},{"id":"3.A.2-EI/EE","page":11,"objective":3,"ei":true,"ee":true,"ambiguous":false},{"id":"3.B.1-EI/EE","page":11,"objective":3,"ei":true,"ee":true,"ambiguous":false},{"id":"3.B.2-EI/EE","page":11,"objective":3,"ei":true,"ee":true,"ambiguous":false},{"id":"4.1-EI/EE","page":12,"objective":4,"ei":true,"ee":true,"ambiguous":false},{"id":"4.2-EI/EE","page":12,"objective":4,"ei":true,"ee":true,"ambiguous":false},{"id":"4.3-EE","page":12,"objective":4,"ei":false,"ee":true,"ambiguous":false},{"id":"4.4-EI/EE","page":12,"objective":4,"ei":true,"ee":true,"ambiguous":false},{"id":"4.5-EI/EE","page":12,"objective":4,"ei":true,"ee":true,"ambiguous":false},{"id":"5.A.1-EI/EE","page":13,"objective":5,"ei":true,"ee":true,"ambiguous":false},{"id":"5.B.1-EE","page":13,"objective":5,"ei":false,"ee":true,"ambiguous":false},{"id":"5.B.2-EI/EE","page":13,"objective":5,"ei":true,"ee":true,"ambiguous":false},{"id":"5.B.3-EI/EE","page":13,"objective":5,"ei":true,"ee":true,"ambiguous":false},{"id":"5.B.4-EI/EE","page":14,"objective":5,"ei":true,"ee":true,"ambiguous":false},{"id":"5.B.5-EE","page":14,"objective":5,"ei":false,"ee":true,"ambiguous":false},{"id":"5.B.6-EI/EE","page":14,"objective":5,"ei":true,"ee":true,"ambiguous":false},{"id":"5.B.7-EI/EE","page":14,"objective":5,"ei":true,"ee":true,"ambiguous":false},{"id":"5.B.8-EI/EE","page":14,"objective":5,"ei":true,"ee":true,"ambiguous":false},{"id":"5.B.9-EI/EE","page":14,"objective":5,"ei":true,"ee":true,"ambiguous":false},{"id":"6.1-EI/EE","page":15,"objective":6,"ei":true,"ee":true,"ambiguous":false},{"id":"6.2-EE","page":15,"objective":6,"ei":false,"ee":true,"ambiguous":false},{"id":"6.3-EE","page":15,"objective":6,"ei":false,"ee":true,"ambiguous":false},{"id":"6.4-EI/EE","page":15,"objective":6,"ei":true,"ee":true,"ambiguous":false},{"id":"7.A.1-EI/EE","page":16,"objective":7,"ei":true,"ee":true,"ambiguous":false},{"id":"7.A.2-EE","page":16,"objective":7,"ei":false,"ee":true,"ambiguous":false},{"id":"7.A.3-EE","page":16,"objective":7,"ei":false,"ee":true,"ambiguous":false},{"id":"7.A.4-EE","page":16,"objective":7,"ei":false,"ee":true,"ambiguous":false},{"id":"7.A.5-EE","page":16,"objective":7,"ei":false,"ee":true,"ambiguous":false},{"id":"7.A.6-EE","page":16,"objective":7,"ei":false,"ee":true,"ambiguous":false},{"id":"7.A.7-EI/EE","page":17,"objective":7,"ei":true,"ee":true,"ambiguous":false},{"id":"7.A.8-EE","page":17,"objective":7,"ei":false,"ee":true,"ambiguous":false},{"id":"7.B.1-EI/EE","page":17,"objective":7,"ei":true,"ee":true,"ambiguous":false},{"id":"7.B.2-EE","page":17,"objective":7,"ei":false,"ee":true,"ambiguous":false},{"id":"7.B.3-EI/EE","page":17,"objective":7,"ei":true,"ee":true,"ambiguous":false},{"id":"7.B.4-EI/EE","page":17,"objective":7,"ei":true,"ee":true,"ambiguous":false},{"id":"7.B.5-EI/EE","page":17,"objective":7,"ei":true,"ee":true,"ambiguous":false},{"id":"8.1-EI/EE","page":18,"objective":8,"ei":true,"ee":true,"ambiguous":false},{"id":"8.2-EI/EE","page":18,"objective":8,"ei":true,"ee":true,"ambiguous":false},{"id":"8.3-EE","page":18,"objective":8,"ei":false,"ee":true,"ambiguous":false},{"id":"8.4-EE","page":18,"objective":8,"ei":false,"ee":true,"ambiguous":false},{"id":"8.5-EE","page":18,"objective":8,"ei":false,"ee":true,"ambiguous":false},{"id":"9.1-EI/EE","page":19,"objective":9,"ei":true,"ee":true,"ambiguous":false},{"id":"9.2-EE","page":19,"objective":9,"ei":false,"ee":true,"ambiguous":false},{"id":"9.3-EI/EE","page":19,"objective":9,"ei":true,"ee":true,"ambiguous":false},{"id":"9.4-EE","page":19,"objective":9,"ei":false,"ee":true,"ambiguous":false},{"id":"9.5-EI/EE","page":19,"objective":9,"ei":true,"ee":true,"ambiguous":false},{"id":"9.6-EI/EE","page":19,"objective":9,"ei":true,"ee":true,"ambiguous":false},{"id":"9.7-EI/EE","page":19,"objective":9,"ei":true,"ee":true,"ambiguous":false},{"id":"10.A.1-EI/EE","page":20,"objective":10,"ei":true,"ee":true,"ambiguous":false},{"id":"10.A.2-EI/EE","page":20,"objective":10,"ei":true,"ee":true,"ambiguous":false},{"id":"10.A.3-EI/EE","page":20,"objective":10,"ei":true,"ee":true,"ambiguous":false},{"id":"10.A.4-EI/EE","page":20,"objective":10,"ei":true,"ee":true,"ambiguous":false},{"id":"10.A.5-EI/EE","page":20,"objective":10,"ei":true,"ee":true,"ambiguous":false},{"id":"10.A.6-EI/EE","page":20,"objective":10,"ei":true,"ee":true,"ambiguous":false},{"id":"10.B.1-EI/EE","page":20,"objective":10,"ei":true,"ee":true,"ambiguous":false},{"id":"10.B.2-EI/EE","page":20,"objective":10,"ei":true,"ee":true,"ambiguous":false},{"id":"10.B.3-EI/EE","page":20,"objective":10,"ei":true,"ee":true,"ambiguous":false},{"id":"10.B.4-EI/EE","page":21,"objective":10,"ei":true,"ee":true,"ambiguous":false},{"id":"10.B.5-EI/EE","page":21,"objective":10,"ei":true,"ee":true,"ambiguous":false},{"id":"10.B.6-EI/EE","page":21,"objective":10,"ei":true,"ee":true,"ambiguous":false},{"id":"10.B.7-EE","page":21,"objective":10,"ei":false,"ee":true,"ambiguous":false},{"id":"10.C.1-EI/EE","page":21,"objective":10,"ei":true,"ee":true,"ambiguous":false},{"id":"10.C.2-EI/EE","page":21,"objective":10,"ei":true,"ee":true,"ambiguous":false},{"id":"10.C.3-EI/EE","page":21,"objective":10,"ei":true,"ee":true,"ambiguous":false},{"id":"10.C.4-EI/EE","page":21,"objective":10,"ei":true,"ee":true,"ambiguous":false},{"id":"11.A.1-EI/EE","page":22,"objective":11,"ei":true,"ee":true,"ambiguous":false},{"id":"11.A.2-EI/EE","page":22,"objective":11,"ei":true,"ee":true,"ambiguous":false},{"id":"11.A.3-EI/EE","page":22,"objective":11,"ei":true,"ee":true,"ambiguous":false},{"id":"11.A.4-EE","page":22,"objective":11,"ei":false,"ee":true,"ambiguous":false},{"id":"11.A.5-EI/EE","page":22,"objective":11,"ei":true,"ee":true,"ambiguous":false},{"id":"11.A.6-EE","page":22,"objective":11,"ei":false,"ee":true,"ambiguous":false},{"id":"11.A.7-EE","page":22,"objective":11,"ei":false,"ee":true,"ambiguous":false},{"id":"11.B.1-EI/EE","page":23,"objective":11,"ei":true,"ee":true,"ambiguous":false},{"id":"11.B.2-EE","page":23,"objective":11,"ei":false,"ee":true,"ambiguous":false},{"id":"11.B.3-EE","page":23,"objective":11,"ei":false,"ee":true,"ambiguous":false},{"id":"11.B.4-EE","page":23,"objective":11,"ei":false,"ee":true,"ambiguous":false},{"id":"11.B.5-EE","page":23,"objective":11,"ei":false,"ee":true,"ambiguous":false},{"id":"11.B.6-EE","page":23,"objective":11,"ei":false,"ee":true,"ambiguous":false},{"id":"11.B.7-EE","page":23,"objective":11,"ei":false,"ee":true,"ambiguous":false},{"id":"12.1-EE","page":24,"objective":12,"ei":false,"ee":true,"ambiguous":false},{"id":"12.2-EE","page":24,"objective":12,"ei":false,"ee":true,"ambiguous":false},{"id":"12.3-EI/EE","page":24,"objective":12,"ei":true,"ee":true,"ambiguous":false},{"id":"12.4-EE","page":24,"objective":12,"ei":false,"ee":true,"ambiguous":false},{"id":"12.5-EE","page":24,"objective":12,"ei":false,"ee":true,"ambiguous":false},{"id":"12.6-EI/EE","page":25,"objective":12,"ei":false,"ee":true,"ambiguous":true},{"id":"12.7-EE","page":25,"objective":12,"ei":false,"ee":true,"ambiguous":false},{"id":"13.1-EI/EE","page":26,"objective":13,"ei":true,"ee":true,"ambiguous":false},{"id":"13.2-EI/EE","page":26,"objective":13,"ei":true,"ee":true,"ambiguous":false},{"id":"13.3-EI/EE","page":26,"objective":13,"ei":true,"ee":true,"ambiguous":false},{"id":"13.4-EE","page":26,"objective":13,"ei":false,"ee":true,"ambiguous":false},{"id":"13.5-EI/EE","page":26,"objective":13,"ei":true,"ee":true,"ambiguous":false},{"id":"13.6-EE","page":26,"objective":13,"ei":false,"ee":true,"ambiguous":false},{"id":"13.7-EE","page":26,"objective":13,"ei":false,"ee":true,"ambiguous":false},{"id":"14.1-EI/EE","page":27,"objective":14,"ei":true,"ee":true,"ambiguous":false},{"id":"14.2-EI/EE","page":27,"objective":14,"ei":true,"ee":true,"ambiguous":false},{"id":"14.3-EI/EE","page":27,"objective":14,"ei":true,"ee":true,"ambiguous":false},{"id":"14.4-EI/EE","page":27,"objective":14,"ei":true,"ee":true,"ambiguous":false},{"id":"14.5-EE","page":27,"objective":14,"ei":true,"ee":true,"ambiguous":true},{"id":"14.6-EE","page":27,"objective":14,"ei":false,"ee":true,"ambiguous":false},{"id":"14.7-EE","page":27,"objective":14,"ei":false,"ee":true,"ambiguous":false},{"id":"14.8-EE","page":28,"objective":14,"ei":false,"ee":true,"ambiguous":false},{"id":"14.9-EE","page":28,"objective":14,"ei":false,"ee":true,"ambiguous":false},{"id":"14.10-EE","page":28,"objective":14,"ei":false,"ee":true,"ambiguous":false},{"id":"15.1-EI/EE","page":29,"objective":15,"ei":true,"ee":true,"ambiguous":false},{"id":"15.2-EE","page":29,"objective":15,"ei":false,"ee":true,"ambiguous":false},{"id":"15.3-EE","page":29,"objective":15,"ei":false,"ee":true,"ambiguous":false},{"id":"15.4-EE","page":29,"objective":15,"ei":false,"ee":true,"ambiguous":false},{"id":"16.1-EE","page":30,"objective":16,"ei":false,"ee":true,"ambiguous":false},{"id":"16.2-EE","page":31,"objective":16,"ei":false,"ee":true,"ambiguous":false},{"id":"16.3-EE","page":31,"objective":16,"ei":false,"ee":true,"ambiguous":false},{"id":"16.4-EE","page":31,"objective":16,"ei":false,"ee":true,"ambiguous":false},{"id":"17.1-EE","page":32,"objective":17,"ei":false,"ee":true,"ambiguous":false},{"id":"17.2-EE","page":32,"objective":17,"ei":false,"ee":true,"ambiguous":false},{"id":"17.3-EE","page":32,"objective":17,"ei":false,"ee":true,"ambiguous":false},{"id":"17.4-EE","page":32,"objective":17,"ei":false,"ee":true,"ambiguous":false},{"id":"17.5-EE","page":33,"objective":17,"ei":false,"ee":true,"ambiguous":false},{"id":"18.1-EE","page":34,"objective":18,"ei":false,"ee":true,"ambiguous":false},{"id":"18.2-EE","page":34,"objective":18,"ei":false,"ee":true,"ambiguous":false},{"id":"18.3-EE","page":34,"objective":18,"ei":false,"ee":true,"ambiguous":false},{"id":"18.4-EE","page":34,"objective":18,"ei":false,"ee":true,"ambiguous":false},{"id":"19.1-EE","page":35,"objective":19,"ei":false,"ee":true,"ambiguous":false},{"id":"19.2-EE","page":35,"objective":19,"ei":false,"ee":true,"ambiguous":false},{"id":"19.3-EE","page":35,"objective":19,"ei":false,"ee":true,"ambiguous":false},{"id":"19.4-EE","page":35,"objective":19,"ei":false,"ee":true,"ambiguous":false},{"id":"19.5-EE","page":35,"objective":19,"ei":false,"ee":true,"ambiguous":false},{"id":"19.6-EE","page":35,"objective":19,"ei":false,"ee":true,"ambiguous":false},{"id":"19.7-EE","page":35,"objective":19,"ei":false,"ee":true,"ambiguous":false},{"id":"19.8-EE","page":35,"objective":19,"ei":false,"ee":true,"ambiguous":false},{"id":"19.9-EE","page":36,"objective":19,"ei":false,"ee":true,"ambiguous":false},{"id":"19.10-EE","page":36,"objective":19,"ei":false,"ee":true,"ambiguous":false},{"id":"19.11-EE","page":36,"objective":19,"ei":false,"ee":true,"ambiguous":false},{"id":"19.12-EE","page":36,"objective":19,"ei":false,"ee":true,"ambiguous":false},{"id":"20.1-EE","page":37,"objective":20,"ei":false,"ee":true,"ambiguous":false},{"id":"20.2-EE","page":37,"objective":20,"ei":false,"ee":true,"ambiguous":false},{"id":"20.3-EE","page":37,"objective":20,"ei":false,"ee":true,"ambiguous":false},{"id":"20.4-EE","page":38,"objective":20,"ei":false,"ee":true,"ambiguous":false},{"id":"20.5-EE","page":38,"objective":20,"ei":false,"ee":true,"ambiguous":false},{"id":"20.6-EE","page":38,"objective":20,"ei":false,"ee":true,"ambiguous":false}];
export const OBJECTIVE_GUIDANCE=["Lister les activités et systèmes associés","Définir les responsabilités, la politique et le suivi","Recenser les prestataires et dépendances","Organiser la sensibilisation et les accès des collaborateurs","Inventorier et maintenir les équipements et logiciels","Protéger l’accès physique aux équipements","Documenter et sécuriser les réseaux","Sécuriser les accès distants","Maintenir les protections contre les logiciels malveillants","Gérer les identités, habilitations et authentification","Encadrer les opérations d’administration","Organiser la détection et le traitement des incidents","Préparer la continuité et tester la restauration","Préparer la gestion de crise","Organiser les exercices et retours d’expérience","Documenter l’analyse et le traitement des risques","Planifier et suivre les audits","Définir des configurations de sécurité","Séparer les ressources d’administration","Organiser la supervision de sécurité"];
export function measureScope(profile){return MEASURES.filter(m=>profile==='EI'?m.ei||m.ambiguous:true)}
export function progressOf(profile,states={}){const list=measureScope(profile);return {total:list.length,answered:list.filter(m=>['yes','no','partial'].includes(states[m.id])).length,implemented:list.filter(m=>states[m.id]==='yes'&&!m.ambiguous).length,gaps:list.filter(m=>states[m.id]==='no'||states[m.id]==='partial').length,ambiguous:list.filter(m=>m.ambiguous).length}}

const favorable=()=>({state:'favorable'});
const unresolved=()=>({state:'unknown'});
const finding=(state,severity,confidence,priority)=>({state,severity,confidence,priority});
function spfFinding(c,raw){
 if(/Aucun SPF publié/i.test(raw)||c.status==='bad'){return finding('risk','élevée','Observation directe',1);}
 if(/(?:^|\s)-all(?:\s|"|$)/i.test(raw)){return favorable();}
 if(/(?:^|\s)\?all(?:\s|"|$)/i.test(raw)){return finding('risk','modérée','Politique neutre observée (?all)',2);}
 if(c.status==='warn'){return finding('review','modérée',/Recherches DNS/i.test(raw)?'Observation directe, includes vérifiés':'Limitée — SPF récursif non vérifié',2);}
 return null;
}
function dmarcFinding(c,raw){
 const e=effectiveDmarc(raw),how=e.inherited?'Politique héritée observée':'Politique directe observée';
 if(c.status==='bad'||e.policy==='none'){return finding('risk','élevée',how,1);}
 if(e.policy==='reject'||e.policy==='quarantine'){return favorable();}
 if(/Aucun DMARC direct/i.test(raw)){return finding('review','élevée','Limitée — héritage non vérifié',1);}
 return null;
}
function webFinding(c,raw){
 if(isWarning(c)){return finding('review','faible','En-têtes de la réponse observée',3);}
 if(c.status==='pass'||(c.key==='csp'&&c.status==='info'&&!/absent/i.test(raw))){return favorable();}
 return null;
}
function specificFinding(c,raw){
 if(c.key==='spf'){return spfFinding(c,raw);}
 if(c.key==='dmarc'){return dmarcFinding(c,raw);}
 if(c.key==='https'&&c.status==='bad'){return finding('risk','élevée','Observation directe',1);}
 if(c.key==='lookalike'&&c.status==='warn'){return finding('risk','modérée','Observation DNS : domaine proche avec messagerie',2);}
 if(c.key==='dnssec'&&/Aucun enregistrement DS/i.test(raw)){return finding('review','faible','Observation directe : aucun DS publié',3);}
 if(OBSERVED_WEB_KEYS.has(c.key)){return webFinding(c,raw);}
 return null;
}
export function findingSignal(c){
 if(c.status==='unknown'){return unresolved();}
 const specific=specificFinding(c,String(c.raw||''));
 if(specific){return specific;}
 if(c.status==='pass'&&!c.provisional){return favorable();}
 if(isWarning(c)){return finding('review','modérée','Validation complémentaire nécessaire',2);}
 return unresolved();
}
function riskChange(old,changed){
 if(!old){return 'new';}
 if(old.status==='resolved'){return 'reopened';}
 return changed?'changed':'unchanged';
}
function riskStatus(old,changed){
 if(!old||old.status==='resolved'||(old.status==='declared'&&changed)){return 'open';}
 return old.status;
}
function openRisk(old,c,f,at){
 const changed=!old||old.status==='resolved'||old.raw!==c.raw;
 return {...old,key:c.key,status:riskStatus(old,changed),first:old?.first||at,last:at,raw:c.raw,provisional:f.state==='review',severity:f.severity,confidence:f.confidence,priority:f.priority,change:riskChange(old,changed),stale:false};
}
function updateRisk(old,c,f,at){
 if(f.state==='risk'||f.state==='review'){return openRisk(old,c,f,at);}
 if(!old){return undefined;}
 if(f.state==='favorable'){return {...old,last:at,raw:c.raw,status:'resolved',change:old.status==='resolved'?'unchanged':'resolved',stale:false};}
 return {...old,stale:true,change:'unverified'};
}
export function riskRegister(previous,checks,at){
 const out={...previous};
 for(const c of checks){
  const next=updateRisk(out[c.key],c,findingSignal(c),at);
  if(next){out[c.key]=next;}
 }
 return out;
}
export function surfaceSummary(checks){
 const observed=checks.filter(c=>c.status!=='unknown').length;
 const indicators=checks.map(c=>({key:c.key,...findingSignal(c)}));
 return {observed,total:checks.length,favorable:indicators.filter(x=>x.state==='favorable').length,risks:indicators.filter(x=>x.state==='risk').length,review:indicators.filter(x=>x.state==='review').length,unknown:indicators.filter(x=>x.state==='unknown').length};
}
