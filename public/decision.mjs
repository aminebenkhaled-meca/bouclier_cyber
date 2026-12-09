// Bouclier decision support: ordinal, experimental and non-certifying.
export const MODEL='decision-2.2';
export const QUESTIONS=[
 ['inventory','Gouvernance','Savez-vous quels logiciels et équipements sont indispensables à votre activité ?','Lister activités, responsables et systèmes associés.','1.1-EI/EE',7,3],
 ['supplier','Gouvernance','Avez-vous identifié vos prestataires informatiques et leurs engagements de sécurité ?','Recenser les prestataires et revoir les clauses de sécurité.','3.B.1-EI/EE',11,3],
 ['training','Gouvernance','Vos collaborateurs sont-ils sensibilisés régulièrement aux fraudes et au phishing ?','Programmer une sensibilisation et conserver une trace.','4.2-EI/EE',12,3],
 ['departures','Gouvernance','Les accès des salariés qui quittent l’entreprise sont-ils retirés ?','Formaliser le processus arrivée, départ et changement de poste.','4.4-EI/EE',12,4],
 ['watch','Protection','Quelqu’un suit-il les alertes et correctifs de vos logiciels ?','Nommer un responsable de veille et suivre les avis CERT-FR.','5.B.3-EI/EE',13,4],
 ['malware','Protection','Les postes qui reçoivent des fichiers externes disposent-ils d’une protection antimalware ?','Vérifier la protection des postes et son état de mise à jour.','9.6-EI/EE',19,4],
 ['rights','Protection','Les utilisateurs n’ont-ils accès qu’aux ressources nécessaires ?','Revoir les droits avec le prestataire informatique.','10.C.2-EI/EE',21,4],
 ['review','Protection','Les droits d’accès sont-ils revus au moins une fois par an ?','Planifier la revue annuelle des habilitations.','10.C.4-EI/EE',21,3],
 ['incident','Défense','Savez-vous qualifier une alerte et reconnaître un incident ?','Définir un circuit de remontée et de qualification des événements.','12.3-EI/EE',24,4],
 ['backup','Résilience','Avez-vous des procédures de sauvegarde et de restauration ?','Documenter les sauvegardes et les responsabilités.','13.1-EI/EE',26,5],
 ['restore','Résilience','Avez-vous testé une restauration au cours des 12 derniers mois ?','Organiser un test et conserver le compte rendu.','13.2-EI/EE',26,5],
 ['offline','Résilience','Vos sauvegardes sont-elles protégées contre un incident qui pourrait les rendre inutilisables ?','Prévoir une protection adaptée, par exemple une copie hors ligne.','13.3-EI/EE',26,5],
 ['crisis','Résilience','Disposez-vous d’une procédure en cas de crise cyber ?','Préparer les premières actions et les contacts.','14.1-EI/EE',27,4],
 ['contacts','Résilience','Avez-vous une liste de contacts de crise accessible même sans informatique ?','Conserver et actualiser les contacts, avec un support adapté.','14.2-EI/EE',27,3]
];
const values={yes:1,partial:.5,no:0};
export function readiness(answers={}){
 const group=items=>{const total=items.reduce((s,q)=>s+q[6],0),known=items.filter(q=>Object.hasOwn(values,answers[q[0]])),w=known.reduce((s,q)=>s+q[6],0),p=known.reduce((s,q)=>s+q[6]*values[answers[q[0]]],0);return {total:items.length,answered:known.length,coverage:Math.round(w/total*100),score:w?Math.round(p/w*100):null,lower:Math.round(p/total*100),upper:Math.round((p+total-w)/total*100),gaps:known.filter(q=>answers[q[0]]!=='yes').length}};
 return {...group(QUESTIONS),groups:Object.fromEntries(['Gouvernance','Protection','Défense','Résilience'].map(g=>[g,group(QUESTIONS.filter(q=>q[1]===g))]))};
}
function riskLevel(n){
 if(n>=20){return 'Critique';}
 if(n>=12){return 'Élevé';}
 if(n>=6){return 'Modéré';}
 return 'Faible';
}
export function riskNumber(impact,likelihood){
 if(![impact,likelihood].every(x=>Number.isInteger(x)&&x>=1&&x<=5)){return null;}
 const n=impact*likelihood;
 return {impact,likelihood,score:n,level:riskLevel(n)};
}
// Values are initial analyst hypotheses, not measured attack probabilities.
export function technicalRisk(f){const impact=({spf:4,dmarc:4,dkim:4,https:4,dnssec:3,hsts:2,csp:3,headers:2,caa:2,mta:2,tlsrpt:1,lookalike:3})[f.key]||2;const likelihood=f.provisional?2:3;return riskNumber(impact,likelihood)}
export function financial({daily,days,response,loss,turnover,nis,personal}){
 const num=x=>x===''||x==null?null:Number(x);
 const a=[daily,days,response,loss].map(num);const valid=n=>Number.isFinite(n)&&n>=0&&n<=1e12;
 const ca=num(turnover);const known=valid(ca);
 const max=(base,rate)=>known?Math.max(base,ca*rate):null;
 let nisMaximum=null;
 if(nis==='EI'){nisMaximum=max(7e6,.014);}
 if(nis==='EE'){nisMaximum=max(10e6,.02);}
 return {operational:a.every(valid)?a[0]*a[1]+a[2]+a[3]:null,nis:nisMaximum,gdprSecurity:personal==='yes'?max(10e6,.02):null,gdprOther:personal==='yes'?max(20e6,.04):null};
}
export const SIGNALS={
 urgency:{label:'Pression temporelle',reason:'La précipitation peut empêcher une vérification indépendante.',weight:2,action:'Suspendre la décision urgente ; vérifier via un canal connu.'},
 bank:{label:'Changement de coordonnées bancaires',reason:'Une modification de compte peut détourner un paiement.',weight:4,action:'Contre-appeler le fournisseur au numéro déjà enregistré ; ne pas utiliser celui du message.'},
 secret:{label:'Demande de données d’authentification',reason:'Les codes ou mots de passe peuvent permettre une prise de contrôle.',weight:4,action:'Ne communiquer aucun code ; ouvrir le service via son adresse habituelle.'},
 link:{label:'Lien présent',reason:'Le texte seul ne permet pas de confirmer la réputation de la destination.',weight:0,action:'Ne pas ouvrir le lien ; vérifier la destination auprès de la source habituelle.'},
 mismatch:{label:'Domaine Reply-To différent du From',reason:'Une adresse de réponse différente peut rediriger la conversation ; il existe aussi des usages légitimes.',weight:3,action:'Vérifier l’adresse réelle et appeler l’expéditeur via un contact connu.'}
};
const MESSAGE_RULES=[
 ['urgency',/urgent|immédiat|aujourd.hui|dernière chance|sans délai/i],
 ['bank',/nouveau\s+(rib|compte)|chang\w*\s+(de\s+)?(rib|banque|coordonnées bancaires)/i],
 ['secret',/mot de passe|code de vérification|code sms|code otp/i],
 ['link',/https?:\/\/[^\s]+/i]
];
function messageLevel(n){
 if(n>=7){return 'Vérification urgente';}
 if(n>=3){return 'Vigilance renforcée';}
 if(n){return 'Vigilance';}
 return 'Aucun signal simple pondéré';
}
function hasDifferentReplyDomain(t){
 const from=/^(?:from|expéditeur):[^\r\n]*?@([a-z0-9.-]+\.[a-z]{2,})/im.exec(t)?.[1]?.toLowerCase();
 const reply=/^reply-to:[^\r\n]*?@([a-z0-9.-]+\.[a-z]{2,})/im.exec(t)?.[1]?.toLowerCase();
 return Boolean(from&&reply&&from!==reply);
}
export function inspectMessage(text){
 const t=String(text||'').slice(0,20000);
 const ids=MESSAGE_RULES.filter(([,re])=>re.test(t)).map(([key])=>key);
 if(hasDifferentReplyDomain(t)){ids.push('mismatch');}
 const n=ids.reduce((s,k)=>s+SIGNALS[k].weight,0);
 return {ids,score:n,max:13,level:messageLevel(n),signals:ids.map(k=>SIGNALS[k]),actions:[...new Set(ids.map(k=>SIGNALS[k].action)), 'En cas d’incident avéré, conserver les preuves et contacter 17Cyber.']};
}
