// Analyse SPF et DMARC détaillée. Module partagé : le serveur l'utilise pour suivre les
// includes SPF et l'héritage DMARC, le navigateur pour expliquer les résultats.
// Aucun appel réseau ici : la résolution DNS est fournie par l'appelant.

const MULTI_SUFFIXES=new Set(['co.uk','org.uk','ac.uk','gov.uk','me.uk','ltd.uk','plc.uk','com.au','net.au','org.au','co.nz','com.br','com.tn','co.jp','com.cn','co.za','com.mx','com.tr','co.in','co.il','com.sg','com.hk','co.kr','com.ar','com.co','asso.fr','gouv.fr','com.pl','com.es','com.pt','co.at']);
// Domaine organisationnel (approximation sans liste publique complète des suffixes).
export function orgDomain(domain){
 const labels=String(domain||'').toLowerCase().replace(/\.$/,'').split('.').filter(Boolean);
 if(labels.length<=2){return labels.join('.');}
 const n=MULTI_SUFFIXES.has(labels.slice(-2).join('.'))?3:2;
 return labels.slice(-n).join('.');
}
export function txtData(data){return String(data??'').replace(/"\s*"/g,'').replace(/^"|"$/g,'');}
const spfRecords=answers=>(answers||[]).filter(a=>a.type===16).map(a=>txtData(a.data)).filter(v=>/^v=spf1(?:\s|$)/i.test(v));

// ---------- SPF ----------
const LOOKUP_MECHS=new Set(['include','a','mx','ptr','exists']);
export const SPF_LOOKUP_LIMIT=10;
export function parseSpf(record){
 const out={mechanisms:[],includes:[],redirect:null,all:null,lookups:0,errors:[],ptr:false,macros:false};
 for(const term of String(record||'').trim().split(/\s+/).slice(1)){
  if(!term){continue;}
  const mod=/^(redirect|exp)=(.+)$/i.exec(term);
  if(mod){
   if(mod[1].toLowerCase()==='redirect'){out.lookups++;if(/%\{/.test(mod[2])){out.macros=true;}else{out.redirect=mod[2].toLowerCase().replace(/\.$/,'');}}
   continue;
  }
  const m=/^([+?~-]?)(all|include|a|mx|ptr|ip4|ip6|exists)(?:([:/])(.*))?$/i.exec(term);
  if(!m){
   // Un modificateur inconnu est ignoré (RFC 7208, 6) ; tout autre terme rend le SPF invalide.
   if(!/^[a-z][a-z0-9_.-]*=/i.test(term)){out.errors.push('terme non reconnu « '+term.slice(0,40)+' »');}
   continue;
  }
  const q=m[1]||'+',mech=m[2].toLowerCase(),val=m[3]===':'?m[4]:'';
  if(mech==='all'){if(out.all===null){out.all=q;}continue;}
  if(LOOKUP_MECHS.has(mech)){out.lookups++;}
  if(mech==='ptr'){out.ptr=true;}
  if(/%\{/.test(val)){out.macros=true;}
  if(mech==='include'){
   if(!val){out.errors.push('include sans domaine');continue;}
   if(!/%\{/.test(val)){out.includes.push(val.toLowerCase().replace(/\.$/,''));}
  }
  out.mechanisms.push({q,mech,val});
 }
 return out;
}
// Parcourt les includes et la redirection (largeur d'abord), compte les recherches DNS.
export async function spfWalk(domain,resolveTxt,{first=null,maxFetch=10}={}){
 const res={domain,record:null,lookups:0,voids:0,all:null,chain:[],errors:[],complete:true,fetches:0,includes:[]};
 const top=first||await resolveTxt(domain);
 const records=spfRecords(top?.answers);
 if(records.length!==1){res.complete=false;return res;}
 res.record=records[0];
 const p0=parseSpf(res.record);
 res.lookups=p0.lookups;res.includes=p0.includes.slice();res.all=p0.all;
 res.chain.push({domain,record:res.record,depth:0});
 p0.errors.forEach(e=>res.errors.push('SPF de '+domain+' : '+e));
 if(p0.macros){res.complete=false;}
 const seen=new Set([domain]);
 // La redirection n'est suivie que si aucun « all » n'est présent (RFC 7208, 6.1).
 let level=[...p0.includes.map(t=>({target:t,via:'include'})),...(p0.redirect&&p0.all===null?[{target:p0.redirect,via:'redirect'}]:[])];
 let depth=1;
 while(level.length&&depth<=10){
  if(res.lookups>SPF_LOOKUP_LIMIT){break;}
  const todo=[];
  for(const item of level){
   // Include déjà lu (doublon ou boucle) : non relu, le comptage devient un minimum.
   if(seen.has(item.target)){res.duplicates=(res.duplicates||0)+1;continue;}
   seen.add(item.target);
   if(res.fetches>=maxFetch){res.complete=false;continue;}
   res.fetches++;todo.push(item);
  }
  const answers=await Promise.all(todo.map(async item=>[item,await resolveTxt(item.target)]));
  const next=[];
  for(const [item,r] of answers){
   if(r?.status===null||r?.status===undefined||![0,3].includes(r.status)){res.complete=false;continue;}
   const recs=spfRecords(r.answers);
   if(!recs.length){
    if(r.status===3||!(r.answers||[]).length){res.voids++;}
    res.errors.push(item.via+':'+item.target+' ne publie aucun SPF');
    continue;
   }
   if(recs.length>1){res.errors.push(item.target+' publie plusieurs SPF');continue;}
   const p=parseSpf(recs[0]);
   res.lookups+=p.lookups;
   res.chain.push({domain:item.target,record:recs[0],depth,via:item.via});
   p.errors.forEach(e=>res.errors.push('SPF de '+item.target+' : '+e));
   if(p.macros){res.complete=false;}
   if(item.via==='redirect'&&res.all===null){res.all=p.all;}
   next.push(...p.includes.map(t=>({target:t,via:'include'})));
   if(p.redirect&&p.all===null){next.push({target:p.redirect,via:'redirect'});}
  }
  level=next;depth++;
 }
 if(level.length&&res.lookups<=SPF_LOOKUP_LIMIT){res.complete=false;}
 return res;
}
const SENDERS=[[/gandi\.net$/,'Gandi'],[/(?:sendinblue|brevo)\.com$/,'Brevo'],[/(?:_spf\.)?google\.com$/,'Google Workspace'],[/protection\.outlook\.com$/,'Microsoft 365'],[/ovh\.(?:com|net)$/,'OVHcloud'],[/(?:servers\.)?mcsv\.net$|mailchimp/,'Mailchimp'],[/mandrillapp\.com$/,'Mandrill'],[/sendgrid\.net$/,'SendGrid'],[/mailjet\.com$/,'Mailjet'],[/amazonses\.com$/,'Amazon SES'],[/zoho\.(?:com|eu)$/,'Zoho'],[/mailgun\.org$/,'Mailgun'],[/sparkpostmail\.com$/,'SparkPost'],[/hubspotemail\.net$/,'HubSpot'],[/salesforce\.com$/,'Salesforce'],[/ionos\.|1and1\./,'IONOS'],[/o2switch\.net$/,'o2switch'],[/infomaniak\.ch$/,'Infomaniak'],[/protonmail\.ch$/,'Proton']];
export function senderName(host){const h=String(host||'').toLowerCase();return SENDERS.find(([re])=>re.test(h))?.[1]||null;}
const item=(level,text)=>({level,text});
// Synthèse lisible. Les textes évitent les jetons « p= » ou « -all » pour ne pas
// être confondus avec l'enregistrement lui-même.
export function spfAssessment(walk){
 if(!walk?.record){return null;}
 const items=[],p0=parseSpf(walk.record),n=walk.lookups;
 const invalid=[];
 if(n>SPF_LOOKUP_LIMIT){invalid.push(n+' recherches DNS, '+SPF_LOOKUP_LIMIT+' maximum');}
 if(walk.voids>2){invalid.push(walk.voids+' recherches sans réponse, 2 maximum');}
 invalid.push(...walk.errors);
 if(invalid.length){items.push(item('red','SPF invalide : '+invalid[0]+'. Les messageries peuvent ignorer tout le SPF.'));invalid.slice(1,4).forEach(e=>items.push(item('red',e)));}
 const all=walk.all;
 if(all==='+'){items.push(item('red','Tout serveur est autorisé à envoyer pour le domaine.'));}
 else if(all==='?'){items.push(item('orange','Consigne neutre pour les serveurs non listés : aucun rejet demandé.'));}
 else if(all==='~'){items.push(item('orange','Consigne souple : les serveurs non listés sont seulement marqués comme suspects.'));}
 else if(all==='-'){items.push(item('green','Consigne stricte : les serveurs non listés doivent être rejetés.'));}
 else{items.push(item('orange','Aucune consigne finale (all absent) : comportement neutre par défaut.'));}
 if(!invalid.length){items.push(item(n>=9?'orange':'blue','Recherches DNS : '+(walk.duplicates?'au moins ':'')+n+' sur '+SPF_LOOKUP_LIMIT+' autorisées'+(n>=9?' (proche de la limite).':'.')));}
 if(p0.ptr||walk.chain.some(c=>/\sptr(?:[:\s]|$)/i.test(c.record))){items.push(item('orange','Mécanisme ptr présent : déconseillé et lent (RFC 7208).'));}
 const senders=[...new Set(p0.includes.map(h=>senderName(h)?senderName(h)+' ('+h+')':h))];
 const direct=p0.mechanisms.filter(m=>['ip4','ip6','a','mx'].includes(m.mech)).length;
 if(senders.length||direct){items.push(item('blue','Expéditeurs déclarés : '+[...senders,...(direct?[direct+' adresse(s) ou serveur(s) direct(s)']:[])].join(', ')+'.'));}
 if(!walk.complete){items.push(item('blue','Vérification partielle : certains includes n’ont pas pu être lus.'));}
 const status=invalid.length||all==='+'?'bad':all==='-'&&walk.complete?'pass':'warn';
 return {status,items,invalid:invalid.length>0,lookups:n};
}

// ---------- DMARC ----------
const DMARC_TAGS=new Set(['v','p','sp','np','pct','rua','ruf','adkim','aspf','fo','rf','ri','psd','t']);
const POLICIES=new Set(['none','quarantine','reject']);
export function parseDmarc(record){
 const out={tags:{},errors:[],rua:[],ruf:[]};
 const parts=String(record||'').split(';').map(s=>s.trim()).filter(Boolean);
 parts.forEach((part,i)=>{
  const m=/^([a-z]+)\s*=\s*(.*)$/i.exec(part);
  if(!m){out.errors.push('élément illisible « '+part.slice(0,30)+' »');return;}
  const k=m[1].toLowerCase(),v=m[2].trim();
  if(i===0&&!(k==='v'&&/^DMARC1$/i.test(v))){out.errors.push('v=DMARC1 doit être le premier élément');}
  if(!DMARC_TAGS.has(k)){return;}
  if(Object.hasOwn(out.tags,k)){out.errors.push('élément '+k+' répété');}
  out.tags[k]=v;
 });
 const t=out.tags;
 if(!t.p){out.errors.push('politique p absente');}
 else if(!POLICIES.has(t.p.toLowerCase())){out.errors.push('politique p inconnue « '+t.p+' »');}
 for(const k of ['sp','np']){if(t[k]&&!POLICIES.has(t[k].toLowerCase())){out.errors.push('politique '+k+' inconnue « '+t[k]+' »');}}
 if(t.pct!==undefined&&!(/^\d{1,3}$/.test(t.pct)&&Number(t.pct)<=100)){out.errors.push('pct doit être compris entre 0 et 100');}
 for(const k of ['adkim','aspf']){if(t[k]&&!/^[rs]$/i.test(t[k])){out.errors.push(k+' doit valoir r ou s');}}
 for(const k of ['rua','ruf']){
  if(!t[k]){continue;}
  for(const uri of t[k].split(',').map(s=>s.trim()).filter(Boolean)){
   const mm=/^mailto:([^!@\s]+@([a-z0-9.-]+\.[a-z]{2,}))(?:!\d+[kmgt]?)?$/i.exec(uri);
   if(mm){out[k].push({address:mm[1].toLowerCase(),domain:mm[2].toLowerCase()});}else{out.errors.push(k+' : adresse illisible « '+uri.slice(0,40)+' »');}
  }
 }
 return out;
}
// Domaines destinataires de rapports qui doivent publier une autorisation (RFC 7489, 7.1).
export function externalReportDomains(record,domain){
 const own=orgDomain(domain),p=parseDmarc(record);
 return [...new Set([...p.rua,...p.ruf].map(x=>x.domain).filter(d=>orgDomain(d)!==own))].slice(0,2);
}
const POLICY_WORDS={none:'Mode observation : les faux messages ne sont pas bloqués.',quarantine:'Quarantaine : les faux messages sont classés comme suspects.',reject:'Rejet : les faux messages sont refusés.'};
export function dmarcAssessment(record,{domain='',inheritedFrom=null,reports=[]}={}){
 const p=parseDmarc(record),t=p.tags,items=[];
 const apex=!inheritedFrom&&orgDomain(domain)===String(domain).toLowerCase();
 const policy=(inheritedFrom?(t.sp||t.p):t.p)?.toLowerCase()||null;
 if(p.errors.length){items.push(item('red','DMARC invalide : '+p.errors[0]+'.'));p.errors.slice(1,3).forEach(e=>items.push(item('red',e)));}
 if(inheritedFrom){items.push(item('blue','Politique héritée de '+inheritedFrom+' (domaine organisationnel)'+(t.sp?', règle des sous-domaines.':'.')));}
 if(POLICIES.has(policy)){items.push(item(policy==='none'?'orange':policy==='quarantine'?'blue':'green',POLICY_WORDS[policy]));}
 const pct=t.pct===undefined?100:Number(t.pct);
 if(policy&&policy!=='none'&&pct<100){items.push(item('orange','Politique appliquée à '+pct+' % des messages seulement.'));}
 const rank={none:0,quarantine:1,reject:2};
 if(apex&&t.sp&&POLICIES.has(t.sp.toLowerCase())&&rank[t.sp.toLowerCase()]<rank[t.p?.toLowerCase()]){items.push(item('orange','Sous-domaines moins protégés que le domaine principal ('+t.sp.toLowerCase()+').'));}
 if(!p.rua.length){items.push(item('orange','Aucun rapport demandé : impossible de voir qui envoie des e-mails en votre nom.'));}
 else{items.push(item('blue','Rapports envoyés à '+p.rua.map(x=>x.address).join(', ')+'.'));}
 for(const r of reports||[]){
  if(r.authorized===true){items.push(item('blue',r.domain+' accepte de recevoir ces rapports.'));}
  else if(r.authorized===false){items.push(item('orange',r.domain+' n’a pas publié d’autorisation : les rapports risquent de ne pas être envoyés.'));}
 }
 if(/^s$/i.test(t.adkim||'')||/^s$/i.test(t.aspf||'')){items.push(item('blue','Alignement strict demandé ('+[t.adkim&&'DKIM',t.aspf&&'SPF'].filter(Boolean).join(', ')+').'));}
 return {items,policy,pct,invalid:p.errors.length>0,rua:p.rua};
}
// Politique réellement appliquée, lue dans le texte de preuve (direct ou hérité).
export function effectiveDmarc(raw){
 const s=String(raw||'');
 const applied=/Politique appliquée[^:\n]*:\s*(none|quarantine|reject)/i.exec(s);
 const line=s.split('\n').map(l=>l.trim()).find(l=>/^v=DMARC1(?:;|$)/i.test(l));
 const tag=k=>line?new RegExp('(?:^|;)\\s*'+k+'\\s*=\\s*([^;\\s]+)','i').exec(line)?.[1]?.toLowerCase():undefined;
 const pct=tag('pct');
 return {policy:applied?.[1]?.toLowerCase()||tag('p')||null,pct:pct===undefined?100:Number(pct),inherited:Boolean(applied),line:line||null};
}
