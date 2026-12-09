import {explainSignals} from './ai.mjs';
import {spfWalk,externalReportDomains,orgDomain,txtData} from '../public/mailauth.mjs';
import {lookalikeCandidates} from '../public/lookalike.mjs';
const DNS='https://dns.google/resolve';
async function json(url){const r=await fetch(url,{signal:AbortSignal.timeout(7000)});if(!r.ok){throw new Error('Service indisponible');}return r.json()}
function validDomain(s){return typeof s==='string'&&s.length<=253&&/^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/i.test(s)&&! /\.(local|internal|localhost|test|invalid)$/i.test(s)}

const PDF_VERSION='4.10.38';
const PDF_FILES=new Set(['pdf.mjs','pdf.worker.mjs']);
async function pdfAsset(name){
 if(!PDF_FILES.has(name))return Response.json({error:'Fichier inconnu'},{status:404});
 const upstream=await fetch('https://cdn.jsdelivr.net/npm/pdfjs-dist@'+PDF_VERSION+'/build/'+name,{redirect:'manual',signal:AbortSignal.timeout(15000)});
 if(upstream.status!==200)return Response.json({error:'Lecteur PDF indisponible'},{status:502});
 return new Response(upstream.body,{headers:{'Content-Type':'text/javascript; charset=utf-8','Cache-Control':'public, max-age=86400','X-Content-Type-Options':'nosniff'}});
}
// Contrôle web ouvert à tout domaine public : chaque hôte visité (domaine demandé et
// redirections) doit résoudre uniquement vers des adresses publiques, en HTTPS, sans port
// ni identifiants. Cloudflare Workers n'atteint pas les réseaux privés ; ce filtre DNS est
// une défense en profondeur et vaut aussi en local.
const WEB_UA={'User-Agent':'Cybereo-Assessment/1.0 (+https://bouclier-cyber.pages.dev)'};
const REDIRECTS=new Set([301,302,303,307,308]);
const MAX_HOPS=3;
export function privateIPv4(ip){
 const p=String(ip).split('.').map(Number);
 if(p.length!==4||p.some(n=>!Number.isInteger(n)||n<0||n>255)){return true;}
 const [a,b,c]=p;
 return a===0||a===10||a===127||a>=224||(a===100&&b>=64&&b<=127)||(a===169&&b===254)||(a===172&&b>=16&&b<=31)||(a===192&&b===168)||(a===192&&b===0&&(c===0||c===2))||(a===198&&(b===18||b===19))||(a===198&&b===51&&c===100)||(a===203&&b===0&&c===113);
}
export function privateIPv6(ip){
 const s=String(ip).toLowerCase();
 if(!s.includes(':')){return true;}
 // Adresses commençant par « :: » (non spécifiée, boucle locale, IPv4 mappée ou compatible) : refusées.
 return s.startsWith('::')||/^f[cd]/.test(s)||/^fe[89ab]/.test(s)||/^ff/.test(s)||s.startsWith('2001:db8')||s.startsWith('64:ff9b:')||s.startsWith('100::');
}
export async function publicAddresses(host){
 const [a,aaaa]=await Promise.all([dnsQuery(host,'A'),dnsQuery(host,'AAAA')]);
 const ips=[...a.answers.filter(x=>x.type===1),...aaaa.answers.filter(x=>x.type===28)].map(x=>String(x.data));
 if(!ips.length){return {ok:false,reason:'Aucune adresse IP publiée pour '+host+'.'};}
 if(ips.some(ip=>ip.includes(':')?privateIPv6(ip):privateIPv4(ip))){return {ok:false,reason:host+' pointe vers une adresse non publique : contrôle web refusé.'};}
 return {ok:true,ips};
}
async function ask(url,signal){
 let r=await fetch(url,{method:'HEAD',redirect:'manual',signal,headers:WEB_UA});
 let method='HEAD';
 if(r.status>=400){
  // Certains serveurs refusent HEAD : une requête GET dont le contenu n'est pas lu.
  const g=await fetch(url,{method:'GET',redirect:'manual',signal,headers:WEB_UA});
  try{await g.body?.cancel()}catch{/* Corps déjà fermé. */}
  r=g;method='GET';
 }
 return {r,method};
}
const HEADER_NAMES=['strict-transport-security','content-security-policy','x-frame-options','x-content-type-options','referrer-policy','permissions-policy'];
async function webCheck(domain){
 const first=await publicAddresses(domain);
 if(!first.ok){return {available:false,reason:first.reason};}
 const checked=new Map([[domain,true]]);
 const hostAllowed=async host=>{if(!checked.has(host)){checked.set(host,validDomain(host)&&(await publicAddresses(host)).ok);}return checked.get(host);};
 const safeUrl=u=>u.protocol==='https:'&&!u.username&&!u.password&&!u.port&&validDomain(u.hostname);
 const capture=async scheme=>{
  let target=new URL(scheme+'://'+domain+'/');const chain=[];
  const signal=AbortSignal.timeout(8000);
  try{
   for(let hop=0;hop<=MAX_HOPS;hop++){
    const {r,method}=await ask(target.href,signal);
    const headers=Object.fromEntries(HEADER_NAMES.map(n=>[n,(r.headers.get(n)||'').slice(0,2000)]));
    const location=(r.headers.get('location')||'').slice(0,300);
    const result={ok:true,status:r.status,method,headers,location,finalUrl:target.origin+target.pathname,finalHost:target.hostname,redirects:chain};
    if(scheme!=='https'||!REDIRECTS.has(r.status)||!location){return result;}
    if(hop===MAX_HOPS){return {...result,redirectBlocked:true,reason:'Trop de redirections.'};}
    let next;try{next=new URL(location,target)}catch{return {...result,redirectBlocked:true,reason:'Redirection illisible.'}}
    if(!safeUrl(next)||next.href===target.href){return {...result,redirectBlocked:true,reason:'Redirection hors HTTPS standard.'};}
    if(!await hostAllowed(next.hostname)){return {...result,redirectBlocked:true,reason:'Redirection vers une adresse non publique refusée.'};}
    chain.push({status:r.status,from:target.origin+target.pathname,to:next.origin+next.pathname});
    target=new URL(next.origin+next.pathname);
   }
  }catch{return {ok:false,redirects:chain}}
  return {ok:false,redirects:chain};
 };
 const [secure,plain]=await Promise.all([capture('https'),capture('http')]);
 let redirectHttps=false;
 try{const u=new URL(plain.location,'http://'+domain+'/');redirectHttps=REDIRECTS.has(plain.status)&&u.protocol==='https:'}catch{/* Une adresse illisible n'est pas une redirection HTTPS. */}
 return {available:true,domain,finalHost:secure.finalHost||domain,secure,plain:{ok:plain.ok,status:plain.status},redirectHttps,at:new Date().toISOString(),method:'HEAD, puis GET sans lecture du contenu si HEAD est refusé · '+MAX_HOPS+' redirections HTTPS maximum vers des adresses publiques',certificateExpiry:null};
}
// Limite simple par adresse cliente (mémoire de l'isolat) : évite d'utiliser l'API comme scanner.
const WEB_RATE=new Map();
const WEB_LIMIT=12;
export function webRateLimited(ip,now=Date.now()){
 const e=WEB_RATE.get(ip);
 if(!e||now-e.start>60000){if(WEB_RATE.size>5000){WEB_RATE.clear();}WEB_RATE.set(ip,{start:now,n:1});return false;}
 e.n++;
 return e.n>WEB_LIMIT;
}

const ICON_DOMAINS=Object.freeze({"17":"17cyber.gouv.fr","API":"recherche-entreprises.api.gouv.fr","ETAT":"annuaire-entreprises.data.gouv.fr","ANSSI":"cyber.gouv.fr","CNIL":"cnil.fr","CYBER":"cybermalveillance.gouv.fr","DNS":"dns.google","NIST":"nist.gov","WEB":"developer.mozilla.org","PDF":"mozilla.github.io","CLOUDFLARE":"cloudflare.com","OVH":"ovhcloud.com","MICROSOFT":"microsoft.com","GOOGLE":"workspace.google.com","MAILCHIMP":"mailchimp.com","MANDRILL":"mailchimp.com","LETSIGNIT":"letsignit.com","BREVO":"brevo.com","GANDI":"gandi.net"});
async function serviceIcon(key){
 if(!Object.hasOwn(ICON_DOMAINS,key))return new Response(null,{status:404});
 const host=ICON_DOMAINS[key];
 const urls=key==='DNS'?['https://www.google.com/favicon.ico','https://www.google.com/s2/favicons?domain=google.com&sz=64']:['https://www.google.com/s2/favicons?domain='+encodeURIComponent(host)+'&sz=64'];
 for(const url of urls){
  try{
   const r=await fetch(url,{redirect:'follow',signal:AbortSignal.timeout(3500)});
   const type=(r.headers.get('content-type')||'').split(';')[0].trim().toLowerCase();
   if(!r.ok||!['image/png','image/jpeg','image/webp','image/x-icon','image/vnd.microsoft.icon','image/gif'].includes(type))continue;
   const bytes=await r.arrayBuffer();if(!bytes.byteLength||bytes.byteLength>131072)continue;
   return new Response(bytes,{headers:{'Content-Type':type,'Cache-Control':'public, max-age=86400','X-Content-Type-Options':'nosniff','X-Bouclier-Icon':'provider'}});
  }catch{/* External favicon unavailable; use another fixed source or local fallback. */}
 }
 const mark=key.slice(0,3);
 const svg='<svg xmlns="http://www.w3.org/2000/svg" width="64" height="64" viewBox="0 0 64 64"><rect width="64" height="64" rx="12" fill="#e1eeec"/><text x="32" y="38" text-anchor="middle" font-family="sans-serif" font-size="16" font-weight="bold" fill="#087f73">'+mark+'</text></svg>';
 return new Response(svg,{headers:{'Content-Type':'image/svg+xml','Cache-Control':'public, max-age=300','X-Content-Type-Options':'nosniff','X-Bouclier-Icon':'fallback'}});
}


function errorResponse(message,status){
 return Response.json({error:message},{status});
}
function requestedDomain(u){return (u.searchParams.get('domain')||'').toLowerCase().trim();}
async function companyResponse(u){
 const s=u.searchParams.get('siren');
 if(!/^\d{9}$/.test(s||'')){return errorResponse('SIREN : 9 chiffres requis',400);}
 const d=await json('https://recherche-entreprises.api.gouv.fr/search?q='+s);
 const c=d.results?.find(x=>x.siren===s);
 if(!c){return errorResponse('Entreprise introuvable',404);}
 return Response.json({name:c.nom_complet,siren:c.siren,siret:c.siege?.siret,city:c.siege?.libelle_commune,naf:c.activite_principale,category:c.categorie_entreprise,active:c.etat_administratif==='A',size:c.tranche_effectif_salarie,year:c.annee_tranche_effectif_salarie,source:'API Recherche d’entreprises',at:new Date().toISOString()});
}
async function dnsQuery(name,type){
 try{
  const d=await json(DNS+'?name='+encodeURIComponent(name)+'&type='+type);
  return {status:d.Status,ad:d.AD,answers:(d.Answer||[]).map(x=>({type:x.type,data:x.data,ttl:x.TTL}))};
 }catch{
  // Network failure is unknown, not evidence of a missing DNS record.
  return {status:null,answers:[]};
 }
}
function dnsSpecs(domain){
 return [['spf',domain,'TXT'],['dmarc','_dmarc.'+domain,'TXT'],['mx',domain,'MX'],['ns',domain,'NS'],['a',domain,'A'],['aaaa',domain,'AAAA'],['caa',domain,'CAA'],['mta','_mta-sts.'+domain,'TXT'],['tlsrpt','_smtp._tls.'+domain,'TXT'],['ds',domain,'DS']];
}
// Sélecteurs DKIM des services les plus courants (Microsoft 365, Google, Brevo, Mailchimp,
// SendGrid, Gandi, Proton, Zoho, Mailjet…). Un sélecteur personnalisé reste possible.
export const DKIM_SELECTORS=['default','selector1','selector2','google','k1','k2','s1','s2','mail','dkim','brevo1','brevo2','gm1','protonmail','zoho','mailjet'];
const hasDkimKey=r=>r.answers.some(a=>a.type===16&&/(?:^|;)\s*p\s*=/i.test(String(a.data).replace(/"\s*"/g,'')));
async function dkimLookup(domain,selector){
 if(selector){return {...await dnsQuery(selector+'._domainkey.'+domain,'TXT'),selector,tried:[selector]};}
 const found=await Promise.all(DKIM_SELECTORS.map(async s=>[s,await dnsQuery(s+'._domainkey.'+domain,'TXT')]));
 const hit=found.find(([,r])=>hasDkimKey(r));
 if(hit){return {...hit[1],selector:hit[0],tried:DKIM_SELECTORS,auto:true};}
 const answered=found.some(([,r])=>[0,3].includes(r.status));
 return {status:answered?3:null,answers:[],selector:null,tried:DKIM_SELECTORS,auto:true};
}
// Détails messagerie : includes SPF (10 lectures maximum), héritage DMARC du domaine
// organisationnel et autorisation des destinataires de rapports externes. Le total
// d'appels reste sous la limite de 50 sous-requêtes d'une fonction Cloudflare gratuite.
const dmarcRecords=r=>(r?.answers||[]).filter(a=>a.type===16).map(a=>txtData(a.data)).filter(v=>/^v=DMARC1(?:;|$)/i.test(v));
async function reportAuthorizations(record,policyDomain){
 return Promise.all(externalReportDomains(record,policyDomain).map(async d=>{
  const r=await dnsQuery(policyDomain+'._report._dmarc.'+d,'TXT');
  return {domain:d,authorized:[0,3].includes(r.status)?r.answers.some(a=>a.type===16&&/^v=DMARC1/i.test(txtData(a.data))):null};
 }));
}
async function mailDetails(domain,records){
 const direct=dmarcRecords(records.dmarc),org=orgDomain(domain);
 const needOrg=!direct.length&&org!==domain&&[0,3].includes(records.dmarc?.status);
 const [spf,orgAnswer,directReports]=await Promise.all([
  spfWalk(domain,n=>dnsQuery(n,'TXT'),{first:records.spf,maxFetch:10}),
  needOrg?dnsQuery('_dmarc.'+org,'TXT'):null,
  direct.length===1?reportAuthorizations(direct[0],domain):[]
 ]);
 let inherited=null,reports=directReports;
 if(orgAnswer&&[0,3].includes(orgAnswer.status)){
  const v=dmarcRecords(orgAnswer);
  inherited={domain:org,record:v.length===1?v[0]:null,multiple:v.length>1};
  if(inherited.record){reports=await reportAuthorizations(inherited.record,org);}
 }
 return {spf,dmarc:{org,inherited,reports}};
}
async function diagnosticResponse(u){
 const domain=requestedDomain(u);
 if(!validDomain(domain)){return errorResponse('Domaine public invalide',400);}
 const selector=(u.searchParams.get('selector')||'').trim();
 if(selector&&!/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i.test(selector)){return errorResponse('Sélecteur DKIM invalide',400);}
 const [vals,dkim]=await Promise.all([Promise.all(dnsSpecs(domain).map(async ([key,n,t])=>[key,await dnsQuery(n,t)])),dkimLookup(domain,selector)]);
 const records=Object.fromEntries(vals);records.dkim=dkim;
 const mail=await mailDetails(domain,records);
 return Response.json({domain,selector:dkim.selector,records,mail,at:new Date().toISOString(),source:'Google Public DNS / DoH'});
}
async function webResponse(u,request){
 const domain=requestedDomain(u);
 if(!validDomain(domain)){return errorResponse('Domaine invalide',400);}
 const ip=request?.headers?.get('cf-connecting-ip')||'local';
 if(webRateLimited(ip)){return Response.json({available:false,reason:'Trop de contrôles web en une minute. Réessayez dans un instant.'},{status:429,headers:{'Retry-After':'60'}});}
 return Response.json(await webCheck(domain),{headers:{'Cache-Control':'public, max-age=120'}});
}
// Domaines sosies : une requête NS par variante (36 au plus), puis MX pour celles qui
// existent (10 au plus). Aucune visite des sites trouvés.
const LOOKALIKE_RATE=new Map();
export function lookalikeRateLimited(ip,now=Date.now()){
 const e=LOOKALIKE_RATE.get(ip);
 if(!e||now-e.start>60000){if(LOOKALIKE_RATE.size>5000){LOOKALIKE_RATE.clear();}LOOKALIKE_RATE.set(ip,{start:now,n:1});return false;}
 e.n++;
 return e.n>4;
}
const nsHosts=r=>(r?.answers||[]).filter(a=>a.type===2).map(a=>String(a.data).toLowerCase().replace(/\.$/,'')).sort();
async function lookalikeResponse(u,request){
 const domain=requestedDomain(u);
 if(!validDomain(domain)){return errorResponse('Domaine invalide',400);}
 const ip=request?.headers?.get('cf-connecting-ip')||'local';
 if(lookalikeRateLimited(ip)){return Response.json({available:false,reason:'Trop de recherches de domaines sosies en une minute. Réessayez dans un instant.'},{status:429,headers:{'Retry-After':'60'}});}
 const candidates=lookalikeCandidates(domain,36);
 const [own,...answers]=await Promise.all([dnsQuery(orgDomain(domain),'NS'),...candidates.map(c=>dnsQuery(c.domain,'NS'))]);
 const ownNs=nsHosts(own).join(' ');
 const existing=candidates.map((c,i)=>({...c,r:answers[i]})).filter(x=>x.r.status===0&&nsHosts(x.r).length||x.r.status===2);
 const unknown=answers.filter(r=>r.status===null).length;
 const withMx=await Promise.all(existing.slice(0,10).map(async x=>{
  const mx=await dnsQuery(x.domain,'MX');
  return {domain:x.domain,kind:x.kind,ns:nsHosts(x.r),dnsError:x.r.status===2,mx:mx.answers.filter(a=>a.type===15).map(a=>String(a.data).toLowerCase().replace(/^\d+\s+/,'').replace(/\.$/,'')),mxKnown:mx.status!==null,sameDns:Boolean(ownNs)&&nsHosts(x.r).join(' ')===ownNs};
 }));
 const found=[...withMx,...existing.slice(10).map(x=>({domain:x.domain,kind:x.kind,ns:nsHosts(x.r),mx:[],mxKnown:false,sameDns:Boolean(ownNs)&&nsHosts(x.r).join(' ')===ownNs}))];
 return Response.json({available:unknown<candidates.length,domain:orgDomain(domain),checked:candidates.length,unknown,found,at:new Date().toISOString(),method:'Google Public DNS : NS de chaque variante, puis MX des domaines existants. Sites non visités.'},{headers:{'Cache-Control':'public, max-age=600'}});
}
const getRoutes=new Map([['/api/lookalikes',lookalikeResponse],['/api/web',webResponse],['/api/company',companyResponse],['/api/diagnostic',diagnosticResponse]]);
export async function handle(request,env={}){
 try{
  const u=new URL(request.url);
  if(u.pathname==='/api/ai/explain'){return explainSignals(request,env);}
  if(request.method!=='GET'){return errorResponse('Méthode refusée',405);}
  if(u.pathname.startsWith('/api/icon/')){return await serviceIcon(u.pathname.slice(10));}
  if(u.pathname.startsWith('/api/pdfjs/')){return await pdfAsset(u.pathname.slice('/api/pdfjs/'.length));}
  const route=getRoutes.get(u.pathname);
  if(route){return await route(u,request);}
  return errorResponse('Route inconnue',404);
 }catch{
  return errorResponse('Service externe indisponible. Utilisez le laboratoire.',502);
 }
}
