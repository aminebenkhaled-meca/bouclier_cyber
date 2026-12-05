import {explainSignals} from './ai.mjs';
const DNS='https://dns.google/resolve';
async function json(url){const r=await fetch(url,{signal:AbortSignal.timeout(7000)});if(!r.ok){throw new Error('Service indisponible');}return r.json()}
function validDomain(s){return typeof s==='string'&&s.length<=253&&/^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/i.test(s)&&! /\.(local|internal|localhost|test|invalid)$/i.test(s)}

const WEB_HOSTS=new Set(['euratechnologies.com','www.euratechnologies.com','codiva.eu','www.codiva.eu','cyberlab.codiva.eu']);
const PDF_VERSION='4.10.38';
const PDF_FILES=new Set(['pdf.mjs','pdf.worker.mjs']);
async function pdfAsset(name){
 if(!PDF_FILES.has(name))return Response.json({error:'Fichier inconnu'},{status:404});
 const upstream=await fetch('https://cdn.jsdelivr.net/npm/pdfjs-dist@'+PDF_VERSION+'/build/'+name,{redirect:'manual',signal:AbortSignal.timeout(15000)});
 if(upstream.status!==200)return Response.json({error:'Lecteur PDF indisponible'},{status:502});
 return new Response(upstream.body,{headers:{'Content-Type':'text/javascript; charset=utf-8','Cache-Control':'public, max-age=86400','X-Content-Type-Options':'nosniff'}});
}
async function webCheck(domain){
 if(!WEB_HOSTS.has(domain))return {available:false,reason:'Contrôle web direct réservé aux domaines de démonstration autorisés. DNS disponible pour les autres domaines.'};
 const family=domain.replace(/^www\./,'');
 const allowed=u=>u.protocol==='https:'&&WEB_HOSTS.has(u.hostname)&&u.hostname.replace(/^www\./,'')===family&&!u.username&&!u.password&&!u.port;
 const redirectCodes=new Set([301,302,303,307,308]);
 const capture=async (scheme)=>{
  let target=new URL(scheme+'://'+domain+'/'),chain=[];
  const signal=AbortSignal.timeout(6500);
  try{
   for(let hop=0;hop<=2;hop++){
    const r=await fetch(target.href,{method:'HEAD',redirect:'manual',signal,headers:{'User-Agent':'Bouclier-Cyber-Assessment/1.0'}});
    const names=['strict-transport-security','content-security-policy','x-frame-options','x-content-type-options','referrer-policy','permissions-policy'];
    const headers=Object.fromEntries(names.map(n=>[n,(r.headers.get(n)||'').slice(0,2000)]));
    const location=(r.headers.get('location')||'').slice(0,300);
    const result={ok:true,status:r.status,headers,location,finalUrl:target.origin+target.pathname,redirects:chain};
    if(scheme!=='https'||!redirectCodes.has(r.status)||!location||hop===2)return result;
    let next;try{next=new URL(location,target)}catch{return result}
    if(!allowed(next)||next.href===target.href||next.search||next.hash)return {...result,redirectBlocked:true};
    chain.push({status:r.status,from:target.origin+target.pathname,to:next.origin+next.pathname});target=next;
   }
  }catch{return {ok:false,redirects:chain}}
  return {ok:false,redirects:chain};
 };
 const [secure,plain]=await Promise.all([capture('https'),capture('http')]);
 let redirectHttps=false;
 try{const u=new URL(plain.location,'http://'+domain+'/');redirectHttps=redirectCodes.has(plain.status)&&allowed(u)}catch{/* A malformed Location is not an HTTPS redirect. */}
 return {available:true,domain,secure,plain:{ok:plain.ok,status:plain.status},redirectHttps,at:new Date().toISOString(),method:'HEAD · deux redirections HTTPS maximum dans le même domaine autorisé',certificateExpiry:null};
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
function dnsSpecs(domain,selector){
 const specs=[['spf',domain,'TXT'],['dmarc','_dmarc.'+domain,'TXT'],['mx',domain,'MX'],['ns',domain,'NS'],['a',domain,'A'],['aaaa',domain,'AAAA'],['caa',domain,'CAA'],['mta','_mta-sts.'+domain,'TXT'],['tlsrpt','_smtp._tls.'+domain,'TXT'],['ds',domain,'DS']];
 if(selector){specs.push(['dkim',selector+'._domainkey.'+domain,'TXT']);}
 return specs;
}
async function diagnosticResponse(u){
 const domain=requestedDomain(u);
 if(!validDomain(domain)){return errorResponse('Domaine public invalide',400);}
 const selector=(u.searchParams.get('selector')||'').trim();
 if(selector&&!/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i.test(selector)){return errorResponse('Sélecteur DKIM invalide',400);}
 const vals=await Promise.all(dnsSpecs(domain,selector).map(async ([key,n,t])=>[key,await dnsQuery(n,t)]));
 return Response.json({domain,selector:selector||null,records:Object.fromEntries(vals),at:new Date().toISOString(),source:'Google Public DNS / DoH'});
}
async function webResponse(u){
 const domain=requestedDomain(u);
 if(!validDomain(domain)){return errorResponse('Domaine invalide',400);}
 return Response.json(await webCheck(domain),{headers:{'Cache-Control':'public, max-age=120'}});
}
const getRoutes=new Map([['/api/web',webResponse],['/api/company',companyResponse],['/api/diagnostic',diagnosticResponse]]);
export async function handle(request,env={}){
 try{
  const u=new URL(request.url);
  if(u.pathname==='/api/ai/explain'){return explainSignals(request,env);}
  if(request.method!=='GET'){return errorResponse('Méthode refusée',405);}
  if(u.pathname.startsWith('/api/icon/')){return await serviceIcon(u.pathname.slice(10));}
  if(u.pathname.startsWith('/api/pdfjs/')){return await pdfAsset(u.pathname.slice('/api/pdfjs/'.length));}
  const route=getRoutes.get(u.pathname);
  if(route){return await route(u);}
  return errorResponse('Route inconnue',404);
 }catch{
  return errorResponse('Service externe indisponible. Utilisez le laboratoire.',502);
 }
}
