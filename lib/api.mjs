const DNS='https://dns.google/resolve';
async function json(url){const r=await fetch(url,{signal:AbortSignal.timeout(7000)});if(!r.ok)throw Error('Service indisponible');return r.json()}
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
 const capture=async (scheme)=>{
  try{
   const r=await fetch(scheme+'://'+domain+'/',{method:'HEAD',redirect:'manual',signal:AbortSignal.timeout(6500),headers:{'User-Agent':'Bouclier-Cyber-Assessment/1.0'}});
   const names=['strict-transport-security','content-security-policy','x-frame-options','x-content-type-options','referrer-policy','permissions-policy'];
   const headers=Object.fromEntries(names.map(n=>[n,(r.headers.get(n)||'').slice(0,2000)]));
   const location=(r.headers.get('location')||'').slice(0,300);
   return {ok:true,status:r.status,headers,location};
  }catch{return {ok:false}}
 };
 const [secure,plain]=await Promise.all([capture('https'),capture('http')]);
 let redirectHttps=false;
 try{const u=new URL(plain.location,'http://'+domain+'/');redirectHttps=[301,302,303,307,308].includes(plain.status)&&u.protocol==='https:'&&WEB_HOSTS.has(u.hostname)}catch{}
 return {available:true,domain,secure,plain:{ok:plain.ok,status:plain.status},redirectHttps,at:new Date().toISOString(),method:'HEAD / · redirections non suivies',certificateExpiry:null};
}

const ICON_DOMAINS=Object.freeze({"17":"17cyber.gouv.fr","API":"recherche-entreprises.api.gouv.fr","ETAT":"annuaire-entreprises.data.gouv.fr","ANSSI":"cyber.gouv.fr","CNIL":"cnil.fr","CYBER":"cybermalveillance.gouv.fr","DNS":"dns.google","NIST":"nist.gov","WEB":"developer.mozilla.org","PDF":"mozilla.github.io","CLOUDFLARE":"cloudflare.com","OVH":"ovhcloud.com","MICROSOFT":"microsoft.com","GOOGLE":"workspace.google.com","MAILCHIMP":"mailchimp.com","MANDRILL":"mailchimp.com","LETSIGNIT":"letsignit.com","BREVO":"brevo.com","GANDI":"gandi.net"});
async function serviceIcon(key){
 if(!Object.prototype.hasOwnProperty.call(ICON_DOMAINS,key))return new Response(null,{status:404});
 const r=await fetch('https://www.google.com/s2/favicons?domain='+encodeURIComponent(ICON_DOMAINS[key])+'&sz=64',{redirect:'follow',signal:AbortSignal.timeout(3500)});
 const type=(r.headers.get('content-type')||'').split(';')[0];
 if(!r.ok||!['image/png','image/jpeg','image/webp','image/x-icon','image/vnd.microsoft.icon'].includes(type))return new Response(null,{status:404});
 const bytes=await r.arrayBuffer();if(bytes.byteLength>131072)return new Response(null,{status:404});
 return new Response(bytes,{headers:{'Content-Type':type,'Cache-Control':'public, max-age=86400','X-Content-Type-Options':'nosniff'}});
}

export async function handle(request){try{const u=new URL(request.url);if(request.method!=='GET')return Response.json({error:'Méthode refusée'},{status:405});if(u.pathname.startsWith('/api/icon/'))return await serviceIcon(u.pathname.slice(10));if(u.pathname.startsWith('/api/pdfjs/'))return await pdfAsset(u.pathname.slice('/api/pdfjs/'.length));if(u.pathname==='/api/web'){const domain=(u.searchParams.get('domain')||'').toLowerCase().trim();if(!validDomain(domain))return Response.json({error:'Domaine invalide'},{status:400});return Response.json(await webCheck(domain),{headers:{'Cache-Control':'public, max-age=120'}})}if(u.pathname==='/api/company'){const s=u.searchParams.get('siren');if(!/^\d{9}$/.test(s||''))return Response.json({error:'SIREN : 9 chiffres requis'},{status:400});const d=await json('https://recherche-entreprises.api.gouv.fr/search?q='+s);const c=d.results?.find(x=>x.siren===s);if(!c)return Response.json({error:'Entreprise introuvable'},{status:404});return Response.json({name:c.nom_complet,siren:c.siren,siret:c.siege?.siret,city:c.siege?.libelle_commune,naf:c.activite_principale,category:c.categorie_entreprise,active:c.etat_administratif==='A',size:c.tranche_effectif_salarie,year:c.annee_tranche_effectif_salarie,source:'API Recherche d’entreprises',at:new Date().toISOString()})}if(u.pathname==='/api/diagnostic'){const domain=(u.searchParams.get('domain')||'').toLowerCase().trim();if(!validDomain(domain))return Response.json({error:'Domaine public invalide'},{status:400});const query=async(name,type)=>{try{const d=await json(DNS+'?name='+encodeURIComponent(name)+'&type='+type);return {status:d.Status,ad:d.AD,answers:(d.Answer||[]).map(x=>({type:x.type,data:x.data,ttl:x.TTL}))}}catch{return {status:null,answers:[]}}};const selector=(u.searchParams.get('selector')||'').trim();if(selector&&!/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i.test(selector))return Response.json({error:'Sélecteur DKIM invalide'},{status:400});const specs=[['spf',domain,'TXT'],['dmarc','_dmarc.'+domain,'TXT'],['mx',domain,'MX'],['ns',domain,'NS'],['a',domain,'A'],['aaaa',domain,'AAAA'],['caa',domain,'CAA'],['mta','_mta-sts.'+domain,'TXT'],['tlsrpt','_smtp._tls.'+domain,'TXT'],['ds',domain,'DS']];if(selector)specs.push(['dkim',selector+'._domainkey.'+domain,'TXT']);const vals=await Promise.all(specs.map(async ([key,n,t])=>[key,await query(n,t)]));return Response.json({domain,selector:selector||null,records:Object.fromEntries(vals),at:new Date().toISOString(),source:'Google Public DNS / DoH'})}return Response.json({error:'Route inconnue'},{status:404})}catch(e){return Response.json({error:'Service externe indisponible. Utilisez le laboratoire.'},{status:502})}}
