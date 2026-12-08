import {test} from 'node:test';
import assert from 'node:assert/strict';

// Diagnostic complet d'un domaine réel (réponses simulées, forme identique à l'API).
const TXT=v=>({type:16,data:'"'+v+'"'});
const diagnostic={domain:'ferry-capitain.com',selector:null,at:'2026-12-08T22:24:00Z',records:{
 spf:{status:0,answers:[TXT('brevo-code:9049afc5d63b033d30d912e2e50d4571'),TXT('v=spf1 include:_mailcust.gandi.net ?all')]},
 dmarc:{status:0,answers:[TXT('v=DMARC1; p=none; rua=mailto:rua@dmarc.brevo.com')]},
 mx:{status:0,answers:[{type:15,data:'10 spool.mail.gandi.net.'}]},ns:{status:0,answers:[{type:2,data:'ns1.gandi.net.'}]},
 a:{status:0,answers:[{type:1,data:'185.199.1.10'}]},aaaa:{status:0,answers:[]},caa:{status:0,answers:[]},
 mta:{status:3,answers:[]},tlsrpt:{status:3,answers:[]},ds:{status:0,answers:[]},
 dkim:{status:3,answers:[],selector:null,tried:['default','selector1'],auto:true}}};
const web={available:true,domain:'ferry-capitain.com',finalHost:'ferry-capitain.com',redirectHttps:true,plain:{ok:true,status:301},secure:{ok:true,status:200,method:'HEAD',redirects:[],headers:{'strict-transport-security':'','content-security-policy':'','x-frame-options':'SAMEORIGIN','x-content-type-options':'nosniff','referrer-policy':'','permissions-policy':''}}};

test('real domain: every control conclusive, score shown, partial view when web is missing',async()=>{
 const nodes=new Map(),events={},listeners={};
 const node=()=>({innerHTML:'',textContent:'',style:{},classList:{add(){},remove(){},toggle(){}},showModal(){this.open=true},close(){this.open=false},open:false});
 globalThis.document={querySelector:s=>{if(!nodes.has(s))nodes.set(s,node());return nodes.get(s)},body:node(),addEventListener:(k,fn)=>(events[k]??=[]).push(fn)};
 globalThis.window={addEventListener:(k,fn)=>{listeners[k]=fn},scrollTo(){},scrollY:0};
 globalThis.location={hash:'#prevention',origin:'http://localhost:3000'};
 globalThis.history={replaceState(_a,_b,url){if(url)location.hash=url}};
 Object.defineProperty(globalThis,'localStorage',{configurable:true,value:{getItem:()=>null,setItem(){}}});
 const originalFetch=globalThis.fetch,originalFormData=globalThis.FormData;
 let webAnswer=web;
 globalThis.FormData=class{constructor(form){this.fields=form.fields}*[Symbol.iterator](){yield* Object.entries(this.fields)}};
 globalThis.fetch=async url=>{
  if(url.startsWith('/api/diagnostic'))return {json:async()=>diagnostic};
  if(url.startsWith('/api/web'))return {json:async()=>webAnswer};
  throw Error('Unexpected request '+url);
 };
 try{
  await import('../public/app.js?scan-real-test');
  const content=()=>nodes.get('#content').innerHTML;
  const scan=async()=>{const form={id:'scan',fields:{siren:'',domain:'ferry-capitain.com',selector:''},classList:{add(){},remove(){}},querySelector:()=>node()};for(const fn of events.submit||[])await fn({target:form,preventDefault(){}});listeners.hashchange()};
  await scan();
  const html=content();
  const node_=(k,cl,txt)=>assert.match(html,new RegExp('v3-id-node '+cl+'" data-control="'+k+'"[^]*?'+txt),k);
  node_('spf','red','Anomalie');node_('dmarc','red','Anomalie');node_('https','green','Favorable');
  node_('dnssec','orange','À améliorer');node_('hsts','orange','À améliorer');node_('csp','orange','À améliorer');
  // SPF 0 + DMARC 0 + HTTPS 15 + HSTS 0 + CSP 0 + en-têtes 10 + DNSSEC 0 sur 90 couverts = 28/100.
  assert.match(html,/v3-ring[^>]*><strong>28<small>\/100/);
  assert.match(html,/Couverture 90%/);
  assert.doesNotMatch(html,/v3-id-node muted/);
  // Sans contrôle web : couverture 55 %, pas de score rouge trompeur.
  webAnswer={available:false,reason:'Service web indisponible'};
  await scan();
  assert.match(content(),/propriétés notées · score affiché à partir de 60 % de couverture \(actuellement 55 %\)/);
  assert.doesNotMatch(content(),/v3-ring[^>]*><strong>0<small>\/100/);
 }finally{globalThis.fetch=originalFetch;globalThis.FormData=originalFormData}
});
