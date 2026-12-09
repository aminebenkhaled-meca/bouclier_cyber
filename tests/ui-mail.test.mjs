import {test} from 'node:test';
import assert from 'node:assert/strict';

// Diagnostic réel simulé avec les détails messagerie et les domaines sosies.
const TXT=v=>({type:16,data:'"'+v+'"'});
const diagnostic={domain:'ferry-capitain.com',selector:'brevo1',at:'2026-12-09T10:00:00Z',records:{
 spf:{status:0,answers:[TXT('brevo-code:abc'),TXT('v=spf1 include:_mailcust.gandi.net ?all')]},
 dmarc:{status:0,answers:[TXT('v=DMARC1; p=none; rua=mailto:rua@dmarc.brevo.com')]},
 mx:{status:0,answers:[{type:15,data:'10 spool.mail.gandi.net.'}]},ns:{status:0,answers:[{type:2,data:'ns-1.gandi.net.'}]},
 a:{status:0,answers:[{type:1,data:'192.0.2.10'}]},aaaa:{status:0,answers:[]},caa:{status:0,answers:[]},
 mta:{status:3,answers:[]},tlsrpt:{status:3,answers:[]},ds:{status:0,answers:[]},
 dkim:{status:0,answers:[TXT('v=DKIM1; k=rsa; p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA')],selector:'brevo1',auto:true}},
 mail:{spf:{domain:'ferry-capitain.com',record:'v=spf1 include:_mailcust.gandi.net ?all',lookups:1,voids:0,all:'?',chain:[],errors:[],complete:true,fetches:1,includes:['_mailcust.gandi.net']},dmarc:{org:'ferry-capitain.com',inherited:null,reports:[{domain:'dmarc.brevo.com',authorized:true}]}}};
const web={available:true,domain:'ferry-capitain.com',finalHost:'ferry-capitain.com',redirectHttps:true,plain:{ok:true,status:301},secure:{ok:true,status:200,method:'HEAD',redirects:[],headers:{'strict-transport-security':'','content-security-policy':'','x-frame-options':'SAMEORIGIN','x-content-type-options':'nosniff','referrer-policy':'','permissions-policy':''}}};
const lookalikes={available:true,domain:'ferry-capitain.com',checked:34,unknown:0,found:[{domain:'ferrycapitain.com',kind:'Tiret supprimé',ns:['dns1.registrar.example'],mx:['mx.attaquant.example'],mxKnown:true,sameDns:false},{domain:'ferry-capitain.fr',kind:'Autre extension',ns:['ns-1.gandi.net'],mx:['spool.mail.gandi.net'],mxKnown:true,sameDns:true}]};

test('real scan shows SPF/DMARC details, look-alike domains and header analysis',async()=>{
 const nodes=new Map(),events={},listeners={};
 const node=()=>({innerHTML:'',textContent:'',value:'',style:{},classList:{add(){},remove(){},toggle(){}},showModal(){this.open=true},close(){this.open=false},open:false});
 globalThis.document={querySelector:s=>{if(!nodes.has(s))nodes.set(s,node());return nodes.get(s)},body:node(),addEventListener:(k,fn)=>(events[k]??=[]).push(fn)};
 globalThis.window={addEventListener:(k,fn)=>{listeners[k]=fn},scrollTo(){},scrollY:0};
 globalThis.location={hash:'#prevention',origin:'http://localhost:3000'};
 globalThis.history={replaceState(_a,_b,url){if(url)location.hash=url}};
 Object.defineProperty(globalThis,'localStorage',{configurable:true,value:{getItem:()=>null,setItem(){}}});
 const originalFetch=globalThis.fetch,originalFormData=globalThis.FormData;
 globalThis.FormData=class{constructor(form){this.fields=form.fields}*[Symbol.iterator](){yield* Object.entries(this.fields)}};
 globalThis.fetch=async url=>{
  if(url.startsWith('/api/diagnostic'))return {json:async()=>diagnostic};
  if(url.startsWith('/api/web'))return {json:async()=>web};
  if(url.startsWith('/api/lookalikes'))return {json:async()=>lookalikes};
  throw Error('Unexpected request '+url);
 };
 try{
  await import('../public/app.js?ui-mail-test');
  const content=()=>nodes.get('#content').innerHTML;
  const click=async dataset=>{const b={dataset};for(const fn of events.click||[])await fn({target:{closest:s=>s==='button'?b:null}});listeners.hashchange()};
  const form={id:'scan',fields:{siren:'',domain:'ferry-capitain.com',selector:''},classList:{add(){},remove(){}},querySelector:()=>node()};
  for(const fn of events.submit||[])await fn({target:form,preventDefault(){}});
  location.hash='#identity';listeners.hashchange();
  const html=content();
  // Domaines sosies : carte dédiée, état orange, domaine à vous signalé.
  assert.match(html,/Domaines qui imitent le vôtre/);
  assert.match(html,/ferrycapitain\.com[^]*?Messagerie active/);
  assert.match(html,/Mêmes serveurs DNS que vous : peut-être à vous/);
  assert.match(html,/<span class="orange">Sosie avec messagerie<\/span>/);
  assert.doesNotMatch(html.match(/v3-id-extra">[^]*?<\/details>/)[0],/data-control="lookalike"/,'pas de doublon dans les autres contrôles');
  // SPF : includes suivis, analyse détaillée dans la fenêtre.
  await click({control:'spf'});
  let d=nodes.get('#detail').innerHTML;
  assert.match(d,/Analyse détaillée/);assert.match(d,/Recherches DNS : 1 sur 10/);assert.match(d,/Gandi \(_mailcust\.gandi\.net\)/);
  await click({control:'dmarc'});
  d=nodes.get('#detail').innerHTML;
  assert.match(d,/Mode observation/);assert.match(d,/dmarc\.brevo\.com accepte de recevoir ces rapports/);
  // Le score est inchangé par les nouveaux contrôles (sosies hors indice).
  location.hash='#overview';listeners.hashchange();
  // Risques : le sosie avec messagerie apparaît.
  location.hash='#risks';listeners.hashchange();
  assert.match(content(),/Domaines qui imitent le vôtre/);
  // Assistant : onglet en-tête, exemple fictif d'usurpation.
  location.hash='#assistant';listeners.hashchange();
  await click({v3tab:'assistant',value:'headers'});
  assert.match(content(),/En-tête d’un e-mail reçu/);assert.match(content(),/value="ferry-capitain\.com"/);
  await click({v3hsample:'spoof'});
  assert.match(content(),/Usurpation de votre adresse/);
  await click({v3hsample:'compromised'});
  assert.match(content(),/Envoyé depuis un vrai compte de votre domaine/);assert.match(content(),/data-action="v3-header-incident"/);
  await click({action:'v3-header-incident'});
  assert.equal(location.hash,'#emergency');assert.match(content(),/Messagerie compromise/);
 }finally{globalThis.fetch=originalFetch;globalThis.FormData=originalFormData}
});
