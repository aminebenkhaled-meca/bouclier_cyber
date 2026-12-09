import {test} from 'node:test';
import assert from 'node:assert/strict';
import {DEMO_DATA} from '../public/demo-data.mjs';

test('live demo: prefilled, explicit launch, isolated simulations, workspace restored',async()=>{
 const nodes=new Map(),events={},listeners={},calls=[],writes=[];
 const node=()=>({innerHTML:'',textContent:'',style:{},classList:{add(){},remove(){},toggle(){}},showModal(){this.open=true},close(){this.open=false},open:false});
 globalThis.document={querySelector:s=>{if(!nodes.has(s))nodes.set(s,node());return nodes.get(s)},body:node(),addEventListener:(k,fn)=>(events[k]??=[]).push(fn)};
 globalThis.window={addEventListener:(k,fn)=>{listeners[k]=fn},scrollTo(){},scrollY:0};
 globalThis.location={hash:'#demo-guide',origin:'http://localhost:3000'};
 globalThis.history={replaceState(_a,_b,url){if(url)location.hash=url}};
 Object.defineProperty(globalThis,'localStorage',{configurable:true,value:{getItem:()=>null,setItem(...v){writes.push(v)}}});
 const originalFetch=globalThis.fetch,originalFormData=globalThis.FormData;
 globalThis.FormData=class{constructor(form){this.fields=form.fields}*[Symbol.iterator](){yield* Object.entries(this.fields)}};
 globalThis.fetch=async url=>{
  calls.push(url);
  if(url.startsWith('/api/diagnostic'))return {json:async()=>({domain:DEMO_DATA.diagnostic.domain,at:'2026-12-06T00:00:00Z',records:{spf:{status:0,answers:[{type:16,data:'"v=spf1 -all"'}]}}})};
  if(url.startsWith('/api/company'))return {json:async()=>({name:'FEREST test public',siren:DEMO_DATA.diagnostic.siren})};
  if(url.startsWith('/api/web'))return {json:async()=>({available:false,reason:'Hors périmètre autorisé'})};
  throw Error('Unexpected request '+url);
 };
 try{
  await import('../public/app.js?demo-ferest-test');
  const content=()=>nodes.get('#content').innerHTML;
  async function click(dataset){const b={dataset};for(const fn of events.click||[])await fn({target:{closest:s=>s==='button'||(s==='[data-practice]'&&dataset.practice)?b:null}});listeners.hashchange()}
  assert.match(content(),/448113514/);assert.match(content(),/ferest-energies\.fr/);assert.equal(calls.length,0);
  assert.match(content(),/data-action="guide-next" disabled/);
  const fields={siren:DEMO_DATA.diagnostic.siren,domain:DEMO_DATA.diagnostic.domain,selector:''};
  const form={id:'scan',fields,classList:{add(){},remove(){}},querySelector:()=>node()};
  for(const fn of events.submit||[])await fn({target:form,preventDefault(){}});
  listeners.hashchange();
  assert.equal(calls.length,4);assert.ok(calls.some(u=>u.startsWith('/api/lookalikes?domain=')));assert.match(content(),/FEREST test public/);assert.match(content(),/DIAGNOSTIC PUBLIC RÉEL/);assert.equal(writes.length,0);
  await click({action:'guide-next'});assert.match(content(),/4\/14 réponses/);assert.match(content(),/DONNÉES FICTIVES/);assert.match(content(),/data-action="guide-next" disabled/);assert.match(nodes.get('#workspace').textContent,/Meca Industrie/);
  await click({action:'guide-validate-practice'});await click({action:'guide-next'});
  assert.match(content(),/mecan0rd\.example/);
  for(const fn of events.submit||[])await fn({target:{id:'v3-assist',elements:{content:{value:DEMO_DATA.simulation.email}}},preventDefault(){}});
  assert.match(content(),/9\/13/);await click({action:'guide-next'});
  assert.match(content(),/LT121000011101001000/);assert.match(content(),/DEMO-2026-042/);
  for(const fn of events.submit||[])await fn({target:{id:'fraudform',fields:DEMO_DATA.simulation.payment},preventDefault(){}});
  assert.match(content(),/Suspendre le paiement/);await click({action:'guide-next'});
  assert.match(content(),/PREMIÈRE ACTION/);
  for(const fn of events.change||[])await fn({target:{dataset:{v3step:'0'},checked:true}});
  await click({action:'guide-next'});assert.match(content(),/Résumé dirigeant/);
  await click({action:'guide-next'});assert.match(nodes.get('#detail').innerHTML,/Parcours terminé/);assert.match(nodes.get('#workspace').textContent,/Mon entreprise/);
  assert.equal(writes.length,0);assert.equal(calls.length,4);
 }finally{globalThis.fetch=originalFetch;globalThis.FormData=originalFormData}
});
