import {test} from 'node:test';import assert from 'node:assert/strict';
test('V3 workbench renders its routes and tabs without network',async()=>{
 const nodes=new Map(),events={},listeners={};
 const node=()=>({innerHTML:'',textContent:'',style:{},classList:{add(){},remove(){},toggle(){}},showModal(){},close(){},open:false});
 globalThis.document={querySelector:s=>{if(!nodes.has(s))nodes.set(s,node());return nodes.get(s)},body:node(),addEventListener:(k,fn)=>(events[k]??=[]).push(fn)};
 globalThis.window={addEventListener:(k,fn)=>{listeners[k]=fn},scrollTo(){},scrollY:0};
 globalThis.location={hash:'#overview',origin:'http://localhost:3000'};
 Object.defineProperty(globalThis,'localStorage',{configurable:true,value:{getItem:()=>null,setItem(){}}});
 globalThis.history={replaceState(){}};
 await import('../public/app.js');
 const content=()=>nodes.get('#content').innerHTML;
 assert.match(content(),/Évaluation à commencer/);
 assert.match(content(),/v3-id-map/);
 for(const k of ['ns','mx','spf','dmarc','https','dnssec','hsts','csp'])assert.match(content(),new RegExp('data-control="'+k+'"'));
 assert.match(content(),/v3-id-center/);
 assert.match(nodes.get('#nav').innerHTML,/Identité numérique/);
 assert.match(nodes.get('#nav').innerHTML,/Centre d’urgence/);
 for(const [route,pattern] of [['identity',/Services numériques identifiés/],['prevention',/Lancer le diagnostic/],['risks',/Registre/],['compliance',/Ce qui concerne votre PME/],['assistant',/Analyser maintenant/],['emergency',/PREMIÈRE ACTION/],['passport',/Résumé dirigeant/],['resources',/Sources officielles/]]){location.hash='#'+route;listeners.hashchange();assert.match(content(),pattern,route);}
 location.hash='#identity';listeners.hashchange();
 assert.match(content(),/6 autres contrôles/);
 for(const k of ['dkim','a','caa','headers','mta','tlsrpt'])assert.match(content(),new RegExp('data-control="'+k+'"'));
 const mapNode={dataset:{control:'dmarc'}};
 for(const fn of events.click||[])await fn({target:{closest:s=>s==='button'?mapNode:null}});
 assert.match(nodes.get('#detail').innerHTML,/preuve et documentation/);
 async function tab(route,key,value,pattern){location.hash='#'+route;listeners.hashchange();const b={dataset:{v3tab:key,value}};for(const fn of events.click||[])await fn({target:{closest:s=>s==='button'?b:null}});assert.match(content(),pattern,route+'/'+value);}
 await tab('compliance','compliance','practice',/Mes protections essentielles/);
 await tab('compliance','compliance','finance',/Impact financier|coût pour votre PME/);
 await tab('compliance','compliance','reference',/152 moyens/);
 await tab('assistant','assistant','document',/PDF test/);
 await tab('assistant','assistant','image',/Capture fictive/);
 await tab('assistant','assistant','invoice',/Contrôler un paiement/);
 await tab('passport','passport','proofs',/Aucun justificatif/);
});
