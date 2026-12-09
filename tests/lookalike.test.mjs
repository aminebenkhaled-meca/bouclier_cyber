import {test} from 'node:test';
import assert from 'node:assert/strict';
import {lookalikeCandidates,looksAlike} from '../public/lookalike.mjs';
import {handle} from '../lib/api.mjs';

test('variants of ferry-capitain.com cover extensions, hyphen, look-alike letters and typos',()=>{
 const list=lookalikeCandidates('ferry-capitain.com');
 const names=list.map(x=>x.domain);
 assert.ok(list.length<=36&&list.length>=30,String(list.length));
 for(const d of ['ferry-capitain.fr','ferrycapitain.com','fery-capitain.com','ferry-capltain.com','ferry-capitian.com','ferry-captain.com','ferry-cap1tain.com'])assert.ok(names.includes(d),d);
 assert.ok(!names.includes('ferry-capitain.com'));
 assert.equal(new Set(names).size,names.length);
 assert.ok(names.every(d=>/^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.[a-z.]+$/.test(d)),'noms DNS valides');
 assert.equal(lookalikeCandidates('www.ferry-capitain.com')[0].domain,list[0].domain,'variantes du domaine organisationnel');
});

test('look-alike comparison',()=>{
 assert.equal(looksAlike('meca-lndustrie.example','meca-industrie.example'),true);
 assert.equal(looksAlike('ferry-capitain.fr','ferry-capitain.com'),true);
 assert.equal(looksAlike('ferrycapitaln.com','ferry-capitain.com'),true);
 assert.equal(looksAlike('rnicrosoft.com','microsoft.com'),true);
 assert.equal(looksAlike('mail.ferry-capitain.com','ferry-capitain.com'),false,'même domaine organisationnel');
 assert.equal(looksAlike('gandi.net','ferry-capitain.com'),false);
 assert.equal(looksAlike('brevo.com','bravo.fr'),true,'noms courts : une différence tolérée');
 assert.equal(looksAlike('brevo.com','bravi.fr'),false,'noms courts : deux différences refusées');
});

function dnsNet(zone){
 const calls=[];
 return {calls,fetch:async u=>{const url=new URL(u);assert.equal(url.hostname,'dns.google');const name=url.searchParams.get('name'),type=url.searchParams.get('type');calls.push(name+' '+type);const z=zone[name];
  if(z==='fail')return Response.json({Status:2});
  if(!z)return Response.json({Status:3});
  const ans=type==='NS'?(z.ns||[]).map(d=>({type:2,data:d+'.'})):type==='MX'?(z.mx||[]).map(d=>({type:15,data:'10 '+d+'.'})):[];
  return Response.json({Status:0,Answer:ans});}};
}
const req=(d,ip)=>new Request('http://localhost/api/lookalikes?domain='+d,{headers:{'cf-connecting-ip':ip}});

test('lookalike route reports existing variants with mail and stays under 50 DNS calls',async()=>{
 const own=['ns-1.gandi.net','ns-2.gandi.net'];
 const net=dnsNet({'ferry-capitain.com':{ns:own},'ferry-capitain.fr':{ns:own,mx:['spool.mail.gandi.net']},'ferrycapitain.com':{ns:['dns1.registrar.example'],mx:['mx.attaquant.example']},'ferry-capltain.com':{ns:['ns.parking.example']},'fery-capitain.com':'fail'});
 const f=globalThis.fetch;globalThis.fetch=net.fetch;
 try{
  const r=await handle(req('ferry-capitain.com','l1'));
  assert.equal(r.status,200);
  const j=await r.json();
  assert.equal(j.available,true);assert.equal(j.checked,lookalikeCandidates('ferry-capitain.com').length);
  const by=Object.fromEntries(j.found.map(x=>[x.domain,x]));
  assert.deepEqual(Object.keys(by).sort(),['fery-capitain.com','ferry-capitain.fr','ferry-capltain.com','ferrycapitain.com'].sort());
  assert.equal(by['ferry-capitain.fr'].sameDns,true);assert.deepEqual(by['ferry-capitain.fr'].mx,['spool.mail.gandi.net']);
  assert.equal(by['ferrycapitain.com'].sameDns,false);assert.equal(by['ferrycapitain.com'].mx.length,1);
  assert.equal(by['ferry-capltain.com'].mx.length,0);assert.equal(by['fery-capitain.com'].dnsError,true);
  assert.ok(net.calls.length<=50,'sous-requêtes : '+net.calls.length);
  assert.ok(net.calls.every(c=>/ (NS|MX)$/.test(c)),'uniquement NS et MX');
 }finally{globalThis.fetch=f}
});

test('lookalike route validates input and is rate limited',async()=>{
 const f=globalThis.fetch;globalThis.fetch=dnsNet({}).fetch;
 try{
  assert.equal((await handle(req('localhost','l2'))).status,400);
  assert.equal((await handle(req('https%3A%2F%2Fexample.com','l2'))).status,400);
  const s=[];for(let i=0;i<5;i++)s.push((await handle(req('example.com','l3'))).status);
  assert.deepEqual(s,[200,200,200,200,429]);
  assert.equal((await handle(req('example.com','l4'))).status,200);
 }finally{globalThis.fetch=f}
});
