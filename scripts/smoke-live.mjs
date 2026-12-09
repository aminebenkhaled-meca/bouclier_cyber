import assert from 'node:assert/strict';
const base=process.env.BOUCLIER_URL||'http://localhost:3000';
const tests=[
 ['SIREN','/api/company?siren=538862277',async r=>assert.equal((await r.json()).siren,'538862277')],
 ['DNS','/api/diagnostic?domain=euratechnologies.com',async r=>{const d=await r.json();const entries=Object.entries(d.records);console.table(entries.map(([name,v])=>({name,status:v.status,answers:v.answers.length})));assert.ok(entries.every(([,v])=>[0,3].includes(v.status)),'DNS responses incomplete')}],
 ['HTTPS','/api/web?domain=euratechnologies.com',async r=>{const d=await r.json();assert.ok(d.available&&d.secure.ok);console.log('HTTP status:',d.secure.status,'Final URL:',d.secure.finalUrl,'Redirects:',d.secure.redirects?.length||0)}],
 ['HTTPS tout domaine public','/api/web?domain=example.com',async r=>{const d=await r.json();assert.ok(d.available&&d.secure.ok,d.reason);console.log('Domaine hors démo :',d.domain,'HTTP',d.secure.status,'site final',d.finalHost)}],
 ['Web refusé si adresse privée','/api/web?domain=localtest.me',async r=>{const d=await r.json();assert.equal(d.available,false);console.log('Refus :',d.reason)}],
 ['SPF et DMARC détaillés','/api/diagnostic?domain=example.com',async r=>{const d=await r.json();assert.ok(d.mail&&d.mail.spf&&d.mail.dmarc,'détails messagerie absents');console.log('SPF :',d.mail.spf.record,'· recherches DNS',d.mail.spf.lookups,'· complet',d.mail.spf.complete)}],
 ['Domaines sosies','/api/lookalikes?domain=example.com',async r=>{const d=await r.json();assert.ok(d.available,d.reason);assert.ok(d.checked>0);console.log('Variantes testées :',d.checked,'· existantes :',d.found.length,'· sans réponse :',d.unknown)}],
 ['Service icon','/api/icon/DNS',async r=>{assert.match(r.headers.get('content-type')||'',/^image\//);console.log('Icon source:',r.headers.get('x-bouclier-icon'));assert.equal(r.headers.get('x-bouclier-icon'),'provider','Icon fallback is available but provider image was not retrieved')}],
 ['PDF.js','/api/pdfjs/pdf.mjs',async r=>assert.match(r.headers.get('content-type')||'',/javascript/)],
 ['PDF worker','/api/pdfjs/pdf.worker.mjs',async r=>assert.match(r.headers.get('content-type')||'',/javascript/)]
];
const results=await Promise.all(tests.map(async ([name,path,check])=>{try{const r=await fetch(base+path,{signal:AbortSignal.timeout(25000)});assert.ok(r.ok,'HTTP '+r.status);await check(r);return {name,status:'OK'}}catch(e){return {name,status:'FAIL',reason:e.message}}}));
console.table(results);if(results.some(r=>r.status==='FAIL'))process.exitCode=1;
