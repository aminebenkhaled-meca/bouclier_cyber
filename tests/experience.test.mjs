import {test} from 'node:test';import assert from 'node:assert/strict';import {observableIndex,signal,incidentProgress,scopeAdvice,documentHints,samplePdf} from '../public/experience.mjs';
test('unknown is not a zero security score',()=>{const r=observableIndex([]);assert.equal(r.score,null);assert.equal(r.coverage,0);assert.equal(r.upper,100)});
test('strict published SPF and DMARC give scoped signal with coverage',()=>{const r=observableIndex([{key:'spf',status:'warn',raw:'v=spf1 -all\nValidation récursive non réalisée.'},{key:'dmarc',status:'warn',raw:'v=DMARC1; p=reject; pct=100'}]);assert.equal(r.score,100);assert.equal(r.coverage,50);assert.equal(r.lower,50);assert.equal(r.upper,100)});
test('duplicate SPF and partial DMARC cannot pass',()=>{assert.equal(signal({key:'spf',status:'bad',raw:'v=spf1 -all\nv=spf1 -all'}).value,0);assert.equal(signal({key:'dmarc',status:'warn',raw:'v=DMARC1; p=reject; pct=50'}).value,.5)});
test('missing direct DMARC remains unknown',()=>assert.equal(signal({key:'dmarc',status:'info',raw:'Aucun DMARC direct observé'}).value,null));
test('incident progress counts unique valid actions',()=>assert.deepEqual(incidentProgress('fraud',[0,0,1,99]),{n:2,total:5,percent:40}));
test('NIS2 orientation is conditional',()=>assert.match(scopeAdvice({sector:'no',size:'small',special:'no'}),/plausible/));
test('document hints only match themes',()=>{const r=documentHints('Sauvegardes quotidiennes');assert.equal(r[0].found,true);assert.equal(r[1].found,false)});
test('sample PDF xref offset is valid',()=>{const p=samplePdf(),x=Number(p.match(/startxref\n(\d+)/)[1]);assert.equal(p.slice(x,x+4),'xref')});
test('every control gets a conclusive signal when the data allows it',()=>{
 assert.deepEqual(signal({key:'dnssec',status:'warn',raw:'Aucun enregistrement DS chez le registre : DNSSEC n’est pas activé pour ce domaine.'}),{value:0,label:'DNSSEC non activé'});
 assert.equal(signal({key:'dnssec',status:'pass',raw:'Réponse DNS authentifiée par le résolveur.'}).value,1);
 assert.deepEqual(signal({key:'https',status:'bad',raw:'Le site répond en HTTP mais aucune connexion HTTPS n’a abouti.'}),{value:0,label:'HTTPS indisponible'});
 assert.equal(signal({key:'https',status:'warn',raw:'Connexion HTTPS acceptée · HTTP 200\nHTTP reste accessible sans redirection vers HTTPS.'}).value,.5);
 assert.equal(signal({key:'https',status:'pass',raw:'Connexion HTTPS acceptée · HTTP 200'}).value,1);
 assert.deepEqual(signal({key:'dmarc',status:'bad',raw:'Aucun DMARC publié sur le domaine principal : aucune politique ne protège ce domaine.'}),{value:0,label:'Aucune politique publiée'});
 assert.equal(signal({key:'dkim',status:'warn',raw:'v=DKIM1; p=\nClé révoquée (p vide) pour le sélecteur s1.'}).value,0);
 assert.equal(signal({key:'dkim',status:'info',raw:'Aucune clé trouvée sur les sélecteurs courants : default, selector1.'}).value,null);
 for(const k of ['caa','mta','tlsrpt']){assert.equal(signal({key:k,status:'pass',raw:'publié'}).value,1);assert.equal(signal({key:k,status:'info',raw:'Aucun enregistrement publié'}).value,.5);}
 assert.equal(signal({key:'mta',status:'info',raw:'Sans objet : aucun serveur de réception (MX) publié.'}).value,null);
});
test('advanced practices stay outside the observable index',()=>{const base=[{key:'spf',status:'warn',raw:'v=spf1 -all'}];const a=observableIndex(base),b=observableIndex([...base,{key:'caa',status:'info',raw:'Aucun CAA'},{key:'mta',status:'pass',raw:'v=STSv1'}]);assert.equal(a.score,b.score);assert.equal(a.coverage,b.coverage)});
