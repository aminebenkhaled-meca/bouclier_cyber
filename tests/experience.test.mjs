import {test} from 'node:test';import assert from 'node:assert/strict';import {observableIndex,signal,incidentProgress,scopeAdvice,documentHints,samplePdf} from '../public/experience.mjs';
test('unknown is not a zero security score',()=>{const r=observableIndex([]);assert.equal(r.score,null);assert.equal(r.coverage,0);assert.equal(r.upper,100)});
test('strict published SPF and DMARC give scoped signal with coverage',()=>{const r=observableIndex([{key:'spf',status:'warn',raw:'v=spf1 -all\nValidation récursive non réalisée.'},{key:'dmarc',status:'warn',raw:'v=DMARC1; p=reject; pct=100'}]);assert.equal(r.score,100);assert.equal(r.coverage,50);assert.equal(r.lower,50);assert.equal(r.upper,100)});
test('duplicate SPF and partial DMARC cannot pass',()=>{assert.equal(signal({key:'spf',status:'bad',raw:'v=spf1 -all\nv=spf1 -all'}).value,0);assert.equal(signal({key:'dmarc',status:'warn',raw:'v=DMARC1; p=reject; pct=50'}).value,.5)});
test('missing direct DMARC remains unknown',()=>assert.equal(signal({key:'dmarc',status:'info',raw:'Aucun DMARC direct observé'}).value,null));
test('incident progress counts unique valid actions',()=>assert.deepEqual(incidentProgress('fraud',[0,0,1,99]),{n:2,total:5,percent:40}));
test('NIS2 orientation is conditional',()=>assert.match(scopeAdvice({sector:'no',size:'small',special:'no'}),/plausible/));
test('document hints only match themes',()=>{const r=documentHints('Sauvegardes quotidiennes');assert.equal(r[0].found,true);assert.equal(r[1].found,false)});
test('sample PDF xref offset is valid',()=>{const p=samplePdf(),x=Number(p.match(/startxref\n(\d+)/)[1]);assert.equal(p.slice(x,x+4),'xref')});
