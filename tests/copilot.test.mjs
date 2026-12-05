import {test} from 'node:test';import assert from 'node:assert/strict';import {score,normalize,reconcile,analyzeText,RECYF,MEASURES,measureScope,progressOf,riskRegister,surfaceSummary} from '../public/copilot.mjs';
test('unknown cannot yield a consolidated score',()=>assert.equal(score([]).score,null));
test('strict SPF remains provisional',()=>assert.equal(normalize([{key:'spf',status:'warn',raw:'v=spf1 -all'}])[0].provisional,true));
test('failed network does not close an open risk',()=>assert.equal(reconcile({spf:{status:'open'}},[{key:'spf',status:'unknown'}],'now').spf.status,'open'));
test('verified pass closes risk',()=>assert.equal(reconcile({spf:{status:'declared'}},[{key:'spf',status:'pass'}],'now').spf.status,'resolved'));
test('assistant flags payment pressure without visiting URL',()=>assert.ok(analyzeText('urgent nouveau RIB').flags.length>=2));
test('ReCyF objective catalogue is complete',()=>assert.equal(RECYF.length,20));

test('152 measures, unique IDs, all 20 objectives and two ambiguities',()=>{assert.equal(MEASURES.length,152);assert.equal(new Set(MEASURES.map(x=>x.id)).size,152);assert.equal(new Set(MEASURES.map(x=>x.objective)).size,20);assert.deepEqual(MEASURES.filter(x=>x.ambiguous).map(x=>x.id),['12.6-EI/EE','14.5-EE'])});
test('EI profile preserves ambiguous cases for review',()=>{assert.ok(measureScope('EI').some(x=>x.id==='12.6-EI/EE'));assert.ok(!measureScope('EI').some(x=>x.id==='20.1-EE'));assert.equal(progressOf('EE',{}).answered,0)});
test('published strict SPF is not a new risk but remains outside consolidated score',()=>{const c=normalize([{key:'spf',status:'warn',raw:'v=spf1 -all'}]);assert.equal(Object.keys(riskRegister({},c,'now')).length,0);assert.equal(surfaceSummary(c).favorable,1);assert.equal(score(c).score,null)});
test('missing direct DMARC is review, not confirmed absence of effective policy',()=>{const r=riskRegister({},[{key:'dmarc',status:'info',raw:'Aucun DMARC direct observé'}],'now');assert.equal(r.dmarc.provisional,true)});
test('unknown response keeps old risk stale instead of closing it',()=>{const r=riskRegister({spf:{key:'spf',status:'open',raw:'old'}},[{key:'spf',status:'unknown'}],'new');assert.equal(r.spf.status,'open');assert.equal(r.spf.stale,true)});
test('change detection and correction of scoped public signal',()=>{const r=riskRegister({},[{key:'spf',status:'bad',raw:'duplicate'}],'first');assert.equal(r.spf.change,'new');const next=riskRegister(r,[{key:'spf',status:'warn',raw:'v=spf1 -all'}],'second');assert.equal(next.spf.status,'resolved');assert.equal(next.spf.change,'resolved')});
