import {test} from 'node:test';import assert from 'node:assert/strict';import {score,normalize,reconcile,analyzeText,RECYF} from '../public/copilot.mjs';
test('unknown cannot yield a consolidated score',()=>assert.equal(score([]).score,null));
test('strict SPF remains provisional',()=>assert.equal(normalize([{key:'spf',status:'warn',raw:'v=spf1 -all'}])[0].provisional,true));
test('failed network does not close an open risk',()=>assert.equal(reconcile({spf:{status:'open'}},[{key:'spf',status:'unknown'}],'now').spf.status,'open'));
test('verified pass closes risk',()=>assert.equal(reconcile({spf:{status:'declared'}},[{key:'spf',status:'pass'}],'now').spf.status,'resolved'));
test('assistant flags payment pressure without visiting URL',()=>assert.ok(analyzeText('urgent nouveau RIB').flags.length>=2));
test('ReCyF objective catalogue is complete',()=>assert.equal(RECYF.length,20));
