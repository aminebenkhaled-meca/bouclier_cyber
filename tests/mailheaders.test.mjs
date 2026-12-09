import {test} from 'node:test';
import assert from 'node:assert/strict';
import {analyzeHeaders,parseHeaderBlock,parseAuthResults,HEADER_SAMPLES,HEADER_SAMPLE_DOMAIN} from '../public/mailheaders.mjs';

const OWN=HEADER_SAMPLE_DOMAIN;

test('header block: folded lines are joined and the body is ignored',()=>{
 const h=parseHeaderBlock('From: a@x.example\nAuthentication-Results: mx.x.example;\n spf=pass smtp.mailfrom=x.example;\n\tdmarc=pass header.from=x.example\n\nBonjour,\nFrom: piège@y.example');
 assert.equal(h.length,2);
 assert.match(h[1].value,/spf=pass smtp\.mailfrom=x\.example; dmarc=pass/);
});

test('Gmail and Microsoft 365 authentication results are read',()=>{
 const g=parseAuthResults('mx.google.com; dkim=pass header.i=@x.example header.s=k1 header.b=AbC; spf=pass (google.com: domain of a@x.example designates 192.0.2.1 as permitted sender) smtp.mailfrom=a@x.example; dmarc=pass (p=NONE sp=NONE dis=NONE) header.from=x.example');
 assert.equal(g.server,'mx.google.com');assert.equal(g.spf.result,'pass');assert.equal(g.dkim[0]['header.i'],'@x.example');assert.equal(g.dmarc['header.from'],'x.example');
 const m=parseAuthResults('spf=fail (sender IP is 203.0.113.5) smtp.mailfrom=x.example; dkim=none (message not signed) header.d=none;dmarc=fail action=quarantine header.from=x.example;compauth=fail reason=000');
 assert.equal(m.server,'');assert.equal(m.spf.result,'fail');assert.equal(m.dmarc.result,'fail');assert.equal(m.compauth.result,'fail');
});

test('spoofed internal address: usurpation, account not necessarily compromised',()=>{
 const r=analyzeHeaders(HEADER_SAMPLES.spoof,OWN);
 assert.equal(r.verdict,'usurpation');assert.equal(r.own,true);
 assert.match(r.explanation,/compte du collègue n’est probablement pas touché/);
 assert.ok(r.signals.some(s=>s.label==='Réponses redirigées vers gmail.com'&&s.level==='red'));
 assert.ok(r.signals.some(s=>s.label==='Premier serveur'&&/203\.0\.113\.45/.test(s.detail)));
 assert.ok(r.actions.some(a=>/DMARC par étapes/.test(a)));
});

test('authenticated internal message: account probably compromised',()=>{
 const r=analyzeHeaders(HEADER_SAMPLES.compromised,OWN);
 assert.equal(r.verdict,'compromis');
 assert.ok(r.actions.some(a=>/double authentification/.test(a)));
 assert.ok(r.signals.some(s=>s.label==='Adresse IP de l’expéditeur'&&/198\.51\.100\.23/.test(s.detail)));
});

test('look-alike sender domain is flagged even when authenticated',()=>{
 const r=analyzeHeaders(HEADER_SAMPLES.lookalike,OWN);
 assert.equal(r.verdict,'sosie');assert.match(r.title,/meca-lndustrie\.example/);
});

test('external senders: authentic, failed or unknown',()=>{
 const ok='Authentication-Results: mx.ferry-capitain.com; spf=pass smtp.mailfrom=bounce.fournisseur.example; dkim=pass header.d=fournisseur.example; dmarc=pass header.from=fournisseur.example\nFrom: Facturation <factures@fournisseur.example>';
 assert.equal(analyzeHeaders(ok,'ferry-capitain.com').verdict,'authentique');
 const fail='Authentication-Results: mx.ferry-capitain.com; spf=fail smtp.mailfrom=autre.example; dkim=none; dmarc=fail header.from=banque.example\nFrom: Banque <alerte@banque.example>';
 const f=analyzeHeaders(fail,'ferry-capitain.com');
 assert.equal(f.verdict,'usurpation');assert.equal(f.own,false);assert.ok(f.actions.some(a=>/numéro déjà connu/.test(a)));
 const none=analyzeHeaders('From: x@y.example\nSubject: test','ferry-capitain.com');
 assert.equal(none.verdict,'inconnu');assert.ok(none.signals.some(s=>s.label==='Aucun résultat d’authentification'));
 assert.equal(analyzeHeaders('Bonjour, voici le texte',OWN).verdict,'inconnu');
});

test('display name trick and free webmail',()=>{
 const r=analyzeHeaders('Authentication-Results: mx.example; spf=pass smtp.mailfrom=gmail.com; dkim=pass header.d=gmail.com; dmarc=pass header.from=gmail.com\nFrom: "direction@ferry-capitain.com" <direction.ferry@gmail.com>','ferry-capitain.com');
 assert.equal(r.verdict,'authentique');
 assert.ok(r.signals.some(s=>s.label==='Nom affiché trompeur'));
 assert.ok(r.signals.some(s=>s.label==='Messagerie gratuite'));
});

test('alignment without a DMARC result',()=>{
 const r=analyzeHeaders('Received-SPF: pass (mx.example: domain of a@x.example) envelope-from=a@x.example;\nFrom: a@x.example','x.example');
 assert.equal(r.verdict,'compromis');
 const s=analyzeHeaders('Received-SPF: softfail envelope-from=a@other.example;\nFrom: a@x.example','x.example');
 assert.equal(s.verdict,'usurpation');
});
