import {test} from 'node:test';
import assert from 'node:assert/strict';
import {parseSpf,spfWalk,spfAssessment,parseDmarc,dmarcAssessment,effectiveDmarc,orgDomain,externalReportDomains} from '../public/mailauth.mjs';
import {signal} from '../public/experience.mjs';
import {findingSignal} from '../public/copilot.mjs';
import {handle} from '../lib/api.mjs';

const TXT=v=>({type:16,data:'"'+v+'"'});
const resolver=zone=>{const asked=[];const fn=async name=>{asked.push(name);if(!(name in zone))return {status:3,answers:[]};const v=zone[name];return v===null?{status:null,answers:[]}:{status:0,answers:[].concat(v).map(TXT)}};fn.asked=asked;return fn};

test('organizational domain handles subdomains and two-level suffixes',()=>{
 assert.equal(orgDomain('ferry-capitain.com'),'ferry-capitain.com');
 assert.equal(orgDomain('mail.ferry-capitain.com'),'ferry-capitain.com');
 assert.equal(orgDomain('a.b.example.co.uk'),'example.co.uk');
});

test('SPF terms that need DNS are counted (RFC 7208, 4.6.4)',()=>{
 const p=parseSpf('v=spf1 ip4:192.0.2.1 a mx include:_spf.example.net exists:%{i}.x.example ptr redirect=other.example -all');
 assert.equal(p.lookups,6);assert.equal(p.all,'-');assert.equal(p.ptr,true);assert.equal(p.macros,true);
 assert.deepEqual(p.includes,['_spf.example.net']);
 assert.match(parseSpf('v=spf1 includ:x.example -all').errors[0],/non reconnu/);
});

test('Ferry Capitain SPF: one include read, neutral policy, Gandi recognised',async()=>{
 const zone={'ferry-capitain.com':['brevo-code:abc','v=spf1 include:_mailcust.gandi.net ?all'],'_mailcust.gandi.net':'v=spf1 ip4:217.70.178.0/24 ip6:2001:4b98:dc4::/64 ?all'};
 const r=resolver(zone);
 const w=await spfWalk('ferry-capitain.com',r);
 assert.equal(w.lookups,1);assert.equal(w.complete,true);assert.equal(w.errors.length,0);
 const a=spfAssessment(w);
 assert.equal(a.status,'warn');
 assert.ok(a.items.some(i=>/Consigne neutre/.test(i.text)));
 assert.ok(a.items.some(i=>/Recherches DNS : 1 sur 10/.test(i.text)));
 assert.ok(a.items.some(i=>/Gandi \(_mailcust\.gandi\.net\)/.test(i.text)));
 assert.ok(a.items.every(i=>!/[-~?+]all/.test(i.text)),'les textes ne recopient pas les jetons du SPF');
});

test('more than 10 DNS lookups makes SPF invalid, even through nested includes',async()=>{
 const zone={'big.example':'v=spf1 include:a.example include:b.example include:c.example -all','a.example':'v=spf1 include:a1.example include:a2.example include:a3.example a mx','b.example':'v=spf1 include:b1.example include:b2.example mx','c.example':'v=spf1 a mx','a1.example':'v=spf1 ip4:192.0.2.1','a2.example':'v=spf1 ip4:192.0.2.2','a3.example':'v=spf1 ip4:192.0.2.3','b1.example':'v=spf1 ip4:192.0.2.4','b2.example':'v=spf1 ip4:192.0.2.5'};
 const w=await spfWalk('big.example',resolver(zone));
 assert.ok(w.lookups>10,String(w.lookups));
 const a=spfAssessment(w);
 assert.equal(a.status,'bad');assert.match(a.items[0].text,/^SPF invalide : \d+ recherches DNS, 10 maximum/);
 assert.equal(signal({key:'spf',status:'bad',raw:'v=spf1 -all\n'+a.items[0].text}).label,'SPF invalide');
});

test('include without SPF and strict valid SPF',async()=>{
 const bad=await spfWalk('x.example',resolver({'x.example':'v=spf1 include:gone.example -all'}));
 assert.equal(bad.voids,1);assert.match(spfAssessment(bad).items[0].text,/include:gone\.example ne publie aucun SPF/);
 const good=await spfWalk('y.example',resolver({'y.example':'v=spf1 include:_spf.google.com -all','_spf.google.com':'v=spf1 include:_netblocks.google.com ~all','_netblocks.google.com':'v=spf1 ip4:192.0.2.0/24 ~all'}));
 const a=spfAssessment(good);
 assert.equal(a.status,'pass');assert.equal(good.lookups,2);
 assert.ok(a.items.some(i=>/Google Workspace/.test(i.text)));
});

test('redirect is followed for the final policy and unreachable includes stay partial',async()=>{
 const w=await spfWalk('r.example',resolver({'r.example':'v=spf1 redirect=_spf.r.example','_spf.r.example':'v=spf1 ip4:192.0.2.9 -all'}));
 assert.equal(w.all,'-');assert.equal(w.lookups,1);
 const p=await spfWalk('p.example',resolver({'p.example':'v=spf1 include:down.example -all','down.example':null}));
 assert.equal(p.complete,false);assert.equal(spfAssessment(p).status,'warn');
});

test('DMARC parsing: syntax, policies, reports',()=>{
 assert.deepEqual(parseDmarc('v=DMARC1; p=none; rua=mailto:rua@dmarc.brevo.com').errors,[]);
 assert.match(parseDmarc('p=reject; v=DMARC1').errors[0],/premier élément/);
 assert.match(parseDmarc('v=DMARC1; rua=mailto:a@b.example').errors[0],/politique p absente/);
 assert.match(parseDmarc('v=DMARC1; p=block').errors[0],/inconnue/);
 assert.match(parseDmarc('v=DMARC1; p=none; pct=150').errors[0],/pct/);
 assert.deepEqual(externalReportDomains('v=DMARC1; p=none; rua=mailto:rua@dmarc.brevo.com,mailto:dmarc@ferry-capitain.com','ferry-capitain.com'),['dmarc.brevo.com']);
});

test('DMARC assessment for Ferry Capitain explains observation mode and reports',()=>{
 const a=dmarcAssessment('v=DMARC1; p=none; rua=mailto:rua@dmarc.brevo.com',{domain:'ferry-capitain.com',reports:[{domain:'dmarc.brevo.com',authorized:true}]});
 assert.equal(a.policy,'none');assert.equal(a.invalid,false);
 const t=a.items.map(i=>i.text).join('\n');
 assert.match(t,/Mode observation/);assert.match(t,/rua@dmarc\.brevo\.com/);assert.match(t,/dmarc\.brevo\.com accepte/);
 assert.doesNotMatch(t,/\bp\s*=/,'pas de jeton p= dans les explications');
 const weak=dmarcAssessment('v=DMARC1; p=reject; sp=none; pct=50',{domain:'example.fr'});
 const w=weak.items.map(i=>i.text).join('\n');
 assert.match(w,/Sous-domaines moins protégés/);assert.match(w,/50 %/);assert.match(w,/Aucun rapport demandé/);
});

test('inherited DMARC uses the subdomain policy for score and risk',()=>{
 const raw='Aucun DMARC direct sur mail.example.fr.\nPolitique héritée de example.fr (domaine organisationnel) :\nv=DMARC1; p=reject; sp=none\nPolitique appliquée à ce sous-domaine : none';
 assert.deepEqual(effectiveDmarc(raw).policy,'none');
 assert.equal(signal({key:'dmarc',status:'warn',raw}).value,0);
 assert.equal(findingSignal({key:'dmarc',status:'warn',raw}).state,'risk');
 const strict=raw.replace('sp=none','sp=reject').replace(': none',': reject');
 assert.equal(signal({key:'dmarc',status:'warn',raw:strict}).value,1);
 assert.equal(findingSignal({key:'dmarc',status:'warn',raw:strict}).state,'favorable');
});

test('diagnostic API returns SPF walk, inherited DMARC and report authorization',async()=>{
 const zone={'mail.example.fr':'v=spf1 include:spf.brevo.com ~all','spf.brevo.com':'v=spf1 ip4:192.0.2.0/24 -all','_dmarc.example.fr':'v=DMARC1; p=quarantine; rua=mailto:x@reports.example.net','example.fr._report._dmarc.reports.example.net':'v=DMARC1'};
 const f=globalThis.fetch,asked=[];
 globalThis.fetch=async u=>{const url=new URL(u),name=url.searchParams.get('name'),type=url.searchParams.get('type');asked.push(name+' '+type);const v=type==='TXT'?zone[name]:undefined;return Response.json(v?{Status:0,AD:false,Answer:[].concat(v).map(x=>({type:16,data:'"'+x+'"',TTL:60}))}:{Status:3,AD:false})};
 try{
  const j=await (await handle(new Request('http://localhost/api/diagnostic?domain=mail.example.fr'))).json();
  assert.equal(Object.keys(j.records).length,11);
  assert.equal(j.mail.spf.lookups,1);assert.equal(j.mail.spf.complete,true);
  assert.deepEqual(j.mail.dmarc.inherited,{domain:'example.fr',record:'v=DMARC1; p=quarantine; rua=mailto:x@reports.example.net',multiple:false});
  assert.deepEqual(j.mail.dmarc.reports,[{domain:'reports.example.net',authorized:true}]);
  assert.ok(asked.length<=50,'limite Cloudflare gratuite : '+asked.length);
 }finally{globalThis.fetch=f}
});

test('diagnostic stays under 50 DNS calls with a deep SPF tree',async()=>{
 const zone={'deep.example':'v=spf1 include:i1.example include:i2.example include:i3.example include:i4.example ~all','_dmarc.deep.example':'v=DMARC1; p=none; rua=mailto:a@r1.example,mailto:b@r2.example,mailto:c@r3.example'};
 for(let i=1;i<=4;i++){zone['i'+i+'.example']='v=spf1 include:j'+i+'a.example include:j'+i+'b.example';zone['j'+i+'a.example']='v=spf1 include:k'+i+'.example';zone['j'+i+'b.example']='v=spf1 ip4:192.0.2.'+i;zone['k'+i+'.example']='v=spf1 ip4:198.51.100.'+i}
 const f=globalThis.fetch;let n=0;
 globalThis.fetch=async u=>{n++;const url=new URL(u),name=url.searchParams.get('name'),type=url.searchParams.get('type');const v=type==='TXT'?zone[name]:undefined;return Response.json(v?{Status:0,Answer:[{type:16,data:'"'+v+'"'}]}:{Status:3})};
 try{
  const j=await (await handle(new Request('http://localhost/api/diagnostic?domain=deep.example'))).json();
  assert.ok(n<=50,'sous-requêtes : '+n);
  assert.ok(j.mail.spf.fetches<=10);
  assert.equal(j.mail.dmarc.reports.length,2);
 }finally{globalThis.fetch=f}
});
