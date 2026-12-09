// Analyse locale de l'en-tête d'un e-mail (« Afficher l'original »). Rien n'est envoyé :
// le texte reste dans le navigateur. Le verdict distingue l'usurpation d'adresse, le
// compte probablement compromis et le domaine sosie.
import {orgDomain} from './mailauth.mjs';
import {looksAlike} from './lookalike.mjs';

const FREE_MAIL=new Set(['gmail.com','googlemail.com','outlook.com','outlook.fr','hotmail.com','hotmail.fr','live.com','live.fr','msn.com','yahoo.com','yahoo.fr','gmx.com','gmx.fr','gmx.net','laposte.net','orange.fr','wanadoo.fr','free.fr','sfr.fr','icloud.com','me.com','aol.com','proton.me','protonmail.com','mail.com','yandex.com','zoho.com']);

export function parseHeaderBlock(text){
 const lines=String(text||'').slice(0,200000).replace(/\r\n?/g,'\n').split('\n');
 const out=[];
 for(const line of lines){
  if(!line.trim()){if(out.length){break;}continue;}
  if(/^[ \t]/.test(line)&&out.length){out[out.length-1].value+=' '+line.trim();continue;}
  const m=/^([!-9;-~]+):[ \t]?(.*)$/.exec(line);
  if(!m){if(out.length){break;}continue;}
  out.push({name:m[1].toLowerCase(),value:m[2].trim()});
 }
 return out;
}
export function parseAddress(value){
 const v=String(value||'').trim();
 const angle=/<\s*([^<>\s]+@[^<>\s]+)\s*>/.exec(v);
 const address=(angle?.[1]||/([^\s<>"',;]+@[^\s<>"',;]+)/.exec(v)?.[1]||'').toLowerCase();
 const name=angle?v.slice(0,angle.index).trim().replace(/^"|"$/g,'').trim():'';
 const domain=address.includes('@')?address.split('@').pop().replace(/[>.]+$/,''):'';
 return {name,address,domain};
}
// Résultats d'authentification : premier en-tête (le plus récent, ajouté par la messagerie qui reçoit).
export function parseAuthResults(value){
 const clean=String(value||'').replace(/\([^()]*\)/g,' ');
 const parts=clean.split(';').map(s=>s.trim()).filter(Boolean);
 const res={server:parts[0]&&!/=/.test(parts[0].split(/\s+/)[0])?parts[0].split(/\s+/)[0]:'',spf:null,dkim:[],dmarc:null,compauth:null};
 for(const part of parts){
  const m=/^(spf|dkim|dmarc|compauth)\s*=\s*([a-z]+)(.*)$/i.exec(part);
  if(!m){continue;}
  const key=m[1].toLowerCase(),result=m[2].toLowerCase(),props={};
  for(const p of m[3].matchAll(/([a-z]+\.[a-z-]+)\s*=\s*("[^"]*"|[^\s;]+)/gi)){props[p[1].toLowerCase()]=p[2].replace(/^"|"$/g,'').toLowerCase();}
  const entry={result,...props};
  if(key==='dkim'){res.dkim.push(entry);}else if(!res[key]){res[key]=entry;}
 }
 return res;
}
const domainOf=v=>String(v||'').replace(/^@/,'').split('@').pop().replace(/[>.]+$/,'');
const aligned=(a,b)=>Boolean(a&&b)&&orgDomain(a)===orgDomain(b);
function firstHop(received){
 // L'en-tête Received le plus bas est le premier serveur traversé.
 const last=received.at(-1);if(!last){return null;}
 const host=/^from\s+([^\s(;]+)/i.exec(last)?.[1]||'';
 const ip=/\[((?:\d{1,3}\.){3}\d{1,3}|[0-9a-f:]{3,})\]/i.exec(last)?.[1]||'';
 return host||ip?{host,ip}:null;
}
const signal=(level,label,detail='')=>({level,label,detail});

export function analyzeHeaders(text,ownDomain=''){
 const headers=parseHeaderBlock(text);
 const get=n=>headers.find(h=>h.name===n)?.value||'';
 const all=n=>headers.filter(h=>h.name===n).map(h=>h.value);
 const own=String(ownDomain||'').toLowerCase().trim();
 const from=parseAddress(get('from')),reply=parseAddress(get('reply-to')),ret=parseAddress(get('return-path'));
 const authHeader=all('authentication-results')[0]||'';
 const auth=parseAuthResults(authHeader);
 const receivedSpf=get('received-spf');
 if(!auth.spf&&receivedSpf){const r=/^\s*([a-z]+)/i.exec(receivedSpf)?.[1]?.toLowerCase();if(r){auth.spf={result:r,'smtp.mailfrom':domainOf(/envelope-from=([^\s;]+)/i.exec(receivedSpf)?.[1]||ret.address)};}}
 const facts={from,replyTo:reply.address?reply:null,returnPath:ret.address?ret:null,subject:get('subject').slice(0,160),date:get('date'),auth,hop:firstHop(all('received')),hops:all('received').length,originatingIp:get('x-originating-ip').replace(/[[\]]/g,'')};
 const signals=[];
 if(!headers.length||!from.domain){
  return {verdict:'inconnu',title:'En-tête incomplet',explanation:'L’adresse de l’expéditeur (From) est introuvable. Copiez l’en-tête complet du message avec « Afficher l’original » ou « Afficher la source ».',signals,facts,actions:ACTIONS.inconnu};
 }
 // Authentification : résultat DMARC s'il est donné, sinon alignement SPF/DKIM.
 const spfDomain=auth.spf?.['smtp.mailfrom']?domainOf(auth.spf['smtp.mailfrom']):ret.domain;
 const dkimPass=auth.dkim.filter(d=>d.result==='pass').map(d=>d['header.d']||domainOf(d['header.i']));
 const alignedPass=dkimPass.some(d=>aligned(d,from.domain))||(auth.spf?.result==='pass'&&aligned(spfDomain,from.domain));
 const hasAuth=Boolean(auth.dmarc||auth.spf||auth.dkim.length);
 const dmarc=auth.dmarc?.result||null;
 const authentic=dmarc==='pass'||(!dmarc&&alignedPass)||(dmarc==='bestguesspass'&&alignedPass);
 const failed=dmarc==='fail'||(!dmarc&&hasAuth&&!alignedPass&&['fail','softfail'].includes(auth.spf?.result));
 if(auth.spf){signals.push(signal(auth.spf.result==='pass'?'green':['fail','softfail'].includes(auth.spf.result)?'red':'blue','SPF : '+auth.spf.result,spfDomain?'Domaine d’envoi contrôlé : '+spfDomain+(aligned(spfDomain,from.domain)?' (même domaine que l’expéditeur).':' (domaine différent de l’expéditeur).'):''));}
 for(const d of auth.dkim.slice(0,2)){const dd=d['header.d']||domainOf(d['header.i']);signals.push(signal(d.result==='pass'?'green':d.result==='none'?'blue':'red','DKIM : '+d.result,dd?'Signature du domaine '+dd+(aligned(dd,from.domain)?' (même domaine que l’expéditeur).':' (domaine différent de l’expéditeur).'):'Aucune signature.'));}
 if(auth.dmarc){signals.push(signal(dmarc==='pass'?'green':dmarc==='fail'?'red':'blue','DMARC : '+dmarc,'Contrôle d’ensemble pour le domaine '+(auth.dmarc['header.from']||from.domain)+'.'));}
 if(!hasAuth){signals.push(signal('orange','Aucun résultat d’authentification','Le texte collé ne contient pas l’en-tête Authentication-Results.'));}
 // Signaux complémentaires.
 if(reply.domain&&!aligned(reply.domain,from.domain)){signals.push(signal(FREE_MAIL.has(reply.domain)?'red':'orange','Réponses redirigées vers '+reply.domain,'Si vous répondez, le message part vers '+reply.address+', pas vers '+from.address+'.'));}
 const nameAddr=/[^\s<>"]+@[^\s<>"]+/.exec(from.name)?.[0]?.toLowerCase();
 if(nameAddr&&nameAddr!==from.address){signals.push(signal('red','Nom affiché trompeur','Le nom affiché contient '+nameAddr+' mais l’adresse réelle est '+from.address+'.'));}
 if(FREE_MAIL.has(from.domain)){signals.push(signal('orange','Messagerie gratuite','L’expéditeur utilise '+from.domain+' : vérifier qu’il s’agit bien de l’adresse habituelle.'));}
 if(/(^|\.)xn--/.test(from.domain)||/[^\x00-\x7f]/.test(from.domain)){signals.push(signal('red','Domaine avec caractères spéciaux','Des lettres d’autres alphabets peuvent imiter un domaine connu.'));}
 if(ret.domain&&!aligned(ret.domain,from.domain)){signals.push(signal('blue','Adresse de retour différente','Return-Path : '+ret.domain+'. Fréquent avec les outils d’envoi (newsletters, facturation).'));}
 if(facts.hop){signals.push(signal('blue','Premier serveur','Message parti de '+[facts.hop.host,facts.hop.ip&&'['+facts.hop.ip+']'].filter(Boolean).join(' ')+'.'));}
 if(facts.originatingIp){signals.push(signal('blue','Adresse IP de l’expéditeur',facts.originatingIp+' (indiquée par la messagerie web).'));}
 const ownMatch=own&&aligned(from.domain,own);
 const lookalike=own&&!ownMatch&&looksAlike(from.domain,own);
 const lookalikeReply=own&&reply.domain&&!aligned(reply.domain,own)&&looksAlike(reply.domain,own);
 if(lookalikeReply&&!lookalike){signals.push(signal('red','Adresse de réponse sosie','Le domaine '+reply.domain+' ressemble au vôtre ('+own+').'));}
 let verdict,title,explanation;
 if(lookalike){
  verdict='sosie';title='Domaine sosie : '+from.domain;
  explanation='Le domaine de l’expéditeur ressemble au vôtre ('+own+') sans être le même. C’est la méthode classique du faux fournisseur ou du faux collègue. S’il vous appartient, il doit figurer dans votre liste de domaines.';
 }else if(ownMatch&&authentic){
  verdict='compromis';title='Envoyé depuis un vrai compte de votre domaine';
  explanation='Le message a passé les contrôles de votre domaine : il est parti d’un serveur autorisé, avec un vrai compte. S’il est frauduleux, ce compte est probablement compromis (mot de passe volé).';
 }else if(ownMatch&&failed){
  verdict='usurpation';title='Usurpation de votre adresse';
  explanation='Le message prétend venir de votre domaine mais n’a pas été envoyé par un serveur autorisé. Le compte du collègue n’est probablement pas touché. Une politique DMARC plus stricte, mise en place progressivement, bloquerait ce type de message.';
 }else if(authentic){
  verdict='authentique';title='Expéditeur authentique pour '+from.domain;
  explanation='Le message vient bien du domaine '+from.domain+'. Cela ne garantit pas que le contenu est honnête : si la demande est inhabituelle, ce compte peut être compromis.';
 }else if(failed){
  verdict='usurpation';title='Expéditeur non authentifié';
  explanation='Le message prétend venir de '+from.domain+' sans passer les contrôles de ce domaine : usurpation probable.';
 }else{
  verdict='inconnu';title='Impossible de conclure';
  explanation=hasAuth?'Le domaine '+from.domain+' ne publie pas de politique suffisante pour trancher. Vérifiez la demande par un autre canal.':'Le texte collé ne contient pas les résultats d’authentification. Copiez l’en-tête complet avec « Afficher l’original ».';
 }
 const actions=verdict==='usurpation'&&!ownMatch?ACTIONS.usurpationExterne:ACTIONS[verdict];
 return {verdict,title,explanation,signals,facts,actions,own:ownMatch,authentic,failed};
}
const ACTIONS={
 compromis:['Ne pas répondre et ne pas cliquer.','Prévenir l’administrateur par téléphone ou depuis un autre appareil.','Changer le mot de passe du compte, déconnecter toutes les sessions et supprimer les règles de transfert inconnues.','Activer la double authentification sur les boîtes mail.'],
 usurpation:['Ne pas répondre et ne pas cliquer.','Signaler le message à l’administrateur.','Prévenir le collègue concerné par téléphone : son compte n’est probablement pas touché.','Renforcer DMARC par étapes (quarantaine puis rejet) après inventaire des services d’envoi.'],
 usurpationExterne:['Ne pas répondre et ne pas cliquer.','Contacter l’expéditeur par un numéro déjà connu.','Signaler le message à l’administrateur.'],
 sosie:['Ne pas répondre, ne pas payer.','Comparer l’adresse lettre par lettre avec l’adresse habituelle.','Prévenir l’administrateur et les collègues concernés.','Si le domaine imite le vôtre, prévenir vos clients et fournisseurs.'],
 authentique:['Vérifier la demande : un compte authentique peut être piraté.','Pour un changement de RIB ou un paiement, appeler un numéro déjà connu.'],
 inconnu:['Copier l’en-tête complet avec « Afficher l’original ».','En cas de doute, ne pas cliquer et demander à l’administrateur.']
};
// Exemples fictifs : domaines réservés .example (RFC 2606) et adresses IP de documentation.
export const HEADER_SAMPLE_DOMAIN='meca-industrie.example';
export const HEADER_SAMPLES={
 spoof:['Return-Path: <bounce@relais-promo.example.net>','Received: from mx.meca-industrie.example by imap.meca-industrie.example; Mon, 7 Dec 2026 09:14:03 +0100','Authentication-Results: mx.meca-industrie.example; spf=softfail smtp.mailfrom=relais-promo.example.net; dkim=none; dmarc=fail (p=none) header.from=meca-industrie.example','Received: from vps-4410 ([203.0.113.45]) by relais-promo.example.net; Mon, 7 Dec 2026 09:14:01 +0100','From: "Sophie Martin" <sophie.martin@meca-industrie.example>','Reply-To: sophie.martin.compta@gmail.com','To: comptabilite@meca-industrie.example','Subject: Urgent : virement fournisseur (EXEMPLE FICTIF)','Date: Mon, 7 Dec 2026 09:13:58 +0100','Message-ID: <a81f@vps-4410>'].join('\n'),
 compromised:['Return-Path: <paul.durand@meca-industrie.example>','Received: from mail.meca-industrie.example by mx.meca-industrie.example; Tue, 8 Dec 2026 07:42:11 +0100','Authentication-Results: mx.meca-industrie.example; spf=pass smtp.mailfrom=meca-industrie.example; dkim=pass header.d=meca-industrie.example header.s=k1; dmarc=pass header.from=meca-industrie.example','X-Originating-IP: [198.51.100.23]','Received: from webmail ([198.51.100.23]) by mail.meca-industrie.example; Tue, 8 Dec 2026 07:42:10 +0100','From: "Paul Durand" <paul.durand@meca-industrie.example>','To: equipe@meca-industrie.example','Subject: Document partagé : facture à valider (EXEMPLE FICTIF)','Date: Tue, 8 Dec 2026 07:42:09 +0100'].join('\n'),
 lookalike:['Return-Path: <compta@meca-lndustrie.example>','Authentication-Results: mx.meca-industrie.example; spf=pass smtp.mailfrom=meca-lndustrie.example; dkim=pass header.d=meca-lndustrie.example; dmarc=pass header.from=meca-lndustrie.example','Received: from smtp.meca-lndustrie.example ([192.0.2.77]) by mx.meca-industrie.example; Wed, 9 Dec 2026 10:02:44 +0100','From: "Comptabilité Meca" <compta@meca-lndustrie.example>','To: achats@client.example','Subject: Nouveau RIB pour vos règlements (EXEMPLE FICTIF)','Date: Wed, 9 Dec 2026 10:02:41 +0100'].join('\n')
};
