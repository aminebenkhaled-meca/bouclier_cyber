// Domaines sosies : génération de variantes proches et comparaison visuelle.
// Module partagé : le serveur génère les variantes à vérifier par DNS, le navigateur
// compare un expéditeur au domaine de l'entreprise. Aucun appel réseau ici.
import {orgDomain} from './mailauth.mjs';

const TLDS=['com','fr','net','eu','org','co','info','biz','io'];
// Substitutions visuelles courantes (dans les deux sens quand c'est plausible).
const GLYPHS=[['i','l'],['l','i'],['i','1'],['l','1'],['o','0'],['0','o'],['m','rn'],['rn','m'],['w','vv'],['vv','w'],['d','cl'],['cl','d']];
const validLabel=l=>/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(l)&&!/^xn--/.test(l);

export function splitDomain(domain){
 const org=orgDomain(domain),i=org.indexOf('.');
 return {org,label:org.slice(0,i),suffix:org.slice(i+1)};
}
// Variantes classées par vraisemblance ; la liste est volontairement limitée.
export function lookalikeCandidates(domain,max=36){
 const {org,label,suffix}=splitDomain(String(domain||'').toLowerCase());
 if(!label||!suffix){return [];}
 const out=new Map();
 const add=(l,s,kind)=>{const d=l+'.'+s;if(d!==org&&validLabel(l)&&!out.has(d)){out.set(d,kind);}};
 const tlds=TLDS.filter(t=>t!==suffix);
 tlds.forEach(t=>add(label,t,'Autre extension'));
 if(label.includes('-')){const flat=label.replace(/-/g,'');add(flat,suffix,'Tiret supprimé');add(flat,suffix==='fr'?'com':'fr','Tiret supprimé, autre extension');}
 else if(label.length>5){for(const i of [Math.floor(label.length/2)]){add(label.slice(0,i)+'-'+label.slice(i),suffix,'Tiret ajouté');}}
 const glyph=[];
 for(const [from,to] of GLYPHS){let i=label.indexOf(from);while(i!==-1){glyph.push(label.slice(0,i)+to+label.slice(i+from.length));i=label.indexOf(from,i+1);}}
 const doubled=[];for(let i=1;i<label.length;i++){if(label[i]===label[i-1]&&label[i]!=='-'){doubled.push(label.slice(0,i)+label.slice(i+1));}}
 // La première lettre est rarement modifiée : elle est la plus visible.
 const swaps=[];for(let i=1;i<label.length-1;i++){if(label[i]!==label[i+1]&&label[i]!=='-'&&label[i+1]!=='-'){swaps.push(label.slice(0,i)+label[i+1]+label[i]+label.slice(i+2));}}
 const drops=[];for(let i=1;i<label.length;i++){if(label[i]!=='-'&&label[i]!==label[i-1]){drops.push(label.slice(0,i)+label.slice(i+1));}}
 doubled.forEach(l=>add(l,suffix,'Lettre doublée supprimée'));
 // Les substitutions visuelles passent avant les fautes de frappe.
 glyph.slice(0,12).forEach(l=>add(l,suffix,'Caractère ressemblant'));
 const n=Math.max(swaps.length,drops.length);
 for(let i=0;i<n;i++){if(swaps[i]){add(swaps[i],suffix,'Lettres inversées');}if(drops[i]){add(drops[i],suffix,'Lettre manquante');}}
 return [...out].slice(0,max).map(([domain,kind])=>({domain,kind}));
}

function distance(a,b){
 if(a===b){return 0;}
 const prev=Array.from({length:b.length+1},(_,i)=>i);
 for(let i=1;i<=a.length;i++){
  let diag=prev[0];prev[0]=i;
  for(let j=1;j<=b.length;j++){const tmp=prev[j];prev[j]=Math.min(prev[j]+1,prev[j-1]+1,diag+(a[i-1]===b[j-1]?0:1));diag=tmp;}
 }
 return prev[b.length];
}
const skeleton=l=>l.toLowerCase().replace(/rn/g,'m').replace(/vv/g,'w').replace(/cl/g,'d').replace(/[1i]/g,'l').replace(/0/g,'o').replace(/-/g,'');
// Vrai si deux domaines différents se ressemblent au point d'être confondus.
export function looksAlike(a,b){
 const A=splitDomain(String(a||'').toLowerCase()),B=splitDomain(String(b||'').toLowerCase());
 if(!A.label||!B.label||A.org===B.org){return false;}
 if(A.label===B.label||skeleton(A.label)===skeleton(B.label)){return true;}
 const limit=Math.min(A.label.length,B.label.length)>=6?2:1;
 return distance(A.label,B.label)<=limit;
}
