import {SIGNALS} from '../public/decision.mjs';
export const AI_MODEL='@cf/meta/llama-3.3-70b-instruct-fp8-fast';
export async function explainSignals(request,env={}){
 const headers={'Cache-Control':'no-store'};
 const u=new URL(request.url);
 if(request.method!=='GET'||[...u.searchParams.keys()].some(k=>k!=='signals')){return Response.json({error:'Paramètres refusés'},{status:400,headers});}
 const ids=(u.searchParams.get('signals')||'').split(',').filter(Boolean);
 if(!ids.length||ids.length>5||new Set(ids).size!==ids.length||ids.some(k=>!Object.hasOwn(SIGNALS,k))){return Response.json({error:'Signaux invalides'},{status:400,headers});}
 if(env.ENABLE_AI!=='true'||!env.AI?.run){return Response.json({available:false,reason:'LLM non activé sur cet environnement. Les règles locales restent disponibles.'},{headers});}
 const context=ids.map(k=>SIGNALS[k].label+' : '+SIGNALS[k].reason+' Action : '+SIGNALS[k].action).join('\n');
 try{const answer=await env.AI.run(AI_MODEL,{messages:[{role:'system',content:'Tu expliques en français simple des signaux cyber déjà établis par des règles. Ne déclare jamais un contenu sûr ou frauduleux avec certitude. Ne donne pas de score, de décision juridique, de lien ni de commande. Trois phrases courtes au maximum. N’ajoute pas de faits non fournis.'},{role:'user',content:context}],max_tokens:180,temperature:0.2});const explanation=typeof answer?.response==='string'?answer.response.trim().slice(0,1600):'';if(!explanation){throw new Error('empty');}return Response.json({available:true,model:AI_MODEL,explanation},{headers})}catch{return Response.json({available:false,reason:'LLM indisponible ou quota atteint ; les recommandations locales restent valables.'},{headers})}
}
