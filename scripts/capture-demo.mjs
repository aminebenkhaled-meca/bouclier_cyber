// Real browser screenshots: only the fictional, offline V3.1 guided workflow.
import {spawn,execFileSync} from 'node:child_process';
import {createServer} from 'node:net';
import {mkdir,mkdtemp,readFile,writeFile,copyFile,rm} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {resolve,join} from 'node:path';
import {fileURLToPath} from 'node:url';
import assert from 'node:assert/strict';

const root=fileURLToPath(new URL('../',import.meta.url));
const dest=resolve(root,'docs/screenshots');
const temp=await mkdtemp(join(tmpdir(),'bouclier-capture-'));
const delay=ms=>new Promise(r=>setTimeout(r,ms));
let browser,server,context;
const images=[];
const labels=[["01-diagnostic.png","Identité numérique et diagnostic"],["02-preuve-dmarc.png","Preuve technique DMARC"],["03-prevention.png","Préparation et conformité"],["04-assistant.png","Analyse de l'e-mail suspect"],["05-fraude-rib.png","Contrôle du RIB et suspension"],["06-urgence.png","Checklist d'urgence"],["07-passeport.png","Passeport Cyber"]];
const startMark='<!-- capture-gallery:start -->',endMark='<!-- capture-gallery:end -->';

try{
 let chromium;
 try{({chromium}=await import('playwright'))}catch{
  throw new Error('Installez Playwright : npm install --no-save --package-lock=false playwright');
 }
 const version=JSON.parse(await readFile(resolve(root,'package.json'),'utf8')).version;
 const commit=execFileSync('git',['rev-parse','HEAD'],{cwd:root,encoding:'utf8'}).trim();
 const port=await new Promise((ok,fail)=>{
  const probe=createServer();probe.on('error',fail);probe.listen(0,'127.0.0.1',()=>{const p=probe.address().port;probe.close(err=>err?fail(err):ok(p))});
 });
 const origin='http://127.0.0.1:'+port;
 server=spawn(process.execPath,['server.mjs'],{cwd:root,env:{...process.env,PORT:String(port)},stdio:'ignore',windowsHide:true});
 let ready=false;
 for(let i=0;i<60;i++){
  if(server.exitCode!==null)throw new Error('Le serveur local a quitté prématurément.');
  try{const response=await fetch(origin,{signal:AbortSignal.timeout(1000)});if(response.ok){ready=true;break}}catch{}
  await delay(100);
 }
 assert(ready,'Le serveur de capture ne répond pas.');
 try{browser=await chromium.launch({channel:'msedge',headless:true})}
 catch{browser=await chromium.launch({headless:true})}
 context=await browser.newContext({viewport:{width:1600,height:1000},deviceScaleFactor:1,locale:'fr-FR',timezoneId:'Europe/Paris',colorScheme:'light'});
 // No live scans, no external HTTP calls and no AI transmission.
 await context.route('**/*',route=>{
  const u=new URL(route.request().url());
  return u.origin===origin&&!u.pathname.startsWith('/api/')?route.continue():route.abort();
 });
 const page=await context.newPage();
 const pageErrors=[];
 page.on('pageerror',err=>pageErrors.push(err.message));
 page.setDefaultTimeout(12000);
 const step=async n=>page.waitForFunction(n=>document.querySelector('.guide-panel .tag')?.textContent?.trim().startsWith(n+' / 6'),n);
 const capture=async i=>{
  const [filename,label]=labels[i];
  await page.evaluate(()=>window.scrollTo(0,0));
  await page.screenshot({path:join(temp,filename),animations:'disabled',caret:'hide'});
  images.push({filename,label});
  console.log('OK '+filename+' — '+label);
 };
 const next=async n=>{await page.locator('[data-action="guide-next"]').click();await step(n)};
 await page.goto(origin+'/#demo-guide',{waitUntil:'domcontentloaded'});
 await step(1);
 await page.locator('.v3-id-center').getByText('Meca Industrie',{exact:false}).waitFor({state:'visible'});
 assert.equal(await page.locator('.v3-id-map [data-control]').count(),8);
 await capture(0);
 await page.locator('.v3-id-map [data-control="dmarc"]').click();
 await page.locator('#dialog[open]').waitFor({state:'visible'});
 await page.locator('#detail').getByText('DMARC',{exact:false}).first().waitFor({state:'visible'});
 await capture(1);
 await page.locator('#dialog .close').click();
 await next(2);
 await page.locator('[data-practice="inventory"][data-value="no"]').click();
 await page.getByText('1/14 réponses',{exact:true}).first().waitFor({state:'visible'});
 await capture(2);
 await next(3);
 await page.locator('#v3-assist button[type="submit"]').click();
 await page.getByText('Vos prochaines actions',{exact:true}).waitFor({state:'visible'});
 await capture(3);
 await next(4);
 await page.locator('#fraudform button[type="submit"]').click();
 await page.getByText('Suspendre le paiement',{exact:true}).waitFor({state:'visible'});
 await capture(4);
 await next(5);
 await page.locator('input[data-v3step="0"]').click();
 await page.waitForFunction(()=>document.querySelector('input[data-v3step="0"]')?.checked===true);
 await capture(5);
 await next(6);
 await page.getByText('Résumé dirigeant',{exact:true}).waitFor({state:'visible'});
 await capture(6);
 await page.locator('[data-action="guide-next"]').click();
 await page.getByText('Parcours terminé',{exact:true}).waitFor({state:'visible'});
 await page.locator('#dialog .close').click();
 assert.equal(await page.locator('.guide-panel').count(),0);
 assert.match(await page.locator('#workspace').innerText(),/Mon entreprise/);
 assert.equal(pageErrors.length,0,pageErrors.join('\n'));
 await page.goto(origin+'/#academy',{waitUntil:'domcontentloaded'});
 await page.getByRole('heading',{name:'Assistant Cyber',exact:true}).waitFor({state:'visible'});
 assert.equal(await page.getByText('Bouclier Academy',{exact:true}).count(),0);
 // Publish locally only after all assertions passed. No git push is performed.
 await mkdir(dest,{recursive:true});
 for(const image of images)await copyFile(join(temp,image.filename),join(dest,image.filename));
 const manifest={version,commit,capturedAt:new Date().toISOString(),browser:browser.version(),viewport:'1600 × 1000',mode:'fictional-offline',checks:['6 guided stages','8 identity-map controls','DMARC dialog','questionnaire recalculation','message analysis','payment suspension','incident progress','passport','workspace restored','legacy Academy redirect','no uncaught page errors'],images};
 await writeFile(join(dest,'manifest.json'),JSON.stringify(manifest,null,2)+'\n');
 const gallery='# Captures de recette — Bouclier '+version+'\n\nCaptures PNG générées par Chromium à partir de la véritable interface. Scénario Meca Industrie fictif, règles réellement exécutées. Aucun scan réseau ni paiement.\n\nCommit : '+commit+'\n\nDate UTC : '+manifest.capturedAt+'\n\n'+images.map((x,i)=>'## '+(i+1)+'. '+x.label+'\n\n!['+x.label+']('+x.filename+')').join('\n\n')+'\n\n[Manifeste](manifest.json)\n';
 await writeFile(join(dest,'README.md'),gallery);
 const readmePath=join(root,'README.md');
 const readme=await readFile(readmePath,'utf8');
 const start=readme.indexOf(startMark),end=readme.indexOf(endMark);
 assert(start>=0&&end>start,'Marqueurs de galerie README manquants.');
 const pairs=[];
 for(let i=0;i<images.length;i+=2){
  pairs.push('<tr>'+images.slice(i,i+2).map(x=>'<td width="50%" valign="top"><b>'+x.label+'</b><br><a href="docs/screenshots/'+x.filename+'"><img src="docs/screenshots/'+x.filename+'" alt="'+x.label+'"></a></td>').join('')+'</tr>');
 }
 const section=startMark+'\n\nCaptures de la recette navigateur V'+version+', scénario fictif, actions réellement exécutées.\n\n<table>\n'+pairs.join('\n')+'\n</table>\n\n[Galerie complète et provenance](docs/screenshots/README.md)\n\n'+endMark;
 await writeFile(readmePath,readme.slice(0,start)+section+readme.slice(end+endMark.length));
 console.log('\n7 captures PNG enregistrées + manifeste. Toutes les assertions navigateur ont réussi.');
 console.log('Vérifiez les images, puis : git add README.md docs/screenshots && git commit -m "Add real browser demo captures"');
}catch(e){
 console.error('Échec de la recette navigateur : '+e.message);
 process.exitCode=1;
}finally{
 if(context)await context.close().catch(()=>{});
 if(browser)await browser.close().catch(()=>{});
 if(server)server.kill();
 await rm(temp,{recursive:true,force:true}).catch(()=>{});
}
