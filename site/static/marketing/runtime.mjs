import {campaignFromURL,updateAttribution,routeContext,handoffURL,readHandoff,eventFor,PROPERTY_HOSTS} from './model.mjs';
import {decide,pageCountry,requestChoice,sellsOrShares,DECLINE_PARAM,declinedIn} from './consent.mjs';
// A single lightweight implementation shared by all three public properties.
// Local previews never contact production analytics.
const property=location.hostname.replace(/^www\./,'');
if (PROPERTY_HOSTS.includes(location.hostname) && !window.testifyJourney) boot();
function boot(){
 const cookie=name=>document.cookie.split('; ').find(c=>c.startsWith(name+'='))?.slice(name.length+1)||'';
 const setCookie=(name,value,age)=>{document.cookie=`${name}=${encodeURIComponent(value)}; Path=/; Max-Age=${age}; SameSite=Lax; Secure`;};
 // The shared consent rule (consent.mjs) on the edge's country, which the site's
 // edge writes into this page's own HTML (consent.mjs withCountryMeta), so it is
 // known before anything here runs and nothing older can decide. No country,
 // including a page the edge never touched, is the opt-in case.
 const country=pageCountry(document);
 // The choice lives here for the page; the cookie only remembers it, so a
 // browser that refuses the cookie still gets what it clicked.
 // A decline the browser would not store rides the address as ts_choice
 // (consent.mjs declinedIn), read by requestChoice as the edge reads it (see
 // choice). It stays there, and on this site's links, so a reload or the next
 // page is still declined; a later grant drops it.
 let stored=requestChoice(document.cookie,location.href);
 const remember=value=>{stored=value;setCookie('ts_measurement',value,180*86400)};
 const decision=()=>decide({country,choice:stored,gpc:navigator.globalPrivacyControl===true,sellsOrShares:sellsOrShares(property)});
 const storage={get(key){try{return JSON.parse(localStorage.getItem(key)||'null')}catch{return null}},set(key,value){try{localStorage.setItem(key,JSON.stringify(value))}catch{}},remove(key){try{localStorage.removeItem(key)}catch{}}};
 // testifysec.com's earlier banner kept "Necessary only" in Zaraz's own consent
 // (the zaraz-consent cookie). An explicit denial there
 // is a stored choice and carries over. A grant there may have been set without
 // asking (that banner auto-granted outside its list), so it does not.
 const hadChoice=Boolean(stored);
 // Once this runtime has written Zaraz's consent itself (ts_zaraz), what Zaraz
 // holds is a decision, not the visitor's answer, and is never read as one.
 const zarazDenied=purposes=>{const all=purposes&&typeof purposes==='object'?Object.values(purposes):[];return all.length>0&&all.every(granted=>granted===false)};
 // Only the persisted cookie is an answer: Zaraz's API reports every purpose
 // false by default for a visitor who never chose, which is not a refusal.
 const legacyDenied=()=>{if(cookie('ts_zaraz')==='1')return false;try{return zarazDenied(JSON.parse(decodeURIComponent(cookie('zaraz-consent'))))}catch{return false}};
 const setZaraz=granted=>{try{if(typeof window.zaraz?.consent?.setAll!=='function')return;window.zaraz.consent.setAll(granted);window.zaraz.consent.sendQueuedEvents?.();setCookie('ts_zaraz','1',180*86400)}catch{}};
 if(!hadChoice&&legacyDenied())remember('denied');
 const first=decision();
 let consented=first.measure;
 let state={property,consented,journey_id:'',attribution:null};
 let lastPath='',sent=new Set(),context=routeContext(property,location.pathname),pendingURL=location.href;
 const types=new Set(['page_view','cta_click','docs_open','install_click','form_start','form_success_view','demo_start','demo_complete','content_engaged']);
 function initialize(){
  const handoff=readHandoff(pendingURL,true);
  const previous=storage.get('ts_journey');
  const active=previous?.expires_at>Date.now();
  state={...state,consented:true,journey_id:handoff?.journey_id||(active?previous.journey_id:crypto.randomUUID()),attribution:updateAttribution(handoff?.attribution||(active?previous.attribution:null),campaignFromURL(pendingURL))};
  storage.set('ts_journey',{...state,expires_at:Date.now()+90*86400000});
  // This is an anonymous observation ID; never a platform session credential.
  setCookie('ts_jid',state.journey_id,90*86400);
  page();
 }
 function cleanHandoff(){const url=new URL(location.href);if(url.searchParams.has('_tsj')){url.searchParams.delete('_tsj');history.replaceState(history.state,'',url.pathname+url.search+url.hash)}}
 function send(type){
  if(!state.consented||!types.has(type))return;
  const key=context.path+':'+type;if(sent.has(key)&&type!=='cta_click')return;sent.add(key);
  const event=eventFor(state,type,context,crypto.randomUUID());
  // A finite event schema, with no DOM text, form values, clipboard content,
  // search terms, full referrer URLs, client fingerprint or ad click identifier.
  fetch('/api/journey',{method:'POST',credentials:'same-origin',headers:{'Content-Type':'application/json'},body:JSON.stringify(event),keepalive:true,redirect:'error'}).then(async response=>{
   let accepted=false;try{accepted=response.status===202&&(await response.json()).accepted===true}catch{}
   window.dispatchEvent(new CustomEvent('testify:journey-receipt',{detail:{event_id:event.event_id,accepted,status:response.status}}));
  }).catch(()=>window.dispatchEvent(new CustomEvent('testify:journey-receipt',{detail:{event_id:event.event_id,accepted:false,status:0}})));
 }
 function page(){
  const path=location.pathname;if(path===lastPath)return;lastPath=path;context=routeContext(property,path);sent=new Set();send('page_view');
 }
 function choice(granted){
  remember(granted?'granted':'denied');setCookie('cl_consent',granted?'granted':'denied',180*86400);
  const was=consented;const now=decision();consented=now.measure;
  state.consented=consented;document.getElementById('ts-consent')?.remove();
  if(consented){initialize()}else{storage.remove('ts_journey');setCookie('ts_jid','',0);state={property,consented:false,journey_id:'',attribution:null};}
  if(now.showChoicesLink)choicesLink();
  if(now.gpcNotice)gpcNotice();
  if(granted)dropDecline();
  announce();
  // Scripts the page was served with, such as the zone-injected Web Analytics
  // beacon or a site's own trackers, stop only with the page, so a decline
  // replaces it and the edge serves the next one unmeasured. This runtime owns
  // that navigation; the page scripts do not reload. With the decline cookie
  // stored, a withdrawal reloads. Without it, a reload would measure again, and
  // the edge may have served this page measured even though the page itself
  // never measured, so any decline replaces the page with its URL carrying the
  // decline.
  if(!granted&&cookie('ts_measurement')!=='denied'){if(!declinedIn(location.href))location.replace(declineURL(location.href))}
  else if(was&&!consented)location.reload();
 }
 function declineURL(href){const url=new URL(href,location.href);url.searchParams.set(DECLINE_PARAM,'denied');return url.href}
 function dropDecline(){if(declinedIn(location.href)){const url=new URL(location.href);url.searchParams.delete(DECLINE_PARAM);history.replaceState(history.state,'',url.pathname+url.search+url.hash)}}
 function announce(){
  // Optional advertising destinations stay controlled by the same decision.
  setZaraz(consented);
  // Page scripts outside this module (cilock.dev's beacon and tags) start on this.
  window.dispatchEvent(new CustomEvent('testify:measurement-choice',{detail:{granted:consented}}));
 }
 // Where a framework mandates a way to change the choice (decide's
 // showChoicesLink), a persistent link back to the banner, in the page footer.
 function choicesLink(){
  if(document.getElementById('ts-choices'))return;
  const link=document.createElement('button');link.type='button';link.id='ts-choices';link.textContent='Your Privacy Choices';
  link.style.cssText='font:inherit;color:inherit;background:none;border:0;padding:0;margin:0 0 0 1em;text-decoration:underline;cursor:pointer';
  link.addEventListener('click',banner);(document.querySelector('footer')||document.body).append(link);
 }
 // Where a GPC opt-out was honored and the law asks that it show (decide's gpcNotice).
 function gpcNotice(){
  if(document.getElementById('ts-gpc'))return;
  const note=document.createElement('span');note.id='ts-gpc';note.textContent='Opt-out request honored (Global Privacy Control)';
  note.style.cssText='margin:0 0 0 1em';(document.querySelector('footer')||document.body).append(note);
 }
 function banner(){
  if(document.getElementById('ts-consent'))return;
  const bar=document.createElement('aside');bar.id='ts-consent';bar.setAttribute('aria-label','Measurement preferences');
  // Built from nodes (#16630): fixed words, and a privacy link picked between two literal URLs.
  const ask=document.createElement('p'),privacy=document.createElement('a');
  privacy.href=property==='cilock.dev'?'/privacy/':'https://testifysec.com/privacy-policy/';privacy.textContent='Privacy';
  ask.append('May we measure how you use our sites? This helps us improve the products and documentation. ',privacy);
  const choices=document.createElement('div');
  for(const [value,label] of [['no','Necessary only'],['yes','Allow measurement']]){const b=document.createElement('button');b.type='button';b.dataset.choice=value;b.textContent=label;choices.append(b);}
  bar.append(ask,choices);
  const style=document.createElement('style');style.textContent='#ts-consent{position:fixed;z-index:10000;left:16px;right:16px;bottom:16px;max-width:1050px;margin:auto;padding:18px 20px;background:#fff;color:#172033;border:1px solid #d9dfe7;border-radius:12px;box-shadow:0 8px 40px #0f172a26;display:flex;align-items:center;gap:20px;font:14px/1.5 system-ui,sans-serif}#ts-consent p{margin:0;flex:1}#ts-consent a{color:#000066;text-decoration:underline}#ts-consent>div{display:flex;gap:8px;flex-wrap:wrap}#ts-consent button{font:600 13px system-ui;border:1px solid #bac5d4;border-radius:6px;padding:12px;min-height:44px;background:white;color:#172033;cursor:pointer}#ts-consent button[data-choice=yes]{background:#ffa624;border-color:#ffa624}#ts-consent button:focus-visible{outline:3px solid #000066;outline-offset:2px}@media(max-width:650px){#ts-consent{flex-direction:column;align-items:stretch;gap:12px;left:8px;right:8px;bottom:8px}}';
  bar.prepend(style);bar.querySelectorAll('button').forEach(button=>button.addEventListener('click',()=>choice(button.dataset.choice==='yes')));document.body.append(bar);
 }
 window.testifyJourney={track:send,page,preferences:banner,measuring:()=>consented,attribution:()=>state.consented?state.attribution?.last||{}:{}};
 // Zaraz (testifysec.com) loads on its own clock: apply the decision when its consent API is ready too.
 document.addEventListener('zarazConsentAPIReady',()=>setZaraz(consented));
 document.addEventListener('click',event=>{
  const element=event.target instanceof Element?event.target:null;
  const link=element?.closest('a[href]');const marked=element?.closest('[data-journey-event]');
  if(marked)send(marked.getAttribute('data-journey-event'));
  if(link){
   const url=new URL(link.href,location.href);
   if(!marked){if(url.pathname.includes('/docs'))send('docs_open');else if(/\/(install|download|dl)(\/|$)/.test(url.pathname))send('install_click');else if(link.className.includes('button')||link.closest('nav')||url.hostname!==location.hostname)send('cta_click');}
   if(state.consented&&url.hostname!==location.hostname){link.href=handoffURL(link.href,location.href,state);}
   // A decline held only on the URL follows the visitor to this site's next page.
   if(declinedIn(location.href)&&url.origin===location.origin&&!declinedIn(url.href))link.href=declineURL(url.href);
  }
 });
 document.addEventListener('focusin',event=>{if(event.target instanceof Element&&event.target.closest('form[id^="lead-form-"]'))send('form_start')});
 for(const method of ['pushState','replaceState']){const original=history[method];history[method]=function(...args){const result=original.apply(this,args);queueMicrotask(page);return result;}}
 window.addEventListener('popstate',page);
 document.addEventListener('testify:measurement-settings',banner);
 cleanHandoff();
 if(consented)initialize();
 announce();
 if(first.showBanner)banner();
 if(first.showChoicesLink)choicesLink();
 if(first.gpcNotice)gpcNotice();
 // Remove obsolete local campaign stores so the form cannot pick up stale
 // attribution from the retired tracker. Does not touch CRM or customer data.
 try{sessionStorage.removeItem('current_attribution')}catch{}
 for(const name of ['testify_attr','testify_uid','testify_vtype','testify_fv','testify_company'])setCookie(name,'',0);
}
