'use strict';
const $=s=>document.querySelector(s), $$=s=>Array.from(document.querySelectorAll(s));
const h=value=>String(value??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const stamp=t=>t?new Date(t*1000).toLocaleString('zh-CN',{hour12:false,timeZone:'Asia/Shanghai',month:'2-digit',day:'2-digit',hour:'2-digit',minute:'2-digit',second:'2-digit'}):'—';
function size(n){
 if(!Number.isFinite(n)||n<0)return '—';
 const units=['B','KB','MB','GB','TB'];
 let i=0;while(n>=1000&&i<4){i++;n/=1000}
 // Two decimals for non-integer unit values without displaying trailing zeros.
 return (i?String(Number(n.toFixed(2))):String(Math.trunc(n)))+' '+units[i]
}
const list=o=>Object.keys(o||{}),pct=(a,b)=>Math.min(100,Math.max(0,Math.round(100*a/b)));
let state={},session={},page='home',selected='',folder='',modalAction=null,serial=0,notice,auth=false;
const view=$('#view'),dlg=$('dialog'),form=$('#form');
const tabs={
 incidents:['故障中心','M12 3 2 20h20L12 3z M12 9v4 M12 16v.2'],
 system:['系统管理','M3 4h18v6H3z M3 14h18v6H3z M7 7h.1 M7 17h.1'],
 home:['概览','M3 3h7v7H3z M14 3h7v7h-7z M3 14h7v7H3z M14 14h7v7h-7z'],
 sites:['网站','M3 5h18v14H3z M3 9h18 M7 7h.1 M10 7h.1'],
 certs:['SSL 证书','M5 10h14v11H5z M8 10V7a4 4 0 0 1 8 0v3 M12 14v3'],
 files:['文件管理','M3 5h7l2 3h9v12H3z M3 11h18'],
 apps:['应用部署','M12 2 2 7l10 5 10-5z M2 12l10 5 10-5 M2 17l10 5 10-5'],
 db:['数据库','M4 6a8 3 0 0 0 16 0 8 3 0 0 0-16 0v12a8 3 0 0 0 16 0V6 M4 12a8 3 0 0 0 16 0'],
 jobs:['定时任务','M12 3a9 9 0 1 0 .1 0z M12 7v6l4 2'],
 backup:['备份与恢复','M3 6v5h5 M3 11a9 9 0 1 1 2 7 M12 7v5l3 3'],
 logs:['操作日志','M5 3h14v18H5z M9 8h6 M9 12h6 M9 16h4'],
 diag:['终端','M3 4h18v16H3z M7 9l3 3-3 3 M13 15h4'],
 firewall:['主机防火墙','M12 2l8 4v6q-1 6-8 10-7-4-8-10V6z M8 10h8 M8 14h8'],
 link:['MCP 接入','M9 15l6-6 M7 11l-2 2a4 4 0 0 0 6 6l3-3 M17 13l2-2a4 4 0 0 0-6-6l-3 3'],
 security:['账户与安全','M12 2l8 4v6q-1 6-8 10-7-4-8-10V6z M8 12l3 3 5-6']
};
const defaultDot='烛龙';
let inviteCode=null,expireTimer;
const rescue=document.body.dataset.rescue==='true';
if(rescue){$('header .brand span').textContent='SSH 救援';$('#otp').hidden=false;$('#login').elements.code.disabled=false;$('#prompt').textContent='SSH 救援模式 · 登录码 2 分钟有效'}
const taskKinds={backup:'完整数据备份',health:'网站可用性巡检',checkdb:'数据库完整性检查'};
const ico=k=>'<svg width="20" height="20" viewBox="0 0 24 24" stroke="currentColor" fill="none" stroke-width="1.7" stroke-linejoin="round" stroke-linecap="round" aria-hidden="true"><path d="'+tabs[k][1]+'"/></svg>';
const button=(label,act,value='',cl='')=>'<button type="button" class="'+cl+'" data-act="'+act+'" data-value="'+h(value)+'">'+h(label)+'</button>';
const tag=(text,warn=false)=>'<span class="tag '+(warn?'warn':'')+'">'+h(text)+'</span>';
const title=(text,caption='')=>'<h2>'+h(text)+'</h2>'+(caption?'<p>'+h(caption)+'</p>':'');
const block=(content,cl='')=>'<article class="'+cl+'">'+content+'</article>';
const row=(a,b='',controls='')=>'<div class="row"><div class="grow"><b>'+a+'</b>'+(b?'<small>'+b+'</small>':'')+'</div><div class="controls">'+controls+'</div></div>';
const option=(k,name,sel)=>'<option value="'+h(k)+'"'+(sel===k?' selected':'')+'>'+h(name)+'</option>';
const input=(label,name,val='',more='')=>'<label>'+h(label)+'<input name="'+name+'" value="'+h(val)+'" '+more+'></label>';
const area=(label,name,val='',more='')=>'<label>'+h(label)+'<textarea name="'+name+'" '+more+'>'+h(val)+'</textarea></label>';
const idInput=(label,k='')=>input(label,'name',k,'required pattern="[a-z][a-z0-9\\-]{0,31}" placeholder="小写字母开头，支持数字和短横线" '+(k?'readonly':''));
const check=(txt,enabled)=>'<label class="inline"><input type="checkbox" name="enabled" '+(enabled?'checked':'')+'>'+txt+'</label>';
const empty=(a,b,act='',label='')=>block('<div class="empty">'+ico(page)+title(a,b)+(act?button(label,act):'')+'</div>');
function toast(text){
 clearTimeout(notice);$('#toast').textContent=text;$('#toast').hidden=false;notice=setTimeout(()=>$('#toast').hidden=true,4100);
}
const pageOffsets=new Map();
function login(hint){ops76.clear();
 pageOffsets.clear();
 $('#change').hidden=true;$('#change').reset();$('#login').hidden=false;
 auth=false;roster=null;requestedSlot='';clientSlot='';clientInfo=null;lastNotice=0;observerNotice='';incidentFilter='open';incidentSource='';clearPair();renderConnection.last='';samples.length=0;archive=[];chartHours="6";chartTab="network";session={};state={};selected='';siteQuery=siteFilter=certQuery=certFilter=managedSite='';resetFiles();serial++;menu(false);document.title='Openaige OPS';dlg.close();$('#shell').hidden=true;$('#auth').hidden=false;
 view.replaceChildren();$('#panelRelease').textContent='';$('#panel').replaceChildren();$('#login').reset();if(hint)$('#notice').textContent=hint;
}
async function api(op,data={},send=fetch,signal,onResponse,reviewedSiteRevision){
 let r,v;
 try{
  r=await send('/api/'+op,{method:'POST',signal,headers:{'Content-Type':'application/json','X-Ops-CSRF':session.csrf||''},body:JSON.stringify(['runtimeinstall-status','runtimeinstall','static-controls','owner-firewall'].includes(op)?data:{...data,v:op==='site'&&reviewedSiteRevision!==undefined?reviewedSiteRevision:state.v})})
 }catch(e){
  if(send!==fetch)throw Object.assign(Error((e?.name==='AbortError'?'已停止发送。':'上传连接中断。')+'再次提交前会核对版本，避免重复发布。'),{uncertain:true});
  throw Error('与面板的连接中断。请先刷新核对结果，避免重复提交。')
 }
 if(auth&&r.status===401&&op!=='login')login('会话已过期，请重新登录。');
 try{v=await r.json()}catch{throw Object.assign(Error('未收到有效的 OPS 数据（HTTP '+r.status+'）。请检查访问入口。'),{uncertain:true})}
 if(!r.ok)throw Object.assign(Error(v?.error||'服务暂时不可用（HTTP '+r.status+'）'),{uncertain:r.status>=500,httpStatus:r.status});
 onResponse?.(r);
 if(v?.auditWarning===true){
  const message='更改已保存，但操作日志暂未写入。';
  if(dlg.open&&form.hasAttribute('aria-busy'))form.dataset.commitAudit=message;
  else toast(message)
 }
 return v;
}
async function start(){
 session=await api('session');auth=true;
 $('#login').reset();$('#change').reset();
 if(session.first){
  $('#auth').hidden=false;$('#login').hidden=true;$('#shell').hidden=true;
  $('#change').hidden=false;$('#changeError').textContent='';$('#change').elements.password.focus();return
 }
 $('#panelRelease').textContent=session.version||'';
 $('#auth').hidden=true;$('#shell').hidden=false;
 await navigate(page);checkInbox();
}
$('#login').onsubmit=async e=>{
 e.preventDefault();const b=e.target.querySelector('button');b.disabled=true;
 try{const v=Object.fromEntries(new FormData(e.target));await api('login',{...v,code:(v.code||'').replace(/\s/g,'')});await start()}
 catch(err){$('#notice').textContent=err.message}
 finally{b.disabled=false}
};
$('#change').onsubmit=async e=>{
 e.preventDefault();const b=e.target.querySelector('button');b.disabled=true;
 try{await api('password',Object.fromEntries(new FormData(e.target)));login('密码已修改，请用新密码登录。')}
 catch(err){$('#changeError').textContent=err.message}finally{b.disabled=false}
};
$('#leave').onclick=$('#mobileExit').onclick=$('#exit').onclick=async()=>{try{await api('logout');login('已安全退出。')}catch(e){toast(e.message)}};
const drawerMedia=window.matchMedia('(min-width:960px)');
const drawerClose=document.createElement('button');
drawerClose.type='button';drawerClose.id='drawerClose';
drawerClose.textContent='关闭菜单';
$('#side').prepend(drawerClose);
drawerClose.onclick=()=>menu(false);
let drawerReturn=null;
const drawerControls=()=>$$('#side button:not([disabled]),#side summary').filter(e=>e.getClientRects().length);
function menu(visible,trigger=null){
 const side=$('#side'),veil=$('#veil'),wasOpen=!veil.hidden,mobile=!drawerMedia.matches;
 const open=mobile&&visible;
 if(open&&!wasOpen)drawerReturn=trigger||document.activeElement.closest('.hamb,[data-act="menu"]')||$('#dock [data-act="menu"]');
 veil.hidden=!open;side.classList.toggle('show',open);
 side.inert=mobile&&!open;
 for(const region of $$('#shell > header,#shell > main,#dock'))region.inert=open;
 $$('.hamb,[data-act="menu"]').forEach(b=>b.setAttribute('aria-expanded',String(open)));
 if(open){
  side.setAttribute('role','dialog');side.setAttribute('aria-modal','true');side.setAttribute('aria-label','全部功能');
  if(!wasOpen)(drawerControls().find(b=>b.getAttribute('aria-current')==='page')||drawerControls()[0])?.focus({preventScroll:true})
 }else{
  for(const attr of ['role','aria-modal','aria-label'])side.removeAttribute(attr);
  if(wasOpen&&mobile&&drawerReturn?.getClientRects().length)drawerReturn.focus({preventScroll:true});
  if(wasOpen&&!mobile&&(!side.contains(document.activeElement)||document.activeElement===drawerClose))(drawerControls().find(b=>b.getAttribute('aria-current')==='page')||drawerControls()[0])?.focus({preventScroll:true});
  drawerReturn=null
 }
}
document.addEventListener('keydown',e=>{
 if($('#veil').hidden||dlg.open)return;
 if(e.key==='Escape'){e.preventDefault();menu(false);return}
 if(e.key!=='Tab')return;
 const controls=drawerControls(),first=controls[0],last=controls.at(-1),active=document.activeElement;
 if(!first)return;
 if(!$('#side').contains(active)||(e.shiftKey?active===first:active===last)){
  e.preventDefault();(e.shiftKey?last:first).focus()
 }
});
drawerMedia.addEventListener('change',()=>menu(false));
$('.hamb').onclick=e=>menu($('#veil').hidden,e.currentTarget);
$('#veil').onclick=()=>menu(false);
menu(false);

const coreNav=['home','sites','files','certs','firewall','diag','link'];
const otherNav=['db','backup','security'];
const searchable=[...coreNav,...otherNav,'system','incidents'];
const navButton=k=>'<button type="button" data-act="nav" data-value="'+k+'">'+ico(k)+tabs[k][0]+'</button>';
const navGroup=(caption,keys)=>'<div class="opsNavGroup"><small>'+caption+'</small>'+keys.map(navButton).join('')+'</div>';
$('nav').innerHTML=navGroup('服务器',['home'])+navGroup('站点',['sites','files','certs'])+
 navGroup('运维',['firewall','diag','link'])+'<details class="opsMore"><summary>数据与账户</summary><div>'+otherNav.map(navButton).join('')+'</div></details>';
const quick={home:'概览',sites:'网站',files:'文件',firewall:'防火墙'};
$('#dock').innerHTML=list(quick).map(k=>'<button data-act="nav" data-value="'+k+'">'+ico(k)+quick[k]+'</button>').join('')+
 '<button data-act="menu" aria-controls="side" aria-expanded="false"><svg width="20" height="20" viewBox="0 0 24 24" fill="currentColor" aria-hidden="true"><circle cx="5" cy="12" r="1.8"/><circle cx="12" cy="12" r="1.8"/><circle cx="19" cy="12" r="1.8"/></svg>更多</button>';
// Compatibility dialogs do not share the native workspace's draft tracker.
// Keep only an in-memory baseline for the current submit-capable dialog.
let compatDraft=null;
const compatDraftSelector='input:not([type=hidden]):not([type=search]):not([type=button]):not([type=submit]):not([type=reset]),select,textarea';
const compatDraftFields=()=>$('#panel').querySelectorAll(compatDraftSelector);
const compatDraftKey=el=>el.name?JSON.stringify([el.tagName,el.type,el.name,el.type==="radio"?el.value:""]):"";
const compatDraftValue=el=>el.matches('[type=checkbox],[type=radio]')?el.checked:
 el.multiple&&el.options?JSON.stringify([...el.selectedOptions].map(x=>x.value)):el.value;
function compatDraftOpened(action){
 const frame=compatDraft=action?{baseline:new WeakMap(),named:new Map(),touched:false}:null;
 if(!frame)return;
 const capture=()=>{
  frame.named.clear();
  for(const el of compatDraftFields()){
   // File selections and password content are never copied into the baseline.
   if(el.type==='password'||el.type==='file')continue;
   const value=compatDraftValue(el),key=compatDraftKey(el);
   frame.baseline.set(el,value);
   // Re-rendered controls use their previous value only when their field was unique.
   if(key)frame.named.set(key,frame.named.has(key)?null:{value})
  }
 };
 capture();
 // Some fields initialise their dependent values just after modal() returns.
 queueMicrotask(()=>{if(compatDraft===frame&&dlg.open&&!frame.touched)capture()})
}
function compatDraftInput(e){
 if(compatDraft&&e.target.closest('#panel')&&e.target.matches(compatDraftSelector))compatDraft.touched=true
}
form.addEventListener('input',compatDraftInput);
form.addEventListener('change',compatDraftInput);
// Scope return-focus to the activated control and the dialog that it opened.
let compatActionOrigin=null,compatModalOrigin=null,compatModalEpoch=0;
const compatVisibleControl=el=>el instanceof HTMLElement&&el.isConnected&&
 !el.matches(':disabled')&&!el.closest('[hidden],[inert]')&&!!el.getClientRects().length&&getComputedStyle(el).visibility==='visible';
function compatOriginFor(el){
 if(!(el instanceof HTMLButtonElement)||!el.dataset.act)return null;
 const region=el.closest('#top,#view');
 return region?{el,region:region.id,act:el.dataset.act,value:el.dataset.value??'',page}:null
}
function compatIdleFocus(original){
 const active=document.activeElement;
 return !active||active===document.body||active===document.documentElement||active===original
}
function compatFocusAfterSave(origin,epoch,ticket){
 if(!origin||!auth||dlg.open||compatModalEpoch!==epoch||serial!==ticket||page!==origin.page||
   !compatIdleFocus(origin.el))return;
 const same=[...document.getElementById(origin.region).querySelectorAll('button[data-act]')].filter(el=>
  el.dataset.act===origin.act&&(el.dataset.value??'')===origin.value&&compatVisibleControl(el));
 if(same.length===1){same[0].focus({preventScroll:true});return}
 const heading=$('#top h1');
 if(compatVisibleControl(heading)){if(!heading.hasAttribute('tabindex'))heading.tabIndex=-1;heading.focus({preventScroll:true})}
}
function modal(content,fn=null,label='确认'){
 compatModalEpoch++;
 if(!dlg.open)compatModalOrigin=compatActionOrigin||compatOriginFor(document.activeElement);
 delete $('#panel').dataset.retry;
 $('#panel').innerHTML=content;$('#problem').textContent='';
 $('#submit').disabled=false;
 $('#cancel').textContent=fn?'取消':'关闭';$('#submit').textContent=label;$('#submit').hidden=!fn;
 modalAction=fn;
 compatDraftOpened(fn);
 const heading=$('#panel').querySelector('.assetField,#basket')&&$('#panel').querySelector('h2');
 if(heading){heading.tabIndex=-1;heading.setAttribute('autofocus','');heading.classList.add('ops80FocusTitle')}
 if(!dlg.open)dlg.showModal();
 dlg.scrollTop=0;heading?.focus({preventScroll:true});
}
function discardOK(){
 const editor=form.querySelector('.editor');
 const editorChanged=editor&&!editor.readOnly&&editor.defaultValue!==editor.value;
 const draft=compatDraft;
 const queued=modalAction&&$('#panel').querySelector('#basket #queue .queued');
 const fieldChanged=modalAction&&draft?.touched&&Array.from(compatDraftFields()).some(el=>{
  if(el.disabled||el.readOnly||el===editor)return false;
  if(el.type==='file')return !!el.files?.length;
  if(el.type==='password')return !!el.value;
  if(draft.baseline.has(el))return compatDraftValue(el)!==draft.baseline.get(el);
  const prior=draft.named.get(compatDraftKey(el));
  if(prior)return compatDraftValue(el)!==prior.value;
  if(el.matches('[type=checkbox],[type=radio]'))return el.checked!==el.defaultChecked;
  if(el.tagName!=='SELECT')return el.value!==el.defaultValue;
  const options=[...el.options];
  if(el.multiple)return options.some(o=>o.selected!==o.defaultSelected);
  const initial=options.filter(o=>o.defaultSelected).at(-1)??options.find(o=>!o.disabled&&!o.closest('optgroup:disabled'));
  return el.selectedOptions[0]!==initial
 });
 return !(editorChanged||queued||fieldChanged)||window.confirm('还有未保存的内容。确定放弃修改并关闭吗？')
}
$('#cancel').onclick=()=>{if(discardOK())dlg.close()};
dlg.oncancel=e=>{if(form.hasAttribute('aria-busy')||!discardOK())e.preventDefault()};
dlg.addEventListener('close',()=>{if(!dlg.open){modalAction=null;compatDraft=null;compatModalOrigin=null;$('#panel').replaceChildren()}});
form.onsubmit=async e=>{
 e.preventDefault();if(!modalAction||$('#submit').disabled)return;
 const data=new FormData(form),run=modalAction,caption=$('#submit').textContent;
 const source=compatModalOrigin,epoch=compatModalEpoch,inForm=form.contains(document.activeElement)?document.activeElement:null;
 let interruption='';
 delete form.dataset.commitAudit;
 $('#submit').disabled=$('#cancel').disabled=true;$('#problem').textContent='';
 form.setAttribute('aria-busy','true');
 const freeze=$('#basket,.assetField,.editor');
 if(freeze)$('#panel').inert=true;
 try{
  const value=await run(Object.fromEntries(data),data);
  const audit=form.dataset.commitAudit;
  if(modalAction===run&&value!==false){
   dlg.close();const loading=refresh(),ticket=serial;await loading;
   if(audit||!$('.uploadDone'))toast(audit||(typeof value==='string'?value:'已完成'));
   compatFocusAfterSave(source,epoch,ticket)
  }
  else if(audit)toast(audit)
 }catch(e){
  if(dlg.open&&modalAction===run){
   interruption=e.paused===true?'resume':'failed';
   $('#submit').textContent=interruption==='resume'?'继续上传':$('#panel').dataset.retry?'核对并重试':caption;$('#problem').textContent=e.message;$('#problem').scrollIntoView({block:'nearest'})}
 }finally{
  if(freeze)$('#panel').inert=false;
  delete form.dataset.commitAudit;
  form.removeAttribute('aria-busy');$('#submit').disabled=$('#cancel').disabled=false;
  if(interruption&&dlg.open&&modalAction===run&&compatModalEpoch===epoch){
   const nowhere=compatIdleFocus(null)||document.activeElement===dlg;
   if(interruption==='resume'){
    // A deliberate focus elsewhere remains untouched while the transfer is paused.
    if(nowhere&&compatVisibleControl($('#submit')))$('#submit').focus({preventScroll:true})
   }else if((nowhere||document.activeElement===inForm)&&form.contains(inForm)&&compatVisibleControl(inForm)){
    inForm.focus({preventScroll:true})
   }
  }
 }
};
function confirmOp(label,desc,op,params={},btn='确认'){
 modal(title(label,desc),()=>api(op,params),btn)
}
const desc={incidents:'告警、处理记录与恢复确认',system:'主机资源、服务日志与监听端口',diag:'在浏览器中打开服务器 SSH',link:'独立身份 · 限时权限与审计',firewall:'本机放行规则与监听端口',home:'服务器实况 · 每 6 秒采样',sites:'绑定域名后自动申请和续签证书',apps:'静态、PHP、Node.js、Python 与反向代理',files:'按域名管理网站文件 · 修改时生成独立版本',db:'独立 SQLite 数据库',jobs:'独立调度 · 北京时间',certs:'查看域名验证、到期与续签状态',security:'面板版本号、访问控制与服务状态',backup:'快照、数据恢复与版本回滚',logs:'搜索操作与历史记录'};
const primary={home:['新建网站','site'],sites:['新建网站','site'],jobs:['新建任务','job'],db:['新建数据库','newdb'],apps:['发布应用','deploy'],backup:['立即备份','backup'],certs:['立即检查','cert'],files:['上传文件','upload']};
function launchSearch(){
 if(!auth||session.first||dlg.open)return;
 menu(false);
 modal(title('快速查找')+finder('globalSearch','输入网站、域名或功能','')+'<div id="matches"></div>');
 const field=$('#globalSearch'),matches=$('#matches');
 const result=(label,sub,act,k,icon)=>'<button type="button" data-act="'+act+'" data-value="'+h(k)+'">'+ico(icon)+'<span>'+h(label)+'</span><small>'+h(sub)+'</small></button>';
 field.oninput=()=>{
  const q=field.value.trim().toLowerCase(),rows=[];
  const sites=list(state.sites).filter(k=>[k,...state.sites[k].domains].some(d=>d.includes(q)));
  if(q)for(const k of sites.slice(0,8)){
   const s=state.sites[k];
   rows.push(result(s.domains[0],'管理网站','siteops',k,'sites'));if(!s.upstream)rows.push(result(s.domains[0],'网站文件','openfiles',k,'files'))
  }
  if(q&&'上传文件夹'.includes(q)&&page==='files'&&ops78IsLocal(selected)&&$('.filepanel'))rows.push(result('上传文件',state.sites[selected].domains[0]+' /','uploadroot',selected,'files'));
  if(!q||'新建网站添加域名'.includes(q))rows.push(result('新建网站','绑定域名','site','','sites'));
  for(const k of searchable){
   if((tabs[k][0]+' '+desc[k]+' '+k+(k==='link'?' 连接 Dot Codex 安装 '+defaultDot:k==='diag'?' terminal ssh 控制台':'' )).toLowerCase().includes(q))rows.push(result(tabs[k][0],'前往','nav',k,k))
  }
  matches.innerHTML=rows.join('')||'<p>没有匹配的网站或功能。</p>'
 };
 field.onkeydown=e=>{
  if(e.isComposing)return;
  if(e.key==='Enter'||e.key==='ArrowDown'){
   e.preventDefault();const first=matches.querySelector('button');
   if(e.key==='Enter')first?.click();else first?.focus()
  }
 };
 field.oninput();field.focus()
}
document.addEventListener('keydown',e=>{
 if((e.ctrlKey||e.metaKey)&&e.key.toLowerCase()==='k'&&!dlg.open&&auth&&!session.first){e.preventDefault();launchSearch()}
});
async function navigate(key,fromHistory=false,fileSite=''){
 if(key==='files'&&!fromHistory){selected=fileSite;resetFiles()}
 if(!tabs[key])return;
 if(key!==page)ops76.leave();
 if(key==='incidents'&&page!==key){incidentFilter='open';incidentSource=''}
 if(dlg.open)dlg.close();
 if(key!=='link'){roster=clientInfo=null;clearPair();renderConnection.last=''}
 const restore=key!==page?pageOffsets.get(key):0;
 if(key!==page)pageOffsets.set(page,window.scrollY);
 menu(false);page=key;checking=false;marked.clear();
 $$('nav button,#dock button').forEach(b=>{
  const active=b.dataset.value===page||(b.dataset.act==='menu'&&!quick[page]);
  b.classList.toggle('active',active);if(active)b.setAttribute('aria-current','page');else b.removeAttribute('aria-current')
 });
 if(otherNav.includes(page))$('.opsMore').open=true;
 if(matchMedia('(min-width:960px)').matches)$('nav .active')?.scrollIntoView({block:'nearest'});
 document.title=tabs[page][0]+' · Openaige OPS';
 view.innerHTML='<div class="loading">正在读取服务器…</div>';
 $('#top').innerHTML='';window.scrollTo(0,0);
 const loaded=refresh(key==='files'&&!fromHistory?fileSite:''),request=serial;
 await loaded;
 if(restore&&auth&&page===key&&serial===request&&window.scrollY===0&&!view.querySelector('.empty'))window.scrollTo(0,restore)
}
async function refresh(directoryFocus=''){
 const id=++serial;
 const tracked=typeof directoryFocus==='string'&&directoryFocus&&page==='files'&&selected===directoryFocus;
 let moved=false;
 const noteFocus=e=>{if(e.target!==document.body&&e.target!==document.documentElement)moved=true};
 if(tracked)document.addEventListener('focusin',noteFocus);
 const returnDirectoryFocus=target=>{
  if(!tracked||moved||id!==serial||!auth||dlg.open||page!=='files'||selected!==directoryFocus||
     (document.activeElement!==document.body&&document.activeElement!==document.documentElement))return;
  if(target?.isConnected&&view.contains(target))target.focus({preventScroll:true})
 };
 try{
  if(page==='link'){
   $('#top').innerHTML='<div><h1>'+tabs.link[0]+'</h1><small>'+desc.link+'</small></div><div class="controls">'+iconBtn('刷新','refresh','','refresh')+button('智能体签名','agent-signing')+button('复制安装指令','installation','','primary')+'</div>';
   const data=await agentRequest();if(id===serial)renderConnection(data,true);
   return
  }
  if(page==='firewall'){
   $('#top').innerHTML='<div><h1>'+tabs.firewall[0]+'</h1><small>'+desc.firewall+'</small></div><div class="controls">'+iconBtn('刷新','refresh','','refresh')+'</div>';
   view.innerHTML=ops81FirewallOverview;
   ops81MountFirewall(view.firstElementChild,id,ops81LegacyCloud);
   return
  }
  const diag=page==='diag';
  const [s,link,metrics,fleet]=await Promise.all([api('overview',{section:diag?'security':page}),
   diag?agentRequest().catch(()=>null):null,diag?api('metrics').catch(()=>null):null,page==='system'&&!rescue?api('fleet-list').catch(()=>null):null]);
  if(id!==serial)return;

  if(diag){s.link=link;s.metrics=metrics;s.checked=Date.now()/1000}
  if(page==='system'){s.fleet=fleet;fleetUI.mark()}
  if(page==='jobs')jobsSample=performance.now();
  state=s;if(!Object.hasOwn(s.sites,selected)||(page==='files'&&!ops78IsLocal(selected))){
   selected=page==='files'?'':(list(s.sites)[0]||'');resetFiles()
  }
  let b=primary[page];if(!selected&&page==='apps')b=primary.sites;if(page==='files')b=null;
  const manager=page==='files'&&ops78IsLocal(selected);
  if(manager)view.innerHTML='<div class="loading">正在打开目录…</div>';
  const toolbar=iconBtn('刷新','refresh','','refresh')+(manager?'<button class="newBtn" data-act="create">'+glyph('plus')+'新建</button>':'');
  const mainAction=manager?'<button class="primary mainUpload" data-act="upload">'+glyph('upload')+'上传文件</button>':b?button(...b,'','primary'):'';
  const subtitle=(s.lab?.snapshot?'隔离验收 · ECS 快照 '+stamp(s.lab.snapshot)+' · ':'')+(rescue?'SSH 救援 · ':'')+desc[page];
  const pageHeading='<div><h1>'+tabs[page][0]+'</h1><small>'+h(subtitle)+'</small></div><div class="controls">'+toolbar+mainAction+'</div>';
  $('#top').innerHTML=manager?'<div><h1>文件管理</h1></div><div class="controls">'+button('网站根目录','nav','files')+'</div>':pageHeading;
  if(page==='incidents')checkInbox();
  const html=await render();if(id===serial){view.innerHTML=html.html??html;html.ready?.();if(page==='files'){if(manager&&$('.filepanel'))$('#top').innerHTML=pageHeading;alignPath();if(manager)returnDirectoryFocus(view.querySelector('#fileRows'))}}
 }catch(e){
  if(id===serial&&auth){
   if(page==='link')showConnectionNotice('暂时无法读取名册',e.message);
   else{
    view.innerHTML=empty('读取失败',e.message,'refresh','重试');
    returnDirectoryFocus(view.querySelector('.empty button[data-act="refresh"]'))
   }
  }
 }finally{if(tracked)document.removeEventListener('focusin',noteFocus)}
}
const unitLabels={'oa-vault.service':'隔离备份执行','oa-certs.service':'站点证书任务','oa-jobs.service':'定时任务执行','ops-check':'验收进程','oa-console.service':'管理面板','oa-sites.service':'网站网关','oa-certs.timer':'站点证书续签','oa-jobs.timer':'定时任务','oa-vault.timer':'隔离备份','oa-apps.timer':'应用巡检','oa-apps.path':'应用发布监听','oa-certs.path':'新域名监听','oa-proof.service':'域名验证','ssh.service':'SSH 救援','openaige-acme-renew.timer':'独立证书续签'};
const samples=[];
let chartTab='network',chartHours='6',archive=[],lastOverview=0;
function recordSample(m){
 const last=samples.at(-1);
 if(last&&(m.time<last.time||m.time-last.time>18||m.uptime<last.uptime))samples.length=0;
 if(samples.at(-1)?.time===m.time)samples.pop();
 samples.push(m);
 while(samples.length>60||samples[0].time<m.time-360)samples.shift()
}
const tick=t=>new Date(t*1000).toLocaleTimeString('zh-CN',{hour12:false,timeZone:'Asia/Shanghai'});
const uptime=seconds=>[Math.floor(seconds/86400)+' 天',Math.floor(seconds%86400/3600)+' 小时',Math.floor(seconds%3600/60)+' 分钟'].slice(seconds>=86400?0:1,seconds>=86400?2:3).join(' ');
const oa77DiskGB=n=>Number.isFinite(n)&&n>=0?(n/1e9).toFixed(2)+' GB':'—';
const oa77DiskSummary=m=>{
 const {disk,diskUsed,diskFree}=m;
 if(!Number.isFinite(disk)||disk<=0||!Number.isFinite(diskUsed)||diskUsed<0||diskUsed>disk)return '暂无数据';
 const current=oa77DiskGB(diskUsed)+' / '+oa77DiskGB(disk);
 return Number.isFinite(diskFree)&&diskFree>=0&&diskFree<=disk-diskUsed?'可用 '+oa77DiskGB(diskFree)+' · 共 '+oa77DiskGB(disk):current;
};
function resourceGauges(m){
 const gauge=(name,n,summary)=>{
  const val=Math.round(Math.max(0,Math.min(100,n))*10)/10;
  return '<div class="gauge'+(val>=90?' high':'')+'"><div><b>'+name+'</b><strong>'+val+'%</strong></div>'+
   '<progress aria-label="'+name+'" value="'+val+'" max="100"></progress><small>'+h(summary)+'</small></div>'
 };
 return gauge('CPU',m.cpu,m.cores+' 核 · 1 分钟负载 '+m.load)+
  gauge('内存',100*m.memUsed/m.mem,oa77DiskGB(m.memUsed)+' / '+oa77DiskGB(m.mem))+
  gauge('磁盘',100*m.diskUsed/m.disk,oa77DiskSummary(m))
}
function hostUsage(m){
 const ratio=(a,b)=>Number.isFinite(a)&&a>=0&&Number.isFinite(b)&&b>0?100*a/b:NaN;
 const clamped=n=>Number.isFinite(n)?Math.round(Math.max(0,Math.min(100,n))*10)/10:null;
 const measure=(n,high=70,critical=90)=>{
  const fill=clamped(n);
  return {fill:fill??0,text:Number.isFinite(n)?Math.round(Math.max(0,n)*10)/10+'%':'—',
   tone:fill===null?'unknown':n>=critical?'critical':n>=high?'warning':'normal'};
 };
 const indicator=(name,kind,n,hint,high,critical)=>{
  const p=measure(n,high,critical);
  const status={normal:'正常',warning:'偏高',critical:'紧张',unknown:'暂无数据'}[p.tone];
  const path='M12 55a38 38 0 0 1 76 0';
  const meter=kind==='arc'?'<svg class="loadArc" viewBox="0 0 100 66" aria-hidden="true"><path d="'+path+'" pathLength="100"/><path class="loadFill" d="'+path+'" pathLength="100" stroke-dashoffset="'+(100-p.fill)+'"/></svg>':
    '<span class="loadTrack" aria-hidden="true"><svg viewBox="0 0 100 100" preserveAspectRatio="none"><rect class="loadFill" x="0" y="'+(kind==='vertical'?100-p.fill:0)+'" width="'+(kind==='vertical'?100:p.fill)+'" height="'+(kind==='vertical'?p.fill:100)+'"/></svg></span>';
  return '<div class="loadTile loadTile-'+kind+'" data-tone="'+p.tone+'" aria-label="'+h(name+' '+p.text+' '+status)+'"><span class="loadName">'+name+'</span><small>'+h(hint)+'</small>'+
   '<div class="loadMeter">'+meter+'<strong>'+p.text+'</strong></div><span class="loadState">'+status+'</span></div>'
 };
 const pair=(a,b)=>Number.isFinite(a)&&Number.isFinite(b)&&b>0?size(a)+' / '+size(b):'暂无数据';
 return '<div class="loadPreview">'+indicator('负载','vertical',ratio(m.load,m.cores),Number.isFinite(m.load)?'1 分钟 · '+m.load:'暂无数据',70,100)+
  indicator('CPU','arc',m.cpu,Number.isInteger(m.cores)&&m.cores>0?m.cores+' 核':'暂无数据')+
  indicator('内存','arc',ratio(m.memUsed,m.mem),Number.isFinite(m.memUsed)&&m.memUsed>=0&&Number.isFinite(m.mem)&&m.mem>0?oa77DiskGB(m.memUsed)+' / '+oa77DiskGB(m.mem):'暂无数据')+
  indicator('根目录 /','disk',ratio(m.diskUsed,m.disk),oa77DiskSummary(m),80,95)+'</div>'
}
function renderHostUsage(node,m){
 node.querySelector('.loadPreview')?.removeAttribute('data-stale');
 const fresh=document.createElement('template');
 fresh.innerHTML=hostUsage(m);
 const next=fresh.content.querySelectorAll('.loadTile');
 const current=node.querySelectorAll('.loadTile');
 if(current.length!==next.length){node.replaceChildren(fresh.content);return}
 next.forEach((src,i)=>{
  const dst=current[i];
  dst.dataset.tone=src.dataset.tone;dst.setAttribute('aria-label',src.getAttribute('aria-label'));
  for(const sel of ['small','strong','.loadState']) dst.querySelector(sel).textContent=src.querySelector(sel).textContent;
  const from=src.querySelector('.loadFill'), to=dst.querySelector('.loadFill'); for(const name of from.getAttributeNames()) if(name!=='class') to.setAttribute(name,from.getAttribute(name));
 })
}
function chartData(){
 const now=samples.at(-1)?.time;
 return chartTab!=='disk'&&chartHours!=='0'&&archive.length?archive.filter(p=>p.time>=now-Number(chartHours)*3600&&p.time<=now):samples
}
function trendSeries(){
 if(chartTab==='disk')return [['读取',x=>x.diskRead],['写入',x=>x.diskWrite]];
 if(chartTab==='network')return [['下行',x=>x.rx],['上行',x=>x.tx]];
 return [['CPU',x=>x.cpu],['内存',x=>pct(x.memUsed,x.mem)]];
}
function legend(p,history){
 const rate=chartTab!=='usage';
 return trendSeries().map(([name,measure])=>{
  const n=measure(p);
  return '<span>'+name+' <b>'+(Number.isFinite(n)?rate?size(n)+'/s':n+'%':'—')+'</b></span>'
 }).join('')+'<time>'+(history?'历史':'实时')+' · '+tick(p.time)+'</time>'
}
function trend(){
 const data=chartData(),m=data.at(-1);if(!m)return '<p>该时段没有记录，请切换到实时采样。</p>';
 const history=data!==samples,rate=chartTab!=='usage';
 const series=trendSeries().map(([,measure])=>measure);
 const available=x=>series.every(fn=>Number.isFinite(fn(x)));
 const valid=data.filter(available);
 if(!valid.length&&chartTab==='disk')return '<p>这块磁盘暂未取得读写数据。</p>';
 const peak=Math.max(1,...series.flatMap(fn=>valid.map(fn)));
 const cap=rate?peak:Math.ceil(peak/10)*10;
 const start=data[0].time,span=Math.max(1,m.time-start);
 const groups=[];
 let gap=false;
 for(const x of data){
  if(!available(x)){gap=true;continue}
  const last=groups.at(-1)?.at(-1);
  if(gap||!last||x.time-last.time>(history?900:18))groups.push([]);
  groups.at(-1).push(x);
  gap=false
 }
 const lines=series.map((fn,i)=>{
  const paths=groups.map(group=>{
   const pts=group.map(x=>[(4+392*(x.time-start)/span).toFixed(1),(118-108*fn(x)/cap).toFixed(1)]);
   const [cx,cy]=pts.at(-1);
   const mark=pts.length===1||group.at(-1)===m?'<circle cx="'+cx+'" cy="'+cy+'" r="3"/>':'';
   return '<polygon points="'+pts[0][0]+',118 '+pts.join(' ')+' '+cx+',118" fill="url(#wash'+i+')"/><polyline points="'+pts.join(' ')+'"/>'+mark
  }).join('');
  return '<g class="series'+i+'"><defs><linearGradient id="wash'+i+'" x2="0" y2="1"><stop stop-color="currentColor" stop-opacity=".19"/><stop offset="1" stop-color="currentColor" stop-opacity=".01"/></linearGradient></defs>'+paths+'</g>'
 }).join('');
 const label=t=>history?tick(t).slice(0,5):tick(t);
 return '<div class="legend">'+legend(m,history)+'</div><div class="plot">'+
   '<small>'+(rate?size(cap)+'/s':cap+'%')+'</small>'+
   '<svg viewBox="0 0 400 122" preserveAspectRatio="none" role="img" aria-label="最近 '+valid.length+' 次真实采样"><path d="M0 10h400M0 46h400M0 82h400M0 118h400"/>'+lines+'<line y1="6" y2="118"/></svg>'+
   (data.length>1?'<input aria-label="查看采样时间" type="range" min="'+start+'" max="'+m.time+'" value="'+m.time+'" aria-valuetext="'+tick(m.time)+'">':'')+'</div>'+
   '<div class="axis"><span>'+label(start)+'</span><span>'+valid.length+' 次采样'+(valid.length<data.length?' · 缺 '+(data.length-valid.length)+' 次':'')+'</span><span>'+(data.length>1?label(m.time):'等待下一次采样')+'</span></div>'
}
function panelTitle(label,action=''){
 return '<div class="panelTitle"><h2>'+label+'</h2>'+action+'</div>'
}
const hostPollMs=6000, hostTimeoutMs=4500;
function hostSampleCurrent(m,previous,now=Date.now()){
 if(!m||!Number.isSafeInteger(m.time)||m.time<=0||!Number.isFinite(m.uptime)||m.uptime<0)return false;
 if(!Number.isFinite(now)||Math.abs(now-1000*m.time)>30000)return false;
 return previous==null||m.time>previous;
}
function hostStatus(m,mode='live'){
 const label={live:'实时更新',returning:'正在刷新',hidden:'后台暂停',stale:'更新中断'}[mode];
 const last=Number.isSafeInteger(m?.time)&&m.time>0?' · '+(mode==='live'?'':'上次 ')+tick(m.time):' · 等待采样';
 return label+last
}
function hostSampleLabel(m){
 const mode=hostSampleCurrent(m,null)?'live':'stale';
 return '<small id="hostSample" data-freshness="'+mode+'">'+hostStatus(m,mode)+'</small>'
}
function markHostSample(mode,m=state.metrics){
 const node=$('#hostSample'),gauges=$('#gauges');
 if(!node||!gauges)return;
 node.dataset.freshness=mode;node.textContent=hostStatus(m,mode);
 if(mode==='live')gauges.removeAttribute('data-stale');else gauges.dataset.stale='true'
}
function hostChart(m){
 const timeSelect='<span id="hostHistory"'+(chartTab==='disk'?' hidden':'')+'>'+
  (archive.length?choices('historyWindow','趋势时间范围',{'6':'近 6 小时','24':'近 24 小时','0':'实时'},chartHours):'<small>实时</small>')+
  '</span><small id="hostDiskWindow"'+(chartTab==='disk'?'':' hidden')+'>数据卷 · 最近 6 分钟</small>';
 return '<section class="hostCharts">'+block(panelTitle('主机资源',hostSampleLabel(m))+
  '<div id="gauges"'+(hostSampleCurrent(m,null)?'':' data-stale="true"')+'>'+hostUsage(m)+'</div><small id="upTime">已运行 '+uptime(m.uptime)+'</small>','resources')+
  block(panelTitle('资源趋势',timeSelect)+'<div class="switches">'+[['network','网络流量'],['usage','CPU / 内存'],['disk','磁盘读写']].map(([key,label])=>'<button data-act="chart" data-value="'+key+'" aria-pressed="'+(chartTab===key)+'">'+label+'</button>').join('')+'</div>'+
  '<div id="trend">'+trend()+'</div>','traffic')+'</section>'
}
function entrySummary(link){
 if(!link?.items)return {state:'状态待核实',scope:''};
 const active=link.items.filter(c=>c.scope),pending=link.items.filter(c=>c.pair);
 const online=active.filter(c=>c.state==='已连接');
 return {state:pending.length?pending.length+' 项配对中':active.length?online.length+' / '+active.length+' 已连接':link.items.some(c=>c.unavailable)?'记录异常':'未授权',scope:active.some(c=>c.operations?.policy)?'含限时运维权限':active.length?'只读指标':'无权限'}
}
const logWarning=x=>x.action==='操作失败'||/失败|异常|未确认|未完成|已拒绝|超时|(?:^|\s)(?:0|[45]\d\d)(?=\s*·|$)/.test(x.status||'');
function taskDue(j,plan,at){
 if(!j.enabled)return {label:'已暂停',due:Infinity};
 if(!Number.isFinite(plan?.due))return {label:'计划待核实',late:true,due:Infinity};
 const {due,late,retrying}=plan,wait=Math.ceil((due-at)/60);
 const start=Math.floor((at+28800)/86400)*86400-28800;
 const local=new Date((due+28800)*1000).toISOString();
 const day=due<start+86400?'今天':due<start+172800?'明天':local.slice(0,10).replaceAll('-','/');
 let label=day+' '+local.slice(11,16);
 if(retrying)label=late?'重试延迟，待核实':wait>0?wait+' 分钟后重试':'等待重试';
 else if(wait<=0)label=late?'计划时间已过，待核实':'等待本轮调度';
 return {due,label,late,retrying}
}
function protection(s){
 const at=s.checked||s.metrics?.time||0;
 const broken=s.backups.filter(x=>x.invalid);
 const valid=s.backups.filter(x=>!x.invalid&&Number.isInteger(x.when)&&x.when>0&&x.when<=at).sort((a,b)=>b.when-a.when);
 const latest=valid[0],age=latest?at-latest.when:null;
 const verified=valid.filter(x=>x.verification==='verified'&&Number.isInteger(x.verifiedAt)&&x.verifiedAt>=x.when&&x.verifiedAt<=at);
 const point=verified[0],pointAge=point?at-point.when:null;
 const on=Object.values(s.jobs).some(j=>j.kind==='backup'&&j.enabled);
 const key=s.backupProtection?.state;
 const level=['ok','missing','unverified','stale','issue'].includes(key)?key:'unknown';
 return {broken,valid,latest,on,age,verified,point,pointAge,level,warning:level!=='ok'||!on}
}
function backupStatus(b){
 const messages={
  missing:['暂无可读快照','在备份页检查最近备份记录。'],
  unverified:['快照待校验','目前没有有效校验结果，先核对最新可读快照。'],
  stale:['恢复点已超 26 小时','最近有效校验的快照过旧，请核对最新可读快照。'],
  issue:['部分备份需复核','在备份页核对文件完整性与校验结果。'],
  unknown:['备份状态待核实','暂未收到恢复点状态，请刷新面板。']
 };
 return b.level==='ok'?null:messages[b.level]??messages.unknown
}
function systemIssues(s){
 const at=s.metrics.time,alerts=[];
 const push=(key,label,note,hint,act='nav',value=key)=>alerts.push({key,label,note,hint,act,value});
 for(const [name,d] of Object.entries(s.databaseFiles||{}))if(d.state!=='readable')push('db','数据库 · '+name,d.reason||'待核实','检查版本');
 for(const key of list(s.units).filter(k=>s.units[k]!=='active'))
  push('system',unitLabels[key]||key,'在系统管理中查看服务',s.units[key]);
 const m=s.metrics;
 if(m.diskAlert===true)push('system','磁盘空间不足','普通服务仅可用 '+oa77DiskGB(m.diskFree)+'，请核查存储用量','剩余 '+pct(m.diskFree,m.disk)+'%');
 else if(m.diskAlert==null)push('system','磁盘空间待核实','未取得普通服务可用空间，不能据此判断磁盘余量','待核实');
 const b=protection(s),notice=backupStatus(b);
 if(notice)push('backup',...notice,'查看备份');
 if(!b.on)push('jobs','自动备份未启用','检查备份任务的时间和启用状态','任务');
 for(const k of list(s.jobs)){
  const j=s.jobs[k],run=s.runs[k];
  if(!j.enabled)continue;
  if(taskDue(j,s.jobPlans?.[k],at).late)push('jobs',taskKinds[j.kind]+' · '+k,'执行计划或记录异常，请核对调度服务','待核实');
  else if(run&&logWarning(run))push('jobs',taskKinds[j.kind]+' · '+k,run.status,'上次异常')
 }
 for(const c of s.certs.items.filter(c=>needsCheck(c)||(c.expires&&c.expires-at<14*86400))){
  const due=c.retry>at?(c.state==='retry'?'最早重试 ':'计划复检 ')+(day(c.retry)===day(at)?tick(c.retry).slice(0,5):stamp(c.retry).slice(0,-3)):'查看诊断';
  const issue=c.expires&&c.expires<=at?'已过期':needsCheck(c)?certHint(c)[0]:'即将到期';
  push('certs',c.domain,(dnsLabels[c.dnsState]||'解析待核实')+' · '+due,issue,'diagnose',c.domain)
 }
 return alerts
}
function issueButton({key,label,note,hint,act,value}){
 return '<button class="incident" data-act="'+act+'" data-value="'+h(value)+'">'+ico(key)+
  '<span><b>'+h(label)+'</b><small>'+h(note)+'</small></span>'+tag(hint,true)+'</button>'
}
function ops101OverviewStatus(s){
 const sampled=s.checked||s.metrics?.time;
 const at=Number.isFinite(sampled)&&sampled>0&&sampled<253402272000?sampled:0;
 const units=Object.values(s.units||{}),active=units.filter(x=>x==='active').length;
 const unitValue=units.length?active+' / '+units.length+' 运行中':'状态待核实';
 const unitNote=units.length?(active===units.length?'受监测的本机服务':'有服务未处于运行状态'):'未收到本机服务清单';
 const jobsKnown=!!s.jobs&&typeof s.jobs==='object'&&!Array.isArray(s.jobs);
 const jobs=Object.entries(jobsKnown?s.jobs:{}),enabled=jobs.filter(([,j])=>j?.enabled===true);
 const verified=at&&Array.isArray(s.backups)&&s.backups.filter(x=>!x.invalid&&Number.isSafeInteger(x.when)&&x.when>0&&x.when<=at&&x.verification==='verified'&&Number.isSafeInteger(x.verifiedAt)&&x.verifiedAt>=x.when&&x.verifiedAt<=at).sort((a,b)=>b.when-a.when)[0];
 const backupState=s.backupProtection?.state;
 const backupValue=backupState==='ok'&&verified?'已校验':({missing:'暂无可读快照',unverified:'等待校验',stale:'校验点过旧',issue:'部分需复核'})[backupState]||'状态待核实';
 const backupNote=verified?'最近校验通过的快照 · '+stamp(verified.when):'未核实可恢复的快照';
 const plans=enabled.flatMap(([key,j])=>{
  const plan=s.jobPlans?.[key];
  return at&&Number.isFinite(plan?.due)&&plan.due>0&&plan.due<253402272000?[{kind:j.kind,...taskDue(j,plan,at)}]:[];
 }).sort((a,b)=>Number(a.late)-Number(b.late)||a.due-b.due);
 const next=plans[0];
 const nextValue=next?next.label:enabled.length?'计划待核实':jobsKnown?'没有启用任务':'未取得计划';
 const nextNote=next?(taskKinds[next.kind]||'定时任务')+' · '+enabled.length+' 项已启用':jobsKnown?enabled.length+' 项已启用':'未收到任务配置';
 const cells=[['system','本机服务',unitValue,unitNote,active<units.length],['backup','备份保护',backupValue,backupNote,backupState==='missing'||backupState==='stale'||backupState==='issue'],['jobs','任务调度',nextValue,nextNote,!!next?.late]];
 return '<section class="ops101Status" aria-labelledby="ops101StatusTitle"><div class="ops101StatusHead"><h2 id="ops101StatusTitle">运维状态</h2>'+(at?'<small>快照 · '+h(stamp(at))+'</small>':'')+'</div><div class="ops101StatusGrid">'+cells.map(([key,label,value,note,alert])=>
  '<button type="button" class="ops101StatusCell" data-act="nav" data-value="'+key+'"><span class="ops101StatusIcon" aria-hidden="true">'+ico(key)+'</span><span class="ops101StatusText"><small>'+label+'</small><b'+(alert?' class="ops101StatusAttention"':'')+'>'+h(value)+'</b><small>'+h(note)+'</small></span><span class="ops101StatusArrow" aria-hidden="true">›</span></button>').join('')+'</div></section>'
}
function dashboard(s){
 const m=s.metrics,sites=list(s.sites);
 recordSample(m);archive=s.trend||[];lastOverview=Date.now();
 if(!archive.length)chartHours='0';
 const issues=systemIssues(s);
 const hostname='<div class="opsHostHeading"><span class="opsHostIcon">'+ico('system')+'</span><div><h2>'+h(location.hostname)+'</h2><small>'+h(s.system||'Linux')+' · '+h(m.cores)+' 核 · '+oa77DiskGB(m.mem)+' 内存</small></div></div>';
 const summary=block('<div class="opsHostStrip">'+hostname+'<div class="opsHostActions">'+button('主机详情','nav','system')+'</div></div>','opsHostSummary');
 const alert=issues.length?block(panelTitle('需处理 <small class="ops102Count">'+issues.length+' 项</small>',button('查看全部','nav','incidents'))+issues.slice(0,2).map(issueButton).join(''),'opsActiveIssues'):'';
 const website=sites.sort((a,b)=>s.sites[b].changed-s.sites[a].changed).slice(0,3).map(k=>{
   const site=s.sites[k];
   return '<div class="recentSite"><button data-act="siteops" data-value="'+h(k)+'"><b>'+h(site.domains[0])+'</b><small>'+formatKind(site)+' · '+siteStatus(site)+'</small></button>'+(site.upstream?'':ops87Named('文件','openfiles',k,site.domains[0]||k))+ops87Named('管理','siteops',k,site.domains[0]||k)+'</div>'
 }).join('')||'<p>尚未添加网站。新建后可以绑定域名和上传文件。</p>';
 return '<div class="opsOverview">'+summary+hostChart(m)+'<div class="ops102Pair">'+
  block(panelTitle('网站 <small class="ops102Count">共 '+sites.length+' 个</small>','<div class="ops102SiteActions">'+button('添加网站','site')+button('全部网站','nav','sites')+'</div>')+website,'opsSiteSummary')+alert+'</div>'+ops101OverviewStatus(s)+'</div>';
}
const eventName=action=>({cert:'检查证书',backup:'创建备份',download:'下载备份',exportdb:'导出数据库',job:'运行任务'})[action]||action;
function events(rows){
 return rows.length?rows.map(e=>row(h(eventName(e.action))+' '+h(e.target),stamp(e.time),tag(e.status,logWarning(e)))).join(''):'<p>暂无管理记录</p>'
}
function selector(){
 const sites=list(state.sites).filter(ops78IsLocal),current=sites.includes(selected)?selected:sites[0];
 const name=current?ops78Domain(current):'暂无可管理网站';
 const head='<span class="ops101SiteMark">'+glyph('web')+'</span><span class="ops101SiteText"><small>当前网站</small><b title="'+h(name)+'">'+h(name)+'</b></span>';
 if(!sites.length)return '<div class="ops101SitePicker"><div class="ops101SiteTrigger" aria-disabled="true">'+head+'</div></div>';
 const arrow='<svg class="ops101SiteChevron" aria-hidden="true" width="16" height="16" viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.6"><path d="m5.5 8 4.5 4.5L14.5 8" stroke-linecap="round" stroke-linejoin="round"/></svg>';
 const count=sites.length+' 个站点';
 const search=sites.length>8?'<label class="ops101SiteSearch">'+glyph('search')+'<input type="search" data-file-site-query aria-label="搜索域名或站点名称" placeholder="搜索域名或站点名称" autocomplete="off" autocapitalize="none" spellcheck="false" enterkeyhint="search"></label>':'';
 return '<details class="ops101SitePicker" data-file-site-picker><summary class="ops101SiteTrigger" aria-label="当前网站 '+h(name)+'，切换网站">'+head+arrow+'</summary>'+
  '<div class="ops101SiteMenu" role="group" aria-label="选择网站"><div class="ops101SiteMenuTitle"><span>切换网站</span><span data-file-site-count data-total="'+sites.length+'" role="status" aria-atomic="true">'+count+'</span></div>'+search+
  '<div class="ops101SiteResults">'+
   sites.map(k=>{const chosen=k===current,domain=ops78Domain(k);return '<button type="button" class="ops101SiteOption" data-file-site="'+h(k)+'"'+(chosen?' aria-current="true"':'')+'><span title="'+h(domain)+'">'+h(domain)+'</span>'+(chosen?glyph('check'):'')+'</button>'}).join('')+
   (search?'<p class="ops101SiteEmpty" data-file-site-empty hidden>没找到匹配站点，试试其他关键词。</p>':'')+
  '</div></div></details>'
}
function ops101FileSiteFilter(picker){
 const q=picker.querySelector('[data-file-site-query]');
 if(!q)return;
 const terms=q.value.trim().toLowerCase().split(/\s+/).filter(Boolean);
 const matches=[...picker.querySelectorAll('[data-file-site]')].reduce((n,opt)=>{
  const site=state.sites[opt.dataset.fileSite],domains=Array.isArray(site?.domains)?site.domains:[];
  const label=[opt.firstElementChild.textContent,opt.dataset.fileSite,...domains].join(' ').toLowerCase();
  opt.hidden=terms.some(term=>!label.includes(term));
  return n+Number(!opt.hidden)
 },0);
 const count=picker.querySelector('[data-file-site-count]');
 const label=terms.length?'找到 '+matches+' / '+count.dataset.total+' 个站点':count.dataset.total+' 个站点';
 if(count.textContent!==label)count.textContent=label;
 picker.querySelector('[data-file-site-empty]').hidden=matches>0;
 picker.querySelector('.ops101SiteResults').scrollTop=0
}
function ops101FileSiteReset(picker){
 const q=picker.querySelector('[data-file-site-query]');
 if(q&&q.value){q.value='';ops101FileSiteFilter(picker)}
}
function ops101FileSiteClose(picker,restore=false){
 picker.open=false;
 ops101FileSiteReset(picker);
 if(restore)picker.querySelector('summary')?.focus({preventScroll:true})
}
function ops101FileSiteSearch(e){
 const q=e.target.closest?.('[data-file-site-query]');
 const picker=q?.closest('[data-file-site-picker][open]');
 if(picker&&!e.isComposing)ops101FileSiteFilter(picker)
}
document.addEventListener('input',ops101FileSiteSearch);
document.addEventListener('compositionend',ops101FileSiteSearch);
document.addEventListener('toggle',e=>{
 const picker=e.target;
 if(picker.matches?.('[data-file-site-picker]:not([open])'))ops101FileSiteReset(picker)
},true);
document.addEventListener('click',e=>{
 const picker=document.querySelector('[data-file-site-picker][open]');
 if(!picker)return;
 const opt=e.target.closest?.('[data-file-site]');
 if(!picker.contains(e.target)){ops101FileSiteClose(picker);return}
 if(!opt)return;
 const key=opt.dataset.fileSite;
 ops101FileSiteClose(picker,true);
 if(key&&key!==selected&&ops78IsLocal(key))void navigate('files',false,key).then(()=>{
  if(document.activeElement===document.body)document.querySelector('[data-file-site-picker] summary')?.focus({preventScroll:true})
 }).catch(err=>toast(err.message))
});
document.addEventListener('focusin',e=>{
 const picker=document.querySelector('[data-file-site-picker][open]');
 if(picker&&!picker.contains(e.target))ops101FileSiteClose(picker)
});
document.addEventListener('keydown',e=>{
 const picker=e.target.closest?.('[data-file-site-picker]');
 if(!picker||e.isComposing||e.altKey||e.ctrlKey||e.metaKey)return;
 if(e.key==='Escape'&&picker.open){e.preventDefault();ops101FileSiteClose(picker,true);return}
 const query=e.target.matches?.('[data-file-site-query]');
 if(query&&e.key==='Enter')e.preventDefault();
 if(query&&!['ArrowDown','ArrowUp','Enter'].includes(e.key))return;
 if(!['ArrowDown','ArrowUp','Home','End','Enter'].includes(e.key)||(!query&&e.key==='Enter')||(!picker.open&&['Home','End'].includes(e.key)))return;
 const opts=[...picker.querySelectorAll('[data-file-site]:not([hidden])')];
 if(!opts.length)return;
 e.preventDefault();picker.open=true;
 const at=opts.indexOf(e.target),active=opts.findIndex(b=>b.getAttribute('aria-current')==='true');
 const step=e.key==='ArrowUp'?-1:1;
 const i=e.key==='Home'?0:e.key==='End'?opts.length-1:query?(step>0?0:opts.length-1):
  at<0?(active<0?(step>0?0:opts.length-1):active):(at+step+opts.length)%opts.length;
 opts[i].focus()
});
const day=t=>t?new Date(t*1000).toLocaleDateString('zh-CN',{timeZone:'Asia/Shanghai',year:'numeric',month:'2-digit',day:'2-digit'}):'—';
const certLabels={ready:'证书已登记',issuing:'验证中',pending:'等待检查',error:'需检查',local:'自签轮换',external:'外部管理'};
const dnsLabels={matched:'A 已匹配',absent:'无 A 记录',mismatch:'A 指向不符',ipv6:'需核对 IPv6',mixed:'解析不一致',partial:'部分查询失败',unavailable:'DNS 查询失败',stale:'解析快照过期',unknown:'解析待核实'};
function certHint(c){
 if(opsCertHelperBlocked(c))return ['续签受阻','辅助服务未验证'];
 if(c.state==='disabled')return ['续签未启用','没有已核实的 OPS 续签安排'];
 const dns=dnsLabels[c.dnsState]||'解析待核实',reason=c.policy||'';
 if(c.state==='dns'){
  if(c.method==='dns')return ['等待授权',reason];
  if(reason.includes('未配置服务器'))return ['配置缺失',reason];
  if(c.dnsState==='matched')return ['待复检','A 已匹配 · 等待下轮验证'];
  return [c.dnsState==='absent'?'等待解析':dns,c.dnsState==='mismatch'?reason:dns+' · 下轮复检'];
 }
 if(c.state==='retry'){
  if(reason.includes('限流'))return ['CA 限流',reason];
  if(reason.includes('CAA'))return ['CAA 限制',reason];
  if(c.method==='dns')return ['DNS-01 失败',reason];
  if(reason.includes('备案拦截页'))return ['备案拦截',dns+' · HTTP-01 收到备案拦截页'];
  if(reason.includes('HTTP-01 返回 403'))return ['HTTP 403',dns+' · 验证被拒，请查备案或访问规则'];
  if(reason.includes('HTTP-01 返回 404'))return ['HTTP 404',dns+' · 未找到验证文件'];
  if(reason.includes('签发机构尚未查询'))return ['CA 解析异常',dns+' · 签发机构未查到正确记录'];
  if(reason.includes('连接超时'))return ['连接失败',dns+' · '+reason];
  return ['签发待重试',dns+' · '+(reason.startsWith('申请未通过')?'上次签发未通过，原因未确认':reason)];
 }
 return [certLabels[c.state]||c.type,reason]
}
const needsCheck=c=>opsCertHelperBlocked(c)||['error','dns','retry','external'].includes(c.state);
function siteCertificate(k){
 const domains=state.sites[k].domains;
 const certs=domains.map(d=>state.certs.items.find(c=>c.domain===d)).filter(Boolean);
 const ready=certs.filter(c=>c.state==='ready').length;
 let label;
 if(certs.length&&certs.every(c=>certHint(c)[0]===certHint(certs[0])[0]))label=certHint(certs[0])[0];
 else if(ready===domains.length)label='全部证书已登记';
 else if(certs.some(needsCheck))label='需检查 '+certs.filter(needsCheck).length+' 个域名';
 else if(certs.every(c=>c.state==='local'))label='自签自动轮换';
 else if(certs.some(c=>['pending','issuing'].includes(c.state)))label='正在签发';
 else label='可信证书 '+ready+'/'+domains.length;
 return button('SSL · '+(label||'排队中'),'sitetls',k,certs.some(needsCheck)?'tlslink warn':'tlslink');
}
const engines={static:'静态网站',php:'PHP 8.3',node:'Node.js 24',python:'Python · WSGI'};
const instructions={
 static:'压缩包根目录放 index.html，适合品牌官网和构建好的前端。',
 php:'根目录放 index.php，使用 PHP-FPM。请求统一交给入口脚本，支持 PHP SQLite 扩展。',
 node:'根目录放 server.js，监听 process.env.PORT。请一并打包依赖，不会自动执行安装脚本。',
 python:'根目录放 app.py，导出 WSGI 对象 application，使用 Gunicorn。请一并打包所需模块。'
};
const kindOf=s=>s?.runtime||'static';
const ops80DefaultNode='24.24.0';
const ops89Version=v=>typeof v==='string'&&/^\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(v);
const ops80NodeVersion=s=>ops89Version(s?.nodeVersion)?s.nodeVersion:ops80DefaultNode;
function ops80EngineName(kind,site=null){
 if(kind==='node')return 'Node.js '+(site?ops80NodeVersion(site):'');
 const version=state.engines?.[kind];
 if(kind==='php')return typeof version==='string'&&/^8\.[0-9]+\.[0-9]+$/.test(version)?'PHP '+version:'PHP';
 if(kind==='python')return typeof version==='string'&&/^3\.[0-9]+\.[0-9]+$/.test(version)?'Python '+version+' · WSGI':'Python · WSGI';
 return engines[kind]||'未知环境'
}
const formatKind=s=>s.upstream?'反向代理 · '+h(s.upstream):h(ops80EngineName(kindOf(s),s));
const shapes={
 upload:'M12 16V3 M6 9l6-6 6 6 M4 16v3a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2v-3',
 plus:'M5 12h14 M12 5v14',
 check:'M4 12l5 5L20 6',
 web:'M21 12a9 9 0 1 1-18 0 9 9 0 1 1 18 0 M3 12h18 M12 3c5 5 5 13 0 18-5-5-5-13 0-18Z',
 folder:'M3 6a2 2 0 0 1 2-2h5l2 3h7a2 2 0 0 1 2 2v9a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2Z M3 10h18',
 file:'M6 3h8l5 5v13H6z M14 3v6h5 M9 13h7 M9 17h4',
 code:'M8 7l-5 5 5 5 M16 7l5 5-5 5 M14 4l-4 16',
 image:'M4 4h16v16H4z M4 17l5-6 4 4 3-3 4 5 M15 8h1',
 archive:'M5 3h14v18H5z M11 3v3h2v3h-2v3h2v3h-2v2h2',
 search:'M17 10.5a6.5 6.5 0 1 1-13 0 6.5 6.5 0 1 1 13 0 M15.5 15.5 21 21',
 refresh:'M20 11a8 8 0 1 0-2 6 M20 5v6h-6',
 more:'M5 12h.1 M12 12h.1 M19 12h.1',back:'M19 12H5m6-6-6 6 6 6',
 down:'M12 3v12 M6 10l6 6 6-6 M4 16v4h16v-4',
 tree:'M4 5h16v14H4z M10 5v14 M13 10h4 M13 14h3',
 close:'M6 6l12 12M6 18 18 6'
};
const glyph=k=>'<svg class="glyph" aria-hidden="true" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="'+(k==='more'?3.5:1.7)+'" stroke-linecap="round" stroke-linejoin="round"><path d="'+shapes[k]+'"/></svg>';
const iconBtn=(text,act,key,icon)=>'<button type="button" class="iconbtn" aria-label="'+h(text)+'" title="'+h(text)+'" data-act="'+act+'" data-value="'+h(key)+'">'+glyph(icon)+'</button>';
const finder=(id,hint,v)=>'<div class="finder">'+glyph('search')+'<input id="'+id+'" type="search" placeholder="'+hint+'" aria-label="'+hint+'" value="'+h(v)+'" autocomplete="off"></div>';
// Each list owns its query and page in this signed-in tab only. Never write
// searched paths, identifiers, or audit terms to storage or the URL.
const ops76=(()=>{
 const size=10,views=new Map(),sources=new Map();
 const auditDefault=()=>({term:'',source:'',issues:false,trail:[{cursor:'',start:0,basePage:0}],offset:0});
 let audit=auditDefault();
 function leave(){sources.clear()}
 function clear(){leave();views.clear();audit=auditDefault()}
 function stateFor(key,scope=''){
  let model=views.get(key);
  if(!model||model.scope!==scope){model={q:'',page:0,scope};views.set(key,model)}
  return model
 }
 function windowOf(key,items,scope=''){
  const model=stateFor(key,scope),count=items.length,pages=Math.max(1,Math.ceil(count/size));
  const index=model.page=Math.max(0,Math.min(model.page,pages-1)),from=index*size;
  const btn=(label,step,disabled)=>'<button type="button" data-ops76-step="'+step+'"'+(disabled?' disabled':'')+'>'+label+'</button>';
  const footer=pages<2?'':'<div class="ops76Pager" data-ops76-pager="'+key+'" role="group" aria-label="翻页">'+
   btn('上一页',-1,!index)+'<span role="status" aria-live="polite">'+(index+1)+' / '+pages+' <span>· '+count+' 条</span></span>'+btn('下一页',1,index===pages-1)+'</div>';
  return {items:items.slice(from,from+size),footer}
 }
 const norm=text=>String(text??'').normalize('NFKC').toLowerCase();
 function paint(key){
  const {items,render,text,wrap}=sources.get(key),model=views.get(key);
  const terms=norm(model.q).trim().split(/\s+/).filter(Boolean);
  const found=terms.length?items.filter((x,i)=>{
   const content=norm(text(x,i));return terms.every(word=>content.includes(word))
  }):items;
  const win=windowOf(key,found,model.scope);
  if(!found.length)return '<p class="ops76None" role="status">没有匹配的记录</p>';
  const html=win.items.map(x=>render(x)).join('');
  return (terms.length&&found.length<=size?'<small class="ops76Count" role="status">找到 '+found.length+' 条</small>':'')+(wrap?wrap(html):html)+win.footer
 }
 function listOf(key,items,hint,text,render,{scope='',wrap,small=true}={}){
  if(!items?.length)return '';
  const model=stateFor(key,scope);
  sources.set(key,{items,text,render,wrap});
  if(!small&&items.length<=size&&!model.q)return wrap?wrap(items.map(x=>render(x)).join('')):items.map(x=>render(x)).join('');
  const search=finder('ops76-'+key,hint,model.q).replace('type="search"','type="search" data-ops76-find="'+key+'" maxlength="160" aria-controls="ops76-out-'+key+'"');
  return '<div class="ops76List" data-ops76-list="'+key+'">'+search+
    '<div class="ops76Out" id="ops76-out-'+key+'" tabindex="-1" role="region" aria-label="'+h(hint.replace(/^搜索/,'')+'列表')+'">'+paint(key)+'</div></div>'
 }
 function search(e){
  const field=e.target,key=field.dataset?.ops76Find;
  if(!key||e.isComposing||!sources.has(key))return;
  const out=field.closest('[data-ops76-list]')?.querySelector('.ops76Out');
  if(!out)return;
  const m=views.get(key);m.page=0;m.q=field.value;
  out.innerHTML=paint(key)
 }
 document.addEventListener('compositionend',search);
 document.addEventListener('input',search);
 document.addEventListener('keydown',e=>{
  if(e.key==='Enter'&&e.target.matches?.('input[data-ops76-find]')&&!e.isComposing){e.preventDefault();search(e)}
 });
 function move(out){
  if(!out?.isConnected)return;
  out.focus({preventScroll:true});out.scrollIntoView({block:'start',behavior:'instant'})
 }
 document.addEventListener('click',e=>{
  const b=e.target.closest?.('[data-ops76-step]');if(!b||b.disabled)return;
  const key=b.closest('[data-ops76-pager]')?.dataset.ops76Pager,model=views.get(key);
  if(!model)return;
  let out=b.closest('.ops76Out');
  model.page=Math.max(0,model.page+Number(b.dataset.ops76Step));
  if(key==='files'){out=$('#fileRows');repaintFiles()}
  else if(key==='sites'){out=$('#siteRows');out.innerHTML=siteRows()}
  else if(key==='certs'){out=$('#certRows');out.innerHTML=certificateCards(state)}
  else if(out&&sources.has(key))out.innerHTML=paint(key);
  else return;
  move(out)
 });
 function cleanFiles(){views.delete('files')}
 return {size,windowOf,list:listOf,leave,clear,move,cleanFiles,get audit(){return audit},set audit(v){audit=v},auditDefault}
})();
const choices=(id,label,items,value)=>'<select class="compact" id="'+id+'" aria-label="'+label+'">'+list(items).map(k=>option(k,items[k],value)).join('')+'</select>';
const siteStatus=t=>!t.enabled?'已暂停':!t.size&&!t.upstream?'待发布':'本机启用';
function ops87Named(label,act,value,displayName,style=''){
 return button(label,act,value,style).replace('<button ','<button aria-label="'+h(label+' · '+displayName)+'" ')
}
let siteQuery='',siteFilter='',managedSite='';
let opsSiteFocusOrigin=null;
// Only the directory-to-manager transition moves focus, not background repaints.
async function opsSiteFocusTransition(k,trigger,returning){
 const activeOrigin=opsSiteFocusOrigin;
 if(returning)opsSiteFocusOrigin=null;
 else opsSiteFocusOrigin={site:k,named:trigger.hasAttribute('aria-label')};
 let moved=false;
 const noteFocus=e=>{if(e.target!==document.body&&e.target!==document.documentElement&&e.target!==trigger)moved=true};
 document.addEventListener('focusin',noteFocus,true);
 try{
  managedSite=returning?'':k;
  const loaded=navigate('sites'),ticket=serial;
  await loaded;
  const active=document.activeElement;
  if(!auth||moved||dlg.open||document.hidden||page!=='sites'||ticket!==serial||
     managedSite!==(returning?'':k)||
     (active&&active!==document.body&&active!==document.documentElement&&active!==trigger))return;
  const visible=el=>el?.isConnected&&!el.matches(':disabled')&&!el.closest('[hidden],[inert]')&&
     el.getClientRects().length>0&&getComputedStyle(el).visibility==='visible';
  const h2=returning?null:view.querySelector('.ownerSiteManage [data-ops-site-focus]');
  if(visible(h2)){h2.focus();return}
  const buttons=[...view.querySelectorAll('#siteRows button[data-act="siteops"]')].filter(
    b=>b.dataset.value===k&&visible(b));
  const wanted=activeOrigin?.site===k?activeOrigin.named:true;
  const target=buttons.find(b=>b.hasAttribute('aria-label')===wanted)||buttons[0]||
    view.querySelector('#siteSearch,.empty button[data-act="refresh"]');
  if(visible(target)){target.focus();return}
  const title=$('#top h1');
  if(visible(title)){title.tabIndex=-1;title.focus()}
 }finally{document.removeEventListener('focusin',noteFocus,true)}
}
function sitePage(){
 if(Object.hasOwn(state.sites,managedSite))return managedSiteView(managedSite);
 const filters={'':'全部状态','本机启用':'本机启用','待发布':'待发布','已暂停':'已暂停'};
 return '<section class="tools">'+finder('siteSearch','搜索网站或域名',siteQuery)+choices('siteFilter','筛选网站状态',filters,siteFilter)+'</section><div id="siteRows" tabindex="-1" role="region" aria-label="网站列表">'+siteRows()+'</div>'
}
function siteRows(){
 const q=siteQuery.trim().toLowerCase();
 const matched=list(state.sites).filter(k=>{
  const s=state.sites[k];
  return (!siteFilter||siteStatus(s)===siteFilter)&&[k,...s.domains].some(v=>v.includes(q))
 });
 const win=ops76.windowOf('sites',matched,JSON.stringify([q,siteFilter])),keys=win.items;
 if(!keys.length)return empty('没有匹配的网站','可以查找主域名、别名或站点标识。','clearSites','清除筛选');
 return '<div class="ownerSiteList">'+keys.map(k=>{
  const site=state.sites[k];
  return block(row(h(site.domains[0]),h(k)+' · '+formatKind(site)+' · '+h(managerSiteState(site)),ops87Named('管理网站','siteops',k,site.domains[0]||k,'primary')),'ownerSiteListItem')
 }).join('')+'</div>'+win.footer
}
const managerSiteState=s=>!s.enabled?'已暂停':!s.upstream&&!s.size?'待部署':'已启用';
function ops75Code(s){
 const code=s?.publication?.code;
 return typeof code==='string'&&/^OPS-([0-9]{4})-YH\1[0-9]{4}-[0-9]{4}$/.test(code)?code:(typeof s?.release==='string'?s.release.slice(0,8):'—');
}
function ops75PublicationTime(s){
 const at=s?.publication?.at;
 return Number.isSafeInteger(at)&&at>0&&at<=253402300799&&ops75Code(s)===s.publication.code?'发布 '+stamp(at)+' · ':'';
}
function managedSiteView(k){
 const s=state.sites[k],local=!s.upstream,existing=local&&s.size>0;
 const location=local?'网站文件托管在此服务器':'反向代理 · 文件由上游服务管理';
 const runtime=formatKind(s);
 const release=local&&(existing||ops75Code(s)!==s.release?.slice(0,8))?'<span class="ops75VersionCode">'+h(ops75Code(s))+'</span> · '+size(s.size):local?'尚未发布':'由上游管理';
 const primary=local?'<div class="siteManageActions">'+button(existing?'发布新版本':'首次部署','deploy-managed',k,'primary')+
  (existing||kindOf(s)==='static'?button('文件管理','openfiles',k):'')+'</div>':'';
 const tls=(state.certs?.items||[]);
 return '<div class="ownerSiteManage">'+
  block(button('返回网站列表','sitesdirectory','','quiet')+
   '<div class="siteManageHead">'+title(s.domains[0],k+' · '+location).replace('<h2>','<h2 tabindex="-1" data-ops-site-focus>')+opsUnifiedSiteStatus(s)+'</div>'+
   '<p>当前版本：'+release+'</p>'+primary,'siteManageSummary')+
  '<div class="siteManageGrid">'+
  block(title('网站配置','域名、站点状态和运行方式。')+
   row('域名与运行设置',runtime,button('配置','site',k))+
    (local?ops83Storage('网站文件已用',s.size,'site','liveSiteUse'):'')+
   row('连通性','立即检查此站，不更改配置。',button('检查','probe',k)))+
  siteDatabasePanel(k)+
  block(title('SSL 证书','按域名显示最近一次核验状态。')+
   s.domains.map(d=>{
    const c=tls.find(x=>x.domain===d);
    return row(h(d),c?h(certHint(c)[0]+(c.expires?' · 到期 '+day(c.expires):'')):'待首次校验',button('查看证书状态','site-cert-status',d))
   }).join(''))+
  block(title('版本与日志','查看历史发布记录或检查访问日志。')+
   ops88SiteBackup(s)+ops88SiteEntry(s,k)+
   row('访问日志','查看本面板记录的本站请求。',button('访问日志','access',k)))+
  block('<details class="siteChanges"><summary>暂停或移除网站</summary>'+
   row('网站状态',h(siteStatus(s)),!s.enabled&&!s.upstream&&!s.size&&kindOf(s)!=='static'?'':button(s.enabled?'暂停网站':'启用网站','toggleSite',k))+
   row('移除网站','从站点名册移除并停止路由。',button('移除网站','retire',k,'danger'))+'</details>')+
  '</div></div>'
}

function appRows(){
 return ops76.list('apps',list(state.sites),'搜索应用、域名或版本',
  k=>{const s=state.sites[k];return [k,...s.domains,formatKind(s),ops75Code(s),siteStatus(s)].join(' ')},k=>{
  const s=state.sites[k],dynamic=kindOf(s)!=='static'&&!s.upstream;
  const tools=button('切换环境','runtime',k)+button('文件','openfiles',k)+button('访问日志','access',k)+(dynamic&&s.enabled&&s.size?button('重启','relaunch',k):'');
  return block(row(h(k)+' '+tag(siteStatus(s),siteStatus(s)!=='本机启用'),h(s.domains.join(' · ')),button('发布版本','deploy',k)+button('版本','versions',k))+
    row(formatKind(s)+(s.upstream?'':' · '+size(s.size)),stamp(s.changed)+' · '+h(ops75Code(s)),tools))
 })
}
let certQuery='',certFilter='';
function certificateHead(s){
 const checked=s.certs.checked,at=s.certs.asOf||checked,live=s.units['oa-certs.timer']==='active';
 const trusted=s.certs.items.filter(c=>c.type==='CA 签发'&&c.expires>at).length;
 const problem=s.certs.items.filter(c=>certificateIssue(c,at)).length;
 return panelTitle('证书与续签',tag(live?'计时器在运行 · 不代表续签已启用':'计时器未核实运行',!live))+
  '<p>'+trusted+' 份未到期 CA 证书记录 · '+problem+' 个需关注</p>'+
  '<small>'+(checked?'最近检查 '+stamp(checked):'等待首次检查')+' · 这是快照，不是线上 HTTPS 实测</small>'
}
const certificateIssue=(c,at)=>opsCertHelperBlocked(c)||needsCheck(c)||!!(c.expires&&c.expires-at<14*86400);
const opsCertWhen=t=>Number.isSafeInteger(t)&&t>0&&t<253402243200;
const opsCertTime=t=>new Intl.DateTimeFormat('zh-CN',{timeZone:'Asia/Shanghai',year:'numeric',month:'2-digit',day:'2-digit',hour:'2-digit',minute:'2-digit',second:'2-digit',hourCycle:'h23'}).format(t*1000);
const opsCertPolicyDenied=c=>c.method==='disabled'||c.reason==='NO_EXACT_DOMAIN_RULE'||c.policy==='当前未授权自动续签，原证书保留';
const opsCertHelperBlocked=c=>c.state==='disabled'&&c.reason==='HELPER_UNVERIFIED'&&!opsCertPolicyDenied(c);
function certRenewalPolicy(c){
 if(opsCertHelperBlocked(c))return '辅助服务未验证，OPS 续签未启用';
 if(c.state==='disabled'||c.method==='disabled')return 'OPS 续签未启用';
 if(c.state==='external'||c.method==='import')return '由外部管理，不由 OPS 续签';
 if(c.method==='private'||c.state==='local')return '本机自签轮换，不是公网续签';
 if(c.method==='http'||c.method==='dns')return '已记录 '+c.method.toUpperCase()+'-01 验证方式；启用状态未核实';
 return 'OPS 续签未确认'
}
function opsCertEvidence(c,snapshot){
 const observed=snapshot?.checked,reported=snapshot?.asOf;
 const at=opsCertWhen(reported)?reported:opsCertWhen(observed)?observed:0;
 const canDate=opsCertWhen(c.attemptedAt)&&opsCertWhen(observed)&&c.attemptedAt<=observed&&c.attemptedAt<=at;
 const disabled=c.state==='disabled'||c.method==='disabled'||c.state==='external'||c.method==='import';
 const mode=certRenewalPolicy(c);
 const last=c.state==='retry'?'上次未通过':c.state==='dns'?'上次预检未通过':c.state==='issuing'?'正在处理':'暂无可核对的尝试记录';
 const lastNote=canDate&&(c.state==='retry'||c.state==='dns')?opsCertTime(c.attemptedAt)+'（北京时间）':
  (c.state==='retry'||c.state==='dns'?'没有尝试时间，不能用快照时间代替':'成功后可能不保留尝试记录');
 const record=opsCertWhen(c.expires)&&at&&['CA 签发','本机自签'].includes(c.type);
 const material=record?(c.expires>at?'证书记录仍在有效期内':'证书记录已过期'):'没有可核对的有效期';
 const materialNote=(record?'到期 '+opsCertTime(c.expires)+'（北京时间） · ':'')+'服务中的 HTTPS 证书未核验';
 const next=opsCertHelperBlocked(c)?'等待验证辅助服务':disabled?'无 OPS 续签安排':at&&opsCertWhen(c.retry)?
  (c.retry<=at?'已到复检窗口，待后台检查':(c.state==='retry'?'最早重试 ':'预计复检 ')+opsCertTime(c.retry)+'（北京时间）'):
  at&&opsCertWhen(c.renewAt)?
   (c.renewAt<=at?'已到更新窗口，待后台检查':'预计更新窗口 '+opsCertTime(c.renewAt)+'（北京时间）'):
   '下次时间未核实';
 return [['上次尝试',last,lastNote],['当前证书',material,materialNote],['下次计划',next,mode]]
}
function opsCertEvidenceRows(c,snapshot){
 return '<dl class="opsCertEvidence" aria-label="续签证据">'+opsCertEvidence(c,snapshot).map(([k,v,n])=>
  '<div><dt>'+h(k)+'</dt><dd><strong>'+h(v)+'</strong><small>'+h(n)+'</small></dd></div>').join('')+'</dl>'
}
function opsCertReadReason(c,reason){
 if(opsCertHelperBlocked(c))return '辅助服务尚未通过验证，本轮不会发起 OPS 续签';
 if(c.state==='ready'&&(c.method==='http'||c.method==='dns'))return '有 ACME 证书记录，实际续签状态需独立核对';
 if(c.state==='pending'&&!c.method)return '等待首次取得证书状态';
 return reason
}
function certificateCards(s){
 const q=certQuery.trim().toLowerCase(),at=s.certs.asOf||s.certs.checked;
 const matched=s.certs.items.filter(c=>[c.domain,c.policy,c.type,certHint(c)[0]].join(' ').toLowerCase().includes(q)&&
  (!certFilter||(certFilter==='issues'?certificateIssue(c,at):certFilter==='panel'?c.domain===location.hostname:c.domain!==location.hostname)));
 const win=ops76.windowOf('certs',matched.sort((a,b)=>Number(certificateIssue(b,at))-Number(certificateIssue(a,at))||a.expires-b.expires),JSON.stringify([q,certFilter])),found=win.items;
 if(!found.length)return empty('没有匹配的证书','可以查找域名、验证状态或错误码。','clearcerts','清除筛选');
 return found.map(c=>{
  const [stateLabel,reason]=certHint(c),expiring=c.expires&&c.expires-at<14*86400;
  const status=c.expires&&c.expires<=at?'已过期':expiring&&!needsCheck(c)?'即将到期':stateLabel;
  const label=c.domain===location.hostname?'管理面板':'网站';
  const note=c.type==='本机自签'&&c.state!=='local'?'临时自签 · ':'';
  return block('<small class="certGroup">'+label+'</small>'+row(h(c.domain),h(note+opsCertReadReason(c,reason)),tag(status,certificateIssue(c,at)))+
   opsCertEvidenceRows(c,s.certs)+row('证书操作','',button('诊断','diagnose',c.domain)+button('详情','certinfo',c.domain)),'cert')
 }).join('')+win.footer
}
function certificatePage(s){
 return block('<div id="certHead">'+certificateHead(s)+'</div>')+
  '<section class="tools">'+finder('certQuery','搜索域名或错误码',certQuery)+choices('certFilter','筛选证书',{'':'全部证书','issues':'需关注','panel':'管理面板','web':'网站'},certFilter)+'</section>'+
  '<section id="certRows" tabindex="-1" role="region" aria-label="证书列表">'+certificateCards(s)+'</section>'
}
const noSite=()=>empty('还没有网站','先绑定域名，再上传 HTML、发布 ZIP 或接入本机服务。');
const leaf=p=>p.split('/').pop(),parentDir=p=>p.slice(0,Math.max(0,p.lastIndexOf('/')));
const joinPath=(dir,name)=>dir?dir+'/'+name:name;
const fileIcon=p=>/\.(png|jpe?g|webp|gif|avif)$/i.test(p)?'image':/\.(zip|gz|tar|7z|rar)$/i.test(p)?'archive':/\.(js|mjs|html?|css|ts|json|py|php|xml|svg|vue|jsx|tsx)$/i.test(p)?'code':'file';
const orderName=new Intl.Collator('zh-CN',{numeric:true,sensitivity:'base'});
let inventory=[],dirs=[],fileQuery='',fileSort='name',reverseSort=false,checking=false;
let recentUpload=null;
const marked=new Set();
function resetFiles(){ops76.cleanFiles();
 inventory=[];dirs=[];folder=fileQuery='';checking=false;marked.clear();recentUpload=null
}
function fileContext(path){
 return {name:selected,release:state.sites[selected].release,path}
}
// This is a directory index, never a server path. All actual file requests
// continue to use the site ID, pinned release and a relative path.
const ops78Domain=k=>state.sites[k].domains?.[0]||k;
const ops78IsLocal=k=>!!k&&Object.hasOwn(state.sites||{},k)&&!state.sites[k].upstream;
function ops78Folders(){
 const keys=list(state.sites).sort((a,b)=>Number(!!state.sites[a].upstream)-Number(!!state.sites[b].upstream)||orderName.compare(ops78Domain(a),ops78Domain(b)));
 const local=keys.filter(ops78IsLocal).length,proxy=keys.length-local;
 const mark='<svg width="36" height="32" aria-hidden="true" viewBox="0 0 36 32"><path fill="#2885DF" d="M1 6a3 3 0 013-3h9l4 4h15a3 3 0 013 3v14a4 4 0 01-4 4H5a4 4 0 01-4-4Z"/><path fill="#87D3FF" d="M1 11a3 3 0 013-3h28a3 3 0 013 3v3H1Z"/><rect x="1" y="10" width="34" height="19" rx="3.4" fill="#54AEF7"/></svg>';
 const header='<header class="ops78Title"><h2>网站根目录</h2><small class="ops83FolderMeta"><span>'+local+' 个文件夹'+(proxy?' · '+proxy+' 个反向代理':'')+'</span><span>磁盘可写剩余 '+h(ops83DiskLabel('site'))+'</span></small></header>';
 function row(k){
  const site=state.sites[k],domain=ops78Domain(k),local=ops78IsLocal(k);
  const info=local?formatKind(site)+' · '+usedLabel(k)+(site.enabled?'':' · 已暂停'):'反向代理 · 无本机网站文件';
  return '<button type="button" class="ops78Row" data-act="'+(local?'openfiles':'siteops')+'" data-value="'+h(k)+'">'+
   '<span class="ops78Icon" aria-hidden="true">'+(local?mark:ico('sites'))+'</span>'+
   '<span class="ops78Name"><b>'+h(domain)+'</b><small>'+h(info)+'</small></span>'+
   '<span class="ops78Arrow">'+(local?'打开':'管理')+'<svg viewBox="0 0 16 16" width="14" height="14" aria-hidden="true"><path d="m6 3 5 5-5 5" stroke="currentColor" stroke-width="1.65" stroke-linecap="round" stroke-linejoin="round" fill="none"/></svg></span></button>'
 }
 return header+(keys.length?ops76.list('siteFolders',keys,'搜索网站名称或域名',k=>[k,...(state.sites[k].domains||[])].join(' '),row):
  '<div class="empty">'+ico('files')+title('还没有网站','添加网站后，文件夹会显示在这里。')+button('网站管理','nav','sites')+'</div>')
}
function ops78Home(){
 return block('<div id="ops78Sites">'+ops78Folders()+'</div>','ops78Root')
}

async function files(){
 if(!ops78IsLocal(selected))return ops78Home();
 const id=serial,binding=fileContext(''),entries=await api('files',{...binding,tree:true});
 if(id!==serial||!auth||page!=='files'||binding.name!==selected||!ops78IsLocal(selected)||state.sites[selected].release!==binding.release)return '';
 if(recentUpload&&(state.v!==recentUpload.v||state.sites[selected].release!==recentUpload.release))recentUpload=null;
 inventory=entries.map(f=>({...f,name:leaf(f.path),parent:parentDir(f.path)}));
 dirs=inventory.filter(f=>f.dir).sort((a,b)=>orderName.compare(a.path,b.path));
 if(folder&&!dirs.some(f=>f.path===folder)){folder='';fileQuery=''}
 checking=false;marked.clear();
 return filePanel()
}
function treeMenu(){
 const roots=['',...dirs.map(f=>f.path).filter(p=>{
  const at=parentDir(p);
  return !at||at===folder||folder.startsWith(at+'/')
 })];
 return '<div class="branch">'+button('网站根目录','nav','files','ops78TreeRoot')+roots.map(p=>{
  const depth=p?Math.min(p.split('/').length,4):0;
  return '<button type="button" class="depth'+depth+'" data-act="folder" data-value="'+h(p)+'" title="/'+h(p)+'"'+(p===folder?' aria-current="location"':'')+'>'+glyph('folder')+'<span>'+h(p?leaf(p):ops78Domain(selected))+'</span></button>'
 }).join('')+'</div>'
}
// Storage cards show a snapshot of usage and shared writable disk space.
// Request-size limits are separate; no stale disk reading is used to block a write.
const ops83ByteCount=n=>Number.isSafeInteger(n)&&n>=0;
const ops83Usage=n=>ops83ByteCount(n)?size(n):'暂未取得';
const ops83Disk=(key,overview=state)=>{
 const p=overview?.storagePolicy;
 return p?.version==='disk-governed-1'?p[key==='database'?'databaseFreeBytes':'siteFreeBytes']:null
};
const ops83DiskLabel=(key,overview=state)=>ops83Usage(ops83Disk(key,overview));
const ops83Storage=(label,used,kind,id='')=>'<div class="ops83Storage" aria-label="存储用量"><span><span>'+label+'</span><b'+(id?' id="'+id+'"':'')+'>'+h(ops83Usage(used))+'</b></span><span><span>磁盘可写剩余</span><b data-ops83-disk="'+kind+'">'+h(ops83DiskLabel(kind))+'</b></span></div>';
function backupSealLimit(){
 const n=state.storagePolicy?.encryptedBackupExport;
 return n===1024**3?n:512*1024**2
}
function databaseImportLimit(){
 const n=state.storagePolicy?.databaseImportMax;
 return ops83ByteCount(n)&&n>=512?n:null
}
function usedLabel(k){return ops83Usage(state.sites?.[k]?.size)}
function siteDatabasePanel(k){
 const records=state.siteDatabases?.[k];
 if(!Array.isArray(records))return '';
 return block(title('归属数据库','显示各库实际用量 · 磁盘可写剩余 '+ops83DiskLabel('database'))+
  (records.length?ops76.list('boundDbs',records,'搜索该站数据库',x=>x.name,x=>row(h(x.name),h(ops83Usage(x.used)),ops87Named('管理数据库','db-detail',x.name,x.name)),{scope:k,small:false}):'<p>本站暂无绑定数据库。</p>')+
  '<div class="siteManageActions">'+button('新建数据库','newdb',k,'primary')+button('导入 SQLite','importdb',k)+'</div>','siteDatabasePanel')
}
function dbSiteField(current=''){
 return '<label>归属网站<select name="site">'+option('','不归属（独立数据库）',current)+
  list(state.sites||{}).map(k=>option(k,state.sites[k].domains[0]+' · '+k,current)).join('')+'</select></label>'
}
// A host's SSH access does not establish availability of site SFTP.
function ops110FileTransfer(k){
 if(rescue||!auth||!ops78IsLocal(k))return '';
 const s=state.sites[k];
 return '<details class="ops110FileTransfer"><summary>文件传输方式 <small>SFTP 未接入</small></summary>'+
  '<div><p>当前面板未提供站点 SFTP 连接。已有 SSH 管理授权不等于本站的 SFTP 权限。</p>'+
  (s.size>0?'<p>如果手头已有审核过的 ZIP，可以选择它，核对本站后确认发布。仅打开页面不会上传或发布。</p>'+
   button('前往发布确认','deploy-managed',k):'<p>还没有已发布版本，请从网站管理完成首次部署。</p>')+
  '</div></details>'
}
function filePanel(){
 const s=state.sites[selected],parts=folder?folder.split('/'):[];
 const sep='<span aria-hidden="true">›</span>';
 const trail=button('网站根目录','nav','files')+sep+'<div class="ops78Segments">'+['',...parts].map((key,i)=>{
  const label=key||ops78Domain(selected);
  return button(label,'folder',parts.slice(0,i).join('/')).replace('<button ','<button title="'+h(label)+'" '+(i===parts.length?'aria-current="location" ':''))
 }).join(sep)+'</div>';
 const release='<div class="filecontext">'+selector()+button('网站','siteops',selected,'backSite')+'<button type="button" class="versionbtn" data-act="versions" data-value="'+h(selected)+'"><span>版本</span><span class="ops75VersionCode">'+h(ops75Code(s))+'</span></button></div>';
 const receipt=recentUpload?.path===folder?'<div class="uploadDone">'+glyph('check')+
  '<span>'+(recentUpload.warning?h(recentUpload.warning):'已上传 '+recentUpload.count+' 项')+(recentUpload.replaced?' · 替换 '+recentUpload.replaced:'')+'</span>'+
  button('撤回本次','siteback',selected+':'+recentUpload.previous)+iconBtn('关闭上传提示','dismissUpload','','close')+'</div>':'';
 const storage='<div class="fileUsage ops83FileUsage"><span class="opsUnifiedContext"><b>'+h(formatKind(s))+'</b>'+opsUnifiedSiteStatus(s)+'</span>'+ops83Storage('网站文件已用',s.size,'site','liveFileUse')+'</div>';
 return block(release+storage+ops110FileTransfer(selected)+receipt+
  '<div class="filegrid"><section class="sidebar" aria-label="网站目录">'+treeMenu()+'</section>'+
  '<section class="explorer"><div class="pathbar">'+iconBtn('浏览目录','tree','','tree')+
    (folder?iconBtn('返回上级目录','folder',parentDir(folder),'back'):iconBtn('返回网站根目录','nav','files','back'))+'<div class="trail" role="group" aria-label="文件路径">'+trail+'</div>'+iconBtn('目录操作','dirtools','','more')+'</div>'+
   '<div class="tools">'+finder('fileSearch','搜索整个站点',fileQuery)+choices('fileSort','文件排序',{name:'名称',recent:'最新',size:'大小'},fileSort)+
    button(checking?'取消':'选择','selectmode','','selectmode').replace('<button ','<button aria-pressed="'+checking+'" ')+'</div>'+
   '<div id="fileRows" tabindex="-1" role="region" aria-label="网站文件">'+fileRows()+'</div></section></div>','filepanel')
}
function alignPath(){const bar=$('.trail .ops78Segments');if(bar)bar.scrollLeft=bar.scrollWidth}
const ops80Selection=n=>marked.size+' 项'+(n?' · 本页外 '+n:'');
function fileRows(){
 const q=fileQuery.trim().toLowerCase();
 const matches=inventory.filter(f=>q?(q.includes('/')?'/'+f.path:f.name).toLowerCase().includes(q):f.parent===folder);
 matches.sort((a,b)=>Number(b.dir)-Number(a.dir)||(reverseSort?-1:1)*
  ((fileSort==='recent'?b.modified-a.modified:fileSort==='size'?b.size-a.size:0)||orderName.compare(a.name,b.name)));
 const win=ops76.windowOf('files',matches,JSON.stringify([selected,folder,q,fileSort,reverseSort]));
 const rows=win.items;
 const files=matches.filter(f=>!f.dir);
 const meta=q?'全站搜索 · '+matches.length+' 项':(matches.length-files.length)+' 个目录 · '+files.length+' 个文件 · '+size(files.reduce((sum,f)=>sum+f.size,0));
 const outside=marked.size-rows.filter(f=>marked.has(f.path)).length;
 const info=checking?'<div class="pickbar"><span class="ops80Selected" role="status" aria-live="polite">已选 '+ops80Selection(outside)+'</span>'+
  '<div class="ops80SelectionActions">'+
  '<button type="button" data-act="checkpage"'+(!rows.length?' disabled':'')+'>'+(rows.length&&rows.every(f=>marked.has(f.path))?'取消本页':'选中本页')+'</button>'+
  '<button type="button" data-act="clearMarks"'+(!marked.size?' disabled':'')+'>清空已选</button>'+
  '<button type="button" data-act="pack"'+(!marked.size?' disabled':'')+'>打包下载</button></div></div>':
  '<div class="listmeta"><small>'+h(meta)+'</small>'+(q?button('清除','clearFiles'):'')+'</div>';
 if(!rows.length)return info+'<div class="empty">'+glyph(q?'search':'folder')+title(q?'没有匹配的文件':'目录为空',q?'换个文件名或目录名试试。':'上传文件，或通过「新建」添加目录和文本。')+'</div>';
 const header=checking?'':'<div class="listHead">'+[['name','名称'],['size','大小'],['recent','修改时间']].map(([key,label])=>
  '<button data-act="sortFiles" data-value="'+key+'" aria-pressed="'+(fileSort===key)+'">'+label+(fileSort===key?((key==='name')!==reverseSort?' ↑':' ↓'):'')+'</button>').join('')+'<span>操作</span></div>';
 return info+header+rows.map(f=>{
  const type=f.dir?'folder':fileIcon(f.name);
  const summary=f.dir?'目录':size(f.size);
  const when=f.modified?stamp(f.modified).slice(0,-3):'';
  const sub=q?'/'+f.parent+(f.parent?'/':''):'';
  const toggle=checking?'<input type="checkbox" data-mark="'+h(f.path)+'" aria-label="选择 '+h(f.name)+'"'+(marked.has(f.path)?' checked':'')+'>':'';
  const go=f.dir?'folder':type==='image'&&f.size<=12*1024**2?'image':type==='archive'||f.size>524288?'fileops':'edit';
  const name='<span class="filelabel kind-'+type+'">'+glyph(type)+'<span><b>'+h(f.name)+'</b>'+(sub?'<small>'+h(sub)+'</small>':'')+'<small class="mobilemeta">'+h(summary)+(when?' · '+h(when):'')+'</small></span></span>';
  const link=checking?'<label class="entryname">'+toggle+name+'</label>':'<button class="entryname" title="'+h(f.path)+'" data-act="'+go+'" data-value="'+h(f.path)+'">'+name+'</button>';
  return '<div class="entry'+(recentUpload?.paths.has(f.path)?' justAdded':'')+'">'+link+'<span class="fileweight">'+h(summary)+'</span><span class="filetime">'+h(when)+'</span>'+
    (checking?'':'<div class="entrytools">'+iconBtn('下载 '+f.name,'download-file',f.path,'down')+iconBtn(f.name+' 更多操作','fileops',f.path,'more')+'</div>')+'</div>'
 }).join('')+win.footer
}
function goFolder(path){
 dlg.close();folder=path;fileQuery='';checking=false;marked.clear();
 view.innerHTML=filePanel();alignPath();window.scrollTo(0,0);
 const current=view.querySelector('.trail [aria-current="location"]');
 const focusPath=()=>{
  if(page==='files'&&!dlg.open&&current?.isConnected)current.focus({preventScroll:true})
 };
 // Modal tree navigation schedules its normal return focus on the next
 // frame; the new connected path owns focus afterwards, not the old button.
 requestAnimationFrame(()=>requestAnimationFrame(focusPath));
}
function repaintFiles(){
 $('#fileRows').innerHTML=fileRows()
}
function diagnosticSummary(s){
 const m=s.metrics,keys=list(s.units),down=keys.filter(k=>s.units[k]!=='active');
 const services=keys.length?(keys.length-down.length)+' / '+keys.length+' 项运行中':'暂无服务采样';
 const resources=m?'CPU '+m.cpu+'% · 内存 '+pct(m.memUsed,m.mem)+'% · 磁盘 '+pct(m.diskUsed,m.disk)+'%':'资源采样暂不可用';
 const {state:dot,scope:shown}=entrySummary(s.link);
 const scope=shown||'权限待核实';
 const issues=s.certs.items.filter(c=>needsCheck(c)||(c.expires&&m&&c.expires-m.time<14*86400));
 return {down,services,resources,dot,scope,issues}
}
function diagnosticText(s){
 const {down,services,resources,dot,scope,issues}=diagnosticSummary(s);
 return ['Openaige OPS · '+(session.version||'版本未记录'),stamp(s.metrics?.time||s.checked)+' · 北京时间',
  '本机单元 '+services,...down.map(k=>(unitLabels[k]||'服务')+' · '+s.units[k]),resources,
  'SSH · '+(s.units['ssh.service']==='active'?'服务运行中':'需检查')+' · 未测试远程登录',
  session.browserSSH?'全局 SSH 终端 · 已启用':s.lab?.host?'主机终端 · 本机非 root PTY 验收':'SSH 终端 · 未启用','智能体 · '+dot+' · '+scope,
  '证书 · '+issues.length+' 项需核实 / 共 '+s.certs.items.length+' 项',
  '仅为本机检查，不代表公网可用。'].join('\n')
}
function diagnostics(s){
 if(!rescue&&!s.lab){
  return block('<div class="opsTerminalIntro">'+ico('diag')+
   title('SSH 终端',session.browserSSH?'在浏览器中操作本机。关闭终端即断开会话。':'这台服务器未启用网页 SSH。')+
   (session.browserSSH?button('打开终端','browserssh','','primary'):'')+'</div>','opsTerminalCard');
 }
 const {down,services,resources,dot,scope,issues}=diagnosticSummary(s);
 const meter=list(s.units).map(k=>'<i class="'+(s.units[k]==='active'?'ok':'inspect')+'" title="'+h(unitLabels[k]||k)+'"></i>').join('');
 const report=block(panelTitle('本机检查','<small>'+stamp(s.metrics?.time||s.checked)+'</small>')+
  '<div class="unitSummary"><strong>'+services+'</strong>'+button('服务详情','nav','system')+'</div>'+
  '<div class="unitMeter" aria-hidden="true">'+meter+'</div><div class="usageNote">'+h(resources)+'</div>'+
  down.map(k=>row(h(unitLabels[k]||k),h(k),tag('需检查',true))).join('')+
  '<small>本机运行状态不代表外网可用。</small>','checkReport');
 const access=block(panelTitle('终端与连接',button('复制摘要','copydiagnostics'))+
  (session.browserSSH?row('全局 SSH 终端','服务器交互式终端 · 仅面板所有者',button('打开终端','browserssh','','primary')):s.lab?.host?row('主机终端','本机 PTY · 非 root · 仅所有者',button('打开终端','hostopen','','primary')):
    row('SSH 终端','尚未接入独立的主机会话，面板没有 root 权限。',tag('未启用')))+
  (s.lab?.terminal&&!s.lab?.host?row('交互终端','隔离 Linux · 需本机所有者确认',button('连接','ttyrequest')):'')+
  row('智能体接入',h(dot+' · '+scope),button('查看授权','nav','link')));
 const certs=block(panelTitle('域名诊断',button('全部证书','nav','certs'))+
  (s.certs.items.slice().sort((a,b)=>Number(issues.includes(b))-Number(issues.includes(a))).map(c=>{
   const status=certHint(c)[0],dns=dnsLabels[c.dnsState]||'解析待核实';
   const detail=(status===dns?'':dns+' · ')+status+(c.expires&&s.metrics&&c.expires-s.metrics.time<14*86400?' · 到期 '+day(c.expires):'');
   return row(h(c.domain),h(detail),button('诊断','diagnose',c.domain))
  }).join('')||'<p>没有已登记的域名。</p>'));
 return report+'<section class="lowerDash">'+access+certs+'</section>'
}
async function requestPTY(){
 const {reference}=await api('ttyrequest');
 let connected=false;
 modal(title('在本机确认本次连接','核对下面的编号，在验收主机独立批准后再连接。编号 90 秒有效。')+
  row('本次核对编号',h(reference))+row('会话范围','仅限隔离工作区 · 非 root · 不含生产数据。空闲 3 分钟或满 15 分钟自动断开。'),
  async()=>{
   const data=await api('ttyconnect',{reference});
   connected=true;openTerminal(data);return false
  },'已确认，连接');
 dlg.addEventListener('close',()=>{if(!connected&&auth)api('ttycancel',{reference}).catch(()=>{})},{once:true})
}
let browserSSHStarting=false;
async function openBrowserSSH(replacing=null,previousOutput='',finishPrevious=null){
 const live=()=>auth&&session.browserSSH&&(replacing?dlg.open&&replacing===$('#browserSshSurface'):!dlg.open);
 if(browserSSHStarting||!live())return;
 if(!window.Terminal||!window.FitAddon)throw Error('终端组件未加载');
 const openingCsrf=session.csrf, openingView=serial;
 browserSSHStarting=true;
 let ticket;
 try{
  const response=await fetch('/terminal/socket',{method:'POST',credentials:'same-origin',cache:'no-store',redirect:'error',
   headers:{'X-Ops-CSRF':openingCsrf},signal:AbortSignal.timeout(8000)});
  if(!response.ok)throw Error();
  ticket=(await response.json())?.ticket;
  if(!/^[a-f0-9]{64}$/.test(ticket))throw Error();
 }catch{throw Error('未能申请终端连接，请刷新页面后重试')}
 finally{browserSSHStarting=false}
 if(!live()||session.csrf!==openingCsrf||serial!==openingView)return;
 if(finishPrevious)finishPrevious();
 const mobile=matchMedia('(max-width: 680px), (pointer: coarse) and (max-width: 1024px)').matches;
 const terminal=new Terminal({cursorBlink:false,scrollback:1500,theme:{background:'#17191e',foreground:'#f2f3f5'},fontSize:mobile?16:15,disableStdin:true});
 const fit=new FitAddon.FitAddon();
 terminal.loadAddon(fit);
 dlg.classList.add(mobile?'sshMobileDialog':'sshDesktopDialog');
 const closeIcon='<svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" aria-hidden="true"><path d="m7 7 10 10M17 7 7 17"/></svg>';
 const moreIcon='<svg width="20" height="20" viewBox="0 0 24 24" fill="currentColor" aria-hidden="true"><circle cx="5" cy="12" r="1.6"/><circle cx="12" cy="12" r="1.6"/><circle cx="19" cy="12" r="1.6"/></svg>';
 const sendIcon='<svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 19V5m-5 5 5-5 5 5"/></svg>';
 modal('<section class="browserSsh"><div class="hostHeading"><div><h2>'+ (mobile?'终端':'全局 SSH 终端') +'</h2>'+ (mobile?'':'<small>直接用键盘输入，回车执行</small>')+'</div><span id="browserSshStatus" role="status">连接中</span>'+
  (mobile?'<button type="button" class="sshGlyph" id="sshMobileClose" aria-label="断开">'+closeIcon+'</button>':'<button type="button" id="sshReconnect" title="开启新的远端会话，不重放旧输入" hidden>重连 · 新会话</button>')+'</div><div id="browserSshSurface" aria-label="服务器终端"></div>'+
  (mobile?'<div class="sshDock"><div class="sshModeBar" aria-label="终端输入"><button type="button" id="sshMode" aria-pressed="false" disabled>直连键盘</button><button type="button" id="sshNewline" aria-label="插入换行" disabled>换行</button><small id="sshRawHint" hidden>直接操作终端 · 适合交互程序</small></div><div id="browserSshKeys" aria-label="更多终端操作" hidden></div><div class="sshComposer"><button type="button" class="sshGlyph" id="sshMore" aria-label="更多" aria-expanded="false" aria-controls="browserSshKeys">'+moreIcon+'</button><button type="button" id="sshInterrupt" aria-label="Ctrl+C" title="中断" disabled>Ctrl C</button><div class="sshInputShell"><textarea rows="1" id="sshCommand" autocomplete="off" autocorrect="off" autocapitalize="off" spellcheck="false" enterkeyhint="enter" maxlength="4096" aria-label="SSH 命令" placeholder="输入命令"></textarea><button type="button" class="sshGlyph" id="sshSend" aria-label="运行命令" disabled><span class="sshRunLabel">运行</span><span class="sshRunIcon" aria-hidden="true">'+sendIcon+'</span></button></div></div></div>':'<div id="browserSshKeys" aria-label="终端快捷键"><button type="button" id="sshFocus" disabled>聚焦终端</button></div>')+'</section>');
 const screen=$('#browserSshSurface'),status=$('#browserSshStatus'),keys=$('#browserSshKeys'),reconnect=$('#sshReconnect');
 if(reconnect){status.tabIndex=-1;status.focus({preventScroll:true})}
 const input=$('#sshCommand'),sendButton=$('#sshSend'),close=$('#sshMobileClose'),more=$('#sshMore'),interrupt=$('#sshInterrupt');
 $('#cancel').textContent='断开';
 terminal.open(screen);
 const conn=new WebSocket('wss://'+location.host+'/terminal/socket',['oa-terminal-v2','ticket.'+ticket]);
 conn.binaryType='arraybuffer';
 const encode=new TextEncoder();
 const viewport=window.visualViewport;
 let alive=true,ready=false,openedSession=false,timer,raw=!mobile;
 const send=data=>{
  if(!ready||conn.readyState!==WebSocket.OPEN)return false;
  const bytes=encode.encode(data);
  if(bytes.length>16384||conn.bufferedAmount>65536){status.textContent='输入过长或连接忙';return false}
  conn.send(bytes);return true
 };
 const resize=()=>{
  if(!alive)return;
  if(mobile&&viewport){
   dlg.style.setProperty('--ssh-view-height',Math.floor(viewport.height)+'px');
   dlg.style.setProperty('--ssh-view-top',Math.max(0,Math.floor(viewport.offsetTop))+'px');
  }
  fit.fit();
  if(conn.readyState===WebSocket.OPEN&&terminal.cols>=20&&terminal.rows>=5&&terminal.cols<=400&&terminal.rows<=150)conn.send(JSON.stringify({cols:terminal.cols,rows:terminal.rows}))
 };
 const queueResize=()=>{clearTimeout(timer);timer=setTimeout(resize,55)};
 const observer=new ResizeObserver(queueResize);observer.observe(screen);
 viewport?.addEventListener('resize',queueResize);viewport?.addEventListener('scroll',queueResize);
 const cleanup=()=>{
  if(!alive)return;alive=false;ready=false;clearTimeout(timer);observer.disconnect();
  viewport?.removeEventListener('resize',queueResize);viewport?.removeEventListener('scroll',queueResize);
  window.removeEventListener('pagehide',cleanup);
  dlg.removeEventListener('pointerdown',outside);dlg.removeEventListener('cancel',cancelMenu);conn.close();terminal.dispose();
  dlg.classList.remove('sshMobileDialog','sshDesktopDialog');dlg.style.removeProperty('--ssh-view-height');dlg.style.removeProperty('--ssh-view-top')
 };
 dlg.addEventListener('close',cleanup,{once:true});window.addEventListener('pagehide',cleanup,{once:true});
 // Preserve only textual terminal cells, never raw chunks, key events, or modes.
 // This buffer is local to the dialog. The new socket receives no old input.
 if(reconnect&&replacing)terminal.write((previousOutput?previousOutput+'\r\n\r\n':'')+
  '──────── 以下为新会话 ────────\r\n');
 if(reconnect)reconnect.onclick=()=>{
  if(!alive||!dlg.open||!screen.isConnected||conn.readyState!==WebSocket.CLOSED)return;
  reconnect.disabled=true;
  terminal.write('',()=>{
   if(!alive||!dlg.open||!screen.isConnected)return;
   const capture=buffer=>{
    const rows=[];
    for(let i=Math.max(0,buffer.length-1500);i<buffer.length;i++){
     rows.push((buffer.getLine(i)?.translateToString(true)||'').replace(/[\x00-\x1f\x7f-\x9f]/g,''));
    }
    while(rows.length&&!rows.at(-1))rows.pop();
    return rows.join('\r\n')
   };
   const normal=capture(terminal.buffer.normal);
   const archived=terminal.buffer.active.type==='alternate'?
    [normal,capture(terminal.buffer.active)].filter(Boolean).join('\r\n\r\n'):normal;
   openBrowserSSH(screen,archived,()=>{
    dlg.removeEventListener('close',cleanup);cleanup()
   }).catch(()=>{
    if(alive&&screen.isConnected){reconnect.disabled=false;status.textContent='未能重连，请重试'}
   })
  })
 };
 if(close)close.onclick=()=>dlg.close();
 const showMenu=on=>{if(more){keys.hidden=!on;more.setAttribute('aria-expanded',String(on))}};
 const outside=e=>{if(more&&!keys.hidden&&!keys.contains(e.target)&&!more.contains(e.target))showMenu(false)};
 const cancelMenu=e=>{if(more&&!keys.hidden){e.preventDefault();showMenu(false);more.focus()}};
 if(more){more.onclick=()=>showMenu(keys.hidden);dlg.addEventListener('pointerdown',outside);dlg.addEventListener('cancel',cancelMenu)}
 if(interrupt)interrupt.onclick=()=>{if(send('\x03')&&raw)terminal.focus()};
 const rawButton=$('#sshMode'),newline=$('#sshNewline'),focusButton=$('#sshFocus'),rawHint=$('#sshRawHint');
 const setRaw=on=>{
  raw=on;terminal.options.disableStdin=!on;
  if(terminal.textarea)terminal.textarea.inputMode=on?'text':'none';
  if(rawButton){rawButton.textContent=on?'返回命令栏':'直连键盘';rawButton.setAttribute('aria-pressed',String(on));input.closest('.sshInputShell').hidden=on;rawHint.hidden=!on;newline.hidden=on;queueResize()}
 };
 const keyButton=(label,key)=>{
  const b=document.createElement('button');b.type='button';b.textContent=label;b.disabled=true;
  b.onclick=()=>{showMenu(false);if(send(key)&&(!mobile||raw))terminal.focus()};keys.append(b)
 };
 for(const [label,key] of [['Ctrl+C','\x03'],['Tab','\t'],['Esc','\x1b'],['↑','\x1b[A'],['↓','\x1b[B']])if(!mobile||label!=='Ctrl+C')keyButton(label,key);
 if(input){
  rawButton.type='button';rawButton.disabled=true;
  rawButton.onclick=()=>{showMenu(false);setRaw(!raw);if(raw)terminal.focus();else input.focus()};
  setRaw(false);
  input.addEventListener('focus',()=>setRaw(false));
  const growCommand=()=>{
   input.style.height='44px';
   input.style.height=Math.min(88,Math.max(44,input.scrollHeight))+'px';
   queueResize()
  };
  input.addEventListener('input',growCommand);
  newline.onclick=()=>{
   const start=input.selectionStart,end=input.selectionEnd;
   if(input.value.length-(end-start)>=input.maxLength)return;
   input.setRangeText('\n',start,end,'end');input.focus();growCommand()
  };
  let composing=false;
  input.addEventListener('compositionstart',()=>{composing=true});
  input.addEventListener('compositionend',()=>{composing=false});
  sendButton.onclick=()=>{
   if(composing||raw)return;
   const value=input.value.replace(/\r\n?/g,'\n');
   if(!value.trim())return;
   if(/[\x00-\x09\x0b-\x1f\x7f]/.test(value)){status.textContent='命令含不可发送的控制字符';return}
   const data=value.replace(/\n/g,'\r');
   if(send(data.endsWith('\r')?data:data+'\r')){
    input.value='';growCommand();terminal.scrollToBottom();input.focus()
   }
  };
 }
 // Copy stays local. Keep stock xterm paste and Ctrl+C interruption without a selection.
 if(!mobile){
  const clip=document.createElement('small');clip.className='ops89Clipboard';clip.setAttribute('role','status');
  keys.append(clip);
  const platform=navigator.userAgentData?.platform||navigator.platform||'';
  const windows=/^win/i.test(platform);
  const copied=text=>{if(clip.isConnected)clip.textContent=text};
  terminal.attachCustomKeyEventHandler(e=>{
   if(e.type!=='keydown'||e.isComposing||e.altKey||e.key.toLowerCase()!=='c')return true;
   const selected=terminal.hasSelection();
   const explicit=e.ctrlKey&&e.shiftKey&&!e.metaKey;
   const platformCopy=selected&&((windows&&e.ctrlKey&&!e.metaKey)||(e.metaKey&&!e.ctrlKey));
   if(!explicit&&!platformCopy)return true;
   e.preventDefault();e.stopPropagation();
   if(!selected){copied('先选中要复制的文字');return false}
   const fail=()=>copied('未能复制，可用浏览器复制菜单');
   try{
    if(navigator.clipboard?.writeText)navigator.clipboard.writeText(terminal.getSelection())
      .then(()=>copied('已复制'),fail);
    else fail()
   }catch{fail()}
   return false
  });
 }
 if(focusButton)focusButton.onclick=()=>terminal.focus();terminal.onData(data=>{if(raw)send(data)});
 conn.onopen=()=>{status.textContent='等待服务器';resize()};
 conn.onmessage=e=>{
  if(!alive)return;
  if(!ready){
   ready=openedSession=true;
   for(const b of keys.children)b.disabled=false;
   if(sendButton)sendButton.disabled=false;if(interrupt)interrupt.disabled=false;if(rawButton)rawButton.disabled=false;if(newline)newline.disabled=false;
   status.dataset.connected='true';
   if(!mobile){
    terminal.options.disableStdin=false;terminal.options.cursorBlink=true;
    if(document.activeElement===status||!dlg.contains(document.activeElement))terminal.focus()
   }
  }
  status.textContent='已连接';terminal.write(new Uint8Array(e.data))
 };
 conn.onclose=e=>{
  if(!alive)return;ready=false;status.textContent=mobile?'已断开':
   !openedSession?'未建立连接':e.code===1000?'会话已结束':'连接异常中断';
  for(const b of keys.children)b.disabled=true;
  if(reconnect){
   terminal.options.disableStdin=true;terminal.options.cursorBlink=false;
   reconnect.hidden=false;
   if(openedSession&&focusButton)focusButton.disabled=false
  }
  if(sendButton)sendButton.disabled=true;if(interrupt)interrupt.disabled=true;if(rawButton)rawButton.disabled=true;if(newline)newline.disabled=true;status.dataset.connected='false';if(close)close.setAttribute('aria-label','关闭');$('#cancel').textContent='关闭'
 };
 conn.onerror=()=>{if(alive)status.textContent='连接失败'};
 resize()
}
async function openHostTerminal(){
 if(!auth||page!=='diag'||!state.lab?.host||location.hostname!=='127.0.0.1')return;
 const {generation,user,uid}=await api('hostopen');
 const ref={generation};
 if(!auth||page!=='diag'||dlg.open){if(auth)await api('hostclose',ref);return}
 modal('<section id="hostRoom" aria-labelledby="hostHeading">'+
  '<div class="hostHeading">'+ico('diag')+'<div><h2 id="hostHeading">本机终端</h2><small>'+h(user)+' · UID '+h(uid)+' · PTY</small></div>'+
  '<span id="hostStatus" role="status">连接中</span></div>'+
  '<iframe id="hostFrame" title="主机 PTY" referrerpolicy="no-referrer" src="/local-pty/"></iframe>'+
  '<div id="hostKeys" aria-label="终端快捷键">'+[['Ctrl+C','C-c'],['Tab','Tab'],['Esc','Escape'],['↑','Up'],['↓','Down']].map(([n,k])=>button(n,'hostkey',k)).join('')+'</div>'+
  '<div id="hostEnd" hidden><strong>会话已结束</strong><p></p>'+button('重新连接','hostretry','','primary')+'</div></section>');
 const frame=$('#hostFrame'),room=$('#hostRoom'),status=$('#hostStatus'),keys=$('#hostKeys'),end=$('#hostEnd');
 let timer,closed=false,stopped=false;
 room.dataset.generation=generation;
 $('#cancel').textContent='断开';
 const show=(text,ready=false)=>{
  status.textContent=text;status.classList.toggle('connected',ready);
  for(const b of keys.children)b.disabled=!ready
 };
 show('正在连接');
 const finish=(reason,retry=true)=>{
  stopped=true;show('已断开');
  frame.remove();keys.hidden=true;
  end.querySelector('p').textContent=reason;
  end.querySelector('button').hidden=!retry;
  end.hidden=false;$('#cancel').textContent='关闭'
 };
 const disconnect=()=>{
  if(closed)return;
  closed=true;clearTimeout(timer);window.removeEventListener('pagehide',disconnect);
  if(auth&&!stopped)api('hostclose',ref).catch(()=>{})
 };
 dlg.addEventListener('close',disconnect,{once:true});
 window.addEventListener('pagehide',disconnect,{once:true});
 frame.onload=()=>frame.focus();
 const poll=async()=>{
  if(closed||!frame.isConnected)return;
  try{
   const info=await api('hoststate',ref);
   if(closed||!frame.isConnected)return;
   if(!info.active)return finish(info.reason||'连接已关闭');
   show(info.joined?'已连接':'正在连接',info.joined)
  }catch(e){
   if(closed||!frame.isConnected)return;
   if(!e.uncertain)return finish(e.message,false);
   show('连接待核实')
  }
  if(!closed)timer=setTimeout(poll,status.classList.contains('connected')?1800:600)
 };
 timer=setTimeout(poll,400)
}
function openTerminal(live){
 if(!live)return;
 let site='',history=[],pos=0,interrupt=false,closed=false,idle;
 const tty=(op,extra={})=>api('tty',{op,channel:live.channel,...extra});
 const quick=live?{'目录':'pwd','列出':'ls','尺寸':'stty size','帮助':'help','中断':'interrupt'}:{'负载':'uptime','内存':'free -h','磁盘':'df -h /','服务':'services','网站':'sites','证书':'certs','备份':'backups','帮助':'help'};
 const help=['主机   uptime · free -h · df -h /','       uname -sr · date',
  '终端   whoami · id -u · tty','       stty size',
  '运维   services · sites · certs · backups',
  '站点   pwd · ls · cd 站点标识 · cd ..',
  '快捷   ↑ ↓ 历史 · Ctrl L 清屏','       clear · exit'].join('\n');
 const prompt=()=>live?live.path:'/sites/'+site;
 modal('<div class="termTitle">'+ico('diag')+'<h2>'+'交互终端'+'</h2>'+tag(live?'隔离会话':'只读')+'</div>'+
  '<small>'+(live?'非 root · 空闲 3 分钟断开。输入 help 查看可用命令，Ctrl+C 中断。':'在服务器上执行固定检查，记录到操作日志。输入 help 查看命令。')+'</small>'+
  '<div class="termBody"><div id="termLog" tabindex="0" role="log" aria-label="终端输出"></div>'+
  '<div class="termInput"><b aria-hidden="true">›</b><input id="termLine" name="line" aria-label="终端命令" maxlength="64" required placeholder="输入命令" autocomplete="off" autocapitalize="none" autocorrect="off" spellcheck="false" enterkeyhint="send"></div></div>'+
  '<div id="termKeys" class="'+(live?'liveKeys':'')+'" aria-label="快捷命令">'+list(quick).map(x=>'<button type="button" title="'+quick[x]+'">'+x+'</button>').join('')+'</div>',
  async v=>{
   const command=v.line.trim();
   if(!command||busy)return false;
   if(command==='exit'){dlg.close();return false}
   await run(command);
   return false
  },'执行');
 $('#cancel').textContent=live?'断开连接':'关闭终端';
 const log=$('#termLog'),line=$('#termLine'),keys=$('#termKeys');
 let busy=false;
 function write(text,kind=''){
  const el=document.createElement('div');el.textContent=text;el.className=kind;
  log.append(el);while(log.children.length>80)log.firstChild.remove();
  log.scrollTop=log.scrollHeight
 }
 function resetIdle(){
  clearTimeout(idle);
  idle=setTimeout(()=>{if(line.isConnected&&dlg.open){dlg.close();toast('交互终端已超时断开')}},180000)
 }
 function close(){
  if(!live||closed)return;
  closed=true;clearTimeout(idle);window.removeEventListener('pagehide',close);
  if(auth)tty('close').catch(()=>{})
 }
 async function run(cmd){
  if(busy||closed||!line.isConnected||!dlg.open)return;
  if(cmd==='clear'){log.replaceChildren();line.value='';return}
  busy=true;line.readOnly=true;line.value='';
  keys.querySelectorAll('button').forEach(b=>b.disabled=b.textContent!=='中断');
  $('#submit').disabled=true;log.setAttribute('aria-busy','true');
  const previous=prompt();
  try{
   const cols=Math.max(24,Math.min(live?160:220,Math.floor(log.clientWidth/9)));
   if(live){
    interrupt=false;resetIdle();
    let data=await tty('run',{line:cmd,cols});
    write(previous+'  ›  '+cmd,'termCmd');
    while(data.busy&&!closed){
     const op=interrupt?'interrupt':'read';interrupt=false;
     data=await tty(op)
    }
    if(closed||!line.isConnected)return;
    live.path=data.path;write(data.out||data.path,data.code?'termErr':'');
   }else{
    const data=cmd==='help'?{site,out:help}:await api('termrun',{line:cmd,site,cols});
    if(!line.isConnected||!dlg.open)return;
    site=data.site;
    write(previous+'  ›  '+cmd,'termCmd');write(data.out)
   }
   if(history.at(-1)!==cmd)history.push(cmd);
   if(history.length>40)history.shift()
  }catch(e){if(line.isConnected)write(e.message,'termErr')}
  finally{
   busy=false;pos=history.length;
   if(line.isConnected){
    line.readOnly=false;$('#submit').disabled=false;log.removeAttribute('aria-busy');
    keys.querySelectorAll('button').forEach(b=>b.disabled=b.textContent==='中断');
    if(matchMedia('(pointer:fine)').matches)line.focus({preventScroll:true})
   }
  }
 }
 keys.onclick=e=>{if(!e.target.matches('button'))return;if(live&&e.target.textContent==='中断'){interrupt=true;return}run(quick[e.target.textContent])};
 line.onkeydown=e=>{
  if(live&&busy&&e.ctrlKey&&e.key.toLowerCase()==='c'){e.preventDefault();interrupt=true;return}
  if(busy||e.isComposing)return;
  if(live&&e.key==='Tab'&&line.value&&!e.shiftKey){
   const match=live.commands.filter(c=>c.startsWith(line.value));if(match.length===1&&match[0]!==line.value){e.preventDefault();line.value=match[0]}
  }
  if(e.ctrlKey&&e.key.toLowerCase()==='l'){e.preventDefault();log.replaceChildren()}
  if(['ArrowUp','ArrowDown'].includes(e.key)){
   e.preventDefault();pos=Math.min(history.length,Math.max(0,pos+(e.key==='ArrowUp'?-1:1)));
   line.value=history[pos]||''
  }
 };
 dlg.addEventListener('close',()=>{if(!dlg.open)$('#submit').disabled=false},{once:true});
 if(live){
  dlg.addEventListener('close',close,{once:true});window.addEventListener('pagehide',close);
  write(live.out);resetIdle();run('pwd')
 }else run('uptime')
}
function clearPair(){
 clearTimeout(expireTimer);inviteCode=null;
 const field=$('#pairCode');if(field)field.value=''
}
let clientSlot='',clientInfo=null,roster=null;
const agentRequest=()=>api('agentlist');
const clientName=c=>c.name||(c.slot==='dot'?defaultDot:'未命名智能体');
const clientState=c=>c.pair?(c.pair.fingerprint?'待确认':'等待申请'):c.state;
/* Presentation only: each read source states its own scope. */
/* V83: host and listeners are separate from external reachability. */
const ops83Protocol=value=>/^(tcp|udp)$/i.test(String(value??''))?String(value).toUpperCase():String(value??'—');
function ops83MarkRules(root){
 if(!root)return;
 const rows=root.ops83ListenerRows;
 for(const node of root.querySelectorAll('.ops83ListenerMark')){
  const port=Number(node.dataset.ops83Port),protocol=ops83Protocol(node.dataset.ops83Proto);
  const found=Array.isArray(rows)&&rows.some(r=>r[0]===port&&ops83Protocol(r[1])===protocol);
  node.textContent=found?'本机有监听':Array.isArray(rows)&&rows.length<128?'未观察到监听':'监听未核实';
 }
}
const ops81FirewallOverview='<section id="fwNetworkArea" class="ops81Firewall ops83Firewall">'+
 '<div class="ops83Summary"><p>监听表示应用已绑定端口；本机放行不代表公网可达。</p><span class="ops83Unverified">公网未核实</span></div>'+
 '<div class="ops83Local"><section class="ops81Host ops81Card" aria-labelledby="ops81HostTitle"><div class="ops81Head"><div><h2 id="ops81HostTitle">主机规则</h2><p>管理本机规则，不影响 IPv6 或云端。</p></div></div>'+
 '<div class="ops81HostManaged"></div><div class="ops81HostInventory" aria-live="polite"><p>正在读取主机防火墙状态…</p></div></section>'+
 '<article class="ops81Card ops81Listeners" aria-labelledby="ops81ListenTitle"><div class="ops81Head"><div><h2 id="ops81ListenTitle">本机监听</h2><p>进程绑定的端口与地址范围。</p></div><button class="quiet ops81LocalReload" type="button" aria-label="刷新监听与主机防火墙">刷新</button></div>'+
 '<div class="ops81PortTools" hidden><label><span>筛选</span><input type="search" class="ops81PortSearch" inputmode="search" autocomplete="off" placeholder="端口、协议或范围" aria-label="筛选监听端口"></label></div>'+
 '<p class="ops81LocalStatus" role="status">正在读取本机监听…</p><div class="ops81PortList"></div><div class="ops81PortPager" hidden><button class="quiet ops81Prev" type="button">上一页</button><small></small><button class="quiet ops81Next" type="button">下一页</button></div></article></div>'+
 '<div class="ops86CloudHint" hidden><span>云端未发现 IPv4 全放行规则。</span><button class="quiet" type="button">查看设置</button></div><dialog class="ops86CloudDialog" aria-labelledby="ops86CloudDialogTitle"><h2 id="ops86CloudDialogTitle">如何设置 IPv4 放行</h2><p>通常只放行你需要的端口，没必要全开。</p><ol><li>打开云服务器控制台，找到这台实例绑定的安全组。</li><li>在「入方向」添加规则。若确定要全开，选「允许」「所有流量」，来源填 0.0.0.0/0。</li><li>不改 IPv6，不删旧规则。主机上监听公网的服务可能因此对外可访问。</li></ol><div class="ops86CloudActions"><a href="https://ecs.console.aliyun.com/securityGroup" target="_blank" rel="noopener noreferrer">打开云控制台</a><form method="dialog"><button class="quiet" type="submit" autofocus>知道了</button></form></div></dialog></section>';
const ops81CloudSurface='<div id="opsCloudFirewall"><article class="cloudSurface ops81Card"><div class="cloudHeader"><div><h2>阿里云安全组</h2><p class="cloudSub"></p></div><div class="cloudTools"><span class="cloudMode" aria-live="polite" aria-atomic="true"></span><button class="quiet cloudReload" type="button">刷新</button></div></div>'+
 '<div class="cloudGroups"></div><p class="cloudFeedback" role="status"></p></article></div>';
function ops81MountLocal(root,id,signal) {
 const live=()=>auth&&id===serial&&page==='firewall'&&root.isConnected&&!signal?.aborted;
 const listeners=root.querySelector('.ops81PortList'),status=root.querySelector('.ops81LocalStatus'),refresh=root.querySelector('.ops81LocalReload');
 const tool=root.querySelector('.ops81PortTools'),query=tool.querySelector('input'),pager=root.querySelector('.ops81PortPager'),summary=pager.querySelector('small');
 const prev=pager.querySelector('.ops81Prev'),next=pager.querySelector('.ops81Next'),ufw=root.querySelector('.ops81HostInventory');
 const pageSize=8, scopes={本机:'仅本机',所有地址:'所有地址',指定地址:'指定地址'};
 let items=null,checked=null,current=0,loading=false;
 const validRow=r=>Array.isArray(r)&&r.length===3&&Number.isInteger(r[0])&&r[0]>=1&&r[0]<=65535&&['TCP','UDP'].includes(r[1])&&Object.hasOwn(scopes,r[2]);
 const cell=(kind,content)=>'<span class="'+kind+'">'+content+'</span>';
 function render(){
  if(items===null){
   tool.hidden=pager.hidden=true;listeners.innerHTML='';
   status.textContent=loading?'正在读取本机监听…':'未取得本机监听，无法判断有哪些端口在监听。';return;
  }
  const q=query.value.trim().toLowerCase(),matched=items.filter(x=>!q||x.join(' ').toLowerCase().includes(q)||scopes[x[2]].includes(q));
  const pages=Math.max(1,Math.ceil(matched.length/pageSize));
  current=Math.min(current,pages-1);
  tool.hidden=items.length===0;
  status.textContent=items.length===0?'此次未观察到 TCP 或 UDP 监听。':!matched.length?'没有匹配的监听端口。':matched.length+' 条'+(q?'匹配':'监听')+(items.length===128?' · 最多读取 128 条':'')+(checked?' · '+stamp(checked):'');
  listeners.innerHTML=matched.length?'<div class="ops81PortHead" aria-hidden="true"><span>端口</span><span>协议</span><span>绑定范围</span></div><ul aria-label="本机监听端口">'+
   matched.slice(current*pageSize,(current+1)*pageSize).map(r=>'<li>'+cell('ops81Port','<b>'+h(r[0])+'</b>')+cell('ops81Proto','<small>'+h(ops83Protocol(r[1]))+'</small>')+cell('ops81Bind',h(scopes[r[2]]))+'</li>').join('')+'</ul>':'';
  pager.hidden=pages<=1;prev.disabled=current===0;next.disabled=current>=pages-1;
  summary.textContent=(current+1)+' / '+pages;
 }
 async function read(){
  if(!live()||loading)return;
  loading=true;refresh.disabled=true;items=null;checked=null;root.ops83ListenerRows=null;ops83MarkRules(root);render();
  ufw.innerHTML='<p>正在读取主机防火墙状态…</p>';
  const readOnly=(op,data)=>api(op,data,fetch,AbortSignal.timeout(10000)).catch(()=>null);
  const ports=readOnly('overview',{section:'system'}).then(r=>{
   if(!live())return;
   items=Array.isArray(r?.ports)&&r.ports.length<=128&&r.ports.every(validRow)?r.ports:null;
   checked=Number.isSafeInteger(r?.checked)&&r.checked>0?r.checked:null;
   loading=false;root.ops83ListenerRows=items;ops83MarkRules(root);render()
  });
  const rules=readOnly('firewallstatus',{}).then(r=>{
   if(live())ufw.innerHTML=firewallView(r)
  });
  await Promise.all([ports,rules]);
  if(live())refresh.disabled=false;
 }
 query.addEventListener('input',e=>{if(e.isComposing)return;current=0;render()});
 query.addEventListener('compositionend',()=>{current=0;render()});
 prev.addEventListener('click',()=>{current=Math.max(0,current-1);render()});
 next.addEventListener('click',()=>{current++;render()});
 refresh.addEventListener('click',()=>void read());
 void read();
}
const ops81OfficialCloudLink='<p class="ops81CloudLink"><a href="https://ecs.console.aliyun.com/securityGroup" target="_blank" rel="noopener noreferrer">打开阿里云安全组控制台</a></p>';
function ops81LegacyCloud(root,id){
 const mode=root.querySelector('.cloudMode'),sub=root.querySelector('.cloudSub'),groups=root.querySelector('.cloudGroups'),again=root.querySelector('.cloudReload');
 const live=()=>auth&&serial===id&&page==='firewall'&&root.isConnected;
 const notice=(a,b)=>'<div class="cloudNotice"><strong>'+h(a)+'</strong><p>'+h(b)+'</p></div>';
 const set=(status,label,details)=>{
  mode.innerHTML='<span class="cloudPill" data-status="'+status+'">'+h(label)+'</span>';sub.textContent=details;
 };
 async function read(){
  if(!live()||again.disabled)return;
  again.disabled=true;set('loading','读取中','正在读取本台实例的安全组。');groups.innerHTML='';
  try{
   const r=await fetch('/api/ops-cloud-firewall',{method:'GET',headers:{'X-Ops-CSRF':session.csrf||''},cache:'no-store',
    credentials:'same-origin',redirect:'error',signal:AbortSignal.timeout(10000)});
   if(!live())return;
   if(r.status===401){login('会话已过期，请重新登录。');return}
   if(r.status===404){
    set('not_configured','当前入口未接入','没有取得阿里云规则，不等于没有规则。');
    groups.innerHTML=notice('请在 OPS 原址核对','兼容入口不修改云安全组。');return;
   }
   const value=r.ok?await r.json():null;
   if(!live())return;
   if(value?.Connection==='not_configured'&&(value.Groups==null||Array.isArray(value.Groups)&&!value.Groups.length)&&!value.WritableGroup){
    set('not_configured','未连接','尚未绑定阿里云授权。没有取得云端规则。');groups.innerHTML=ops81OfficialCloudLink;return;
   }
   const items=Array.isArray(value?.Groups)?value.Groups:null;
   if(!items||!['editable','read_only'].includes(value.Connection)||!items.every(g=>g&&typeof g.ID==='string'&&Array.isArray(g.Rules)))throw Error();
   set('read_only','已连接 · 只读','兼容入口只展示读取到的云规则。');
   groups.innerHTML=items.length?items.map(g=>'<section class="cloudGroup"><div class="cloudGroupHead"><div><h3>'+h(g.Name||'安全组')+'</h3><code>'+h(g.ID)+'</code></div></div>'+
    (g.RulesPossiblyTruncated===true?notice('规则清单可能不完整','这里只展示已读到的规则。请到阿里云控制台核对完整清单。'):'')+
    (g.Rules.length?'<ul class="ops81CloudRules">'+g.Rules.map(r=>'<li><b>'+h(r.Direction==='ingress'?'入站':r.Direction==='egress'?'出站':'未标明')+'</b><span>'+h(ops83Protocol(r.Protocol||'—'))+' · '+h(r.Range||'—')+'</span><code>'+h(r.SourceCIDR||r.IPv6SourceCIDR||'—')+'</code><small>'+h(r.Policy==='Accept'?'允许':r.Policy==='Drop'?'拒绝':r.Policy||'—')+'</small></li>').join('')+'</ul>':
     (g.Complete===true?notice('未返回规则','本次读到这个安全组，但返回清单为空。'):notice('规则状态未知','没有取得完整规则清单。')))+'</section>').join(''):
    notice('未读取到关联安全组','当前返回为空，不能据此判断公网状态。');
  }catch{
   if(live()){set('unavailable','读取失败','当前无法取得阿里云规则。');groups.innerHTML=notice('规则状态未知','刷新成功后才显示云端规则。')}
  }finally{if(live())again.disabled=false}
 }
 again.addEventListener('click',()=>void read());void read();
}
/* Cloud capability is not a default panel section. Read-only: guide only on a complete real rule list. */
function ops86CloudGuideNeeded(value) {
 const groups=value?.Groups;
 if(!['read_only','editable'].includes(value?.Connection)||!Array.isArray(groups)||groups.length===0)return false;
 if(!groups.every(g=>g?.Complete===true&&typeof g.ID==='string'&&Array.isArray(g.Rules)&&g.Rules.every(r=>
   r&&typeof r.Protocol==='string'&&typeof r.Range==='string'&&['ingress','egress'].includes(r.Direction)&&['Accept','Drop'].includes(r.Policy))))return false;
 const all=value.Groups.some(g=>g.Rules.some(r=>r.Direction==='ingress'&&r.Policy==='Accept'&&
    r.Protocol.toLowerCase()==='all'&&r.Range==='-1/-1'&&r.SourceCIDR==='0.0.0.0/0'));
 // This is about the existence of a blanket rule, not a claim of effective public reachability.
 return !all;
}
async function ops86CheckCloudGuide(root,id,signal) {
 const note=root.querySelector('.ops86CloudHint');
 const dialog=root.querySelector('.ops86CloudDialog');
 const link=note?.querySelector('button');
 const live=()=>auth&&id===serial&&page==='firewall'&&root.isConnected&&!signal?.aborted;
 if(!note||!dialog||!link||typeof dialog.showModal!=='function'||!live())return;
 link.addEventListener('click',()=>{if(live()&&!dialog.open)dialog.showModal()});
 try{
   const res=await fetch('/api/ops-cloud-firewall',{method:'GET',headers:{'X-Ops-CSRF':session.csrf||''},
     credentials:'same-origin',cache:'no-store',redirect:'error',signal:AbortSignal.timeout(7500)});
   if(!res.ok||!live())return;
   const status=await res.json();
   if(live()&&ops86CloudGuideNeeded(status))note.hidden=false;
 }catch{} // No usable data is not evidence of a closed port or missing rule.
}
function ops81MountFirewall(root,id,_cloudMount,signal) {
 root.querySelector('.ops81HostManaged').innerHTML=ownedFirewallCard;
 mountOwnedFirewall();
 ops81MountLocal(root,id,signal);
 void ops86CheckCloudGuide(root,id,signal);
}

function firewallView(data){
 const state=['active','inactive'].includes(data?.state)&&Array.isArray(data?.rules)?data.state:'unavailable';
 const rows=Array.isArray(data?.rules)?data.rules.filter(x=>typeof x?.rule==='string'):[];
 const extra=state==='active'&&Number.isSafeInteger(data?.total)&&data.total>rows.length?'<p>共 '+data.total+' 条，当前显示前 '+rows.length+' 条。</p>':'';
 const message={active:['已启用','下方是最近一次读取到的主机防火墙规则。'],inactive:['未启用','这项主机防火墙未启用。其他主机规则或云端限制仍可能生效。'],unavailable:['未取得主机状态','暂时无法读取规则状态，请刷新重试。']}[state];
 return '<details class="ops83Ufw"><summary><span>主机防火墙</span>'+tag(message[0],state!=='active')+
  '</summary><div class="ops83UfwBody"><p>'+h(message[1])+'</p>'+
  (Number.isSafeInteger(data?.checked)&&data.checked>0?'<small>采集时间 '+stamp(data.checked)+'</small>':'')+
  extra+
  (state==='active'?(rows.length?'<ol class="firewallRules">'+rows.map(x=>'<li><code>'+h(x.rule.replace(/\b(?:tcp|udp)\b/gi,ops83Protocol))+'</code></li>').join('')+'</ol>':'<p>没有列出的自定义规则；默认策略可能仍生效。</p>'):'')+
  '</div></details>'
}
const ownedFirewallCard='<section id="firewallOwner" class="signingCard"><h3>IPv4 来源白名单</h3><p class="ops83WhitelistNote">应用后，这个协议和端口只接受列出的 IPv4 来源。</p><p class="fwOwnStatus" role="status">正在读取已生效规则…</p><form hidden><label>协议<select name="proto"><option value="tcp">TCP</option><option value="udp">UDP</option></select></label><label>端口<input name="port" type="number" min="1024" max="65535" inputmode="numeric" required></label><label>来源 CIDR<input name="cidr" required maxlength="18" autocapitalize="off" spellcheck="false" placeholder="192.0.2.5/32"></label><button type="submit">预览放行</button></form><div class="fwOwnRules"></div></section>';
function mountOwnedFirewall(){
 const box=$('#firewallOwner');
 if(!box)return;
 let snap=null,busy=false;
 const msg=box.querySelector('.fwOwnStatus'),out=box.querySelector('.fwOwnRules'),editor=box.querySelector('form');
 const reason={peer_denied:'服务拒绝了身份',outside_operator_scope:'超出服务器配置的端口或来源范围',preview_invalid:'预览过期，需要重新预览',stale_revision:'规则已变，请重新读取',reconciliation_required:'实际写入状态待核对',inventory_unverified:'规则清单未验证，未应用',disabled_by_operator:'这台服务器尚未启用 IPv4 规则编辑',no_operator_scope:'尚未授权要管理的端口和来源',invalid_ipv4_cidr:'请输入有效的 IPv4 地址段，例如 192.0.2.5/32',kernel_state_unverified:'无法验证实际规则',invalid_policy:'规则无效',write_rejected:'内核未确认写入',audit_capacity:'审计空间已满'};
 const verifyRows=rows=>Array.isArray(rows)&&rows.length<=16&&rows.every(r=>r&&Number.isInteger(r.port)&&r.port>=1024&&r.port<=65535&&['tcp','udp'].includes(r.protocol)&&Array.isArray(r.sources)&&r.sources.length<=16&&r.sources.every(x=>typeof x==='string'&&x.length<=18&&/^[0-9./]+$/.test(x)));
 async function rpc(data){
  const r=await api('owner-firewall',data);
  if(!r||r.accepted===false)throw Error(reason[r?.code]||'未取得可验证结果');
  return r
 }
 async function read(){
  snap=null;out.replaceChildren();editor.hidden=true;
  try{
   const r=await rpc({op:'status'});
   if(r.family!=='ipv4'||r.ipv6!=='unmanaged'||!/^[a-f0-9]{64}$/.test(r.revision)||!verifyRows(r.rules))throw Error('防火墙状态未验证');
   const lost=r.state==='kernel_table_missing';
   if(lost&&(!verifyRows(r.saved_rules)||r.applied!==false))throw Error('已保存规则未验证');
   if(!box.isConnected)return;
   const canEdit=r.can_edit===true;
   snap=r;editor.hidden=lost||!canEdit;
   msg.textContent=lost?(canEdit?'面板规则当前未生效。核对保存的规则后可恢复。':'面板规则当前未生效，且未开放编辑。'):
    !canEdit?(r.rules.length?'以下为本机规则；当前只读。':'暂无面板管理的规则；当前未开放编辑。'):
    r.rules.length?'以下是已读取的面板规则。':'尚无面板管理的 IPv4 规则。';
   const rules=lost?r.saved_rules:r.rules;
   out.innerHTML=rules.map(x=>x.sources.map(src=>row(h(x.port+'/'+ops83Protocol(x.protocol)),h(src)+' <span class="ops83ListenerMark" data-ops83-port="'+h(x.port)+'" data-ops83-proto="'+h(x.protocol)+'">监听未核实</span>',lost||!canEdit?'':(['编辑来源','撤回来源'].map((label,i)=>'<button type="button" class="quiet" data-fw-port="'+x.port+'" data-fw-proto="'+x.protocol+'" data-fw-source="'+h(src)+'" data-fw-action="'+(i?'remove':'edit')+'">'+label+'</button>').join('')))).join('')).join('');
   ops83MarkRules(box.closest('.ops83Firewall'));
   if(lost&&canEdit)out.insertAdjacentHTML('beforeend','<button type="button" data-fw-restore>预览恢复</button>')
  }catch(e){if(box.isConnected)msg.textContent=e.message}
 }
 async function prepare(q,titleText,detail,expected){
  if(busy)return;
  busy=true;
  try{
   const r=await rpc(q);
   if(!box.isConnected)return;
   if(r.applied!==false||typeof r.preview_id!=='string'||!/^[A-Za-z0-9_-]{32,64}$/.test(r.preview_id)||
      !verifyRows(r.rules)||JSON.stringify(r.rules)!==JSON.stringify(expected))throw Error('预览内容与请求不一致，未应用');
   modal(title(titleText,detail)+row('影响范围','仅本机 IPv4，不修改 IPv6 或云安全组。未核实公网可达。'),async()=>{
    if(!box.isConnected||page!=='firewall')throw Error('页面已变，未应用');
    try{
     const a=await rpc({op:'confirm',preview_id:r.preview_id});
     if(a.applied!==true||a.scope!=='host_ipv4_only'||!verifyRows(a.rules)||JSON.stringify(a.rules)!==JSON.stringify(expected))throw Error('实际结果未知');
     return '已应用并读回本机规则'
    }catch(e){modal(title('没有确认写入',e.message+'。重新读取本机状态，不会自动重试。'));await read();return false}
   },'确认应用')
  }catch(e){if(box.isConnected){await read();msg.textContent=e.message}}
  finally{busy=false}
 }
 editor.onsubmit=e=>{
  e.preventDefault();
  if(!snap||snap.can_edit!==true||!editor.reportValidity())return;
  const f=new FormData(editor),p=+f.get('port'),k=f.get('proto'),src=String(f.get('cidr')).trim();
  const rules=structuredClone(snap.rules),x=rules.find(r=>r.port===p&&r.protocol===k);
  if(x?.sources.includes(src)){msg.textContent='已有相同来源。';return}
  if(x)x.sources.push(src);else rules.push({port:p,protocol:k,sources:[src]});
  void prepare({op:'prepare',rules,expected:snap.revision},'确认放行 '+p+'/'+ops83Protocol(k),src+'。该端口未列出的 IPv4 来源将被拒绝。',rules)
 };
 out.onclick=e=>{
  const button=e.target.closest('button');if(!button||!snap||snap.can_edit!==true)return;
  if(button.hasAttribute('data-fw-restore')){
   void prepare({op:'prepare_reapply',expected:snap.revision,attested:true},'恢复已保存的规则','只恢复此面板原先管理的规则，不写其他防火墙。',snap.saved_rules);
   return
  }
  if(!button.hasAttribute('data-fw-port'))return;
  const {fwPort,fwProto,fwSource}=button.dataset;
  const rules=structuredClone(snap.rules),x=rules.find(r=>r.port===+fwPort&&r.protocol===fwProto);
  if(!x||!x.sources.includes(fwSource))return;
  if(button.dataset.fwAction==='edit'){
   const base=snap.revision;
   modal(title('编辑 '+fwPort+'/'+ops83Protocol(fwProto)+' 的来源','替换此来源，其他来源和端口不变。')+
    input('IPv4 来源 CIDR','source',fwSource,'required maxlength="18" autocomplete="off" spellcheck="false"'),async data=>{
     if(!box.isConnected||snap?.revision!==base)throw Error('规则已变，请刷新后重试');
     const next=String(data.source).trim();
     if(next===fwSource)throw Error('来源没有变化。');
     if(x.sources.includes(next))throw Error('已有相同来源。');
     x.sources=x.sources.map(s=>s===fwSource?next:s);
     await prepare({op:'prepare',rules,expected:base},'确认替换 '+fwPort+'/'+ops83Protocol(fwProto)+' 的来源',fwSource+' → '+next+'。旧来源将撤回，其他来源保持不变。',rules);
     return false;
    },'预览修改');
   return
  }
  x.sources=x.sources.filter(s=>s!==fwSource);
  void prepare({op:'prepare',rules:rules.filter(r=>r.sources.length),expected:snap.revision},'撤回 '+fwPort+'/'+ops83Protocol(fwProto)+' 的来源',fwSource+(x.sources.length?'。剩余来源保持不变。':'。若无其他来源，整个此端口的面板规则会撤回，回到服务器原有策略。'),rules.filter(r=>r.sources.length))
 };
 void read()
}

function signingState(record,at){
 const fp=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x)?x:'';
 if(record.unavailable===true)return {label:'记录不可用',fingerprint:'',verified:null,warning:true};
 if(record.state==='已撤销')return {label:'已撤销',fingerprint:'',verified:null,warning:true};
 const approved=!!record.scope&&fp(record.fingerprint);
 const pending=fp(record.pair?.fingerprint);
 if(!approved)return {label:pending?'待核对指纹':record.pair?'等待签名端申请':'未登记公钥',fingerprint:pending,verified:null,warning:true};
 const last=record.lastAck,ttl=record.ttl;
 const verified=Number.isSafeInteger(last)&&last>0&&last<=at?last:null;
 const fresh=verified!==null&&Number.isSafeInteger(ttl)&&ttl>=1&&at-verified<ttl&&record.state==='已连接';
 return {label:fresh?'验签回执有效':verified?'验签回执已过期':'尚无验签回执',fingerprint:approved,verified,warning:!fresh}
}
function signingView(data,at){
 if(!Array.isArray(data?.items))throw Error('签名记录格式异常');
 const status=data.items.map(c=>{
  const d=signingState(c,at);
  return block('<div class="signingHeading"><h2>'+h(clientName(c))+'</h2>'+tag(d.label,d.warning)+'</div>'+
  (d.fingerprint?'<span class="signingMeta">Ed25519 公钥指纹 · SHA-256</span><code class="signingDigest">'+h(d.fingerprint)+'</code>':'')+
  (d.verified?'<small>最近验签回执 '+stamp(d.verified)+'</small>':''),'signingCard')
 }).join('');
 return title('智能体签名','核对已登记的公钥指纹和最近的验签回执。')+'<section class="signingSection">'+
  (status||block('<p>没有签名身份。添加智能体后，这里会显示它的状态。</p>'))+'</section>'
}
// A single agent-facing instruction. Public release data only. No shell interpolation of user labels.
function installLine(data,slot,fp=''){
 if(fp!==''&&(typeof fp!=='string'||!/^[0-9a-f]{64}$/.test(fp)))return '';
 const action=fp?"'--upgrade-slot',id,'--fingerprint','"+fp+"'":"'--profile','ops-'+id,'--request-slot',id";
 const origin=data?.origin;
 if(!/^https:\/\/[a-zA-Z0-9.-]+(?::[0-9]{1,5})?$/.test(origin)||!/^[a-f0-9]{16}$/.test(slot))return '';
 const version=/^Openaige-OPS-MCP-(\d+\.\d+\.\d+)-/.exec(data.installers?.[0]?.file)?.[1];
 if(!version)return '';
 const targets=['windows-amd64','linux-amd64','linux-arm64','darwin-amd64','darwin-arm64'];
 const checks=[];
 for(const p of targets){
  const item=data.installers?.find(i=>i.platform===p);
  if(!item||item.file!=='Openaige-OPS-MCP-'+version+'-'+p+(p==='windows-amd64'?'.exe':'')||!/^[0-9a-f]{64}$/.test(item.sha256))return '';
  checks.push("'"+p+"':'"+item.sha256+"'")
 }
 return 'node -e "' + [
  "const fs=require('node:fs'),path=require('node:path'),o='"+origin+"',id='"+slot+"',s=process.platform,a=process.arch,p=(s==='win32'?'windows':s)+'-'+(a==='x64'?'amd64':a),hash={"+checks.join(',')+"}[p];",
  "async function setup(){if(hash==null||process.env.NODE_TLS_REJECT_UNAUTHORIZED==='0')throw Error('Unsupported platform or unsafe TLS');",
  "const name='Openaige-OPS-MCP-"+version+"-'+p+(s==='win32'?'.exe':''),r=await fetch(o+'/releases/mcp/"+version+"/'+name,{redirect:'error',signal:AbortSignal.timeout(90000)});",
  "if((r.status===200)===false)throw Error('HTTPS '+r.status);const b=Buffer.from(await r.arrayBuffer());",
  "if((require('node:crypto').createHash('sha256').update(b).digest('hex')===hash)===false)throw Error('SHA256 mismatch');",
  "const d=fs.mkdtempSync(path.join(require('node:os').tmpdir(),'oa-')),f=path.join(d,name);",
  "try{fs.writeFileSync(f,b,{mode:448,flag:'wx'});require('node:child_process').execFileSync(f,['--install-codex','--instance',o,"+action+"],{stdio:'inherit',windowsHide:true})}",
  "finally{if(fs.existsSync(f))fs.unlinkSync(f);fs.rmdirSync(d)}}setup().catch(e=>{console.error(e.cause?.code||e.message);process.exitCode=1})"
 ].join('')+'"'
}
function installMessage(data,slot){
 const cmd=installLine(data,slot);
 if(!cmd)throw Error('发布文件校验信息不完整，已停止生成');
 return '请把你自己接入 Openaige OPS（'+data.origin+'），不需要我选择设备。先检查你已有的工具。若是已有私有适配，复用其原身份，使用 openaige_signing_status 和 openaige_ops_probe_https 核验签名和 HTTPS，报告真实状态；不要另建连接或替我批准。若已连接此实例，直接核对最近回执。若你就是可管理本机配置的 Codex，具备官方 CLI 和 Node 18+，请在当前普通用户的 PowerShell 或 sh 运行下方一行。它会识别系统、下载指定版本、校验 SHA-256、注册并仅发起申请。不要改命令、提权或关闭 TLS。回报完整指纹，提醒我回 OPS 确认；批准后先调用 openaige_metrics，再调用 openaige_capabilities 核验权限；未获运维权限不要执行变更；有申请不代表已连接。若平台不支持安装或线路异常，请直接说明缺少什么，不要索要密码或密钥。\n'+cmd
}
let requestedSlot='';
async function copySetup(){
 if(!roster)return;
 const c=clientInfo;
 const selected=c&&c.slot!=='dot'&&!c.id&&!c.unavailable&&(!c.pair||c.pair.automatic&&!c.pair.fingerprint);
 const data=roster;
 if(!installLine(data,'0'.repeat(16)))throw Error('未找到完整的插件发布信息');
 const res=await api('agentinstall',selected?{slot:c.slot,name:c.name}:{});
 if(!auth||page!=='link')return;
 const message=installMessage(data,res.slot);
 requestedSlot=res.slot;
 try{await navigator.clipboard.writeText(message);toast('已复制，请在 5 分钟内发给智能体。申请到达后核对指纹。')}
 catch{modal(title('复制安装指令','全选下方内容，发给智能体。指令不含登录凭据。')+area('安装指令','message',message,'readonly'));$('#panel textarea')?.select()}
}
function auditLabel(event){
 const labels={'app.restart':'应用重启','app.status':'应用状态','app.logs':'访问日志','site.publish':'发布版本','site.rollback':'回滚版本','site.file.write':'保存静态文本','site.file.organize':'移动或移除静态文本',done:'已提交',review:'需核对版本',inspect:'只读检查',restart:'允许重启',publish:'指定发布'};
 return event.split(' · ').map((x,i)=>i>=2&&Object.hasOwn(labels,x)?labels[x]:x).join(' · ')
}
function agentLog(events){
 return (events||[]).map(x=>row(h(clientName(x))+' · '+h(auditLabel(x.event)),stamp(x.at)+' · '+h(x.ref.slice(0,12)))).join('')||'<p>还没有接入记录。</p>'
}
function readiness(ops){
 const hint={busy:'等待当前任务结束',receipt:'需要新的指标回执',unverified:'尚未收到能力查询',expired:'能力核验已过期'};
 return ops.readiness==='ready'?'核验有效至 '+stamp(ops.validUntil).slice(-8):hint[ops.readiness]||'需要重新核验'
}
function clientPanel(data){
 const mcpDownloadNotice=Array.isArray(data.installers)&&data.installers.length?'':'<p class="usageNote" role="status">当前安装未附带可校验的 MCP 客户端，暂不能一键安装。已有接入与授权不受影响。</p>';
 const clients=data.items;
 if(requestedSlot&&clients.some(x=>x.slot===requestedSlot&&x.pair?.fingerprint)){
  clientSlot=requestedSlot;requestedSlot='';clearPair()
 }
 const c=clients.find(x=>x.slot===clientSlot)||clients[0];
 clientInfo=c||null;clientSlot=c?.slot||'';
 const picker=c?'<label class="agentSelect">接入名册<select id="agentSelect" aria-label="当前智能体">'+clients.map(x=>option(x.slot,clientName(x)+' · '+clientState(x)+(x.slot==='dot'?' · Dot':clientName(x).endsWith(x.slot.slice(0,6))?'':' · '+x.slot.slice(0,6)),clientSlot)).join('')+'</select></label>':'';
 const create=clients.filter(x=>x.slot!=='dot').length<data.limit?button('新增智能体','agentcreate'):tag('名册已满');
 const header=block('<div class="clientPicker">'+picker+'<div class="clientPickerActions">'+
  button(c&&c.slot!=='dot'&&c.scope&&!c.unavailable?'编辑权限':'权限','agent-permissions',c?.slot||'','primary') +create+'</div>'+mcpDownloadNotice+'</div>','roster');
 const restore=data.removedDot?'<details class="manualAgent"><summary>已移除的接入</summary>'+button('重新添加 Dot','agentreadd','dot','quiet')+'</details>':'';
 const history=block(panelTitle('接入审计',button('全部记录','agentaudit',c?.slot||''))+(c?.auditGap?'<p>归档有缺口，请检查存储空间与审计文件。</p>':'')+agentLog(data.events)+(c&&!c.unavailable?button('仅看当前智能体','clientaudit',c.slot):'')+restore);
 if(!c){clearPair();return header+block(title('还没有智能体','先新增智能体，再把安装指令发给它。收到申请后核对完整指纹。'))+history}
 if(c.unavailable){clearPair();return header+block(title('接入记录不可用','请检查该项授权记录。其他智能体不受影响。'))}
 const p=c.pair,matched=!!p?.fingerprint,active=!!c.scope,legacy=c.slot==='dot',status=clientState(c);
 if(!p||matched||inviteCode?.id!==p.id)clearPair();
 const expires=p?' · 有效至 '+stamp(p.expires).slice(-8):'';
 let controls='';
 if(matched){
  controls='<b>核对完整指纹</b><small>与智能体显示的 SHA-256 逐字比较'+expires+'</small><code>'+h(p.fingerprint)+'</code>'+
   button('核对并授权','agentapprove',c.slot,'primary')
 }else if(p?.automatic){
  controls='<b>等待安装申请</b><small>发送已复制的指令'+expires+'</small>'
 }else if(p){
  controls='<b>等待智能体提交申请</b><small>仅在本次显示'+expires+'</small>'+
   (inviteCode?'<input id="pairCode" aria-label="一次性配对码" readonly autocomplete="off" spellcheck="false">'+button('复制配对码','copypair',p.id,'primary'):'<p>配对码已隐藏。丢失后请取消并重新生成。</p>')
 }else if(!active)controls=button('生成配对码','agentinvite',c.slot,'quiet');
 if(p)controls+=button('取消配对','agentcancel',c.slot,'quiet');
 const panel=block('<div class="dotHead">'+ico('link')+'<div class="dotName"><h2>'+h(clientName(c))+'</h2><small>'+(legacy?'Dot · 原私有插件':'MCP · 独立身份')+'</small></div>'+'<div class="agentActions">'+button('改名','agentname',c.slot)+button('删除','agentdelete',c.slot,'deleteAgent')+'</div></div>'+
  row('连接状态',active?(c.operations?.policy?'主机指标 · 已加授运维权限':'主机指标 · 只读'):'尚无权限',tag(status,c.state==='失联'))+
  (controls?'<div class="pairSection">'+controls+'</div>':'')+
  (active?row('授权时间',stamp(c.granted),button('公钥指纹','fingerprint',c.fingerprint)):'')+
  (c.revoked?row('撤销时间',stamp(c.revoked)):'')+
  row('最近读取',stamp(c.lastRead))+row('双向回执',stamp(c.lastAck),c.receipt?button('摘要','receipt',c.receipt):'')+
  (active?button('撤销授权','agentrevoke',c.slot,'quiet'):''),'dotStatus');
 const guide=legacy?'原私有适配继续使用原身份。若出现 525 或 530，先核对线路。':'应用收到指令后自动选择安装方式。没有安装能力时会告知缺少的条件。';
 const ops=legacy?{}:(c.operations||{}),policy=ops.policy,task=ops.task;
 const mode={inspect:'应用检查',restart:'应用重启',publish:'指定版本发布',operate:'应用运维',custom:'自选运维权限'}[policy?.mode];
 const jobText={running:'执行中',done:'已提交',review:'需核对版本',interrupted:'中断 · 需复核'}[task?.state]||'未知';
 const actionText={'app.restart':'重启应用','site.publish':'切换版本','site.rollback':'回滚发布','site.file.write':'保存静态文本','site.file.organize':'移动或移除静态文本'}[task?.action]||'操作';
 const recent=task?row(h(task.name)+' · '+actionText,h(jobText)+' · '+stamp(task.at)+' · '+h(task.ref.slice(0,8)),task.state==='running'?button('中止','agentstop',c.slot):''):'';
 const elevated=policy?row(h(policy.name)+' · '+h(mode),h(stamp(policy.expires))+' 到期 · '+h(policy.release.slice(0,8)))+
 (policy.mode==='custom'?row('授权范围',h((policy.grants||[]).map(v=>({read:'读取',restart:'重启',publish:'指定版本发布',rollback:'撤回本次发布','site.file.write':'编辑静态文本','site.file.organize':'移动或移除静态文本'}[v]||v)).join(' · '))):row('本站状态与脱敏访问日志',policy.mode==='publish'?(policy.back?'可撤回本次发布':'只可切换到批准的版本'):policy.mode==='restart'?'允许滚动重启':'站点运维范围')):'';
 const grant=!legacy&&!policy?row('运维授权',readiness(ops)):'';
 const tools=(data.tools||[]).map(t=>row(h(t.name),'CPU、内存、磁盘、负载、网络速率及运行时长',tag(t.scope))).join('');
 const info=block(active?title('已授权的能力','身份相互独立。已连接表示最近 5 分钟有签名请求或指标回执。失联不等于撤权。')+tools+
  elevated+grant+(policy?.grants?.some(x=>x==='site.file.write'||x==='site.file.organize')&&!ops.staticGrantActive?row('静态文件授权','旧授权已失效。先取消勾选并保存，再按需重新授权。'):'')+(ops.seen?row('最近核验能力',stamp(ops.seen)):'')+recent+row('权限边界',policy?'仅以上范围，不含 SSH、主机命令和系统配置。':'没有网站写入、主机命令或系统权限。'):
  title('连接步骤','每个智能体独立授权。')+'<ol class="linkSteps"><li><b>复制安装指令</b><small>点页面上方按钮，直接发给智能体。'+guide+'</small></li>'+
  '<li><b>等待申请</b><small>支持的客户端会自动提交申请。原适配若需配对码，可在当前记录手动生成。</small></li>'+
  '<li><b>确认只读并验证</b><small>核对完整指纹，批准后调用 openaige_metrics。收到回执才显示已连接。</small></li></ol>'+
  (legacy&&!p?'<details class="manualAgent"><summary>旧版公钥登记</summary>'+button('登记公钥','linkgrant',c.id)+'</details>':''));
 return header+'<section class="lowerDash">'+panel+info+'</section>'+history
}
function showConnectionNotice(heading,caption){
 const notice='<div class="agentRosterNotice" role="status">'+title(heading,caption)+button('刷新','refresh')+'</div>';
 if(!view.querySelector('.roster')){view.innerHTML=block(notice);return}
 const current=view.querySelector('.agentRosterNotice');
 if(current)current.outerHTML=notice;
 else view.querySelector('.roster')?.insertAdjacentHTML('beforeend',notice);
}
function renderConnection(data,force=false){
 roster=data;
 const html=clientPanel(data);
 if(force||html!==renderConnection.last||!$('.roster')||$('.agentRosterNotice')){
  view.innerHTML=html;
  if($('#pairCode')&&inviteCode)$('#pairCode').value=inviteCode.code
 }
 renderConnection.last=html
}
const permissionChoices=[['read','读取站点状态与脱敏日志'],['restart','重启应用'],['publish','发布指定版本'],['rollback','回滚本次发布']];
function staticTextEligible(site){return !!(site?.enabled&&!site.upstream&&site.size&&(site.runtime||"static")==="static")}
function currentPermissionChecks(policy){
 if(!policy)return ['read'];
 if(policy.mode==='custom')return policy.grants||[];
 return ['read',...(['restart','operate'].includes(policy.mode)?['restart']:[]),
  ...(['publish','operate'].includes(policy.mode)?['publish','rollback']:[])];
}
async function choosePermission(c){
 const {slot,id}=c;
 const valid=()=>page==='link'&&auth&&clientInfo?.id===id&&clientSlot===slot;
 const current=await api('agentstatus',{slot});
 if(!valid()||dlg.open)return;
 if(!current.scope||current.id!==id)return refresh();
 const ops=current.operations||{},old=ops.policy;
 if(ops.readiness==='busy')return modal(title('任务执行中','任务结束后再编辑权限。'));
 const [{sites},controls]=await Promise.all([api('overview',{section:'sites'}),api('static-controls',{action:'status'}).catch(()=>null)]);
 if(!valid()||dlg.open)return;
 const names=list(sites).filter(n=>sites[n].enabled&&!sites[n].upstream&&sites[n].size);
 if(!old&&!names.length)return modal(title('暂无可授权的网站','网站启用并发布后，就可以在这里勾选权限。'));
 const before=currentPermissionChecks(old);
 const staticWrite='site.file.write',staticOrganize='site.file.organize';
 const staticActions=[staticWrite,staticOrganize];
 const stale=before.some(k=>staticActions.includes(k))&&!ops.staticGrantActive;
 const selected=stale?before.filter(k=>!staticActions.includes(k)):before;
 const choices=[...permissionChoices,
  [staticWrite,'查看并编辑此站公开静态文本（HTML、CSS、TXT）'],
  [staticOrganize,'移动或移除此站公开静态文本（不覆盖，不移除首页）']];
 let verifyBeforeRetry=false;
 const check=choices.map(([v,label])=>'<label><input name="grant_'+v+'" type="checkbox" value="1"'+(selected.includes(v)?' checked':'')+'> '+label+'</label>').join('');
 const select=(key,label,values)=>'<label>'+label+'<select required name="'+key+'">'+values.map(([v,t])=>option(v,t)).join('')+'</select></label>';
 const body=(old?row('当前授权网站',h(old.name),tag('固定'))+row('有效至',stamp(old.expires))+'<small>换站：取消所有勾选并保存，收回本站权限；再打开「编辑权限」选择新网站。</small>':
  select('name','授权网站',names.map(n=>[n,n+' · '+sites[n].domains[0]])))+
  '<fieldset class="agentGrantChecks"><legend>允许执行</legend>'+check+'</fieldset>'+
  (!old?'<details><summary>有效期 · 默认 1 小时</summary>'+select('hours','有效期',[['1','1 小时'],['24','24 小时']])+'</details>':'')+
  '<div class="staticGrantContext"><small id="staticGrantHint"></small>'+
  (controls?.Enabled?'<button type="button" id="staticGrantStop" class="quiet">停用所有静态文件授权</button>':'')+'</div>'+
  (!(old?ops.editReady:ops.readiness==='ready')?'<small>新增权限前，让该智能体调用 <code>openaige_metrics</code> 和 <code>openaige_capabilities</code>，再刷新这里。</small>':'')+
  '<small>现有连接不变。取消所有勾选将收回网站权限，保留主机指标读取。</small>';
 modal(title('编辑权限',clientName(c))+body,async v=>{
  if(!valid())throw Error('当前智能体已变更');
  if(verifyBeforeRetry){dlg.close();await choosePermission(c);return false}
  const grants=choices.map(([k])=>k).filter(k=>v['grant_'+k]==='1');
  const previous=old?.epoch||'';
  if(!grants.length){
   if(!old)throw Error('没有勾选权限，连接仍保持只读。');
   await api('agentpolicy',{slot,id,previous,mode:'off',confirm:'收回'});
   return '已收回网站权限，连接保留'
  }
  if(grants.includes('rollback')&&!grants.includes('publish'))throw Error('回滚需要同时勾选发布');
  const name=old?.name||v.name,t=sites[name];
  const release=old?.release||t?.release;
  if(!release)throw Error('网站已变化，请刷新');
  const added=old?grants.some(k=>!selected.includes(k)):true;
  if(added&&!(old?ops.editReady:ops.readiness==='ready'))throw Error('新增权限前，请让该智能体调用 openaige_metrics 和 openaige_capabilities，刷新后再保存。');
  const save=async stage=>{
   if(!valid())throw Error('当前智能体已变更');
   const wantsStatic=grants.some(k=>staticActions.includes(k));
   let enabledNow=false, staticGeneration;
   const requireReview=message=>{
    verifyBeforeRetry=true;$('#panel').dataset.retry='true';
    throw Error(message)
   };
   if(wantsStatic){
    if(!controls||stale||!staticTextEligible(t))throw Error('静态文件权限当前不可保存。请核对网站和现有权限。');
    let live;
    try{live=await api('static-controls',{action:'status'})}
    catch{return requireReview('无法核对静态文件开关，未提交网站授权。点击「核对后重试」，重新选择。')}
    if(!valid()||!dlg.open)throw Error('当前智能体已变更');
    if(live.Generation!==controls.Generation||live.Enabled!==controls.Enabled)
     return requireReview('静态文件开关已变化，未提交网站授权。点击「核对后重试」，重新选择。');
    staticGeneration=live.Generation;
    if(!controls.Enabled){
     try{
      const on=await api('static-controls',{action:'enable',previous:controls.Generation,confirm:'启用单站静态文件操作'});
      if(on.Enabled!==true||!/^[a-f0-9]{64}$/.test(on.Generation)||on.Generation===controls.Generation)throw Error('开关回执无效');
      staticGeneration=on.Generation;enabledNow=true;
     }catch{return requireReview('未确认静态文件开关是否开启，未提交网站授权。点击「核对后重试」，重新选择。')}
     if(!valid()||!dlg.open)return requireReview('静态文件开关已开启，未提交网站授权。请重新打开编辑权限。');
    }
   }
   try{
    await api('agentpolicy',{slot,id,previous,mode:'custom',name,release,grants,hours:old?0:Number(v.hours||1),stage,staticGeneration,confirm:old?'保存修改':'限时授权'});
   }catch(e){
    if(wantsStatic){
     const prefix=enabledNow?'静态文件开关曾开启，当前状态请核对。':'';
     return requireReview(prefix+(e.uncertain?'无法确认此智能体是否取得新网站授权':'此次未授予此智能体新的网站权限')+'。点击「核对后重试」先查看现状，不会重发本次请求。'+(e.uncertain?'':' '+e.message))
    }
    throw e
   }
   return '权限已更新，连接保留'
  };
  if(grants.includes('publish')&&!(old&&selected.includes('publish'))){
   if(!t||t.release!==release)throw Error('当前网站版本已变化，请刷新');
   const types=x=>JSON.stringify([x.domains,x.runtime||'static',x.health||'/',x.runtime==='node'?ops80NodeVersion(x):'']);
   const versions=(await api('versions',{name})).filter(x=>x.site.enabled&&!x.site.upstream&&x.site.size&&x.site.release!==release&&types(x.site)===types(t));
   if(!versions.length)throw Error('没有符合条件的同站点历史版本');
   if(!valid()||!dlg.open)return false;
   modal(title('选择发布版本',clientName(c)+' · '+name)+select('stage','允许发布的版本',
    versions.map(x=>[x.v,stamp(x.when)+' · '+ops75Code(x.site)])),q=>save(q.stage),'保存权限');
   return false
  }
  return save('')
 },'保存权限');
 const picker=$('#panel select[name=name]');
 const restart=$('#panel [name=grant_restart]'),publish=$('#panel [name=grant_publish]'),rollback=$('#panel [name=grant_rollback]');
 const fileChecks=$$('#panel [name="grant_site.file.write"],#panel [name="grant_site.file.organize"]');
 const hint=$('#staticGrantHint'),stop=$('#staticGrantStop');
 if(stop)stop.onclick=()=>modal(title('停用所有静态文件授权？','会收回所有智能体的静态文件权限，不删除网站文件；以后重新开启也不会恢复旧授权。'),
  async()=>{
   if(!valid())throw Error('当前智能体已变更');
   const off=await api('static-controls',{action:'disable',previous:controls.Generation,confirm:'停用并收回单站静态文件操作'});
   if(off.Enabled!==false||off.Generation===controls.Generation)throw Error('未确认已停用，请重新打开编辑权限核对。');
   return '已停用并收回所有静态文件授权'
  },'停用并收回');
 const update=()=>{
  const site=sites[picker?.value||old?.name], eligible=staticTextEligible(site);
  for(const write of fileChecks){
   write.disabled=stale||(!controls||!eligible)&&!write.checked;
   if(write.disabled)write.checked=false;
  }
  hint.textContent=stale?'旧的静态文件权限已失效。先保存移除，再打开此处重新勾选。':
   !controls?'暂无法核对静态文件开关，请刷新后再授予此项。':
   !eligible?'只有已发布的静态网站可以授予此项。':
   controls.Enabled?'只授权选中的智能体和网站；不含终端、数据库或其他网站。':
   '静态文件操作目前关闭。勾选并保存，会先打开静态文件操作，再仅授权当前智能体和网站。不恢复旧授权。';
  restart.disabled=(sites[picker?.value||old?.name]?.runtime||'static')==='static'&&(!!picker||!selected.includes('restart'));
  if(restart.disabled)restart.checked=false;
  rollback.disabled=!publish.checked;
  if(rollback.disabled)rollback.checked=false
 };
 if(picker)picker.onchange=update;
 publish.onchange=update;update()
}
async function clientAction(op,slot){
 const c=clientInfo;
 if(page!=='link')return;
 if(op==='agent-permissions'){
  if((c?.slot||'')!==slot)return;
  if(!c)return modal(title('还没有可授权的智能体','点名册旁的「新增智能体」，把安装指令发给它。核对完整指纹并批准后，再从这里勾选网站权限。'));
  if(c.unavailable)return modal(title('接入记录不可用','请刷新后重试，或切换到其他智能体。没有改动现有权限。'));
  if(slot==='dot'){
   const standalone=(roster?.items||[]).some(x=>x.slot!=='dot'&&!x.unavailable);
   return modal(title('原私有 Dot · 只读指标',
    standalone?'原接入身份只读主机指标，不能勾选网站权限。请在名册中切换到独立 MCP 智能体。':
     '原接入身份只读主机指标，不能勾选网站权限。点「新增智能体」建立独立 MCP 接入，再配对授权。'));
  }
  if(!c.scope){
   const p=c.pair;
   if(p?.fingerprint)return modal(title('等待你核对指纹','关闭此说明，在当前智能体卡片点「核对并授权」。确认完整 SHA-256 指纹后，让智能体调用指标和能力查询，再回到「权限」。'));
   if(p)return modal(title('等待智能体提交申请',p.automatic?
    '把安装指令发给该智能体。提交后，当前卡片会显示完整指纹及「核对并授权」。':
    '把配对码发给该智能体提交。码已丢失可取消配对，再生成新码。之后核对完整指纹并批准。'));
   return modal(title('尚未配对',c.revoked?
    '原授权已撤销。把当前智能体的安装指令发给它，重新提交并核对完整指纹后，再勾选权限。':
    '把当前智能体的安装指令发给它。收到申请并核对完整指纹后，才能勾选权限。'));
  }
  return choosePermission(c)
 }
 if(op==='agentreadd'&&roster?.removedDot){
  const revision=roster.removedDot;
  return modal(title('重新添加 Dot？','沿用原私有插件，重新加入名册。不会恢复旧授权，需要重新配对。'),async()=>{
   await api(op,{slot:'dot',revision,confirm:'重新添加'});
   clientSlot='dot';requestedSlot='';clearPair();return '已添加，等待新配对'
  },'重新添加')
 }
 if(!['agentcreate','agentaudit','archiveaudit'].includes(op)&&(!c||slot!==c.slot))return;
 if(op==='agentcreate'||op==='agentname'){
  const first=op==='agentcreate';
  return modal(title(first?'新增智能体':'修改显示名称',first?'为每个新客户端单独登记。':'只修改名称，不改变身份和授权。')+
   input('智能体名称','name',first?'':clientName(c),'required maxlength="24" autocomplete="off" placeholder="例如：工作笔记本"'),
   async v=>{
    const data=await api(op,{name:v.name.trim(),...(first?{}:{slot,id:c.id,previous:c.name||''})});
    clientSlot=data.slot||slot;clearPair();return first?'已添加，核对地址后生成配对码':'名称已更新'
   },first?'添加':'保存')
 }
 const q={slot,id:c.id};
 if(op==='agentpolicy'&&slot!=='dot'&&c.scope)return choosePermission(c);
 if(op==='agentstop'&&slot!=='dot'&&c.scope){
  const previous=c.operations?.policy?.epoch||'',ref=c.operations?.task?.ref;
  return modal(title('中止本次任务？',clientName(c)+' · 已提交的版本不会自动撤回，请核对网站当前版本。'),
   ()=>api('agentstop',{...q,previous,ref,confirm:'中止'}),'中止')
 }
 if(op==='agentinvite')return modal(title('连接 '+clientName(c),'新码仅能发起申请，5 分钟内有效。')+
   (slot==='dot'?button('复制检查指令','checkdot')+'<small id="checkDotNote" role="status"></small><p>遇到 525 或 530，先核实网络，不要发码。</p><label class="inline"><input required type="checkbox">已确认原 Dot 签名就绪且 HTTPS 登录页验证通过</label>':'<p>先用 openaige_status 核对插件中的实例地址。</p>')+
   '<small>每项授权应使用独立的 profile，切勿向智能体发送面板密码或 SSH 密钥。</small>',
   async()=>{
    const data=await api(op,q);
    if(!auth||clientSlot!==slot)return false;
    clearPair();inviteCode={id:data.pair.id,code:data.code};
    expireTimer=setTimeout(()=>{clearPair();if(page==='link'&&auth)refresh()},300000);
    return '已生成，仅在本次显示'
   },'生成配对码');
 if(op==='agentcancel'&&c.pair){
  await api(op,{...q,pairID:c.pair.id});clearPair();return refresh()
 }
 if(op==='agentapprove'&&c.pair?.fingerprint){
  const fingerprint=c.pair.fingerprint;
  return modal(title('确认授权给 '+clientName(c)+'？','必须匹配客户端返回的完整指纹。仅允许读取指标，授权保持到撤销为止。')+
   '<code class="pairPrint">'+h(fingerprint)+'</code><label class="inline"><input type="checkbox" required>已核对完整指纹</label>',
   ()=>api(op,{...q,pairID:c.pair.id,fingerprint,confirm:'只读'}),'确认只读授权')
 }
 if(op==='agentdelete'){
  const target={...q,name:c.name,pairID:c.pair?.id||'',revision:c.revision,confirm:'删除'};
  return modal(title('删除「'+clientName(c)+'」？','只删除这一条记录，立即撤销授权，取消待处理配对和在途任务。已提交的变更不会自动撤回。')+
   (slot==='dot'?'<p>保留历史审计和原私有插件。可在「接入审计 → 已移除的接入」重新添加，须重新配对。</p>':'<p>历史审计会保留。重新接入时需要重新配对并获得批准。</p>')+
   row('当前状态',h(clientState(c)),tag(slot.slice(0,6))),async()=>{
    await api('agentdelete',target);
    clientSlot='';clientInfo=null;clearPair();
    return '已删除，历史审计已保留'
   },'确认删除')
 }
 if(op==='agentrevoke')return modal(title('撤销 '+clientName(c)+' 的授权？','停止读写并中止未完成任务，保留审计。已提交的版本需单独核对。')+
  input('输入「撤销」以确认','confirm','','required pattern="撤销"'),v=>api(op,{...q,confirm:v.confirm}),'撤销');
 if(op==='agentaudit'){
  const all=await api('agenthistory');
  if(!auth||page!=='link')return;
  const sources=(all.sources||[]).map(x=>row(h(clientName(x)),h(x.slot.slice(0,6))+(x.removed?' · 已删除':'')+(x.gap?' · 存在缺口':''),button('查看记录','archiveaudit',x.slot))).join('');
  return modal(title('全部接入审计','选择智能体查看归档，包括已删除的身份。')+sources+title('最近事件','合并显示最近 120 条。')+agentLog(all.events))
 }
 if(op==='clientaudit'||op==='archiveaudit'){
  const s=await api('agenthistory',{slot});
  if(!auth||page!=='link'||s.slot!==slot)return;
  const events=s.events||[],step=50;
  const show=i=>{
   const end=Math.min(i+step,events.length);
   modal(title(clientName(s)+' · 接入记录',events.length?'第 '+(i+1)+'–'+end+' 条，共 '+events.length+' 条':'还没有接入记录')+
    (s.gap?'<p role="alert">归档写入或完整性检查异常，仅展示可核对的记录。</p>':'')+
    (i?'<button type="button" id="auditNew">较新记录</button>':'')+
    events.slice(i,end).map(x=>row(h(auditLabel(x.event))+' · '+stamp(x.at),h(x.ref))).join('')+
    (end<events.length?'<button type="button" id="auditOld">更早记录</button>':''));
   if(i)$('#auditNew').onclick=()=>show(i-step);
   if(end<events.length)$('#auditOld').onclick=()=>show(end)
  };
  show(0)
 }
}
function jobList(s){
 const keys=list(s.jobs);
 if(!keys.length)return empty('暂无任务','可创建备份、数据库检查或网站巡检。');
 const plan=k=>taskDue(s.jobs[k],s.jobPlans?.[k],s.checked);
 const active=keys.filter(k=>s.jobs[k].enabled),next=active.sort((a,b)=>plan(a).due-plan(b).due)[0];
 const live=s.units['oa-jobs.timer']==='active';
 const summary=block(panelTitle('自动执行',tag(live?'定时器运行中':'检查调度',!live))+
  '<div class="ops76JobMetrics"><div><small>已启用</small><strong>'+active.length+' <span>/ '+keys.length+' 项</span></strong></div>'+
  '<div><small>下次执行'+(live&&next?' · '+h(next):'')+'</small><strong>'+h(live&&next?plan(next).label:live?'暂无计划':'请检查定时器')+'</strong></div></div>','snapshotTop ops76JobsHead');
 const tasks=keys.sort((a,b)=>plan(a).due-plan(b).due).map(k=>{
  const j=s.jobs[k],r=s.runs[k],p=plan(k),name=taskKinds[j.kind]||j.kind,planText=scheduleInfo(j).label;
  const last=r?stamp(r.time)+' · '+r.status:'暂无执行记录';
  const badge=!j.enabled?'已暂停':p.late?'待核实':p.retrying?'待重试':r&&logWarning(r)?'上次异常':'已启用';
  const due=!j.enabled?'已暂停':p.label;
  const timing=j.enabled&&p.due>s.checked&&!p.retrying&&!live?'计划':'下次';
  return {k,j,r,name,planText,last,badge,due,timing}
 });
 const table=ops76.list('jobs',tasks,'搜索任务、时间或执行结果',
  x=>[x.name,x.k,x.planText,x.last,x.due,x.badge,x.j.kind,x.j.enabled?'已启用':'已暂停'].join(' '),
  ({k,j,r,name,planText,last,badge,due,timing})=>
   '<section class="taskItem"><div class="ops76TaskInfo"><div class="ops76TaskLine"><h3>'+h(name)+'</h3>'+tag(badge,badge!=='已启用')+'</div>'+
   '<small class="ops76TaskPlan">'+h(k)+' · '+h(planText)+'</small></div>'+
   '<div class="ops76When"><small>'+timing+'</small><span class="nextRun">'+h(due)+'</span>'+
   '<small>上次</small><span'+(r&&logWarning(r)?' class="attention"':'')+'>'+h(last)+'</span></div>'+
   '<div class="taskActions">'+button('运行','run',k)+(r?button('记录','jobhistory',k):'<button type="button" disabled title="暂无执行记录">记录</button>')+button('编辑','job',k)+button(j.enabled?'暂停':'启用','togglejob',k)+button('移除','unjob',k,'quiet')+'</div></section>');
 return summary+block(table,'ops76Jobs')
}
function backupPointCard(b){
 const ago=n=>n<60?'不足 1 分钟':n<3600?Math.floor(n/60)+' 分钟':n<86400?Math.floor(n/3600)+' 小时 '+Math.floor(n%3600/60)+' 分钟':
  Math.floor(n/86400)+' 天 '+Math.floor(n%86400/3600)+' 小时';
 const when=x=>stamp(x).slice(0,-3);
 const slot=(label,isReady,date,detail)=>'<div><small>'+label+'</small><strong>'+h(isReady?when(date):'暂无')+'</strong><small>'+h(detail)+'</small></div>';
 const newer=!!(b.latest&&b.point&&b.latest!==b.point);
 const latest=slot('最近生成的可读快照',b.latest,b.latest?.when,b.latest?'距现在 '+ago(b.age):'没有可读取的快照');
 const verified=slot('最近校验通过的快照',b.point,b.point?.when,b.point?
  '距现在 '+ago(b.pointAge)+' · 校验于 '+when(b.point.verifiedAt):'暂无仍然有效的校验结果');
 return '<div class="backupPoints">'+latest+verified+'</div>'+(newer?tag('最新可读快照尚无有效校验',true):'');
}
/* OPS V88: configured policy and observed schedule are displayed separately. */
function ops88Limit(value,perSite=false){
 const goal=perSite?'每站最多 3 份':'最多 3 份';
 if(value===3)return {text:goal,known:true};
 if(Number.isSafeInteger(value)&&value>0&&value<1000)
  return {text:'当前上限 '+value+' 份 · 目标'+goal,known:false};
 return {text:'保留上限待核实 · 目标'+goal,known:false};
}
function ops88Schedule(s){
 const p=s.backupPolicy,j=s.jobs?.daily,plan=s.jobPlans?.daily,clock=s.units?.['oa-jobs.timer'];
 const zone=p?.timezone==='Asia/Shanghai',job=j?.kind==='backup';
 const fixed=/^([0-9]{1,2})\s+([0-9]{1,2})\s+\*\s+\*\s+\*$/.exec(typeof j?.cron==='string'?j.cron.trim():'');
 const dailyAt=!job?'':fixed&&Number(fixed[1])<60&&Number(fixed[2])<24?
  fixed[2].padStart(2,'0')+':'+fixed[1].padStart(2,'0'):
  (j.cron==null||j.cron==='')&&/^(?:[01][0-9]|2[0-3]):[0-5][0-9]$/.test(j.at)?j.at:'';
 const heading=!zone||!job?'计划待核实':(dailyAt?'每天 '+dailyAt:'自定义计划')+'（北京时间）';
 const fail=text=>({heading,text,active:false});
 if(!zone)return fail('自动计划时区待核实');
 if(!job)return fail('未找到自动快照任务');
 if(j.enabled===false)return fail('自动快照任务已暂停');
 if(j.enabled!==true)return fail('任务开关待核实');
 if(clock==='inactive'||clock==='failed')return fail('调度服务未运行');
 if(clock!=='active')return fail('调度服务状态待核实');
 const at=s.checked||s.metrics?.time||0;
 if(!Number.isSafeInteger(at)||at<=0||!Number.isSafeInteger(plan?.due)||
    plan.due<=0||plan.due>=253402243200||(dailyAt&&Math.abs(plan.due-at)>172800))return fail('下次执行时间待核实');
 if(dailyAt&&!plan.retrying){
  const [hour,minute]=dailyAt.split(':').map(Number),expect=hour*3600+minute*60;
  const elapsed=(plan.due+28800)%86400;
  if(elapsed<expect||elapsed>=expect+60)return fail('下次执行时间与计划不一致')
 }
 const timing=taskDue(j,plan,at);
 if(plan.retrying||plan.due<=at||plan.late)return fail(timing.label);
 return {heading,text:'下次 '+timing.label,active:true};
}
function ops88SnapshotPolicy(s){
 const p=s.backupPolicy,schedule=ops88Schedule(s);
 const local=ops88Limit(p?.snapshotRetain),site=ops88Limit(p?.siteRetain,true);
 const count=s.backups.length;
 const info=local.known&&count>3?'清单仍有 '+count+' 份，超出策略上限，待核对。':'当前清单 '+count+' 份';
 const tiles=[
  ['自动整机快照',schedule.heading,schedule.text,schedule.active],
  ['整机快照保留',local.text,info,local.known&&count<=3],
  ['网站备份保留',site.text,'各本机站点独立保留，不计当前版本。',site.known]
 ];
 return '<dl class="ops88Policy" aria-label="快照与备份策略">'+tiles.map(([name,value,detail,ok])=>
  '<div><dt>'+h(name)+'</dt><dd><strong>'+h(value)+'</strong><small'+(ok?'':' class="ops88PolicyCheck"')+'>'+h(detail)+'</small></dd></div>').join('')+'</dl>';
}
function ops88CanCheckpoint(s){
 const p=state.backupPolicy;
 return p?.siteScope==='files-config'&&p.siteRetain===3&&s&&!s.upstream&&
  Number.isSafeInteger(s.size)&&s.size>0&&/^[a-f0-9]{24}$/.test(s.release||'');
}
function ops88SiteEntry(s,k){
 return s.upstream?row('历史版本','查看本站的记录。',button('历史版本','versions',k)):
  row('网站备份与回滚','只影响当前网站；先预览再回滚。',button('备份 / 回滚','versions',k,'primary'));
}
function ops88SiteBackup(s,items){
 if(s.upstream)return '';
 const limit=ops88Limit(state.backupPolicy?.siteRetain,true);
 const count=Array.isArray(items)?items.length:null;
 const result=count===null?'':limit.known&&count>3?' · 现有 '+count+' 条，待核对':' · 现有 '+count+' 份';
 const scope=state.backupPolicy?.siteScope==='files-config'?'仅网站文件和配置，不含归属数据库。':'';
 return '<p class="ops88SiteBackup"><b>网站备份</b> · '+h(limit.text+result)+'<small>'+h(scope+'当前版本不计入备份。')+'</small></p>';
}
function backupPage(s){
 const b=protection(s),notice=backupStatus(b);
 const summary=block(panelTitle('恢复点',button('备份计划','nav','jobs'))+ops88SnapshotPolicy(s)+backupPointCard(b)+
  '<div class="snapshotStats">'+tag(b.verified.length+' / '+s.backups.length+' 份已验证')+
  (b.broken.length?tag(b.broken.length+' 份需检查',true):'')+
  (notice?tag(notice[0],true):'')+
  tag(s.units['oa-vault.timer']==='active'?'隔离备份计时器运行中':'隔离计时器待检查',s.units['oa-vault.timer']!=='active')+'</div>','snapshotTop ops76BackupHead');
 const statusOf=v=>v.invalid?(v.verification==='damaged'?'已损坏':'需复核'):v.verification==='verified'?'已验证':'待验证';
 const entries=ops76.list('backups',s.backups,'搜索快照日期、编号或校验状态',
  v=>[v.id,statusOf(v),v.reason,v.when?stamp(v.when):'快照异常',v.when?day(v.when):'',v.sites+' 个网站',v.db+' 个库',size(v.size||0),v.verifiedAt?stamp(v.verifiedAt):''].join(' '),v=>{
  const verified=v.verification==='verified';
  const label=statusOf(v);
  const meta=v.invalid?h(v.reason||'文件或清单不完整')+' · '+h(v.id.slice(-8)):
   v.sites+' 个网站 · '+v.db+' 个库 · '+size(v.size)+(verified?' · 校验于 '+stamp(v.verifiedAt).slice(0,-3):'');
  const verify=v.invalid&&!v.retry?'':button(v.invalid?'重新校验':verified?'预览恢复':'校验并预览','verifybackup',v.id,'primary');
  const exports=v.invalid?'':(v.size<=backupSealLimit()?button('加密导出','sealbackup',v.id):'')+
   (v.size<=12*1024**2?button('导出','download',v.id,'quiet'):'');
  return row('<span class="ops76SnapLine"><span>'+h(v.when?stamp(v.when):'快照异常')+'</span>'+tag(label,!!v.invalid)+'</span>',meta,verify+exports)
 });
 const versions=ops76.list('configVersions',s.history,'搜索变更或日期',v=>[v.why,stamp(v.when),day(v.when),v.v].join(' '),v=>row(h(v.why),stamp(v.when),button('对比配置','rollback',v.v)));
 return summary+block(title('整机数据快照','先校验并预览，确认恢复后才会替换快照内的网站、数据库和任务。')+
  (entries||'<p>首次备份将保存网站、域名路由、数据库和任务。</p>')+
  '<details><summary>备份范围与限制</summary><p>不含 SSH 密钥、证书私钥或智能体授权。受保护的异常记录可能需要人工核对，不在页面自动隐藏。校验会核对 SHA-256、临时解包并检查站点、任务和 SQLite。文件或清单变更后需重新校验。普通导出上限 '+size(12*1024**2)+'，加密导出上限 '+size(backupSealLimit())+'；更大的快照可由冷备或 SSH 取回。校验不启动应用，不代表外部服务可用。隔离备份由独立任务执行，计时器正常不代表每份副本都已成功。</p></details>','snapshotList')+
  block('<details><summary>面板版本记录与配置回滚</summary><p>这是历史配置，不是完整数据快照。对比差异后再回滚。</p>'+
  (versions||'<p>暂无配置变更。</p>')+'</details>')
}
function recoveryReport(r){
 const flags={add:'恢复新增',remove:'将移除',change:'版本或配置变化'};
 let changed=false;
 const rows=list(r.changes).map(group=>{
  const lines=list(flags).filter(k=>r.changes[group][k].length).map(k=>
   '<small'+(k==='remove'?' class="attention"':'')+'>'+flags[k]+' · '+h(r.changes[group][k].join('、'))+'</small>').join('');
  if(lines)changed=true;
  return row(tabs[group][0],lines||'没有变化')
 }).join('');
 return {changed,html:'<div class="verifyInfo">'+tag('临时解包校验通过')+'<p>'+r.sites+' 个网站 · '+r.files+' 个文件 · '+r.db+' 个库 · '+r.jobs+' 个任务</p></div>'+
   title('恢复范围','预览 30 分钟内有效。恢复前会再次校验，并重建所有站点和库的版本。')+rows+
   '<details><summary>SHA-256 校验摘要</summary><code class="pairPrint">'+h(r.sha256)+'</code></details>'}
}
function snapshotReceipt(snap, data){
 const {id,sha256,when,size,sites,db}=snap;
 if(!/^[a-f0-9]{24}$/.test(id)||!/^([a-f0-9]{64})$/.test(sha256)||
    data?.sourceSHA!==sha256||data?.filename!=='OPS-'+id+'.tar.gz.age'||
    !/^\/_download\/[a-f0-9]{64}$/.test(data?.url)||
    ![when,size,sites,db].every(n=>Number.isSafeInteger(n)&&n>=0)||when===0||size===0)
   throw Error('加密收据不匹配，未开始下载');
 return {filename:id+'.json',href:'data:application/json;charset=utf-8,'+
   encodeURIComponent(JSON.stringify({id,sha256,when,size,sites,db},null,2)+'\n')};
}
function sealBackup(k){
 const snap=state.backups.find(v=>v.id===k);
 if(!snap||snap.invalid)return;
 modal(title('加密导出','文件先在服务器上加密，再下载到你的设备。输入 age 公钥，不要上传私钥。')+
  input('接收者公钥','recipient','','required autocomplete="off" autocapitalize="off" spellcheck="false" maxlength="62" placeholder="age1…"')+
  row('快照大小',size(snap.size))+'<small>在线导出上限 '+size(backupSealLimit())+'；浏览器退出后链接失效，临时副本约一小时后清理。不会自动传往外部存储。</small>',
  async x=>{
   const key=x.recipient.trim();
   if(!/^age1[a-z0-9]{58}$/.test(key))throw Error('请填写完整的 age 公钥');
   const data=await api('sealbackup',{name:k,recipient:key,sha256:snap.sha256});
   const receipt=snapshotReceipt(snap,data);
   modal(title('加密备份已就绪','下载加密备份和校验清单。两份文件一起保存，私钥单独保管。')+
    row('原快照 SHA-256',h(data.sourceSHA))+
    '<a class="cloudLaunch" download="'+h(data.filename)+'" href="'+h(data.url)+'">下载加密备份</a>'+
    '<a class="cloudLaunch" download="'+h(receipt.filename)+'" href="'+h(receipt.href)+'">下载校验清单</a>');
   return false
  },'生成加密副本')
}
function opsBackupRecheckScope(k){
 const flow={pending:Promise.resolve()};
 // Restore focus only from this backup dialog, after any underlying repaint.
 dlg.addEventListener('close',()=>{
  const epoch=compatModalEpoch;
  void flow.pending.then(()=>requestAnimationFrame(()=>{
   if(!auth||dlg.open||page!=='backup'||epoch!==compatModalEpoch|| (!compatIdleFocus(null)&&!dlg.contains(document.activeElement)))return;
   const choices=[...view.querySelectorAll('button[data-act="verifybackup"]')].filter(el=>
    el.dataset.value===k&&compatVisibleControl(el));
   if(choices.length===1){choices[0].focus({preventScroll:true});return}
   const title=$('#top h1');
   if(compatVisibleControl(title)){if(!title.hasAttribute('tabindex'))title.tabIndex=-1;title.focus({preventScroll:true})}
  }))
 },{once:true});
 return flow
}
async function verifyBackup(k,flow=null){
 const version=state.v,id=serial,v=state.backups.find(b=>b.id===k);
 if(!v||v.invalid&&!v.retry)return;
 if(page==='backup'&&!flow)flow=opsBackupRecheckScope(k);
 let retryButton=null;
 modal(title('正在校验快照')+'<div class="verifyInfo" data-ops-backup-check role="status" aria-atomic="true">正在核对 SHA-256，并解包检查文件、数据库与任务。线上数据保持不变。</div>');
 const marker=$('[data-ops-backup-check]');
 try{
  const r=await api('verifybackup',{name:k});
  if(!auth||serial!==id||!dlg.open||!marker.isConnected)return;
  if(r.v!==version||r.sha256!==v.sha256||r.id!==k)throw Error('快照或当前版本已变化，请刷新');
  const report=recoveryReport(r);
  modal(title(stamp(v.when)+' 的快照')+report.html+(!report.changed?'<p>未发现版本差异。若需修复磁盘文件，仍可继续恢复。</p>':''),
   async()=>{
    modal(title('确认整体恢复','将恢复到 '+stamp(v.when)+'。当前配置会留存在版本记录中，涉及网站、数据库和任务。')+
     input('输入「恢复」以确认','confirm','','required pattern="恢复" autocomplete="off"'),
     async q=>{
      if(version!==state.v)throw Error('面板数据已改变，请重新校验');
      try{await api('restore',{name:k,sha256:r.sha256,confirm:q.confirm})}
      catch(e){if(auth&&page==='backup')await refresh();throw e}
      return '已恢复，原版本已保留'
     },'确认恢复');
    return false
   },'继续恢复')
 }catch(e){
  if(auth&&serial===id&&dlg.open&&marker.isConnected){
   modal(title('校验未通过',e.message)+row('当前版本保持不变','请核对快照文件或选择其他备份。')+
    (flow?'<button type="button" id="opsBackupRecheck" disabled>重新校验</button><small id="opsBackupRecheckNote" role="status">正在核对快照是否仍可校验。</small>':''));
   retryButton=$('#opsBackupRecheck');
  }
 }finally{
  if(auth&&serial===id&&page==='backup'&&dlg.open){
   const pending=refresh();if(flow)flow.pending=pending;await pending
  }
  if(retryButton?.isConnected&&dlg.open&&auth&&page==='backup'){
   const note=$('#opsBackupRecheckNote');
   const pinned=()=>view.querySelector('.snapshotTop')&&state.backups?.find(b=>b.id===k&&b.sha256===v.sha256&&(!b.invalid||b.retry));
   if(!pinned()){
    note.textContent='原恢复点已变更或列表未核实，请关闭后重新选择。';return
   }
   note.textContent='只重新校验本次选择的快照，不执行恢复。';
   retryButton.disabled=false;
   retryButton.onclick=()=>{
    if(!dlg.open||page!=='backup'||!auth||!pinned())return;
    retryButton.disabled=true;void verifyBackup(k,flow)
   };
   if(compatIdleFocus(null)||document.activeElement===dlg||document.activeElement===$('#panel'))
    retryButton.focus({preventScroll:true})
  }
 }
}
let incidentFilter='open',incidentSource='',lastNotice=0,observerNotice='',pollingHealth=false;
const incidentPhase=x=>x.confirmed?'done':x.recovered?'recovered':'open';
const incidentSources={dbfile:'数据库',unit:'本机服务',public:'公网路径',disk:'主机存储',quota:'网站容量',job:'定时任务',cert:'证书',worker:'独立任务',backup:'备份',other:'其他'};
const incidentSourceOf=x=>{const k=x.key.split(':')[0];return k==='schedule'?'backup':Object.hasOwn(incidentSources,k)?k:'other'};
const incidentGroup=x=>incidentSources[incidentSourceOf(x)];
const issueName=x=>unitLabels[x.title]||x.title;
const incidentStamp=x=>stamp(x.recovered||x.last);
// Browser-tab read marker for the notification badge only. It is not a health acknowledgement.
const ops101BadgeKey='ops:incident-badge-read:v1';
let ops101ReadBadge='';
try{ops101ReadBadge=sessionStorage.getItem(ops101BadgeKey)||''}catch{}
function ops101InboxSignature(d){
 if(!d||!Number.isSafeInteger(d.seq))return '';
 let {count,unread,latest}=d;
 if(Array.isArray(d.items)){
  const pending=d.items.filter(x=>!x.confirmed);
  count=pending.length;unread=pending.filter(x=>!x.seen||x.recovered).length;
  latest=pending.find(x=>x.seq===d.seq)
 }
 if(!Number.isSafeInteger(count)||!Number.isSafeInteger(unread)||unread<1)return '';
 return JSON.stringify([d.seq,count,unread,latest?.id||'',!!latest?.recovered,!!latest?.removed])
}
function ops101VisibleBadge(d){
 if(!d.unread||!ops101ReadBadge)return d.unread;
 const signature=ops101InboxSignature(d);
 if(!signature)return d.unread;
 if(signature===ops101ReadBadge)return 0;
 try{
  const [seq,count,unread,id,recovered,removed]=JSON.parse(signature);
  const [lastSeq,lastCount,lastUnread,lastId,lastRecovered,lastRemoved]=JSON.parse(ops101ReadBadge);
  if(seq===lastSeq&&count<=lastCount&&unread<=lastUnread&&(!id||(id===lastId&&recovered===lastRecovered&&removed===lastRemoved)))return 0
 }catch{return d.unread}
 // The brief gives aggregates, not per-record unread state. Signal new activity
 // without displaying the total of older records again in this tab.
 return '•'
}
function ops101ObserverBlind(d){
 return ['late','error','clock'].includes(d.observer?.state)
}
function ops101ClearBadge(){
 const d=state.monitor;
 const signature=ops101InboxSignature(d);
 if(!signature)return toast('没有可清除的故障提醒角标');
 ops101ReadBadge=signature;
 try{sessionStorage.setItem(ops101BadgeKey,signature)}catch{}
 if($('nav [data-value="incidents"]')?.dataset.unread!=='?')ops101PaintBadge({unread:0},ops101ObserverBlind(d));
 toast('角标已清除，故障状态和待确认记录不变')
}
const ops101BadgeControl=()=>'<div class="controls">'+button('清除提醒角标','faultbadge','','quiet')+'</div>'+
 '<small>仅清除此标签页的角标，不确认恢复或归档，不改变服务器状态。</small>';
function ops101PaintBadge(d,blind){
 const unread=ops101VisibleBadge(d),badge=unread||(blind?'!':'');
 const menu=$('nav [data-value="incidents"]');
 if(menu)menu.dataset.unread=badge;
 
 $('#dock [data-act="menu"]')?.classList.toggle('unread',!!badge)
}
async function checkInbox(){
 if(pollingHealth||!auth||session.first||document.hidden||dlg.open||Date.now()-lastActivity>90000)return;
 pollingHealth=true;
 const authAt=session.csrf;
 try{
  const d=await api('alerthead');
  if(authAt!==session.csrf||!auth)return;
  const observed=d.observer?.state||'waiting';
  const blind=ops101ObserverBlind(d);
  ops101PaintBadge(d,blind);
  if(observed!==observerNotice){
   observerNotice=observed;
   if(blind&&!dlg.open&&page!=='incidents')toast('本机监测数据待核实，请查看故障中心');
  }
  const x=d.latest;
  if(d.seq!==lastNotice){
   lastNotice=d.seq;
   if(x&&ops101VisibleBadge(d)&&!dlg.open&&page!=='incidents'&&(x.recovered||!x.seen)){
    toast((x.removed?'结束监测':x.recovered?'检测恢复':'故障提醒')+' · '+issueName(x)+'，请查看故障中心')
   }
  }
  if(page==='incidents'&&state.monitor&&!dlg.open&&!view.matches(':focus-within')&&
    (d.seq!==state.monitor.seq||d.checked!==state.monitor.checked||observed!==(state.monitor.observer?.state||'waiting')))await refresh()
 }catch{
  if(auth&&authAt===session.csrf)$('nav [data-value="incidents"]').dataset.unread='?'
 }finally{pollingHealth=false}
}
function pathReport(b){
 const p=b.public,units=list(b.units),ok=units.filter(k=>b.units[k]==='active').length;
 const obs=b.observer;
 const stateName=obs?.state??(!b.checked||b.now-b.checked>150?'late':'fresh');
 const old=stateName!=='fresh',stale=!Number.isFinite(p?.time)||p.time>b.now||b.now-p.time>900;
 const tagText=({error:'记录不可读',late:'采样中断',clock:'时钟异常',waiting:'等待首次采样'})[stateName]??(!units.length?'暂无服务状态':ok===units.length?'运行中':'需检查');
 const localStatus=stateName==='error'?'未显示旧状态':units.length?(old?'上次 ':'')+ok+' / '+units.length:'等待首次采样';
 const external=p?(p.verified?'已验证登录页':(p.http?'HTTP '+p.http:'连接未完成')):'暂无外部样本';
 return '<section class="pathReport">'+block(panelTitle('本机服务',tag(tagText,old||!units.length||ok!==units.length))+
   '<strong>'+localStatus+'</strong><small>'+stamp(obs?.time??b.checked)+' · 面板每分钟检查</small>')+
  block(panelTitle('外部访问',tag(stale?'待复测':p.verified?'已核验':'未通过',stale||!p.verified))+
   '<strong>'+h(external)+'</strong><small>Dot · Sites 单次探测 · '+stamp(p?.time)+'</small>')+'</section>'
}
function incidentRecoverySummary(s){
 if(!s)return '';
 const elapsed=s.medianSeconds;
 const duration=Number.isInteger(elapsed)?(elapsed<60?elapsed+' 秒':elapsed<3600?Math.floor(elapsed/60)+' 分钟':
  elapsed<86400?Math.floor(elapsed/3600)+' 小时 '+Math.floor(elapsed%3600/60)+' 分钟':
   Math.floor(elapsed/86400)+' 天 '+Math.floor(elapsed%86400/3600)+' 小时'):'暂无有效样本';
 return block(panelTitle('近 7 天 · 保留记录',tag(s.recovered+' 次验证恢复'))+
  '<div class="recoveryRollup"><span><b>'+h(s.opened)+'</b> 新增异常</span><span><b>'+h(duration)+'</b> 恢复耗时中位数</span>'+
  (s.removed?'<span>'+h(s.removed)+' 条移出监测，不计恢复</span>':'')+'</div>'+
  '<small>耗时从首次检出到首次验证恢复，不是实际停机时间或可用率。</small>','faultSheet');
}
function incidentPage(b){
 const items=b.items||[],labels={open:'未恢复',recovered:'待确认',done:'已归档'};
 const bySource=incidentSource?items.filter(x=>incidentSourceOf(x)===incidentSource):items;
 const counts={open:0,recovered:0,done:0};
 for(const x of bySource)counts[incidentPhase(x)]++;
 const source='<label class="faultSource">来源 <select id="faultSource">'+option('','全部来源',incidentSource)+
  list(incidentSources).map(k=>option(k,incidentSources[k],incidentSource)).join('')+'</select></label>';
 const tabs='<div class="faultTabs" aria-label="故障状态">'+list(labels).map(k=>'<button data-act="faulttab" data-value="'+k+'" aria-pressed="'+(k===incidentFilter)+'">'+labels[k]+' '+counts[k]+'</button>').join('')+'</div>';
 const rows=ops76.list('incidents',bySource.filter(x=>incidentPhase(x)===incidentFilter).sort((a,b)=>(b.recovered||b.opened)-(a.recovered||a.opened)),
  '搜索本组故障或记录',x=>[issueName(x),incidentGroup(x),x.key,x.proof,x.evidence,stamp(x.recovered||x.last)].join(' '),x=>{
  const badge=x.confirmed?'已归档':x.removed?'结束监测':x.recovered?'待确认':x.seen?'已知悉':'未读';
  const prominence=x.key.startsWith('quota:')&&!x.recovered?(x.severity==='critical'?'容量紧急 · ':'容量预警 · '):'';
  const note=x.key==='public:sites'&&b.now-x.last>900&&!x.recovered?'上次探测 · ':'';
  return '<button class="faultItem" data-act="fault" data-value="'+h(x.id)+'"><span><small>'+h(incidentGroup(x))+' · '+incidentStamp(x)+'</small>'+
   '<b>'+h(issueName(x))+'</b><small>'+h(note+(x.proof||x.evidence))+'</small></span>'+tag(prominence+badge,!x.recovered&&!x.seen)+'</button>'
 },{scope:JSON.stringify([incidentSource,incidentFilter])});
 return pathReport(b)+incidentRecoverySummary(b.recoverySummary)+block(source+ops101BadgeControl()+tabs+(rows||'<p class="faultEmpty">'+(!b.checked?'尚未取得监测数据。':incidentSource?'这个来源在当前状态下没有记录。':'这一组暂无记录。')+'</p>')+
  '<small>仅站内提醒。外部探测与本机分开记录，没有新证据不会自动恢复。</small>','faultSheet')
}
function openIncident(id){
 const b=state.monitor,x=b.items.find(x=>x.id===id);
 const notify=x.recovered?!x.confirmed:!x.seen,phase=x.recovered?'confirmed':'seen';
 const kind=x.removed?'确认结束监测':x.recovered?'确认故障已恢复':'我已知悉';
 const notes=['首次记录 '+stamp(x.opened),'最近异常 '+stamp(x.last),x.seen&&'知悉 '+stamp(x.seen),x.recovered&&'状态变化 '+stamp(x.recovered),x.confirmed&&'归档 '+stamp(x.confirmed)].filter(Boolean);
 const service=/^(unit|worker):/.test(x.key);
 modal(title(issueName(x),incidentGroup(x)+' · '+(x.confirmed?'已归档':x.removed?'已移出监测':x.recovered?'检测到恢复，等待单独确认':'尚未取得恢复证据'))+
  row('证据',h(x.evidence))+(x.first!==x.evidence?row('首次异常',h(x.first)):'')+(x.proof?row('最新结果',h(x.proof)):'')+
  row('影响',h(x.impact))+row('处理建议',h(x.advice))+(x.site&&state.sites?.[x.site]?row('网站容量','查看文件与数据库各自占用',button('打开网站','siteops',x.site)):'')+
  '<p>'+notes.join('<br>')+'</p><div class="controls">'+button('相关记录','faultlog',id)+
  (service?button('服务日志','unitlog',x.title):button('前往'+tabs[x.target][0],'nav',x.target))+'</div>',
  notify?async()=>{await api('alertack',{id,phase});if(x.recovered)incidentFilter='done';return x.recovered?'已归档':'已知悉，仍会跟踪恢复'}:null,kind)
}
const logLines=rows=>rows.map(r=>row(h(r.text),stamp(r.time))).join('');
async function relatedLog(k,unit=false){
 const b=state.monitor;
 if(unit){
  const local=(b.log||[]).filter(x=>x.subject==='unit:'+k||x.subject==='worker:'+k);
  const journal=k==='ops-check'?[]:await api('unitlog',{name:k});
  return modal(title(unitLabels[k]||k,'OPS 状态记录 · '+k)+(logLines(local)||'<p>尚未采集到状态变化。</p>')+
   (k==='ops-check'?'':title('系统日志摘要')+(logLines(journal)||'<p>当前账号无可读条目。保留系统日志权限，可经独立 SSH 核实。</p>')))
 }
 const x=b.items.find(x=>x.id===k),audit=await api('logs');
 const related=audit.filter(r=>r.target===k||(x.key.startsWith('dbfile:')&&r.target===x.key.slice(7))||(x.key.startsWith('job:')&&r.action==='job'&&r.target===x.key.slice(4))||
   (x.target==='backup'&&['backup','快照校验'].includes(r.action))||(x.target==='certs'&&r.action==='cert'));
 modal(title('相关记录',issueName(x))+
   logLines((b.log||[]).filter(y=>y.subject===x.key).slice(0,24))+
   related.slice(0,12).map(r=>row(h(r.action+' · '+r.status),stamp(r.time))).join('')+
   button('全部操作日志','nav','logs'))
}
const fleetUI=(()=>{
let sampled=0;
const labels={ok:'回执有效',stale:'采集中断',denied:'授权被拒',tls:'证书校验失败',unreachable:'连接失败',scope:'超出只读范围',failed:'核验失败',invalid:'报告无效',waiting:'等待采集'};
function read(order,e){
 const r=order.reports?.[e.host],key=e.pin?r?.state:'';
 const sample=key==='ok'?r.sample:null;
 return {sample,at:r?.at,badge:tag(e.pin?labels[key]||'待核实':'未验证',!!e.pin&&!sample)}
}
function card(book){
 if(!book)return block(panelTitle('OPS 实例')+'<p>暂时无法读取实例清单，请刷新核对。</p>','fleetCard');
 const entries=book.entries||[];
 const local=row('当前面板',h(book.host)+' · '+h(book.version),tag('已连接'));
 const peers=entries.map(e=>'<button type="button" class="fleetRow" data-act="fleet-detail" data-value="'+h(e.host)+'"><span>'+h(e.label)+'</span>'+read(book,e).badge+'<span aria-hidden="true">›</span></button>').join('');
 const count=entries.filter(e=>read(book,e).sample).length;
 return block(panelTitle('OPS 实例',button('登记实例','fleet-add'))+local+peers+
  (entries.length?'<small>远端回执 '+count+' / '+entries.length+' · '+tick(book.checked)+' 核对 · 有效期 2 分钟</small>':'<small>只登记地址，不会自动访问远端。</small>'),'fleetCard')
}
function detail(book,e){
 dlg.addEventListener('close',()=>{$$('.fleetRow').find(b=>b.dataset.value===e.host)?.focus({preventScroll:true})},{once:true});
 const {sample,at,badge}=read(book,e);
 const metrics=sample?'<div class="fleetStats">'+['CPU','内存','磁盘'].map((x,i)=>'<span>'+x+' <strong>'+Math.round([sample.CPU,sample.Memory,sample.Disk][i])+'%</strong></span>').join('')+'</div>':'';
 const identity=e.pin?'<details><summary>指纹与回执</summary><small class="fleetHash">'+h(e.pin)+'</small>'+
  (sample?'<p>远端回执 · '+stamp(sample.Ack)+'</p><small class="fleetHash">'+h(sample.Receipt)+'</small>':'<p>当前没有有效指标回执。</p>')+'</details>':'';
 modal('<div class="fleetDetail">'+title(e.label,e.host)+badge+(at?' <small>'+stamp(at)+' 核对</small>':'')+metrics+identity+
  '<div class="fleetLinks">'+(/^[a-z0-9.-]+$/.test(e.host)?'<a class="fleetOpen" href="https://'+h(e.host)+'/" target="_blank" rel="noopener noreferrer">打开面板 ↗</a>':'')+
  button(e.pin?'解除汇总':'连接只读',e.pin?'fleet-unbind':'fleet-bind',e.host)+button('移除','fleet-remove',e.host,'quiet')+'</div></div>')
}
function fleetAction(op,k,book=state.fleet){
 if(!book)return;
 const revision=book.revision;
 if(op==='fleet-add'){
  modal(title('登记 OPS 实例','填写另一台服务器的 OPS 地址。登记不等于连接。')+
    '<label>名称<input name="label" maxlength="40" required autocomplete="off" placeholder="例如：新加坡节点"></label>'+
    '<label>HTTPS 域名<input name="host" maxlength="253" required inputmode="url" autocapitalize="none" spellcheck="false" placeholder="例如：ops-sg.example.com"></label>',
   async d=>{await api(op,{...d,host:d.host.trim().replace(/^https:\/\//i,'').replace(/\/$/,''),revision});return '已登记实例'},'登记');
  return
 }
 const e=book.entries.find(x=>x.host===k);
 if(!e)return;
 if(op==='fleet-bind'){
  return modal(title('连接只读 · '+e.label,'目标：'+e.host+'。本面板只接收本机独立采集器的签名报告。')+
   '<ol class="fleetSteps"><li>在远端「智能体接入」新建专用身份，生成配对码。</li><li>由本机采集器发起申请。在远端核对完整指纹，只批准读取指标。</li><li>在此绑定同一指纹。收到首份有效报告后才显示指标。</li></ol>'+
   input('采集器指纹','pin','','required autocomplete="off" spellcheck="false" autocapitalize="none" pattern="[a-fA-F0-9]{64}" maxlength="64" placeholder="64 位 SHA-256，非配对码"'),
   async v=>{await api(op,{host:k,revision,pin:v.pin.toLowerCase()});return '已绑定指纹，等待下一份签名报告'},'绑定指纹')
 }
 if(op==='fleet-detail')return detail(book,e);
 if(op==='fleet-unbind')return modal(title('解除汇总 · '+e.label,'本地将停止读取报告。彻底撤权还需在远端「智能体接入」撤销对应身份，并停用采集器。'),
  async()=>{await api(op,{host:k,revision});return '本地汇总已解除'},'解除汇总');
 if(op==='fleet-remove')modal(title('移除 '+e.label,'只移除此条登记和本地指纹，不会删除服务器或撤销远端授权。'),
  async()=>{await api(op,{host:e.host,revision});return '已从清单移除'},'移除')
}
async function refreshReports(){
  const id=serial;
  sampled=Date.now();sampling=true;
  try{
   const book=await api('fleet-list').catch(()=>null);
   const panel=$('.fleetCard');
   if(id===serial&&auth&&panel&&page==='system'&&!dlg.open&&!document.hidden){
    const active=panel.contains(document.activeElement)?document.activeElement:null;
    state.fleet=book;panel.outerHTML=card(book);
    if(active)$$('.fleetCard button').find(x=>x.dataset.act===active.dataset.act&&x.dataset.value===active.dataset.value)?.focus({preventScroll:true})
   }
  }finally{sampling=false}
}
return {card,act:fleetAction,mark:()=>{sampled=Date.now()},refresh:refreshReports,
 due:()=>!rescue&&state.fleet?.entries?.some(e=>e.pin)&&Date.now()-sampled>=30000}
})();
function systemPage(s){
 const b=s.monitor,m=s.metrics,labels={active:'运行中',inactive:'已停止',failed:'异常',activating:'启动中'};
 const services=ops76.list('services',list(s.units),'搜索服务名或状态',k=>[k,unitLabels[k],labels[s.units[k]],s.units[k]].join(' '),k=>row(h(unitLabels[k]||k),h(k),tag(labels[s.units[k]]||'待核实',s.units[k]!=='active')+button('日志','unitlog',k)),{small:false});
 const workers=ops76.list('workers',list(b?.workers||{}),'搜索任务或结果',k=>[k,unitLabels[k],b.workers[k].result].join(' '),k=>{const w=b.workers[k];return row(h(unitLabels[k]||k),h(w.ran||'尚未记录退出时间'),tag(w.result||'待核实',w.result!=='success')+button('日志','unitlog',k))},{small:false});
 const ports=ops76.list('ports',s.ports,'搜索端口、协议或地址',x=>x.join(' '),([port,protocol,scope])=>'<li><b>'+h(port)+'</b><span>'+h(ops83Protocol(protocol))+'</span><small>'+h(scope)+'</small></li>',{small:false,wrap:html=>'<ul class="portRows">'+html+'</ul>'});
 const access=s.lab?.service;
 const managed=access?block(panelTitle('隔离验收服务',tag(access.active?'运行中':'已停止',!access.active))+
  row('OPS Check','仅控制本次验收进程，不绑定端口',button(access.active?'停止':'启动','svc',access.active?'stop':'start')+
   (access.active?button('重启','svc','restart'):'')+(access.undo?button('恢复上次状态','svc','undo'):'')+button('日志','unitlog','ops-check'))):'';
 return block(panelTitle('资源状态','<span class="controls">'+hostSampleLabel(m)+button('故障中心','nav','incidents')+'</span>')+
  '<div id="gauges"'+(hostSampleCurrent(m,null)?'':' data-stale="true"')+'>'+hostUsage(m)+'</div><small id="upTime">已运行 '+uptime(m.uptime)+'</small>','resources systemResources')+managed+(rescue?'':fleetUI.card(s.fleet))+
  '<section class="lowerDash sysColumns">'+block(panelTitle('本机服务',tag('只读'))+services)+
  '<div>'+block(panelTitle('进程用量',button('查看排行','processusage'))+'<small>按需读取本机 CPU 与内存，不发送命令。</small>')+
   block(panelTitle('监听端口')+'<small>本机 TCP / UDP 绑定，不表示公网可访问。</small>'+
    (ports?ports:'<p>'+(s.ports?'未观察到监听端口。':'本次未取得端口数据。')+'</p>'))+
   block(title('独立任务','上次退出结果，与计时器分开记录。')+(workers||'<p>等待采样。</p>'))+'</div></section>'
}
function processUsageView(data){
  const entry=x=>row(h(x.name)+' · '+h(x.pid),'常驻内存 '+size(x.rss),tag(x.cpu===null?'CPU 暂无值':'CPU '+h(x.cpu)+'%'));
  const points=a=>a.length?a.map(entry).join(''):'<p>本次没有可用数据。</p>';
  const note='读取 '+data.count+' 个进程 · '+stamp(data.time)+(data.skipped?' · '+data.skipped+' 个未读到':'')+
   (data.limited?' · 达到采样上限':'');
  return title('进程用量','CPU 按整机算；内存为常驻内存 RSS，含共享页。仅显示进程名和 PID。')+
   '<small>'+h(note)+'</small>'+block(panelTitle('CPU 前 12',button('重新采样','processusage'))+points(data.cpu))+
   '<details><summary>按内存排序 · 前 12</summary>'+points(data.memory)+'</details>';
}
async function showProcessUsage(){
 modal(title('进程用量','正在采样本机进程。')+'<progress class="verifyProgress" aria-label="正在采样"></progress>');
 const marker=$('.verifyProgress'),id=serial;
 const current=()=>auth&&dlg.open&&marker.isConnected&&serial===id&&page==='system';
 try{
  const data=await api('processusage');
  if(!current())return;
  modal(processUsageView(data));
 }catch(e){
  if(current())modal(title('本次未取得进程采样',e.message)+button('重试','processusage'));
 }
}
async function previewService(action){
 const name='ops-check',p=await api('svcplan',{name,action});
 const label={start:'启动',stop:'停止',restart:'重启'}[p.action];
 modal(title(label+' OPS Check','仅限隔离验收进程 · 核对结果 45 秒内有效')+
  row('影响',p.action==='stop'?'验收进程将停止，故障中心会记录告警。':p.action==='restart'?'验收进程会短暂中断，并获得新的进程号。':'启动本次隔离验收进程。')+
  row('恢复方式','启动失败将尝试恢复原状态。启停后可在本页恢复上次状态。')+
  '<small>不更改生产服务、网站、端口或安全策略。</small>',
  async()=>{await api('svcapply',{name,ticket:p.ticket,confirm:true});return '已'+label+'，可查看状态记录'},'确认'+label)
}
// Runtime center only: installer status, catalog availability and a version record are different facts.
function opsRuntimeDirectory(s,install,loading=false){
 const e=s?.engines,entries=s?.nodeVersions,keys=Object.keys(ops101RuntimePackages);
 const record=e&&typeof e==='object'&&!Array.isArray(e)?e:{};
 const node=ops89Version(record.node)?record.node:'';
 const read=!!e&&typeof e==='object'&&!Array.isArray(e)&&
  (!Object.hasOwn(record,'node')||!!node)&&Array.isArray(entries)&&entries.length<=32&&
  entries.every(x=>ops89Version(x?.version))&&new Set(entries.map(x=>x.version)).size===entries.length&&
  (!!node||!entries.length);
 const catalog=new Set(read?entries.map(x=>x.version):[]);
 const installRows=new Map(ops101RuntimeRows(install).map(x=>[x.version,x.state]));
 const versions=[...new Set([...catalog,...keys.map(k=>ops101RuntimePackages[k]),...(node?[node]:[])])]
  .sort((a,b)=>a.localeCompare(b,undefined,{numeric:true}));
 const mark=(name,note,badge,mute=true)=>row(h(name),h(note),tag(badge,mute));
 const nodeRow=v=>{
  const status=installRows.get(v),canCreate=catalog.has(v);
  if(canCreate&&status&&!['ready','unavailable'].includes(status))
   return mark('Node.js '+v,'安装记录与建站目录不一致，请刷新核对。','状态待核验');
  if(canCreate)
   return mark('Node.js '+v,'已进入运行目录，发布时仍需检查应用入口。','建站表单可选',false);
  if(status==='ready')
   return mark('Node.js '+v,read?'安装已完成，建站目录尚未收录此版本。':'安装已完成，当前无法核对建站目录。',
    read?'已安装 · 暂不可选':'已安装 · 待核验');
  if(status==='not_installed')
   return mark('Node.js '+v,'安装服务报告尚未安装此版本。','未安装');
  if(['queued','installing','failed'].includes(status))
   return mark('Node.js '+v,'安装未完成，暂不作为建站选项。',ops101RuntimeStates[status]);
  return mark('Node.js '+v,v===node?'本机有版本记录，尚无可核验的建站可用状态。':'未取得可信的安装或建站状态，不能据此判定未安装。','未核验')
 };
 const other=(key,label)=>mark(label,ops89Version(record[key])?
  '本机版本记录：'+record[key]+'。仅有版本记录，未核验实际运行。':'暂无本机版本记录，不能据此判定未安装。','未核验');
 return '<section aria-label="运行环境" data-ops-runtime-directory="'+(loading?'checking':'checked')+'">'+block(title('运行环境',loading?'正在核对安装记录…':'安装完成和建站可选是两回事；发布时仍会做运行检查。')+
  mark('静态网站','无需安装应用运行组件。','内置可用',false)+
  versions.map(nodeRow).join('')+other('php','PHP')+other('python','Python · WSGI'))+'</section>'
}

async function render(){
 const s=state;
 switch(page){
 case 'home':return dashboard(s);
 case 'incidents':return incidentPage(s.monitor);
 case 'system':{
  const sys=systemPage(s),ticket=serial,local=rescue;
  return {html:(sys.html??sys)+opsRuntimeDirectory(s,null,!local),ready:()=>{
   sys.ready?.();
   const host=view.querySelector('[data-ops-runtime-directory]');
   if(local||!host)return;
   const ctrl=new AbortController(),cancel=setTimeout(()=>ctrl.abort(),2600);
   api('runtimeinstall-status',{},fetch,ctrl.signal).catch(()=>null).then(installer=>{
    if(auth&&page==='system'&&serial===ticket&&host.isConnected)
     host.outerHTML=opsRuntimeDirectory(s,installer);
   }).finally(()=>clearTimeout(cancel))
  }}
 }
 case 'diag':return diagnostics(s);
 case 'sites':return list(s.sites).length?sitePage():noSite();
 case 'apps':return (selected?appRows():noSite())+block(title('运行环境','动态应用发布前检测入口，切换失败保留原版本。')+list(s.engines).map(n=>row(engines[n],instructions[n],tag(s.engines[n]))).join(''))+
   block(title('反向代理','接入已有 HTTP 应用，请通过 SSH 登记回环服务。登记后可在网站设置中选择。')+
   (list(s.upstreams).map(n=>row(h(n),'127.0.0.1:'+s.upstreams[n])).join('')||'<p>尚未登记本机服务</p>'));
 case 'files':return files();
 case 'certs':return certificatePage(s);
 case 'db':return dbUI.page(s);
 case 'jobs':return jobList(s);
 case 'backup':return backupPage(s);
 case 'logs':{
  const logs=auditBrowser(await ops76InitialAudit());
  const access=sites=>'<details><summary>站点访问日志 · '+sites.length+'</summary>'+ops76.list('logSites',sites,'搜索站点或域名',k=>[k,...s.sites[k].domains].join(' '),k=>row(h(s.sites[k].domains[0]),h(k),button('访问日志','access',k)),{small:false})+'</details>';
  return {html:(selected?block(access(list(s.sites)),'logSites'):'')+block(panelTitle('管理操作')+logs.html),
   ready:()=>logs.wire($('#view .logBrowser'))}
 }
 case 'security':
  session=await api('session');
  return block(row('面板版本号',h(session.version||'版本未记录'),session.version?button('复制版本号','copyversion',session.version):''))+
   block(title('会话与访问')+row('open',rescue?'密码与 SSH 登录码双重验证':'账号密码 · 登录限速',button('修改密码','password'))+row(rescue?'SSH 隧道':'HTTPS 直连',session.count+' 个会话 · 闲置 30 分钟退出',button('撤销其他会话','revoke'))+row('本次登录最晚截止',stamp(session.until),tag('救援入口失败 '+session.failures+' 次',session.failures>0)))+
   block(row('主机与服务','查看状态、监听端口与运行记录。',button('系统管理','nav','system')))
 }
}

function b64(data){
 let result='';
 for(let i=0;i<data.length;i+=24576)result+=btoa(String.fromCharCode(...data.subarray(i,i+24576)));
 return result
}
const uploadMax=10*1024**2,zipUploadMax=64*1024**2,firstZipUploadMax=128_000_000,siteFileUploadMax=256_000_000;
// Only successful JSON from the server completes a transfer. Bytes sent are not a publish receipt.
function transmit(url,opts){
 return new Promise((resolve,reject)=>{
  const xhr=new XMLHttpRequest(),meter=document.createElement('div');
  meter.className='transmit';
  meter.innerHTML='<div><span class="opsUploadStatus" role="status" aria-atomic="true">正在发送…</span></div><button type="button">停止发送</button>';
  $('.actions').prepend(meter);
  const text=meter.querySelector('.opsUploadStatus'),stop=meter.querySelector('button');
  const finish=()=>{stop.hidden=true;text.textContent='发送完成，等待服务器确认…'};
  xhr.open('POST',url);xhr.timeout=150000;
  for(const [key,value] of Object.entries(opts.headers))xhr.setRequestHeader(key,value);
  stop.onclick=()=>{stop.disabled=true;xhr.abort()};
  xhr.upload.onprogress=e=>{
   if(!e.lengthComputable||stop.hidden)return;
   if(e.loaded>=e.total)return finish();
   const label='正在发送 · '+Math.floor(100*e.loaded/e.total)+'%';
   if(text.textContent!==label)text.textContent=label
  };
  xhr.upload.onload=finish;
  xhr.onerror=xhr.ontimeout=()=>reject(Error('network'));
  xhr.onabort=()=>reject(new DOMException('aborted','AbortError'));
  xhr.onload=()=>resolve({ok:xhr.status>=200&&xhr.status<300,status:xhr.status,json:()=>JSON.parse(xhr.responseText)});
  xhr.onloadend=()=>meter.remove();
  try{xhr.send(opts.body)}catch(e){meter.remove();reject(e)}
 })
}
async function sendAsset(op,data){
 if(!data.content&&!data.items)return api(op,data);
 const panel=$('#panel'),owner=modalAction,version=state.v;
 if(panel.dataset.retry){
  const latest=await api('overview',{section:'files'});
  if(!auth||modalAction!==owner||version!==latest.v||state.v!==version)
   throw Error('服务器版本已变化，未重复发送。请取消并刷新，核对操作日志。')
 }
 try{return await api(op,data,transmit)}
 catch(e){
  if(owner===modalAction&&e.uncertain)panel.dataset.retry='true';
  throw e
 }
}
async function fromFile(f,allowEmpty=false){
 if(!f?.name||!f.size&&!allowEmpty||f.size>uploadMax)throw Error('请选择 1 B 至 '+size(uploadMax)+' 的文件');
 try{return b64(new Uint8Array(await f.arrayBuffer()))}
 catch{throw Error('读取失败，请重新选择：'+f.name)}
}
function assetField(label,zip){
 return '<div class="assetField">'+h(label)+'<input type="file" name="file" hidden '+(zip?'accept=".zip"':'')+'>'+
  '<div class="assetBody"><button type="button" class="assetPick"></button><button type="button" class="iconbtn assetClear" aria-label="移除已选文件" hidden>'+glyph('close')+'</button></div></div>'
}
function wireAsset(zip,zipMax=zipUploadMax){
 const field=$('.assetField'),input=field.querySelector('input'),pick=field.querySelector('.assetPick'),clear=field.querySelector('.assetClear');
 function message(text){
  const note=$('#problem');
  note.textContent=text;
  pick.toggleAttribute('data-file-invalid',!!text);
  if(text){pick.setAttribute('aria-invalid','true');pick.setAttribute('aria-describedby','problem')}
  else{pick.removeAttribute('aria-invalid');pick.removeAttribute('aria-describedby')}
 }
 const update=()=>{
  let file=input.files[0];
  const max=zip?zipMax:uploadMax;
  const error=file&&(!file.size||file.size>max?'文件大小须为 1 B 至 '+size(max):zip&&!/\.zip$/i.test(file.name)?'请选择 ZIP 压缩包':'');
  if(error){input.value='';file=null}
  if($('#deployAck'))$('#deployAck input').checked=false;
  input.setCustomValidity(error||'');
  message(error||'');
  clear.hidden=!file&&!error;
  clear.setAttribute('aria-label',file?'移除已选文件':'清除文件提示');
  pick.innerHTML=glyph(file?zip?'archive':'file':'upload')+'<span><b>'+h(file?file.name:zip?'选择 ZIP 发布包':'选择 SQLite 文件')+'</b><small>'+
   (file?size(file.size)+' · 点击更换':'可拖入 · 上限 '+size(max))+'</small></span>';
 };
 pick.onclick=()=>input.click();clear.onclick=()=>{input.value='';update();pick.focus()};
 input.onchange=update;
 input.oninvalid=e=>{
  e.preventDefault();message(input.validity.customError?input.validationMessage:(zip?'请先选择 ZIP 发布包':'请先选择文件'));
  pick.focus({preventScroll:true});pick.scrollIntoView({block:'nearest'})
 };
 field.ondrop=e=>{
  const files=e.dataTransfer.files;
  if(!files.length)return;
  if(files.length!==1){message('只能选择一个文件');return}
  input.files=files;update()
 };
 update();return update
}
const bytes=raw=>Uint8Array.from(atob(raw),c=>c.charCodeAt(0));
function download(f){
 const u=URL.createObjectURL(new Blob([bytes(f.content)],{type:'application/octet-stream'}));
 const a=document.createElement('a');a.href=u;a.download=f.name;a.click();setTimeout(()=>URL.revokeObjectURL(u),15000)
}
const sourceOf=site=>site?.upstream?'proxy':kindOf(site);
const entries={static:'index.html',php:'index.php',node:'server.js',python:'app.py'};
const ops89Types={static:'静态网站',php:'PHP',node:'Node.js',python:'Python · WSGI',proxy:'反向代理'};
function ops89Options(src){
 if(src==='proxy')return list(state.upstreams).map(value=>({value,label:value}));
 if(src==='node'){
  if(!state.engines?.node)return [];
  const available=Array.isArray(state.nodeVersions)?state.nodeVersions:[];
  return [...new Map(available.filter(r=>ops89Version(r?.version)).map(r=>[r.version,{value:r.version,label:r.version+(r.default?' · 默认':'') ,preferred:r.default===true}])).values()]
   .sort((a,b)=>a.value.localeCompare(b.value,undefined,{numeric:true}));
 }
 const value=state.engines?.[src];
 return ops89Version(value)?[{value,label:value+' · 本机目录有记录'}]:[];
}
function ops89Selection(src,value,site){
 const same=!!site&&src===sourceOf(site);
 return {typeChanged:!!site&&(!same||src==='proxy'&&value!==site.upstream),
  switchedNode:same&&src==='node'&&value!==ops80NodeVersion(site)}
}
function ops89RuntimeError(src,value,site,mode){
 if(!Object.hasOwn(ops89Types,src))return '请选择应用类型。';
 if(src==='static')return '';
 if(!(mode==='deploy'||src==='proxy')&&site&&src===sourceOf(site)&&
  (src!=='node'||value===ops80NodeVersion(site)))return '';
 if(ops89Options(src).some(o=>o.value===value))return '';
 return src==='proxy'?'请选择已登记的本机服务。':'请选择服务器已就绪的运行版本。';
}
// The owner installer is separate from this site's selected runtime and save action.
const ops101RuntimePackages=Object.freeze({'node-22.24.0':'22.24.0','node-26.15.0':'26.15.0'});
const ops101RuntimeStates=Object.freeze({not_installed:'未安装',queued:'已排队',installing:'正在安装',ready:'已安装',failed:'安装失败',unavailable:'暂不可用'});
let ops101InstallPending=false;
function ops101RuntimeActionable(state){return state==='not_installed'||state==='failed'}
function ops101RuntimeRows(raw){
 if(raw?.enabled!==true||!Array.isArray(raw.runtimes))return [];
 const rows=new Map(),invalid=new Set();
 for(const p of raw.runtimes){
  if(!p||typeof p.id!=='string'||!Object.hasOwn(ops101RuntimePackages,p.id))continue;
  if(rows.has(p.id)||invalid.has(p.id)||ops101RuntimePackages[p.id]!==p.version||typeof p.state!=='string'||!Object.hasOwn(ops101RuntimeStates,p.state)){
   rows.delete(p.id);invalid.add(p.id);continue
  }
  rows.set(p.id,{id:p.id,version:p.version,state:p.state})
 }
 return [...rows.values()]
}
function ops101WireRuntime(host,readChoice,paintChoice){
 if(!host?.querySelector)return ()=>{};
 const list=host.querySelector('[data-rt-rows]'),feedback=host.querySelector('[data-rt-feedback]'),refresh=host.querySelector('[data-rt-check]');
 const marker=session.csrf;
 const live=()=>host.isConnected&&dlg.open&&auth&&!!marker&&marker===session.csrf;
 const visible=()=>live()&&readChoice()==='node';
 let rows=[],busy=false,message='',timer,repeats=0;
 function paint(){
  if(!live())return;
  host.hidden=!visible()||!rows.length;
  if(host.hidden)return;
  const focus=document.activeElement,focusId=focus?.dataset?.rtInstall;
  if(focusId&&list.contains(focus))refresh.focus({preventScroll:true});
  list.replaceChildren();
  for(const p of rows){
   const known=ops89Options('node').some(o=>o.value===p.version);
   const suffix=p.state==='ready'?(known?'可在运行版本中选择':'等待运行目录核验'):ops101RuntimeStates[p.state];
   const row=document.createElement('div'),name=document.createElement('span');
   row.className='controls';name.textContent='Node.js '+p.version+' · '+suffix;
   row.append(name);
   if(ops101RuntimeActionable(p.state)){
    const start=document.createElement('button');start.type='button';start.className='quiet';
    start.dataset.rtInstall=p.id;start.textContent=p.state==='failed'?'重试安装':'安装';
    start.setAttribute('aria-label',start.textContent+' Node.js '+p.version);
    start.disabled=busy||ops101InstallPending;
    start.onclick=()=>void install(p.id);
    row.append(start)
   }
   list.append(row)
  }
  feedback.textContent=message;
  refresh.setAttribute('aria-disabled',String(busy))
 }
 function schedule(){
  clearTimeout(timer);
  if(visible()&&host.open&&rows.some(p=>['queued','installing'].includes(p.state))&&repeats<10)
   timer=setTimeout(()=>{repeats++;void load()},4000)
 }
 async function load(priorMessage=''){
  if(!visible()||busy)return;
  busy=true;message=priorMessage||'正在核对运行组件…';paint();
  try{
   const result=await api('runtimeinstall-status',{});
   if(!visible())return;
   rows=ops101RuntimeRows(result);
   message=priorMessage;
   if(rows.some(p=>p.state==='ready')){
    try{
     const catalog=await api('overview',{section:'sites'});
     if(!visible())return;
     if(!catalog?.engines||typeof catalog.engines!=='object'||!Array.isArray(catalog.nodeVersions))throw Error();
     // Do not overwrite state.v, sites or any unsaved form values with the overview.
     state.engines={...state.engines};
     if(typeof catalog.engines.node==='string')state.engines.node=catalog.engines.node;
     else delete state.engines.node;
     state.nodeVersions=catalog.nodeVersions;
     paintChoice()
    }catch{if(live())message='运行目录暂不可核对，请刷新后再选择。'}
   }
  }catch{
   if(live()){message='无法核对安装状态，请刷新。';rows=rows.map(p=>({...p,state:'unavailable'}))}
  }finally{busy=false;paint();schedule()}
 }
 async function install(id){
  if(!visible()||busy||ops101InstallPending)return;
  const selected=rows.find(p=>p.id===id&&ops101RuntimeActionable(p.state));
  if(!selected||!window.confirm('安装 Node.js '+selected.version+'？\n安装只准备服务器运行组件，不会保存或切换当前网站。'))return;
  ops101InstallPending=true;busy=true;message='正在提交安装请求…';paint();
  let reported;
  try{
   const outcome=await api('runtimeinstall',{runtime:id});
   const next=outcome?.state;
   if(!['queued','installing','ready','failed','unavailable'].includes(next))throw Error();
   rows=rows.map(p=>p.id===id?{...p,state:next}:p);
   reported=next==='ready'?'安装服务已报告完成，正在核对运行目录。':ops101RuntimeStates[next]+'。'
  }catch{
   reported='未能确认安装请求，请刷新核对，避免重复提交。';
   rows=rows.map(p=>p.id===id?{...p,state:'unavailable'}:p)
  }finally{ops101InstallPending=false;busy=false}
  if(!live())return;
  message=reported;paint();
  repeats=0;await load(reported)
 }
 refresh.onclick=()=>{if(!busy){repeats=0;void load()}};
 host.ontoggle=()=>{if(host.open&&visible()){repeats=0;void load()}else clearTimeout(timer)};
 return ()=>{
  if(!visible()){clearTimeout(timer);if(live())host.hidden=true;return}
  void load() // Recheck after returning from another type, including an interrupted first check.
 }
}

function opsUnifiedSiteStatus(site){
 const label=managerSiteState(site);
 return '<span class="opsUnifiedState" data-tone="'+(!site.enabled?'quiet':site.upstream||site.size?'active':'pending')+'">'+h(label)+'</span>'
}
function opsUnifiedRuntimeSummary(src){
 if(!['node','php','python'].includes(src))return {tone:'quiet',text:''};
 const current=Object.hasOwn(state.engines||{},src)&&ops89Version(state.engines[src]);
 const reported=ops89Options(src).length;
 const validNode=src!=='node'||Array.isArray(state.nodeVersions);
 if(current&&validNode&&reported)return {tone:'active',text:'运行目录报告 '+reported+' 个可选版本'};
 return {tone:'pending',text:'暂无可选版本'};
}

function sourceFields(site){
 return '<label class="opsUnifiedField">应用类型<select name="source" id="source">'+
  [['无需应用运行时',['static','proxy']],['应用运行时',['node','php','python']]].map(([label,kinds])=>
   '<optgroup label="'+h(label)+'">'+kinds.map(n=>option(n,ops89Types[n],sourceOf(site))).join('')+'</optgroup>').join('')+
  '</select></label>'+
  '<label class="opsUnifiedField" hidden><span id="runtimeChoiceLabel">运行版本</span><select name="runtimeChoice" id="runtimeChoice" aria-describedby="sourcehint" disabled></select></label>'+
  '<div id="opsUnifiedRuntimeSummary" class="opsUnifiedRuntimeReview" hidden>'+
   '<div id="opsRuntimeInventory" class="opsUnifiedRuntimeDetail" role="status" aria-live="polite" aria-atomic="true">'+
   '<span class="opsUnifiedState" data-runtime-status></span><small data-runtime-note></small></div>'+
   '<button type="button" class="quiet opsUnifiedRuntimeRefresh" data-runtime-refresh aria-controls="opsRuntimeInventory">刷新可用版本</button></div>'+
  '<label class="opsUnifiedField" hidden>切换方式<select name="method"></select></label>'+
  '<div class="engineHelp opsUnifiedHint" id="sourcehint" aria-live="polite"></div>'+
  assetField(site?'发布包':'首次发布 ZIP（可稍后上传）',true)+
  input('应用健康检查路径','health',site?.health||'/','maxlength="120" required')
}
function wireSource(site,mode,plan={}){
 const f=form.elements,submit=$('#submit'),redraw=wireAsset(true,site?zipUploadMax:firstZipUploadMax);
 const show=(el,on)=>{el.disabled=!on;el.parentElement.hidden=!on};
 const saved=new Map(),health=new Map();
 let prior='', catalogSrc='', catalogPhase='', pendingChoice='', catalogSerial=0, catalogRequest;
 const summary=$('#opsUnifiedRuntimeSummary'),inventory=$('#opsRuntimeInventory'),
       status=summary.querySelector('[data-runtime-status]'),note=summary.querySelector('[data-runtime-note]'),
       refresh=summary.querySelector('[data-runtime-refresh]');
 function choices(src,keep,verified=true){
  const same=!!site&&src===sourceOf(site),installed=verified?ops89Options(src):[];
  const current=same?(src==='node'?ops80NodeVersion(site):src==='proxy'?site.upstream:(installed[0]?.value||'')):'';
  const retained=current&&!installed.some(o=>o.value===current);
  const previous=keep===undefined&&saved.has(src)?saved.get(src):keep;
  const previousValid=previous!==undefined&&(installed.some(o=>o.value===previous)||(retained&&previous===current));
  // Explicitly empty or stale choices stay empty; no silent fallback on refresh or type revisit.
  const picked=previous===undefined?(current||installed.find(o=>o.preferred)?.value||installed[0]?.value||''):(previousValid?previous:'');
  const proxy=src==='proxy';
  const placeholder=proxy?'请选择目标服务':'请选择运行版本';
  $('#runtimeChoiceLabel').textContent=proxy?'目标服务':'运行版本';
  f.runtimeChoice.innerHTML=installed.length||retained?
   (picked?'':option('',placeholder,''))+
   (retained?'<optgroup label="现有配置">'+option(current,current+(proxy?' · 原目标未登记':' · 原站保留（未就绪）'),picked)+'</optgroup>':'')+
   (installed.length?'<optgroup label="'+(proxy?'已登记服务':'服务器已就绪')+'">'+
    installed.map(o=>option(o.value,o.label,picked)).join('')+'</optgroup>':''):
   option('',proxy?'暂无已登记服务':'暂无已就绪版本','');
  show(f.runtimeChoice,src!=='static')
 }
 const update=(reset,catalogOnly=false)=>{
  const src=f.source.value,proxy=src==='proxy',dynamic=!proxy&&src!=='static';
  if(reset){
   if(prior){
    const selected=f.runtimeChoice.value;
    saved.set(prior,selected||((catalogSrc===prior&&['checking','unavailable'].includes(catalogPhase))?pendingChoice:''));
    health.set(prior,f.health.value)
   }
   choices(src);
   f.file.value='';redraw();
   f.health.value=health.get(src)??(src===sourceOf(site)?site?.health||'/':'/');
   prior=src
  }
  const value=f.runtimeChoice.value,{typeChanged,switchedNode}=ops89Selection(src,value,site);
  const publish=mode==='deploy',quick=mode==='runtime',changed=typeChanged||switchedNode;
  const reuse=typeChanged&&!proxy&&!publish&&site.size>0;
  const method=plan[src]||'zip',entry=entries[src];
  if(reset){
   const label=method==='generate'?'保留页面，生成 '+entry:src==='static'?'保留原有静态页面':'使用当前目录的 '+entry;
   f.method.innerHTML=(method==='zip'?'':option(method,label,method))+option('zip','上传新的 ZIP',method)
  }
  show(f.method,reuse&&method!=='zip');
  const upload=publish||reuse&&f.method.value==='zip';
  const emptyApp=dynamic&&!site?.size&&!publish;
  const needsFile=emptyApp&&(f.enabled?f.enabled.checked:site?.enabled);
  show(f.file,!proxy&&(!site||upload||emptyApp||changed&&!site.size));
  f.file.required=!proxy&&(upload||needsFile);
  show(f.health,dynamic&&(!quick||changed));
  const error=ops89RuntimeError(src,value,site,mode);
  f.runtimeChoice.setCustomValidity(error);
  let hint=instructions[src];
  if(proxy)hint='只转发到已登记的本机服务，保留站点文件。';
  else if(switchedNode&&!publish)hint='使用所选 Node.js 版本启动同一套文件。健康检查通过后才切换，失败时保留当前版本。';
  else if(reuse&&!upload){
   hint=method==='generate'?'保留原页面和资源，在新版本中添加 '+entry+'。业务逻辑需自行编写。':
    src==='static'?'只发布原有静态页面与资源。旧版本中的应用入口仍可回滚。':'用已有的 '+entry+' 启动应用，不覆盖文件。'
  }else if(reuse&&method==='zip')hint='当前目录不适合直接切换，请上传完整 ZIP。'+hint;
  else if(site&&!changed&&!publish)hint='当前入口：'+entry+'。可先选应用类型，再选它的运行版本。';
  if(needsFile)hint+=quick?' 切换前请上传 ZIP。':' 启用时需上传 ZIP，或取消启用稍后发布。';
  if(dynamic&&(!site||publish||changed))hint+=' 应用目录只读，不连接外网。';
  if(!site)f.file.parentElement.firstChild.textContent=needsFile?'应用包 · ZIP（启用必填）':'首次发布 ZIP（可稍后上传）';
  if(changed||publish){
   const enabled=f.enabled?f.enabled.checked:site.enabled;
   hint+=!enabled?' 保存后网站仍暂停。':dynamic&&site.size?' 启动检测通过后才会切换。':'';
  }
  const phase=catalogSrc===src?catalogPhase:'';
  const runtime=phase==='checking'?{tone:'pending',text:'正在核对运行目录…'}:
   phase==='unavailable'?{tone:'pending',text:'暂时无法核对运行目录'}:opsUnifiedRuntimeSummary(src);
  summary.hidden=!dynamic;
  const retained=src==='node'&&!!site&&src===sourceOf(site)&&value===ops80NodeVersion(site)&&
   !!value&&(phase!=='ready'||!ops89Options(src).some(o=>o.value===value));
  const detail=retained?'保留原站设置，不代表这个版本仍可选。':
   phase==='unavailable'?'点「刷新可用版本」重试，不会改动网站。':
   phase==='checking'?'正在读取服务器状态，不会改动网站。':
   runtime.tone==='active'?'这里只选择已有版本，不会自动安装。':'目录没有报告可选版本；未开放安装入口。';
  if(status.textContent!==runtime.text)status.textContent=runtime.text;
  if(note.textContent!==detail)note.textContent=detail;
  status.dataset.tone=runtime.tone;
  inventory.setAttribute('aria-busy',String(phase==='checking'));
  refresh.setAttribute('aria-disabled',String(!dynamic||phase==='checking'));
  $('#sourcehint').textContent=(error||(dynamic&&!ops89Options(src).some(o=>o.value===value)?'当前运行环境未就绪；保存不会更换运行版本。':hint));
  if($('#deployAck')&&!catalogOnly){
   $('#deployAck input').checked=false;
   $('#deployAck span').textContent=proxy?'确认切换反向代理，保留原文件。':'确认用 ZIP 替换整站目录，旧版可回滚。'
  }
  submit.textContent=publish?'发布':changed?'确认切换':quick?'完成':site?'保存':'创建网站';
  if(!catalogOnly)$('#problem').textContent=''
 };
 async function probeFreshCatalog(){
  const source=f.source,src=source.value,id=++catalogSerial;
  const priorPending=catalogSrc===src&&catalogPhase==='unavailable'?pendingChoice:'';
  catalogRequest?.abort();
  catalogSrc=src;catalogPhase='';
  if(!['node','php','python'].includes(src)||!auth||!dlg.open||!session.csrf)return;
  const request=new AbortController(),owner=modalAction,marker=session.csrf;
  catalogRequest=request;
  const live=()=>catalogSerial===id&&dlg.open&&auth&&form.elements.source===source&&
   source.value===src&&modalAction===owner&&session.csrf===marker;
  const wanted=f.runtimeChoice.value||priorPending||(saved.get(src)||'');
  pendingChoice=wanted;catalogPhase='checking';
  choices(src,wanted,false);update(false,true);
  function adopt(data){
   const engines={...state.engines};
   const reported=data?.engines?.[src];
   if(ops89Version(reported))engines[src]=reported;
   else delete engines[src];
   state.engines=engines;
   if(src==='node')state.nodeVersions=Array.isArray(data?.nodeVersions)?data.nodeVersions:[]
  }
  const timer=setTimeout(()=>request.abort(),8000);
  try{
   const data=await api('overview',{section:'sites'},fetch,request.signal);
   if(request.signal.aborted)throw Error();
   if(!live())return;
   if(!data?.engines||typeof data.engines!=='object'||Array.isArray(data.engines)||
    (src==='node'&&!Array.isArray(data.nodeVersions)))throw Error();
   adopt(data);catalogPhase='ready'
  }catch{
   if(!live())return;
   adopt(null);catalogPhase='unavailable'
  }finally{clearTimeout(timer)}
  // Change only the runtime inventory. Keep the draft, upload, acknowledgement and revision.
  choices(src,wanted);update(false,true)
 }
 refresh.onclick=()=>{
  if(refresh.getAttribute('aria-disabled')!=='true'&&summary.isConnected&&dlg.open&&auth&&form.contains(summary))void probeFreshCatalog()
 };
 f.source.onchange=()=>{update(true);void probeFreshCatalog()};
 f.method.onchange=f.runtimeChoice.onchange=()=>update(false);
 if(f.enabled)f.enabled.onchange=()=>update(false);
 update(true);void probeFreshCatalog()
}
async function stagedZip(f,limit=zipUploadMax,reviewedRevision=state.v){
 if(!f?.name||!f.size||f.size>limit||!/\.zip$/i.test(f.name))throw Error('请选择不超过 '+size(limit)+' 的 ZIP 发布包');
 const oldVersion=state.v,panel=$('#panel'),owner=modalAction;
 const valid=()=>auth&&dlg.open&&$('#panel')===panel&&modalAction===owner&&state.v===oldVersion;
 if(panel.dataset.retry){
  const latest=await api('overview',{section:'files'});
  if(!valid()||latest.v!==reviewedRevision)throw Error('服务器版本已变化，未重复提交。请刷新核对线上结果');
 }
 const [block]=await stageFiles([{file:f,name:f.name,dir:'',replace:false}],valid);
 if(!valid())throw Error('当前版本已变化，请刷新后继续');
 return {transfer:'blocks',size:block.size,blocks:block.blocks}
}
function sourceData(v,site,mode='settings'){
 const {source:src,runtimeChoice:value}=v,error=ops89RuntimeError(src,value,site,mode);
 if(error)throw Error(error);
 if(src==='proxy')return {upstream:value};
 const keepNode=mode!=='deploy'&&site&&sourceOf(site)==='node'&&value===ops80NodeVersion(site);
 return {upstream:'',runtime:src,health:v.health||'/',...(src==='node'&&!keepNode?{nodeVersion:value}:{})}
}
function suggestSiteName(domains,sites){
 const host=domains.trim().toLowerCase().split(/[\s,，]/)[0].replace(/^www\./,'');
 if(!host)return '';
 const stem=host.replace(/[^a-z0-9-]+/g,'-').replace(/^-+|-+$/g,'');
 const base=(/^[a-z]/.test(stem)?stem:'site-'+stem).slice(0,28).replace(/-+$/,'');
 let name=base;
 for(let i=2;Object.hasOwn(sites,name);i++)name=base+'-'+i;
 return name
}
// The worker's pre-write revision check has no structured error code.
const opsSiteStaleDraft=e=>(e?.httpStatus===400||e?.httpStatus===409)&&e.message==='已有其他变更，请刷新后再提交';
async function siteForm(k,quick=false){
 const s=Object.hasOwn(state.sites,k)?state.sites[k]:null;
 const plan=s?.size?await api('runtimeplan',{name:k,release:s.release}):{};
 const draft=!s&&!quick?{blocked:false,loading:false,revision:undefined,sites:null}:null;
 let gate,reload,note;
 const heading=quick?title('切换运行环境',s.domains[0]+' · '+(s.upstream?'反向代理':ops80EngineName(kindOf(s),s))+' · '+siteStatus(s)):
  title(s?'设置网站':'新建网站','首行是主域名。启用自动 HTTPS 后，管理员新增并正确解析的公开域名可自动签发。')+
  area('绑定域名，每行一个','domains',s?.domains.join('\n'),'required autocomplete="off" autocapitalize="none" spellcheck="false" placeholder="example.com"')+idInput('站点标识',k);
 modal(heading+sourceFields(s)+(quick?'<small>域名及证书不变。可在「历史版本」回滚。</small>':check('启用网站',s?.enabled??true))+
  (s&&!quick?'<label class="inline"><input type="checkbox" name="approveCurrentAutoTLS" value="1">为当前绑定的公开域名启用自动 HTTPS（不替换已导入证书）</label>':'')+
  (draft?'<div data-ops-site-draft-review hidden><button type="button" class="quiet" data-ops-site-draft-read>刷新状态，保留草稿</button><small role="status" aria-atomic="true"></small></div>':''),
  async v=>{
   if(draft?.blocked)throw Error('请先刷新服务器状态；当前草稿仍保留。');
   const {typeChanged,switchedNode}=ops89Selection(v.source,v.runtimeChoice,s);
   const changed=typeChanged||switchedNode;
   if(quick&&!changed)return '运行环境未变更';
   const domains=quick?s.domains:v.domains.trim().toLowerCase().split(/[\s,，]+/);
   if(domains.length>16||new Set(domains).size!==domains.length)throw Error('最多绑定 16 个域名，请去掉重复项');
   if(!s&&Object.hasOwn(draft?.sites||state.sites,v.name))throw Error('站点标识已在使用，请更换');
   const q={name:quick?k:v.name,edit:!!s,release:s?.release,enabled:quick?s.enabled:!!v.enabled,domains,...sourceData(v,s)};
   if(s&&!quick&&v.approveCurrentAutoTLS==='1')q.approveCurrentAutoTLS=true;
   if(v.method)q.method=v.method;
   const revision=draft?.revision??state.v;
   if(v.file?.name||v.method==='zip'||(typeChanged&&s.size&&!q.upstream&&!v.method))Object.assign(q,await stagedZip(v.file,s?zipUploadMax:firstZipUploadMax,revision));
   if(changed)$('#submit').textContent='切换中…';
   try{
    if(draft?.revision!==undefined)await api('site',q,undefined,undefined,undefined,revision);
    else await sendAsset('site',q)
   }catch(e){
    if(e.uncertain)$('#panel').dataset.retry='true';
    if(draft&&gate.isConnected&&dlg.open&&opsSiteStaleDraft(e)){
     draft.blocked=true;draft.rejectedRevision=revision;
     gate.hidden=false;reload.hidden=false;$('#submit').hidden=true;
     note.textContent='服务器状态已变化。域名、其他填写项和已选文件都还在。';
     requestAnimationFrame(()=>{
      if(gate.isConnected&&dlg.open&&draft.blocked&&
         (document.activeElement===document.body||document.activeElement===dlg))reload.focus({preventScroll:true})
     });
    }
    throw e
   }finally{if(changed)$('#submit').textContent='确认切换'}
   if(!s){siteQuery=siteFilter='';selected=v.name;resetFiles()}
   else if(changed&&selected===k)resetFiles();
   const result=changed?(q.enabled?'已切换到':'已保存，网站仍暂停 · ')+(q.upstream?'反向代理':ops80EngineName(q.runtime,q)):'已保存';
   return result+(domains.some(d=>!s?.domains.includes(d))?'；证书状态请到「证书」页查看':'')
  },'保存');
 wireSource(s,quick?'runtime':'settings',plan);
 if(draft){
  gate=$('[data-ops-site-draft-review]');reload=gate.querySelector('[data-ops-site-draft-read]');note=gate.querySelector('[role="status"]');
  const owner=modalAction,seat=serial;
  const live=()=>auth&&dlg.open&&gate.isConnected&&owner===modalAction&&seat===serial;
  reload.onclick=async()=>{
   if(!live()||!draft.blocked||draft.loading||form.hasAttribute('aria-busy'))return;
   draft.loading=true;reload.setAttribute('aria-disabled','true');
   note.textContent='正在读取服务器状态，不会提交网站。';
   try{
    const latest=await api('overview',{section:'sites'});
    if(!live())return;
    if(typeof latest?.v!=='string'||!/^[a-f0-9]{24}$/.test(latest.v)||
       latest.v===draft.rejectedRevision||!latest.sites||typeof latest.sites!=='object'||Array.isArray(latest.sites))
     throw Error('尚未取得更新后的服务器状态');
    // Keep this revision scoped to the open draft. Do not repaint or promote a stale page's state.
    draft.revision=latest.v;draft.sites=latest.sites;draft.blocked=false;
    const focused=document.activeElement===reload;
    reload.hidden=true;$('#submit').hidden=false;$('#problem').textContent='';
    note.textContent='状态已刷新，草稿和文件未改动。核对后再点「创建网站」。';
    if(focused)$('#submit').focus({preventScroll:true})
   }catch(e){
    if(live())note.textContent='未能刷新服务器状态，草稿仍保留。请重试。';
   }finally{
    draft.loading=false;
    if(live())reload.removeAttribute('aria-disabled')
   }
  };
 }
 if(!s){
  const {domains,name}=form.elements;
  let custom=false;
  name.oninput=()=>{custom=!!name.value};
  domains.oninput=()=>{if(!custom)name.value=suggestSiteName(domains.value,state.sites)}
 }
}
function jobHistory(k){
 const current=state.runs[k];
 if(!current)return refresh();
 const entries=[current,...(current.history||[])];
 modal(title(k+' · 执行记录','最近 '+entries.length+' 次 · 北京时间 · 最多保留 30 次')+ops76.list('jobRuns',entries,'搜索执行时间或结果',r=>[stamp(r.time),day(r.time),r.status,r.trigger==='manual'?'手动':r.trigger==='auto'?(r.attempt>1?'重试':'自动'):'历史'].join(' '),r=>{
  const source=r.trigger==='manual'?'手动':r.trigger==='auto'?(r.attempt>1?'重试 '+(r.attempt-1):'自动'):'历史';
  const duration=Number.isFinite(r.durationMs)?' · '+(r.durationMs<1000?r.durationMs+' 毫秒':(r.durationMs/1000).toFixed(1)+' 秒'):'';
  return row(h(stamp(r.time))+' · '+source,h(r.status)+duration,logWarning(r)?tag('需核对',true):'')
 },{scope:k}))
}
const padTime=n=>String(n).padStart(2,'0');
function scheduleInfo(j){
 if(!j?.cron)return {cycle:'day',at:j?.at||'02:30',label:'每天 '+(j?.at||'02:30')};
 const [m,hour,day,month,week]=j.cron.split(' '),at=padTime(hour)+':'+padTime(m);
 if(month==='*'&&day==='*'&&week==='*'&&hour==='*'){
  if(/^\*\/(5|10|15|30)$/.test(m))return {cycle:'interval',step:m.slice(2),label:'每 '+m.slice(2)+' 分钟'};
  if(/^\d+$/.test(m))return {cycle:'hour',minute:m,label:'每小时 '+padTime(m)+' 分'}
 }
 if(month==='*'&&/^\d+$/.test(m)&&/^\d+$/.test(hour)){
  if(day==='*'&&/^[0-7]$/.test(week))return {cycle:'week',at,week:week==='7'?'0':week,label:'每周'+'日一二三四五六日'[week]+' '+at};
  if(week==='*'&&/^\d+$/.test(day))return {cycle:'month',at,day,label:'每月 '+day+' 日 '+at}
 }
 return {cycle:'custom',label:'Cron · '+j.cron}
}
function scheduleValues(v){
 if(v.cycle==='custom'){
  if(!v.expr.trim())throw Error('请填写五段 Cron 表达式');
  return {at:'00:00',cron:v.expr.trim()}
 }
 if(v.cycle==='interval')return {at:'00:00',cron:'*/'+v.step+' * * * *'};
 if(v.cycle==='hour')return {at:'00:'+padTime(+v.minute),cron:+v.minute+' * * * *'};
 if(v.cycle==='day')return {at:v.at,cron:''};
 const [hour,m]=v.at.split(':').map(Number);
 return {at:v.at,cron:m+' '+hour+' '+(v.cycle==='week'?'* * '+v.week:v.day+' * *')}
}
function jobForm(k){
 const j=state.jobs[k],info=scheduleInfo(j);
 const select=(label,name,choices,value)=>'<label>'+label+'<select name="'+name+'">'+list(choices).map(x=>option(x,choices[x],value)).join('')+'</select></label>';
 const cycles={day:'每天',hour:'每小时',interval:'按分钟',week:'每周',month:'每月',custom:'自定义 Cron'};
 modal(title(k?'编辑任务':'新建任务')+idInput('任务标识',k)+
  '<div class="jobEditor">'+select('任务类型','kind',taskKinds,j?.kind)+select('频率','cycle',cycles,info.cycle)+
  '<div id="ruleFields"></div><small id="scheduleHint"></small>'+
  '<div class="jobPreview"><strong>接下来三次 · 北京时间</strong><div id="planned" role="status"></div></div>'+
  check('启用自动执行',j?.enabled??true)+'</div>',
  v=>{
   if(!k&&state.jobs[v.name])throw Error('任务已存在');
   const rule=scheduleValues(v);
   if(j?.cron&&j.cron===rule.cron)rule.at=j.at;
   return api('job',{name:v.name,kind:v.kind,...rule,enabled:!!v.enabled})
  },'保存');
 const editor=$('.jobEditor'),fields=$('#ruleFields'),preview=$('#planned'),el=form.elements;
 let serial=0,timer;
 function renderFields(){
  const cycle=el.cycle.value,at=el.at?.value||info.at||'02:30';
  let html=['day','week','month'].includes(cycle)?input('执行时间','at',at,'type="time" required'):'';
  if(cycle==='week')html=select('星期','week',Object.fromEntries([1,2,3,4,5,6,0].map(d=>[d,'周'+'日一二三四五六'[d]])),info.week||'1')+html;
  if(cycle==='month')html=input('日期','day',info.day||1,'type="number" min="1" max="31" required')+html;
  if(cycle==='interval')html=select('间隔','step',{5:'5 分钟',10:'10 分钟',15:'15 分钟',30:'30 分钟'},info.step||'15');
  if(cycle==='hour')html=input('每小时第几分（0–59）','minute',info.minute||0,'type="number" min="0" max="59" required');
  if(cycle==='custom')html=input('分 时 日 月 星期','expr',j?.cron||'','required maxlength="96" spellcheck="false" placeholder="0 9 * * 1-5"');
  fields.innerHTML=html
 }
 function update(){
  clearTimeout(timer);
  const token=++serial,v=Object.fromEntries(new FormData(form));
  const backup=v.kind==='backup';
  el.cycle.querySelector('[value="interval"]').disabled=backup;
  $('#scheduleHint').textContent=(v.cycle==='month'?'没有该日的月份跳过。':v.cycle==='custom'?'星期日为 0 或 7。日、星期均指定时匹配其一即可。':'')+
   (backup?'备份至少间隔 1 小时。快照超过 26 小时仍会告警。':'巡检和检查至少间隔 5 分钟。');
  const show=(text,error=false)=>{preview.textContent=text;preview.classList.toggle('attention',error)};
  if(!v.enabled)return show('已暂停，启用后从下一个时间点开始。');
  if(fields.querySelector(':invalid'))return show('请补全执行时间或频率。');
  show('正在核对时间…');
  timer=setTimeout(async()=>{
   if(!preview.isConnected)return;
   try{
    const r=await api('jobpreview',{kind:v.kind,...scheduleValues(v)});
    if(token!==serial||!preview.isConnected)return;
    const fmt=new Intl.DateTimeFormat('zh-CN',{timeZone:'Asia/Shanghai',year:'numeric',month:'2-digit',day:'2-digit',weekday:'short',hour:'2-digit',minute:'2-digit',hourCycle:'h23'});
    show(r.times.map(t=>fmt.format(t*1000)).join('\n'))
   }catch(e){if(token===serial&&preview.isConnected)show(e.message,true)}
  },240)
 }
 editor.oninput=e=>{
  $('#problem').textContent='';
  if(e.target===el.kind&&el.kind.value==='backup'&&el.cycle.value==='interval'){el.cycle.value='hour';renderFields()}
  if(e.target===el.cycle)renderFields();
  update()
 };
 renderFields();update()
}
function deployForm(k,fixed=false){
 const name=k||selected;
 modal(title('发布应用','单次 ZIP 最多 '+size(zipUploadMax)+'，解包和包内单个文件也有安全限制。动态应用检查通过后才切换。')+
  '<label>目标站点<select name="name">'+(fixed?[name]:list(state.sites)).map(n=>option(n,state.sites[n].domains[0]+' · '+n,name)).join('')+'</select></label>'+
  sourceFields(state.sites[name])+((state.sites[name].size||state.sites[name].upstream)?'<label class="inline" id="deployAck"><input type="checkbox" required><span></span></label>':''),
  async v=>{
   const s=state.sites[v.name],source=sourceData(v,s,'deploy');
   if(source.upstream)await api('site',{name:v.name,domains:s.domains,enabled:s.enabled,edit:true,...source});
   else{
    const staged=await stagedZip(v.file);
    try{await api('deploy',{name:v.name,release:s.release,...staged,...source})}
    catch(e){if(e.uncertain)$('#panel').dataset.retry='true';throw e}
   }
   if(v.name===selected)resetFiles();
   return s.enabled?'新版本已切换':'已保存版本，站点仍处于暂停状态'
  },'发布');
 form.elements.name.onchange=e=>deployForm(e.target.value);
 wireSource(state.sites[name],'deploy')
}
async function diagnoseDomain(name){
 const request=serial;
 const [r,snap]=await Promise.all([api('diagnose',{name}),api('certificates')]),c=snap.items.find(i=>i.domain===name);
 if(!auth||request!==serial)return;
 const explain=v=>v===null?'查询失败':v.length?h(v.join('、')):'无记录';
 modal(title(name,'DNS 结果来自本机。站点网关与公开访问是不同检查项。')+
   row('本机 IPv4 · A',explain(r.a),tag(r.a?.length===1&&r.a[0]===r.target?'匹配':'待核对',!r.a||r.a.length!==1||r.a[0]!==r.target))+
   (c?.dns?row('上游解析 · '+stamp(c.dns.time),explain(c.dns.a)+' · '+c.dns.withA+'/'+c.dns.peers+' 返回 A 记录',tag(dnsLabels[c.dnsState]||'待核实',c.dnsState!=='matched')):'')+
   row('IPv6 · AAAA',explain(r.aaaa))+
   (r.gate?row('独立站点网关',h('HTTP '+(r.gate.code||'未连接')+' · '+r.gate.ms+' ms')):'')+
   row((c?.state==='retry'?'上次签发':'签发检查')+(c?.attemptedAt?' · '+stamp(c.attemptedAt):''),h(c?.policy||'等待检查'),tag(c?.type||'未签发',c?.type!=='CA 签发'))+
   row(c?.retry?'最早复检':'预计更新',c?.retry||c?.renewAt?stamp(c.retry||c.renewAt):'按计时器检查')+
   (c?.method==='http'?'<p>本机通畅不代表公网验证成功。HTTP-01 需要公网 80 端口；403 表示访问被拒，只有响应明确包含备案拦截信息时才标为备案拦截。放行后独立任务会自动重试。</p>':''))
}
// The server owns the search and archive cursors. One cursor batch can
// represent several visible pages; moving inside that batch needs no fetch.
async function ops76InitialAudit(){
 let meta=ops76.audit;
 const params={term:meta.term,source:meta.source,issues:meta.issues,cursor:meta.trail.at(-1).cursor};
 try{return {meta,data:await api('logpage',params)}}
 catch(e){
  if(!params.cursor||!e.message.includes('轮换'))throw e;
  meta={...meta,trail:[{cursor:'',start:0,basePage:0}],offset:0};
  return {meta,data:await api('logpage',{...params,cursor:''}),warning:'日志已轮换，回到第一页。'}
 }
}
function auditBrowser(first){
 const sources={'':'全部来源',owner:'所有者',scheduler:'自动任务',agent:'智能体',legacy:'未标注'};
 const html='<section class="logBrowser auditView">'+
  '<div class="ops76AuditTools">'+finder('auditLookup','搜索操作、对象或结果',first.meta.term)+
  '<div class="tools">'+choices('auditSource','操作来源',sources,first.meta.source)+choices('auditType','操作结果',{'':'全部结果',issues:'仅异常'},first.meta.issues?'issues':'')+'</div></div>'+
  '<div class="ops76AuditNote"><small role="status" aria-live="polite"></small><button type="button" class="clearAudit" hidden>重置</button></div>'+
  '<div class="logResult" tabindex="-1" role="region" aria-label="管理操作记录"></div>'+
  '<div class="auditPages ops76Pager" role="group" aria-label="管理操作翻页" hidden><button type="button" disabled>上一页</button><span></span><button type="button" disabled>下一页</button></div></section>';
 return {html,wire:root=>{
  const field=root.querySelector('input'),source=root.querySelector('#auditSource'),status=root.querySelector('#auditType');
  const message=root.querySelector('[role=status]'),out=root.querySelector('.logResult'),reset=root.querySelector('.clearAudit');
  const pager=root.querySelector('.auditPages'),[prev,next]=pager.querySelectorAll('button');
  const size=ops76.size,cache=new Map();
  field.maxLength=80;
  let meta=first.meta,data=first.data,ticket=0,timer;
  const query=()=>({term:field.value.trim(),source:source.value,issues:!!status.value});
  const filtered=()=>field.value||source.value||status.value;
  const controls=()=>{
   prev.disabled=meta.trail.length===1&&!meta.offset;
   next.disabled=!data.next&&meta.offset+size>=data.rows.length;
   pager.hidden=prev.disabled&&next.disabled
  };
  function show(m,d,warning=''){
   const trail=m.trail,head=trail.at(-1),last=Math.max(0,Math.floor((d.rows.length-1)/size)*size);
   meta=ops76.audit={...m,offset:Math.min(last,m.offset)};data=d;
   cache.set(head.cursor,d);
   if(cache.size>6)cache.delete(cache.keys().next().value);
   const rows=d.rows.slice(meta.offset,meta.offset+size),n=rows.length,start=head.start+meta.offset+1;
   reset.hidden=!filtered();reset.textContent='重置';
   message.textContent=warning+(n?(n===1?'第 '+start:'第 '+start+'–'+(start+n-1))+' 条 · 北京时间':'')+(d.skipped?' 已跳过 '+d.skipped+' 条不完整记录':'');
   out.innerHTML=n?rows.map(e=>'<div class="row"><div class="ops76AuditLine"><b>'+h(eventName(e.action))+'</b>'+
    tag(e.status||'—',logWarning(e))+'</div>'+(e.target?'<span class="ops76AuditTarget">'+h(e.target)+'</span>':'')+
    '<small>'+h(sources[e.source]||'未标注')+' · '+h(day(e.time))+' '+h(tick(e.time))+'</small></div>').join(''):
    '<p class="ops76None">'+(d.next?'本页没有匹配记录，可继续翻页':reset.hidden?'暂无管理操作记录':'没有匹配的记录')+'</p>';
   controls();pager.querySelector('span').textContent='第 '+(head.basePage+Math.floor(meta.offset/size)+1)+' 页';
   out.removeAttribute('aria-busy')
  }
  function load(step=0,delay=0){
   clearTimeout(timer);
   const id=++ticket,params=query();
   const offset=meta.offset+step*size;
   if(step&&offset>=0&&offset<data.rows.length){
    show({...meta,offset},data);ops76.move(out);return
   }
   const trail=step===0?[{cursor:'',start:0,basePage:0}]:step>0?[...meta.trail,{cursor:data.next,start:meta.trail.at(-1).start+data.rows.length,basePage:meta.trail.at(-1).basePage+Math.max(1,Math.ceil(data.rows.length/size))}]:meta.trail.slice(0,-1);
   const cursor=trail.at(-1).cursor;
   const finish=d=>{
    show({...params,trail,offset:step<0?Number.MAX_SAFE_INTEGER:0},d);
    if(step)ops76.move(out)
   };
   if(step&&cache.has(cursor)){finish(cache.get(cursor));return}
   reset.hidden=!filtered();reset.textContent='重置';
   prev.disabled=next.disabled=true;
   message.textContent='正在检索…';out.setAttribute('aria-busy','true');
   if(!step){cache.clear();out.replaceChildren();pager.hidden=true}
   timer=setTimeout(async()=>{
    if(!root.isConnected||id!==ticket)return;
    try{
     const d=await api('logpage',{...params,cursor});
     if(root.isConnected&&id===ticket)finish(d)
    }catch(e){
     if(!root.isConnected||id!==ticket)return;
     message.textContent=e.message;out.removeAttribute('aria-busy');
     if(step)controls();
     reset.hidden=false;reset.textContent='重新查询'
    }
   },delay)
  }
  field.oninput=e=>{if(!e.isComposing)load(0,270)};
  field.oncompositionend=()=>load(0,270);
  field.onkeydown=e=>{if(e.key==='Enter'&&!e.isComposing){e.preventDefault();load()}};
  source.onchange=status.onchange=()=>load();
  reset.onclick=()=>{if(reset.textContent==='重置')field.value=source.value=status.value='';load();field.focus({preventScroll:true})};
  next.onclick=()=>load(1);prev.onclick=()=>load(-1);
  show(meta,data,first.warning)
 }}
}
async function showLog(k){
 const rows=await api('access',{name:k});
 modal(title(k+' · 站点访问','最近 60 条网关请求，包含本机巡检。不保存 IP、查询参数或 Cookie。')+
  '<section class="logBrowser ops76Access"><div class="tools">'+finder('pathLookup','按域名、路径或状态码查找','')+
  choices('pathType','筛选日志',{'':'全部',issues:'异常'},'')+'</div><div class="logResult" tabindex="-1" role="region" aria-label="站点访问记录"></div></section>');
 const root=$('#panel .logBrowser'),field=root.querySelector('input'),sel=root.querySelector('select'),out=root.querySelector('.logResult');
 let pageIndex=0;
 const filter=(step=0)=>{
  const q=field.value.trim().toLowerCase();
  const found=rows.filter(x=>(!sel.value||x.code>=400)&&[x.method,x.path,x.domain,x.code].join(' ').toLowerCase().includes(q));
  const count=Math.max(1,Math.ceil(found.length/ops76.size));
  pageIndex=step?Math.min(count-1,Math.max(0,pageIndex+step)):0;
  const start=pageIndex*ops76.size;
  out.innerHTML=found.length?found.slice(start,start+ops76.size).map(x=>row(h(x.method+' '+x.path),h(x.domain)+' · '+stamp(x.time)+' · '+h(x.ms)+' ms',tag('HTTP '+x.code,x.code>=400))).join('')+
   (count===1?'':'<div class="ops76Pager" role="group" aria-label="访问日志翻页"><button type="button" data-access-prev'+(pageIndex?'':' disabled')+'>上一页</button><span>'+(pageIndex+1)+' / '+count+' · '+found.length+' 条</span><button type="button" data-access-next'+(pageIndex===count-1?' disabled':'')+'>下一页</button></div>'):
   '<p>'+(rows.length?'未找到匹配的记录':'暂无记录')+'</p>';
  if(step)ops76.move(out)
 };
 root.addEventListener('click',e=>{if(e.target.hasAttribute('data-access-prev'))filter(-1);if(e.target.hasAttribute('data-access-next'))filter(1)});
 field.oninput=sel.onchange=()=>filter();filter()
}
const dbUI=(()=>{
 function pageView(s){
  const names=list(s.db),meta=s.databaseFiles||{},issue=k=>meta[k]?.state!=='readable';
  const bad=names.filter(issue).length;
  const header=row('SQLite 数据库',names.length+' 个库 · 磁盘可写剩余 '+ops83DiskLabel('database',s),button('导入 SQLite','importdb'));
  const items=ops76.list('databases',names.sort((a,b)=>Number(issue(b))-Number(issue(a))),'搜索数据库或归属网站',
     k=>[k,s.dbSites?.[k]||'独立数据库',...(s.sites?.[s.dbSites?.[k]]?.domains||[]),meta[k]?.reason||'',issue(k)?'异常':'可读'].join(' '),k=>{
   const d=meta[k];
   return '<section class="dbLine"><div><b>'+h(k)+'</b><small>'+h(s.dbSites?.[k]||'独立数据库')+' · '+(issue(k)?'<span class="attention">'+h(d?.reason||'待核实')+'</span>':h(ops83Usage(d.size)))+'</small></div>'+
    ops87Named('管理数据库','db-detail',k,k,'primary')+'</section>'
  });
  return block(header+(bad?'<small class="attention">'+bad+' 个文件待处理，可能影响备份与变更提交。</small>':'')+
   (items||'<p>暂时没有数据库。可以新建空库，或导入独立的 SQLite 文件。</p>'),'dbPanel')
 }
 function detail(k){
  const info=state.databaseFiles?.[k],ok=info?.state==='readable';
  modal(title(k+' · 管理数据库',hint(k))+(ok?row('查看表与执行 SQL','默认只读，写入需再次确认。',button('打开 SQLite','sql',k,'primary')):'')+
   (ok?row('文件头可读','实际用量 '+h(ops83Usage(info.size))+' · 尚未进行本次完整性检查',button('检查','db-check',k)):
    '<p class="attention">'+h(info?.reason||'读取失败，请刷新')+'</p>')+
   row('历史版本','仅切换此库，不恢复整站',button('查看版本','db-history',k))+
   (ok?row('数据文件','下载这一版本的 SQLite 文件',button('导出','exportdb',k))+
    row('归属网站',h(state.dbSites?.[k]||'独立数据库'),button('调整网站归属','dbbind',k)):''))
 }
 function hint(k){return '当前版本 '+state.db[k].slice(0,8)+' · '+(state.dbSites?.[k]||'独立数据库')}
 function stats(d){
  return row('完整性通过',stamp(d.checked),tag(size(d.size)))+
    row('业务数据表',d.tables+' 张 · 库内可复用空间 '+size(d.reusable))+
    '<details class="dbDigest"><summary>查看文件 SHA-256</summary><small>'+h(d.sha256)+'</small></details>'
 }
 async function act(op,value){
  const [k,from]=value.split(':'),release=state.db[k],v=state.v,id=serial,originPage=page;
  if(!release)return;
  if(op==='db-detail')return detail(k);
  const valid=()=>auth&&serial===id&&state.v===v&&state.db[k]===release&&page===originPage&&dlg.open&&modalAction===null;
  const marker=document.createElement('span');
  modal(title(k,op==='db-history'?'正在读取历史版本…':'正在只读核验…'));
  $('#panel').append(marker);
  const current=()=>valid()&&marker.isConnected;
  try{
   if(op==='db-history'){
    const versions=await api('dbversions',{name:k});
    if(!current())return;
    const rows=ops76.list('dbVersions',versions,'搜索历史版本或日期',
     r=>[r.when?stamp(r.when):'',r.when?day(r.when):'',r.release,r.reason,r.state==='readable'?'可读':'不可用'].join(' '),r=>row(r.when?stamp(r.when):'损坏的历史记录',
     r.state==='readable'?size(r.size)+' · '+h(r.release.slice(0,8)):h(r.reason),
     r.state==='readable'?button('预览','db-preview',k+':'+r.v):tag('不可用',true)),{scope:k});
    return modal(title(k+' · 历史版本',hint(k))+(rows||'<p>没有保留其他版本。</p>')+
     row('备份与恢复','完整快照会影响其他数据，操作前请先预览。',button('查看备份','nav','backup')))
   }
   if(op==='db-check'){
    const d=await api('dbcheck',{name:k,release});
    if(current())modal(title(k,hint(k))+stats(d)+button('查看版本','db-history',k));return
   }
   if(op!=='db-preview')return;
   const d=await api('dbpreview',{name:k,from});
   if(!current())return;
   if(d.current!==release)throw Error('当前版本已变化，请刷新');
   return modal(title('恢复 '+k,'只切换当前库。网站、其他数据库和绑定关系不变。')+
    row('当前 → 目标',h(release.slice(0,8))+' → '+h(d.release.slice(0,8))+' · '+stamp(d.when))+
    (d.site?row('归属网站',h(d.site)):'')+stats(d)+
    '<small>恢复后将使用所选版本的数据。已损坏或缺失的原文件不保证可以回退。</small>',
    async()=>{
     if(state.v!==v)throw Error('配置已更新，请重新预览');
     const r=await api('dbback',{name:k,from,release:d.release,sha256:d.sha256});
     if(r.release!==d.release)throw Error('未确认切换结果，请刷新核对');
     return r.warning||'数据库已恢复至 '+d.release.slice(0,8)
    },'确认恢复')
  }catch(e){
   if(current())modal(title(k+' · 未确认可用',e.message)+button(op==='db-history'?'查看备份':'查看其他版本',op==='db-history'?'nav':'db-history',op==='db-history'?'backup':k))
  }
 }
 return {page:pageView,act}
})();
async function sqlForm(k,sql,result=''){
 const t=await api('tables',{name:k});
 const from=t.tables.length?'SELECT * FROM "'+t.tables[0].replaceAll('"','""')+'" LIMIT 30':'SELECT name, type FROM sqlite_schema';
 const table=result?'<small>影响 '+result.changes+' 行 · 返回 '+result.rows.length+' 行'+(result.more?'（仅显示前 100 行）':'')+'</small><div class="table"><table><thead><tr>'+result.columns.map(c=>'<th>'+h(c)+'</th>').join('')+'</tr></thead><tbody>'+result.rows.map(r=>'<tr>'+r.map(c=>'<td>'+h(c??'NULL')+'</td>').join('')+'</tr>').join('')+'</tbody></table></div>':'';
 modal(title(k+' · SQLite',size(t.size)+' · '+(t.tables.join('、')||'暂无数据表'))+
  (t.tables.length?'<label>浏览数据表<select id="tableSelect"><option value="">选择一张表，查看前 30 行</option>'+t.tables.map((n,i)=>option(String(i),n)).join('')+'</select></label>':'')+
  area('单条 SQL','sql',sql||from,'required class="code" spellcheck="false" maxlength="16000"')+
  check('这是写入语句（需下一步确认）',false)+table,
  async v=>{
   if(v.enabled){
    const rev=state.db[k],version=state.v;
    modal(title('确认写入 '+k,'仅执行下方这一条语句。成功后保留修改前的数据库版本。')+
     '<pre class="dbWritePreview">'+h(v.sql)+'</pre>',
     async()=>{
      if(state.db[k]!==rev||state.v!==version)throw Error('数据库版本已变化，请重新打开后核对。');
      const r=await api('execute',{name:k,sql:v.sql});
      await refresh();await sqlForm(k,v.sql,r);return false
     },'确认写入');
    return false
   }
   const r=await api('query',{name:k,sql:v.sql});
   await sqlForm(k,v.sql,r);return false
  },'执行')
 if($('#tableSelect'))$('#tableSelect').onchange=async e=>{
   if(!e.target.value)return;
   const text='SELECT * FROM "'+t.tables[Number(e.target.value)].replaceAll('"','""')+'" LIMIT 30';
   try{
    const data=await api('query',{name:k,sql:text});
    if(dlg.open&&e.target===$('#tableSelect'))await sqlForm(k,text,data)
   }catch(error){$('#problem').textContent=error.message}
 }
}
function publishNotice(){
 const s=state.sites[selected];
 return s.upstream?'不改变反向代理':s.enabled?'保存后切换线上版本':'保存后仍保持暂停'
}
// Hash bounded slices, then send only blocks not already verified by this panel.
async function stageFiles(batch,ready){
 const chunk=2*1024**2,items=[],parts=new Map();
 const meter=document.createElement('div');
 meter.className='transmit';
 meter.innerHTML='<div><span class="opsUploadStatus" role="status" aria-atomic="true">正在校验文件…</span></div><button type="button">暂停上传</button>';
 $('.actions').prepend(meter);
 const text=meter.querySelector('.opsUploadStatus'),pause=meter.querySelector('button');
 let paused=false,controller;
 pause.onclick=()=>{paused=true;pause.disabled=true;controller?.abort()};
 function guard(){
  if(paused)throw Object.assign(Error('上传已暂停，网站未更改。'),{paused:true});
  if(!ready())throw Error('当前页面或站点版本已变化，请刷新核对')
 }
 try{
  if(!globalThis.crypto?.subtle)throw Error('当前浏览器缺少文件校验能力，请使用支持 HTTPS 的现代浏览器');
  for(const {name,dir,replace,file} of batch){
   const blocks=[];
   text.textContent='校验文件 '+(items.length+1)+' / '+batch.length;
   for(let offset=0;offset<file.size;offset+=chunk){
    guard();
    const part=file.slice(offset,offset+chunk);
    const digest=await crypto.subtle.digest('SHA-256',await part.arrayBuffer());
    const key=Array.from(new Uint8Array(digest),x=>x.toString(16).padStart(2,'0')).join('');
    blocks.push(key);parts.set(key,part)
   }
   items.push({name,dir,replace,size:file.size,blocks})
  }
  guard();
  const hashes=[...parts.keys()],present=[];
  if(hashes.length)text.textContent='核对已暂存分块…';
  for(let i=0;i<hashes.length;i+=48){
   guard();present.push(...(await api('blockcheck',{hashes:hashes.slice(i,i+48)})).present);
  }
  const total=batch.reduce((n,x)=>n+x.file.size,0);
  for(const hash of present)parts.delete(hash);
  let sent=total-[...parts.values()].reduce((n,x)=>n+x.size,0);
  const resumed=present.length>0;
  for(const [hash,part] of parts){
   guard();
   text.textContent=(resumed?'续传':'上传')+' · '+Math.floor(sent/total*100)+'% · '+size(sent)+' / '+size(total);
   controller=new AbortController();
   const timer=setTimeout(()=>controller.abort(),60000);
   try{
    const response=await fetch('/api/blockput',{method:'POST',headers:{'Content-Type':'application/octet-stream','X-Ops-CSRF':session.csrf,'X-Ops-Hash':hash},body:part,signal:controller.signal});
    if(response.status===401){login('会话已过期，登录后重新选择原文件可续传。');throw Error('会话已结束')}
    const data=await response.json();
    if(!response.ok)throw Error(data.error||'分块暂存失败');
    if(data.hash!==hash||data.size!==part.size)throw Error('分块回执不一致');
    sent+=part.size
   }catch(e){
    guard();
    throw Error((e instanceof TypeError||e.name==='AbortError'||e.name==='SyntaxError'?'传输中断':e.message)+'。已确认的分块可续传，网站尚未更改。')
   }finally{clearTimeout(timer)}
  }
  guard();
  return items
 }finally{meter.remove()}
}
async function downloadSQLite(name){
 const data=await api('dbticket',{name,release:state.db[name]});
 if(!/^\/_download\/[a-f0-9]{64}$/.test(data?.url))throw Error('未取得数据库下载链接');
 const a=document.createElement('a');a.href=data.url;a.download=name+'.sqlite3';
 document.body.append(a);a.click();a.remove()
}
function openSQLiteImport(site=''){
 const previous=state.v,limit=databaseImportLimit();
 modal(title('导入 SQLite','选择无需 WAL 的完整数据库文件，不会覆盖现有库。'+(limit===null?'':'单次导入最多 '+size(limit)+'。'))+idInput('数据库标识')+dbSiteField(state.sites?.[site]?site:'')+
  '<label>数据库文件<input id="sqliteUpload" type="file" name="file" accept=".sqlite,.sqlite3,.db,application/vnd.sqlite3" required></label><small id="sqliteUploadSize" aria-live="polite"></small>',
  async v=>{
   const file=v.file;
   if(!file?.name||file.size<512)throw Error('请选择至少 512 字节的 SQLite 文件');
   if(limit!==null&&file.size>limit)throw Error('单次导入最多 '+size(limit)+'，不是数据库的长期容量上限');
   if(Object.hasOwn(state.db||{},v.name))throw Error('这个数据库标识已存在，不会覆盖');
   const f=$('#sqliteUpload'),valid=()=>auth&&state.v===previous&&f.isConnected;
   const [item]=await stageFiles([{file,name:file.name,dir:'',replace:false}],valid);
   if(!valid())throw Error('站点配置已变化，请刷新后继续');
   await api('importdb',{name:v.name,site:v.site||'',transfer:'blocks',size:item.size,blocks:item.blocks});
   return 'SQLite 已校验并导入'
  },'导入')
 const field=$('#sqliteUpload');
 field.onchange=()=>{$('#sqliteUploadSize').textContent=field.files?.[0]?size(field.files[0].size):''}
}
async function downloadFile(file){
 const data=await api('fileticket',file);
 if(!/^\/_download\/[a-f0-9]{64}$/.test(data?.url))throw Error('未取得有效下载链接');
 const a=document.createElement('a');a.href=data.url;a.download=leaf(file.path);
 document.body.append(a);a.click();a.remove()
}
function planUploads(batch,base,existing){
 const known=new Map(existing.map(f=>[f.path,f])),taken=new Set(),additions=new Set(),encoder=new TextEncoder();
 let total=0,replaced=0;
 const rows=batch.map(item=>{
  const {file,name,dir,replace}=item;
  const full=joinPath(dir?joinPath(base,dir):base,name),parts=full.split('/');
  const old=known.get(full),duplicate=taken.has(full);
  total+=file.size;
  let error='',clash=false,canReplace=false;
  if(parts.some(p=>!p||p.startsWith('.')||/[\\\x00-\x1f]/.test(p))||name.includes('/'))error='不支持隐藏文件或特殊路径';
  else if(parts.length>16||parts.some(p=>encoder.encode(p).length>180)||encoder.encode(full).length>=512)error='名称过长或目录超过 16 层';
  else if(file.size>siteFileUploadMax)error='单个文件超过 '+size(siteFileUploadMax);
  else{
   for(let i=1;i<parts.length;i++){
    const parent=parts.slice(0,i).join('/');
    if(taken.has(parent)||known.has(parent)&&!known.get(parent).dir){error='上级目录与文件同名';break}
    if(!known.has(parent))additions.add(parent)
   }
   if(!error){
    if(duplicate||old?.dir||!old&&additions.has(full)){
     error=duplicate?'队列内重名':'与目录重名';clash=true
    }else if(old){
     canReplace=true;
     if(replace){replaced++}
     else{error='已存在 · '+size(old.size);clash=true}
    }else additions.add(full)
   }
  }
  taken.add(full);
  return {full,error,clash,canReplace}
 });
 const error=total>siteFileUploadMax?'超过 '+size(siteFileUploadMax)+' 上限 '+size(total-siteFileUploadMax)+'，请分批上传':known.size+additions.size>3000?'站点最多 3000 项，含目录':'';
 return {rows,total,replaced,error,ready:batch.length>0&&batch.length<=32&&!error&&!rows.some(r=>r.error)}
}
function freeName(name,used){
 const dot=name.lastIndexOf('.'),stem=dot>0?name.slice(0,dot):name,ext=dot>0?name.slice(dot):'';
 let n=2,next;
 do{next=stem+'-'+(n++)+ext}while(used.has(next));
 return next
}
function uploadFiles(dropped=[]){

 const dest=fileContext(folder),site=state.sites[selected],previous=state.v,batch=[];
 const target=site.domains[0]+' / '+(folder?folder+'/':'');
 const action=site.upstream||!site.enabled?'上传':'上传并发布';
 const tool=(op,label,content=label)=>'<button type="button" data-batch="'+op+'" aria-label="'+h(label)+'">'+content+'</button>';
 modal('<section id="basket">'+title('上传文件')+
  '<div class="basketPath">'+glyph('folder')+'<bdi>'+h(target)+'</bdi></div>'+
  '<input type="file" hidden multiple id="addFiles"><input type="file" hidden multiple webkitdirectory id="addFolder">'+
  '<div class="basketPickers"><button type="button" id="dropZone" aria-describedby="basketLimits">'+glyph('upload')+'<span><b>选择文件</b><small>添加单个或多个文件</small></span></button>'+
  '<button type="button" id="folderPick" aria-describedby="basketLimits">'+glyph('folder')+'<span><b>选择文件夹</b><small>保留子目录结构</small></span></button></div>'+
  '<small id="basketLimits">每批最多 32 项 · 单个文件和每批最多 '+size(siteFileUploadMax)+'</small>'+
  '<div class="basketActions"><small id="basketCount" aria-live="polite"></small>'+
   tool('clear','清空')+'</div><div id="queue"></div>'+
  '<label class="inline" id="replaceBox" hidden><input type="checkbox" id="replaceOK"><span></span></label>'+
  '<button type="button" id="locateIssue" hidden></button><small class="basketFooter">'+h(publishNotice())+'。整批生成一个版本。中断后重新选择原文件可续传，分块最多暂存 24 小时。</small></section>',
  async()=>{
   const plan=planUploads(batch,dest.path,inventory);
   if(!plan.ready||plan.replaced&&!confirm.checked)throw Error('请先处理队列中的提示');
   const valid=()=>auth&&state.v===previous&&root.isConnected&&selected===dest.name;
   if($('#panel').dataset.retry){
    const status=await api('overview',{section:'files'});
    if(!valid()||status.v!==previous)throw Error('站点版本已变化。请刷新后核对已发布的文件。')
   }
   submit.textContent='正在上传…';
   let items;
   try{items=await stageFiles(batch,valid)}
   catch(e){if(root.isConnected)$('#panel').dataset.retry='true';throw e}
   if(!valid())throw Error('当前版本已变化，请刷新后重新选择');
   submit.textContent='提交版本…';
   const receipt=await sendAsset('put',{...dest,items,transfer:'blocks',confirmReplace:confirm.checked});
   if(!receipt?.release||!receipt.v||receipt.count!==batch.length)throw Error('未收到完整回执，请刷新核对站点版本');
   fileQuery='';recentUpload={...receipt,previous,path:dest.path,paths:new Set(plan.rows.map(r=>r.full))};
   return '已上传 '+receipt.count+' 个文件 · '+(site.upstream?'代理未改变':site.enabled?'已发布':'网站仍暂停')
  },action);
 const root=$('#basket'),queue=$('#queue'),submit=$('#submit'),confirm=$('#replaceOK'),picker=$('#addFiles'),directory=$('#addFolder'),zone=$('#dropZone');
 const ready=plan=>{submit.disabled=!plan.ready||!!plan.replaced&&!confirm.checked};
 function paint(note=''){
  const plan=planUploads(batch,dest.path,inventory);
  confirm.checked=false;
  $('#replaceBox').hidden=!plan.replaced;
  $('#replaceBox span').textContent='确认替换 '+plan.replaced+' 个已有文件，原版保留在历史中';
  $('#basketCount').textContent=plan.total>siteFileUploadMax?'超出 '+size(plan.total-siteFileUploadMax):batch.length?batch.length+' 项 · '+size(plan.total):'';
  $('#basketCount').classList.toggle('attention',!!plan.error);
  $('[data-batch="clear"]').hidden=!batch.length;
  zone.classList.toggle('compactPick',!!batch.length);
  zone.querySelector('b').textContent=batch.length?'继续添加文件':'选择文件';
  queue.innerHTML=plan.rows.map((r,i)=>{
   const f=batch[i],label=joinPath(f.dir,f.name);
   const actions=(r.clash?tool('copy','另存副本'):'')+(r.canReplace?tool('replace',f.replace?'取消替换':'替换'):'');
   return '<div class="queued'+(r.error?' needsFix':'')+'" data-index="'+i+'"><div class="queueItem">'+glyph(fileIcon(f.name))+
    '<span><bdi>'+h(label)+'</bdi><small>'+size(f.file.size)+(f.name!==f.file.name?' · 已改名':'')+'</small></span>'+
    tool('remove','移除 '+label,glyph('close'))+'</div>'+
    (r.error||actions?'<div class="queueIssue"><small>'+h(r.error||'将替换原文件')+'</small>'+actions+'</div>':'')+'</div>'
  }).join('');
  const issues=plan.rows.filter(r=>r.error).length,jump=$('#locateIssue');
  jump.hidden=!issues;
  jump.textContent=issues+' 项待处理 · 定位问题';
  jump.onclick=()=>queue.querySelector('.needsFix')?.scrollIntoView({block:'nearest'});
  $('#problem').textContent=note||plan.error;
  if(note||plan.error)$('#problem').scrollIntoView({block:'nearest'});
  confirm.onchange=()=>ready(plan);
  submit.textContent=$('#panel').dataset.retry?'核对并重试':action+(batch.length?' · '+batch.length:'');
  ready(plan)
 }
 function add(files){
  if(!files.length)return;
  if(batch.length+files.length>32){paint('本次未添加：最多 32 个文件，请分批或发布 ZIP。');return}
  for(const file of files)batch.push({file,dir:parentDir(file.webkitRelativePath||''),name:file.name,replace:false});
  paint();
  const invalid=queue.querySelector('.needsFix');
  queue.scrollTop=invalid?Math.max(0,invalid.offsetTop-queue.firstElementChild.offsetTop):queue.scrollHeight
 }
 picker.onchange=directory.onchange=e=>{add(e.target.files);e.target.value=''};
 zone.onclick=()=>picker.click();
 $('#folderPick').hidden=!('webkitdirectory' in directory);
 $('#folderPick').onclick=()=>directory.click();
 root.onclick=e=>{
  const b=e.target.closest('[data-batch]');if(!b)return;
  const op=b.dataset.batch,index=Number(b.closest('[data-index]')?.dataset.index),item=batch[index];
  if(op==='clear')batch.length=0;
  if(op==='remove')batch.splice(index,1);
  if(op==='replace')item.replace=!item.replace;
  if(op==='copy'){
   const dir=item.dir?joinPath(dest.path,item.dir):dest.path;
   const used=new Set(inventory.filter(f=>f.parent===dir).map(f=>f.name));
   for(const f of batch)if(f.dir===item.dir)used.add(f.name);
   item.name=freeName(item.name,used);item.replace=false
  }
  const top=queue.scrollTop;paint();queue.scrollTop=top;
  (queue.children[index]?.querySelector('[data-batch="replace"]')||zone).focus({preventScroll:true})
 };
 root.ondrop=e=>{
  if(Array.from(e.dataTransfer.items).some(x=>x.webkitGetAsEntry?.()?.isDirectory)){
   $('#problem').textContent='请用“选择文件夹”保留目录结构，或选择多个文件。';return
  }
  add(e.dataTransfer.files)
 };
 if(dropped.length)add(dropped);else paint()
}
function fileTools(f){
 const k=f.path,details=f.dir?'目录':size(f.size)+' · '+stamp(f.modified);
 const open=f.dir?button('打开','folder',k):fileIcon(k)==='image'&&f.size<=12*1024**2?button('预览','image',k):f.size<=524288&&fileIcon(k)!=='archive'?button('编辑','edit',k):'';
 modal(title(f.name,'/'+k)+row(details,'',open+button(f.dir?'下载 ZIP':'下载','download-file',k))+
  (f.parent!==folder?row('所在目录','/'+h(f.parent),button('定位','folder',f.parent)):'')+
  row('整理','复制或移动到站内其他目录。',button('复制','copy',k)+button('移动 / 改名','move',k))+
  row('移除','仅限单个文件或空目录。',button('移除','remove',k,'danger')))
}
function transfer(op,f){
 const copy=op==='copy',source=fileContext(f.path);
 const choices=['',...dirs.map(d=>d.path).filter(p=>!f.dir||(p!==f.path&&!p.startsWith(f.path+'/')))];
 const last=f.dir?-1:f.name.lastIndexOf('.');
 let suggestion=f.name;
 if(copy){
  suggestion=last>0?f.name.slice(0,last)+'-副本'+f.name.slice(last):f.name+'-副本';
  const used=new Set(inventory.filter(x=>x.parent===f.parent).map(x=>x.name));
  if(used.has(suggestion))suggestion=freeName(suggestion,used)
 }
 modal(title(copy?'复制':'移动或重命名',source.name+' / '+source.path)+
  '<label>目标目录<select name="dest">'+choices.map(p=>option(p,p?'/'+p:'根目录 /',f.parent)).join('')+'</select></label>'+
  input('新名称','leaf',suggestion,'required autocomplete="off"'),async v=>{
   if(!v.leaf.trim()||/[\\/]/.test(v.leaf))throw Error('请填写文件或目录名称，不要包含路径');
   const target=joinPath(v.dest,v.leaf);
   if(target===f.path)throw Error('名称与目录都没有变化');
   if(inventory.some(x=>x.path===target))throw Error('目标目录已有同名文件或目录，请更换名称');
   await api(op,{...source,target});folder=v.dest;fileQuery='';
   return copy?'已复制到目标目录':'已保存，原版本可回滚'
  },copy?'复制':'保存')
}
async function textEditor(file){
 const k=file.path,id=serial;
 let text='',bom=false,crlf=false;
 if(k){
  const f=await api('read',file);if(id!==serial)return;
  const raw=bytes(f.content);
  if(raw.length>524288)throw Error('在线编辑上限 '+size(524288));
  try{text=new TextDecoder('utf-8',{fatal:true}).decode(raw);if(text.includes('\0'))throw Error()}catch{throw Error('仅支持 UTF-8 文本，请通过更多操作下载原文件')}
  bom=raw[0]===239&&raw[1]===187&&raw[2]===191;
  crlf=text.includes('\r\n')&&!text.replaceAll('\r\n','').includes('\n')
 }
 modal(title(k?'编辑文件':'新建文本文件',file.name+' / '+(k||folder)+' · UTF-8 · '+publishNotice())+
  (k?'':input('文件名','path','','required autocomplete="off"'))+
  area('文件内容','body','','spellcheck="false" autocapitalize="off" autocomplete="off" class="code editor"')+
  '<div class="editInfo"><small id="editcount"></small><small id="editState" role="status"></small></div>',async v=>{
    const raw=encode(field.value);
    if(k&&field.value===field.defaultValue)return '内容没有变化';
    if(raw.length>524288)throw Error('编辑内容超过 '+size(524288));
    await api('put',{...file,path:k||joinPath(folder,v.path),replace:!!k,content:b64(raw)});
    fileQuery='';if(k)folder=parentDir(k);return '已保存新版本'
  },'保存版本');
 const field=form.elements.body,encode=s=>new TextEncoder().encode((bom?'\ufeff':'')+(crlf?s.replaceAll('\n','\r\n'):s));
 field.defaultValue=text.replace(/\r\n?/g,'\n');field.value=field.defaultValue;
 field.oninput=()=>{
  const length=encode(field.value).length,changed=!k||field.value!==field.defaultValue;
  $('#editcount').textContent=(field.value.match(/\n/g)||[]).length+1+' 行 · '+size(length)+' / '+size(524288)+' · '+(crlf?'CRLF':'LF')+(bom?' · BOM':'');
  $('#editState').textContent=length>524288?'超出大小限制':!changed?'未修改':'未保存';
  $('#editState').classList.toggle('attention',changed);
  $('#submit').disabled=!changed||length>524288
 };
 field.onkeydown=e=>{
  if((e.ctrlKey||e.metaKey)&&e.key.toLowerCase()==='s'&&!e.isComposing){
   e.preventDefault();if(!$('#submit').disabled)form.requestSubmit()
  }
 };
 field.oninput()
}
async function act(op,k,trigger){
 if(op.startsWith('db-'))return dbUI.act(op,k);
 if(op.startsWith('fleet-'))return fleetUI.act(op,k);
 const file=selected&&state.sites[selected]?fileContext(k):null;
 switch(op){

 case 'faulttab':if(!['open','recovered','done'].includes(k)||!state.monitor)return;incidentFilter=k;view.innerHTML=incidentPage(state.monitor);$('.faultTabs [aria-pressed=true]').focus({preventScroll:true});return;
 case 'recovery':await navigate('incidents');if(page==='incidents'&&state.monitor){incidentFilter='recovered';view.innerHTML=incidentPage(state.monitor)}return;
 case 'faultbadge':return ops101ClearBadge();
 case 'fault':return openIncident(k);
 case 'faultlog':return relatedLog(k);
 case 'processusage':return showProcessUsage();
 case 'unitlog':return relatedLog(k,true);
 case 'svc':return previewService(k);
 case 'ttyrequest':return requestPTY();
 case 'menu':return menu($('#veil').hidden);
 case 'jump':return launchSearch();
 case 'chart':{
  chartTab=k;$$('[data-act="chart"]').forEach(b=>b.setAttribute('aria-pressed',String(b.dataset.value===k)));
  $('#hostHistory').hidden=k==='disk';
  $('#hostDiskWindow').hidden=k!=='disk';
  $('#trend').innerHTML=trend();return
 }
 case 'nav':return navigate(k);
 case 'refresh':return refresh(page==='files'&&trigger?.closest('#view .empty')?selected:'');
 case 'issues':{
  const pending=systemIssues(state);
  return modal(title('待处理事项',stamp(state.metrics.time)+' · 主机、证书、备份和定时任务')+
   (pending.length?pending.map(issueButton).join(''):'<p>暂未发现待处理事项。</p>'))
 }
 case 'site':return siteForm(k);
 case 'runtime':return siteForm(k,true);
 case 'clearcerts':certQuery=certFilter='';view.innerHTML=certificatePage(state);return;
 case 'clearSites':siteQuery=siteFilter='';view.innerHTML=sitePage();return;
 case 'sitetls':{
  const s=state.sites[k];
  return modal(title(k+' · 域名与证书','已启用自动 HTTPS 的新域名会在解析通过后申请证书并自动续签；已有外部证书保留。')+
   s.domains.map((d,i)=>{
    const c=state.certs.items.find(x=>x.domain===d);
    return row(h(d)+' '+tag(i?'别名':'主域名'),c?h(c.type+' · '+certHint(c)[0]):'等待首次验证',button('诊断','diagnose',d)+(c?button('证书','certinfo',d):''))
   }).join('')+row('域名设置','首行是主域名，可按行添加、调整或移除域名。',button('编辑域名','site',k)))
 }
 case 'sitesdirectory':
  return opsSiteFocusTransition(managedSite,trigger,true);
 case 'siteops':
  if(!Object.hasOwn(state.sites,k))return refresh();
  if(page==='sites'&&trigger?.closest('#siteRows'))return opsSiteFocusTransition(k,trigger,false);
  managedSite=k;return navigate('sites');
 case 'site-cert-status':
  if(state.certs?.items.some(c=>c.domain===k))return act('certinfo',k);
  return act('diagnose',k);
 case 'toggleSite':{
  const s=state.sites[k];
  return confirmOp((s.enabled?'暂停':'启用')+k,'仅影响此站点的路由和应用进程。暂停期间，新的自动 HTTPS 签发与续签暂停，现有证书保留。','site',{name:k,edit:true,enabled:!s.enabled,domains:s.domains,upstream:s.upstream,runtime:kindOf(s),health:s.health||'/'})
 }
 case 'access':return showLog(k);
 case 'diagnose':return diagnoseDomain(k);
 case 'relaunch':return confirmOp('重启 '+k,'将以同一套代码启动新进程，检查通过后再替换旧进程。临时文件不会继承。','relaunch',{name:k},'重启');
 case 'job':return jobForm(k);
 case 'deploy':return deployForm(k);
 case 'deploy-managed':return deployForm(k,true);
 case 'probe':{
  const t=state.sites[k],p=await api('apphealth',{name:k});
  const verdict={paused:'站点已暂停',empty:'还没有发布内容',application:'应用检查未通过，请查看应用日志',gateway:'本机网关检查未通过',ready:'本机访问检查通过'}[p.stage]||'未取得检查结果';
  const status=x=>x?'HTTP '+x:'未连接';
  const latency=(code,ms)=>code&&Number.isFinite(ms)?' · '+ms+' ms':'';
  return modal(title(k+' · 站点诊断',verdict+' · '+stamp(p.checked))+
   row('本机网关首页',formatKind(t)+latency(p.gateway.code,p.gateway.ms),tag(status(p.gateway.code),p.gateway.code>=400||!p.gateway.code))+
   (p.appChecked?row('应用检查 '+h(p.health),'本机运行环境'+latency(p.appCode,p.appMs),tag(status(p.appCode),p.appCode>=400||!p.appCode)):'')+
   t.domains.map(d=>row(h(d),h(state.certs.items.find(i=>i.domain===d)?.policy||'待检查'),button('解析与证书','diagnose',d))).join('')+
   '<p>网关检查只测试本机路由，不代表该域名已经对公网开放。</p>')
 }
 case 'sitecheckpoint':{
  const current=state.sites?.[k],version=state.v,route=serial;
  if(!ops88CanCheckpoint(current))return;
  const release=current.release,display=ops75Code(current);
  let attempted=false;
  modal(title('保存本站恢复点？','登记当前版本的网站文件和配置，不修改正在运行的网站，不备份归属数据库。')+
   row('当前版本',h(display))+'<p>当前版本不占用 3 份历史备份，切换版本后才可能成为可回滚点。</p>'+
   '<span data-ops88-checkpoint></span>',async()=>{
    const marker=$('[data-ops88-checkpoint]'),s=state.sites?.[k];
    if(attempted||!marker?.isConnected||route!==serial||state.v!==version||
       !ops88CanCheckpoint(s)||s.release!==release)throw Error('请刷新核对当前版本和恢复点，再提交。');
    attempted=true;
    const receipt=await api('sitecheckpoint',{name:k,release});
    if(!dlg.open||!marker.isConnected||route!==serial)return false;
    if(receipt?.release!==release||!/^[a-f0-9]{24}$/.test(receipt.id||'')||
       !Number.isSafeInteger(receipt.when)||receipt.when<=0||receipt.when>253402300799||typeof receipt.changed!=='boolean')
     throw Error('恢复点结果待确认，请刷新核对，不要重复提交。');
    modal(title(receipt.changed?'恢复点已保存':'当前版本已有恢复点',
     '当前版本不会另外占用一份历史备份。')+
     row('登记时间',h(stamp(receipt.when))+' · '+h(display))+
     button('查看备份 / 回滚','versions',k,'quiet'));
    return false
   },'确认保存');
   return
 }
 case 'versions':{
  const versions=await api('versions',{name:k}),current=state.sites[k];
  const detail=(s,t,actions,kind='')=>row('<span class="ops75VersionCode">'+h(ops75Code(s))+'</span><span class="ops75HistoryMeta"> · '+formatKind(s)+' · '+size(s.size)+'</span>',
   ops75PublicationTime(s)+'记录 '+stamp(t)+' · '+h(siteStatus(s))+'<br>'+h(s.domains.join(' / '))+(kind==='checkpoint'?' · 已保存恢复点':kind==='publication'?' · 历史发布':''),actions);
  return modal(title(k+(current.upstream?' · 历史版本':' · 网站备份与回滚'),versions.length?'仅回滚该站点的文件、域名和运行设置，不影响其他站点。':'暂无其他版本')+
   ops88SiteBackup(current,versions)+
   (ops88CanCheckpoint(current)?'<div class="ops88CheckpointTools">'+button('保存当前恢复点','sitecheckpoint',k,'quiet')+'</div>':'')+
   detail(current,current.changed,tag('当前'))+ops76.list('siteVersions',versions,'搜索历史版本、域名或日期',
    v=>[ops75Code(v.site),v.site.release,v.when?stamp(v.when):'',v.when?day(v.when):'',...v.site.domains,formatKind(v.site),siteStatus(v.site)].join(' '),
    v=>detail(v.site,v.when,button('回滚','siteback',k+':'+v.v),v.kind),{scope:k}))
 }
 case 'siteback':{
  const [name,from]=k.split(':'),versions=await api('versions',{name});
  const target=versions.find(v=>v.v===from)?.site;
  if(!target)throw Error('历史版本已更新，请刷新');
  return modal(title('回滚 '+name,'当前版本会保留。仅更新本站的域名、运行状态与文件。')+
   row('目标版本 <span class="ops75VersionCode">'+h(ops75Code(target))+'</span>',formatKind(target)+' · '+size(target.size),tag(siteStatus(target)))+
   row('目标域名',h(target.domains.join(' / '))),async()=>{
    await api('siteback',{name,from});if(name===selected)resetFiles();return '已恢复站点版本'
   },'确认回滚')
 }
 case 'uploadroot':case 'openfiles':{
  dlg.close();
  if(state.sites?.[k]?.upstream){managedSite=k;return navigate('sites')}
  await navigate('files',false,k);
  if(op==='uploadroot'&&page==='files'&&selected===k&&$('.filepanel')&&!dlg.open)uploadFiles();
  return
 }
 case 'create':return modal(title('新建',selected+' / '+folder)+row('文件夹','在当前目录新建文件夹',button('新建目录','mkdir'))+row('文本文件','UTF-8 · 最多 '+size(524288),button('新建文件','edit')));
 case 'dirtools':return modal(title(selected+' · 目录操作',folder?'/'+folder:'站点根目录')+
   row('发布目录',size(state.sites[selected].size),button('下载整站','exportsite',selected))+
   row('站点版本','可单独回滚本站。',button('历史版本','versions',selected))+
   row('网站管理','绑定域名与运行环境',button('设置','site',selected)));
 case 'tree':return modal(title('切换目录',selected)+treeMenu());
 case 'folder':return goFolder(k);
 case 'fileops':return fileTools(inventory.find(f=>f.path===k));
 case 'copy':case 'move':return transfer(op,inventory.find(f=>f.path===k));
 case 'exportsite':return download(await api('exportsite',{name:k,release:state.sites[k].release}));
 case 'sortFiles':reverseSort=k===fileSort&&!reverseSort;fileSort=k;$('#fileSort').value=k;return repaintFiles();
 case 'dismissUpload':recentUpload=null;$('.uploadDone')?.remove();return repaintFiles();
 case 'selectmode':checking=!checking;marked.clear();view.innerHTML=filePanel();alignPath();$('[data-act="selectmode"]')?.focus({preventScroll:true});return;
 case 'clearMarks':marked.clear();repaintFiles();$('[data-act="checkpage"]:not(:disabled),.selectmode')?.focus({preventScroll:true});return;
 case 'checkpage':{
  const boxes=$$('[data-mark]');if(!boxes.length)return;
  const remove=boxes.every(b=>b.checked);
  for(const b of boxes){
   if(remove)marked.delete(b.dataset.mark);
   else if(marked.size<100)marked.add(b.dataset.mark)
  }
  if(!remove&&boxes.some(b=>!marked.has(b.dataset.mark)))toast('一次最多选择 100 项');
  repaintFiles();$('[data-act="checkpage"]')?.focus({preventScroll:true});return
 }
 case 'pack':{
  if(!marked.size)throw Error('请先选择要下载的文件或目录');
  const bundle=await api('exportsite',{...fileContext(''),paths:[...marked]});
  download(bundle);return
 }
 case 'clearFiles':fileQuery='';$('#fileSearch').value='';repaintFiles();$('#fileSearch').focus();return;
 case 'mkdir':return modal(title('新建目录',selected+' / '+folder)+input('目录名称','name','','required autocomplete="off"'),
  async v=>{await api('mkdir',fileContext(joinPath(folder,v.name)));fileQuery='';return '已创建目录'},'创建');
 case 'upload':{
  if(!$('.filepanel'))throw Error('请等目录读取完成再上传');
  return uploadFiles()
 }
 case 'edit':return textEditor(file);
 case 'image':{
  const id=serial,asset=await api('read',file);
  if(id!==serial)return;
  const mime=k.split('.').pop().toLowerCase().replace(/^jpg$/,'jpeg');
  if(!['png','jpeg','webp','gif','avif'].includes(mime))throw Error('请下载查看该文件');
  modal(title(leaf(k),selected+' / '+k)+'<img class="preview" alt="'+h(k)+'" src="data:image/'+mime+';base64,'+h(asset.content)+'">'+
   row('原始图片','',button('下载','download-file',k)));
  $('.preview').onerror=()=>$('#problem').textContent='浏览器未能显示该图片，请下载查看。';return
 }
 case 'remove':return confirmOp('移除 '+leaf(k),selected+' / '+k+' · 仅移除单个文件或空目录，之前的版本可从站点历史中恢复。',op,file,'确认移除');
 case 'download-file':{
  const f=inventory.find(x=>x.path===k);
  if(f?.dir)return download(await api('exportsite',{...fileContext(''),paths:[k]}));
  return downloadFile(file)
 }
 case 'download':return download(await api(op,{name:k}));
 case 'exportdb':return downloadSQLite(k);
 case 'importdb':return openSQLiteImport(k);
 case 'newdb':return modal(title('新建 SQLite 数据库')+idInput('数据库标识')+dbSiteField(state.sites?.[k]?k:''),async v=>api('newdb',{name:v.name,site:v.site||''}),'创建');
 case 'dbbind':{
  const release=state.db[k];
  if(!release)return;
  return modal(title('数据库归属','只更改网站绑定，不移动或覆盖库文件。')+row(h(k),'版本 '+h(release.slice(0,8)))+dbSiteField(state.dbSites?.[k]||''),
    async v=>{await api('dbbind',{name:k,release,site:v.site||''});return '已更新数据库归属'},'保存')
 }
 case 'sql':return sqlForm(k);
 case 'togglejob':{
  const j=state.jobs[k];
  return confirmOp((j.enabled?'暂停':'启用')+'任务 · '+k,
   j.enabled?'保留计划和执行记录，暂停自动执行。':scheduleInfo(j).label+' · 北京时间。启用后从下一个时间点开始。',
   'job',{...j,name:k,enabled:!j.enabled},j.enabled?'暂停':'启用')
 }
 case 'jobhistory':return jobHistory(k);
 case 'run':return modal(title('立即运行 '+k,taskKinds[state.jobs[k].kind]+' · 手动运行失败不自动重试。'+(taskDue(state.jobs[k],state.jobPlans?.[k],state.checked).retrying?'本次将替代待执行的重试。':'')),async()=>{const r=await api('run',{name:k});return r.status},'运行');
 case 'unjob':return confirmOp('移除 '+k,'停用并移除定时任务，保留现有备份。',op,{name:k},'移除');
 case 'retire':return modal(title('移除网站 '+k,'将解绑该网站所有域名。建议先备份，整体回滚也会影响其他站点。')+
   input('输入站点标识确认','confirm','','required autocomplete="off"'),v=>{
    if(v.confirm!==k)throw Error('站点标识不匹配');return api('retire',{name:k})
   },'确认移除');
 case 'installation':return copySetup();
 case 'agent-signing':{
  if(page!=='link')return;
  const id=serial,data=await agentRequest();
  if(auth&&page==='link'&&id===serial&&!dlg.open)return modal(signingView(data,Math.floor(Date.now()/1000)));
  return
 }
 case 'agent-permissions':case 'agentreadd':case 'agentpolicy':case 'agentstop':case 'agentdelete':case 'agentcreate':case 'agentname':case 'agentinvite':case 'agentcancel':case 'agentapprove':case 'agentrevoke':case 'agentaudit':case 'archiveaudit':case 'clientaudit':return clientAction(op,k);
 case 'checkdot':{
  const message='请用已安装的 Openaige OPS 私有插件调用 openaige_signing_status 和 openaige_ops_probe_https。核实工具列表包含 openaige_pair 与 openaige_metrics，报告签名是否就绪、HTTP 状态、登录页是否验证通过及完整公钥指纹。只检查，不生成、不索取、不提交配对码。';
  try{
   await navigator.clipboard.writeText(message);
   if(dlg.open&&$('#checkDotNote'))$('#checkDotNote').textContent='已复制，请发给原 Dot。';
   else toast('已复制检查指令，不含任何凭据')
  }catch{return modal(title('复制给你的 Dot')+area('检查指令','message',message,'readonly'))}
  return
 }
 case 'copypair':{
  const field=$('#pairCode');
  if(!field||!field.value||inviteCode?.id!==k)return refresh();
  try{await navigator.clipboard.writeText(field.value);toast('已复制，仅提交给选定的智能体')}
  catch{field.focus();field.select();toast('请长按或使用复制快捷键')}
  return
 }
 case 'linkgrant':return modal(title('登记 Dot 只读公钥','仅粘贴原私有 MCP 签名端生成的 oa1pub_ 公钥。此处不需要私钥、密码或 API Key。')+
  input('Ed25519 公钥','publicKey','','required autocomplete="off" autocapitalize="none" spellcheck="false" maxlength="71" pattern="oa1pub_[a-f0-9]{64}"'),async v=>{
   const raw=Uint8Array.from(v.publicKey.slice(7).match(/../g),x=>parseInt(x,16));
   const fingerprint=Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',raw)),b=>b.toString(16).padStart(2,'0')).join('');
   modal(title('核对公钥指纹','核对原私有 MCP 的指纹后再确认。确认后启用现有 443 的签名入口，仅可读主机指标，无部署、证书、备份或命令执行权限。')+
    row('SHA-256',h(fingerprint))+input('输入「只读」以确认','confirm','','required pattern="只读"'),
    q=>api(op,{id:k,publicKey:v.publicKey,confirm:q.confirm}),'确认授权')
  },'核对指纹');
 case 'browserssh':return openBrowserSSH();
case 'hostopen':return openHostTerminal();
 case 'hostretry':
  dlg.addEventListener('close',()=>openHostTerminal().catch(e=>toast(e.message)),{once:true});
  dlg.close();return
 case 'hostkey':
  if(state.lab?.host&&$('#hostFrame')&&location.hostname==='127.0.0.1'){
   await api('hostkey',{key:k,generation:$('#hostRoom').dataset.generation});$('#hostFrame')?.contentDocument?.querySelector('textarea')?.focus()
  }
  return
 case 'copydiagnostics':{
  if(page!=='diag'||!state.units)return;
  const text=diagnosticText(state);
  try{await navigator.clipboard.writeText(text);toast('已复制摘要，不含地址、授权编号和凭据')}
  catch{return modal(title('运行摘要','长按或选中复制。')+area('摘要','report',text,'readonly'))}
  return
 }
 case 'copyversion':case 'copygrant':{
  const label=op==='copyversion'?'版本号':'授权编号';
  try{await navigator.clipboard.writeText(k);toast('已复制'+label)}
  catch{return modal(title('长按或选中复制')+input(label,'copiedValue',k,'readonly'))}
  return
 }
 case 'fingerprint':return modal(title('公钥指纹 · SHA-256')+row('Ed25519',h(k)));
 case 'receipt':return modal(title('任务回执 · SHA-256','由登记的公钥验签，覆盖完整指标响应与一次性挑战值。')+row('指标读取',h(k)));
 case 'certinfo':{
  const c=state.certs.items.find(x=>x.domain===k);
  if(!c)return modal(title('证书状态已变化','请刷新后再查看。'));
  return modal(title(k,opsCertReadReason(c,c.policy))+opsCertEvidenceRows(c,state.certs)+row('类型',h(c.type))+row('验证方式',h(({http:'HTTP-01 · 80 端口',dns:'DNS-01 · TXT 记录',private:'本机轮换',import:'外部导入'})[c.method]||'等待检查'))+row('到期时间',h(day(c.expires)))+row('签发者',h(c.issuer||'—'))+row('序列号',h(c.serial))+row('SHA-256',h(c.fingerprint)))
 }
 case 'cert':return modal(title('立即检查证书','检查域名解析和续签计划。只替换已通过验证的证书，不重复申请未到期的证书。'),async()=>{await api('cert');return '已提交，稍后刷新检查时间与序列号'},'提交');
 case 'backup':return modal(title('立即备份','保存网站、文件、数据库、路由与任务配置。'),async()=>{const r=await api('backup');return r.warning||'快照已创建'},'开始');
 case 'verifybackup':return verifyBackup(k);
 case 'sealbackup':return sealBackup(k);
 case 'rollback':{
  const changes=await api('compare',{name:k});
  return modal(title('确认整体回滚','仅列出会被改变的对象。当前版本会自动留存。')+list(changes).map(group=>row(tabs[group][0],h(changes[group].join('、')||'无变化'))).join(''),()=>api(op,{name:k}),'回滚')
 }
 case 'password':return modal(title('修改登录密码','至少 12 个字符。修改后需重新登录。')+
 input('当前密码','current','','type="password" autocomplete="current-password" required')+
 input('新密码','password','','type="password" autocomplete="new-password" minlength="12" required')+
 input('确认密码','confirmation','','type="password" autocomplete="new-password" minlength="12" required'),
 async v=>{await api('password',v);login('密码已修改，请重新登录。');return false},'保存');
 case 'revoke':return confirmOp('撤销其他会话','本次登录保留，其余会话和未使用的登录码全部失效。',op,{},'撤销')
 }
}
document.addEventListener('click',async e=>{
 const b=e.target.closest('[data-act]');if(!b||b.disabled)return;
 const origin=!dlg.open?compatOriginFor(b):null;
 if(origin)compatActionOrigin=origin;
 b.disabled=true;b.setAttribute('aria-busy','true');try{await act(b.dataset.act,b.dataset.value||'',b)}catch(err){if(dlg.open)$('#problem').textContent=err.message;else toast(err.message)}finally{
  b.disabled=false;b.removeAttribute('aria-busy');
  if(origin&&compatActionOrigin===origin)compatActionOrigin=null
 }
});
view.addEventListener('compositionend',e=>{if(e.target.id==='fileSearch'){fileQuery=e.target.value;repaintFiles()}});
view.oninput=e=>{
 if(e.target.id==='certQuery'){certQuery=e.target.value;$('#certRows').innerHTML=certificateCards(state)}
 if(e.target.id==='siteSearch'){siteQuery=e.target.value;$('#siteRows').innerHTML=siteRows()}
 if(e.target.id==='fileSearch'&&!e.isComposing){fileQuery=e.target.value;repaintFiles()}
};
view.addEventListener('input',e=>{
 const el=e.target;if(!el.matches('.plot input'))return;
 const data=chartData();if(data.length<2)return;
 const t=el.valueAsNumber;
 const point=data.reduce((a,b)=>Math.abs(a.time-t)<=Math.abs(b.time-t)?a:b);
 const x=4+392*(point.time-data[0].time)/(data.at(-1).time-data[0].time);
 const line=$('.plot line');line.setAttribute('x1',x);line.setAttribute('x2',x);
 el.setAttribute('aria-valuetext',tick(point.time));$('#trend .legend').innerHTML=legend(point,data!==samples)
});
view.onchange=e=>{
 const el=e.target;
 if(el.id==='agentSelect'){
  clientSlot=el.value;clearPair();if(roster)renderConnection(roster,true);refresh();return
 }
 if(el.id==='faultSource'&&page==='incidents'&&state.monitor){
  incidentSource=Object.hasOwn(incidentSources,el.value)?el.value:'';
  view.innerHTML=incidentPage(state.monitor);$('#faultSource').focus({preventScroll:true});return
 }
 if(el.id==='historyWindow'){chartHours=el.value;$('#trend').innerHTML=trend();return}
 if(el.id==='certFilter'){certFilter=el.value;$('#certRows').innerHTML=certificateCards(state)}
 if(el.id==='siteFilter'){siteFilter=el.value;$('#siteRows').innerHTML=siteRows()}
 if(el.id==='fileSort'){reverseSort=false;fileSort=el.value;repaintFiles()}
 if(el.hasAttribute('data-mark')){
  if(el.checked&&marked.size>=100){el.checked=false;toast('一次最多选择 100 项');return}
  if(el.checked)marked.add(el.dataset.mark);else marked.delete(el.dataset.mark);
  const boxes=$$('[data-mark]');
  $('.ops80Selected').textContent='已选 '+ops80Selection(marked.size-boxes.filter(b=>b.checked).length);
  $('[data-act="clearMarks"]').disabled=!marked.size;
  $('[data-act="pack"]').disabled=!marked.size;
  $('[data-act="checkpage"]').textContent=boxes.every(b=>b.checked)?'取消本页':'选中本页'
 }
};
for(const ev of ['dragover','drop','dragleave'])document.addEventListener(ev,e=>{
 const target=dlg.open?$('#basket')||$('.assetField:not([hidden])'):page==='files'&&$('.filepanel')?view:null;
 if(ev==='dragleave'){if(!target?.contains(e.relatedTarget))target?.classList.remove('dragging');return}
 if(!e.dataTransfer?.types.includes('Files'))return;
 e.preventDefault();
 if(!auth||!target||form.hasAttribute('aria-busy'))return;
 if(ev==='dragover'){target.classList.toggle('dragging',target.contains(e.target));return}
 target.classList.remove('dragging');
 if(dlg.open||!view.contains(e.target))return;
 if(Array.from(e.dataTransfer.items).some(x=>x.webkitGetAsEntry?.()?.isDirectory)){
  uploadFiles();$('#problem').textContent='请用“选择文件夹”保留目录结构。';return
 }
 uploadFiles(Array.from(e.dataTransfer.files))
});
let sampling=false,lastActivity=Date.now(),jobsSample=0;
const tracksHost=()=>['home','system'].includes(page)&&!!$('#gauges');
setInterval(checkInbox,30000);
for(const event of ['pointerdown','keydown','wheel'])addEventListener(event,()=>lastActivity=Date.now(),{passive:true});
// Certificates can advance independently of the focused controls.
let opsCertPendingPaint=null;
function opsPaintPendingCerts(){
 const paint=opsCertPendingPaint;
 if(!paint)return;
 if(!auth||paint.serial!==serial||paint.page!==page||paint.site!==managedSite||paint.overview!==state){
  opsCertPendingPaint=null;return
 }
 if(document.hidden||dlg.open||view.matches(':focus-within')||(page==='sites'&&view.querySelector('details[open]')))return;
 if(page==='certs'&&$('#certRows')){
  $('#certHead').innerHTML=certificateHead(state);$('#certRows').innerHTML=certificateCards(state)
 }else if(page==='sites'&&managedSite&&Object.hasOwn(state.sites,managedSite)&&view.querySelector('.ownerSiteManage')){
  view.innerHTML=managedSiteView(managedSite)
 }
 opsCertPendingPaint=null
}
function opsDelayCertPaint(){
 if(opsCertPendingPaint)setTimeout(opsPaintPendingCerts,0)
}
view.addEventListener('focusout',opsDelayCertPaint);
view.addEventListener('toggle',e=>{if(e.target.matches?.('details:not([open])'))opsDelayCertPaint()},true);
dlg.addEventListener('close',opsDelayCertPaint);
document.addEventListener('visibilitychange',()=>{if(!document.hidden)opsDelayCertPaint()});
async function pollActivePage(){
 if(!auth||sampling)return;
 if(Date.now()-lastActivity>30*60000){try{await api('logout')}catch{}login('闲置超时，请重新登录。');return}
 if(document.hidden)return;
 if(dlg.open&&!tracksHost())return;
 if(page==='system'&&!dlg.open&&fleetUI.due())return fleetUI.refresh();
 if(page==='link'){
  const id=serial;
  if(Date.now()-lastActivity>(requestedSlot?300000:90000)&&!clientInfo?.pair){
   if(!view.querySelector('.agentRosterNotice'))showConnectionNotice('状态已暂停','刷新后读取最新记录。');
   return
  }
  sampling=true;
  try{
   const data=await agentRequest();
   if(id===serial&&auth&&!dlg.open&&!document.hidden)renderConnection(data)
  }catch(e){if(auth&&id===serial)showConnectionNotice('接入状态未确认',e.message)}
  finally{sampling=false}
  return
 }
 if(Date.now()-lastActivity>90000&&!tracksHost())return;
 if(page==='jobs'&&state.checked&&performance.now()-jobsSample>=30000&&!view.matches(':focus-within')){
  jobsSample=performance.now();
  const id=serial;
  sampling=true;
  try{
   const fresh=await api('overview',{section:'jobs'});
   if(id!==serial||!auth||dlg.open||document.hidden)return;
   if(view.matches(':focus-within'))return;
   const prior=jobList(state),html=jobList(fresh);
   if(html!==prior)view.innerHTML=html;
   state=fresh
  }catch(e){if(id===serial&&auth)toast('任务状态更新失败，请刷新核对')}
  finally{sampling=false}
  return
 }
 if(['certs','sites'].includes(page)&&state.certs){
  const id=serial;
  sampling=true;
  try{
   const next=await api('certificates');
   if(id!==serial||dlg.open||!auth||document.hidden)return;
   const old=state.certs;
   state.certs=next;
   if(old.checked!==next.checked||JSON.stringify(old.items)!==JSON.stringify(next.items)||
      next.items.some(c=>[c.retry,c.expires,c.expires-14*86400].some(t=>t>old.asOf&&t<=next.asOf))){
    opsCertPendingPaint={serial:id,page,site:managedSite,overview:state}
   }
   // An unchanged response after a blocked paint must still allow the queued
   // repaint to use the latest state, not silently compare it away.
   opsPaintPendingCerts()
  }catch(e){if(auth)toast(e.message)}
  finally{sampling=false}
  return
 }
 if(!tracksHost())return;
 const id=serial,viewPage=page,previous=state.metrics?.time;
 sampling=true;
 try{
  const update=viewPage==='home'&&!dlg.open&&Date.now()-lastOverview>=60000;
  const signal=AbortSignal.timeout(hostTimeoutMs);
  let sampledAt=Date.now();
  const responseClock=r=>{const now=Date.parse(r.headers.get('Date'));if(Number.isFinite(now))sampledAt=now};
  const fresh=update?await api('overview',{section:'home'},fetch,signal,responseClock):null;
  const m=fresh?fresh.metrics:await api('metrics',{},fetch,signal,responseClock);
  if(id!==serial||!auth||document.hidden||!tracksHost())return;
  if(m?.time===previous&&sampledAt-1000*previous>=0&&sampledAt-1000*previous<2000){markHostSample('live',state.metrics);return}
  if(!hostSampleCurrent(m,previous,sampledAt))throw Error('没有收到新的主机采样');
  if(fresh&&!dlg.open&&!view.matches(':focus-within')){
   state={...fresh,link};view.innerHTML=dashboard(state);markHostSample('live',m);return
  }
  if(viewPage==='home')recordSample(m);
  state.metrics=m;
  if(fresh){lastOverview=Date.now();archive=fresh.trend||[]}
  $('#upTime').textContent='已运行 '+uptime(m.uptime);renderHostUsage($('#gauges'),m);markHostSample('live',m);
  if($('#trend')&&!$('#trend').matches(':focus-within'))$('#trend').innerHTML=trend()
 }catch{
  if(id===serial&&auth&&!document.hidden&&tracksHost()){markHostSample('stale');lastOverview=Date.now()}
 }
 finally{sampling=false}
}
document.addEventListener('visibilitychange',()=>{
 if(!auth||!tracksHost())return;
 if(document.hidden)markHostSample('hidden');
 else{markHostSample('returning');pollActivePage()}
});
setInterval(pollActivePage,hostPollMs);
start().catch(e=>{if(!auth)login(e.message==='请登录'?'':e.message)});
