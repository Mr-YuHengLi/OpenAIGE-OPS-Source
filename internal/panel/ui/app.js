import {$,el,glyph,icon,stack,line,empty,button,field,input,notify,dialog} from './kit.js';
import {request,identity,forget,panelPath} from './api.js';
import {overview} from './pages/overview.js';
import {sites} from './pages/sites.js';
import {files} from './pages/files.js';
import {ssl} from './pages/ssl.js';
import {firewall} from './pages/firewall.js';
import {terminal} from './pages/terminal.js';
import {agents} from './pages/agents.js';
import {audit} from './pages/audit.js';
const releaseTag = document.querySelector('meta[name="ops-release"]')?.content;
const productTitle = releaseTag ? "Openaige OPS " + releaseTag : "Openaige OPS";

const routes={
  overview:['概览',overview],
  sites:['网站',sites],
  files:['文件管理',files],
  ssl:['SSL 证书',ssl],
  firewall:['主机防火墙',firewall],
  terminal:['SSH 终端',terminal],
  mcp:['MCP 接入',agents],
  audit:['操作日志',audit,'log']
};
const root=$('#root');
const brand=()=>el('div',{class:'brand'},el('img',{src:panelPath('assets/dragon-ops.png'),width:39,height:34,alt:''}),el('strong',{},'Openaige'),el('span',{},'OPS'));
const compact={overview:'概览',sites:'网站',files:'文件',ssl:'证书',firewall:'防火墙',terminal:'终端',mcp:'MCP'};
let controller,main,sidebar,menuButton,bar;
function showOffer(seconds,problem=''){
  if(location.pathname!=='/workspace/'||!Number.isInteger(seconds)||seconds<1||seconds>120)return signIn(problem);
  reset();
  const notice=el('p',{role:'status',class:'visitTime'});
  const error=el('p',{role:'alert',class:'error',hidden:true});
  const stop=performance.now()+1000*seconds;
  const next=button('进入 20 分钟预览',async()=>{
    error.hidden=true;
    try{
      const proof=await request('login',{body:{Tour:'begin'}});
      if(!proof.Challenge||!form.isConnected)throw Error('请刷新后再试。');
      await request('login',{body:{Tour:'accept'},challenge:proof.Challenge});
      if(!identity()?.ReadOnly)throw Error('无法核对临时权限。');
      clearInterval(timer);shell();
    }catch(e){
      if(form.isConnected){error.hidden=false;error.textContent=e.message}
    }
  },'primary');
  const form=el('section',{class:'login visit'},brand(),el('h1',{},'查看独立工作区'),
    el('p',{},'已通过原面板身份验证。临时访问仅可查看本机资源和配置摘要，不会修改服务器。'),
    notice,error,next,button('使用独立账号登录',()=>{clearInterval(timer);signIn()},'link'));
  const tick=()=>{
    if(!form.isConnected){clearInterval(timer);return}
    const left=Math.max(0,Math.ceil((stop-performance.now())/1000));
    notice.textContent=left?'请在 '+left+' 秒内进入 · 仅限一次':'本次临时入口已关闭';
    if(!left&&!next.disabled){next.disabled=true;next.textContent='临时入口已过期';clearInterval(timer)}
  };
  document.title='临时访问 · '+productTitle;
  root.replaceChildren(el('main',{class:'auth'},form));
  const timer=setInterval(tick,1000);tick();
}
let expiry,check;
function reset(){
  clearTimeout(expiry);clearInterval(check);
  forget();controller?.abort();
  document.documentElement.classList.remove('menuOpen');
  if(dialog.open)dialog.close();
}
// A temporary visit never turns itself into another tab's full owner login.
// Require a fresh page if its cookie, consent or authority changes.
function monitorVisit(user){
  const close=()=>closed('临时访问已结束。可使用独立账号重新登录。');
  const remaining=Math.min(1200,Math.max(0,user.Remaining??0));
  expiry=setTimeout(close,remaining*1000);
  let waiting=false;
  check=setInterval(async()=>{
    if(waiting||document.hidden||identity()!==user)return;
    waiting=true;
    try{
      const now=await request('session',{active:false,verify:true});
      if(identity()===user&&(!now.ReadOnly||now.CSRF!==user.CSRF))close();
    }catch(e){
      if(identity()===user)closed('暂时无法验证临时访问权限，请重新检查。');
    }finally{waiting=false}
  },5000);
}
function signIn(problem=''){
  reset();
  const alert=el('p',{role:'alert',class:'error',hidden:!problem},problem);
  const form=el('form',{class:'login'},brand(),el('h1',{},location.pathname==='/workspace/'?'登录独立工作区':'登录面板'),
    field('账号',input('User','',{required:true,autocomplete:'username',autocapitalize:'none'})),
    field('密码',input('Password','',{type:'password',required:true,autocomplete:'current-password',maxlength:512})),
    alert,el('button',{class:'primary',type:'submit'},'登录'));
  form.onsubmit=async e=>{
    e.preventDefault();
    if(form.inert)return;
    const user=Object.fromEntries(new FormData(form));
    form.inert=true;
    try{await request('login',{body:user});form.reset();shell()}
    catch(e){alert.hidden=false;alert.textContent=e.message}
    finally{form.inert=false}
  };
  document.title='登录 · '+productTitle;
  root.replaceChildren(el('main',{class:'auth'},form));
}
function menu(open){
  if(!sidebar)return;
  const wasOpen=sidebar.classList.contains('opened');
  sidebar.classList.toggle('opened',open);
  $('.body').inert=open;
  document.documentElement.classList.toggle('menuOpen',open);
  if(!open&&wasOpen)menuButton.focus({preventScroll:true});
  $('.veil').hidden=!open;menuButton.setAttribute('aria-expanded',String(open));
  if(open)($('nav [aria-current]',sidebar)||$('nav a',sidebar))?.focus();
}
function go(key,id='',tab=''){
  const hash='#'+key+(id?'/'+encodeURIComponent(id):'')+(tab?'/'+encodeURIComponent(tab):'');
  if(hash===location.hash)return render();
  location.hash=hash;
}
function shell(){
  const visitor=!!identity().ReadOnly;
  if(visitor)monitorVisit(identity());
  const nav=el('nav',{'aria-label':'服务器管理'});
  for(const [k,[label,,symbol]] of Object.entries(routes)){
    if(visitor&&k==='audit')continue;
    nav.append(el('a',{href:'#'+k,'data-page':k,onclick:e=>{e.preventDefault();go(k)}},icon(symbol||k),label));
  }
  const exit=glyph('exit','退出登录',async()=>{await request('end',{body:{}});signIn()});
  sidebar=el('aside',{id:'navigation'},el('div',{class:'asideHead'},brand(),glyph('close','关闭导航',()=>menu(false))),nav,
    el('div',{class:'profile'},el('span',{class:'avatar'},identity().User[0].toUpperCase()),stack(identity().User,visitor?'仅可查看':'本机管理员'),exit));
  menuButton=glyph('menu','打开导航',()=>menu(true));menuButton.classList.add('toggle');
  menuButton.setAttribute('aria-expanded','false');menuButton.setAttribute('aria-controls','navigation');
  main=el('main',{id:'view'});
  const head=el('header',{},menuButton,el('div',{class:'instance'},icon('host'),el('img',{src:panelPath('assets/dragon-ops.png'),class:'miniBrand',alt:'Openaige OPS',width:29,height:25}),el('strong',{},'本机'),el('small',{},visitor?'临时预览 · 只读':identity().Mode==='workspace'?'独立工作区':'隔离预览')),
    glyph('refresh','刷新',render));
  const shade=el('button',{type:'button',class:'veil',tabindex:-1,'aria-label':'收起导航',hidden:true,onclick:()=>menu(false)});
  bar=el('nav',{class:'quickNav','aria-label':'快速切换'});
  for(const [k,label] of Object.entries(compact)){
    bar.append(el('a',{href:'#'+k,'aria-label':routes[k][0],'data-key':k,onclick:e=>{e.preventDefault();go(k)}},icon(k),el('span',{},label)));
  }
  root.replaceChildren(sidebar,shade,el('div',{class:'body'},head,main,bar));
  render();
}
async function render(){
  if(!identity())return;
  menu(false);
  controller?.abort();controller=new AbortController();
  const {signal}=controller;
  const [key,id='',tab='']=location.hash.slice(1).split('/');
  const route=Object.hasOwn(routes,key)?key:'overview';
  const [label,page]=routes[route];
  for(const node of sidebar.querySelectorAll('nav a')){
    if(node.dataset.page===route)node.setAttribute('aria-current','page');else node.removeAttribute('aria-current');
  }
  for(const node of bar.children){
    if(node.dataset.key===route)node.setAttribute('aria-current','page');else node.removeAttribute('aria-current');
  }
  window.scrollTo(0,0);
  document.title=label+' · '+productTitle;
  const actions=line(),heading=el('h1',{tabindex:-1},label),section=el('div',{class:'content'});
  main.dataset.section=route;
  main.replaceChildren(el('div',{class:'heading'},heading,actions),section);
  if(!dialog.open&&document.activeElement===document.body)heading.focus({preventScroll:true});
  const wait=el('div',{class:'loading',role:'status'},'正在读取'+label+'…');
  const timer=setTimeout(()=>{if(!signal.aborted&&!section.childElementCount)main.insertBefore(wait,section)},220);
  section.setAttribute('aria-busy','true');
  try{
    const data=await request('sites',{signal});
    if(signal.aborted)return;
    if(identity()?.ReadOnly&&route==='audit')return section.append(empty('操作记录未开放','仅独立账号可以查看日志。'));
    await page({actions,heading,section,signal,data,id,tab,go,refresh:render,visit:!!identity()?.ReadOnly});
  }catch(err){
    if(!signal.aborted)section.replaceChildren(empty('暂时无法加载',err.message,button('重试',render,'secondary')));
  }finally{clearTimeout(timer);wait.remove();section.removeAttribute('aria-busy')}
}
function closed(message){
  reset();
  root.replaceChildren(el('main',{class:'auth'},cardNotice(message)));
}
function cardNotice(message){
  return el('section',{class:'login'},brand(),el('p',{role:'alert'},message),button('重新检查',()=>location.reload(),'secondary'));
}
window.addEventListener('workspaceexpired',()=>closed('原面板会话失效，请在原面板重新登录。'));
window.addEventListener('signedout',()=>signIn('会话已过期，请重新登录。'));
window.addEventListener('hashchange',()=>{if(dialog.open)dialog.close();render()});
window.addEventListener('keydown',e=>{if(e.key==='Escape'&&sidebar?.classList.contains('opened'))menu(false)});
window.matchMedia('(max-width: 860px)').addEventListener('change',()=>{if(identity())menu(false)});
try{await request('session');shell()}
catch(e){if(e.mount)closed(e.message);else showOffer(e.offer,e.status===401?'':e.message)}
