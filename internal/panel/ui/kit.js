// All dynamic labels become text nodes, including local file names and domain names.
export const $=(q,within=document)=>within.querySelector(q);
export function el(name,attrs={},...items){
  const node=document.createElement(name);
  for(const [key,value] of Object.entries(attrs||{})){
    if(key.startsWith('on'))node.addEventListener(key.slice(2),value);
    else if(value!==false&&value!=null)node.setAttribute(key,value===true?'':String(value));
  }
  for(const item of items.flat(Infinity))if(item!==false&&item!==undefined&&item!==null)node.append(item);
  return node;
}
const marks={
  overview:'M4 4h6v7H4zM14 4h6v4h-6zM4 15h6v5H4zM14 12h6v8h-6z',
  sites:'M21 12a9 9 0 1 1-18 0a9 9 0 1 1 18 0M3 12h18M12 3c5 5 5 13 0 18M12 3c-5 5-5 13 0 18',
  files:'M3 6a2 2 0 0 1 2-2h5l2 2h7a2 2 0 0 1 2 2v10a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2zM3 10h18',
  ssl:'M7 10V7a5 5 0 0 1 10 0v3M6 10h12a1 1 0 0 1 1 1v8a1 1 0 0 1-1 1H6a1 1 0 0 1-1-1v-8a1 1 0 0 1 1-1M12 14v2',
  firewall:'M12 3 4 6v6c0 4 5 8 8 9 3-1 8-5 8-9V6zM8.5 12l2.5 2.5 5-5',
  terminal:'M4 5h16v14H4zM7 9l3 3-3 3m6 0h4',
  mcp:'M7 5.5a2.5 2.5 0 1 1-5 0 2.5 2.5 0 1 1 5 0m0 13a2.5 2.5 0 1 1-5 0 2.5 2.5 0 1 1 5 0m15-6.5a3 3 0 1 1-6 0 3 3 0 1 1 6 0M7 6l9 5M7 18l9-5',
  menu:'M4 7h16M4 12h16M4 17h16',exit:'M11 4H4v16h7M9 12h12m-4-4 4 4-4 4',
  refresh:'M20 5v6h-6M4 19v-6h6M4 9a8.5 8.5 0 0 1 16 2M20 15a8.5 8.5 0 0 1-16-2',
  plus:'M12 5v14M5 12h14',close:'M6 6l12 12M6 18 18 6',back:'M15 5l-7 7 7 7',more:'M5 12h.2m6.6 0h.2m6.8 0h.2',
  log:'M6 3h12v18H6zM9 8h6M9 12h6M9 16h4',
  document:'M6 3h8l5 5v13H6zM13 3v6h6M9 13h7M9 17h5',
  database:'M4 6a8 3 0 1 0 16 0 8 3 0 1 0-16 0m0 0v12a8 3 0 0 0 16 0V6M4 12a8 3 0 0 0 16 0',
  cloud:'M5 17a4 4 0 0 1 0-8A6.2 6.2 0 0 1 17 8a4.5 4.5 0 1 1 1 9M12 12v9m-3-6 3-3 3 3',
  host:'M3 4h18v6H3zM3 14h18v6H3zM6 7h1M6 17h1',
  search:'M16 10a6 6 0 1 1-12 0 6 6 0 1 1 12 0m-2 5 6 6',
};
export function svg(name,attrs={},...items){
  const node=document.createElementNS('http://www.w3.org/2000/svg',name);
  for(const [k,v] of Object.entries(attrs))node.setAttribute(k,String(v));
  node.append(...items);
  return node;
}
export const icon=(name)=>svg('svg',{'aria-hidden':true,width:19,height:19,viewBox:'0 0 24 24',fill:'none',stroke:'currentColor','stroke-width':name==='more'?3:1.65,'stroke-linecap':'round','stroke-linejoin':'round'},svg('path',{d:marks[name]}));
export const line=(...children)=>el('div',{class:'line'},children);
export const stack=(a,b)=>el('div',{class:'stack'},el('strong',{},a),b?el('small',{},b):null);
export const card=(...children)=>el('section',{class:'card'},children);
export const tag=(text,tone='')=>el('span',{class:'tag '+tone},text);
export const title=(name,...actions)=>el('div',{class:'sectionTitle'},el('h2',{},name),line(actions));
export const empty=(label,hint,...actions)=>el('div',{class:'empty'},el('h3',{},label),hint&&el('p',{},hint),line(actions));
export function button(text,action,style='',glyph){
  return el('button',{type:'button',class:style,onclick:async e=>{
    const target=e.currentTarget;
    if(target.disabled)return;
    target.disabled=true;target.setAttribute('aria-busy','true');
    try{await action(e)}catch(err){notify(err.message)}finally{target.disabled=false;target.removeAttribute('aria-busy')}
  }},glyph&&icon(glyph),text);
}
export function glyph(name,label,action){
  const node=button('',action,'glyph',name);
  node.setAttribute('aria-label',label);
  node.title=label;
  return node;
}
export const input=(name,value='',attrs={})=>el('input',{name,value,...attrs});
export const field=(label,control,help)=>el('label',{class:'field'},el('span',{},label),control,help&&el('small',{},help));
export function checkbox(name,label,checked=false){
  return el('label',{class:'check'},input(name,'yes',{type:'checkbox',checked}),el('span',{},label));
}
export const bytes=n=>{
  if(!Number.isFinite(n)||n<0)return '—';
  let i=0;
  while(n>=1024&&i<4){n/=1024;i++}
  return n.toFixed(i?1:0)+' '+['B','KiB','MiB','GiB','TiB'][i];
};
export const at=t=>t?new Date(t*1000).toLocaleString('zh-CN',{hour12:false,hour:'2-digit',minute:'2-digit',month:'2-digit',day:'2-digit',second:'2-digit'}):'—';
export const clock=t=>new Date(t*1000).toLocaleTimeString('zh-CN',{hour12:false});
export function b64(bytes){
  const blocks=[];
  for(let i=0;i<bytes.length;i+=12288)blocks.push(btoa(String.fromCharCode(...bytes.subarray(i,i+12288))));
  return blocks.join('');
}
export const raw=base64=>Uint8Array.from(atob(base64),s=>s.charCodeAt(0));
let timeout;
export function notify(message){
  const n=$('#notice');if(!message)return;
  n.textContent=message;n.hidden=false;
  clearTimeout(timeout);timeout=setTimeout(()=>n.hidden=true,3800);
}
export const dialog=$('#sheet');
export function modal(label,body,{save,onSave,wide=false,danger=false,checkClose,onClose,footnote}={}){
  if(dialog.open)return;
  const close=()=>{
    if(!form.inert&&(!checkClose||checkClose()))dialog.close();
  };
  const focusBefore=document.activeElement;
  const originalText=focusBefore?.textContent;
  const problem=el('p',{role:'alert',class:'error',tabindex:-1,hidden:true});
  const buttonLabel=()=>typeof save==='function'?save():save||'保存';
  const ok=el('button',{class:danger?'danger':'primary',type:'submit'},buttonLabel());
  const form=el('form',{},el('div',{class:'sheetTitle'},el('h2',{id:'sheet-heading'},label),glyph('close','关闭',close)),
    el('div',{class:'sheetBody'},body,problem),
    footnote&&el('small',{class:'scopeNote'},footnote),
    onSave&&el('footer',{},button('取消',close,'quiet'),ok));
  if(footnote)form.classList.add('withNote');
  dialog.className=wide?'wide':'';
  dialog.setAttribute('aria-labelledby','sheet-heading');
  dialog.removeAttribute('aria-label');
  dialog.replaceChildren(form);
  dialog.oncancel=e=>{e.preventDefault();close()};
  dialog.addEventListener('close',()=>{
    onClose?.();
    if(dialog.open)return;
    dialog.replaceChildren();
    dialog.removeAttribute('aria-labelledby');
    const old=focusBefore?.isConnected&&focusBefore!==document.body&&focusBefore;
    const matches=[...document.querySelectorAll('#view button')].filter(n=>originalText&&n.textContent===originalText);
    (old||(matches.length===1&&matches[0])||$('#view h1'))?.focus({preventScroll:!!old});
  },{once:true});
  form.onsubmit=async e=>{
    e.preventDefault();if(form.inert||!onSave)return;
    const values=Object.fromEntries(new FormData(form));
    const before=document.activeElement;
    form.setAttribute('aria-busy','true');
    form.inert=true;problem.hidden=true;ok.textContent='处理中…';
    try{
      const done=await onSave(values);
      if(done!==false)dialog.close();
      if(typeof done==='string')notify(done);
    }catch(e){
      problem.hidden=false;problem.textContent=e.message;problem.scrollIntoView({block:'nearest'});
    }finally{
      form.inert=false;form.removeAttribute('aria-busy');ok.textContent=buttonLabel();
      if(dialog.open&&!problem.hidden)problem.focus();
      else if(dialog.open&&before?.isConnected)before.focus({preventScroll:true});
    }
  };
  const first=form.querySelector('.sheetBody input:not([type=hidden]):not([disabled]):not([readonly]),.sheetBody textarea:not([readonly]),.sheetBody select');
  if(first&&matchMedia('(pointer:fine)').matches&&!danger)first.setAttribute('autofocus','');
  dialog.showModal();
  dialog.scrollTop=0;
  return form;
}
