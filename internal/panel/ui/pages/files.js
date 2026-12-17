import {el,title,button,field,input,checkbox,tag,icon,stack,line,card,empty,modal,bytes,b64,raw,glyph} from '../kit.js';
import {request,mutate} from '../api.js';
import {history} from './sites.js';

const join=(dir,name)=>[dir,name].filter(Boolean).join('/');
const parent=name=>name.split('/').slice(0,-1).join('/');
const base=name=>name.split('/').at(-1);
const utf8=new TextEncoder();
const fileName=()=>input('name','',{maxlength:100,required:true,autocomplete:'off',autocapitalize:'none'});
async function fetchFile(s,path,signal){
  return raw((await request('file/'+s.ID+'?path='+encodeURIComponent(path),{signal})).Payload||'');
}
function download(data,path){
  const url=URL.createObjectURL(new Blob([data],{type:'application/octet-stream'}));
  const a=el('a',{href:url,download:base(path)});
  a.click();setTimeout(()=>URL.revokeObjectURL(url),30000);
}
export function files(ctx){
  const {actions,heading,data,section,go,signal}=ctx;
  if(ctx.visit){
    const rows=data.Sites.filter(s=>!ctx.id||ctx.id===s.ID).map(s=>el('div',{class:'item'},stack(s.Names[0],s.FileCount+' 项 · '+bytes(s.Bytes)),tag('文件摘要')));
    if(ctx.id)actions.append(button('全部网站',()=>go('files'),'link'));
    section.append(card(title('网站文件'),rows.length?rows:empty('暂无文件摘要','仅统计已在此工作区创建的网站。'),
      el('p',{class:'hint'},'临时访问不开放文件内容、数据库或备份下载。')));
    return;
  }
  let dir='',filter='';
  let s=data.Sites.find(site=>site.ID===ctx.id)||(!ctx.id&&data.Sites[0]);
  if(!s)return section.append(card(empty(ctx.id?'没有找到指定网站':'先创建网站','文件只在选定的网站内管理。',button('网站管理',()=>go('sites'),'secondary'))));
  const select=el('select',{'aria-label':'切换网站',onchange:e=>go('files',e.target.value)},
    data.Sites.map(site=>el('option',{value:site.ID,selected:site.ID===s.ID},site.Names[0])));
  if(data.Serving?.[s.ID])return section.append(card(select,empty('本站由独立服务提供内容',
    '原静态文件已保留。切回静态文件后可继续编辑。',button('网站设置',()=>go('sites',s.ID),'secondary'))));
  const folder=el('div',{class:'crumbs'}),rows=el('div');
  const search=input('search','',{type:'search',placeholder:'搜索目录中的文件','aria-label':'搜索文件'});
  async function change(payload){
    const after=await mutate(ctx.data.Head,{ID:s.ID,...payload});
    s=after.Sites.find(v=>v.ID===s.ID);
    ctx.data=after;filter='';search.value='';draw();
    return '新版本已保存';
  }
  async function edit(path){
    if(path&&s.Files[path]?.Size>512*1024)throw Error('在线编辑上限为 512 KiB，可下载后再上传。');
    const data=path?await fetchFile(s,path,signal):new Uint8Array();
    if(signal.aborted)return;
    let text;
    try{text=new TextDecoder('utf-8',{fatal:true}).decode(data);if(text.includes('\0'))throw Error()}
    catch{throw Error('这个文件不是 UTF-8 文本，请下载后编辑。')}
    const bom=data[0]===239&&data[1]===187&&data[2]===191;
    const crlf=text.includes('\r\n')&&!text.replaceAll('\r\n','').includes('\n');
    const area=el('textarea',{class:'code','aria-label':'文件内容',name:'body',autocapitalize:'none',autocomplete:'off',spellcheck:'false'},text);
    const initial=area.value;
    modal(path?base(path):'新建文件',[
      !path&&field('文件名',fileName()),el('small',{},s.Names[0]+' / '+(path||dir)+' · UTF-8'),area,
      el('small',{},'保存后生成新版本，可在历史版本回滚。')
    ],{wide:true,save:'保存版本',checkClose:()=>area.value===initial||confirm('放弃未保存的修改？'),onSave:async v=>{
      if(path&&area.value===initial)return '内容没有变化';
      const content=utf8.encode((bom?'\ufeff':'')+(crlf?area.value.replaceAll('\n','\r\n'):area.value));
      if(content.length>512*1024)throw Error('编辑内容超过 512 KiB。');
      return change({Action:'write',Path:path||join(dir,v.name),Payload:b64(content),Replace:!!path});
    }});
  }
  function createFolder(){
    modal('新建目录',field('目录名称',fileName()),{save:'创建目录',onSave:v=>change({Action:'mkdir',Path:join(dir,v.name)})});
  }
  function upload(){
    const picker=input('file','',{type:'file',required:true});
    const replace=checkbox('replace','替换同名文件，保留旧版本。');
    picker.onchange=()=>replace.querySelector('input').checked=false;
    modal('上传文件',[field('选择文件',picker,'单文件 10 MiB 以内。'),replace],{save:'上传',onSave:async v=>{
      if(v.file.size>10*1048576)throw Error('超出单文件上限。');
      return change({Action:'write',Path:join(dir,v.file.name),Payload:b64(new Uint8Array(await v.file.arrayBuffer())),Replace:!!v.replace});
    }});
  }
  function rename(path){
    modal('移动或重命名',field('目标路径',input('path',path,{required:true,autocapitalize:'none'}),'从网站根目录开始，不带开头的斜杠。'),
      {save:'确认移动',onSave:v=>change({Action:'move',Path:path,Destination:v.path})});
  }
  function remove(path){
    modal('移除 '+base(path),el('p',{},'删除后会生成新版本，可在网站历史中回滚。仅可移除文件或空目录。'),
      {save:'确认移除',danger:true,onSave:()=>change({Action:'unlink',Path:path})});
  }
  function enter(path){dir=path;filter='';search.value='';draw()}
  function draw(){
    const path=dir?dir.split('/'):[];
    folder.replaceChildren(button('根目录',()=>enter(''),'link'),...path.flatMap((n,i)=>['/',button(n,()=>enter(path.slice(0,i+1).join('/')),'link')]));
    const visible=new Map();
    for(const [filename,meta] of Object.entries(s.Files)){
      if(dir&&!filename.startsWith(dir+'/'))continue;
      const key=join(dir,filename.slice(dir?dir.length+1:0).split('/')[0]);
      if(!base(key).toLowerCase().includes(filter))continue;
      visible.set(key,key===filename?meta:{Folder:true});
    }
    const entries=[...visible].sort(([a,x],[b,y])=>Number(y.Folder)-Number(x.Folder)||a.localeCompare(b));
    rows.replaceChildren();
    const show=start=>{
      const group=entries.slice(start,start+80);
      for(const [name,file] of group){
        const isDir=file.Folder;
        const nonempty=isDir&&Object.keys(s.Files).some(f=>f.startsWith(name+'/'));
        const downloadOne=async()=>download(await fetchFile(s,name,signal),name);
        const text=!isDir&&/\.(html?|css|js|ts|txt|md|json|xml|svg|csv|yaml|yml)$/i.test(name);
        rows.append(el('div',{class:'fileItem'},
          button(base(name),isDir?()=>enter(name):text?()=>edit(name):downloadOne,'fileName',isDir?'files':'document'),
          el('small',{},isDir?'目录':bytes(file.Size)),
          line(!isDir&&glyph('cloud','下载 '+base(name),downloadOne),
            !nonempty&&button('移动',()=>rename(name),'link'),
            !nonempty&&button('移除',()=>remove(name),'warnText'))));
      }
      if(entries.length>start+group.length)rows.append(button('加载更多',e=>{e.currentTarget.remove();show(start+group.length)},'secondary'));
    };
    show(0);
    if(!entries.length)rows.append(empty(filter?'没有匹配的文件':'空目录',filter?'请调整搜索内容。':'上传文件或新建文本文件。'));
  }
  search.oninput=()=>{filter=search.value.trim().toLowerCase();draw()};
  actions.append(button('新建文件',()=>edit(''),'secondary'),button('上传文件',upload,'primary','cloud'));
  section.append(card(el('div',{class:'fileTools'},select,line(button('网站设置',()=>go('sites',s.ID),'link'),button('历史版本',()=>history(ctx,s),'link'))),
    el('div',{class:'fileTools'},folder,line(button('新建目录',createFolder,'secondary'),search)),rows));
  draw();
}
