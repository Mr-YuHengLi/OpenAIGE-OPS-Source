import {request} from '../api.js';
import {el,button,stack,field,input,modal,line,tag} from '../kit.js';

const local=Object.freeze({Alias:'',Runtime:'',Seal:''});
const names={python:'Python',node:'Node.js',php:'PHP',proxy:'反向代理'};
const same=(x,y)=>x.Alias===y.Alias&&x.Runtime===y.Runtime&&x.Seal===y.Seal;
const label=to=>to.Alias?names[to.Runtime]+' · '+to.Alias:'静态文件';

function choose(ctx,site,state,choices){
  const target=el('select',{name:'target',required:true,autocomplete:'off'},
    el('option',{value:'',disabled:true,selected:true},'选择运行方式'),
    ...choices.map(to=>el('option',{value:to.Alias||'@static'},
      label(to)+(same(to,state.Previous)?'（上次使用）':''))));
  const confirm=input('confirm','',{required:true,autocomplete:'off',autocapitalize:'none'});
  const hint=el('small',{},'仅列出本网站已授权的本机服务和静态文件。');
  const selection=()=>choices.find(x=>(x.Alias||'@static')===target.value);
  target.onchange=()=>{
    confirm.value='';
    const next=selection();
    if(!next)return;
    hint.textContent=next.Alias?'先验证服务身份和首页，再切换本机预览。原静态文件保留，不会覆盖服务代码。':
      '切回上次保存的静态文件，不会停止独立服务。';
  };
  modal('切换运行方式',[
    stack(site.Names[0],'当前使用 '+label(state.Active)),
    field('目标',target),hint,
    field('输入网站标识 '+site.ID+' 确认',confirm)
  ],{save:'确认切换',onSave:async values=>{
    const To=selection();
    if(!To||values.confirm!==site.ID)throw Error('请核对运行方式和网站标识。');
    const uri='routes/'+site.ID;
    const receipt=await request(uri,{head:state.Head,body:{Action:'switch',To,Confirm:values.confirm}});
    const check=await request(uri);
    if(receipt.Head!==check.Head||!same(To,check.Active)||!same(state.Active,check.Previous))
      throw Error('服务器状态已变更，请刷新并核对运行方式。');
    await ctx.refresh();
    return !check.Ready?'已切换，但服务暂未响应。请切回原方式或检查服务。':'已切换为'+label(To);
  }});
}

export async function routing(ctx,site,node){
  const {data,signal,refresh}=ctx;
  const fallback=message=>node.replaceChildren(stack('运行方式',message),button('刷新',refresh,'link'));
  let state;
  try{state=await request('routes/'+site.ID,{signal})}
  catch(e){if(!signal.aborted)fallback(e.message);return}
  if(signal.aborted)return;
  if(state.Head!==data.Head||!same(data.Serving?.[site.ID]||local,state.Active))
    return fallback('配置已更新，请刷新后核对。');
  const choices=[local,...state.Options].filter(to=>!same(to,state.Active));
  node.replaceChildren(stack('运行方式',label(state.Active)),
    line(!state.Ready&&tag('服务未响应','red'),
      choices.length>0&&button('切换运行方式',()=>choose(ctx,site,state,choices),'link')));
}
