import {el,title,card,tag,button,empty,stack,line,at,field,input,modal} from '../kit.js';
import {request} from '../api.js';

const action={add:'放行',edit:'修改',remove:'撤回'};
const label=r=>r.Protocol.toUpperCase()+' / '+r.Port;
const source=r=>r.Source.includes('/')?r.Source:r.Source+'/32';

function edit(ctx,base,before,remove=false){
  const Mode=remove?'remove':before?'edit':'add';
  const details=el('div',{class:'fields'});
  const protocol=el('select',{name:'protocol'},['tcp','udp'].map(value=>el('option',{value,selected:value===before?.Protocol},value.toUpperCase())));
  const port=input('port',before?.Port??'',{type:'number',min:1024,max:65535,required:true,inputmode:'numeric',autocomplete:'off'});
  const cidr=input('source',before?source(before):'',{required:true,placeholder:'192.0.2.1',maxlength:19,autocomplete:'off',spellcheck:'false'});
  if(remove)details.append(stack('撤回 '+label(before),source(before)));
  else details.append(field('协议',protocol),field('端口',port,'不开放保留端口或已被监听的端口。'),
    field('允许的来源',cidr,'单个 IPv4 或 /24 到 /32 网段。不能填写所有来源。'));
  const exact=input('confirm','',{required:true,autocomplete:'off',inputmode:'numeric'});
  let proof,proposal;
  modal(action[Mode]+'规则',[details],{save:()=>proof?'确认'+action[Mode]:'预览变更',danger:remove,onSave:async v=>{
    if(!proof){
      proposal={Revision:base,Mode,Old:before?.ID,Rule:remove?undefined:{Protocol:v.protocol,Port:Number(v.port),Source:v.source.trim()}};
      proof=await request('firewall',{body:{Action:'preview',...proposal}});
      const {Before,After}=proof.Preview;
      const rows=[];
      if(Before)rows.push(stack('原规则',label(Before)+' · '+source(Before)));
      if(After)rows.push(stack('新规则',label(After)+' · '+source(After)));
      details.replaceChildren(...rows,field('输入端口 '+proof.ConfirmPort+' 确认',exact,'预览 60 秒内有效。此操作只修改本机的指定 IPv4 规则。'));
      setTimeout(()=>exact.focus(),0);
      return false;
    }
    if(exact.value!==String(proof.ConfirmPort))throw Error('确认端口不匹配。');
    const updated=await request('firewall',{body:{Action:'apply',...proposal,Token:proof.Token,Confirm:exact.value}});
    const check=await request('firewall');
    if(updated.Revision!==check.Revision||check.Revision===base||before&&check.Rules.some(r=>r.ID===before.ID)||
      !remove&&!check.Rules.some(r=>r.Port===proof.Preview.After.Port&&r.Protocol===proof.Preview.After.Protocol&&r.Source===proof.Preview.After.Source))
      throw Error('读回规则与预期不同。请刷新，先核对操作记录。');
    await ctx.refresh();
    return '规则已'+action[Mode]+'并核对';
  }});
}
export async function firewall(ctx){
  const {section,actions,signal}=ctx;
  const status=await request('firewall',{signal});
  if(signal.aborted)return;
  if(!status.Available){
    section.append(card(empty('尚未连接本机防火墙','没有配置专用执行器，无法读取或修改规则。此状态不代表主机防火墙已关闭。')));
    return;
  }
  if(ctx.visit){
    section.append(card(title('本机 IPv4',tag(status.Rules.length+' 条规则')),el('p',{},'临时访问不能修改规则。')));
    return;
  }
  const {Rules,Revision,Events}=status;
  const add=()=>edit(ctx,Revision);
  actions.append(button('自定义放行',add,'primary','plus'));
  section.append(card(title('本机 IPv4',tag(Rules.length+' 条规则')),
    Rules.length?Rules.map(rule=>el('div',{class:'item'},stack(label(rule),'来源 '+source(rule)),
      line(button('编辑',()=>edit(ctx,Revision,rule),'secondary'),button('撤回',()=>edit(ctx,Revision,rule,true),'link')))):
    empty('暂无自定义放行','这里仅显示由本面板管理的规则。'),
    el('p',{class:'hint'},'不修改 IPv6、其他防火墙链或云安全组。放行规则不保证公网可达。')));
  const recent=Events.filter(x=>x.Phase==='confirmed');
  if(recent.length)section.append(card(title('最近变更'),recent.map(x=>{
    const target=x.Request.After||x.Request.Before;
    return el('div',{class:'item'},stack(action[x.Request.Mode]+' '+label(target),source(target)),el('small',{},at(x.At)));
  })));
}
