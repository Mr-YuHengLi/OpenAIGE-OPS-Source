import {el,title,card,tag,button,empty,stack,line,field,input,modal,checkbox,at} from '../kit.js';
import {request} from '../api.js';
const date=t=>new Date(t*1000).toLocaleDateString('zh-CN',{year:'numeric',month:'short',day:'numeric'});
async function apply(ctx,state,record,values){
  const body={ID:record.ID,Name:record.Name,...values};
  const r=await request('ssl',{head:state.Head,body});
  const after=await request('ssl');
  const actual=after.Records.find(x=>x.ID===record.ID&&x.Name===record.Name);
  if(!actual||r.Head!==after.Head||(body.Action==='issue'?
    !actual.Valid||actual.Fingerprint===record.Fingerprint:
    actual.Auto!==body.Auto||actual.Days!==body.Days))
    throw Error('未读回相符的证书记录，请刷新核对。');
  await ctx.refresh();
}
function policy(ctx,state,r){
  modal('自动续签',[
    stack(r.Name,r.Valid?'证书有效期至 '+date(r.Expires):'没有有效证书'),
    checkbox('auto','自动申请并续签',r.Auto),
    field('提前天数',input('days',r.Days,{type:'number',min:7,max:45,required:true,inputmode:'numeric'}),
      '支持 7 至 45 天。短期证书在剩余有效期不超过三分之一时续签。'),
    !state.Configured&&el('small',{},'本机未配置签发服务。可以保存策略，不会向证书机构发出请求。'),
    state.Configured&&!r.Permitted&&el('small',{},'本网站与域名未获得签发授权。可以保存策略，但不会申请证书。'),
    !r.Enabled&&el('small',{},'网站已暂停，自动任务不会为它申请证书。'),
    r.Fingerprint&&field('证书 SHA-256 指纹',el('code',{class:'fingerprint'},r.Fingerprint))
  ],{save:'保存策略',onSave:async v=>{
    await apply(ctx,state,r,{Action:'configure',Auto:!!v.auto,Days:Number(v.days)});
    return !v.auto?'已关闭自动续签':!state.Configured?'策略已保存，签发服务尚未连接':!r.Permitted?'策略已保存，等待签发授权':'已保存自动续签策略';
  }});
}
function issue(ctx,state,r){
  const action=r.Fingerprint?'手动续签':'申请证书';
  modal(action,[stack(r.Name,'只为此域名签发。未通过验证的结果不会替换原证书。'),
    field('输入完整域名确认',input('domain','',{autocapitalize:'none',required:true,autocomplete:'off'}))],
    {save:action,onSave:async v=>{
      if(v.domain!==r.Name)throw Error('输入的域名不匹配。');
      await apply(ctx,state,r,{Action:'issue',Confirm:v.domain});
      return state.CustomTrust?'通过本地信任库验证，已保存':'已验证并保存证书链';
    }});
}
export async function ssl(ctx){
  const {section,actions,signal,id,go}=ctx;
  const state=await request('ssl',{signal});
  if(signal.aborted)return;
  if(id)actions.append(button('全部域名',()=>go('ssl'),'secondary'));
  const rows=state.Records.filter(r=>!id||id===r.ID);
  if(!rows.length){
    section.append(card(empty('暂无绑定域名','请先在网站设置中绑定域名。',button(ctx.visit?'查看网站':'管理网站',()=>go('sites'),'secondary'))));
    return;
  }
  const details=card(title('域名证书',tag(rows.length+' 个域名')));
  for(const r of rows){
    if(r.Retained){
      details.append(el('div',{class:'item'},stack(line(r.Name,tag('原系统保管','amber')),
        '仅保留证书指纹，不在此处重复签发。'),el('code',{class:'fingerprint'},r.Fingerprint)));
      continue;
    }
    const stateName=!r.Enabled?'网站暂停':!r.Fingerprint?'未签发':r.Valid?(state.CustomTrust?'仅本地验证':'证书链有效'):'未通过验证';
    const hint=[r.Fingerprint?r.Issuer+' · 到期 '+date(r.Expires):r.ID,
      !r.Auto?'自动续签关':!state.Configured?'策略已保存 · 待配置':!r.Permitted?'等待签发授权':!r.Enabled?'自动续签暂停':
      r.Valid?'计划 '+date(r.DueAt)+' 续签':'等待签发',
      r.FailedAt?'上次未成功 · '+at(r.FailedAt):''].filter(Boolean).join('　');
    details.append(el('div',{class:'item'},stack(line(r.Name,tag(stateName,r.Enabled&&r.Valid?'on':'')),hint),
      !ctx.visit&&line(button('自动续签',()=>policy(ctx,state,r),'secondary'),
        r.Enabled&&state.Configured&&r.Permitted&&button(r.Fingerprint?'手动续签':'申请证书',()=>issue(ctx,state,r),'link'))));
  }
  details.append(el('p',{class:'hint'},!state.Configured?'本机未连接签发服务，只保存策略，尚未自动申请。':
    state.CustomTrust?'使用本地信任库，不能据此认定公网浏览器信任。':'仅列出本机核验结果，不代表公网签发和访问回路已核验。'));
  section.append(details);
}
