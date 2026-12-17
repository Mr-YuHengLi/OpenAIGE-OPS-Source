import {el,button,modal,tag,card,title,stack,line,input,field,checkbox,empty,raw,at} from '../kit.js';
import {request,identity} from '../api.js';
const scopes={
  Read:'读取文件',Write:'新建及修改',Delete:'删除文件',
  Publish:'整站发布',Configure:'网站设置',Rollback:'版本回滚'
};
async function fingerprint(key){
  const bytes=raw(key);
  if(bytes.length!==32)throw Error('请填写客户端生成的 32 字节 Ed25519 公钥。');
  const digest=await crypto.subtle.digest('SHA-256',bytes);
  return [...new Uint8Array(digest)].map(b=>b.toString(16).padStart(2,'0')).join('');
}
async function commit(ctx,Action,Client){
  const receipt=await request('clients',{head:ctx.data.Head,body:{Action,Client}});
  const after=await request('clients');
  const saved=after.Clients[Client.Fingerprint];
  if(receipt.Head!==after.Head||(Action==='delete'?!!saved:!saved||saved.Generation===Client.Generation||saved.Label!==Client.Label||
    saved.Active!==Client.Active||saved.Metrics!==Client.Metrics||Object.keys(saved.Sites).length!==Object.keys(Client.Sites).length||
    Object.entries(Client.Sites).some(([id,g])=>Object.keys(scopes).some(permission=>g[permission]!==saved.Sites[id]?.[permission]))))
    throw Error('授权已变化，请重新打开并核对权限。');
  await ctx.refresh();
  return Action==='delete'?'已移除智能体':'权限已保存并核对';
}
function edit(ctx,agent){
  const key=input('publicKey',agent?.PublicKey||'',{required:true,spellcheck:'false',autocapitalize:'none',autocomplete:'off'});
  const digest=el('code',{class:'fingerprint'},agent?.Fingerprint||'');
  const verified=checkbox('verified','已与客户端逐字核对指纹');
  key.oninput=async()=>{
    verified.querySelector('input').checked=false;
    const typed=key.value.trim();
    digest.textContent='';
    try{const id=await fingerprint(typed);if(key.value.trim()===typed)digest.textContent=id}catch{}
  };
  const grants=ctx.data.Sites.map(site=>{
    const current=agent?.Sites[site.ID];
    const options=Object.entries(scopes).map(([k,label])=>checkbox(site.ID+':'+k,label,!!current?.[k]));
    const [read,...others]=options.map(label=>label.querySelector('input'));
    const all=checkbox('all:'+site.ID,'勾选本站全部权限',others.every(node=>node.checked));
    const select=all.querySelector('input');
    function summarize(){
      const group=[read,...others],count=group.filter(n=>n.checked).length;
      select.checked=count===group.length;
      select.indeterminate=count>0&&count<group.length;
    }
    summarize();
    select.onchange=()=>{for(const node of [read,...others])node.checked=select.checked;summarize()};
    read.onchange=()=>{if(!read.checked)for(const node of others)node.checked=false;summarize()};
    for(const node of others)node.onchange=()=>{
      if(node.checked)read.checked=true;
      summarize();
    };
    return el('fieldset',{class:'grants'},el('legend',{},site.Names[0]),all,el('div',{class:'options'},options));
  });
  modal(agent?'编辑权限':'添加智能体',[
    field('名称',input('name',agent?.Label||'',{required:true,maxlength:40,autocomplete:'off'})),
    !agent&&field('客户端公钥',key,'仅粘贴 ops-agent 输出的 PublicKey，不要输入私钥。'),
    agent?el('details',{class:'signatureDetail'},el('summary',{},'查看公钥指纹'),digest):field('SHA-256 指纹',digest),
    !agent&&verified,
    checkbox('active','允许此智能体接入',agent?.Active??false),
    checkbox('metrics','查看主机资源',agent?.Metrics??false),
    title('网站权限'),
    grants.length?grants:el('small',{},'先创建网站，即可在这里分配独立权限。')
  ],{save:'保存权限',wide:!!agent,footnote:'只授予勾选项，不包含主机终端。发布或回滚将替换本站内容；网站设置可调整域名、启停和配额。',onSave:async v=>{
    const PublicKey=agent?.PublicKey||v.publicKey.trim();
    const Fingerprint=await fingerprint(PublicKey);
    if(!agent&&(!v.verified||Fingerprint!==digest.textContent))throw Error('请先与客户端核对完整公钥指纹。');
    const Sites=Object.create(null);
    for(const site of ctx.data.Sites)if(v[site.ID+':Read']){
      Sites[site.ID]=Object.fromEntries(Object.keys(scopes).map(k=>[k,!!v[site.ID+':'+k]]));
    }
    return commit(ctx,agent?'edit':'add',{Fingerprint,Label:v.name.trim(),PublicKey,Sites,Metrics:!!v.metrics,Active:!!v.active,Generation:agent?.Generation||''});
  }});
}
const names={read:'状态与日志',restart:'应用重启',publish:'发布',rollback:'回滚',
  'site.file.write':'静态文件编辑','site.file.organize':'整理静态文件'};
const states={active:'已登记',pending:'待配对',expired:'已过期',revoked:'已撤销',deleted:'已移除'};
const date=seconds=>seconds?new Date(seconds*1000).toLocaleString('zh-CN',{year:'numeric',month:'short',day:'numeric',hour:'2-digit',minute:'2-digit',hour12:false}):'无记录';

function previous(client){
  const r=client.Registration;
  const type=client.Default?'默认接入':'独立接入';
  const label=r?.Name||type;
  const event=states[client.Status];
  function directions(){
    const targets=[];
    if(r.Stage)targets.push('待发布版本');
    if(r.Back)targets.push('回滚版本');
    if(r.StaticGeneration)targets.push('静态文件授权代次');
    return [
      stack('原授权范围',r.Site),
      stack('曾勾选的权限',r.Actions.map(x=>names[x]).join('、')),
      stack('授权截止',date(r.Expires)+(r.Expires<=r.Recorded?'（记录时已过期）':'')),
      targets.length>0&&stack('原版本约束',targets.join('、'))
    ];
  }
  function detail(){
    const body=[
      stack(type,event+' · '+(r?'记录于 '+date(r.Recorded):'仅有原登记摘要')),
      r?.Granted&&stack('原登记时间',date(r.Granted)),
      r?.LastAck&&stack('最近一次原系统回执',date(r.LastAck)),
      r?.Revoked&&stack('撤销时间',date(r.Revoked)),
      r?.Deleted&&stack('移除时间',date(r.Deleted)),
      r?.Mode?directions():r&&stack('原网站授权','未记载网站权限'),
      client.Fingerprint&&field('原公钥指纹 · SHA-256',el('code',{class:'fingerprint'},client.Fingerprint)),
      el('p',{},'这是历史记录，不表示当前在线。原系统继续管理这条登记，新面板不会重复授权。')
    ];
    modal(label,body.filter(Boolean));
  }
  return el('div',{class:'item'},stack(label, type+(r?.Site?' · '+r.Site:'')),tag(event),
     button('查看记录',detail,'link'));
}

export async function agents(ctx){
  const {actions,section,signal}=ctx;
  const roster=await request('clients',{signal});
  if(roster.Head!==ctx.data.Head)throw Error('授权列表已变化，请重新读取。');
  const clients=Object.values(roster.Clients);
  if(ctx.visit){
    const rows=clients.map(agent=>el('div',{class:'item'},stack(agent.Label,agent.SiteCount+' 个网站'),tag(agent.Active?'已授权':'已停用')));
    section.append(card(title('已授权客户端',tag(rows.length+' 个')),rows.length?rows:empty('工作区暂无授权客户端','现网接入仍由原面板管理。'),
      el('p',{class:'hint'},'临时访问不能添加智能体或修改权限。')));
    return;
  }
  actions.append(button('添加智能体',()=>edit(ctx),'primary','plus'));
  const rows=clients.map(agent=>{
    const recent=roster.Recent[agent.Fingerprint];
    const signed=()=>modal('接入签名',[
      stack(agent.Label,'Ed25519 · 每次请求独立校验'),
      field('SHA-256 公钥指纹',el('code',{class:'fingerprint'},agent.Fingerprint)),
      field('最近成功回执',el('span',{},recent?at(recent.At)+' · '+recent.Method:'本次授权暂无成功回执'))
    ]);
    const remove=()=>modal('移除 '+agent.Label,el('p',{},'立即撤销该公钥的全部授权，不会删除网站。'),
      {save:'确认移除',danger:true,onSave:()=>commit(ctx,'delete',agent)});
    const label=agent.Active?recent?'已有回执':'待首次请求':'已停用';
    return el('div',{class:'item'},stack(agent.Label,[Object.keys(agent.Sites).length+' 个网站',agent.Metrics?'主机资源':'',recent?at(recent.At):''].filter(Boolean).join(' · ')),
      tag(label,recent?'on':''),line(button('编辑权限',()=>edit(ctx,agent),'secondary'),button('签名',signed,'link'),button('移除',remove,'warnText')));
  });
  section.append(card(title('已授权客户端',tag(clients.length+' 个')),rows.length?rows:roster.Retained?.length?el('p',{},'尚未在此面板另行授权。'):empty('尚未添加智能体','先在客户端生成独立公钥，再选择要管理的网站。')),
    roster.Retained?.length?card(title('原系统登记',tag('未在此授权','amber')),
      el('p',{},'保留原登记及权限记录。此处不重复授权，也不代表原接入仍然有效。'),
      roster.Retained.map(previous)):document.createDocumentFragment(),
    identity().Mode==='workspace'?el('p',{},'已有智能体请通过原面板管理。工作区不转发原签名请求。'):
    el('details',{class:'sensitive'},el('summary',{},'如何接入本机 MCP？'),el('p',{},'仅限本机带有 stdio 支持的客户端。初始化后，将输出的公钥添加到此页面并核对指纹。再将下面的启动方式填入客户端，替换路径。'),
      el('pre',{},'ops-agent -init -key <私有文件绝对路径>'),el('pre',{},'ops-agent -port '+location.port+' -key <同一个文件绝对路径>')));
}
