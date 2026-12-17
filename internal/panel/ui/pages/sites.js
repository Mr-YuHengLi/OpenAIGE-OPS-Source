import {el,title,card,tag,button,empty,stack,line,at,bytes,field,input,checkbox,modal,b64,glyph} from '../kit.js';
import {routing} from './routes.js';
import {schedule} from './schedule.js';
import {database} from './database.js';
import {backups} from './backups.js';
import {identity,request,mutate} from '../api.js';

export function siteStatus(s,route){
  return !s.Enabled?tag('已暂停'):route?tag(route.Runtime==='proxy'?'反向代理':'独立服务','on'):(s.HasIndex||s.Files?.['index.html'])?tag('已启用','on'):tag('待部署','amber');
}
const siteName=s=>s.Names[0];
const used=s=>bytes(s.Bytes+s.DBBytes)+' / '+bytes(s.QuotaMiB*1048576);
export const newSite=ctx=>configure(ctx);
function configure(ctx,s){
  const id=input('id',s?.ID||'',{required:true,pattern:'[a-z][a-z0-9\\-]{0,31}',readonly:!!s,autocapitalize:'none',maxlength:32});
  const domains=el('textarea',{rows:3,name:'names',required:true,autocapitalize:'none',placeholder:'www.example.com',spellcheck:false},s?s.Names.join('\n'):'');
  let edited=!!s;
  id.oninput=()=>{edited=!!id.value};
  domains.oninput=()=>{
    if(!edited)id.value=domains.value.trim().toLowerCase().replace(/^www\./,'').split('.')[0].replace(/[^a-z0-9-]/g,'').slice(0,32);
  };
  modal(s?'网站设置':'新建网站',[
    field('绑定域名',domains,'首行是主域名，每行一个，最多 16 个。'),
    field('网站标识',id,s?'创建后不可更改。':'英文小写字母开头，用于区分网站。'),
    field('容量上限（MiB）',input('quota',s?.QuotaMiB||8192,{type:'number',min:1,max:8192,required:true}),'文件和归属数据库合计，最高 8 GiB。'),
    checkbox('enabled','启用网站',s?.Enabled??true)
  ],{save:s?'保存设置':'创建网站',onSave:async values=>{
    const ID=values.id;
    const Names=values.names.trim().split(/\s+/);
    const QuotaMiB=Number(values.quota);
    const Enabled=!!values.enabled;
    const check=await mutate(ctx.data.Head,{ID,Action:s?'configure':'create',Enabled,Names,QuotaMiB});
    const actual=check.Sites.find(x=>x.ID===ID);
    if(!actual||actual.Enabled!==Enabled||actual.Names.join()!==Names.join().toLowerCase()||actual.QuotaMiB!==QuotaMiB)
      throw Error('读取到的站点设置与提交不符。请刷新核对。');
    if(s)await ctx.refresh();else ctx.go('sites',ID);
    return s?'设置已保存':'网站已创建';
  }});
}
function publish(ctx,s){
  const pack=input('bundle','',{type:'file',accept:'.zip',required:true});
  const replace=Object.keys(s.Files).length>0;
  const ack=checkbox('confirm','替换本站全部文件，保留旧版以便回滚。');
  pack.onchange=()=>ack.querySelector('input').checked=false;
  modal('发布 '+siteName(s),[
    field('静态发布包',pack,'ZIP 根目录须有 index.html。单文件不超过 10 MiB，解包总量不超过 64 MiB。'),
    replace&&ack
  ],{save:'发布版本',onSave:async v=>{
    if(!/\.zip$/i.test(v.bundle.name)||v.bundle.size>64*1048576)throw Error('请选择不超过 64 MiB 的 ZIP。');
    if(replace&&!v.confirm)throw Error('请先确认整站替换。');
    const Payload=b64(new Uint8Array(await v.bundle.arrayBuffer()));
    const data=await mutate(ctx.data.Head,{Action:'publish',ID:s.ID,Replace:replace,Payload});
    if(!data.Sites.find(x=>x.ID===s.ID)?.Files['index.html'])throw Error('未读回首页，请核对版本记录。');
    await ctx.refresh();
    return s.Enabled?'已切换到新版本':'新版本已保存，网站仍暂停';
  }});
}
export async function history(ctx,s){
  const versions=await request('history/'+s.ID,{signal:ctx.signal});
  if(ctx.signal.aborted)return;
  const list=el('div',{class:'versions'});
  for(const v of versions){
    const pick=input('target',v.Version,{type:'radio',disabled:v.Version===s.Version,required:true});
    list.append(el('label',{class:'version'},pick,stack(v.Names[0],(v.SourceRevision?'原版 '+v.SourceRevision.slice(0,6)+' · ':'')+at(v.Changed)+' · '+bytes(v.Bytes)+' · '+(v.Enabled?'启用':'暂停')),
      v.Version===s.Version?tag('当前','on'):el('code',{},v.Version.slice(0,8))));
  }
  modal('历史版本',[
    el('p',{},'仅恢复本站文件、域名、状态和配额。不会覆盖数据库或其他网站。'),list,
    versions.length>1?checkbox('confirm','确认将所选版本切换为当前版本'):el('small',{},'尚无其他版本。')
  ],versions.length>1?{save:'确认回滚',onSave:async ({target,confirm})=>{
    if(!target||!confirm)throw Error('请选择版本并确认回滚。');
    const data=await mutate(ctx.data.Head,{Action:'rollback',ID:s.ID,Restore:target});
    const actual=data.Sites.find(x=>x.ID===s.ID);
    const chosen=versions.find(v=>v.Version===target);
    if(!actual||actual.Enabled!==chosen.Enabled||chosen.Names.join()!==actual.Names.join()||actual.Bytes!==chosen.Bytes)throw Error('回读与预期不符。');
    await ctx.refresh();return '已回滚本站';
  }}:{});
}
function toggle(ctx,s){
  const label=s.Enabled?'暂停网站':'启用网站';
  modal(label,[stack(siteName(s),s.Enabled?'暂停后暂时无法访问网站，文件和设置会保留。':'新请求将再次使用当前版本。')],
    {save:label,onSave:async()=>{
      await mutate(ctx.data.Head,{Action:'configure',ID:s.ID,Names:s.Names,Enabled:!s.Enabled,QuotaMiB:s.QuotaMiB});
      await ctx.refresh();return '网站状态已更新';
    }});
}
function remove(ctx,s){
  modal('移除 '+siteName(s),[
    field('输入网站标识 '+s.ID+' 确认',input('name','',{required:true,autocomplete:'off'}),'从当前列表移除，解绑域名；保留历史记录。')
  ],{save:'确认移除',danger:true,onSave:async v=>{
    if(v.name!==s.ID)throw Error('输入的网站标识不匹配。');
    await mutate(ctx.data.Head,{Action:'remove',ID:s.ID,Restore:v.name});
    ctx.go('sites');return '已移除网站';
  }});
}
async function detail(ctx,s){
  ctx.section.classList.add('siteDetail');
  const active=ctx.data.Serving?.[s.ID];
  const source=el('div',{class:'item'},stack('运行方式','读取中…'));
  const plan=card(el('small',{role:'status'},'读取执行计划…'));
  const {actions,heading,section,go}=ctx;
  heading.replaceChildren(glyph('back','返回网站',()=>go('sites')),siteName(s));
  actions.append(button('网站设置',()=>configure(ctx,s),active?'primary':'secondary'));
  if(!active)actions.append(button('发布版本',()=>publish(ctx,s),'primary'));
  const row=(label,desc,...actions)=>el('div',{class:'item'},stack(label,desc),line(actions));
  const preview=identity().Mode==='loopback'&&el('a',{class:'button secondary',target:'_blank',rel:'noopener noreferrer',
    href:'http://'+s.ID+'.localhost:'+identity().PreviewPort+'/'},'本机预览');
  section.append(
    card(title('网站信息',siteStatus(s,active)),
      row('网站标识',s.ID,s.Enabled&&(active||s.Files['index.html'])&&preview,button(s.Enabled?'暂停网站':'启用网站',()=>toggle(ctx,s),'secondary')),
      source,row('绑定域名',s.Names.join(' · '),button('编辑域名',()=>configure(ctx,s),'link')),
      row('SSL 证书',s.Names.length+' 个域名',button('证书与续签',()=>go('ssl',s.ID),'link')),
      row('存储空间',used(s)+'，含数据库 '+bytes(s.DBBytes),button('调整配额',()=>configure(ctx,s),'link'))),
    card(title(active?'本站数据':'文件与发布'),active?el('p',{class:'hint'},'当前内容来自独立服务。原静态文件已保留，切回静态后可继续编辑、发布和恢复。'):row('网站文件',Object.keys(s.Files).length+' 项 · 静态站点',button('文件管理',()=>go('files',s.ID),'secondary')),
      !active&&row('当前版本',s.Version.slice(0,12)+' · '+at(s.Changed),button('历史版本',()=>history(ctx,s),'secondary')),
      row('数据库',s.DBBytes?'SQLite · '+bytes(s.DBBytes):'未建表',button('管理数据库',()=>go('sites',s.ID,'db'),'secondary')),
      row('备份与恢复',active?'不含独立服务的代码和数据':'文件、网站配置与数据库',button('管理备份',()=>go('sites',s.ID,'backups'),'secondary')),
      row('操作记录','仅查看本站的变更',button('操作日志',()=>go('audit',s.ID),'link'))),
    plan);
  if(!active)section.append(el('details',{class:'sensitive'},el('summary',{},'移除网站'),row('保留历史版本','移除前请另存所需数据。',button('移除网站',()=>remove(ctx,s),'danger'))));
  plan.classList.add('scheduleCard');
  await Promise.all([schedule(ctx,plan),routing(ctx,s,source)]);
}
export function sites(ctx){
  const {data,actions,section,id}=ctx;
  if(ctx.visit){
    const rows=data.Sites.map(s=>el('div',{class:'item'},stack(siteName(s),s.Names.join(' · ')+' ／ '+used(s)),siteStatus(s,data.Serving?.[s.ID]),button('文件摘要',()=>ctx.go('files',s.ID),'link')));
    section.append(card(title('工作区网站',tag(rows.length+' 个')),rows.length?rows:empty('工作区还没有网站','现网网站未导入，不受预览影响。')));
    return;
  }
  const site=data.Sites.find(s=>s.ID===id);
  if(site&&ctx.tab==='db')return database(ctx,site);
  if(site&&ctx.tab==='backups')return backups(ctx,site);
  if(site)return detail(ctx,site);
  if(id)return section.append(empty('没有找到该网站','它可能已被移除。',button('返回网站',()=>ctx.go('sites'),'secondary')));
  actions.append(button('新建网站',()=>configure(ctx),'primary','plus'));
  if(!data.Sites.length)return section.append(card(empty('还没有网站','新建后可以设置域名、管理文件和发布静态站点。')));
  const filter=input('search','',{type:'search',placeholder:'搜索域名或标识','aria-label':'搜索网站'});
  const list=el('div',{class:'siteList'});
  const redraw=()=>{
    const q=filter.value.trim().toLowerCase();
    const rows=data.Sites.filter(s=>[s.ID,...s.Names].some(n=>n.includes(q)));
    list.replaceChildren(...rows.map(s=>el('div',{class:'siteRow'},stack(siteName(s),s.ID+' · '+s.Names.length+' 个域名'),siteStatus(s,data.Serving?.[s.ID]),
      el('span',{class:'siteSize'},used(s)),line(!data.Serving?.[s.ID]&&button('文件',()=>ctx.go('files',s.ID),'link'),button('管理网站',()=>ctx.go('sites',s.ID),'secondary')))));
    if(!rows.length)list.append(empty('没有匹配的网站','可以查找域名、别名或网站标识。'));
  };
  filter.oninput=redraw;
  section.append(card(el('div',{class:'sectionTitle'},el('h2',{},data.Sites.length+' 个网站'),filter),list));
  redraw();
}
