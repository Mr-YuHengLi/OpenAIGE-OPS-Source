import {el,title,card,tag,button,empty,stack,line,at,bytes,field,input,modal,glyph,notify} from '../kit.js';
import {request,panelPath} from '../api.js';

export async function backups(ctx,site){
  const {id,signal,section,actions,heading,go}=ctx;
  const api='backups/'+id;
  const external=ctx.data.Serving?.[id];
  heading.replaceChildren(glyph('back','返回网站',()=>go('sites',id)),'备份与恢复');
  const state=await request(api,{signal});
  if(signal.aborted)return;
  const commit=async(Action,Ref,Confirm)=>{
    const changed=await request(api,{head:state.Head,body:{Action,Ref,Confirm}});
    const actual=await request(api);
    if(actual.Head!==changed.Head||JSON.stringify(actual.Records)!==JSON.stringify(changed.Records))throw Error('备份列表已变化，请刷新核对。');
    if(Action==='restore'){
      const snapshot=state.Records.find(x=>x.Ref===Ref);
      const view=await request('sites');
      const restored=view.Sites.find(x=>x.ID===id);
      if(view.Head!==actual.Head||!restored||restored.DBBytes!==snapshot.Database||Object.keys(restored.Files).length!==snapshot.Files)
        throw Error('还原回执不一致，请核对本站文件与数据库。');
    }
    await ctx.refresh();
  };
  const create=async()=>{await commit('create');notify('备份已创建，并通过完整性检查')};
  const verify=async ref=>{await commit('verify',ref);notify('备份文件与数据校验通过')};
  function restore(row){
    modal('恢复本站',[
      stack(site.Names[0],at(row.At)+' · '+bytes(row.Size)),
      el('p',{},'将覆盖本站的文件、数据库、域名和配额。不会恢复智能体授权或 TLS 私钥。'),
      field('输入网站标识 '+id+' 确认',input('confirm','',{required:true,autocomplete:'off',autocapitalize:'none'}))],
      {save:'确认恢复',danger:true,onSave:async v=>{
        if(v.confirm!==id)throw Error('网站标识不匹配。');
        await commit('restore',row.Ref,v.confirm);
        return '已恢复本站文件和数据库';
      }});
  }
  function forget(row){
    modal('移出备份列表',[
      stack(at(row.At),row.Ref.slice(0,12)),
      field('输入网站标识 '+id+' 确认',input('confirm','',{required:true,autocomplete:'off',autocapitalize:'none'}),'此索引将不再可用，历史归档未物理删除。')],
      {save:'移出列表',danger:true,onSave:async v=>{
        if(v.confirm!==id)throw Error('网站标识不匹配。');
        await commit('forget',row.Ref,v.confirm);
        return '已移出备份列表';
      }});
  }
  actions.append(button('立即备份',create,'primary','cloud'));
  const list=card(title(site.Names[0],tag(state.Records.length+' / 24')));
  if(external)list.append(el('p',{class:'hint'},'备份仅包含本地文件、网站设置和 SQLite 数据库，不含独立服务。切回静态文件后可恢复。'));
  if(!state.Records.length)list.append(empty('暂无备份','将本站文件、网站设置和 SQLite 数据库一起保存为可下载的 ZIP。'));
  for(const row of state.Records){
    const download=el('a',{class:'button link',href:panelPath('api/'+api+'/'+row.Ref),download:''},'下载');
    list.append(el('div',{class:'item'},stack(at(row.At)+' · '+bytes(row.Size),row.Files+' 项文件 · 数据库 '+bytes(row.Database)+' · 校验 '+at(row.Checked)),
      line(download,button('校验',()=>verify(row.Ref),'link'),!external&&button('恢复',()=>restore(row),'secondary'),
        glyph('close','移出备份列表',()=>forget(row)))));
  }
  list.append(el('p',{class:'hint'},'备份保存在本机，建议另存到安全的离线位置。'));
  section.append(list);
}
