import {el,title,card,tag,button,empty,stack,line,bytes,field,input,modal,glyph} from '../kit.js';
import {request} from '../api.js';

const types={TEXT:'文本',INTEGER:'整数',REAL:'小数'};
const nameField=(name,placeholder)=>input(name,'',{placeholder,required:true,maxlength:40,pattern:'[a-zA-Z][a-zA-Z0-9_]{0,39}',autocomplete:'off',autocapitalize:'none'});
function create(execute){
  const rows=el('div',{class:'fields'});
  let serial=0;
  const add=()=>{
    if(rows.children.length>=16)return;
    const n=++serial;
    const type=el('select',{name:'type'+n,'aria-label':'列类型'},Object.entries(types).map(([k,label])=>el('option',{value:k},label)));
    const id=nameField('col'+n,'列名');
    id.setAttribute('aria-label','列名');
    const row=el('div',{class:'columnSetup'},id,type,glyph('close','移除列',()=>{if(rows.children.length>1)row.remove()}));
    rows.append(row);
  };
  add();
  modal('新建数据表',[
    field('表名',nameField('table','例如 inventory'),'表名与列名以英文字母开头，可用字母、数字、下划线。'),
    title('字段',button('添加列',add,'link','plus')),rows,el('small',{},'自动生成唯一的 id 列，无需另加。')
  ],{save:'创建数据表',onSave:async values=>{
    const Columns=Object.keys(values).filter(x=>x.startsWith('col')).map(k=>({Name:values[k],Type:values['type'+k.slice(3)]}));
    await execute({Action:'create',Table:values.table,Columns});
    return '数据表已创建';
  }});
}
function record(view,execute,row){
  const fields=view.Columns.map(({Name,Type})=>{
    const name='cell:'+Name;
    const value=row?.Values[Name]||'';
    return field(Name+' · '+types[Type],Type==='TEXT'?el('textarea',{name,rows:2,maxlength:4096},value):
      input(name,value,{required:true,inputmode:Type==='REAL'?'decimal':'numeric',autocomplete:'off'}));
  });
  modal(row?'编辑记录 #'+row.ID:'新增记录',fields,{save:'保存记录',onSave:async values=>{
    const Values=Object.fromEntries(view.Columns.map(c=>[c.Name,values['cell:'+c.Name]]));
    const result=await execute({Action:row?'update':'insert',Table:view.Selected,Row:row?.ID,Values,Offset:row?view.Offset:0});
    const check=row?result.Rows.find(r=>r.ID===row.ID):result.Rows[0];
    if(!check||!view.Columns.every(c=>c.Type==='TEXT'?check.Values[c.Name]===Values[c.Name]:Number(check.Values[c.Name])===Number(Values[c.Name])))
      throw Error('写入后查询的数据与输入不符，请刷新核对。');
    return '记录已保存并读回';
  }});
}
function drop(view,execute,row){
  const value=String(row?.ID||view.Selected);
  const label=row?'删除记录':'删除数据表';
  modal(label,[field('输入'+(row?'记录编号 ':'表名 ')+value+' 确认',input('confirm','',{required:true,autocapitalize:'none',autocomplete:'off'}),
    row?'删除仅影响该行。':'删除整张表及其记录。建议先备份本站。')],
    {save:'确认删除',danger:true,onSave:async values=>{
      if(values.confirm!==value)throw Error('输入内容不匹配。');
      await execute({Action:row?'delete':'drop',Table:view.Selected,Row:row?.ID,Confirm:values.confirm,Offset:row?view.Offset:0});
      return row?'已删除记录':'已删除数据表';
    }});
}
export async function database(ctx,site){
  const {id,signal,section,actions,heading,go}=ctx;
  const api='database/'+id;
  const query=(table='',offset=0)=>request(api+'?table='+encodeURIComponent(table)+'&offset='+offset,{signal});
  heading.replaceChildren(glyph('back','返回网站',()=>go('sites',id)),'数据库');
  let view=await query();
  if(signal.aborted)return;
  const execute=async body=>{
    const changed=await request(api,{head:view.Head,body});
    const actual=await query(changed.Selected,changed.Offset);
    if(actual.Head!==changed.Head||actual.Total!==changed.Total||actual.Size!==changed.Size||actual.Selected!==changed.Selected)
      throw Error('数据已发生变化，请刷新核对。');
    view=actual;
    draw();
    return view;
  };
  async function show(table,offset){
    const current=await query(table,offset);
    if(!signal.aborted){view=current;draw()}
  }
  function draw(){
    actions.replaceChildren(button('新建数据表',()=>create(execute),view.Selected?'secondary':'primary','plus'));
    if(view.Selected)actions.append(button('新增记录',()=>record(view,execute),'primary'));
    const header=card(title(site.Names[0],button('备份与恢复',()=>go('sites',id,'backups'),'link')),
      line(tag('SQLite'),el('small',{},bytes(view.Size)+' / 32 MiB · 计入网站配额')));
    if(!view.Selected){
      section.replaceChildren(header,card(empty('暂无数据表','新建第一张表时，会同时建立本站独立的 SQLite 数据库。')));
      return;
    }
    const select=el('select',{'aria-label':'当前数据表'},view.Tables.map(name=>el('option',{value:name,selected:view.Selected===name},name)));
    select.onchange=async()=>{
      select.disabled=true;
      try{await show(select.value,0)}catch{select.value=view.Selected;await ctx.refresh()}
      finally{select.disabled=false}
    };
    const grid=el('table',{class:'records'},el('thead',{},el('tr',{},['id',...view.Columns.map(c=>c.Name),'操作'].map(k=>el('th',{scope:'col'},k)))),
      el('tbody',{},view.Rows.map(r=>el('tr',{},el('td',{'data-column':'id'},String(r.ID)),view.Columns.map(c=>el('td',{'data-column':c.Name,title:r.Values[c.Name]},r.Values[c.Name])),
        el('td',{},line(button('编辑',()=>record(view,execute,r),'link'),button('删除',()=>drop(view,execute,r),'link')))))));
    section.replaceChildren(header,card(el('div',{class:'sectionTitle'},select,el('small',{},view.Total+' 条记录')),
      view.Rows.length?el('div',{class:'tableClip',tabindex:0,'aria-label':'数据记录'},grid):empty('还没有记录','点击“新增记录”填写第一行数据。'),
      view.Total>20&&line(view.Offset>0&&button('上一页',()=>show(view.Selected,view.Offset-20),'secondary'),
        view.Offset+20<view.Total&&button('下一页',()=>show(view.Selected,view.Offset+20),'secondary'))),
      el('details',{class:'sensitive'},el('summary',{},'管理当前表'),el('div',{class:'item'},stack(view.Selected,view.Total+' 条记录'),
        button('删除数据表',()=>drop(view,execute),'danger'))));
  }
  draw();
}
