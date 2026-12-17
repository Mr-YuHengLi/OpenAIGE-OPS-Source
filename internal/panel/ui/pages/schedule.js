import {el,title,card,tag,button,empty,stack,line,field,input,checkbox,modal,notify} from '../kit.js';
import {request} from '../api.js';

const labels={backup:'网站备份',health:'健康检查'};
const results={verified:['备份已校验','on'],healthy:['首页正常','on'],failed:['执行失败','red'],
  running:['执行中','on'],paused:['网站已暂停','amber'],interrupted:['上次中断','red']};
const fmt=new Intl.DateTimeFormat('zh-CN',{timeZone:'Asia/Shanghai',hourCycle:'h23',month:'2-digit',day:'2-digit',hour:'2-digit',minute:'2-digit'});
const local=t=>fmt.format(new Date(t*1000));
const format=j=>j.Origin==='legacy'?'本机不重复执行':j.Next?'下次 '+local(j.Next):'计划已关闭';
const status=j=>j.Result?tag(...results[j.Result]||['待核实','amber']):null;
export async function schedule(ctx,node) {
  const {id,signal}=ctx;
  const route='schedule/'+id;
  const read=()=>request(route,{signal});
  let plan;
  try{plan=await read()}catch(e){
    if(!signal.aborted)node.replaceChildren(empty('计划读取失败',e.message,button('重试',()=>schedule(ctx,node),'secondary')));
    return;
  }
  if(signal.aborted)return;
  const locked=plan.Jobs.some(j=>j.Origin!=='local');
  const edit=()=>modal('执行计划',[
    el('small',{},'按北京时间每日执行。健康检查只验证本机首页，不代表公网可用。'),
    ...plan.Jobs.map(j=>el('div',{class:'fields planField'},
      checkbox(j.Kind,labels[j.Kind],j.Enabled),
      field('执行时间',input(j.Kind+'Time',j.At,{type:'time',required:true,step:60})))),
    el('small',{},'文件与数据库均未变化时，只校验已有备份，不重复占空间。')
  ],{save:'保存计划',onSave:async v=>{
    const job=k=>({At:v[k+'Time'],Enabled:!!v[k]});
    const body={Action:'edit',Backup:job('backup'),Health:job('health')};
    const receipt=await request(route,{head:plan.Head,body});
    const refreshed=await read();
    if(receipt.Head!==refreshed.Head||refreshed.Jobs.some(j=>{
      const desired=job(j.Kind);return desired.At!==j.At||desired.Enabled!==j.Enabled;
    }))throw Error('计划出现变更，请刷新核对执行时间。');
    await ctx.refresh();return '计划已保存并核对';
  }});
  async function check(){
    const actual=await request(route,{body:{Action:'health'},head:plan.Head});
    const j=actual.Jobs.find(j=>j.Kind==='health');
    await ctx.refresh();
    notify('本机检查：'+(results[j.Result]?.[0]||'未确认'));
  }
  node.replaceChildren(
    title('每日计划',locked?tag('原系统管理','amber'):button('编辑计划',edit,'secondary')),
    el('small',{},'北京时间 · '+(locked?'保留原计划，此处不重复执行。':'健康检查仅验证本机首页。')),
    ...plan.Jobs.map(j=>el('div',{class:'item'},stack(labels[j.Kind]+'  '+(j.Enabled?j.At:'已关闭'),
      [j.Finished&&('上次 '+local(j.Finished)),format(j)].filter(Boolean).join(' · ')),
      line(status(j),!locked&&j.Kind==='health'&&button('立即检查',check,'link'))))
  );
}
