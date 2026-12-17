import {el,card,tag,stack,title,at,empty,button} from '../kit.js';
import {request} from '../api.js';
const labels={
  'shadow.stage':'旧版记录隔离映射','schedule.edit':'编辑每日计划',
  'health.start':'开始健康检查','health.healthy':'本机首页正常','health.failed':'健康检查失败',
  'health.interrupted':'健康检查中断','health.paused':'跳过已暂停网站',
  'backup.start':'开始定时备份','backup.verified':'定时备份已校验','backup.failed':'备份失败','backup.interrupted':'备份中断',
  'route.switch':'切换运行方式','db.create':'创建数据表','db.insert':'新增记录','db.update':'编辑记录','db.delete':'删除记录','db.drop':'删除数据表','backup.create':'备份本站','backup.restore':'恢复本站','backup.verify':'校验备份','backup.forget':'移出备份列表','ssl.issue':'签发并验证证书','ssl.configure':'修改续签策略','ssl.reject':'证书申请未通过','client.add':'添加智能体','client.edit':'调整智能体权限','client.delete':'移除智能体',initialize:'初始化工作区',create:'新建网站',publish:'发布 ZIP',write:'写入文件',configure:'修改网站',mkdir:'创建目录',move:'移动文件',unlink:'移除文件',rollback:'恢复网站',remove:'移除网站'};
export async function audit(ctx){
  const records=await request('audit',{signal:ctx.signal});
  const rows=records.filter(item=>!ctx.id||item.Target===ctx.id);
  if(ctx.id)ctx.actions.append(button('返回网站',()=>ctx.go('sites',ctx.id),'secondary'));
  ctx.section.append(card(title(ctx.id?'本站变更 · '+ctx.id:'最近 100 条变更'),
    rows.length?rows.map(x=>el('div',{class:'item'},stack(labels[x.Action]||x.Action,at(x.At)+' · '+(x.Actor==='owner'?'管理员':x.Actor==='renewal'?'自动续签':x.Actor==='schedule'?'定时任务':x.Actor)),tag(x.Target==='workspace'?'本机':x.Target))):empty('尚无此站点的变更')));
}
