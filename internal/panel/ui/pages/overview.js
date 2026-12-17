import {el,svg,icon,title,card,button,empty,stack,line,clock,bytes} from '../kit.js';
import {observeHost} from '../resource-feed.js';
import {newSite,siteStatus} from './sites.js';

const ratio=(used,total)=>total?100*used/total:null;
const rate=n=>Number.isFinite(n)?bytes(n)+'/s':'—';
function meter(label,value,note,stamp){
  const has=Number.isFinite(value);
  const tone=has?(value>=90?'hot':value>=70?'warm':''):'none';
  const fill=svg('rect',{x:0,y:0,height:6,rx:3,width:Math.min(100,Math.max(0,value||0))+'%',class:'fill'});
  const bar=svg('svg',{width:'100%',height:6,'aria-hidden':true},
     svg('rect',{width:'100%',height:6,rx:3}),fill);
  return el('div',{class:'meter '+tone},el('span',{},label),
     el('strong',{},has?(Math.round(value*10)/10).toString():'—',has&&el('span',{},'%')),
     bar,el('small',{},note),stamp);
}
function uptime(t){
  if(!t)return '运行时间未知';
  const hours=Math.floor(t/3600);
  if(hours===0)return '已运行 '+Math.max(1,Math.floor(t/60))+' 分钟';
  return '已运行 '+(hours>=24?Math.floor(hours/24)+' 天 ':'')+(hours%24)+' 小时';
}
const chartNames={network:'网络',resources:'处理器与内存'};
const legend={network:['接收','发送'],resources:['CPU','内存']};
function history(points,kind){
  const net=kind==='network',sample=points.at(-1);
  const series=net?[p=>p.RX,p=>p.TX]:[p=>p.CPU,p=>ratio(p.MemoryUsed,p.MemoryTotal)];
  const latest=series.map(f=>f(sample));
  const labels=legend[kind].map((name,i)=>el('span',{class:'series a'+i},name,el('b',{},net?rate(latest[i]):Number.isFinite(latest[i])?latest[i].toFixed(1)+'%':'—')));
  const ready=points.filter(p=>series.some(fn=>Number.isFinite(fn(p))));
  const readings=el('div',{class:'seriesGroup'},labels);
  if(ready.length<2)return el('div',{},readings,el('div',{class:'plotWait'},points.length<4?'正在收集采样…':'暂未取得此指标'));
  const peak=Math.max(0,...series.flatMap(f=>ready.map(n=>f(n)||0)));
  const max=net?Math.max(1,peak*1.12):100;
  const start=ready[0].TimeMS,duration=Math.max(1,sample.TimeMS-start);
  const chart=svg('svg',{viewBox:'0 0 620 170',preserveAspectRatio:'none',class:'plot',role:'img','aria-label':chartNames[kind]+'历史采样'});
  [8,58,108,158].forEach(y=>chart.append(svg('line',{x1:0,x2:620,y1:y,y2:y})));
  series.forEach((value,i)=>{
    let group=[],last=0;
    const id='stats'+i;
    chart.append(svg('defs',{},svg('linearGradient',{id,x1:0,x2:0,y1:0,y2:1,class:'a'+i},
      svg('stop',{offset:0,'stop-opacity':.18}),svg('stop',{offset:1,'stop-opacity':.012}))));
    function draw(){
      if(!group.length)return;
      const [cx,cy]=group.at(-1);
      const d='M'+group.map(p=>p.join(' ')).join('L');
      chart.append(svg('path',{d:d+'L'+cx+' 158 L'+group[0][0]+' 158 Z',fill:'url(#'+id+')'}),
        svg('path',{class:'trace a'+i,d}),svg('circle',{class:'a'+i,cx,cy,r:3.5}));
      group=[];
    }
    for(const item of points){
      const n=value(item);
      if(!Number.isFinite(n)){draw();continue}
      if(item.TimeMS-last>2400)draw();
      group.push([4+612*(item.TimeMS-start)/duration,158-150*n/max]);
      last=item.TimeMS;
    }
    draw();
  });
  return el('div',{},readings,chart,el('div',{class:'axis'},clock(start/1000),el('small',{},net?'峰值 '+rate(peak):'上限 100%'),clock(sample.Time)));
}

export async function overview(ctx){
  const {actions,section,signal,data,go}=ctx;
  const stamp=el('span',{class:'live'},'采样中');
  const stats=el('div',{class:'meters'}),foot=el('div',{class:'foot'});
  const resource=card(title('主机资源',stamp),stats,foot);
  resource.classList.add('monitor');
  const plot=el('div',{class:'chart'});
  let kind='network',series=[],userSelected=false;
  const options=el('div',{class:'segments'},Object.entries(chartNames).map(([k,label])=>button(label,()=>{userSelected=true;kind=k;paint()},'tab')));
  const paint=()=>{
    [...options.children].forEach((node,i)=>node.setAttribute('aria-pressed',String(Object.keys(chartNames)[i]===kind)));
    if(series.length)plot.replaceChildren(history(series,kind));
  };
  const recent=[...data.Sites].sort((a,b)=>b.Changed-a.Changed).slice(0,4);
  const sites=card(title('最近的网站',button('查看全部',()=>go('sites'),'link')),
    recent.length?recent.map(s=>button([el('span',{class:'siteMark'},icon('sites')),stack(s.Names[0],bytes(s.Bytes+s.DBBytes)+' / '+bytes(s.QuotaMiB*1048576)),siteStatus(s,data.Serving?.[s.ID])],()=>go('sites',s.ID),'siteQuick')):
    empty('还没有网站','创建网站后，可以在这里继续管理。'));
  const graph=card(title('实时趋势',options),plot);
  if(!ctx.visit)actions.append(button('新建网站',()=>newSite(ctx),'primary','plus'));
  section.append(resource,el('div',{class:'overviewPair'},graph,sites));

  const pause=(reason,last)=>{
    stamp.textContent=reason+(last?' · '+clock(last.Time):'');
    stamp.classList.add('stale');
    stats.classList.add('old');
    plot.classList.add('old');
  };
  function paintSample(data,points){
    const p=points.at(-1);
    const freshDisk=p.DiskOK&&p.DiskAt>0&&data.NowMS>=p.DiskAt&&data.NowMS-p.DiskAt<=data.DiskIntervalMS+2500;
    const diskText=(freshDisk?'磁盘':'磁盘未更新')+(p.DiskAt?' '+clock(p.DiskAt/1000):'');
    series=points;
    if(!userSelected&&points.length>=4&&!points.some(n=>n.RX!=null||n.TX!=null)&&!options.contains(document.activeElement))kind='resources';
    stamp.textContent='每秒更新 · '+clock(p.Time);
    stamp.classList.remove('stale');
    stats.classList.remove('old');
    plot.classList.remove('old');
    stats.dataset.sequence=String(p.Sequence);
    stats.dataset.measured=String(p.TimeMS);
    stats.dataset.diskAt=String(p.DiskAt);
    stats.replaceChildren(
      meter('CPU',p.CPU,data.Cores+' 核'),
      meter('内存',ratio(p.MemoryUsed,p.MemoryTotal),p.MemoryTotal?bytes(p.MemoryUsed)+' / '+bytes(p.MemoryTotal):'暂未取得数据'),
      meter('系统盘',ratio(p.DiskUsed,p.DiskTotal),p.DiskTotal?(freshDisk?'可用 ':'上次可用 ')+bytes(p.DiskAvailable):'暂未取得数据'),
      meter('负载',p.Load==null?null:100*p.Load/data.Cores,p.Load==null?'当前系统不提供':'1 分钟均值 '+p.Load));
    const os=({windows:'Windows',linux:'Linux'})[data.OS]||data.OS;
    foot.replaceChildren(el('small',{},os+' · '+uptime(p.Uptime)),
      el('small',{class:freshDisk?'diskStamp':'diskStamp late'},diskText+(freshDisk?' · 每 '+data.DiskIntervalMS/1000+' 秒':'')));
    paint();
  }
  await observeHost(signal,paintSample,pause);
}
