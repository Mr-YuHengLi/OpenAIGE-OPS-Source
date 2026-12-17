// One active foreground request, at most once per tick. Reading resources does
// not renew a login; the session and the route own this feed's lifetime.
import {request} from './api.js';

const interval=1000;
const staleLimit=2500;
export function observeHost(signal,onData,onPause) {
  let inflight, timer, expire;
  let points=[], lastTick, seq;
  const viewable=()=>!signal.aborted && document.visibilityState==='visible';
  const clear=()=>{
    clearInterval(timer);
    clearTimeout(expire);
    inflight?.abort();
  };
  function stale(reason){
    clearTimeout(expire);
    if(!signal.aborted)onPause(reason,points.at(-1));
  }
  async function poll(){
    if(!viewable()||inflight)return;
    const attempt=new AbortController();
    const abort=AbortSignal.any([signal,attempt.signal,AbortSignal.timeout(2250)]);
    inflight=attempt;
    const before=performance.now();
    try{
      const cursor=points.at(-1);
      const data=await request('resources'+(cursor?'?since='+cursor.TimeMS:''),{signal:abort,active:false});
      if(!viewable()||attempt.signal.aborted)return;
      const p=data.Samples.at(-1);
      const now=performance.now();
      if(!p||!p.TimeMS||data.IntervalMS!==interval||!Number.isSafeInteger(p.Sequence)||
        !Number.isFinite(data.NowMS)||data.NowMS<p.TimeMS)throw Error('bad measurement');
      const parts=data.Samples;
      if(data.Partial&&(parts[0].TimeMS!==cursor?.TimeMS||parts[0].Sequence!==cursor.Sequence))throw Error('bad cursor');
      const fresh=data.NowMS-p.TimeMS+(now-before);
      if(fresh>=staleLimit)return stale('采样已延迟');
      if(seq!==p.Sequence||!data.Partial){lastTick=now;seq=p.Sequence}
      const validFor=staleLimit-Math.max(fresh,now-lastTick);
      if(validFor<=0)return stale('采样已延迟');
      clearTimeout(expire);
      expire=setTimeout(()=>stale('采样已延迟'),validFor);
      points=(data.Partial?[...points.slice(0,-1),...parts]:parts).slice(-60);
      onData(data,points);
    }catch{
      if(viewable()&&!attempt.signal.aborted)stale('连接中断');
    }finally{if(inflight===attempt)inflight=undefined}
  }
  function start(){
    clear();
    if(!viewable())return stale('已暂停');
    timer=setInterval(poll,interval);
    return poll();
  }
  signal.addEventListener('abort',clear,{once:true});
  document.addEventListener('visibilitychange',start,{signal});
  window.addEventListener('offline',()=>stale('连接中断'),{signal});
  window.addEventListener('online',()=>{if(viewable())poll()},{signal});
  window.addEventListener('pagehide',clear,{signal});
  window.addEventListener('pageshow',e=>{if(e.persisted)start()},{signal});
  return start();
}
