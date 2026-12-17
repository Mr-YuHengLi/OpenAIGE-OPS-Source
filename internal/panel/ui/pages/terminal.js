import {el,button,card,title,stack,line,tag,empty,icon,dialog,notify} from '../kit.js';
import {request,panelPath} from '../api.js';

export async function terminal(ctx){
  const config=await request('terminal',{signal:ctx.signal});
  if(ctx.visit){
    ctx.section.append(card(empty('临时访问不提供终端',config.Available?'仅独立账号可以连接。':'独立工作区未连接到主机 SSH。')));
    return;
  }
  if(!config.Available){
    ctx.section.append(card(empty('尚未启用本机 SSH','需要在面板服务端绑定专用账号、客户端身份与 SSH 主机公钥。面板不会向浏览器索取私钥。')));
    return;
  }
  ctx.section.append(card(title('本机终端',tag('已配置','on')),
    el('div',{class:'item'},stack(config.User+' @ 127.0.0.1','当前登录仅用于此管理员会话。'),
      button('打开终端',()=>open(ctx),'primary','terminal')),
    el('div',{class:'item'},stack('主机公钥指纹',config.HostKey)),
    el('div',{class:'item'},stack('连接时限','无输入 15 分钟后断开；每次连接最长 1 小时。'))));
}
async function open(ctx){
  if(dialog.open||ctx.signal.aborted)return;
  if(!window.Terminal||!window.FitAddon)throw Error('终端资源未加载，请刷新。');
  const token=await request('terminal',{body:{},signal:ctx.signal});
  if(ctx.signal.aborted)return;
  const touch=matchMedia('(max-width:680px),(pointer:coarse) and (max-width:1024px)').matches;
  const output=el('div',{class:'terminalOutput','aria-label':'终端输出'});
  const state=el('span',{role:'status'},'连接中');
  const message=el('textarea',{rows:2,placeholder:'输入命令','aria-label':'输入命令',maxlength:4096,
    autocorrect:'off',autocapitalize:'none',autocomplete:'off',spellcheck:'false',enterkeyhint:'enter'});
  const close=button('断开',()=>dialog.close(),'');
  const type=el('button',{type:'button',disabled:true},'直接输入');
  const run=el('button',{type:'button',disabled:true,class:'primary'},'运行');
  const keys=[['Ctrl+C','\x03'],['Tab','\t'],['Esc','\x1b'],['↑','\x1b[A'],['↓','\x1b[B'],['↵','\r']];
  const specials=keys.map(([label,key])=>el('button',{type:'button',disabled:true,onclick:()=>send(key)},label));
  const newline=el('button',{type:'button',disabled:true,onclick:()=>{
    message.setRangeText('\n',message.selectionStart,message.selectionEnd,'end');message.focus();
  }},'换行');
  const dock=el('div',{class:'terminalDock'},line(specials),line(type,newline,run),message);
  dialog.className='terminalWindow';
  dialog.removeAttribute('aria-labelledby');dialog.setAttribute('aria-label','本机 SSH 终端');
  dialog.replaceChildren(el('div',{class:'terminalLayout'},
    el('div',{class:'terminalHead'},icon('terminal'),'本机 SSH',state,close),output,touch&&dock));
  dialog.showModal();
  const term=new window.Terminal({cols:80,rows:24,fontSize:touch?16:15,scrollback:2500,disableStdin:touch,
    theme:{background:'#101620',foreground:'#e6efff'},cursorBlink:!touch});
  const fit=new window.FitAddon.FitAddon();
  term.loadAddon(fit);term.open(output);
  const socket=new WebSocket((location.protocol==='https:'?'wss://':'ws://')+location.host+panelPath('terminal'),['ops.terminal.v1','access.'+token.Ticket]);
  socket.binaryType='arraybuffer';
  let ready=false,direct=!touch,composing=false,timer=0,closed=false;
  const update=yes=>{
    ready=yes;
    for(const b of [message,newline,run,type,...specials])b.disabled=!yes;
  };
  const send=value=>{
    if(!ready||socket.readyState!==WebSocket.OPEN||!value)return false;
    const bytes=new TextEncoder().encode(value);
    if(bytes.length>16384||socket.bufferedAmount>65536){state.textContent='内容过长或连接正忙';return false}
    socket.send(bytes);return true;
  };
  const resize=()=>{
    if(closed||!dialog.open)return;
    const vv=window.visualViewport;
    if(touch&&vv){dialog.style.height=Math.floor(vv.height)+'px';dialog.style.top=Math.max(0,Math.floor(vv.offsetTop))+'px'}
    fit.fit();
    if(socket.readyState===WebSocket.OPEN&&term.cols>=12&&term.cols<=420&&term.rows>=4&&term.rows<=180)
      socket.send(JSON.stringify({Cols:term.cols,Rows:term.rows}));
  };
  const schedule=()=>{clearTimeout(timer);timer=setTimeout(resize,45)};
  const observer=new ResizeObserver(schedule);
  observer.observe(output);
  const vv=window.visualViewport;
  vv?.addEventListener('resize',schedule);vv?.addEventListener('scroll',schedule);
  term.onData(value=>{if(direct)send(value)});
  type.onclick=()=>{
    direct=!direct;term.options.disableStdin=!direct;
    type.textContent=direct?'命令输入':'直接输入';
    message.hidden=newline.hidden=run.hidden=direct;
    if(direct)term.focus();else message.focus();
    schedule();
  };
  message.oncompositionstart=()=>composing=true;message.oncompositionend=()=>composing=false;
  run.onclick=()=>{
    if(composing||direct)return;
    const cmd=message.value.replace(/\r\n?/g,'\n');
    if(!cmd.trim())return;
    if(/[\x00-\x09\x0b-\x1f\x7f]/.test(cmd)){state.textContent='请删除控制字符';return}
    const data=cmd.replaceAll('\n','\r');
    if(send(data.endsWith('\r')?data:data+'\r')){message.value='';message.focus();term.scrollToBottom()}
  };
  update(false);
  socket.onopen=()=>{state.textContent='等待主机';resize();if(!touch)term.focus()};
  socket.onmessage=e=>{
    if(closed)return;
    if(!ready){update(true);state.textContent='已连接'}
    term.write(new Uint8Array(e.data));
  };
  socket.onclose=()=>{if(closed)return;state.textContent='已断开';close.textContent='关闭';update(false)};
  socket.onerror=()=>{state.textContent='连接失败'};
  function dispose(){
    if(closed)return;
    closed=true;clearTimeout(timer);
    observer.disconnect();vv?.removeEventListener('resize',schedule);vv?.removeEventListener('scroll',schedule);
    window.removeEventListener('pagehide',dispose);
    socket.close();term.dispose();dialog.removeAttribute('style');
    if(!dialog.open)dialog.replaceChildren();
    if(!ctx.signal.aborted)ctx.refresh();
  }
  dialog.addEventListener('close',dispose,{once:true});
  window.addEventListener('pagehide',dispose,{once:true});
  resize();
}
