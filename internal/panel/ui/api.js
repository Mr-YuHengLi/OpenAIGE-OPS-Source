const mounted=location.pathname==='/workspace/';
export const panelPath=name=>(mounted?'/workspace/':'/')+name;
let auth;
export const identity=()=>auth;
export function forget(){auth=null}
export async function request(path,{body,head,signal,active=true,challenge,verify=false}={}){
  if(auth?.ReadOnly && body!==undefined && path!=='end')throw Error('临时访问不能修改设置。');
  const headers={};
  if(active)headers[mounted?'X-Workspace-Active':'X-OPS-Active']='1';
  if(body!==undefined){
    headers['Content-Type']='application/json';
    if(auth)headers[mounted?'X-Workspace-CSRF':'X-OPS-CSRF']=auth.CSRF;
    if(head)headers['If-Match']=head;
    if(challenge&&mounted&&path==='login'&&body?.Tour==='accept')headers['X-Workspace-CSRF']=challenge;
  }
  let response,payload;
  try{
    response=await fetch(panelPath('api/'+path),{method:body!==undefined?'POST':'GET',credentials:'same-origin',
      redirect:'error',cache:'no-store',headers,body:JSON.stringify(body),signal});
    if(mounted&&!response.headers.get('Content-Type')?.includes('application/json')){
      if(response.status===401||response.status===403){
        auth=null;
        window.dispatchEvent(new Event('workspaceexpired'));
        throw Object.assign(Error('原面板会话失效，请重新登录后再打开此页。'),{mount:true});
      }
      throw Object.assign(Error('独立工作区未开启或暂不可用。原面板不受影响。'),{mount:true});
    }
    payload=await response.json();
  }catch(e){
    if(e.name==='AbortError'||e.mount)throw e;
    throw Error(body?'未收到服务器回执。请刷新，先核对结果。':'暂时连不上面板，请重试。');
  }
  if(!response.ok){
    if(response.status===401&&auth){
      auth=null;window.dispatchEvent(new Event('signedout'));
    }
    throw Object.assign(Error(payload.error||'请求失败'),{status:response.status,offer:payload.OfferSeconds});
  }
  if(!verify&&((path==='login'&&!payload.Challenge)||path==='session'))auth=payload;
  return payload;
}
export async function mutate(head,body){
  const receipt=await request('sites',{head,body});
  const check=await request('sites');
  if(receipt.Head!==check.Head)throw Error('服务器已产生新版本。请刷新，并在操作日志核对本次结果。');
  return check;
}
