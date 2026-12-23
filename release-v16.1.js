/* Public diagnostics only. Never reads wallet storage, keys, or sessions. */
(()=>{'use strict';
 const out=document.getElementById('release-status'), b=document.getElementById('release-check');
 if(!out||!b)return;
 const host='https://api-ibn.atncrypto.com';
 async function get(path){const c=new AbortController(),t=setTimeout(()=>c.abort(),6500);try{const r=await fetch(host+path,{cache:'no-store',credentials:'omit',signal:c.signal});if(!r.ok)return null;return await r.json();}catch{return null;}finally{clearTimeout(t);}}
 async function check(){b.disabled=true;out.textContent='Đang kiểm tra…';try{
 const [a,h]=await Promise.all([get('/health'),get('/v03/health')]);
 const old=a?.chain_id==='ibn-market-test-1', hy=h?.chain_id==='ibn-consensus-test-1'&&h?.hybrid===true&&h?.catching_up===false;
 const api=old?(a.platform_release==='16.1-test'?'API V16.1 TEST đã phản hồi':a.platform_release?'API khác V16.1; chưa đồng bộ bản cập nhật':'API tương thích V14; chưa xác nhận V16.1'):'API v0.2 chưa xác nhận';
 const age=Date.now()-Date.parse(h?.block_time||'');
 const fresh=hy&&Number.isFinite(age)&&age>=-60000&&age<=120000;
 const net=hy?(fresh?'v0.3 Hybrid online • block ':'v0.3 Hybrid RPC phản hồi (block chưa xác minh mới) • block ')+(/^\d+$/.test(String(h.height))?String(h.height):'—')+' • '+(h.mining_ready===true?'Proof Relay TEST đã bật':'Proof Relay TEST chưa bật'):'v0.3 Hybrid chưa kết nối';
 out.textContent=api+' | '+net+'.';
 }finally{b.disabled=false;}}
 b.addEventListener('click',check);check();
})();
