/* Public diagnostics only. Never reads wallet storage, keys, or sessions. */
(()=>{'use strict';
 const out=document.getElementById('release-status'), b=document.getElementById('release-check');
 if(!out||!b)return;
 const host='https://api-ibn.atncrypto.com';
 async function get(path){const c=new AbortController(),t=setTimeout(()=>c.abort(),6500);try{const r=await fetch(host+path,{cache:'no-store',credentials:'omit',signal:c.signal});if(!r.ok)return null;return await r.json();}catch{return null;}finally{clearTimeout(t);}}
 async function check(){b.disabled=true;out.textContent='Đang kiểm tra…';try{
 const [a,h]=await Promise.all([get('/health'),get('/v03/health')]);
 const old=a?.chain_id==='ibn-market-test-1', hy=h?.chain_id==='ibn-consensus-test-1'&&h?.hybrid===true&&h?.catching_up===false;
 const api=old?(a.pob_protocol===2?'API V16.7 PoB thưởng theo tốc độ đã phản hồi':a.pob_supported===true?'API V16.6 cũ; cần cập nhật V16.7':a.pud_test===true?'API V16.5; chưa hỗ trợ PoB':a.relay_lease_supported===true?'API V16.4; chưa bật PUD':a.adaptive_rate===true?'API V16.3; chưa hỗ trợ tự nối Mining':a.platform_release?'API cũ; MIN/MAX chưa bật':'API tương thích V14; MIN/MAX chưa bật'):'API v0.2 chưa xác nhận';
 const age=Date.now()-Date.parse(h?.block_time||'');
 const fresh=hy&&Number.isFinite(age)&&age>=-60000&&age<=120000;
 const net=hy?(fresh?'v0.3 Hybrid online • block ':'v0.3 Hybrid RPC phản hồi (block chưa xác minh mới) • block ')+(/^\d+$/.test(String(h.height))?String(h.height):'—')+' • '+(h.mining_ready===true?'Proof Relay TEST đã bật':'Proof Relay TEST chưa bật'):'v0.3 Hybrid chưa kết nối';
 out.textContent=api+' | '+net+'.';
 }finally{b.disabled=false;}}
 b.addEventListener('click',check);check();
})();
