/* ES5 bootstrap: old browsers see a real compatibility warning. No wallet or identity reads. */
(function(){
 'use strict';
 var out=document.getElementById('release-status'), b=document.getElementById('release-check');
 var compatible=typeof BigInt==='function'&&!!(window.isSecureContext&&window.crypto&&window.crypto.subtle&&window.crypto.getRandomValues&&window.fetch&&window.AbortController&&window.TextEncoder&&window.TextDecoder);
 if(!compatible){
  var warning=document.getElementById('legacy-incompatible');
  if(warning)warning.hidden=false;
  var ids=['create','unlock','restorebtn','recoverwords','revealsecret','mine','measure-bandwidth','devicecheck','keepawake','send'];
  for(var i=0;i<ids.length;i++){var el=document.getElementById(ids[i]);if(el)el.disabled=true;}
  if(out)out.textContent='Trình duyệt thiếu tính năng bảo mật cần thiết.';
  if(b)b.disabled=true;
  return;
 }
 if(!out||!b)return;
 var host='https://api-ibn.atncrypto.com';
 function get(path){
  var c=new AbortController(),t=setTimeout(function(){c.abort();},6500);
  return fetch(host+path,{cache:'no-store',credentials:'omit',signal:c.signal}).then(function(r){return r.ok?r.json():null;}).catch(function(){return null;}).then(function(r){clearTimeout(t);return r;});
 }
 function check(){
  b.disabled=true;out.textContent='Đang kiểm tra…';
  Promise.all([get('/health'),get('/v03/health')]).then(function(x){
   var a=x[0],h=x[1];
   var old=a&&a.chain_id==='ibn-market-test-1', hy=h&&h.chain_id==='ibn-consensus-test-1'&&h.hybrid===true&&h.catching_up===false;
   var api=old?(a.platform_release==='16.9.1-pob-chain-totals-test'?'Web V16.9.1 • API thưởng từng block đã phản hồi':a.pob_supported===true?'API PoB cũ; cần cập nhật V16.9.1':'API cũ; chưa hỗ trợ PoB'):'API v0.2 chưa xác nhận';
   var age=Date.now()-Date.parse((h&&h.block_time)||'');
   var fresh=hy&&isFinite(age)&&age>=-60000&&age<=120000;
   var net=hy?(fresh?'v0.3 Hybrid online • block ':'v0.3 Hybrid RPC phản hồi (block chưa xác minh mới) • block ')+(/^\d+$/.test(String(h.height))?String(h.height):'—')+' • '+(h.mining_ready===true?'Proof Relay TEST đã bật':'Proof Relay TEST chưa bật'):'v0.3 Hybrid chưa kết nối';
   out.textContent=api+' | '+net+'.';
  }).catch(function(){out.textContent='Không kiểm tra được API.';}).then(function(){b.disabled=false;});
 }
 b.addEventListener('click',check);check();
})();
