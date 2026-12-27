/* IBN TEST bounded fixed-roster verifier. No network I/O, no state execution. */
((root)=>{
"use strict";
const te=new TextEncoder(), empty=new Uint8Array(), MAXTX=4096, MAXBYTES=8*1024*1024;
function die(m){throw Error("IBN light: "+m)}
function cat(...xs){let n=xs.reduce((a,b)=>a+b.length,0),o=new Uint8Array(n),i=0;for(const x of xs){o.set(x,i);i+=x.length}return o}
function eq(a,b){return a.length===b.length&&a.every((x,i)=>x===b[i])}
function integer(x,max=(1n<<63n)-1n){if(typeof x==='number'&&!Number.isSafeInteger(x))die('unsafe integer');if(typeof x!=='number'&&typeof x!=='string'&&typeof x!=='bigint')die('integer type');if(!/^(0|[1-9]\d*)$/.test(String(x)))die('integer');let n=BigInt(x);if(n>max)die('integer range');return n}
function v(n){n=BigInt(n);if(n<0)die('varint');let a=[];do{let x=Number(n&127n);n>>=7n;a.push(x|(n?128:0))}while(n);return new Uint8Array(a)}
function fv(f,n){n=BigInt(n);return n?cat(v(f*8),v(n)):empty}
function fb(f,b,force=false){if(!b.length&&!force)return empty;return cat(v(f*8+2),v(b.length),b)}
function ff(f,n){n=BigInt(n);if(!n)return empty;let b=new Uint8Array(8);new DataView(b.buffer).setBigUint64(0,n,true);return cat(v(f*8+1),b)}
function hex(x,len,allowEmpty=false){if(typeof x!=='string'||!/^([A-Fa-f0-9]{2})*$/.test(x)||(len!=null&&x.length!==2*len&&!(allowEmpty&&!x.length)))die('hex field');return Uint8Array.from(x.match(/../g)||[],s=>parseInt(s,16))}
function hx(x){return Array.from(x,b=>b.toString(16).padStart(2,'0')).join('').toUpperCase()}
function b64(x,n){if(typeof x!=='string'||x.length>MAXBYTES*2||!/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(x))die('base64');const a=Uint8Array.from(atob(x),c=>c.charCodeAt(0));if(n!=null&&a.length!==n)die('base64 size');return a}
async function hash(x){return new Uint8Array(await crypto.subtle.digest('SHA-256',x))}
async function merkle(a){if(!a.length)return hash(empty);if(a.length===1)return hash(cat(Uint8Array.of(0),a[0]));let k=1;while(k*2<a.length)k*=2;return hash(cat(Uint8Array.of(1),await merkle(a.slice(0,k)),await merkle(a.slice(k))))}
function timestamp(x){if(typeof x!=='string')die('timestamp');let m=/^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.(\d{1,9}))?Z$/.exec(x);if(!m)die('timestamp format');let ms=Date.parse(m[1]+'Z');if(!Number.isSafeInteger(ms)||ms<0||new Date(ms).toISOString().slice(0,19)!==m[1])die('timestamp value');return cat(fv(1,BigInt(ms/1000)),fv(2,BigInt((m[2]||'').padEnd(9,'0')||0)))}
function blockid(x){if(!x||!x.parts)die('block id');const h=hex(x.hash,32),ph=hex(x.parts.hash,32),n=integer(x.parts.total,4294967295n);if(!n)die('parts');return cat(fb(1,h),fb(2,cat(fv(1,n),fb(2,ph)),true))}
function bytesWrap(x,n,allowEmpty=false){return fb(1,hex(x,n,allowEmpty))}
async function headerHash(h){
 if(!h||h.chain_id!=="ibn-consensus-test-1"||integer(h.version.block)!==11n)die('header chain/version');
 const height=integer(h.height);if(height<1n)die('height');
 return merkle([cat(fv(1,integer(h.version.block)),fv(2,integer(h.version.app??'0'))),fb(1,te.encode(h.chain_id)),fv(1,height),timestamp(h.time),blockid(h.last_block_id),bytesWrap(h.last_commit_hash,32,true),bytesWrap(h.data_hash,32),bytesWrap(h.validators_hash,32),bytesWrap(h.next_validators_hash,32),bytesWrap(h.consensus_hash,32),bytesWrap(h.app_hash,null),bytesWrap(h.last_results_hash,32,true),bytesWrap(h.evidence_hash,32),bytesWrap(h.proposer_address,20)])
}
async function validatorRoster(vals){
 if(!Array.isArray(vals)||!vals.length||vals.length>100)die('validator size');
 const roster=[],leaves=[],seen=new Set();let total=0n;
 for(const val of vals){
  let pk=val.pub_key;if(!pk||!['tendermint/PubKeyMlDsa65','tendermint/PubKeyMlDSA65','tendermint/PubKeyMLDSA65','tendermint/PubKeyMlDsa65','cometbft/PubKeyMlDsa65'].includes(pk.type))die('not native MLDSA65');
  let key=b64(pk.value,1952),address=hx(hex(val.address,20)),power=integer(val.voting_power);
  if(!power||seen.has(address)||hx((await hash(key)).slice(0,20))!==address)die('validator address/power');
  if(roster.length){let prev=roster[roster.length-1];if(power>prev.power||power===prev.power&&address<=prev.address)die('validator order')}
  seen.add(address);total+=power;roster.push({address,power,key});leaves.push(cat(fb(1,fb(4,key)),fv(2,power)));
 }
 if(total>((1n<<63n)-1n)/8n)die('total power');
 return {roster,total,hash:hx(await merkle(leaves))}
}
function voteBytes(chain,height,round,id,time){let msg=cat(fv(1,2),ff(2,height),ff(3,round),fb(4,blockid(id)),fb(5,timestamp(time),true),fb(6,te.encode(chain)));return cat(v(msg.length),msg)}
async function pinAnchor(anchor,pin){
 if(!pin||pin.chainId!=='ibn-consensus-test-1'||!anchor||anchor.chain_id!==pin.chainId||String(anchor.height)!==String(pin.height)||String(anchor.header.height)!==String(pin.height))die('anchor pin');
 const hh=hx(await headerHash(anchor.header)),ro=await validatorRoster(anchor.validators);
 if(hh!==hx(hex(pin.hash,32))||hh!==hx(hex(anchor.block_id.hash,32))||ro.hash!==hx(hex(anchor.header.validators_hash,32))||ro.hash!==hx(hex(anchor.header.next_validators_hash,32)))die('anchor hash/roster changed');
 return {chainId:pin.chainId,anchorHeight:integer(pin.height),anchorHash:hh,roster:ro.roster,total:ro.total,validatorsHash:ro.hash};
}
async function verifyRelay(x,anchor,verifyMLDSA65){
 if(typeof verifyMLDSA65!=='function'||!anchor||!x||!x.block||!x.commit||!x.block_id)die('proof input');
 const h=x.block.header,c=x.commit,txs=x.block.data.txs??[];
 const height=integer(h.height),round=integer(c.round,2147483647n);
 if(h.chain_id!==anchor.chainId||height<anchor.anchorHeight||integer(c.height)!==height||h.validators_hash.toUpperCase()!==anchor.validatorsHash||h.next_validators_hash.toUpperCase()!==anchor.validatorsHash)die('wrong chain or validator roster changed');
 const hh=hx(await headerHash(h));
 if(height===anchor.anchorHeight&&hh!==anchor.anchorHash)die('wrong pinned block');
 if(hh!==hx(hex(x.block_id.hash,32))||!eq(blockid(x.block_id),blockid(c.block_id)))die('block id mismatch');
 if(!Array.isArray(c.signatures)||c.signatures.length!==anchor.roster.length)die('signature roster size');
 let signed=0n;
 for(let i=0;i<c.signatures.length;i++){
  const s=c.signatures[i],r=anchor.roster[i],flag=integer(s.block_id_flag,3n);
  if(flag===1n){if(s.signature||s.validator_address)die('malformed absent vote');continue}
  if(flag!==2n&&flag!==3n||hx(hex(s.validator_address,20))!==r.address)die('signature signer');
  if(flag!==2n)continue; // nil votes do not count; deliberately no assertion of complete commit validation.
  const sig=b64(s.signature,3309),msg=voteBytes(anchor.chainId,height,round,c.block_id,s.timestamp);
  if(await verifyMLDSA65(sig,msg,r.key)!==true)die('invalid MLDSA65 signature');
  signed+=r.power;
 }
 if(3n*signed<=2n*anchor.total)die('insufficient voting power');
 if(!Array.isArray(txs)||txs.length>MAXTX)die('tx count');
 let size=0;const txHashes=[];for(const tx of txs){const b=b64(tx);size+=b.length;if(size>MAXBYTES)die('tx byte cap');txHashes.push(await hash(b))}
 if(hx(await merkle(txHashes))!==hx(hex(h.data_hash,32)))die('transaction DataHash mismatch');
 return {height:String(height),hash:hh,signedPower:String(signed),totalPower:String(anchor.total),txHashes:txHashes.map(hx),mode:'fixed-roster-commit-and-data-verified'};
}
const api={pinAnchor,verifyRelay,headerHash,validatorRoster};
if(typeof module!=='undefined'&&module.exports)module.exports=api;else root.IBNLightVerifier=api;
})(globalThis);

'use strict';
(()=>{
const PIN=Object.freeze({chainId:'ibn-consensus-test-1',height:'50507',hash:'C2E9B801ACBB4858A588C74139DF93A066FC3D9C0A3D954AF04E72A1AF79E465'}),APP='D33698C39100E769E138F5B62E15F4D23309737A2C510F2E7BC7C820B159BABE';
const MAX=131072,MAX_FILE=524288,need=(x,m)=>{if(!x)throw Error(m)},hex=x=>Array.from(new Uint8Array(x),b=>b.toString(16).padStart(2,'0')).join('').toUpperCase(),unhex=s=>Uint8Array.from(s.match(/../g),v=>parseInt(v,16));
const same=(a,b)=>JSON.stringify(a)===JSON.stringify(b);
async function pq(sig,msg,pub){let der=new Uint8Array(22+pub.length);der.set(unhex('308207b2300b0609608648016503040312038207a100'));der.set(pub,22);let k=await crypto.subtle.importKey('spki',der,'ML-DSA-65',false,['verify']);return crypto.subtle.verify('ML-DSA-65',k,sig,msg)}
async function verify(obj,now=Date.now(),fresh=true,pin=PIN,app=APP,verifier=globalThis.IBNLightVerifier,pqVerify=pq){
 need(obj?.format==='ibn-v23-receiver-bootstrap-v1'&&obj.chain_id===pin.chainId&&obj.reward_changed===false,'Không đúng IBN TEST bootstrap');
 let a=obj.anchor,at=Date.parse(a?.header?.time);need(a?.trust==='pinned-testnet-checkpoint-v1'&&a.reward===false&&a.header.app_hash===app&&Number.isFinite(at)&&now-at<7*86400000&&at<=now+60000,'Anchor tin cậy hết hạn hoặc không khớp');
 need(typeof obj.checkpoint==='string'&&obj.checkpoint.length<=Math.ceil(MAX/3)*4&&/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(obj.checkpoint),'Checkpoint size/encoding');
 let raw=Uint8Array.from(atob(obj.checkpoint),x=>x.charCodeAt(0)),m=obj.checkpoint_meta;need(raw.length>0&&raw.length<=MAX&&obj.origin_bytes===raw.length&&m?.bytes===raw.length&&m.digest===hex(await crypto.subtle.digest('SHA-256',raw)),'Checkpoint byte/digest mismatch');
 let x=JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(raw)),bt=Date.parse(x?.block?.header?.time);
 need(x.format==='ibn-confirmed-block-json-v1'&&x.chain_id===pin.chainId&&Number.isSafeInteger(x.height)&&m.height===x.height&&m.block===x.block_hash&&m.height>=Number(pin.height)&&Number.isFinite(bt)&&bt<=now+60000,'Checkpoint chain/height/time');
 if(fresh)need(Number.isSafeInteger(obj.created_unix_ms)&&now-obj.created_unix_ms<=600000&&obj.created_unix_ms<=now+60000&&now-bt<=660000,'Checkpoint cũ: xuất bản thật mới, KHÔNG ghi đè cursor');
 let anchor=await verifier.pinAnchor(a,pin),v=await verifier.verifyRelay(x,anchor,pqVerify);
 need(v.hash===x.block_hash&&String(v.height)===String(x.height)&&same(v.txHashes,x.tx_hashes)&&x.app_hash===x.block.header.app_hash&&v.signedPower===obj.verified_power&&v.totalPower===obj.total_power,'Native commit/tx/quorum mismatch');
 return {height:x.height,hash:x.block_hash,bytes:raw.length,next_height:x.height+1,verified_power:v.signedPower,total_power:v.totalPower,raw};
}
const DB='ibn-v23-live-receiver';
function db(){return new Promise((ok,no)=>{
 let q,done=false,t;const fail=m=>{if(done)return;done=true;clearTimeout(t);no(Error(m))};
 try{q=indexedDB.open(DB,1)}catch{fail('Không mở được bộ nhớ IndexedDB');return}
 t=setTimeout(()=>fail('Bộ nhớ IndexedDB không phản hồi. Hãy đóng các tab receiver khác và tải lại trang.'),6000);
 q.onblocked=()=>fail('IndexedDB đang bị tab khác giữ. Đóng các tab receiver khác rồi tải lại.');
 q.onupgradeneeded=()=>{if(done){try{q.transaction.abort()}catch{};return}if(!q.result.objectStoreNames.contains('receiver'))q.result.createObjectStore('receiver')};
 q.onsuccess=()=>{const d=q.result;if(done){d.close();return}done=true;clearTimeout(t);d.onversionchange=()=>d.close();ok(d)};
 q.onerror=()=>fail('IndexedDB không khả dụng; không thay đổi cursor');
})}
async function existing(){let d=await db();try{return await new Promise((ok,no)=>{const tx=d.transaction('receiver','readonly'),q=tx.objectStore('receiver').get('cursor');let done=false,t;const finish=(e,v)=>{if(done)return;done=true;clearTimeout(t);e?no(Error(e)):ok(v)};t=setTimeout(()=>{finish('Đọc cursor hết thời gian');try{tx.abort()}catch{}},6000);tx.oncomplete=()=>finish(null,q.result);tx.onerror=tx.onabort=()=>finish('Không đọc được cursor')})}finally{d.close()}}
async function init(obj){
 let v=await verify(obj,Date.now(),false),key=await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},false,['sign','verify']),pub=hex(await crypto.subtle.exportKey('raw',key.publicKey)),d=await db();
 try{await new Promise((ok,no)=>{let t=d.transaction('receiver','readwrite',{durability:'strict'}),s=t.objectStore('receiver'),q=s.get('cursor');q.onsuccess=()=>{if(q.result){t.abort();return}s.put({bootstrap:obj,key:key.privateKey,public_key:pub},'cursor')};t.oncomplete=ok;t.onabort=()=>no(Error('Đã có cursor: từ chối ghi đè'));t.onerror=()=>no(Error('Không lưu được cursor'))})}finally{d.close()}
 let r=await existing();need(r&&r.public_key===pub,'Receiver không lưu được');await verify(r.bootstrap,Date.now(),false);return {...v,public_key:pub};
}
async function status(){let r=await existing();if(!r)return null;let v=await verify(r.bootstrap,Date.now(),false);need(r.key&&r.key.extractable===false&&r.key.algorithm.name==='ECDSA','Receiver key không hợp lệ');return {...v,public_key:r.public_key}}
globalThis.IBNV23Bootstrap={verify,init,status,MAX_FILE};
})();

/* IBN V24 useful relay control: separate non-reward path */
const useful24=(()=>{
"use strict";
const CHAIN='ibn-consensus-test-1',D='IBN-USEFUL-V24',AD='IBN-USEFUL-SIGNAL-V21',LIMIT=131072,te=new TextEncoder(),ec={name:'ECDSA',hash:'SHA-256'};
const need=(x,m)=>{if(!x)throw Error(m)},id=x=>typeof x==='string'&&/^[a-f0-9]{32}$/.test(x),hash=x=>typeof x==='string'&&/^[A-F0-9]{64}$/.test(x),exact=(x,k)=>x&&typeof x==='object'&&!Array.isArray(x)&&Object.keys(x).sort().join()===k.split(' ').sort().join();
const hex=x=>Array.from(new Uint8Array(x),b=>b.toString(16).padStart(2,'0')).join(''),nonce=()=>hex(crypto.getRandomValues(new Uint8Array(16))),sleep=ms=>new Promise(r=>setTimeout(r,ms));
function bin(x,n){need(typeof x==='string'&&x.length===n*2&&/^[a-fA-F0-9]+$/.test(x),'key/signature format');return Uint8Array.from(x.match(/../g),v=>parseInt(v,16))}
function canon(x){if(x===null||typeof x!=='object')return JSON.stringify(x);if(Array.isArray(x))return '['+x.map(canon).join(',')+']';return '{'+Object.keys(x).sort().map(k=>JSON.stringify(k)+':'+canon(x[k])).join(',')+'}'}
const same=(a,b)=>canon(a)===canon(b);
function meta(m){need(exact(m,'height block digest bytes')&&Number.isSafeInteger(m.height)&&m.height>1&&hash(m.block)&&hash(m.digest)&&Number.isSafeInteger(m.bytes)&&m.bytes>0&&m.bytes<=LIMIT,'metadata invalid');return m}
function health(x){need(x?.enabled===true&&x.policy==='useful-sync-shadow-v24'&&id(x.boot)&&typeof x.broker_pub==='string'&&/^[a-f0-9]{64}$/.test(x.broker_pub),'useful relay unavailable');return x}
async function key(){return crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},false,['sign','verify'])}
async function pub(k){return hex(await crypto.subtle.exportKey('raw',k))}
async function sign(k,body){return {body,signature:hex(await crypto.subtle.sign(ec,k,te.encode(canon(body))))}}
async function ed(k){return crypto.subtle.importKey('raw',bin(k,32),'Ed25519',false,['verify'])}
async function ecp(k){return crypto.subtle.importKey('raw',bin(k,65),{name:'ECDSA',namedCurve:'P-256'},false,['verify'])}
async function verify(k,e,a){need(exact(e,'body signature')&&e.body&&await crypto.subtle.verify(a,k,bin(e.signature,64),te.encode(canon(e.body))),'envelope signature');return e.body}
async function api(base,token,path,body,active=()=>true,timeout=4000){
 need(active()&&typeof token==='string'&&token.length>=16&&['register','advert','next','signal','signal-read','receipt','origin'].includes(path),'inactive request');
 const ctrl=new AbortController(),t=setTimeout(()=>ctrl.abort(),Math.max(1,timeout));
 try{const r=await fetch(base+'/useful-'+path,{method:'POST',headers:{'Content-Type':'application/json',Authorization:'Bearer '+token},body:JSON.stringify(body),cache:'no-store',credentials:'omit',referrerPolicy:'no-referrer',redirect:'error',signal:ctrl.signal});
 const raw=await r.text();need(r.ok&&raw.length<=200000&&active(),'control unavailable');const x=JSON.parse(raw);need(x.chain_id===CHAIN,'wrong chain');return x}
 finally{clearTimeout(t)}
}
async function register(base,token,h,k,publicKey,role,cursor,active){
 health(h);const body={domain:D,chain:CHAIN,kind:'register',role,boot:h.boot,nonce:nonce(),pub:publicKey,...(role==='receiver'?{cursor}:{})};
 const x=await api(base,token,'register',await sign(k,body),active);
 need(id(x.scope)&&x.boot===h.boot&&x.broker_pub===h.broker_pub,'registration scope mismatch');
 return {scope:x.scope,boot:x.boot,broker:await ed(h.broker_pub),key:k,publicKey,base,token,active};
}
async function call(s,kind,fields,timeout=4000){need(s.active(),'session ended');return api(s.base,s.token,kind,await sign(s.key,{domain:D,chain:CHAIN,kind,scope:s.scope,boot:s.boot,nonce:nonce(),...fields}),s.active,timeout)}
async function assignment(s,w,role){
 need(w&&w.assignment&&typeof w.source_key==='string'&&/^[a-fA-F0-9]{130}$/.test(w.source_key),'missing assignment');
 const a=await verify(s.broker,w.assignment,'Ed25519'),t=Date.now();
 need(exact(a,'domain chain kind source receiver receiver_key job nonce need meta issued expires')&&a.domain===AD&&a.chain===CHAIN&&a.kind==='assignment'&&id(a.source)&&id(a.receiver)&&a.source!==a.receiver&&a[role]===s.scope&&id(a.job)&&id(a.nonce)&&id(a.need)&&Number.isSafeInteger(a.issued)&&Number.isSafeInteger(a.expires)&&a.issued<=t+1000&&a.expires>t&&a.expires-a.issued<=15000,'assignment scope');
 need(typeof a.receiver_key==='string'&&/^[a-fA-F0-9]{130}$/.test(a.receiver_key),'receiver key');
 if(role==='receiver')need(a.receiver_key.toLowerCase()===s.publicKey.toLowerCase(),'receiver key mismatch');
 else need(w.source_key.toLowerCase()===s.publicKey.toLowerCase(),'source key mismatch');
 meta(a.meta);return a
}
const live=(s,a)=>s.active()&&Date.now()<a.expires;
async function gather(pc,s,a){
 if(pc.iceGatheringState!=='complete')await new Promise((ok,no)=>{let t;const finish=()=>{if(pc.iceGatheringState==='complete'){clearTimeout(t);pc.removeEventListener('icegatheringstatechange',finish);ok()}};t=setTimeout(()=>{pc.removeEventListener('icegatheringstatechange',finish);no(Error('ICE timeout'))},Math.min(4000,Math.max(1,a.expires-Date.now())));pc.addEventListener('icegatheringstatechange',finish);finish()});
 need(live(s,a),'lease expired');const d=pc.localDescription.toJSON(),lines=d.sdp.split(/\r?\n/).filter(l=>{if(!l.startsWith('a=candidate:'))return true;const t=l.split(/\s+/);return t[2]?.toLowerCase()==='udp'&&t[7]==='host'&&/^[a-zA-Z0-9-]+\.local$/i.test(t[4]||'')});
 need(lines.some(l=>l.startsWith('a=candidate:')),'direct mDNS ICE unavailable');return {type:d.type,sdp:lines.join('\r\n')};
}
async function signal(s,a,kind,sdp){return call(s,'signal',{job:a.job,lease_nonce:a.nonce,signal_kind:kind,sdp},Math.min(4000,Math.max(1,a.expires-Date.now())))}
async function read(s,a,kind){while(live(s,a)){const x=await call(s,'signal-read',{job:a.job,lease_nonce:a.nonce,signal_kind:kind},Math.min(1500,Math.max(1,a.expires-Date.now())));if(x.status==='ready'){need(x.sdp?.type===kind&&typeof x.sdp.sdp==='string'&&x.sdp.sdp.length<=22000,'invalid SDP');return x.sdp}need(x.status==='waiting','signal unavailable');await sleep(300)}throw Error('lease expired')}
async function route(pc){try{const s=await pc.getStats(),ids=[...new Set([...s.values()].filter(x=>x.type==='transport'&&x.selectedCandidatePairId).map(x=>x.selectedCandidatePairId))];let p;if(ids.length===1)p=s.get(ids[0]);else if(!ids.length){const v=[...s.values()].filter(x=>x.type==='candidate-pair'&&x.nominated&&x.state==='succeeded');if(v.length===1)p=v[0]}if(!p||p.state!=='succeeded')return null;const l=s.get(p.localCandidateId)?.candidateType,r=s.get(p.remoteCandidateId)?.candidateType,types=['host','srflx','prflx','relay'];return types.includes(l)&&types.includes(r)?{local:l,remote:r,state:p.state}:null}catch{return null}}
async function receipt(s,a,progress,route=null){return call(s,'receipt',{job:a.job,lease_nonce:a.nonce,meta:a.meta,progress,route})}
const close=pc=>{if(pc)try{pc.close()}catch{}};
return Object.freeze({CHAIN,D,AD,LIMIT,need,id,hash,exact,hex,nonce,bin,canon,same,meta,health,key,pub,sign,ed,ecp,verify,ec,register,call,assignment,live,gather,signal,read,route,receipt,close,sleep});
})();

/* V24 HTTPS receiver — cursor owner, no wallet or mining reward */
(()=>{
"use strict";
const A='https://api-ibn.atncrypto.com/v03',DB='ibn-v23-live-receiver',PIN={chainId:useful24.CHAIN,height:'50507',hash:'C2E9B801ACBB4858A588C74139DF93A066FC3D9C0A3D954AF04E72A1AF79E465'},APP='D33698C39100E769E138F5B62E15F4D23309737A2C510F2E7BC7C820B159BABE';
const U=useful24,need=U.need,$=id=>document.getElementById(id),log=s=>{$('status').textContent=s},fmt=m=>'Block #'+m.height;
let generation=0,sess=null,pc=null,busy=false,timer=null,originUntil=0,headStatus=null,bootReady=false;
async function pq(sig,msg,pub){const der=new Uint8Array(22+pub.length);der.set(U.bin('308207b2300b0609608648016503040312038207a100',22));der.set(pub,22);const k=await crypto.subtle.importKey('spki',der,'ML-DSA-65',false,['verify']);return crypto.subtle.verify('ML-DSA-65',k,sig,msg)}
function db(){return new Promise((ok,no)=>{
 let q,done=false,t;const fail=m=>{if(done)return;done=true;clearTimeout(t);no(Error(m))};
 try{q=indexedDB.open(DB,1)}catch{fail('Không mở được bộ nhớ IndexedDB');return}
 t=setTimeout(()=>fail('Bộ nhớ IndexedDB không phản hồi. Hãy đóng các tab receiver khác và tải lại trang.'),6000);
 q.onblocked=()=>fail('IndexedDB đang bị tab khác giữ. Đóng các tab receiver khác rồi tải lại.');
 q.onupgradeneeded=()=>{if(done){try{q.transaction.abort()}catch{};return}if(!q.result.objectStoreNames.contains('receiver'))q.result.createObjectStore('receiver')};
 q.onsuccess=()=>{const d=q.result;if(done){d.close();return}done=true;clearTimeout(t);d.onversionchange=()=>d.close();ok(d)};
 q.onerror=()=>fail('IndexedDB không khả dụng; không thay đổi cursor');
})}
async function stored(){const d=await db();try{return await new Promise((ok,no)=>{const tx=d.transaction('receiver','readonly'),s=tx.objectStore('receiver'),q=s.get('cursor'),h=s.get('head');let done=false,t;const finish=(e,v)=>{if(done)return;done=true;clearTimeout(t);e?no(Error(e)):ok(v)};t=setTimeout(()=>{finish('Đọc cursor hết thời gian');try{tx.abort()}catch{}},6000);tx.oncomplete=()=>finish(null,{cursor:q.result,head:h.result});tx.onerror=tx.onabort=()=>finish('Không đọc được cursor')})}finally{d.close()}}
function unpack(b){need(typeof b==='string'&&b.length<=174764&&/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(b),'payload encoding');const v=Uint8Array.from(atob(b),x=>x.charCodeAt(0));need(v.length>0&&v.length<=U.LIMIT,'payload size');return v}
async function verifyBlock(raw,meta,anchor,prev){
 need(raw instanceof Uint8Array&&raw.length>0&&raw.length<=U.LIMIT,'payload size');const x=JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(raw)),m={height:x.height,block:x.block_hash,digest:U.hex(await crypto.subtle.digest('SHA-256',raw)).toUpperCase(),bytes:raw.length};
 U.meta(m);need(x.format==='ibn-confirmed-block-json-v1'&&x.chain_id===U.CHAIN&&x.app_hash===x.block?.header?.app_hash&&(!meta||U.same(m,meta)),'block metadata');
 const v=await IBNLightVerifier.verifyRelay(x,anchor,pq);need(v.hash===m.block&&String(m.height)===v.height&&U.same(v.txHashes,x.tx_hashes),'native commit mismatch');
 const bt=Date.parse(x.block.header.time);need(Number.isFinite(bt)&&bt<=Date.now()+60000,'block time');
 if(prev){const p=prev.block_id,l=x.block.header.last_block_id;need(m.height===prev.height+1&&l?.hash===p?.hash&&l?.parts?.hash===p?.parts?.hash&&String(l?.parts?.total)===String(p?.parts?.total)&&bt>=Date.parse(prev.block.header.time),'noncontiguous gap')}
 return {x,m,raw}
}
async function current(){
 const r=await stored();if(!r.cursor)return null;
 const c=r.cursor;need(c.key?.type==='private'&&c.key.extractable===false&&c.key.algorithm.name==='ECDSA'&&c.key.algorithm.namedCurve==='P-256'&&/^[A-Fa-f0-9]{130}$/.test(c.public_key),'invalid persistent receiver key');
 const base=await IBNV23Bootstrap.verify(c.bootstrap,Date.now(),false);const anchor=await IBNLightVerifier.pinAnchor(c.bootstrap.anchor,PIN);
 need(c.bootstrap.anchor.header.app_hash===APP,'anchor app');
 const raw=r.head?new Uint8Array(r.head.bytes):base.raw,b=await verifyBlock(raw,null,anchor,null);
 if(r.head)need(b.m.height===r.head.height&&b.m.block===r.head.hash&&b.m.height>=base.height,'durable head mismatch');
 return {c,anchor,...b}
}
async function commit(raw,verified,previous,active){
 // CAS is atomic across tabs. Never overwrite bootstrap or receiver key.
 const d=await db();try{await new Promise((ok,no)=>{const tx=d.transaction('receiver','readwrite',{durability:'strict'}),s=tx.objectStore('receiver'),h=s.get('head'),c=s.get('cursor');let n=0,failed=false;const finish=()=>{if(++n!==2)return;try{need(active()&&c.result?.public_key===previous.c.public_key,'receiver changed');const old=h.result,oldHeight=old?.height??c.result.bootstrap.checkpoint_meta.height,oldHash=old?.hash??c.result.bootstrap.checkpoint_meta.block;need(oldHeight===previous.m.height&&oldHash===previous.m.block&&verified.m.height===oldHeight+1,'cursor race or rewind');s.put({height:verified.m.height,hash:verified.m.block,bytes:raw.slice()},'head')}catch{failed=true;tx.abort()}};h.onsuccess=c.onsuccess=finish;tx.oncomplete=()=>ok();tx.onabort=()=>no(Error(failed?'Cursor changed; reload':'Cursor transaction aborted'));tx.onerror=()=>no(Error('Cursor persistence failed'))})}finally{d.close()}
}
async function readHealth(pin){
 const ctrl=new AbortController(),t=setTimeout(()=>ctrl.abort(),5000);
 try{const r=await fetch(A+'/health',{cache:'no-store',credentials:'omit',referrerPolicy:'no-referrer',redirect:'error',signal:ctrl.signal});const text=await r.text();need(r.ok&&text.length<=262144,'health unavailable');const z=JSON.parse(text);need(z.chain_id===U.CHAIN,'health chain');const h=U.health(z.useful_sync_shadow);need(h.broker_pub===pin,'pairing broker key mismatch');return h}finally{clearTimeout(t)}
}
function stop(){generation++;clearTimeout(timer);timer=null;U.close(pc);pc=null;sess=null;originUntil=0;$('auto-origin').checked=false;busy=false;$('origin').disabled=true;$('connect').disabled=!bootReady||!headStatus}
function showHead(c){headStatus=c?.m||null;$('head').textContent=c?fmt(c.m)+' • Cần block #'+(c.m.height+1):'Chưa có cursor HTTPS';$('connect').disabled=!bootReady||!c||!!sess;$('init').disabled=!bootReady||!!c}
async function init(){
 if(!bootReady||headStatus||$('init').disabled)return;$('init').disabled=true;log('Đang xác minh bootstrap...');
 try{need(location.protocol==='https:'&&isSecureContext,'HTTPS required');const f=$('file').files[0];need(f&&f.size<=IBNV23Bootstrap.MAX_FILE,'bootstrap file invalid');
 const x=JSON.parse(await f.text());await IBNV23Bootstrap.init(x);showHead(await current());log('Checkpoint thật đã kiểm chứng và lưu một lần. Nhập mã ghép cặp riêng để kết nối.')}
 catch(e){log('Không khởi tạo: '+String(e.message||'invalid bootstrap').slice(0,150));try{const c=await current();showHead(c)}catch{bootReady=false;$('init').disabled=$('connect').disabled=true;$('head').textContent='Cursor chưa xác minh; tải lại trang.'}}
}
async function connect(){
 if(!bootReady||!headStatus||$('connect').disabled)return;$('connect').disabled=true;
 const gen=++generation;
 try{
  need(location.protocol==='https:'&&isSecureContext&&typeof RTCPeerConnection==='function','HTTPS/WebRTC required');
  const code=$('pair').value.trim();$('pair').value='';
  const m=/^ibn24:([a-f0-9]{64}):([a-f0-9]{64})$/.exec(code);need(m,'Mã ghép cặp không đúng');
  const cur=await current();need(cur,'Cần bootstrap HTTPS');const h=await readHealth(m[2]);
  const active=()=>gen===generation&&navigator.onLine!==false;
  const s=await U.register(A,m[1],h,cur.c.key,cur.c.public_key.toLowerCase(),'receiver',{height:cur.m.height,block:cur.m.block},active);need(active(),'Phiên đã dừng');s.brokerPub=h.broker_pub;sess=s;showHead(cur);log('Đã xác thực receiver. Đang tìm block thực sự cần.');void pump(false);
 }catch(e){if(gen===generation){stop();log('Không kết nối: '+String(e.message||'unavailable').slice(0,150))}}
}
async function reconcileStored(s,v){
 // One bounded registration attempt per committed block. Never replay a receipt.
 if(s!==sess||!s.active())return false;
 try{
  const cur=await current();need(s===sess&&s.active()&&cur&&cur.c.public_key.toLowerCase()===s.publicKey.toLowerCase()&&cur.m.height===v.m.height&&cur.m.block===v.m.block,'stored cursor changed');
  const h=await readHealth(s.brokerPub);need(s===sess&&s.active()&&h.boot===s.boot,'broker changed');
  const fresh=await U.register(A,s.token,h,cur.c.key,cur.c.public_key.toLowerCase(),'receiver',{height:cur.m.height,block:cur.m.block},()=>s===sess&&s.active());
  need(s===sess&&s.active()&&fresh.scope===s.scope&&fresh.boot===s.boot,'receiver registration changed');
  return true
 }catch{return false}
}
async function receive(s,w,cur){
 const a=await U.assignment(s,w,'receiver');need(a.meta.height===cur.m.height+1,'assignment not next gap');
 const source=await U.ecp(w.source_key),conn=new RTCPeerConnection({iceServers:[]});pc=conn;
 let t,fail;
 try{
  const done=new Promise((ok,no)=>{fail=no;t=setTimeout(()=>no(Error('lease expired')),Math.max(1,a.expires-Date.now()));
   let channel=false;conn.ondatachannel=e=>{const ch=e.channel;if(channel||ch.label!=='ibn-useful-v21'){ch.close();return}channel=true;ch.binaryType='arraybuffer';let at=0,header=false,received=0,frames=0,finished=false,queue=Promise.resolve();const buf=new Uint8Array(a.meta.bytes);
    ch.onopen=async()=>{try{need(U.live(s,a),'lease expired');const b={domain:a.domain,chain:U.CHAIN,kind:'receive',source:a.source,receiver:a.receiver,job:a.job,nonce:a.nonce,need:a.need,meta:a.meta};ch.send(U.canon(await U.sign(s.key,b)))}catch(e){no(e)}};
    ch.onerror=()=>no(Error('datachannel failed'));
    ch.onmessage=e=>{
     if(finished||++frames>12){no(Error('extra frames'));ch.close();return}
     if(typeof e.data==='string'){if(frames!==1||e.data.length>12000){no(Error('header format'));return}}
     else if(e.data instanceof ArrayBuffer){received+=e.data.byteLength;if(e.data.byteLength===0||e.data.byteLength>16384||received>buf.length){no(Error('payload overflow'));ch.close();return}}
     else{no(Error('frame format'));return}
     queue=queue.then(async()=>{need(U.live(s,a),'lease expired');if(!header){need(typeof e.data==='string','signed header required');const b=await U.verify(source,JSON.parse(e.data),U.ec);need(U.exact(b,'domain chain kind source receiver job nonce need meta')&&b.kind==='source-header'&&['domain','chain','source','receiver','job','nonce','need','meta'].every(k=>U.same(b[k],a[k])),'source header scope');header=true;return}
      need(e.data instanceof ArrayBuffer&&at+e.data.byteLength<=buf.length,'invalid frame');buf.set(new Uint8Array(e.data),at);at+=e.data.byteLength;if(at!==buf.length)return;finished=true;
      const v=await verifyBlock(buf,a.meta,cur.anchor,cur.x);need(U.live(s,a),'lease ended before persistence');await commit(buf,v,cur,s.active);showHead({...v,c:cur.c});
      try{const r=await U.receipt(s,a,'receiver_verified',await U.route(conn));need(r.status==='receiver_signed_cursor_advanced'&&r.height===v.m.height&&r.independent_observer===false,'receipt not acknowledged')}catch{if(await reconcileStored(s,v)){v.reconciled=true}else{if(s===sess){stop();log('Block đã lưu an toàn; receipt chưa xác nhận. Kết nối lại để đối soát cursor.')}throw Error('receipt unavailable')}}ok(v)
     }).catch(no)
    };
   }
  });done.catch(()=>{});
  await conn.setRemoteDescription(await U.read(s,a,'offer'));await conn.setLocalDescription(await conn.createAnswer());await U.signal(s,a,'answer',await U.gather(conn,s,a));const v=await done;log(v.reconciled?'Đã lưu '+fmt(v.m)+' qua P2P; cursor đã đối soát, receipt chưa xác nhận. Không thưởng.':'Đã nhận và xác minh '+fmt(v.m)+' qua P2P. Receipt được gửi; không thưởng.');
 }finally{clearTimeout(t);if(fail)fail(Error('closed'));U.close(conn);if(pc===conn)pc=null}
}
function originConsent(){return $('auto-origin').checked||Date.now()<originUntil}
async function origin(s,cur){
 need(originConsent(),'Origin consent not active');const x=await U.call(s,'origin',{height:cur.m.height+1,previous:cur.m.block},8000);
 const t=await U.verify(s.broker,x.origin_ticket,'Ed25519'),now=Date.now();
 need(x.status==='origin'&&U.exact(t,'domain kind chain scope job lease_nonce meta issued expires')&&t.domain===U.D&&t.kind==='origin-ticket'&&t.chain===U.CHAIN&&t.scope===s.scope&&U.id(t.job)&&U.id(t.lease_nonce)&&x.job===t.job&&x.lease_nonce===t.lease_nonce&&U.same(t.meta,x.meta)&&Number.isSafeInteger(t.issued)&&Number.isSafeInteger(t.expires)&&t.issued<=now+1000&&t.expires>now&&t.expires-t.issued<=15000,'origin ticket invalid');
 const raw=unpack(x.data),m=U.meta(t.meta);need(m.height===cur.m.height+1,'origin not requested gap');const v=await verifyBlock(raw,m,cur.anchor,cur.x);need(s.active()&&originConsent()&&Date.now()<t.expires,'origin expired or consent revoked');await commit(raw,v,cur,()=>s.active()&&originConsent());showHead({...v,c:cur.c});try{const r=await U.receipt(s,{job:t.job,nonce:t.lease_nonce,meta:m},'origin_verified',null);need(r.status==='receiver_signed_cursor_advanced'&&r.height===v.m.height&&r.independent_observer===false,'origin receipt not acknowledged')}catch{if(await reconcileStored(s,v)){v.reconciled=true}else{if(s===sess){stop();log('Block đã lưu an toàn; receipt origin chưa xác nhận. Kết nối lại để đối soát.')}throw Error('receipt unavailable')}}log(v.reconciled?'Đã lưu '+fmt(v.m)+' từ origin; cursor đã đối soát, receipt chưa xác nhận. Không phải P2P, không thưởng.':'Đã nhận '+fmt(v.m)+' từ origin theo yêu cầu riêng. Không phải P2P, không thưởng.');
}
async function pump(allow=false){
 const s=sess;if(!s||!s.active()||busy)return;busy=true;$('origin').disabled=true;let wait=3000;
 try{
  const cur=await current();need(cur&&s===sess&&s.active(),'receiver unavailable');showHead(cur);
  const permit=originConsent();const w=await U.call(s,'next',{height:cur.m.height+1,previous:cur.m.block,allow_origin:permit});
  if(w.status==='assigned'){originUntil=0;await receive(s,w,cur);wait=1000}
  else if(w.status==='origin_available'){if(permit&&originConsent()){await origin(s,cur);originUntil=0;wait=1000}else{log('Chưa có nguồn P2P. Có thể yêu cầu origin cho đúng block này.');$('origin').disabled=false;wait=2500}}
  else if(w.status==='caught_up'){log('Đã đồng bộ đến '+fmt(cur.m)+'. Chờ block xác nhận mới.');wait=4000}
  else if(w.status==='waiting'){log('Đang chờ nguồn P2P cho block #'+(cur.m.height+1));wait=2000}
  else throw Error('unknown next status');
 }catch(e){if(s!==sess)return;log('Chưa hoàn tất: '+String(e.message||'unavailable').slice(0,140)+'; cursor không lùi.');wait=4000}
 finally{if(s===sess){busy=false;if(s.active()&&wait>0){clearTimeout(timer);timer=setTimeout(()=>void pump(allow&&wait===2000&&Date.now()<originUntil),wait)}}}
}
$('init').onclick=()=>void init();$('connect').onclick=()=>void connect();$('stop').onclick=()=>{stop();log('Đã ngắt receiver; cursor giữ nguyên.')};$('auto-origin').onchange=()=>{if(!$('auto-origin').checked)originUntil=0;};$('origin').onclick=()=>{clearTimeout(timer);if(sess&&!busy){originUntil=Date.now()+15000;void pump(true)}};
window.addEventListener('pagehide',stop);window.addEventListener('offline',stop);
// Switching tabs alone is not a request to disconnect or revoke consent.
// Browsers can throttle/suspend hidden tabs. Resume only the existing active in-memory session, never create a new one.
document.addEventListener('visibilitychange',()=>{
 if(document.visibilityState==='visible'&&sess&&sess.active()&&!busy){
  clearTimeout(timer);timer=null;void pump(false)
 }
})
const boot=globalThis.IBNV24Startup||(globalThis.IBNV24Startup={started:false,completed:false,failed:false});boot.started=true;$('head').textContent='Đang mở bộ nhớ và xác minh cursor...';log('Đang kiểm tra bộ nhớ trình duyệt.');
void (async()=>{try{need(location.protocol==='https:'&&isSecureContext&&globalThis.crypto?.subtle&&globalThis.indexedDB,'Cần HTTPS, WebCrypto và IndexedDB');const c=await current();need(!boot.failed,'Startup hết thời gian');bootReady=true;showHead(c);log(c?'Cursor đã kiểm chứng. Nhập mã ghép cặp riêng.':'Chọn bootstrap V23 xuất từ PC để khởi tạo một lần.')}catch(e){if(!boot.failed){bootReady=false;$('head').textContent='Cursor chưa xác minh; không thay đổi dữ liệu.';$('init').disabled=$('connect').disabled=$('origin').disabled=true;log('Receiver không khả dụng: '+String(e.message||'unsupported').slice(0,150))}}finally{boot.completed=true}})();
})();
