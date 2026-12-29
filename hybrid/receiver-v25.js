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
async function verifyRelayExpected(x,anchor,verifyMLDSA65,nextHash){
 if(typeof verifyMLDSA65!=='function'||!anchor||!x||!x.block||!x.commit||!x.block_id)die('proof input');
 const h=x.block.header,c=x.commit,txs=x.block.data.txs??[];
 const height=integer(h.height),round=integer(c.round,2147483647n);
 if(h.chain_id!==anchor.chainId||height<anchor.anchorHeight||integer(c.height)!==height||h.validators_hash.toUpperCase()!==anchor.validatorsHash||h.next_validators_hash.toUpperCase()!==nextHash)die('wrong chain or validator roster changed');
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
// Original fixed-roster entry remains closed to transitions. Only a schedule
// authenticated by native quorum commits from the exact pinned anchor can select another roster.
async function verifyRelay(x,anchor,verifyMLDSA65){
 return verifyRelayExpected(x,anchor,verifyMLDSA65,anchor?.validatorsHash)
}
const schedules=new WeakMap(),MAXTRANSITIONS=16,MAXBUNDLE=2*1024*1024;
function copyRoster(anchor){
 return {chainId:anchor.chainId,anchorHeight:integer(anchor.anchorHeight),anchorHash:hx(hex(anchor.anchorHash,32)),validatorsHash:hx(hex(anchor.validatorsHash,32)),total:anchor.total,roster:anchor.roster.map(r=>({address:r.address,power:r.power,key:r.key.slice()}))}
}
async function verifySchedule(anchor,entries,verifyMLDSA65){
 if(!anchor||typeof verifyMLDSA65!=='function'||!Array.isArray(entries)||entries.length>MAXTRANSITIONS)die('transition schedule bounds');
 // Authenticate a private snapshot; changes to caller arrays during awaits cannot swap keys.
 const serialized=JSON.stringify(entries);
 if(typeof serialized!=='string'||serialized.length>MAXBUNDLE)die('transition bundle size');
 entries=JSON.parse(serialized);
 let cur=copyRoster(anchor),last=cur.anchorHeight;
 const initial=cur,steps=[];
 for(const x of entries){
  if(!x||typeof x!=='object'||Object.keys(x).sort().join(',')!=='block,block_id,commit,height,next_validators')die('transition entry shape');
  const h=integer(x.height);
  if(h<=last||integer(x.block?.header?.height)!==h)die('transition order or height');
  const ro=await validatorRoster(x.next_validators);
  if(ro.hash===cur.validatorsHash)die('transition unchanged');
  const v=await verifyRelayExpected(x,cur,verifyMLDSA65,ro.hash);
  // The current roster signs next_validators_hash. New roster is effective only at h+1.
  const next={chainId:cur.chainId,anchorHeight:initial.anchorHeight,anchorHash:initial.anchorHash,validatorsHash:ro.hash,total:ro.total,roster:ro.roster};
  steps.push({height:h,hash:v.hash,next});cur=next;last=h;
 }
 const token=Object.freeze({count:steps.length,chainId:initial.chainId,anchorHash:initial.anchorHash});
 schedules.set(token,{initial,steps});
 return token;
}
async function verifyScheduledRelay(x,schedule,verifyMLDSA65){
 const selected=schedules.get(schedule);
 if(!selected)die('unverified transition schedule');
 const h=integer(x?.block?.header?.height);let cur=selected.initial;
 for(const s of selected.steps){
  if(h<s.height)break;
  if(h===s.height){
   const v=await verifyRelayExpected(x,cur,verifyMLDSA65,s.next.validatorsHash);
   if(v.hash!==s.hash)die('transition block mismatch');
   return {...v,mode:'authenticated-roster-transition-and-data-verified'};
  }
  cur=s.next;
 }
 const v=await verifyRelayExpected(x,cur,verifyMLDSA65,cur.validatorsHash);
 return {...v,mode:'scheduled-roster-commit-and-data-verified'};
}
async function verifyHeaderCommit(x,anchor,verifyMLDSA65){
 if(typeof verifyMLDSA65!=='function'||!anchor||!x||!x.header||!x.commit||!x.block_id)die('rolling header input');
 const h=x.header,c=x.commit,height=integer(h.height),round=integer(c.round,2147483647n);
 if(h.chain_id!==anchor.chainId||height<anchor.anchorHeight||integer(c.height)!==height||h.validators_hash.toUpperCase()!==anchor.validatorsHash||h.next_validators_hash.toUpperCase()!==anchor.validatorsHash)die('rolling header chain/roster');
 const hh=hx(await headerHash(h));if(height===anchor.anchorHeight&&hh!==anchor.anchorHash)die('wrong pinned block');if(hh!==hx(hex(x.block_id.hash,32))||!eq(blockid(x.block_id),blockid(c.block_id)))die('rolling header block id mismatch');
 if(!Array.isArray(c.signatures)||c.signatures.length!==anchor.roster.length)die('rolling signature roster size');let signed=0n;
 for(let i=0;i<c.signatures.length;i++){const s=c.signatures[i],r=anchor.roster[i],flag=integer(s.block_id_flag,3n);if(flag===1n){if(s.signature||s.validator_address)die('malformed absent vote');continue}if(flag!==2n&&flag!==3n||hx(hex(s.validator_address,20))!==r.address)die('rolling signature signer');if(flag!==2n)continue;const sig=b64(s.signature,3309),msg=voteBytes(anchor.chainId,height,round,c.block_id,s.timestamp);if(await verifyMLDSA65(sig,msg,r.key)!==true)die('invalid rolling MLDSA65 signature');signed+=r.power}
 if(3n*signed<=2n*anchor.total)die('insufficient voting power');return {height:String(height),hash:hh,signedPower:String(signed),totalPower:String(anchor.total),mode:'header-only-native-commit'};
}
const api={pinAnchor,verifyRelay,verifyHeaderCommit,headerHash,validatorRoster,verifySchedule,verifyScheduledRelay};
if(typeof module!=='undefined'&&module.exports)module.exports=api;else root.IBNLightVerifier=api;
})(globalThis);

'use strict';
(()=>{
const PIN=Object.freeze({chainId:'ibn-consensus-test-1',height:'50507',hash:'C2E9B801ACBB4858A588C74139DF93A066FC3D9C0A3D954AF04E72A1AF79E465'}),APP='D33698C39100E769E138F5B62E15F4D23309737A2C510F2E7BC7C820B159BABE';
const MAX=131072,MAX_FILE=524288,need=(x,m)=>{if(!x)throw Error(m)},hex=x=>Array.from(new Uint8Array(x),b=>b.toString(16).padStart(2,'0')).join('').toUpperCase(),unhex=s=>Uint8Array.from(s.match(/../g),v=>parseInt(v,16));
const same=(a,b)=>JSON.stringify(a)===JSON.stringify(b);
async function pq(sig,msg,pub){let der=new Uint8Array(22+pub.length);der.set(unhex('308207b2300b0609608648016503040312038207a100'));der.set(pub,22);let k=await crypto.subtle.importKey('spki',der,'ML-DSA-65',false,['verify']);return crypto.subtle.verify('ML-DSA-65',k,sig,msg)}
let rollingReceiverUntil=0,rollingReceiverNext=0,rollingReceiverPending=null;
async function rollingReceiverRoot(a,verifier,pqVerify,now){
 if(now<rollingReceiverNext&&now<rollingReceiverUntil)return;
 if(!rollingReceiverPending)rollingReceiverPending=(async()=>{const anchor=await verifier.pinAnchor(a,PIN);let roll=null;const c=new AbortController(),timer=setTimeout(()=>c.abort(),8000);
 try{const r=await fetch('https://api-ibn.atncrypto.com/v03/light-anchor',{cache:'no-store',credentials:'omit',referrerPolicy:'no-referrer',redirect:'error',signal:c.signal});const text=await r.text();need(r.ok&&text.length<=262144,'rolling anchor unavailable');const z=JSON.parse(text);await verifier.pinAnchor(z,PIN);roll=z.rolling_trust??null}catch{}finally{clearTimeout(timer)}
 const t=await IBNRollingTrust.accept(roll,anchor,verifier,pqVerify,now);rollingReceiverUntil=t.until;rollingReceiverNext=now+(roll?.status==='ready'?6*3600000:60000);})();
 const task=rollingReceiverPending;try{await task}finally{if(rollingReceiverPending===task)rollingReceiverPending=null}
}
async function verify(obj,now=Date.now(),fresh=true,pin=PIN,app=APP,verifier=globalThis.IBNLightVerifier,pqVerify=pq){
 need(obj?.format==='ibn-v23-receiver-bootstrap-v1'&&obj.chain_id===pin.chainId&&obj.reward_changed===false,'Không đúng IBN TEST bootstrap');
 let a=obj.anchor,at=Date.parse(a?.header?.time);need(a?.trust==='pinned-testnet-checkpoint-v1'&&a.reward===false&&a.header.app_hash===app&&Number.isFinite(at)&&at<=now+60000,'Anchor không khớp');
 if(pin===PIN&&app===APP){await rollingReceiverRoot(a,verifier,pqVerify,now)}else need(now-at<7*86400000,'Anchor tin cậy hết hạn');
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
 need(active()&&typeof token==='string'&&token.length>=16&&['register','advert','next','signal','signal-read','receipt','origin','origin-batch'].includes(path),'inactive request');
 const ctrl=new AbortController(),t=setTimeout(()=>ctrl.abort(),Math.max(1,timeout));
 try{const r=await fetch(base+'/useful-'+path,{method:'POST',headers:{'Content-Type':'application/json',Authorization:'Bearer '+token},body:JSON.stringify(body),cache:'no-store',credentials:'omit',referrerPolicy:'no-referrer',redirect:'error',signal:ctrl.signal});
 let raw;if(path==='origin-batch'){need(r.ok&&r.body&&active(),'batch unavailable');const rd=r.body.getReader(),out=[];let size=0;try{while(true){const q=await rd.read();if(q.done)break;size+=q.value.byteLength;need(size<=800000&&active(),'batch response cap');out.push(q.value)}}finally{await rd.cancel().catch(()=>{})}const all=new Uint8Array(size);let pos=0;for(const x of out){all.set(x,pos);pos+=x.length}raw=new TextDecoder('utf-8',{fatal:true}).decode(all)}else raw=await r.text();need(r.ok&&raw.length<=(path==='origin-batch'?800000:200000)&&active(),'control unavailable');const x=JSON.parse(raw);need(x.chain_id===CHAIN,'wrong chain');return x}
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
async function receipt(s,a,progress,route=null,timeout=4000){return call(s,'receipt',{job:a.job,lease_nonce:a.nonce,meta:a.meta,progress,route},timeout)}
const close=pc=>{if(pc)try{pc.close()}catch{}};
return Object.freeze({CHAIN,D,AD,LIMIT,need,id,hash,exact,hex,nonce,bin,canon,same,meta,health,key,pub,sign,ed,ecp,verify,ec,register,call,assignment,live,gather,signal,read,route,receipt,close,sleep});
})();

/* V24 HTTPS receiver — cursor owner, no wallet or mining reward */
(()=>{
"use strict";
const A='https://api-ibn.atncrypto.com/v03',DB='ibn-v23-live-receiver',PIN={chainId:useful24.CHAIN,height:'50507',hash:'C2E9B801ACBB4858A588C74139DF93A066FC3D9C0A3D954AF04E72A1AF79E465'},APP='D33698C39100E769E138F5B62E15F4D23309737A2C510F2E7BC7C820B159BABE';
const U=useful24,need=U.need,$=id=>document.getElementById(id),log=s=>{$('status').textContent=s},fmt=m=>'Block #'+m.height;
let generation=0,sess=null,pc=null,busy=false,timer=null,originUntil=0,headStatus=null,bootReady=false,batchBackoffUntil=0,offlineTimer=null,resumePending=false,lastBootProbe=0;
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
// V24 Receiver only. This embedded bundle is public signed boundary data; its
// contents get no trust from being embedded. The original pinned bootstrap is still checked first.
const TRANSITION_BUNDLE=/*IBN_TRANSITIONS_BEGIN*/[{"block":{"header":{"version":{"block":"11"},"chain_id":"ibn-consensus-test-1","height":"79678","time":"2026-12-27T16:28:03.067167565Z","last_block_id":{"hash":"63F6999FBE499D620B6124087588EA1A14B7A8EE90DFBE135AFF8B0EEFE0F53E","parts":{"total":1,"hash":"243F752A79C11A96F030D5F564E6C072024DB063910536977EB5AB97B78F49C7"}},"last_commit_hash":"66FA624B372CF6BE989AAC0D25EACEF06293332CF5C60DC63EA5613DAA27FEF7","data_hash":"E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855","validators_hash":"E6DE208D66732CBF3F53EB584CAC737E9E641558FB72A0485901E8E0F3C80E15","next_validators_hash":"D360BCFF6A1E5C2E12CA993C539AC2A95D634E271A2CF329B8864BE95EB88146","consensus_hash":"048091BC7DDC283F77BFBF91D73C44DA58C3DF8A9CBC867405D8B7F3DAADA22F","app_hash":"93F431D123E1C6EFA16EA79E41CF1273078335424560755BEE790A28D50EF270","last_results_hash":"E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855","evidence_hash":"E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855","proposer_address":"812668AD067BCAAAAA3AAB7EB40E486645E00FB3"},"data":{"txs":[]},"evidence":{"evidence":[]},"last_commit":{"height":"79677","round":0,"block_id":{"hash":"63F6999FBE499D620B6124087588EA1A14B7A8EE90DFBE135AFF8B0EEFE0F53E","parts":{"total":1,"hash":"243F752A79C11A96F030D5F564E6C072024DB063910536977EB5AB97B78F49C7"}},"signatures":[{"block_id_flag":2,"validator_address":"812668AD067BCAAAAA3AAB7EB40E486645E00FB3","timestamp":"2026-12-27T16:28:03.067167565Z","signature":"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"},{"block_id_flag":1,"validator_address":"","timestamp":"0001-01-01T00:00:00Z","signature":null}]}},"block_id":{"hash":"45DBC1419E6CFC75E6DDC2A745F559AB713BDD97629349D733703298622DCF55","parts":{"total":1,"hash":"A4B936F29B9A96337AED8DEAFFBE0103FF81032886A1FEF9C99E0C28F76D0908"}},"height":79678,"commit":{"height":"79678","round":0,"block_id":{"hash":"45DBC1419E6CFC75E6DDC2A745F559AB713BDD97629349D733703298622DCF55","parts":{"total":1,"hash":"A4B936F29B9A96337AED8DEAFFBE0103FF81032886A1FEF9C99E0C28F76D0908"}},"signatures":[{"block_id_flag":2,"validator_address":"812668AD067BCAAAAA3AAB7EB40E486645E00FB3","timestamp":"2026-12-27T16:28:08.1310457Z","signature":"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"},{"block_id_flag":1,"validator_address":"","timestamp":"0001-01-01T00:00:00Z","signature":null}]},"next_validators":[{"address":"812668AD067BCAAAAA3AAB7EB40E486645E00FB3","pub_key":{"type":"cometbft/PubKeyMlDsa65","value":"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"},"voting_power":"100000"}]},{"block":{"header":{"version":{"block":"11"},"chain_id":"ibn-consensus-test-1","height":"85238","time":"2026-12-28T00:32:49.725477351Z","last_block_id":{"hash":"CCFB2E261E62F0339E874ADD448120278E968CD3F1BC9BC09FBCD2F82CB0688A","parts":{"total":1,"hash":"1DAC270C566401BE0FFBD1159867307595C91CFFE98E9F8F0B160AFC725953F5"}},"last_commit_hash":"EF0DB761FEE2BC39F92A37C5F05BAE8AEFAB3EAC34C90EA4AA36AAE7FA62C5A1","data_hash":"E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855","validators_hash":"D360BCFF6A1E5C2E12CA993C539AC2A95D634E271A2CF329B8864BE95EB88146","next_validators_hash":"E6DE208D66732CBF3F53EB584CAC737E9E641558FB72A0485901E8E0F3C80E15","consensus_hash":"048091BC7DDC283F77BFBF91D73C44DA58C3DF8A9CBC867405D8B7F3DAADA22F","app_hash":"4A53AD80A61F9547631A6E38BCF901DBCEDE7A6667E87C65F39B13A3F5011831","last_results_hash":"C9E027C36A31EF4023E3B80B03282F914057DDEEAF472678E3882028538646B2","evidence_hash":"E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855","proposer_address":"812668AD067BCAAAAA3AAB7EB40E486645E00FB3"},"data":{"txs":[]},"evidence":{"evidence":[]},"last_commit":{"height":"85237","round":0,"block_id":{"hash":"CCFB2E261E62F0339E874ADD448120278E968CD3F1BC9BC09FBCD2F82CB0688A","parts":{"total":1,"hash":"1DAC270C566401BE0FFBD1159867307595C91CFFE98E9F8F0B160AFC725953F5"}},"signatures":[{"block_id_flag":2,"validator_address":"812668AD067BCAAAAA3AAB7EB40E486645E00FB3","timestamp":"2026-12-28T00:32:49.725477351Z","signature":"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"}]}},"block_id":{"hash":"E3254A1971761FD41F8374D8D7E0A5CA13ED563AD57260A37FA448B670D48B7C","parts":{"total":1,"hash":"6E5C4AB2DB9E65C3F89EEFE4D568BB4D0A201F8975F85028AF4967F35DDC3742"}},"height":85238,"commit":{"height":"85238","round":0,"block_id":{"hash":"E3254A1971761FD41F8374D8D7E0A5CA13ED563AD57260A37FA448B670D48B7C","parts":{"total":1,"hash":"6E5C4AB2DB9E65C3F89EEFE4D568BB4D0A201F8975F85028AF4967F35DDC3742"}},"signatures":[{"block_id_flag":2,"validator_address":"812668AD067BCAAAAA3AAB7EB40E486645E00FB3","timestamp":"2026-12-28T00:32:54.783674673Z","signature":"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"}]},"next_validators":[{"address":"812668AD067BCAAAAA3AAB7EB40E486645E00FB3","pub_key":{"type":"cometbft/PubKeyMlDsa65","value":"ZueTmBuwT/7vtEFOMwZdKxsyyJPrLx0PHc/RQDl7l7jrlJ95nhjfuE7+E995dfQfuSAmtmN5Jro7Sc8Nl3+I3Sgr7lQy41jwkdYQa5i/ZrsUYt5j3iUKk7y7cJaEYZE8URrpCsoerEQZLIgHppibgxCzkSngAgnHlOS0A1Ao7a0pVNfD6SwVXQwbtGgPSwhjCdbfZfbtU7T2jR1FzFbgIujHjC/x0lstPPIMDqgAZ2pjfGi9vgqw4D/Gw3vJ1oW5aNc90mg0fT+5+jgZz1cF8EUx7dhfBgnFCdbhGZxa27EIk6nEiNsGi0ja4U4VFwRf3crwFcpctfhsD8Xm8E5/jsl55Xs+bc7fljvEqT68cYhgUoB9+ob18fzRDBspV1Wv+FhqzEOa/yA5AwmzmJ/dDuMCoLlFsrnNQIA7NoN0aO8hLnJblIVywg5vaQAwXDToDL6bfMiZE6BYHCA95usNLrLexJPe7t0ZSniKUCDLT9nmAuGX5Bufk0yM5r2uVx9yiAMm7Ye335o3tzMnGw4ve97tGD+4o3VvBy0uGKK9SxnWtLD5UHAGrBPxvu/lBwYb775vra9zmRLfoLHxwY5XS8qcA0o00fqgvHo0Gcg4pxFCzF5uKiua8F+IXDxt9z+nhxDWp8OQJIJndZpIvyhx/HPemHDT3Dg/Xb6Y0VRGIHauQihKdsbcJRzglVvzvbL4H1KPY3QaHirKwd3N2uiAITsnwZbiv7V1k8c07ygLmuZXWWXQMrCyGfB/STHGF3UM6OAnoQx9DmTPW8dxkWHjQwmcDXYPh6A8eW0IR1SZeCTWJsJ0r4hBA3GedO1Lb5zenEsPpCZlTqdaFM0ohDEcgkhc9psK7qggJe3aZnCtKoX3mgjRqb5qX2fp4JrjdqW/RJrPYjgTCRACb25601HQtIQl+sXlW2z6WPrf0Dw+ZoZeL+2iwgFZd2Wd+rMLd2bXIck9GclrFehSwX36kbs8NsQFAHV0sBEAAl4z+w8jePun3Nq8BO5Nxi4SvFY7NEAAw+Bi1awe66iZ5LWM7VpF/NKVBjmiPorUQFFq+QU7Ex7wSKQpMP55DkFXCyFqWiOP66/edQLKSrnl0x7GPtrAdr4IXGF6VHI8gSrMdEUAo83TmnNoGU3Hrj2it5+vSCkwRa2pQGozMLI8fa5upmwHKiVn866cpKHC3YVikU/7TnKIRJEI2zgRgQXzm2t6bZJyihSMp+kdJhDmCcbfbcuW4ETQxctmAeKlmi50Q7LJa2ezAqpRbcu1jNL+wJ7Wkx290pf3E6P2Y97W/OWq+4vOyeqPDXhsS8yH80g370Jy1UxZy5zo9Y4zF3M+h25NMTUTsgIMlgXYn9I9okLbapyrjhJQy+0sj31iuUdCLPfcbiN/zFuRPSE6g/oU6p5iLgtwfD+5J6g2WQt5PdKxjVMex6LqGV4JQ3ix3fTmByEp6ppjCIK9jQvUXIA0bpb7hmZMI2ufcBIvnah/K4E0rakEcUGEXnKmZd1kTvNFOHlFfDQVUiB0Ab70Ua0xzseCN+NZzYw2kbq/1MgYDGGy43/MnYBSlcXzB3cYnLd5YbxuPdZ1KP0UuyBUP9P8GdsoOEZ01VjrdWuZ18GM2vscHJX4324IdyQaxrzS4JK1FlEKlSyW3/jp9ROkLr3uSSPJka36NSralplKO6rvowQdeyu4/K1v9E3Y0kxs30aLEZDWZc+Ru8CLapJKqevsMIY3DarThMzlCNS7FDXt+HEAIqnxex2MOIiBlnM02LgLEcKdtADbUqF5UwQ8KKw+A3qaOn6tpzK0p1iuF8BqK2S9enVdxeqDim8v8s+xgN8DsYyps6bWFtw7cV9mp26eGsvj1hxvY9icvAEpAgyJbQ/jPdodLd8yfDvFt95qkCBV9bSjQq3eQ295xkPfB8rtekg7i8h7BLysqE4uKlJAHbHZoXkPXkn5tUEeAehQmffF74lvQ61U9NNPEClzB8zgTixv24bedvoyq7sUkikIsbFNiQnwasyhHVTzWhD4LfLOVZ4hM6IoVC5SWpjNPMM6jymWCsRgSqvb/PFPJIMrLT6ZzhtP8WV87xIfyqTMtdBW7OXoPMI+rPf8/YrrfDDxcPQ5KxrXdUv0o+9tJ6PqiCkTApGlR4izQ2TPSngO3jFwMUtgYO1CM6S+PTb15du3JVzDJqzSg87OqKXrhp8hdxfY14ewDy7z5TWAbEEbgUUqJNuylEhv6ZseuyVzMIs1pC2zqFaqXJSk/SsNQ1j6oPtalnA5P5zLaVe/bo1SwXcqHE6Diy0LMLEEk1u/xHPng/78y1SmZE0D+/NQrzMGZ8Qsz6iCBzHxnuw4dC2UGPJS4NES+PY87byGJFTpke4yiJh7HWiFJs9CYYbc4pzHZ9ATkFMswVORp//bx36pbAsTussUo4plSwflK0/Ah/t2KN+D2xZCEIdZdx7cpAGGvubfqJWXO+O2E2CTJ+0du+Lkx3Zy/V9M0NvTGAajIUQm36P2Yim09l9nkYky2pWrO3WFgEuUS4d57pkfIAed7Bk2sPLcZ9zvSmcYFP3yYPrPPuIa8u9nDgCeNOdeK53d4OJp4LfnJl61Cv+OuPX1LADsaMWxBuE="},"voting_power":"100000"},{"address":"A0444BD3726BC3A7CE423B6C489AF2ED9EE0C3A7","pub_key":{"type":"cometbft/PubKeyMlDsa65","value":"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"},"voting_power":"1"}]}]/*IBN_TRANSITIONS_END*/;
let verifiedSchedulePromise=null;
function scheduleFor(anchor){
 if(!verifiedSchedulePromise)verifiedSchedulePromise=IBNLightVerifier.verifySchedule(anchor,TRANSITION_BUNDLE,pq);
 return verifiedSchedulePromise;
}
async function verifyBlock(raw,meta,anchor,prev){
 need(raw instanceof Uint8Array&&raw.length>0&&raw.length<=U.LIMIT,'payload size');const x=JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(raw)),m={height:x.height,block:x.block_hash,digest:U.hex(await crypto.subtle.digest('SHA-256',raw)).toUpperCase(),bytes:raw.length};
 U.meta(m);need(x.format==='ibn-confirmed-block-json-v1'&&x.chain_id===U.CHAIN&&x.app_hash===x.block?.header?.app_hash&&(!meta||U.same(m,meta)),'block metadata');
 const v=await IBNLightVerifier.verifyScheduledRelay(x,anchor,pq);need(v.hash===m.block&&String(m.height)===v.height&&U.same(v.txHashes,x.tx_hashes),'native commit mismatch');
 const bt=Date.parse(x.block.header.time);need(Number.isFinite(bt)&&bt<=Date.now()+60000,'block time');
 if(prev){const p=prev.block_id,l=x.block.header.last_block_id;need(m.height===prev.height+1&&l?.hash===p?.hash&&l?.parts?.hash===p?.parts?.hash&&String(l?.parts?.total)===String(p?.parts?.total)&&bt>=Date.parse(prev.block.header.time),'noncontiguous gap')}
 return {x,m,raw}
}
async function current(){
 const r=await stored();if(!r.cursor)return null;
 const c=r.cursor;need(c.key?.type==='private'&&c.key.extractable===false&&c.key.algorithm.name==='ECDSA'&&c.key.algorithm.namedCurve==='P-256'&&/^[A-Fa-f0-9]{130}$/.test(c.public_key),'invalid persistent receiver key');
 const base=await IBNV23Bootstrap.verify(c.bootstrap,Date.now(),false);const anchor=await scheduleFor(await IBNLightVerifier.pinAnchor(c.bootstrap.anchor,PIN));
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
function stop(){generation++;clearTimeout(timer);clearTimeout(offlineTimer);timer=offlineTimer=null;resumePending=false;U.close(pc);pc=null;sess=null;originUntil=0;$('pair').value='';$('auto-origin').checked=false;busy=false;$('origin').disabled=true;$('connect').disabled=!bootReady||!headStatus}
function showHead(c){headStatus=c?.m||null;$('head').textContent=c?fmt(c.m)+' • Cần block #'+(c.m.height+1):'Chưa có cursor HTTPS';$('connect').disabled=!bootReady||!c||!!sess;$('init').disabled=!bootReady||!!c}
async function init(){
 if(!bootReady||headStatus||$('init').disabled)return;$('init').disabled=true;log('Đang xác minh bootstrap...');
 try{need(location.protocol==='https:'&&isSecureContext,'HTTPS required');const f=$('file').files[0];need(f&&f.size<=IBNV23Bootstrap.MAX_FILE,'bootstrap file invalid');
 const x=JSON.parse(await f.text());await IBNV23Bootstrap.init(x);showHead(await current());log('Checkpoint thật đã kiểm chứng và lưu một lần. Nhập mã ghép cặp riêng để kết nối.')}
 catch(e){log('Không khởi tạo: '+String(e.message||'invalid bootstrap').slice(0,150));try{const c=await current();showHead(c)}catch{bootReady=false;$('init').disabled=$('connect').disabled=true;$('head').textContent='Cursor chưa xác minh; tải lại trang.'}}
}
async function connect(){
 if(!bootReady||!headStatus||$('connect').disabled||sess)return;
 const code=$('pair').value.trim();$('pair').value='';const m=/^ibn24:([a-f0-9]{64}):([a-f0-9]{64})$/.exec(code);
 if(!m){log('Dán mã ghép cặp riêng từ PC chính vào ô rồi bấm Kết nối. Cursor giữ nguyên.');return}
 $('connect').disabled=true;const gen=++generation;
 try{
  need(location.protocol==='https:'&&isSecureContext&&typeof RTCPeerConnection==='function','HTTPS/WebRTC required');
  const cur=await current();need(cur,'Cần bootstrap HTTPS');const h=await readHealth(m[2]);
  const authorized=()=>gen===generation,active=()=>authorized()&&navigator.onLine!==false;
  const s=await U.register(A,m[1],h,cur.c.key,cur.c.public_key.toLowerCase(),'receiver',{height:cur.m.height,block:cur.m.block},active);need(active(),'Phiên đã dừng');s.brokerPub=h.broker_pub;s.authorized=authorized;sess=s;resumePending=false;lastBootProbe=0;showHead(cur);log('Đã xác thực receiver. Đang tìm block thực sự cần.');void pump(false);
 }catch(e){if(gen===generation){stop();log('Không kết nối: '+String(e.message||'unavailable').slice(0,150))}}
}
async function recoverSession(s,expected=null,newBootOnly=false){
 // At most three bounded attempts while this page's authorized session remains in memory.
 // Never persist the private pairing token, never replay a receipt, never advance from server claim.
 if(s!==sess||!s.active()||!s.authorized())return false;
 const deadline=Date.now()+35000;
 for(const delay of [0,1000,2500]){
  if(delay)await U.sleep(delay);if(Date.now()>=deadline||s!==sess||!s.active()||!s.authorized())return false;
  try{
   const cur=await current();need(s===sess&&s.active()&&cur&&cur.c.public_key.toLowerCase()===s.publicKey.toLowerCase()&&(!expected||cur.m.height===expected.m.height&&cur.m.block===expected.m.block),'stored cursor changed');
   const h=await readHealth(s.brokerPub);need(s===sess&&s.active(),'session changed');const oldBoot=s.boot,oldScope=s.scope;
   if(newBootOnly&&h.boot===oldBoot)return 'same';
   log('Đang đối soát block đã lưu và khôi phục phiên hiện tại…');
   const fresh=await U.register(A,s.token,h,cur.c.key,cur.c.public_key.toLowerCase(),'receiver',{height:cur.m.height,block:cur.m.block},()=>s===sess&&s.active());
   need(s===sess&&s.active()&&fresh.boot===h.boot&&(h.boot!==oldBoot||fresh.scope===oldScope),'receiver registration changed');
   // A new boot is permitted only after pinned broker and canonical persisted cursor registration.
   s.scope=fresh.scope;s.boot=fresh.boot;s.broker=fresh.broker;s.key=fresh.key;resumePending=false;showHead(cur);return true;
  }catch(e){if(s!==sess||!s.active())return false}
 }
 return false
}
async function reconcileStored(s,v){return (await recoverSession(s,v))===true}
function pauseNetwork(){
 const s=sess;if(!s||!s.authorized())return;resumePending=true;clearTimeout(timer);timer=null;U.close(pc);pc=null;$('origin').disabled=true;log('Mất mạng tạm thời; phiên và lựa chọn origin được giữ trong bộ nhớ. Sẽ tự đối soát khi có mạng.');
 if(offlineTimer===null)offlineTimer=setTimeout(()=>{offlineTimer=null;if(s===sess&&navigator.onLine===false){stop();log('Mất mạng quá 2 phút. Cursor giữ nguyên; khi có mạng, ghép cặp lại bằng mã riêng.')}},120000)
}
async function resumeNetwork(){
 const s=sess;if(!s||!s.active()||!s.authorized())return;clearTimeout(offlineTimer);offlineTimer=null;resumePending=true;if(busy)return;busy=true;
 try{const ok=await recoverSession(s);if(s!==sess)return;if(ok===true){resumePending=false;batchBackoffUntil=Date.now()+60000;log('Phiên đã tự khôi phục; cursor giữ nguyên và tiếp tục kiểm chứng.')}else if(s.active()){stop();log('Không thể đối soát phiên sau mất kết nối. Cursor giữ nguyên; ghép cặp lại một lần bằng mã riêng, không khởi tạo lại.')}}finally{if(s===sess){busy=false;if(s.active()&&!resumePending)void pump(false)}}
}
function receiptRecoveryFailed(s,message){if(s!==sess)return;if(resumePending||!s.active()){resumePending=true;log('Block đã lưu an toàn. Đang chờ kết nối để tự đối soát, không nhận lại block.');return}stop();log(message)}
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
      try{const r=await U.receipt(s,a,'receiver_verified',await U.route(conn));need(r.status==='receiver_signed_cursor_advanced'&&r.height===v.m.height&&r.independent_observer===false,'receipt not acknowledged')}catch{if(await reconcileStored(s,v)){v.reconciled=true}else{receiptRecoveryFailed(s,'Block đã lưu an toàn; không thể đối soát receipt. Ghép cặp lại một lần bằng mã riêng, không khởi tạo lại.');throw Error('receipt unavailable')}}ok(v)
     }).catch(no)
    };
   }
  });done.catch(()=>{});
  await conn.setRemoteDescription(await U.read(s,a,'offer'));await conn.setLocalDescription(await conn.createAnswer());await U.signal(s,a,'answer',await U.gather(conn,s,a));const v=await done;log(v.reconciled?'Đã lưu '+fmt(v.m)+' qua P2P; cursor đã đối soát, receipt chưa xác nhận. Không thưởng.':'Đã nhận và xác minh '+fmt(v.m)+' qua P2P. Receipt được gửi; không thưởng.');
 }finally{clearTimeout(t);if(fail)fail(Error('closed'));U.close(conn);if(pc===conn)pc=null}
}
function originConsent(){return $('auto-origin').checked||Date.now()<originUntil}
async function origin(s,cur){
 need(originConsent(),'Origin consent not active');const x=await U.call(s,'origin',{height:cur.m.height+1,previous:cur.m.block},8000);return originItem(s,cur,x,false)
}
async function originItem(s,cur,x,batch){
 need(s.active()&&originConsent()&&(!batch||$('auto-origin').checked),'Origin consent not active');const t=await U.verify(s.broker,x.origin_ticket,'Ed25519'),now=Date.now();
 const fields=batch?'domain kind chain scope batch index count job lease_nonce meta issued expires':'domain kind chain scope job lease_nonce meta issued expires';need(x.status==='origin'&&U.exact(t,fields)&&t.domain===U.D&&t.kind===(batch?'origin-batch-ticket':'origin-ticket')&&t.chain===U.CHAIN&&t.scope===s.scope&&U.id(t.job)&&U.id(t.lease_nonce)&&x.job===t.job&&x.lease_nonce===t.lease_nonce&&U.same(t.meta,x.meta)&&Number.isSafeInteger(t.issued)&&Number.isSafeInteger(t.expires)&&t.issued<=now+1000&&t.expires>now&&t.expires-t.issued<=(batch?39000:15000),'origin ticket invalid');if(batch)need(U.id(t.batch)&&t.batch===batch.id&&t.index===batch.index&&t.count===batch.count&&t.expires-t.issued===15000+8000*batch.index,'batch ticket scope or expiry');
 const raw=unpack(x.data),m=U.meta(t.meta);need(m.height===cur.m.height+1,'origin not requested gap');const v=await verifyBlock(raw,m,cur.anchor,cur.x);need(s.active()&&originConsent()&&(!batch||$('auto-origin').checked)&&Date.now()<t.expires,'origin expired or consent revoked');await commit(raw,v,cur,()=>s.active()&&originConsent()&&(!batch||$('auto-origin').checked));showHead({...v,c:cur.c});try{const r=await U.receipt(s,{job:t.job,nonce:t.lease_nonce,meta:m},'origin_verified',null,batch?Math.min(8000,Math.max(1,t.expires-Date.now())):4000);need(r.status==='receiver_signed_cursor_advanced'&&r.height===v.m.height&&r.independent_observer===false,'origin receipt not acknowledged')}catch{if(await reconcileStored(s,v)){v.reconciled=true}else{receiptRecoveryFailed(s,'Block đã lưu an toàn; không thể đối soát receipt origin. Ghép cặp lại một lần bằng mã riêng, không khởi tạo lại.');throw Error('receipt unavailable')}}log(v.reconciled?'Đã lưu '+fmt(v.m)+' từ origin; cursor đã đối soát, receipt chưa xác nhận. Không phải P2P, không thưởng.':'Đã nhận '+fmt(v.m)+' từ origin theo yêu cầu riêng. Không phải P2P, không thưởng.');return {...v,c:cur.c,anchor:cur.anchor}
}
async function originBatch(s,cur,count){
 need(s.active()&&$('auto-origin').checked&&Number.isSafeInteger(count)&&count>=2&&count<=4,'batch consent or bounds');const z=await U.call(s,'origin-batch',{height:cur.m.height+1,previous:cur.m.block,max_count:count},10000);need(z.status==='origin_batch'&&U.id(z.batch)&&Array.isArray(z.items)&&z.items.length>=1&&z.items.length<=count,'batch response shape');let h=cur.m.height,seen=new Set();for(const x of z.items){const m=U.meta(x.meta);need(m.height===++h&&U.id(x.job)&&U.id(x.lease_nonce)&&!seen.has(x.job)&&!seen.has(x.lease_nonce),'batch item order/duplicate');seen.add(x.job);seen.add(x.lease_nonce)}for(let i=0;i<z.items.length;i++){need(s.active()&&$('auto-origin').checked,'batch consent revoked');cur=await originItem(s,cur,z.items[i],{id:z.batch,index:i,count:z.items.length});if(cur.reconciled){batchBackoffUntil=Date.now()+60000;break;}}
}
async function pump(allow=false){
 const s=sess;if(!s||!s.active()||busy)return;if(resumePending){void resumeNetwork();return}busy=true;$('origin').disabled=true;let wait=3000;
 try{
  const cur=await current();need(cur&&s===sess&&s.active(),'receiver unavailable');showHead(cur);
  const permit=originConsent();const w=await U.call(s,'next',{height:cur.m.height+1,previous:cur.m.block,allow_origin:permit});
  if(w.status==='assigned'){originUntil=0;await receive(s,w,cur);wait=1000}
  else if(w.status==='origin_available'){if(permit&&originConsent()){if($('auto-origin').checked&&Date.now()>=batchBackoffUntil&&Number.isSafeInteger(w.batch_max)&&w.batch_max>=2&&w.batch_max<=4){try{await originBatch(s,cur,w.batch_max)}catch(e){batchBackoffUntil=Date.now()+60000;throw e}}else await origin(s,cur);originUntil=0;wait=1000}else{log('Chưa có nguồn P2P. Có thể yêu cầu origin cho đúng block này.');$('origin').disabled=false;wait=2500}}
  else if(w.status==='caught_up'){log('Đã đồng bộ đến '+fmt(cur.m)+'. Chờ block xác nhận mới.');wait=4000}
  else if(w.status==='waiting'){if(w.reason==='receipt_capacity'&&Number.isSafeInteger(w.retry_after_ms)&&w.retry_after_ms>=1000&&w.retry_after_ms<=15000){log('Đang chờ suất xác nhận block #'+(cur.m.height+1));wait=w.retry_after_ms}else{log('Đang chờ nguồn P2P cho block #'+(cur.m.height+1));wait=2000}}
  else throw Error('unknown next status');
 }catch(e){if(s!==sess)return;if(!s.active()||resumePending){resumePending=true;return}
  log('Chưa hoàn tất: '+String(e.message||'unavailable').slice(0,140)+'; cursor không lùi.');wait=4000;
  if(Date.now()-lastBootProbe>=30000){lastBootProbe=Date.now();const ok=await recoverSession(s,null,true);if(s===sess&&ok===true){batchBackoffUntil=Date.now()+60000;log('Gateway đã đổi phiên; tự xác thực lại bằng cursor đã kiểm chứng.');wait=1000}}
 }finally{if(s===sess){busy=false;if(s.active()&&resumePending){void resumeNetwork()}else if(s.active()&&wait>0){clearTimeout(timer);timer=setTimeout(()=>void pump(allow&&wait===2000&&Date.now()<originUntil),wait)}}}
}
$('init').onclick=()=>void init();$('connect').onclick=()=>void connect();$('stop').onclick=()=>{stop();log('Đã ngắt receiver; cursor giữ nguyên.')};$('auto-origin').onchange=()=>{if(!$('auto-origin').checked)originUntil=0;};$('origin').onclick=()=>{clearTimeout(timer);if(sess&&!busy){originUntil=Date.now()+15000;void pump(true)}};
window.addEventListener('pagehide',stop);window.addEventListener('offline',pauseNetwork);window.addEventListener('online',()=>{if(sess&&sess.authorized())void resumeNetwork()});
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
