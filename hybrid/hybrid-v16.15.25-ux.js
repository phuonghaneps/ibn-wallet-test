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
async function verifyHeaderCommit(x,anchor,verifyMLDSA65){
 if(typeof verifyMLDSA65!=='function'||!anchor||!x||!x.header||!x.commit||!x.block_id)die('rolling header input');
 const h=x.header,c=x.commit,height=integer(h.height),round=integer(c.round,2147483647n);
 if(h.chain_id!==anchor.chainId||height<anchor.anchorHeight||integer(c.height)!==height||h.validators_hash.toUpperCase()!==anchor.validatorsHash||h.next_validators_hash.toUpperCase()!==anchor.validatorsHash)die('rolling header chain/roster');
 const hh=hx(await headerHash(h));if(height===anchor.anchorHeight&&hh!==anchor.anchorHash)die('wrong pinned block');if(hh!==hx(hex(x.block_id.hash,32))||!eq(blockid(x.block_id),blockid(c.block_id)))die('rolling header block id mismatch');
 if(!Array.isArray(c.signatures)||c.signatures.length!==anchor.roster.length)die('rolling signature roster size');let signed=0n;
 for(let i=0;i<c.signatures.length;i++){const s=c.signatures[i],r=anchor.roster[i],flag=integer(s.block_id_flag,3n);if(flag===1n){if(s.signature||s.validator_address)die('malformed absent vote');continue}if(flag!==2n&&flag!==3n||hx(hex(s.validator_address,20))!==r.address)die('rolling signature signer');if(flag!==2n)continue;const sig=b64(s.signature,3309),msg=voteBytes(anchor.chainId,height,round,c.block_id,s.timestamp);if(await verifyMLDSA65(sig,msg,r.key)!==true)die('invalid rolling MLDSA65 signature');signed+=r.power}
 if(3n*signed<=2n*anchor.total)die('insufficient voting power');return {height:String(height),hash:hh,signedPower:String(signed),totalPower:String(anchor.total),mode:'header-only-native-commit'};
}
const api={pinAnchor,verifyRelay,verifyHeaderCommit,headerHash,validatorRoster};
if(typeof module!=='undefined'&&module.exports)module.exports=api;else root.IBNLightVerifier=api;
})(globalThis);

if(window.self!==window.top){document.body.textContent="IBN Hybrid: Mở ví trực tiếp tại https://ibn.atncrypto.com/hybrid/. Không dùng ví trong khung nhúng.";throw new Error("IBN Hybrid top-level wallet required");}
(()=>{var Z2=Object.create;var is=Object.defineProperty;var Y2=Object.getOwnPropertyDescriptor;var X2=Object.getOwnPropertyNames;var Q2=Object.getPrototypeOf,W2=Object.prototype.hasOwnProperty;var Ce=(e,t,n)=>()=>{if(n)throw n[0];try{return e&&(t=e(e=0)),t}catch(r){throw n=[r],r}};var Ie=(e,t)=>()=>{try{return t||e((t={exports:{}}).exports,t),t.exports}catch(n){throw t=0,n}},Dn=(e,t)=>{for(var n in t)is(e,n,{get:t[n],enumerable:!0})},yl=(e,t,n,r)=>{if(t&&typeof t=="object"||typeof t=="function")for(let o of X2(t))!W2.call(e,o)&&o!==n&&is(e,o,{get:()=>t[o],enumerable:!(r=Y2(t,o))||r.enumerable});return e};var bo=(e,t,n)=>(n=e!=null?Z2(Q2(e)):{},yl(t||!e||!e.__esModule?is(n,"default",{value:e,enumerable:!0}):n,e)),vn=e=>yl(is({},"__esModule",{value:!0}),e);var ml=Ie(ss=>{"use strict";Object.defineProperty(ss,"__esModule",{value:!0});ss.arrayContentEquals=ey;ss.arrayContentStartsWith=ty;function ey(e,t){if(e.length!==t.length)return!1;for(let n=0;n<e.length;++n)if(e[n]!==t[n])return!1;return!0}function ty(e,t){if(e.length<t.length)return!1;for(let n=0;n<t.length;++n)if(e[n]!==t[n])return!1;return!0}});var gl=Ie(bi=>{"use strict";Object.defineProperty(bi,"__esModule",{value:!0});bi.assert=ny;bi.assertDefined=ry;bi.assertDefinedAndNotNull=oy;function ny(e,t){if(!e)throw new Error(t||"condition is not truthy")}function ry(e,t){if(e===void 0)throw new Error(t??"value is undefined")}function oy(e,t){if(e==null)throw new Error(t??"value is undefined or null")}});var bl=Ie(Bc=>{"use strict";Object.defineProperty(Bc,"__esModule",{value:!0});Bc.sleep=iy;async function iy(e){return new Promise(t=>setTimeout(t,e))}});var xl=Ie(wi=>{"use strict";Object.defineProperty(wi,"__esModule",{value:!0});wi.isNonNullObject=wl;wi.isUint8Array=sy;wi.isDefined=ay;function wl(e){return typeof e=="object"&&e!==null}function sy(e){return!(!wl(e)||Object.prototype.toString.call(e)!=="[object Uint8Array]"||typeof Buffer<"u"&&typeof Buffer.isBuffer<"u"&&Buffer.isBuffer(e))}function ay(e){return e!==void 0}});var as=Ie(gt=>{"use strict";Object.defineProperty(gt,"__esModule",{value:!0});gt.isUint8Array=gt.isNonNullObject=gt.isDefined=gt.sleep=gt.assertDefinedAndNotNull=gt.assertDefined=gt.assert=gt.arrayContentStartsWith=gt.arrayContentEquals=void 0;var El=ml();Object.defineProperty(gt,"arrayContentEquals",{enumerable:!0,get:function(){return El.arrayContentEquals}});Object.defineProperty(gt,"arrayContentStartsWith",{enumerable:!0,get:function(){return El.arrayContentStartsWith}});var Sc=gl();Object.defineProperty(gt,"assert",{enumerable:!0,get:function(){return Sc.assert}});Object.defineProperty(gt,"assertDefined",{enumerable:!0,get:function(){return Sc.assertDefined}});Object.defineProperty(gt,"assertDefinedAndNotNull",{enumerable:!0,get:function(){return Sc.assertDefinedAndNotNull}});var cy=bl();Object.defineProperty(gt,"sleep",{enumerable:!0,get:function(){return cy.sleep}});var kc=xl();Object.defineProperty(gt,"isDefined",{enumerable:!0,get:function(){return kc.isDefined}});Object.defineProperty(gt,"isNonNullObject",{enumerable:!0,get:function(){return kc.isNonNullObject}});Object.defineProperty(gt,"isUint8Array",{enumerable:!0,get:function(){return kc.isUint8Array}})});function wo(e){return e instanceof Uint8Array||ArrayBuffer.isView(e)&&e.constructor.name==="Uint8Array"&&"BYTES_PER_ELEMENT"in e&&e.BYTES_PER_ELEMENT===1}function qe(e,t=""){if(typeof e!="number")throw new TypeError(xo(t)+"expected number, got "+typeof e);if(!Number.isSafeInteger(e)||e<0)throw new RangeError(xo(t)+"expected integer >= 0, got "+e);return e}function kr(e,t="outputLen"){if(qe(e,t),e>=2**29)throw new RangeError(xo(t)+"expected fewer than 2^29 bytes");return e}function Eo(e,t=""){if(typeof e!="boolean")throw new TypeError(xo(t)+"expected boolean, got type="+typeof e);return e}function Ue(e,t,n=""){if(wo(e)&&(t===void 0||e.length===t))return e;t!==void 0&&qe(t,"length");let r=wo(e),o=t!==void 0?` of length ${t}`:"",i=r?`length=${e.length}`:`type=${typeof e}`,s=xo(n)+"expected Uint8Array"+o+", got "+i;throw r?new RangeError(s):new TypeError(s)}function vc(e){return Uint8Array.from(Ue(e))}function Bo(e){if(typeof e!="function"||typeof e.create!="function")throw new TypeError("expected hash wrapped by utils.createHasher");if(Object.prototype.hasOwnProperty.call(e,"tupleMode")&&e.tupleMode)throw new TypeError("expected a byte-stream hash");if(qe(e.outputLen),qe(e.blockLen),e.outputLen<1||e.blockLen<1)throw new Error("hash blockLen / outputLen must be >= 1")}function Ut(e,t=!0){if(t!==!0&&t!==!1)throw new TypeError('"checkFinished" expected boolean, got type='+typeof t);if(e.destroyed)throw new Error("hash was destroyed");if(t&&e.finished)throw new Error("digest() was already called")}function ir(e,t){Ue(e,void 0,"output");let n=t.outputLen;if(!(e.length>=n))throw new RangeError('"output" expected length >= '+n)}function xi(e){return new Uint8Array(e.buffer,e.byteOffset,e.byteLength)}function So(e){return new Uint32Array(e.buffer,e.byteOffset,Math.floor(e.byteLength/4))}function ko(e){return new Int32Array(e.buffer,e.byteOffset,Math.floor(e.byteLength/4))}function rt(...e){for(let t=0;t<e.length;t++)e[t].fill(0)}function Oc(e){return new DataView(e.buffer,e.byteOffset,e.byteLength)}function kl(e){return e<<24&4278190080|e<<8&16711680|e>>>8&65280|e>>>24&255}function uy(e){for(let t=0;t<e.length;t++)e[t]=kl(e[t]);return e}function Ao(e){if(Ue(e),Al)return e.toHex();let t=[],n="";for(let r of e)t.push(dy[r]),t.length===4096&&(n+=t.join(""),t.length=0);return n+t.join("")}function Sl(e){return e>=48&&e<=57?e-48:e>=65&&e<=70?e-55:e>=97&&e<=102?e-87:void 0}function Ei(e){if(typeof e!="string")throw new TypeError("hex string expected, got "+typeof e);if(Al)try{return Uint8Array.fromHex(e)}catch(o){throw o instanceof SyntaxError?new RangeError(o.message):o}let t=e.length,n=t/2;if(t%2)throw new RangeError("hex string expected, got unpadded hex of length "+t);let r=new Uint8Array(n);for(let o=0,i=0;o<n;o++,i+=2){let s=Sl(e.charCodeAt(i)),a=Sl(e.charCodeAt(i+1));if(s===void 0||a===void 0){let c=e[i]+e[i+1];throw new RangeError('hex string expected, got non-hex character "'+c+'" at index '+i)}r[o]=s*16+a}return r}function vl(e){let t=globalThis;if(typeof t.scheduler?.yield=="function"){let n=t.scheduler.yield();return e&&n.catch(e),n}return new Promise(n=>t.setTimeout(n,0))}function cs(e){if(typeof e!="string")throw new TypeError("string expected");let t=new TextEncoder().encode(e);try{return new Uint8Array(t)}finally{rt(t)}}function fs(e,t=""){return typeof e=="string"?cs(e):Ue(e,void 0,t)}function $r(...e){let t=0;for(let r=0;r<e.length;r++){let o=e[r];Ue(o),t+=o.length}let n=new Uint8Array(t);for(let r=0,o=0;r<e.length;r++){let i=e[r];n.set(i,o),o+=i.length}return n}function vo(e,t,n="opts",r=[]){Bl(e,"defaults"),t!==void 0&&Bl(t,n);let o=Object.assign(Object.create(null),e,t);if(t===void 0)return o;let i=Object.getPrototypeOf(t);if((i===Object.prototype||i===null)&&Object.getOwnPropertyNames(t).length===Object.keys(t).length)return o;for(let s of r.concat(Object.keys(e)))if(Ac(t,s))Object.prototype.propertyIsEnumerable.call(t,s)||(o[s]=t[s]);else if(s in t){for(let a=i;a!==null;a=Object.getPrototypeOf(a))if(Ac(a,s)){if(a===Object.prototype)break;throw new TypeError(`"${s}" option must be an own property`)}}return o}function Ic(e,t){try{return kr(e.outputLen),e.update(t).digest()}catch(n){throw e.destroy(),n}}function us(e){let t;try{return t=new Uint8Array(kr(e.outputLen)),e.digestInto(t),t}catch(n){throw t&&rt(t),e.destroy(),n}}function vr(e,t,n,r=!1){let o=Uint8Array.prototype,i=Object.getPrototypeOf,s=ArrayBuffer.isView,a=Object.prototype.hasOwnProperty,c=Object.getOwnPropertyDescriptor(i(o),Symbol.toStringTag).get;return Object.freeze(Object.assign((u,l)=>r&&l!==void 0||!s(u)||i(u)!==o||c.call(u)!=="Uint8Array"||a.call(u,"length")||a.call(u,"buffer")||a.call(u,"byteOffset")||a.call(u,"byteLength")||u.length>t?e(u,l):n(u,u.length),e))}function Ol(e,t,n){let r=t(void 0);return e.outputLen=r.outputLen,e.blockLen=r.blockLen,e.canXOF=r.canXOF,e.create=o=>t(o),n&&Object.assign(e,n),Object.freeze(e)}function Kt(e,t){return Ol((r,o)=>{let i=e(o);try{return i.update(r).digest()}catch(s){throw i.destroy(),s}},e,t)}function Il(e,t){return Ol((r,o)=>Ic(e(o),r),e,t)}function Zr(e=32){qe(e,"bytesLength");let t=typeof globalThis=="object"?globalThis.crypto:null;if(typeof t?.getRandomValues!="function")throw new Error("crypto.getRandomValues must be defined");if(e>65536)throw new RangeError(`"bytesLength" expected <= 65536, got ${e}`);return t.getRandomValues(new Uint8Array(e))}var xo,Ac,fy,Bl,Ar,Fn,yn,Al,dy,Pt,zt=Ce(()=>{xo=e=>e?`"${e}" `:"",Ac=(e,t)=>Object.prototype.hasOwnProperty.call(e,t);fy=(e,t)=>{if(e===null||typeof e!="object"||Array.isArray(e)||Object.prototype.toString.call(e)!=="[object Object]")throw new TypeError(xo(t==="object"?"":t)+"expected object, got type="+typeof e)},Bl=(e,t)=>{if(fy(e,t),ArrayBuffer.isView(e))throw new TypeError(`"${t}" expected object, got ArrayBuffer view`);if(Ac(e,"__proto__"))throw new TypeError(`"${t}.__proto__" is not allowed`)};Ar=new Uint8Array(new Uint32Array([287454020]).buffer)[0]===68;Fn=Ar?e=>e:e=>kl(e)>>>0;yn=Ar?e=>e:uy,Al=typeof Uint8Array.from([]).toHex=="function"&&typeof Uint8Array.fromHex=="function",dy=Array.from({length:256},(e,t)=>t.toString(16).padStart(2,"0"));Pt=e=>({oid:Uint8Array.from([6,9,96,134,72,1,101,3,4,2,e])})});var _l,Tl=Ce(()=>{_l=(()=>{let e="0123456789abcdefea489fd61c02b753b8c052fdae3671947931dcbe265a40f8905724afe1bc683d2c6a0b834d75fe19c51fed4a0763928bdb7ec13950f4862a6fe9b308c2d714a5a2847615fb9e3cd0",t=new Uint8Array(256);for(let n=0;n<256;n++)t[n]=parseInt(e[n%160],16);return t})()});function Nl(e,t,n,r){let o=ly(n),i=hy(n);e.setUint32(t,r?i:o,r),e.setUint32(t+4,r?o:i,r)}var ly,hy,Rl=Ce(()=>{ly=e=>e/2**32|0,hy=e=>e>>>0});function _c(e,t,n){let r=0;for(let o=2,i=0;i<e.length;o++){let s=2;for(;o%s;)s++;if(s===o){let a=t(o)%1*4294967296|0;e[i++]=a,r=(r<<5)-r+a|0}}if(r!==n)throw new Error("invalid SHA2 constants");return e}var sr,Tc,Nc,Rc,Uc,Mc=Ce(()=>{Rl();zt();sr=class{blockLen;outputLen;canXOF=!1;padOffset;isLE;buffer;view;finished=!1;length=0;pos=0;destroyed=!1;constructor(t,n,r,o){qe(t,"blockLen"),qe(n,"outputLen"),qe(r,"padOffset"),Eo(o,"isLE"),this.blockLen=t,this.outputLen=n,this.padOffset=r,this.isLE=o,this.buffer=new Uint8Array(t),this.view=Oc(this.buffer)}update(t){Ut(this),Ue(t);let{view:n,buffer:r,blockLen:o}=this,i=t.length,s=!1;for(let a=0;a<i;){let c=Math.min(o-this.pos,i-a);if(c===o){if(i-a<2*o&&t.byteLength-a>=o){r.set(i===o?t:t.subarray(a,a+o)),this.process(n,0),r.fill(0),a+=o,s=!0;continue}let d=Oc(t);for(;o<=i-a;a+=o)this.process(d,a);s=!0;continue}r.set(a===0&&c===i?t:t.subarray(a,a+c),this.pos),this.pos+=c,a+=c,this.pos===o&&(this.process(n,0),this.pos=0,s=!0)}return this.length+=t.length,s&&this.roundClean(),this}digestInto(t){Ut(this),ir(t,this),this.finished=!0;let{buffer:n,view:r,blockLen:o,isLE:i}=this,{pos:s}=this;n[s++]=128,n.fill(0,s),this.padOffset>o-s&&(this.process(r,0),n.fill(0)),Nl(r,o-8,this.length*8,i),this.process(r,0),this.roundClean();let a=this.outputLen,c=a/4,d=this.get();if(a%4||c>d.length)throw new Error("invalid outputLen");for(let u=0,l=0;u<c;u++,l+=4){let f=d[u];i?(t[l]=f,t[l+1]=f>>>8,t[l+2]=f>>>16,t[l+3]=f>>>24):(t[l]=f>>>24,t[l+1]=f>>>16,t[l+2]=f>>>8,t[l+3]=f)}}digest(){let{buffer:t,outputLen:n}=this;this.digestInto(t);let r=t.slice(0,n);return this.destroy(),r}_cloneIntoMeta(t){let{buffer:n,length:r,finished:o,destroyed:i,pos:s}=this;return t.destroyed=i,t.finished=o,t.length=r,t.pos=s,s&&t.buffer.set(n),t}clone(){return this._cloneInto()}};Tc=_c(new Uint32Array(8),Math.sqrt,-1516613119),Nc=Uint32Array.from([3238371032,914150663,812702999,4144912697,4290775857,1750603025,1694076839,3204075428]),Rc=Uint32Array.from([3418070365,3238371032,1654270250,914150663,2438529370,812702999,355462360,4144912697,1731405415,4290775857,2394180231,1750603025,3675008525,1694076839,1203062813,3204075428]),Uc=Uint32Array.from([1779033703,4089235720,3144134277,2227873595,1013904242,4271175723,2773480762,1595750129,1359893119,2917565137,2600822924,725511199,528734635,4215389547,1541459225,327033209])});function my(e,t={},n,r,o){if(qe(n),e<=0||e>n)throw new Error('"dkLen" must be 1..'+n+", got "+e);let{key:i,salt:s,personalization:a}=t;if(i!==void 0&&(Ue(i,void 0,"key"),i.length<1||i.length>n))throw new Error('"key" expected to be undefined or of length=1..'+n);s!==void 0&&Ue(s,r,"salt"),a!==void 0&&Ue(a,o,"personalization")}var py,At,yy,ds,Pc,Cc,Oo,Ul=Ce(()=>{Tl();zt();py=["dkLen","key","salt","personalization"],At=Int32Array.from([4089235720,1779033703,2227873595,3144134277,4271175723,1013904242,1595750129,2773480762,2917565137,1359893119,725511199,2600822924,4215389547,528734635,327033209,1541459225]),yy=(()=>{let e=new Uint8Array(192);for(let t=0;t<192;t++)e[t]=_l[t]<<1;return e})(),ds=yn;Pc=class{S;buffer;buffer32;words;finished=!1;destroyed=!1;length=0;pos=0;blockLen;outputLen;canXOF=!1;constructor(t,n,r){qe(t),qe(n),this.blockLen=t,this.outputLen=n,this.buffer=new Uint8Array(t),this.words=r||Uint32Array,this.buffer32=new this.words(this.buffer.buffer,0,t>>>2)}update(t){Ut(this),Ue(t);let{blockLen:n,buffer:r,buffer32:o}=this,i=t.length,s=t.byteOffset,a=t.buffer;for(let c=0;c<i;){this.pos===n&&(ds(o),this.compress(o,0,!1),ds(o),this.pos=0);let d=Math.min(n-this.pos,i-c),u=s+c;if(Ar&&d===n&&!(u%4)&&c+d<i){let l=new this.words(a,u,Math.floor((i-c)/4));for(let f=0;c+n<i;f+=o.length,c+=n)this.length+=n,this.compress(l,f,!1);continue}r.set(c===0&&d===i?t:t.subarray(c,c+d),this.pos),this.pos+=d,this.length+=d,c+=d}return this}digestInto(t){if(Ut(this),ir(t,this),t.byteOffset&3)throw new RangeError('"output" expected 4-byte aligned byteOffset, got '+t.byteOffset);let{pos:n,buffer32:r}=this;this.finished=!0,this.buffer.fill(0,n),ds(r),this.compress(r,0,!0),ds(r);let o=this.get(),i=t===this.buffer?r:So(t),s=Math.floor(this.outputLen/4);for(let u=0;u<s;u++)i[u]=Fn(o[u]);let a=this.outputLen%4;if(!a)return;let c=s*4,d=o[s];for(let u=0;u<a;u++)t[c+u]=d>>>8*u}digest(){let{buffer:t,outputLen:n}=this;this.digestInto(t);let r=t.slice(0,n);return this.destroy(),r}_cloneInto(t){let{buffer:n,length:r,finished:o,destroyed:i,outputLen:s,pos:a}=this;return t||=new this.constructor({dkLen:s}),this.S&&t.S.set(this.S),t.buffer.set(n),t.destroyed=i,t.finished=o,t.length=r,t.pos=a,t.outputLen=s,t}clone(){return this._cloneInto()}},Cc=class extends Pc{S=At.slice();constructor(t={}){t=vo({},t,"opts",py);let n=t.dkLen===void 0?64:t.dkLen;super(128,n,Int32Array),my(n,t,64,16,16);let{key:r,personalization:o,salt:i}=t,s=0;r!==void 0&&(Ue(r,void 0,"key"),s=r.length);let a=this.S;if(a[0]^=this.outputLen|s<<8|65536|1<<24,i!==void 0){let c=So(vc(i));for(let d=0;d<4;d++)a[8+d]^=Fn(c[d])}if(o!==void 0){let c=So(vc(o));for(let d=0;d<4;d++)a[12+d]^=Fn(c[d])}if(r!==void 0){let c=new Uint8Array(this.blockLen);c.set(r),this.update(c),rt(c)}}get(){return this.S}compress(t,n,r){let o=this.length,i=this.S,s=i[0],a=i[1],c=i[2],d=i[3],u=i[4],l=i[5],f=i[6],h=i[7],y=i[8],g=i[9],b=i[10],x=i[11],B=i[12],A=i[13],I=i[14],M=i[15],C=At[0],F=At[1],N=At[2],_=At[3],T=At[4],k=At[5],v=At[6],X=At[7],Z=At[8]^(o|0),R=At[9]^(o/4294967296|0),E=At[10],V=At[11],K=r?~At[12]:At[12],D=r?~At[13]:At[13],O=At[14],U=At[15],m=0,p=0,w=0,P=yy;for(let L=0;L<192;L+=16)w=P[L],p=s+y|0,m=+(p>>>0<s>>>0),s=p+t[n+w]|0,m=m+ +(s>>>0<p>>>0)|0,a=((a+g|0)+t[n+w+1]|0)+m|0,m=R^a,p=Z^s,R=p,Z=m,p=C+Z|0,F=(F+R|0)+ +(p>>>0<C>>>0)|0,C=p,m=g^F,p=y^C,g=m>>>24|p<<8,y=m<<8|p>>>24,w=P[L+1],p=s+y|0,m=+(p>>>0<s>>>0),s=p+t[n+w]|0,m=m+ +(s>>>0<p>>>0)|0,a=((a+g|0)+t[n+w+1]|0)+m|0,m=R^a,p=Z^s,R=m>>>16|p<<16,Z=m<<16|p>>>16,p=C+Z|0,F=(F+R|0)+ +(p>>>0<C>>>0)|0,C=p,m=g^F,p=y^C,g=m<<1|p>>>31,y=m>>>31|p<<1,w=P[L+2],p=c+b|0,m=+(p>>>0<c>>>0),c=p+t[n+w]|0,m=m+ +(c>>>0<p>>>0)|0,d=((d+x|0)+t[n+w+1]|0)+m|0,m=V^d,p=E^c,V=p,E=m,p=N+E|0,_=(_+V|0)+ +(p>>>0<N>>>0)|0,N=p,m=x^_,p=b^N,x=m>>>24|p<<8,b=m<<8|p>>>24,w=P[L+3],p=c+b|0,m=+(p>>>0<c>>>0),c=p+t[n+w]|0,m=m+ +(c>>>0<p>>>0)|0,d=((d+x|0)+t[n+w+1]|0)+m|0,m=V^d,p=E^c,V=m>>>16|p<<16,E=m<<16|p>>>16,p=N+E|0,_=(_+V|0)+ +(p>>>0<N>>>0)|0,N=p,m=x^_,p=b^N,x=m<<1|p>>>31,b=m>>>31|p<<1,w=P[L+4],p=u+B|0,m=+(p>>>0<u>>>0),u=p+t[n+w]|0,m=m+ +(u>>>0<p>>>0)|0,l=((l+A|0)+t[n+w+1]|0)+m|0,m=D^l,p=K^u,D=p,K=m,p=T+K|0,k=(k+D|0)+ +(p>>>0<T>>>0)|0,T=p,m=A^k,p=B^T,A=m>>>24|p<<8,B=m<<8|p>>>24,w=P[L+5],p=u+B|0,m=+(p>>>0<u>>>0),u=p+t[n+w]|0,m=m+ +(u>>>0<p>>>0)|0,l=((l+A|0)+t[n+w+1]|0)+m|0,m=D^l,p=K^u,D=m>>>16|p<<16,K=m<<16|p>>>16,p=T+K|0,k=(k+D|0)+ +(p>>>0<T>>>0)|0,T=p,m=A^k,p=B^T,A=m<<1|p>>>31,B=m>>>31|p<<1,w=P[L+6],p=f+I|0,m=+(p>>>0<f>>>0),f=p+t[n+w]|0,m=m+ +(f>>>0<p>>>0)|0,h=((h+M|0)+t[n+w+1]|0)+m|0,m=U^h,p=O^f,U=p,O=m,p=v+O|0,X=(X+U|0)+ +(p>>>0<v>>>0)|0,v=p,m=M^X,p=I^v,M=m>>>24|p<<8,I=m<<8|p>>>24,w=P[L+7],p=f+I|0,m=+(p>>>0<f>>>0),f=p+t[n+w]|0,m=m+ +(f>>>0<p>>>0)|0,h=((h+M|0)+t[n+w+1]|0)+m|0,m=U^h,p=O^f,U=m>>>16|p<<16,O=m<<16|p>>>16,p=v+O|0,X=(X+U|0)+ +(p>>>0<v>>>0)|0,v=p,m=M^X,p=I^v,M=m<<1|p>>>31,I=m>>>31|p<<1,w=P[L+8],p=s+b|0,m=+(p>>>0<s>>>0),s=p+t[n+w]|0,m=m+ +(s>>>0<p>>>0)|0,a=((a+x|0)+t[n+w+1]|0)+m|0,m=U^a,p=O^s,U=p,O=m,p=T+O|0,k=(k+U|0)+ +(p>>>0<T>>>0)|0,T=p,m=x^k,p=b^T,x=m>>>24|p<<8,b=m<<8|p>>>24,w=P[L+9],p=s+b|0,m=+(p>>>0<s>>>0),s=p+t[n+w]|0,m=m+ +(s>>>0<p>>>0)|0,a=((a+x|0)+t[n+w+1]|0)+m|0,m=U^a,p=O^s,U=m>>>16|p<<16,O=m<<16|p>>>16,p=T+O|0,k=(k+U|0)+ +(p>>>0<T>>>0)|0,T=p,m=x^k,p=b^T,x=m<<1|p>>>31,b=m>>>31|p<<1,w=P[L+10],p=c+B|0,m=+(p>>>0<c>>>0),c=p+t[n+w]|0,m=m+ +(c>>>0<p>>>0)|0,d=((d+A|0)+t[n+w+1]|0)+m|0,m=R^d,p=Z^c,R=p,Z=m,p=v+Z|0,X=(X+R|0)+ +(p>>>0<v>>>0)|0,v=p,m=A^X,p=B^v,A=m>>>24|p<<8,B=m<<8|p>>>24,w=P[L+11],p=c+B|0,m=+(p>>>0<c>>>0),c=p+t[n+w]|0,m=m+ +(c>>>0<p>>>0)|0,d=((d+A|0)+t[n+w+1]|0)+m|0,m=R^d,p=Z^c,R=m>>>16|p<<16,Z=m<<16|p>>>16,p=v+Z|0,X=(X+R|0)+ +(p>>>0<v>>>0)|0,v=p,m=A^X,p=B^v,A=m<<1|p>>>31,B=m>>>31|p<<1,w=P[L+12],p=u+I|0,m=+(p>>>0<u>>>0),u=p+t[n+w]|0,m=m+ +(u>>>0<p>>>0)|0,l=((l+M|0)+t[n+w+1]|0)+m|0,m=V^l,p=E^u,V=p,E=m,p=C+E|0,F=(F+V|0)+ +(p>>>0<C>>>0)|0,C=p,m=M^F,p=I^C,M=m>>>24|p<<8,I=m<<8|p>>>24,w=P[L+13],p=u+I|0,m=+(p>>>0<u>>>0),u=p+t[n+w]|0,m=m+ +(u>>>0<p>>>0)|0,l=((l+M|0)+t[n+w+1]|0)+m|0,m=V^l,p=E^u,V=m>>>16|p<<16,E=m<<16|p>>>16,p=C+E|0,F=(F+V|0)+ +(p>>>0<C>>>0)|0,C=p,m=M^F,p=I^C,M=m<<1|p>>>31,I=m>>>31|p<<1,w=P[L+14],p=f+y|0,m=+(p>>>0<f>>>0),f=p+t[n+w]|0,m=m+ +(f>>>0<p>>>0)|0,h=((h+g|0)+t[n+w+1]|0)+m|0,m=D^h,p=K^f,D=p,K=m,p=N+K|0,_=(_+D|0)+ +(p>>>0<N>>>0)|0,N=p,m=g^_,p=y^N,g=m>>>24|p<<8,y=m<<8|p>>>24,w=P[L+15],p=f+y|0,m=+(p>>>0<f>>>0),f=p+t[n+w]|0,m=m+ +(f>>>0<p>>>0)|0,h=((h+g|0)+t[n+w+1]|0)+m|0,m=D^h,p=K^f,D=m>>>16|p<<16,K=m<<16|p>>>16,p=N+K|0,_=(_+D|0)+ +(p>>>0<N>>>0)|0,N=p,m=g^_,p=y^N,g=m<<1|p>>>31,y=m>>>31|p<<1;i[0]^=s^C,i[1]^=a^F,i[2]^=c^N,i[3]^=d^_,i[4]^=u^T,i[5]^=l^k,i[6]^=f^v,i[7]^=h^X,i[8]^=y^Z,i[9]^=g^R,i[10]^=b^E,i[11]^=x^V,i[12]^=B^K,i[13]^=A^D,i[14]^=I^O,i[15]^=M^U}destroy(){this.destroyed=!0,rt(this.buffer32,this.S)}},Oo=Kt(e=>new Cc(e))});var Fl={};Dn(Fl,{argon2d:()=>Sy,argon2dAsync:()=>vy,argon2i:()=>ky,argon2iAsync:()=>Oy,argon2id:()=>Ay,argon2idAsync:()=>Iy});function Lt(e,t){e&=511,t&=1023;let n=0,r=0,o=0,i=re[e],s=re[e+1],a=re[e+2],c=re[e+3],d=re[e+4],u=re[e+5],l=re[e+6],f=re[e+7],h=re[e+8],y=re[e+9],g=re[e+10],b=re[e+11],x=re[e+12],B=re[e+13],A=re[e+14],I=re[e+15],M=re[e+16],C=re[e+17],F=re[e+18],N=re[e+19],_=re[e+20],T=re[e+21],k=re[e+22],v=re[e+23],X=re[e+24],Z=re[e+25],R=re[e+26],E=re[e+27],V=re[e+28],K=re[e+29],D=re[e+30],O=re[e+31];for(let U=0;n=(i+h|0)+(Math.imul(i,h)<<1)|0,s=(s+y|0)+Ct(i,h,n)|0,i=n,o=Z^s,Z=X^i,X=o,n=(a+g|0)+(Math.imul(a,g)<<1)|0,c=(c+b|0)+Ct(a,g,n)|0,a=n,o=E^c,E=R^a,R=o,n=(d+x|0)+(Math.imul(d,x)<<1)|0,u=(u+B|0)+Ct(d,x,n)|0,d=n,o=K^u,K=V^d,V=o,n=(l+A|0)+(Math.imul(l,A)<<1)|0,f=(f+I|0)+Ct(l,A,n)|0,l=n,o=O^f,O=D^l,D=o,n=(M+X|0)+(Math.imul(M,X)<<1)|0,C=(C+Z|0)+Ct(M,X,n)|0,M=n,o=y^C,r=h^M,y=o>>>24|r<<8,h=o<<8|r>>>24,n=(F+R|0)+(Math.imul(F,R)<<1)|0,N=(N+E|0)+Ct(F,R,n)|0,F=n,o=b^N,r=g^F,b=o>>>24|r<<8,g=o<<8|r>>>24,n=(_+V|0)+(Math.imul(_,V)<<1)|0,T=(T+K|0)+Ct(_,V,n)|0,_=n,o=B^T,r=x^_,B=o>>>24|r<<8,x=o<<8|r>>>24,n=(k+D|0)+(Math.imul(k,D)<<1)|0,v=(v+O|0)+Ct(k,D,n)|0,k=n,o=I^v,r=A^k,I=o>>>24|r<<8,A=o<<8|r>>>24,n=(i+h|0)+(Math.imul(i,h)<<1)|0,s=(s+y|0)+Ct(i,h,n)|0,i=n,o=Z^s,r=X^i,Z=o>>>16|r<<16,X=o<<16|r>>>16,n=(a+g|0)+(Math.imul(a,g)<<1)|0,c=(c+b|0)+Ct(a,g,n)|0,a=n,o=E^c,r=R^a,E=o>>>16|r<<16,R=o<<16|r>>>16,n=(d+x|0)+(Math.imul(d,x)<<1)|0,u=(u+B|0)+Ct(d,x,n)|0,d=n,o=K^u,r=V^d,K=o>>>16|r<<16,V=o<<16|r>>>16,n=(l+A|0)+(Math.imul(l,A)<<1)|0,f=(f+I|0)+Ct(l,A,n)|0,l=n,o=O^f,r=D^l,O=o>>>16|r<<16,D=o<<16|r>>>16,n=(M+X|0)+(Math.imul(M,X)<<1)|0,C=(C+Z|0)+Ct(M,X,n)|0,M=n,o=y^C,r=h^M,y=o<<1|r>>>31,h=o>>>31|r<<1,n=(F+R|0)+(Math.imul(F,R)<<1)|0,N=(N+E|0)+Ct(F,R,n)|0,F=n,o=b^N,r=g^F,b=o<<1|r>>>31,g=o>>>31|r<<1,n=(_+V|0)+(Math.imul(_,V)<<1)|0,T=(T+K|0)+Ct(_,V,n)|0,_=n,o=B^T,r=x^_,B=o<<1|r>>>31,x=o>>>31|r<<1,n=(k+D|0)+(Math.imul(k,D)<<1)|0,v=(v+O|0)+Ct(k,D,n)|0,k=n,o=I^v,r=A^k,I=o<<1|r>>>31,A=o>>>31|r<<1,!U;U++)r=h,h=g,g=x,x=A,A=r,o=y,y=b,b=B,B=I,I=o,r=M,M=_,_=r,r=F,F=k,k=r,o=C,C=T,T=o,o=N,N=v,v=o,r=D,D=V,V=R,R=X,X=r,o=O,O=K,K=E,E=Z,Z=o;re[t]=i,re[t+1]=s,re[t+2]=a,re[t+3]=c,re[t+32]=d,re[t+33]=u,re[t+34]=l,re[t+35]=f,re[t+64]=A,re[t+65]=I,re[t+66]=h,re[t+67]=y,re[t+96]=g,re[t+97]=b,re[t+98]=x,re[t+99]=B,re[t+128]=_,re[t+129]=T,re[t+130]=k,re[t+131]=v,re[t+160]=M,re[t+161]=C,re[t+162]=F,re[t+163]=N,re[t+192]=R,re[t+193]=E,re[t+194]=V,re[t+195]=K,re[t+224]=D,re[t+225]=O,re[t+226]=X,re[t+227]=Z}function qn(e,t,n,r,o){t&=1073741823,n&=1073741823,r&=1073741823;for(let i=0;i<256;i+=4)re[i]=e[t+i]^e[n+i],re[i+1]=e[t+i+1]^e[n+i+1],re[i+2]=e[t+i+2]^e[n+i+2],re[i+3]=e[t+i+3]^e[n+i+3];if(Lt(0,256),Lt(32,260),Lt(64,264),Lt(96,268),Lt(128,272),Lt(160,276),Lt(192,280),Lt(224,284),Lt(256,512),Lt(288,516),Lt(320,520),Lt(352,524),Lt(384,528),Lt(416,532),Lt(448,536),Lt(480,540),o)for(let i=0;i<256;i+=4)e[r+i]^=re[i]^re[512+i],e[r+i+1]^=re[i+1]^re[513+i],e[r+i+2]^=re[i+2]^re[514+i],e[r+i+3]^=re[i+3]^re[515+i];else for(let i=0;i<256;i+=4)e[r+i]=re[i]^re[512+i],e[r+i+1]=re[i+1]^re[513+i],e[r+i+2]=re[i+2]^re[514+i],e[r+i+3]=re[i+3]^re[515+i]}function Pl(e,t){let n=xi(e),r=new Uint32Array(1),o=xi(r);r[0]=Fn(t);let i=Oo.create({dkLen:Math.min(t,64)}),s;try{s=i.update(o).update(n).digest()}catch(c){throw i.destroy(),c}if(t<=64)return s;let a;try{a=new Uint8Array(t),a.set(s.subarray(0,32));let c=32,d=Oo.create(),u=Oo.create();try{for(;t-c>64;c+=32)d._cloneInto(u).update(s).digestInto(s),a.set(s.subarray(0,32),c)}finally{u.destroy(),d.destroy()}let l=Oo.create({dkLen:t-c});try{l.update(s).digestInto(a.subarray(c))}finally{l.destroy()}return a}catch(c){throw a&&rt(a),c}finally{rt(s,r)}}function Cl(e,t,n,r,o,i,s=!1){let a;e===0?t===0?a=o-1:s?a=t*r+o-1:a=t*r+(o==0?-1:0):s?a=n-r+o-1:a=n-r+(o==0?-1:0);let c=e!==0&&t!==Io-1?(t+1)*r:0,d=Math.imul(i,i),u=(i*i-(d>>>0))*23283064365386963e-26+.5>>>0,l=Math.imul(a,u),f=(a*u-(l>>>0))*23283064365386963e-26+.5|0,h=c+(a-1-f);return h>=n?h-n:h}function Hn(e){return Number.isSafeInteger(e)&&e>=0&&e<gy}function Ey(e={}){e=vo({},e,"opts",xy);let t=Object.assign(Object.create(null),{t:3,m:by,p:1,version:19,dkLen:32,maxmem:wy,asyncTick:10});for(let[d,u]of Object.entries(e))u!==void 0&&(t[d]=u);let{dkLen:n,p:r,m:o,t:i,version:s,onProgress:a,asyncTick:c}=t;if(qe(n,"dkLen"),qe(r,"p"),qe(o,"m"),qe(i,"t"),!Hn(n)||n<4)throw new RangeError('"dkLen" must be 4..');if(kr(n,"dkLen"),!Hn(r)||r<1||r>=Math.pow(2,24))throw new RangeError('"p" must be 1..2^24');if(!Hn(o))throw new RangeError('"m" must be 0..2^32');if(!Hn(i)||i<1)throw new RangeError('"t" (iterations) must be 1..2^32');if(a!==void 0&&typeof a!="function")throw new TypeError('"onProgress" must be a function');if(qe(c,"asyncTick"),!Hn(o)||o<8*r)throw new RangeError('"m" (memory) must be at least 8*p bytes');if(qe(s,"version"),s!==16&&s!==19)throw new RangeError('"version" must be 0x10 or 0x13, got '+s);return t}function By(e,t,n,r){let o=[],i=new Uint32Array(1),s=xi(i),a,c,d=!1,u=(l,f)=>(typeof l=="string"&&o.push(f),f);try{let l=u(e,fs(e,"password")),f=u(t,fs(t,"salt"));if(!Hn(l.length))throw new RangeError('"password" must be less of length 1..4Gb');if(!Hn(f.length)||f.length<8)throw new RangeError('"salt" must be of length 8..4Gb');if(!Object.values(On).includes(n))throw new Error('"type" was invalid');let{p:h,dkLen:y,m:g,t:b,version:x,key:B,personalization:A,maxmem:I,onProgress:M,asyncTick:C}=Ey(r),F=B;B=u(F,Ml(F,"key"));let N=A;if(A=u(N,Ml(N,"personalization")),!Hn(B.length))throw new RangeError('"key" must be of length 0..4Gb');if(!Hn(A.length))throw new RangeError('"personalization" must be of length 0..4Gb');a=Oo.create();for(let _ of[h,y,g,b,x,n])i[0]=Fn(_),a.update(s);for(let _ of[l,f,B,A])i[0]=Fn(_.length),a.update(s).update(_);return c=new Uint32Array(18),a.digestInto(xi(c)),d=!0,{H0:c,p:h,dkLen:y,m:g,t:b,version:x,maxmem:I,onProgress:M,asyncTick:C}}finally{a&&a.destroy(),rt(i,...o),!d&&c&&rt(c)}}function Ll(e,t,n,r){let{H0:o,p:i,dkLen:s,m:a,t:c,version:d,maxmem:u,onProgress:l,asyncTick:f}=By(e,t,n,r),h;try{let y=i,g=4*i*Math.floor(a/(Io*i)),b=Math.floor(g/i),x=Math.floor(b/Io),B=g*1024;if(qe(u,"maxmem"),!Hn(u))throw new RangeError('"maxmem" expected <2**32, got '+u);if(B>u)throw new RangeError('"maxmem" limit was hit: memUsed(mP*1024)='+B+", maxmem="+u);if(s>u)throw new RangeError('"maxmem" limit was hit: dkLen='+s+", maxmem="+u);h=new Int32Array(B/4);for(let I=0;I<i;I++){let M=256*b*I;o[17]=Fn(I);for(let C=0;C<2;C++){o[16]=Fn(C);let F=Pl(o,1024);try{h.set(yn(So(F)),M+C*256)}finally{rt(F)}}}let A;if(l){let I=c*Io*i*x-2*i,M=Math.max(Math.floor(I/1e4),1),C=0;A=()=>{C++,l&&(!(C%M)||C===I)&&l(C/I)}}return{type:n,mP:g,p:i,t:c,version:d,B:h,laneLen:b,lanes:y,segmentLen:x,dkLen:s,perBlock:A,asyncTick:f}}catch(y){throw h&&rt(h),y}finally{rt(o)}}function Dl(e,t,n,r){let o=new Uint32Array(256);try{for(let i=0;i<t;i++)for(let s=0;s<256;s++)o[s]^=e[256*(n*i+n-1)+s];return Pl(yn(o),r)}finally{rt(o)}}function Lc(e,t,n,r){let o=new Int32Array(1024),i=Ll(t,n,e,r),{mP:s,p:a,t:c,version:d,B:u,laneLen:l,lanes:f,segmentLen:h,perBlock:y}=i;try{o[262]=s,o[264]=c,o[266]=e;for(let g=0;g<c;g++){let b=g>0&&d===19;o[256]=g;for(let x=0;x<Io;x++){o[260]=x;let B=e==On.Argon2i||e==On.Argon2id&&g===0&&x<2;for(let A=0;A<a;A++){o[258]=A,o[268]=0;let I=0;g===0&&x===0&&(I=2,B&&(o[268]++,qn(o,256,2*256,3*256,!1),qn(o,3*256,2*256,0,!1)));let M=A*l,C=M+l-1,F=M+x*h+I,N=F===M?C:F-1;for(let _=I;_<h;_++,F++){y&&(rt(re),y());let T,k;if(B){let R=_&127;R===0&&(o[268]++,qn(o,256,2*256,3*256,!1),qn(o,3*256,2*256,0,!1)),T=o[2*R]>>>0,k=o[2*R+1]>>>0}else{let R=256*N;T=u[R]>>>0,k=u[R+1]>>>0}let v=g===0&&x===0?A:f===1?0:k%f,X=Cl(g,x,l,h,_,T,v===A),Z=l*v+X;qn(u,256*N,256*Z,F*256,b),N=F}}}}return Dl(u,a,l,i.dkLen)}finally{rt(re,o,u)}}async function Dc(e,t,n,r){let o=new Int32Array(1024),i=Ll(t,n,e,r),{mP:s,p:a,t:c,version:d,B:u,laneLen:l,lanes:f,segmentLen:h,perBlock:y,asyncTick:g}=i;try{o[262]=s,o[264]=c,o[266]=e;let b=Date.now();for(let x=0;x<c;x++){let B=x>0&&d===19;o[256]=x;for(let A=0;A<Io;A++){o[260]=A;let I=e==On.Argon2i||e==On.Argon2id&&x===0&&A<2;for(let M=0;M<a;M++){o[258]=M,o[268]=0;let C=0;x===0&&A===0&&(C=2,I&&(o[268]++,qn(o,256,2*256,3*256,!1),qn(o,3*256,2*256,0,!1)));let F=M*l,N=F+l-1,_=F+A*h+C,T=_===F?N:_-1;for(let k=C;k<h;k++,_++){y&&(rt(re),y());let v,X;if(I){let K=k&127;K===0&&(o[268]++,qn(o,256,2*256,3*256,!1),qn(o,3*256,2*256,0,!1)),v=o[2*K]>>>0,X=o[2*K+1]>>>0}else{let K=256*T;v=u[K]>>>0,X=u[K+1]>>>0}let Z=x===0&&A===0?M:f===1?0:X%f,R=Cl(x,A,l,h,k,v,Z===M),E=l*Z+R;qn(u,256*T,256*E,_*256,B),T=_;let V=Date.now()-b;V>=0&&V<g||(rt(re),await vl(),b=Date.now())}}}}return Dl(u,a,l,i.dkLen)}finally{rt(re,o,u)}}var On,Io,Ml,re,Ct,gy,by,wy,xy,Sy,ky,Ay,vy,Oy,Iy,ql=Ce(()=>{Ul();zt();On={Argon2d:0,Argon2i:1,Argon2id:2},Io=4,Ml=(e,t="")=>e===void 0?Uint8Array.of():fs(e,t),re=new Int32Array(768),Ct=(e,t,n)=>((e>>>0)+.5)*4656612873077393e-25*((t>>>0)+.5)-(n^-2147483648)*23283064365386963e-26|0;gy=4294967296,by=1048576,wy=1073741824;xy=["t","m","p","version","key","personalization","dkLen","asyncTick","maxmem","onProgress"];Sy=(e,t,n={})=>Lc(On.Argon2d,e,t,n),ky=(e,t,n={})=>Lc(On.Argon2i,e,t,n),Ay=(e,t,n={})=>Lc(On.Argon2id,e,t,n);vy=(e,t,n={})=>Dc(On.Argon2d,e,t,n),Oy=(e,t,n={})=>Dc(On.Argon2i,e,t,n),Iy=(e,t,n={})=>Dc(On.Argon2id,e,t,n)});var Hl=Ie(Bi=>{"use strict";Object.defineProperty(Bi,"__esModule",{value:!0});Bi.Argon2id=void 0;Bi.isArgon2idOptions=Ny;var _y=as(),Ty=(ql(),vn(Fl));function Ny(e){return!(!(0,_y.isNonNullObject)(e)||typeof e.outputLength!="number"||typeof e.opsLimit!="number"||typeof e.memLimitKib!="number")}var Fc=class{static async execute(t,n,r){let o={t:r.opsLimit,m:r.memLimitKib,p:1,dkLen:r.outputLength};if(n.length!==16)throw new Error(`Got invalid salt length ${n.length}. Must be 16.`);return(0,Ty.argon2id)(t,n,o)}};Bi.Argon2id=Fc});var jl=Ie(ls=>{"use strict";Object.defineProperty(ls,"__esModule",{value:!0});ls.toAscii=Ry;ls.fromAscii=Uy;function Ry(e){return Uint8Array.from((n=>n.split("").map(r=>{let o=r.charCodeAt(0);if(o<32||o>126)throw new Error(`Cannot encode character that is out of printable ASCII range: ${o}`);return o}))(e))}function Uy(e){return(n=>n.map(r=>{if(r<32||r>126)throw new Error(`Cannot decode character that is out of printable ASCII range: ${r}`);return String.fromCharCode(r)}))(Array.from(e)).join("")}});var Vl=Ie(hs=>{"use strict";hs.byteLength=Py;hs.toByteArray=Ly;hs.fromByteArray=qy;var jn=[],mn=[],My=typeof Uint8Array<"u"?Uint8Array:Array,qc="ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";for(Yr=0,Kl=qc.length;Yr<Kl;++Yr)jn[Yr]=qc[Yr],mn[qc.charCodeAt(Yr)]=Yr;var Yr,Kl;mn[45]=62;mn[95]=63;function zl(e){var t=e.length;if(t%4>0)throw new Error("Invalid string. Length must be a multiple of 4");var n=e.indexOf("=");n===-1&&(n=t);var r=n===t?0:4-n%4;return[n,r]}function Py(e){var t=zl(e),n=t[0],r=t[1];return(n+r)*3/4-r}function Cy(e,t,n){return(t+n)*3/4-n}function Ly(e){var t,n=zl(e),r=n[0],o=n[1],i=new My(Cy(e,r,o)),s=0,a=o>0?r-4:r,c;for(c=0;c<a;c+=4)t=mn[e.charCodeAt(c)]<<18|mn[e.charCodeAt(c+1)]<<12|mn[e.charCodeAt(c+2)]<<6|mn[e.charCodeAt(c+3)],i[s++]=t>>16&255,i[s++]=t>>8&255,i[s++]=t&255;return o===2&&(t=mn[e.charCodeAt(c)]<<2|mn[e.charCodeAt(c+1)]>>4,i[s++]=t&255),o===1&&(t=mn[e.charCodeAt(c)]<<10|mn[e.charCodeAt(c+1)]<<4|mn[e.charCodeAt(c+2)]>>2,i[s++]=t>>8&255,i[s++]=t&255),i}function Dy(e){return jn[e>>18&63]+jn[e>>12&63]+jn[e>>6&63]+jn[e&63]}function Fy(e,t,n){for(var r,o=[],i=t;i<n;i+=3)r=(e[i]<<16&16711680)+(e[i+1]<<8&65280)+(e[i+2]&255),o.push(Dy(r));return o.join("")}function qy(e){for(var t,n=e.length,r=n%3,o=[],i=16383,s=0,a=n-r;s<a;s+=i)o.push(Fy(e,s,s+i>a?a:s+i));return r===1?(t=e[n-1],o.push(jn[t>>2]+jn[t<<4&63]+"==")):r===2&&(t=(e[n-2]<<8)+e[n-1],o.push(jn[t>>10]+jn[t>>4&63]+jn[t<<2&63]+"=")),o.join("")}});var Si=Ie(Hc=>{"use strict";Object.defineProperty(Hc,"__esModule",{value:!0});Hc.fixUint8Array=jy;function Hy(e){return e.buffer instanceof ArrayBuffer}function jy(e){if(Hy(e))return e;let t=new ArrayBuffer(e.byteLength),n=new Uint8Array(t);return n.set(e),n}});var Gl=Ie(Kn=>{"use strict";var Ky=Kn&&Kn.__createBinding||(Object.create?(function(e,t,n,r){r===void 0&&(r=n);var o=Object.getOwnPropertyDescriptor(t,n);(!o||("get"in o?!t.__esModule:o.writable||o.configurable))&&(o={enumerable:!0,get:function(){return t[n]}}),Object.defineProperty(e,r,o)}):(function(e,t,n,r){r===void 0&&(r=n),e[r]=t[n]})),zy=Kn&&Kn.__setModuleDefault||(Object.create?(function(e,t){Object.defineProperty(e,"default",{enumerable:!0,value:t})}):function(e,t){e.default=t}),Vy=Kn&&Kn.__importStar||(function(){var e=function(t){return e=Object.getOwnPropertyNames||function(n){var r=[];for(var o in n)Object.prototype.hasOwnProperty.call(n,o)&&(r[r.length]=o);return r},e(t)};return function(t){if(t&&t.__esModule)return t;var n={};if(t!=null)for(var r=e(t),o=0;o<r.length;o++)r[o]!=="default"&&Ky(n,t,r[o]);return zy(n,t),n}})();Object.defineProperty(Kn,"__esModule",{value:!0});Kn.toBase64=Gy;Kn.fromBase64=$y;var Jl=Vy(Vl()),Jy=Si();function Gy(e){return Jl.fromByteArray(e)}function $y(e){if(!e.match(/^[a-zA-Z0-9+/]*={0,2}$/))throw new Error("Invalid base64 string format");return(0,Jy.fixUint8Array)(Jl.toByteArray(e))}});var w0={};Dn(w0,{__TESTS:()=>Am,ascii:()=>Sm,base16:()=>Qy,base32:()=>Wy,base32crockford:()=>om,base32hex:()=>tm,base32hexnopad:()=>nm,base32nopad:()=>em,base36:()=>pm,base58:()=>ps,base58check:()=>bm,base58flickr:()=>ym,base58xmr:()=>gm,base58xrp:()=>mm,base64:()=>sm,base64nopad:()=>am,base64url:()=>cm,base64urlnopad:()=>fm,bech32:()=>Em,bech32m:()=>Bm,createBase58check:()=>p0,hex:()=>Im,utf8:()=>km});function r0(e){return e instanceof Uint8Array||ArrayBuffer.isView(e)&&e.constructor.name==="Uint8Array"&&"BYTES_PER_ELEMENT"in e&&e.BYTES_PER_ELEMENT===1}function Xt(e){if(!r0(e))throw new TypeError("Uint8Array expected")}function Zy(e,t){return Array.isArray(t)?t.length===0?!0:e?t.every(n=>typeof n=="string"):t.every(n=>Number.isSafeInteger(n)):!1}function ys(e){if(typeof e!="function")throw new TypeError("function expected");return!0}function tn(e,t){if(typeof t!="string")throw new TypeError(`${e}: string expected`);return!0}function Ai(e,t="number"){if(typeof e!="number")throw new TypeError(`${t}: expected number, got ${typeof e}`);if(!Number.isSafeInteger(e))throw new RangeError(`${t}: expected safe integer, got ${e}`)}function $l(e,t){if(!Zy(!1,t))throw new TypeError(`${e}: array of numbers expected`)}function Yy(...e){let t=i=>i,n=(i,s)=>a=>i(s(a)),r=e.map(i=>i.encode).reduceRight(n,t),o=e.map(i=>i.decode).reduce(n,t);return{encode:r,decode:o}}function gn(...e){return Yy(...e)}function o0(e){return ys(e),{encode:t=>t,decode:t=>e(t)}}function Zl(e,t=e.length){let n=new Array(t);for(let r=0;r<t;r++)n[r]=e[r];return n}function i0(e){let t=e.length;if(Yl!==void 0&&t>=12)return Yl.decode(e);if(t<=jc)return String.fromCharCode.apply(null,e);let n="";for(let r=0;r<t;r+=jc)n+=String.fromCharCode.apply(null,e.subarray(r,r+jc));return n}function nn(e){if(Ai(e),e<=0||e>8)throw new RangeError("radix2: bits should be in (0..8]");let t=Xy[e]-1;return{encode:n=>{Xt(n);let r=n.length,o=new Uint8Array(Math.ceil(r*8/e)),i=0,s=0,a=0;for(let c=0;c<r;)for(c+2<r?(i=i<<24|n[c]<<16|n[c+1]<<8|n[c+2],s+=24,c+=3):(i=(i<<8|n[c])&65535,s+=8,c++);s-=e,o[a++]=i>>s&t,!(s<e););return s>0&&(o[a]=i<<e-s&t),o},decode:n=>{let r=n.length,o=new Uint8Array(Math.floor(r*e/8)),i=0,s=0,a=0;for(let c=0;c<r;c++)for(i=(i<<e|n[c])&65535,s+=e;s>=8;s-=8)o[a++]=i>>s-8&255;if(i=i<<8-s&255,s>=e)throw new Error("Excess padding");if(i>0)throw new Error(`Non-zero padding: ${i}`);return o}}}function Qt(e,t){let n=e.length;if(n>128)throw new Error("alphabet: max 128 letters");let r=new Uint8Array(n),o=new Int8Array(128).fill(-1);for(let i=0;i<n;i++){let s=e.charCodeAt(i);if(e.codePointAt(i)!==s||s>127)throw new Error("alphabet: single-char ASCII letters only");r[i]=s,o[s]=i}if(t!==void 0)for(let i of Object.keys(t)){let s=i.charCodeAt(0),a=o[t[i].charCodeAt(0)];if(i.length!==1||s>127||a===void 0||a===-1)throw new Error(`alphabet: invalid alias ${i}`);o[s]=a}return{encode:i=>{let s=new Uint8Array(i.length);for(let a=0;a<i.length;a++){let c=i[a],d=r[c];if(d===void 0)throw new Error(`alphabet.encode: invalid digit ${c}`);s[a]=d}return i0(s)},decode:i=>{tn("decode",i);let s=i.length,a=new Uint8Array(s);for(let c=0;c<s;c++){let d=i.charCodeAt(c),u=d<128?o[d]:-1;if(u===-1)throw new Error(`Unknown letter "${i[c]}". Allowed: ${e}`);a[c]=u}return a}}}function ms(e,t="="){return Ai(e),tn("padding",t),{encode(n){for(;n.length*e%8;)n+=t;return n},decode(n){tn("decode",n);let r=n.length;if(r*e%8)throw new Error("padding: invalid length");for(;r>0&&n[r-1]===t;r--)if((r-1)*e%8===0)throw new Error("padding: excess padding");return n.slice(0,r)}}}function Xl(e){return ys(e),function(...t){try{return e.apply(null,t)}catch{}}}function s0(e,t){if(Ai(e),e<=0)throw new RangeError(`checksum length must be positive: ${e}`);ys(t);let n=t;return{encode(r){Xt(r);let o=n(r).slice(0,e),i=new Uint8Array(r.length+e);return i.set(r),i.set(o,r.length),i},decode(r){Xt(r);let o=r.slice(0,-e),i=r.slice(-e),s=n(o).slice(0,e);for(let a=0;a<e;a++)if(s[a]!==i[a])throw new Error("Invalid checksum");return o}}}function e0(e,t){for(let n=0;n<t.length;n++){let r=t.charCodeAt(n);if(r<33||r>126)throw new Error(`${e}: printable ASCII expected`)}}function xm(e){let t=e.length,n=new Uint8Array(t);for(let r=0;r<t;r++){let o=e[r];if(o<0||o>=32)throw new Error(`alphabet.encode: invalid digit ${o}`);n[r]=o}return n}function ki(e){let t=e>>25,n=(e&33554431)<<5;for(let r=0;r<t0.length;r++)(t>>r&1)===1&&(n^=t0[r]);return n}function n0(e,t,n=1){let r=e.length,o=1;for(let s=0;s<r;s++){let a=e.charCodeAt(s);if(a<33||a>126)throw new Error(`Invalid prefix (${e})`);o=ki(o)^a>>5}o=ki(o);for(let s=0;s<r;s++)o=ki(o)^e.charCodeAt(s)&31;for(let s of t)o=ki(o)^s;for(let s=0;s<6;s++)o=ki(o);o^=n;let i=new Uint8Array(6);for(let s=0;s<6;s++)i[s]=o>>>5*(5-s)&31;return Kc.encode(i)}function y0(e){let t=e==="bech32"?1:734539939,n=nn(5),r=l=>{Xt(l);let f=l.length,h=new Array(Math.ceil(f*8/5)),y=0,g=0,b=0;for(let x=0;x<f;x++)for(y=y<<8|l[x],g+=8;g>=5;g-=5)h[b++]=y>>g-5&31;return g>0&&(h[b]=y<<5-g&31),h},o=l=>{$l("radix2.decode",l);let f=l.length,h=new Uint8Array(f);for(let y=0;y<f;y++){let g=l[y];if(g<0||g>=32)throw new Error(`convertRadix2: invalid word=${g}`);h[y]=g}return n.decode(h)},i=Xl(o);function s(l,f,h=90){tn("bech32.encode prefix",l),h!==!1&&Ai(h,"limit"),r0(f)&&(f=Zl(f)),$l("bech32.encode",f);let y=l.length;if(y===0)throw new TypeError(`Invalid prefix length ${y}`);let g=y+7+f.length;if(h!==!1&&g>h)throw new TypeError(`Length ${g} exceeds limit ${h}`);e0("bech32.encode prefix",l);let b=l.toLowerCase(),x=n0(b,f,t);return`${b}1${Kc.encode(xm(f))}${x}`}function a(l,f=90){tn("bech32.decode input",l),f!==!1&&Ai(f,"limit");let h=l.length;if(h<8||f!==!1&&h>f)throw new TypeError(`invalid string length ${h}, expected (8..${f})`);let y=l.toLowerCase();if(l!==y&&!wm.test(l))throw e0("bech32.decode input",l),new Error("mixed-case string not allowed");let g=y.lastIndexOf("1");if(g===0||g===-1)throw new Error('invalid separator "1"');let b=y.slice(0,g),x=y.slice(g+1);if(x.length<6)throw new Error("invalid data length");let B=Kc.decode(x),A=Zl(B,B.length-6),I=n0(b,A,t);if(!x.endsWith(I))throw new Error(`Invalid checksum in ${l}`);return{prefix:b,words:A}}let c=Xl(a);function d(l,f=90){let{prefix:h,words:y}=a(l,f);return{prefix:h,words:y,bytes:o(y)}}function u(l,f){return s(l,r(f))}return{encode:s,decode:a,encodeFromBytes:u,decodeToBytes:d,decodeUnsafe:c,fromWords:o,fromWordsUnsafe:i,toWords:r}}var at,Xy,Yl,jc,Qy,Wy,em,tm,nm,rm,om,a0,im,c0,f0,u0,sm,am,cm,fm,um,dm,Ql,lm,hm,d0,l0,h0,pm,Vc,ps,ym,mm,Wl,gm,p0,bm,Kc,wm,t0,Em,Bm,Sm,m0,g0,_o,zc,km,b0,Am,vm,Om,Im,x0=Ce(()=>{at=e=>Object.freeze(e());Xy=(()=>{let e=[];for(let t=0;t<40;t++)e.push(2**t);return e})();Yl=(()=>{try{let e=new TextDecoder;return e.decode(Uint8Array.of(65,48,43,127))==="A0+\x7F"?e:void 0}catch{return}})(),jc=8192;Qy=at(()=>gn(nn(4),Qt("0123456789ABCDEF"))),Wy=at(()=>gn(nn(5),Qt("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"),ms(5))),em=at(()=>gn(nn(5),Qt("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"))),tm=at(()=>gn(nn(5),Qt("0123456789ABCDEFGHIJKLMNOPQRSTUV"),ms(5))),nm=at(()=>gn(nn(5),Qt("0123456789ABCDEFGHIJKLMNOPQRSTUV"))),rm=/^[\x00-\x7f]*$/,om=at(()=>gn(nn(5),Qt("0123456789ABCDEFGHJKMNPQRSTVWXYZ"),o0(e=>{tn("base32crockford.decode",e);let t=e.toUpperCase();if(e!==t&&!rm.test(e))throw new Error("base32crockford.decode: ASCII expected");return t.replace(/O/g,"0").replace(/[IL]/g,"1")}))),a0=typeof Uint8Array.from([]).toBase64=="function"&&typeof Uint8Array.fromBase64=="function",im=/[\t\n\f\r ]/,c0=(e,t)=>{tn("base64",e);let n=t?"base64url":"base64";if(e.length>0&&im.test(e))throw new Error("invalid base64");return Uint8Array.fromBase64(e,{alphabet:n,lastChunkHandling:"strict"})},f0=at(()=>gn(nn(6),Qt("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"),ms(6))),u0=at(()=>gn(nn(6),Qt("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"),ms(6))),sm=at(()=>a0?{encode(e){return Xt(e),e.toBase64()},decode(e){return c0(e,!1)}}:f0),am=at(()=>gn(nn(6),Qt("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"))),cm=at(()=>a0?{encode(e){return Xt(e),e.toBase64({alphabet:"base64url"})},decode(e){return c0(e,!0)}}:u0),fm=at(()=>gn(nn(6),Qt("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"))),um=656356768,dm=60466176,Ql=65536,lm=2048,hm=4096,d0=(e,t)=>({encode:n=>{Xt(n);let r=n.length;if(r===0)return new Uint8Array(0);if(r>=Ql)throw new Error("invalid length");let o=0;for(;o<r-1&&n[o]===0;)o++;let i=Math.ceil(r/2),s=new Uint16Array(i),a=r&1;a&&(s[0]=n[0]);for(let y=a,g=a;y<r;y+=2,g++)s[g]=n[y]<<8|n[y+1];let c=[],d=0;for(;d<i;){let y=0;for(let g=d;g<i;g++){let b=y*65536+s[g],x=Math.floor(b/t);y=b-x*t,s[g]=x,x===0&&g===d&&d++}c.push(y)}let u=c.length-1,l=u*5;for(let y=c[u];l++,!(y<e);y=Math.floor(y/e));let f=new Uint8Array(o+l),h=f.length-1;for(let y=0;y<u;y++){let g=c[y];for(let b=0;b<5;b++)f[h--]=g%e,g=Math.floor(g/e)}for(let y=c[u];h>=o;y=Math.floor(y/e))f[h--]=y%e;return f},decode:n=>{Xt(n);let r=n.length;if(r===0)return new Uint8Array(0);if(r>=Ql)throw new Error("invalid length");let o=0;for(;o<r-1&&n[o]===0;)o++;let i=new Uint16Array(Math.ceil(r*6/16)+1),s=0,a=0,c=r%5||5;for(;a<r;){let f=0,h=1;for(let g=a+c;a<g;a++){let b=n[a];if(b>=e)throw new Error(`invalid integer: ${b}`);f=f*e+b,h*=e}c=5;let y=f;for(let g=0;g<s;g++){let b=i[g]*h+y;y=Math.floor(b/65536),i[g]=b-y*65536}for(;y>0;y=Math.floor(y/65536))i[s++]=y%65536}let d=s===0?1:s*2-(i[s-1]<256?1:0),u=new Uint8Array(o+d),l=u.length-1;for(let f=0;f<s;f++){let h=i[f];u[l--]=h&255,l>=o&&(u[l--]=h>>8)}return u}}),l0=(e,t)=>{let n=Qt(t);return{encode(r){if(Xt(r),r.length>lm)throw new Error("invalid length");return n.encode(e.encode(r))},decode(r){if(tn("baseN.decode",r),r.length>hm)throw new Error("invalid length");return e.decode(n.decode(r))}}},h0=d0(58,um),pm=at(()=>l0(d0(36,dm),"0123456789abcdefghijklmnopqrstuvwxyz")),Vc=e=>l0(h0,e),ps=at(()=>Vc("123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz")),ym=at(()=>Vc("123456789abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ")),mm=at(()=>Vc("rpshnaf39wBUDNEGHJKLM4PQRST7VWXYZ2bcdeCg65jkm8oFqi1tuvAxyz")),Wl=[0,2,3,5,6,7,9,10,11],gm=at(()=>({encode(e){Xt(e);let t="";for(let n=0;n<e.length;n+=8){let r=e.subarray(n,n+8);t+=ps.encode(r).padStart(Wl[r.length],"1")}return t},decode(e){tn("base58xmr.decode",e);let t=e.length,n=t%11,r=n===0?0:Wl.indexOf(n);if(r===-1)throw new Error(`base58xmr: invalid block length ${n}`);let o=new Uint8Array(Math.floor(t/11)*8+r),i=0;for(let s=0;s<t;s+=11){let a=e.slice(s,s+11),c=a.length===11?8:r,d=ps.decode(a);for(let u=0;u<d.length-c;u++)if(d[u]!==0)throw new Error("base58xmr: wrong padding");for(let u=d.length-c;u<d.length;u++)o[i++]=d[u]}return o}})),p0=e=>{ys(e);let t=e;return gn(s0(4,n=>t(t(n))),ps)},bm=p0,Kc=Qt("qpzry9x8gf2tvdw0s3jn54khce6mua7l"),wm=/^[\x21-\x60\x7b-\x7e]+$/;t0=[996825010,642813549,513874426,1027748829,705979059];Em=at(()=>y0("bech32")),Bm=at(()=>y0("bech32m")),Sm=at(()=>({encode(e){Xt(e);for(let t=0;t<e.length;t++){let n=e[t];if(n>127)throw new RangeError(`non-ASCII byte ${n} at ${t}`)}return i0(e)},decode(e){if(typeof e!="string")throw new TypeError("ascii string expected, got "+typeof e);let t=new Uint8Array(e.length);for(let n=0;n<e.length;n++){let r=e.charCodeAt(n);if(r>127)throw new RangeError(`non-ASCII char "${e[n]}" (${r}) at ${n}`);t[n]=r}return t}})),m0=e=>{try{return encodeURI(e)!==null}catch{return!1}},g0=typeof"".isWellFormed=="function"?e=>e.isWellFormed():m0,_o=e=>new TypeError(`invalid utf8 at byte ${e}`),zc=at(()=>({encode(e){Xt(e);let t="";for(let n=0;n<e.length;){let r=e[n++];if(r<128){t+=String.fromCharCode(r);continue}if(r<194||n>=e.length)throw _o(n-1);let o=e[n++];if((o&192)!==128)throw _o(n-1);let i=(r&31)<<6|o&63;if(r>=224){if(n>=e.length)throw _o(n-1);let s=e[n++];if((s&192)!==128||r===224&&o<160||r===237&&o>=160)throw _o(n-1);if(i=(r&15)<<12|(o&63)<<6|s&63,r>=240){if(n>=e.length)throw _o(n-1);let a=e[n++];if(r>244||(a&192)!==128||r===240&&o<144||r===244&&o>=144)throw _o(n-1);i=(r&7)<<18|(o&63)<<12|(s&63)<<6|a&63}}i<65536?t+=String.fromCharCode(i):(i-=65536,t+=String.fromCharCode((i>>10)+55296,(i&1023)+56320))}return t},decode(e){if(tn("utf8",e),!g0(e))throw new TypeError("utf8 expected well-formed string");let t=new Uint8Array(e.length*3),n=0;for(let r=0;r<e.length;r++){let o=e.charCodeAt(r);if(o<128){t[n++]=o;continue}if(o>=55296&&o<=57343){let i=e.charCodeAt(++r);o=65536+(o-55296<<10)+i-56320}o>=65536?(t[n++]=o>>18|240,t[n++]=o>>12&63|128):o>=2048?t[n++]=o>>12|224:t[n++]=o>>6|192,o>=2048&&(t[n++]=o>>6&63|128),t[n++]=o&63|128}return t.subarray(0,n)}})),km=at(()=>{let e,t,n={encode(r){return Xt(r),(t||(t=new TextDecoder("utf-8",{ignoreBOM:!0,fatal:!0}))).decode(r)},decode(r){if(tn("utf8",r),!g0(r))throw new TypeError("utf8 expected well-formed string");return(e||(e=new TextEncoder)).encode(r)}};return{encode:typeof TextDecoder=="function"?n.encode:zc.encode,decode:typeof TextEncoder=="function"?n.decode:zc.decode}}),b0=at(()=>gn(nn(4),Qt("0123456789abcdef",{A:"a",B:"b",C:"c",D:"d",E:"e",F:"f"}),o0(e=>{if(tn("hex",e),e.length%2!==0)throw new TypeError(`hex.decode: odd-length string (${e.length})`);return e}))),Am=at(()=>({alphabet:Qt,base64Fallback:f0,base64urlFallback:u0,hexFallback:b0,radix2:nn,radix58:h0,checksum:s0,utf8Fallback:zc,_isWellFormedShim:m0})),vm=typeof Uint8Array.from([]).toHex=="function"&&typeof Uint8Array.fromHex=="function",Om={encode(e){return Xt(e),e.toHex()},decode(e){return tn("hex",e),Uint8Array.fromHex(e)}},Im=at(()=>vm?Om:b0)});var S0=Ie(vi=>{"use strict";Object.defineProperty(vi,"__esModule",{value:!0});vi.toBech32=E0;vi.fromBech32=B0;vi.normalizeBech32=Nm;var gs=(x0(),vn(w0)),_m=Si();function E0(e,t,n){return gs.bech32.encode(e,gs.bech32.toWords(t),n)}function Tm(e){return e.indexOf("1")!==-1}function B0(e,t=1/0){if(!Tm(e))throw new Error("No bech32 separator found");let n=gs.bech32.decode(e,t);return{prefix:n.prefix,data:(0,_m.fixUint8Array)(gs.bech32.fromWords(n.words))}}function Nm(e){let{prefix:t,data:n}=B0(e);return E0(t,n)}});var k0=Ie(bs=>{"use strict";Object.defineProperty(bs,"__esModule",{value:!0});bs.toHex=Rm;bs.fromHex=Um;function Rm(e){let t="";for(let n of e)t+=("0"+n.toString(16)).slice(-2);return t}function Um(e){if(e.length%2!==0)throw new Error("hex string length must be a multiple of 2");let t=new Uint8Array(e.length/2);for(let n=0;n<t.length;n++){let r=2*n,o=e.slice(r,r+2);if(!o.match(/[0-9a-f]{2}/i))throw new Error("hex string contains invalid characters");t[n]=parseInt(o,16)}return t}});var A0=Ie(ws=>{"use strict";Object.defineProperty(ws,"__esModule",{value:!0});ws.fromRfc3339=Pm;ws.toRfc3339=Cm;var Mm=/^(\d{4})-(\d{2})-(\d{2})[T ](\d{2}):(\d{2}):(\d{2})(\.\d{1,9})?((?:[+-]\d{2}:\d{2})|Z)$/;function To(e,t=2){return e.toString().padStart(t,"0")}function Pm(e){let t=Mm.exec(e);if(!t)throw new Error("Date string is not in RFC3339 format");let n=+t[1],r=+t[2],o=+t[3],i=+t[4],s=+t[5],a=+t[6],c=t[7]?Math.floor(+t[7]*1e3):0,d,u,l;t[8]==="Z"?(d=1,u=0,l=0):(d=t[8].substring(0,1)==="-"?-1:1,u=+t[8].substring(1,3),l=+t[8].substring(4,6));let f=d*(u*60+l)*60,h=new Date;return h.setUTCFullYear(n,r-1,o),h.setUTCHours(i,s,a,c),new Date(h.getTime()-f*1e3)}function Cm(e){let t=e.getUTCFullYear(),n=To(e.getUTCMonth()+1),r=To(e.getUTCDate()),o=To(e.getUTCHours()),i=To(e.getUTCMinutes()),s=To(e.getUTCSeconds()),a=To(e.getUTCMilliseconds(),3);return`${t}-${n}-${r}T${o}:${i}:${s}.${a}Z`}});var v0=Ie(xs=>{"use strict";Object.defineProperty(xs,"__esModule",{value:!0});xs.toUtf8=Dm;xs.fromUtf8=Fm;var Lm=Si();function Dm(e){return(0,Lm.fixUint8Array)(new TextEncoder().encode(e))}function Fm(e,t=!1){let n=!t;return new TextDecoder("utf-8",{fatal:n}).decode(e)}});var zn=Ie(Ve=>{"use strict";Object.defineProperty(Ve,"__esModule",{value:!0});Ve.toUtf8=Ve.fromUtf8=Ve.fixUint8Array=Ve.toRfc3339=Ve.fromRfc3339=Ve.toHex=Ve.fromHex=Ve.toBech32=Ve.normalizeBech32=Ve.fromBech32=Ve.toBase64=Ve.fromBase64=Ve.toAscii=Ve.fromAscii=void 0;var O0=jl();Object.defineProperty(Ve,"fromAscii",{enumerable:!0,get:function(){return O0.fromAscii}});Object.defineProperty(Ve,"toAscii",{enumerable:!0,get:function(){return O0.toAscii}});var I0=Gl();Object.defineProperty(Ve,"fromBase64",{enumerable:!0,get:function(){return I0.fromBase64}});Object.defineProperty(Ve,"toBase64",{enumerable:!0,get:function(){return I0.toBase64}});var Jc=S0();Object.defineProperty(Ve,"fromBech32",{enumerable:!0,get:function(){return Jc.fromBech32}});Object.defineProperty(Ve,"normalizeBech32",{enumerable:!0,get:function(){return Jc.normalizeBech32}});Object.defineProperty(Ve,"toBech32",{enumerable:!0,get:function(){return Jc.toBech32}});var _0=k0();Object.defineProperty(Ve,"fromHex",{enumerable:!0,get:function(){return _0.fromHex}});Object.defineProperty(Ve,"toHex",{enumerable:!0,get:function(){return _0.toHex}});var T0=A0();Object.defineProperty(Ve,"fromRfc3339",{enumerable:!0,get:function(){return T0.fromRfc3339}});Object.defineProperty(Ve,"toRfc3339",{enumerable:!0,get:function(){return T0.toRfc3339}});var qm=Si();Object.defineProperty(Ve,"fixUint8Array",{enumerable:!0,get:function(){return qm.fixUint8Array}});var N0=v0();Object.defineProperty(Ve,"fromUtf8",{enumerable:!0,get:function(){return N0.fromUtf8}});Object.defineProperty(Ve,"toUtf8",{enumerable:!0,get:function(){return N0.toUtf8}})});function R0(e){return e instanceof Uint8Array||ArrayBuffer.isView(e)&&e.constructor.name==="Uint8Array"&&"BYTES_PER_ELEMENT"in e&&e.BYTES_PER_ELEMENT===1}function bt(e,t=""){if(typeof e!="number")throw new TypeError(No(t)+"expected number, got "+typeof e);if(!Number.isSafeInteger(e)||e<0)throw new RangeError(No(t)+"expected integer >= 0, got "+e);return e}function Ro(e,t="outputLen"){if(bt(e,t),e>=2**29)throw new RangeError(No(t)+"expected fewer than 2^29 bytes");return e}function M0(e,t=""){if(typeof e!="boolean")throw new TypeError(No(t)+"expected boolean, got type="+typeof e);return e}function In(e,t,n=""){if(R0(e)&&(t===void 0||e.length===t))return e;t!==void 0&&bt(t,"length");let r=R0(e),o=t!==void 0?` of length ${t}`:"",i=r?`length=${e.length}`:`type=${typeof e}`,s=No(n)+"expected Uint8Array"+o+", got "+i;throw r?new RangeError(s):new TypeError(s)}function P0(e){return Uint8Array.from(In(e))}function Uo(e){if(typeof e!="function"||typeof e.create!="function")throw new TypeError("expected hash wrapped by utils.createHasher");if(Object.prototype.hasOwnProperty.call(e,"tupleMode")&&e.tupleMode)throw new TypeError("expected a byte-stream hash");if(bt(e.outputLen),bt(e.blockLen),e.outputLen<1||e.blockLen<1)throw new Error("hash blockLen / outputLen must be >= 1")}function Xr(e,t=!0){if(t!==!0&&t!==!1)throw new TypeError('"checkFinished" expected boolean, got type='+typeof t);if(e.destroyed)throw new Error("hash was destroyed");if(t&&e.finished)throw new Error("digest() was already called")}function Es(e,t){In(e,void 0,"output");let n=t.outputLen;if(!(e.length>=n))throw new RangeError('"output" expected length >= '+n)}function _t(...e){for(let t=0;t<e.length;t++)e[t].fill(0)}function Oi(e){return new DataView(e.buffer,e.byteOffset,e.byteLength)}function jm(e){let t=globalThis;if(typeof t.scheduler?.yield=="function"){let n=t.scheduler.yield();return e&&n.catch(e),n}return new Promise(n=>t.setTimeout(n,0))}async function C0(e,t,n,r){if(bt(e,"iters"),bt(t,"tick"),typeof n!="function")throw new TypeError("callback must be a function");let o=Date.now();for(let i=0;i<e;i++){n(i);let s=Date.now()-o;s>=0&&s<t||(await jm(r),o=Date.now())}}function Km(e){if(typeof e!="string")throw new TypeError("string expected");let t=new TextEncoder().encode(e);try{return new Uint8Array(t)}finally{_t(t)}}function Mo(e,t=""){return typeof e=="string"?Km(e):In(e,void 0,t)}function Bs(e,t,n="opts",r=[]){U0(e,"defaults"),t!==void 0&&U0(t,n);let o=Object.assign(Object.create(null),e,t);if(t===void 0)return o;let i=Object.getPrototypeOf(t);if((i===Object.prototype||i===null)&&Object.getOwnPropertyNames(t).length===Object.keys(t).length)return o;for(let s of r.concat(Object.keys(e)))if(Gc(t,s))Object.prototype.propertyIsEnumerable.call(t,s)||(o[s]=t[s]);else if(s in t){for(let a=i;a!==null;a=Object.getPrototypeOf(a))if(Gc(a,s)){if(a===Object.prototype)break;throw new TypeError(`"${s}" option must be an own property`)}}return o}function L0(e,t){try{return Ro(e.outputLen),e.update(t).digest()}catch(n){throw e.destroy(),n}}function D0(e){let t;try{return t=new Uint8Array(Ro(e.outputLen)),e.digestInto(t),t}catch(n){throw t&&_t(t),e.destroy(),n}}function $c(e,t,n,r=!1){let o=Uint8Array.prototype,i=Object.getPrototypeOf,s=ArrayBuffer.isView,a=Object.prototype.hasOwnProperty,c=Object.getOwnPropertyDescriptor(i(o),Symbol.toStringTag).get;return Object.freeze(Object.assign((u,l)=>r&&l!==void 0||!s(u)||i(u)!==o||c.call(u)!=="Uint8Array"||a.call(u,"length")||a.call(u,"buffer")||a.call(u,"byteOffset")||a.call(u,"byteLength")||u.length>t?e(u,l):n(u,u.length),e))}function zm(e,t,n){let r=t(void 0);return e.outputLen=r.outputLen,e.blockLen=r.blockLen,e.canXOF=r.canXOF,e.create=o=>t(o),n&&Object.assign(e,n),Object.freeze(e)}function Zc(e,t){return zm((r,o)=>{let i=e(o);try{return i.update(r).digest()}catch(s){throw i.destroy(),s}},e,t)}function F0(e=32){bt(e,"bytesLength");let t=typeof globalThis=="object"?globalThis.crypto:null;if(typeof t?.getRandomValues!="function")throw new Error("crypto.getRandomValues must be defined");if(e>65536)throw new RangeError(`"bytesLength" expected <= 65536, got ${e}`);return t.getRandomValues(new Uint8Array(e))}var No,Gc,Hm,U0,Yc,Qr=Ce(()=>{No=e=>e?`"${e}" `:"",Gc=(e,t)=>Object.prototype.hasOwnProperty.call(e,t);Hm=(e,t)=>{if(e===null||typeof e!="object"||Array.isArray(e)||Object.prototype.toString.call(e)!=="[object Object]")throw new TypeError(No(t==="object"?"":t)+"expected object, got type="+typeof e)},U0=(e,t)=>{if(Hm(e,t),ArrayBuffer.isView(e))throw new TypeError(`"${t}" expected object, got ArrayBuffer view`);if(Gc(e,"__proto__"))throw new TypeError(`"${t}.__proto__" is not allowed`)};Yc=e=>({oid:Uint8Array.from([6,9,96,134,72,1,101,3,4,2,e])})});var Ss,q0,H0=Ce(()=>{Qr();Ss=class{oHash;iHash;blockLen;outputLen;canXOF=!1;finished=!1;destroyed=!1;constructor(t,n){if(Uo(t),In(n,void 0,"key"),this.iHash=t.create(),typeof this.iHash.update!="function")throw new Error("expected Hash instance");this.blockLen=this.iHash.blockLen,this.outputLen=this.iHash.outputLen;let r=this.blockLen,o=new Uint8Array(r),i,s;try{if(n.length>r){let a=t.create();try{i=new Uint8Array(Ro(a.outputLen)),a.update(n).digestInto(i)}finally{a.destroy()}}o.set(i??n);for(let a=0;a<o.length;a++)o[a]^=54;this.iHash.update(o),this.oHash=s=t.create();for(let a=0;a<o.length;a++)o[a]^=106;s.update(o)}catch(a){throw this.iHash.destroy(),s?.destroy(),a}finally{_t(o),i&&_t(i)}}update(t){return Xr(this),this.iHash.update(t),this}digestInto(t){Xr(this),Es(t,this),this.finished=!0;let n=t.subarray(0,this.outputLen);this.iHash.digestInto(n),this.oHash.update(n),this.oHash.digestInto(n),this.destroy()}digest(){return Xr(this),D0(this)}_cloneInto(t){let n=t;t||=Object.create(Object.getPrototypeOf(this),{});let{oHash:r,iHash:o,finished:i,destroyed:s,blockLen:a,outputLen:c,canXOF:d}=this;return t=t,t.finished=i,t.destroyed=s,t.blockLen=a,t.outputLen=c,t.canXOF=d,t.oHash=r._cloneInto(n?.oHash),t.iHash=o._cloneInto(n?.iHash),t}clone(){return this._cloneInto()}destroy(){this.destroyed=!0,this.oHash.destroy(),this.iHash.destroy()}},q0=(()=>{let e=((t,n,r)=>L0(new Ss(t,n),r));return e.create=(t,n)=>new Ss(t,n),e})()});function j0(e,t,n,r){Uo(e);let o=Bs({dkLen:32,asyncTick:10},r,"opts",["c"]),{c:i,dkLen:s,asyncTick:a}=o;if(bt(i,"c"),bt(s,"dkLen"),bt(a,"asyncTick"),i<1)throw new Error('"c" (iterations) must be >= 1');if(s<1)throw new RangeError('"dkLen" must be >= 1');if(s>(2**32-1)*e.outputLen)throw new RangeError("derived key too long");Ro(s,"dkLen");let c=Mo(t,"password");try{let d=Mo(n,"salt");try{let u=new Uint8Array(s),{iHash:l,oHash:f,outputLen:h}=q0.create(e,c),y=new Uint8Array(h),g=Vm(l,f,d,y);return{c:i,dkLen:s,asyncTick:a,DK:u,outputLen:h,eng:g}}finally{typeof n=="string"&&_t(d)}}finally{typeof t=="string"&&_t(c)}}function Vm(e,t,n,r){let o=new Uint8Array(4),i=Oi(o),s=e._cloneInto().update(n),a=t._cloneInto(),c=e._cloneInto,d=t._cloneInto;return{u1:(u,l)=>{i.setInt32(0,u,!1),s._cloneInto(a).update(o).digestInto(r),t._cloneInto(a).update(r).digestInto(r),l.set(r.subarray(0,l.length))},rounds:(u,l)=>{for(let f=1;f<u;f++){c.call(e,a).update(r).digestInto(r),d.call(t,a).update(r).digestInto(r);for(let h=0;h<l.length;h++)l[h]^=r[h]}},output:u=>(e.destroy(),t.destroy(),s.destroy(),a.destroy(),_t(r),u)}}function K0(e,t,n,r){let{c:o,dkLen:i,DK:s,outputLen:a,eng:c}=j0(e,t,n,r);for(let d=1,u=0;u<i;d++,u+=a){let l=s.subarray(u,u+a);c.u1(d,l),c.rounds(o,l)}return c.output(s)}async function z0(e,t,n,r){let{c:o,dkLen:i,asyncTick:s,DK:a,outputLen:c,eng:d}=j0(e,t,n,r),u=()=>{d.output(a),_t(a)};for(let l=1,f=0;f<i;l++,f+=c){let h=a.subarray(f,f+c);d.u1(l,h),await C0(o-1,s,()=>{d.rounds(2,h)},u)}return d.output(a)}var V0=Ce(()=>{H0();Qr()});function J0(e,t,n,r){let o=Jm(n),i=Gm(n);e.setUint32(t,r?i:o,r),e.setUint32(t+4,r?o:i,r)}var Jm,Gm,G0=Ce(()=>{Jm=e=>e/2**32|0,Gm=e=>e>>>0});function Xc(e,t,n){let r=0;for(let o=2,i=0;i<e.length;o++){let s=2;for(;o%s;)s++;if(s===o){let a=t(o)%1*4294967296|0;e[i++]=a,r=(r<<5)-r+a|0}}if(r!==n)throw new Error("invalid SHA2 constants");return e}var Ii,Qc,Wc,$0=Ce(()=>{G0();Qr();Ii=class{blockLen;outputLen;canXOF=!1;padOffset;isLE;buffer;view;finished=!1;length=0;pos=0;destroyed=!1;constructor(t,n,r,o){bt(t,"blockLen"),bt(n,"outputLen"),bt(r,"padOffset"),M0(o,"isLE"),this.blockLen=t,this.outputLen=n,this.padOffset=r,this.isLE=o,this.buffer=new Uint8Array(t),this.view=Oi(this.buffer)}update(t){Xr(this),In(t);let{view:n,buffer:r,blockLen:o}=this,i=t.length,s=!1;for(let a=0;a<i;){let c=Math.min(o-this.pos,i-a);if(c===o){if(i-a<2*o&&t.byteLength-a>=o){r.set(i===o?t:t.subarray(a,a+o)),this.process(n,0),r.fill(0),a+=o,s=!0;continue}let d=Oi(t);for(;o<=i-a;a+=o)this.process(d,a);s=!0;continue}r.set(a===0&&c===i?t:t.subarray(a,a+c),this.pos),this.pos+=c,a+=c,this.pos===o&&(this.process(n,0),this.pos=0,s=!0)}return this.length+=t.length,s&&this.roundClean(),this}digestInto(t){Xr(this),Es(t,this),this.finished=!0;let{buffer:n,view:r,blockLen:o,isLE:i}=this,{pos:s}=this;n[s++]=128,n.fill(0,s),this.padOffset>o-s&&(this.process(r,0),n.fill(0)),J0(r,o-8,this.length*8,i),this.process(r,0),this.roundClean();let a=this.outputLen,c=a/4,d=this.get();if(a%4||c>d.length)throw new Error("invalid outputLen");for(let u=0,l=0;u<c;u++,l+=4){let f=d[u];i?(t[l]=f,t[l+1]=f>>>8,t[l+2]=f>>>16,t[l+3]=f>>>24):(t[l]=f>>>24,t[l+1]=f>>>16,t[l+2]=f>>>8,t[l+3]=f)}}digest(){let{buffer:t,outputLen:n}=this;this.digestInto(t);let r=t.slice(0,n);return this.destroy(),r}_cloneIntoMeta(t){let{buffer:n,length:r,finished:o,destroyed:i,pos:s}=this;return t.destroyed=i,t.finished=o,t.length=r,t.pos=s,s&&t.buffer.set(n),t}clone(){return this._cloneInto()}};Qc=Xc(new Uint32Array(8),Math.sqrt,-1516613119),Wc=Uint32Array.from([1779033703,4089235720,3144134277,2227873595,1013904242,4271175723,2773480762,1595750129,1359893119,2917565137,2600822924,725511199,528734635,4215389547,1541459225,327033209])});function Q0(e,t,n){e[t]=n>>>24,e[t+1]=n>>>16,e[t+2]=n>>>8,e[t+3]=n}function W0(e,t){let n=e[0],r=e[1],o=e[2],i=e[3],s=e[4],a=e[5],c=e[6],d=e[7],u=0,l=0;for(let f=0;f<64;f+=2){let h=f&15,y=t[h];if(f>=16){let x=t[h+1&15],B=t[h+14&15];y=(y+((x>>>7|x<<25)^(x>>>18|x<<14)^x>>>3)|0)+(t[h+9&15]+((B>>>17|B<<15)^(B>>>19|B<<13)^B>>>10)|0)|0,t[h]=y}u=((d+Z0[f]|0)+y|0)+(c^s&(a^c))|0,u=u+((s>>>6|s<<26)^(s>>>11|s<<21)^(s>>>25|s<<7))|0,l=((n>>>2|n<<30)^(n>>>13|n<<19)^(n>>>22|n<<10))+(n&r^o&(n^r))|0,d=c,c=a,a=s,s=i+u|0,i=o,o=r,r=n,n=u+l|0;let g=f+1&15,b=t[g];if(f>=16){let x=t[g+1&15],B=t[g+14&15];b=(b+((x>>>7|x<<25)^(x>>>18|x<<14)^x>>>3)|0)+(t[g+9&15]+((B>>>17|B<<15)^(B>>>19|B<<13)^B>>>10)|0)|0,t[g]=b}u=((d+Z0[f+1]|0)+b|0)+(c^s&(a^c))|0,u=u+((s>>>6|s<<26)^(s>>>11|s<<21)^(s>>>25|s<<7))|0,l=((n>>>2|n<<30)^(n>>>13|n<<19)^(n>>>22|n<<10))+(n&r^o&(n^r))|0,d=c,c=a,a=s,s=i+u|0,i=o,o=r,r=n,n=u+l|0}e[0]=n+e[0]|0,e[1]=r+e[1]|0,e[2]=o+e[2]|0,e[3]=i+e[3]|0,e[4]=s+e[4]|0,e[5]=a+e[5]|0,e[6]=c+e[6]|0,e[7]=d+e[7]|0}function Zm(e,t,n,r,o,i){i.set(n);for(let a=0;;a+=64){let c=Math.min(64,Math.max(0,t-a)),d=0;for(;d+4<=c;d+=4){let h=a+d;o[d>>>2]=e[h]<<24|e[h+1]<<16|e[h+2]<<8|e[h+3]}for(let h=d>>>2;h<16;h++)o[h]=0;let u=0,l=24;for(;d<c;d++,l-=8)u|=e[a+d]<<l;t>=a&&c<64&&(o[d>>>2]=u|128<<l);let f=t-a<56;if(f&&(o[15]=t*8),W0(i,o),f)break}let s=new Uint8Array(r);for(let a=0;a<r;a+=4)Q0(s,a,i[a>>>2]);return s}function Ym(e,t,n,r){let o=!ef,i=o?ks:new Int32Array(16),s=o?$m:new Int32Array(8);o&&(ef=!0);try{return Zm(e,t,n,r,i,s)}finally{for(let a=0;a<16;a++)i[a]=0;for(let a=0;a<8;a++)s[a]=0;o&&(ef=!1)}}function Xm(e,t){let n=e.outputLen;return $c(e,119,(r,o)=>Ym(r,o,t,n))}function eh(e,t,n){let r=e[0]|0,o=e[1]|0,i=e[2]|0,s=e[3]|0,a=e[4]|0,c=e[5]|0,d=e[6]|0,u=e[7]|0,l=e[8]|0,f=e[9]|0,h=e[10]|0,y=e[11]|0,g=e[12]|0,b=e[13]|0,x=e[14]|0,B=e[15]|0;for(let I=0;I<80;I++){let M=I&15;if(I>=16){let E=t[M+1&15],V=n[M+1&15],K=t[M+14&15],D=n[M+14&15],O=E>>>1^V<<31^E>>>8^V<<24^E>>>7,U=E<<31^V>>>1^E<<24^V>>>8^E<<25^V>>>7,m=K>>>19^D<<13^K<<3^D>>>29^K>>>6,p=K<<13^D>>>19^K>>>29^D<<3^K<<26^D>>>6,w=n[M+9&15]+n[M]+(U>>>0)+(p>>>0);t[M]=t[M+9&15]+t[M]+O+m+(w/2**32|0),n[M]=w}let C=l>>>14^f<<18^l>>>18^f<<14^l<<23^f>>>9,F=l<<18^f>>>14^l<<14^f>>>18^l>>>9^f<<23,N=(B>>>0)+Y0[2*I+1]+n[M]+((b^f&(y^b))>>>0)+(F>>>0),_=x+Y0[2*I]+t[M]+(g^l&(h^g))+C,T=r>>>28^o<<4^r<<30^o>>>2^r<<25^o>>>7,k=r<<4^o>>>28^r>>>2^o<<30^r>>>7^o<<25,v=r&i^a&(r^i),X=o&s^c&(o^s);x=g,B=b,g=h,b=y,h=l,y=f;let Z=(u>>>0)+N;l=d+_+(Z/2**32|0)|0,f=Z|0,d=a,u=c,a=i,c=s,i=r,s=o;let R=N+(k>>>0)+(X>>>0);r=_+T+v+(R/2**32|0)|0,o=R|0}let A=(e[1]>>>0)+(o>>>0);e[0]+=r+(A/2**32|0),e[1]=A,A=(e[3]>>>0)+(s>>>0),e[2]+=i+(A/2**32|0),e[3]=A,A=(e[5]>>>0)+(c>>>0),e[4]+=a+(A/2**32|0),e[5]=A,A=(e[7]>>>0)+(u>>>0),e[6]+=d+(A/2**32|0),e[7]=A,A=(e[9]>>>0)+(f>>>0),e[8]+=l+(A/2**32|0),e[9]=A,A=(e[11]>>>0)+(y>>>0),e[10]+=h+(A/2**32|0),e[11]=A,A=(e[13]>>>0)+(b>>>0),e[12]+=g+(A/2**32|0),e[13]=A,A=(e[15]>>>0)+(B>>>0),e[14]+=x+(A/2**32|0),e[15]=A}function X0(e,t,n){if(n+4<=t)return e[n]<<24|e[n+1]<<16|e[n+2]<<8|e[n+3];let r=0;for(let o=0;o<4&&n+o<=t;o++)r|=(n+o<t?e[n+o]:128)<<24-8*o;return r}function Wm(e,t,n,r,o,i,s){o.set(n);let a=t<112?128:256;for(let d=0;d<a;d+=128){for(let u=0;u<16;u++)i[u]=X0(e,t,d+u*8),s[u]=X0(e,t,d+u*8+4);d+128===a&&(s[15]=t*8),eh(o,i,s)}let c=new Uint8Array(r);for(let d=0;d<r;d+=4)Q0(c,d,o[d>>>2]);return c}function eg(e,t,n,r){let o=!tf,i=o?Qm:new Int32Array(16),s=o?As:new Uint32Array(16),a=o?vs:new Uint32Array(16);o&&(tf=!0);try{return Wm(e,t,n,r,i,s,a)}finally{_t(i,s,a),o&&(tf=!1)}}function tg(e,t){let n=e.outputLen;return $c(e,239,(r,o)=>eg(r,o,t,n))}var Z0,ks,ef,$m,nf,rf,Y0,As,vs,Qm,tf,of,sf,th,af,nh=Ce(()=>{$0();Qr();Z0=Xc(new Int32Array(64),Math.cbrt,-366505483),ks=new Int32Array(new ArrayBuffer(64)),ef=!1;$m=new Int32Array(8);nf=class extends Ii{S;constructor(t,n){super(64,t,8,!1);let r=new Int32Array(8);r.set(n),this.S=r}get(){return this.S}_cloneInto(t){return(t||=new this.constructor).S.set(this.S),this._cloneIntoMeta(t)}process(t,n){for(let r=0;r<16;r++,n+=4)ks[r]=t.getInt32(n,!1);W0(this.S,ks)}roundClean(){for(let t=0;t<16;t++)ks[t]=0}destroy(){this.destroyed=!0,this.buffer.fill(0);for(let t=0;t<8;t++)this.S[t]=0}},rf=class extends nf{constructor(){super(32,Qc)}},Y0=(()=>{let e=new Uint32Array(160),t=BigInt,n=t(2),r=t(3),o=t(2**32);for(let i=2,s=0;s<160;i++){let a=2;for(;i%a;)a++;if(a<i)continue;let c=t(i)<<t(192),d=t(Math.ceil(Math.cbrt(i)*2**40))<<t(24),u;do u=d,d=(n*u+c/(u*u))/r;while(d<u);e[s++]=Number(u/o),e[s++]=Number(u%o)}return e})(),As=new Uint32Array(16),vs=new Uint32Array(16),Qm=new Int32Array(16),tf=!1;of=class extends Ii{S;constructor(t,n){super(128,t,16,!1),this.S=new Int32Array(n)}get(){return this.S}_cloneInto(t){return(t||=new this.constructor).S.set(this.S),this._cloneIntoMeta(t)}process(t,n){for(let r=0;r<16;r++,n+=8)As[r]=t.getUint32(n),vs[r]=t.getUint32(n+4);eh(this.S,As,vs)}roundClean(){_t(As,vs)}destroy(){this.destroyed=!0,_t(this.buffer,this.S)}},sf=class extends of{constructor(){super(64,Wc)}},th=Xm(Zc(()=>new rf,Yc(1)),Qc),af=tg(Zc(()=>new sf,Yc(3)),Wc)});function rh(){let t=(typeof globalThis=="object"?globalThis.crypto:null)?.subtle;if(typeof t=="object"&&t!=null)return t;throw new Error("crypto.subtle must be defined")}function ng(e,t,n){let r=async o=>{In(o);let i=rh();return new Uint8Array(await i.digest(e,o))};return r.webCryptoName=e,r.outputLen=n,r.blockLen=t,r.create=()=>{throw new Error("not implemented")},Object.freeze(r)}function rg(e){Uo(e);let t=Object.prototype.hasOwnProperty.call(e,"webCryptoName")&&e.webCryptoName;if(typeof t!="string")throw new Error("non-web hash");return t}async function ih(e,t,n,r){let o=rh(),i=rg(e),s=Bs({dkLen:32},r,"opts",["c"]),{c:a,dkLen:c}=s;if(bt(a,"c"),bt(c,"dkLen"),a>2147483647)throw new Error('"c" exceeds WebCrypto backend limit');if(c<1)throw new RangeError('"dkLen" must be >= 1');if(c>=2**29)throw new RangeError("derived key too long");let d=Mo(t,"password");try{let u=Mo(n,"salt"),l=typeof n=="string"?u:P0(u);try{let f=await o.importKey("raw",d,"PBKDF2",!1,["deriveBits"]),h={name:"PBKDF2",salt:l,iterations:a,hash:i},y=new Uint8Array(await o.deriveBits(h,f,8*c));if(y.length!==c)throw _t(y),new Error("WebCrypto returned an invalid derived key length");return y}finally{_t(l)}}finally{typeof t=="string"&&_t(d)}}var oh,sh=Ce(()=>{Qr();oh=ng("SHA-512",128,64)});var ph={};Dn(ph,{entropyToMnemonic:()=>hh,generateMnemonic:()=>ig,mnemonicToEntropy:()=>lh,mnemonicToSeed:()=>fg,mnemonicToSeedSync:()=>ug,mnemonicToSeedWebcrypto:()=>dg,validateMnemonic:()=>cg});function ah(e){for(let t=0;t<e.length;t++){let n=e.charCodeAt(t);if(n>=55296&&n<=56319){if(t+1>=e.length)return!1;let r=e.charCodeAt(++t);if(r<56320||r>57343)return!1}else if(n>=56320&&n<=57343)return!1}return!0}function ch(e){if(typeof e!="string")throw new TypeError("invalid mnemonic type: "+typeof e);if(!ah(e))throw new TypeError("expected well-formed Unicode string");return e.normalize("NFKD")}function Os(e){let t=ch(e),n=t.split(" ");if(![12,15,18,21,24].includes(n.length))throw new Error("Invalid mnemonic");return{nfkd:t,words:n}}function fh(e){if(In(e),![16,20,24,28,32].includes(e.length))throw new RangeError("invalid entropy length")}function ig(e,t=128){if(bt(t),t%32!==0||t>256)throw new RangeError("Invalid entropy");return hh(F0(t/8),e)}function dh(e){if(!Array.isArray(e)||e.length!==2048||typeof e[0]!="string")throw new TypeError("Wordlist: expected array of 2048 strings");e.forEach(t=>{if(typeof t!="string")throw new TypeError("wordlist: non-string element: "+t);if(!ah(t))throw new TypeError("wordlist: expected well-formed Unicode string")})}function sg(e,t){dh(t);let n=new Uint8Array(e.length+1);n.set(e),n[e.length]=uh(e);let r=[],o=0,i=0;for(let s of n)o=o<<8|s,i+=8,i>=11&&(i-=11,r.push(t[o>>>i&2047]),o&=(1<<i)-1);return r}function ag(e,t){dh(t);let n=e.length/3*4,r=new Uint8Array(n+1),o=0,i=0,s=0;for(let c of e){let d=t.indexOf(c);if(d===-1)throw new Error("Unknown word: "+c);for(o=o<<11|d,i+=11;i>=8;)i-=8,r[s++]=o>>>i&255;o&=(1<<i)-1}i>0&&(r[s]=o<<8-i);let a=r.subarray(0,n);if(r[n]!==uh(a))throw new Error("Invalid checksum");return Uint8Array.from(a)}function lh(e,t){let{words:n}=Os(e),r=ag(n,t);return fh(r),r}function hh(e,t){return fh(e),sg(e,t).join(og(t)?"\u3000":" ")}function cg(e,t){try{lh(e,t)}catch{return!1}return!0}function fg(e,t=""){return z0(af,Os(e).nfkd,cf(t),{c:2048,dkLen:64})}function ug(e,t=""){return K0(af,Os(e).nfkd,cf(t),{c:2048,dkLen:64})}function dg(e,t=""){return ih(oh,Os(e).nfkd,cf(t),{c:2048,dkLen:64})}var og,uh,cf,yh=Ce(()=>{V0();nh();Qr();sh();og=e=>e[0]==="\u3042\u3044\u3053\u304F\u3057\u3093";uh=e=>{let t=8-e.length/4;return th(e)[0]>>t<<t};cf=e=>{if(typeof e!="string")throw new TypeError("invalid passphrase type: "+typeof e);return ch("mnemonic"+e)}});var mh={};Dn(mh,{wordlist:()=>lg});var lg,gh=Ce(()=>{lg=Object.freeze(`abandon
ability
able
about
above
absent
absorb
abstract
absurd
abuse
access
accident
account
accuse
achieve
acid
acoustic
acquire
across
act
action
actor
actress
actual
adapt
add
addict
address
adjust
admit
adult
advance
advice
aerobic
affair
afford
afraid
again
age
agent
agree
ahead
aim
air
airport
aisle
alarm
album
alcohol
alert
alien
all
alley
allow
almost
alone
alpha
already
also
alter
always
amateur
amazing
among
amount
amused
analyst
anchor
ancient
anger
angle
angry
animal
ankle
announce
annual
another
answer
antenna
antique
anxiety
any
apart
apology
appear
apple
approve
april
arch
arctic
area
arena
argue
arm
armed
armor
army
around
arrange
arrest
arrive
arrow
art
artefact
artist
artwork
ask
aspect
assault
asset
assist
assume
asthma
athlete
atom
attack
attend
attitude
attract
auction
audit
august
aunt
author
auto
autumn
average
avocado
avoid
awake
aware
away
awesome
awful
awkward
axis
baby
bachelor
bacon
badge
bag
balance
balcony
ball
bamboo
banana
banner
bar
barely
bargain
barrel
base
basic
basket
battle
beach
bean
beauty
because
become
beef
before
begin
behave
behind
believe
below
belt
bench
benefit
best
betray
better
between
beyond
bicycle
bid
bike
bind
biology
bird
birth
bitter
black
blade
blame
blanket
blast
bleak
bless
blind
blood
blossom
blouse
blue
blur
blush
board
boat
body
boil
bomb
bone
bonus
book
boost
border
boring
borrow
boss
bottom
bounce
box
boy
bracket
brain
brand
brass
brave
bread
breeze
brick
bridge
brief
bright
bring
brisk
broccoli
broken
bronze
broom
brother
brown
brush
bubble
buddy
budget
buffalo
build
bulb
bulk
bullet
bundle
bunker
burden
burger
burst
bus
business
busy
butter
buyer
buzz
cabbage
cabin
cable
cactus
cage
cake
call
calm
camera
camp
can
canal
cancel
candy
cannon
canoe
canvas
canyon
capable
capital
captain
car
carbon
card
cargo
carpet
carry
cart
case
cash
casino
castle
casual
cat
catalog
catch
category
cattle
caught
cause
caution
cave
ceiling
celery
cement
census
century
cereal
certain
chair
chalk
champion
change
chaos
chapter
charge
chase
chat
cheap
check
cheese
chef
cherry
chest
chicken
chief
child
chimney
choice
choose
chronic
chuckle
chunk
churn
cigar
cinnamon
circle
citizen
city
civil
claim
clap
clarify
claw
clay
clean
clerk
clever
click
client
cliff
climb
clinic
clip
clock
clog
close
cloth
cloud
clown
club
clump
cluster
clutch
coach
coast
coconut
code
coffee
coil
coin
collect
color
column
combine
come
comfort
comic
common
company
concert
conduct
confirm
congress
connect
consider
control
convince
cook
cool
copper
copy
coral
core
corn
correct
cost
cotton
couch
country
couple
course
cousin
cover
coyote
crack
cradle
craft
cram
crane
crash
crater
crawl
crazy
cream
credit
creek
crew
cricket
crime
crisp
critic
crop
cross
crouch
crowd
crucial
cruel
cruise
crumble
crunch
crush
cry
crystal
cube
culture
cup
cupboard
curious
current
curtain
curve
cushion
custom
cute
cycle
dad
damage
damp
dance
danger
daring
dash
daughter
dawn
day
deal
debate
debris
decade
december
decide
decline
decorate
decrease
deer
defense
define
defy
degree
delay
deliver
demand
demise
denial
dentist
deny
depart
depend
deposit
depth
deputy
derive
describe
desert
design
desk
despair
destroy
detail
detect
develop
device
devote
diagram
dial
diamond
diary
dice
diesel
diet
differ
digital
dignity
dilemma
dinner
dinosaur
direct
dirt
disagree
discover
disease
dish
dismiss
disorder
display
distance
divert
divide
divorce
dizzy
doctor
document
dog
doll
dolphin
domain
donate
donkey
donor
door
dose
double
dove
draft
dragon
drama
drastic
draw
dream
dress
drift
drill
drink
drip
drive
drop
drum
dry
duck
dumb
dune
during
dust
dutch
duty
dwarf
dynamic
eager
eagle
early
earn
earth
easily
east
easy
echo
ecology
economy
edge
edit
educate
effort
egg
eight
either
elbow
elder
electric
elegant
element
elephant
elevator
elite
else
embark
embody
embrace
emerge
emotion
employ
empower
empty
enable
enact
end
endless
endorse
enemy
energy
enforce
engage
engine
enhance
enjoy
enlist
enough
enrich
enroll
ensure
enter
entire
entry
envelope
episode
equal
equip
era
erase
erode
erosion
error
erupt
escape
essay
essence
estate
eternal
ethics
evidence
evil
evoke
evolve
exact
example
excess
exchange
excite
exclude
excuse
execute
exercise
exhaust
exhibit
exile
exist
exit
exotic
expand
expect
expire
explain
expose
express
extend
extra
eye
eyebrow
fabric
face
faculty
fade
faint
faith
fall
false
fame
family
famous
fan
fancy
fantasy
farm
fashion
fat
fatal
father
fatigue
fault
favorite
feature
february
federal
fee
feed
feel
female
fence
festival
fetch
fever
few
fiber
fiction
field
figure
file
film
filter
final
find
fine
finger
finish
fire
firm
first
fiscal
fish
fit
fitness
fix
flag
flame
flash
flat
flavor
flee
flight
flip
float
flock
floor
flower
fluid
flush
fly
foam
focus
fog
foil
fold
follow
food
foot
force
forest
forget
fork
fortune
forum
forward
fossil
foster
found
fox
fragile
frame
frequent
fresh
friend
fringe
frog
front
frost
frown
frozen
fruit
fuel
fun
funny
furnace
fury
future
gadget
gain
galaxy
gallery
game
gap
garage
garbage
garden
garlic
garment
gas
gasp
gate
gather
gauge
gaze
general
genius
genre
gentle
genuine
gesture
ghost
giant
gift
giggle
ginger
giraffe
girl
give
glad
glance
glare
glass
glide
glimpse
globe
gloom
glory
glove
glow
glue
goat
goddess
gold
good
goose
gorilla
gospel
gossip
govern
gown
grab
grace
grain
grant
grape
grass
gravity
great
green
grid
grief
grit
grocery
group
grow
grunt
guard
guess
guide
guilt
guitar
gun
gym
habit
hair
half
hammer
hamster
hand
happy
harbor
hard
harsh
harvest
hat
have
hawk
hazard
head
health
heart
heavy
hedgehog
height
hello
helmet
help
hen
hero
hidden
high
hill
hint
hip
hire
history
hobby
hockey
hold
hole
holiday
hollow
home
honey
hood
hope
horn
horror
horse
hospital
host
hotel
hour
hover
hub
huge
human
humble
humor
hundred
hungry
hunt
hurdle
hurry
hurt
husband
hybrid
ice
icon
idea
identify
idle
ignore
ill
illegal
illness
image
imitate
immense
immune
impact
impose
improve
impulse
inch
include
income
increase
index
indicate
indoor
industry
infant
inflict
inform
inhale
inherit
initial
inject
injury
inmate
inner
innocent
input
inquiry
insane
insect
inside
inspire
install
intact
interest
into
invest
invite
involve
iron
island
isolate
issue
item
ivory
jacket
jaguar
jar
jazz
jealous
jeans
jelly
jewel
job
join
joke
journey
joy
judge
juice
jump
jungle
junior
junk
just
kangaroo
keen
keep
ketchup
key
kick
kid
kidney
kind
kingdom
kiss
kit
kitchen
kite
kitten
kiwi
knee
knife
knock
know
lab
label
labor
ladder
lady
lake
lamp
language
laptop
large
later
latin
laugh
laundry
lava
law
lawn
lawsuit
layer
lazy
leader
leaf
learn
leave
lecture
left
leg
legal
legend
leisure
lemon
lend
length
lens
leopard
lesson
letter
level
liar
liberty
library
license
life
lift
light
like
limb
limit
link
lion
liquid
list
little
live
lizard
load
loan
lobster
local
lock
logic
lonely
long
loop
lottery
loud
lounge
love
loyal
lucky
luggage
lumber
lunar
lunch
luxury
lyrics
machine
mad
magic
magnet
maid
mail
main
major
make
mammal
man
manage
mandate
mango
mansion
manual
maple
marble
march
margin
marine
market
marriage
mask
mass
master
match
material
math
matrix
matter
maximum
maze
meadow
mean
measure
meat
mechanic
medal
media
melody
melt
member
memory
mention
menu
mercy
merge
merit
merry
mesh
message
metal
method
middle
midnight
milk
million
mimic
mind
minimum
minor
minute
miracle
mirror
misery
miss
mistake
mix
mixed
mixture
mobile
model
modify
mom
moment
monitor
monkey
monster
month
moon
moral
more
morning
mosquito
mother
motion
motor
mountain
mouse
move
movie
much
muffin
mule
multiply
muscle
museum
mushroom
music
must
mutual
myself
mystery
myth
naive
name
napkin
narrow
nasty
nation
nature
near
neck
need
negative
neglect
neither
nephew
nerve
nest
net
network
neutral
never
news
next
nice
night
noble
noise
nominee
noodle
normal
north
nose
notable
note
nothing
notice
novel
now
nuclear
number
nurse
nut
oak
obey
object
oblige
obscure
observe
obtain
obvious
occur
ocean
october
odor
off
offer
office
often
oil
okay
old
olive
olympic
omit
once
one
onion
online
only
open
opera
opinion
oppose
option
orange
orbit
orchard
order
ordinary
organ
orient
original
orphan
ostrich
other
outdoor
outer
output
outside
oval
oven
over
own
owner
oxygen
oyster
ozone
pact
paddle
page
pair
palace
palm
panda
panel
panic
panther
paper
parade
parent
park
parrot
party
pass
patch
path
patient
patrol
pattern
pause
pave
payment
peace
peanut
pear
peasant
pelican
pen
penalty
pencil
people
pepper
perfect
permit
person
pet
phone
photo
phrase
physical
piano
picnic
picture
piece
pig
pigeon
pill
pilot
pink
pioneer
pipe
pistol
pitch
pizza
place
planet
plastic
plate
play
please
pledge
pluck
plug
plunge
poem
poet
point
polar
pole
police
pond
pony
pool
popular
portion
position
possible
post
potato
pottery
poverty
powder
power
practice
praise
predict
prefer
prepare
present
pretty
prevent
price
pride
primary
print
priority
prison
private
prize
problem
process
produce
profit
program
project
promote
proof
property
prosper
protect
proud
provide
public
pudding
pull
pulp
pulse
pumpkin
punch
pupil
puppy
purchase
purity
purpose
purse
push
put
puzzle
pyramid
quality
quantum
quarter
question
quick
quit
quiz
quote
rabbit
raccoon
race
rack
radar
radio
rail
rain
raise
rally
ramp
ranch
random
range
rapid
rare
rate
rather
raven
raw
razor
ready
real
reason
rebel
rebuild
recall
receive
recipe
record
recycle
reduce
reflect
reform
refuse
region
regret
regular
reject
relax
release
relief
rely
remain
remember
remind
remove
render
renew
rent
reopen
repair
repeat
replace
report
require
rescue
resemble
resist
resource
response
result
retire
retreat
return
reunion
reveal
review
reward
rhythm
rib
ribbon
rice
rich
ride
ridge
rifle
right
rigid
ring
riot
ripple
risk
ritual
rival
river
road
roast
robot
robust
rocket
romance
roof
rookie
room
rose
rotate
rough
round
route
royal
rubber
rude
rug
rule
run
runway
rural
sad
saddle
sadness
safe
sail
salad
salmon
salon
salt
salute
same
sample
sand
satisfy
satoshi
sauce
sausage
save
say
scale
scan
scare
scatter
scene
scheme
school
science
scissors
scorpion
scout
scrap
screen
script
scrub
sea
search
season
seat
second
secret
section
security
seed
seek
segment
select
sell
seminar
senior
sense
sentence
series
service
session
settle
setup
seven
shadow
shaft
shallow
share
shed
shell
sheriff
shield
shift
shine
ship
shiver
shock
shoe
shoot
shop
short
shoulder
shove
shrimp
shrug
shuffle
shy
sibling
sick
side
siege
sight
sign
silent
silk
silly
silver
similar
simple
since
sing
siren
sister
situate
six
size
skate
sketch
ski
skill
skin
skirt
skull
slab
slam
sleep
slender
slice
slide
slight
slim
slogan
slot
slow
slush
small
smart
smile
smoke
smooth
snack
snake
snap
sniff
snow
soap
soccer
social
sock
soda
soft
solar
soldier
solid
solution
solve
someone
song
soon
sorry
sort
soul
sound
soup
source
south
space
spare
spatial
spawn
speak
special
speed
spell
spend
sphere
spice
spider
spike
spin
spirit
split
spoil
sponsor
spoon
sport
spot
spray
spread
spring
spy
square
squeeze
squirrel
stable
stadium
staff
stage
stairs
stamp
stand
start
state
stay
steak
steel
stem
step
stereo
stick
still
sting
stock
stomach
stone
stool
story
stove
strategy
street
strike
strong
struggle
student
stuff
stumble
style
subject
submit
subway
success
such
sudden
suffer
sugar
suggest
suit
summer
sun
sunny
sunset
super
supply
supreme
sure
surface
surge
surprise
surround
survey
suspect
sustain
swallow
swamp
swap
swarm
swear
sweet
swift
swim
swing
switch
sword
symbol
symptom
syrup
system
table
tackle
tag
tail
talent
talk
tank
tape
target
task
taste
tattoo
taxi
teach
team
tell
ten
tenant
tennis
tent
term
test
text
thank
that
theme
then
theory
there
they
thing
this
thought
three
thrive
throw
thumb
thunder
ticket
tide
tiger
tilt
timber
time
tiny
tip
tired
tissue
title
toast
tobacco
today
toddler
toe
together
toilet
token
tomato
tomorrow
tone
tongue
tonight
tool
tooth
top
topic
topple
torch
tornado
tortoise
toss
total
tourist
toward
tower
town
toy
track
trade
traffic
tragic
train
transfer
trap
trash
travel
tray
treat
tree
trend
trial
tribe
trick
trigger
trim
trip
trophy
trouble
truck
true
truly
trumpet
trust
truth
try
tube
tuition
tumble
tuna
tunnel
turkey
turn
turtle
twelve
twenty
twice
twin
twist
two
type
typical
ugly
umbrella
unable
unaware
uncle
uncover
under
undo
unfair
unfold
unhappy
uniform
unique
unit
universe
unknown
unlock
until
unusual
unveil
update
upgrade
uphold
upon
upper
upset
urban
urge
usage
use
used
useful
useless
usual
utility
vacant
vacuum
vague
valid
valley
valve
van
vanish
vapor
various
vast
vault
vehicle
velvet
vendor
venture
venue
verb
verify
version
very
vessel
veteran
viable
vibrant
vicious
victory
video
view
village
vintage
violin
virtual
virus
visa
visit
visual
vital
vivid
vocal
voice
void
volcano
volume
vote
voyage
wage
wagon
wait
walk
wall
walnut
want
warfare
warm
warrior
wash
wasp
waste
water
wave
way
wealth
weapon
wear
weasel
weather
web
wedding
weekend
weird
welcome
west
wet
whale
what
wheat
wheel
when
where
whip
whisper
wide
width
wife
wild
will
win
window
wine
wing
wink
winner
winter
wire
wisdom
wise
wish
witness
wolf
woman
wonder
wood
wool
word
work
world
worry
worth
wrap
wreck
wrestle
wrist
write
wrong
yard
year
yellow
you
young
youth
zebra
zero
zone
zoo`.split(`
`))});var bh=Ie(Po=>{"use strict";Object.defineProperty(Po,"__esModule",{value:!0});Po.Bip39=Po.EnglishMnemonic=void 0;var hg=zn(),Is=(yh(),vn(ph)),_s=(gh(),vn(mh)),Ts=class{static wordlist=_s.wordlist;data;constructor(t){let n=(0,Is.mnemonicToEntropy)(t,_s.wordlist);this.data=t}toString(){return this.data}};Po.EnglishMnemonic=Ts;var ff=class{static encode(t){return new Ts((0,Is.entropyToMnemonic)(t,_s.wordlist))}static decode(t){return(0,hg.fixUint8Array)((0,Is.mnemonicToEntropy)(t.toString(),_s.wordlist))}static async mnemonicToSeed(t,n){return await(0,Is.mnemonicToSeed)(t.toString(),n)}};Po.Bip39=ff});var Ih={};Dn(Ih,{_SHA224:()=>Cs,_SHA256:()=>Ps,_SHA384:()=>Ds,_SHA512:()=>Ls,_SHA512_224:()=>Fs,_SHA512_256:()=>qs,sha224:()=>xg,sha256:()=>Or,sha384:()=>Eg,sha512:()=>_n,sha512_224:()=>Sg,sha512_256:()=>Bg});function Bh(e,t,n){e[t]=n>>>24,e[t+1]=n>>>16,e[t+2]=n>>>8,e[t+3]=n}function Sh(e,t){let n=e[0],r=e[1],o=e[2],i=e[3],s=e[4],a=e[5],c=e[6],d=e[7],u=0,l=0;for(let f=0;f<64;f+=2){let h=f&15,y=t[h];if(f>=16){let x=t[h+1&15],B=t[h+14&15];y=(y+((x>>>7|x<<25)^(x>>>18|x<<14)^x>>>3)|0)+(t[h+9&15]+((B>>>17|B<<15)^(B>>>19|B<<13)^B>>>10)|0)|0,t[h]=y}u=((d+wh[f]|0)+y|0)+(c^s&(a^c))|0,u=u+((s>>>6|s<<26)^(s>>>11|s<<21)^(s>>>25|s<<7))|0,l=((n>>>2|n<<30)^(n>>>13|n<<19)^(n>>>22|n<<10))+(n&r^o&(n^r))|0,d=c,c=a,a=s,s=i+u|0,i=o,o=r,r=n,n=u+l|0;let g=f+1&15,b=t[g];if(f>=16){let x=t[g+1&15],B=t[g+14&15];b=(b+((x>>>7|x<<25)^(x>>>18|x<<14)^x>>>3)|0)+(t[g+9&15]+((B>>>17|B<<15)^(B>>>19|B<<13)^B>>>10)|0)|0,t[g]=b}u=((d+wh[f+1]|0)+b|0)+(c^s&(a^c))|0,u=u+((s>>>6|s<<26)^(s>>>11|s<<21)^(s>>>25|s<<7))|0,l=((n>>>2|n<<30)^(n>>>13|n<<19)^(n>>>22|n<<10))+(n&r^o&(n^r))|0,d=c,c=a,a=s,s=i+u|0,i=o,o=r,r=n,n=u+l|0}e[0]=n+e[0]|0,e[1]=r+e[1]|0,e[2]=o+e[2]|0,e[3]=i+e[3]|0,e[4]=s+e[4]|0,e[5]=a+e[5]|0,e[6]=c+e[6]|0,e[7]=d+e[7]|0}function yg(e,t,n,r,o,i){i.set(n);for(let a=0;;a+=64){let c=Math.min(64,Math.max(0,t-a)),d=0;for(;d+4<=c;d+=4){let h=a+d;o[d>>>2]=e[h]<<24|e[h+1]<<16|e[h+2]<<8|e[h+3]}for(let h=d>>>2;h<16;h++)o[h]=0;let u=0,l=24;for(;d<c;d++,l-=8)u|=e[a+d]<<l;t>=a&&c<64&&(o[d>>>2]=u|128<<l);let f=t-a<56;if(f&&(o[15]=t*8),Sh(i,o),f)break}let s=new Uint8Array(r);for(let a=0;a<r;a+=4)Bh(s,a,i[a>>>2]);return s}function mg(e,t,n,r){let o=!uf,i=o?Ns:new Int32Array(16),s=o?pg:new Int32Array(8);o&&(uf=!0);try{return yg(e,t,n,r,i,s)}finally{for(let a=0;a<16;a++)i[a]=0;for(let a=0;a<8;a++)s[a]=0;o&&(uf=!1)}}function kh(e,t){let n=e.outputLen;return vr(e,119,(r,o)=>mg(r,o,t,n))}function Ah(e,t,n){let r=e[0]|0,o=e[1]|0,i=e[2]|0,s=e[3]|0,a=e[4]|0,c=e[5]|0,d=e[6]|0,u=e[7]|0,l=e[8]|0,f=e[9]|0,h=e[10]|0,y=e[11]|0,g=e[12]|0,b=e[13]|0,x=e[14]|0,B=e[15]|0;for(let I=0;I<80;I++){let M=I&15;if(I>=16){let E=t[M+1&15],V=n[M+1&15],K=t[M+14&15],D=n[M+14&15],O=E>>>1^V<<31^E>>>8^V<<24^E>>>7,U=E<<31^V>>>1^E<<24^V>>>8^E<<25^V>>>7,m=K>>>19^D<<13^K<<3^D>>>29^K>>>6,p=K<<13^D>>>19^K>>>29^D<<3^K<<26^D>>>6,w=n[M+9&15]+n[M]+(U>>>0)+(p>>>0);t[M]=t[M+9&15]+t[M]+O+m+(w/2**32|0),n[M]=w}let C=l>>>14^f<<18^l>>>18^f<<14^l<<23^f>>>9,F=l<<18^f>>>14^l<<14^f>>>18^l>>>9^f<<23,N=(B>>>0)+xh[2*I+1]+n[M]+((b^f&(y^b))>>>0)+(F>>>0),_=x+xh[2*I]+t[M]+(g^l&(h^g))+C,T=r>>>28^o<<4^r<<30^o>>>2^r<<25^o>>>7,k=r<<4^o>>>28^r>>>2^o<<30^r>>>7^o<<25,v=r&i^a&(r^i),X=o&s^c&(o^s);x=g,B=b,g=h,b=y,h=l,y=f;let Z=(u>>>0)+N;l=d+_+(Z/2**32|0)|0,f=Z|0,d=a,u=c,a=i,c=s,i=r,s=o;let R=N+(k>>>0)+(X>>>0);r=_+T+v+(R/2**32|0)|0,o=R|0}let A=(e[1]>>>0)+(o>>>0);e[0]+=r+(A/2**32|0),e[1]=A,A=(e[3]>>>0)+(s>>>0),e[2]+=i+(A/2**32|0),e[3]=A,A=(e[5]>>>0)+(c>>>0),e[4]+=a+(A/2**32|0),e[5]=A,A=(e[7]>>>0)+(u>>>0),e[6]+=d+(A/2**32|0),e[7]=A,A=(e[9]>>>0)+(f>>>0),e[8]+=l+(A/2**32|0),e[9]=A,A=(e[11]>>>0)+(y>>>0),e[10]+=h+(A/2**32|0),e[11]=A,A=(e[13]>>>0)+(b>>>0),e[12]+=g+(A/2**32|0),e[13]=A,A=(e[15]>>>0)+(B>>>0),e[14]+=x+(A/2**32|0),e[15]=A}function Eh(e,t,n){if(n+4<=t)return e[n]<<24|e[n+1]<<16|e[n+2]<<8|e[n+3];let r=0;for(let o=0;o<4&&n+o<=t;o++)r|=(n+o<t?e[n+o]:128)<<24-8*o;return r}function bg(e,t,n,r,o,i,s){o.set(n);let a=t<112?128:256;for(let d=0;d<a;d+=128){for(let u=0;u<16;u++)i[u]=Eh(e,t,d+u*8),s[u]=Eh(e,t,d+u*8+4);d+128===a&&(s[15]=t*8),Ah(o,i,s)}let c=new Uint8Array(r);for(let d=0;d<r;d+=4)Bh(c,d,o[d>>>2]);return c}function wg(e,t,n,r){let o=!df,i=o?gg:new Int32Array(16),s=o?Rs:new Uint32Array(16),a=o?Us:new Uint32Array(16);o&&(df=!0);try{return bg(e,t,n,r,i,s,a)}finally{rt(i,s,a),o&&(df=!1)}}function Hs(e,t){let n=e.outputLen;return vr(e,239,(r,o)=>wg(r,o,t,n))}var wh,Ns,uf,pg,Ms,Ps,Cs,xh,Rs,Us,gg,df,Co,Ls,Ds,vh,Oh,Fs,qs,Or,xg,_n,Eg,Bg,Sg,js=Ce(()=>{Mc();zt();wh=_c(new Int32Array(64),Math.cbrt,-366505483),Ns=new Int32Array(new ArrayBuffer(64)),uf=!1;pg=new Int32Array(8);Ms=class extends sr{S;constructor(t,n){super(64,t,8,!1);let r=new Int32Array(8);r.set(n),this.S=r}get(){return this.S}_cloneInto(t){return(t||=new this.constructor).S.set(this.S),this._cloneIntoMeta(t)}process(t,n){for(let r=0;r<16;r++,n+=4)Ns[r]=t.getInt32(n,!1);Sh(this.S,Ns)}roundClean(){for(let t=0;t<16;t++)Ns[t]=0}destroy(){this.destroyed=!0,this.buffer.fill(0);for(let t=0;t<8;t++)this.S[t]=0}},Ps=class extends Ms{constructor(){super(32,Tc)}},Cs=class extends Ms{constructor(){super(28,Nc)}},xh=(()=>{let e=new Uint32Array(160),t=BigInt,n=t(2),r=t(3),o=t(2**32);for(let i=2,s=0;s<160;i++){let a=2;for(;i%a;)a++;if(a<i)continue;let c=t(i)<<t(192),d=t(Math.ceil(Math.cbrt(i)*2**40))<<t(24),u;do u=d,d=(n*u+c/(u*u))/r;while(d<u);e[s++]=Number(u/o),e[s++]=Number(u%o)}return e})(),Rs=new Uint32Array(16),Us=new Uint32Array(16),gg=new Int32Array(16),df=!1;Co=class extends sr{S;constructor(t,n){super(128,t,16,!1),this.S=new Int32Array(n)}get(){return this.S}_cloneInto(t){return(t||=new this.constructor).S.set(this.S),this._cloneIntoMeta(t)}process(t,n){for(let r=0;r<16;r++,n+=8)Rs[r]=t.getUint32(n),Us[r]=t.getUint32(n+4);Ah(this.S,Rs,Us)}roundClean(){rt(Rs,Us)}destroy(){this.destroyed=!0,rt(this.buffer,this.S)}},Ls=class extends Co{constructor(){super(64,Uc)}},Ds=class extends Co{constructor(){super(48,Rc)}},vh=Uint32Array.from([2352822216,424955298,1944164710,2312950998,502970286,855612546,1738396948,1479516111,258812777,2077511080,2011393907,79989058,1067287976,1780299464,286451373,2446758561]),Oh=Uint32Array.from([573645204,4230739756,2673172387,3360449730,596883563,1867755857,2520282905,1497426621,2519219938,2827943907,3193839141,1401305490,721525244,746961066,246885852,2177182882]),Fs=class extends Co{constructor(){super(28,vh)}},qs=class extends Co{constructor(){super(32,Oh)}},Or=kh(Kt(()=>new Ps,Pt(1)),Tc),xg=kh(Kt(()=>new Cs,Pt(4)),Nc),_n=Hs(Kt(()=>new Ls,Pt(3)),Uc),Eg=Hs(Kt(()=>new Ds,Pt(2)),Rc),Bg=Hs(Kt(()=>new qs,Pt(6)),Oh),Sg=Hs(Kt(()=>new Fs,Pt(5)),vh)});function dt(e,t,n=()=>{}){if(!Array.isArray(e))throw new TypeError(`"${t}" expected array, got type=${typeof e}`);for(let r=0;r<e.length;r++)n(e[r],`${t}[${r}]`);return e}function _i(e,t=""){if(typeof e!="string"){let n=t&&`"${t}" `;throw new TypeError(n+"expected string, got type="+typeof e)}return e}function Vn(e,t="object"){if(e===null||typeof e!="object"||Array.isArray(e)||ArrayBuffer.isView(e)||Object.prototype.toString.call(e)!=="[object Object]")throw new TypeError(t==="object"?"expected valid options object":`"${t}" expected object, got type=${typeof e}`);return e}function ce(e,t){let n=e;if(_h(n,t))return e[t];if(t in n){for(let r=Object.getPrototypeOf(n);r!==null;r=Object.getPrototypeOf(r))if(_h(r,t)){if(r===Object.prototype)return;throw new TypeError(`param "${String(t)}" is invalid: expected own property`)}}}function Wr(e,t){if(typeof e!="function")throw new TypeError(`"${t}" is invalid: expected function, got ${typeof e}`);return e}function ot(e,t=""){if(typeof e!="boolean")throw new TypeError(kg(t)+"expected boolean, got type="+typeof e);return e}function zs(e){if(typeof e=="bigint"){if(!Ir(e))throw new RangeError("positive bigint expected, got "+e)}else lt(e);return e}function on(e,t=""){if(typeof e!="number"){let n=t&&`"${t}" `;throw new TypeError(n+"expected number, got type="+typeof e)}if(!Number.isSafeInteger(e)){let n=t&&`"${t}" `;throw new RangeError(n+"expected safe integer, got "+e)}}function Ti(e){let t=zs(e).toString(16);return t.length&1?"0"+t:t}function Nh(e){if(typeof e!="string")throw new TypeError("hex string expected, got "+typeof e);return e===""?Ks:BigInt("0x"+e)}function ht(e){return Nh(Ao(e))}function Tt(e){return Nh(Ao(Xe(Ue(e)).reverse()))}function eo(e,t){if(qe(t),t===0)throw new Error("zero output length is invalid");e=zs(e);let n=t*2,r=e.toString(16);if(r.length>n)throw new RangeError("number is too large");return Ei(r.padStart(n,"0"))}function Ni(e,t){return eo(e,t).reverse()}function Lo(e,t){if(e=ae(e),t=ae(t),e.length!==t.length)return!1;let n=0;for(let r=0;r<e.length;r++)n|=e[r]^t[r];return n===0}function Xe(e){return Uint8Array.from(ae(e))}function Dt(e){if(typeof e!="string")throw new TypeError("ascii string expected, got "+typeof e);return Uint8Array.from(e,(t,n)=>{let r=t.charCodeAt(0);if(t.length!==1||r>127)throw new RangeError(`string contains non-ASCII character "${e[n]}" with code ${r} at position ${n}`);return r})}function Ir(e){return typeof e=="bigint"&&Ks<=e}function lf(e,t,n){return Ir(e)&&Ir(t)&&Ir(n)&&t<=e&&e<n}function Jn(e,t,n,r){if(!lf(t,n,r))throw new RangeError("expected valid "+e+": "+n+" <= n < "+r+", got "+t)}function Do(e){if(e<Ks)throw new Error("expected non-negative bigint, got "+e);return e===Ks?0:e.toString(2).length}function Rh(e,t,n){if(qe(e,"hashLen"),qe(t,"qByteLen"),typeof n!="function")throw new TypeError("hmacFn must be a function");let r=b=>new Uint8Array(b),o=Uint8Array.of(),i=Uint8Array.of(0),s=Uint8Array.of(1),a=1e3,c=r(e),d=r(e),u=0,l=()=>{c.fill(1),d.fill(0),u=0},f=(...b)=>n(d,Ne(c,...b)),h=(b=o)=>{d=f(i,b),c=f(),b.length!==0&&(d=f(s,b),c=f())},y=()=>{if(u++>=a)throw new Error("drbg: tried max amount of iterations");let b=0,x=[];for(;b<t;){c=f();let B=c.slice();x.push(B),b+=c.length}return Ne(...x)};return(b,x)=>{l(),h(b);let B;for(;(B=x(y()))===void 0;)h();return l(),B}}function Re(e,t={},n={},r="object"){Vn(e,r),Vn(t,"fields"),Vn(n,"optFields");function o(s,a,c){let d=r==="object"?`param "${String(s)}"`:`"${r}.${String(s)}"`,u;if(!c&&a==="function")u=e[s];else try{u=ce(e,s)}catch{throw new TypeError(`${d} is invalid: expected own property`)}if(c&&u===void 0)return;let l=typeof u;if(l!==a||u===null)throw new TypeError(`${d} is invalid: expected ${a}, got ${l}`)}let i=(s,a)=>Object.entries(s).forEach(([c,d])=>o(c,d,a));i(t,!1),i(n,!0)}var ae,lt,_h,bn,Ne,_r,rn,Je,Ks,Th,kg,Ri,hf,sn=Ce(()=>{zt();ae=(e,t,n)=>Ue(e,t,n),lt=qe;_h=(e,t)=>Object.prototype.hasOwnProperty.call(e,t);bn=Ao,Ne=(...e)=>$r(...e),_r=e=>Ei(e),rn=wo,Je=e=>Zr(e),Ks=BigInt(0),Th=BigInt(1),kg=e=>e?`"${e}" `:"";Ri=e=>(lt(e,"n"),(Th<<BigInt(e))-Th);hf=()=>{throw new Error("not implemented")}});function ze(e,t){if(t<=vt)throw new Error("mod: expected positive modulus, got "+t);let n=e%t;return n>=vt?n:t+n}function Fh(e,t,n){if(n<=Ge)throw new Error("pow: expected modulus > 1, got "+n);if(typeof t!="bigint")throw new TypeError("invalid exponent: expected bigint, got "+typeof t);if(t<vt)throw new Error("invalid exponent, negatives unsupported");if(t===vt)return Ge;if(t===Ge)return e;let r=e%n;if(r<vt&&(r+=n),t<Ig){let a=Ge;for(;t>vt;)t&Ge&&(a=a*r%n),r=r*r%n,t>>=Ge;return a}let o=[];for(;t>vt;)o.push(Number(t&Og)),t>>=pf;let i=new Array(16);i[0]=Ge,i[1]=r;for(let a=2;a<16;a++)i[a]=i[a-1]*r%n;let s=i[o[o.length-1]];for(let a=o.length-2;a>=0;a--){s=s*s%n,s=s*s%n,s=s*s%n,s=s*s%n;let c=o[a];c!==0&&(s=s*i[c]%n)}return s}function ct(e,t,n){if(n<=Ge)throw new Error("pow2: expected modulus > 1, got "+n);if(t<vt)throw new Error("pow2: expected non-negative exponent, got "+t);let r=e;for(;t-- >vt;)r*=r,r%=n;return r}function Uh(e,t){if(e===vt)throw new Error("invert: expected non-zero number");if(t<=Ge)throw new Error("invert: expected modulus > 1, got "+t);let n=ze(e,t),r=t,o=vt,i=Ge;for(;n!==vt;){let a=r/n,c=r-n*a,d=o-i*a;r=n,n=c,o=i,i=d}if(r!==Ge)throw new Error("invert: does not exist");return ze(o,t)}function Js(e,t){if(t<=Ge)throw new Error("invertCt: expected prime modulus > 1, got "+t);let n=ze(e,t);if(n===vt)throw new Error("invertCt: expected non-zero number");let r=Fh(n,t-Tr,t);if(ze(n*r,t)!==Ge)throw new Error("invertCt: does not exist");return r}function yf(e,t,n){let r=e;if(!r.eql(r.sqr(t),n))throw new Error("Cannot find square root")}function mf(e,t){if((e&Ge)===vt)throw new Error(t+": expected odd modulus, got "+e)}function qh(e,t){let n=e,r=(n.ORDER+Ge)/pf,o=n.pow(t,r);return yf(n,o,t),o}function _g(e,t){let n=e,r=(n.ORDER-Ch)/Lh,o=n.mul(t,Tr),i=n.pow(o,r),s=n.mul(t,i),a=n.mul(n.mul(s,Tr),i),c=n.mul(s,n.sub(a,n.ONE));return yf(n,c,t),c}function Tg(e){let t=qo(e),n=Hh(e),r=n(t,t.neg(t.ONE)),o=n(t,r),i=n(t,t.neg(r)),s=(e+Ag)/Dh;return((a,c)=>{let d=a,u=d.pow(c,s),l=d.mul(u,r),f=d.mul(u,o),h=d.mul(u,i),y=d.eql(d.sqr(l),c),g=d.eql(d.sqr(f),c);u=d.cmov(u,l,y),l=d.cmov(h,f,g);let b=d.eql(d.sqr(l),c),x=d.cmov(u,l,b);return yf(d,x,c),x})}function Hh(e){if(e<Ph)throw new Error("sqrt is not defined for small field");mf(e,"tonelliShanks");let t=e-Ge,n=0;for(;t%Tr===vt;)t/=Tr,n++;let r=Tr,o=qo(e);for(;Fo(o,r)===1;)if(r++>1e3)throw new Error("Cannot find square root: probably non-prime P");if(n===1)return qh;let i=o.pow(r,t),s=(t+Ge)/Tr;return function(c,d){let u=c;if(u.is0(d))return d;if(Fo(u,d)!==1)throw new Error("Cannot find square root");let l=n,f=u.mul(u.ONE,i),h=u.pow(d,t),y=u.pow(d,s);for(;!u.eql(h,u.ONE);){if(u.is0(h))throw new Error("Cannot find square root: probably non-prime P");let g=1,b=u.sqr(h);for(;!u.eql(b,u.ONE);)if(g++,b=u.sqr(b),g===l)throw new Error("Cannot find square root");let x=Ge<<BigInt(l-g-1),B=u.pow(f,x);l=g,f=u.sqr(B),h=u.mul(h,f),y=u.mul(y,B)}return y}}function Ng(e){return mf(e,"Fp.sqrt"),e%pf===Ph?qh:e%Lh===Ch?_g:e%Dh===vg?Tg(e):Hh(e)}function an(e){if(Vn(e,"field"),typeof e.ORDER!="bigint")throw new TypeError('param "ORDER" is invalid: expected bigint, got '+typeof e.ORDER);on(e.BYTES,"BYTES"),on(e.BITS,"BITS");for(let t of Rg)Wr(e[t],"field."+t);if(e.BYTES<1||e.BITS<1)throw new Error("invalid field: expected BYTES/BITS > 0");if(e.ORDER<=Ge)throw new Error("invalid field: expected ORDER > 1, got "+e.ORDER);return e}function to(e,t,n=!1){an(e),dt(t,"nums"),ot(n,"passZero");let r=e,o=new Array(t.length).fill(n?r.ZERO:void 0),i=t.reduce((a,c,d)=>r.is0(c)?a:(o[d]=a,r.mul(a,c)),r.ONE),s=r.inv(i);return t.reduceRight((a,c,d)=>r.is0(c)?a:(o[d]=r.mul(a,o[d]),r.mul(a,c)),s),o}function Fo(e,t){an(e);let n=e;mf(n.ORDER,"FpLegendre");let r=(n.ORDER-Ge)/Tr,o=n.pow(t,r),i=n.eql(o,n.ONE),s=n.eql(o,n.ZERO),a=n.eql(o,n.neg(n.ONE));if(!i&&!s&&!a)throw new Error("invalid Legendre symbol result");return i?1:s?0:-1}function gf(e,t){return Fo(e,t)!==-1}function Ug(e,t){if(t!==void 0&&lt(t),e<=vt)throw new Error("invalid n length: expected positive n, got "+e);if(t!==void 0&&t<1)throw new Error("invalid n length: expected positive bit length, got "+t);let n=Do(e);if(t!==void 0&&t<n)throw new Error(`invalid n length: expected nBitLength (${t}) >= bitLen(n) (${n})`);let r=t!==void 0?t:n,o=Math.ceil(r/8);return{nBitLength:r,nByteLength:o}}function qo(e,t={}){return Object.freeze(Vs.prototype),new Vs(e,t)}function Kh(e,t){an(e);let n=e;if(!n.isOdd)throw new Error("Field doesn't have isOdd");let r=n.sqrt(t);return n.isOdd(r)?n.neg(r):r}function zh(e){if(typeof e!="bigint")throw new Error("field order must be bigint");if(e<=Ge)throw new Error("field order must be greater than 1");let t=Do(e-Ge);return Math.ceil(t/8)}function Nr(e){let t=zh(e);return t+Math.ceil(t/2)}function ar(e,t,n=!1){ae(e),ot(n,"isLE");let r=e.length,o=zh(t),i=Math.max(Nr(t),16);if(r<i||r>1024)throw new Error("expected "+i+"-1024 bytes of input, got "+r);let s=n?Tt(e):ht(e),a=ze(s,t-Ge)+Ge;return n?Ni(a,o):eo(a,o)}var vt,Ge,Tr,Ph,pf,Ch,Ag,Lh,vg,Og,Dh,Ig,jh,Rg,Mh,Vs,Tn=Ce(()=>{sn();vt=BigInt(0),Ge=BigInt(1),Tr=BigInt(2),Ph=BigInt(3),pf=BigInt(4),Ch=BigInt(5),Ag=BigInt(7),Lh=BigInt(8),vg=BigInt(9),Og=BigInt(15),Dh=BigInt(16),Ig=BigInt("0x10000000000000000");jh=(e,t)=>(ze(e,t)&Ge)===Ge,Rg=["create","isValid","is0","neg","inv","sqrt","sqr","eql","add","sub","mul","pow","div","addN","subN","mulN","sqrN"];Mh=new WeakMap,Vs=class{ORDER;BITS;BYTES;isLE;ZERO=vt;ONE=Ge;_lengths;_mod;constructor(t,n={}){if(t<=Ge)throw new Error("invalid field: expected ORDER > 1, got "+t);let r;this.isLE=!1,Re(n,{},{BITS:"number",sqrt:"function",isLE:"boolean",allowedLengths:"object",modFromBytes:"boolean"});let o=ce(n,"BITS"),i=ce(n,"sqrt"),s=ce(n,"isLE"),a=ce(n,"allowedLengths"),c=ce(n,"modFromBytes");typeof o=="number"&&(r=o),typeof i=="function"&&Object.defineProperty(this,"sqrt",{value:i,enumerable:!0}),typeof s=="boolean"&&(this.isLE=s),a&&(this._lengths=Object.freeze(a.slice())),typeof c=="boolean"&&(this._mod=c);let{nBitLength:d,nByteLength:u}=Ug(t,r);if(u>2048)throw new Error("invalid field: expected ORDER of <= 2048 bytes");this.ORDER=t,this.BITS=d,this.BYTES=u,Object.freeze(this)}create(t){return ze(t,this.ORDER)}isValid(t){if(typeof t!="bigint")throw new TypeError("invalid field element: expected bigint, got "+typeof t);return vt<=t&&t<this.ORDER}is0(t){return t===vt}isValidNot0(t){return!this.is0(t)&&this.isValid(t)}isOdd(t){return(t&Ge)===Ge}neg(t){return ze(-t,this.ORDER)}eql(t,n){return t===n}sqr(t){return ze(t*t,this.ORDER)}add(t,n){return ze(t+n,this.ORDER)}sub(t,n){return ze(t-n,this.ORDER)}mul(t,n){return ze(t*n,this.ORDER)}pow(t,n){return Fh(t,n,this.ORDER)}div(t,n){return ze(t*Uh(n,this.ORDER),this.ORDER)}sqrN(t){return t*t}addN(t,n){return t+n}subN(t,n){return t-n}mulN(t,n){return t*n}inv(t){return Uh(t,this.ORDER)}sqrt(t){let n=Mh.get(this);return n||Mh.set(this,n=Ng(this.ORDER)),n(this,t)}toBytes(t){return this.isLE?Ni(t,this.BYTES):eo(t,this.BYTES)}fromBytes(t,n=!1){ae(t),ot(n,"skipValidation");let{_lengths:r,BYTES:o,isLE:i,ORDER:s,_mod:a}=this;if(r){if(t.length<1||!r.includes(t.length)||t.length>o)throw new Error("Field.fromBytes: expected "+r+" bytes, got "+t.length);let d=new Uint8Array(o);d.set(t,i?0:d.length-t.length),t=d}if(t.length!==o)throw new Error("Field.fromBytes: expected "+o+" bytes, got "+t.length);let c=i?Tt(t):ht(t);if(a&&(c=ze(c,s)),!n&&!this.isValid(c))throw new Error("invalid field element: outside of range 0..ORDER");return c}invertBatch(t){return to(this,t,!0)}cmov(t,n,r){return ot(r,"condition"),r?n:t}}});function wn(e){let t=e;if(typeof t!="function")throw new TypeError('"Point" expected constructor, got type='+typeof e);Wr(t.fromAffine,"Point.fromAffine"),Wr(t.fromBytes,"Point.fromBytes"),Wr(t.fromHex,"Point.fromHex"),Vn(t.BASE,"Point.BASE"),Vn(t.ZERO,"Point.ZERO"),an(t.Fp),an(t.Fn)}function Gs(e,t){wn(e),$h(t,e);let n=to(e.Fp,t.map(r=>r.Z));return t.map((r,o)=>e.fromAffine(r.toAffine(n[o])))}function Cg(e,t,n=1){if(lt(e,"windowSize"),e<n||e>t)throw new RangeError("invalid window size, expected ["+n+".."+t+"], got W="+e)}function Lg(e,t){let n=e*(4*t+128);if(n>Jh)throw new RangeError("invalid window size: table would need ~"+Math.ceil(n/2**20)+" MiB, max "+Jh/2**20+" MiB")}function Ef(e,t){if(e!==void 0){Wr(e,"randomBytes");try{let n=e(t);if(!rn(n)||n.length!==t)return}catch{return}return e}}function $h(e,t){dt(e,"points"),e.forEach((n,r)=>{if(!(n instanceof t))throw new Error("invalid point at index "+r)})}function Dg(e,t,n){if(!Array.isArray(e))throw new Error("array of scalars expected");e.forEach((r,o)=>{if(!(n===void 0?t.isValid(r):Ir(r)&&r<n))throw new Error("invalid scalar at index "+o)})}function wf(e){return Zh.get(e)||1}function Fg(e,t){let n=e.double(),r=[e];for(let o=1;o<t;o++)r.push(r[o-1].add(n));return r}function qg(e,t){let n=2**t,r=n/2,o=BigInt(n-1),i=[];for(;e>xf;){let s=0;e&Ui&&(s=Number(e&o),s>=r&&(s-=n),e-=BigInt(s)),i.push(s),e>>=Ui}return i}function Hg(e,t,n){let r=2**t,o=r/2,i=BigInt(r-1),s=BigInt(t),a=[];for(let c=0;c<n;c++){let d=Number(e&i);e>>=s,d>o&&(d-=r,e+=Ui),a.push(d)}if(e!==xf)throw new Error("invalid wnaf");return a}function jg(e,t,n){let r=0;for(let i of n)r=Math.max(r,i.length);let o=e;for(let i=r-1;i>=0;i--){i!==r-1&&(o=o.double());for(let s=0;s<n.length;s++){let a=n[s][i];if(a){let c=t[s][Math.abs(a)-1>>1];o=o.add(a<0?c.negate():c)}}}return o}function Rr(e,t,n,r=!1){if(wn(e),$h(t,e),ot(r,"allowOversized"),Dg(n,e.Fn,r?e.Fn.ORDER**Mg:void 0),t.length!==n.length)throw new Error("arrays of points and scalars must have equal length");let o=t.map(s=>Fg(s,4)),i=n.map(s=>qg(s,4));return jg(e.ZERO,o,i)}function Gh(e,t,n){if(t){if(t.ORDER!==e)throw new Error("Field.ORDER must match order: Fp == p, Fn == n");return an(t),t}else return qo(e,{isLE:n})}function $s(e,t,n={},r){if(e!=="weierstrass"&&e!=="edwards")throw new Error('expected curve type "weierstrass" or "edwards"');if(r===void 0&&(r=e==="edwards"),!t||typeof t!="object")throw new Error(`expected valid ${e} CURVE object`);Re(n);let o=e==="weierstrass"?"b":"d",i={};for(let c of["p","n","h","Gx","Gy","a",o]){let d=ce(t,c);d!==void 0&&(i[c]=d)}for(let c of["p","n","h"]){let d=i[c];if(!(Ir(d)&&d!==xf))throw new Error(`CURVE.${c} must be positive bigint`)}let s=Gh(i.p,ce(n,"Fp"),r),a=Gh(i.n,ce(n,"Fn"),r);for(let c of["Gx","Gy","a",o])if(!s.isValid(i[c]))throw new Error(`CURVE.${c} must be valid field element of CURVE.Fp`);return t=Object.freeze({...t,...i}),{CURVE:t,Fp:s,Fn:a}}function Ur(e,t){return function(r){let o=e(r);return{secretKey:o,publicKey:t(o)}}}var xf,Ui,Mg,bf,Vh,Pg,Jh,Zh,Ho,no=Ce(()=>{sn();Tn();xf=BigInt(0),Ui=BigInt(1),Mg=BigInt(4),bf=16,Vh=128,Pg=5,Jh=2**31;Zh=new WeakMap;Ho=class{Point;BASE;ZERO;randomBytes;wnafPrecomputes=new WeakMap;baseCanBeBlinded;bits;constructor(t,n){wn(t),this.randomBytes=Ef(n,bf),this.Point=t,this.BASE=t.BASE,this.ZERO=t.ZERO,this.bits=t.Fn.BITS}buildWnafTable(t,n,r){let o=Math.ceil(r/n)+1,i=2**(n-1),s=[],a=t;for(let c=0;c<o;c++){let d=a;for(let u=0;u<i;u++)s.push(d),d=d.add(a);a=s[s.length-1].double()}return{W:n,bits:r,windows:o,comp:s}}wnafCachedCT(t,n){let{W:r,windows:o,comp:i}=t,s=2**(r-1),a=Hg(n,r,o),c=this.ZERO,d=this.BASE;for(let u=0;u<o;u++){let l=a[u],f=u*s,h=Math.abs(l)-1,y=i[f];for(let b=1;b<s;b++)y=b===h?i[f+b]:y;let g=y.negate();l===0?d=d.add(i[f]):c=c.add(l<0?g:y)}return{p:c,f:d}}getWnafPrecomputes(t,n,r,o){let i=this.wnafPrecomputes.get(n),s=i?.find(a=>a.W===t&&a.bits===r);return s||(s=this.buildWnafTable(n,t,r),typeof o=="function"&&(s={...s,comp:o(s.comp)}),i||(i=[],this.wnafPrecomputes.set(n,i)),i.push(s)),s}assertPoint(t){if(!(t instanceof this.Point))throw new TypeError('"point" expected Point instance, got type='+typeof t)}validateMulInput(t,n){if(this.assertPoint(t),!lf(n,Ui,this.Point.Fn.ORDER))throw new Error("invalid scalar")}runCT(t,n,r,o){let i=wf(t);return i===1?this.fixedWindowCT(t,n,r):this.wnafCachedCT(this.getWnafPrecomputes(i,t,r,o),n)}mulCT(t,n,r){return this.validateMulInput(t,n),this.runCT(t,n,this.bits,r)}mulCTBlinded(t,n,r){if(this.validateMulInput(t,n),this.randomBytes===void 0)throw new Error("randomBytes is required for scalar blinding");let o=this.Point.Fn.BITS+Vh,i=this.randomBytes(bf);if(!rn(i)||i.length!==bf)throw new Error("randomBytes returned invalid byte array");i[0]=i[0]&63|128;let s=n+ht(i)*this.Point.Fn.ORDER;return this.runCT(t,s,o,r)}fixedWindowCT(t,n,r){let o=Pg,i=1<<o,s=Ri(o),a=new Array(i);a[0]=this.ZERO;for(let u=1;u<i;u++)a[u]=a[u-1].add(t);let c=Math.ceil(r/o),d=this.ZERO;for(let u=c-1;u>=0;u--){if(u!==c-1)for(let h=0;h<o;h++)d=d.double();let l=Number(n>>BigInt(u*o)&s),f=a[0];for(let h=1;h<i;h++)f=h===l?a[h]:f;d=d.add(f)}return{p:d,f:d}}shouldBlind(t,n){return this.randomBytes===void 0?!1:n===Ui?!0:t!==this.BASE?!1:(this.baseCanBeBlinded===void 0&&(this.baseCanBeBlinded=this.mulUnsafe(this.BASE,this.Point.Fn.ORDER).is0()),this.baseCanBeBlinded)}mulSecret(t,n,r,o){return this.shouldBlind(t,r)?this.mulCTBlinded(t,n,o):this.mulCT(t,n,o)}mulUnsafe(t,n,r){if(this.assertPoint(t),!Ir(n))throw new Error("invalid scalar");let o=wf(t);if(o===1||n>=this.Point.Fn.ORDER)return Rr(this.Point,[t],[n],!0);let i=this.getWnafPrecomputes(o,t,this.bits,r);return this.wnafCachedCT(i,n).p}setWindowSize(t,n){this.assertPoint(t),Cg(n,this.bits);let r=Math.ceil((this.bits+Vh)/n)+1;Lg(r*2**(n-1),this.Point.Fp.BYTES),Zh.set(t,n),this.wnafPrecomputes.delete(t)}hasWindowSize(t){return wf(t)!==1}}});function zg(e,t,n,r){let o=e.sqr(n),i=e.sqr(r),s=e.add(e.mul(t.a,o),i),a=e.add(e.ONE,e.mul(t.d,e.mul(o,i)));return e.eql(s,a)}function Xh(e,t={}){Re(t,{},{FpFnLE:"boolean"},"extraOpts");let n=t,r=$s("edwards",e,n,ce(n,"FpFnLE")),{Fp:o,Fn:i}=r,s=r.CURVE,{h:a}=s;if(Fo(o,s.a)!==1)throw new Error("edwards: CURVE.a must be a square in Fp for complete addition formulas");if(Fo(o,s.d)!==-1)throw new Error("edwards: CURVE.d must be a non-square in Fp for complete addition formulas");Re(n,{},{uvRatio:"function",randomBytes:"function"});let c=ce(n,"randomBytes")??Je,d=ce(n,"uvRatio"),u=Ys<<BigInt(o.BYTES*8)-Mi;if(!o.isLE)throw new RangeError("edwards: Fp must be little-endian");if(o.ORDER>=u>>Mi)throw new RangeError("edwards: Fp needs a spare top bit for the sign of x, use wider Fp");function l(A){if(!o.isOdd)throw new Error("Field does not have .isOdd()");return o.isOdd(A)}let f=d===void 0?(A,I)=>{try{return{isValid:!0,value:o.sqrt(o.div(A,I))}}catch{return{isValid:!1,value:Zs}}}:d;if(!zg(o,s,s.Gx,s.Gy))throw new Error("bad curve params: generator point");let h=o.eql(s.a,o.neg(o.ONE))?A=>o.neg(A):o.eql(s.a,o.ONE)?A=>A:A=>o.mul(s.a,A);function y(A,I,M=!1){let C=M?Mi:Zs;return Jn("coordinate "+A,I,C,o.ORDER),I}function g(A){if(!(A instanceof b))throw new Error("EdwardsPoint expected")}class b{static BASE=new b(s.Gx,s.Gy,o.ONE,o.mul(s.Gx,s.Gy));static ZERO=new b(o.ZERO,o.ONE,o.ONE,o.ZERO);static Fp=o;static Fn=i;X;Y;Z;T;constructor(I,M,C,F){this.X=y("x",I),this.Y=y("y",M),this.Z=y("z",C,!0),this.T=y("t",F),Object.freeze(this)}static CURVE(){return s}static fromAffine(I){if(I instanceof b)throw new Error("extended point not allowed");let{x:M,y:C}=I||{};return y("x",M),y("y",C),new b(M,C,o.ONE,o.mul(M,C))}static fromBytes(I,M=!1){let C=o.BYTES,{a:F,d:N}=s;I=Xe(ae(I,C,"point")),ot(M,"zip215");let _=Xe(I),T=I[C-1];_[C-1]=T&-129;let k=Tt(_),v=M?u:o.ORDER;Jn("point.y",k,Zs,v);let X=o.sqr(k),Z=o.sub(X,o.ONE),R=o.sub(o.mulN(N,X),F),{isValid:E,value:V}=f(Z,R);if(!E)throw new RangeError("bad point: invalid y coordinate");let K=l(V),D=(T&128)!==0;if(!M&&o.is0(V)&&D)throw new RangeError("bad point: x=0 and x_0=1");return D!==K&&(V=o.neg(V)),b.fromAffine({x:V,y:M?o.create(k):k})}static fromHex(I,M=!1){return b.fromBytes(_r(I),M)}get x(){return this.toAffine().x}get y(){return this.toAffine().y}precompute(I=6,M=!0){return ot(M,"isLazy"),B.setWindowSize(this,I),M||this.multiply(Ys),this}assertValidity(){let I=this,{a:M,d:C}=s;if(I.is0())throw new RangeError("bad point: ZERO");let{X:F,Y:N,Z:_,T}=I,k=o.sqr(F),v=o.sqr(N),X=o.sqr(_),Z=o.sqr(X),R=o.mul(k,M),E=o.mul(o.add(R,v),X),V=o.add(Z,o.mul(C,o.mul(k,v)));if(!o.eql(E,V))throw new RangeError("bad point: equation left != right (1)");let K=o.mul(F,N),D=o.mul(_,T);if(!o.eql(K,D))throw new RangeError("bad point: equation left != right (2)")}equals(I){g(I);let{X:M,Y:C,Z:F}=this,{X:N,Y:_,Z:T}=I,k=o.mul(M,T),v=o.mul(N,F),X=o.mul(C,T),Z=o.mul(_,F);return o.eql(k,v)&&o.eql(X,Z)}is0(){return this.equals(b.ZERO)}negate(){return new b(o.neg(this.X),this.Y,this.Z,o.neg(this.T))}double(){let{X:I,Y:M,Z:C}=this,F=o.sqr(I),N=o.sqr(M),_=o.mul(o.sqr(C),Ys),T=h(F),k=o.addN(I,M),v=o.sub(o.subN(o.sqr(k),F),N),X=o.addN(T,N),Z=o.subN(X,_),R=o.subN(T,N),E=o.mul(v,Z),V=o.mul(X,R),K=o.mul(v,R),D=o.mul(Z,X);return new b(E,V,D,K)}add(I){g(I);let{d:M}=s,{X:C,Y:F,Z:N,T:_}=this,{X:T,Y:k,Z:v,T:X}=I,Z=o.mul(C,T),R=o.mul(F,k),E=o.mul(o.mulN(_,M),X),V=o.mul(N,v),K=o.sub(o.subN(o.mulN(o.addN(C,F),o.addN(T,k)),Z),R),D=o.subN(V,E),O=o.addN(V,E),U=o.sub(R,h(Z)),m=o.mul(K,D),p=o.mul(O,U),w=o.mul(K,U),P=o.mul(D,O);return new b(m,p,P,w)}subtract(I){return g(I),this.add(I.negate())}multiply(I){if(!i.isValidNot0(I))throw new RangeError("invalid scalar: expected 1 <= sc < curve.n");let{p:M,f:C}=B.mulSecret(this,I,a,x);return x([M,C])[0]}multiplyUnsafe(I){if(!i.isValid(I))throw new RangeError("invalid scalar: expected 0 <= sc < curve.n");return I===Zs?b.ZERO:this.is0()||I===Mi?this:B.mulUnsafe(this,I,x)}isSmallOrder(){return this.clearCofactor().is0()}isTorsionFree(){return B.mulUnsafe(this,s.n).is0()}toAffine(I){let M=this,C=I;if(C!=null&&typeof C!="bigint")throw new TypeError('"invertedZ" expected bigint, got type='+typeof C);let{X:F,Y:N,Z:_}=M,T=M.is0();C==null&&(C=T?o.create(Yh):o.inv(_));let k=o.mul(F,C),v=o.mul(N,C),X=o.mul(_,C);if(T)return{x:o.ZERO,y:o.ONE};if(!o.eql(X,o.ONE))throw new Error("invZ was invalid");return{x:k,y:v}}clearCofactor(){return a===Mi?this:a===Ys?this.double():a===Kg?this.double().double():a===Yh?this.double().double().double():this.multiplyUnsafe(a)}toBytes(){let{x:I,y:M}=this.toAffine(),C=o.toBytes(M);return C[C.length-1]|=l(I)?128:0,C}toHex(){return bn(this.toBytes())}toString(){return`<Point ${this.is0()?"ZERO":this.toHex()}>`}}let x=A=>Gs(b,A),B=new Ho(b,c);return B.bits>=6&&b.BASE.precompute(6),Object.freeze(b.prototype),Object.freeze(b),b}function Qh(e,t,n={}){if(wn(e),typeof t!="function")throw new Error('"hash" function param is required');let r=t,o=n;Re(o,{},{adjustScalarBytes:"function",randomBytes:"function",domain:"function",prehash:"function",zip215:"boolean",mapToCurve:"function",toMontgomery:"function",toMontgomerySecret:"function"});let i=ce(o,"prehash"),{BASE:s,Fp:a,Fn:c}=e;if(!c.isLE)throw new RangeError("eddsa: Fn must be little-endian");let d=r.outputLen,u=2*a.BYTES;if(d!==void 0&&(on(d,"hash.outputLen"),d!==u))throw new Error(`hash.outputLen must be ${u}, got ${d}`);let l=ce(o,"randomBytes")??Je,f=ce(o,"toMontgomery"),h=ce(o,"toMontgomerySecret"),y=ce(o,"adjustScalarBytes"),g=y===void 0?E=>E:y,b=ce(o,"domain"),x=b===void 0?(E,V,K)=>{if(ot(K,"phflag"),V.length||K)throw new Error("Contexts/pre-hash are not supported");return E}:b;function B(E){return c.create(Tt(E))}function A(E){let V=k.secretKey;ae(E,k.secretKey,"secretKey");let K=ae(r(E),2*V,"hashedSecretKey"),D=g(K.slice(0,V)),O=K.slice(V,2*V),U=B(D);return{head:D,prefix:O,scalar:U}}function I(E){let{head:V,prefix:K,scalar:D}=A(E),O=s.multiply(D),U=O.toBytes();return{head:V,prefix:K,scalar:D,point:O,pointBytes:U}}function M(E){return I(E).pointBytes}function C(E=Uint8Array.of(),...V){let K=Ne(...V);return B(r(x(K,ae(E,void 0,"context"),!!i)))}function F(E,V,K={}){Re(K,{},{},"options"),E=Xe(ae(E,void 0,"message"));let D=ce(K,"context");D!==void 0&&(D=Xe(ae(D,void 0,"context"))),i&&(E=i(E));let{prefix:O,scalar:U,pointBytes:m}=I(V),p=C(D,O,E),w=s.multiply(p).toBytes(),P=C(D,w,m,E),L=c.create(p+P*U);if(!c.isValid(L))throw new Error("sign failed: invalid s");let j=Ne(w,c.toBytes(L));return ae(j,k.signature,"result")}let N={zip215:ce(o,"zip215")};function _(E,V,K,D=N){Re(D);let O=ce(D,"context"),U=ce(D,"zip215"),m=U===void 0?!!N.zip215:U,p=k.signature;E=Xe(ae(E,p,"signature")),V=ae(V,void 0,"message"),K=Xe(ae(K,k.publicKey,"publicKey")),m!==void 0&&ot(m,"zip215"),x(Uint8Array.of(),O===void 0?Uint8Array.of():ae(O,void 0,"context"),!!i),i&&(V=i(V));let w=p/2,P=E.subarray(0,w),L=Tt(E.subarray(w,p)),j,z,J;try{j=e.fromBytes(K,m),z=e.fromBytes(P,m),J=s.multiplyUnsafe(L)}catch{return!1}if(!m&&j.isSmallOrder())return!1;let $=C(O,P,K,V);return z.add(j.multiplyUnsafe($)).subtract(J).clearCofactor().is0()}let T=a.BYTES,k={secretKey:T,publicKey:T,signature:2*T,seed:T};function v(E){return E=E===void 0?l(k.seed):E,ae(E,k.seed,"seed")}function X(E){return rn(E)&&E.length===k.secretKey}function Z(E,V){V!==void 0&&ot(V,"zip215");try{return!!e.fromBytes(E,V===void 0?N.zip215:V)}catch{return!1}}let R={getExtendedPublicKey:I,randomSecretKey:v,isValidSecretKey:X,isValidPublicKey:Z,toMontgomery(E){if(f===void 0)throw new Error("Montgomery conversion is not supported for this curve");return f(e.fromBytes(E))},toMontgomerySecret(E){if(h===void 0)throw new Error("Montgomery conversion is not supported for this curve");return h(E)}};return Object.freeze(k),Object.freeze(R),Object.freeze({keygen:Ur(v,M),getPublicKey:M,sign:F,verify:_,utils:R,Point:e,lengths:k})}var Zs,Mi,Ys,Kg,Yh,Xs,Wh=Ce(()=>{sn();no();Tn();Zs=BigInt(0),Mi=BigInt(1),Ys=BigInt(2),Kg=BigInt(4),Yh=BigInt(8);Xs=class{static BASE;static ZERO;static Fp;static Fn;ep;constructor(t){this.ep=t}static fromBytes(t){hf()}static fromHex(t){hf()}get x(){return this.toAffine().x}get y(){return this.toAffine().y}clearCofactor(){return this}assertValidity(){if(this.ep.assertValidity(),this.is0())throw new RangeError("bad point: ZERO");let t=this.constructor,n;try{n=t.fromBytes(this.toBytes())}catch{throw new RangeError("bad point: not in 2E subgroup")}if(!this.equals(n))throw new RangeError("bad point: not in 2E subgroup")}toAffine(t){return this.ep.toAffine(t)}toHex(){return bn(this.toBytes())}toString(){return this.toHex()}isTorsionFree(){return!0}isSmallOrder(){return this.is0()}add(t){return this.assertSame(t),this.init(this.ep.add(t.ep))}subtract(t){return this.assertSame(t),this.init(this.ep.subtract(t.ep))}multiply(t){return this.init(this.ep.multiply(t))}multiplyUnsafe(t){return this.init(this.ep.multiplyUnsafe(t))}double(){return this.init(this.ep.double())}negate(){return this.init(this.ep.negate())}precompute(t,n){return this.ep.precompute(t,n),this}}});function Bf(e,t="n"){if(typeof e!="number")throw new TypeError(`wrong u32 integer "${t}": expected number, got type=${typeof e}`);if(!Number.isSafeInteger(e)||e<0||e>4294967295)throw new RangeError(`wrong u32 integer "${t}": expected 0..4294967295, got ${e}`);return e}function ep(e){return Bf(e,"x"),(e&e-1)===0&&e!==0}function Vg(e){if(Bf(e),e<=1)return 1;if(e>2147483648)throw new RangeError("nextPowerOfTwo overflow: result does not fit u32");return 1<<Qs(e-1)+1>>>0}function Qs(e){return Bf(e),31-Math.clz32(e)}function tp(e,t,n,r,o){an(e);let i=e,s=n||((l,f)=>new Array(l).fill(f??i.ZERO)),a=l=>{if(Array.isArray(l))return!0;if(!ArrayBuffer.isView(l))return!1;let f=l;return typeof f.length=="number"&&typeof f.slice=="function"&&typeof f[Symbol.iterator]=="function"},c=(l,f)=>{if(!a(f))throw new TypeError(`"${l}" expected polynomial, got type=${typeof f}`)},d=(l,f)=>{c("a",l);let h=l.length;if(f!==void 0&&(c("b",f),f.length!==h))throw new Error(`poly: mismatched lengths ${h} vs ${f.length}`);if(o!==void 0&&h!==o)throw new Error(`poly: expected fixed length ${o}, got ${h}`);return h};function u(l,f,h=!1,y){if(ot(h,"brp"),!ep(f))throw new Error("poly.lagrange: expected power of two length, got "+f);let g=y||(h?t.brp(Qs(f)):t.roots(Qs(f)));for(let b=0;b<f;b++)if(i.eql(l,g[b]))return b;return-1}return{roots:t,create:s,length:o,extend:(l,f)=>{d(l),lt(f,"len");let h=s(f,i.ZERO);for(let y=0;y<Math.min(l.length,f);y++)h[y]=l[y];return h},degree:l=>{d(l);for(let f=l.length-1;f>=0;f--)if(!i.is0(l[f]))return f;return-1},add:(l,f)=>{let h=d(l,f),y=s(h);for(let g=0;g<h;g++)y[g]=i.add(l[g],f[g]);return y},sub:(l,f)=>{let h=d(l,f),y=s(h);for(let g=0;g<h;g++)y[g]=i.sub(l[g],f[g]);return y},dot:(l,f)=>{let h=d(l,f),y=s(h);for(let g=0;g<h;g++)y[g]=i.mul(l[g],f[g]);return y},mul:(l,f)=>{if(a(f)){let h=d(l,f);if(r){let y=r.direct(l,!1,!0),g=r.direct(f,!1,!0);for(let b=0;b<y.length;b++)y[b]=i.mul(y[b],g[b]);return r.inverse(y,!0,!1)}else{let y=s(h);for(let g=0;g<h;g++)for(let b=0;b<h;b++){let x=(g+b)%h;y[x]=i.add(y[x],i.mul(l[g],f[b]))}return y}}else{let h=s(d(l));for(let y=0;y<h.length;y++)h[y]=i.mul(l[y],f);return h}},convolve(l,f){c("a",l),c("b",f);let h=Vg(l.length+f.length-1);return this.mul(this.extend(l,h),this.extend(f,h))},shift(l,f){c("p",l);let h=s(l.length);if(o!==void 0&&l.length!==o)throw new Error(`poly: expected fixed length ${o}, got ${l.length}`);if(!l.length)return h;h[0]=l[0];for(let y=1,g=i.ONE;y<l.length;y++)g=i.mul(g,f),h[y]=i.mul(l[y],g);return h},clone:l=>{d(l);let f=s(l.length);for(let h=0;h<l.length;h++)f[h]=l[h];return f},eval:(l,f)=>{d(l,f);let h=i.ZERO;for(let y=0;y<l.length;y++)h=i.add(h,i.mul(l[y],f[y]));return h},monomial:{basis:(l,f)=>{lt(f,"n");let h=s(f),y=i.ONE;for(let g=0;g<f;g++)h[g]=y,y=i.mul(y,l);return h},eval:(l,f)=>{d(l);let h=i.ZERO;for(let y=l.length-1;y>=0;y--)h=i.add(i.mul(h,f),l[y]);return h}},lagrange:{basis:(l,f,h=!1,y)=>{if(ot(h,"brp"),!ep(f))throw new Error("poly.lagrange: expected power of two length, got "+f);let g=Qs(f),b=y||(h?t.brp(g):t.roots(g)),x=s(f),B=u(l,f,h,y);if(B!==-1)return x[B]=i.ONE,x;let A=i.pow(l,BigInt(f)),I=i.mul(i.sub(A,i.ONE),i.inv(BigInt(f))),M=s(f);for(let F=0;F<f;F++)M[F]=i.sub(l,b[F]);let C=i.invertBatch(M);for(let F=0;F<f;F++)x[F]=i.mul(I,i.mul(b[F],C[F]));return x},eval(l,f,h=!1){d(l);let y=u(f,l.length,h);if(y!==-1)return l[y];let g=this.basis(f,l.length,h),b=i.ZERO;for(let x=0;x<l.length;x++)i.is0(l[x])||(b=i.add(b,i.mul(l[x],g[x])));return b}},vanishing(l){if(c("roots",l),o!==void 0&&l.length!==o)throw new Error(`poly: expected fixed length ${o}, got ${l.length}`);let f=s(l.length+1,i.ZERO);f[0]=i.ONE;for(let h of l){let y=i.neg(h);for(let g=f.length-1;g>0;g--)f[g]=i.add(i.mul(f[g],y),f[g-1]);f[0]=i.mul(f[0],y)}return f}}}var np=Ce(()=>{sn();Tn()});function ro(e,t){if(on(e),on(t),t<0||t>4)throw new Error("invalid I2OSP length: "+t);if(e<0||e>2**(8*t)-1)throw new Error("invalid I2OSP input: "+e);let n=Array.from({length:t}).fill(0);for(let r=t-1;r>=0;r--)n[r]=e&255,e>>>=8;return new Uint8Array(n)}function Gg(e,t){let n=new Uint8Array(e.length);for(let r=0;r<e.length;r++)n[r]=e[r]^t[r];return n}function sp(e,t){if(!rn(e)&&typeof e!="string")throw new TypeError("DST must be Uint8Array or ascii string");let n=typeof e=="string"?Dt(e):e;if(n.length===0&&!t)throw new Error("DST must be non-empty");return n}function Ws(e,t,n,r,o=!1){if(ae(e),lt(n,"lenInBytes"),ot(o,"allowEmptyDST"),typeof r!="function")throw new Error("expand_message_xmd: expected hash function");on(r.outputLen,"hash.outputLen"),on(r.blockLen,"hash.blockLen"),t=sp(t,o),t.length>255&&(t=r(Ne(Dt("H2C-OVERSIZE-DST-"),t)));let{outputLen:i,blockLen:s}=r,a=Math.ceil(n/i);if(n>65535||a>255)throw new RangeError("expand_message_xmd: invalid lenInBytes");let c=Ne(t,ro(t.length,1)),d=new Uint8Array(s),u=ro(n,2),l=new Array(a),f=r(Ne(d,e,u,ro(0,1),c));l[0]=r(Ne(f,ro(1,1),c));for(let y=1;y<a;y++){let g=[Gg(f,l[y-1]),ro(y+1,1),c];l[y]=r(Ne(...g))}return Ne(...l).slice(0,n)}function $g(e,t,n,r,o,i=!1){if(ae(e),lt(n,"lenInBytes"),lt(r,"k"),ot(i,"allowEmptyDST"),typeof o!="function")throw new Error("expand_message_xof: expected XOF function");if(typeof o.create!="function")throw new Error("expand_message_xof: expected XOF create");if(t=sp(t,i),n>65535)throw new RangeError("expand_message_xof: invalid lenInBytes");if(t.length>255){let s=Math.ceil(2*r/8);t=o.create({dkLen:s}).update(Dt("H2C-OVERSIZE-DST-")).update(t).digest()}if(t.length>255)throw new Error("expand_message_xof: invalid DST");return o.create({dkLen:n}).update(e).update(ro(n,2)).update(t).update(ro(t.length,1)).digest()}function Sf(e,t,n){Re(n,{p:"bigint",m:"number",k:"number",hash:"function"},{allowEmptyDST:"boolean"});let r=n,o=ce(r,"p"),i=ce(r,"k"),s=ce(r,"m"),a=ce(r,"hash"),c=ce(r,"expand"),d=ce(r,"DST"),u=ce(r,"allowEmptyDST");if(on(a.outputLen,"valid hash"),ae(e),lt(t,"count"),lt(s,"m"),lt(i,"k"),o<=BigInt(1))throw new Error("hash_to_field: expected valid field characteristic");if(t<1)throw new RangeError("hash_to_field: expected count >= 1");if(s<1)throw new RangeError("hash_to_field: expected m >= 1");let l=o.toString(2).length,f=Math.ceil((l+i)/8),h=t*s*f,y;if(c==="xmd")y=Ws(e,d,h,a,u);else if(c==="xof")y=$g(e,d,h,i,a,u);else if(c==="_internal_pass")y=e;else throw new Error('expand must be "xmd" or "xof"');let g=new Array(t);for(let b=0;b<t;b++){let x=new Array(s);for(let B=0;B<s;B++){let A=f*(B+b*s),I=y.subarray(A,A+f);x[B]=ze(Jg(I),o)}g[b]=x}return g}function ap(e,t){an(e),dt(t,"map");let n=t.map((r,o)=>{if(dt(r,"map["+o+"]"),r.length<1)throw new Error("isogenyMap: expected non-empty coefficients");return Array.from(r).reverse()});return(r,o)=>{let[i,s,a,c]=n.map(f=>f.reduce((h,y)=>e.add(e.mul(h,r),y))),d=e.is0(s)||e.is0(c),[u,l]=to(e,[s,c],!0);return r=e.mul(i,u),o=e.mul(o,e.mul(a,l)),d?{x:e.ZERO,y:e.ZERO}:{x:r,y:o}}}function ea(e,t){if(t===void 0)return e;Vn(t,"options");let n=ce(t,"DST");return n===void 0?e:n}function ta(e){return e===void 0?void 0:ce(e,"allowEmptyDST")}function na(e,t,n){if(typeof t!="function")throw new Error("mapToCurve() must be defined");Re(n,{},{allowEmptyDST:"boolean"});let r=d=>rn(d)?Xe(d):d,o=d=>Object.freeze({...d,DST:r(ce(d,"DST")),...ce(d,"encodeDST")===void 0?{}:{encodeDST:r(ce(d,"encodeDST"))}}),i=o(n),s=(d,u)=>{let l=ea(d,u),f=ta(u);return{DST:l,...f!==void 0&&{allowEmptyDST:f}}};function a(d){return e.fromAffine(t(d))}function c(d){let u=d.clearCofactor();return u.equals(e.ZERO)?e.ZERO:(u.assertValidity(),u)}return Object.freeze({get defaults(){return o(i)},Point:e,hashToCurve(d,u){let l={...i,...s(i.DST,u)},f=Sf(d,2,l),h=a(f[0]),y=a(f[1]);return c(h.add(y))},encodeToCurve(d,u){let l=ce(i,"encodeDST"),f={...i,...s(l===void 0?i.DST:l,u)},h=Sf(d,1,f),y=a(h[0]);return c(y)},mapToCurve(d){let u=i.m;if(u===1){if(typeof d!="bigint")throw new Error("expected bigint (m=1)");return c(a([d]))}if(!Array.isArray(d))throw new Error("expected array of bigints");if(d.length!==u)throw new Error(`expected array of ${u} bigints`);for(let l of d)if(typeof l!="bigint")throw new Error("expected array of bigints");return c(a(d))},hashToScalar(d,u){let l=e.Fn.ORDER,f={...i,...s(Pi,u),p:l,m:1};return Sf(d,1,f)[0][0]}})}function Zg(e,t){let n=an(e),r=n.ORDER,o=rp;for(let g=r-Gn;g%cr===rp;g/=cr)o+=Gn;let i=o,s=cr<<i-Gn-Gn,a=s*cr,c=(r-Gn)/a,d=(c-Gn)/cr,u=a-Gn,l=s,f=n.pow(t,c),h=n.pow(t,(c+Gn)/cr),y=(g,b)=>{let x=f,B=n.pow(b,u),A=n.sqr(B);A=n.mul(A,b);let I=n.mul(g,A);I=n.pow(I,d),I=n.mul(I,B),B=n.mul(I,b),A=n.mul(I,g);let M=n.mul(A,B);I=n.pow(M,l);let C=n.eql(I,n.ONE);B=n.mul(A,h),I=n.mul(M,x),A=n.cmov(B,A,C),M=n.cmov(I,M,C);for(let F=i;F>Gn;F--){let N=F-cr;N=cr<<N-Gn;let _=n.pow(M,N),T=n.eql(_,n.ONE);B=n.mul(A,x),x=n.mul(x,x),_=n.mul(M,x),A=n.cmov(B,A,T),M=n.cmov(_,M,T)}return{isValid:!n.is0(b)&&(C||n.is0(g)),value:A}};if(n.ORDER%ip===op){let g=(n.ORDER-op)/ip,b=n.sqrt(n.neg(t));y=(x,B)=>{let A=n.sqr(B),I=n.mul(x,B);A=n.mul(A,I);let M=n.pow(A,g);M=n.mul(M,I);let C=n.mul(M,b),F=n.mul(n.sqr(M),B),N=n.eql(F,x),_=n.cmov(C,M,N);return{isValid:!n.is0(B)&&N,value:_}}}return y}function cp(e,t){let n=an(e);Re(t,{},{},"opts");let r=ce(t,"A"),o=ce(t,"B"),i=ce(t,"Z");if(!n.isValidNot0(r)||!n.isValidNot0(o)||!n.isValid(i))throw new Error("mapToCurveSimpleSWU: invalid opts");if(n.eql(i,n.neg(n.ONE))||gf(n,i))throw new Error("mapToCurveSimpleSWU: invalid opts");let s=n._invCT;if(s!==void 0&&typeof s!="function")throw new TypeError("mapToCurveSimpleSWU: invalid field _invCT");let a=n.mul(o,n.inv(n.mul(i,r))),c=n.add(n.add(n.mul(n.sqr(a),a),n.mul(r,a)),o);if(!gf(n,c))throw new Error("mapToCurveSimpleSWU: invalid opts");let d=Zg(n,i);if(!n.isOdd)throw new Error("Field does not have .isOdd()");return u=>{let l,f,h,y,g,b,x,B;l=n.sqr(u),l=n.mul(l,i),f=n.sqr(l),f=n.add(f,l),h=n.add(f,n.ONE),h=n.mul(h,o),y=n.cmov(i,n.neg(f),!n.eql(f,n.ZERO)),y=n.mul(y,r),f=n.sqr(h),b=n.sqr(y),g=n.mul(b,r),f=n.add(f,g),f=n.mul(f,h),b=n.mul(b,y),g=n.mul(b,o),f=n.add(f,g),x=n.mul(l,h);let{isValid:A,value:I}=d(f,b);B=n.mul(l,u),B=n.mul(B,I),x=n.cmov(x,h,A),B=n.cmov(B,I,A);let M=n.isOdd(u)===n.isOdd(B);B=n.cmov(n.neg(B),B,M);let C=s?s.call(n,y):n.pow(y,n.ORDER-cr);return x=n.mul(x,C),{x,y:B}}}var rp,Gn,cr,op,ip,Jg,Pi,ra=Ce(()=>{sn();Tn();rp=BigInt(0),Gn=BigInt(1),cr=BigInt(2),op=BigInt(3),ip=BigInt(4),Jg=ht;Pi="HashToScalar-"});function jo(e){Re(e,{name:"string",hash:"function"},{hashToScalar:"function",validatePoint:"function",parsePublicKey:"function",adjustScalar:"function",adjustPoint:"function",challenge:"function",adjustNonces:"function",adjustSecret:"function",adjustPublic:"function",adjustGroupCommitmentShare:"function",adjustTx:"object",adjustDKG:"function"});let t=S=>ce(e,S),n=t("Point");wn(n);let r=t("validatePoint"),o=t("parsePublicKey"),i=t("adjustScalar"),s=t("adjustPoint"),a=t("challenge"),c=t("adjustNonces"),d=t("adjustSecret"),u=t("adjustPublic"),l=t("adjustGroupCommitmentShare"),f=t("adjustDKG"),h=t("Fn"),y=h===void 0?n.Fn:h,g=t("adjustTx"),b=g===void 0?void 0:{encode:ce(g,"encode"),decode:ce(g,"decode")};b&&Re(b,{encode:"function",decode:"function"});let x=e.hash,B=t("hashToScalar"),A=B===void 0?(S,q={DST:new Uint8Array})=>{let G=x(Ne(q.DST,S));return y.create(y.isLE?Tt(G):ht(G))}:B,I=(S,q)=>{let G=t(S);return cs(G!==void 0?G:e.name+q)},M=I("H1","rho"),C=I("H2","chal"),F=I("H3","nonce"),N=I("H4","msg"),_=I("H5","com"),T=I("HDKG","dkg"),k=I("HID","id"),v=S=>A(S,{DST:M}),X=S=>A(S,{DST:C}),Z=S=>A(S,{DST:F}),R=S=>x(Ne(N,S)),E=S=>x(Ne(_,S)),V=S=>A(S,{DST:T}),K=S=>A(S,{DST:k}),D=(S=Je)=>{if(typeof S!="function")throw new TypeError('"rng" expected function, got type='+typeof S);let q=ar(S(Nr(y.ORDER)),y.ORDER,y.isLE);return y.isLE?Tt(q):ht(q)},O=S=>{if(S.is0())throw new RangeError("bad point: ZERO");return S.toBytes()},U=O(n.BASE).length,m=S=>{if(S.assertValidity(),S.is0())throw new Error("invalid point: identity");if(!S.isTorsionFree())throw new RangeError("bad point: not in prime-order subgroup");return r&&r(S),S},p=S=>m(n.fromBytes(ae(S,U,"point"))),w=S=>{let q=y.fromBytes(ae(S,y.BYTES,"scalar"));if(!Lo(y.toBytes(q),S))throw new RangeError("invalid scalar encoding");return q},P=S=>{try{return w(S)}catch{return}},L=S=>S.map(({identifier:q,hiding:G,binding:Q})=>({identifier:q,hiding:Xe(G),binding:Xe(Q)})),j=(S,q)=>({identifier:S,hiding:O(n.BASE.multiply(y.fromBytes(q.hiding))),binding:O(n.BASE.multiply(y.fromBytes(q.binding)))}),z=s===void 0?S=>S:s,J=S=>{if(!y.isValid(S)||y.is0(S))throw new Error("Invalid identifier "+S);return S},$=S=>bn(y.toBytes(J(S))),ie=(S,q="identifier")=>{_i(S,q);let G=J(y.fromBytes(_r(S)));if($(G)!==S)throw new Error("expected canonical identifier hex");return G},de=S=>({identifier:$(ie(S.identifier)),commitment:S.commitment.map(q=>Xe(q)),proofOfKnowledge:Xe(S.proofOfKnowledge)}),le=S=>{let q=S.map(de);return q.sort((G,Q)=>{let ne=ie(G.identifier),fe=ie(Q.identifier);return ne<fe?-1:ne>fe?1:0}),q},ve=(S,q)=>{if(S.length!==q.length)return!1;for(let G=0;G<S.length;G++){let Q=S[G],ne=q[G];if(Q.identifier!==ne.identifier||Q.commitment.length!==ne.commitment.length)return!1;for(let fe=0;fe<Q.commitment.length;fe++)if(!Lo(Q.commitment[fe],ne.commitment[fe]))return!1;if(!Lo(Q.proofOfKnowledge,ne.proofOfKnowledge))return!1}return!0},Ee={encode:(S,q)=>{let G=Ne(O(S),y.toBytes(q));return b&&(G=b.encode(G)),G},decode:S=>{b&&(S=b.decode(S));let q=p(S.subarray(0,-y.BYTES)),G=w(S.subarray(-y.BYTES));return{R:q,z:G}}},xe=(S=Je)=>{let q=D(S);i&&(q=i(q));let G=n.BASE.multiply(q);return{scalar:q,point:G}},Y="roots are unavailable in FROST polynomial mode",ke={info:{G:y.ZERO,oddFactor:y.ZERO,powerOfTwo:0},roots(){throw new Error(Y)},brp(){throw new Error(Y)},inverse(){throw new Error(Y)},omega(){throw new Error(Y)},clear(){}},me=tp(y,ke),Ae=(S,q)=>Rr(n,S,q),De=(S,q)=>{if(!q.length)throw new Error("empty coefficients");return me.monomial.eval(q,S)},je=(S,q)=>{let G="invalid parameters";if(!S.some(ye=>y.eql(ye,q)))throw new Error(G);let Q=new Set(S);if(Q.size!==S.length)throw new Error(G);if(!Q.has(q))throw new Error(G);let ne=y.ONE,fe=y.ONE;for(let ye of S)y.eql(ye,q)||(ne=y.mul(ne,ye),fe=y.mul(fe,y.sub(ye,q)));return y.div(ne,fe)},st=(S,q)=>{let G=me.monomial.basis(S,q.length);return Ae(q,G)},he=(S,q,G,Q=Je)=>{if($n(S),q!==void 0&&ae(q,y.BYTES,"secret"),G!==void 0&&dt(G,"coeffs"),typeof Q!="function")throw new TypeError('"rng" expected function, got type='+typeof Q);let ne=q===void 0?D(Q):y.fromBytes(q);if(!G){G=[];for(let se=0;se<S.min-1;se++)G.push(D(Q))}if(G.length!==S.min-1)throw new Error("wrong coefficients length");let fe=[ne,...G],ye=fe.map(se=>n.BASE.multiply(se));return{coefficients:fe,commitment:ye,secret:ne}},Le={challenge:(S,q,G)=>V(Ne(y.toBytes(S),O(q),O(G))),compute(S,q,G,Q=Je){if(q.length<1)throw new Error("coefficients should have at least one element");let{point:ne,scalar:fe}=xe(Q),ye=G[0],se=this.challenge(S,ye,ne),we=y.add(fe,y.mul(q[0],se));return Ee.encode(ne,we)},validate(S,q,G){if(q.length<1)throw new Error("commitment should have at least one element");let{R:Q,z:ne}=Ee.decode(G),fe=p(q[0]),ye=this.challenge(S,fe,Q);if(!Q.equals(n.BASE.multiplyUnsafe(ne).subtract(fe.multiplyUnsafe(ye))))throw new Error("invalid proof of knowledge")}},tt={challenge:(S,q,G)=>a?a(S,q,G):X(Ne(O(S),O(q),G)),sign(S,q,G=Je){let{point:Q,scalar:ne}=xe(G),fe=n.BASE.multiply(q),ye=this.challenge(Q,fe,S),se=y.add(ne,y.mul(ye,q));return[Q,se]},verify(S,q,G,Q){s&&(Q=s(Q)),s&&(q=s(q));let ne=this.challenge(q,Q,S),fe=n.BASE.multiplyUnsafe(G),ye=Q.multiplyUnsafe(ne),se=fe.subtract(ye).subtract(q);return se.clearCofactor&&(se=se.clearCofactor()),n.ZERO.equals(se)}},hn=(S,q,G)=>{if(!n.BASE.multiply(G).equals(st(S,q)))throw new Error("invalid secret share")},or={fromNumber(S){if(!Number.isSafeInteger(S))throw new Error("expected safe interger");return $(BigInt(S))},derive(S){return _i(S,"s"),$(K(cs(S)))}},mo=(S,q=Je)=>Z(Ne(q(32),y.toBytes(S))),Vr=(S,q,G)=>{let Q=q.map(nt=>[nt.identifier,ie(nt.identifier),p(nt.hiding),p(nt.binding)]);Q.sort((nt,kt)=>nt[1]<kt[1]?-1:nt[1]>kt[1]?1:0);let ne=[];for(let[nt,kt,pn,Fe]of Q)ne.push(y.toBytes(kt),O(pn),O(Fe));let fe=E(Ne(...ne)),ye=Ne(O(S),R(G),fe),se=new Map;for(let[nt,kt]of Q)se.set(nt,v(Ne(ye,y.toBytes(kt))));let we=n.ZERO,Be=[],Te=[];for(let[nt,kt,pn,Fe]of Q){if(n.ZERO.equals(pn)||n.ZERO.equals(Fe))throw new Error("infinity commitment");we=we.add(pn),Be.push(Fe),Te.push(se.get(nt))}let Ke=we.add(Ae(Be,Te));return{identifiers:Q.map(nt=>nt[1]),groupCommitment:Ke,bindingFactors:se}},Jr=(S,q,G,Q)=>{let ne=z(p(S)),fe=ie(Q),{identifiers:ye,groupCommitment:se,bindingFactors:we}=Vr(ne,q,G),Be=we.get(Q),Te=je(ye,fe),Ke=tt.challenge(se,ne,G);return{lambda:Te,challenge:Ke,bindingFactor:Be,groupCommitment:se}};Object.freeze(or);let Gr={Identifier:or,DKG:Object.freeze({round1:(S,q,G,Q=Je)=>{let ne=ie(S,"id");$n(q);let{coefficients:fe,commitment:ye}=he(q,G,void 0,Q),se=Le.compute(ne,fe,ye,Q),we=ye.map(O),Be={identifier:$(ne),commitment:we,proofOfKnowledge:se},Te={identifier:ne,coefficients:fe,commitment:ye.map(O),signers:{min:q.min,max:q.max},step:1};return{public:Be,secret:Te}},round2:(S,q,G=void 0)=>{if(Re(S,{identifier:"bigint",commitment:"object",signers:"object"},{coefficients:"object",round1Cache:"object",round2Cache:"object",step:"number"},"secret"),$n(S.signers,"secret.signers"),dt(q,"others"),q.length!==S.signers.max-1)throw new Error("wrong number of round1 packages");let Q=ce(S,"round1Cache"),ne=ce(S,"round2Cache"),fe=ce(S,"coefficients");if(!fe||ce(S,"step")===3)throw new Error("round3 package used in round2");let ye=le(q);if(G!==void 0){if(!Array.isArray(G))throw new TypeError("identifiers must be an array");let we=S.signers.max;if(G.length!==we)throw new RangeError("identifiers should be array of "+we);let Be=new Set;for(let Te=0;Te<we;Te++){let Ke=G[Te];if(ie(Ke,`identifiers[${Te}]`),Be.has(Ke))throw new RangeError("duplicated id in identifiers");Be.add(Ke)}if(!Be.has($(S.identifier)))throw new RangeError("identifiers must include the local participant");for(let Te of ye)if(!Be.has(Te.identifier))throw new RangeError("round1 package identifier is outside roster")}if(ne!==void 0){if(Q===void 0||!ve(Q,ye))throw new Error("round1 packages do not match authenticated transcript");return ne}let se={};for(let we of ye){if(we.commitment.length!==S.signers.min)throw new Error("wrong number of commitments");let Be=ie(we.identifier);if(Be===S.identifier)throw new Error("duplicate id="+$(Be));Le.validate(Be,we.commitment,we.proofOfKnowledge);for(let Ke of we.commitment)p(Ke);if(Object.prototype.hasOwnProperty.call(se,we.identifier))throw new Error("Duplicate id="+Be);let Te=y.toBytes(De(Be,fe));se[we.identifier]={identifier:$(S.identifier),signingShare:Te}}return S.round1Cache=ye,S.round2Cache=se,S.step=2,se},round3:(S,q,G)=>{if(Re(S,{identifier:"bigint",commitment:"object",signers:"object"},{coefficients:"object",round1Cache:"object",round2Cache:"object",step:"number"},"secret"),$n(S.signers,"secret.signers"),dt(q,"round1"),dt(G,"round2"),q.length!==S.signers.max-1)throw new Error("wrong length of round1 packages");let Q=ce(S,"round1Cache"),ne=ce(S,"coefficients");if(!ne||ce(S,"step")!==2)throw new Error("round2 package used in round3");if(!Q)throw new Error("round2 package used in round3");let fe=le(q);if(!ve(Q,fe))throw new Error("round1 packages do not match authenticated transcript");if(G.length!==Q.length)throw new Error("wrong length of round2 packages");let ye=new Map;for(let Fe of Q){if(!Fe.identifier||!Fe.commitment)throw new Error("wrong round1 share");ye.set(Fe.identifier,{...Fe})}for(let Fe of G){if(!Fe.identifier||!Fe.signingShare)throw new Error("wrong round2 share");let ut=$(ie(Fe.identifier)),go=ye.get(ut);if(!go)throw new Error("round1 share for "+ut+" is missing");go.signingShare=Fe.signingShare}if(ye.size!==Q.length)throw new Error("mismatch identifiers between rounds");let se=y.ZERO;if(S.commitment.length!==S.signers.min)throw new Error("wrong commitments length");let we=S.commitment.map(p),Be=De(S.identifier,ne);hn(S.identifier,we,Be);let Te=we.map(O),Ke=new Map([[$(S.identifier),Te]]);for(let[Fe,ut]of ye){if(!ut.signingShare||!ut.commitment)throw new Error("mismatch identifiers");let go=ie(Fe),os=w(ut.signingShare),xc=ut.commitment.map(p);hn(S.identifier,xc,os),se=y.add(se,os);let Ec=$(go);if(Ke.has(Ec))throw new Error("duplicated id="+Ec);Ke.set(Ec,ut.commitment)}se=y.add(se,Be);let Ye=new Array(S.signers.min).fill(n.ZERO);for(let Fe of Ke.values()){if(Fe.length!==S.signers.min)throw new Error("wrong commitments length");for(let ut=0;ut<Fe.length;ut++)Ye[ut]=Ye[ut].add(p(Fe[ut]))}let nt=Ye.map(O),kt=Object.fromEntries(Array.from(Ke.keys(),Fe=>[Fe,O(st(ie(Fe),Ye))])),pn={public:{signers:{min:S.signers.min,max:S.signers.max},commitments:nt,verifyingShares:Object.fromEntries(Object.entries(kt).map(([Fe,ut])=>[Fe,ut.slice()]))},secret:{identifier:$(S.identifier),signingShare:y.toBytes(se)}};f&&(pn=f(pn));for(let Fe=0;Fe<ne.length;Fe++)ne[Fe]-=ne[Fe];return delete S.coefficients,delete S.round1Cache,delete S.round2Cache,S.step=3,pn},clean(S){Re(S,{identifier:"bigint",commitment:"object",signers:"object"},{coefficients:"object",round1Cache:"object",round2Cache:"object",step:"number"},"secret"),S.identifier-=S.identifier;let q=ce(S,"coefficients");if(q)for(let G=0;G<q.length;G++)q[G]-=q[G];delete S.round1Cache,delete S.round2Cache,S.step=3}}),trustedDealer(S,q,G,Q=Je){if($n(S),q===void 0){q=[];for(let Be=1;Be<=S.max;Be++)q.push(or.fromNumber(Be))}else if(dt(q,"identifiers"),q.length!==S.max)throw new Error("identifiers should be array of "+S.max);let ne=new Map;for(let Be of q){let Te=ie(Be);if(ne.has(Be))throw new Error("duplicated id="+Be);ne.set(Be,Te)}let fe=he(S,G,void 0,Q),ye=fe.commitment.map(O),se={},we={};for(let Be of q){let Te=De(ne.get(Be),fe.coefficients);we[Be]=O(n.BASE.multiply(Te)),se[Be]={identifier:Be,signingShare:y.toBytes(Te)}}return{public:{signers:{min:S.min,max:S.max},commitments:ye,verifyingShares:we},secretShares:se}},validateSecret(S,q){Re(S,{identifier:"string",signingShare:"object"},{},"secret"),ae(S.signingShare,y.BYTES,"secret.signingShare"),Re(q,{signers:"object",commitments:"object",verifyingShares:"object"},{},"pub"),$n(q.signers,"pub.signers"),dt(q.commitments,"pub.commitments");let G=ie(S.identifier),Q=q.commitments.map(p),ne=y.fromBytes(S.signingShare);hn(G,Q,ne)},commit(S,q=Je){if(Re(S,{identifier:"string",signingShare:"object"},{},"secret"),ae(S.signingShare,y.BYTES,"secret.signingShare"),typeof q!="function")throw new TypeError('"rng" expected function, got type='+typeof q);let G=y.fromBytes(S.signingShare),Q=mo(G,q),ne=mo(G,q),fe={hiding:y.toBytes(Q),binding:y.toBytes(ne)};return{nonces:fe,commitments:j(S.identifier,fe)}},signShare(S,q,G,Q,ne){Re(S,{identifier:"string",signingShare:"object"},{},"secret"),ae(S.signingShare,y.BYTES,"secret.signingShare"),Re(q,{signers:"object",commitments:"object",verifyingShares:"object"},{},"pub"),$n(q.signers,"pub.signers"),dt(q.commitments,"pub.commitments"),Re(G,{hiding:"object",binding:"object"},{},"nonces"),ae(G.hiding,y.BYTES,"nonces.hiding"),ae(G.binding,y.BYTES,"nonces.binding"),dt(Q,"commitmentList"),ne=Xe(ae(ne,void 0,"msg")),fp(q.signers,Q.length),Q=L(Q);let fe=y.fromBytes(G.hiding),ye=y.fromBytes(G.binding);if(y.is0(fe)||y.is0(ye))throw new Error("signing nonces already used");let se={identifier:S.identifier,hiding:O(n.BASE.multiply(fe)),binding:O(n.BASE.multiply(ye))},we=Q.find(xc=>xc.identifier===S.identifier);if(!we)throw new Error("missing signer commitment");if(bn(we.hiding)!==bn(se.hiding)||bn(we.binding)!==bn(se.binding))throw new Error("incorrect signer commitment");d&&(S=d(S,q)),u&&(q=u(q));let Be=y.fromBytes(S.signingShare),{lambda:Te,challenge:Ke,bindingFactor:Ye,groupCommitment:nt}=Jr(q.commitments[0],Q,ne,S.identifier),kt=c?c(nt,G):G,pn=c?y.fromBytes(kt.hiding):fe,Fe=c?y.fromBytes(kt.binding):ye,ut=y.mul(y.mul(Te,Be),Ke),go=y.mul(Fe,Ye),os=y.toBytes(y.add(y.add(pn,go),ut));return G.hiding.fill(0),G.binding.fill(0),os},verifyShare(S,q,G,Q,ne){Re(S,{signers:"object",commitments:"object",verifyingShares:"object"},{},"pub"),$n(S.signers,"pub.signers"),dt(S.commitments,"pub.commitments"),dt(q,"commitmentList"),G=Xe(ae(G,void 0,"msg")),ie(Q),ne=Xe(ae(ne,y.BYTES,"sigShare")),q=L(q);let fe=q.find(ut=>ut.identifier===Q);if(!fe)throw new Error("cannot find identifier commitment");if(!Object.prototype.hasOwnProperty.call(S.verifyingShares,Q))throw new Error("cannot find identifier verifying share");ae(S.verifyingShares[Q],U,"verifyingShare"),ae(fe.hiding,U,"hiding"),ae(fe.binding,U,"binding");try{for(let ut of[S.verifyingShares[Q],fe.hiding,fe.binding])p(ut)}catch{return!1}u&&(S=u(S));let ye=p(S.verifyingShares[Q]),se=p(fe.hiding),we=p(fe.binding),Be=P(ne);if(Be===void 0)return!1;let{lambda:Te,challenge:Ke,bindingFactor:Ye,groupCommitment:nt}=Jr(S.commitments[0],q,G,Q),kt=se.add(we.multiplyUnsafe(Ye));l&&(kt=l(nt,kt));let pn=n.BASE.multiplyUnsafe(Be),Fe=kt.add(ye.multiplyUnsafe(y.mul(Ke,Te)));return pn.equals(Fe)},aggregate(S,q,G,Q){Re(S,{signers:"object",commitments:"object",verifyingShares:"object"},{},"pub"),$n(S.signers,"pub.signers"),dt(S.commitments,"pub.commitments"),dt(q,"commitmentList"),G=Xe(ae(G,void 0,"msg")),Re(Q,{},{},"sigShares");let ne=S;u&&(S=u(S));try{fp(S.signers,q.length)}catch{throw new oo("aggregation failed",[])}q=L(q);let fe=q.map(Ye=>Ye.identifier),ye=new Set;for(let Ye of fe){if(ye.has(Ye))throw new oo("aggregation failed",[]);ye.add(Ye)}if(fe.length!==Object.keys(Q).length)throw new oo("aggregation failed",[]);for(let Ye of fe)if(!Object.prototype.hasOwnProperty.call(Q,Ye)||!Object.prototype.hasOwnProperty.call(S.verifyingShares,Ye))throw new oo("aggregation failed",[]);let se=fe.map(Ye=>{let nt=Q[Ye];return rn(nt)?Xe(nt):nt}),we=se.map(P),Be=p(S.commitments[0]),{groupCommitment:Te}=Vr(Be,q,G),Ke=y.ZERO;for(let Ye of we)Ye!==void 0&&(Ke=y.add(Ke,Ye));if(we.includes(void 0)||!tt.verify(G,Te,Ke,Be)){let Ye=fe.filter((nt,kt)=>we[kt]===void 0||!this.verifyShare(ne,q,G,nt,se[kt]));throw new oo("aggregation failed",Ye)}return Ee.encode(Te,Ke)},sign(S,q){let G=y.fromBytes(q);i&&(G=i(G));let[Q,ne]=tt.sign(S,G);return Ee.encode(Q,ne)},verify(S,q,G){ae(G,o?void 0:U,"publicKey");let Q=o?o(G):void 0;ae(S,void 0,"sig");let ne=b?b.decode(S):S;ae(ne,U+y.BYTES,"sig"),ae(q,void 0,"msg");let fe,ye,se;try{fe=Q?m(Q):p(G),ye=p(ne.subarray(0,-y.BYTES)),se=w(ne.subarray(-y.BYTES))}catch{return!1}return tt.verify(q,ye,se,fe)},combineSecret(S,q){if(dt(S,"shares"),$n(q),S.length<q.min||S.length>q.max)throw new Error("wrong secret shares array");let G=[],Q=new Set;for(let ye of S){let se=ie(ye.identifier),we=$(se);if(Q.has(we))throw new Error("duplicated id="+we);Q.add(we),G.push([se,y.fromBytes(ye.signingShare)])}let ne=G.map(([ye])=>ye),fe=y.ZERO;for(let[ye,se]of G)fe=y.add(fe,y.mul(se,je(ne,ye)));return y.toBytes(fe)},utils:Object.freeze({Fn:y,randomScalar:(S=Je)=>y.toBytes(xe(S).scalar),generateSecretPolynomial:(S,q,G,Q)=>{let ne=he(S,q,G,Q);return{...ne,commitment:ne.commitment.map(O)}}})};return Object.freeze(Gr)}var $n,fp,oo,kf=Ce(()=>{zt();sn();no();np();Tn();$n=(e,t="signers")=>{if(Re(e,{min:"number",max:"number"},{},t),lt(e.min,t+".min"),lt(e.max,t+".max"),e.min<2||e.max<2||e.min>e.max)throw new RangeError("Wrong signers info: min="+e.min+" max="+e.max)},fp=(e,t)=>{if(t<e.min||t>e.max)throw new Error("Wrong number of commitments="+t)},oo=class extends Error{cheaters;constructor(t,n){super(t),this.cheaters=n}}});function up(e,t){return e+t-(t>>xn<<xn)}function Yg(e){let t=BigInt(6)*e;return(n,r,o)=>{let i=r+o,a=((t+o-r)*n+r)%e;return{x_2:a,x_3:i-a}}}function Xg(e){Re(e,{P:"bigint",type:"string",adjustScalarBytes:"function",powPminus2:"function"},{randomBytes:"function",scalarMultBase:"function"});let t=e;return Object.freeze({...t,P:t.P,type:t.type,adjustScalarBytes:t.adjustScalarBytes,powPminus2:t.powPminus2,randomBytes:ce(t,"randomBytes"),scalarMultBase:ce(t,"scalarMultBase")})}function dp(e){let t=Xg(e),{P:n,type:r,adjustScalarBytes:o,powPminus2:i,randomBytes:s}=t,a=t.scalarMultBase,c=r==="x25519";if(!c&&r!=="x448")throw new Error("invalid type");let d=s===void 0?Je:s,u=c?255:448,l=Yg(n),f=c?32:56,h=BigInt(c?9:5),y=BigInt(c?121665:39081),g=c?oa**BigInt(254):oa**BigInt(447),b=c?BigInt(8)*(oa**BigInt(251)-xn):BigInt(4)*(oa**BigInt(445)-xn),x=g+b+xn,B=E=>ze(E,n),A=I(h);function I(E){return Ni(B(E),f)}function M(E){let V=Xe(ae(E,f,"uCoordinate"));return c&&(V[31]&=127),B(Tt(V))}function C(E){return Tt(o(Xe(ae(E,f,"scalar"))))}let F=new Set(c?[io,xn,n-xn,BigInt("325606250916557431795983626356110631294008115727848805560023387167927233504"),BigInt("39382357235489614581723060781553021112529911719440698176882885853963445705823")]:[io,xn,n-xn]);function N(E,V){let K=M(V);if(F.has(K))throw new Error("invalid private or public key received");let D=v(K,C(E));if(D===io)throw new Error("invalid private or public key received");return I(D)}function _(E){if(a===void 0)return N(E,A);let V=C(E);Jn("scalar",V,g,x);let K=B(a(V));if(K===io)throw new Error("invalid private or public key received");return I(K)}let T=_,k=N;function v(E,V){Jn("u",E,io,n),Jn("scalar",V,g,x);let K=V,D=n+E,O=xn,U=io,m=E,p=xn,w=K^K>>xn;for(let j=BigInt(u-1);j>=io;j--){let z=up(n,w>>j);({x_2:O,x_3:m}=l(z,O,m)),{x_2:U,x_3:p}=l(z,U,p);let J=O+U,$=B(J*J),ie=O-U,de=B(ie*ie),le=$-de,ve=m+p,Ee=m-p,xe=B(Ee*J),Y=B(ve*ie),ke=xe+Y,me=xe-Y;m=B(ke*ke),p=B(D*B(me*me)),O=B($*de),U=B(le*($+B(y*le)))}let P=up(n,K);({x_2:O,x_3:m}=l(P,O,m)),{x_2:U,x_3:p}=l(P,U,p);let L=i(U);return B(O*L)}let X={secretKey:f,publicKey:f,seed:f},Z=E=>(E=E===void 0?d(f):E,ae(E,X.seed,"seed"),E),R={randomSecretKey:Z};return Object.freeze(X),Object.freeze(R),Object.freeze({keygen:Ur(Z,T),getSharedSecret:k,getPublicKey:T,scalarMult:N,scalarMultBase:_,utils:R,GuBytes:A.slice(),lengths:X})}var io,xn,oa,lp=Ce(()=>{sn();no();Tn();io=BigInt(0),xn=BigInt(1),oa=BigInt(2)});function hp(e){Re(e,{name:"string",hash:"function",hashToScalar:"function",hashToGroup:"function"});let t=ce(e,"Point");wn(t);let{name:n,hash:r,hashToGroup:o,hashToScalar:i}=e,{Fn:s}=t,a=O=>Js(O,s.ORDER),c=(O,U)=>o(O,{DST:Ne(Dt("HashToGroup-"),U)}),d=(O,U)=>i(O,{DST:Ne(Qg,U)}),u=(O=Je)=>{if(typeof O!="function")throw new TypeError('"rng" expected function, got type='+typeof O);let U=ar(O(Nr(s.ORDER)),s.ORDER,s.isLE);return s.isLE?Tt(U):ht(U)},l=(O,U)=>Rr(t,O,U),f=O=>Ne(Dt("OPRFV1-"),new Uint8Array([O]),Dt("-"+n)),h=f(0),y=f(1),g=f(2);function b(...O){let U=[];for(let m of O)typeof m=="number"?U.push(eo(m,2)):typeof m=="string"?U.push(Dt(m)):(ae(m),U.push(eo(m.length,2),m));return Ne(...U)}let x=(O,U)=>{if(ae(U,void 0,O),U.length>65535)throw new Error(`"${O}" expected Uint8Array of length <= 65535, got length=${U.length}`);return U},B=(...O)=>r(b(...O,"Finalize"));function A(O,U,m,p){let w=O.toBytes(),P=r(b(w,Ne(Dt("Seed-"),p))),L=[];for(let j=0;j<U.length;j++){let z=U[j].toBytes(),J=m[j].toBytes(),$=d(b(P,j,z,J,"Composite"),p);L.push($)}return L}function I(O,U,m,p){let w=A(O,U,m,p),P=l(U,w),L=l(m,w);return{M:P,Z:L}}function M(O,U,m,p,w){let P=A(U,m,p,w),L=l(m,P),j=L.multiply(O);return{M:L,Z:j}}function C(O,U,m,p,w,P){let[L,j,z,J,$]=[O,U,m,p,w].map(ie=>ie.toBytes());return d(b(L,j,z,J,$,"Challenge"),P)}function F(O,U,m,p,w,P){let{M:L,Z:j}=M(U,m,p,w,O),z=u(P),J=t.BASE.multiply(z),$=L.multiply(z),ie=C(m,L,j,J,$,O),de=s.sub(z,s.mul(ie,U));return Ne(...[ie,de].map(le=>s.toBytes(le)))}function N(O,U,m,p,w){ae(w,2*s.BYTES);let{M:P,Z:L}=I(U,m,p,O),[j,z]=[w.subarray(0,s.BYTES),w.subarray(s.BYTES)].map(de=>s.fromBytes(de)),J=l([t.BASE,U],[z,j]),$=l([P,L],[z,j]),ie=C(U,P,L,J,$,O);if(!s.eql(j,ie))throw new Error("proof verification failed")}function _(){let O=u(),U=t.BASE.multiply(O);return{secretKey:s.toBytes(O),publicKey:U.toBytes()}}function T(O,U,m){ae(U,32,"seed"),m=x("keyInfo",m);let p=Ne(Dt("DeriveKeyPair"),O),w=Ne(U,b(m),Uint8Array.of(0));for(let P=0;P<=255;P++){w[w.length-1]=P;let L=i(w,{DST:p});if(!s.is0(L))return{secretKey:s.toBytes(L),publicKey:t.BASE.multiply(L).toBytes()}}throw new Error("Cannot derive key")}let k=t.BASE.toBytes().length,v=(O,U)=>{let m=t.fromBytes(U);if(m.equals(t.ZERO))throw new Error(O+" point at infinity");if(U.length!==k)throw new RangeError(O+" point encoding");return m};function X(O,U,m=Je){U=x("input",U);let p=u(m),w=c(U,O);if(w.equals(t.ZERO))throw new Error("Input point at infinity");let P=w.multiply(p);return{blind:s.toBytes(p),blinded:P.toBytes()}}let Z=O=>{let U=s.fromBytes(O);if(!s.isValidNot0(U))throw new RangeError("secretKey must be non-zero");return U};function R(O,U,m){m=x("input",m);let p=Z(U),w=c(m,O);if(w.equals(t.ZERO))throw new Error("Input point at infinity");let P=w.multiply(p).toBytes();return B(m,P)}let E=Object.freeze({generateKeyPair:_,deriveKeyPair:(O,U)=>T(h,O,U),blind:(O,U=Je)=>X(h,O,U),blindEvaluate(O,U){let m=Z(O);return v("blinded",U).multiply(m).toBytes()},finalize(O,U,m){O=x("input",O);let p=s.fromBytes(U),P=v("evaluated",m).multiply(a(p)).toBytes();return B(O,P)},evaluate:(O,U)=>R(h,O,U)}),V=Object.freeze({generateKeyPair:_,deriveKeyPair:(O,U)=>T(y,O,U),blind:(O,U=Je)=>X(y,O,U),blindEvaluateBatch(O,U,m,p=Je){if(!Array.isArray(m))throw new Error("expected array");let w=Z(O),P=v("public key",U),L=m.map(J=>v("blinded",J)),j=L.map(J=>J.multiply(w)),z=F(y,w,P,L,j,p);return{evaluated:j.map(J=>J.toBytes()),proof:z}},blindEvaluate(O,U,m,p=Je){let w=this.blindEvaluateBatch(O,U,[m],p);return{evaluated:w.evaluated[0],proof:w.proof}},finalizeBatch(O,U,m){if(!Array.isArray(O))throw new Error("expected array");let p=v("public key",U),w=O.map(L=>v("blinded",L.blinded)),P=O.map(L=>v("evaluated",L.evaluated));return N(y,p,w,P,m),O.map((L,j)=>{let z=x("input",L.input),J=s.fromBytes(L.blind),$=P[j].multiply(a(J)).toBytes();return B(z,$)})},finalize(O,U,m,p,w,P){return this.finalizeBatch([{input:O,blind:U,evaluated:m,blinded:p}],w,P)[0]},evaluate:(O,U)=>R(y,O,U)}),D={name:n,oprf:E,voprf:V,poprf:O=>{O=Xe(x("info",O));let U=d(b("Info",O),g),m=t.BASE.multiply(U);return Object.freeze({generateKeyPair:_,deriveKeyPair:(p,w)=>T(g,p,w),blind(p,w,P=Je){p=x("input",p);let L=v("public key",w),j=m.add(L);if(j.equals(t.ZERO))throw new Error("tweakedKey point at infinity");let z=u(P),J=c(p,g);if(J.equals(t.ZERO))throw new Error("Input point at infinity");let $=J.multiply(z);return{blind:s.toBytes(z),blinded:$.toBytes(),tweakedKey:j.toBytes()}},blindEvaluateBatch(p,w,P=Je){if(!Array.isArray(w))throw new Error("expected array");let L=Z(p),j=s.add(L,U),z=a(j),J=w.map(le=>v("blinded",le)),$=J.map(le=>le.multiply(z)),ie=t.BASE.multiply(j),de=F(g,j,ie,$,J,P);return{evaluated:$.map(le=>le.toBytes()),proof:de}},blindEvaluate(p,w,P=Je){let L=this.blindEvaluateBatch(p,[w],P);return{evaluated:L.evaluated[0],proof:L.proof}},finalizeBatch(p,w,P){if(!Array.isArray(p))throw new Error("expected array");let L=p.map(z=>x("input",z.input)),j=p.map(z=>v("evaluated",z.evaluated));return N(g,v("tweakedKey",P),j,p.map(z=>v("blinded",z.blinded)),w),p.map((z,J)=>{let $=s.fromBytes(z.blind),ie=j[J].multiply(a($)).toBytes();return B(L[J],O,ie)})},finalize(p,w,P,L,j,z){return this.finalizeBatch([{input:p,blind:w,evaluated:P,blinded:L}],j,z)[0]},evaluate(p,w){w=x("input",w);let P=Z(p),L=c(w,g);if(L.equals(t.ZERO))throw new Error("Input point at infinity");let j=s.add(P,U),z=a(j),J=L.multiply(z).toBytes();return B(w,O,J)}})},__tests:Object.freeze({Fn:s,invertSecret:a})};return Object.freeze(D)}var Qg,pp=Ce(()=>{sn();no();ra();Tn();Qg=Dt(Pi)});var Ap={};Dn(Ap,{ED25519_TORSION_SUBGROUP:()=>xb,_map_to_curve_elligator2_curve25519:()=>kp,ed25519:()=>nb,ed25519_FROST:()=>ib,ed25519_hasher:()=>db,ed25519ctx:()=>rb,ed25519ph:()=>ob,ristretto255:()=>gb,ristretto255_FROST:()=>wb,ristretto255_hasher:()=>sa,ristretto255_oprf:()=>bb,x25519:()=>sb});function _f(e){let t=BigInt(10),n=BigInt(20),r=BigInt(40),o=BigInt(80),i=Ko,a=e*e%i*e%i,c=ct(a,ia,i)*a%i,d=ct(c,Rn,i)*e%i,u=ct(d,Wg,i)*d%i,l=ct(u,t,i)*u%i,f=ct(l,n,i)*l%i,h=ct(f,r,i)*f%i,y=ct(h,o,i)*h%i,g=ct(y,o,i)*h%i,b=ct(g,t,i)*u%i;return{pow_p_5_8:ct(b,ia,i)*e%i,b2:a}}function Tf(e){return e[0]&=248,e[31]&=127,e[31]|=64,e}function Nf(e,t){let n=Ko,r=ze(t*t*t,n),o=ze(r*r*t,n),i=_f(e*o).pow_p_5_8,s=ze(e*r*i,n),a=ze(t*s*s,n),c=s,d=ze(s*Af,n),u=a===e,l=a===ze(-e,n),f=a===ze(-e*Af,n);return u&&(s=c),(l||f)&&(s=d),jh(s,n)&&(s=ze(-s,n)),{isValid:u||l,value:s}}function eb(e){let{y:t}=e;return H.toBytes(H.div(Rn+t,Rn-t))}function tb(e){let t=cn.Fp.BYTES;return Ue(e,t),Tf(_n(e.subarray(0,t))).slice(0,t)}function Sp(e,t,n){if(t.length>255)throw new RangeError("Context is too big");if(!n&&t.length===0)throw new RangeError("Ed25519ctx context must not be empty");return $r(Dt("SigEd25519 no Ed25519 collisions"),new Uint8Array([n?1:0,t.length]),t,e)}function Rf(e){return Qh(cn,_n,Object.assign({adjustScalarBytes:Tf,toMontgomery:eb,toMontgomerySecret:tb,zip215:!0},e))}function kp(e){let t=H.sqr(e);t=H.mul(t,ia);let n=H.add(t,H.ONE),r=H.neg(gp),o=H.sqr(n),i=H.mul(o,n),s=H.mul(t,gp);s=H.mul(s,r),s=H.add(s,o),s=H.mul(s,r);let a=H.sqr(i);o=H.sqr(a),a=H.mul(a,i),a=H.mul(a,s),o=H.mul(o,a);let c=_f(o).pow_p_5_8;c=H.mul(c,a);let d=H.mul(c,mp);o=H.sqr(c),o=H.mul(o,i);let u=H.eql(o,s),l=H.cmov(d,c,u),f=H.mul(r,t),h=H.mul(c,e);h=H.mul(h,cb);let y=H.mul(h,mp),g=H.mul(s,t);o=H.sqr(h),o=H.mul(o,i);let b=H.eql(o,g),x=H.cmov(y,h,b);o=H.sqr(l),o=H.mul(o,i);let B=H.eql(o,s),A=H.cmov(f,r,B),I=H.cmov(x,l,B),M=H.isOdd(I);return I=H.cmov(I,H.neg(I),B!==M),{xMn:A,xMd:n,yMn:I,yMd:Rn}}function ub(e){let{xMn:t,xMd:n,yMn:r,yMd:o}=kp(e),i=H.mul(t,o);i=H.mul(i,fb);let s=H.mul(n,r),a=H.sub(t,n),c=H.add(t,n),d=H.mul(s,c),u=H.eql(d,H.ZERO);i=H.cmov(i,H.ZERO,u),s=H.cmov(s,H.ONE,u),a=H.cmov(a,H.ONE,u),c=H.cmov(c,H.ONE,u);let[l,f]=to(H,[s,c],!0);return{x:H.mul(i,l),y:H.mul(a,f)}}function wp(e){let{d:t}=If,n=H.mul(H.mulN(vf,e),e),r=H.mul(H.addN(n,Rn),pb),o=BigInt(-1),i=H.mul(H.subN(o,H.mulN(t,n)),H.add(n,t)),{isValid:s,value:a}=Nf(r,i),c=H.mul(a,e);H.isOdd(c)||(c=H.neg(c)),s||(a=c),s||(o=n);let d=H.sub(H.mulN(H.mulN(o,H.subN(n,Rn)),yb),i),u=H.sqrN(a),l=H.mul(H.addN(a,a),i),f=H.mul(d,lb),h=H.sub(Rn,u),y=H.add(Rn,u);return new cn(H.mul(l,y),H.mul(h,f),H.mul(f,y),H.mul(l,h))}var yp,Rn,ia,xp,Wg,Ep,Ko,If,Af,cn,H,Bp,nb,rb,ob,ib,sb,ab,cb,mp,gp,fb,db,vf,lb,hb,pb,yb,bp,mb,Of,Nn,gb,sa,bb,wb,xb,vp=Ce(()=>{js();zt();Wh();kf();ra();Tn();lp();pp();sn();yp=BigInt(0),Rn=BigInt(1),ia=BigInt(2),xp=BigInt(3),Wg=BigInt(5),Ep=BigInt(8),Ko=BigInt("0x7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffed"),If={p:Ko,n:BigInt("0x1000000000000000000000000000000014def9dea2f79cd65812631a5cf5d3ed"),h:Ep,a:BigInt("0x7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffec"),d:BigInt("0x52036cee2b6ffe738cc740797779e89800700a4d4141d8ab75eb4dca135978a3"),Gx:BigInt("0x216936d3cd6e53fec0a4e231fdd6dc5c692cc7609525a7b2c9562d608f25d51a"),Gy:BigInt("0x6666666666666666666666666666666666666666666666666666666666666658")};Af=BigInt("19681161376707505956807079304988542015446066515923890162744021073123829784752");cn=Xh(If,{uvRatio:Nf}),H=cn.Fp;Bp=cn.Fn;nb=Rf({}),rb=Rf({domain:Sp}),ob=Rf({domain:Sp,prehash:_n}),ib=jo({name:"FROST-ED25519-SHA512-v1",Point:cn,validatePoint:e=>{if(e.assertValidity(),!e.isTorsionFree())throw new RangeError("bad point: not torsion-free")},hash:_n,H2:""}),sb=(()=>{let e=Ko,t=n=>{let{pow_p_5_8:r,b2:o}=_f(n);return ze(ct(r,xp,e)*o,e)};return dp({P:e,type:"x25519",powPminus2:t,adjustScalarBytes:Tf,scalarMultBase:n=>{let r=ze(n,cn.Fn.ORDER);if(r===yp)return yp;let o=cn.BASE.multiply(r);return ze((o.Z+o.Y)*t(ze(o.Z-o.Y,e)),e)}})})(),ab=(Ko+xp)/Ep,cb=H.pow(ia,ab),mp=H.sqrt(H.neg(H.ONE)),gp=BigInt(486662);fb=Kh(H,H.neg(BigInt(486664)));db=na(cn,e=>ub(e[0]),{DST:"edwards25519_XMD:SHA-512_ELL2_RO_",encodeDST:"edwards25519_XMD:SHA-512_ELL2_NU_",p:Ko,m:1,k:128,expand:"xmd",hash:_n}),vf=Af,lb=BigInt("25063068953384623474111414158702152701244531502492656460079210482610430750235"),hb=BigInt("54469307008909316920995813868745141605393597292927456921205312896311721017578"),pb=BigInt("1159843021668779879193775521855586647937357759715417654439879720876111806838"),yb=BigInt("40440834346308536858101042469323190826248399146238708352240133220865137265952"),bp=e=>Nf(Rn,e),mb=BigInt("0x7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"),Of=e=>H.create(Tt(e)&mb);Nn=class e extends Xs{static BASE=new e(cn.BASE);static ZERO=new e(cn.ZERO);static Fp=H;static Fn=Bp;constructor(t){super(t)}static fromAffine(t){return new e(cn.fromAffine(t))}assertSame(t){if(!(t instanceof e))throw new Error("RistrettoPoint expected")}init(t){return new e(t)}static fromBytes(t){Ue(t,32);let{a:n,d:r}=If,o=Of(t);if(!Lo(H.toBytes(o),t)||H.isOdd(o))throw new Error("invalid ristretto255 encoding 1");let i=H.sqr(o),s=H.add(Rn,H.mulN(n,i)),a=H.sub(Rn,H.mulN(n,i)),c=H.sqr(s),d=H.sqr(a),u=H.sub(H.mulN(H.mulN(n,r),c),d),{isValid:l,value:f}=bp(H.mul(u,d)),h=H.mul(f,a),y=H.mul(H.mulN(f,h),u),g=H.mul(H.addN(o,o),h);H.isOdd(g)&&(g=H.neg(g));let b=H.mul(s,y),x=H.mul(g,b);if(!l||H.isOdd(x)||H.is0(b))throw new Error("invalid ristretto255 encoding 2");return new e(new cn(g,b,H.ONE,x))}static fromHex(t){return e.fromBytes(Ei(t))}toBytes(){let{X:t,Y:n,Z:r,T:o}=this.ep,i=H.mul(H.add(r,n),H.sub(r,n)),s=H.mul(t,n),a=H.sqr(s),{value:c}=bp(H.mul(i,a)),d=H.mul(c,i),u=H.mul(c,s),l=H.mul(H.mulN(d,u),o),f;if(H.isOdd(H.mul(o,l))){let y=H.mul(n,vf),g=H.mul(t,vf);t=y,n=g,f=H.mul(d,hb)}else f=u;H.isOdd(H.mul(t,l))&&(n=H.neg(n));let h=H.mul(H.subN(r,n),f);return H.isOdd(h)&&(h=H.neg(h)),H.toBytes(h)}equals(t){this.assertSame(t);let{X:n,Y:r}=this.ep,{X:o,Y:i}=t.ep,s=H.eql(H.mul(n,i),H.mul(r,o)),a=H.eql(H.mul(r,i),H.mul(n,o));return s||a}is0(){return this.equals(e.ZERO)}},gb=(Object.freeze(Nn.BASE),Object.freeze(Nn.ZERO),Object.freeze(Nn.prototype),Object.freeze(Nn),Object.freeze({Point:Nn})),sa=Object.freeze({Point:Nn,hashToCurve(e,t){let n=ea("ristretto255_XMD:SHA-512_R255MAP_RO_",t),r=Ws(e,n,64,_n,ta(t));return sa.deriveToCurve(r)},hashToScalar(e,t){let n=ea(Pi,t),r=Ws(e,n,64,_n,ta(t));return Bp.create(Tt(r))},deriveToCurve(e){Ue(e,64);let t=Of(e.subarray(0,32)),n=wp(t),r=Of(e.subarray(32,64)),o=wp(r);return new Nn(n.add(o))}}),bb=hp({name:"ristretto255-SHA512",Point:Nn,hash:_n,hashToGroup:sa.hashToCurve,hashToScalar:sa.hashToScalar}),wb=jo({name:"FROST-RISTRETTO255-SHA512-v1",Point:Nn,hash:_n}),xb=Object.freeze(["0100000000000000000000000000000000000000000000000000000000000000","c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a","0000000000000000000000000000000000000000000000000000000000000080","26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05","ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f","26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85","0000000000000000000000000000000000000000000000000000000000000000","c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa"])});var Op=Ie(zo=>{"use strict";Object.defineProperty(zo,"__esModule",{value:!0});zo.Ed25519=zo.Ed25519Keypair=void 0;var Uf=(vp(),vn(Ap)),aa=class e{static fromLibsodiumPrivkey(t){if(t.length!==64)throw new Error(`Unexpected key length ${t.length}. Must be 64.`);return new e(t.slice(0,32),t.slice(32,64))}privkey;pubkey;constructor(t,n){this.privkey=t,this.pubkey=n}toLibsodiumPrivkey(){return new Uint8Array([...this.privkey,...this.pubkey])}};zo.Ed25519Keypair=aa;var Mf=class{static async makeKeypair(t){let n=Uf.ed25519.getPublicKey(t);return new aa(t,n)}static async createSignature(t,n){return Uf.ed25519.sign(t,n.privkey)}static async verifySignature(t,n,r){return Uf.ed25519.verify(t,n,r)}};zo.Ed25519=Mf});var Cf=Ie(ca=>{"use strict";Object.defineProperty(ca,"__esModule",{value:!0});ca.Hmac=void 0;var Eb=zn(),Pf=class{blockSize;messageHasher;oKeyPad;iKeyPad;hash;constructor(t,n){let r=new t().blockSize;this.hash=i=>(0,Eb.fixUint8Array)(new t().update(i).digest());let o=n;if(o.length>r&&(o=this.hash(o)),o.length<r){let i=new Uint8Array(r-o.length);o=new Uint8Array([...o,...i])}this.oKeyPad=o.map(i=>i^92),this.iKeyPad=o.map(i=>i^54),this.messageHasher=new t,this.blockSize=r,this.update(this.iKeyPad)}update(t){return this.messageHasher.update(t),this}digest(){let t=this.messageHasher.digest();return this.hash(new Uint8Array([...this.oKeyPad,...t]))}};ca.Hmac=Pf});var Tp={};Dn(Tp,{Keccak:()=>da,_keccakP1600BI:()=>Vt,keccakP:()=>Sb,keccak_224:()=>_b,keccak_256:()=>Tb,keccak_384:()=>Nb,keccak_512:()=>Rb,sha3_224:()=>Ab,sha3_256:()=>vb,sha3_384:()=>Ob,sha3_512:()=>Ib,shake128:()=>Ub,shake128_32:()=>Pb,shake256:()=>Mb,shake256_64:()=>Cb});function Vt(e,t,n=24){let r,o,i,s,a,c,d,u,l,f,h,y,g,b,x,B,A,I,M,C,F,N,_,T,k,v;o=e[0]^e[10]^e[20]^e[30]^e[40],i=e[1]^e[11]^e[21]^e[31]^e[41],s=e[2]^e[12]^e[22]^e[32]^e[42],a=e[3]^e[13]^e[23]^e[33]^e[43],c=e[4]^e[14]^e[24]^e[34]^e[44],d=e[5]^e[15]^e[25]^e[35]^e[45],u=e[6]^e[16]^e[26]^e[36]^e[46],l=e[7]^e[17]^e[27]^e[37]^e[47],f=e[8]^e[18]^e[28]^e[38]^e[48],h=e[9]^e[19]^e[29]^e[39]^e[49];let X=24-n;for(let Z=X&-2;Z<24;Z++){if(Z<X)t.set(e);else{let R=e,E=t;y=W(a,1)^f,g=s^h,b=W(d,1)^o,x=c^i,B=W(l,1)^s,A=u^a,I=W(h,1)^c,M=f^d,C=W(i,1)^u,F=o^l,N=R[0]^y,_=W(R[12]^b,22),T=W(R[25]^A,22),k=W(R[37]^M,11),v=W(R[48]^C,7),r=N^_&T^fa[Z],E[0]=r,o=r,r=_^~T&k,E[2]=r,s=r,r=~T^(k|v),E[4]=r,c=r,r=k^v&N,E[6]=r,u=r,r=v^(N|_),E[8]=r,f=r,N=W(R[6]^I,14),_=W(R[18]^C,10),T=W(R[21]^g,2),k=W(R[33]^x,23),v=W(R[45]^A,31),r=N^_&T,E[10]=r,o^=r,r=_^(T|k),E[12]=r,s^=r,r=T^(~k|v),E[14]=r,c^=r,r=k^v&N,E[16]=r,u^=r,r=v^(N|_),E[18]=r,f^=r,N=W(R[3]^x,1),_=W(R[14]^B,3),T=W(R[27]^M,13),k=W(R[38]^C,4),v=W(R[40]^y,9),r=N^_&T,E[20]=r,o^=r,r=_^(T|k),E[22]=r,s^=r,r=T^k&v,E[24]=r,c^=r,r=k^(v|~N),E[26]=r,u^=r,r=v^(N|_),E[28]=r,f^=r,N=W(R[9]^F,14),_=W(R[10]^y,18),T=W(R[22]^b,5),k=W(R[35]^A,8),v=W(R[46]^I,28),r=N^(_|T),E[30]=r,o^=r,r=_^T&~k,E[32]=r,s^=r,r=T^k&v,E[34]=r,c^=r,r=k^(v|N),E[36]=r,u^=r,r=v^N&_,E[38]=r,f^=r,N=W(R[4]^B,31),_=W(R[17]^M,28),T=W(R[29]^F,20),k=W(R[31]^g,21),v=W(R[42]^b,1),r=N^_&T,E[40]=r,o^=r,r=_^(T|~k),E[42]=r,s^=r,r=T^(k|v),E[44]=r,c^=r,r=k^v&N,E[46]=r,u^=r,r=v^(N|_),E[48]=r,f^=r,N=R[1]^g,_=W(R[13]^x,22),T=W(R[24]^B,21),k=W(R[36]^I,10),v=W(R[49]^F,7),r=N^_&T^fa[Z+24],E[1]=r,i=r,r=_^~T&k,E[3]=r,a=r,r=~T^(k|v),E[5]=r,d=r,r=k^v&N,E[7]=r,l=r,r=v^(N|_),E[9]=r,h=r,N=W(R[7]^M,14),_=W(R[19]^F,10),T=W(R[20]^y,1),k=W(R[32]^b,22),v=W(R[44]^B,30),r=N^_&T,E[11]=r,i^=r,r=_^(T|k),E[13]=r,a^=r,r=T^(~k|v),E[15]=r,d^=r,r=k^v&N,E[17]=r,l^=r,r=v^(N|_),E[19]=r,h^=r,N=R[2]^b,_=W(R[15]^A,3),T=W(R[26]^I,12),k=W(R[39]^F,4),v=W(R[41]^g,9),r=N^_&T,E[21]=r,i^=r,r=_^(T|k),E[23]=r,a^=r,r=T^k&v,E[25]=r,d^=r,r=k^(v|~N),E[27]=r,l^=r,r=v^(N|_),E[29]=r,h^=r,N=W(R[8]^C,13),_=W(R[11]^g,18),T=W(R[23]^x,5),k=W(R[34]^B,7),v=W(R[47]^M,28),r=N^(_|T),E[31]=r,i^=r,r=_^T&~k,E[33]=r,a^=r,r=T^k&v,E[35]=r,d^=r,r=k^(v|N),E[37]=r,l^=r,r=v^N&_,E[39]=r,h^=r,N=W(R[5]^A,31),_=W(R[16]^I,27),T=W(R[28]^C,19),k=W(R[30]^y,20),v=W(R[43]^x,1),r=N^_&T,E[41]=r,i^=r,r=_^(T|~k),E[43]=r,a^=r,r=T^(k|v),E[45]=r,d^=r,r=k^v&N,E[47]=r,l^=r,r=v^(N|_),E[49]=r,h^=r}Z++;{let R=t,E=e;y=W(a,1)^f,g=s^h,b=W(d,1)^o,x=c^i,B=W(l,1)^s,A=u^a,I=W(h,1)^c,M=f^d,C=W(i,1)^u,F=o^l,N=R[0]^y,_=W(R[12]^b,22),T=W(R[25]^A,22),k=W(R[37]^M,11),v=W(R[48]^C,7),r=N^_&T^fa[Z],E[0]=r,o=r,r=_^~T&k,E[2]=r,s=r,r=~T^(k|v),E[4]=r,c=r,r=k^v&N,E[6]=r,u=r,r=v^(N|_),E[8]=r,f=r,N=W(R[6]^I,14),_=W(R[18]^C,10),T=W(R[21]^g,2),k=W(R[33]^x,23),v=W(R[45]^A,31),r=N^_&T,E[10]=r,o^=r,r=_^(T|k),E[12]=r,s^=r,r=T^(~k|v),E[14]=r,c^=r,r=k^v&N,E[16]=r,u^=r,r=v^(N|_),E[18]=r,f^=r,N=W(R[3]^x,1),_=W(R[14]^B,3),T=W(R[27]^M,13),k=W(R[38]^C,4),v=W(R[40]^y,9),r=N^_&T,E[20]=r,o^=r,r=_^(T|k),E[22]=r,s^=r,r=T^k&v,E[24]=r,c^=r,r=k^(v|~N),E[26]=r,u^=r,r=v^(N|_),E[28]=r,f^=r,N=W(R[9]^F,14),_=W(R[10]^y,18),T=W(R[22]^b,5),k=W(R[35]^A,8),v=W(R[46]^I,28),r=N^(_|T),E[30]=r,o^=r,r=_^T&~k,E[32]=r,s^=r,r=T^k&v,E[34]=r,c^=r,r=k^(v|N),E[36]=r,u^=r,r=v^N&_,E[38]=r,f^=r,N=W(R[4]^B,31),_=W(R[17]^M,28),T=W(R[29]^F,20),k=W(R[31]^g,21),v=W(R[42]^b,1),r=N^_&T,E[40]=r,o^=r,r=_^(T|~k),E[42]=r,s^=r,r=T^(k|v),E[44]=r,c^=r,r=k^v&N,E[46]=r,u^=r,r=v^(N|_),E[48]=r,f^=r,N=R[1]^g,_=W(R[13]^x,22),T=W(R[24]^B,21),k=W(R[36]^I,10),v=W(R[49]^F,7),r=N^_&T^fa[Z+24],E[1]=r,i=r,r=_^~T&k,E[3]=r,a=r,r=~T^(k|v),E[5]=r,d=r,r=k^v&N,E[7]=r,l=r,r=v^(N|_),E[9]=r,h=r,N=W(R[7]^M,14),_=W(R[19]^F,10),T=W(R[20]^y,1),k=W(R[32]^b,22),v=W(R[44]^B,30),r=N^_&T,E[11]=r,i^=r,r=_^(T|k),E[13]=r,a^=r,r=T^(~k|v),E[15]=r,d^=r,r=k^v&N,E[17]=r,l^=r,r=v^(N|_),E[19]=r,h^=r,N=R[2]^b,_=W(R[15]^A,3),T=W(R[26]^I,12),k=W(R[39]^F,4),v=W(R[41]^g,9),r=N^_&T,E[21]=r,i^=r,r=_^(T|k),E[23]=r,a^=r,r=T^k&v,E[25]=r,d^=r,r=k^(v|~N),E[27]=r,l^=r,r=v^(N|_),E[29]=r,h^=r,N=W(R[8]^C,13),_=W(R[11]^g,18),T=W(R[23]^x,5),k=W(R[34]^B,7),v=W(R[47]^M,28),r=N^(_|T),E[31]=r,i^=r,r=_^T&~k,E[33]=r,a^=r,r=T^k&v,E[35]=r,d^=r,r=k^(v|N),E[37]=r,l^=r,r=v^N&_,E[39]=r,h^=r,N=W(R[5]^A,31),_=W(R[16]^I,27),T=W(R[28]^C,19),k=W(R[30]^y,20),v=W(R[43]^x,1),r=N^_&T,E[41]=r,i^=r,r=_^(T|~k),E[43]=r,a^=r,r=T^(k|v),E[45]=r,d^=r,r=k^v&N,E[47]=r,l^=r,r=v^(N|_),E[49]=r,h^=r}}}function ua(e){let t=(e^e>>>1)&572662306;return e^=t^t<<1,t=(e^e>>>2)&202116108,e^=t^t<<2,t=(e^e>>>4)&15728880,e^=t^t<<4,t=(e^e>>>8)&65280,e^t^t<<8}function Ip(e){let t=(e^e>>>8)&65280;return e^=t^t<<8,t=(e^e>>>4)&15728880,e^=t^t<<4,t=(e^e>>>2)&202116108,e^=t^t<<2,t=(e^e>>>1)&572662306,e^t^t<<1}function Ff(e,t){for(let n=0;n<t;n+=2){let r=ua(e[n]),o=ua(e[n+1]);e[n]=r&65535|o<<16,e[n+1]=r>>>16|o&4294901760}}function qf(e,t){for(let n=0;n<t;n+=2){let r=e[n],o=e[n+1];e[n]=Ip(r&65535|o<<16),e[n+1]=Ip(r>>>16|o&4294901760)}}function Vo(e){e[2]=~e[2],e[3]=~e[3],e[14]=~e[14],e[15]=~e[15],e[16]=~e[16],e[17]=~e[17],e[28]=~e[28],e[29]=~e[29],e[34]=~e[34],e[35]=~e[35],e[44]=~e[44],e[45]=~e[45]}function Hf(){for(let e=0;e<50;e++)la[e]=0}function jf(e,t){Ff(e,50),Vo(e),Vt(e,la,t),Vo(e),qf(e,50),Hf()}function _p(e,t,n,r,o,i){Ff(e,50),Vo(e);for(let s=0;s<r;s++,n+=o){for(let a=0;a<o;a+=2){let c=ua(t[n+a]),d=ua(t[n+a+1]);e[a]^=c&65535|d<<16,e[a+1]^=c>>>16|d&4294901760}Vt(e,la,i)}Vo(e),qf(e,50),Hf()}function Sb(e,t=24){if(!(e instanceof Uint32Array))throw new TypeError('"s" expected Uint32Array(50), got type='+typeof e);if(e.length!==50)throw new RangeError('"s" expected Uint32Array(50), got length='+e.length);Lf(t),jf(ko(e),t)}function kb(e,t,n,r,o,i,s,a){for(let l=0;l<t;l++)i[l]=e[l];i[t]^=n;let c=(t>>>3)+1<<1,d=t>=r-8;d&&(i[r-1]^=128),yn(s),Ff(a,c),d||(a[(r>>>2)-1]=-2147483648),Vo(a),Vt(a,la,24),Vo(a),qf(a,o+7>>>3<<1),yn(s),Hf();let u=new Uint8Array(o);for(let l=0;l<o;l++)u[l]=i[l];return u}var fa,W,la,Bb,Lf,da,Df,Mr,Ab,vb,Ob,Ib,_b,Tb,Nb,Rb,ha,Ub,Mb,Pb,Cb,Kf=Ce(()=>{zt();fa=(()=>{let e=new Int32Array(48);for(let t=0,n=1;t<24;t++)for(let r=0;r<7;r++)n=(n<<1^(n>>7)*113)&255,n&2&&(r===0?e[t]^=1:e[t+24]^=1<<(1<<r-1)-1);return e})(),W=(e,t)=>e<<t|e>>>32-t;la=new Int32Array(50);Bb=Uint8Array.prototype.set,Lf=e=>{if(qe(e,"rounds"),e<1||e>24)throw new Error('"rounds" expected integer 1..24')};da=class e{state;pos=0;posOut=0;finished=!1;state32;stateI32;stateI32Src;destroyed=!1;blockLen;suffix;outputLen;canXOF;enableXOF=!1;rounds;constructor(t,n,r,o=!1,i=24){if(qe(t,"blockLen"),qe(n,"suffix"),qe(i,"rounds"),Eo(o,"enableXOF"),this.blockLen=t,this.suffix=n,this.outputLen=r,this.enableXOF=o,this.canXOF=o,this.rounds=i,qe(r,"outputLen"),!(0<t&&t<200))throw new Error('"blockLen" must be 1..199');let s=new ArrayBuffer(200);this.state=new Uint8Array(s),this.state32=this.stateI32Src=new Uint32Array(s),this.stateI32=new Int32Array(s)}clone(){return this._cloneInto()}keccak(){let{state32:t,rounds:n}=this;this.stateI32Src!==t&&(this.stateI32=ko(t),this.stateI32Src=t),Lf(n),yn(t),jf(this.stateI32,n),yn(t),this.posOut=0,this.pos=0}update(t){Ut(this),Ue(t);let{blockLen:n,state:r,state32:o}=this,i=t.length,s=n%4===0&&t.byteOffset%4===0,a=n>>>2,c=s&&i>=n?ko(t):void 0,d=Ar&&n%8===0&&this.keccak===e.prototype.keccak;for(let u=0;u<i;){if(c!==void 0&&this.pos===0&&u%4===0&&i-u>=n){this.stateI32Src!==o&&(this.stateI32=ko(o),this.stateI32Src=o);let f=this.stateI32,h=Math.floor((i-u)/n);if(d&&h>=2){Lf(this.rounds),_p(f,c,u/4,h,a,this.rounds),u+=h*n,this.posOut=0;continue}for(let y=0,g=u/4;y<a;y++)f[y]^=c[g+y];u+=n,this.pos=n,this.keccak();continue}let l=Math.min(n-this.pos,i-u);for(let f=0;f<l;f++)r[this.pos++]^=t[u++];this.pos===n&&this.keccak()}return this}finish(){if(this.finished)return;this.finished=!0;let{state:t,suffix:n,pos:r,blockLen:o}=this;t[r]^=n,(n&128)!==0&&r===o-1&&this.keccak(),t[o-1]^=128,this.keccak()}writeInto(t,n){Ut(this,!1),Ue(t),this.finish();let r=this.state,{blockLen:o}=this;for(let i=0,s=n??t.length;i<s;){this.posOut>=o&&this.keccak();let a=Math.min(o-this.posOut,s-i);Bb.call(t,r.subarray(this.posOut,this.posOut+a),i),this.posOut+=a,i+=a}return t}xofInto(t){if(!this.enableXOF)throw new Error("XOF is not enabled");return this.writeInto(t)}xof(t){return this.xofInto(new Uint8Array(kr(t,"bytes")))}digestInto(t){if(ir(t,this),this.finished)throw new Error("digest() was already called");this.writeInto(t,this.outputLen),this.destroy()}digest(){return Ut(this),us(this)}destroy(){this.destroyed=!0,this.state.fill(0)}_cloneInto(t){let{blockLen:n,suffix:r,outputLen:o,rounds:i,enableXOF:s}=this;return t||=new e(n,r,o,s,i),t.blockLen=n,t.state32.set(this.state32),t.pos=this.pos,t.posOut=this.posOut,t.finished=this.finished,t.rounds=i,t.suffix=r,t.outputLen=o,t.enableXOF=s,t.canXOF=this.canXOF,t.destroyed=this.destroyed,t}};Df=class e{state;pos=0;posOut=0;finished=!1;state32;stateI32;destroyed=!1;blockLen;suffix;outputLen;canXOF=!1;constructor(t,n,r){this.blockLen=t,this.suffix=n,this.outputLen=r;let o=new ArrayBuffer(200);this.state=new Uint8Array(o),this.state32=new Uint32Array(o),this.stateI32=new Int32Array(o)}clone(){return this._cloneInto()}keccak(){let{state32:t}=this;yn(t),jf(this.stateI32,24),yn(t),this.posOut=0,this.pos=0}update(t){Ut(this),Ue(t);let{blockLen:n,state:r,stateI32:o}=this,i=t.length,s=n>>>2,a=t.byteOffset%4===0&&i>=n?ko(t):void 0;for(let c=0;c<i;){if(a!==void 0&&this.pos===0&&c%4===0&&i-c>=n){let u=Math.floor((i-c)/n);if(Ar&&u>=2){_p(o,a,c/4,u,s,24),c+=u*n,this.posOut=0;continue}for(let l=0,f=c/4;l<s;l++)o[l]^=a[f+l];c+=n,this.keccak();continue}let d=Math.min(n-this.pos,i-c);for(let u=0;u<d;u++)r[this.pos++]^=t[c++];this.pos===n&&this.keccak()}return this}digestInto(t){Ut(this),ir(t,this),this.finished=!0;let{state:n,suffix:r,pos:o,blockLen:i,outputLen:s}=this;n[o]^=r,n[i-1]^=128,this.keccak();for(let a=0;a<s;a++)t[a]=n[a];this.destroy()}digest(){Ut(this);let t=new Uint8Array(this.outputLen);return this.digestInto(t),t}destroy(){this.destroyed=!0,this.state.fill(0)}_cloneInto(t){let{blockLen:n,suffix:r,outputLen:o}=this;return t||=new e(n,r,o),t.blockLen=n,t.state32.set(this.state32),t.pos=this.pos,t.posOut=this.posOut,t.finished=this.finished,t.suffix=r,t.outputLen=o,t.destroyed=this.destroyed,t}},Mr=(e,t,n,r)=>{let o=Kt(()=>new Df(t,e,n),r),i=new ArrayBuffer(200),s=new Uint8Array(i),a=new Uint32Array(i),c=new Int32Array(i),d=!1,u=(l,f)=>{let h=!d,y=h?i:new ArrayBuffer(200),g=h?s:new Uint8Array(y),b=h?a:new Uint32Array(y),x=h?c:new Int32Array(y);h&&(d=!0);try{return kb(l,f,e,t,n,g,b,x)}finally{for(let B=0;B<50;B++)x[B]=0;h&&(d=!1)}};return vr(o,t-1,u)},Ab=Mr(6,144,28,Pt(7)),vb=Mr(6,136,32,Pt(8)),Ob=Mr(6,104,48,Pt(9)),Ib=Mr(6,72,64,Pt(10)),_b=Mr(1,144,28),Tb=Mr(1,136,32),Nb=Mr(1,104,48),Rb=Mr(1,72,64),ha=(e,t,n,r={})=>Il((o={})=>(o=vo({},o,"opts",["dkLen"]),new da(t,e,o.dkLen===void 0?n:o.dkLen,!0)),r),Ub=ha(31,168,16,Pt(11)),Mb=ha(31,136,32,Pt(12)),Pb=ha(31,168,32,Pt(11)),Cb=ha(31,136,64,Pt(12))});var pa=Ie(zf=>{"use strict";Object.defineProperty(zf,"__esModule",{value:!0});zf.toRealUint8Array=Lb;function Lb(e){return e instanceof Uint8Array?e:Uint8Array.from(e)}});var Np=Ie(Ci=>{"use strict";Object.defineProperty(Ci,"__esModule",{value:!0});Ci.Keccak256=void 0;Ci.keccak256=Hb;var Db=zn(),Fb=(Kf(),vn(Tp)),qb=pa(),ya=class{blockSize=512/8;impl=Fb.keccak_256.create();constructor(t){t&&this.update(t)}update(t){return this.impl.update((0,qb.toRealUint8Array)(t)),this}digest(){return(0,Db.fixUint8Array)(this.impl.digest())}};Ci.Keccak256=ya;function Hb(e){return new ya(e).digest()}});var Rp=Ie(ma=>{"use strict";Object.defineProperty(ma,"__esModule",{value:!0});ma.Random=void 0;var Vf=class{static getBytes(t){let n=new Uint8Array(t);return globalThis.crypto.getRandomValues(n),n}};ma.Random=Vf});var Cp={};Dn(Cp,{_MD5:()=>Sa,_RIPEMD160:()=>ka,_SHA1:()=>Ba,md5:()=>Kb,ripemd160:()=>Zb,sha1:()=>jb});function zb(e,t,n){e[t]=n,e[t+1]=n>>>8,e[t+2]=n>>>16,e[t+3]=n>>>24}function Gf(e,t){let n=e[0],r=n,o=e[1],i=o,s=e[2],a=s,c=e[3],d=c,u=e[4],l=u,f,h;f=(n+t[0]|0)+(o^(s^c))|0,h=(f<<11|f>>>21)+u|0,n=u,u=c,c=s<<10|s>>>22,s=o,o=h,f=((r+1352829926|0)+t[5]|0)+(i^(a|~d))|0,h=(f<<8|f>>>24)+l|0,r=l,l=d,d=a<<10|a>>>22,a=i,i=h,f=(n+t[1]|0)+(o^(s^c))|0,h=(f<<14|f>>>18)+u|0,n=u,u=c,c=s<<10|s>>>22,s=o,o=h,f=((r+1352829926|0)+t[14]|0)+(i^(a|~d))|0,h=(f<<9|f>>>23)+l|0,r=l,l=d,d=a<<10|a>>>22,a=i,i=h,f=(n+t[2]|0)+(o^(s^c))|0,h=(f<<15|f>>>17)+u|0,n=u,u=c,c=s<<10|s>>>22,s=o,o=h,f=((r+1352829926|0)+t[7]|0)+(i^(a|~d))|0,h=(f<<9|f>>>23)+l|0,r=l,l=d,d=a<<10|a>>>22,a=i,i=h,f=(n+t[3]|0)+(o^(s^c))|0,h=(f<<12|f>>>20)+u|0,n=u,u=c,c=s<<10|s>>>22,s=o,o=h,f=((r+1352829926|0)+t[0]|0)+(i^(a|~d))|0,h=(f<<11|f>>>21)+l|0,r=l,l=d,d=a<<10|a>>>22,a=i,i=h,f=(n+t[4]|0)+(o^(s^c))|0,h=(f<<5|f>>>27)+u|0,n=u,u=c,c=s<<10|s>>>22,s=o,o=h,f=((r+1352829926|0)+t[9]|0)+(i^(a|~d))|0,h=(f<<13|f>>>19)+l|0,r=l,l=d,d=a<<10|a>>>22,a=i,i=h,f=(n+t[5]|0)+(o^(s^c))|0,h=(f<<8|f>>>24)+u|0,n=u,u=c,c=s<<10|s>>>22,s=o,o=h,f=((r+1352829926|0)+t[2]|0)+(i^(a|~d))|0,h=(f<<15|f>>>17)+l|0,r=l,l=d,d=a<<10|a>>>22,a=i,i=h,f=(n+t[6]|0)+(o^(s^c))|0,h=(f<<7|f>>>25)+u|0,n=u,u=c,c=s<<10|s>>>22,s=o,o=h,f=((r+1352829926|0)+t[11]|0)+(i^(a|~d))|0,h=(f<<15|f>>>17)+l|0,r=l,l=d,d=a<<10|a>>>22,a=i,i=h,f=(n+t[7]|0)+(o^(s^c))|0,h=(f<<9|f>>>23)+u|0,n=u,u=c,c=s<<10|s>>>22,s=o,o=h,f=((r+1352829926|0)+t[4]|0)+(i^(a|~d))|0,h=(f<<5|f>>>27)+l|0,r=l,l=d,d=a<<10|a>>>22,a=i,i=h,f=(n+t[8]|0)+(o^(s^c))|0,h=(f<<11|f>>>21)+u|0,n=u,u=c,c=s<<10|s>>>22,s=o,o=h,f=((r+1352829926|0)+t[13]|0)+(i^(a|~d))|0,h=(f<<7|f>>>25)+l|0,r=l,l=d,d=a<<10|a>>>22,a=i,i=h,f=(n+t[9]|0)+(o^(s^c))|0,h=(f<<13|f>>>19)+u|0,n=u,u=c,c=s<<10|s>>>22,s=o,o=h,f=((r+1352829926|0)+t[6]|0)+(i^(a|~d))|0,h=(f<<7|f>>>25)+l|0,r=l,l=d,d=a<<10|a>>>22,a=i,i=h,f=(n+t[10]|0)+(o^(s^c))|0,h=(f<<14|f>>>18)+u|0,n=u,u=c,c=s<<10|s>>>22,s=o,o=h,f=((r+1352829926|0)+t[15]|0)+(i^(a|~d))|0,h=(f<<8|f>>>24)+l|0,r=l,l=d,d=a<<10|a>>>22,a=i,i=h,f=(n+t[11]|0)+(o^(s^c))|0,h=(f<<15|f>>>17)+u|0,n=u,u=c,c=s<<10|s>>>22,s=o,o=h,f=((r+1352829926|0)+t[8]|0)+(i^(a|~d))|0,h=(f<<11|f>>>21)+l|0,r=l,l=d,d=a<<10|a>>>22,a=i,i=h,f=(n+t[12]|0)+(o^(s^c))|0,h=(f<<6|f>>>26)+u|0,n=u,u=c,c=s<<10|s>>>22,s=o,o=h,f=((r+1352829926|0)+t[1]|0)+(i^(a|~d))|0,h=(f<<14|f>>>18)+l|0,r=l,l=d,d=a<<10|a>>>22,a=i,i=h,f=(n+t[13]|0)+(o^(s^c))|0,h=(f<<7|f>>>25)+u|0,n=u,u=c,c=s<<10|s>>>22,s=o,o=h,f=((r+1352829926|0)+t[10]|0)+(i^(a|~d))|0,h=(f<<14|f>>>18)+l|0,r=l,l=d,d=a<<10|a>>>22,a=i,i=h,f=(n+t[14]|0)+(o^(s^c))|0,h=(f<<9|f>>>23)+u|0,n=u,u=c,c=s<<10|s>>>22,s=o,o=h,f=((r+1352829926|0)+t[3]|0)+(i^(a|~d))|0,h=(f<<12|f>>>20)+l|0,r=l,l=d,d=a<<10|a>>>22,a=i,i=h,f=(n+t[15]|0)+(o^(s^c))|0,h=(f<<8|f>>>24)+u|0,n=u,u=c,c=s<<10|s>>>22,s=o,o=h,f=((r+1352829926|0)+t[12]|0)+(i^(a|~d))|0,h=(f<<6|f>>>26)+l|0,r=l,l=d,d=a<<10|a>>>22,a=i,i=h,f=((n+1518500249|0)+t[7]|0)+(c^o&(s^c))|0,h=(f<<7|f>>>25)+u|0,n=u,u=c,c=s<<10|s>>>22,s=o,o=h,f=((r+1548603684|0)+t[6]|0)+(i&d|a&~d)|0,h=(f<<9|f>>>23)+l|0,r=l,l=d,d=a<<10|a>>>22,a=i,i=h,f=((n+1518500249|0)+t[4]|0)+(c^o&(s^c))|0,h=(f<<6|f>>>26)+u|0,n=u,u=c,c=s<<10|s>>>22,s=o,o=h,f=((r+1548603684|0)+t[11]|0)+(i&d|a&~d)|0,h=(f<<13|f>>>19)+l|0,r=l,l=d,d=a<<10|a>>>22,a=i,i=h,f=((n+1518500249|0)+t[13]|0)+(c^o&(s^c))|0,h=(f<<8|f>>>24)+u|0,n=u,u=c,c=s<<10|s>>>22,s=o,o=h,f=((r+1548603684|0)+t[3]|0)+(i&d|a&~d)|0,h=(f<<15|f>>>17)+l|0,r=l,l=d,d=a<<10|a>>>22,a=i,i=h,f=((n+1518500249|0)+t[1]|0)+(c^o&(s^c))|0,h=(f<<13|f>>>19)+u|0,n=u,u=c,c=s<<10|s>>>22,s=o,o=h,f=((r+1548603684|0)+t[7]|0)+(i&d|a&~d)|0,h=(f<<7|f>>>25)+l|0,r=l,l=d,d=a<<10|a>>>22,a=i,i=h,f=((n+1518500249|0)+t[10]|0)+(c^o&(s^c))|0,h=(f<<11|f>>>21)+u|0,n=u,u=c,c=s<<10|s>>>22,s=o,o=h,f=((r+1548603684|0)+t[0]|0)+(i&d|a&~d)|0,h=(f<<12|f>>>20)+l|0,r=l,l=d,d=a<<10|a>>>22,a=i,i=h,f=((n+1518500249|0)+t[6]|0)+(c^o&(s^c))|0,h=(f<<9|f>>>23)+u|0,n=u,u=c,c=s<<10|s>>>22,s=o,o=h,f=((r+1548603684|0)+t[13]|0)+(i&d|a&~d)|0,h=(f<<8|f>>>24)+l|0,r=l,l=d,d=a<<10|a>>>22,a=i,i=h,f=((n+1518500249|0)+t[15]|0)+(c^o&(s^c))|0,h=(f<<7|f>>>25)+u|0,n=u,u=c,c=s<<10|s>>>22,s=o,o=h,f=((r+1548603684|0)+t[5]|0)+(i&d|a&~d)|0,h=(f<<9|f>>>23)+l|0,r=l,l=d,d=a<<10|a>>>22,a=i,i=h,f=((n+1518500249|0)+t[3]|0)+(c^o&(s^c))|0,h=(f<<15|f>>>17)+u|0,n=u,u=c,c=s<<10|s>>>22,s=o,o=h,f=((r+1548603684|0)+t[10]|0)+(i&d|a&~d)|0,h=(f<<11|f>>>21)+l|0,r=l,l=d,d=a<<10|a>>>22,a=i,i=h,f=((n+1518500249|0)+t[12]|0)+(c^o&(s^c))|0,h=(f<<7|f>>>25)+u|0,n=u,u=c,c=s<<10|s>>>22,s=o,o=h,f=((r+1548603684|0)+t[14]|0)+(i&d|a&~d)|0,h=(f<<7|f>>>25)+l|0,r=l,l=d,d=a<<10|a>>>22,a=i,i=h,f=((n+1518500249|0)+t[0]|0)+(c^o&(s^c))|0,h=(f<<12|f>>>20)+u|0,n=u,u=c,c=s<<10|s>>>22,s=o,o=h,f=((r+1548603684|0)+t[15]|0)+(i&d|a&~d)|0,h=(f<<7|f>>>25)+l|0,r=l,l=d,d=a<<10|a>>>22,a=i,i=h,f=((n+1518500249|0)+t[9]|0)+(c^o&(s^c))|0,h=(f<<15|f>>>17)+u|0,n=u,u=c,c=s<<10|s>>>22,s=o,o=h,f=((r+1548603684|0)+t[8]|0)+(i&d|a&~d)|0,h=(f<<12|f>>>20)+l|0,r=l,l=d,d=a<<10|a>>>22,a=i,i=h,f=((n+1518500249|0)+t[5]|0)+(c^o&(s^c))|0,h=(f<<9|f>>>23)+u|0,n=u,u=c,c=s<<10|s>>>22,s=o,o=h,f=((r+1548603684|0)+t[12]|0)+(i&d|a&~d)|0,h=(f<<7|f>>>25)+l|0,r=l,l=d,d=a<<10|a>>>22,a=i,i=h,f=((n+1518500249|0)+t[2]|0)+(c^o&(s^c))|0,h=(f<<11|f>>>21)+u|0,n=u,u=c,c=s<<10|s>>>22,s=o,o=h,f=((r+1548603684|0)+t[4]|0)+(i&d|a&~d)|0,h=(f<<6|f>>>26)+l|0,r=l,l=d,d=a<<10|a>>>22,a=i,i=h,f=((n+1518500249|0)+t[14]|0)+(c^o&(s^c))|0,h=(f<<7|f>>>25)+u|0,n=u,u=c,c=s<<10|s>>>22,s=o,o=h,f=((r+1548603684|0)+t[9]|0)+(i&d|a&~d)|0,h=(f<<15|f>>>17)+l|0,r=l,l=d,d=a<<10|a>>>22,a=i,i=h,f=((n+1518500249|0)+t[11]|0)+(c^o&(s^c))|0,h=(f<<13|f>>>19)+u|0,n=u,u=c,c=s<<10|s>>>22,s=o,o=h,f=((r+1548603684|0)+t[1]|0)+(i&d|a&~d)|0,h=(f<<13|f>>>19)+l|0,r=l,l=d,d=a<<10|a>>>22,a=i,i=h,f=((n+1518500249|0)+t[8]|0)+(c^o&(s^c))|0,h=(f<<12|f>>>20)+u|0,n=u,u=c,c=s<<10|s>>>22,s=o,o=h,f=((r+1548603684|0)+t[2]|0)+(i&d|a&~d)|0,h=(f<<11|f>>>21)+l|0,r=l,l=d,d=a<<10|a>>>22,a=i,i=h,f=((n+1859775393|0)+t[3]|0)+((o|~s)^c)|0,h=(f<<11|f>>>21)+u|0,n=u,u=c,c=s<<10|s>>>22,s=o,o=h,f=((r+1836072691|0)+t[15]|0)+((i|~a)^d)|0,h=(f<<9|f>>>23)+l|0,r=l,l=d,d=a<<10|a>>>22,a=i,i=h,f=((n+1859775393|0)+t[10]|0)+((o|~s)^c)|0,h=(f<<13|f>>>19)+u|0,n=u,u=c,c=s<<10|s>>>22,s=o,o=h,f=((r+1836072691|0)+t[5]|0)+((i|~a)^d)|0,h=(f<<7|f>>>25)+l|0,r=l,l=d,d=a<<10|a>>>22,a=i,i=h,f=((n+1859775393|0)+t[14]|0)+((o|~s)^c)|0,h=(f<<6|f>>>26)+u|0,n=u,u=c,c=s<<10|s>>>22,s=o,o=h,f=((r+1836072691|0)+t[1]|0)+((i|~a)^d)|0,h=(f<<15|f>>>17)+l|0,r=l,l=d,d=a<<10|a>>>22,a=i,i=h,f=((n+1859775393|0)+t[4]|0)+((o|~s)^c)|0,h=(f<<7|f>>>25)+u|0,n=u,u=c,c=s<<10|s>>>22,s=o,o=h,f=((r+1836072691|0)+t[3]|0)+((i|~a)^d)|0,h=(f<<11|f>>>21)+l|0,r=l,l=d,d=a<<10|a>>>22,a=i,i=h,f=((n+1859775393|0)+t[9]|0)+((o|~s)^c)|0,h=(f<<14|f>>>18)+u|0,n=u,u=c,c=s<<10|s>>>22,s=o,o=h,f=((r+1836072691|0)+t[7]|0)+((i|~a)^d)|0,h=(f<<8|f>>>24)+l|0,r=l,l=d,d=a<<10|a>>>22,a=i,i=h,f=((n+1859775393|0)+t[15]|0)+((o|~s)^c)|0,h=(f<<9|f>>>23)+u|0,n=u,u=c,c=s<<10|s>>>22,s=o,o=h,f=((r+1836072691|0)+t[14]|0)+((i|~a)^d)|0,h=(f<<6|f>>>26)+l|0,r=l,l=d,d=a<<10|a>>>22,a=i,i=h,f=((n+1859775393|0)+t[8]|0)+((o|~s)^c)|0,h=(f<<13|f>>>19)+u|0,n=u,u=c,c=s<<10|s>>>22,s=o,o=h,f=((r+1836072691|0)+t[6]|0)+((i|~a)^d)|0,h=(f<<6|f>>>26)+l|0,r=l,l=d,d=a<<10|a>>>22,a=i,i=h,f=((n+1859775393|0)+t[1]|0)+((o|~s)^c)|0,h=(f<<15|f>>>17)+u|0,n=u,u=c,c=s<<10|s>>>22,s=o,o=h,f=((r+1836072691|0)+t[9]|0)+((i|~a)^d)|0,h=(f<<14|f>>>18)+l|0,r=l,l=d,d=a<<10|a>>>22,a=i,i=h,f=((n+1859775393|0)+t[2]|0)+((o|~s)^c)|0,h=(f<<14|f>>>18)+u|0,n=u,u=c,c=s<<10|s>>>22,s=o,o=h,f=((r+1836072691|0)+t[11]|0)+((i|~a)^d)|0,h=(f<<12|f>>>20)+l|0,r=l,l=d,d=a<<10|a>>>22,a=i,i=h,f=((n+1859775393|0)+t[7]|0)+((o|~s)^c)|0,h=(f<<8|f>>>24)+u|0,n=u,u=c,c=s<<10|s>>>22,s=o,o=h,f=((r+1836072691|0)+t[8]|0)+((i|~a)^d)|0,h=(f<<13|f>>>19)+l|0,r=l,l=d,d=a<<10|a>>>22,a=i,i=h,f=((n+1859775393|0)+t[0]|0)+((o|~s)^c)|0,h=(f<<13|f>>>19)+u|0,n=u,u=c,c=s<<10|s>>>22,s=o,o=h,f=((r+1836072691|0)+t[12]|0)+((i|~a)^d)|0,h=(f<<5|f>>>27)+l|0,r=l,l=d,d=a<<10|a>>>22,a=i,i=h,f=((n+1859775393|0)+t[6]|0)+((o|~s)^c)|0,h=(f<<6|f>>>26)+u|0,n=u,u=c,c=s<<10|s>>>22,s=o,o=h,f=((r+1836072691|0)+t[2]|0)+((i|~a)^d)|0,h=(f<<14|f>>>18)+l|0,r=l,l=d,d=a<<10|a>>>22,a=i,i=h,f=((n+1859775393|0)+t[13]|0)+((o|~s)^c)|0,h=(f<<5|f>>>27)+u|0,n=u,u=c,c=s<<10|s>>>22,s=o,o=h,f=((r+1836072691|0)+t[10]|0)+((i|~a)^d)|0,h=(f<<13|f>>>19)+l|0,r=l,l=d,d=a<<10|a>>>22,a=i,i=h,f=((n+1859775393|0)+t[11]|0)+((o|~s)^c)|0,h=(f<<12|f>>>20)+u|0,n=u,u=c,c=s<<10|s>>>22,s=o,o=h,f=((r+1836072691|0)+t[0]|0)+((i|~a)^d)|0,h=(f<<13|f>>>19)+l|0,r=l,l=d,d=a<<10|a>>>22,a=i,i=h,f=((n+1859775393|0)+t[5]|0)+((o|~s)^c)|0,h=(f<<7|f>>>25)+u|0,n=u,u=c,c=s<<10|s>>>22,s=o,o=h,f=((r+1836072691|0)+t[4]|0)+((i|~a)^d)|0,h=(f<<7|f>>>25)+l|0,r=l,l=d,d=a<<10|a>>>22,a=i,i=h,f=((n+1859775393|0)+t[12]|0)+((o|~s)^c)|0,h=(f<<5|f>>>27)+u|0,n=u,u=c,c=s<<10|s>>>22,s=o,o=h,f=((r+1836072691|0)+t[13]|0)+((i|~a)^d)|0,h=(f<<5|f>>>27)+l|0,r=l,l=d,d=a<<10|a>>>22,a=i,i=h,f=((n+-1894007588|0)+t[1]|0)+(o&c|s&~c)|0,h=(f<<11|f>>>21)+u|0,n=u,u=c,c=s<<10|s>>>22,s=o,o=h,f=((r+2053994217|0)+t[8]|0)+(d^i&(a^d))|0,h=(f<<15|f>>>17)+l|0,r=l,l=d,d=a<<10|a>>>22,a=i,i=h,f=((n+-1894007588|0)+t[9]|0)+(o&c|s&~c)|0,h=(f<<12|f>>>20)+u|0,n=u,u=c,c=s<<10|s>>>22,s=o,o=h,f=((r+2053994217|0)+t[6]|0)+(d^i&(a^d))|0,h=(f<<5|f>>>27)+l|0,r=l,l=d,d=a<<10|a>>>22,a=i,i=h,f=((n+-1894007588|0)+t[11]|0)+(o&c|s&~c)|0,h=(f<<14|f>>>18)+u|0,n=u,u=c,c=s<<10|s>>>22,s=o,o=h,f=((r+2053994217|0)+t[4]|0)+(d^i&(a^d))|0,h=(f<<8|f>>>24)+l|0,r=l,l=d,d=a<<10|a>>>22,a=i,i=h,f=((n+-1894007588|0)+t[10]|0)+(o&c|s&~c)|0,h=(f<<15|f>>>17)+u|0,n=u,u=c,c=s<<10|s>>>22,s=o,o=h,f=((r+2053994217|0)+t[1]|0)+(d^i&(a^d))|0,h=(f<<11|f>>>21)+l|0,r=l,l=d,d=a<<10|a>>>22,a=i,i=h,f=((n+-1894007588|0)+t[0]|0)+(o&c|s&~c)|0,h=(f<<14|f>>>18)+u|0,n=u,u=c,c=s<<10|s>>>22,s=o,o=h,f=((r+2053994217|0)+t[3]|0)+(d^i&(a^d))|0,h=(f<<14|f>>>18)+l|0,r=l,l=d,d=a<<10|a>>>22,a=i,i=h,f=((n+-1894007588|0)+t[8]|0)+(o&c|s&~c)|0,h=(f<<15|f>>>17)+u|0,n=u,u=c,c=s<<10|s>>>22,s=o,o=h,f=((r+2053994217|0)+t[11]|0)+(d^i&(a^d))|0,h=(f<<14|f>>>18)+l|0,r=l,l=d,d=a<<10|a>>>22,a=i,i=h,f=((n+-1894007588|0)+t[12]|0)+(o&c|s&~c)|0,h=(f<<9|f>>>23)+u|0,n=u,u=c,c=s<<10|s>>>22,s=o,o=h,f=((r+2053994217|0)+t[15]|0)+(d^i&(a^d))|0,h=(f<<6|f>>>26)+l|0,r=l,l=d,d=a<<10|a>>>22,a=i,i=h,f=((n+-1894007588|0)+t[4]|0)+(o&c|s&~c)|0,h=(f<<8|f>>>24)+u|0,n=u,u=c,c=s<<10|s>>>22,s=o,o=h,f=((r+2053994217|0)+t[0]|0)+(d^i&(a^d))|0,h=(f<<14|f>>>18)+l|0,r=l,l=d,d=a<<10|a>>>22,a=i,i=h,f=((n+-1894007588|0)+t[13]|0)+(o&c|s&~c)|0,h=(f<<9|f>>>23)+u|0,n=u,u=c,c=s<<10|s>>>22,s=o,o=h,f=((r+2053994217|0)+t[5]|0)+(d^i&(a^d))|0,h=(f<<6|f>>>26)+l|0,r=l,l=d,d=a<<10|a>>>22,a=i,i=h,f=((n+-1894007588|0)+t[3]|0)+(o&c|s&~c)|0,h=(f<<14|f>>>18)+u|0,n=u,u=c,c=s<<10|s>>>22,s=o,o=h,f=((r+2053994217|0)+t[12]|0)+(d^i&(a^d))|0,h=(f<<9|f>>>23)+l|0,r=l,l=d,d=a<<10|a>>>22,a=i,i=h,f=((n+-1894007588|0)+t[7]|0)+(o&c|s&~c)|0,h=(f<<5|f>>>27)+u|0,n=u,u=c,c=s<<10|s>>>22,s=o,o=h,f=((r+2053994217|0)+t[2]|0)+(d^i&(a^d))|0,h=(f<<12|f>>>20)+l|0,r=l,l=d,d=a<<10|a>>>22,a=i,i=h,f=((n+-1894007588|0)+t[15]|0)+(o&c|s&~c)|0,h=(f<<6|f>>>26)+u|0,n=u,u=c,c=s<<10|s>>>22,s=o,o=h,f=((r+2053994217|0)+t[13]|0)+(d^i&(a^d))|0,h=(f<<9|f>>>23)+l|0,r=l,l=d,d=a<<10|a>>>22,a=i,i=h,f=((n+-1894007588|0)+t[14]|0)+(o&c|s&~c)|0,h=(f<<8|f>>>24)+u|0,n=u,u=c,c=s<<10|s>>>22,s=o,o=h,f=((r+2053994217|0)+t[9]|0)+(d^i&(a^d))|0,h=(f<<12|f>>>20)+l|0,r=l,l=d,d=a<<10|a>>>22,a=i,i=h,f=((n+-1894007588|0)+t[5]|0)+(o&c|s&~c)|0,h=(f<<6|f>>>26)+u|0,n=u,u=c,c=s<<10|s>>>22,s=o,o=h,f=((r+2053994217|0)+t[7]|0)+(d^i&(a^d))|0,h=(f<<5|f>>>27)+l|0,r=l,l=d,d=a<<10|a>>>22,a=i,i=h,f=((n+-1894007588|0)+t[6]|0)+(o&c|s&~c)|0,h=(f<<5|f>>>27)+u|0,n=u,u=c,c=s<<10|s>>>22,s=o,o=h,f=((r+2053994217|0)+t[10]|0)+(d^i&(a^d))|0,h=(f<<15|f>>>17)+l|0,r=l,l=d,d=a<<10|a>>>22,a=i,i=h,f=((n+-1894007588|0)+t[2]|0)+(o&c|s&~c)|0,h=(f<<12|f>>>20)+u|0,n=u,u=c,c=s<<10|s>>>22,s=o,o=h,f=((r+2053994217|0)+t[14]|0)+(d^i&(a^d))|0,h=(f<<8|f>>>24)+l|0,r=l,l=d,d=a<<10|a>>>22,a=i,i=h,f=((n+-1454113458|0)+t[4]|0)+(o^(s|~c))|0,h=(f<<9|f>>>23)+u|0,n=u,u=c,c=s<<10|s>>>22,s=o,o=h,f=(r+t[12]|0)+(i^(a^d))|0,h=(f<<8|f>>>24)+l|0,r=l,l=d,d=a<<10|a>>>22,a=i,i=h,f=((n+-1454113458|0)+t[0]|0)+(o^(s|~c))|0,h=(f<<15|f>>>17)+u|0,n=u,u=c,c=s<<10|s>>>22,s=o,o=h,f=(r+t[15]|0)+(i^(a^d))|0,h=(f<<5|f>>>27)+l|0,r=l,l=d,d=a<<10|a>>>22,a=i,i=h,f=((n+-1454113458|0)+t[5]|0)+(o^(s|~c))|0,h=(f<<5|f>>>27)+u|0,n=u,u=c,c=s<<10|s>>>22,s=o,o=h,f=(r+t[10]|0)+(i^(a^d))|0,h=(f<<12|f>>>20)+l|0,r=l,l=d,d=a<<10|a>>>22,a=i,i=h,f=((n+-1454113458|0)+t[9]|0)+(o^(s|~c))|0,h=(f<<11|f>>>21)+u|0,n=u,u=c,c=s<<10|s>>>22,s=o,o=h,f=(r+t[4]|0)+(i^(a^d))|0,h=(f<<9|f>>>23)+l|0,r=l,l=d,d=a<<10|a>>>22,a=i,i=h,f=((n+-1454113458|0)+t[7]|0)+(o^(s|~c))|0,h=(f<<6|f>>>26)+u|0,n=u,u=c,c=s<<10|s>>>22,s=o,o=h,f=(r+t[1]|0)+(i^(a^d))|0,h=(f<<12|f>>>20)+l|0,r=l,l=d,d=a<<10|a>>>22,a=i,i=h,f=((n+-1454113458|0)+t[12]|0)+(o^(s|~c))|0,h=(f<<8|f>>>24)+u|0,n=u,u=c,c=s<<10|s>>>22,s=o,o=h,f=(r+t[5]|0)+(i^(a^d))|0,h=(f<<5|f>>>27)+l|0,r=l,l=d,d=a<<10|a>>>22,a=i,i=h,f=((n+-1454113458|0)+t[2]|0)+(o^(s|~c))|0,h=(f<<13|f>>>19)+u|0,n=u,u=c,c=s<<10|s>>>22,s=o,o=h,f=(r+t[8]|0)+(i^(a^d))|0,h=(f<<14|f>>>18)+l|0,r=l,l=d,d=a<<10|a>>>22,a=i,i=h,f=((n+-1454113458|0)+t[10]|0)+(o^(s|~c))|0,h=(f<<12|f>>>20)+u|0,n=u,u=c,c=s<<10|s>>>22,s=o,o=h,f=(r+t[7]|0)+(i^(a^d))|0,h=(f<<6|f>>>26)+l|0,r=l,l=d,d=a<<10|a>>>22,a=i,i=h,f=((n+-1454113458|0)+t[14]|0)+(o^(s|~c))|0,h=(f<<5|f>>>27)+u|0,n=u,u=c,c=s<<10|s>>>22,s=o,o=h,f=(r+t[6]|0)+(i^(a^d))|0,h=(f<<8|f>>>24)+l|0,r=l,l=d,d=a<<10|a>>>22,a=i,i=h,f=((n+-1454113458|0)+t[1]|0)+(o^(s|~c))|0,h=(f<<12|f>>>20)+u|0,n=u,u=c,c=s<<10|s>>>22,s=o,o=h,f=(r+t[2]|0)+(i^(a^d))|0,h=(f<<13|f>>>19)+l|0,r=l,l=d,d=a<<10|a>>>22,a=i,i=h,f=((n+-1454113458|0)+t[3]|0)+(o^(s|~c))|0,h=(f<<13|f>>>19)+u|0,n=u,u=c,c=s<<10|s>>>22,s=o,o=h,f=(r+t[13]|0)+(i^(a^d))|0,h=(f<<6|f>>>26)+l|0,r=l,l=d,d=a<<10|a>>>22,a=i,i=h,f=((n+-1454113458|0)+t[8]|0)+(o^(s|~c))|0,h=(f<<14|f>>>18)+u|0,n=u,u=c,c=s<<10|s>>>22,s=o,o=h,f=(r+t[14]|0)+(i^(a^d))|0,h=(f<<5|f>>>27)+l|0,r=l,l=d,d=a<<10|a>>>22,a=i,i=h,f=((n+-1454113458|0)+t[11]|0)+(o^(s|~c))|0,h=(f<<11|f>>>21)+u|0,n=u,u=c,c=s<<10|s>>>22,s=o,o=h,f=(r+t[0]|0)+(i^(a^d))|0,h=(f<<15|f>>>17)+l|0,r=l,l=d,d=a<<10|a>>>22,a=i,i=h,f=((n+-1454113458|0)+t[6]|0)+(o^(s|~c))|0,h=(f<<8|f>>>24)+u|0,n=u,u=c,c=s<<10|s>>>22,s=o,o=h,f=(r+t[3]|0)+(i^(a^d))|0,h=(f<<13|f>>>19)+l|0,r=l,l=d,d=a<<10|a>>>22,a=i,i=h,f=((n+-1454113458|0)+t[15]|0)+(o^(s|~c))|0,h=(f<<5|f>>>27)+u|0,n=u,u=c,c=s<<10|s>>>22,s=o,o=h,f=(r+t[9]|0)+(i^(a^d))|0,h=(f<<11|f>>>21)+l|0,r=l,l=d,d=a<<10|a>>>22,a=i,i=h,f=((n+-1454113458|0)+t[13]|0)+(o^(s|~c))|0,h=(f<<6|f>>>26)+u|0,n=u,u=c,c=s<<10|s>>>22,s=o,o=h,f=(r+t[11]|0)+(i^(a^d))|0,h=(f<<11|f>>>21)+l|0,r=l,l=d,d=a<<10|a>>>22,a=i,i=h,h=(e[1]+s|0)+d|0,e[1]=(e[2]+c|0)+l|0,e[2]=(e[3]+u|0)+r|0,e[3]=(e[4]+n|0)+i|0,e[4]=(e[0]+o|0)+a|0,e[0]=h}function Vb(e,t,n,r){let o=0;for(;o+4<=t;o+=4)n[o>>>2]=e[o]|e[o+1]<<8|e[o+2]<<16|e[o+3]<<24;let i=0,s=0;for(;o<t;o++,s+=8)i|=e[o]<<s;n[o>>>2]=i|128<<s;let a=t>55;if(n[a?30:14]=t*8,r.set(Pp),Gf(r,n),a){for(let d=0;d<16;d++)n[d]=n[d+16];Gf(r,n)}let c=new Uint8Array(20);for(let d=0;d<5;d++)zb(c,4*d,r[d]);return c}function Jb(e,t){try{return Vb(e,t,Up,Mp)}finally{let n=t>55?32:16;for(let r=0;r<n;r++)Up[r]=0;for(let r=0;r<5;r++)Mp[r]=0}}function $b(e){return vr(e,119,Jb)}var Jo,te,Ba,jb,Ft,ga,ba,wa,xa,Ea,Nt,Sa,Kb,Jf,Up,Mp,Pp,ka,Gb,Zb,Lp=Ce(()=>{Mc();zt();Jo=Uint32Array.from([1732584193,4023233417,2562383102,271733878,3285377520]),te=new Int32Array(new ArrayBuffer(64)),Ba=class extends sr{A=Jo[0]|0;B=Jo[1]|0;C=Jo[2]|0;D=Jo[3]|0;E=Jo[4]|0;constructor(){super(64,20,8,!1)}get(){let{A:t,B:n,C:r,D:o,E:i}=this;return[t,n,r,o,i]}set(t,n,r,o,i){this.A=t|0,this.B=n|0,this.C=r|0,this.D=o|0,this.E=i|0}_cloneInto(t){return(t||=new this.constructor).set(...this.get()),this._cloneIntoMeta(t)}process(t,n){for(let u=0;u<16;u++,n+=4)te[u]=t.getInt32(n,!1);let{A:r,B:o,C:i,D:s,E:a}=this,c,d;for(let u=0;u<15;u+=5)a=(((a+1518500249|0)+te[u]|0)+(s^o&(i^s))|0)+(r<<5|r>>>27)|0,o=o<<30|o>>>2,s=(((s+1518500249|0)+te[u+1]|0)+(i^r&(o^i))|0)+(a<<5|a>>>27)|0,r=r<<30|r>>>2,i=(((i+1518500249|0)+te[u+2]|0)+(o^a&(r^o))|0)+(s<<5|s>>>27)|0,a=a<<30|a>>>2,o=(((o+1518500249|0)+te[u+3]|0)+(r^s&(a^r))|0)+(i<<5|i>>>27)|0,s=s<<30|s>>>2,r=(((r+1518500249|0)+te[u+4]|0)+(a^i&(s^a))|0)+(o<<5|o>>>27)|0,i=i<<30|i>>>2;a=(((a+1518500249|0)+te[15]|0)+(s^o&(i^s))|0)+(r<<5|r>>>27)|0,o=o<<30|o>>>2,c=te[13]^te[8]^te[2]^te[0],d=te[0]=c<<1|c>>>31,s=(((s+1518500249|0)+d|0)+(i^r&(o^i))|0)+(a<<5|a>>>27)|0,r=r<<30|r>>>2,c=te[14]^te[9]^te[3]^te[1],d=te[1]=c<<1|c>>>31,i=(((i+1518500249|0)+d|0)+(o^a&(r^o))|0)+(s<<5|s>>>27)|0,a=a<<30|a>>>2,c=te[15]^te[10]^te[4]^te[2],d=te[2]=c<<1|c>>>31,o=(((o+1518500249|0)+d|0)+(r^s&(a^r))|0)+(i<<5|i>>>27)|0,s=s<<30|s>>>2,c=te[0]^te[11]^te[5]^te[3],d=te[3]=c<<1|c>>>31,r=(((r+1518500249|0)+d|0)+(a^i&(s^a))|0)+(o<<5|o>>>27)|0,i=i<<30|i>>>2;for(let u=20;u<40;u+=5)c=te[u+13&15]^te[u+8&15]^te[u+2&15]^te[u&15],d=te[u&15]=c<<1|c>>>31,a=(((a+1859775393|0)+d|0)+(o^(i^s))|0)+(r<<5|r>>>27)|0,o=o<<30|o>>>2,c=te[u+14&15]^te[u+9&15]^te[u+3&15]^te[u+1&15],d=te[u+1&15]=c<<1|c>>>31,s=(((s+1859775393|0)+d|0)+(r^(o^i))|0)+(a<<5|a>>>27)|0,r=r<<30|r>>>2,c=te[u+15&15]^te[u+10&15]^te[u+4&15]^te[u+2&15],d=te[u+2&15]=c<<1|c>>>31,i=(((i+1859775393|0)+d|0)+(a^(r^o))|0)+(s<<5|s>>>27)|0,a=a<<30|a>>>2,c=te[u&15]^te[u+11&15]^te[u+5&15]^te[u+3&15],d=te[u+3&15]=c<<1|c>>>31,o=(((o+1859775393|0)+d|0)+(s^(a^r))|0)+(i<<5|i>>>27)|0,s=s<<30|s>>>2,c=te[u+1&15]^te[u+12&15]^te[u+6&15]^te[u+4&15],d=te[u+4&15]=c<<1|c>>>31,r=(((r+1859775393|0)+d|0)+(i^(s^a))|0)+(o<<5|o>>>27)|0,i=i<<30|i>>>2;for(let u=40;u<60;u+=5)c=te[u+13&15]^te[u+8&15]^te[u+2&15]^te[u&15],d=te[u&15]=c<<1|c>>>31,a=(((a+-1894007588|0)+d|0)+(o&i|s&(o|i))|0)+(r<<5|r>>>27)|0,o=o<<30|o>>>2,c=te[u+14&15]^te[u+9&15]^te[u+3&15]^te[u+1&15],d=te[u+1&15]=c<<1|c>>>31,s=(((s+-1894007588|0)+d|0)+(r&o|i&(r|o))|0)+(a<<5|a>>>27)|0,r=r<<30|r>>>2,c=te[u+15&15]^te[u+10&15]^te[u+4&15]^te[u+2&15],d=te[u+2&15]=c<<1|c>>>31,i=(((i+-1894007588|0)+d|0)+(a&r|o&(a|r))|0)+(s<<5|s>>>27)|0,a=a<<30|a>>>2,c=te[u&15]^te[u+11&15]^te[u+5&15]^te[u+3&15],d=te[u+3&15]=c<<1|c>>>31,o=(((o+-1894007588|0)+d|0)+(s&a|r&(s|a))|0)+(i<<5|i>>>27)|0,s=s<<30|s>>>2,c=te[u+1&15]^te[u+12&15]^te[u+6&15]^te[u+4&15],d=te[u+4&15]=c<<1|c>>>31,r=(((r+-1894007588|0)+d|0)+(i&s|a&(i|s))|0)+(o<<5|o>>>27)|0,i=i<<30|i>>>2;for(let u=60;u<80;u+=5)c=te[u+13&15]^te[u+8&15]^te[u+2&15]^te[u&15],d=te[u&15]=c<<1|c>>>31,a=(((a+-899497514|0)+d|0)+(o^(i^s))|0)+(r<<5|r>>>27)|0,o=o<<30|o>>>2,c=te[u+14&15]^te[u+9&15]^te[u+3&15]^te[u+1&15],d=te[u+1&15]=c<<1|c>>>31,s=(((s+-899497514|0)+d|0)+(r^(o^i))|0)+(a<<5|a>>>27)|0,r=r<<30|r>>>2,c=te[u+15&15]^te[u+10&15]^te[u+4&15]^te[u+2&15],d=te[u+2&15]=c<<1|c>>>31,i=(((i+-899497514|0)+d|0)+(a^(r^o))|0)+(s<<5|s>>>27)|0,a=a<<30|a>>>2,c=te[u&15]^te[u+11&15]^te[u+5&15]^te[u+3&15],d=te[u+3&15]=c<<1|c>>>31,o=(((o+-899497514|0)+d|0)+(s^(a^r))|0)+(i<<5|i>>>27)|0,s=s<<30|s>>>2,c=te[u+1&15]^te[u+12&15]^te[u+6&15]^te[u+4&15],d=te[u+4&15]=c<<1|c>>>31,r=(((r+-899497514|0)+d|0)+(i^(s^a))|0)+(o<<5|o>>>27)|0,i=i<<30|i>>>2;this.set(r+this.A|0,o+this.B|0,i+this.C|0,s+this.D|0,a+this.E|0)}roundClean(){for(let t=0;t<16;t++)te[t]=0}destroy(){this.destroyed=!0,this.set(0,0,0,0,0),this.buffer.fill(0)}},jb=Kt(()=>new Ba),Ft=new Int32Array([3614090360,3905402710,606105819,3250441966,4118548399,1200080426,2821735955,4249261313,1770035416,2336552879,4294925233,2304563134,1804603682,4254626195,2792965006,1236535329,4129170786,3225465664,643717713,3921069994,3593408605,38016083,3634488961,3889429448,568446438,3275163606,4107603335,1163531501,2850285829,4243563512,1735328473,2368359562,4294588738,2272392833,1839030562,4259657740,2763975236,1272893353,4139469664,3200236656,681279174,3936430074,3572445317,76029189,3654602809,3873151461,530742520,3299628645,4096336452,1126891415,2878612391,4237533241,1700485571,2399980690,4293915773,2240044497,1873313359,4264355552,2734768916,1309151649,4149444226,3174756917,718787259,3951481745]),ga=(e,t,n,r,o,i)=>{let s=(e+o|0)+(r^t&(n^r))|0;return t+(s<<i|s>>>32-i)|0},ba=(e,t,n,r,o,i)=>{let s=(e+o|0)+(t&r^n&~r)|0;return t+(s<<i|s>>>32-i)|0},wa=(e,t,n,r,o,i)=>{let s=(e+o|0)+(t^(n^r))|0;return t+(s<<i|s>>>32-i)|0},xa=(e,t,n,r,o,i)=>{let s=(e+o|0)+(n^(t|~r))|0;return t+(s<<i|s>>>32-i)|0},Ea=Jo.slice(0,4),Nt=new Int32Array(new ArrayBuffer(64)),Sa=class extends sr{A=Ea[0]|0;B=Ea[1]|0;C=Ea[2]|0;D=Ea[3]|0;constructor(){super(64,16,8,!0)}get(){let{A:t,B:n,C:r,D:o}=this;return[t,n,r,o]}set(t,n,r,o){this.A=t|0,this.B=n|0,this.C=r|0,this.D=o|0}_cloneInto(t){return(t||=new this.constructor).set(...this.get()),this._cloneIntoMeta(t)}process(t,n){for(let a=0;a<16;a++,n+=4)Nt[a]=t.getInt32(n,!0);let{A:r,B:o,C:i,D:s}=this;for(let a=0;a<16;a+=4)r=ga(r,o,i,s,Ft[a]+Nt[a]|0,7),s=ga(s,r,o,i,Ft[a+1]+Nt[a+1]|0,12),i=ga(i,s,r,o,Ft[a+2]+Nt[a+2]|0,17),o=ga(o,i,s,r,Ft[a+3]+Nt[a+3]|0,22);for(let a=16;a<32;a+=4)r=ba(r,o,i,s,Ft[a]+Nt[5*a+1&15]|0,5),s=ba(s,r,o,i,Ft[a+1]+Nt[5*(a+1)+1&15]|0,9),i=ba(i,s,r,o,Ft[a+2]+Nt[5*(a+2)+1&15]|0,14),o=ba(o,i,s,r,Ft[a+3]+Nt[5*(a+3)+1&15]|0,20);for(let a=32;a<48;a+=4)r=wa(r,o,i,s,Ft[a]+Nt[3*a+5&15]|0,4),s=wa(s,r,o,i,Ft[a+1]+Nt[3*(a+1)+5&15]|0,11),i=wa(i,s,r,o,Ft[a+2]+Nt[3*(a+2)+5&15]|0,16),o=wa(o,i,s,r,Ft[a+3]+Nt[3*(a+3)+5&15]|0,23);for(let a=48;a<64;a+=4)r=xa(r,o,i,s,Ft[a]+Nt[7*a&15]|0,6),s=xa(s,r,o,i,Ft[a+1]+Nt[7*(a+1)&15]|0,10),i=xa(i,s,r,o,Ft[a+2]+Nt[7*(a+2)&15]|0,15),o=xa(o,i,s,r,Ft[a+3]+Nt[7*(a+3)&15]|0,21);this.set(r+this.A|0,o+this.B|0,i+this.C|0,s+this.D|0)}roundClean(){for(let t=0;t<16;t++)Nt[t]=0}destroy(){this.destroyed=!0,this.set(0,0,0,0),this.buffer.fill(0)}},Kb=Kt(()=>new Sa),Jf=new Int32Array(new ArrayBuffer(64)),Up=new Int32Array(32),Mp=new Int32Array(new ArrayBuffer(20)),Pp=Int32Array.from([1732584193,4023233417,2562383102,271733878,3285377520]);ka=class extends sr{S=Pp.slice();constructor(){super(64,20,8,!0)}get(){return this.S}_cloneInto(t){return(t||=new this.constructor).S.set(this.S),this._cloneIntoMeta(t)}process(t,n){for(let r=0;r<16;r++,n+=4)Jf[r]=t.getInt32(n,!0);Gf(this.S,Jf)}roundClean(){for(let t=0;t<16;t++)Jf[t]=0}destroy(){this.destroyed=!0,this.buffer.fill(0);for(let t=0;t<5;t++)this.S[t]=0}},Gb=Kt(()=>new ka);Zb=$b(Gb)});var Dp=Ie(Li=>{"use strict";Object.defineProperty(Li,"__esModule",{value:!0});Li.Ripemd160=void 0;Li.ripemd160=Wb;var Yb=zn(),Xb=(Lp(),vn(Cp)),Qb=pa(),Aa=class{blockSize=512/8;impl=Xb.ripemd160.create();constructor(t){t&&this.update(t)}update(t){return this.impl.update((0,Qb.toRealUint8Array)(t)),this}digest(){return(0,Yb.fixUint8Array)(this.impl.digest())}};Li.Ripemd160=Aa;function Wb(e){return new Aa(e).digest()}});var va,Fp,qp=Ce(()=>{zt();va=class{oHash;iHash;blockLen;outputLen;canXOF=!1;finished=!1;destroyed=!1;constructor(t,n){if(Bo(t),Ue(n,void 0,"key"),this.iHash=t.create(),typeof this.iHash.update!="function")throw new Error("expected Hash instance");this.blockLen=this.iHash.blockLen,this.outputLen=this.iHash.outputLen;let r=this.blockLen,o=new Uint8Array(r),i,s;try{if(n.length>r){let a=t.create();try{i=new Uint8Array(kr(a.outputLen)),a.update(n).digestInto(i)}finally{a.destroy()}}o.set(i??n);for(let a=0;a<o.length;a++)o[a]^=54;this.iHash.update(o),this.oHash=s=t.create();for(let a=0;a<o.length;a++)o[a]^=106;s.update(o)}catch(a){throw this.iHash.destroy(),s?.destroy(),a}finally{rt(o),i&&rt(i)}}update(t){return Ut(this),this.iHash.update(t),this}digestInto(t){Ut(this),ir(t,this),this.finished=!0;let n=t.subarray(0,this.outputLen);this.iHash.digestInto(n),this.oHash.update(n),this.oHash.digestInto(n),this.destroy()}digest(){return Ut(this),us(this)}_cloneInto(t){let n=t;t||=Object.create(Object.getPrototypeOf(this),{});let{oHash:r,iHash:o,finished:i,destroyed:s,blockLen:a,outputLen:c,canXOF:d}=this;return t=t,t.finished=i,t.destroyed=s,t.blockLen=a,t.outputLen=c,t.canXOF=d,t.oHash=r._cloneInto(n?.oHash),t.iHash=o._cloneInto(n?.iHash),t}clone(){return this._cloneInto()}destroy(){this.destroyed=!0,this.oHash.destroy(),this.iHash.destroy()}},Fp=(()=>{let e=((t,n,r)=>Ic(new va(t,n),r));return e.create=(t,n)=>new va(t,n),e})()});var ew,$f,fr,Oa,Hp=Ce(()=>{sn();ew=BigInt(0),$f=class extends Error{constructor(t=""){super(t)}},fr={Err:$f,_tlv:{encode:(e,t)=>{let{Err:n}=fr;if(on(e,"tag"),e<0||e>255)throw new n("tlv.encode: wrong tag");if(_i(t,"data"),t.length&1)throw new n("tlv.encode: unpadded data");let r=t.length/2,o=Ti(r);if(o.length/2&128)throw new n("tlv.encode: long form length too big");let i=r>127?Ti(o.length/2|128):"";return Ti(e)+i+o+t},decode(e,t){let{Err:n}=fr;t=ae(t,void 0,"DER data");let r=0;if(e<0||e>255)throw new n("tlv.decode: wrong tag");if(t.length<2||t[r++]!==e)throw new n("tlv.decode: wrong tlv");let o=t[r++],i=!!(o&128),s=0;if(!i)s=o;else{let c=o&127;if(!c)throw new n("tlv.decode(long): indefinite length not supported");if(c>4)throw new n("tlv.decode(long): byte length is too big");let d=t.subarray(r,r+c);if(d.length!==c)throw new n("tlv.decode: length bytes not complete");if(d[0]===0)throw new n("tlv.decode(long): zero leftmost byte");for(let u of d)s=s<<8|u;if(r+=c,s<128)throw new n("tlv.decode(long): not minimal encoding")}let a=t.subarray(r,r+s);if(a.length!==s)throw new n("tlv.decode: wrong value length");return{v:a,l:t.subarray(r+s)}}},_int:{encode(e){let{Err:t}=fr;if(zs(e),e<ew)throw new t("integer: negative integers are not allowed");let n=Ti(e);if(Number.parseInt(n[0],16)&8&&(n="00"+n),n.length&1)throw new t("unexpected DER parsing assertion: unpadded hex");return n},decode(e){let{Err:t}=fr;if(e.length<1)throw new t("invalid signature integer: empty");if(e[0]&128)throw new t("invalid signature integer: negative");if(e.length>1&&e[0]===0&&!(e[1]&128))throw new t("invalid signature integer: unnecessary leading zero");return ht(e)}},toSig(e,t){let{Err:n,_int:r,_tlv:o}=fr;if(t!==void 0&&(lt(t,"maxScalarBytes"),t<1))throw new n("invalid signature: maxScalarBytes must be positive");let i=ae(e,void 0,"signature"),{v:s,l:a}=o.decode(48,i);if(a.length)throw new n("invalid signature: left bytes after parsing");let{v:c,l:d}=o.decode(2,s),{v:u,l}=o.decode(2,d);if(l.length)throw new n("invalid signature: left bytes after parsing");if(t!==void 0&&(c.length>t||u.length>t))throw new n("invalid signature: integer too large");return{r:r.decode(c),s:r.decode(u)}},hexFromSig(e){let{_tlv:t,_int:n}=fr;Re(e,{r:"bigint",s:"bigint"},{},"sig");let r=t.encode(2,n.encode(e.r)),o=t.encode(2,n.encode(e.s)),i=r+o;return t.encode(48,i)}},Oa=(Object.freeze(fr._tlv),Object.freeze(fr._int),Object.freeze(fr))});function tw(e,t,n){Jn("scalar",e,ur,n);let[[r,o],[i,s]]=t,a=jp(s*e,n),c=jp(-o*e,n),d=e-a*r-c*i,u=-a*o-c*s,l=d<ur,f=u<ur;l&&(d=-d),f&&(u=-u);let h=Ri(Math.ceil(Do(n)/2))+so;if(d<ur||d>=h||u<ur||u>=h)throw new Error("splitScalar (endomorphism): failed for k");return{k1neg:l,k1:d,k2neg:f,k2:u}}function Yf(e){if(typeof e!="string")throw new TypeError("Signature format must be a string, got type="+typeof e);if(!["compact","recovered","der"].includes(e))throw new RangeError('Signature format must be "compact", "recovered", or "der"');return e}function Zf(e,t){Re(e);let n={};for(let r of Object.keys(t)){let o=ce(e,r);n[r]=o===void 0?t[r]:o}return ot(n.lowS,"lowS"),ot(n.prehash,"prehash"),n.format!==void 0&&Yf(n.format),n}function zp(e,t={}){let n=$s("weierstrass",e,t),r=n.Fp,o=n.Fn,i=n.CURVE,{h:s,n:a}=i;Re(t,{},{allowInfinityPoint:"boolean",clearCofactor:"function",isTorsionFree:"function",fromBytes:"function",toBytes:"function",endo:"object",randomBytes:"function"});let c=ce(t,"endo"),d=ce(t,"allowInfinityPoint"),u=ce(t,"clearCofactor"),l=ce(t,"isTorsionFree"),f=ce(t,"fromBytes"),h=ce(t,"toBytes"),y=ce(t,"randomBytes")??Je,g;if(c){let m=ce(c,"beta"),p=ce(c,"basises");if(!r.is0(i.a)||typeof m!="bigint"||!Array.isArray(p))throw new Error('invalid endo: expected "beta": bigint and "basises": array');g={beta:m,basises:p.map(w=>[...w])}}let b=Jp(r,o);function x(){if(!r.isOdd)throw new Error("compression is not supported: Field does not have .isOdd()")}function B(m,p,w){if(p.is0()){if(!d)throw new RangeError("bad point: ZERO");return Uint8Array.of(0)}let{x:P,y:L}=p.toAffine(),j=r.toBytes(P);if(ot(w,"isCompressed"),w){x();let z=!r.isOdd(L);return Ne(Vp(z),j)}else return Ne(Uint8Array.of(4),j,r.toBytes(L))}function A(m){ae(m,void 0,"Point");let{publicKey:p,publicKeyUncompressed:w}=b,P=m.length,L=m[0],j=m.subarray(1);if(d&&P===1&&L===0)return{x:r.ZERO,y:r.ZERO};if(P===p&&(L===2||L===3)){let z=r.fromBytes(j);if(!r.isValid(z))throw new RangeError("bad point: is not on curve, wrong x");let J=T(z),$;try{$=r.sqrt(J)}catch(le){let ve=le instanceof Error?": "+le.message:"";throw new RangeError("bad point: is not on curve, sqrt error"+ve)}if(r.is0($))throw new RangeError("bad point: y=0");x();let ie=r.isOdd($);return(L&1)===1!==ie&&($=r.neg($)),{x:z,y:$}}else if(P===w&&L===4){let z=r.BYTES,J=r.fromBytes(j.subarray(0,z)),$=r.fromBytes(j.subarray(z,z*2));if(!k(J,$))throw new RangeError("bad point: is not on curve");if(r.is0($))throw new RangeError("bad point: y=0");return{x:J,y:$}}else throw new RangeError(`bad point: got length ${P}, expected compressed=${p} or uncompressed=${w}`)}let I=h===void 0?B:h,M=f===void 0?A:f,C=r.mul(i.b,Ia),F=r.is0(i.a)?m=>r.ZERO:m=>r.mul(i.a,m),N=r.eql(i.a,r.neg(r.mul(r.ONE,Ia))),_=i.b;function T(m){let p=r.sqr(m),w=r.mul(p,m);return r.add(r.add(w,r.mul(m,i.a)),i.b)}function k(m,p){let w=r.sqr(p),P=T(m);return r.eql(w,P)}if(!k(i.Gx,i.Gy))throw new Error("bad curve params: generator point");let v=r.mul(r.pow(i.a,Ia),nw),X=r.mul(r.sqr(i.b),BigInt(27));if(r.is0(r.add(v,X)))throw new Error("bad curve params: a or b");function Z(m,p,w=!1){if(!r.isValid(p)||w&&r.is0(p))throw new RangeError(`bad point coordinate ${m}`);return typeof p=="object"&&p!==null?r.create(p):p}function R(m){if(!(m instanceof D))throw new Error("Weierstrass Point expected")}function E(m){if(!g||!g.basises)throw new Error("no endo");return tw(m,g.basises,o.ORDER)}function V(m,p,w,P){if(!o.isValid(P))throw new RangeError("invalid scalar: out of range");if(g){let{k1neg:L,k1:j,k2neg:z,k2:J}=E(P),$=new D(r.mul(w.X,g.beta),w.Y,w.Z);m.push(L?w.negate():w,z?$.negate():$),p.push(j,J)}else m.push(w),p.push(P)}let K=new WeakSet;class D{static BASE=new D(i.Gx,i.Gy,r.ONE);static ZERO=new D(r.ZERO,r.ONE,r.ZERO);static Fp=r;static Fn=o;X;Y;Z;constructor(p,w,P){this.X=Z("x",p),this.Y=Z("y",w,!0),this.Z=Z("z",P),Object.freeze(this)}static CURVE(){return i}static fromAffine(p){let{x:w,y:P}=p||{};if(!p||!r.isValid(w)||!r.isValid(P))throw new Error("invalid affine point");if(p instanceof D)throw new Error("projective point not allowed");return r.is0(w)&&r.is0(P)?D.ZERO:new D(w,P,r.ONE)}static fromBytes(p){let w=D.fromAffine(M(ae(p,void 0,"point")));return w.assertValidity(),w}static fromHex(p){return D.fromBytes(_r(p))}get x(){return this.toAffine().x}get y(){return this.toAffine().y}precompute(p=6,w=!0){return ot(w,"isLazy"),U.setWindowSize(this,p),w||this.multiply(Ia),this}assertValidity(){let p=this;if(p.is0()){if(d&&r.is0(p.X)&&r.is0(p.Z))return;throw new RangeError("bad point: ZERO")}if(K.has(p))return;let{X:w,Y:P,Z:L}=p,j=r.sqr(L),z=r.mul(r.sqr(P),L),J=r.mul(r.sqr(w),w),$=r.add(r.add(J,F(r.mul(w,j))),r.mul(i.b,r.mul(j,L)));if(!r.eql(z,$))throw new RangeError("bad point: equation left != right");if(!p.isTorsionFree())throw new RangeError("bad point: not in prime-order subgroup");K.add(p)}hasEvenY(){let{y:p}=this.toAffine();if(!r.isOdd)throw new Error("Field doesn't support isOdd");return!r.isOdd(p)}equals(p){R(p);let{X:w,Y:P,Z:L}=this,{X:j,Y:z,Z:J}=p,$=r.eql(r.mul(w,J),r.mul(j,L)),ie=r.eql(r.mul(P,J),r.mul(z,L));return $&&ie}negate(){return new D(this.X,r.neg(this.Y),this.Z)}double(){let{X:p,Y:w,Z:P}=this;if(N){let le=r.sqr(p),ve=r.sqr(w),Ee=r.sqr(P),xe=r.mul(p,w);xe=r.addN(xe,xe);let Y=r.mul(p,P);Y=r.addN(Y,Y);let ke=r.mul(_,Ee);ke=r.subN(ke,Y);let me=r.addN(ke,ke);return ke=r.addN(me,ke),me=r.subN(ve,ke),ke=r.addN(ve,ke),ke=r.mul(me,ke),me=r.mul(me,xe),xe=r.addN(Ee,Ee),Ee=r.addN(Ee,xe),Y=r.mul(_,Y),Y=r.subN(Y,Ee),Y=r.subN(Y,le),xe=r.addN(Y,Y),Y=r.addN(Y,xe),xe=r.addN(le,le),le=r.addN(xe,le),le=r.subN(le,Ee),le=r.mul(le,Y),ke=r.add(ke,le),le=r.mul(w,P),le=r.addN(le,le),Y=r.mul(le,Y),me=r.sub(me,Y),Y=r.mul(le,ve),Y=r.add(Y,Y),Y=r.add(Y,Y),new D(me,ke,Y)}let L=r.ZERO,j=r.ZERO,z=r.ZERO,J=r.mul(p,p),$=r.mul(w,w),ie=r.mul(P,P),de=r.mul(p,w);return de=r.add(de,de),z=r.mul(p,P),z=r.add(z,z),L=F(z),j=r.mul(C,ie),j=r.add(L,j),L=r.sub($,j),j=r.add($,j),j=r.mul(L,j),L=r.mul(de,L),z=r.mul(C,z),ie=F(ie),de=r.sub(J,ie),de=F(de),de=r.add(de,z),z=r.add(J,J),J=r.add(z,J),J=r.add(J,ie),J=r.mul(J,de),j=r.add(j,J),ie=r.mul(w,P),ie=r.add(ie,ie),J=r.mul(ie,de),L=r.sub(L,J),z=r.mul(ie,$),z=r.add(z,z),z=r.add(z,z),new D(L,j,z)}add(p){R(p);let{X:w,Y:P,Z:L}=this,{X:j,Y:z,Z:J}=p;if(N){let me=r.mul(w,j),Ae=r.mul(P,z),De=r.mul(L,J),je=r.addN(w,P),st=r.addN(j,z);je=r.mul(je,st),st=r.addN(me,Ae),je=r.subN(je,st),st=r.addN(P,L);let he=r.addN(z,J);st=r.mul(st,he),he=r.addN(Ae,De),st=r.subN(st,he),he=r.addN(w,L);let Le=r.addN(j,J);he=r.mul(he,Le),Le=r.addN(me,De),Le=r.subN(he,Le);let tt=r.mul(_,De);return he=r.subN(Le,tt),tt=r.addN(he,he),he=r.addN(he,tt),tt=r.subN(Ae,he),he=r.addN(Ae,he),Le=r.mul(_,Le),Ae=r.addN(De,De),De=r.addN(Ae,De),Le=r.subN(Le,De),Le=r.subN(Le,me),Ae=r.addN(Le,Le),Le=r.addN(Ae,Le),Ae=r.addN(me,me),me=r.addN(Ae,me),me=r.subN(me,De),Ae=r.mul(st,Le),De=r.mul(me,Le),Le=r.mul(he,tt),Le=r.add(Le,De),he=r.mul(je,he),he=r.sub(he,Ae),tt=r.mul(st,tt),Ae=r.mul(je,me),tt=r.add(tt,Ae),new D(he,Le,tt)}let $=r.ZERO,ie=r.ZERO,de=r.ZERO,le=r.mul(w,j),ve=r.mul(P,z),Ee=r.mul(L,J),xe=r.add(w,P),Y=r.add(j,z);xe=r.mul(xe,Y),Y=r.add(le,ve),xe=r.sub(xe,Y),Y=r.add(w,L);let ke=r.add(j,J);return Y=r.mul(Y,ke),ke=r.add(le,Ee),Y=r.sub(Y,ke),ke=r.add(P,L),$=r.add(z,J),ke=r.mul(ke,$),$=r.add(ve,Ee),ke=r.sub(ke,$),de=F(Y),$=r.mul(C,Ee),de=r.add($,de),$=r.sub(ve,de),de=r.add(ve,de),ie=r.mul($,de),ve=r.add(le,le),ve=r.add(ve,le),Ee=F(Ee),Y=r.mul(C,Y),ve=r.add(ve,Ee),Ee=r.sub(le,Ee),Ee=F(Ee),Y=r.add(Y,Ee),le=r.mul(ve,Y),ie=r.add(ie,le),le=r.mul(ke,Y),$=r.mul(xe,$),$=r.sub($,le),le=r.mul(xe,ve),de=r.mul(ke,de),de=r.add(de,le),new D($,ie,de)}subtract(p){return R(p),this.add(p.negate())}is0(){return this.equals(D.ZERO)}multiply(p){if(!o.isValidNot0(p))throw new RangeError("invalid scalar: out of range");let{p:w,f:P}=U.mulSecret(this,p,s,O);return O([w,P])[0]}multiplyUnsafe(p){let w=this,P=p;if(!o.isValid(P))throw new RangeError("invalid scalar: out of range");if(P===ur||w.is0())return D.ZERO;if(P===so)return w;if(U.hasWindowSize(this))return U.mulUnsafe(w,P,O);let L=[],j=[];return V(L,j,w,P),Rr(D,L,j)}mulAddUnsafe(p,w,P){R(w);let L=[],j=[];return V(L,j,this,p),V(L,j,w,P),Rr(D,L,j)}toAffine(p){let w=this,P=p;if(P!=null&&!r.isValid(P))throw new RangeError('"invertedZ" expected valid field element');let{X:L,Y:j,Z:z}=w;if(r.eql(z,r.ONE))return{x:L,y:j};let J=w.is0();P==null&&(P=J?r.ONE:r.inv(z));let $=r.mul(L,P),ie=r.mul(j,P),de=r.mul(z,P);if(J)return{x:r.ZERO,y:r.ZERO};if(!r.eql(de,r.ONE))throw new Error("invZ was invalid");return{x:$,y:ie}}isTorsionFree(){return s===so?!0:l?l(D,this):U.mulUnsafe(this,a).is0()}clearCofactor(){return s===so?this:u?u(D,this):s<o.ORDER?this.multiplyUnsafe(s):U.mulUnsafe(this,s,O)}isSmallOrder(){return s===so?this.is0():this.clearCofactor().is0()}toBytes(p=!0){return ot(p,"isCompressed"),this.assertValidity(),I(D,this,p)}toHex(p=!0){return bn(this.toBytes(p))}toString(){return`<Point ${this.is0()?"ZERO":this.toHex()}>`}}let O=m=>Gs(D,m),U=new Ho(D,y);return U.bits>=6&&D.BASE.precompute(6),Object.freeze(D.prototype),Object.freeze(D),D}function Vp(e){return Uint8Array.of(e?2:3)}function Jp(e,t){return{secretKey:t.BYTES,publicKey:1+e.BYTES,publicKeyUncompressed:1+2*e.BYTES,publicKeyHasPrefix:!0,signature:2*t.BYTES}}function rw(e,t={}){wn(e),Re(t,{},{randomBytes:"function"});let{Fn:n}=e,r=ce(t,"randomBytes")??Je,o=Object.assign(Jp(e.Fp,n),{seed:Math.max(Nr(n.ORDER),16)});function i(h){try{let y=n.fromBytes(h);return n.isValidNot0(y)}catch{return!1}}function s(h,y){let{publicKey:g,publicKeyUncompressed:b}=o;y!==void 0&&ot(y,"isCompressed");try{let x=h.length;return y===!0&&x!==g||y===!1&&x!==b?!1:!e.fromBytes(h).is0()}catch{return!1}}function a(h){return h=h===void 0?r(o.seed):h,ar(ae(h,o.seed,"seed"),n.ORDER)}function c(h,y=!0){return e.BASE.multiply(n.fromBytes(h)).toBytes(y)}function d(h){let{secretKey:y,publicKey:g,publicKeyUncompressed:b}=o,x=n._lengths;if(!rn(h))return;let B=ae(h,void 0,"key").length,A=B===g||B===b,I=B===y||!!x?.includes(B);if(!(A&&I))return A}function u(h,y,g=!0){if(d(h)===!0)throw new Error("first arg must be private key");if(d(y)===!1)throw new Error("second arg must be public key");let b=n.fromBytes(h),x=e.fromBytes(y);if(x.is0())throw new Error("invalid public key: point at infinity");return x.multiply(b).toBytes(g)}let l={isValidSecretKey:i,isValidPublicKey:s,randomSecretKey:a},f=Ur(a,c);return Object.freeze(l),Object.freeze(o),Object.freeze({getPublicKey:c,getSharedSecret:u,keygen:f,Point:e,utils:l,lengths:o})}function Gp(e,t,n={}){wn(e);let r=t;Bo(r),Re(n,{},{hmac:"function",lowS:"boolean",randomBytes:"function",bits2int:"function",bits2int_modN:"function"});let o=Object.create(null);for(let m of["hmac","lowS","randomBytes","bits2int","bits2int_modN"]){let p=ce(n,m);p!==void 0&&(o[m]=p)}let i=o.randomBytes===void 0?Je:o.randomBytes,s=o.hmac===void 0?(m,p)=>Fp(r,m,p):o.hmac,{Fp:a,Fn:c}=e,{ORDER:d,BITS:u}=c,l=Nr(d),f=Ef(i,l),{keygen:h,getPublicKey:y,getSharedSecret:g,utils:b,lengths:x}=rw(e,o),B={prehash:!0,lowS:typeof o.lowS=="boolean"?o.lowS:!0,format:"compact",extraEntropy:!1},A=d*Kp+so<a.ORDER;function I(m){let p=d>>so;return m>p}function M(m,p){if(!c.isValidNot0(p))throw new Error(`invalid signature ${m}: out of range 1..Point.Fn.ORDER`);return p}function C(){if(!a.isOdd)throw new Error("Field doesn't support isOdd")}function F(m,p,w){return C(),(m===w?0:2)|Number(a.isOdd(p))}function N(){if(A)throw new Error('"recovered" sig type is not supported for cofactor >2 curves')}function _(m,p){Yf(p);let w=x.signature,P=p==="compact"?w:p==="recovered"?w+1:void 0;return ae(m,P)}class T{r;s;recovery;constructor(p,w,P){if(this.r=M("r",p),this.s=M("s",w),P!=null){if(N(),![0,1,2,3].includes(P))throw new Error("invalid recovery id");this.recovery=P}Object.freeze(this)}static fromBytes(p,w=B.format){_(p,w);let P;if(w==="der"){if(p.length>2*c.BYTES+16)throw new Oa.Err("invalid signature: DER signature too long");let{r:J,s:$}=Oa.toSig(ae(p),c.BYTES+1);return new T(J,$)}w==="recovered"&&(P=p[0],w="compact",p=p.subarray(1));let L=x.signature/2,j=p.subarray(0,L),z=p.subarray(L,L*2);return new T(c.fromBytes(j),c.fromBytes(z),P)}static fromHex(p,w){return this.fromBytes(_r(p),w)}assertRecovery(){let{recovery:p}=this;if(p==null)throw new Error("invalid recovery id: must be present");return p}addRecoveryBit(p){return new T(this.r,this.s,p)}recoverPublicKey(p){let{r:w,s:P}=this,L=this.assertRecovery(),j=L===2||L===3?w+d:w;if(!a.isValid(j))throw new Error("invalid recovery id: sig.r+curve.n != R.x");let z=a.toBytes(j),J=e.fromBytes(Ne(Vp((L&1)===0),z)),$=c.inv(j),ie=v(ae(p,void 0,"msgHash")),de=c.create(-ie*$),le=c.create(P*$),ve=e.BASE.mulAddUnsafe(de,J,le);if(ve.is0())throw new Error("invalid recovery: point at infinify");return ve.assertValidity(),ve}hasHighS(){return I(this.s)}toBytes(p=B.format){if(Yf(p),p==="der")return _r(Oa.hexFromSig(this));let{r:w,s:P}=this,L=c.toBytes(w),j=c.toBytes(P);return p==="recovered"?(N(),Ne(Uint8Array.of(this.assertRecovery()),L,j)):Ne(L,j)}toHex(p){return bn(this.toBytes(p))}}Object.freeze(T.prototype),Object.freeze(T);let k=o.bits2int===void 0?function(p){if(p.length>8192)throw new Error("input is too large");let w=ht(p),P=p.length*8-u;return P>0?w>>BigInt(P):w}:o.bits2int,v=o.bits2int_modN===void 0?function(p){return c.create(k(p))}:o.bits2int_modN,X=Ri(u);function Z(m){return Jn("num < 2^"+u,m,ur,X),c.toBytes(m)}function R(m,p){return ae(m,void 0,"message"),p?ae(r(m),void 0,"prehashed message"):m}function E(m,p,w){let{lowS:P,prehash:L,extraEntropy:j,format:z}=Zf(w,B);m=R(m,L);let J=v(m),$=c.fromBytes(p);if(!c.isValidNot0($))throw new Error("invalid private key");let ie=[Z($),Z(J)];if(j!==!1){let Ee=j===!0?i(x.secretKey):j;ie.push(ae(Ee,void 0,"extraEntropy"))}let de=Ne(...ie),le=J;function ve(Ee){let xe=k(Ee);if(!c.isValidNot0(xe))return;let Y=e.BASE.multiply(xe).toAffine(),ke=c.create(Y.x);if(ke===ur)return;let me;if(f!==void 0){let je=ht(ar(f(l),d)),st=c.inv(c.mul(je,xe)),he=c.mul(je,le),Le=c.mul(je,$);me=c.create(st*c.create(he+Le*ke))}else{let je=Js(xe,d);me=c.create(je*c.create(le+ke*$))}if(me===ur)return;let Ae=F(Y.x,Y.y,ke),De=me;return P&&I(me)&&(De=c.neg(me),Ae^=1),new T(ke,De,A?void 0:Ae)}return{seed:de,k2sig:ve,format:z}}function V(m,p,w={}){let{seed:P,k2sig:L,format:j}=E(m,p,w);return Rh(r.outputLen,c.BYTES,s)(P,L).toBytes(j)}let K;function D(){if(K!==void 0)return K;let m=[],p=[[e.BASE,!0],[e.BASE,!1],[e.ZERO,!0]];for(let[w,P]of p)try{let L=w.toBytes(P).length;m.includes(L)||m.push(L)}catch{}return K=m}function O(m,p,w,P={}){let{lowS:L,prehash:j,format:z}=Zf(P,B);w=ae(w,void 0,"publicKey");let J=D();if(!J.includes(w.length))throw new RangeError(`"publicKey" expected Uint8Array of length ${J.join(" or ")}, got length=${w.length}`);if(p=R(p,j),!rn(m)){let $=m instanceof T?", use sig.toBytes()":"";throw new TypeError("verify expects Uint8Array signature"+$)}_(m,z);try{let $=T.fromBytes(m,z),ie=e.fromBytes(w);if(ie.is0()||L&&$.hasHighS())return!1;let{r:de,s:le}=$,ve=v(p),Ee=c.inv(le),xe=c.create(ve*Ee),Y=c.create(de*Ee),ke=e.BASE.mulAddUnsafe(xe,ie,Y);if(ke.is0())return!1;let me=ke.toAffine();return!(c.create(me.x)!==de||z==="recovered"&&$.recovery!==F(me.x,me.y,de))}catch{return!1}}function U(m,p,w={}){let{prehash:P}=Zf(w,B);return p=R(p,P),T.fromBytes(m,"recovered").recoverPublicKey(p).toBytes()}return Object.freeze({keygen:h,getPublicKey:y,getSharedSecret:g,utils:b,lengths:x,Point:e,sign:V,verify:O,recoverPublicKey:U,Signature:T,hash:r})}var jp,ur,so,Kp,Ia,nw,$p=Ce(()=>{qp();zt();sn();no();Hp();Tn();jp=(e,t)=>(e+(e>=0?t:-t)/Kp)/t;ur=BigInt(0),so=BigInt(1),Kp=BigInt(2),Ia=BigInt(3),nw=BigInt(4)});var tu={};Dn(tu,{__TEST:()=>cw,schnorr:()=>fw,schnorr_FROST:()=>pw,secp256k1:()=>sw,secp256k1_FROST:()=>lw,secp256k1_hasher:()=>Wf});function iw(e){let t=_a.p,n=BigInt(3),r=BigInt(6),o=BigInt(11),i=BigInt(22),s=BigInt(23),a=BigInt(44),c=BigInt(88),d=e*e*e%t,u=d*d*e%t,l=ct(u,n,t)*u%t,f=ct(l,n,t)*u%t,h=ct(f,Zp,t)*d%t,y=ct(h,o,t)*h%t,g=ct(y,i,t)*y%t,b=ct(g,a,t)*g%t,x=ct(b,c,t)*b%t,B=ct(x,a,t)*g%t,A=ct(B,n,t)*u%t,I=ct(A,s,t)*y%t,M=ct(I,r,t)*d%t,C=ct(M,Zp,t);if(!Un.eql(Un.sqr(C),e))throw new Error("Cannot find square root");return C}function Di(e,...t){let n=Or(Dt(e));return Or(Ne(n,n,...t))}function Wp(e){let{Fn:t,BASE:n}=wt,r=t.fromBytes(ae(e,32,"secretKey")),i=n.multiply(r).toAffine();return{scalar:Zn(i.y)?r:t.neg(r),bytes:Qp(i)}}function Ta(e){let t=Un;if(!t.isValidNot0(e))throw new Error("invalid x: Fail if x \u2265 p");let n=t.sqr(e),r=t.add(t.mulN(n,e),BigInt(7)),o=t.sqrt(r);Zn(o)||(o=t.neg(o));let i=wt.fromAffine({x:e,y:o});return i.assertValidity(),i}function Qf(...e){return wt.Fn.create(Go(Di("BIP0340/challenge",...e)))}function Yp(e){return Wp(e).bytes}function aw(e,t,n=Zr(32)){let{Fn:r,BASE:o}=wt,i=Xe(ae(e,void 0,"message")),{bytes:s,scalar:a}=Wp(t),c=ae(n,32,"auxRand"),d=r.toBytes(a^Go(Di("BIP0340/aux",c))),u=Di("BIP0340/nonce",d,s,i),l=r.create(Go(u));if(l===Xf)throw new Error("sign failed: k is zero");let h=o.multiply(l).toAffine(),y=Zn(h.y)?l:r.neg(l),g=Qp(h),b=Qf(g,s,i),x=new Uint8Array(64);if(x.set(g,0),x.set(r.toBytes(r.create(y+b*a)),32),!e1(x,i,s))throw new Error("sign: Invalid signature produced");return x}function e1(e,t,n){let{Fp:r,Fn:o,BASE:i}=wt,s=Xe(ae(e,64,"signature")),a=ae(t,void 0,"message"),c=ae(n,32,"publicKey");try{let d=Ta(Go(c)),u=s.subarray(0,32),l=Go(u);if(!r.isValidNot0(l))return!1;let f=Go(s.subarray(32,64));if(!o.isValidNot0(f))return!1;let h=Qf(u,Fi(d),a),y=i.mulAddUnsafe(f,d,o.neg(h)),{x:g,y:b}=y.toAffine();return!(y.is0()||!Zn(b)||!r.eql(g,l))}catch{return!1}}function dr(e){return wt.fromBytes(ae(e,33,"point"))}function t1(e,t){if(t===void 0)return Xf;let n=Fi(e),r=ht(Di("TapTweak",n,t));if(!wt.Fn.isValid(r))throw new Error("invalid TapTweak hash");return r}function eu(e){let t=dr(e.commitments[0]);return Zn(t.y)?e:{signers:{min:e.signers.min,max:e.signers.max},commitments:e.commitments.map(n=>dr(n).negate().toBytes()),verifyingShares:Object.fromEntries(Object.entries(e.verifyingShares).map(([n,r])=>[n,dr(r).negate().toBytes()]))}}function n1(e,t){let n=dr(t.commitments[0]);if(Zn(n.y))return e;let r=wt.Fn;return{...e,signingShare:r.toBytes(r.neg(r.fromBytes(e.signingShare)))}}function hw(e,t){if(Zn(e.y))return t;let n=wt.Fn;return{binding:n.toBytes(n.neg(n.fromBytes(t.binding))),hiding:n.toBytes(n.neg(n.fromBytes(t.hiding)))}}function r1(e,t,n){let r=wt.Fn,o=n1(e,t),i=eu(t),s=t1(dr(i.commitments[0]),n),a=r.toBytes(r.add(r.fromBytes(o.signingShare),s));return{identifier:o.identifier,signingShare:a}}function o1(e,t){let n=eu(e),r=t1(dr(n.commitments[0]),t);if(r===Xf)return n;let o=wt.BASE.multiply(r),i=n.commitments.map((a,c)=>(c===0?dr(a).add(o):dr(a)).toBytes()),s=Object.fromEntries(Object.entries(n.verifyingShares).map(([a,c])=>[a,dr(c).add(o).toBytes()]));return{signers:{min:n.signers.min,max:n.signers.max},commitments:i,verifyingShares:s}}var _a,ow,Xf,Zp,Un,wt,sw,Fi,Qp,Zn,Go,cw,fw,uw,Xp,dw,Wf,lw,pw,nu=Ce(()=>{js();zt();no();kf();ra();Tn();$p();sn();_a={p:BigInt("0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f"),n:BigInt("0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141"),h:BigInt(1),a:BigInt(0),b:BigInt(7),Gx:BigInt("0x79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"),Gy:BigInt("0x483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8")},ow={beta:BigInt("0x7ae96a2b657c07106e64479eac3434e99cf0497512f58995c1396c28719501ee"),basises:[[BigInt("0x3086d221a7d46bcde86c90e49284eb15"),-BigInt("0xe4437ed6010e88286f547fa90abfe4c3")],[BigInt("0x114ca50f7a8e2f3f657c1108d9d44cfd8"),BigInt("0x3086d221a7d46bcde86c90e49284eb15")]]},Xf=BigInt(0),Zp=BigInt(2);Un=qo(_a.p,{sqrt:iw}),wt=zp(_a,{Fp:Un,endo:ow}),sw=Gp(wt,Or);Fi=e=>e.toBytes(!0).slice(1),Qp=({x:e})=>Un.toBytes(e),Zn=e=>!Un.isOdd(e);Go=ht;cw=Object.freeze({lift_x:Ta,frostTweakPublic:o1,frostTweakSecret:r1}),fw=(()=>{let n=r=>(r=r===void 0?Zr(48):r,ar(ae(r,48,"seed"),_a.n));return Object.freeze({keygen:Ur(n,Yp),getPublicKey:Yp,sign:aw,verify:e1,Point:wt,utils:Object.freeze({randomSecretKey:n,taggedHash:Di,lift_x:Ta,pointToBytes:Fi}),lengths:Object.freeze({secretKey:32,publicKey:32,publicKeyHasPrefix:!1,signature:64,seed:48})})})(),uw=ap(Un,[["0x8e38e38e38e38e38e38e38e38e38e38e38e38e38e38e38e38e38e38daaaaa8c7","0x7d3d4c80bc321d5b9f315cea7fd44c5d595d2fc0bf63b92dfff1044f17c6581","0x534c328d23f234e6e2a413deca25caece4506144037c40314ecbd0b53d9dd262","0x8e38e38e38e38e38e38e38e38e38e38e38e38e38e38e38e38e38e38daaaaa88c"],["0xd35771193d94918a9ca34ccbb7b640dd86cd409542f8487d9fe6b745781eb49b","0xedadc6f64383dc1df7c4b2d51b54225406d36b641f5e41bbc52a56612a8c6d14","0x0000000000000000000000000000000000000000000000000000000000000001"],["0x4bda12f684bda12f684bda12f684bda12f684bda12f684bda12f684b8e38e23c","0xc75e0c32d5cb7c0fa9d0a54b12a0a6d5647ab046d686da6fdffc90fc201d71a3","0x29a6194691f91a73715209ef6512e576722830a201be2018a765e85a9ecee931","0x2f684bda12f684bda12f684bda12f684bda12f684bda12f684bda12f38e38d84"],["0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffefffff93b","0x7a06534bb8bdb49fd5e9e6632722c2989467c1bfc8e8d978dfb425d2685c2573","0x6484aa716545ca2cf3a70c3fa8fe337e0a3d21162f0d6299a7bf8192bfd2a76f","0x0000000000000000000000000000000000000000000000000000000000000001"]].map(e=>e.map(t=>BigInt(t)))),dw=()=>Xp||(Xp=cp(Un,{A:BigInt("0x3f8731abdd661adca08a5558f0f5d272e953d363cb6f0e5d405447c01a444533"),B:BigInt("1771"),Z:Un.create(BigInt("-11"))})),Wf=na(wt,e=>{let{x:t,y:n}=dw()(Un.create(e[0]));return uw(t,n)},{DST:"secp256k1_XMD:SHA-256_SSWU_RO_",encodeDST:"secp256k1_XMD:SHA-256_SSWU_NU_",p:Un.ORDER,m:1,k:128,expand:"xmd",hash:Or}),lw=jo({name:"FROST-secp256k1-SHA256-v1",Point:wt,hashToScalar:Wf.hashToScalar,hash:Or});pw=jo({name:"FROST-secp256k1-SHA256-TR-v1",Point:wt,hashToScalar:Wf.hashToScalar,hash:Or,parsePublicKey(e){let t=e.length;if(t!==32&&t!==33)throw new RangeError(`expected x-only or compressed public key, got length=${t}`);try{return t===32?Ta(ht(e)):wt.fromBytes(e)}catch{return wt.ZERO}},adjustScalar(e){let t=wt.BASE.multiply(e);return Zn(t.y)?e:wt.Fn.neg(e)},adjustPoint:e=>Zn(e.y)?e:e.negate(),challenge(e,t,n){return Qf(Fi(e),Fi(t),n)},adjustNonces:hw,adjustGroupCommitmentShare:(e,t)=>Zn(e.y)?t:t.negate(),adjustPublic:eu,adjustSecret:n1,adjustTx:{encode:e=>e.subarray(1),decode:e=>Ne(Uint8Array.of(2),e)},adjustDKG:e=>{let t=new Uint8Array(0);return{public:o1(e.public,t),secret:r1(e.secret,e.public,t)}}})});var ou=Ie(Zo=>{"use strict";Object.defineProperty(Zo,"__esModule",{value:!0});Zo.ExtendedSecp256k1Signature=Zo.Secp256k1Signature=void 0;var i1=zn();function $o(e){let t=0;for(let n of e)if(n===0)t++;else break;return e.slice(t)}var Na=2,Ra=class e{static fromFixedLength(t){if(t.length!==64)throw new Error(`Got invalid data length: ${t.length}. Expected 2x 32 bytes for the pair (r, s)`);return new e($o(t.slice(0,32)),$o(t.slice(32,64)))}static fromDer(t){let n=0;if(t[n++]!==48)throw new Error("Prefix 0x30 expected");let r=t[n++];if(t.length-n!==r)throw new Error("Data length mismatch detected");if(t[n++]!==Na)throw new Error("INTEGER tag expected");let i=t[n++];if(i>=128)throw new Error("Decoding length values above 127 not supported");let s=t.slice(n,n+i);if(n+=i,t[n++]!==Na)throw new Error("INTEGER tag expected");let c=t[n++];if(c>=128)throw new Error("Decoding length values above 127 not supported");let d=t.slice(n,n+c);return n+=c,new e($o(s),$o(d))}data;constructor(t,n){if(t.length>32||t.length===0||t[0]===0)throw new Error("Unsigned integer r must be encoded as unpadded big endian.");if(n.length>32||n.length===0||n[0]===0)throw new Error("Unsigned integer s must be encoded as unpadded big endian.");this.data={r:(0,i1.fixUint8Array)(t),s:(0,i1.fixUint8Array)(n)}}r(t){if(t===void 0)return this.data.r;{let n=t-this.data.r.length;if(n<0)throw new Error("Length too small to hold parameter r");let r=new Uint8Array(n);return new Uint8Array([...r,...this.data.r])}}s(t){if(t===void 0)return this.data.s;{let n=t-this.data.s.length;if(n<0)throw new Error("Length too small to hold parameter s");let r=new Uint8Array(n);return new Uint8Array([...r,...this.data.s])}}toFixedLength(){return new Uint8Array([...this.r(32),...this.s(32)])}toDer(){let t=this.data.r[0]>=128?new Uint8Array([0,...this.data.r]):this.data.r,n=this.data.s[0]>=128?new Uint8Array([0,...this.data.s]):this.data.s,r=t.length,o=n.length,i=new Uint8Array([Na,r,...t,Na,o,...n]);return new Uint8Array([48,i.length,...i])}};Zo.Secp256k1Signature=Ra;var ru=class e extends Ra{static fromFixedLength(t){if(t.length!==65)throw new Error(`Got invalid data length ${t.length}. Expected 32 + 32 + 1`);return new e($o(t.slice(0,32)),$o(t.slice(32,64)),t[64])}recovery;constructor(t,n,r){if(super(t,n),!Number.isInteger(r))throw new Error("The recovery parameter must be an integer.");if(r<0||r>4)throw new Error("The recovery parameter must be one of 0, 1, 2, 3.");this.recovery=r}toFixedLength(){return new Uint8Array([...this.r(32),...this.s(32),this.recovery])}};Zo.ExtendedSecp256k1Signature=ru});var c1=Ie(Ua=>{"use strict";Object.defineProperty(Ua,"__esModule",{value:!0});Ua.Secp256k1=void 0;var Cr=zn(),yw=as(),Pr=(nu(),vn(tu)),mw=ou();function s1(e){(0,yw.assert)(e>=0n);let t=e.toString(16);return t.length%2&&(t="0"+t),(0,Cr.fromHex)(t)}function a1(e){return BigInt("0x"+(0,Cr.toHex)(e))}var iu=class{static makeKeypair(t){if(t.length!==32)throw new Error("input data is not a valid secp256k1 private key");if(!Pr.secp256k1.utils.isValidSecretKey(t))throw new Error("input data is not a valid secp256k1 private key");return{privkey:t,pubkey:Pr.secp256k1.getPublicKey(t,!1)}}static createSignature(t,n){if(t.length===0)throw new Error("Message hash must not be empty");if(t.length>32)throw new Error("Message hash length must not exceed 32 bytes");let r=Pr.secp256k1.Signature.fromBytes(Pr.secp256k1.sign(t,n,{prehash:!1,lowS:!0,format:"recovered"}),"recovered"),{recovery:o,r:i,s}=r;if(typeof o!="number")throw new Error("Recovery param missing");return new mw.ExtendedSecp256k1Signature(s1(i),s1(s),o)}static verifySignature(t,n,r){if(n.length===0)throw new Error("Message hash must not be empty");if(n.length>32)throw new Error("Message hash length must not exceed 32 bytes");return Pr.secp256k1.verify(t.toDer(),n,r,{prehash:!1,lowS:!1,format:"der"})}static recoverPubkey(t,n){let r=new Pr.secp256k1.Signature(a1(t.r()),a1(t.s()),t.recovery).recoverPublicKey(n);return(0,Cr.fixUint8Array)(r.toBytes(!1))}static compressPubkey(t){switch(t.length){case 33:return(0,Cr.fixUint8Array)(t);case 65:return(0,Cr.fixUint8Array)(Pr.secp256k1.Point.fromBytes(t).toBytes(!0));default:throw new Error("Invalid pubkey length")}}static uncompressPubkey(t){switch(t.length){case 33:return(0,Cr.fixUint8Array)(Pr.secp256k1.Point.fromBytes(t).toBytes(!1));case 65:return(0,Cr.fixUint8Array)(t);default:throw new Error("Invalid pubkey length")}}static trimRecoveryByte(t){switch(t.length){case 64:return(0,Cr.fixUint8Array)(t);case 65:return t.slice(0,64);default:throw new Error("Invalid signature length")}}};Ua.Secp256k1=iu});var su=Ie(Lr=>{"use strict";Object.defineProperty(Lr,"__esModule",{value:!0});Lr.Sha512=Lr.Sha256=void 0;Lr.sha256=gw;Lr.sha512=bw;var f1=zn(),u1=(js(),vn(Ih)),d1=pa(),Ma=class{blockSize=512/8;impl=u1.sha256.create();constructor(t){t&&this.update(t)}update(t){return this.impl.update((0,d1.toRealUint8Array)(t)),this}digest(){return(0,f1.fixUint8Array)(this.impl.digest())}};Lr.Sha256=Ma;function gw(e){return new Ma(e).digest()}var Pa=class{blockSize=1024/8;impl=u1.sha512.create();constructor(t){t&&this.update(t)}update(t){return this.impl.update((0,d1.toRealUint8Array)(t)),this}digest(){return(0,f1.fixUint8Array)(this.impl.digest())}};Lr.Sha512=Pa;function bw(e){return new Pa(e).digest()}});var h1=Ie(Ca=>{"use strict";Object.defineProperty(Ca,"__esModule",{value:!0});Ca.Decimal=void 0;var l1=100,au=class e{static fromUserInput(t,n){if(e.verifyFractionalDigits(n),t==="")return e.zero(n);let r,o;t.startsWith("-")?(r=t.substring(1),o=2):(r=t,o=1);let i=r.match(/[^0-9.]/);if(i)throw new Error(`Invalid character at position ${i.index+o}`);let s,a;if(t.search(/\./)===-1)s=t,a="";else{let d=t.split(".");switch(d.length){case 0:case 1:throw new Error("Fewer than two elements in split result. This must not happen here.");case 2:if(!d[1])throw new Error("Fractional part missing");s=d[0],a=d[1].replace(/0+$/,"");break;default:throw new Error("More than one separator found")}}if(a.length>n)throw new Error("Got more fractional digits than supported");let c=BigInt(`${s}${a.padEnd(n,"0")}`);return new e(c,n)}static fromAtomics(t,n){if(typeof t=="string"){if(!t.match(/^-?[0-9]+$/))throw new Error("Invalid string format. Only integers in decimal representation supported.");return e.fromAtomics(BigInt(t),n)}return e.verifyFractionalDigits(n),new e(t,n)}static zero(t){return e.verifyFractionalDigits(t),new e(0n,t)}static one(t){return e.verifyFractionalDigits(t),new e(10n**BigInt(t),t)}static verifyFractionalDigits(t){if(!Number.isInteger(t))throw new Error("Fractional digits is not an integer");if(t<0)throw new Error("Fractional digits must not be negative");if(t>l1)throw new Error(`Fractional digits must not exceed ${l1}`)}static compare(t,n){if(t.fractionalDigits!==n.fractionalDigits)throw new Error("Fractional digits do not match");let r=t.data.atomics-n.data.atomics;return r<0n?-1:r>0n?1:0}get atomics(){return this.data.atomics.toString()}get fractionalDigits(){return this.data.fractionalDigits}data;constructor(t,n){this.data={atomics:t,fractionalDigits:n}}clone(){return new e(this.data.atomics,this.data.fractionalDigits)}floor(){if(this.isNegative())return this.neg().ceil().neg();let t=10n**BigInt(this.data.fractionalDigits),n=this.data.atomics/t;return this.data.atomics%t===0n?this.clone():new e(n*t,this.fractionalDigits)}ceil(){if(this.isNegative())return this.neg().floor().neg();let t=10n**BigInt(this.data.fractionalDigits),n=this.data.atomics/t;return this.data.atomics%t===0n?this.clone():new e((n+1n)*t,this.fractionalDigits)}adjustFractionalDigits(t){e.verifyFractionalDigits(t);let n=t-this.fractionalDigits;return n>0?new e(this.data.atomics*10n**BigInt(n),t):n===0?this.clone():new e(this.data.atomics/10n**BigInt(-n),t)}toString(){if(this.isNegative())return"-"+this.neg().toString();let t=10n**BigInt(this.data.fractionalDigits),n=this.data.atomics/t,r=this.data.atomics%t;if(r===0n)return n.toString();{let i=r.toString().padStart(this.data.fractionalDigits,"0").replace(/0+$/,"");return`${n.toString()}.${i}`}}toFloatApproximation(){let t=Number(this.toString());if(Number.isNaN(t))throw new Error("Conversion to number failed");return t}plus(t){if(this.fractionalDigits!==t.fractionalDigits)throw new Error("Fractional digits do not match");let n=this.data.atomics+t.data.atomics;return new e(n,this.fractionalDigits)}minus(t){if(this.fractionalDigits!==t.fractionalDigits)throw new Error("Fractional digits do not match");let n=this.data.atomics-t.data.atomics;return new e(n,this.fractionalDigits)}multiply(t){let n=this.data.atomics*t.toBigInt();return new e(n,this.fractionalDigits)}neg(){return new e(-this.data.atomics,this.data.fractionalDigits)}abs(){return this.isNegative()?this.neg():this.clone()}equals(t){return e.compare(this,t)===0}isNegative(){return this.data.atomics<0n}isLessThan(t){return e.compare(this,t)<0}isLessThanOrEqual(t){return e.compare(this,t)<=0}isGreaterThan(t){return e.compare(this,t)>0}isGreaterThanOrEqual(t){return e.compare(this,t)>=0}};Ca.Decimal=au});var p1=Ie(Yn=>{"use strict";Object.defineProperty(Yn,"__esModule",{value:!0});Yn.Uint64=Yn.Uint53=Yn.Int53=Yn.Uint32=void 0;var ww=18446744073709551615n,cu=class e{static fromBigEndianBytes(t){return e.fromBytes(t)}static fromBytes(t,n="be"){if(t.length!==4)throw new Error("Invalid input length. Expected 4 bytes.");for(let o=0;o<t.length;++o)if(!Number.isInteger(t[o])||t[o]>255||t[o]<0)throw new Error(`Invalid value in byte. Found: ${t[o]}`);let r=n==="be"?t:Array.from(t).reverse();return new e(r[0]*2**24+r[1]*2**16+r[2]*2**8+r[3])}static fromString(t){if(!t.match(/^[0-9]+$/))throw new Error("Invalid string format");return new e(Number.parseInt(t,10))}data;constructor(t){if(Number.isNaN(t))throw new Error("Input is not a number");if(!Number.isInteger(t))throw new Error("Input is not an integer");if(t<0||t>4294967295)throw new Error("Input not in uint32 range: "+t.toString());this.data=t}toBytesBigEndian(){return new Uint8Array([Math.floor(this.data/2**24)&255,Math.floor(this.data/2**16)&255,Math.floor(this.data/2**8)&255,Math.floor(this.data/2**0)&255])}toBytesLittleEndian(){return new Uint8Array([Math.floor(this.data/2**0)&255,Math.floor(this.data/2**8)&255,Math.floor(this.data/2**16)&255,Math.floor(this.data/2**24)&255])}toNumber(){return this.data}toBigInt(){return BigInt(this.toNumber())}toString(){return this.data.toString()}};Yn.Uint32=cu;var qi=class e{static fromString(t){if(!t.match(/^-?[0-9]+$/))throw new Error("Invalid string format");return new e(Number.parseInt(t,10))}data;constructor(t){if(Number.isNaN(t))throw new Error("Input is not a number");if(!Number.isInteger(t))throw new Error("Input is not an integer");if(t<Number.MIN_SAFE_INTEGER||t>Number.MAX_SAFE_INTEGER)throw new Error("Input not in int53 range: "+t.toString());this.data=t}toNumber(){return this.data}toBigInt(){return BigInt(this.toNumber())}toString(){return this.data.toString()}};Yn.Int53=qi;var fu=class e{static fromString(t){let n=qi.fromString(t);return new e(n.toNumber())}data;constructor(t){let n=new qi(t);if(n.toNumber()<0)throw new Error("Input is negative");this.data=n}toNumber(){return this.data.toNumber()}toBigInt(){return BigInt(this.toNumber())}toString(){return this.data.toString()}};Yn.Uint53=fu;var uu=class e{static fromBytesBigEndian(t){return e.fromBytes(t)}static fromBytes(t,n="be"){if(t.length!==8)throw new Error("Invalid input length. Expected 8 bytes.");let r=n==="be"?Array.from(t):Array.from(t).reverse(),o=0n;for(let i of r){if(o*=256n,!Number.isInteger(i)||i>255||i<0)throw new Error(`Invalid value in byte. Found: ${i}`);o+=BigInt(i)}return new e(o)}static fromString(t){if(!t.match(/^[0-9]+$/))throw new Error("Invalid string format");return new e(BigInt(t))}static fromNumber(t){if(Number.isNaN(t))throw new Error("Input is not a number");if(!Number.isInteger(t))throw new Error("Input is not an integer");if(!Number.isSafeInteger(t))throw new Error("Input is not a safe integer");let n=BigInt(t);return new e(n)}data;constructor(t){if(t<0n)throw new Error("Input is negative");if(t>ww)throw new Error("Input exceeds uint64 range");this.data=t}toBytesBigEndian(){return this.toBytesLittleEndian().reverse()}toBytesLittleEndian(){let t=new Uint8Array(8),n=this.data;for(let r=0;r<t.length;r++)t[r]=Number(n%256n),n/=256n;return t}toString(){return this.data.toString(10)}toBigInt(){return this.data}toNumber(){if(this.data>BigInt(Number.MAX_SAFE_INTEGER))throw new Error("number can only safely store up to 53 bits");return Number(this.data)}};Yn.Uint64=uu});var y1=Ie(En=>{"use strict";Object.defineProperty(En,"__esModule",{value:!0});En.Uint64=En.Uint53=En.Uint32=En.Int53=En.Decimal=void 0;var xw=h1();Object.defineProperty(En,"Decimal",{enumerable:!0,get:function(){return xw.Decimal}});var La=p1();Object.defineProperty(En,"Int53",{enumerable:!0,get:function(){return La.Int53}});Object.defineProperty(En,"Uint32",{enumerable:!0,get:function(){return La.Uint32}});Object.defineProperty(En,"Uint53",{enumerable:!0,get:function(){return La.Uint53}});Object.defineProperty(En,"Uint64",{enumerable:!0,get:function(){return La.Uint64}})});var b1=Ie(Pn=>{"use strict";Object.defineProperty(Pn,"__esModule",{value:!0});Pn.Slip10=Pn.Slip10RawIndex=Pn.Slip10Curve=void 0;Pn.slip10CurveFromString=Sw;Pn.pathToString=kw;Pn.stringToPath=Aw;var Ha=zn(),g1=y1(),m1=as(),Ew=(nu(),vn(tu)),Da=Cf(),Fa=su(),Mn;(function(e){e.Secp256k1="Bitcoin seed",e.Ed25519="ed25519 seed"})(Mn||(Pn.Slip10Curve=Mn={}));function qa(e){return BigInt("0x"+(0,Ha.toHex)(e))}function Bw(e){(0,m1.assert)(e>=0n),(0,m1.assert)(e<2n**(32n*8n));let t=e.toString(16).padStart(64,"0");return(0,Ha.fromHex)(t)}function Sw(e){switch(e){case Mn.Ed25519:return Mn.Ed25519;case Mn.Secp256k1:return Mn.Secp256k1;default:throw new Error(`Unknown curve string: '${e}'`)}}var Hi=class e extends g1.Uint32{static hardened(t){return new e(t+2**31)}static normal(t){return new e(t)}isHardened(){return this.data>=2**31}};Pn.Slip10RawIndex=Hi;var du=class e{static derivePath(t,n,r){let o=this.master(t,n);for(let i of r)o=this.child(t,o.privkey,o.chainCode,i);return o}static master(t,n){let r=new Da.Hmac(Fa.Sha512,(0,Ha.toAscii)(t)).update(n).digest(),o=r.slice(0,32),i=r.slice(32,64);return t!==Mn.Ed25519&&(this.isZero(o)||this.isGteN(t,o))?this.master(t,r):{chainCode:i,privkey:o}}static child(t,n,r,o){let i;if(o.isHardened()){let s=new Uint8Array([0,...n,...o.toBytesBigEndian()]);i=new Da.Hmac(Fa.Sha512,r).update(s).digest()}else{if(t===Mn.Ed25519)throw new Error("Normal keys are not allowed with ed25519");{let s=new Uint8Array([...e.serializedPoint(t,qa(n)),...o.toBytesBigEndian()]);i=new Da.Hmac(Fa.Sha512,r).update(s).digest()}}return this.childImpl(t,n,r,o,i)}static serializedPoint(t,n){if(t===Mn.Secp256k1)return(0,Ha.fixUint8Array)(Ew.secp256k1.Point.BASE.multiply(n).toBytes(!0));throw new Error("curve not supported")}static childImpl(t,n,r,o,i){let s=i.slice(0,32),a=i.slice(32,64),c=a;if(t===Mn.Ed25519)return{chainCode:c,privkey:s};let d=this.n(t),u=(qa(s)+qa(n))%d,l=Bw(u);if(this.isGteN(t,s)||this.isZero(l)){let f=new Da.Hmac(Fa.Sha512,r).update(new Uint8Array([1,...a,...o.toBytesBigEndian()])).digest();return this.childImpl(t,n,r,o,f)}return{chainCode:c,privkey:l}}static isZero(t){return t.every(n=>n===0)}static isGteN(t,n){return qa(n)>=this.n(t)}static n(t){if(t===Mn.Secp256k1)return 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;throw new Error("curve not supported")}};Pn.Slip10=du;function kw(e){return e.reduce((t,n)=>{let r=n.isHardened()?`${n.toNumber()-2147483648}'`:n.toString();return t+"/"+r},"m")}function Aw(e){if(!e.startsWith("m"))throw new Error("Path string must start with 'm'");let t=e.slice(1),n=new Array;for(;t;){let r=t.match(/^\/([0-9]+)('?)/);if(!r)throw new Error("Syntax error while reading path component");let[o,i,s]=r,a=g1.Uint53.fromString(i).toNumber();if(a>=2**31)throw new Error("Component value too high. Must not exceed 2**31-1.");s?n.push(Hi.hardened(a)):n.push(Hi.normal(a)),t=t.slice(o.length)}return n}});function ao(e){return e instanceof Uint8Array||ArrayBuffer.isView(e)&&e.constructor.name==="Uint8Array"&&"BYTES_PER_ELEMENT"in e&&e.BYTES_PER_ELEMENT===1}function w1(e,t=""){if(typeof e!="boolean")throw new TypeError(ja(t)+"expected boolean, got type="+typeof e);return e}function lr(e,t=""){if(typeof e!="number")throw new TypeError(ja(t)+"expected number, got "+typeof e);if(!Number.isSafeInteger(e)||e<0)throw new RangeError(ja(t)+"expected integer >= 0, got "+e);return e}function xt(e,t,n=""){if(ao(e)&&(t===void 0||e.length===t))return e;t!==void 0&&lr(t,"length");let r=ao(e),o=t!==void 0?` of length ${t}`:"",i=r?`length=${e.length}`:`type=${typeof e}`,s=ja(n)+"expected Uint8Array"+o+", got "+i;throw r?new RangeError(s):new TypeError(s)}function Cn(e){return new Uint32Array(e.buffer,e.byteOffset,Math.floor(e.byteLength/4))}function Dr(...e){for(let t=0;t<e.length;t++)e[t].fill(0)}function vw(e){return e<<24&4278190080|e<<8&16711680|e>>>8&65280|e>>>24&255}function Ow(e){for(let t=0;t<e.length;t++)e[t]=vw(e[t]);return e}function hr(e,t){return!e.byteLength||!t.byteLength?!1:e.buffer===t.buffer&&e.byteOffset<t.byteOffset+t.byteLength&&t.byteOffset<e.byteOffset+e.byteLength}function x1(e,t){if(hr(e,t)&&e.byteOffset<t.byteOffset)throw new RangeError("complex overlap of input and output is not supported")}function lu(e,t){if(e=xt(e),t=xt(t),e.length!==t.length)return!1;let n=0;for(let r=0;r<e.length;r++)n|=e[r]^t[r];return n===0}function Ka(e,t,n=0){for(let r=n;r<e.length;r++)if(ao(e[r]))throw new TypeError(t?"AAD expected as a single argument":"AAD not supported")}function Iw(e){if(!e)return!0;let t=new Error("cannot encrypt() twice with same key + nonce");throw Object.defineProperty(t,"code",{value:"ERR_CIPHER_ENCRYPT_TWICE"}),t}function pu(e,t,n=!0){if(lr(e,"expectedLength"),w1(n,"onlyAligned"),t===void 0)return new Uint8Array(e);if(xt(t,e,"output"),n&&!ji(t))throw new Error("invalid output, must be aligned");return t}function ji(e){return e.byteOffset%4===0}function za(e){xt(e);let t=new Uint8Array(e.length);return t.set(e),t}function E1(e=32){lr(e,"bytesLength");let t=typeof globalThis=="object"?globalThis.crypto:null;if(typeof t?.getRandomValues!="function")throw new Error("crypto.getRandomValues must be defined");if(e>65536)throw new RangeError(`"bytesLength" expected <= 65536, got ${e}`);return t.getRandomValues(new Uint8Array(e))}var ja,Mt,fn,hu,yu=Ce(()=>{ja=e=>e?`"${e}" `:"";Mt=new Uint8Array(new Uint32Array([287454020]).buffer)[0]===68;fn=Mt?e=>e:Ow;hu=(e,t)=>{function n(r,...o){if(xt(r,void 0,"key"),e.nonceLength!==void 0){let l=o[0];xt(l,e.varSizeNonce?void 0:e.nonceLength,"nonce"),o[0]=za(l)}let i=e.tagLength,s=e.nonceLength!==void 0?1:0;e.withAAD||Ka(o,!1,s),e.withAAD&&o[s]!==void 0&&xt(o[s],void 0,"AAD");let a=t(r,...o),c=(l,f)=>{if(f!==void 0){if(l!==2)throw new TypeError("cipher output not supported");xt(f,void 0,"output")}},d=!1;return{encrypt(l,f){return d=Iw(d),xt(l,void 0,"data"),c(a.encrypt.length,f),a.encrypt(l,f)},decrypt(l,f){if(xt(l,void 0,"data"),i&&l.length<i)throw new Error('"ciphertext" expected length >= tagLength='+i);return c(a.decrypt.length,f),a.decrypt(l,f)}}}return Object.assign(n,e),n}});function He(e,t){return e<<t|e>>>32-t}function Rw(e,t,n,r,o,i,s,a){let c=o.length,d=new Uint8Array(Va),u=Cn(d),l=Mt&&ji(o)&&ji(i),f=l?Cn(o):B1,h=l?Cn(i):B1;for(let y=0;y<c;s++){if(e(t,n,r,u,s,a),Mt||fn(u),s>=gu)throw new Error("arx: counter overflow");let g=Math.min(Va,c-y);if(l&&g===Va){let b=y/4;for(let x=0,B;x<Nw;x++)B=b+x,h[B]=f[B]^u[x];y+=Va;continue}for(let b=0,x;b<g;b++)x=y+b,i[x]=o[x]^d[b];y+=g}}function Yo(e,t=!1,n,r=8,o=!1,i=20){return(s,a,c,d,u=0)=>{xt(s,void 0,"key"),xt(a,void 0,"nonce"),xt(c,void 0,"data");let l=c.length,f=d!==void 0;if(d=pu(l,d,!1),f&&x1(c,d),lr(u),u<0||u>=gu)throw new Error("arx: counter overflow");let h=[],y=s.length,g,b;if(y===32)h.push(g=za(s)),b=Tw;else if(y===16&&t)g=new Uint8Array(32),g.set(s),g.set(s,16),b=_w,h.push(g);else return xt(s,32,"arx key"),d;(!Mt||!ji(a)||f&&hr(a,d))&&h.push(a=za(a));let x=Cn(g);if(n){if(a.length!==24)throw new Error("arx: extended nonce must be 24 bytes");let I=a.subarray(0,16);if(Mt)n(b,x,Cn(I),x);else{let M=fn(Uint32Array.from(b));n(M,x,Cn(I),x),Dr(M),fn(x)}a=a.subarray(16)}else Mt||fn(x);let B=16-r;if(B!==a.length)throw new Error(`arx: nonce must be ${B} or 16 bytes`);if(B!==12){let I=new Uint8Array(12);I.set(a,o?0:12-a.length),a=I,h.push(a)}let A=fn(Cn(a));try{return Rw(e,b,x,A,c,d,u,i),d}finally{Dr(...h)}}}function Ki(e,t,n,r,o){let i=pu(e,t,!1);if(t&&(hr(i,n)||hr(i,r)))throw new RangeError("output overlapping key or nonce is not supported");if(t&&o&&hr(i,o))throw new RangeError("output overlapping AAD is not supported");return i}var _w,Tw,Va,Nw,gu,B1,mu,bu,S1=Ce(()=>{yu();_w=Uint32Array.of(1634760805,824206446,2036477238,1797285236),Tw=Uint32Array.of(1634760805,857760878,2036477234,1797285236);Va=64,Nw=16,gu=4294967295,B1=Uint32Array.of();mu=class e{blockLen;keyLen;nonceLen;state;buf;key;nonce;pos;ctr;cipher;destroyed=!1;constructor(t,n,r,o,i,s){if(ao(s))throw new TypeError("personalization not supported");this.cipher=t,this.blockLen=n,this.keyLen=r,this.nonceLen=o,this.state=new Uint8Array(this.keyLen+this.nonceLen),this.reseed(i),this.ctr=0,this.pos=this.blockLen,this.buf=new Uint8Array(this.blockLen),this.key=this.state.subarray(0,this.keyLen),this.nonce=this.state.subarray(this.keyLen)}reseed(t){if(xt(t,void 0,"seed"),!t||t.length===0)throw new Error("entropy required");for(let n=0;n<t.length;n++)this.state[n%this.state.length]^=t[n];this.ctr=0,this.pos=this.blockLen}addEntropy(t,n){if(this.destroyed)throw new Error("cannot use destroyed PRG");if(ao(n))throw new TypeError("info not supported");if(xt(t,void 0,"seed"),t.length===0)throw new Error("entropy required");this.state.set(this.randomBytes(this.state.length)),this.reseed(t)}randomBytes(t,n){if(this.destroyed)throw new Error("cannot use destroyed PRG");if(ao(n))throw new TypeError("info not supported");if(lr(t),t===0)return new Uint8Array(0);let r=this.pos<this.blockLen?this.blockLen-this.pos:0,o=Math.ceil(Math.max(0,t-r)/this.blockLen);if(o>0&&this.ctr>gu-o)throw new Error("arx: counter overflow");let i=new Uint8Array(t),s=0;if(this.pos<this.blockLen){let d=Math.min(t,this.blockLen-this.pos);if(i.set(this.buf.subarray(this.pos,this.pos+d),0),this.pos+=d,s+=d,s===t)return i}let a=Math.floor((t-s)/this.blockLen);if(a>0){let d=a*this.blockLen,u=i.subarray(s,s+d);this.cipher(this.key,this.nonce,u,u,this.ctr),this.ctr+=a,s+=d}let c=t-s;return c>0&&(this.buf.fill(0),this.cipher(this.key,this.nonce,this.buf,this.buf,this.ctr++),i.set(this.buf.subarray(0,c),s),this.pos=c),i}clone(){if(this.destroyed)throw new Error("cannot use destroyed PRG");return new e(this.cipher,this.blockLen,this.keyLen,this.nonceLen,this.randomBytes(this.state.length))}clean(){this.pos=0,this.ctr=0,this.buf.fill(0),this.state.fill(0),this.destroyed=!0}},bu=(e,t,n,r)=>(lr(t,"blockLen"),lr(n,"keyLen"),lr(r,"nonceLen"),(o=E1(32),i)=>new mu(e,t,n,r,o,i))});function A1(e,t){let n=0;for(let i=0;i<5;i++){let s=e[t+i]+n;n=Math.floor(s*Wt),e[t+i]=s-n*k1}let r=e[t+5]+n;n=Math.floor(r/1048576),e[t+5]=r-n*1048576;let o=e[t]+n*5;n=Math.floor(o*Wt),e[t]=o-n*k1;for(let i=1;i<5;i++){let s=e[t+i]+n;n=s>>>22,e[t+i]=s&4194303}r=e[t+5]+n,n=r>>>20,e[t+5]=r&1048575,o=e[t]+n*5,n=o>>>22,e[t]=o&4194303,e[t+1]+=n}function Mw(e){let t=e[6],n=e[7],r=e[8],o=e[9],i=e[10],s=e[11],a=20*n,c=20*r,d=20*o,u=20*i,l=20*s;e[12]=t*t+n*l+r*u+o*d+i*c+s*a,e[13]=t*n+n*t+r*l+o*u+i*d+s*c,e[14]=t*r+n*n+r*t+o*l+i*u+s*d,e[15]=t*o+n*r+r*n+o*t+i*l+s*u,e[16]=t*i+n*o+r*r+o*n+i*t+s*l,e[17]=t*s+n*i+r*o+o*r+i*n+s*t,A1(e,12)}function wu(e,t,n){let r=e[0],o=e[1],i=e[2],s=e[3],a=e[4],c=e[5],d=e[6],u=e[7],l=e[8],f=e[9],h=e[10],y=e[11],g=e[12],b=e[13],x=e[14],B=e[15],A=e[16],I=e[17],M=20*u,C=20*l,F=20*f,N=20*h,_=20*y,T=20*b,k=20*x,v=20*B,X=20*A,Z=20*I;for(let R=0;R<n;R+=8){let E=t[R],V=t[R+1],K=t[R+2],D=t[R+3],O=t[R+4],U=t[R+5],m=t[R+6],p=t[R+7];r+=E&4194303,o+=(E>>>22|V<<10)&4194303,i+=(V>>>12|K<<20)&4194303,s+=K>>>2&4194303,a+=(K>>>24|D<<8)&4194303,c+=D>>>14|262144;let w=O&4194303,P=(O>>>22|U<<10)&4194303,L=(U>>>12|m<<20)&4194303,j=m>>>2&4194303,z=(m>>>24|p<<8)&4194303,J=p>>>14|262144,$=r*g+o*Z+i*X+s*v+a*k+c*T+w*d+P*_+L*N+j*F+z*C+J*M,ie=r*b+o*g+i*Z+s*X+a*v+c*k+w*u+P*d+L*_+j*N+z*F+J*C,de=r*x+o*b+i*g+s*Z+a*X+c*v+w*l+P*u+L*d+j*_+z*N+J*F,le=r*B+o*x+i*b+s*g+a*Z+c*X+w*f+P*l+L*u+j*d+z*_+J*N,ve=r*A+o*B+i*x+s*b+a*g+c*Z+w*h+P*f+L*l+j*u+z*d+J*_,Ee=r*I+o*A+i*B+s*x+a*b+c*g+w*y+P*h+L*f+j*l+z*u+J*d,xe=$*Wt|0,Y=ie*Wt|0,ke=de*Wt|0,me=le*Wt|0,Ae=ve*Wt|0,De=Ee*Wt|0,je=($&4194303)+De*20,st=(ie&4194303)+xe,he=(de&4194303)+Y,Le=(le&4194303)+ke,tt=(ve&4194303)+me,hn=(Ee&4194303)+Ae;r=(je&4194303)+(hn>>>22)*20,o=(st&4194303)+(je>>>22),i=(he&4194303)+(st>>>22),s=(Le&4194303)+(he>>>22),a=(tt&4194303)+(Le>>>22),c=(hn&4194303)+(tt>>>22)}e[0]=r,e[1]=o,e[2]=i,e[3]=s,e[4]=a,e[5]=c}function Ja(e,t,n,r,o,i=262144){let s=e[6],a=e[7],c=e[8],d=e[9],u=e[10],l=e[11],f=20*a,h=20*c,y=20*d,g=20*u,b=20*l,x=e[0]+(t&4194303),B=e[1]+((t>>>22|n<<10)&4194303),A=e[2]+((n>>>12|r<<20)&4194303),I=e[3]+(r>>>2&4194303),M=e[4]+((r>>>24|o<<8)&4194303),C=e[5]+(o>>>14|i),F=x*s+B*b+A*g+I*y+M*h+C*f,N=x*a+B*s+A*b+I*g+M*y+C*h,_=x*c+B*a+A*s+I*b+M*g+C*y,T=x*d+B*c+A*a+I*s+M*b+C*g,k=x*u+B*d+A*c+I*a+M*s+C*b,v=x*l+B*u+A*d+I*c+M*a+C*s,X=F*Wt|0,Z=N*Wt|0,R=_*Wt|0,E=T*Wt|0,V=k*Wt|0,K=v*Wt|0,D=(F&4194303)+K*20,O=(N&4194303)+X,U=(_&4194303)+Z,m=(T&4194303)+R,p=(k&4194303)+E,w=(v&4194303)+V;e[0]=(D&4194303)+(w>>>22)*20,e[1]=(O&4194303)+(D>>>22),e[2]=(U&4194303)+(O>>>22),e[3]=(m&4194303)+(U>>>22),e[4]=(p&4194303)+(m>>>22),e[5]=(w&4194303)+(p>>>22)}function xu(e,t,n,r,o,i){t&=268435455,n&=268435452,r&=268435452,o&=268435452,e.fill(0,0,6),e[6]=t&4194303,e[7]=(t>>>22|n<<10)&4194303,e[8]=(n>>>12|r<<20)&4194303,e[9]=r>>>2&4194303,e[10]=(r>>>24|o<<8)&4194303,e[11]=o>>>14,i&&Mw(e)}function v1(e,t,n,r){A1(e,0);let o=e[0],i=e[1],s=e[2],a=e[3],c=e[4],d=e[5],u=o+5,l=u>>>22;u&=4194303;let f=i+l;l=f>>>22,f&=4194303;let h=s+l;l=h>>>22,h&=4194303;let y=a+l;l=y>>>22,y&=4194303;let g=c+l;l=g>>>22,g&=4194303;let b=d+l;l=b>>>20,b&=1048575;let x=-l,B=~x;o=o&B|u&x,i=i&B|f&x,s=s&B|h&x,a=a&B|y&x,c=c&B|g&x,d=d&B|b&x;let A=0;for(let I=0;I<4;I++){A=(I===0?(o|i<<22)>>>0:I===1?(i>>>10|s<<12)>>>0:I===2?(s>>>20|a<<2|c<<24)>>>0:(c>>>8|d<<14)>>>0)+t[I]+Math.floor(A*Uw);let C=A|0;n[r+I*4]=C,n[r+I*4+1]=C>>>8,n[r+I*4+2]=C>>>16,n[r+I*4+3]=C>>>24}}var k1,Wt,Uw,O1=Ce(()=>{k1=4194304,Wt=1/4194304,Uw=1/4294967296});var F1={};Dn(F1,{__TESTS:()=>Dw,_poly1305_aead:()=>Hw,chacha12:()=>Lw,chacha20:()=>Pw,chacha20orig:()=>P1,chacha20poly1305:()=>jw,chacha8:()=>C1,hchacha:()=>M1,rngChacha20:()=>zw,rngChacha8:()=>Vw,xchacha20:()=>Cw,xchacha20poly1305:()=>Kw});function Bn(e,t,n,r,o,i=20){let s=e[0],a=e[1],c=e[2],d=e[3],u=t[0],l=t[1],f=t[2],h=t[3],y=t[4],g=t[5],b=t[6],x=t[7],B=o,A=n[0],I=n[1],M=n[2],C=s,F=a,N=c,_=d,T=u,k=l,v=f,X=h,Z=y,R=g,E=b,V=x,K=B,D=A,O=I,U=M;for(let p=0;p<i;p+=2)C=C+T|0,K=He(K^C,16),Z=Z+K|0,T=He(T^Z,12),C=C+T|0,K=He(K^C,8),Z=Z+K|0,T=He(T^Z,7),F=F+k|0,D=He(D^F,16),R=R+D|0,k=He(k^R,12),F=F+k|0,D=He(D^F,8),R=R+D|0,k=He(k^R,7),N=N+v|0,O=He(O^N,16),E=E+O|0,v=He(v^E,12),N=N+v|0,O=He(O^N,8),E=E+O|0,v=He(v^E,7),_=_+X|0,U=He(U^_,16),V=V+U|0,X=He(X^V,12),_=_+X|0,U=He(U^_,8),V=V+U|0,X=He(X^V,7),C=C+k|0,U=He(U^C,16),E=E+U|0,k=He(k^E,12),C=C+k|0,U=He(U^C,8),E=E+U|0,k=He(k^E,7),F=F+v|0,K=He(K^F,16),V=V+K|0,v=He(v^V,12),F=F+v|0,K=He(K^F,8),V=V+K|0,v=He(v^V,7),N=N+X|0,D=He(D^N,16),Z=Z+D|0,X=He(X^Z,12),N=N+X|0,D=He(D^N,8),Z=Z+D|0,X=He(X^Z,7),_=_+T|0,O=He(O^_,16),R=R+O|0,T=He(T^R,12),_=_+T|0,O=He(O^_,8),R=R+O|0,T=He(T^R,7);let m=0;r[m++]=s+C|0,r[m++]=a+F|0,r[m++]=c+N|0,r[m++]=d+_|0,r[m++]=u+T|0,r[m++]=l+k|0,r[m++]=f+v|0,r[m++]=h+X|0,r[m++]=y+Z|0,r[m++]=g+R|0,r[m++]=b+E|0,r[m++]=x+V|0,r[m++]=B+K|0,r[m++]=A+D|0,r[m++]=I+O|0,r[m++]=M+U|0}function M1(e,t,n,r){let o=Mt?e:fn(e.slice(0,4)),i=Mt?t:fn(t.slice(0,8)),s=Mt?n:fn(n.slice(0,4)),a=new Uint32Array(16);Bn(o,i,s.subarray(1),a,s[0]),a[0]-=o[0],a[1]-=o[1],a[2]-=o[2],a[3]-=o[3],a[12]-=s[0],a[13]-=s[1],a[14]-=s[2],a[15]-=s[3];let c=0;r[c++]=a[0],r[c++]=a[1],r[c++]=a[2],r[c++]=a[3],r[c++]=a[12],r[c++]=a[13],r[c++]=a[14],r[c++]=a[15],fn(r),Mt||Dr(o,i,s),Dr(a)}function Et(e,t){return e[t]|e[t+1]<<8|e[t+2]<<16|e[t+3]<<24}function T1(e){if(e>qw)throw new Error("arx: counter overflow")}function N1(e,t,n){e.length!==32&&xt(e,32,"arx key");for(let r=0;r<8;r++)Jt[r]=Et(e,r*4);if(n){if(t.length!==24)throw new Error("arx: extended nonce must be 24 bytes");for(let r=0;r<4;r++)Fr[r]=Et(t,r*4);Bn(pr,Jt,Fw,it,Fr[0]),Jt[0]=it[0]-pr[0]|0,Jt[1]=it[1]-pr[1]|0,Jt[2]=it[2]-pr[2]|0,Jt[3]=it[3]-pr[3]|0,Jt[4]=it[12]-Fr[0]|0,Jt[5]=it[13]-Fr[1]|0,Jt[6]=it[14]-Fr[2]|0,Jt[7]=it[15]-Fr[3]|0,Ln[0]=0,Ln[1]=Et(t,16),Ln[2]=Et(t,20)}else{if(t.length!==12)throw new Error("arx: nonce must be 12 or 16 bytes");Ln[0]=Et(t,0),Ln[1]=Et(t,4),Ln[2]=Et(t,8)}}function R1(e,t){let n=e.length,r=n-n%64,o=1;if(r>0)if(Mt&&((e.byteOffset|t.byteOffset)&3)===0){let s=Cn(e),a=Cn(t),c=r/4;for(let d=0;d<c;d+=16,o++){Bn(pr,Jt,Ln,it,o);for(let u=0;u<16;u++)a[d+u]=s[d+u]^it[u]}}else for(let s=0;s<r;s+=64,o++){Bn(pr,Jt,Ln,it,o),Mt||fn(it);for(let a=0;a<64;a++)t[s+a]=e[s+a]^qr[a]}let i=n-r;if(i>0){Bn(pr,Jt,Ln,it,o),Mt||fn(it);for(let s=0;s<i;s++)t[r+s]=e[r+s]^qr[s]}}function U1(e){let t=e.length,n=0;if(t>=128&&Mt){let i=t-t%32;if((e.byteOffset&3)===0)wu(yr,new Int32Array(e.buffer,e.byteOffset,i/4),i/4),n=i;else{for(;n<i;){let s=Math.min(4096,i-n);L1.set(e.subarray(n,n+s)),wu(yr,I1,s>>>2),n+=s}I1.fill(0)}}let r=t-t%16;for(;n<r;n+=16)Ja(yr,Et(e,n),Et(e,n+4),Et(e,n+8),Et(e,n+12));let o=t-r;if(o>0){it.fill(0,0,4);for(let i=0;i<o;i++)qr[i]=e[r+i];Ja(yr,Et(qr,0),Et(qr,4),Et(qr,8),Et(qr,12))}}function Ga(e,t,n,r,o){let i=t?t.length:0,s=Mt&&(e.length>=128||i>=128);if(o){for(let a=0;a<4;a++)co[a]=Et(o,16+a*4)>>>0;xu(yr,Et(o,0),Et(o,4),Et(o,8),Et(o,12),s)}else Bn(pr,Jt,Ln,it,0),co[0]=it[4],co[1]=it[5],co[2]=it[6],co[3]=it[7],xu(yr,it[0]|0,it[1]|0,it[2]|0,it[3]|0,s);i>0&&U1(t),e.length>0&&U1(e),Ja(yr,i|0,Math.floor(i/4294967296)|0,e.length|0,Math.floor(e.length/4294967296)|0),v1(yr,co,n,r)}function $a(e){Jt.fill(0),Ln.fill(0),Fr.fill(0),it.fill(0),yr.fill(0),co.fill(0),e&&zi.fill(0)}function Za(e){return e===void 0?void 0:xt(e,void 0,"AAD").subarray(0,e.length)}function D1(e){return(t,n,r,...o)=>(Ka(o,!0),{encrypt(i,s){let a=Za(r),c=i.length;T1(c);let d=Ki(c+16,s,t,n,a),u=d.subarray(0,c);try{N1(t,n,e);let l=i;return s&&hr(i,u)&&i.byteOffset<u.byteOffset&&(u.set(i),l=u),R1(l,u),Ga(u,a,d,c),d}finally{$a(!1)}},decrypt(i,s){let a=Za(r),c=i.length-16;T1(c);let d=Ki(c,s,t,n),u=i.subarray(0,c),l=i.subarray(c);try{if(N1(t,n,e),Ga(u,a,zi,0),!lu(l,zi))throw new Error("invalid tag");let f=u;return s&&hr(u,d)&&u.byteOffset<d.byteOffset&&(d.set(u),f=d),R1(f,d),d}finally{$a(!0)}}})}var P1,Pw,Cw,C1,Lw,Dw,pr,Jt,Ln,Fr,Fw,qr,it,L1,I1,yr,co,zi,_1,qw,Hw,jw,Kw,zw,Vw,q1=Ce(()=>{S1();O1();yu();P1=Yo(Bn,!0,void 0,8),Pw=Yo(Bn,!1,void 0,4),Cw=Yo(Bn,!1,M1,8),C1=Yo(Bn,!1,void 0,4,!1,8),Lw=Yo(Bn,!1,void 0,4,!1,12),Dw=Object.freeze({chachaCore:Bn}),pr=Uint32Array.of(1634760805,857760878,2036477234,1797285236),Jt=new Uint32Array(8),Ln=new Uint32Array(3),Fr=new Uint32Array(4),Fw=Fr.subarray(1),qr=new Uint8Array(64),it=new Uint32Array(qr.buffer),L1=new Uint8Array(4096),I1=new Int32Array(L1.buffer),yr=new Float64Array(18),co=new Uint32Array(4),zi=new Uint8Array(16),_1=new Uint8Array(32);qw=4294967294*64;Hw=e=>(t,n,r,...o)=>(Ka(o,!0),{encrypt(i,s){let a=Za(r),c=i.length,d=Ki(c+16,s,t,n,a),u=d.subarray(0,c),l=e(t,n,_1);try{return u.set(i),e(t,n,u,u,1),Ga(u,a,d,c,l),d}finally{Dr(l),$a(!1)}},decrypt(i,s){let a=Za(r),c=i.length-16,d=Ki(c,s,t,n),u=i.subarray(0,c),l=i.subarray(c),f=e(t,n,_1);try{if(Ga(u,a,zi,0,f),!lu(l,zi))throw new Error("invalid tag");return d.set(u),e(t,n,d,d,1),d}finally{Dr(f),$a(!0)}}}),jw=hu({blockSize:64,nonceLength:12,tagLength:16,withAAD:!0},D1(!1)),Kw=hu({blockSize:64,nonceLength:24,tagLength:16,withAAD:!0},D1(!0)),zw=bu(P1,64,32,8),Vw=bu(C1,64,32,12)});var j1=Ie(Xo=>{"use strict";Object.defineProperty(Xo,"__esModule",{value:!0});Xo.Xchacha20poly1305Ietf=Xo.xchacha20NonceLength=void 0;var H1=(q1(),vn(F1));Xo.xchacha20NonceLength=24;var Eu=class{static async encrypt(t,n,r){return(0,H1.xchacha20poly1305)(n,r,void 0).encrypt(t)}static async decrypt(t,n,r){return(0,H1.xchacha20poly1305)(n,r,void 0).decrypt(t)}};Xo.Xchacha20poly1305Ietf=Eu});var Bu=Ie(ge=>{"use strict";Object.defineProperty(ge,"__esModule",{value:!0});ge.Xchacha20poly1305Ietf=ge.xchacha20NonceLength=ge.stringToPath=ge.Slip10RawIndex=ge.slip10CurveFromString=ge.Slip10Curve=ge.Slip10=ge.pathToString=ge.sha512=ge.Sha512=ge.sha256=ge.Sha256=ge.Secp256k1Signature=ge.ExtendedSecp256k1Signature=ge.Secp256k1=ge.ripemd160=ge.Ripemd160=ge.Random=ge.keccak256=ge.Keccak256=ge.Hmac=ge.Ed25519Keypair=ge.Ed25519=ge.EnglishMnemonic=ge.Bip39=ge.isArgon2idOptions=ge.Argon2id=void 0;var K1=Hl();Object.defineProperty(ge,"Argon2id",{enumerable:!0,get:function(){return K1.Argon2id}});Object.defineProperty(ge,"isArgon2idOptions",{enumerable:!0,get:function(){return K1.isArgon2idOptions}});var z1=bh();Object.defineProperty(ge,"Bip39",{enumerable:!0,get:function(){return z1.Bip39}});Object.defineProperty(ge,"EnglishMnemonic",{enumerable:!0,get:function(){return z1.EnglishMnemonic}});var V1=Op();Object.defineProperty(ge,"Ed25519",{enumerable:!0,get:function(){return V1.Ed25519}});Object.defineProperty(ge,"Ed25519Keypair",{enumerable:!0,get:function(){return V1.Ed25519Keypair}});var Jw=Cf();Object.defineProperty(ge,"Hmac",{enumerable:!0,get:function(){return Jw.Hmac}});var J1=Np();Object.defineProperty(ge,"Keccak256",{enumerable:!0,get:function(){return J1.Keccak256}});Object.defineProperty(ge,"keccak256",{enumerable:!0,get:function(){return J1.keccak256}});var Gw=Rp();Object.defineProperty(ge,"Random",{enumerable:!0,get:function(){return Gw.Random}});var G1=Dp();Object.defineProperty(ge,"Ripemd160",{enumerable:!0,get:function(){return G1.Ripemd160}});Object.defineProperty(ge,"ripemd160",{enumerable:!0,get:function(){return G1.ripemd160}});var $w=c1();Object.defineProperty(ge,"Secp256k1",{enumerable:!0,get:function(){return $w.Secp256k1}});var $1=ou();Object.defineProperty(ge,"ExtendedSecp256k1Signature",{enumerable:!0,get:function(){return $1.ExtendedSecp256k1Signature}});Object.defineProperty(ge,"Secp256k1Signature",{enumerable:!0,get:function(){return $1.Secp256k1Signature}});var Ya=su();Object.defineProperty(ge,"Sha256",{enumerable:!0,get:function(){return Ya.Sha256}});Object.defineProperty(ge,"sha256",{enumerable:!0,get:function(){return Ya.sha256}});Object.defineProperty(ge,"Sha512",{enumerable:!0,get:function(){return Ya.Sha512}});Object.defineProperty(ge,"sha512",{enumerable:!0,get:function(){return Ya.sha512}});var Qo=b1();Object.defineProperty(ge,"pathToString",{enumerable:!0,get:function(){return Qo.pathToString}});Object.defineProperty(ge,"Slip10",{enumerable:!0,get:function(){return Qo.Slip10}});Object.defineProperty(ge,"Slip10Curve",{enumerable:!0,get:function(){return Qo.Slip10Curve}});Object.defineProperty(ge,"slip10CurveFromString",{enumerable:!0,get:function(){return Qo.slip10CurveFromString}});Object.defineProperty(ge,"Slip10RawIndex",{enumerable:!0,get:function(){return Qo.Slip10RawIndex}});Object.defineProperty(ge,"stringToPath",{enumerable:!0,get:function(){return Qo.stringToPath}});var Z1=j1();Object.defineProperty(ge,"xchacha20NonceLength",{enumerable:!0,get:function(){return Z1.xchacha20NonceLength}});Object.defineProperty(ge,"Xchacha20poly1305Ietf",{enumerable:!0,get:function(){return Z1.Xchacha20poly1305Ietf}})});var c2=Ie(Ji=>{"use strict";Object.defineProperty(Ji,"__esModule",{value:!0});Ji.utf8Length=xx;Ji.utf8Read=Ex;Ji.utf8Write=Bx;function xx(e){let t=0,n=0;for(let r=0;r<e.length;++r)n=e.charCodeAt(r),n<128?t+=1:n<2048?t+=2:(n&64512)===55296&&(e.charCodeAt(r+1)&64512)===56320?(++r,t+=4):t+=3;return t}function Ex(e,t,n){if(n-t<1)return"";let o=[],i=[],s=0,a;for(;t<n;)a=e[t++],a<128?o[s++]=a:a>191&&a<224?o[s++]=(a&31)<<6|e[t++]&63:a>239&&a<365?(a=((a&7)<<18|(e[t++]&63)<<12|(e[t++]&63)<<6|e[t++]&63)-65536,o[s++]=55296+(a>>10),o[s++]=56320+(a&1023)):o[s++]=(a&15)<<12|(e[t++]&63)<<6|e[t++]&63,s>8191&&((i||(i=[])).push(String.fromCharCode(...o)),s=0);return i?(s&&i.push(String.fromCharCode(...o.slice(0,s))),i.join("")):String.fromCharCode(...o.slice(0,s))}function Bx(e,t,n){let r=n,o,i;for(let s=0;s<e.length;++s)o=e.charCodeAt(s),o<128?t[n++]=o:o<2048?(t[n++]=o>>6|192,t[n++]=o&63|128):(o&64512)===55296&&((i=e.charCodeAt(s+1))&64512)===56320?(o=65536+((o&1023)<<10)+(i&1023),++s,t[n++]=o>>18|240,t[n++]=o>>12&63|128,t[n++]=o>>6&63|128,t[n++]=o&63|128):(t[n++]=o>>12|224,t[n++]=o>>6&63|128,t[n++]=o&63|128);return n-r}});var l2=Ie(Rt=>{"use strict";Object.defineProperty(Rt,"__esModule",{value:!0});Rt.varint64read=Sx;Rt.varint64write=kx;Rt.int64FromString=Ax;Rt.int64ToString=vx;Rt.uInt64ToString=u2;Rt.varint32write=Ix;Rt.varint32read=_x;Rt.zzEncode=Tx;Rt.zzDecode=Nx;Rt.readUInt32=Rx;Rt.readInt32=Ux;Rt.writeVarint32=Mx;Rt.writeVarint64=Px;Rt.int64Length=Cx;Rt.writeFixed32=Lx;Rt.writeByte=Dx;function Sx(){let e=0,t=0;for(let r=0;r<28;r+=7){let o=this.buf[this.pos++];if(e|=(o&127)<<r,(o&128)==0)return this.assertBounds(),[e,t]}let n=this.buf[this.pos++];if(e|=(n&15)<<28,t=(n&112)>>4,(n&128)==0)return this.assertBounds(),[e,t];for(let r=3;r<=31;r+=7){let o=this.buf[this.pos++];if(t|=(o&127)<<r,(o&128)==0)return this.assertBounds(),[e,t]}throw new Error("invalid varint")}function kx(e,t,n){for(let i=0;i<28;i=i+7){let s=e>>>i,a=!(!(s>>>7)&&t==0),c=(a?s|128:s)&255;if(n.push(c),!a)return}let r=e>>>28&15|(t&7)<<4,o=t>>3!=0;if(n.push((o?r|128:r)&255),!!o){for(let i=3;i<31;i=i+7){let s=t>>>i,a=!!(s>>>7),c=(a?s|128:s)&255;if(n.push(c),!a)return}n.push(t>>>31&1)}}var sc=4294967296;function Ax(e){let t=e[0]==="-";t&&(e=e.slice(1));let n=1e6,r=0,o=0;function i(s,a){let c=Number(e.slice(s,a));o*=n,r=r*n+c,r>=sc&&(o=o+(r/sc|0),r=r%sc)}return i(-24,-18),i(-18,-12),i(-12,-6),i(-6),t?d2(r,o):Lu(r,o)}function vx(e,t){let n=Lu(e,t),r=n.hi&2147483648;r&&(n=d2(n.lo,n.hi));let o=u2(n.lo,n.hi);return r?"-"+o:o}function u2(e,t){if({lo:e,hi:t}=Ox(e,t),t<=2097151)return String(sc*t+e);let n=e&16777215,r=(e>>>24|t<<8)&16777215,o=t>>16&65535,i=n+r*6777216+o*6710656,s=r+o*8147497,a=o*2,c=1e7;return i>=c&&(s+=Math.floor(i/c),i%=c),s>=c&&(a+=Math.floor(s/c),s%=c),a.toString()+f2(s)+f2(i)}function Ox(e,t){return{lo:e>>>0,hi:t>>>0}}function Lu(e,t){return{lo:e|0,hi:t|0}}function d2(e,t){return t=~t,e?e=~e+1:t+=1,Lu(e,t)}var f2=e=>{let t=String(e);return"0000000".slice(t.length)+t};function Ix(e,t){if(e>=0){for(;e>127;)t.push(e&127|128),e=e>>>7;t.push(e)}else{for(let n=0;n<9;n++)t.push(e&127|128),e=e>>7;t.push(1)}}function _x(){let e=this.buf[this.pos++],t=e&127;if((e&128)==0)return this.assertBounds(),t;if(e=this.buf[this.pos++],t|=(e&127)<<7,(e&128)==0)return this.assertBounds(),t;if(e=this.buf[this.pos++],t|=(e&127)<<14,(e&128)==0)return this.assertBounds(),t;if(e=this.buf[this.pos++],t|=(e&127)<<21,(e&128)==0)return this.assertBounds(),t;e=this.buf[this.pos++],t|=(e&15)<<28;for(let n=5;(e&128)!==0&&n<10;n++)e=this.buf[this.pos++];if((e&128)!=0)throw new Error("invalid varint");return this.assertBounds(),t>>>0}function Tx(e,t){let n=t>>31;return t=((t<<1|e>>>31)^n)>>>0,e=(e<<1^n)>>>0,[e,t]}function Nx(e,t){let n=-(e&1);return e=((e>>>1|t<<31)^n)>>>0,t=(t>>>1^n)>>>0,[e,t]}function Rx(e,t){return(e[t]|e[t+1]<<8|e[t+2]<<16)+e[t+3]*16777216}function Ux(e,t){return(e[t]|e[t+1]<<8|e[t+2]<<16)+(e[t+3]<<24)}function Mx(e,t,n){for(;e>127;)t[n++]=e&127|128,e>>>=7;t[n]=e}function Px(e,t,n){for(;e.hi;)t[n++]=e.lo&127|128,e.lo=(e.lo>>>7|e.hi<<25)>>>0,e.hi>>>=7;for(;e.lo>127;)t[n++]=e.lo&127|128,e.lo=e.lo>>>7;t[n++]=e.lo}function Cx(e,t){let n=e,r=(e>>>28|t<<4)>>>0,o=t>>>24;return o===0?r===0?n<16384?n<128?1:2:n<2097152?3:4:r<16384?r<128?5:6:r<2097152?7:8:o<128?9:10}function Lx(e,t,n){t[n]=e&255,t[n+1]=e>>>8&255,t[n+2]=e>>>16&255,t[n+3]=e>>>24}function Dx(e,t,n){t[n]=e&255}});var Wn=Ie(jr=>{"use strict";Object.defineProperty(jr,"__esModule",{value:!0});jr.BinaryWriter=jr.BinaryReader=jr.WireType=void 0;var Du=c2(),$e=l2(),ni;(function(e){e[e.Varint=0]="Varint",e[e.Fixed64=1]="Fixed64",e[e.Bytes=2]="Bytes",e[e.Fixed32=5]="Fixed32"})(ni||(jr.WireType=ni={}));var Fu=class{buf;pos;type;len;assertBounds(){if(this.pos>this.len)throw new RangeError("premature EOF")}constructor(t){this.buf=t?new Uint8Array(t):new Uint8Array(0),this.pos=0,this.type=0,this.len=this.buf.length}tag(){let t=this.uint32(),n=t>>>3,r=t&7;if(n<=0||r<0||r>5)throw new Error("illegal tag: field no "+n+" wire type "+r);return[n,r,t]}skip(t){if(typeof t=="number"){if(this.pos+t>this.len)throw h2(this,t);this.pos+=t}else do if(this.pos>=this.len)throw h2(this);while(this.buf[this.pos++]&128);return this}skipType(t){switch(t){case ni.Varint:this.skip();break;case ni.Fixed64:this.skip(8);break;case ni.Bytes:this.skip(this.uint32());break;case 3:for(;(t=this.uint32()&7)!==4;)this.skipType(t);break;case ni.Fixed32:this.skip(4);break;default:throw Error("invalid wire type "+t+" at offset "+this.pos)}return this}uint32(){return $e.varint32read.bind(this)()}int32(){return this.uint32()|0}sint32(){let t=this.uint32();return t%2===1?(t+1)/-2:t/2}fixed32(){let t=(0,$e.readUInt32)(this.buf,this.pos);return this.pos+=4,t}sfixed32(){let t=(0,$e.readInt32)(this.buf,this.pos);return this.pos+=4,t}int64(){let[t,n]=$e.varint64read.bind(this)();return BigInt((0,$e.int64ToString)(t,n))}uint64(){let[t,n]=$e.varint64read.bind(this)();return BigInt((0,$e.uInt64ToString)(t,n))}sint64(){let[t,n]=$e.varint64read.bind(this)();return[t,n]=(0,$e.zzDecode)(t,n),BigInt((0,$e.int64ToString)(t,n))}fixed64(){let t=this.sfixed32(),n=this.sfixed32();return BigInt((0,$e.uInt64ToString)(t,n))}sfixed64(){let t=this.sfixed32(),n=this.sfixed32();return BigInt((0,$e.int64ToString)(t,n))}float(){throw new Error("float not supported")}double(){throw new Error("double not supported")}bool(){let[t,n]=$e.varint64read.bind(this)();return t!==0||n!==0}bytes(){let t=this.uint32(),n=this.pos;return this.pos+=t,this.assertBounds(),this.buf.subarray(n,n+t)}string(){let t=this.bytes();return(0,Du.utf8Read)(t,0,t.length)}};jr.BinaryReader=Fu;var lo=class{fn;len;val;next;constructor(t,n,r){this.fn=t,this.len=n,this.val=r}proceed(t,n){this.fn&&this.fn(this.val,t,n)}},qu=class{head;tail;len;next;constructor(t){this.head=t.head,this.tail=t.tail,this.len=t.len,this.next=t.states}},Hu=class e{len=0;head;tail;states;constructor(){this.head=new lo(null,0,0),this.tail=this.head,this.states=null}static create(){return new e}static alloc(t){return typeof Uint8Array<"u"?qx(n=>new Uint8Array(n),Uint8Array.prototype.subarray)(t):new Array(t)}_push(t,n,r){return this.tail=this.tail.next=new lo(t,n,r),this.len+=n,this}finish(){let t=this.head.next,n=0,r=e.alloc(this.len);for(;t;)t.proceed(r,n),n+=t.len,t=t.next;return r}fork(){return this.states=new qu(this),this.head=this.tail=new lo(null,0,0),this.len=0,this}reset(){return this.states?(this.head=this.states.head,this.tail=this.states.tail,this.len=this.states.len,this.states=this.states.next):(this.head=this.tail=new lo(null,0,0),this.len=0),this}ldelim(){let t=this.head,n=this.tail,r=this.len;return this.reset().uint32(r),r&&(this.tail.next=t.next,this.tail=n,this.len+=r),this}tag(t,n){return this.uint32((t<<3|n)>>>0)}uint32(t){return this.len+=(this.tail=this.tail.next=new lo($e.writeVarint32,(t=t>>>0)<128?1:t<16384?2:t<2097152?3:t<268435456?4:5,t)).len,this}int32(t){return t<0?this._push($e.writeVarint64,10,(0,$e.int64FromString)(t.toString())):this.uint32(t)}sint32(t){return this.uint32((t<<1^t>>31)>>>0)}int64(t){let{lo:n,hi:r}=(0,$e.int64FromString)(t.toString());return this._push($e.writeVarint64,(0,$e.int64Length)(n,r),{lo:n,hi:r})}uint64=e.prototype.int64;sint64(t){let{lo:n,hi:r}=(0,$e.int64FromString)(t.toString());return[n,r]=(0,$e.zzEncode)(n,r),this._push($e.writeVarint64,(0,$e.int64Length)(n,r),{lo:n,hi:r})}fixed64(t){let{lo:n,hi:r}=(0,$e.int64FromString)(t.toString());return this._push($e.writeFixed32,4,n)._push($e.writeFixed32,4,r)}sfixed64=e.prototype.fixed64;bool(t){return this._push($e.writeByte,1,t?1:0)}fixed32(t){return this._push($e.writeFixed32,4,t>>>0)}sfixed32=e.prototype.fixed32;float(t){throw new Error("float not supported"+t)}double(t){throw new Error("double not supported"+t)}bytes(t){let n=t.length>>>0;return n?this.uint32(n)._push(Fx,n,t):this._push($e.writeByte,1,0)}string(t){let n=(0,Du.utf8Length)(t);return n?this.uint32(n)._push(Du.utf8Write,n,t):this._push($e.writeByte,1,0)}};jr.BinaryWriter=Hu;function Fx(e,t,n){if(typeof Uint8Array<"u")t.set(e,n);else for(let r=0;r<e.length;++r)t[n+r]=e[r]}function qx(e,t,n){let r=n||8192,o=r>>>1,i=null,s=r;return function(c){if(c<1||c>o)return e(c);s+c>r&&(i=e(r),s=0);let d=t.call(i,s,s+=c);return s&7&&(s=(s|7)+1),d}}function h2(e,t){return RangeError("index out of range: "+e.pos+" + "+(t||1)+" > "+e.len)}});var mr=Ie(Gt=>{"use strict";Object.defineProperty(Gt,"__esModule",{value:!0});Gt.setPaginationParams=void 0;Gt.bytesFromBase64=jx;Gt.base64FromBytes=zx;Gt.omitDefault=Vx;Gt.toDuration=Jx;Gt.fromDuration=Gx;Gt.isSet=ju;Gt.isObject=$x;Gt.isRpc=Yx;Gt.toTimestamp=Ku;Gt.fromTimestamp=Xx;Gt.fromJsonTimestamp=Wx;var ri=(()=>{if(typeof ri<"u")return ri;if(typeof self<"u")return self;if(typeof window<"u")return window;if(typeof global<"u")return global;throw"Unable to locate global object"})(),Hx=ri.atob||(e=>ri.Buffer.from(e,"base64").toString("binary"));function jx(e){let t=Hx(e),n=new Uint8Array(t.length);for(let r=0;r<t.length;++r)n[r]=t.charCodeAt(r);return n}var Kx=ri.btoa||(e=>ri.Buffer.from(e,"binary").toString("base64"));function zx(e){let t=[];return e.forEach(n=>{t.push(String.fromCharCode(n))}),Kx(t.join(""))}function Vx(e){if(typeof e=="string")return e===""?void 0:e;if(typeof e=="number")return e===0?void 0:e;if(typeof e=="boolean")return e===!1?void 0:e;if(typeof e=="bigint")return e===BigInt(0)?void 0:e;throw new Error(`Got unsupported type ${typeof e}`)}function Jx(e){return{seconds:BigInt(Math.floor(parseInt(e)/1e9)),nanos:parseInt(e)%1e9}}function Gx(e){return(parseInt(e.seconds.toString())*1e9+e.nanos).toString()}function ju(e){return e!=null}function $x(e){return typeof e=="object"&&e!==null}var Zx=(e,t)=>(t&&(typeof t?.countTotal<"u"&&(e.params["pagination.count_total"]=t.countTotal),typeof t?.key<"u"&&(e.params["pagination.key"]=Buffer.from(t.key).toString("base64")),typeof t?.limit<"u"&&(e.params["pagination.limit"]=t.limit.toString()),typeof t?.offset<"u"&&(e.params["pagination.offset"]=t.offset.toString()),typeof t?.reverse<"u"&&(e.params["pagination.reverse"]=t.reverse)),e);Gt.setPaginationParams=Zx;function Yx(e){return e!=null&&typeof e.request=="function"}function Ku(e){let t=e3(e.getTime()/1e3),n=e.getTime()%1e3*1e6;return{seconds:t,nanos:n}}function Xx(e){let t=Number(e.seconds)*1e3;return t+=e.nanos/1e6,new Date(t)}var Qx=e=>({seconds:ju(e.seconds)?BigInt(e.seconds.toString()):BigInt(0),nanos:ju(e.nanos)?Number(e.nanos):0});function Wx(e){return e instanceof Date?Ku(e):typeof e=="string"?Ku(new Date(e)):Qx(e)}function e3(e){return BigInt(Math.trunc(e))}});var Ju=Ie(oi=>{"use strict";Object.defineProperty(oi,"__esModule",{value:!0});oi.Any=oi.protobufPackage=void 0;var zu=Wn(),ac=mr();oi.protobufPackage="google.protobuf";function Vu(){return{typeUrl:"",value:new Uint8Array}}oi.Any={typeUrl:"/google.protobuf.Any",encode(e,t=zu.BinaryWriter.create()){return e.typeUrl!==""&&t.uint32(10).string(e.typeUrl),e.value.length!==0&&t.uint32(18).bytes(e.value),t},decode(e,t){let n=e instanceof zu.BinaryReader?e:new zu.BinaryReader(e),r=t===void 0?n.len:n.pos+t,o=Vu();for(;n.pos<r;){let i=n.uint32();switch(i>>>3){case 1:o.typeUrl=n.string();break;case 2:o.value=n.bytes();break;default:n.skipType(i&7);break}}return o},fromJSON(e){let t=Vu();return(0,ac.isSet)(e.typeUrl)&&(t.typeUrl=String(e.typeUrl)),(0,ac.isSet)(e.value)&&(t.value=(0,ac.bytesFromBase64)(e.value)),t},toJSON(e){let t={};return e.typeUrl!==void 0&&(t.typeUrl=e.typeUrl),e.value!==void 0&&(t.value=(0,ac.base64FromBytes)(e.value!==void 0?e.value:new Uint8Array)),t},fromPartial(e){let t=Vu();return t.typeUrl=e.typeUrl??"",t.value=e.value??new Uint8Array,t}}});var y2=Ie(ii=>{"use strict";Object.defineProperty(ii,"__esModule",{value:!0});ii.Timestamp=ii.protobufPackage=void 0;var Gu=Wn(),p2=mr();ii.protobufPackage="google.protobuf";function $u(){return{seconds:BigInt(0),nanos:0}}ii.Timestamp={typeUrl:"/google.protobuf.Timestamp",encode(e,t=Gu.BinaryWriter.create()){return e.seconds!==BigInt(0)&&t.uint32(8).int64(e.seconds),e.nanos!==0&&t.uint32(16).int32(e.nanos),t},decode(e,t){let n=e instanceof Gu.BinaryReader?e:new Gu.BinaryReader(e),r=t===void 0?n.len:n.pos+t,o=$u();for(;n.pos<r;){let i=n.uint32();switch(i>>>3){case 1:o.seconds=n.int64();break;case 2:o.nanos=n.int32();break;default:n.skipType(i&7);break}}return o},fromJSON(e){let t=$u();return(0,p2.isSet)(e.seconds)&&(t.seconds=BigInt(e.seconds.toString())),(0,p2.isSet)(e.nanos)&&(t.nanos=Number(e.nanos)),t},toJSON(e){let t={};return e.seconds!==void 0&&(t.seconds=(e.seconds||BigInt(0)).toString()),e.nanos!==void 0&&(t.nanos=Math.round(e.nanos)),t},fromPartial(e){let t=$u();return e.seconds!==void 0&&e.seconds!==null&&(t.seconds=BigInt(e.seconds.toString())),t.nanos=e.nanos??0,t}}});var Xu=Ie(Kr=>{"use strict";Object.defineProperty(Kr,"__esModule",{value:!0});Kr.CompactBitArray=Kr.MultiSignature=Kr.protobufPackage=void 0;var ai=Wn(),si=mr();Kr.protobufPackage="cosmos.crypto.multisig.v1beta1";function Zu(){return{signatures:[]}}Kr.MultiSignature={typeUrl:"/cosmos.crypto.multisig.v1beta1.MultiSignature",encode(e,t=ai.BinaryWriter.create()){for(let n of e.signatures)t.uint32(10).bytes(n);return t},decode(e,t){let n=e instanceof ai.BinaryReader?e:new ai.BinaryReader(e),r=t===void 0?n.len:n.pos+t,o=Zu();for(;n.pos<r;){let i=n.uint32();i>>>3===1?o.signatures.push(n.bytes()):n.skipType(i&7)}return o},fromJSON(e){let t=Zu();return Array.isArray(e?.signatures)&&(t.signatures=e.signatures.map(n=>(0,si.bytesFromBase64)(n))),t},toJSON(e){let t={};return e.signatures?t.signatures=e.signatures.map(n=>(0,si.base64FromBytes)(n!==void 0?n:new Uint8Array)):t.signatures=[],t},fromPartial(e){let t=Zu();return t.signatures=e.signatures?.map(n=>n)||[],t}};function Yu(){return{extraBitsStored:0,elems:new Uint8Array}}Kr.CompactBitArray={typeUrl:"/cosmos.crypto.multisig.v1beta1.CompactBitArray",encode(e,t=ai.BinaryWriter.create()){return e.extraBitsStored!==0&&t.uint32(8).uint32(e.extraBitsStored),e.elems.length!==0&&t.uint32(18).bytes(e.elems),t},decode(e,t){let n=e instanceof ai.BinaryReader?e:new ai.BinaryReader(e),r=t===void 0?n.len:n.pos+t,o=Yu();for(;n.pos<r;){let i=n.uint32();switch(i>>>3){case 1:o.extraBitsStored=n.uint32();break;case 2:o.elems=n.bytes();break;default:n.skipType(i&7);break}}return o},fromJSON(e){let t=Yu();return(0,si.isSet)(e.extraBitsStored)&&(t.extraBitsStored=Number(e.extraBitsStored)),(0,si.isSet)(e.elems)&&(t.elems=(0,si.bytesFromBase64)(e.elems)),t},toJSON(e){let t={};return e.extraBitsStored!==void 0&&(t.extraBitsStored=Math.round(e.extraBitsStored)),e.elems!==void 0&&(t.elems=(0,si.base64FromBytes)(e.elems!==void 0?e.elems:new Uint8Array)),t},fromPartial(e){let t=Yu();return t.extraBitsStored=e.extraBitsStored??0,t.elems=e.elems??new Uint8Array,t}}});var b2=Ie(_e=>{"use strict";Object.defineProperty(_e,"__esModule",{value:!0});_e.SignatureDescriptor_Data_Multi=_e.SignatureDescriptor_Data_Single=_e.SignatureDescriptor_Data=_e.SignatureDescriptor=_e.SignatureDescriptors=_e.SignMode=_e.protobufPackage=void 0;_e.signModeFromJSON=m2;_e.signModeToJSON=g2;var Gi=Xu(),$i=Ju(),$t=Wn(),er=mr();_e.protobufPackage="cosmos.tx.signing.v1beta1";var Ht;(function(e){e[e.SIGN_MODE_UNSPECIFIED=0]="SIGN_MODE_UNSPECIFIED",e[e.SIGN_MODE_DIRECT=1]="SIGN_MODE_DIRECT",e[e.SIGN_MODE_TEXTUAL=2]="SIGN_MODE_TEXTUAL",e[e.SIGN_MODE_DIRECT_AUX=3]="SIGN_MODE_DIRECT_AUX",e[e.SIGN_MODE_LEGACY_AMINO_JSON=127]="SIGN_MODE_LEGACY_AMINO_JSON",e[e.SIGN_MODE_EIP_191=191]="SIGN_MODE_EIP_191",e[e.UNRECOGNIZED=-1]="UNRECOGNIZED"})(Ht||(_e.SignMode=Ht={}));function m2(e){switch(e){case 0:case"SIGN_MODE_UNSPECIFIED":return Ht.SIGN_MODE_UNSPECIFIED;case 1:case"SIGN_MODE_DIRECT":return Ht.SIGN_MODE_DIRECT;case 2:case"SIGN_MODE_TEXTUAL":return Ht.SIGN_MODE_TEXTUAL;case 3:case"SIGN_MODE_DIRECT_AUX":return Ht.SIGN_MODE_DIRECT_AUX;case 127:case"SIGN_MODE_LEGACY_AMINO_JSON":return Ht.SIGN_MODE_LEGACY_AMINO_JSON;case 191:case"SIGN_MODE_EIP_191":return Ht.SIGN_MODE_EIP_191;default:return Ht.UNRECOGNIZED}}function g2(e){switch(e){case Ht.SIGN_MODE_UNSPECIFIED:return"SIGN_MODE_UNSPECIFIED";case Ht.SIGN_MODE_DIRECT:return"SIGN_MODE_DIRECT";case Ht.SIGN_MODE_TEXTUAL:return"SIGN_MODE_TEXTUAL";case Ht.SIGN_MODE_DIRECT_AUX:return"SIGN_MODE_DIRECT_AUX";case Ht.SIGN_MODE_LEGACY_AMINO_JSON:return"SIGN_MODE_LEGACY_AMINO_JSON";case Ht.SIGN_MODE_EIP_191:return"SIGN_MODE_EIP_191";case Ht.UNRECOGNIZED:default:return"UNRECOGNIZED"}}function Qu(){return{signatures:[]}}_e.SignatureDescriptors={typeUrl:"/cosmos.tx.signing.v1beta1.SignatureDescriptors",encode(e,t=$t.BinaryWriter.create()){for(let n of e.signatures)_e.SignatureDescriptor.encode(n,t.uint32(10).fork()).ldelim();return t},decode(e,t){let n=e instanceof $t.BinaryReader?e:new $t.BinaryReader(e),r=t===void 0?n.len:n.pos+t,o=Qu();for(;n.pos<r;){let i=n.uint32();i>>>3===1?o.signatures.push(_e.SignatureDescriptor.decode(n,n.uint32())):n.skipType(i&7)}return o},fromJSON(e){let t=Qu();return Array.isArray(e?.signatures)&&(t.signatures=e.signatures.map(n=>_e.SignatureDescriptor.fromJSON(n))),t},toJSON(e){let t={};return e.signatures?t.signatures=e.signatures.map(n=>n?_e.SignatureDescriptor.toJSON(n):void 0):t.signatures=[],t},fromPartial(e){let t=Qu();return t.signatures=e.signatures?.map(n=>_e.SignatureDescriptor.fromPartial(n))||[],t}};function Wu(){return{publicKey:void 0,data:void 0,sequence:BigInt(0)}}_e.SignatureDescriptor={typeUrl:"/cosmos.tx.signing.v1beta1.SignatureDescriptor",encode(e,t=$t.BinaryWriter.create()){return e.publicKey!==void 0&&$i.Any.encode(e.publicKey,t.uint32(10).fork()).ldelim(),e.data!==void 0&&_e.SignatureDescriptor_Data.encode(e.data,t.uint32(18).fork()).ldelim(),e.sequence!==BigInt(0)&&t.uint32(24).uint64(e.sequence),t},decode(e,t){let n=e instanceof $t.BinaryReader?e:new $t.BinaryReader(e),r=t===void 0?n.len:n.pos+t,o=Wu();for(;n.pos<r;){let i=n.uint32();switch(i>>>3){case 1:o.publicKey=$i.Any.decode(n,n.uint32());break;case 2:o.data=_e.SignatureDescriptor_Data.decode(n,n.uint32());break;case 3:o.sequence=n.uint64();break;default:n.skipType(i&7);break}}return o},fromJSON(e){let t=Wu();return(0,er.isSet)(e.publicKey)&&(t.publicKey=$i.Any.fromJSON(e.publicKey)),(0,er.isSet)(e.data)&&(t.data=_e.SignatureDescriptor_Data.fromJSON(e.data)),(0,er.isSet)(e.sequence)&&(t.sequence=BigInt(e.sequence.toString())),t},toJSON(e){let t={};return e.publicKey!==void 0&&(t.publicKey=e.publicKey?$i.Any.toJSON(e.publicKey):void 0),e.data!==void 0&&(t.data=e.data?_e.SignatureDescriptor_Data.toJSON(e.data):void 0),e.sequence!==void 0&&(t.sequence=(e.sequence||BigInt(0)).toString()),t},fromPartial(e){let t=Wu();return e.publicKey!==void 0&&e.publicKey!==null&&(t.publicKey=$i.Any.fromPartial(e.publicKey)),e.data!==void 0&&e.data!==null&&(t.data=_e.SignatureDescriptor_Data.fromPartial(e.data)),e.sequence!==void 0&&e.sequence!==null&&(t.sequence=BigInt(e.sequence.toString())),t}};function ed(){return{single:void 0,multi:void 0}}_e.SignatureDescriptor_Data={typeUrl:"/cosmos.tx.signing.v1beta1.Data",encode(e,t=$t.BinaryWriter.create()){return e.single!==void 0&&_e.SignatureDescriptor_Data_Single.encode(e.single,t.uint32(10).fork()).ldelim(),e.multi!==void 0&&_e.SignatureDescriptor_Data_Multi.encode(e.multi,t.uint32(18).fork()).ldelim(),t},decode(e,t){let n=e instanceof $t.BinaryReader?e:new $t.BinaryReader(e),r=t===void 0?n.len:n.pos+t,o=ed();for(;n.pos<r;){let i=n.uint32();switch(i>>>3){case 1:o.single=_e.SignatureDescriptor_Data_Single.decode(n,n.uint32());break;case 2:o.multi=_e.SignatureDescriptor_Data_Multi.decode(n,n.uint32());break;default:n.skipType(i&7);break}}return o},fromJSON(e){let t=ed();return(0,er.isSet)(e.single)&&(t.single=_e.SignatureDescriptor_Data_Single.fromJSON(e.single)),(0,er.isSet)(e.multi)&&(t.multi=_e.SignatureDescriptor_Data_Multi.fromJSON(e.multi)),t},toJSON(e){let t={};return e.single!==void 0&&(t.single=e.single?_e.SignatureDescriptor_Data_Single.toJSON(e.single):void 0),e.multi!==void 0&&(t.multi=e.multi?_e.SignatureDescriptor_Data_Multi.toJSON(e.multi):void 0),t},fromPartial(e){let t=ed();return e.single!==void 0&&e.single!==null&&(t.single=_e.SignatureDescriptor_Data_Single.fromPartial(e.single)),e.multi!==void 0&&e.multi!==null&&(t.multi=_e.SignatureDescriptor_Data_Multi.fromPartial(e.multi)),t}};function td(){return{mode:0,signature:new Uint8Array}}_e.SignatureDescriptor_Data_Single={typeUrl:"/cosmos.tx.signing.v1beta1.Single",encode(e,t=$t.BinaryWriter.create()){return e.mode!==0&&t.uint32(8).int32(e.mode),e.signature.length!==0&&t.uint32(18).bytes(e.signature),t},decode(e,t){let n=e instanceof $t.BinaryReader?e:new $t.BinaryReader(e),r=t===void 0?n.len:n.pos+t,o=td();for(;n.pos<r;){let i=n.uint32();switch(i>>>3){case 1:o.mode=n.int32();break;case 2:o.signature=n.bytes();break;default:n.skipType(i&7);break}}return o},fromJSON(e){let t=td();return(0,er.isSet)(e.mode)&&(t.mode=m2(e.mode)),(0,er.isSet)(e.signature)&&(t.signature=(0,er.bytesFromBase64)(e.signature)),t},toJSON(e){let t={};return e.mode!==void 0&&(t.mode=g2(e.mode)),e.signature!==void 0&&(t.signature=(0,er.base64FromBytes)(e.signature!==void 0?e.signature:new Uint8Array)),t},fromPartial(e){let t=td();return t.mode=e.mode??0,t.signature=e.signature??new Uint8Array,t}};function nd(){return{bitarray:void 0,signatures:[]}}_e.SignatureDescriptor_Data_Multi={typeUrl:"/cosmos.tx.signing.v1beta1.Multi",encode(e,t=$t.BinaryWriter.create()){e.bitarray!==void 0&&Gi.CompactBitArray.encode(e.bitarray,t.uint32(10).fork()).ldelim();for(let n of e.signatures)_e.SignatureDescriptor_Data.encode(n,t.uint32(18).fork()).ldelim();return t},decode(e,t){let n=e instanceof $t.BinaryReader?e:new $t.BinaryReader(e),r=t===void 0?n.len:n.pos+t,o=nd();for(;n.pos<r;){let i=n.uint32();switch(i>>>3){case 1:o.bitarray=Gi.CompactBitArray.decode(n,n.uint32());break;case 2:o.signatures.push(_e.SignatureDescriptor_Data.decode(n,n.uint32()));break;default:n.skipType(i&7);break}}return o},fromJSON(e){let t=nd();return(0,er.isSet)(e.bitarray)&&(t.bitarray=Gi.CompactBitArray.fromJSON(e.bitarray)),Array.isArray(e?.signatures)&&(t.signatures=e.signatures.map(n=>_e.SignatureDescriptor_Data.fromJSON(n))),t},toJSON(e){let t={};return e.bitarray!==void 0&&(t.bitarray=e.bitarray?Gi.CompactBitArray.toJSON(e.bitarray):void 0),e.signatures?t.signatures=e.signatures.map(n=>n?_e.SignatureDescriptor_Data.toJSON(n):void 0):t.signatures=[],t},fromPartial(e){let t=nd();return e.bitarray!==void 0&&e.bitarray!==null&&(t.bitarray=Gi.CompactBitArray.fromPartial(e.bitarray)),t.signatures=e.signatures?.map(n=>_e.SignatureDescriptor_Data.fromPartial(n))||[],t}}});var cc=Ie(Sn=>{"use strict";Object.defineProperty(Sn,"__esModule",{value:!0});Sn.DecProto=Sn.IntProto=Sn.DecCoin=Sn.Coin=Sn.protobufPackage=void 0;var kn=Wn(),ci=mr();Sn.protobufPackage="cosmos.base.v1beta1";function rd(){return{denom:"",amount:""}}Sn.Coin={typeUrl:"/cosmos.base.v1beta1.Coin",encode(e,t=kn.BinaryWriter.create()){return e.denom!==""&&t.uint32(10).string(e.denom),e.amount!==""&&t.uint32(18).string(e.amount),t},decode(e,t){let n=e instanceof kn.BinaryReader?e:new kn.BinaryReader(e),r=t===void 0?n.len:n.pos+t,o=rd();for(;n.pos<r;){let i=n.uint32();switch(i>>>3){case 1:o.denom=n.string();break;case 2:o.amount=n.string();break;default:n.skipType(i&7);break}}return o},fromJSON(e){let t=rd();return(0,ci.isSet)(e.denom)&&(t.denom=String(e.denom)),(0,ci.isSet)(e.amount)&&(t.amount=String(e.amount)),t},toJSON(e){let t={};return e.denom!==void 0&&(t.denom=e.denom),e.amount!==void 0&&(t.amount=e.amount),t},fromPartial(e){let t=rd();return t.denom=e.denom??"",t.amount=e.amount??"",t}};function od(){return{denom:"",amount:""}}Sn.DecCoin={typeUrl:"/cosmos.base.v1beta1.DecCoin",encode(e,t=kn.BinaryWriter.create()){return e.denom!==""&&t.uint32(10).string(e.denom),e.amount!==""&&t.uint32(18).string(e.amount),t},decode(e,t){let n=e instanceof kn.BinaryReader?e:new kn.BinaryReader(e),r=t===void 0?n.len:n.pos+t,o=od();for(;n.pos<r;){let i=n.uint32();switch(i>>>3){case 1:o.denom=n.string();break;case 2:o.amount=n.string();break;default:n.skipType(i&7);break}}return o},fromJSON(e){let t=od();return(0,ci.isSet)(e.denom)&&(t.denom=String(e.denom)),(0,ci.isSet)(e.amount)&&(t.amount=String(e.amount)),t},toJSON(e){let t={};return e.denom!==void 0&&(t.denom=e.denom),e.amount!==void 0&&(t.amount=e.amount),t},fromPartial(e){let t=od();return t.denom=e.denom??"",t.amount=e.amount??"",t}};function id(){return{int:""}}Sn.IntProto={typeUrl:"/cosmos.base.v1beta1.IntProto",encode(e,t=kn.BinaryWriter.create()){return e.int!==""&&t.uint32(10).string(e.int),t},decode(e,t){let n=e instanceof kn.BinaryReader?e:new kn.BinaryReader(e),r=t===void 0?n.len:n.pos+t,o=id();for(;n.pos<r;){let i=n.uint32();i>>>3===1?o.int=n.string():n.skipType(i&7)}return o},fromJSON(e){let t=id();return(0,ci.isSet)(e.int)&&(t.int=String(e.int)),t},toJSON(e){let t={};return e.int!==void 0&&(t.int=e.int),t},fromPartial(e){let t=id();return t.int=e.int??"",t}};function sd(){return{dec:""}}Sn.DecProto={typeUrl:"/cosmos.base.v1beta1.DecProto",encode(e,t=kn.BinaryWriter.create()){return e.dec!==""&&t.uint32(10).string(e.dec),t},decode(e,t){let n=e instanceof kn.BinaryReader?e:new kn.BinaryReader(e),r=t===void 0?n.len:n.pos+t,o=sd();for(;n.pos<r;){let i=n.uint32();i>>>3===1?o.dec=n.string():n.skipType(i&7)}return o},fromJSON(e){let t=sd();return(0,ci.isSet)(e.dec)&&(t.dec=String(e.dec)),t},toJSON(e){let t={};return e.dec!==void 0&&(t.dec=e.dec),t},fromPartial(e){let t=sd();return t.dec=e.dec??"",t}}});var w2=Ie(oe=>{"use strict";Object.defineProperty(oe,"__esModule",{value:!0});oe.AuxSignerData=oe.Tip=oe.Fee=oe.ModeInfo_Multi=oe.ModeInfo_Single=oe.ModeInfo=oe.SignerInfo=oe.AuthInfo=oe.TxBody=oe.SignDocDirectAux=oe.SignDoc=oe.TxRaw=oe.Tx=oe.protobufPackage=void 0;var ft=Ju(),ad=y2(),fc=b2(),Zi=Xu(),tr=cc(),Me=Wn(),Se=mr();oe.protobufPackage="cosmos.tx.v1beta1";function cd(){return{body:void 0,authInfo:void 0,signatures:[]}}oe.Tx={typeUrl:"/cosmos.tx.v1beta1.Tx",encode(e,t=Me.BinaryWriter.create()){e.body!==void 0&&oe.TxBody.encode(e.body,t.uint32(10).fork()).ldelim(),e.authInfo!==void 0&&oe.AuthInfo.encode(e.authInfo,t.uint32(18).fork()).ldelim();for(let n of e.signatures)t.uint32(26).bytes(n);return t},decode(e,t){let n=e instanceof Me.BinaryReader?e:new Me.BinaryReader(e),r=t===void 0?n.len:n.pos+t,o=cd();for(;n.pos<r;){let i=n.uint32();switch(i>>>3){case 1:o.body=oe.TxBody.decode(n,n.uint32());break;case 2:o.authInfo=oe.AuthInfo.decode(n,n.uint32());break;case 3:o.signatures.push(n.bytes());break;default:n.skipType(i&7);break}}return o},fromJSON(e){let t=cd();return(0,Se.isSet)(e.body)&&(t.body=oe.TxBody.fromJSON(e.body)),(0,Se.isSet)(e.authInfo)&&(t.authInfo=oe.AuthInfo.fromJSON(e.authInfo)),Array.isArray(e?.signatures)&&(t.signatures=e.signatures.map(n=>(0,Se.bytesFromBase64)(n))),t},toJSON(e){let t={};return e.body!==void 0&&(t.body=e.body?oe.TxBody.toJSON(e.body):void 0),e.authInfo!==void 0&&(t.authInfo=e.authInfo?oe.AuthInfo.toJSON(e.authInfo):void 0),e.signatures?t.signatures=e.signatures.map(n=>(0,Se.base64FromBytes)(n!==void 0?n:new Uint8Array)):t.signatures=[],t},fromPartial(e){let t=cd();return e.body!==void 0&&e.body!==null&&(t.body=oe.TxBody.fromPartial(e.body)),e.authInfo!==void 0&&e.authInfo!==null&&(t.authInfo=oe.AuthInfo.fromPartial(e.authInfo)),t.signatures=e.signatures?.map(n=>n)||[],t}};function fd(){return{bodyBytes:new Uint8Array,authInfoBytes:new Uint8Array,signatures:[]}}oe.TxRaw={typeUrl:"/cosmos.tx.v1beta1.TxRaw",encode(e,t=Me.BinaryWriter.create()){e.bodyBytes.length!==0&&t.uint32(10).bytes(e.bodyBytes),e.authInfoBytes.length!==0&&t.uint32(18).bytes(e.authInfoBytes);for(let n of e.signatures)t.uint32(26).bytes(n);return t},decode(e,t){let n=e instanceof Me.BinaryReader?e:new Me.BinaryReader(e),r=t===void 0?n.len:n.pos+t,o=fd();for(;n.pos<r;){let i=n.uint32();switch(i>>>3){case 1:o.bodyBytes=n.bytes();break;case 2:o.authInfoBytes=n.bytes();break;case 3:o.signatures.push(n.bytes());break;default:n.skipType(i&7);break}}return o},fromJSON(e){let t=fd();return(0,Se.isSet)(e.bodyBytes)&&(t.bodyBytes=(0,Se.bytesFromBase64)(e.bodyBytes)),(0,Se.isSet)(e.authInfoBytes)&&(t.authInfoBytes=(0,Se.bytesFromBase64)(e.authInfoBytes)),Array.isArray(e?.signatures)&&(t.signatures=e.signatures.map(n=>(0,Se.bytesFromBase64)(n))),t},toJSON(e){let t={};return e.bodyBytes!==void 0&&(t.bodyBytes=(0,Se.base64FromBytes)(e.bodyBytes!==void 0?e.bodyBytes:new Uint8Array)),e.authInfoBytes!==void 0&&(t.authInfoBytes=(0,Se.base64FromBytes)(e.authInfoBytes!==void 0?e.authInfoBytes:new Uint8Array)),e.signatures?t.signatures=e.signatures.map(n=>(0,Se.base64FromBytes)(n!==void 0?n:new Uint8Array)):t.signatures=[],t},fromPartial(e){let t=fd();return t.bodyBytes=e.bodyBytes??new Uint8Array,t.authInfoBytes=e.authInfoBytes??new Uint8Array,t.signatures=e.signatures?.map(n=>n)||[],t}};function ud(){return{bodyBytes:new Uint8Array,authInfoBytes:new Uint8Array,chainId:"",accountNumber:BigInt(0)}}oe.SignDoc={typeUrl:"/cosmos.tx.v1beta1.SignDoc",encode(e,t=Me.BinaryWriter.create()){return e.bodyBytes.length!==0&&t.uint32(10).bytes(e.bodyBytes),e.authInfoBytes.length!==0&&t.uint32(18).bytes(e.authInfoBytes),e.chainId!==""&&t.uint32(26).string(e.chainId),e.accountNumber!==BigInt(0)&&t.uint32(32).uint64(e.accountNumber),t},decode(e,t){let n=e instanceof Me.BinaryReader?e:new Me.BinaryReader(e),r=t===void 0?n.len:n.pos+t,o=ud();for(;n.pos<r;){let i=n.uint32();switch(i>>>3){case 1:o.bodyBytes=n.bytes();break;case 2:o.authInfoBytes=n.bytes();break;case 3:o.chainId=n.string();break;case 4:o.accountNumber=n.uint64();break;default:n.skipType(i&7);break}}return o},fromJSON(e){let t=ud();return(0,Se.isSet)(e.bodyBytes)&&(t.bodyBytes=(0,Se.bytesFromBase64)(e.bodyBytes)),(0,Se.isSet)(e.authInfoBytes)&&(t.authInfoBytes=(0,Se.bytesFromBase64)(e.authInfoBytes)),(0,Se.isSet)(e.chainId)&&(t.chainId=String(e.chainId)),(0,Se.isSet)(e.accountNumber)&&(t.accountNumber=BigInt(e.accountNumber.toString())),t},toJSON(e){let t={};return e.bodyBytes!==void 0&&(t.bodyBytes=(0,Se.base64FromBytes)(e.bodyBytes!==void 0?e.bodyBytes:new Uint8Array)),e.authInfoBytes!==void 0&&(t.authInfoBytes=(0,Se.base64FromBytes)(e.authInfoBytes!==void 0?e.authInfoBytes:new Uint8Array)),e.chainId!==void 0&&(t.chainId=e.chainId),e.accountNumber!==void 0&&(t.accountNumber=(e.accountNumber||BigInt(0)).toString()),t},fromPartial(e){let t=ud();return t.bodyBytes=e.bodyBytes??new Uint8Array,t.authInfoBytes=e.authInfoBytes??new Uint8Array,t.chainId=e.chainId??"",e.accountNumber!==void 0&&e.accountNumber!==null&&(t.accountNumber=BigInt(e.accountNumber.toString())),t}};function dd(){return{bodyBytes:new Uint8Array,publicKey:void 0,chainId:"",accountNumber:BigInt(0),sequence:BigInt(0),tip:void 0}}oe.SignDocDirectAux={typeUrl:"/cosmos.tx.v1beta1.SignDocDirectAux",encode(e,t=Me.BinaryWriter.create()){return e.bodyBytes.length!==0&&t.uint32(10).bytes(e.bodyBytes),e.publicKey!==void 0&&ft.Any.encode(e.publicKey,t.uint32(18).fork()).ldelim(),e.chainId!==""&&t.uint32(26).string(e.chainId),e.accountNumber!==BigInt(0)&&t.uint32(32).uint64(e.accountNumber),e.sequence!==BigInt(0)&&t.uint32(40).uint64(e.sequence),e.tip!==void 0&&oe.Tip.encode(e.tip,t.uint32(50).fork()).ldelim(),t},decode(e,t){let n=e instanceof Me.BinaryReader?e:new Me.BinaryReader(e),r=t===void 0?n.len:n.pos+t,o=dd();for(;n.pos<r;){let i=n.uint32();switch(i>>>3){case 1:o.bodyBytes=n.bytes();break;case 2:o.publicKey=ft.Any.decode(n,n.uint32());break;case 3:o.chainId=n.string();break;case 4:o.accountNumber=n.uint64();break;case 5:o.sequence=n.uint64();break;case 6:o.tip=oe.Tip.decode(n,n.uint32());break;default:n.skipType(i&7);break}}return o},fromJSON(e){let t=dd();return(0,Se.isSet)(e.bodyBytes)&&(t.bodyBytes=(0,Se.bytesFromBase64)(e.bodyBytes)),(0,Se.isSet)(e.publicKey)&&(t.publicKey=ft.Any.fromJSON(e.publicKey)),(0,Se.isSet)(e.chainId)&&(t.chainId=String(e.chainId)),(0,Se.isSet)(e.accountNumber)&&(t.accountNumber=BigInt(e.accountNumber.toString())),(0,Se.isSet)(e.sequence)&&(t.sequence=BigInt(e.sequence.toString())),(0,Se.isSet)(e.tip)&&(t.tip=oe.Tip.fromJSON(e.tip)),t},toJSON(e){let t={};return e.bodyBytes!==void 0&&(t.bodyBytes=(0,Se.base64FromBytes)(e.bodyBytes!==void 0?e.bodyBytes:new Uint8Array)),e.publicKey!==void 0&&(t.publicKey=e.publicKey?ft.Any.toJSON(e.publicKey):void 0),e.chainId!==void 0&&(t.chainId=e.chainId),e.accountNumber!==void 0&&(t.accountNumber=(e.accountNumber||BigInt(0)).toString()),e.sequence!==void 0&&(t.sequence=(e.sequence||BigInt(0)).toString()),e.tip!==void 0&&(t.tip=e.tip?oe.Tip.toJSON(e.tip):void 0),t},fromPartial(e){let t=dd();return t.bodyBytes=e.bodyBytes??new Uint8Array,e.publicKey!==void 0&&e.publicKey!==null&&(t.publicKey=ft.Any.fromPartial(e.publicKey)),t.chainId=e.chainId??"",e.accountNumber!==void 0&&e.accountNumber!==null&&(t.accountNumber=BigInt(e.accountNumber.toString())),e.sequence!==void 0&&e.sequence!==null&&(t.sequence=BigInt(e.sequence.toString())),e.tip!==void 0&&e.tip!==null&&(t.tip=oe.Tip.fromPartial(e.tip)),t}};function ld(){return{messages:[],memo:"",timeoutHeight:BigInt(0),unordered:!1,timeoutTimestamp:void 0,extensionOptions:[],nonCriticalExtensionOptions:[]}}oe.TxBody={typeUrl:"/cosmos.tx.v1beta1.TxBody",encode(e,t=Me.BinaryWriter.create()){for(let n of e.messages)ft.Any.encode(n,t.uint32(10).fork()).ldelim();e.memo!==""&&t.uint32(18).string(e.memo),e.timeoutHeight!==BigInt(0)&&t.uint32(24).uint64(e.timeoutHeight),e.unordered===!0&&t.uint32(32).bool(e.unordered),e.timeoutTimestamp!==void 0&&ad.Timestamp.encode(e.timeoutTimestamp,t.uint32(42).fork()).ldelim();for(let n of e.extensionOptions)ft.Any.encode(n,t.uint32(8186).fork()).ldelim();for(let n of e.nonCriticalExtensionOptions)ft.Any.encode(n,t.uint32(16378).fork()).ldelim();return t},decode(e,t){let n=e instanceof Me.BinaryReader?e:new Me.BinaryReader(e),r=t===void 0?n.len:n.pos+t,o=ld();for(;n.pos<r;){let i=n.uint32();switch(i>>>3){case 1:o.messages.push(ft.Any.decode(n,n.uint32()));break;case 2:o.memo=n.string();break;case 3:o.timeoutHeight=n.uint64();break;case 4:o.unordered=n.bool();break;case 5:o.timeoutTimestamp=ad.Timestamp.decode(n,n.uint32());break;case 1023:o.extensionOptions.push(ft.Any.decode(n,n.uint32()));break;case 2047:o.nonCriticalExtensionOptions.push(ft.Any.decode(n,n.uint32()));break;default:n.skipType(i&7);break}}return o},fromJSON(e){let t=ld();return Array.isArray(e?.messages)&&(t.messages=e.messages.map(n=>ft.Any.fromJSON(n))),(0,Se.isSet)(e.memo)&&(t.memo=String(e.memo)),(0,Se.isSet)(e.timeoutHeight)&&(t.timeoutHeight=BigInt(e.timeoutHeight.toString())),(0,Se.isSet)(e.unordered)&&(t.unordered=!!e.unordered),(0,Se.isSet)(e.timeoutTimestamp)&&(t.timeoutTimestamp=(0,Se.fromJsonTimestamp)(e.timeoutTimestamp)),Array.isArray(e?.extensionOptions)&&(t.extensionOptions=e.extensionOptions.map(n=>ft.Any.fromJSON(n))),Array.isArray(e?.nonCriticalExtensionOptions)&&(t.nonCriticalExtensionOptions=e.nonCriticalExtensionOptions.map(n=>ft.Any.fromJSON(n))),t},toJSON(e){let t={};return e.messages?t.messages=e.messages.map(n=>n?ft.Any.toJSON(n):void 0):t.messages=[],e.memo!==void 0&&(t.memo=e.memo),e.timeoutHeight!==void 0&&(t.timeoutHeight=(e.timeoutHeight||BigInt(0)).toString()),e.unordered!==void 0&&(t.unordered=e.unordered),e.timeoutTimestamp!==void 0&&(t.timeoutTimestamp=(0,Se.fromTimestamp)(e.timeoutTimestamp).toISOString()),e.extensionOptions?t.extensionOptions=e.extensionOptions.map(n=>n?ft.Any.toJSON(n):void 0):t.extensionOptions=[],e.nonCriticalExtensionOptions?t.nonCriticalExtensionOptions=e.nonCriticalExtensionOptions.map(n=>n?ft.Any.toJSON(n):void 0):t.nonCriticalExtensionOptions=[],t},fromPartial(e){let t=ld();return t.messages=e.messages?.map(n=>ft.Any.fromPartial(n))||[],t.memo=e.memo??"",e.timeoutHeight!==void 0&&e.timeoutHeight!==null&&(t.timeoutHeight=BigInt(e.timeoutHeight.toString())),t.unordered=e.unordered??!1,e.timeoutTimestamp!==void 0&&e.timeoutTimestamp!==null&&(t.timeoutTimestamp=ad.Timestamp.fromPartial(e.timeoutTimestamp)),t.extensionOptions=e.extensionOptions?.map(n=>ft.Any.fromPartial(n))||[],t.nonCriticalExtensionOptions=e.nonCriticalExtensionOptions?.map(n=>ft.Any.fromPartial(n))||[],t}};function hd(){return{signerInfos:[],fee:void 0,tip:void 0}}oe.AuthInfo={typeUrl:"/cosmos.tx.v1beta1.AuthInfo",encode(e,t=Me.BinaryWriter.create()){for(let n of e.signerInfos)oe.SignerInfo.encode(n,t.uint32(10).fork()).ldelim();return e.fee!==void 0&&oe.Fee.encode(e.fee,t.uint32(18).fork()).ldelim(),e.tip!==void 0&&oe.Tip.encode(e.tip,t.uint32(26).fork()).ldelim(),t},decode(e,t){let n=e instanceof Me.BinaryReader?e:new Me.BinaryReader(e),r=t===void 0?n.len:n.pos+t,o=hd();for(;n.pos<r;){let i=n.uint32();switch(i>>>3){case 1:o.signerInfos.push(oe.SignerInfo.decode(n,n.uint32()));break;case 2:o.fee=oe.Fee.decode(n,n.uint32());break;case 3:o.tip=oe.Tip.decode(n,n.uint32());break;default:n.skipType(i&7);break}}return o},fromJSON(e){let t=hd();return Array.isArray(e?.signerInfos)&&(t.signerInfos=e.signerInfos.map(n=>oe.SignerInfo.fromJSON(n))),(0,Se.isSet)(e.fee)&&(t.fee=oe.Fee.fromJSON(e.fee)),(0,Se.isSet)(e.tip)&&(t.tip=oe.Tip.fromJSON(e.tip)),t},toJSON(e){let t={};return e.signerInfos?t.signerInfos=e.signerInfos.map(n=>n?oe.SignerInfo.toJSON(n):void 0):t.signerInfos=[],e.fee!==void 0&&(t.fee=e.fee?oe.Fee.toJSON(e.fee):void 0),e.tip!==void 0&&(t.tip=e.tip?oe.Tip.toJSON(e.tip):void 0),t},fromPartial(e){let t=hd();return t.signerInfos=e.signerInfos?.map(n=>oe.SignerInfo.fromPartial(n))||[],e.fee!==void 0&&e.fee!==null&&(t.fee=oe.Fee.fromPartial(e.fee)),e.tip!==void 0&&e.tip!==null&&(t.tip=oe.Tip.fromPartial(e.tip)),t}};function pd(){return{publicKey:void 0,modeInfo:void 0,sequence:BigInt(0)}}oe.SignerInfo={typeUrl:"/cosmos.tx.v1beta1.SignerInfo",encode(e,t=Me.BinaryWriter.create()){return e.publicKey!==void 0&&ft.Any.encode(e.publicKey,t.uint32(10).fork()).ldelim(),e.modeInfo!==void 0&&oe.ModeInfo.encode(e.modeInfo,t.uint32(18).fork()).ldelim(),e.sequence!==BigInt(0)&&t.uint32(24).uint64(e.sequence),t},decode(e,t){let n=e instanceof Me.BinaryReader?e:new Me.BinaryReader(e),r=t===void 0?n.len:n.pos+t,o=pd();for(;n.pos<r;){let i=n.uint32();switch(i>>>3){case 1:o.publicKey=ft.Any.decode(n,n.uint32());break;case 2:o.modeInfo=oe.ModeInfo.decode(n,n.uint32());break;case 3:o.sequence=n.uint64();break;default:n.skipType(i&7);break}}return o},fromJSON(e){let t=pd();return(0,Se.isSet)(e.publicKey)&&(t.publicKey=ft.Any.fromJSON(e.publicKey)),(0,Se.isSet)(e.modeInfo)&&(t.modeInfo=oe.ModeInfo.fromJSON(e.modeInfo)),(0,Se.isSet)(e.sequence)&&(t.sequence=BigInt(e.sequence.toString())),t},toJSON(e){let t={};return e.publicKey!==void 0&&(t.publicKey=e.publicKey?ft.Any.toJSON(e.publicKey):void 0),e.modeInfo!==void 0&&(t.modeInfo=e.modeInfo?oe.ModeInfo.toJSON(e.modeInfo):void 0),e.sequence!==void 0&&(t.sequence=(e.sequence||BigInt(0)).toString()),t},fromPartial(e){let t=pd();return e.publicKey!==void 0&&e.publicKey!==null&&(t.publicKey=ft.Any.fromPartial(e.publicKey)),e.modeInfo!==void 0&&e.modeInfo!==null&&(t.modeInfo=oe.ModeInfo.fromPartial(e.modeInfo)),e.sequence!==void 0&&e.sequence!==null&&(t.sequence=BigInt(e.sequence.toString())),t}};function yd(){return{single:void 0,multi:void 0}}oe.ModeInfo={typeUrl:"/cosmos.tx.v1beta1.ModeInfo",encode(e,t=Me.BinaryWriter.create()){return e.single!==void 0&&oe.ModeInfo_Single.encode(e.single,t.uint32(10).fork()).ldelim(),e.multi!==void 0&&oe.ModeInfo_Multi.encode(e.multi,t.uint32(18).fork()).ldelim(),t},decode(e,t){let n=e instanceof Me.BinaryReader?e:new Me.BinaryReader(e),r=t===void 0?n.len:n.pos+t,o=yd();for(;n.pos<r;){let i=n.uint32();switch(i>>>3){case 1:o.single=oe.ModeInfo_Single.decode(n,n.uint32());break;case 2:o.multi=oe.ModeInfo_Multi.decode(n,n.uint32());break;default:n.skipType(i&7);break}}return o},fromJSON(e){let t=yd();return(0,Se.isSet)(e.single)&&(t.single=oe.ModeInfo_Single.fromJSON(e.single)),(0,Se.isSet)(e.multi)&&(t.multi=oe.ModeInfo_Multi.fromJSON(e.multi)),t},toJSON(e){let t={};return e.single!==void 0&&(t.single=e.single?oe.ModeInfo_Single.toJSON(e.single):void 0),e.multi!==void 0&&(t.multi=e.multi?oe.ModeInfo_Multi.toJSON(e.multi):void 0),t},fromPartial(e){let t=yd();return e.single!==void 0&&e.single!==null&&(t.single=oe.ModeInfo_Single.fromPartial(e.single)),e.multi!==void 0&&e.multi!==null&&(t.multi=oe.ModeInfo_Multi.fromPartial(e.multi)),t}};function md(){return{mode:0}}oe.ModeInfo_Single={typeUrl:"/cosmos.tx.v1beta1.Single",encode(e,t=Me.BinaryWriter.create()){return e.mode!==0&&t.uint32(8).int32(e.mode),t},decode(e,t){let n=e instanceof Me.BinaryReader?e:new Me.BinaryReader(e),r=t===void 0?n.len:n.pos+t,o=md();for(;n.pos<r;){let i=n.uint32();i>>>3===1?o.mode=n.int32():n.skipType(i&7)}return o},fromJSON(e){let t=md();return(0,Se.isSet)(e.mode)&&(t.mode=(0,fc.signModeFromJSON)(e.mode)),t},toJSON(e){let t={};return e.mode!==void 0&&(t.mode=(0,fc.signModeToJSON)(e.mode)),t},fromPartial(e){let t=md();return t.mode=e.mode??0,t}};function gd(){return{bitarray:void 0,modeInfos:[]}}oe.ModeInfo_Multi={typeUrl:"/cosmos.tx.v1beta1.Multi",encode(e,t=Me.BinaryWriter.create()){e.bitarray!==void 0&&Zi.CompactBitArray.encode(e.bitarray,t.uint32(10).fork()).ldelim();for(let n of e.modeInfos)oe.ModeInfo.encode(n,t.uint32(18).fork()).ldelim();return t},decode(e,t){let n=e instanceof Me.BinaryReader?e:new Me.BinaryReader(e),r=t===void 0?n.len:n.pos+t,o=gd();for(;n.pos<r;){let i=n.uint32();switch(i>>>3){case 1:o.bitarray=Zi.CompactBitArray.decode(n,n.uint32());break;case 2:o.modeInfos.push(oe.ModeInfo.decode(n,n.uint32()));break;default:n.skipType(i&7);break}}return o},fromJSON(e){let t=gd();return(0,Se.isSet)(e.bitarray)&&(t.bitarray=Zi.CompactBitArray.fromJSON(e.bitarray)),Array.isArray(e?.modeInfos)&&(t.modeInfos=e.modeInfos.map(n=>oe.ModeInfo.fromJSON(n))),t},toJSON(e){let t={};return e.bitarray!==void 0&&(t.bitarray=e.bitarray?Zi.CompactBitArray.toJSON(e.bitarray):void 0),e.modeInfos?t.modeInfos=e.modeInfos.map(n=>n?oe.ModeInfo.toJSON(n):void 0):t.modeInfos=[],t},fromPartial(e){let t=gd();return e.bitarray!==void 0&&e.bitarray!==null&&(t.bitarray=Zi.CompactBitArray.fromPartial(e.bitarray)),t.modeInfos=e.modeInfos?.map(n=>oe.ModeInfo.fromPartial(n))||[],t}};function bd(){return{amount:[],gasLimit:BigInt(0),payer:"",granter:""}}oe.Fee={typeUrl:"/cosmos.tx.v1beta1.Fee",encode(e,t=Me.BinaryWriter.create()){for(let n of e.amount)tr.Coin.encode(n,t.uint32(10).fork()).ldelim();return e.gasLimit!==BigInt(0)&&t.uint32(16).uint64(e.gasLimit),e.payer!==""&&t.uint32(26).string(e.payer),e.granter!==""&&t.uint32(34).string(e.granter),t},decode(e,t){let n=e instanceof Me.BinaryReader?e:new Me.BinaryReader(e),r=t===void 0?n.len:n.pos+t,o=bd();for(;n.pos<r;){let i=n.uint32();switch(i>>>3){case 1:o.amount.push(tr.Coin.decode(n,n.uint32()));break;case 2:o.gasLimit=n.uint64();break;case 3:o.payer=n.string();break;case 4:o.granter=n.string();break;default:n.skipType(i&7);break}}return o},fromJSON(e){let t=bd();return Array.isArray(e?.amount)&&(t.amount=e.amount.map(n=>tr.Coin.fromJSON(n))),(0,Se.isSet)(e.gasLimit)&&(t.gasLimit=BigInt(e.gasLimit.toString())),(0,Se.isSet)(e.payer)&&(t.payer=String(e.payer)),(0,Se.isSet)(e.granter)&&(t.granter=String(e.granter)),t},toJSON(e){let t={};return e.amount?t.amount=e.amount.map(n=>n?tr.Coin.toJSON(n):void 0):t.amount=[],e.gasLimit!==void 0&&(t.gasLimit=(e.gasLimit||BigInt(0)).toString()),e.payer!==void 0&&(t.payer=e.payer),e.granter!==void 0&&(t.granter=e.granter),t},fromPartial(e){let t=bd();return t.amount=e.amount?.map(n=>tr.Coin.fromPartial(n))||[],e.gasLimit!==void 0&&e.gasLimit!==null&&(t.gasLimit=BigInt(e.gasLimit.toString())),t.payer=e.payer??"",t.granter=e.granter??"",t}};function wd(){return{amount:[],tipper:""}}oe.Tip={typeUrl:"/cosmos.tx.v1beta1.Tip",encode(e,t=Me.BinaryWriter.create()){for(let n of e.amount)tr.Coin.encode(n,t.uint32(10).fork()).ldelim();return e.tipper!==""&&t.uint32(18).string(e.tipper),t},decode(e,t){let n=e instanceof Me.BinaryReader?e:new Me.BinaryReader(e),r=t===void 0?n.len:n.pos+t,o=wd();for(;n.pos<r;){let i=n.uint32();switch(i>>>3){case 1:o.amount.push(tr.Coin.decode(n,n.uint32()));break;case 2:o.tipper=n.string();break;default:n.skipType(i&7);break}}return o},fromJSON(e){let t=wd();return Array.isArray(e?.amount)&&(t.amount=e.amount.map(n=>tr.Coin.fromJSON(n))),(0,Se.isSet)(e.tipper)&&(t.tipper=String(e.tipper)),t},toJSON(e){let t={};return e.amount?t.amount=e.amount.map(n=>n?tr.Coin.toJSON(n):void 0):t.amount=[],e.tipper!==void 0&&(t.tipper=e.tipper),t},fromPartial(e){let t=wd();return t.amount=e.amount?.map(n=>tr.Coin.fromPartial(n))||[],t.tipper=e.tipper??"",t}};function xd(){return{address:"",signDoc:void 0,mode:0,sig:new Uint8Array}}oe.AuxSignerData={typeUrl:"/cosmos.tx.v1beta1.AuxSignerData",encode(e,t=Me.BinaryWriter.create()){return e.address!==""&&t.uint32(10).string(e.address),e.signDoc!==void 0&&oe.SignDocDirectAux.encode(e.signDoc,t.uint32(18).fork()).ldelim(),e.mode!==0&&t.uint32(24).int32(e.mode),e.sig.length!==0&&t.uint32(34).bytes(e.sig),t},decode(e,t){let n=e instanceof Me.BinaryReader?e:new Me.BinaryReader(e),r=t===void 0?n.len:n.pos+t,o=xd();for(;n.pos<r;){let i=n.uint32();switch(i>>>3){case 1:o.address=n.string();break;case 2:o.signDoc=oe.SignDocDirectAux.decode(n,n.uint32());break;case 3:o.mode=n.int32();break;case 4:o.sig=n.bytes();break;default:n.skipType(i&7);break}}return o},fromJSON(e){let t=xd();return(0,Se.isSet)(e.address)&&(t.address=String(e.address)),(0,Se.isSet)(e.signDoc)&&(t.signDoc=oe.SignDocDirectAux.fromJSON(e.signDoc)),(0,Se.isSet)(e.mode)&&(t.mode=(0,fc.signModeFromJSON)(e.mode)),(0,Se.isSet)(e.sig)&&(t.sig=(0,Se.bytesFromBase64)(e.sig)),t},toJSON(e){let t={};return e.address!==void 0&&(t.address=e.address),e.signDoc!==void 0&&(t.signDoc=e.signDoc?oe.SignDocDirectAux.toJSON(e.signDoc):void 0),e.mode!==void 0&&(t.mode=(0,fc.signModeToJSON)(e.mode)),e.sig!==void 0&&(t.sig=(0,Se.base64FromBytes)(e.sig!==void 0?e.sig:new Uint8Array)),t},fromPartial(e){let t=xd();return t.address=e.address??"",e.signDoc!==void 0&&e.signDoc!==null&&(t.signDoc=oe.SignDocDirectAux.fromPartial(e.signDoc)),t.mode=e.mode??0,t.sig=e.sig??new Uint8Array,t}}});var x2=Ie(Qe=>{"use strict";Object.defineProperty(Qe,"__esModule",{value:!0});Qe.Metadata=Qe.DenomUnit=Qe.Supply=Qe.Output=Qe.Input=Qe.SendEnabled=Qe.Params=Qe.protobufPackage=void 0;var Zt=cc(),pt=Wn(),en=mr();Qe.protobufPackage="cosmos.bank.v1beta1";function Ed(){return{sendEnabled:[],defaultSendEnabled:!1}}Qe.Params={typeUrl:"/cosmos.bank.v1beta1.Params",encode(e,t=pt.BinaryWriter.create()){for(let n of e.sendEnabled)Qe.SendEnabled.encode(n,t.uint32(10).fork()).ldelim();return e.defaultSendEnabled===!0&&t.uint32(16).bool(e.defaultSendEnabled),t},decode(e,t){let n=e instanceof pt.BinaryReader?e:new pt.BinaryReader(e),r=t===void 0?n.len:n.pos+t,o=Ed();for(;n.pos<r;){let i=n.uint32();switch(i>>>3){case 1:o.sendEnabled.push(Qe.SendEnabled.decode(n,n.uint32()));break;case 2:o.defaultSendEnabled=n.bool();break;default:n.skipType(i&7);break}}return o},fromJSON(e){let t=Ed();return Array.isArray(e?.sendEnabled)&&(t.sendEnabled=e.sendEnabled.map(n=>Qe.SendEnabled.fromJSON(n))),(0,en.isSet)(e.defaultSendEnabled)&&(t.defaultSendEnabled=!!e.defaultSendEnabled),t},toJSON(e){let t={};return e.sendEnabled?t.sendEnabled=e.sendEnabled.map(n=>n?Qe.SendEnabled.toJSON(n):void 0):t.sendEnabled=[],e.defaultSendEnabled!==void 0&&(t.defaultSendEnabled=e.defaultSendEnabled),t},fromPartial(e){let t=Ed();return t.sendEnabled=e.sendEnabled?.map(n=>Qe.SendEnabled.fromPartial(n))||[],t.defaultSendEnabled=e.defaultSendEnabled??!1,t}};function Bd(){return{denom:"",enabled:!1}}Qe.SendEnabled={typeUrl:"/cosmos.bank.v1beta1.SendEnabled",encode(e,t=pt.BinaryWriter.create()){return e.denom!==""&&t.uint32(10).string(e.denom),e.enabled===!0&&t.uint32(16).bool(e.enabled),t},decode(e,t){let n=e instanceof pt.BinaryReader?e:new pt.BinaryReader(e),r=t===void 0?n.len:n.pos+t,o=Bd();for(;n.pos<r;){let i=n.uint32();switch(i>>>3){case 1:o.denom=n.string();break;case 2:o.enabled=n.bool();break;default:n.skipType(i&7);break}}return o},fromJSON(e){let t=Bd();return(0,en.isSet)(e.denom)&&(t.denom=String(e.denom)),(0,en.isSet)(e.enabled)&&(t.enabled=!!e.enabled),t},toJSON(e){let t={};return e.denom!==void 0&&(t.denom=e.denom),e.enabled!==void 0&&(t.enabled=e.enabled),t},fromPartial(e){let t=Bd();return t.denom=e.denom??"",t.enabled=e.enabled??!1,t}};function Sd(){return{address:"",coins:[]}}Qe.Input={typeUrl:"/cosmos.bank.v1beta1.Input",encode(e,t=pt.BinaryWriter.create()){e.address!==""&&t.uint32(10).string(e.address);for(let n of e.coins)Zt.Coin.encode(n,t.uint32(18).fork()).ldelim();return t},decode(e,t){let n=e instanceof pt.BinaryReader?e:new pt.BinaryReader(e),r=t===void 0?n.len:n.pos+t,o=Sd();for(;n.pos<r;){let i=n.uint32();switch(i>>>3){case 1:o.address=n.string();break;case 2:o.coins.push(Zt.Coin.decode(n,n.uint32()));break;default:n.skipType(i&7);break}}return o},fromJSON(e){let t=Sd();return(0,en.isSet)(e.address)&&(t.address=String(e.address)),Array.isArray(e?.coins)&&(t.coins=e.coins.map(n=>Zt.Coin.fromJSON(n))),t},toJSON(e){let t={};return e.address!==void 0&&(t.address=e.address),e.coins?t.coins=e.coins.map(n=>n?Zt.Coin.toJSON(n):void 0):t.coins=[],t},fromPartial(e){let t=Sd();return t.address=e.address??"",t.coins=e.coins?.map(n=>Zt.Coin.fromPartial(n))||[],t}};function kd(){return{address:"",coins:[]}}Qe.Output={typeUrl:"/cosmos.bank.v1beta1.Output",encode(e,t=pt.BinaryWriter.create()){e.address!==""&&t.uint32(10).string(e.address);for(let n of e.coins)Zt.Coin.encode(n,t.uint32(18).fork()).ldelim();return t},decode(e,t){let n=e instanceof pt.BinaryReader?e:new pt.BinaryReader(e),r=t===void 0?n.len:n.pos+t,o=kd();for(;n.pos<r;){let i=n.uint32();switch(i>>>3){case 1:o.address=n.string();break;case 2:o.coins.push(Zt.Coin.decode(n,n.uint32()));break;default:n.skipType(i&7);break}}return o},fromJSON(e){let t=kd();return(0,en.isSet)(e.address)&&(t.address=String(e.address)),Array.isArray(e?.coins)&&(t.coins=e.coins.map(n=>Zt.Coin.fromJSON(n))),t},toJSON(e){let t={};return e.address!==void 0&&(t.address=e.address),e.coins?t.coins=e.coins.map(n=>n?Zt.Coin.toJSON(n):void 0):t.coins=[],t},fromPartial(e){let t=kd();return t.address=e.address??"",t.coins=e.coins?.map(n=>Zt.Coin.fromPartial(n))||[],t}};function Ad(){return{total:[]}}Qe.Supply={typeUrl:"/cosmos.bank.v1beta1.Supply",encode(e,t=pt.BinaryWriter.create()){for(let n of e.total)Zt.Coin.encode(n,t.uint32(10).fork()).ldelim();return t},decode(e,t){let n=e instanceof pt.BinaryReader?e:new pt.BinaryReader(e),r=t===void 0?n.len:n.pos+t,o=Ad();for(;n.pos<r;){let i=n.uint32();i>>>3===1?o.total.push(Zt.Coin.decode(n,n.uint32())):n.skipType(i&7)}return o},fromJSON(e){let t=Ad();return Array.isArray(e?.total)&&(t.total=e.total.map(n=>Zt.Coin.fromJSON(n))),t},toJSON(e){let t={};return e.total?t.total=e.total.map(n=>n?Zt.Coin.toJSON(n):void 0):t.total=[],t},fromPartial(e){let t=Ad();return t.total=e.total?.map(n=>Zt.Coin.fromPartial(n))||[],t}};function vd(){return{denom:"",exponent:0,aliases:[]}}Qe.DenomUnit={typeUrl:"/cosmos.bank.v1beta1.DenomUnit",encode(e,t=pt.BinaryWriter.create()){e.denom!==""&&t.uint32(10).string(e.denom),e.exponent!==0&&t.uint32(16).uint32(e.exponent);for(let n of e.aliases)t.uint32(26).string(n);return t},decode(e,t){let n=e instanceof pt.BinaryReader?e:new pt.BinaryReader(e),r=t===void 0?n.len:n.pos+t,o=vd();for(;n.pos<r;){let i=n.uint32();switch(i>>>3){case 1:o.denom=n.string();break;case 2:o.exponent=n.uint32();break;case 3:o.aliases.push(n.string());break;default:n.skipType(i&7);break}}return o},fromJSON(e){let t=vd();return(0,en.isSet)(e.denom)&&(t.denom=String(e.denom)),(0,en.isSet)(e.exponent)&&(t.exponent=Number(e.exponent)),Array.isArray(e?.aliases)&&(t.aliases=e.aliases.map(n=>String(n))),t},toJSON(e){let t={};return e.denom!==void 0&&(t.denom=e.denom),e.exponent!==void 0&&(t.exponent=Math.round(e.exponent)),e.aliases?t.aliases=e.aliases.map(n=>n):t.aliases=[],t},fromPartial(e){let t=vd();return t.denom=e.denom??"",t.exponent=e.exponent??0,t.aliases=e.aliases?.map(n=>n)||[],t}};function Od(){return{description:"",denomUnits:[],base:"",display:"",name:"",symbol:"",uri:"",uriHash:""}}Qe.Metadata={typeUrl:"/cosmos.bank.v1beta1.Metadata",encode(e,t=pt.BinaryWriter.create()){e.description!==""&&t.uint32(10).string(e.description);for(let n of e.denomUnits)Qe.DenomUnit.encode(n,t.uint32(18).fork()).ldelim();return e.base!==""&&t.uint32(26).string(e.base),e.display!==""&&t.uint32(34).string(e.display),e.name!==""&&t.uint32(42).string(e.name),e.symbol!==""&&t.uint32(50).string(e.symbol),e.uri!==""&&t.uint32(58).string(e.uri),e.uriHash!==""&&t.uint32(66).string(e.uriHash),t},decode(e,t){let n=e instanceof pt.BinaryReader?e:new pt.BinaryReader(e),r=t===void 0?n.len:n.pos+t,o=Od();for(;n.pos<r;){let i=n.uint32();switch(i>>>3){case 1:o.description=n.string();break;case 2:o.denomUnits.push(Qe.DenomUnit.decode(n,n.uint32()));break;case 3:o.base=n.string();break;case 4:o.display=n.string();break;case 5:o.name=n.string();break;case 6:o.symbol=n.string();break;case 7:o.uri=n.string();break;case 8:o.uriHash=n.string();break;default:n.skipType(i&7);break}}return o},fromJSON(e){let t=Od();return(0,en.isSet)(e.description)&&(t.description=String(e.description)),Array.isArray(e?.denomUnits)&&(t.denomUnits=e.denomUnits.map(n=>Qe.DenomUnit.fromJSON(n))),(0,en.isSet)(e.base)&&(t.base=String(e.base)),(0,en.isSet)(e.display)&&(t.display=String(e.display)),(0,en.isSet)(e.name)&&(t.name=String(e.name)),(0,en.isSet)(e.symbol)&&(t.symbol=String(e.symbol)),(0,en.isSet)(e.uri)&&(t.uri=String(e.uri)),(0,en.isSet)(e.uriHash)&&(t.uriHash=String(e.uriHash)),t},toJSON(e){let t={};return e.description!==void 0&&(t.description=e.description),e.denomUnits?t.denomUnits=e.denomUnits.map(n=>n?Qe.DenomUnit.toJSON(n):void 0):t.denomUnits=[],e.base!==void 0&&(t.base=e.base),e.display!==void 0&&(t.display=e.display),e.name!==void 0&&(t.name=e.name),e.symbol!==void 0&&(t.symbol=e.symbol),e.uri!==void 0&&(t.uri=e.uri),e.uriHash!==void 0&&(t.uriHash=e.uriHash),t},fromPartial(e){let t=Od();return t.description=e.description??"",t.denomUnits=e.denomUnits?.map(n=>Qe.DenomUnit.fromPartial(n))||[],t.base=e.base??"",t.display=e.display??"",t.name=e.name??"",t.symbol=e.symbol??"",t.uri=e.uri??"",t.uriHash=e.uriHash??"",t}}});var E2=Ie(Ze=>{"use strict";Object.defineProperty(Ze,"__esModule",{value:!0});Ze.MsgClientImpl=Ze.MsgSetSendEnabledResponse=Ze.MsgSetSendEnabled=Ze.MsgUpdateParamsResponse=Ze.MsgUpdateParams=Ze.MsgMultiSendResponse=Ze.MsgMultiSend=Ze.MsgSendResponse=Ze.MsgSend=Ze.protobufPackage=void 0;var Yi=cc(),yt=x2(),We=Wn(),Xi=mr();Ze.protobufPackage="cosmos.bank.v1beta1";function Id(){return{fromAddress:"",toAddress:"",amount:[]}}Ze.MsgSend={typeUrl:"/cosmos.bank.v1beta1.MsgSend",encode(e,t=We.BinaryWriter.create()){e.fromAddress!==""&&t.uint32(10).string(e.fromAddress),e.toAddress!==""&&t.uint32(18).string(e.toAddress);for(let n of e.amount)Yi.Coin.encode(n,t.uint32(26).fork()).ldelim();return t},decode(e,t){let n=e instanceof We.BinaryReader?e:new We.BinaryReader(e),r=t===void 0?n.len:n.pos+t,o=Id();for(;n.pos<r;){let i=n.uint32();switch(i>>>3){case 1:o.fromAddress=n.string();break;case 2:o.toAddress=n.string();break;case 3:o.amount.push(Yi.Coin.decode(n,n.uint32()));break;default:n.skipType(i&7);break}}return o},fromJSON(e){let t=Id();return(0,Xi.isSet)(e.fromAddress)&&(t.fromAddress=String(e.fromAddress)),(0,Xi.isSet)(e.toAddress)&&(t.toAddress=String(e.toAddress)),Array.isArray(e?.amount)&&(t.amount=e.amount.map(n=>Yi.Coin.fromJSON(n))),t},toJSON(e){let t={};return e.fromAddress!==void 0&&(t.fromAddress=e.fromAddress),e.toAddress!==void 0&&(t.toAddress=e.toAddress),e.amount?t.amount=e.amount.map(n=>n?Yi.Coin.toJSON(n):void 0):t.amount=[],t},fromPartial(e){let t=Id();return t.fromAddress=e.fromAddress??"",t.toAddress=e.toAddress??"",t.amount=e.amount?.map(n=>Yi.Coin.fromPartial(n))||[],t}};function _d(){return{}}Ze.MsgSendResponse={typeUrl:"/cosmos.bank.v1beta1.MsgSendResponse",encode(e,t=We.BinaryWriter.create()){return t},decode(e,t){let n=e instanceof We.BinaryReader?e:new We.BinaryReader(e),r=t===void 0?n.len:n.pos+t,o=_d();for(;n.pos<r;){let i=n.uint32();switch(i>>>3){default:n.skipType(i&7);break}}return o},fromJSON(e){return _d()},toJSON(e){return{}},fromPartial(e){return _d()}};function Td(){return{inputs:[],outputs:[]}}Ze.MsgMultiSend={typeUrl:"/cosmos.bank.v1beta1.MsgMultiSend",encode(e,t=We.BinaryWriter.create()){for(let n of e.inputs)yt.Input.encode(n,t.uint32(10).fork()).ldelim();for(let n of e.outputs)yt.Output.encode(n,t.uint32(18).fork()).ldelim();return t},decode(e,t){let n=e instanceof We.BinaryReader?e:new We.BinaryReader(e),r=t===void 0?n.len:n.pos+t,o=Td();for(;n.pos<r;){let i=n.uint32();switch(i>>>3){case 1:o.inputs.push(yt.Input.decode(n,n.uint32()));break;case 2:o.outputs.push(yt.Output.decode(n,n.uint32()));break;default:n.skipType(i&7);break}}return o},fromJSON(e){let t=Td();return Array.isArray(e?.inputs)&&(t.inputs=e.inputs.map(n=>yt.Input.fromJSON(n))),Array.isArray(e?.outputs)&&(t.outputs=e.outputs.map(n=>yt.Output.fromJSON(n))),t},toJSON(e){let t={};return e.inputs?t.inputs=e.inputs.map(n=>n?yt.Input.toJSON(n):void 0):t.inputs=[],e.outputs?t.outputs=e.outputs.map(n=>n?yt.Output.toJSON(n):void 0):t.outputs=[],t},fromPartial(e){let t=Td();return t.inputs=e.inputs?.map(n=>yt.Input.fromPartial(n))||[],t.outputs=e.outputs?.map(n=>yt.Output.fromPartial(n))||[],t}};function Nd(){return{}}Ze.MsgMultiSendResponse={typeUrl:"/cosmos.bank.v1beta1.MsgMultiSendResponse",encode(e,t=We.BinaryWriter.create()){return t},decode(e,t){let n=e instanceof We.BinaryReader?e:new We.BinaryReader(e),r=t===void 0?n.len:n.pos+t,o=Nd();for(;n.pos<r;){let i=n.uint32();switch(i>>>3){default:n.skipType(i&7);break}}return o},fromJSON(e){return Nd()},toJSON(e){return{}},fromPartial(e){return Nd()}};function Rd(){return{authority:"",params:yt.Params.fromPartial({})}}Ze.MsgUpdateParams={typeUrl:"/cosmos.bank.v1beta1.MsgUpdateParams",encode(e,t=We.BinaryWriter.create()){return e.authority!==""&&t.uint32(10).string(e.authority),e.params!==void 0&&yt.Params.encode(e.params,t.uint32(18).fork()).ldelim(),t},decode(e,t){let n=e instanceof We.BinaryReader?e:new We.BinaryReader(e),r=t===void 0?n.len:n.pos+t,o=Rd();for(;n.pos<r;){let i=n.uint32();switch(i>>>3){case 1:o.authority=n.string();break;case 2:o.params=yt.Params.decode(n,n.uint32());break;default:n.skipType(i&7);break}}return o},fromJSON(e){let t=Rd();return(0,Xi.isSet)(e.authority)&&(t.authority=String(e.authority)),(0,Xi.isSet)(e.params)&&(t.params=yt.Params.fromJSON(e.params)),t},toJSON(e){let t={};return e.authority!==void 0&&(t.authority=e.authority),e.params!==void 0&&(t.params=e.params?yt.Params.toJSON(e.params):void 0),t},fromPartial(e){let t=Rd();return t.authority=e.authority??"",e.params!==void 0&&e.params!==null&&(t.params=yt.Params.fromPartial(e.params)),t}};function Ud(){return{}}Ze.MsgUpdateParamsResponse={typeUrl:"/cosmos.bank.v1beta1.MsgUpdateParamsResponse",encode(e,t=We.BinaryWriter.create()){return t},decode(e,t){let n=e instanceof We.BinaryReader?e:new We.BinaryReader(e),r=t===void 0?n.len:n.pos+t,o=Ud();for(;n.pos<r;){let i=n.uint32();switch(i>>>3){default:n.skipType(i&7);break}}return o},fromJSON(e){return Ud()},toJSON(e){return{}},fromPartial(e){return Ud()}};function Md(){return{authority:"",sendEnabled:[],useDefaultFor:[]}}Ze.MsgSetSendEnabled={typeUrl:"/cosmos.bank.v1beta1.MsgSetSendEnabled",encode(e,t=We.BinaryWriter.create()){e.authority!==""&&t.uint32(10).string(e.authority);for(let n of e.sendEnabled)yt.SendEnabled.encode(n,t.uint32(18).fork()).ldelim();for(let n of e.useDefaultFor)t.uint32(26).string(n);return t},decode(e,t){let n=e instanceof We.BinaryReader?e:new We.BinaryReader(e),r=t===void 0?n.len:n.pos+t,o=Md();for(;n.pos<r;){let i=n.uint32();switch(i>>>3){case 1:o.authority=n.string();break;case 2:o.sendEnabled.push(yt.SendEnabled.decode(n,n.uint32()));break;case 3:o.useDefaultFor.push(n.string());break;default:n.skipType(i&7);break}}return o},fromJSON(e){let t=Md();return(0,Xi.isSet)(e.authority)&&(t.authority=String(e.authority)),Array.isArray(e?.sendEnabled)&&(t.sendEnabled=e.sendEnabled.map(n=>yt.SendEnabled.fromJSON(n))),Array.isArray(e?.useDefaultFor)&&(t.useDefaultFor=e.useDefaultFor.map(n=>String(n))),t},toJSON(e){let t={};return e.authority!==void 0&&(t.authority=e.authority),e.sendEnabled?t.sendEnabled=e.sendEnabled.map(n=>n?yt.SendEnabled.toJSON(n):void 0):t.sendEnabled=[],e.useDefaultFor?t.useDefaultFor=e.useDefaultFor.map(n=>n):t.useDefaultFor=[],t},fromPartial(e){let t=Md();return t.authority=e.authority??"",t.sendEnabled=e.sendEnabled?.map(n=>yt.SendEnabled.fromPartial(n))||[],t.useDefaultFor=e.useDefaultFor?.map(n=>n)||[],t}};function Pd(){return{}}Ze.MsgSetSendEnabledResponse={typeUrl:"/cosmos.bank.v1beta1.MsgSetSendEnabledResponse",encode(e,t=We.BinaryWriter.create()){return t},decode(e,t){let n=e instanceof We.BinaryReader?e:new We.BinaryReader(e),r=t===void 0?n.len:n.pos+t,o=Pd();for(;n.pos<r;){let i=n.uint32();switch(i>>>3){default:n.skipType(i&7);break}}return o},fromJSON(e){return Pd()},toJSON(e){return{}},fromPartial(e){return Pd()}};var Cd=class{rpc;constructor(t){this.rpc=t,this.Send=this.Send.bind(this),this.MultiSend=this.MultiSend.bind(this),this.UpdateParams=this.UpdateParams.bind(this),this.SetSendEnabled=this.SetSendEnabled.bind(this)}Send(t){let n=Ze.MsgSend.encode(t).finish();return this.rpc.request("cosmos.bank.v1beta1.Msg","Send",n).then(o=>Ze.MsgSendResponse.decode(new We.BinaryReader(o)))}MultiSend(t){let n=Ze.MsgMultiSend.encode(t).finish();return this.rpc.request("cosmos.bank.v1beta1.Msg","MultiSend",n).then(o=>Ze.MsgMultiSendResponse.decode(new We.BinaryReader(o)))}UpdateParams(t){let n=Ze.MsgUpdateParams.encode(t).finish();return this.rpc.request("cosmos.bank.v1beta1.Msg","UpdateParams",n).then(o=>Ze.MsgUpdateParamsResponse.decode(new We.BinaryReader(o)))}SetSendEnabled(t){let n=Ze.MsgSetSendEnabled.encode(t).finish();return this.rpc.request("cosmos.bank.v1beta1.Msg","SetSendEnabled",n).then(o=>Ze.MsgSetSendEnabledResponse.decode(new We.BinaryReader(o)))}};Ze.MsgClientImpl=Cd});var Bt=bo(Bu(),1),br=bo(zn(),1);zt();Kf();var Xn=4342146;function fo(e){let t=(e^e>>>1)&572662306;return e^=t^t<<1,t=(e^e>>>2)&202116108,e^=t^t<<2,t=(e^e>>>4)&15728880,e^=t^t<<4,t=(e^e>>>8)&65280,e^t^t<<8}function Ot(e){let t=(e^e>>>8)&65280;return e^=t^t<<8,t=(e^e>>>4)&15728880,e^=t^t<<4,t=(e^e>>>2)&202116108,e^=t^t<<2,t=(e^e>>>1)&572662306,e^t^t<<1}function Xa(e){e.fill(0),e[2]=-1,e[3]=-1,e[14]=-1,e[15]=-1,e[16]=-1,e[17]=-1,e[28]=-1,e[29]=-1,e[34]=-1,e[35]=-1,e[44]=-1,e[45]=-1}function Wo(e,t,n,r,o){for(let i=0;i<o;i++,t+=2,r+=8){let s=fo(n[r]|n[r+1]<<8|n[r+2]<<16|n[r+3]<<24),a=fo(n[r+4]|n[r+5]<<8|n[r+6]<<16|n[r+7]<<24);e[t]^=s&65535|a<<16,e[t+1]^=s>>>16|a&4294901760}}function Y1(e,t,n,r){let o=Ot(n&65535|r<<16),i=Ot(n>>>16|r&4294901760);e[t]=o,e[t+1]=o>>>8,e[t+2]=o>>>16,e[t+3]=o>>>24,e[t+4]=i,e[t+5]=i>>>8,e[t+6]=i>>>16,e[t+7]=i>>>24}function Qa(e,t,n,r){for(let o=0;o<r;o++){let i=Xn>>>o&1?-1:0;Y1(e,t+(o<<3),n[o<<1]^i,n[(o<<1)+1]^i)}}function Su(e,t,n,r,o,i,s=null,a=null){let c=r>>>3;Xa(e);let d=0,u=f=>{let h=0,y=f.length;if(d>0){let g=r-d;if(y<g){n.set(f,d),d+=y;return}n.set(f.subarray(0,g),d),Wo(e,0,n,0,c),Vt(e,t),h=g,d=0}for(;h+r<=y;)Wo(e,0,f,h,c),Vt(e,t),h+=r;h<y&&(n.set(f.subarray(h),0),d=y-h)};u(i),s!==null&&u(s),a!==null&&u(a);let l=d+8>>>3;n.fill(0,d,l<<3),n[d]=d===r-1?o|128:o,Wo(e,0,n,0,l),d<r-1&&(e[(c<<1)-1]^=-2147483648),Vt(e,t)}function X1(e,t,n,r){let o=0,i=r.length;for(;o<i;){o>0&&Vt(e,t);for(let s=0;s<n&&o<i;s++){let a=Xn>>>s&1?-1:0,c=e[s<<1]^a,d=e[(s<<1)+1]^a;if(i-o>=8)Y1(r,o,c,d),o+=8;else{let u=Ot(c&65535|d<<16),l=Ot(c>>>16|d&4294901760);for(let f=0;o<i;f++,o++)r[o]=f<4?u>>>(f<<3):l>>>(f-4<<3)}}}}zt();var un=Ue;var ku=Zr;function Zw(e,t="object"){if(e===null||typeof e!="object"||Array.isArray(e)||Object.prototype.toString.call(e)!=="[object Object]")throw new TypeError(t==="object"?"expected valid options object":`"${t}" expected object, got type=${typeof e}`);return e}function Au(e,t){if(e=Ue(e),t=Ue(t),e.length!==t.length)return!1;let n=0;for(let r=0;r<e.length;r++)n|=e[r]^t[r];return n===0}function W1(e){return new Uint8Array(Ue(e))}function Yw(e){if(wo(e))throw new TypeError('"opts" expected object, got Uint8Array');if(ArrayBuffer.isView(e))throw new TypeError('"opts" expected object, got ArrayBuffer view');Zw(e,"opts")}var Q1=(e,t)=>Object.prototype.hasOwnProperty.call(e,t);function Xw(e,t){if(Q1(e,t))return e[t];if(t in e){for(let n=Object.getPrototypeOf(e);n!==null;n=Object.getPrototypeOf(n))if(Q1(n,t)){if(n===Object.prototype)return;throw new TypeError(`"${t}" option must be an own property`)}}}var Qw=Object.freeze(["context"]),Ww=Object.freeze(["context","extraEntropy"]);function Wa(e,t){Yw(e);for(let r of Object.keys(e))if(!t.includes(r)&&e[r]!==void 0)throw new TypeError('unexpected option "'+String(r)+'"; expected one of: '+t.join(", "));let n=Object.create(null);for(let r of t){let o=Xw(e,r);o!==void 0&&(n[r]=o)}return Object.freeze(n)}function vu(e,t=Qw){let n=Wa(e,t);return n.context!==void 0&&Ue(n.context,void 0,"opts.context"),n}function ec(e,t=Ww){let n=Wa(e,t);return n.context!==void 0&&Ue(n.context,void 0,"opts.context"),n.extraEntropy!==!1&&n.extraEntropy!==void 0&&Ue(n.extraEntropy,void 0,"opts.extraEntropy"),n}function dn(...e){for(let t of e)if(Array.isArray(t))for(let n of t)n.fill(0);else t&&t.fill(0)}var e2=Uint8Array.of();function Ou(e,t=e2){if(Ue(e,void 0,"msg"),Ue(t,void 0,"ctx"),t.length>255)throw new RangeError("context should be 255 bytes or less");return $r(new Uint8Array([0,t.length]),t,e)}var ex=Uint8Array.from([6,9,96,134,72,1,101,3,4,2]),tx={"060960864801650304020b":32,"060960864801650304020c":64};function Iu(e,t=0){if(typeof e!="function"||typeof e.create!="function")throw new TypeError('"hash" expected hash function, got type='+typeof e);Bo(e),qe(t,"requiredStrength");let n=e.oid;if(Ue(n,void 0,"hash.oid"),!Au(n.subarray(0,10),ex))throw new Error('"hash.oid" is invalid: expected NIST hash');let r=tx[Ao(n)];if(r!==void 0&&e.outputLen!==r)throw new Error("Pre-hash XOF output length must be "+r+" bytes for this OID, got: "+e.outputLen);let o=e.outputLen*8/2;if(t>o)throw new Error("Pre-hash security strength too low: "+o+", required: "+t)}function _u(e,t,n=e2){if(Iu(e),Ue(t,void 0,"msg"),Ue(n,void 0,"ctx"),n.length>255)throw new RangeError("context should be 255 bytes or less");let{outputLen:r,oid:o}=e,i=Ue(e(t),r,"hash(msg)");return $r(new Uint8Array([1,n.length]),n,o,i)}var t2=Object.freeze(["extraEntropy","externalMu"]),nx=Object.freeze(["externalMu"]);function n2(e,t){let n=Wa(e,t);return n.externalMu!==void 0&&Eo(n.externalMu,"opts.externalMu"),n}var ee=256,ue=8380417,ei=4190208,rx=1753,ox=8347681,Mu=-32736,ti=13,qt=4096,ix=131072,rc=524288,a2=Math.floor((ue-1)/88)|0,oc=Math.floor((ue-1)/32)|0,sx=Object.freeze({2:Object.freeze({K:4,L:4,D:ti,GAMMA1:2**17,GAMMA2:a2,TAU:39,ETA:2,OMEGA:80}),3:Object.freeze({K:6,L:5,D:ti,GAMMA1:2**19,GAMMA2:oc,TAU:49,ETA:4,OMEGA:55}),5:Object.freeze({K:8,L:7,D:ti,GAMMA1:2**19,GAMMA2:oc,TAU:60,ETA:2,OMEGA:75})}),Cu=(()=>{let e=new Int32Array(ee);e[0]=1;for(let s=1;s<ee;s++)e[s]=e[s-1]*rx%ue;let t=new Int32Array(ee),n=new Float64Array(ee);for(let s=0;s<ee;s++){let a=0;for(let u=0,l=s;u<8;u++,l>>=1)a=a<<1|l&1;let c=e[a],d=c>ei?c-ue:c;t[s]=d,n[s]=d/ue}let o=e[128]*ox%ue,i=o>ei?o-ue:o;return{zetasS:t,zetasF:n,z1fS:i,z1fF:i/ue,invQ:1/ue,fF:Mu/ue}})();function Qn(e,t){let{zetasS:n,zetasF:r}=Cu,o=0;for(let i=128;i>=2;i>>=2){let s=i>>1,a=i<<1;for(let c=0;c<ee;c+=a){let d=n[++o],u=r[o],l=o<<1,f=n[l],h=r[l],y=n[l+1],g=r[l+1];for(let b=t+c,x=t+c+s;b<x;b++){let B=b+s,A=b+i,I=A+s,M=e[b],C=e[B],F=e[A],N=e[I],_=Math.imul(F,d)-Math.imul(F*u|0,ue)|0,T=Math.imul(N,d)-Math.imul(N*u|0,ue)|0,k=M+_|0,v=M-_|0,X=C+T|0,Z=C-T|0,R=Math.imul(X,f)-Math.imul(X*h|0,ue)|0,E=Math.imul(Z,y)-Math.imul(Z*g|0,ue)|0;e[b]=k+R|0,e[B]=k-R|0,e[A]=v+E|0,e[I]=v-E|0}}o+=ee/i}}function uo(e,t){let{zetasS:n,zetasF:r,z1fS:o,z1fF:i,fF:s}=Cu;for(let l=1;l<64;l<<=2){let f=l<<1,h=l<<2;for(let y=0,g=128/l-1;y<ee;y+=h,g--){let b=g<<1,x=b+1,B=n[x],A=r[x],I=n[b],M=r[b],C=n[g],F=r[g];for(let N=t+y,_=t+y+l;N<_;N++){let T=N+l,k=N+f,v=k+l,X=e[N],Z=e[T],R=e[k],E=e[v],V=X+Z|0,K=Z-X|0,D=Math.imul(K,B)-Math.imul(K*A|0,ue)|0,O=R+E|0,U=E-R|0,m=Math.imul(U,I)-Math.imul(U*M|0,ue)|0;e[N]=V+O|0;let p=O-V|0;e[k]=Math.imul(p,C)-Math.imul(p*F|0,ue)|0,e[T]=D+m|0;let w=m-D|0;e[v]=Math.imul(w,C)-Math.imul(w*F|0,ue)|0}}}let a=n[3],c=r[3],d=n[2],u=r[2];for(let l=t,f=t+64;l<f;l++){let h=l+64,y=l+128,g=l+192,b=e[l],x=e[h],B=e[y],A=e[g],I=b+x|0,M=x-b|0,C=Math.imul(M,a)-Math.imul(M*c|0,ue)|0,F=B+A|0,N=A-B|0,_=Math.imul(N,d)-Math.imul(N*u|0,ue)|0,T=I+F|0,k=F-I|0;e[l]=Math.imul(T,Mu)-Math.imul(T*s|0,ue)|0,e[y]=Math.imul(k,o)-Math.imul(k*i|0,ue)|0;let v=C+_|0,X=_-C|0;e[h]=Math.imul(v,Mu)-Math.imul(v*s|0,ue)|0,e[g]=Math.imul(X,o)-Math.imul(X*i|0,ue)|0}}function Tu(e,t,n,r){let{invQ:o}=Cu;for(let i=0;i<ee;i++){let s=t[n+i],a=r[i],c=s*a*o|0;e[i]=Math.imul(s,a)-Math.imul(c,ue)|0}}function ax(e,t,n){let r=0;for(let o=t;o<t+ee;o++){let i=e[o],s=i>>31,a=(i^s)-s;r|=n-1-a>>31}return r!==0}function Pu(e){return e=e+(e>>31&ue)|0,e-(ei-e>>31&ue)|0}function r2(e,t,n,r,o){for(let i=0;i<ee;i++){let s=n[i]+r[o+i]|0;s=s+(s>>31&ue)|0,s=s+(s>>31&ue)|0,s=s-(ue-1-s>>31&ue)|0;let a=s+4095>>ti;e[i]=a,t[i]=s-(a<<ti)}}function o2(e,t,n){for(let r=0;r<64;r++){let o=r<<2,i=t+r*5,s=n[o],a=n[o+1],c=n[o+2],d=n[o+3];e[i]=s,e[i+1]=s>>8|a<<2,e[i+2]=a>>6|c<<4,e[i+3]=c>>4|d<<6,e[i+4]=d>>2}}function cx(e,t,n){for(let r=0;r<64;r++){let o=r<<2,i=n+r*5,s=t[i],a=t[i+1],c=t[i+2],d=t[i+3],u=t[i+4];e[o]=s|(a&3)<<8,e[o+1]=a>>2|(c&15)<<6,e[o+2]=c>>4|(d&63)<<4,e[o+3]=d>>6|u<<2}}function fx(e,t,n){for(let r=0;r<32;r++){let o=r<<3,i=t+r*13,s=qt-n[o],a=qt-n[o+1],c=qt-n[o+2],d=qt-n[o+3],u=qt-n[o+4],l=qt-n[o+5],f=qt-n[o+6],h=qt-n[o+7];e[i]=s,e[i+1]=s>>8|a<<5,e[i+2]=a>>3,e[i+3]=a>>11|c<<2,e[i+4]=c>>6|d<<7,e[i+5]=d>>1,e[i+6]=d>>9|u<<4,e[i+7]=u>>4,e[i+8]=u>>12|l<<1,e[i+9]=l>>7|f<<6,e[i+10]=f>>2,e[i+11]=f>>10|h<<3,e[i+12]=h>>5}}function ux(e,t,n,r){for(let o=0;o<32;o++){let i=t+(o<<3),s=r+o*13,a=n[s],c=n[s+1],d=n[s+2],u=n[s+3],l=n[s+4],f=n[s+5],h=n[s+6],y=n[s+7],g=n[s+8],b=n[s+9],x=n[s+10],B=n[s+11],A=n[s+12];e[i]=qt-(a|(c&31)<<8),e[i+1]=qt-(c>>5|d<<3|(u&3)<<11),e[i+2]=qt-(u>>2|(l&127)<<6),e[i+3]=qt-(l>>7|f<<1|(h&15)<<9),e[i+4]=qt-(h>>4|y<<4|(g&1)<<12),e[i+5]=qt-(g>>1|(b&63)<<7),e[i+6]=qt-(b>>6|x<<2|(B&7)<<10),e[i+7]=qt-(B>>3|A<<5)}}function dx(e,t,n,r){for(let o=0;o<128;o++){let i=r+(o<<1),s=t+o,a=4-n[i],c=4-n[i+1];e[s]=a|c<<4}}function lx(e,t,n,r){for(let o=0;o<128;o++){let i=t+(o<<1),s=r+o,a=n[s],c=a&15,d=a>>4;if(c>8||d>8)throw new Error("malformed key s1/s2 outside of ETA range [-4, 4]");e[i]=4-c,e[i+1]=4-d}}function hx(e,t,n,r){for(let o=0;o<128;o++){let i=r+(o<<1),s=t+o*5,a=rc-n[i],c=rc-n[i+1];e[s]=a,e[s+1]=a>>8,e[s+2]=a>>16|c<<4,e[s+3]=c>>4,e[s+4]=c>>12}}function px(e,t,n,r){for(let o=0;o<128;o++){let i=t+(o<<1),s=r+o*5,a=n[s],c=n[s+1],d=n[s+2],u=n[s+3],l=n[s+4];e[i]=rc-(a|c<<8|(d&15)<<16),e[i+1]=rc-(d>>4|u<<4|l<<12)}}function tc(){return{s:new Int32Array(50),t:new Int32Array(50),tpl:new Int32Array(50),buf:new Uint8Array(136)}}function Nu(e){dn(e.s,e.t,e.tpl,e.buf)}function Hr(e,t,n,r,o){Su(e.s,e.t,e.buf,136,31,t,n,r),X1(e.s,e.t,17,o)}function nc(e,t){Xa(e),Wo(e,0,t,0,4),e[41]^=-2147483648}function i2(e,t){Xa(e),Wo(e,0,t,0,8),e[33]^=-2147483648}function yx(e,t,n,r,o,i){let{s,t:a}=e;s.set(t);let c=fo(n|r<<8|2031616);s[8]^=c&65535,s[9]^=c>>>16;let d=0;for(;d<ee;){Vt(s,a);for(let u=0;u<21&&d<ee;u+=3){let l=u<<1,f=Xn>>>u&1?-1:0,h=s[l]^f,y=s[l+1]^f,g=Ot(h&65535|y<<16),b=Ot(h>>>16|y&4294901760),x=Xn>>>u+1&1?-1:0,B=s[l+2]^x,A=s[l+3]^x,I=Ot(B&65535|A<<16),M=Ot(B>>>16|A&4294901760),C=Xn>>>u+2&1?-1:0,F=s[l+4]^C,N=s[l+5]^C,_=Ot(F&65535|N<<16),T=Ot(F>>>16|N&4294901760),k;if(k=g&8388607,k<ue&&(o[i+d++]=k),d>=ee||(k=(g>>>24|b<<8)&8388607,k<ue&&(o[i+d++]=k),d>=ee)||(k=(b>>>16|I<<16)&8388607,k<ue&&(o[i+d++]=k),d>=ee)||(k=I>>>8&8388607,k<ue&&(o[i+d++]=k),d>=ee)||(k=M&8388607,k<ue&&(o[i+d++]=k),d>=ee)||(k=(M>>>24|_<<8)&8388607,k<ue&&(o[i+d++]=k),d>=ee)||(k=(_>>>16|T<<16)&8388607,k<ue&&(o[i+d++]=k),d>=ee))break;k=T>>>8&8388607,k<ue&&(o[i+d++]=k)}}}function Ru(e,t,n,r,o,i,s){let{s:a,t:c}=e;a.set(t);let d=fo(n|r<<8|2031616);a[8]^=d&65535,a[9]^=d>>>16;let u=0;for(;u<ee;){Vt(a,c);for(let l=0;l<21&&u<ee;l+=3){let f=l<<1,h=Xn>>>l&1?-1:0,y=a[f]^h,g=a[f+1]^h,b=Ot(y&65535|g<<16),x=Ot(y>>>16|g&4294901760),B=Xn>>>l+1&1?-1:0,A=a[f+2]^B,I=a[f+3]^B,M=Ot(A&65535|I<<16),C=Ot(A>>>16|I&4294901760),F=Xn>>>l+2&1?-1:0,N=a[f+4]^F,_=a[f+5]^F,T=Ot(N&65535|_<<16),k=Ot(N>>>16|_&4294901760),v;if(v=b&8388607,v<ue&&(o[u]+=v*i[s+u],u++),u>=ee||(v=(b>>>24|x<<8)&8388607,v<ue&&(o[u]+=v*i[s+u],u++),u>=ee)||(v=(x>>>16|M<<16)&8388607,v<ue&&(o[u]+=v*i[s+u],u++),u>=ee)||(v=M>>>8&8388607,v<ue&&(o[u]+=v*i[s+u],u++),u>=ee)||(v=C&8388607,v<ue&&(o[u]+=v*i[s+u],u++),u>=ee)||(v=(C>>>24|T<<8)&8388607,v<ue&&(o[u]+=v*i[s+u],u++),u>=ee)||(v=(T>>>16|k<<16)&8388607,v<ue&&(o[u]+=v*i[s+u],u++),u>=ee))break;v=k>>>8&8388607,v<ue&&(o[u]+=v*i[s+u],u++)}}}function mx(e,t,n,r,o){let{s:i,t:s}=e;i.set(t);let a=fo(n&65535|2031616);i[16]^=a&65535,i[17]^=a>>>16;let c=0;for(;c<ee;){Vt(i,s);for(let d=0;d<17&&c<ee;d++){let u=Xn>>>d&1?-1:0,l=i[d<<1]^u,f=i[(d<<1)+1]^u,h=Ot(l&65535|f<<16);for(let y=0;y<8&&c<ee;y++,h>>>=4){let g=h&15;g<9&&(r[o+c++]=4-g)}if(c>=ee)break;h=Ot(l>>>16|f&4294901760);for(let y=0;y<8&&c<ee;y++,h>>>=4){let g=h&15;g<9&&(r[o+c++]=4-g)}}}}function s2(e,t,n,r){r.fill(0);let{s:o,t:i,buf:s}=e;Su(o,i,s,136,31,t),Qa(s,0,o,17);let a=(s[0]|s[1]<<8|s[2]<<16|s[3]<<24)>>>0,c=(s[4]|s[5]<<8|s[6]<<16|s[7]<<24)>>>0,d=8,u=ee-n;for(let l=u;l<ee;l++){let f;do d>=136&&(Vt(o,i),Qa(s,0,o,17),d=0),f=s[d++];while(f>l);r[l]=r[f];let h=l-u<32?a&1:c&1;l-u<32?a>>>=1:c>>>=1,r[f]=1-(h<<1)}}var ZE=2*a2;var Uu=2*oc,gx={highBitsAndPackW1(e,t,n,r,o){for(let i=0;i<ee;i+=2){let s=e[t+i];s=s+(s>>31&ue)|0,s=s-(ue-1-s>>31&ue)|0,e[t+i]=s;let a=Math.imul(s+127>>7,1025)+(1<<21)>>22&15;n[t+i]=a;let c=e[t+i+1];c=c+(c>>31&ue)|0,c=c-(ue-1-c>>31&ue)|0,e[t+i+1]=c;let d=Math.imul(c+127>>7,1025)+(1<<21)>>22&15;n[t+i+1]=d,r[o++]=a|d<<4}},useHintAndPackW1(e,t,n,r){for(let o=0;o<ee;o+=2){let i=e[o];i=i+(i>>31&ue)|0,i=i-(ue-1-i>>31&ue)|0;let s=Math.imul(i+127>>7,1025)+(1<<21)>>22&15;if(t[o]){let d=i-Math.imul(s,Uu)|0;d=d-(ei-d>>31&ue)|0,s=d>0?s+1&15:s-1&15}let a=e[o+1];a=a+(a>>31&ue)|0,a=a-(ue-1-a>>31&ue)|0;let c=Math.imul(a+127>>7,1025)+(1<<21)>>22&15;if(t[o+1]){let d=a-Math.imul(c,Uu)|0;d=d-(ei-d>>31&ue)|0,c=d>0?c+1&15:c-1&15}n[r++]=s|c<<4}},lowBitsSubCheck(e,t,n,r,o){let i=o-1,s=0;for(let a=0;a<ee;a++){let c=n[t+a]-Pu(r[a])|0;c=c+(c>>31&ue)|0,c=c-(ue-1-c>>31&ue)|0;let d=Math.imul(c+127>>7,1025)+(1<<21)>>22&15,u=c-Math.imul(d,Uu)|0;u=u-(ei-u>>31&ue)|0,s|=i-u|i+u,e[t+a]=u}return s<0}},Vi=1/ue;function bx(e,t,n,r,o){let i=r,s=r+256,a=r+512,c=r+768,d=r+1024;for(let u=0;u<ee;u++){let l=n[i+u]*o[u]+n[s+u]*o[256+u]+n[a+u]*o[512+u]+n[c+u]*o[768+u]+n[d+u]*o[1024+u];e[t+u]=l-(l*Vi|0)*ue|0}}function wx(e,t){let n=e,{K:r,L:o,GAMMA1:i,GAMMA2:s,TAU:a,ETA:c,OMEGA:d}=n,{CRH_BYTES:u,TR_BYTES:l,C_TILDE_BYTES:f,securityLevel:h}=n,{packEta:y,unpackEta:g,expandEta:b,packZ:x,unpackZ:B,rounding:A,matRowMul:I}=t,{highBitsAndPackW1:M,lowBitsSubCheck:C,useHintAndPackW1:F}=A,N=a*c,_=c===2?96:128,T=i===ix?576:640,k=s===oc?128:192,v=32+r*320,X=64+l+(o+r)*_+r*416,Z=f+o*T+d+r,R=T-544>>>3,E=(D,O,U,m,p,w)=>{let{s:P,t:L}=D;P.set(O);let j=fo(U&65535|2031616);P[16]^=j&65535,P[17]^=j>>>16;let z=0;for(let J=0;J<5;J++){Vt(P,L);let $=J<4?17:R;Qa(m,z,P,$),z+=$<<3}B(p,w,m,0)},V=32,K=Object.freeze({info:Object.freeze({type:"internal-ml-dsa"}),lengths:Object.freeze({secretKey:X,publicKey:v,seed:32,signature:Z,signRand:V}),keygen:D=>{let O=new Uint8Array(34),U=D===void 0;U&&(D=ku(32)),un(D,32,"seed"),O.set(D),U&&dn(D),O[32]=r,O[33]=o;let m=tc(),p=new Uint8Array(128),w=new Int32Array(o*ee),P=new Int32Array(r*ee),L=new Int32Array(o*ee),j=new Float64Array(ee),z=new Int32Array(ee),J=new Int32Array(ee),$=new Int32Array(ee);try{Hr(m,O,null,null,p);let ie=p.subarray(0,32),de=p.subarray(32,96),le=p.subarray(96,128);i2(m.tpl,de);for(let Y=0;Y<o;Y++)b(m,m.tpl,Y,w,Y*ee);for(let Y=0;Y<r;Y++)b(m,m.tpl,o+Y,P,Y*ee);L.set(w);for(let Y=0;Y<o;Y++)Qn(L,Y*ee);let ve=new Uint8Array(v);ve.set(ie,0);let Ee=new Uint8Array(X);Ee.set(ie,0),Ee.set(le,32);let xe=64+l;for(let Y=0;Y<o;Y++,xe+=_)y(Ee,xe,w,Y*ee);for(let Y=0;Y<r;Y++,xe+=_)y(Ee,xe,P,Y*ee);nc(m.tpl,ie);for(let Y=0,ke=32;Y<r;Y++,ke+=320,xe+=416){j.fill(0);for(let me=0;me<o;me++)Ru(m,m.tpl,me,Y,j,L,me*ee);for(let me=0;me<ee;me++){let Ae=j[me];z[me]=Ae-(Ae*Vi|0)*ue|0}uo(z,0),r2($,J,z,P,Y*ee),o2(ve,ke,$),fx(Ee,xe,J)}return Hr(m,ve,null,null,Ee.subarray(64,64+l)),{publicKey:ve,secretKey:Ee}}finally{Nu(m),dn(O,p,w,P,L,z,J,$,j)}},getPublicKey:D=>{un(D,X,"secretKey");let O=D.subarray(0,32),U=tc(),m=new Int32Array(o*ee),p=new Int32Array(r*ee),w=new Float64Array(ee),P=new Int32Array(ee),L=new Int32Array(ee);try{let j=64+l;for(let J=0;J<o;J++,j+=_)g(m,J*ee,D,j),Qn(m,J*ee);for(let J=0;J<r;J++,j+=_)g(p,J*ee,D,j);let z=new Uint8Array(v);z.set(O,0),nc(U.tpl,O);for(let J=0,$=32;J<r;J++,$+=320){w.fill(0);for(let ie=0;ie<o;ie++)Ru(U,U.tpl,ie,J,w,m,ie*ee);for(let ie=0;ie<ee;ie++){let de=w[ie];P[ie]=de-(de*Vi|0)*ue|0}uo(P,0),r2(L,P,P,p,J*ee),o2(z,$,L)}return z}finally{Nu(U),dn(m,p,P,L,w)}},sign:(D,O,U={})=>{U=ec(U,t2),U=n2(U,t2);let{extraEntropy:m,externalMu:p=!1}=U;p?un(D,u,"mu"):un(D,void 0,"msg");let w=m===!1||m===void 0,P=m===!1?new Uint8Array(32):m===void 0?ku(V):m;un(P,32,"extraEntropy");let L=new Int32Array(o*ee),j=new Int32Array(r*ee),z=new Int32Array(r*ee);try{un(O,X,"secretKey");let Q=64+l;for(let ne=0;ne<o;ne++,Q+=_)g(L,ne*ee,O,Q),Qn(L,ne*ee);for(let ne=0;ne<r;ne++,Q+=_)g(j,ne*ee,O,Q),Qn(j,ne*ee);for(let ne=0;ne<r;ne++,Q+=416)ux(z,ne*ee,O,Q),Qn(z,ne*ee)}catch(Q){throw dn(L,j,z),w&&dn(P),Q}let J=O.subarray(0,32),$=O.subarray(32,64),ie=O.subarray(64,64+l),de=tc(),le=r*o*ee,ve=o*ee,Ee=r*ee,xe=new Int32Array(le+3*ve+2*Ee+2*ee),Y=0,ke=xe.subarray(Y,Y+=le),me=xe.subarray(Y,Y+=ve),Ae=xe.subarray(Y,Y+=ve),De=xe.subarray(Y,Y+=Ee),je=xe.subarray(Y,Y+=ee),st=xe.subarray(Y,Y+=ve),he=xe.subarray(Y,Y+=ee),Le=xe.subarray(Y,Y+=Ee),tt=p?D:new Uint8Array(u),hn=new Uint8Array(u),or=new Uint8Array(T),mo=new Uint8Array(Ee),Vr=new Uint8Array(u+r*k),Jr=new Uint8Array(f),Gr=new Uint8Array(d+r),S=i-N-1,q=s-N,G=s-1;try{nc(de.tpl,J);for(let Q=0;Q<r;Q++)for(let ne=0;ne<o;ne++)yx(de,de.tpl,ne,Q,ke,(Q*o+ne)*ee);p||Hr(de,ie,D,null,tt),Hr(de,$,P,tt,hn),w&&dn(P),Vr.set(tt,0),i2(de.tpl,hn);e:for(let Q=0;;){for(let se=0;se<o;se++,Q++)E(de,de.tpl,Q,or,me,se*ee);Ae.set(me);for(let se=0;se<o;se++)Qn(Ae,se*ee);for(let se=0,we=u;se<r;se++,we+=k){let Be=se*ee;I(De,Be,ke,se*o*ee,Ae),uo(De,Be),M(De,Be,mo,Vr,we)}Hr(de,Vr,null,null,Jr),s2(de,Jr,a,je),Qn(je,0);for(let se=0;se<o;se++){let we=se*ee;Tu(he,L,we,je),uo(he,0);let Be=0;for(let Te=0;Te<ee;Te++){let Ke=Pu(he[Te])+me[we+Te]|0;Be|=S-Ke|S+Ke,st[we+Te]=Ke}if(Be<0)continue e}for(let se=0;se<r;se++){let we=se*ee;if(Tu(he,j,we,je),uo(he,0),C(Le,we,De,he,q))continue e}let ne=0;Gr.fill(0);for(let se=0;se<r;se++){let we=se*ee;Tu(he,z,we,je),uo(he,0);let Be=0;for(let Te=0;Te<ee;Te++){let Ke=Pu(he[Te]);Be|=G-Ke|G+Ke;let Ye=Le[we+Te]+Ke|0;(Ye>s||Ye<-s||Ye===-s&&mo[we+Te]!==0)&&(ne>=d?Be=-1:Gr[ne++]=Te)}if(Be<0)continue e;Gr[d+se]=ne}let fe=new Uint8Array(Z);fe.set(Jr,0);let ye=f;for(let se=0;se<o;se++,ye+=T)x(fe,ye,st,se*ee);return fe.set(Gr,ye),fe}}finally{Nu(de),dn(xe,L,j,z,hn,or,mo,Vr,Jr,Gr),w&&dn(P),p||dn(tt)}},verify:(D,O,U,m={})=>{m=n2(m,nx);let{externalMu:p=!1}=m;p?un(O,u,"mu"):un(O,void 0,"msg"),un(U,v,"publicKey"),un(D,Z,"signature");let w=W1(D),P=w.subarray(0,f),L=f+o*T,j=0;for(let Ae=0;Ae<r;Ae++){let De=w[L+d+Ae];if(De<j||De>d)return!1;for(let je=j+1;je<De;je++)if(w[L+je]<=w[L+je-1])return!1;j=De}for(let Ae=j;Ae<d;Ae++)if(w[L+Ae]!==0)return!1;let z=new Int32Array(o*ee);for(let Ae=0;Ae<o;Ae++){if(B(z,Ae*ee,w,f+Ae*T),ax(z,Ae*ee,i-N))return!1;Qn(z,Ae*ee)}let J=tc(),$=U.subarray(0,32),ie=new Uint8Array(l);Hr(J,U,null,null,ie);let de=p?O:new Uint8Array(u);p||Hr(J,ie,O,null,de);let le=new Int32Array(ee);s2(J,P,a,le),Qn(le,0);let ve=new Uint8Array(u+r*k);ve.set(de,0);let Ee=new Float64Array(ee),xe=new Int32Array(ee),Y=new Int32Array(ee),ke=new Uint8Array(ee);nc(J.tpl,$);for(let Ae=0,De=0,je=u;Ae<r;Ae++,je+=k){cx(Y,U,32+Ae*320);for(let he=0;he<ee;he++)Y[he]<<=ti;Qn(Y,0),Ee.fill(0);for(let he=0;he<o;he++)Ru(J,J.tpl,he,Ae,Ee,z,he*ee);for(let he=0;he<ee;he++){let Le=Y[he],tt=le[he],hn=Math.imul(Le,tt)-Math.imul(Le*tt*Vi|0,ue)|0,or=Ee[he]-hn;xe[he]=or-(or*Vi|0)*ue|0}uo(xe,0);let st=w[L+d+Ae];for(let he=De;he<st;he++)ke[w[L+he]]=1;F(xe,ke,ve,je);for(let he=De;he<st;he++)ke[w[L+he]]=0;De=st}let me=new Uint8Array(f);return Hr(J,ve,null,null,me),Au(P,me)}});return Object.freeze({info:Object.freeze({type:"ml-dsa"}),internal:K,securityLevel:h,keygen:K.keygen,lengths:K.lengths,getPublicKey:K.getPublicKey,sign:(D,O,U={})=>{U=ec(U);let m=Ou(D,U.context),p=K.sign(m,O,{extraEntropy:U.extraEntropy,externalMu:!1});return dn(m),p},verify:(D,O,U,m={})=>(m=vu(m),un(D,void 0,"signature"),K.verify(D,Ou(O,m.context),U,{externalMu:!1})),prehash:D=>{Iu(D,h);let O=D;return Object.freeze({info:Object.freeze({type:"hashml-dsa"}),securityLevel:h,lengths:K.lengths,keygen:K.keygen,getPublicKey:K.getPublicKey,sign:(U,m,p={})=>{p=ec(p);let w=_u(O,U,p.context),P=K.sign(w,m,{extraEntropy:p.extraEntropy,externalMu:!1});return dn(w),P},verify:(U,m,p,w={})=>(w=vu(w),un(U,void 0,"signature"),K.verify(U,_u(O,m,w.context),p,{externalMu:!1}))})}})}var ic=wx({...sx[3],CRH_BYTES:64,TR_BYTES:64,C_TILDE_BYTES:48,securityLevel:192},{packEta:dx,unpackEta:lx,expandEta:mx,packZ:hx,unpackZ:px,rounding:gx,matRowMul:bx});var Qi=bo(Wn(),1),An=bo(w2(),1),Ld=bo(E2(),1),zr="ibn-consensus-test-1",B2="m/44'/118'/0'/0/0",ho="20000",t3=600000n,gr=new TextEncoder,n3=gr.encode("IBN-HYBRID-V1"),fi=(...e)=>{let t=new Uint8Array(e.reduce((r,o)=>r+o.length,0)),n=0;for(let r of e)t.set(r,n),n+=r.length;return t},di=e=>Array.from(e,t=>t.toString(16).padStart(2,"0")).join(""),wr=br.toBase64,Dd=br.fromBase64;function Fd(e){let t=String(e).normalize("NFKD").trim().toLowerCase().split(/\s+/).join(" ");if(t.split(" ").length!==24)throw Error("C\u1EA7n \u0111\xFAng 24 t\u1EEB BIP39.");return new Bt.EnglishMnemonic(t).toString()}function ui(e,t=!1){try{let n=(0,br.fromBech32)(e,90);return n.prefix==="ibn"&&e===e.toLowerCase()&&(n.data.length===32||!t&&n.data.length===20)&&(0,br.toBech32)("ibn",n.data)===e}catch{return!1}}function S2(){return Bt.Bip39.encode(crypto.getRandomValues(new Uint8Array(32))).toString()}async function uc(e){let t=Fd(e),n=await Bt.Bip39.mnemonicToSeed(new Bt.EnglishMnemonic(t)),r,o,i,s;try{r=Bt.Slip10.derivePath(Bt.Slip10Curve.Secp256k1,n,(0,Bt.stringToPath)(B2)).privkey;let a=await crypto.subtle.importKey("raw",n,{name:"HMAC",hash:"SHA-512"},!1,["sign"]);o=new Uint8Array(await crypto.subtle.sign("HMAC",a,gr.encode("IBN-HYBRID-V1-MLDSA65-SEED\0"+B2))),i=o.slice(0,32),s=ic.keygen(i);let c=fi(Bt.Secp256k1.compressPubkey(Bt.Secp256k1.makeKeypair(r).pubkey),s.publicKey);if(c.length!==1985)throw Error("Invalid hybrid public key");let d=(0,br.toBech32)("ibn",(0,Bt.sha256)(fi(gr.encode("IBN-HYBRID-V1-ADDRESS\0"),c))),u=fi(r,i);return{mnemonic:t,address:d,publicKey:c,privateKey:u}}finally{n.fill(0),r?.fill(0),o?.fill(0),i?.fill(0),s?.secretKey?.fill(0)}}function li(e){e&&(e.privateKey.fill(0),e.mnemonic="")}function Wi(e,t){if(e.privateKey.length!==64)throw Error("V\xED ch\u01B0a m\u1EDF kh\xF3a.");let n=e.privateKey.slice(0,32),r=e.privateKey.slice(32),o=ic.keygen(r);try{let i=fi(gr.encode("IBN-HYBRID-V1-SIGN\0"),e.publicKey,t),s=Bt.Secp256k1.createSignature((0,Bt.sha256)(i),n).toFixedLength().slice(0,64),a=ic.sign(i,o.secretKey,{context:n3}),c=fi(s,a);if(c.length!==3373)throw Error("Invalid hybrid signature");return c}finally{n.fill(0),r.fill(0),o.secretKey.fill(0)}}function k2(e){if(!/^(0|[1-9][0-9]{0,7})(\.[0-9]{1,6})?$/.test(e))throw Error("Nh\u1EADp s\u1ED1 IBN t\u1ED1i \u0111a 6 s\u1ED1 l\u1EBB.");let[t,n=""]=e.split("."),r=BigInt(t)*1000000n+BigInt(n.padEnd(6,"0"));if(r<=0n||r>21000000000000n)throw Error("S\u1ED1 IBN kh\xF4ng h\u1EE3p l\u1EC7.");return r.toString()}function dc(e,t,n,r,o="IBN hybrid wallet TEST",sponsor=""){loginSigningCheck(e);if(sponsor&&(t!=="/ibn.ibn.v1.MsgSubmitAutoPoB"||!ui(sponsor)))throw Error("Invalid proof fee sponsor");let free=fairFees&&["/ibn.ibn.v1.MsgStartAutoPoB","/ibn.ibn.v1.MsgConfigureAutoPoB","/ibn.ibn.v1.MsgSubmitAutoPoB"].includes(t),isProof=t==="/ibn.ibn.v1.MsgSubmitAutoPoB";if(free&&sponsor)throw Error("No sponsor allowed in free mining");let enrollment=free&&t==="/ibn.ibn.v1.MsgStartAutoPoB"&&r.exists===false&&r.enrollmentVerified===true&&/^ibn-enroll-v1:[0-9]{1,20}:[0-9]{1,20}$/.test(o)&&r.account_number==="0"&&r.sequence==="0"&&r.balance==="0";if(!ui(e.address,!0)||r.chain_id!==zr||r.address!==e.address||(!r.exists&&!enrollment)||(!sponsor&&!free&&BigInt(r.balance)<BigInt(ho)))throw Error("Ki\u1EC3m tra s\u1ED1 d\u01B0 ph\xED v\xE0 m\u1EA1ng.");if(!/^\d{1,20}$/.test(r.account_number)||!/^\d{1,20}$/.test(r.sequence))throw Error("T\xE0i kho\u1EA3n node kh\xF4ng h\u1EE3p l\u1EC7.");let i=An.TxBody.encode(An.TxBody.fromPartial({messages:[{typeUrl:t,value:n}],memo:o})).finish(),s=Qi.BinaryWriter.create().uint32(10).bytes(e.publicKey).finish(),a=An.AuthInfo.encode(An.AuthInfo.fromPartial({signerInfos:[{publicKey:{typeUrl:"/ibn.ibn.v1.HybridPubKey",value:s},modeInfo:{single:{mode:1}},sequence:BigInt(r.sequence)}],fee:{amount:free?[]:[{denom:"uibn",amount:sponsor?"62500":ho}],gasLimit:isProof?2500000n:enrollment?1000000n:t3,...(sponsor?{granter:sponsor}:{})}})).finish(),c=An.SignDoc.encode(An.SignDoc.fromPartial({bodyBytes:i,authInfoBytes:a,chainId:zr,accountNumber:BigInt(r.account_number)})).finish(),d=An.TxRaw.encode(An.TxRaw.fromPartial({bodyBytes:i,authInfoBytes:a,signatures:[Wi(e,c)]})).finish();return{raw:wr(d),hash:di((0,Bt.sha256)(d)).toUpperCase()}}function A2(e,t,n,r){if(!ui(t,!0)||t===e.address||!/^\d+$/.test(n)||BigInt(n)<1n||BigInt(n)+BigInt(ho)>BigInt(r.balance))throw Error("Ki\u1EC3m tra \u0111\u1ECBa ch\u1EC9 v\xE0 s\u1ED1 d\u01B0.");let o=Ld.MsgSend.encode(Ld.MsgSend.fromPartial({fromAddress:e.address,toAddress:t,amount:[{denom:"uibn",amount:n}]})).finish();return dc(e,"/cosmos.bank.v1beta1.MsgSend",o,r)}var v2=e=>[1,5,10].includes(e);function O2(e,t){let n=Qi.BinaryWriter.create().uint32(10).string(e.address).uint32(16).uint64(1000000n).finish();return dc(e,"/ibn.ibn.v1.MsgRegisterProvider",n,t,"IBN TEST provider")}function I2(e,t,n){if(!v2(t))throw Error("Invalid cycle rate");let r=Qi.BinaryWriter.create().uint32(10).string(e.address).uint32(16).uint32(t).finish();return dc(e,"/ibn.ibn.v1.MsgStartMiningCycle",r,n,"IBN TEST 24h activation")}function qd(e,t,n,r){if(!v2(t)||typeof n!="boolean")throw Error("Invalid cycle config");let o=Qi.BinaryWriter.create().uint32(10).string(e.address).uint32(16).uint32(t).uint32(24).bool(n).finish();return dc(e,"/ibn.ibn.v1.MsgConfigureMiningCycle",o,r,"IBN TEST cycle config")}function _2(e,t){if(e.chain_id!==zr||!["provider","witness"].includes(t)||!ui(e.buyer,!0)||!ui(e.provider,!0)||!/^([a-f0-9]{32})$/.test(e.session_id)||!/^([a-f0-9]{64})$/.test(e.data_sha256))throw Error("Invalid on-chain job");let n=[gr.encode("IBN-WORK-PROOF-V1\0")];for(let r of[e.chain_id,t,e.buyer,e.provider,e.session_id,e.data_sha256]){let o=gr.encode(r),i=new Uint8Array(4);new DataView(i.buffer).setUint32(0,o.length),n.push(i,o)}for(let r of["expected_bytes","max_price_per_mib","opened_height","expires_height","escrow_uibn","cycle_started_unix"]){if(!/^\d{1,20}$/.test(String(e[r])))throw Error("Invalid job field");let o=new Uint8Array(8);new DataView(o.buffer).setBigUint64(0,BigInt(e[r])),n.push(o)}return fi(...n)}var ol=bo(Bu(),1);var Kd=new TextEncoder,r3=new TextDecoder,Hd=e=>btoa(String.fromCharCode(...e)),jd=e=>Uint8Array.from(atob(e),t=>t.charCodeAt(0)),zd=6e5;async function T2(e,t){if(typeof e!="string"||e.length<12||e.length>200)throw Error("M\u1EADt kh\u1EA9u c\u1EA7n t\u1EEB 12 \u0111\u1EBFn 200 k\xFD t\u1EF1.");let n=await crypto.subtle.importKey("raw",Kd.encode(e),"PBKDF2",!1,["deriveKey"]);return crypto.subtle.deriveKey({name:"PBKDF2",salt:t,iterations:zd,hash:"SHA-256"},n,{name:"AES-GCM",length:256},!1,["encrypt","decrypt"])}var N2=Kd.encode("IBN-CONSENSUS-HYBRID-TEST-vault-1");async function Vd(e,t,n){let r=crypto.getRandomValues(new Uint8Array(16)),o=crypto.getRandomValues(new Uint8Array(12)),i=await T2(n,r),s=await crypto.subtle.encrypt({name:"AES-GCM",iv:o,additionalData:N2},i,Kd.encode(JSON.stringify({mnemonic:e,address:t,chain:"ibn-consensus-test-1"})));return JSON.stringify({version:1,kdf:"PBKDF2-SHA256",iterations:zd,cipher:"AES-256-GCM",salt:Hd(r),iv:Hd(o),data:Hd(new Uint8Array(s))})}async function Jd(e,t){if(typeof e!="string"||e.length>8192)throw Error("B\u1EA3n sao v\xED kh\xF4ng h\u1EE3p l\u1EC7.");let n;try{n=JSON.parse(e)}catch{throw Error("B\u1EA3n sao v\xED kh\xF4ng h\u1EE3p l\u1EC7.")}if(n.version!==1||n.kdf!=="PBKDF2-SHA256"||n.iterations!==zd||n.cipher!=="AES-256-GCM"||typeof n.data!="string"||typeof n.iv!="string"||typeof n.salt!="string")throw Error("B\u1EA3n sao v\xED kh\xF4ng \u0111\xFAng \u0111\u1ECBnh d\u1EA1ng.");let r=jd(n.salt),o=jd(n.iv),i=jd(n.data);if(r.length!==16||o.length!==12||i.length<32||i.length>4096)throw Error("B\u1EA3n sao v\xED kh\xF4ng h\u1EE3p l\u1EC7.");try{let s=await T2(t,r),a=JSON.parse(r3.decode(await crypto.subtle.decrypt({name:"AES-GCM",iv:o,additionalData:N2},s,i)));if(a.chain!=="ibn-consensus-test-1"||typeof a.mnemonic!="string"||a.mnemonic.split(" ").length!==24||!/^ibn1[023456789ac-hj-np-z]{58}$/.test(a.address))throw Error();return a}catch{throw Error("M\u1EADt kh\u1EA9u sai ho\u1EB7c b\u1EA3n sao v\xED b\u1ECB thay \u0111\u1ED5i.")}}var Pe=e=>document.getElementById(e),pc=new Map,Er="en",xr="system",Xd=()=>{},R2=()=>{},C2=new Map,L2=new Map,hc={"S\u1EB5n s\xE0ng TEST.":"TEST ready.","Ch\u01B0a k\u1EBFt n\u1ED1i Hybrid":"Hybrid not connected","M\u1EDF v\xED \u0111\u1EC3 xem \u0111\u1ECBa ch\u1EC9 nh\u1EADn.":"Unlock to view the receiving address.","M\u1EDF v\xED TEST c\u1EE7a b\u1EA1n":"Open your TEST wallet","V\xED m\u1EDBi ch\u01B0a \u0111\u01B0\u1EE3c c\u1EA5p IBN TEST. Sao ch\xE9p \u0111\u1ECBa ch\u1EC9 \u0111\u1EC3 nh\u1EADn.":"New wallet has no TEST IBN yet. Copy the receiving address.","V\xED Hybrid \u0111\xE3 m\u1EDF kh\xF3a. T\u1EA5t c\u1EA3 kh\xF3a ch\u1EC9 n\u1EB1m tr\xEAn thi\u1EBFt b\u1ECB.":"Hybrid wallet unlocked. All keys stay on this device.","\u0110\xE3 t\xECm th\u1EA5y v\xED Hybrid TEST. Nh\u1EADp m\u1EADt kh\u1EA9u.":"Existing Hybrid TEST wallet found. Enter your password.","T\u1EA1o v\xED Hybrid TEST m\u1EDBi ho\u1EB7c kh\xF4i ph\u1EE5c 24 t\u1EEB.":"Create a new Hybrid TEST wallet or restore 24 words.","T\u1EA1o v\xED m\u1EDBi v\u1EDBi 24 t\u1EEB ho\u1EB7c kh\xF4i ph\u1EE5c v\xED Hybrid.":"Create a new 24-word wallet or restore a Hybrid wallet.","M\u1EDF kh\xF3a v\xED tr\u01B0\u1EDBc.":"Unlock the wallet first.","M\u1EDF kh\xF3a tr\u01B0\u1EDBc.":"Unlock first.","M\u1EDF kh\xF3a v\xED \u0111\u1EC3 y\xEAu c\u1EA7u.":"Unlock to request data.","M\u1EDF \u0111\xFAng t\xEAn mi\u1EC1n IBN ho\u1EB7c localhost TEST.":"Open the official IBN domain or TEST localhost.","Node kh\xF4ng ph\u1EA3n h\u1ED3i.":"Node not responding.","Sai m\u1EA1ng blockchain! Kh\xF3a ch\u1EE9c n\u0103ng giao d\u1ECBch.":"Wrong blockchain! Transactions locked.","Node Hybrid ch\u01B0a \u0111\u1ED3ng b\u1ED9 ho\u1EB7c block \u0111\xE3 c\u0169.":"Hybrid node is out of sync or block is stale.","\u0110\u1ECBa ch\u1EC9 node kh\xF4ng kh\u1EDBp.":"Node address mismatch.","TX ch\u01B0a r\xF5 tr\u1EA1ng th\xE1i. Tra c\u1EE9u tr\u01B0\u1EDBc khi g\u1EEDi l\u1EA1i: ":"Unknown transaction status. Look it up before retrying: ","\u0110ang x\u1EED l\xFD y\xEAu c\u1EA7u tr\u01B0\u1EDBc, vui l\xF2ng ch\u1EDD.":"Previous request in progress. Please wait.","\u0110\xE3 c\xF3 v\xED l\u01B0u. Kh\xF4ng ghi \u0111\xE8.":"An existing wallet is saved. Not overwriting.","M\u1EADt kh\u1EA9u kh\xF4ng kh\u1EDBp.":"Passwords do not match.","M\u1EADt kh\u1EA9u m\u1EDBi kh\xF4ng kh\u1EDBp.":"New passwords do not match.","\u0110\u1ECBa ch\u1EC9 kh\xF4i ph\u1EE5c kh\xF4ng kh\u1EDBp.":"Recovered address mismatch.","24 t\u1EEB kh\xF4ng kh\u1EDBp \u0111\u1ECBa ch\u1EC9 v\xED Hybrid \u0111\xE3 l\u01B0u. Kh\xF4ng ghi \u0111\xE8.":"Recovery words do not match the saved Hybrid address. Not overwriting.","\u0110\u1ECBa ch\u1EC9 ph\u1EE5c h\u1ED3i sai.":"Incorrect recovery address.","V\xED \u0111\xE3 kh\xF3a.":"Wallet is locked.","\u0110\xE3 sao ch\xE9p \u0111\u1ECBa ch\u1EC9 nh\u1EADn Hybrid TEST.":"Hybrid TEST receiving address copied.","V\xED kh\xF3a ho\u1EB7c c\xF2n TX ch\u01B0a r\xF5.":"Wallet locked or transaction status unknown.","\u0110\u1ECBa ch\u1EC9 nh\u1EADn kh\xF4ng h\u1EE3p l\u1EC7.":"Invalid receiving address.","\u0110ang g\u1EEDi TX ":"Submitting TX ","TX hash ph\u1EA3n h\u1ED3i kh\xF4ng kh\u1EDBp.":"Response transaction hash mismatch.","CheckTx t\u1EEB ch\u1ED1i: ":"CheckTx rejected: ","Tr\u1EA1ng th\xE1i TX ch\u01B0a r\xF5.":"Unknown transaction status.","\u0110\xE3 g\u1EEDi v\xE0o mempool. Ch\u01B0a x\xE1c nh\u1EADn block. Tra c\u1EE9u TX hash: ":"Submitted to mempool, not yet confirmed. Look up TX hash: ","Ch\u01B0a r\xF5 k\u1EBFt qu\u1EA3. Kh\xF4ng t\u1EF1 g\u1EEDi l\u1EA1i. Tra c\u1EE9u TX hash: ":"Result unknown. Do not retry automatically. Look up TX hash: ","Nh\u1EADp TX hash 64 k\xFD t\u1EF1.":"Enter a 64-character TX hash.","Ch\u01B0a t\xECm th\u1EA5y TX, kh\xF4ng t\u1EF1 g\u1EEDi l\u1EA1i.":"TX not found; do not retry automatically.","\u0110\u1ECBa ch\u1EC9 l\u1ECBch s\u1EED kh\xF4ng kh\u1EDBp.":"History address mismatch.","Ch\u01B0a c\xF3 giao d\u1ECBch.":"No transactions yet.","Nh\u1EADp chi\u1EC1u cao block.":"Enter block height.","M\u1EA5t k\u1EBFt n\u1ED1i m\u1EA1ng":"Network disconnected","\u0110ang ki\u1EC3m tra proof tr\xEAn blockchain. Ch\u1EC9 th\u01B0\u1EDFng c\xF4ng vi\u1EC7c \u0111\xE3 \u0111\u01B0\u1EE3c x\xE1c nh\u1EADn, kh\xF4ng th\u01B0\u1EDFng theo \u0111\u1ED3ng h\u1ED3.":"Checking on-chain proof. Only verified work earns rewards, not time.","Proof TEST \u0111\xE3 s\u1EB5n s\xE0ng. Ch\u1EC9 th\u01B0\u1EDFng c\xE1c c\xF4ng vi\u1EC7c c\xF3 x\xE1c nh\u1EADn tr\xEAn chain.":"Proof TEST ready. Rewards only for on-chain confirmed work.","Proof chain \u0111\xE3 n\xE2ng c\u1EA5p. Relay TEST ch\u01B0a \u0111\u01B0\u1EE3c b\u1EADt tr\xEAn PC.":"Proof chain upgraded. TEST relay not enabled on PC.","Blockchain ch\u01B0a n\xE2ng c\u1EA5p proof; gi\u1EEF nguy\xEAn v0.3.1 TEST.":"Proof upgrade pending; v0.3.1 TEST remains active.","TX b\u1ECB t\u1EEB ch\u1ED1i t\u1EA1i block":"TX rejected in block","TX ch\u01B0a r\xF5. Tra c\u1EE9u hash tr\u01B0\u1EDBc khi thao t\xE1c l\u1EA1i.":"TX status unknown. Look up the hash before another attempt.","V\xED kh\xF4ng s\u1EB5n s\xE0ng, ho\u1EB7c TX tr\u01B0\u1EDBc ch\u01B0a r\xF5.":"Wallet not ready or previous TX status unknown.","\u0110ang ch\u1EDD block: ":"Waiting for block: ","Relay ch\u01B0a s\u1EB5n s\xE0ng.":"Relay not ready.","B\u1EAFt \u0111\u1EA7u chu k\u1EF3 mining TEST 24 gi\u1EDD? N\u1EBFu ch\u01B0a \u0111\u0103ng k\xFD provider s\u1EBD c\xF3 th\xEAm m\u1ED9t giao d\u1ECBch ph\xED TEST.":"Start a 24-hour TEST mining cycle? Provider registration may require an additional TEST transaction fee.","Chu k\u1EF3 24 gi\u1EDD \u0111\xE3 x\xE1c nh\u1EADn. \u0110ang t\xECm vi\u1EC7c th\u1EADt.":"24-hour cycle confirmed. Looking for real work.","Ch\u01B0a c\xF3 chu k\u1EF3":"No active cycle","\u0110\xE3 t\u1EA1m d\u1EEBng, kh\xF4ng \u0111\u1EB7t l\u1EA1i chu k\u1EF3.":"Paused; cycle was not reset.","\u0110\xE3 ti\u1EBFp t\u1EE5c, gi\u1EEF nguy\xEAn th\u1EDDi gian.":"Resumed; remaining time preserved.","Qu\u1EF9 th\u1EED ch\u01B0a m\u1EDF.":"TEST funds not yet available.","\u0110\xE3 y\xEAu c\u1EA7u 0,2 IBN TEST. \u0110\u1EE3i x\xE1c nh\u1EADn block r\u1ED3i c\u1EADp nh\u1EADt s\u1ED1 d\u01B0, kh\xF4ng g\u1EEDi l\u1EA1i.":"Requested 0.2 IBN TEST. Wait for block confirmation before refreshing; do not retry.","\u0110\xE3 y\xEAu c\u1EA7u d\u1EEF li\u1EC7u \u2022 ":"Data requested \u2022 ","D\u1EEF li\u1EC7u \u0111\xE3 x\xE1c minh, blockchain \u0111\xE3 thanh to\xE1n. Block ":"Data verified and paid on-chain. Block ","Hash d\u1EEF li\u1EC7u kh\xF4ng kh\u1EDBp.":"Data hash mismatch.","\u0110\xE3 chuy\u1EC3n ti\u1EBFp ":"Relayed "," bytes, ch\u1EDD b\xEAn nh\u1EADn x\xE1c nh\u1EADn.":" bytes; waiting for receiver confirmation.","D\u1EEF li\u1EC7u nh\u1EADn sai hash.":"Received data hash mismatch.","\u0110\xE3 nh\u1EADn ":"Received "," bytes v\xE0 x\xE1c minh SHA256. \u0110ang ch\u1EDD blockchain.":" bytes verified by SHA256; awaiting blockchain.","Ch\u01B0a c\xF3 receipt \u0111\xE3 x\xE1c nh\u1EADn.":"No confirmed receipts.","M\u1EADt kh\u1EA9u c\u1EA7n t\u1EEB 12 \u0111\u1EBFn 200 k\xFD t\u1EF1.":"Password must be 12\u2013200 characters.","B\u1EA3n sao v\xED kh\xF4ng h\u1EE3p l\u1EC7.":"Invalid wallet backup.","B\u1EA3n sao v\xED kh\xF4ng \u0111\xFAng \u0111\u1ECBnh d\u1EA1ng.":"Invalid wallet backup format.","M\u1EADt kh\u1EA9u sai ho\u1EB7c b\u1EA3n sao v\xED b\u1ECB thay \u0111\u1ED5i.":"Incorrect password or modified wallet backup.","C\u1EA7n \u0111\xFAng 24 t\u1EEB BIP39.":"Exactly 24 BIP39 words required.","Nh\u1EADp s\u1ED1 IBN t\u1ED1i \u0111a 6 s\u1ED1 l\u1EBB.":"Enter IBN with at most 6 decimal places.","S\u1ED1 IBN kh\xF4ng h\u1EE3p l\u1EC7.":"Invalid IBN amount.","Ki\u1EC3m tra s\u1ED1 d\u01B0 ph\xED v\xE0 m\u1EA1ng.":"Check balance, fee and network.","T\xE0i kho\u1EA3n node kh\xF4ng h\u1EE3p l\u1EC7.":"Invalid node account.","V\xED ch\u01B0a m\u1EDF kh\xF3a.":"Wallet is locked.",L\u1ED7i:"Error","G\u1EEDi ":"Send "," t\u1EDBi ":" to ","Ph\xED ":"Fee ","\u2022 Nh\u1EADn ":"\u2022 Received ","Ch\u01B0a b\u1EADt":"Not enabled","\u0110\xE3 b\u1EADt":"Enabled","Y\xEAu c\u1EA7u d\u1EEF li\u1EC7u khi Proof Relay s\u1EB5n s\xE0ng.":"Request data when Proof Relay is ready.","V\xED \u0111\xE3 k\u1EBFt n\u1ED1i. S\u1ED1 d\u01B0 \u0111\xE3 c\u1EADp nh\u1EADt.":"Wallet connected. Balance updated.","Blockchain \u0111\xE3 x\xE1c nh\u1EADn th\u01B0\u1EDFng \u2022 Block ":"Reward confirmed on-chain \u2022 Block ","\u0110ang \u0111\u1ECDc c\xE1c block\u2026":"Reading blocks\u2026","Kh\xF4ng \u0111\u1ECDc \u0111\u1EE7 block. C\xF3 th\u1EC3 th\u1EED l\u1EA1i.":"Some blocks could not be read. Try again.","Kh\xF4ng th\u1EC3 \u0111\u1ECDc h\u1ED3 s\u01A1 \u0111\xE3 l\u01B0u.":"Could not read saved profile.","H\u1ED3 s\u01A1 \u0111\xE3 l\u01B0u ri\xEAng tr\xEAn thi\u1EBFt b\u1ECB.":"Profile saved locally on this device.","T\xEAn t\u1ED1i \u0111a 40 k\xFD t\u1EF1.":"Display name maximum 40 characters.","Email kh\xF4ng h\u1EE3p l\u1EC7.":"Invalid email.","Kh\xF4ng x\xE1c nh\u1EADn \u0111\u01B0\u1EE3c h\u1ED3 s\u01A1 \u0111\xE3 l\u01B0u.":"Could not confirm saved profile.","V\xED ch\u01B0a m\u1EDF kh\xF3a":"Wallet locked","V\xED \u0111\xE3 thay \u0111\u1ED5i \u1EDF c\u1EEDa s\u1ED5 kh\xE1c. Kh\xF4ng ghi \u0111\xE8.":"Wallet changed in another tab. Not overwriting.","Kh\xF4ng gi\u1EEF \u0111\u01B0\u1EE3c b\u1EA3n m\xE3 h\xF3a c\u0169.":"Could not preserve the old encrypted backup.","Kh\xF4ng x\xE1c nh\u1EADn \u0111\u01B0\u1EE3c v\xED \u0111\xE3 l\u01B0u.":"Could not confirm saved wallet.","Proof Relay TEST \u0111\xE3 m\u1EDF":"Proof Relay TEST enabled","Proof Relay ch\u01B0a m\u1EDF":"Proof Relay not enabled","Ch\u01B0a x\xE1c minh k\u1EBFt n\u1ED1i":"Connection not verified"},o3=Object.keys(hc).sort((e,t)=>t.length-e.length);Object.assign(hc,{"Đã cập nhật dữ liệu; ví không bị khóa.": "Data refreshed; wallet remains unlocked.", "Không đủ IBN TEST cho số tiền và phí.": "Insufficient IBN TEST for amount and fee.", "Yêu cầu dữ liệu thủ công đã tắt.": "Manual data requests disabled.", "Tạo ví mới với 24 từ hoặc khôi phục ví Hybrid.": "Create a wallet with 24 words or restore a Hybrid wallet.", "Đang kiểm tra proof trên blockchain. Chỉ thưởng công việc đã được xác nhận, không thưởng theo đồng hồ.": "Checking on-chain proof. Only confirmed work earns rewards.", "Chờ đọc trạng thái blockchain": "Waiting for blockchain state", "Đang chờ block thật": "Waiting for confirmed blocks", "Cập nhật tự động ~6 giây/lần khi mở mục Mạng.": "Automatically refreshes about every 6 seconds in Network.", "Đã yêu cầu 0,2 IBN TEST. Đợi xác nhận block rồi cập nhật số dư, không gửi lại.": "Requested 0.2 IBN TEST. Wait for confirmation, then refresh balance; do not resend.", "Ví hoặc blockchain chưa sẵn sàng.": "Wallet or blockchain is not ready.", "Không đủ IBN TEST trả phí giao dịch mining.": "Insufficient IBN TEST to pay mining transaction fees.", "Chu kỳ 24 giờ đã xác nhận. Đang tìm việc thật.": "Legacy 24-hour cycle confirmed.", "Đang chờ block: ": "Waiting for block: ", "Đã tạm dừng, không đặt lại chu kỳ.": "Paused; cycle unchanged."});hc["Auto-PoB chưa kích hoạt"]="Auto-PoB not activated";hc["Chu kỳ cũ còn lại"]="Legacy cycle remaining";o3=Object.keys(hc).sort((e,t)=>t.length-e.length);function U2(e){try{return localStorage.getItem(e)}catch{return null}}function Gd(e,t){try{localStorage.setItem(e,t)}catch{}}
const IBN_KO={"Wait for the current mining proof to complete before sending.":"현재 채굴 증명이 완료된 후 송금하세요.","Insufficient IBN TEST for amount and fee.":"송금액과 수수료를 충당할 IBN TEST가 부족합니다.","Wallet locked or transaction pending":"지갑이 잠겨 있거나 거래가 처리 중입니다.","Unlock and lock this wallet once before removing it.": "삭제하기 전에 이 지갑을 잠금 해제한 후 다시 잠가 주세요.", "Wallet selection changed. Nothing was removed.": "지갑 선택이 변경되었습니다. 삭제하지 않았습니다.", "Unresolved transaction or mining proof. Unlock and verify it first.": "확인되지 않은 거래 또는 채굴 증명이 있습니다. 잠금 해제 후 먼저 확인하세요.", "Local storage removal not completed. Check the wallet list before retrying.": "저장 데이터 삭제가 완료되지 않았습니다. 다시 시도하기 전에 지갑 목록을 확인하세요.", "This browser does not support safe wallet removal.": "이 브라우저는 안전한 지갑 삭제를 지원하지 않습니다.", "Wallet address mismatch. Nothing was removed.": "지갑 주소가 일치하지 않습니다. 삭제하지 않았습니다.", "This wallet is open in another tab. Lock it first.": "다른 탭에서 지갑이 열려 있습니다. 먼저 잠가 주세요.", "Wallet storage is busy. Try again.": "지갑 저장소가 사용 중입니다. 다시 시도하세요.", "Wallet removed from this device. Blockchain funds and history are unchanged.": "이 기기에서 지갑을 삭제했습니다. 블록체인 잔액과 거래 내역은 변경되지 않았습니다.", "Wallet removed. Reopen the app to refresh the wallet list.": "지갑을 삭제했습니다. 앱을 다시 열어 목록을 갱신하세요.", "Wallet removed in another tab.": "다른 탭에서 지갑이 삭제되었습니다.", "Wallet storage changed": "지갑 저장 정보가 변경되었습니다.","Insufficient quorum":"합의 정족수 부족","Auto-PoB reward (on-chain, not a TX)":"Auto-PoB 보상 (온체인, 거래 아님)","Reading finalized reward…":"확정 보상 조회 중…","No finalized reward record for this block.":"이 블록에는 확정 보상 기록이 없습니다.","Reward not yet verified.":"보상이 아직 검증되지 않았습니다.","Enter a 64-character TX hash.":"64자리 거래 해시를 입력하세요.","Reading transaction…":"거래 조회 중…","Could not read this transaction: ":"거래를 읽을 수 없습니다: ","Change theme":"테마 변경","Settings":"설정","Checking network":"네트워크 확인 중","Waiting for the live Hybrid node to respond.":"실행 중인 Hybrid 노드의 응답을 기다리는 중입니다.","Hybrid not connected":"Hybrid 연결 안 됨","Welcome to IBN Hybrid.":"IBN Hybrid에 오신 것을 환영합니다.","YOUR NETWORK":"내 네트워크","Hello":"안녕하세요","Hybrid wallet balance":"Hybrid 지갑 잔액","Open your TEST wallet":"TEST 지갑을 열어 주세요","Send":"보내기","Receive":"받기","History":"내역","Refresh":"새로고침","Open or create TEST wallet":"TEST 지갑 열기 또는 생성","Auto-PoB":"Auto-PoB","Explorer":"탐색기","Live blocks":"실시간 블록","Not available":"이용 불가","Security":"보안","Recovery & settings":"복구 및 설정","Mining dashboard":"채굴 대시보드","Details ›":"상세 보기 ›","Mining status":"채굴 상태","Device mining time":"기기 채굴 시간","Confirmed IBN":"확정 IBN","Confirmed jobs":"확정된 작업","Latest block":"최신 블록","Active miners (last 24 blocks)":"활성 채굴자 (최근 24블록)","Manage Mining":"채굴 관리","TEST only. Do not use a real wallet seed.":"테스트 전용입니다. 실제 지갑의 복구 문구를 사용하지 마세요.","SELF-CUSTODY":"자기 수탁","Wallet & transfers":"지갑 및 송금","Open your Hybrid wallet":"Hybrid 지갑 열기","Choose how to open your wallet.":"지갑을 열 방법을 선택하세요.","This browser tab can retain an encrypted unlock session across reloads. On a shared device, press Lock Wallet when finished.":"이 브라우저 탭은 새로고침 후에도 암호화된 잠금 해제 세션을 유지할 수 있습니다. 공용 기기에서는 사용 후 지갑 잠금을 누르세요.","Saved wallets on this device":"이 기기에 저장된 지갑","Saved wallets":"저장된 지갑","I already have a wallet":"이미 지갑이 있습니다","Use the 24 recovery words to open your existing wallet on this phone.":"기존 지갑의 복구 단어 24개로 이 기기에서 지갑을 열 수 있습니다.","Create new wallet":"새 지갑 만들기","Create a new address and new 24 recovery words.":"새 주소와 새 복구 단어 24개를 생성합니다.","Unlock saved wallet":"저장된 지갑 잠금 해제","Your password unlocks the encrypted wallet on this device only.":"비밀번호는 이 기기에 암호화된 지갑을 여는 데만 사용됩니다.","Wallet password (12–200 characters)":"지갑 비밀번호 (12–200자)","Repeat password":"비밀번호 재입력","Create new Hybrid wallet":"새 Hybrid 지갑 만들기","Unlock wallet":"지갑 잠금 해제","Forgot password? Restore with 24 words":"비밀번호를 잊으셨나요? 24개 단어로 복구","Restore existing Hybrid wallet":"기존 Hybrid 지갑 복구","Enter the original 24 words, confirm the derived address, then choose a new password.":"기존 복구 단어 24개를 입력하고 생성된 주소를 확인한 후 새 비밀번호를 설정하세요.","Your recovery words and private key stay on your device. Never share or send them. A successful login on another device locks the previous session.":"복구 단어와 개인 키는 기기 내부에만 저장됩니다. 공유하거나 전송하지 마세요. 다른 기기에서 로그인하면 기존 세션이 잠깁니다.","Original 24 recovery words":"기존 복구 단어 24개","24 recovery words":"복구 단어 24개","Check 24 words":"복구 단어 확인","Is this your existing wallet address?":"기존 지갑 주소가 맞습니까?","Previous public IBN address (optional, for checking)":"기존 IBN 공개 주소 (선택, 확인용)","Yes, this is my wallet":"예, 내 지갑입니다","New password (12–200 characters)":"새 비밀번호 (12–200자)","Repeat new password":"새 비밀번호 재입력","Confirm and restore wallet":"확인 후 지갑 복구","Only Hybrid TEST wallets are supported. Same derivation path; balances from retired test networks cannot be restored here.":"Hybrid TEST 지갑만 지원합니다. 동일한 파생 경로를 사용하며 종료된 테스트 네트워크의 잔액은 복구할 수 없습니다.","Back":"뒤로","Create another wallet":"다른 지갑 만들기","Your existing encrypted wallets are preserved. This new wallet has its own password and 24 recovery words. Back them up privately in Wallet security after creation.":"기존 암호화 지갑은 그대로 유지됩니다. 새 지갑에는 별도 비밀번호와 복구 단어 24개가 있습니다. 생성 후 지갑 보안 메뉴에서 안전하게 백업하세요.","Swap":"교환","Receive IBN":"IBN 받기","Your public receiving address":"내 공개 입금 주소","Unlock to view the receiving address.":"입금 주소를 보려면 지갑을 잠금 해제하세요.","Copy receiving address":"입금 주소 복사","Show QR code":"QR 코드 표시","Received IBN history":"IBN 수신 내역","Confirmed transfers only; maximum 10 transactions per page.":"확정 송금만 표시하며 페이지당 최대 10건입니다.","Refresh history":"내역 새로고침","History pages":"내역 페이지","Never share the 24 recovery words or private key.":"복구 단어 24개 또는 개인 키를 절대 공유하지 마세요.","Wallet security":"지갑 보안","Recovery words and keys":"복구 단어 및 키","Keep private. Never share or take screenshots.":"비공개로 보관하세요. 공유하거나 화면을 촬영하지 마세요.","Confirm wallet password":"지갑 비밀번호 확인","Reveal words & keys (60 sec)":"단어 및 키 표시 (60초)","Hide keys":"키 숨기기","Lock wallet":"지갑 잠금","Send IBN TEST":"IBN TEST 보내기","Available balance":"사용 가능 잔액","Transaction fee":"거래 수수료","Total debit":"총 차감액","Remaining balance":"남은 잔액","Hybrid address (62 characters)":"Hybrid 주소 (62자)","Scan recipient QR":"수신자 QR 스캔","Camera and images are decoded locally. Nothing is uploaded; scanning only fills the recipient.":"카메라와 이미지는 기기에서만 해석됩니다. 업로드하지 않으며 스캔은 수신 주소만 입력합니다.","Choose QR image (PNG/JPEG/WebP)":"QR 이미지 선택 (PNG/JPEG/WebP)","Try camera":"카메라 사용","Close scanner":"스캐너 닫기","Amount (IBN)":"금액 (IBN)","Waiting for verified network fee.":"확인된 네트워크 수수료를 기다리는 중입니다.","Review and send":"검토 후 보내기","Sent IBN history":"IBN 송신 내역","Wallet transaction history":"지갑 거래 내역","Load blockchain history":"블록체인 내역 불러오기","Confirmed rewards received":"확정 채굴 보상","Transactions & fees":"거래 및 수수료","Look up TX hash ›":"TX 해시 조회 ›","Not open":"미개방","ATN is on a different blockchain. Real exchange requires a verified bridge, liquidity and audits.":"ATN은 별도 블록체인에 있습니다. 실제 교환에는 검증된 브리지, 유동성 및 보안 감사가 필요합니다.","Swap unavailable":"교환 이용 불가","Mining Relay":"릴레이 채굴","Relay":"릴레이","Singapore witness (network)":"싱가포르 증인 (전체 네트워크)","Device light node":"기기 라이트 노드","My P2P contribution":"내 P2P 기여","Sent":"보낸 데이터","Received":"받은 데이터","Direct":"직접 연결","TURN":"TURN","Unknown route":"경로 미확인","Accepted signed receipts":"승인된 서명 영수증","This page and wallet only • API accepted • not rewards.":"현재 페이지·지갑 기준 • API 승인 • 보상 아님","ICE connection diagnostics":"ICE 연결 진단","Connection mode":"연결 모드","Local advertised candidates":"이 기기의 제공 후보","Peer advertised candidates":"상대 기기의 제공 후보","Unsupported local candidates removed":"제거된 미지원 로컬 후보","Selected local / peer type":"선택된 로컬/상대 유형","Result":"결과","Last direct attempt":"최근 직접 연결 시도","Local candidates":"이 기기의 후보","Peer candidates":"상대 기기의 후보","Connection details":"연결 상세","Network P2P totals":"전체 네트워크 P2P 통계","Registered relay sessions":"등록된 릴레이 세션","Signed light receipts":"서명된 라이트 노드 영수증","Gateway session • miner pairs • not rewards.":"게이트웨이 세션 • 채굴자 쌍 • 보상 아님","P2P connections only exchange verified blockchain data.":"P2P 연결은 검증된 블록체인 데이터만 교환합니다.","Mining may pause if the device sleeps.":"기기가 절전 모드에 들어가면 채굴이 중단될 수 있습니다.","Measure actual bandwidth":"실제 대역폭 측정","Contribution limit":"기여 한도","Measured proof goodput":"증명으로 측정한 실제 전송 속도","Active on-chain limit":"온체인 적용 한도","Credited bandwidth":"보상 산정 대역폭","After cap":"한도 적용 후","Verified round-trip bytes":"검증된 왕복 데이터","Accepted proofs":"승인된 증명","IBN received from mining":"채굴로 받은 IBN","Blocks won":"당첨 블록","Verified transfer time":"검증된 전송 시간","Latest confirmed chain block":"최신 확정 블록","Next eligible draw":"다음 참여 대상 블록","Proof target #":"증명 대상 #","Last confirmed net reward":"최근 확정 순보상","Mining performance":"채굴 성과","Average raw witness goodput":"증인 측정 평균 실제 전송 속도","Average proof speed after cap":"한도 적용 후 평균 증명 속도","Average credited bandwidth":"평균 보상 산정 대역폭","Committed acceptance rate (excluding duplicates)":"확정 블록 승인률 (중복 제외)","Win rate among finalized accepted draws":"확정된 승인 참여 중 당첨률","Mining clock details":"채굴 시간 상세","On-chain active time":"온체인 활성 시간","Start Mining":"채굴 시작","Pause Mining":"채굴 일시 중지","Live proof log":"실시간 증명 로그","Filter live shares":"실시간 증명 필터","All":"전체","Accepted":"승인","Duplicate":"중복","Rejected":"거부","Finalized draws":"확정된 보상 추첨","Newest":"최신","Previous":"이전","Older":"오래된 순","Waiting for verified mining fee policy.":"확인된 채굴 수수료 정책을 기다리는 중입니다.","Proof Relay Mining TEST":"TEST 증명 릴레이 채굴","Legacy mining is retired.":"기존 채굴은 종료되었습니다.","Checking on-chain proof":"온체인 증명 확인 중","Bandwidth contribution target":"대역폭 기여 목표","Low • 1 Mbps • max 4 MiB/24h":"낮음 • 1 Mbps • 하루 최대 4 MiB","Medium • 5 Mbps • max 16 MiB/24h":"보통 • 5 Mbps • 하루 최대 16 MiB","High • 10 Mbps • max 64 MiB/24h":"높음 • 10 Mbps • 하루 최대 64 MiB","Contribution target":"기여 목표","Verified / reserved bytes":"검증 및 예약 데이터","Received in this cycle":"이번 주기 수령량","Remaining legacy cycle":"기존 주기 남은 시간","Received • recent receipts":"수령량 • 최근 영수증","Latest confirmed block":"최신 확정 블록","Block time (VN)":"블록 생성 시간 (베트남)","Latest reward block":"최신 보상 블록","Latest received reward":"최근 받은 보상","Relay difficulty (points)":"릴레이 난이도 (점수)","On-chain reward reserve":"온체인 보상 준비금","Start 24-hour Mining":"24시간 채굴 시작","Pause":"일시 중지","Resume / change rate":"재개 / 속도 변경","On-chain fees: 0.02 IBN/transaction; first activation 0.04 IBN if provider registration is required. Fees are not mined rewards.":"온체인 수수료: 거래당 0.02 IBN. 제공자 등록이 필요한 경우 첫 활성화는 0.04 IBN입니다. 수수료는 채굴 보상이 아닙니다.","No verified demand, no reward. The 24h cycle persists; closing the app stops data transfer. TEST witnesses run on one PC.":"검증된 수요가 없으면 보상이 없습니다. 24시간 주기는 유지되며 앱을 닫으면 전송은 중단됩니다. TEST 증인은 동일 PC에서 실행됩니다.","Optional legacy Proof Relay test":"선택형 기존 증명 릴레이 테스트","A different online miner can relay data to you. The TEST sponsor pays, not your wallet.":"다른 온라인 채굴자가 데이터를 전달할 수 있습니다. 비용은 TEST 후원자가 부담하며 지갑에서 차감되지 않습니다.","Request data (TEST)":"데이터 요청 (TEST)","Proof history":"증명 내역","Mining proofs and outcomes":"채굴 증명 및 결과","Latest proofs":"최신 증명","Previous page":"이전 페이지","Older proofs":"이전 증명","Reward history":"보상 내역","Confirmed Auto-PoB rewards":"확정 Auto-PoB 보상","Latest rewards":"최신 보상","Older rewards":"이전 보상","Prior Relay receipts":"기존 릴레이 영수증","Shared TEST supply and reward reserve":"TEST 공유 공급량 및 보상 준비금","Waiting for blockchain state":"블록체인 상태를 기다리는 중","Legacy service difficulty":"기존 서비스 난이도","Total supply":"총 공급량","Reward reserve":"보상 준비금","Rewards distributed":"배포된 보상","Block reward ceiling":"블록 보상 상한","Halving era":"반감기 구간","Refresh on-chain policy":"온체인 정책 새로고침","Network & Explorer":"네트워크 및 탐색기","Live network status":"실시간 네트워크 상태","Network status":"네트워크 상태","Check node":"노드 확인","Network details":"네트워크 상세","Network difficulty (points)":"네트워크 난이도 (점수)","Next difficulty adjustment":"다음 난이도 조정","Wallets with accepted proof":"승인 증명이 있는 지갑","Recent accepted proof (24 blocks)":"최근 승인 증명 (24블록)","No recent proof":"최근 증명 없음","Primary direct peers":"주 노드의 직접 피어","Validator roster":"검증자 목록","Signed commit":"커밋 서명","Miner activity":"채굴자 활동","P2P peers":"P2P 피어","Sentry / Full Node":"Sentry / 풀 노드","Node ID":"노드 ID","Voting power":"투표 권한","Validators & commit":"검증자 및 커밋","Recently confirmed blocks":"최근 확정 블록","Waiting for confirmed blocks":"확정 블록을 기다리는 중","Latest verified block":"최신 검증 블록","Time since latest block":"최신 블록 경과 시간","Block":"블록","Created (VN)":"생성 시간 (베트남)","TX / age":"거래 수 / 경과 시간","Automatically refreshes about every 6 seconds in Network.":"네트워크 화면에서 약 6초마다 자동 갱신됩니다.","Refresh blocks now":"지금 블록 새로고침","Network statistics and proofs":"네트워크 통계 및 증명","Network Auto-PoB transparency":"네트워크 Auto-PoB 투명성 정보","Confirmed proofs":"확정 증명","Rewarded blocks":"보상 지급 블록","Net rewards distributed":"순보상 지급량","Fees retained in reserve":"준비금에 적립된 수수료","Current TEST supply and policy":"현재 TEST 공급량과 정책","Network Auto-PoB rewards":"네트워크 Auto-PoB 보상","Remaining TEST mining reserve":"남은 TEST 채굴 준비금","Actual native supply":"실제 네이티브 공급량","Supply cap":"공급 상한","Native IBN outside reserve (old TEST genesis and distribution)":"준비금 외 네이티브 IBN (기존 TEST 제네시스 및 배포량)","Latest finalized reward blocks":"최근 확정 보상 블록","Look up a block":"블록 조회","Block height":"블록 높이","Look up block":"블록 조회","Find wallet transfers":"지갑 송금 내역 검색","Public committed transactions only. No wallet login required.":"확정된 공개 거래만 표시합니다. 지갑 로그인이 필요하지 않습니다.","Wallet address":"지갑 주소","Counterparty (optional)":"상대 지갑 (선택)","Search transfers":"송금 검색","Find a transaction":"거래 찾기","TX hash (not block hash)":"TX 해시 (블록 해시 아님)","64 hex characters":"64자리 16진수","Look up transaction":"거래 조회","Unlock to manage your profile":"프로필을 관리하려면 잠금 해제하세요","Display name":"표시 이름","Email (optional)":"이메일 (선택)","Save local profile":"로컬 프로필 저장","Encrypted on this device only. Email is not sent or used for login. No KYC in this test.":"이 기기에서만 암호화됩니다. 이메일은 전송하거나 로그인에 사용하지 않으며 테스트에서는 KYC를 요구하지 않습니다.","Appearance & language":"화면 및 언어","Theme":"테마","System":"시스템 설정","Light":"밝게","Dark":"어둡게","Language":"언어","Security & recovery":"보안 및 복구","Manage 24 words and keys":"24개 복구 단어 및 키 관리","Lock wallet now":"지금 지갑 잠금","Wallet signatures: secp256k1 + ML-DSA-65. Native ML-DSA-65 activated on TESTNET at block 35399.":"지갑 서명: secp256k1 + ML-DSA-65. 네이티브 ML-DSA-65 합의는 TESTNET 블록 35399에서 활성화되었습니다.","Anti-replay and balance checks are enforced on-chain. Auto-PoB uses 3 of 4 local witness processes with miner authentication. Same PC; independent hosts and Mainnet audit remain pending.":"재전송 방지 및 잔액 검사는 온체인에서 수행됩니다. Auto-PoB는 채굴자 인증과 함께 로컬 증인 4개 중 3개를 사용합니다. 동일 PC에서 실행되며 독립 호스트와 Mainnet 감사는 아직 필요합니다.","About this test release":"이 테스트 버전 정보","IBN Hybrid v0.3.13 was deployed on TESTNET. Mining fees and rewards follow the verified on-chain policy.":"IBN Hybrid v0.3.13은 TESTNET에 배포되었습니다. 채굴 수수료와 보상은 확인된 온체인 정책을 따릅니다.","Refresh data":"데이터 새로고침","Reload app":"앱 다시 불러오기","Navigation":"탐색 메뉴","Home":"홈","Wallet":"지갑","Network":"네트워크","Hide QR code":"QR 코드 숨기기","Checking the 24 words on this device…":"이 기기에서 복구 단어 24개 확인 중…","Invalid 24 recovery words or checksum. Check spelling and order.":"복구 단어 24개 또는 체크섬이 올바르지 않습니다. 철자와 순서를 확인하세요.","Cannot check this wallet here. Open the official IBN HTTPS page and retry.":"여기에서는 지갑을 확인할 수 없습니다. 공식 IBN HTTPS 페이지에서 다시 시도하세요.","Address derived locally. Confirm it is your existing wallet.":"주소를 기기에서 생성했습니다. 기존 지갑 주소가 맞는지 확인하세요.","Address does not match the saved or entered address. Recovery is blocked.":"저장되거나 입력된 주소와 일치하지 않아 복구가 차단되었습니다.","Recovery words: ":"복구 단어: ","Use 12–200 characters.":"12–200자를 사용하세요.","Passwords do not match.":"비밀번호가 일치하지 않습니다.","Passwords match.":"비밀번호가 일치합니다.","Verify and confirm your wallet address first, then enter matching passwords.":"먼저 지갑 주소를 확인한 후 일치하는 비밀번호를 입력하세요.","Recovery words or wallet selection changed. Verify again.":"복구 단어 또는 지갑 선택이 변경되었습니다. 다시 확인하세요.","Saved wallet address mismatch. No overwrite.":"저장된 지갑 주소와 일치하지 않습니다. 덮어쓰지 않습니다.","Recovery address mismatch.":"복구된 주소가 일치하지 않습니다.","Saving your encrypted wallet…":"암호화된 지갑 저장 중…","Recovery changed before saving. Verify again.":"저장 전에 복구 정보가 변경되었습니다. 다시 확인하세요.","Recovery failed. No new wallet was created.":"복구에 실패했습니다. 새 지갑은 생성되지 않았습니다.","Choose a local password. This creates a new address, not your existing wallet.":"로컬 비밀번호를 설정하세요. 기존 주소가 아닌 새 주소가 생성됩니다.","This device has a saved encrypted Hybrid wallet.":"이 기기에 저장된 암호화 Hybrid 지갑이 있습니다.","Wallet ":"지갑 ","New wallet (not saved)":"새 지갑 (미저장)","This wallet is already saved. Select it above to unlock or restore it.":"이미 저장된 지갑입니다. 위 목록에서 선택하여 잠금 해제하거나 복구하세요.","Wallet unlocked locally. Network data unavailable: ":"기기에서 지갑을 열었습니다. 네트워크 데이터 이용 불가: ","Network fee policy not verified.":"네트워크 수수료 정책이 확인되지 않았습니다.","TX hash mismatch":"TX 해시 불일치","Enter a positive block height":"양수의 블록 높이를 입력하세요","Reading block #":"블록 읽는 중 #","Block response mismatch":"블록 응답 불일치","Confirmed block #":"확정 블록 #","Block hash (not a TX hash)":"블록 해시 (TX 해시 아님)","Transactions: ":"거래: ","No transactions in this block.":"이 블록에 거래가 없습니다.","TX hash list unavailable. Do not use the block hash to look up a transaction.":"TX 해시 목록을 이용할 수 없습니다. 블록 해시로 거래를 조회하지 마세요.","Could not read this block: ":"블록을 읽지 못했습니다: ","Wallet saved. Zero-balance mining registration is not active in this blockchain version yet.":"지갑을 저장했습니다. 이 블록체인 버전에는 잔액 없는 채굴 등록이 아직 활성화되지 않았습니다.","Mining cycle already exists":"이미 채굴 주기가 존재합니다","No active cycle":"활성 주기 없음","Already paused":"이미 일시 중지됨","Pause current Relay mining? Fee 0.02 IBN.":"현재 릴레이 채굴을 중지할까요? 수수료 0.02 IBN.","Already active":"이미 활성 상태","Resume or change rate? Fee 0.02 IBN.":"채굴을 재개하거나 속도를 변경할까요? 수수료 0.02 IBN.","Wallet session verified":"지갑 세션 확인됨","Connection interrupted — wallet remains open; signing/mining wait for session verification.":"연결 끊김 — 지갑은 열린 상태이며 서명/채굴은 세션 확인을 기다립니다.","Connection interrupted. Wallet session will be checked again.":"연결이 끊겼습니다. 지갑 세션을 다시 확인합니다.","This wallet is already open in another tab. Close or lock it first.":"다른 탭에서 이미 이 지갑을 열었습니다. 먼저 해당 탭을 닫거나 잠그세요.","Wallet logged in elsewhere; this session is locked.":"다른 곳에서 지갑에 로그인했습니다. 이 세션은 잠겼습니다.","Wallet session expired. Unlock again.":"지갑 세션이 만료되었습니다. 다시 잠금 해제하세요.","Secure wallet login requires browser tab locking.":"안전한 지갑 로그인에는 브라우저 탭 잠금이 필요합니다.","Online wallet login API upgrade required.":"온라인 지갑 로그인 API 업그레이드 필요","Mining requires a browser with secure tab locking. Wallet access remains available.":"채굴에는 안전한 탭 잠금을 지원하는 브라우저가 필요합니다. 지갑은 사용 가능합니다.","This browser profile already has a mining session in another tab.":"이 브라우저 프로필의 다른 탭에 이미 채굴 세션이 있습니다.","This browser already has a mining session.":"이 브라우저에 이미 채굴 세션이 있습니다.","Screen stays awake":"화면 켜짐 유지","Keep the display on during Mining":"채굴 중에는 화면을 켜 두세요","Keeping display awake…":"화면 켜짐 유지 중…","Device clock unavailable":"기기 시간 이용 불가","Device runtime, not a proof or reward.":"기기 실행 시간이며 증명 또는 보상이 아닙니다.","Waiting for fresh sample":"새 측정값 대기 중","Finalized draw #":"보상 확정 블록 #","No finalized proof":"확정 증명 없음","State #":"상태 #","Remaining ":"남은 블록: "," blocks":"개","On-chain":"온체인","Awaiting verified policy":"검증된 정책 대기 중","Awaiting live node":"실시간 노드 대기 중","Online":"온라인","Not ready":"준비 중","Unverified":"미확인","Native consensus: ML-DSA-65 • node-reported commit #":"네이티브 합의: ML-DSA-65 • 노드 보고 커밋 #","Native consensus: last live verification unavailable.":"네이티브 합의: 최신 실시간 확인 데이터 없음.","Auto-PoB online":"Auto-PoB 온라인","Network not verified":"네트워크 미확인","Check the connection to the Hybrid node.":"Hybrid 노드 연결을 확인하세요.","Mining not ready":"채굴 준비 안 됨","Auto-PoB is unavailable.":"Auto-PoB를 사용할 수 없습니다.","Witness verification is not ready.":"증인 검증이 준비되지 않았습니다.","Network fee policy is not verified.":"네트워크 수수료 정책이 검증되지 않았습니다.","Witness online: ":"온라인 증인: "," • Minimum signatures: ":" • 최소 서명: "," • Miner authenticated":" • 채굴자 인증됨","Witness verification unavailable":"증인 검증 이용 불가","Network fee: 0.0005 IBN. Both signatures are created on this device.":"네트워크 수수료: 0.0005 IBN. 두 서명 모두 이 기기에서 생성됩니다.","Mining: 0 IBN. Reward receipt fee: 0.0001 IBN, deducted from the reward.":"채굴: 0 IBN. 보상 영수증 수수료: 0.0001 IBN, 보상에서 차감됩니다.","Verified committed blocks #":"검증된 확정 블록 #","Index catching up; count unavailable":"인덱스 동기화 중; 수량 미확인","Waiting for 24 indexed blocks":"인덱싱된 24블록 대기 중","Verified count unavailable":"확인된 수량 이용 불가","Mining unavailable":"채굴 이용 불가","Continuous Auto-PoB":"연속 Auto-PoB","Current session samples: ":"현재 세션 측정값: ","Wallet locked":"지갑 잠김","Paused / stopped":"일시 중지 / 중단","No connection":"연결 없음","Session verification pending":"세션 확인 대기 중","Mobile app not visible":"모바일 앱이 표시되지 않음","Online • Mining":"온라인 • 채굴 중","Connecting / verifying":"연결 및 확인 중","Ready • start Mining":"준비 완료 • 채굴 시작","Finalized samples: ":"확정 측정값: ","Latest wallet proof page only • indexed through #":"최신 지갑 증명 페이지 • 인덱스 #"," • ":" • "," committed transactions":"건의 확정 거래","Waiting for this wallet's verified ledger":"이 지갑의 검증된 원장 대기 중","Accepted awaiting draw: ":"승인 후 보상 대기: "," • Committed duplicates: ":" • 확정 중복: "," • Other/unknown: ":" • 기타/미확인: "," • CheckTx/gateway records are not confirmed proofs.":" • CheckTx/게이트웨이 기록은 확정 증명이 아닙니다.","Finalized reward #":"확정 보상 #","Gross ":"총보상 ","Fee ":"수수료 ","Finalized draw ":"확정 보상 추첨 ","Net reward ":"순보상 ","Reserve fee ":"준비금 수수료 ","Latest proof targets block #":"최신 증명 대상 블록 #","Awaiting verified reward history":"확인된 보상 내역 대기 중","Start Mining to connect your wallet securely":"채굴을 시작하여 지갑을 안전하게 연결하세요","Checking mining fee policy":"채굴 수수료 정책 확인 중","Mining • searching for next eligible block":"채굴 중 • 다음 참여 블록 탐색","Paused":"일시 중지됨","Click Mining to start":"채굴을 눌러 시작하세요","Open a TEST wallet to view your own mining history.":"TEST 지갑을 열어 내 채굴 내역을 확인하세요.","Mining state temporarily unavailable: ":"채굴 상태 일시 이용 불가: ","Waiting for verified mining state.":"검증된 채굴 상태 대기 중입니다.","No registered mining session yet. Press Mining to begin.":"등록된 채굴 세션이 없습니다. 채굴을 눌러 시작하세요.","Verified mining state; fresh speed requires actual proof transfer.":"채굴 상태 확인됨; 새 속도는 실제 증명 전송이 필요합니다.","Older unresolved TX retained. Mining continues, but wallet transfers remain blocked until verified.":"미해결 이전 TX가 유지됩니다. 채굴은 계속되지만 지갑 송금은 확인 전까지 차단됩니다.","Confirmed mining rewards":"확정 채굴 보상","Mining Auto-PoB active":"Auto-PoB 채굴 활성","Invalid mining limit":"유효하지 않은 채굴 한도","Invalid on-chain rate":"유효하지 않은 온체인 속도","Current blockchain limit":"현재 블록체인 한도","Proposed limit (apply on Mining)":"예정 한도 (채굴에서 적용)","Last measurement: ":"최근 측정: ","Measure to choose MIN/MAX":"최소/최대를 선택하려면 측정하세요","Configuration not yet confirmed. Mining remains stopped; check again.":"설정이 아직 확정되지 않았습니다. 채굴은 정지 상태이며 다시 확인하세요."," verified blocks • ":"개 검증 블록 • "," jobs • ":"회 • ","Direct first":"직접 연결 우선","TURN fallback":"TURN 대체 연결","Automatic":"자동","Direct path selected":"직접 연결 경로 선택됨","TURN fallback selected after direct attempt":"직접 연결 시도 후 TURN 대체 경로 선택됨","TURN selected by ICE":"ICE에서 TURN 선택됨","Connection failed; no receipt counted":"연결 실패; 영수증 미집계","Switched to TURN":"TURN으로 전환","No confirmed direct transfer":"확정된 직접 전송 없음","Direct attempt":"직접 연결 시도","Not verified":"미검증","Verified #":"검증됨 #","Awaiting block":"블록 대기 중","ML-DSA-65 commit + TX hashes; fixed roster TEST. Local verification, not state execution.":"ML-DSA-65 커밋 + TX 해시; 고정된 TEST 검증자 목록. 로컬 검증이며 상태를 실행하지 않습니다.","sent":"송신","received":"수신","Direct P2P":"직접 P2P","Zero-balance registration is not active or node data is invalid.":"잔액 없는 등록이 활성화되지 않았거나 노드 데이터가 유효하지 않습니다.","One-time anti-spam registration":"1회 스팸 방지 등록","Registration interrupted or timed out; retry Mining.":"등록 중단 또는 시간 초과; 채굴을 다시 시도하세요.","Waiting for blockchain registration confirmation":"블록체인 등록 확정 대기 중","Checking mining transaction ":"채굴 거래 확인 중 ","Previous mining transaction rejected in block":"이전 채굴 거래가 블록에서 거부됨","Old proof expired; obtaining next block":"이전 증명 만료; 다음 블록 수신 중","Old registration expired; retry Mining":"이전 등록 만료; 채굴 재시도","Mining configuration verified on-chain":"채굴 설정 온체인 확인됨","Pending mining transaction retained; checking again. No duplicate submission.":"대기 중인 채굴 거래를 유지하여 다시 확인합니다. 중복 제출하지 않습니다.","Retrying mining automatically":"채굴 자동 재시도 중","Node/work request: ":"노드/작업 요청: ","Measuring actual bandwidth":"실제 대역폭 측정 중","Waiting for prior configuration":"이전 설정 확인 대기 중","Mining fee policy not ready":"채굴 수수료 정책 미준비","Apply TEST mining configuration?":"TEST 채굴 설정을 적용할까요?","Applying mining limit on blockchain":"블록체인에 채굴 한도 적용 중","Pause mining on-chain? Fee 0.02 IBN.":"온체인 채굴을 일시 중지할까요? 수수료 0.02 IBN.","Pausing mining":"채굴 일시 중지 중","Restored mining session":"채굴 세션 복원됨","Checking fee policy":"수수료 정책 확인 중","Previous proof accepted • awaiting next block":"이전 증명 승인 • 다음 블록 대기 중","Obtaining next block challenge":"다음 블록 챌린지 수신 중","Transferring real data for block #":"실제 데이터 전송 중, 블록 #","Submitting proof for block #":"증명 제출 중, 블록 #","Blockchain accepted proof • block #":"블록체인에서 증명 승인 • 블록 #","Not verified yet":"아직 검증되지 않음","No records in this observation":"이 관측에 기록이 없음","Last accepted block #":"최근 승인 블록 #","Connected":"연결됨","Voting power: ":"투표 권한: ","Latest/first 100 displayed":"최신/처음 100건 표시","No current verified peer observation.":"현재 검증된 피어 관측 없음.","Not observed on validator 2":"검증자 2에서 관측되지 않음","Observed block #":"관측된 블록 #","Node observation • block #":"노드 관측 • 블록 #","Reading node…":"노드 읽는 중…","Latest observation unavailable":"최신 관측 이용 불가","Last 24 blocks: #":"최근 24블록: #","Proof index catching up; counts unknown":"증명 인덱스 동기화 중; 수량 미확인","Proof history not verified":"증명 내역 미검증","Signed voting power ":"서명된 투표 권한 ","Commit not verified":"커밋 미검증","Open transaction details":"거래 상세 열기","Copy address":"주소 복사","Copied":"복사됨","Copy unavailable":"복사 불가","Time unavailable":"시간 미확인","SELF TRANSFER":"자기 지갑 간 이체","SEND":"송신","RECEIVE":"수신","TRANSFER":"송금","Sender":"송신자","Recipient":"수신자","TX fee: ":"TX 수수료: ","Fee payer: ":"수수료 납부자: ","Block hash":"블록 해시","Reading committed wallet transfers…":"확정 지갑 송금 읽는 중…","Open or refresh to read confirmed transfers.":"확정 송금을 보려면 열거나 새로고침하세요.","No matching transfers found. Search older records by TX hash.":"일치하는 송금이 없습니다. 이전 기록은 TX 해시로 조회하세요.","History updated through block #":"내역 갱신 블록 #","Older records: search TX hash.":"이전 기록: TX 해시로 검색하세요.","Enter a valid IBN wallet address.":"유효한 IBN 지갑 주소를 입력하세요.","Transfer history unavailable; check PC API and try again.":"송금 내역을 읽을 수 없습니다. PC API를 확인하고 다시 시도하세요.","View block #":"블록 보기 #","Details":"상세","ACCEPTED • awaiting reward draw":"승인 • 보상 확정 대기 중","ACCEPTED • no reward in this draw":"승인 • 이번 추첨 보상 없음","ACCEPTED • WON":"승인 • 당첨","DUPLICATE • committed failure":"중복 • 확정 실패","REJECTED • committed failure":"거부 • 확정 실패","NODE ACCEPTED TX • awaiting block confirmation":"노드 TX 승인 • 블록 확정 대기 중","REJECTED • CheckTx, not on-chain":"거부 • CheckTx, 온체인 아님","DUPLICATE • CheckTx, not on-chain":"중복 • CheckTx, 온체인 아님","REJECTED • gateway before submission":"거부 • 제출 전 게이트웨이","DUPLICATE • gateway before submission":"중복 • 제출 전 게이트웨이","EXPIRED • target passed without inclusion":"만료 • 대상 블록에 포함되지 않음","FINALIZED BLOCK • reward":"확정 블록 • 보상 지급","FINALIZED BLOCK • no reward":"확정 블록 • 보상 없음","Chain indexed to #":"체인 인덱스 #"," • live, latest confirmed records":" • 실시간, 최신 확정 기록"," • index catching up":" • 인덱스 동기화 중","Waiting for ledger API; no invented shares":"원장 API 대기 중; 증명 데이터를 임의 생성하지 않음","Page ":"페이지 "," recorded attempts":"건의 기록된 시도"," • historical view":" • 과거 기록","Waiting for rejection archive":"거부 내역 아카이브 대기 중","No recorded attempts in this category on this page.":"이 페이지의 해당 분류에 기록된 시도가 없습니다.","No matching records in latest feed.":"최신 목록에 일치하는 기록이 없습니다.","Waiting for confirmed data":"확정 데이터 대기 중"," eligible proofs":"개의 유효 증명","Winner: ":"당첨자: ","Reward: 0.000000 IBN":"보상: 0.000000 IBN","Gateway response time (not submitted): ":"게이트웨이 응답 시간 (미제출): ","Node response time (not a block): ":"노드 응답 시간 (블록 아님): ","Target #":"대상 #","Miner: ":"채굴자: ","Reward for this attempt: 0.000000 IBN":"이번 시도 보상: 0.000000 IBN","This duplicate receives no reward; any earlier valid reward is unchanged.":"이번 중복에는 보상이 없으며 이전 유효 보상은 변경되지 않습니다.","Target passed; proof not found in the confirmed ledger.":"대상 블록이 지나갔으며 확정 원장에서 증명을 찾을 수 없습니다.","Reason: ":"이유: ","Confirmed ledger #":"확정 원장 #"," • index lag ":" • 인덱스 지연 "," • last snapshot":" • 최근 스냅샷","Awaiting confirmed ledger":"확정 원장 대기 중","Blockchain indexed through block ":"블록체인 인덱스 완료 블록 "," • current":" • 최신 상태"," • syncing, totals below are partial":" • 동기화 중, 아래 합계는 일부 집계","Waiting for confirmed ledger":"확정 원장 대기 중","Committed failures: ":"확정 실패: "," • duplicate: ":" • 중복: "," | CheckTx rejects: ":" | CheckTx 거부: "," | Gateway rejects: ":" | 게이트웨이 거부: "," | Expired: ":" | 만료: ","Committed rejected proofs: ":"확정 거부 증명: ","Proof page ":"증명 페이지 "," • snapshot through #":" • 스냅샷 블록 #"," • archived view, live counters above":" • 과거 기록, 실시간 통계는 위에 표시","ACCEPTED • awaiting draw":"승인 • 추첨 대기 중","ACCEPTED • no reward for this draw":"승인 • 이번 추첨 보상 없음","FAILED in committed block":"확정 블록에서 실패","DUPLICATE in committed block":"확정 블록에서 중복","Proof inclusion #":"증명 포함 블록 #","Witness round-trip ":"증인 왕복 데이터 ","Proof speed after cap ":"한도 적용 후 증명 속도 ","Credited ":"보상 산정 ","Chain error: ":"체인 오류: ","Loading proof history":"증명 내역 불러오는 중","No indexed proof on this page yet.":"이 페이지에 인덱싱된 증명이 없습니다.","Loading reward history":"보상 내역 불러오는 중","No indexed Auto-PoB reward on this page.":"이 페이지에 인덱싱된 Auto-PoB 보상이 없습니다.","Finalized block #":"확정 블록 #"," • no reward":" • 보상 없음","Ledger unavailable, keep last confirmed values":"원장을 읽을 수 없어 최근 확정값 유지","Archive unavailable":"아카이브 이용 불가","No confirmed Relay reward receipts loaded.":"불러온 확정 릴레이 보상 영수증이 없습니다.","REWARD RECEIVED":"보상 수령","Confirmed • Block ":"확정 • 블록 ","Bonus ":"추가 보상 ","View confirmed block":"확정 블록 보기","FAILED":"실패","CONFIRMED":"확정됨","Mining proof fee: 0 IBN":"채굴 증명 수수료: 0 IBN","Fee: ":"수수료: "," • paid by this wallet":" • 이 지갑에서 납부"," • paid by another account":" • 다른 계정에서 납부","Out ":"출금 ","In ":"입금 ","History unavailable; try again.":"내역 이용 불가; 다시 시도하세요.","Reload the app? You may need to unlock your wallet again.":"앱을 다시 불러올까요? 지갑 잠금 해제가 다시 필요할 수 있습니다.","Transaction not found. A block hash is not a TX hash. Use a block height to list its TXs; do not resend automatically.":"거래를 찾을 수 없습니다. 블록 해시는 TX 해시가 아닙니다. 블록 높이로 TX 목록을 확인하세요. 자동 재전송하지 마세요.","Failed TX — no completed transfer credited.":"TX 실패 — 확정 송금이 반영되지 않았습니다.","No native wallet-to-wallet IBN transfer in this TX.":"이 TX에는 네이티브 IBN 지갑 간 송금이 없습니다.","Trusted tab session restored. Lock wallet when finished.":"신뢰된 탭 세션 복원됨. 사용 후 지갑을 잠그세요.","en-GB":"ko-KR","Wallet or chain not ready.":"지갑 또는 체인이 준비되지 않았습니다.","Insufficient IBN TEST for mining transaction fees.":"채굴 거래 수수료를 위한 IBN TEST가 부족합니다.","en-US":"ko-KR",",":",","m":"분","No confirmed transactions yet.":"아직 확정된 거래가 없습니다.","Idle":"대기","Waiting for peer":"상대 연결 대기","Connecting":"연결 중","Transferring":"전송 중","Awaiting confirmation":"확인 대기 중","Completed":"완료","Next relay pending":"다음 릴레이 대기","Retrying":"재시도 중","Pilot full":"테스트 용량 초과","Unavailable":"이용 불가","Send / receive":"송신 / 수신","Register provider":"제공자 등록","Open legacy mining cycle":"기존 채굴 주기 열기","Change legacy mining state":"기존 채굴 상태 변경","Start continuous mining":"연속 채굴 시작","Pause / resume mining":"채굴 중지 / 재개","Verified mining proof":"검증된 채굴 증명","Proof service settlement":"증명 서비스 정산","Open proof escrow":"증명 에스크로 열기","Refund proof escrow":"증명 에스크로 환불","No Internet connection.":"인터넷 연결이 없습니다.","The API did not respond in time. Try again.":"API 응답 시간이 초과되었습니다. 다시 시도하세요.","No current verified block. Try again.":"현재 검증된 블록이 없습니다. 다시 시도하세요.","Unable to refresh verified data. Check connection and retry.":"검증된 데이터를 갱신할 수 없습니다. 연결을 확인하고 다시 시도하세요.","TEST ready.":"TEST 준비 완료.","New wallet has no TEST IBN yet. Copy the receiving address.":"새 지갑에는 TEST IBN이 없습니다. 입금 주소를 복사하세요.","Hybrid wallet unlocked. All keys stay on this device.":"Hybrid 지갑 잠금 해제됨. 모든 키는 이 기기에만 보관됩니다.","Existing Hybrid TEST wallet found. Enter your password.":"기존 Hybrid TEST 지갑을 찾았습니다. 비밀번호를 입력하세요.","Create a new Hybrid TEST wallet or restore 24 words.":"새 Hybrid TEST 지갑을 만들거나 복구 단어 24개를 입력하세요.","Create a new 24-word wallet or restore a Hybrid wallet.":"새 24단어 지갑을 만들거나 Hybrid 지갑을 복구하세요.","Unlock the wallet first.":"먼저 지갑을 잠금 해제하세요.","Unlock first.":"먼저 잠금을 해제하세요.","Unlock to request data.":"데이터 요청을 하려면 잠금 해제하세요.","Open the official IBN domain or TEST localhost.":"공식 IBN 도메인 또는 TEST localhost에서 열어 주세요.","Node not responding.":"노드가 응답하지 않습니다.","Wrong blockchain! Transactions locked.":"잘못된 블록체인입니다! 거래를 잠갔습니다.","Hybrid node is out of sync or block is stale.":"Hybrid 노드가 동기화되지 않았거나 블록이 오래되었습니다.","Node address mismatch.":"노드 주소가 일치하지 않습니다.","Unknown transaction status. Look it up before retrying: ":"거래 상태 미확인. 재시도 전에 조회하세요: ","Previous request in progress. Please wait.":"이전 요청 처리 중입니다. 기다려 주세요.","An existing wallet is saved. Not overwriting.":"기존 지갑이 저장되어 있습니다. 덮어쓰지 않습니다.","New passwords do not match.":"새 비밀번호가 일치하지 않습니다.","Recovered address mismatch.":"복구된 주소가 일치하지 않습니다.","Recovery words do not match the saved Hybrid address. Not overwriting.":"복구 단어가 저장된 Hybrid 주소와 일치하지 않습니다. 덮어쓰지 않습니다.","Incorrect recovery address.":"잘못된 복구 주소입니다.","Wallet is locked.":"지갑이 잠겼습니다.","Hybrid TEST receiving address copied.":"Hybrid TEST 입금 주소를 복사했습니다.","Wallet locked or transaction status unknown.":"지갑이 잠겼거나 거래 상태가 미확인입니다.","Invalid receiving address.":"유효하지 않은 입금 주소입니다.","Submitting TX ":"TX 제출 중 ","Response transaction hash mismatch.":"응답의 거래 해시가 일치하지 않습니다.","CheckTx rejected: ":"CheckTx 거부: ","Unknown transaction status.":"거래 상태 미확인.","Submitted to mempool, not yet confirmed. Look up TX hash: ":"메모리풀에 제출했으며 아직 확정되지 않았습니다. TX 해시 조회: ","Result unknown. Do not retry automatically. Look up TX hash: ":"결과 미확인. 자동으로 재시도하지 마세요. TX 해시 조회: ","Enter a 64-character TX hash.":"64자리 TX 해시를 입력하세요.","TX not found; do not retry automatically.":"TX를 찾을 수 없습니다. 자동으로 재시도하지 마세요.","History address mismatch.":"내역의 주소가 일치하지 않습니다.","No transactions yet.":"아직 거래가 없습니다.","Enter block height.":"블록 높이를 입력하세요.","Network disconnected":"네트워크 연결 끊김","Checking on-chain proof. Only verified work earns rewards, not time.":"온체인 증명을 확인합니다. 보상은 검증된 작업에만 지급되며 시간에는 지급되지 않습니다.","Proof TEST ready. Rewards only for on-chain confirmed work.":"TEST 증명 준비 완료. 온체인 확정 작업만 보상합니다.","Proof chain upgraded. TEST relay not enabled on PC.":"증명 체인 업그레이드됨. PC에서 TEST 릴레이가 활성화되지 않았습니다.","Proof upgrade pending; v0.3.1 TEST remains active.":"증명 업그레이드 대기 중; v0.3.1 TEST가 계속 활성화되어 있습니다.","TX rejected in block":"블록에서 TX가 거부됨","TX status unknown. Look up the hash before another attempt.":"TX 상태를 알 수 없습니다. 다른 시도 전에 해시를 조회하세요.","Wallet not ready or previous TX status unknown.":"지갑이 준비되지 않았거나 이전 TX 상태가 미확인입니다.","Waiting for block: ":"블록 대기 중: ","Relay not ready.":"릴레이 준비 안 됨.","Start a 24-hour TEST mining cycle? Provider registration may require an additional TEST transaction fee.":"24시간 TEST 채굴 주기를 시작할까요? 제공자 등록에 추가 TEST 수수료가 필요할 수 있습니다.","24-hour cycle confirmed. Looking for real work.":"24시간 주기 확정. 실제 작업 탐색 중입니다.","Paused; cycle was not reset.":"일시 중지됨; 주기는 초기화되지 않았습니다.","Resumed; remaining time preserved.":"재개됨; 남은 시간이 유지됩니다.","TEST funds not yet available.":"아직 TEST 자금을 사용할 수 없습니다.","Requested 0.2 IBN TEST. Wait for block confirmation before refreshing; do not retry.":"0.2 IBN TEST를 요청했습니다. 블록 확정 후 갱신하세요. 재시도하지 마세요.","Data requested • ":"데이터 요청함 • ","Data verified and paid on-chain. Block ":"데이터 검증 및 온체인 지급됨. 블록 ","Data hash mismatch.":"데이터 해시가 일치하지 않습니다.","Relayed ":"릴레이 완료 "," bytes; waiting for receiver confirmation.":"바이트; 수신자 확인 대기 중입니다.","Received data hash mismatch.":"수신 데이터 해시가 일치하지 않습니다.","Received ":"수신 완료 "," bytes verified by SHA256; awaiting blockchain.":"바이트 SHA256 확인됨; 블록체인 확정 대기 중입니다.","No confirmed receipts.":"확정 영수증이 없습니다.","Password must be 12–200 characters.":"비밀번호는 12–200자여야 합니다.","Invalid wallet backup.":"유효하지 않은 지갑 백업입니다.","Invalid wallet backup format.":"유효하지 않은 지갑 백업 형식입니다.","Incorrect password or modified wallet backup.":"비밀번호가 틀렸거나 지갑 백업이 변경되었습니다.","Exactly 24 BIP39 words required.":"BIP39 단어 정확히 24개가 필요합니다.","Enter IBN with at most 6 decimal places.":"IBN 금액은 최대 소수점 6자리까지 입력하세요.","Invalid IBN amount.":"유효하지 않은 IBN 금액입니다.","Check balance, fee and network.":"잔액, 수수료 및 네트워크를 확인하세요.","Invalid node account.":"유효하지 않은 노드 계정입니다.","Send ":"보내기 "," to ":" → ","• Received ":"• 수신 ","Not enabled":"비활성화","Enabled":"활성화","Request data when Proof Relay is ready.":"증명 릴레이가 준비되면 데이터를 요청하세요.","Wallet connected. Balance updated.":"지갑 연결됨. 잔액을 갱신했습니다.","Reward confirmed on-chain • Block ":"온체인 보상 확정 • 블록 ","Reading blocks…":"블록 읽는 중…","Some blocks could not be read. Try again.":"일부 블록을 읽지 못했습니다. 다시 시도하세요.","Could not read saved profile.":"저장된 프로필을 읽지 못했습니다.","Profile saved locally on this device.":"이 기기에 프로필이 저장되었습니다.","Display name maximum 40 characters.":"표시 이름은 최대 40자입니다.","Invalid email.":"유효하지 않은 이메일입니다.","Could not confirm saved profile.":"저장된 프로필을 확인하지 못했습니다.","Wallet changed in another tab. Not overwriting.":"다른 탭에서 지갑이 변경되었습니다. 덮어쓰지 않습니다.","Could not preserve the old encrypted backup.":"이전 암호화 백업을 보존하지 못했습니다.","Could not confirm saved wallet.":"저장된 지갑을 확인하지 못했습니다.","Proof Relay TEST enabled":"TEST 증명 릴레이 활성화","Proof Relay not enabled":"증명 릴레이 비활성화","Connection not verified":"연결 미확인","Data refreshed; wallet remains unlocked.":"데이터 새로고침 완료; 지갑은 잠금 해제 상태입니다.","Insufficient IBN TEST for amount and fee.":"금액 및 수수료를 위한 IBN TEST가 부족합니다.","Manual data requests disabled.":"수동 데이터 요청이 비활성화되었습니다.","Create a wallet with 24 words or restore a Hybrid wallet.":"24개 단어로 새 지갑을 만들거나 Hybrid 지갑을 복구하세요.","Checking on-chain proof. Only confirmed work earns rewards.":"온체인 증명 확인 중. 확정 작업만 보상합니다.","Requested 0.2 IBN TEST. Wait for confirmation, then refresh balance; do not resend.":"0.2 IBN TEST를 요청했습니다. 확정 후 잔액을 갱신하세요. 재전송하지 마세요.","Wallet or blockchain is not ready.":"지갑 또는 블록체인이 준비되지 않았습니다.","Insufficient IBN TEST to pay mining transaction fees.":"채굴 거래 수수료를 지불할 IBN TEST가 부족합니다.","Legacy 24-hour cycle confirmed.":"기존 24시간 주기 확정됨.","Paused; cycle unchanged.":"일시 중지됨; 주기는 변경되지 않았습니다.","Auto-PoB not activated":"Auto-PoB 미활성화","Legacy cycle remaining":"기존 주기 남은 시간","Wallet connected. Balance verified on-chain.":"지갑 연결됨. 블록체인에서 잔액을 확인했습니다.","New wallet: press Start Mining to register from zero IBN. No funding required.":"새 지갑: 채굴을 눌러 0 IBN부터 등록하세요. 입금할 필요가 없습니다.","QR is not a valid Hybrid IBN address. Paste the address manually.":"유효한 Hybrid IBN 주소 QR이 아닙니다. 주소를 직접 붙여넣으세요.","Address scanned. Review recipient and amount before sending.":"주소를 스캔했습니다. 전송 전에 수신자와 금액을 확인하세요.","Camera unavailable. Choose a QR image or paste address.":"카메라를 사용할 수 없습니다. QR 이미지를 선택하거나 주소를 붙여넣으세요.","Allow camera access to scan the recipient QR.":"수신자 QR을 스캔하려면 카메라 접근을 허용하세요.","Point the camera at an IBN Hybrid address QR.":"IBN Hybrid 주소 QR에 카메라를 비추세요.","Camera denied or unavailable. Choose a QR image or paste address.":"카메라 접근이 거부되었거나 이용할 수 없습니다. QR 이미지 또는 주소를 사용하세요.","Choose a PNG/JPEG/WebP image up to 8 MB.":"8MB 이하 PNG/JPEG/WebP 이미지를 선택하세요.","No valid Hybrid address QR in image. Paste manually.":"이미지에 유효한 Hybrid 주소 QR이 없습니다. 직접 붙여넣으세요.","Cannot read image. Paste address manually.":"이미지를 읽을 수 없습니다. 주소를 직접 붙여넣으세요.","Wallet is busy. Try again shortly.":"지갑이 작업 중입니다. 잠시 후 다시 시도하세요.","Reading live blockchain…":"실시간 블록체인 읽는 중…","Updated • Block #":"갱신 완료 • 블록 #","Pause Mining and wait for pending transactions before reloading.":"다시 불러오기 전에 채굴을 중지하고 대기 중인 거래를 확인하세요.","Loading application…":"앱 불러오는 중…","Accepted • target #":"승인 • 대상 #","Pending • target #":"대기 • 대상 #","confirmed":"확정됨","CONFIRMED at block ":"확정 블록 ","FAILED at block ":"실패 블록 ","Recent accepted proof":"최근 승인 증명","No vote recorded":"투표 기록 없음","CONFIRMED TRANSFER":"확정 송금","FAILED TRANSACTION":"실패 거래","API request failed (HTTP ":"API 요청 실패 (HTTP ",").":").","Mining Auto-PoB":"Auto-PoB 채굴","Mining":"채굴","Hybrid private key (hex, 64 byte)":"Hybrid 개인 키 (16진수, 64바이트)","Hybrid public key (hex)":"Hybrid 공개 키 (16진수)","24 BIP39":"BIP39 단어 24개","Swap IBN ↔ ATN":"IBN ↔ ATN 교환","PROOF OF BANDWIDTH • TEST":"대역폭 증명 • TEST","ON-CHAIN":"온체인","IBN BLOCKCHAIN":"IBN 블록체인","IBN WALLET":"IBN 지갑","Waiting for node-reported native commit.":"노드가 보고하는 네이티브 커밋을 기다리는 중입니다.","No connect":"연결 없음","Block #":"블록 #","Block hash: ":"블록 해시: ","Wallet changed":"지갑이 변경되었습니다","Unverified live state":"실시간 상태가 확인되지 않았습니다","Invalid encrypted profile":"유효하지 않은 암호화 프로필","Invalid profile version":"유효하지 않은 프로필 버전","Invalid profile":"유효하지 않은 프로필","Invalid wallet slot":"유효하지 않은 지갑 슬롯","TX chưa rõ. Tra cứu hash trước khi thao tác lại.":"거래 상태가 불분명합니다. 재시도 전에 해시를 조회하세요.","Không xác nhận được TX chờ.":"대기 중인 거래를 확인할 수 없습니다.","WALLET_SESSION_PENDING":"지갑 세션 확인 대기 중 (WALLET_SESSION_PENDING)","WALLET_LOGIN_REVOKED":"지갑 로그인 취소됨 (WALLET_LOGIN_REVOKED)","WALLET_LOGIN_EXPIRED":"지갑 로그인 만료됨 (WALLET_LOGIN_EXPIRED)","PROFILE_TAB_ACTIVE":"다른 탭에서 이 프로필을 사용 중입니다 (PROFILE_TAB_ACTIVE)","Mining paused or unavailable":"채굴이 일시 중지되었거나 이용할 수 없습니다","Hybrid node not synchronized":"Hybrid 노드가 동기화되지 않았습니다","Ví đã khóa hoặc còn TX chᬊ rõ.":"지갑이 잠겼거나 거래 상태가 미확인입니다.","Mining paused":"채굴이 중지되었습니다","Unable to save mining transaction metadata":"채굴 거래 정보를 저장하지 못했습니다","Mining paused before submission":"제출 전에 채굴이 중지되었습니다","Sai TX hash":"TX 해시 불일치","Wallet or chain not ready":"지갑 또는 체인이 준비되지 않았습니다","Pending transaction in this queue":"대기 중인 거래가 있습니다","Wrong mining mode":"잘못된 채굴 모드","Login storage unavailable":"로그인 저장소 이용 불가","Invalid login challenge":"유효하지 않은 로그인 챌린지","Invalid login response":"유효하지 않은 로그인 응답","Mining profile storage unavailable":"채굴 프로필 저장소 이용 불가","Mining lease rejected":"채굴 세션 승인 거부","Mining clock storage blocked":"채굴 시간 저장 차단","Mining clock storage unavailable":"채굴 시간 저장소 이용 불가","stale health":"오래된 노드 상태","trusted checkpoint expired":"신뢰된 체크포인트 만료","pilot no longer active":"릴레이 테스트가 비활성 상태입니다","pilot HTTP ":"릴레이 HTTP ","pilot session changed":"릴레이 세션 변경","ICE gathering timed out":"ICE 후보 수집 시간 초과","Invalid rate":"유효하지 않은 속도","Invalid enrollment anchor":"유효하지 않은 등록 기준 블록","Enrollment proof not found, retry":"등록 증명을 찾지 못했습니다. 다시 시도하세요.","Wallet locked or inactive":"지갑이 잠겼거나 비활성 상태입니다","Invalid proof encoding":"유효하지 않은 증명 인코딩","Invalid proof length":"유효하지 않은 증명 길이","Invalid sponsored proof":"유효하지 않은 후원 증명","Invalid bandwidth sample":"유효하지 않은 대역폭 샘플","Unlock Hybrid wallet":"Hybrid 지갑 잠금 해제","Invalid selected bandwidth":"유효하지 않은 선택 대역폭","Configuration changed during pause":"일시 중지 중 설정이 변경되었습니다","Invalid account and cycle state":"유효하지 않은 계정 및 주기 상태","Node unavailable":"노드 이용 불가","Mining fee policy changed":"채굴 수수료 정책 변경","Witness authentication required":"증인 인증 필요","Witness core mismatch":"증인 증명 핵심 데이터 불일치","Wallet session changed":"지갑 세션 변경","Invalid fee sponsorship":"유효하지 않은 수수료 후원","Proof interrupted":"증명 중단","Invalid monitor response":"유효하지 않은 모니터 응답","Transfer response mismatch; update PC API":"송금 응답 불일치; PC API 업데이트 필요","Offline":"오프라인","Session store unavailable":"세션 저장소 이용 불가","Session store aborted":"세션 저장 중단","Wallet missing":"지갑 없음","Session expired":"세션 만료","wrong or stale node":"잘못되었거나 오래된 노드 상태","block height decreased":"블록 높이 감소","wrong block":"블록 불일치","rate limit":"요청 속도 제한","query cancelled":"조회 취소됨","Start TEST mining for 24 hours? Register provider + open cycle: 0.04 IBN total fees.":"TEST 채굴을 24시간 시작할까요? 제공자 등록 및 주기 시작: 총 수수료 0.04 IBN.","Start TEST mining for 24 hours? Open cycle: 0.02 IBN fee.":"TEST 채굴을 24시간 시작할까요? 주기 시작 수수료 0.02 IBN.","Ví chưa mở khóa":"지갑 잠금 해제 필요","Chưa có thời gian xác nhận":"확정 시간 없음","IBN Wallet":"IBN 지갑","TEST only":"테스트 전용","TX hash":"TX 해시","P2P":"P2P"," • Block ":" • 블록 ","Block ":"블록 "," in ":" 에서 ","Failed":"실패","Confirmed":"확정됨","IBN Network":"IBN 네트워크","IBN Hybrid TEST":"IBN Hybrid TEST","TX hash: ":"TX 해시: ","TX ":"TX "}, IBN_LANG_PAIRS=[["Change theme","Đổi giao diện","테마 변경"],["Settings","Cài đặt","설정"],["Checking network","Đang kiểm tra mạng","네트워크 확인 중"],["Waiting for the live Hybrid node to respond.","Đang chờ node Hybrid phản hồi.","실행 중인 Hybrid 노드의 응답을 기다리는 중입니다."],["Hybrid not connected","Chưa kết nối Hybrid","Hybrid 연결 안 됨"],["Welcome to IBN Hybrid.","Chào mừng đến IBN Hybrid.","IBN Hybrid에 오신 것을 환영합니다."],["YOUR NETWORK","MẠNG CỦA BẠN","내 네트워크"],["Hello","Xin chào","안녕하세요"],["Hybrid wallet balance","Số dư ví Hybrid","Hybrid 지갑 잔액"],["Open your TEST wallet","Mở ví TEST của bạn","TEST 지갑을 열어 주세요"],["Send","Gửi","보내기"],["Receive","Nhận","받기"],["History","Lịch sử","내역"],["Refresh","Cập nhật","새로고침"],["Open or create TEST wallet","Mở hoặc tạo ví TEST","TEST 지갑 열기 또는 생성"],["Auto-PoB","Auto-PoB","Auto-PoB"],["Explorer","Explorer","탐색기"],["Live blocks","Block trực tiếp","실시간 블록"],["Not available","Chưa mở","이용 불가"],["Security","Bảo mật","보안"],["Recovery & settings","Khôi phục & cài đặt","복구 및 설정"],["Mining dashboard","Tổng quan Mining","채굴 대시보드"],["Details ›","Chi tiết ›","상세 보기 ›"],["Mining status","Trạng thái Mining","채굴 상태"],["Device mining time","Tổng thời gian đào (thiết bị)","기기 채굴 시간"],["Confirmed IBN","IBN đã xác nhận","확정 IBN"],["Confirmed jobs","Việc xác nhận","확정된 작업"],["Latest block","Block mới nhất","최신 블록"],["Active miners (last 24 blocks)","Miner hoạt động toàn mạng (24 block gần nhất)","활성 채굴자 (최근 24블록)"],["Manage Mining","Quản lý Mining","채굴 관리"],["TEST only. Do not use a real wallet seed.","Chỉ TEST. Không nhập seed ví thật.","테스트 전용입니다. 실제 지갑의 복구 문구를 사용하지 마세요."],["SELF-CUSTODY","TỰ QUẢN LÝ TÀI SẢN","자기 수탁"],["Wallet & transfers","Ví & giao dịch","지갑 및 송금"],["Open your Hybrid wallet","Mở ví Hybrid","Hybrid 지갑 열기"],["Choose how to open your wallet.","Chọn cách mở ví của bạn.","지갑을 열 방법을 선택하세요."],["This browser tab can retain an encrypted unlock session across reloads. On a shared device, press Lock Wallet when finished.","Tab này giữ phiên mở khóa đã mã hóa khi tải lại. Trên thiết bị dùng chung, hãy bấm Khóa ví khi dùng xong.","이 브라우저 탭은 새로고침 후에도 암호화된 잠금 해제 세션을 유지할 수 있습니다. 공용 기기에서는 사용 후 지갑 잠금을 누르세요."],["Saved wallets on this device","Ví đã lưu trên thiết bị","이 기기에 저장된 지갑"],["Saved wallets","Ví đã lưu","저장된 지갑"],["I already have a wallet","Tôi đã có ví","이미 지갑이 있습니다"],["Use the 24 recovery words to open your existing wallet on this phone.","Dùng 24 từ phục hồi để mở ví cũ trên điện thoại này.","기존 지갑의 복구 단어 24개로 이 기기에서 지갑을 열 수 있습니다."],["Create new wallet","Tạo ví mới","새 지갑 만들기"],["Create a new address and new 24 recovery words.","Tạo địa chỉ ví mới và 24 từ phục hồi mới.","새 주소와 새 복구 단어 24개를 생성합니다."],["Unlock saved wallet","Mở khóa ví đã lưu","저장된 지갑 잠금 해제"],["Your password unlocks the encrypted wallet on this device only.","Mật khẩu chỉ mở ví đã mã hóa lưu trên thiết bị này.","비밀번호는 이 기기에 암호화된 지갑을 여는 데만 사용됩니다."],["Wallet password (12–200 characters)","Mật khẩu ví (12–200 ký tự)","지갑 비밀번호 (12–200자)"],["Repeat password","Nhập lại mật khẩu","비밀번호 재입력"],["Create new Hybrid wallet","Tạo ví Hybrid mới","새 Hybrid 지갑 만들기"],["Unlock wallet","Mở khóa","지갑 잠금 해제"],["Forgot password? Restore with 24 words","Quên mật khẩu? Khôi phục bằng 24 từ","비밀번호를 잊으셨나요? 24개 단어로 복구"],["Restore existing Hybrid wallet","Khôi phục ví Hybrid đã có","기존 Hybrid 지갑 복구"],["Enter the original 24 words, confirm the derived address, then choose a new password.","Nhập 24 từ gốc, xác nhận địa chỉ ví, sau đó đặt mật khẩu mới.","기존 복구 단어 24개를 입력하고 생성된 주소를 확인한 후 새 비밀번호를 설정하세요."],["Your recovery words and private key stay on your device. Never share or send them. A successful login on another device locks the previous session.","24 từ phục hồi và khóa riêng chỉ nằm trên thiết bị. Không chia sẻ hoặc gửi cho ai. Đăng nhập thành công trên thiết bị khác sẽ khóa phiên cũ.","복구 단어와 개인 키는 기기 내부에만 저장됩니다. 공유하거나 전송하지 마세요. 다른 기기에서 로그인하면 기존 세션이 잠깁니다."],["Original 24 recovery words","24 từ phục hồi ban đầu","기존 복구 단어 24개"],["24 recovery words","24 từ phục hồi","복구 단어 24개"],["Check 24 words","Kiểm tra 24 từ","복구 단어 확인"],["Is this your existing wallet address?","Đây có đúng là địa chỉ ví của bạn không?","기존 지갑 주소가 맞습니까?"],["Previous public IBN address (optional, for checking)","Địa chỉ IBN cũ công khai (không bắt buộc, để đối chiếu)","기존 IBN 공개 주소 (선택, 확인용)"],["Yes, this is my wallet","Đúng, đây là ví của tôi","예, 내 지갑입니다"],["New password (12–200 characters)","Mật khẩu mới (12–200 ký tự)","새 비밀번호 (12–200자)"],["Repeat new password","Nhập lại mật khẩu mới","새 비밀번호 재입력"],["Confirm and restore wallet","Xác nhận và khôi phục ví","확인 후 지갑 복구"],["Only Hybrid TEST wallets are supported. Same derivation path; balances from retired test networks cannot be restored here.","Chỉ ví Hybrid TEST được hỗ trợ. Cùng đường dẫn m/44'/118'/0'/0/0; không chuyển số dư từ mạng thử nghiệm đã ngừng.","Hybrid TEST 지갑만 지원합니다. 동일한 파생 경로를 사용하며 종료된 테스트 네트워크의 잔액은 복구할 수 없습니다."],["Back","Quay lại","뒤로"],["Create another wallet","Tạo ví khác","다른 지갑 만들기"],["Your existing encrypted wallets are preserved. This new wallet has its own password and 24 recovery words. Back them up privately in Wallet security after creation.","Ví cũ đã mã hóa được giữ nguyên. Ví mới có mật khẩu và 24 từ riêng. Sau khi tạo, hãy sao lưu trong Bảo mật ví.","기존 암호화 지갑은 그대로 유지됩니다. 새 지갑에는 별도 비밀번호와 복구 단어 24개가 있습니다. 생성 후 지갑 보안 메뉴에서 안전하게 백업하세요."],["Receive","Nhận","받기"],["Send","Gửi","보내기"],["History","Lịch sử","내역"],["Security","Bảo mật","보안"],["Swap","Swap","교환"],["Receive IBN","Nhận IBN","IBN 받기"],["Your public receiving address","Địa chỉ nhận công khai","내 공개 입금 주소"],["Unlock to view the receiving address.","Mở ví để xem địa chỉ nhận.","입금 주소를 보려면 지갑을 잠금 해제하세요."],["Copy receiving address","Sao chép địa chỉ nhận","입금 주소 복사"],["Show QR code","Hiện mã QR","QR 코드 표시"],["Received IBN history","Lịch sử nhận IBN","IBN 수신 내역"],["Confirmed transfers only; maximum 10 transactions per page.","Chỉ chuyển/nhận đã xác nhận; tối đa 10 giao dịch mỗi trang.","확정 송금만 표시하며 페이지당 최대 10건입니다."],["Refresh history","Tải lại lịch sử","내역 새로고침"],["History pages","Trang lịch sử","내역 페이지"],["Never share the 24 recovery words or private key.","Không gửi 24 từ phục hồi hoặc khóa riêng.","복구 단어 24개 또는 개인 키를 절대 공유하지 마세요."],["Wallet security","Bảo mật ví","지갑 보안"],["Recovery words and keys","24 từ phục hồi & khóa ví","복구 단어 및 키"],["Keep private. Never share or take screenshots.","Giữ riêng tư. Không gửi vào chat, không chụp màn hình.","비공개로 보관하세요. 공유하거나 화면을 촬영하지 마세요."],["Confirm wallet password","Xác nhận mật khẩu","지갑 비밀번호 확인"],["Reveal words & keys (60 sec)","Hiện 24 từ & khóa (60 giây)","단어 및 키 표시 (60초)"],["Hide keys","Ẩn khóa ngay","키 숨기기"],["Lock wallet","Khóa ví","지갑 잠금"],["Send IBN TEST","Gửi IBN TEST","IBN TEST 보내기"],["Available balance","Số dư khả dụng","사용 가능 잔액"],["Transaction fee","Phí giao dịch","거래 수수료"],["Total debit","Tổng trừ ví","총 차감액"],["Remaining balance","Số dư còn lại","남은 잔액"],["Hybrid address (62 characters)","Địa chỉ nhận Hybrid (62 ký tự)","Hybrid 주소 (62자)"],["Scan recipient QR","Quét QR người nhận","수신자 QR 스캔"],["Camera and images are decoded locally. Nothing is uploaded; scanning only fills the recipient.","Camera và ảnh được đọc ngay trên máy. Không tải ảnh lên; quét chỉ điền địa chỉ nhận.","카메라와 이미지는 기기에서만 해석됩니다. 업로드하지 않으며 스캔은 수신 주소만 입력합니다."],["Choose QR image (PNG/JPEG/WebP)","Chọn ảnh QR (PNG/JPEG/WebP)","QR 이미지 선택 (PNG/JPEG/WebP)"],["Try camera","Thử camera","카메라 사용"],["Close scanner","Đóng quét QR","스캐너 닫기"],["Amount (IBN)","Số IBN","금액 (IBN)"],["Waiting for verified network fee.","Đang chờ xác minh phí mạng.","확인된 네트워크 수수료를 기다리는 중입니다."],["Review and send","Kiểm tra và gửi","검토 후 보내기"],["Sent IBN history","Lịch sử gửi IBN","IBN 송신 내역"],["Confirmed transfers only; maximum 10 transactions per page.","Chỉ chuyển/nhận đã xác nhận; tối đa 10 giao dịch mỗi trang.","확정 송금만 표시하며 페이지당 최대 10건입니다."],["Refresh history","Tải lại lịch sử","내역 새로고침"],["History pages","Trang lịch sử","내역 페이지"],["Wallet transaction history","Lịch sử giao dịch ví","지갑 거래 내역"],["Load blockchain history","Tải lịch sử blockchain","블록체인 내역 불러오기"],["Confirmed rewards received","Thưởng đã nhận và xác nhận","확정 채굴 보상"],["Transactions & fees","Giao dịch & phí","거래 및 수수료"],["Look up TX hash ›","Tra cứu TX hash ›","TX 해시 조회 ›"],["Not open","Chưa mở","미개방"],["ATN is on a different blockchain. Real exchange requires a verified bridge, liquidity and audits.","ATN nằm trên blockchain khác. Hoán đổi thật cần cầu nối, thanh khoản và kiểm toán.","ATN은 별도 블록체인에 있습니다. 실제 교환에는 검증된 브리지, 유동성 및 보안 감사가 필요합니다."],["Swap unavailable","Swap chưa mở","교환 이용 불가"],["Mining Relay","Mining Relay","릴레이 채굴"],["Relay","Relay","릴레이"],["Singapore witness (network)","Witness Singapore (toàn mạng)","싱가포르 증인 (전체 네트워크)"],["Device light node","Light node thiết bị","기기 라이트 노드"],["My P2P contribution","Đóng góp P2P của tôi","내 P2P 기여"],["Sent","Đã gửi","보낸 데이터"],["Received","Đã nhận","받은 데이터"],["Direct","Trực tiếp","직접 연결"],["TURN","Qua TURN","TURN"],["Unknown route","Chưa rõ đường truyền","경로 미확인"],["Accepted signed receipts","Biên nhận ký đã xác nhận","승인된 서명 영수증"],["This page and wallet only • API accepted • not rewards.","Riêng ví và phiên trang này • API đã nhận • không tính thưởng.","현재 페이지·지갑 기준 • API 승인 • 보상 아님"],["ICE connection diagnostics","Kiểm tra kết nối trực tiếp","ICE 연결 진단"],["Connection mode","Chế độ kết nối","연결 모드"],["Local advertised candidates","Ứng viên máy này","이 기기의 제공 후보"],["Peer advertised candidates","Ứng viên máy đối tác","상대 기기의 제공 후보"],["Unsupported local candidates removed","Ứng viên máy này đã lọc","제거된 미지원 로컬 후보"],["Selected local / peer type","Kiểu đường truyền đã chọn","선택된 로컬/상대 유형"],["Result","Kết quả","결과"],["Last direct attempt","Lượt trực tiếp gần nhất","최근 직접 연결 시도"],["Local candidates","Ứng viên máy này","이 기기의 후보"],["Peer candidates","Ứng viên máy đối tác","상대 기기의 후보"],["Result","Kết quả","결과"],["Connection details","Chi tiết kết nối","연결 상세"],["Network P2P totals","Tổng P2P toàn mạng","전체 네트워크 P2P 통계"],["Registered relay sessions","Phiên relay đang đăng ký","등록된 릴레이 세션"],["Direct","Trực tiếp","직접 연결"],["Unknown route","Chưa rõ đường truyền","경로 미확인"],["Signed light receipts","Biên nhận light đã ký","서명된 라이트 노드 영수증"],["Gateway session • miner pairs • not rewards.","Phiên API • cặp miner • không tính thưởng.","게이트웨이 세션 • 채굴자 쌍 • 보상 아님"],["P2P connections only exchange verified blockchain data.","Kết nối P2P chỉ trao đổi dữ liệu blockchain đã xác minh.","P2P 연결은 검증된 블록체인 데이터만 교환합니다."],["Mining may pause if the device sleeps.","Mining có thể dừng khi thiết bị ngủ.","기기가 절전 모드에 들어가면 채굴이 중단될 수 있습니다."],["Measure actual bandwidth","Đo băng thông thực","실제 대역폭 측정"],["Contribution limit","Giới hạn đóng góp","기여 한도"],["Measured proof goodput","Băng thông đo thực (Proof)","증명으로 측정한 실제 전송 속도"],["Active on-chain limit","Giới hạn đang áp dụng","온체인 적용 한도"],["Credited bandwidth","Băng thông tính thưởng","보상 산정 대역폭"],["After cap","Sau áp trần","한도 적용 후"],["Verified round-trip bytes","Dữ liệu đã xác minh","검증된 왕복 데이터"],["Accepted proofs","Bằng chứng hợp lệ","승인된 증명"],["IBN received from mining","IBN đã nhận qua mining","채굴로 받은 IBN"],["Blocks won","Block đã trúng thưởng","당첨 블록"],["Device mining time","Tổng thời gian đào (thiết bị)","기기 채굴 시간"],["Verified transfer time","Thời gian truyền đã xác minh","검증된 전송 시간"],["Latest confirmed chain block","Block blockchain đã xác nhận","최신 확정 블록"],["Next eligible draw","Block cạnh tranh kế tiếp","다음 참여 대상 블록"],["Proof target #","Mục tiêu proof #","증명 대상 #"],["Last confirmed net reward","Thưởng thực nhận gần nhất","최근 확정 순보상"],["Mining performance","Hiệu suất đào","채굴 성과"],["Average raw witness goodput","Băng thông witness đo thực trung bình","증인 측정 평균 실제 전송 속도"],["Average proof speed after cap","Tốc độ proof trung bình sau áp trần","한도 적용 후 평균 증명 속도"],["Average credited bandwidth","Băng thông tính thưởng trung bình","평균 보상 산정 대역폭"],["Committed acceptance rate (excluding duplicates)","Tỷ lệ proof được chấp nhận trong block (loại trùng)","확정 블록 승인률 (중복 제외)"],["Win rate among finalized accepted draws","Tỷ lệ trúng trên lượt hợp lệ đã chốt","확정된 승인 참여 중 당첨률"],["Mining clock details","Chi tiết thời gian","채굴 시간 상세"],["On-chain active time","Thời gian đào blockchain xác nhận","온체인 활성 시간"],["Start Mining","Bắt đầu Mining","채굴 시작"],["Pause Mining","Tạm dừng Mining","채굴 일시 중지"],["Live proof log","Nhật ký proof trực tiếp","실시간 증명 로그"],["Filter live shares","Lọc share trực tiếp","실시간 증명 필터"],["All","Tất cả","전체"],["Accepted","Chấp nhận","승인"],["Duplicate","Trùng lặp","중복"],["Rejected","Từ chối","거부"],["Finalized draws","Block chốt thưởng","확정된 보상 추첨"],["Newest","Mới nhất","최신"],["Previous","Trang trước","이전"],["Older","Trang cũ hơn","오래된 순"],["Waiting for verified mining fee policy.","Đang chờ xác minh chính sách phí đào.","확인된 채굴 수수료 정책을 기다리는 중입니다."],["Proof Relay Mining TEST","Mining Proof Relay TEST","TEST 증명 릴레이 채굴"],["Legacy mining is retired.","Mining cũ đã ngừng sử dụng.","기존 채굴은 종료되었습니다."],["Checking on-chain proof","Đang kiểm tra proof trên blockchain","온체인 증명 확인 중"],["Bandwidth contribution target","Mức đóng góp mục tiêu","대역폭 기여 목표"],["Low • 1 Mbps • max 4 MiB/24h","Thấp • 1 Mbps • tối đa 4 MiB/24h","낮음 • 1 Mbps • 하루 최대 4 MiB"],["Medium • 5 Mbps • max 16 MiB/24h","Vừa • 5 Mbps • tối đa 16 MiB/24h","보통 • 5 Mbps • 하루 최대 16 MiB"],["High • 10 Mbps • max 64 MiB/24h","Cao • 10 Mbps • tối đa 64 MiB/24h","높음 • 10 Mbps • 하루 최대 64 MiB"],["Contribution target","Mức đóng góp mục tiêu","기여 목표"],["Verified / reserved bytes","Dữ liệu xác minh / giữ chỗ","검증 및 예약 데이터"],["Confirmed jobs","Việc đã xác nhận","확정된 작업"],["Received in this cycle","IBN nhận trong chu kỳ","이번 주기 수령량"],["Remaining legacy cycle","Thời gian chu kỳ cũ còn lại","기존 주기 남은 시간"],["Received • recent receipts","IBN nhận • biên nhận gần đây","수령량 • 최근 영수증"],["Latest confirmed block","Block đã xác nhận","최신 확정 블록"],["Block time (VN)","Giờ tạo block (VN)","블록 생성 시간 (베트남)"],["Latest reward block","Block thưởng gần nhất","최신 보상 블록"],["Latest received reward","Thưởng nhận gần nhất","최근 받은 보상"],["Relay difficulty (points)","Độ khó Relay (điểm)","릴레이 난이도 (점수)"],["On-chain reward reserve","Quỹ thưởng trên blockchain","온체인 보상 준비금"],["Start 24-hour Mining","Bắt đầu Mining 24h","24시간 채굴 시작"],["Pause","Tạm dừng","일시 중지"],["Resume / change rate","Tiếp tục / đổi mức","재개 / 속도 변경"],["On-chain fees: 0.02 IBN/transaction; first activation 0.04 IBN if provider registration is required. Fees are not mined rewards.","Phí blockchain: 0,02 IBN/giao dịch; lần đầu 0,04 IBN nếu cần đăng ký provider. Phí không phải phần thưởng đào.","온체인 수수료: 거래당 0.02 IBN. 제공자 등록이 필요한 경우 첫 활성화는 0.04 IBN입니다. 수수료는 채굴 보상이 아닙니다."],["No verified demand, no reward. The 24h cycle persists; closing the app stops data transfer. TEST witnesses run on one PC.","Không có việc xác minh thì không có thưởng. Chu kỳ 24h vẫn tính; đóng app sẽ dừng truyền. Witness TEST chung một PC.","검증된 수요가 없으면 보상이 없습니다. 24시간 주기는 유지되며 앱을 닫으면 전송은 중단됩니다. TEST 증인은 동일 PC에서 실행됩니다."],["Optional legacy Proof Relay test","Tùy chọn thử Proof Relay dữ liệu công khai","선택형 기존 증명 릴레이 테스트"],["A different online miner can relay data to you. The TEST sponsor pays, not your wallet.","Ví khác đang đào có thể phục vụ. Quỹ sponsor TEST trả phí, không trừ IBN ví nhận.","다른 온라인 채굴자가 데이터를 전달할 수 있습니다. 비용은 TEST 후원자가 부담하며 지갑에서 차감되지 않습니다."],["Request data (TEST)","Yêu cầu dữ liệu (TEST)","데이터 요청 (TEST)"],["Proof history","Lịch sử proof","증명 내역"],["Mining proofs and outcomes","Lịch sử proof và kết quả Mining","채굴 증명 및 결과"],["Latest proofs","Proof mới nhất","최신 증명"],["Previous page","Trang trước","이전 페이지"],["Older proofs","Proof cũ hơn","이전 증명"],["Reward history","Lịch sử thưởng","보상 내역"],["Confirmed Auto-PoB rewards","Thưởng Auto-PoB đã xác nhận","확정 Auto-PoB 보상"],["Latest rewards","Thưởng mới nhất","최신 보상"],["Previous page","Trang trước","이전 페이지"],["Older rewards","Thưởng cũ hơn","이전 보상"],["Prior Relay receipts","Biên nhận Relay trước nâng cấp","기존 릴레이 영수증"],["Shared TEST supply and reward reserve","Tổng cung và quỹ thưởng TEST trên blockchain","TEST 공유 공급량 및 보상 준비금"],["Waiting for blockchain state","Chờ đọc trạng thái blockchain","블록체인 상태를 기다리는 중"],["Legacy service difficulty","Độ khó dịch vụ cũ","기존 서비스 난이도"],["Total supply","Tổng cung thực","총 공급량"],["Reward reserve","Quỹ thưởng còn lại","보상 준비금"],["Rewards distributed","Thưởng đã phân phối","배포된 보상"],["Block reward ceiling","Trần thưởng mỗi block","블록 보상 상한"],["Halving era","Bậc halving","반감기 구간"],["Refresh on-chain policy","Cập nhật chính sách blockchain","온체인 정책 새로고침"],["Network & Explorer","Mạng & Explorer","네트워크 및 탐색기"],["Live network status","Trạng thái mạng trực tiếp","실시간 네트워크 상태"],["Latest block","Block mới nhất","최신 블록"],["Network status","Trạng thái mạng","네트워크 상태"],["Check node","Kiểm tra node","노드 확인"],["Network details","Chi tiết mạng","네트워크 상세"],["Network difficulty (points)","Độ khó toàn mạng (điểm)","네트워크 난이도 (점수)"],["Next difficulty adjustment","Điều chỉnh độ khó tiếp theo","다음 난이도 조정"],["Wallets with accepted proof","Ví từng có proof hợp lệ","승인 증명이 있는 지갑"],["Recent accepted proof (24 blocks)","Có proof gần đây (24 block)","최근 승인 증명 (24블록)"],["No recent proof","Không có proof gần đây","최근 증명 없음"],["Primary direct peers","Peer trực tiếp node chính","주 노드의 직접 피어"],["Validator roster","Validator tại block","검증자 목록"],["Signed commit","Đã ký commit","커밋 서명"],["Miner activity","Hoạt động miner","채굴자 활동"],["P2P peers","Peer P2P","P2P 피어"],["Sentry / Full Node","Sentry / Full Node","Sentry / 풀 노드"],["Node ID","ID node","노드 ID"],["Voting power","Quyền biểu quyết","투표 권한"],["Validators & commit","Validator & commit","검증자 및 커밋"],["Recently confirmed blocks","Block vừa xác nhận","최근 확정 블록"],["Recently confirmed blocks","Block vừa xác nhận","최근 확정 블록"],["Waiting for confirmed blocks","Đang chờ block thật","확정 블록을 기다리는 중"],["Latest verified block","Block xác minh mới nhất","최신 검증 블록"],["Time since latest block","Thời gian từ block mới","최신 블록 경과 시간"],["Block","Block","블록"],["Created (VN)","Thời gian (VN)","생성 시간 (베트남)"],["TX / age","TX / tuổi block","거래 수 / 경과 시간"],["Automatically refreshes about every 6 seconds in Network.","Cập nhật tự động ~6 giây/lần khi mở mục Mạng.","네트워크 화면에서 약 6초마다 자동 갱신됩니다."],["Refresh blocks now","Cập nhật block ngay","지금 블록 새로고침"],["Network statistics and proofs","Thống kê mạng & proof","네트워크 통계 및 증명"],["Network Auto-PoB transparency","Minh bạch Auto-PoB toàn mạng","네트워크 Auto-PoB 투명성 정보"],["Wallets with accepted proof","Ví có proof hợp lệ","승인 증명이 있는 지갑"],["Confirmed proofs","Proof đã xác nhận","확정 증명"],["Verified round-trip bytes","Dữ liệu đã xác minh","검증된 왕복 데이터"],["Rewarded blocks","Block đã trả thưởng","보상 지급 블록"],["Net rewards distributed","IBN thưởng thực nhận","순보상 지급량"],["Fees retained in reserve","Phí giữ lại quỹ thưởng","준비금에 적립된 수수료"],["Current TEST supply and policy","Tổng cung và chính sách TEST hiện tại","현재 TEST 공급량과 정책"],["Contribution target","Mức đóng góp","기여 목표"],["Network Auto-PoB rewards","IBN Auto-PoB toàn mạng","네트워크 Auto-PoB 보상"],["Remaining TEST mining reserve","Quỹ đào TEST còn lại","남은 TEST 채굴 준비금"],["Actual native supply","Tổng cung thực trên chain","실제 네이티브 공급량"],["Supply cap","Tổng cung tối đa","공급 상한"],["Native IBN outside reserve (old TEST genesis and distribution)","IBN lưu hành ngoài quỹ (genesis TEST cũ và đã phân phối)","준비금 외 네이티브 IBN (기존 TEST 제네시스 및 배포량)"],["Halving era","Bậc halving","반감기 구간"],["Filter live shares","Lọc share trực tiếp","실시간 증명 필터"],["All","Tất cả","전체"],["Accepted","Chấp nhận","승인"],["Duplicate","Trùng lặp","중복"],["Rejected","Từ chối","거부"],["Finalized draws","Block chốt thưởng","확정된 보상 추첨"],["Newest","Mới nhất","최신"],["Previous","Trang trước","이전"],["Older","Trang cũ hơn","오래된 순"],["Latest finalized reward blocks","Các block đã chốt thưởng gần nhất","최근 확정 보상 블록"],["Look up a block","Tra cứu block","블록 조회"],["Block height","Chiều cao block","블록 높이"],["Look up block","Tra cứu block","블록 조회"],["Find wallet transfers","Tra cứu chuyển / nhận IBN","지갑 송금 내역 검색"],["Public committed transactions only. No wallet login required.","Giao dịch công khai đã xác nhận. Không cần đăng nhập ví.","확정된 공개 거래만 표시합니다. 지갑 로그인이 필요하지 않습니다."],["Wallet address","Địa chỉ ví","지갑 주소"],["Counterparty (optional)","Ví đối tác (không bắt buộc)","상대 지갑 (선택)"],["Search transfers","Tra cứu chuyển / nhận","송금 검색"],["History pages","Trang lịch sử","내역 페이지"],["Find a transaction","Tra cứu giao dịch","거래 찾기"],["TX hash (not block hash)","TX hash (không phải block hash)","TX 해시 (블록 해시 아님)"],["64 hex characters","64 ký tự hex","64자리 16진수"],["Look up transaction","Tra cứu TX","거래 조회"],["Settings","Cài đặt","설정"],["Unlock to manage your profile","Mở khóa ví để chỉnh sửa hồ sơ.","프로필을 관리하려면 잠금 해제하세요"],["Display name","Tên người dùng","표시 이름"],["Email (optional)","Email (không bắt buộc)","이메일 (선택)"],["Save local profile","Lưu hồ sơ","로컬 프로필 저장"],["Encrypted on this device only. Email is not sent or used for login. No KYC in this test.","Hồ sơ mã hóa trên thiết bị. Không gửi email, không dùng để đăng nhập. Không KYC trong TEST.","이 기기에서만 암호화됩니다. 이메일은 전송하거나 로그인에 사용하지 않으며 테스트에서는 KYC를 요구하지 않습니다."],["Appearance & language","Giao diện & ngôn ngữ","화면 및 언어"],["Theme","Giao diện","테마"],["System","Theo hệ thống","시스템 설정"],["Light","Sáng","밝게"],["Dark","Tối","어둡게"],["Language","Ngôn ngữ","언어"],["Security & recovery","Bảo mật & khôi phục","보안 및 복구"],["Manage 24 words and keys","Quản lý 24 từ & khóa ví","24개 복구 단어 및 키 관리"],["Lock wallet now","Khóa ví ngay","지금 지갑 잠금"],["Wallet signatures: secp256k1 + ML-DSA-65. Native ML-DSA-65 activated on TESTNET at block 35399.","Chữ ký ví: secp256k1 + ML-DSA-65. Đồng thuận gốc ML-DSA-65 đã kích hoạt TESTNET tại block 35399.","지갑 서명: secp256k1 + ML-DSA-65. 네이티브 ML-DSA-65 합의는 TESTNET 블록 35399에서 활성화되었습니다."],["Anti-replay and balance checks are enforced on-chain. Auto-PoB uses 3 of 4 local witness processes with miner authentication. Same PC; independent hosts and Mainnet audit remain pending.","Blockchain kiểm tra số thứ tự giao dịch và số dư để chống phát lại. Auto-PoB xác minh 3/4 tiến trình witness kèm chữ ký miner. Hiện cùng PC; chưa triển khai máy chủ độc lập và audit Mainnet.","재전송 방지 및 잔액 검사는 온체인에서 수행됩니다. Auto-PoB는 채굴자 인증과 함께 로컬 증인 4개 중 3개를 사용합니다. 동일 PC에서 실행되며 독립 호스트와 Mainnet 감사는 아직 필요합니다."],["About this test release","Thông tin thử nghiệm","이 테스트 버전 정보"],["IBN Hybrid v0.3.13 was deployed on TESTNET. Mining fees and rewards follow the verified on-chain policy.","IBN Hybrid v0.3.13 đã triển khai trên TESTNET. Phí và phần thưởng theo chính sách xác minh on-chain.","IBN Hybrid v0.3.13은 TESTNET에 배포되었습니다. 채굴 수수료와 보상은 확인된 온체인 정책을 따릅니다."],["Refresh data","Làm mới dữ liệu","데이터 새로고침"],["Reload app","Tải lại ứng dụng","앱 다시 불러오기"],["Navigation","Điều hướng","탐색 메뉴"],["Home","Trang chủ","홈"],["Wallet","Ví","지갑"],["Network","Mạng","네트워크"],["Settings","Cài đặt","설정"],["Show QR code","Hiện mã QR","QR 코드 표시"],["Hide QR code","Ẩn mã QR","QR 코드 숨기기"],["Checking the 24 words on this device…","Đang kiểm tra 24 từ trên thiết bị…","이 기기에서 복구 단어 24개 확인 중…"],["Invalid 24 recovery words or checksum. Check spelling and order.","24 từ hoặc mã kiểm tra không hợp lệ. Hãy kiểm tra chính tả và thứ tự.","복구 단어 24개 또는 체크섬이 올바르지 않습니다. 철자와 순서를 확인하세요."],["Cannot check this wallet here. Open the official IBN HTTPS page and retry.","Chưa thể kiểm tra ví. Mở đúng trang IBN HTTPS rồi thử lại.","여기에서는 지갑을 확인할 수 없습니다. 공식 IBN HTTPS 페이지에서 다시 시도하세요."],["Address derived locally. Confirm it is your existing wallet.","Đã xác định địa chỉ ví trên thiết bị. Hãy xác nhận đúng ví của bạn.","주소를 기기에서 생성했습니다. 기존 지갑 주소가 맞는지 확인하세요."],["Address does not match the saved or entered address. Recovery is blocked.","Địa chỉ không trùng ví đã lưu hoặc địa chỉ đối chiếu. Không thể khôi phục.","저장되거나 입력된 주소와 일치하지 않아 복구가 차단되었습니다."],["Recovery words: ","Số từ đã nhập: ","복구 단어: "],["Use 12–200 characters.","Mật khẩu cần 12–200 ký tự.","12–200자를 사용하세요."],["Passwords do not match.","Hai mật khẩu chưa khớp.","비밀번호가 일치하지 않습니다."],["Passwords match.","Hai mật khẩu đã khớp.","비밀번호가 일치합니다."],["Verify and confirm your wallet address first, then enter matching passwords.","Hãy kiểm tra và xác nhận đúng địa chỉ ví rồi nhập hai mật khẩu khớp nhau.","먼저 지갑 주소를 확인한 후 일치하는 비밀번호를 입력하세요."],["Recovery words or wallet selection changed. Verify again.","Từ khôi phục hoặc ví đã thay đổi. Hãy kiểm tra lại.","복구 단어 또는 지갑 선택이 변경되었습니다. 다시 확인하세요."],["Saved wallet address mismatch. No overwrite.","Địa chỉ ví đã lưu không khớp. Không ghi đè.","저장된 지갑 주소와 일치하지 않습니다. 덮어쓰지 않습니다."],["Recovery address mismatch.","Địa chỉ khôi phục không khớp.","복구된 주소가 일치하지 않습니다."],["Saving your encrypted wallet…","Đang lưu ví mã hóa…","암호화된 지갑 저장 중…"],["Recovery changed before saving. Verify again.","Dữ liệu thay đổi trước khi lưu. Hãy kiểm tra lại.","저장 전에 복구 정보가 변경되었습니다. 다시 확인하세요."],["Recovery failed. No new wallet was created.","Khôi phục chưa thành công. Không tạo ví mới.","복구에 실패했습니다. 새 지갑은 생성되지 않았습니다."],["Create new wallet","Tạo ví mới","새 지갑 만들기"],["Unlock saved wallet","Mở khóa ví đã lưu","저장된 지갑 잠금 해제"],["Choose a local password. This creates a new address, not your existing wallet.","Chọn mật khẩu cục bộ. Thao tác này tạo địa chỉ mới, không phải ví cũ.","로컬 비밀번호를 설정하세요. 기존 주소가 아닌 새 주소가 생성됩니다."],["Your password unlocks the encrypted wallet on this device only.","Mật khẩu chỉ mở ví đã mã hóa lưu trên thiết bị này.","비밀번호는 이 기기에 암호화된 지갑을 여는 데만 사용됩니다."],["This device has a saved encrypted Hybrid wallet.","Thiết bị này đã lưu ví Hybrid mã hóa.","이 기기에 저장된 암호화 Hybrid 지갑이 있습니다."],["Choose how to open your wallet.","Chọn cách mở ví của bạn.","지갑을 열 방법을 선택하세요."],["Wallet ","Ví ","지갑 "],["New wallet (not saved)","Ví mới (chưa lưu)","새 지갑 (미저장)"],["This wallet is already saved. Select it above to unlock or restore it.","Ví này đã lưu. Chọn ví đó ở trên để mở khóa hoặc khôi phục.","이미 저장된 지갑입니다. 위 목록에서 선택하여 잠금 해제하거나 복구하세요."],["Wallet unlocked locally. Network data unavailable: ","Ví đã mở khóa trên thiết bị. Chưa lấy được dữ liệu blockchain: ","기기에서 지갑을 열었습니다. 네트워크 데이터 이용 불가: "],["Network fee policy not verified.","Chính sách phí mạng chưa xác minh.","네트워크 수수료 정책이 확인되지 않았습니다."],["TX hash mismatch","Sai TX hash phản hồi","TX 해시 불일치"],["Enter a positive block height","Nhập chiều cao block hợp lệ","양수의 블록 높이를 입력하세요"],["Reading block #","Đang đọc block #","블록 읽는 중 #"],["Block response mismatch","Phản hồi block không khớp","블록 응답 불일치"],["Confirmed block #","Block đã xác nhận #","확정 블록 #"],["Block hash (not a TX hash)","Block hash (không phải TX hash)","블록 해시 (TX 해시 아님)"],["Transactions: ","Giao dịch: ","거래: "],["No transactions in this block.","Block này không có giao dịch.","이 블록에 거래가 없습니다."],["TX hash list unavailable. Do not use the block hash to look up a transaction.","Chưa có danh sách TX hash. Không dùng block hash để tra giao dịch.","TX 해시 목록을 이용할 수 없습니다. 블록 해시로 거래를 조회하지 마세요."],["Could not read this block: ","Không đọc được block này: ","블록을 읽지 못했습니다: "],["Wallet saved. Zero-balance mining registration is not active in this blockchain version yet.","Ví đã lưu. Phiên bản blockchain này chưa kích hoạt đăng ký đào từ số dư 0 IBN.","지갑을 저장했습니다. 이 블록체인 버전에는 잔액 없는 채굴 등록이 아직 활성화되지 않았습니다."],["Mining cycle already exists","Đã có chu kỳ mining","이미 채굴 주기가 존재합니다"],["No active cycle","Không còn chu kỳ","활성 주기 없음"],["Already paused","Đã tạm dừng","이미 일시 중지됨"],["Pause current Relay mining? Fee 0.02 IBN.","Tạm dừng Mining Relay? Phí 0,02 IBN.","현재 릴레이 채굴을 중지할까요? 수수료 0.02 IBN."],["No active cycle","Không còn chu kỳ","활성 주기 없음"],["Already active","Đang hoạt động","이미 활성 상태"],["Resume or change rate? Fee 0.02 IBN.","Tiếp tục hoặc đổi mức? Phí 0,02 IBN.","채굴을 재개하거나 속도를 변경할까요? 수수료 0.02 IBN."],["Wallet session verified","Phiên ví đã xác minh","지갑 세션 확인됨"],["Connection interrupted — wallet remains open; signing/mining wait for session verification.","Kết nối gián đoạn — ví vẫn mở; ký giao dịch và Mining chờ xác minh lại phiên.","연결 끊김 — 지갑은 열린 상태이며 서명/채굴은 세션 확인을 기다립니다."],["Connection interrupted. Wallet session will be checked again.","Kết nối gián đoạn. Hệ thống sẽ kiểm tra lại phiên ví.","연결이 끊겼습니다. 지갑 세션을 다시 확인합니다."],["This wallet is already open in another tab. Close or lock it first.","Ví này đang đăng nhập ở tab khác. Hãy khóa hoặc đóng tab đó trước.","다른 탭에서 이미 이 지갑을 열었습니다. 먼저 해당 탭을 닫거나 잠그세요."],["Wallet logged in elsewhere; this session is locked.","Ví đã đăng nhập ở thiết bị khác; phiên này đã bị khóa.","다른 곳에서 지갑에 로그인했습니다. 이 세션은 잠겼습니다."],["Wallet session expired. Unlock again.","Phiên ví hết hạn. Hãy mở khóa lại.","지갑 세션이 만료되었습니다. 다시 잠금 해제하세요."],["Secure wallet login requires browser tab locking.","Đăng nhập ví an toàn cần trình duyệt hỗ trợ khóa tab.","안전한 지갑 로그인에는 브라우저 탭 잠금이 필요합니다."],["Online wallet login API upgrade required.","Cần cập nhật API đăng nhập ví.","온라인 지갑 로그인 API 업그레이드 필요"],["Mining requires a browser with secure tab locking. Wallet access remains available.","Mining cần trình duyệt hỗ trợ khóa tab an toàn. Ví vẫn sử dụng được.","채굴에는 안전한 탭 잠금을 지원하는 브라우저가 필요합니다. 지갑은 사용 가능합니다."],["This browser profile already has a mining session in another tab.","Trình duyệt này đã có phiên Mining ở tab khác.","이 브라우저 프로필의 다른 탭에 이미 채굴 세션이 있습니다."],["This browser already has a mining session.","Trình duyệt này đang đào bằng ví khác.","이 브라우저에 이미 채굴 세션이 있습니다."],["Screen stays awake","Đang giữ màn hình sáng","화면 켜짐 유지"],["Keep the display on during Mining","Hãy giữ màn hình sáng khi Mining","채굴 중에는 화면을 켜 두세요"],["Keeping display awake…","Đang giữ màn hình sáng…","화면 켜짐 유지 중…"],["Device clock unavailable","Đồng hồ thiết bị chưa khả dụng","기기 시간 이용 불가"],["Device runtime, not a proof or reward.","Thời gian thiết bị, không phải proof hay thưởng.","기기 실행 시간이며 증명 또는 보상이 아닙니다."],["Waiting for fresh sample","Chờ mẫu đo mới","새 측정값 대기 중"],["Finalized draw #","Block đã chốt #","보상 확정 블록 #"],["No finalized proof","Chưa có proof đã chốt","확정 증명 없음"],["State #","Trạng thái #","상태 #"],["Remaining ","Còn ","남은 블록: "],[" blocks"," block","개"],["On-chain","Trên blockchain","온체인"],["Awaiting verified policy","Chờ chính sách xác minh","검증된 정책 대기 중"],["Awaiting live node","Chờ node trực tiếp","실시간 노드 대기 중"],["Online","Đang hoạt động","온라인"],["Not ready","Chưa sẵn sàng","준비 중"],["Unverified","Chưa xác minh","미확인"],["Native consensus: ML-DSA-65 • node-reported commit #","Đồng thuận gốc: ML-DSA-65 • commit node ghi nhận #","네이티브 합의: ML-DSA-65 • 노드 보고 커밋 #"],["Native consensus: last live verification unavailable.","Đồng thuận gốc: chưa lấy được xác minh mới nhất.","네이티브 합의: 최신 실시간 확인 데이터 없음."],["Auto-PoB online","Auto-PoB đang hoạt động","Auto-PoB 온라인"],["Network not verified","Chưa xác minh kết nối","네트워크 미확인"],["Check the connection to the Hybrid node.","Kiểm tra kết nối node Hybrid.","Hybrid 노드 연결을 확인하세요."],["Mining not ready","Mining chưa sẵn sàng","채굴 준비 안 됨"],["Auto-PoB is unavailable.","Auto-PoB chưa khả dụng.","Auto-PoB를 사용할 수 없습니다."],["Witness verification is not ready.","Xác minh witness chưa sẵn sàng.","증인 검증이 준비되지 않았습니다."],["Network fee policy is not verified.","Chính sách phí mạng chưa được xác minh.","네트워크 수수료 정책이 검증되지 않았습니다."],["Witness online: ","Witness online: ","온라인 증인: "],[" • Minimum signatures: "," • Chữ ký tối thiểu: "," • 최소 서명: "],[" • Miner authenticated"," • Xác thực miner"," • 채굴자 인증됨"],["Witness verification unavailable","Xác minh witness chưa khả dụng","증인 검증 이용 불가"],["Network fee: 0.0005 IBN. Both signatures are created on this device.","Phí giao dịch: 0,0005 IBN. Hai chữ ký được tạo trên thiết bị.","네트워크 수수료: 0.0005 IBN. 두 서명 모두 이 기기에서 생성됩니다."],["Waiting for verified network fee.","Đang chờ xác minh phí mạng.","확인된 네트워크 수수료를 기다리는 중입니다."],["Mining: 0 IBN. Reward receipt fee: 0.0001 IBN, deducted from the reward.","Phí đào: 0 IBN. Phí nhận thưởng: 0,0001 IBN, trừ trong phần thưởng.","채굴: 0 IBN. 보상 영수증 수수료: 0.0001 IBN, 보상에서 차감됩니다."],["Waiting for verified mining fee policy.","Đang chờ xác minh chính sách phí đào.","확인된 채굴 수수료 정책을 기다리는 중입니다."],["Verified committed blocks #","Block đã xác minh #","검증된 확정 블록 #"],["Index catching up; count unavailable","Đang đồng bộ chỉ mục; chưa có số liệu","인덱스 동기화 중; 수량 미확인"],["Waiting for 24 indexed blocks","Chờ đủ 24 block đã lập chỉ mục","인덱싱된 24블록 대기 중"],["Verified count unavailable","Chưa có số liệu xác minh","확인된 수량 이용 불가"],["Device mining time","Thời gian đào (thiết bị)","기기 채굴 시간"],["Mining unavailable","Mining chưa khả dụng","채굴 이용 불가"],["Continuous Auto-PoB","Auto-PoB liên tục","연속 Auto-PoB"],["Current session samples: ","Mẫu phiên này: ","현재 세션 측정값: "],["Wallet locked","Ví đang khóa","지갑 잠김"],["Paused / stopped","Đã tạm dừng / dừng","일시 중지 / 중단"],["No connection","Mất kết nối","연결 없음"],["Session verification pending","Chờ xác minh lại phiên","세션 확인 대기 중"],["Mobile app not visible","App điện thoại không hiển thị","모바일 앱이 표시되지 않음"],["Online • Mining","Online • Đang Mining","온라인 • 채굴 중"],["Connecting / verifying","Đang kết nối / xác minh","연결 및 확인 중"],["Ready • start Mining","Sẵn sàng • Bấm Mining","준비 완료 • 채굴 시작"],["Finalized samples: ","Mẫu đã chốt: ","확정 측정값: "],["Finalized samples: ","Mẫu đã chốt: ","확정 측정값: "],["Latest wallet proof page only • indexed through #","Chỉ trang proof mới nhất của ví • đối chiếu đến #","최신 지갑 증명 페이지 • 인덱스 #"],[" • "," • "," • "],[" committed transactions"," giao dịch đã ghi","건의 확정 거래"],["Waiting for this wallet's verified ledger","Chờ sổ cái đã xác minh của ví","이 지갑의 검증된 원장 대기 중"],["Accepted awaiting draw: ","Đã nhận chờ chốt: ","승인 후 보상 대기: "],[" • Committed duplicates: "," • Trùng đã ghi: "," • 확정 중복: "],[" • Other/unknown: "," • Khác/chưa rõ: "," • 기타/미확인: "],[" • CheckTx/gateway records are not confirmed proofs."," • CheckTx/cổng kết nối không phải proof xác nhận."," • CheckTx/게이트웨이 기록은 확정 증명이 아닙니다."],["Finalized reward #","Block thưởng đã xác nhận #","확정 보상 #"],["Gross ","Thưởng gốc ","총보상 "],["Fee ","Phí ","수수료 "],["Finalized draw ","Lượt đã xác nhận ","확정 보상 추첨 "],["Net reward ","Thưởng thực nhận ","순보상 "],["Gross ","Thưởng gốc ","총보상 "],["Reserve fee ","Phí về quỹ ","준비금 수수료 "],["Latest proof targets block #","Proof mới nhất chờ chốt block #","최신 증명 대상 블록 #"],["Awaiting verified reward history","Đang tải lịch sử thưởng đã xác minh","확인된 보상 내역 대기 중"],["Start Mining to connect your wallet securely","Bấm Mining để kết nối ví an toàn","채굴을 시작하여 지갑을 안전하게 연결하세요"],["Checking mining fee policy","Đang kiểm tra chính sách phí","채굴 수수료 정책 확인 중"],["Mining • searching for next eligible block","Đang đào • tìm block hợp lệ tiếp theo","채굴 중 • 다음 참여 블록 탐색"],["Paused","Đã tạm dừng","일시 중지됨"],["Click Mining to start","Bấm Mining để bắt đầu","채굴을 눌러 시작하세요"],["Open a TEST wallet to view your own mining history.","Mở ví TEST để xem lịch sử đào của riêng ví.","TEST 지갑을 열어 내 채굴 내역을 확인하세요."],["Mining state temporarily unavailable: ","Chưa lấy được trạng thái mining: ","채굴 상태 일시 이용 불가: "],["Waiting for verified mining state.","Đang chờ trạng thái mining đã xác minh.","검증된 채굴 상태 대기 중입니다."],["No registered mining session yet. Press Mining to begin.","Chưa có phiên mining đăng ký. Bấm Mining để bắt đầu.","등록된 채굴 세션이 없습니다. 채굴을 눌러 시작하세요."],["Verified mining state; fresh speed requires actual proof transfer.","Đã đọc trạng thái mining; tốc độ thực chỉ hiện khi có proof truyền dữ liệu mới.","채굴 상태 확인됨; 새 속도는 실제 증명 전송이 필요합니다."],["Older unresolved TX retained. Mining continues, but wallet transfers remain blocked until verified.","TX cũ chưa rõ được giữ nguyên. Mining vẫn tiếp tục; chức năng gửi IBN chờ đối soát.","미해결 이전 TX가 유지됩니다. 채굴은 계속되지만 지갑 송금은 확인 전까지 차단됩니다."],["Confirmed mining rewards","Tổng thưởng đào xác nhận","확정 채굴 보상"],["Confirmed proofs","Proof đã xác nhận","확정 증명"],["Device mining time","Thời gian đào (thiết bị)","기기 채굴 시간"],["Continuous Auto-PoB","Auto-PoB liên tục","연속 Auto-PoB"],["Mining Auto-PoB active","Đang Mining Auto-PoB","Auto-PoB 채굴 활성"],["Start Mining","Bắt đầu Mining","채굴 시작"],["Invalid mining limit","Giới hạn Mining không hợp lệ","유효하지 않은 채굴 한도"],["Invalid on-chain rate","Giới hạn blockchain không hợp lệ","유효하지 않은 온체인 속도"],["Current blockchain limit","Giới hạn blockchain","현재 블록체인 한도"],["Contribution limit","Giới hạn đóng góp","기여 한도"],["Proposed limit (apply on Mining)","Mức dự kiến (áp dụng khi Mining)","예정 한도 (채굴에서 적용)"],["Last measurement: ","Kết quả kiểm tra gần nhất: ","최근 측정: "],["Measure to choose MIN/MAX","Đo băng thông để chọn MIN/MAX","최소/최대를 선택하려면 측정하세요"],["Configuration not yet confirmed. Mining remains stopped; check again.","Cấu hình chưa được xác nhận. Mining vẫn dừng; kiểm tra lại.","설정이 아직 확정되지 않았습니다. 채굴은 정지 상태이며 다시 확인하세요."],["Unverified","Chưa xác minh","미확인"],[" verified blocks • "," block xác minh • ","개 검증 블록 • "],[" verified blocks • "," block xác minh • ","개 검증 블록 • "],[" jobs • "," lượt • ","회 • "],[" jobs • "," lượt • ","회 • "],["Direct first","Ưu tiên trực tiếp","직접 연결 우선"],["TURN fallback","TURN dự phòng","TURN 대체 연결"],["Automatic","Tự động","자동"],["Direct path selected","Đã chọn P2P trực tiếp","직접 연결 경로 선택됨"],["TURN fallback selected after direct attempt","Đã chọn TURN dự phòng sau lượt trực tiếp","직접 연결 시도 후 TURN 대체 경로 선택됨"],["TURN selected by ICE","ICE đã chọn TURN","ICE에서 TURN 선택됨"],["Connection failed; no receipt counted","Kết nối thất bại; không tính biên nhận","연결 실패; 영수증 미집계"],["Direct path selected","Đã chọn đường trực tiếp","직접 연결 경로 선택됨"],["Switched to TURN","Đã chuyển sang TURN","TURN으로 전환"],["No confirmed direct transfer","Chưa có truyền trực tiếp xác nhận","확정된 직접 전송 없음"],["Direct attempt","Đang thử kết nối trực tiếp","직접 연결 시도"],["Not verified","Chưa xác minh","미검증"],["Verified #","Đã xác minh #","검증됨 #"],["Awaiting block","Chờ block","블록 대기 중"],["ML-DSA-65 commit + TX hashes; fixed roster TEST. Local verification, not state execution.","Chữ ký ML-DSA-65 + hash TX; roster TEST cố định. Xác minh tại thiết bị, không thực thi state.","ML-DSA-65 커밋 + TX 해시; 고정된 TEST 검증자 목록. 로컬 검증이며 상태를 실행하지 않습니다."],[" jobs • "," lượt • ","회 • "],[" jobs • "," lượt • ","회 • "],["sent","đã gửi","송신"],["received","đã nhận","수신"],["Direct P2P","P2P trực tiếp","직접 P2P"],["Zero-balance registration is not active or node data is invalid.","Chưa bật đăng ký ví số dư 0 hoặc dữ liệu node không hợp lệ.","잔액 없는 등록이 활성화되지 않았거나 노드 데이터가 유효하지 않습니다."],["One-time anti-spam registration","Xác minh chống spam một lần","1회 스팸 방지 등록"],["Registration interrupted or timed out; retry Mining.","Đăng ký gián đoạn hoặc hết hạn; bấm Mining để thử lại.","등록 중단 또는 시간 초과; 채굴을 다시 시도하세요."],["Waiting for blockchain registration confirmation","Chờ blockchain xác nhận đăng ký ví","블록체인 등록 확정 대기 중"],["Checking mining transaction ","Đang đối soát TX Mining ","채굴 거래 확인 중 "],["Previous mining transaction rejected in block","TX Mining trước bị blockchain từ chối","이전 채굴 거래가 블록에서 거부됨"],["Old proof expired; obtaining next block","Proof cũ hết hạn, chuyển sang block mới","이전 증명 만료; 다음 블록 수신 중"],["Old registration expired; retry Mining","Đăng ký cũ hết hạn; bấm Mining lại","이전 등록 만료; 채굴 재시도"],["Mining configuration verified on-chain","Đã đối chiếu trạng thái cấu hình trên blockchain","채굴 설정 온체인 확인됨"],["Pending mining transaction retained; checking again. No duplicate submission.","TX Mining còn chờ; tự đối soát, không gửi trùng.","대기 중인 채굴 거래를 유지하여 다시 확인합니다. 중복 제출하지 않습니다."],["Retrying mining automatically","Tự thử mining lại","채굴 자동 재시도 중"],["Node/work request: ","Node / công việc: ","노드/작업 요청: "],["Measuring actual bandwidth","Đang đo băng thông thực","실제 대역폭 측정 중"],["Waiting for prior configuration","Chờ xác nhận cấu hình trước","이전 설정 확인 대기 중"],["Mining fee policy not ready","Chính sách phí Mining chưa sẵn sàng","채굴 수수료 정책 미준비"],["Apply TEST mining configuration?","Áp dụng cấu hình Mining TEST?","TEST 채굴 설정을 적용할까요?"],["Applying mining limit on blockchain","Đang xác nhận giới hạn Mining","블록체인에 채굴 한도 적용 중"],["Pause mining on-chain? Fee 0.02 IBN.","Tạm dừng mining trên blockchain? Phí 0,02 IBN.","온체인 채굴을 일시 중지할까요? 수수료 0.02 IBN."],["Pausing mining","Đang tạm dừng mining","채굴 일시 중지 중"],["Restored mining session","Đã phục hồi phiên Mining","채굴 세션 복원됨"],["Checking fee policy","Đang kiểm tra chính sách phí","수수료 정책 확인 중"],["Previous proof accepted • awaiting next block","Proof trước đã chấp nhận • chờ block mới","이전 증명 승인 • 다음 블록 대기 중"],["Obtaining next block challenge","Đang lấy thử thách block mới","다음 블록 챌린지 수신 중"],["Transferring real data for block #","Đang truyền dữ liệu thật cho block #","실제 데이터 전송 중, 블록 #"],["Submitting proof for block #","Đang gửi proof cho block #","증명 제출 중, 블록 #"],["Blockchain accepted proof • block #","Blockchain đã chấp nhận proof • block #","블록체인에서 증명 승인 • 블록 #"],["Show QR code","Hiện mã QR","QR 코드 표시"],["Show QR code","Hiện mã QR","QR 코드 표시"],["Hide QR code","Ẩn mã QR","QR 코드 숨기기"],["Not verified yet","Chưa xác minh được","아직 검증되지 않음"],["No records in this observation","Không có dữ liệu trong lần quan sát này","이 관측에 기록이 없음"],["Last accepted block #","Proof hợp lệ cuối #","최근 승인 블록 #"],["Connected","Đang kết nối","연결됨"],["Voting power: ","Quyền biểu quyết: ","투표 권한: "],["Latest/first 100 displayed","Hiển thị tối đa 100 bản ghi","최신/처음 100건 표시"],["Not verified","Chưa xác minh","미검증"],["No current verified peer observation.","Chưa có quan sát peer mới được xác minh.","현재 검증된 피어 관측 없음."],["Connected","Đang kết nối","연결됨"],["Not observed on validator 2","Chưa thấy kết nối qua validator 2","검증자 2에서 관측되지 않음"],["Observed block #","Đối chiếu block #","관측된 블록 #"],["Node observation • block #","Node quan sát • block #","노드 관측 • 블록 #"],["Reading node…","Đang đọc node…","노드 읽는 중…"],["Latest observation unavailable","Chưa có quan sát mới xác minh được","최신 관측 이용 불가"],["Last 24 blocks: #","24 block gần nhất: #","최근 24블록: #"],["Proof index catching up; counts unknown","Đang đồng bộ chỉ mục; chưa xác minh số lượng","증명 인덱스 동기화 중; 수량 미확인"],["Proof history not verified","Chưa xác minh được lịch sử proof","증명 내역 미검증"],["Signed voting power ","Quyền biểu quyết đã ký ","서명된 투표 권한 "],["Commit not verified","Chưa xác minh được commit","커밋 미검증"],["Open transaction details","Mở chi tiết giao dịch","거래 상세 열기"],["Copy address","Sao chép địa chỉ","주소 복사"],["Copied","Đã sao chép","복사됨"],["Copy unavailable","Chưa sao chép được","복사 불가"],["Time unavailable","Chưa có thời gian xác nhận","시간 미확인"],["Confirmed block #","Block xác nhận #","확정 블록 #"],["SELF TRANSFER","TỰ CHUYỂN","자기 지갑 간 이체"],["SEND","GỬI","송신"],["RECEIVE","NHẬN","수신"],["TRANSFER","CHUYỂN","송금"],["Sender","Người gửi","송신자"],["Recipient","Người nhận","수신자"],["TX fee: ","Phí TX: ","TX 수수료: "],["Not verified","Chưa xác minh","미검증"],["Fee payer: ","Ví trả phí: ","수수료 납부자: "],["Block hash","Mã hash block","블록 해시"],["Reading committed wallet transfers…","Đang đọc giao dịch đã xác nhận…","확정 지갑 송금 읽는 중…"],["Open or refresh to read confirmed transfers.","Mở hoặc tải lại để đọc giao dịch đã xác nhận.","확정 송금을 보려면 열거나 새로고침하세요."],["No matching transfers found. Search older records by TX hash.","Chưa tìm thấy giao dịch phù hợp. Tra giao dịch cũ bằng TX hash.","일치하는 송금이 없습니다. 이전 기록은 TX 해시로 조회하세요."],["History updated through block #","Lịch sử cập nhật đến block #","내역 갱신 블록 #"],["Older records: search TX hash.","Xem giao dịch cũ bằng TX hash.","이전 기록: TX 해시로 검색하세요."],["Enter a valid IBN wallet address.","Nhập địa chỉ ví IBN hợp lệ.","유효한 IBN 지갑 주소를 입력하세요."],["Transfer history unavailable; check PC API and try again.","Chưa đọc được lịch sử; kiểm tra API PC và thử lại.","송금 내역을 읽을 수 없습니다. PC API를 확인하고 다시 시도하세요."],["QR is not a valid Hybrid IBN address. Paste the address manually.","QR không phải địa chỉ IBN Hybrid hợp lệ. Hãy dán địa chỉ thủ công.","유효한 Hybrid IBN 주소 QR이 아닙니다. 주소를 직접 붙여넣으세요."],["Address scanned. Review recipient and amount before sending.","Đã quét địa chỉ. Kiểm tra người nhận và số tiền trước khi gửi.","주소를 스캔했습니다. 전송 전에 수신자와 금액을 확인하세요."],["Camera unavailable. Choose a QR image or paste address.","Camera không khả dụng. Chọn ảnh QR hoặc dán địa chỉ.","카메라를 사용할 수 없습니다. QR 이미지를 선택하거나 주소를 붙여넣으세요."],["Allow camera access to scan the recipient QR.","Cho phép camera để quét QR người nhận.","수신자 QR을 스캔하려면 카메라 접근을 허용하세요."],["Point the camera at an IBN Hybrid address QR.","Đưa camera vào QR địa chỉ IBN Hybrid.","IBN Hybrid 주소 QR에 카메라를 비추세요."],["Camera denied or unavailable. Choose a QR image or paste address.","Camera bị từ chối hoặc không khả dụng. Chọn ảnh QR hoặc dán địa chỉ.","카메라 접근이 거부되었거나 이용할 수 없습니다. QR 이미지 또는 주소를 사용하세요."],["Choose a PNG/JPEG/WebP image up to 8 MB.","Chọn ảnh PNG/JPEG/WebP tối đa 8 MB.","8MB 이하 PNG/JPEG/WebP 이미지를 선택하세요."],["No valid Hybrid address QR in image. Paste manually.","Ảnh không chứa QR địa chỉ Hybrid hợp lệ. Hãy dán thủ công.","이미지에 유효한 Hybrid 주소 QR이 없습니다. 직접 붙여넣으세요."],["Cannot read image. Paste address manually.","Không đọc được ảnh. Hãy dán địa chỉ thủ công.","이미지를 읽을 수 없습니다. 주소를 직접 붙여넣으세요."],["View block #","Xem block #","블록 보기 #"],["Details","Chi tiết","상세"],["Gross ","Thưởng gốc ","총보상 "],["Reserve fee ","Phí về quỹ ","준비금 수수료 "],["ACCEPTED • awaiting reward draw","CHẤP NHẬN • chờ block chốt thưởng","승인 • 보상 확정 대기 중"],["ACCEPTED • no reward in this draw","CHẤP NHẬN • không trúng lượt này","승인 • 이번 추첨 보상 없음"],["ACCEPTED • WON","CHẤP NHẬN • TRÚNG THƯỞNG","승인 • 당첨"],["DUPLICATE • committed failure","TRÙNG LẶP • blockchain từ chối trong block","중복 • 확정 실패"],["REJECTED • committed failure","TỪ CHỐI • trong block đã xác nhận","거부 • 확정 실패"],["NODE ACCEPTED TX • awaiting block confirmation","NODE NHẬN TX • chưa xác nhận block","노드 TX 승인 • 블록 확정 대기 중"],["REJECTED • CheckTx, not on-chain","TỪ CHỐI • CheckTx, chưa vào blockchain","거부 • CheckTx, 온체인 아님"],["DUPLICATE • CheckTx, not on-chain","TRÙNG LẶP • CheckTx, chưa vào blockchain","중복 • CheckTx, 온체인 아님"],["REJECTED • gateway before submission","TỪ CHỐI • cổng kết nối, chưa gửi blockchain","거부 • 제출 전 게이트웨이"],["DUPLICATE • gateway before submission","TRÙNG LẶP • cổng kết nối, chưa gửi blockchain","중복 • 제출 전 게이트웨이"],["EXPIRED • target passed without inclusion","HẾT HẠN • đã qua block mục tiêu, chưa được ghi","만료 • 대상 블록에 포함되지 않음"],["FINALIZED BLOCK • reward","BLOCK ĐÃ CHỐT • TRẢ THƯỞNG","확정 블록 • 보상 지급"],["FINALIZED BLOCK • no reward","BLOCK ĐÃ CHỐT • không trả thưởng","확정 블록 • 보상 없음"],["Chain indexed to #","Blockchain đã đối chiếu đến #","체인 인덱스 #"],[" • live, latest confirmed records"," • trực tiếp, dữ liệu xác nhận mới nhất"," • 실시간, 최신 확정 기록"],[" • index catching up"," • đang đồng bộ chỉ mục"," • 인덱스 동기화 중"],["Waiting for ledger API; no invented shares","Đang kết nối API sổ cái; không hiển thị share giả","원장 API 대기 중; 증명 데이터를 임의 생성하지 않음"],["Page ","Trang ","페이지 "],[" recorded attempts"," lần nộp đã ghi","건의 기록된 시도"],[" • historical view"," • đang xem lịch sử"," • 과거 기록"],["Waiting for rejection archive","Chờ chỉ mục từ chối","거부 내역 아카이브 대기 중"],["No recorded attempts in this category on this page.","Chưa có lần nộp nào đã ghi thuộc nhóm này trên trang này.","이 페이지의 해당 분류에 기록된 시도가 없습니다."],["No matching records in latest feed.","Chưa có bản ghi phù hợp trong luồng mới nhất.","최신 목록에 일치하는 기록이 없습니다."],["Waiting for confirmed data","Chờ dữ liệu xác nhận","확정 데이터 대기 중"],[" eligible proofs"," proof hợp lệ","개의 유효 증명"],["Winner: ","Ví trúng: ","당첨자: "],["Reward: 0.000000 IBN","Thưởng: 0.000000 IBN","보상: 0.000000 IBN"],["Gateway response time (not submitted): ","Giờ cổng kết nối phản hồi (chưa gửi): ","게이트웨이 응답 시간 (미제출): "],["Node response time (not a block): ","Giờ node phản hồi (chưa có block): ","노드 응답 시간 (블록 아님): "],["Target #","Block mục tiêu #","대상 #"],["Miner: ","Ví miner: ","채굴자: "],["Reward for this attempt: 0.000000 IBN","Thưởng lần nộp này: 0.000000 IBN","이번 시도 보상: 0.000000 IBN"],["This duplicate receives no reward; any earlier valid reward is unchanged.","Lần nộp trùng không được thưởng; không thay đổi thưởng proof hợp lệ trước đó.","이번 중복에는 보상이 없으며 이전 유효 보상은 변경되지 않습니다."],["Target passed; proof not found in the confirmed ledger.","Đã qua block mục tiêu; không có proof trong sổ cái đã xác nhận.","대상 블록이 지나갔으며 확정 원장에서 증명을 찾을 수 없습니다."],["Reason: ","Lý do: ","이유: "],["Confirmed ledger #","Sổ cái xác nhận #","확정 원장 #"],[" • index lag "," • chỉ mục chậm "," • 인덱스 지연 "],[" blocks"," block","개"],[" • last snapshot"," • mốc gần nhất"," • 최근 스냅샷"],["Awaiting confirmed ledger","Chờ sổ cái xác nhận","확정 원장 대기 중"],["Blockchain indexed through block ","Đã đối chiếu blockchain đến block ","블록체인 인덱스 완료 블록 "],[" • current"," • đã theo kịp"," • 최신 상태"],[" • syncing, totals below are partial"," • đang đồng bộ, số liệu dưới đây chưa đầy đủ"," • 동기화 중, 아래 합계는 일부 집계"],["Waiting for confirmed ledger","Chờ dữ liệu sổ cái đã xác nhận","확정 원장 대기 중"],["Committed failures: ","Từ chối trong block: ","확정 실패: "],[" • duplicate: "," • trùng: "," • 중복: "],[" | CheckTx rejects: "," | Node CheckTx từ chối: "," | CheckTx 거부: "],[" | Gateway rejects: "," | Cổng kết nối từ chối: "," | 게이트웨이 거부: "],[" | Expired: "," | Hết hạn: "," | 만료: "],["Committed rejected proofs: ","Proof bị từ chối trong block: ","확정 거부 증명: "],["Proof page ","Trang proof ","증명 페이지 "],[" • snapshot through #"," • dữ liệu đến block #"," • 스냅샷 블록 #"],[" • archived view, live counters above"," • đang xem lịch sử, số liệu phía trên vẫn trực tiếp"," • 과거 기록, 실시간 통계는 위에 표시"],["Page ","Trang ","페이지 "],["Finalized reward #","Block thưởng đã xác nhận #","확정 보상 #"],["ACCEPTED • awaiting draw","ĐÃ CHẤP NHẬN • chờ chốt block","승인 • 추첨 대기 중"],["ACCEPTED • no reward for this draw","ĐÃ CHẤP NHẬN • không trúng lượt này","승인 • 이번 추첨 보상 없음"],["ACCEPTED • WON","ĐÃ CHẤP NHẬN • TRÚNG THƯỞNG","승인 • 당첨"],["FAILED in committed block","BỊ TỪ CHỐI trong block đã xác nhận","확정 블록에서 실패"],["DUPLICATE in committed block","TRÙNG LẶP trong block đã xác nhận","확정 블록에서 중복"],["Proof inclusion #","Block nhận proof #","증명 포함 블록 #"],["Target #","Block cạnh tranh #","대상 #"],["Witness round-trip ","Dữ liệu truyền qua witness ","증인 왕복 데이터 "],["Proof speed after cap ","Tốc độ proof sau áp trần ","한도 적용 후 증명 속도 "],["Credited ","Tính thưởng ","보상 산정 "],["Fee ","Phí thu thưởng ","수수료 "],["Chain error: ","Blockchain từ chối: ","체인 오류: "],["Reward: 0.000000 IBN","Thưởng: 0.000000 IBN","보상: 0.000000 IBN"],["Reward: 0.000000 IBN","Thưởng: 0.000000 IBN","보상: 0.000000 IBN"],["Loading proof history","Đang tải lịch sử proof","증명 내역 불러오는 중"],["No indexed proof on this page yet.","Chưa có proof xác nhận trên trang này.","이 페이지에 인덱싱된 증명이 없습니다."],["Loading reward history","Đang tải lịch sử thưởng","보상 내역 불러오는 중"],["No indexed Auto-PoB reward on this page.","Chưa có thưởng Auto-PoB đã đối chiếu trên trang này.","이 페이지에 인덱싱된 Auto-PoB 보상이 없습니다."],["Finalized block #","Block đã chốt #","확정 블록 #"],[" • no reward"," • không trả thưởng"," • 보상 없음"],[" eligible proofs"," proof hợp lệ","개의 유효 증명"],["Winner: ","Ví trúng: ","당첨자: "],["Ledger unavailable, keep last confirmed values","Chưa kết nối chỉ mục, giữ số xác nhận cuối","원장을 읽을 수 없어 최근 확정값 유지"],["Archive unavailable","Chưa tải được lịch sử","아카이브 이용 불가"],["Archive unavailable","Chưa tải được lịch sử","아카이브 이용 불가"],["No confirmed Relay reward receipts loaded.","Chưa có biên nhận thưởng Relay đã xác nhận.","불러온 확정 릴레이 보상 영수증이 없습니다."],["REWARD RECEIVED","THƯỞNG ĐÃ NHẬN","보상 수령"],["Confirmed • Block ","Đã xác nhận • Block ","확정 • 블록 "],["Bonus ","Thưởng thêm ","추가 보상 "],["View confirmed block","Xem block xác nhận","확정 블록 보기"],["FAILED","THẤT BẠI","실패"],["CONFIRMED","ĐÃ XÁC NHẬN","확정됨"],["Mining proof fee: 0 IBN","Phí giao dịch proof: 0 IBN","채굴 증명 수수료: 0 IBN"],["Fee: ","Phí: ","수수료: "],[" • paid by this wallet"," • ví này trả"," • 이 지갑에서 납부"],[" • paid by another account"," • ví khác trả"," • 다른 계정에서 납부"],["Out ","Gửi ","출금 "],["In ","Nhận ","입금 "],["Look up transaction","Tra cứu giao dịch","거래 조회"],["History unavailable; try again.","Chưa đọc được lịch sử; thử lại.","내역 이용 불가; 다시 시도하세요."],["Wallet is busy. Try again shortly.","Ví đang xử lý, hãy thử lại sau.","지갑이 작업 중입니다. 잠시 후 다시 시도하세요."],["Reading live blockchain…","Đang đọc blockchain trực tiếp…","실시간 블록체인 읽는 중…"],["Pause Mining and wait for pending transactions before reloading.","Tạm dừng Mining và chờ giao dịch đang xử lý trước khi tải lại.","다시 불러오기 전에 채굴을 중지하고 대기 중인 거래를 확인하세요."],["Reload the app? You may need to unlock your wallet again.","Tải lại ứng dụng? Có thể cần mở khóa ví lại.","앱을 다시 불러올까요? 지갑 잠금 해제가 다시 필요할 수 있습니다."],["Loading application…","Đang tải lại ứng dụng…","앱 불러오는 중…"],["Transaction not found. A block hash is not a TX hash. Use a block height to list its TXs; do not resend automatically.","Chưa tìm thấy TX. Block hash không phải TX hash. Nhập chiều cao block để xem các TX; không tự gửi lại.","거래를 찾을 수 없습니다. 블록 해시는 TX 해시가 아닙니다. 블록 높이로 TX 목록을 확인하세요. 자동 재전송하지 마세요."],["Failed TX — no completed transfer credited.","TX thất bại — không ghi nhận chuyển tiền thành công.","TX 실패 — 확정 송금이 반영되지 않았습니다."],["No native wallet-to-wallet IBN transfer in this TX.","TX này không có chuyển/nhận IBN giữa ví.","이 TX에는 네이티브 IBN 지갑 간 송금이 없습니다."],["Block hash","Mã hash block","블록 해시"],["Fee: ","Phí: ","수수료: "],["Trusted tab session restored. Lock wallet when finished.","Đã phục hồi ví trên tab này. Khi dùng xong hãy khóa ví.","신뢰된 탭 세션 복원됨. 사용 후 지갑을 잠그세요."],["Idle","Chờ Mining","대기"],["Waiting for peer","Chờ kết nối","상대 연결 대기"],["Connecting","Đang kết nối","연결 중"],["Transferring","Đang truyền","전송 중"],["Awaiting confirmation","Chờ xác nhận","확인 대기 중"],["Completed","Hoàn tất","완료"],["Next relay pending","Chờ lượt tiếp theo","다음 릴레이 대기"],["Retrying","Chờ kết nối lại","재시도 중"],["Pilot full","Đủ lượt thử","테스트 용량 초과"],["Unavailable","Chưa kết nối","이용 불가"],["Send / receive","Gửi / nhận","송신 / 수신"],["Register provider","Đăng ký provider","제공자 등록"],["Open legacy mining cycle","Mở chu kỳ khai thác cũ","기존 채굴 주기 열기"],["Change legacy mining state","Đổi trạng thái mining cũ","기존 채굴 상태 변경"],["Start continuous mining","Bắt đầu khai thác liên tục","연속 채굴 시작"],["Pause / resume mining","Tạm dừng / tiếp tục mining","채굴 중지 / 재개"],["Verified mining proof","Bằng chứng mining đã xác minh","검증된 채굴 증명"],["Proof service settlement","Thanh toán dịch vụ proof","증명 서비스 정산"],["Open proof escrow","Mở ký quỹ proof","증명 에스크로 열기"],["Refund proof escrow","Hoàn ký quỹ proof","증명 에스크로 환불"],["No Internet connection.","Không có kết nối Internet.","인터넷 연결이 없습니다."],["The API did not respond in time. Try again.","API phản hồi quá thời gian. Hãy thử lại.","API 응답 시간이 초과되었습니다. 다시 시도하세요."],["No current verified block. Try again.","Chưa xác minh được block hiện tại. Hãy thử lại.","현재 검증된 블록이 없습니다. 다시 시도하세요."],["Unable to refresh verified data. Check connection and retry.","Chưa cập nhật được dữ liệu xác minh. Kiểm tra mạng rồi thử lại.","검증된 데이터를 갱신할 수 없습니다. 연결을 확인하고 다시 시도하세요."],["TEST ready.","Sẵn sàng TEST.","TEST 준비 완료."],["Hybrid not connected","Chưa kết nối Hybrid","Hybrid 연결 안 됨"],["Unlock to view the receiving address.","Mở ví để xem địa chỉ nhận.","입금 주소를 보려면 지갑을 잠금 해제하세요."],["Open your TEST wallet","Mở ví TEST của bạn","TEST 지갑을 열어 주세요"],["New wallet has no TEST IBN yet. Copy the receiving address.","Ví mới chưa được cấp IBN TEST. Sao chép địa chỉ để nhận.","새 지갑에는 TEST IBN이 없습니다. 입금 주소를 복사하세요."],["Hybrid wallet unlocked. All keys stay on this device.","Ví Hybrid đã mở khóa. Tất cả khóa chỉ nằm trên thiết bị.","Hybrid 지갑 잠금 해제됨. 모든 키는 이 기기에만 보관됩니다."],["Existing Hybrid TEST wallet found. Enter your password.","Đã tìm thấy ví Hybrid TEST. Nhập mật khẩu.","기존 Hybrid TEST 지갑을 찾았습니다. 비밀번호를 입력하세요."],["Create a new Hybrid TEST wallet or restore 24 words.","Tạo ví Hybrid TEST mới hoặc khôi phục 24 từ.","새 Hybrid TEST 지갑을 만들거나 복구 단어 24개를 입력하세요."],["Create a new 24-word wallet or restore a Hybrid wallet.","Tạo ví mới với 24 từ hoặc khôi phục ví Hybrid.","새 24단어 지갑을 만들거나 Hybrid 지갑을 복구하세요."],["Unlock the wallet first.","Mở khóa ví trước.","먼저 지갑을 잠금 해제하세요."],["Unlock first.","Mở khóa trước.","먼저 잠금을 해제하세요."],["Unlock to request data.","Mở khóa ví để yêu cầu.","데이터 요청을 하려면 잠금 해제하세요."],["Open the official IBN domain or TEST localhost.","Mở đúng tên miền IBN hoặc localhost TEST.","공식 IBN 도메인 또는 TEST localhost에서 열어 주세요."],["Node not responding.","Node không phản hồi.","노드가 응답하지 않습니다."],["Wrong blockchain! Transactions locked.","Sai mạng blockchain! Khóa chức năng giao dịch.","잘못된 블록체인입니다! 거래를 잠갔습니다."],["Hybrid node is out of sync or block is stale.","Node Hybrid chưa đồng bộ hoặc block đã cũ.","Hybrid 노드가 동기화되지 않았거나 블록이 오래되었습니다."],["Node address mismatch.","Địa chỉ node không khớp.","노드 주소가 일치하지 않습니다."],["Unknown transaction status. Look it up before retrying: ","TX chưa rõ trạng thái. Tra cứu trước khi gửi lại: ","거래 상태 미확인. 재시도 전에 조회하세요: "],["Previous request in progress. Please wait.","Đang xử lý yêu cầu trước, vui lòng chờ.","이전 요청 처리 중입니다. 기다려 주세요."],["An existing wallet is saved. Not overwriting.","Đã có ví lưu. Không ghi đè.","기존 지갑이 저장되어 있습니다. 덮어쓰지 않습니다."],["Passwords do not match.","Mật khẩu không khớp.","비밀번호가 일치하지 않습니다."],["New passwords do not match.","Mật khẩu mới không khớp.","새 비밀번호가 일치하지 않습니다."],["Recovered address mismatch.","Địa chỉ khôi phục không khớp.","복구된 주소가 일치하지 않습니다."],["Recovery words do not match the saved Hybrid address. Not overwriting.","24 từ không khớp địa chỉ ví Hybrid đã lưu. Không ghi đè.","복구 단어가 저장된 Hybrid 주소와 일치하지 않습니다. 덮어쓰지 않습니다."],["Incorrect recovery address.","Địa chỉ phục hồi sai.","잘못된 복구 주소입니다."],["Wallet is locked.","Ví đã khóa.","지갑이 잠겼습니다."],["Hybrid TEST receiving address copied.","Đã sao chép địa chỉ nhận Hybrid TEST.","Hybrid TEST 입금 주소를 복사했습니다."],["Wallet locked or transaction status unknown.","Ví khóa hoặc còn TX chưa rõ.","지갑이 잠겼거나 거래 상태가 미확인입니다."],["Invalid receiving address.","Địa chỉ nhận không hợp lệ.","유효하지 않은 입금 주소입니다."],["Submitting TX ","Đang gửi TX ","TX 제출 중 "],["Response transaction hash mismatch.","TX hash phản hồi không khớp.","응답의 거래 해시가 일치하지 않습니다."],["CheckTx rejected: ","CheckTx từ chối: ","CheckTx 거부: "],["Unknown transaction status.","Trạng thái TX chưa rõ.","거래 상태 미확인."],["Submitted to mempool, not yet confirmed. Look up TX hash: ","Đã gửi vào mempool. Chưa xác nhận block. Tra cứu TX hash: ","메모리풀에 제출했으며 아직 확정되지 않았습니다. TX 해시 조회: "],["Result unknown. Do not retry automatically. Look up TX hash: ","Chưa rõ kết quả. Không tự gửi lại. Tra cứu TX hash: ","결과 미확인. 자동으로 재시도하지 마세요. TX 해시 조회: "],["Enter a 64-character TX hash.","Nhập TX hash 64 ký tự.","64자리 TX 해시를 입력하세요."],["TX not found; do not retry automatically.","Chưa tìm thấy TX, không tự gửi lại.","TX를 찾을 수 없습니다. 자동으로 재시도하지 마세요."],["History address mismatch.","Địa chỉ lịch sử không khớp.","내역의 주소가 일치하지 않습니다."],["No transactions yet.","Chưa có giao dịch.","아직 거래가 없습니다."],["Enter block height.","Nhập chiều cao block.","블록 높이를 입력하세요."],["Network disconnected","Mất kết nối mạng","네트워크 연결 끊김"],["Checking on-chain proof. Only verified work earns rewards, not time.","Đang kiểm tra proof trên blockchain. Chỉ thưởng công việc đã được xác nhận, không thưởng theo đồng hồ.","온체인 증명을 확인합니다. 보상은 검증된 작업에만 지급되며 시간에는 지급되지 않습니다."],["Proof TEST ready. Rewards only for on-chain confirmed work.","Proof TEST đã sẵn sàng. Chỉ thưởng các công việc có xác nhận trên chain.","TEST 증명 준비 완료. 온체인 확정 작업만 보상합니다."],["Proof chain upgraded. TEST relay not enabled on PC.","Proof chain đã nâng cấp. Relay TEST chưa được bật trên PC.","증명 체인 업그레이드됨. PC에서 TEST 릴레이가 활성화되지 않았습니다."],["Proof upgrade pending; v0.3.1 TEST remains active.","Blockchain chưa nâng cấp proof; giữ nguyên v0.3.1 TEST.","증명 업그레이드 대기 중; v0.3.1 TEST가 계속 활성화되어 있습니다."],["TX rejected in block","TX bị từ chối tại block","블록에서 TX가 거부됨"],["TX status unknown. Look up the hash before another attempt.","TX chưa rõ. Tra cứu hash trước khi thao tác lại.","TX 상태를 알 수 없습니다. 다른 시도 전에 해시를 조회하세요."],["Wallet not ready or previous TX status unknown.","Ví không sẵn sàng, hoặc TX trước chưa rõ.","지갑이 준비되지 않았거나 이전 TX 상태가 미확인입니다."],["Waiting for block: ","Đang chờ block: ","블록 대기 중: "],["Relay not ready.","Relay chưa sẵn sàng.","릴레이 준비 안 됨."],["Start a 24-hour TEST mining cycle? Provider registration may require an additional TEST transaction fee.","Bắt đầu chu kỳ mining TEST 24 giờ? Nếu chưa đăng ký provider sẽ có thêm một giao dịch phí TEST.","24시간 TEST 채굴 주기를 시작할까요? 제공자 등록에 추가 TEST 수수료가 필요할 수 있습니다."],["24-hour cycle confirmed. Looking for real work.","Chu kỳ 24 giờ đã xác nhận. Đang tìm việc thật.","24시간 주기 확정. 실제 작업 탐색 중입니다."],["No active cycle","Chưa có chu kỳ","활성 주기 없음"],["Paused; cycle was not reset.","Đã tạm dừng, không đặt lại chu kỳ.","일시 중지됨; 주기는 초기화되지 않았습니다."],["Resumed; remaining time preserved.","Đã tiếp tục, giữ nguyên thời gian.","재개됨; 남은 시간이 유지됩니다."],["TEST funds not yet available.","Quỹ thử chưa mở.","아직 TEST 자금을 사용할 수 없습니다."],["Requested 0.2 IBN TEST. Wait for block confirmation before refreshing; do not retry.","Đã yêu cầu 0,2 IBN TEST. Đợi xác nhận block rồi cập nhật số dư, không gửi lại.","0.2 IBN TEST를 요청했습니다. 블록 확정 후 갱신하세요. 재시도하지 마세요."],["Data requested • ","Đã yêu cầu dữ liệu • ","데이터 요청함 • "],["Data verified and paid on-chain. Block ","Dữ liệu đã xác minh, blockchain đã thanh toán. Block ","데이터 검증 및 온체인 지급됨. 블록 "],["Data hash mismatch.","Hash dữ liệu không khớp.","데이터 해시가 일치하지 않습니다."],["Relayed ","Đã chuyển tiếp ","릴레이 완료 "],[" bytes; waiting for receiver confirmation."," bytes, chờ bên nhận xác nhận.","바이트; 수신자 확인 대기 중입니다."],["Received data hash mismatch.","Dữ liệu nhận sai hash.","수신 데이터 해시가 일치하지 않습니다."],["Received ","Đã nhận ","수신 완료 "],[" bytes verified by SHA256; awaiting blockchain."," bytes và xác minh SHA256. Đang chờ blockchain.","바이트 SHA256 확인됨; 블록체인 확정 대기 중입니다."],["No confirmed receipts.","Chưa có receipt đã xác nhận.","확정 영수증이 없습니다."],["Password must be 12–200 characters.","Mật khẩu cần từ 12 đến 200 ký tự.","비밀번호는 12–200자여야 합니다."],["Invalid wallet backup.","Bản sao ví không hợp lệ.","유효하지 않은 지갑 백업입니다."],["Invalid wallet backup format.","Bản sao ví không đúng định dạng.","유효하지 않은 지갑 백업 형식입니다."],["Incorrect password or modified wallet backup.","Mật khẩu sai hoặc bản sao ví bị thay đổi.","비밀번호가 틀렸거나 지갑 백업이 변경되었습니다."],["Exactly 24 BIP39 words required.","Cần đúng 24 từ BIP39.","BIP39 단어 정확히 24개가 필요합니다."],["Enter IBN with at most 6 decimal places.","Nhập số IBN tối đa 6 số lẻ.","IBN 금액은 최대 소수점 6자리까지 입력하세요."],["Invalid IBN amount.","Số IBN không hợp lệ.","유효하지 않은 IBN 금액입니다."],["Check balance, fee and network.","Kiểm tra số dư phí và mạng.","잔액, 수수료 및 네트워크를 확인하세요."],["Invalid node account.","Tài khoản node không hợp lệ.","유효하지 않은 노드 계정입니다."],["Wallet is locked.","Ví chưa mở khóa.","지갑이 잠겼습니다."],["Send ","Gửi ","보내기 "],[" to "," tới "," → "],["Fee ","Phí ","수수료 "],["• Received ","• Nhận ","• 수신 "],["Not enabled","Chưa bật","비활성화"],["Enabled","Đã bật","활성화"],["Request data when Proof Relay is ready.","Yêu cầu dữ liệu khi Proof Relay sẵn sàng.","증명 릴레이가 준비되면 데이터를 요청하세요."],["Wallet connected. Balance updated.","Ví đã kết nối. Số dư đã cập nhật.","지갑 연결됨. 잔액을 갱신했습니다."],["Reward confirmed on-chain • Block ","Blockchain đã xác nhận thưởng • Block ","온체인 보상 확정 • 블록 "],["Reading blocks…","Đang đọc các block…","블록 읽는 중…"],["Some blocks could not be read. Try again.","Không đọc đủ block. Có thể thử lại.","일부 블록을 읽지 못했습니다. 다시 시도하세요."],["Could not read saved profile.","Không thể đọc hồ sơ đã lưu.","저장된 프로필을 읽지 못했습니다."],["Profile saved locally on this device.","Hồ sơ đã lưu riêng trên thiết bị.","이 기기에 프로필이 저장되었습니다."],["Display name maximum 40 characters.","Tên tối đa 40 ký tự.","표시 이름은 최대 40자입니다."],["Invalid email.","Email không hợp lệ.","유효하지 않은 이메일입니다."],["Could not confirm saved profile.","Không xác nhận được hồ sơ đã lưu.","저장된 프로필을 확인하지 못했습니다."],["Wallet locked","Ví chưa mở khóa","지갑 잠김"],["Wallet changed in another tab. Not overwriting.","Ví đã thay đổi ở cửa sổ khác. Không ghi đè.","다른 탭에서 지갑이 변경되었습니다. 덮어쓰지 않습니다."],["Could not preserve the old encrypted backup.","Không giữ được bản mã hóa cũ.","이전 암호화 백업을 보존하지 못했습니다."],["Could not confirm saved wallet.","Không xác nhận được ví đã lưu.","저장된 지갑을 확인하지 못했습니다."],["Proof Relay TEST enabled","Proof Relay TEST đã mở","TEST 증명 릴레이 활성화"],["Proof Relay not enabled","Proof Relay chưa mở","증명 릴레이 비활성화"],["Connection not verified","Chưa xác minh kết nối","연결 미확인"],["Data refreshed; wallet remains unlocked.","Đã cập nhật dữ liệu; ví không bị khóa.","데이터 새로고침 완료; 지갑은 잠금 해제 상태입니다."],["Insufficient IBN TEST for amount and fee.","Không đủ IBN TEST cho số tiền và phí.","금액 및 수수료를 위한 IBN TEST가 부족합니다."],["Manual data requests disabled.","Yêu cầu dữ liệu thủ công đã tắt.","수동 데이터 요청이 비활성화되었습니다."],["Create a wallet with 24 words or restore a Hybrid wallet.","Tạo ví mới với 24 từ hoặc khôi phục ví Hybrid.","24개 단어로 새 지갑을 만들거나 Hybrid 지갑을 복구하세요."],["Checking on-chain proof. Only confirmed work earns rewards.","Đang kiểm tra proof trên blockchain. Chỉ thưởng công việc đã được xác nhận, không thưởng theo đồng hồ.","온체인 증명 확인 중. 확정 작업만 보상합니다."],["Waiting for blockchain state","Chờ đọc trạng thái blockchain","블록체인 상태를 기다리는 중"],["Waiting for confirmed blocks","Đang chờ block thật","확정 블록을 기다리는 중"],["Automatically refreshes about every 6 seconds in Network.","Cập nhật tự động ~6 giây/lần khi mở mục Mạng.","네트워크 화면에서 약 6초마다 자동 갱신됩니다."],["Requested 0.2 IBN TEST. Wait for confirmation, then refresh balance; do not resend.","Đã yêu cầu 0,2 IBN TEST. Đợi xác nhận block rồi cập nhật số dư, không gửi lại.","0.2 IBN TEST를 요청했습니다. 확정 후 잔액을 갱신하세요. 재전송하지 마세요."],["Wallet or blockchain is not ready.","Ví hoặc blockchain chưa sẵn sàng.","지갑 또는 블록체인이 준비되지 않았습니다."],["Insufficient IBN TEST to pay mining transaction fees.","Không đủ IBN TEST trả phí giao dịch mining.","채굴 거래 수수료를 지불할 IBN TEST가 부족합니다."],["Legacy 24-hour cycle confirmed.","Chu kỳ 24 giờ đã xác nhận. Đang tìm việc thật.","기존 24시간 주기 확정됨."],["Waiting for block: ","Đang chờ block: ","블록 대기 중: "],["Paused; cycle unchanged.","Đã tạm dừng, không đặt lại chu kỳ.","일시 중지됨; 주기는 변경되지 않았습니다."],["Auto-PoB not activated","Auto-PoB chưa kích hoạt","Auto-PoB 미활성화"],["Legacy cycle remaining","Chu kỳ cũ còn lại","기존 주기 남은 시간"],["Wallet connected. Balance verified on-chain.","Ví đã kết nối. Số dư xác nhận trên blockchain.","지갑 연결됨. 블록체인에서 잔액을 확인했습니다."],["New wallet: press Start Mining to register from zero IBN. No funding required.","Ví mới: bấm Bắt đầu Mining để đăng ký từ 0 IBN. Không cần nạp IBN.","새 지갑: 채굴을 눌러 0 IBN부터 등록하세요. 입금할 필요가 없습니다."],["Accepted • target #","Đã nhận • mục tiêu #","승인 • 대상 #"],["Pending • target #","Đang chờ • mục tiêu #","대기 • 대상 #"],["CONFIRMED at block ","ĐÃ XÁC NHẬN ","확정 블록 "],["FAILED at block ","THẤT BẠI tại block ","실패 블록 "],["Recent accepted proof","Có proof gần đây","최근 승인 증명"],["No vote recorded","Chưa ghi nhận chữ ký","투표 기록 없음"],["CONFIRMED TRANSFER","CHUYỂN/NHẬN ĐÃ XÁC NHẬN","확정 송금"],["FAILED TRANSACTION","GIAO DỊCH THẤT BẠI","실패 거래"],["Updated • Block #","Đã cập nhật • Block #","갱신 완료 • 블록 #"],["API request failed (HTTP ","Không đọc được API (HTTP ","API 요청 실패 (HTTP "],["Mining","Mining","채굴"],["No connect","Chưa kết nối","연결 없음"],["Block #","Block #","블록 #"],["Block ","Block ","블록 "],[" • Block "," • Block "," • 블록 "],["Mining Auto-PoB","Mining Auto-PoB","Auto-PoB 채굴"],["IBN Wallet","Ví IBN","IBN 지갑"],["Time unavailable","Chưa có thời gian xác nhận","시간 미확인"],["No confirmed transactions yet.","Chưa có giao dịch xác nhận.","아직 확정된 거래가 없습니다."],["Wallet or chain not ready.","Ví hoặc blockchain chưa sẵn sàng.","지갑 또는 체인이 준비되지 않았습니다."],["Insufficient IBN TEST for mining transaction fees.","Không đủ IBN TEST trả phí giao dịch mining.","채굴 거래 수수료를 위한 IBN TEST가 부족합니다."],["Start TEST mining for 24 hours? Register provider + open cycle: 0.04 IBN total fees.","Bắt đầu mining TEST 24 giờ? Đăng ký provider + mở chu kỳ: tổng phí 0,04 IBN.","TEST 채굴을 24시간 시작할까요? 제공자 등록 및 주기 시작: 총 수수료 0.04 IBN."],["Start TEST mining for 24 hours? Open cycle: 0.02 IBN fee.","Bắt đầu mining TEST 24 giờ? Mở chu kỳ: phí 0,02 IBN.","TEST 채굴을 24시간 시작할까요? 주기 시작 수수료 0.02 IBN."]];
const IBN_UI_MAP={en:new Map(),vi:new Map(),ko:new Map()};
for(const [en,vi,ko] of IBN_LANG_PAIRS){
 for(const x of [en,vi,ko]){if(typeof x!=='string'||!x)continue;
  if(!IBN_UI_MAP.en.has(x))IBN_UI_MAP.en.set(x,en);
  if(!IBN_UI_MAP.vi.has(x))IBN_UI_MAP.vi.set(x,vi);
  if(!IBN_UI_MAP.ko.has(x))IBN_UI_MAP.ko.set(x,ko);
 }
}
for(const [en,ko] of Object.entries(IBN_KO)){IBN_UI_MAP.ko.set(en,ko);if(!IBN_UI_MAP.en.has(ko))IBN_UI_MAP.en.set(ko,en)}
// Long label/prefix replacements are presentation only. Do not translate address/hash or numeric values.
const IBN_UI_FRAGS=Object.fromEntries(Object.keys(IBN_UI_MAP).map(lang=>[lang,[...IBN_UI_MAP[lang]].filter(([x,y])=>x!==y&&x.trim().length>=5&&(/[\s:•#…]/.test(x)||/[^\x00-\x7f]/.test(x))).sort((a,b)=>b[0].length-a[0].length)]));
function ibnLocale(number=false){return Er==='ko'?'ko-KR':Er==='en'?(number?'en-US':'en-GB'):'vi-VN'}
const IBN_FRAG_PAT=Object.fromEntries(Object.keys(IBN_UI_FRAGS).map(lang=>{
 const source=IBN_UI_FRAGS[lang].filter(([a])=>lang==="en"?/[^\x00-\x7f]/.test(a):lang==="ko"? !/[가-힣]/.test(a):true);
 return [lang,source.length?new RegExp(source.map(([a])=>a.replace(/[.*+?^$\x7b\x7d()|[\]\\]/g,"\\$&")).join("|"),"g"):null];
}));
function ibnTranslateUI(value,lang=Er){
 const t=String(value),dict=IBN_UI_MAP[lang];
 if(!dict||!t||/^ibn1[a-z0-9]{20,}$/i.test(t)||/^[a-f0-9]{32,}$/i.test(t)||/^[\d.,]+(?:\s+(?:IBN|[KMGTP]i?B|B|[kMGT]?bps))?$/.test(t))return t;
 // The original English and Vietnamese rendered strings have priority; do not
 // re-translate an already-localized phrase into a similar but different label.
 if(lang==='en'&&!/[À-ỹĐđ가-힣]/.test(t)&&!Object.prototype.hasOwnProperty.call(hc,t))return t;
 if(lang==='vi'&&/[À-ỹĐđ]/.test(t)&&!/[가-힣]/.test(t))return t;
 if(dict.has(t))return dict.get(t);
 let r=t;
 if(lang==='en'||lang==='ko'){if(Object.prototype.hasOwnProperty.call(hc,r))r=hc[r];else for(const k of Object.keys(hc).sort((a,b)=>b.length-a.length))if(k.length>=5&&r.includes(k))r=r.split(k).join(hc[k]);if(dict.has(r))return dict.get(r)}
 // One longest-match substitution pass prevents cascaded translation.
 const re=IBN_FRAG_PAT[lang];return re?r.replace(re,x=>dict.get(x)??x):r;
}
function ibnGlobalText(en,vi){if(Er==='en')return en;if(Er==='vi')return vi;const r=ibnTranslateUI(en,'ko');return r!==String(en)?r:ibnTranslateUI(vi,'ko')}

function pi(e){return ibnTranslateUI(e,Er)}function hi(e,t){let n=Pe(e);n&&(pc.set(e,String(t)),n.textContent=pi(t))}var M2={cycleRemain:"dash-cycle",earnedProof:"dash-earned",cycleJobs:"dash-jobs",height:"dash-height",relayIndicator:"dash-relay"};function pe(e,t){if(hi(e,t),M2[e]&&(hi(M2[e],t),e==="relayIndicator"&&(Pe("dash-relay").dataset.online=Pe("relayIndicator").dataset.online)),e==="address"){let n=String(t),r=/^ibn1[a-z0-9]{58}$/.test(n);hi("dash-address",r?n.slice(0,13)+"\u2026"+n.slice(-8):"M\u1EDF v\xED TEST c\u1EE7a b\u1EA1n"),Pe("homeOpen").hidden=r}}function P2(){document.documentElement.lang=Er;if(typeof explorerLanguage==="function")try{explorerLanguage()}catch{}for(let n of document.querySelectorAll("[data-en-aria]"))n.setAttribute("aria-label",Er==="ko"?(n.dataset.koAria||n.dataset.enAria):Er==="en"?n.dataset.enAria:n.dataset.viAria);for(let[e,t]of C2)e.id&&pc.has(e.id)||(e.textContent=Er==="ko"?(e.dataset.ko||e.dataset.en):Er==="en"?e.dataset.en:t);for(let[e,t]of L2)e.placeholder=Er==="ko"?(e.dataset.koPlaceholder||e.dataset.enPlaceholder):Er==="en"?e.dataset.enPlaceholder:t;for(let[e,t]of pc)e!=="profile-title"&&e!=="welcome-name"&&(Pe(e).textContent=pi(t));if(typeof uxRenderHistory==="function"&&typeof uxHistory!=="undefined"&&uxHistory){uxRenderHistory();let q=Oe("receive-qr");hi("toggle-qr",q.hidden?autoText("Show QR code","Hiện mã QR"):autoText("Hide QR code","Ẩn mã QR"))}if(typeof autoState!=="undefined"&&autoReady){autoPaint(autoState);if(typeof ledgerData!=="undefined")ledgerPaint()}try{if(typeof profilePaint==="function"){profilePaint();onboardingPaint(onboardingView)}if(witnessModeHealth)renderWitnessMode(witnessModeHealth);renderStage(stageHealth);refreshFeeCopy();renderActiveMinerCount(stageHealth);renderTransfers("send");renderTransfers("receive");renderTransfers("explorer");renderLiveHead();rtcPilotPaint();monitorRender()}catch{}}function lc(){document.documentElement.dataset.theme=xr==="system"?matchMedia("(prefers-color-scheme: dark)").matches?"dark":"light":xr,Pe("theme").textContent=document.documentElement.dataset.theme==="dark"?"\u2600":"\u263E",Pe("theme-select").value=xr}function $d(e,t){if(["home","wallet","mining","network","settings"].includes(e)){if(typeof qrEpoch!=="undefined"&&(e!=="wallet"||t&&t!=="send-card"))qrStop();Xd();for(let n of document.querySelectorAll("[data-view]"))n.hidden=n.dataset.view!==e;for(let n of document.querySelectorAll(".bottomnav [data-go]"))n.dataset.go===e?n.setAttribute("aria-current","page"):n.removeAttribute("aria-current");if(e!=="wallet"&&uxQR(""),e==="wallet"&&walletPane(t),window.scrollTo({top:0,left:0,behavior:"instant"}),t){let n=Pe(t);e==="wallet"&&t!=="swap-card"&&(!Pe("locked").hidden||!n||n.closest("[hidden]"))&&(n=Pe("locked")),n&&!n.closest("[hidden]")&&requestAnimationFrame(()=>n.scrollIntoView({block:"start",behavior:"instant"}))}}}function D2({hideSecrets:e,lock:t}){Xd=e,R2=t,Er=["vi","en","ko"].includes(U2("ibn-hybrid-language"))?U2("ibn-hybrid-language"):"en";let n=U2("ibn-hybrid-theme");xr=["light","dark","system"].includes(n)?n:"system";for(let r of document.querySelectorAll("[data-en]"))C2.set(r,r.dataset.vi??r.textContent);for(let r of document.querySelectorAll("[data-en-placeholder]"))L2.set(r,r.dataset.viPlaceholder??r.placeholder);for(let r of document.querySelectorAll("[data-go]"))r.addEventListener("click",()=>$d(r.dataset.go,r.dataset.target));Pe("theme").onclick=()=>{xr=document.documentElement.dataset.theme==="dark"?"light":"dark",Gd("ibn-hybrid-theme",xr),lc()},Pe("theme-select").onchange=()=>{xr=Pe("theme-select").value,Gd("ibn-hybrid-theme",xr),lc()},matchMedia("(prefers-color-scheme: dark)").addEventListener?.("change",()=>{xr==="system"&&lc()}),Pe("language-select").value=Er,Pe("language-select").onchange=()=>{Er=["vi","en","ko"].includes(Pe("language-select").value)?Pe("language-select").value:"en",Gd("ibn-hybrid-language",Er),P2()},Pe("settingsLock").onclick=()=>{R2(),$d("wallet","locked")},Pe("secret-details").ontoggle=()=>{Pe("secret-details").open||Xd()},P2(),lc(),$d("home")}var el=new TextEncoder,i3=new TextDecoder,Zd=e=>btoa(String.fromCharCode(...e)),Yd=e=>Uint8Array.from(atob(e),t=>t.charCodeAt(0)),Qd=e=>"ibn-hybrid-profile-v1:"+e,tl=e=>el.encode("IBN-HYBRID-PROFILE-TEST-V1|"+e);async function F2(e,t){let n=el.encode(e.mnemonic);try{let r=await crypto.subtle.importKey("raw",n,"HKDF",!1,["deriveKey"]);return await crypto.subtle.deriveKey({name:"HKDF",hash:"SHA-256",salt:t,info:tl(e.address)},r,{name:"AES-GCM",length:256},!1,["encrypt","decrypt"])}finally{n.fill(0)}}async function s3(e,t){let n=crypto.getRandomValues(new Uint8Array(16)),r=crypto.getRandomValues(new Uint8Array(12)),o=await F2(e,n),i=el.encode(JSON.stringify(t));try{let s=await crypto.subtle.encrypt({name:"AES-GCM",iv:r,additionalData:tl(e.address)},o,i);return JSON.stringify({v:1,salt:Zd(n),iv:Zd(r),data:Zd(new Uint8Array(s))})}finally{i.fill(0)}}async function a3(e,t){if(!t)return{name:"",email:""};if(t.length>4096)throw Error("Invalid encrypted profile");let n=JSON.parse(t);if(n.v!==1)throw Error("Invalid profile version");let r=Yd(n.salt),o=Yd(n.iv),i=Yd(n.data);if(r.length!==16||o.length!==12||i.length>2048)throw Error("Invalid profile");let s=await F2(e,r),a=await crypto.subtle.decrypt({name:"AES-GCM",iv:o,additionalData:tl(e.address)},s,i);try{let c=JSON.parse(i3.decode(a));if(typeof c.name!="string"||typeof c.email!="string"||c.name.length>40||c.email.length>254)throw Error("Invalid profile");return c}finally{new Uint8Array(a).fill(0)}}function Wd(e){Pe("profile-form").hidden=!1,Pe("profile-locked").hidden=!0,Pe("profile-name").value=e.name,Pe("profile-email").value=e.email,Pe("profile-title").textContent=e.name||"IBN Wallet",Pe("welcome-name").textContent=e.name?", "+e.name:""}function q2(){Pe("profile-form").hidden=!0,Pe("profile-locked").hidden=!1,Pe("profile-name").value=Pe("profile-email").value="",Pe("profile-title").textContent="IBN Wallet",Pe("welcome-name").textContent="",hi("profile-status",""),Pe("settingsLock").disabled=!0}async function H2(e,t){Pe("settingsLock").disabled=!1;try{let n=await a3(e,localStorage.getItem(Qd(e.address)));t()&&Wd(n)}catch{t()&&(Wd({name:"",email:""}),hi("profile-status","Kh\xF4ng th\u1EC3 \u0111\u1ECDc h\u1ED3 s\u01A1 \u0111\xE3 l\u01B0u."))}}async function j2(e,t){if(!e)throw Error("M\u1EDF kh\xF3a v\xED tr\u01B0\u1EDBc.");let n=Pe("profile-name").value.normalize("NFC").trim(),r=Pe("profile-email").value.trim();if(n.length>40||/[\p{Cc}\p{Cf}]/u.test(n))throw Error("T\xEAn t\u1ED1i \u0111a 40 k\xFD t\u1EF1.");if(r&&(r.length>254||!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(r)))throw Error("Email kh\xF4ng h\u1EE3p l\u1EC7.");let o=await s3(e,{name:n,email:r});if(t()){if(localStorage.setItem(Qd(e.address),o),localStorage.getItem(Qd(e.address))!==o)throw Error("Kh\xF4ng x\xE1c nh\u1EADn \u0111\u01B0\u1EE3c h\u1ED3 s\u01A1 \u0111\xE3 l\u01B0u.");Wd({name:n,email:r}),hi("profile-status","H\u1ED3 s\u01A1 \u0111\xE3 l\u01B0u ri\xEAng tr\xEAn thi\u1EBFt b\u1ECB.")}}function K2(e){let t=Pe("recentBlockList");pc.delete("recentBlockList"),t.replaceChildren();for(let n of e){let r=document.createElement("button");r.className="block-row";let o=document.createElement("strong");o.textContent="#"+n.height+" \xB7 "+(n.txs??"\u2014")+" TX";let i=document.createElement("small"),s=new Date(n.time);i.textContent=Number.isNaN(s.valueOf())?"\u2014":s.toLocaleTimeString(ibnLocale(),{hour:"2-digit",minute:"2-digit",second:"2-digit"}),r.append(o,i),r.addEventListener("click",()=>{Pe("blockHeight").value=String(n.height),Pe("block").click()}),t.append(r)}}var Oe=e=>document.getElementById(e),bc=location.origin==="https://ibn.atncrypto.com",al=location.origin==="http://127.0.0.1:8780"||location.origin==="http://localhost:8780",c3=bc?"https://api-ibn.atncrypto.com/v03":"http://127.0.0.1:8767",Yt="ibn-consensus-v031-hybrid-wallet-v1",cl=Yt+":address",nl=Yt+":previous",be=null,nr=!1,et=0,il=null,ln=null,po="",yi=null,yc=!1,St=null,yo=0,mi=0,mc="";
const IBN_VAULT_BASE=Yt,IBN_PROFILE_PREFIX=IBN_VAULT_BASE+":profile:",IBN_PROFILE_ACTIVE=IBN_VAULT_BASE+":active-slot";
function validProfileSlot(k){return k===IBN_VAULT_BASE||typeof k==="string"&&k.startsWith(IBN_PROFILE_PREFIX)&&/^[0-9a-f]{32}$/.test(k.slice(IBN_PROFILE_PREFIX.length))}
function savedProfileSlots(){let slots=[];if(localStorage.getItem(IBN_VAULT_BASE))slots.push(IBN_VAULT_BASE);for(let i=0;i<localStorage.length;i++){let k=localStorage.key(i);if(k!==IBN_VAULT_BASE&&validProfileSlot(k)&&localStorage.getItem(k))slots.push(k)}return slots}
function useProfileSlot(k){if(!validProfileSlot(k))throw Error("Invalid wallet slot");Yt=k;cl=k+":address";nl=k+":previous"}
function saveProfileSelection(){try{sessionStorage.setItem(IBN_PROFILE_ACTIVE,Yt)}catch{}try{localStorage.setItem(IBN_PROFILE_ACTIVE,Yt)}catch{}}
function loadProfileSelection(){try{let k=sessionStorage.getItem(IBN_PROFILE_ACTIVE)||localStorage.getItem(IBN_PROFILE_ACTIVE);if(validProfileSlot(k)&&localStorage.getItem(k)){useProfileSlot(k);return}let slots=savedProfileSlots();if(slots.length)useProfileSlot(slots[0])}catch{}}
let onboardingView="choice";
let restoreFlow={revision:0,timer:null,preview:null,confirmed:false,phase:"empty",error:""};
function restoreWordsCount(){const s=jt("words").normalize("NFKD").trim();return s?s.split(/\s+/).length:0}
function restoreIdentityCurrent(p=restoreFlow.preview){return !!p&&p.revision===restoreFlow.revision&&p.epoch===et&&p.slot===Yt&&p.vault===localStorage.getItem(Yt)}
function restoreAddressMatches(p=restoreFlow.preview){
 if(!restoreIdentityCurrent(p))return false;
 const old=localStorage.getItem(cl)||jt("expected").trim(),expected=jt("expected").trim();
 return (!p.vault||!!old&&old===p.address)&&(!expected||expected===p.address)
}
function restorePasswordValid(){const p=jt("newPass"),q=jt("newConfirm");return p.length>=12&&p.length<=200&&q===p}
function restoreCanSubmit(){return onboardingView==="restore"&&restoreFlow.confirmed&&restoreAddressMatches()&&restorePasswordValid()}
function restoreRender(){
 const x=restoreFlow,p=restoreIdentityCurrent()?x.preview:null,ok=!!p&&restoreAddressMatches(p),count=restoreWordsCount();
 Oe("restore-check").disabled=nr||count!==24||x.phase==="checking";
 Oe("restore-preview-box").hidden=!p;
 Oe("restore-derived-address").textContent=p?.address||"";
 Oe("restore-confirm-address").hidden=x.confirmed&&ok;
 Oe("restore-confirm-address").disabled=nr||!ok;
 Oe("restore-password-stage").hidden=!(x.confirmed&&ok);
 Oe("restore").disabled=nr||!restoreCanSubmit();
 let msg=x.phase==="checking"?autoText("Checking the 24 words on this device…","Đang kiểm tra 24 từ trên thiết bị…"):x.phase==="invalid"?autoText("Invalid 24 recovery words or checksum. Check spelling and order.","24 từ hoặc mã kiểm tra không hợp lệ. Hãy kiểm tra chính tả và thứ tự."):x.phase==="error"?autoText("Cannot check this wallet here. Open the official IBN HTTPS page and retry.","Chưa thể kiểm tra ví. Mở đúng trang IBN HTTPS rồi thử lại."):p?ok?autoText("Address derived locally. Confirm it is your existing wallet.","Đã xác định địa chỉ ví trên thiết bị. Hãy xác nhận đúng ví của bạn."):autoText("Address does not match the saved or entered address. Recovery is blocked.","Địa chỉ không trùng ví đã lưu hoặc địa chỉ đối chiếu. Không thể khôi phục."):autoText("Recovery words: ","Số từ đã nhập: ")+count+"/24";
 Oe("restore-preview-status").textContent=msg;
 const a=jt("newPass"),b=jt("newConfirm");
 Oe("restore-password-status").textContent=x.error||(!a&&!b?"":a.length<12||a.length>200?autoText("Use 12–200 characters.","Mật khẩu cần 12–200 ký tự."):a!==b?autoText("Passwords do not match.","Hai mật khẩu chưa khớp."):autoText("Passwords match.","Hai mật khẩu đã khớp."));
}
function restoreReset(clearWords=false){
 clearTimeout(restoreFlow.timer);restoreFlow.timer=null;restoreFlow.revision++;restoreFlow.preview=null;restoreFlow.confirmed=false;restoreFlow.phase="empty";restoreFlow.error="";
 if(clearWords)fl(["words","expected"]);fl(["newPass","newConfirm"]);restoreRender()
}
function restoreSchedule(){restoreReset();if(restoreWordsCount()===24){const rev=restoreFlow.revision;restoreFlow.timer=setTimeout(()=>{if(rev===restoreFlow.revision)void restorePreviewRun()},350)}}
async function restorePreviewRun(){
 if(nr||onboardingView!=="restore"||restoreWordsCount()!==24)return;
 clearTimeout(restoreFlow.timer);restoreFlow.timer=null;const raw=jt("words"),rev=++restoreFlow.revision,epoch=et,slot=Yt,vault=localStorage.getItem(Yt);
 restoreFlow.preview=null;restoreFlow.confirmed=false;restoreFlow.phase="checking";restoreFlow.error="";fl(["newPass","newConfirm"]);restoreRender();
 let derived=null;const current=()=>rev===restoreFlow.revision&&epoch===et&&slot===Yt&&vault===localStorage.getItem(Yt)&&jt("words")===raw&&onboardingView==="restore";
 try{let normalized;try{normalized=Fd(raw)}catch{if(current())restoreFlow.phase="invalid";return}V2();derived=await uc(normalized);if(!current())return;restoreFlow.preview={address:derived.address,revision:rev,epoch,slot,vault};restoreFlow.phase="ready"}
 catch{if(current())restoreFlow.phase="error"}finally{if(derived)li(derived);if(current())restoreRender()}
}
function restoreExpectedChanged(){restoreFlow.confirmed=false;restoreFlow.error="";fl(["newPass","newConfirm"]);restoreRender()}
function restoreConfirmAddress(){if(nr||onboardingView!=="restore"||!restoreAddressMatches())return;restoreFlow.confirmed=true;restoreFlow.error="";restoreRender();Oe("newPass").focus()}
async function restoreSubmit(epoch){
 let r=null;const p=restoreFlow.preview,t=localStorage.getItem(Yt),n=jt("newPass");restoreFlow.error="";
 const still=()=>epoch===et&&restoreFlow.preview===p&&restoreCanSubmit()&&t===localStorage.getItem(Yt)&&jt("newPass")===n&&jt("newConfirm")===n;
 try{
  if(!still())throw Error(autoText("Verify and confirm your wallet address first, then enter matching passwords.","Hãy kiểm tra và xác nhận đúng địa chỉ ví rồi nhập hai mật khẩu khớp nhau."));
  r=await uc(Fd(jt("words")));
  if(!still()||r.address!==p.address)throw Error(autoText("Recovery words or wallet selection changed. Verify again.","Từ khôi phục hoặc ví đã thay đổi. Hãy kiểm tra lại."));
  let o=localStorage.getItem(cl)||jt("expected").trim();if(t&&(!o||o!==r.address))throw Error(autoText("Saved wallet address mismatch. No overwrite.","Địa chỉ ví đã lưu không khớp. Không ghi đè."));
  if(jt("expected").trim()&&jt("expected").trim()!==r.address)throw Error(autoText("Recovery address mismatch.","Địa chỉ khôi phục không khớp."));
  Oe("restore-password-status").textContent=autoText("Saving your encrypted wallet…","Đang lưu ví mã hóa…");
  let i=await Vd(r.mnemonic,r.address,n);if(!still())throw Error(autoText("Recovery changed before saving. Verify again.","Dữ liệu thay đổi trước khi lưu. Hãy kiểm tra lại."));
  await J2(t,i,r,epoch,true);await ll(r,epoch);restoreReset(true)
 }catch(err){restoreFlow.error=loginMessage(err)||autoText("Recovery failed. No new wallet was created.","Khôi phục chưa thành công. Không tạo ví mới.");throw err}
 finally{if(r&&be!==r)li(r);if(localStorage.getItem(Yt)&&localStorage.getItem(Yt)!==t&&!be){restoreReset(true);onboardingPaint("unlock")}}
}
function onboardingPaint(mode=null,focus=false){let saved=!!localStorage.getItem(Yt);mode=mode||(saved?"unlock":"choice");if(saved&&mode==="create")mode="unlock";if(!saved&&mode==="unlock")mode="choice";const was=onboardingView;onboardingView=mode;if(was!==mode&&(was==="restore"||mode==="restore"))restoreReset(true);
 Oe("wallet-choice").hidden=mode!=="choice";Oe("wallet-password-panel").hidden=mode!=="unlock"&&mode!=="create";Oe("wallet-restore-panel").hidden=mode!=="restore";
 Oe("create").hidden=mode!=="create";Oe("unlock").hidden=mode!=="unlock";Oe("confirmLabel").hidden=mode!=="create";Oe("onboard-recover").hidden=mode!=="unlock";Oe("onboard-back").hidden=!(mode==="restore"||mode==="create");Oe("pass").autocomplete=mode==="unlock"?"current-password":"new-password";
 hi("onboard-password-title",mode==="create"?autoText("Create new wallet","Tạo ví mới"):autoText("Unlock saved wallet","Mở khóa ví đã lưu"));
 hi("onboard-local-note",mode==="create"?autoText("Choose a local password. This creates a new address, not your existing wallet.","Chọn mật khẩu cục bộ. Thao tác này tạo địa chỉ mới, không phải ví cũ."):autoText("Your password unlocks the encrypted wallet on this device only.","Mật khẩu chỉ mở ví đã mã hóa lưu trên thiết bị này."));
 hi("vaultInfo",saved?autoText("This device has a saved encrypted Hybrid wallet.","Thiết bị này đã lưu ví Hybrid mã hóa."):autoText("Choose how to open your wallet.","Chọn cách mở ví của bạn."));
 if(mode==="restore")restoreRender();if(focus)Oe(mode==="choice"?"onboard-existing":mode==="restore"?"words":"pass").focus();
}
function onboardingChoose(mode){if(nr||sessionRestoring||autoBusy)return;walletDeleteReset();fl(["pass","confirm","words","expected","newPass","newConfirm"]);restoreReset();onboardingPaint(mode,true)}
// V16.15.6: delete only the selected encrypted local wallet, never an on-chain account.
let walletDeleteFlow=null,walletDeleteBusy=false;
// A deliberate hold reveals the selected local-wallet confirmation.
let walletHoldTimer=null,walletHoldStart=null;
function walletHoldCancel(){if(walletHoldTimer!==null)clearTimeout(walletHoldTimer);walletHoldTimer=null;walletHoldStart=null}
function walletHoldBegin(event){
 if(event.button!==0||walletDeleteBusy||be||Oe("wallet-delete-open").disabled)return;
 event.preventDefault?.();walletHoldCancel();const slot=Yt;
 walletHoldStart={x:event.clientX,y:event.clientY,slot};
 try{event.currentTarget.setPointerCapture(event.pointerId)}catch{}
 walletHoldTimer=setTimeout(()=>{
  const ok=walletHoldStart?.slot===slot&&Yt===slot;walletHoldCancel();
  if(ok)walletDeleteOpen()
 },800)
}
function walletHoldMove(event){if(walletHoldStart&&Math.hypot(event.clientX-walletHoldStart.x,event.clientY-walletHoldStart.y)>12)walletHoldCancel()}

function walletDeleteReset(){
 walletHoldCancel();walletDeleteFlow=null;Oe("wallet-delete-panel").hidden=true;Oe("wallet-delete-address").textContent="";
 Oe("wallet-delete-confirm").disabled=true;
}
function walletDeletePaint(){
 const saved=!!localStorage.getItem(Yt)&&validProfileSlot(Yt)&&!be;
 Oe("wallet-delete-open").hidden=!saved;
 Oe("wallet-delete-open").disabled=walletDeleteBusy;
 if(walletDeleteFlow&&(!saved||walletDeleteFlow.slot!==Yt||walletDeleteFlow.vault!==localStorage.getItem(Yt)))walletDeleteReset();
 Oe("wallet-delete-confirm").disabled=walletDeleteBusy||!walletDeleteFlow;
}
function walletDeleteMessage(en,vi){hi("wallet-delete-result",autoText(en,vi))}
function walletDeleteOpen(){
 if(nr||autoBusy||sessionRestoring||walletDeleteBusy||be)return;
 try{
  V2();let slot=Yt,vault=localStorage.getItem(slot),address=localStorage.getItem(slot+":address");
  if(!validProfileSlot(slot)||!vault||!ui(address,true))throw Error(autoText("Unlock and lock this wallet once before removing it.","Hãy mở khóa rồi khóa lại ví này trước khi xóa."));
  walletDeleteReset();walletDeleteFlow={slot,vault,address,epoch:et};
  Oe("wallet-delete-address").textContent=address;Oe("wallet-delete-panel").hidden=false;
  walletDeleteMessage("","");walletDeletePaint();Oe("wallet-delete-confirm").focus();
 }catch(e){hi("wallet-delete-result",e.message)}
}
function walletDeleteCurrent(f){
 return walletDeleteFlow===f&&!be&&et===f.epoch&&Yt===f.slot&&validProfileSlot(f.slot)&&
  localStorage.getItem(f.slot)===f.vault&&localStorage.getItem(f.slot+":address")===f.address&&f.confirmed===true;
}
function walletDeletePending(address){
 // Never erase an unresolved transfer or mining proof; it must be reconciled first.
 return localStorage.getItem(IBN_VAULT_BASE+":pending:"+address)!==null||localStorage.getItem(mineKey(address))!==null;
}
function walletDeleteLocal(f){
 if(!walletDeleteCurrent(f))throw Error(autoText("Wallet selection changed. Nothing was removed.","Ví đã thay đổi. Chưa xóa dữ liệu."));
 if(walletDeletePending(f.address))throw Error(autoText("Unresolved transaction or mining proof. Unlock and verify it first.","Còn TX hoặc proof mining chưa rõ kết quả. Hãy mở khóa và đối soát trước."));
 // Do not clear all storage or use prefix wildcards. Each key belongs to the selected wallet.
 const unique=!savedProfileSlots().some(k=>k!==f.slot&&localStorage.getItem(k+":address")===f.address);
 const keys=[f.slot+":previous",f.slot+":address",...(unique?[Qd(f.address),IBN_VAULT_BASE+":last-confirmed-send:"+f.address]:[]),f.slot];
 const snapshot=keys.map(k=>[k,localStorage.getItem(k)]);
 try{
  for(const [k] of snapshot){localStorage.removeItem(k);if(localStorage.getItem(k)!==null)throw Error("Wallet storage removal failed")}
 }catch(err){
  // Best effort rollback only the removed values; never overwrite another tab's new record.
  for(const [k,v] of [...snapshot].reverse())try{if(v!==null&&localStorage.getItem(k)===null)localStorage.setItem(k,v)}catch{}
  throw Error(autoText("Local storage removal not completed. Check the wallet list before retrying.","Xóa dữ liệu chưa hoàn tất. Kiểm tra danh sách ví trước khi thử lại."));
 }
 return unique;
}
async function walletDeleteConfirm(){
 if(walletDeleteBusy||nr||autoBusy||sessionRestoring||!walletDeleteFlow||be)return;
 let f=walletDeleteFlow,deleted=false,unique=false;f.confirmed=true;
 walletDeleteBusy=true;nr=true;Oe("walletProfiles").disabled=true;Oe("wallet-delete-cancel").disabled=true;walletDeletePaint();
 try{
  V2();if(!navigator.locks?.request)throw Error(autoText("This browser does not support safe wallet removal.","Trình duyệt chưa hỗ trợ khóa an toàn để xóa ví."));
  if(!walletDeleteCurrent(f))throw Error(autoText("Wallet selection changed. Nothing was removed.","Ví đã thay đổi. Chưa xóa dữ liệu."));
  if(walletDeletePending(f.address))throw Error(autoText("Unresolved transaction or mining proof. Unlock and verify it first.","Còn TX hoặc proof mining chưa rõ kết quả. Hãy mở khóa và đối soát trước."));
  if(!walletDeleteCurrent(f))throw Error(autoText("Wallet selection changed. Nothing was removed.","Ví đã thay đổi. Chưa xóa dữ liệu."));
  await navigator.locks.request("ibn-wallet-login-v2:"+f.address,{ifAvailable:true},async lock=>{
   if(!lock)throw Error(autoText("This wallet is open in another tab. Lock it first.","Ví đang mở ở tab khác. Hãy khóa ví đó trước."));
   await navigator.locks.request("ibn-hybrid-vault-write-v1",{ifAvailable:true},write=>{
    if(!write)throw Error(autoText("Wallet storage is busy. Try again.","Ví đang được cập nhật. Hãy thử lại."));
    unique=walletDeleteLocal(f);deleted=true;
   });
  });
  if(unique){storeLogin(f.address,null);minerStore(f.address,null)}
  if(sessionRecord()?.address===f.address)sessionForget();
  // Switch only to a surviving saved slot, never auto-unlock a different wallet.
  let slots=savedProfileSlots();useProfileSlot(slots[0]||IBN_VAULT_BASE);
  if(slots.length)saveProfileSelection();else{try{sessionStorage.removeItem(IBN_PROFILE_ACTIVE)}catch{}try{if(localStorage.getItem(IBN_PROFILE_ACTIVE)===f.slot)localStorage.removeItem(IBN_PROFILE_ACTIVE)}catch{}}
  rs();walletDeleteMessage("Wallet removed from this device. Blockchain funds and history are unchanged.","Đã xóa ví khỏi thiết bị này. Số dư và lịch sử blockchain không thay đổi.");
 }catch(err){
  if(deleted){walletDeleteMessage("Wallet removed. Reopen the app to refresh the wallet list.","Ví đã xóa. Hãy mở lại ứng dụng để làm mới danh sách ví.")}
  else hi("wallet-delete-result",String(err?.message||err).slice(0,180));
 }finally{
  f.confirmed=false;walletDeleteBusy=false;nr=false;
  Oe("walletProfiles").disabled=false;Oe("wallet-delete-cancel").disabled=false;
  profilePaint();walletDeletePaint();
 }
}
function profilePaint(){let sel=Oe("walletProfiles");if(!sel)return;let slots=savedProfileSlots();sel.replaceChildren();for(let [i,k] of slots.entries()){let o=document.createElement("option"),a=localStorage.getItem(k+":address");o.value=k;o.textContent=autoText("Wallet ","Ví ")+(i+1)+(a?" • "+a.slice(0,13)+"…"+a.slice(-8):"");sel.append(o)}if(!slots.includes(Yt)){let o=document.createElement("option");o.value=Yt;o.textContent=autoText("New wallet (not saved)","Ví mới (chưa lưu)");sel.append(o)}sel.value=Yt;Oe("walletProfilesLabel").hidden=slots.length===0;Oe("newWalletSlot").hidden=slots.length===0||!localStorage.getItem(Yt);Oe("walletBackupNotice").hidden=!!localStorage.getItem(Yt)||slots.length===0;walletDeletePaint();}
function profileSelect(k){if(nr||sessionRestoring||autoBusy){profilePaint();return}if(!validProfileSlot(k)||!localStorage.getItem(k))return;if(k===Yt)return;walletDeleteMessage("","");useProfileSlot(k);saveProfileSelection();rs()}
function newProfileSlot(){if(nr||sessionRestoring||autoBusy)return;let k;do{k=IBN_PROFILE_PREFIX+di(crypto.getRandomValues(new Uint8Array(16)))}while(localStorage.getItem(k)!==null);useProfileSlot(k);rs();onboardingPaint("create",true)}
loadProfileSelection();
function V2(){if(!(bc||al)||!isSecureContext||!crypto.subtle)throw Error("M\u1EDF \u0111\xFAng t\xEAn mi\u1EC1n IBN ho\u1EB7c localhost TEST.")}function jt(e){return Oe(e).value}function fl(e){for(let t of e)Oe(t).value=""}function ts(){fl(["seedOut","privOut","pubOut","revealPass"]),Oe("secrets").hidden=!0,clearTimeout(il),il=null}function rr(e){pe("status",e)}function sl(e,t){Oe("connected").dataset.online=e?"yes":"no",pe("connected",e?"Online":"No connect"),pe("network",t),pe("state",e?"Online":"No connect")}function ul(){ln=null,pe("balance","\u2014"),Oe("send").disabled=!0}async function J2(e,t,n,r,o=!1){let i=()=>{if(r!==et||localStorage.getItem(Yt)!==e)throw Error("V\xED \u0111\xE3 thay \u0111\u1ED5i \u1EDF c\u1EEDa s\u1ED5 kh\xE1c. Kh\xF4ng ghi \u0111\xE8.");if(o&&e&&!localStorage.getItem(nl)&&(localStorage.setItem(nl,e),localStorage.getItem(nl)!==e))throw Error("Kh\xF4ng gi\u1EEF \u0111\u01B0\u1EE3c b\u1EA3n m\xE3 h\xF3a c\u0169.");if(savedProfileSlots().some(k=>k!==Yt&&localStorage.getItem(k+":address")===n.address))throw Error(autoText("This wallet is already saved. Select it above to unlock or restore it.","Ví này đã lưu. Chọn ví đó ở trên để mở khóa hoặc khôi phục."));if(localStorage.setItem(Yt,t),localStorage.getItem(Yt)!==t)throw Error("Kh\xF4ng x\xE1c nh\u1EADn \u0111\u01B0\u1EE3c v\xED \u0111\xE3 l\u01B0u.");localStorage.setItem(cl,n.address);saveProfileSelection()};navigator.locks?.request?await navigator.locks.request("ibn-hybrid-vault-write-v1",i):i()}async function G2(e,t,n){let r=()=>{if(be!==n||localStorage.getItem(e))throw Error("TX ch\u01B0a r\xF5. Tra c\u1EE9u hash tr\u01B0\u1EDBc khi thao t\xE1c l\u1EA1i.");if(localStorage.setItem(e,t),localStorage.getItem(e)!==t)throw Error("Kh\xF4ng x\xE1c nh\u1EADn \u0111\u01B0\u1EE3c TX ch\u1EDD.")};navigator.locks?.request?await navigator.locks.request("ibn-tx:"+e,r):r()}function es(e,t){if(localStorage.getItem(e)===t){localStorage.removeItem(e);if(e.includes(":mining-pending:")){try{let m=JSON.parse(localStorage.getItem(e+":meta")||"null");if(m?.hash===t)localStorage.removeItem(e+":meta")}catch{}}}}
function Br(){return be&&localStorage.getItem(IBN_VAULT_BASE+":pending:"+be.address)||""}
function mineKey(a){return IBN_VAULT_BASE+":mining-pending:"+a}
function minePending(){return be&&localStorage.getItem(mineKey(be.address))||""}
function walletPending(){return Br()||minePending()}
function mineMeta(){try{let m=JSON.parse(localStorage.getItem(mineKey(be.address)+":meta")||"null");return m?.hash===minePending()?m:null}catch{return null}}var lastSendResult=null,sendPollHash="",sendPollNext=0,sendPollDelay=5000,sendPollStarted=0;
// V16.15.6: a mining-proof receipt is not a wallet transfer.
var sendIntent=false,sendNotice=null,sendNoticeTimer=null;
const sendLabels={
 vi:{send:"Kiểm tra và gửi",check:"Kiểm tra trạng thái giao dịch",working:"Đang chuẩn bị giao dịch…",review:"Xác nhận thông tin gửi",sending:"Đang gửi giao dịch…",checking:"Đang tra cứu giao dịch cũ…",released:"Đã bỏ chờ giao dịch cũ trên thiết bị. Có thể kiểm tra và gửi yêu cầu mới.",settled:"Giao dịch cũ đã được blockchain xác nhận; không phải lệnh gửi từ ví này.",mining:"Đang hoàn tất proof mining. Vui lòng chờ…",minewait:"Proof mining chưa hoàn tất. Hãy thử lại sau.",waiting:"Đã gửi, đang chờ blockchain xác nhận.",unknown:"Chưa xác định được kết quả giao dịch. Bấm kiểm tra trạng thái.",confirmed:"Đã gửi thành công • Block #",failed:"Giao dịch thất bại • Block #",rejected:"Giao dịch bị từ chối trước khi xác nhận.",insufficient:"Số dư không đủ để gửi số tiền và trả phí.",invalid:"Nhập số IBN hợp lệ (tối đa 6 chữ số thập phân).",recipient:"Địa chỉ nhận không hợp lệ hoặc trùng ví gửi.",network:"Chưa xác minh kết nối hoặc số dư. Vui lòng thử lại.",noHealth:"Chưa gửi: chưa xác minh mạng và phí.",noAccount:"Chưa gửi: chưa đọc được tài khoản blockchain.",noLogin:"Chưa gửi: phiên xác thực ví chưa sẵn sàng.",noSign:"Chưa gửi: không tạo được chữ ký giao dịch.",noStore:"Chưa gửi: không lưu được mã chống gửi trùng.",badSequence:"Blockchain từ chối: số thứ tự giao dịch đã thay đổi.",badFee:"Blockchain từ chối: số dư hoặc phí không hợp lệ.",badSignature:"Blockchain từ chối: chữ ký không hợp lệ.",lateUnknown:"Đã thử chuyển TX tới blockchain; chưa rõ kết quả.",historyPending:"Đã gửi • Chờ xác nhận",historySending:"Đang gửi giao dịch",historyUnknown:"TX chưa xác minh",historyFailed:"Giao dịch thất bại",cancelled:"Đã hủy gửi.",busy:"Đang xử lý yêu cầu khác. Vui lòng thử lại."},
 en:{send:"Review and send",check:"Check transfer status",working:"Preparing transfer…",review:"Review transfer details",sending:"Submitting transaction…",checking:"Checking previous transaction…",released:"Local wait cleared. You can review a new transfer.",settled:"Previous transaction finalized; it was not an outgoing transfer from this wallet.",mining:"Finishing mining proof. Please wait…",minewait:"Mining proof has not finished. Try again shortly.",waiting:"Submitted, awaiting blockchain confirmation.",unknown:"Transfer result unknown. Check its status.",confirmed:"Sent successfully • Block #",failed:"Transfer failed • Block #",rejected:"Transfer rejected before confirmation.",insufficient:"Insufficient balance for amount and fee.",invalid:"Enter a valid IBN amount (up to 6 decimals).",recipient:"Invalid recipient or same as sender.",network:"Connection or balance not verified. Try again.",noHealth:"Not sent: network and fee not verified.",noAccount:"Not sent: blockchain account unavailable.",noLogin:"Not sent: wallet session not verified.",noSign:"Not sent: transaction signing failed.",noStore:"Not sent: duplicate-send protection could not save the hash.",badSequence:"Blockchain rejected: account sequence changed.",badFee:"Blockchain rejected: invalid balance or fee.",badSignature:"Blockchain rejected: invalid signature.",lateUnknown:"Submission attempted; result not yet verified.",historyPending:"Submitted • awaiting confirmation",historySending:"Submitting transaction",historyUnknown:"TX not verified",historyFailed:"Transaction failed",cancelled:"Transfer cancelled.",busy:"Another request is processing. Try again."},
 ko:{send:"확인 후 송금",check:"송금 상태 확인",working:"송금 준비 중…",review:"송금 정보 확인",sending:"거래 제출 중…",checking:"이전 거래 조회 중…",released:"기기의 대기 상태가 해제되었습니다. 새 송금을 검토할 수 있습니다.",settled:"이전 거래가 확정되었습니다. 이 지갑의 송금 거래는 아닙니다.",mining:"채굴 증명 완료를 기다리는 중…",minewait:"채굴 증명이 완료되지 않았습니다. 잠시 후 다시 시도하세요.",waiting:"제출 완료, 블록체인 확인 대기 중.",unknown:"송금 결과를 확인할 수 없습니다. 상태를 확인하세요.",confirmed:"송금 성공 • 블록 #",failed:"송금 실패 • 블록 #",rejected:"확정 전 거래가 거부되었습니다.",insufficient:"송금액과 수수료를 충당할 잔액이 부족합니다.",invalid:"올바른 IBN 금액을 입력하세요 (소수점 최대 6자리).",recipient:"수신 주소가 올바르지 않거나 송신자와 같습니다.",network:"연결 또는 잔액이 확인되지 않았습니다. 다시 시도하세요.",noHealth:"송금되지 않음: 네트워크와 수수료가 확인되지 않았습니다.",noAccount:"송금되지 않음: 블록체인 계정을 읽을 수 없습니다.",noLogin:"송금되지 않음: 지갑 세션이 확인되지 않았습니다.",noSign:"송금되지 않음: 거래 서명 실패.",noStore:"송금되지 않음: 중복 방지 해시 저장 실패.",badSequence:"블록체인 거부: 계정 순서 번호 변경.",badFee:"블록체인 거부: 잔액 또는 수수료 오류.",badSignature:"블록체인 거부: 잘못된 서명.",lateUnknown:"거래 제출을 시도했으나 결과가 확인되지 않았습니다.",historyPending:"제출 완료 • 확정 대기",historySending:"거래 제출 중",historyUnknown:"거래 미확인",historyFailed:"거래 실패",cancelled:"송금이 취소되었습니다.",busy:"다른 요청을 처리 중입니다. 다시 시도하세요."}
};
function sendWords(){return sendLabels[Er]||sendLabels.vi}
function sendClearNotice(){if(sendNoticeTimer!==null)clearTimeout(sendNoticeTimer);sendNoticeTimer=null;sendNotice=null}
function sendSetNotice(kind,height=null,detail=""){
 if(sendNoticeTimer!==null)clearTimeout(sendNoticeTimer);sendNoticeTimer=null;
 sendNotice={wallet:be?.address||"",kind,height,detail:String(detail).slice(0,80)};
 // Actual unresolved transfer is preserved internally. Final/status notices disappear from the UI after reading.
 const rec=sendNotice;
 if(["confirmed","failed","rejected","released","settled","cancelled","minewait","insufficient","invalid","recipient","network","busy","waiting","unknown","noHealth","noAccount","noLogin","noSign","noStore","badSequence","badFee","badSignature","lateUnknown"].includes(kind))
  sendNoticeTimer=setTimeout(()=>{if(sendNotice===rec){sendClearNotice();sendButtonPaint()}},["waiting","unknown","released","settled","confirmed","cancelled"].includes(kind)?18000:45000);
 sendButtonPaint()
}
function sendAmountReview(){
 let n=null,total=null,left=null,amount=null,error="";
 try{if(be&&ln?.exists&&ln.address===be.address&&/^\d+$/.test(String(ln.balance)))n=BigInt(ln.balance)}catch{}
 const text=jt("amount").trim();
 if(text){try{amount=k2(text)}catch{error="invalid"}}
 if(amount!==null&&fairFees&&stageHealth){total=BigInt(amount)+BigInt(ho);if(n!==null){left=n>=total?n-total:null;if(total>n)error="insufficient"}}
 return {n,total,left,amount,error}
}
function sendButtonPaint(){
 let b=Oe("send"),st=Oe("txStatus");if(!b||!st)return;
 const pending=!!Br(),t=sendWords(),r=sendAmountReview();
 // Mining may be active: permit user to request a send, then serialize signing below.
 // An unlocked wallet can request verification even if the last network read expired.
 // Signing remains fail-closed below; no silently disabled button on transient login/health.
 b.disabled=!be||sendIntent||(!pending&&(r.error==="insufficient"||r.error==="invalid"))||(!pending&&nr&&!autoBusy);
 const label=sendIntent?(t[sendNotice?.kind]||t.working):pending?t.check:t.send;if(b.textContent!==label)b.textContent=label;
 let msg="",kind="";
 if(sendNotice&&be&&sendNotice.wallet===be.address){kind=sendNotice.kind;msg=t[kind]||"";if(sendNotice.height!==null)msg+=String(sendNotice.height)}

 st.hidden=!msg;st.textContent=msg;st.classList.toggle("reward-amount",kind==="confirmed");st.classList.toggle("warn",["failed","rejected","insufficient","invalid","recipient","network","minewait","busy","noHealth","noAccount","noLogin","noSign","noStore","badSequence","badFee","badSignature","lateUnknown"].includes(kind));
 const diag=Oe("send-error-details"),diagText=Oe("send-error-code");
 if(diag&&diagText){const detail=sendNotice&&be&&sendNotice.wallet===be.address?sendNotice.detail:"";diag.hidden=!detail;diagText.textContent=detail||"";if(!detail)diag.open=false}
}
function dl(){sendButtonPaint()}
const waitSend=ms=>new Promise(resolve=>setTimeout(resolve,ms));
const walletApprovalWords={
 vi:{review:"Xác nhận gửi IBN",release:"TX cũ chưa được xác nhận",releaseNote:"Chưa tìm thấy TX trên blockchain. Bỏ chờ trên thiết bị không hủy TX; không gửi lại cùng khoản nếu chưa chắc chắn.",to:"Người nhận",amount:"Số IBN gửi",fee:"Phí giao dịch",total:"Tổng trừ ví",yes:"Xác nhận gửi",clear:"Bỏ chờ TX cũ",no:"Hủy"},
 en:{review:"Confirm IBN transfer",release:"Previous TX not confirmed",releaseNote:"TX not found on-chain. Clearing the local wait does not cancel the TX; do not repeat the same payment unless certain.",to:"Recipient",amount:"Amount",fee:"Transaction fee",total:"Total debit",yes:"Confirm send",clear:"Clear local wait",no:"Cancel"},
 ko:{review:"IBN 송금 확인",release:"이전 거래 미확정",releaseNote:"블록체인에서 거래를 찾지 못했습니다. 기기 대기를 해제해도 거래는 취소되지 않습니다. 확실하지 않으면 같은 금액을 다시 보내지 마세요.",to:"수신자",amount:"송금액",fee:"거래 수수료",total:"총 차감액",yes:"송금 확인",clear:"기기 대기 해제",no:"취소"}
};
var walletApproval=null;
function walletApprovalRender(){
 const f=walletApproval;if(!f)return;const t=walletApprovalWords[Er]||walletApprovalWords.vi;
 Oe("send-approval-title").textContent=t[f.kind];Oe("send-approval-note").textContent=f.kind==="release"?t.releaseNote:"";
 Oe("send-approval-note").hidden=f.kind!=="release";
 Oe("send-approval-details").hidden=f.kind!=="review";
 for(const [id,key,val] of [["to","to",f.details.recipient],["amount","amount",f.details.amount],["fee","fee",f.details.fee],["total","total",f.details.total]]){
  Oe("send-confirm-"+id+"-label").textContent=t[key];Oe("send-confirm-"+id).textContent=val||"";
 }
 Oe("send-approval-yes").textContent=t[f.kind==="review"?"yes":"clear"];Oe("send-approval-no").textContent=t.no;
}
function askWalletApproval(kind,details={}){
 if(walletApproval)return Promise.resolve(false);
 return new Promise(resolve=>{
  const panel=Oe("send-approval-panel"),yes=Oe("send-approval-yes"),no=Oe("send-approval-no"),to=Oe("to"),amount=Oe("amount");
  const initialTo=to.readOnly,initialAmount=amount.readOnly;
  let timer=null,done=false;
  const settle=(ok)=>{
   if(done)return;done=true;clearTimeout(timer);walletApproval=null;
   yes.onclick=null;no.onclick=null;panel.hidden=true;to.readOnly=initialTo;amount.readOnly=initialAmount;resolve(ok)
  };
  walletApproval={kind,details,settle};to.readOnly=true;amount.readOnly=true;
  walletApprovalRender();panel.hidden=false;yes.onclick=()=>settle(true);no.onclick=()=>settle(false);
  timer=setTimeout(()=>settle(false),60000);panel.scrollIntoView({block:"nearest",behavior:"smooth"});
 })
}
document.addEventListener("visibilitychange",()=>{if(document.hidden&&walletApproval)walletApproval.settle(false)});
window.addEventListener("pagehide",()=>{if(walletApproval)walletApproval.settle(false)});
new MutationObserver(walletApprovalRender).observe(document.documentElement,{attributes:true,attributeFilter:["lang"]});
const sendApprovalNavObserver=new MutationObserver(()=>{if(walletApproval&&(Oe("send-card").hidden||document.querySelector('[data-view="wallet"]')?.hidden))walletApproval.settle(false)});
sendApprovalNavObserver.observe(Oe("send-card"),{attributes:true,attributeFilter:["hidden"]});sendApprovalNavObserver.observe(document.querySelector('[data-view="wallet"]'),{attributes:true,attributeFilter:["hidden"]});


function sendAccountValid(a,w){
 return a?.chain_id===zr&&a.address===w.address&&typeof a.exists==="boolean"&&/^\d{1,30}$/.test(String(a.balance))&&(!a.exists||/^\d{1,20}$/.test(String(a.account_number))&&/^\d{1,20}$/.test(String(a.sequence)))
}
function sendFeeVerified(h){return !!h&&validLiveHead(h)&&h.chain_id===zr&&h.fair_fees_active===true&&String(h.transfer_fee_uibn)==="500"}
async function readSendAccount(w,epoch,stage){
 stage("health");
 const h=await liveHealthRead();
 if(be!==w||et!==epoch)throw Error("WALLET_CHANGED");
 if(!sendFeeVerified(h)||!liveObserve(h))throw Error("FEE_POLICY_NOT_VERIFIED");
 autoMode(h);renderLiveHead();
 if(!fairFees||String(ho)!=="500")throw Error("FEE_POLICY_NOT_VERIFIED");
 stage("account");
 const a=await mt("account",{address:w.address});
 if(be!==w||et!==epoch||!sendAccountValid(a,w))throw Error("ACCOUNT_NOT_VERIFIED");
 ln=a;pe("balance",gi(a.balance));uxSendPreview();
 return a
}
function sendRejectKind(result){
 const log=String(result?.log||"").toLowerCase();
 if(log.includes("sequence"))return "badSequence";
 if(log.includes("insufficient")||log.includes("fee"))return "badFee";
 if(log.includes("signature"))return "badSignature";
 return "rejected"
}
function sendErrorKind(err,step,attempted){
 if(attempted)return "lateUnknown";
 if(step==="login"||String(err?.message||"").includes("WALLET_SESSION")||String(err?.message||"").includes("WALLET_LOGIN"))return "noLogin";
 return ({health:"noHealth",account:"noAccount",sign:"noSign",store:"noStore",submit:"noLogin"})[step]||"network";
}
function sendSafeDetail(step,err){
 const code=Number(err?.httpStatus);
 const stages={vi:{review:"Kiểm tra",health:"Mạng / phí",account:"Tài khoản blockchain",login:"Xác thực ví",sign:"Ký giao dịch",store:"Lưu mã TX",submit:"Gửi tới blockchain",lookup:"Tra cứu TX"},en:{review:"Review",health:"Network / fees",account:"Blockchain account",login:"Wallet authentication",sign:"Signing",store:"Save TX hash",submit:"Submit to blockchain",lookup:"TX lookup"},ko:{review:"검토",health:"네트워크 / 수수료",account:"블록체인 계정",login:"지갑 인증",sign:"서명",store:"거래 해시 저장",submit:"블록체인 제출",lookup:"거래 조회"}};
 return (stages[Er]||stages.vi)[step]+(Number.isInteger(code)&&code>=100&&code<=599?" • HTTP "+code:"")
}
async function sendReview(){
 if(sendIntent||!be)return;
 const t=be,epoch=et,recipient=jt("to").trim(),input=jt("amount").trim();let locked=false,hash="",key="",attempted=false,stored=false,step="review";
 const stage=v=>{step=v};
 const current=()=>be===t&&et===epoch;
 sendIntent=true;sendSetNotice(Br()?"checking":"working");
 try{
  if(Br()){
   const old=Br();step="lookup";openSendHistory(false);let r=await mt("transfer-tx",{hash:old});
   if(current()&&!await finishSendReceipt(r,t,epoch,old)&&current()&&!await releaseLegacyWait(r,t,epoch,old)&&current())sendSetNotice("unknown");
   return
  }
  let amount;try{amount=k2(input)}catch{sendSetNotice("invalid");return}
  if(!ui(recipient,true)||recipient===t.address){sendSetNotice("recipient");return}
  // Prevent new auto work, let an already-started proof complete before acquiring the shared mutation lock.
  const until=performance.now()+20000;
  if(autoBusy||nr||yc||minePending())sendSetNotice("mining");
  while((autoBusy||nr||yc)&&current()&&performance.now()<until)await waitSend(200);
  if(!current())return;
  if(autoBusy||nr||yc){sendSetNotice("minewait");return}
  nr=true;locked=true;
  if(minePending()){
   if(!fairFees){sendSetNotice("minewait");return}
   for(let i=0;i<3&&minePending()&&current()&&performance.now()<until;i++){
    if(await autoReconcile())break;
    if(i<2)await waitSend(1500)
   }
  }
  if(!current())return;
  if(minePending()||Br()){sendSetNotice(minePending()?"minewait":"unknown");return}
  sendSetNotice("working");
  let acct=await readSendAccount(t,epoch,stage);if(!current())return;
  if(!acct.exists||BigInt(amount)+BigInt(ho)>BigInt(acct.balance)){sendSetNotice("insufficient");uxSendPreview();return}
  const reviewedFee=String(ho);
  sendSetNotice("review");
  if(!await askWalletApproval("review",{recipient,amount:gi(amount),fee:gi(reviewedFee),total:gi(BigInt(amount)+BigInt(reviewedFee))})){sendSetNotice("cancelled");return}
  if(!current()||walletPending()||jt("to").trim()!==recipient||jt("amount").trim()!==input){if(current())sendSetNotice("cancelled");return}
  sendSetNotice("working");
  acct=await readSendAccount(t,epoch,stage);if(!current())return;
  if(!fairFees||!stageHealth||walletPending()||String(ho)!==reviewedFee){sendSetNotice("network");return}
  if(!acct.exists||BigInt(amount)+BigInt(ho)>BigInt(acct.balance)){sendSetNotice("insufficient");uxSendPreview();return}
  // Verify session AFTER the real account read, immediately before actual dual signing.
  step="login";await loginCheck();if(!current())return;if(walletPending()){sendSetNotice(minePending()?"minewait":"unknown");return}
  step="sign";const o=A2(t,recipient,amount,acct);hash=o.hash;key=IBN_VAULT_BASE+":pending:"+t.address;
  step="store";await G2(key,hash,t);stored=true;if(!current()){es(key,hash);return}
  lastSendResult=null;sendPollHash="";sendPollNext=0;sendSetNotice("working");
  // Record whether fetch was actually invoked. Authentication failure before fetch cannot create a blockchain TX.
  step="submit";const result=await mt("broadcast",{tx:o.raw},"",()=>{
   if(!current())throw Error("WALLET_CHANGED");attempted=true;lastSendResult={wallet:t.address,hash,status:"submitting"};
   try{sendSetNotice("sending");openSendHistory(false)}catch{}
  });
  if(!current())return;
  if(result.hash!==hash)throw Error("Wrong transaction hash");
  if(result.status==="rejected"&&Number(result.code)>0){es(key,hash);lastSendResult=null;sendSetNotice(sendRejectKind(result),null,"CheckTx • "+Number(result.code));openSendHistory();try{await Sr()}catch{}return}
  if(result.status!=="submitted"||result.code===null||result.code===undefined||Number(result.code)!==0)throw Error("Unknown broadcast result");
  lastSendResult={wallet:t.address,hash,status:"submitted"};sendSetNotice("waiting");openSendHistory();
 }catch(err){
  if(stored&&hash&&key&&!attempted){try{es(key,hash)}catch{}}
  if(current()){
   if(stored&&!attempted)lastSendResult=null;
   sendSetNotice(Br()?(attempted?"lateUnknown":"unknown"):minePending()?"minewait":sendErrorKind(err,step,attempted),null,sendSafeDetail(step,err));
   if(Br())openSendHistory(false)
  }
 }finally{
  if(locked)nr=false;sendIntent=false;sendButtonPaint();if(be&&St)hl(St);
  if(current()&&Br())void reconcileLegacy()
 }
}

function gi(e){let t=BigInt(e);return t/1000000n+"."+(t%1000000n).toString().padStart(6,"0")+" IBN"}async function mt(e,t,n="",onDispatch=null){
 V2();if(e==="broadcast")n=await loginCheck();
 let generation=loginGeneration,auth=!!n&&e!=="relay-logout";
 if(auth&&e!=="relay-heartbeat"&&(n!==loginToken||!loginUsable()))throw Error("WALLET_SESSION_PENDING");
 if(e==="auto-submit"&&(!autoRun||!miningExecutionAllowed()))throw Error("Mining paused or unavailable");
 let r=new AbortController,o=setTimeout(()=>r.abort(),e==="broadcast"?30000:15000);
 try{
  if(onDispatch)onDispatch();let i=await fetch(c3+"/"+e,{method:t===void 0?"GET":"POST",headers:t===void 0?{}:{"Content-Type":"application/json",...n?{Authorization:"Bearer "+n}:{}},...t===void 0?{}:{body:JSON.stringify(t)},cache:"no-store",credentials:"omit",referrerPolicy:"no-referrer",signal:r.signal}),j;
  try{j=await i.json()}catch(err){if(!i.ok){let ex=Error("HTTP "+i.status);ex.httpStatus=i.status;throw ex}throw err}
  if(!i.ok){let ex=Error(j.error||"HTTP "+i.status);ex.httpStatus=i.status;throw ex}
  if(j.chain_id!==zr)throw Error("Sai mạng blockchain! Khóa chức năng giao dịch.");
  if(auth&&(generation!==loginGeneration||n!==loginToken))throw Error("WALLET_LOGIN_REVOKED");
  return j
 }catch(err){
  if(auth&&e!=="relay-heartbeat"&&generation===loginGeneration&&n===loginToken){
   if(sessionRevoked(err))walletLost(err);
   else if(sessionTransportError(err))loginSuspend(err);
  }
  throw err
 }finally{clearTimeout(o)}
}async function ns(){try{
 let e=await liveHealthRead();if(!validLiveHead(e))throw Error("Hybrid node not synchronized");
 liveObserve(e);autoMode(e);sl(true,zr);renderLiveHead();return e;
 }catch(e){liveUnavailable();sl(false,e.message);pe("apiVersion","—");hi("settingsApiVersion","API —");pe("proofVersion","—");witnessModeHealth=null;renderWitnessMode(null);fairFees=false;renderStage(null);refreshFeeCopy();renderActiveMinerCount(null);ul();wc();throw e}
}hc["Ví đã kết nối. Số dư xác nhận trên blockchain."]="Wallet connected. Balance verified on-chain.";hc["Ví mới: bấm Bắt đầu Mining để đăng ký từ 0 IBN. Không cần nạp IBN."]="New wallet: press Start Mining to register from zero IBN. No funding required.";async function Sr(){let e=be,t=et;if(!e)throw Error("M\u1EDF kh\xF3a v\xED tr\u01B0\u1EDBc.");await ns();let n=await mt("account",{address:e.address});if(!(be!==e||t!==et)){if(n.address!==e.address)throw Error("\u0110\u1ECBa ch\u1EC9 node kh\xF4ng kh\u1EDBp.");ln=n,pe("balance",gi(n.balance)),uxSendPreview(),sendButtonPaint(),n.exists?rr("Ví đã kết nối. Số dư xác nhận trên blockchain."):rr("Ví mới: bấm Bắt đầu Mining để đăng ký từ 0 IBN. Không cần nạp IBN.");try{let r=await mt("proof-state",{address:e.address});be===e&&t===et&&hl(r)}catch{be===e&&wc()}}}function rs(initial=false){if(walletApproval)walletApproval.settle(false);sendReceiptRequeryKey="";walletDeleteReset();restoreReset(true);qrStop();releaseScreenWake();lastSendResult=null;sendClearNotice();sendPollHash="";sendPollNext=0;if(initial!==true){minerIntent=false;minerBrowserDrop();loginRelease();sessionForget()}po="",yi=null,yo=0,St=null,mi=0,mc="",et++,li(be),be=null,ul(),ts(),q2(),wc(),uxQR(""),Oe("wallet-tabs").hidden=!0,uxHistory=[],uxHistoryWallet="",transferClearWallet(),uxRewards=[],uxRewardsWallet="",uxRenderRewards(),ledgerData=null,shareReset(),ledgerPage=1,ledgerArchive=null,ledgerArchiveError="",rewardPage=1,rewardArchive=null,rewardArchiveError="",ledgerPaint(),autoRun=false,autoState=null,autoProbe=null,autoWallet="",autoPhase="",autoError="",autoReadError="",autoUnlockIntent=false,sessionResumePending=false,autoClockShown=autoClockTarget=null,autoPaint(null),pe("proofHistory",""),pe("miningResult",""),pe("requestResult","M\u1EDF kh\xF3a v\xED \u0111\u1EC3 y\xEAu c\u1EA7u."),fl(["pass","confirm","words","expected","newPass","newConfirm","to","amount"]),Oe("locked").hidden=!1,Oe("unlocked").hidden=!0,Oe("copy").disabled=Oe("refresh").disabled=Oe("history").disabled=!0,pe("address","M\u1EDF v\xED \u0111\u1EC3 xem \u0111\u1ECBa ch\u1EC9 nh\u1EADn."),pe("txStatus",""),pe("historyResult","");let t=!!localStorage.getItem(Yt);Oe("unlock").hidden=!t,Oe("create").hidden=t,Oe("confirmLabel").hidden=t,pe("vaultInfo",t?"\u0110\xE3 t\xECm th\u1EA5y v\xED Hybrid TEST. Nh\u1EADp m\u1EADt kh\u1EA9u.":"T\u1EA1o v\xED Hybrid TEST m\u1EDBi ho\u1EB7c kh\xF4i ph\u1EE5c 24 t\u1EEB."),profilePaint(),onboardingPaint(),rr("V\xED ch\u01B0a m\u1EDF kh\xF3a")}async function ll(e,t,recovered=false){if(t!==et){li(e);return}await loginAuthorize(e,t,recovered);if(t!==et){loginRelease();li(e);return}be=e,loginRender(),fl(["pass","confirm","words","expected","newPass","newConfirm"]),Oe("locked").hidden=!0,Oe("unlocked").hidden=!1,pe("address",e.address),walletPane(walletTarget),uxQR(e.address),Oe("copy").disabled=Oe("refresh").disabled=Oe("history").disabled=!1,rr("V\xED Hybrid \u0111\xE3 m\u1EDF kh\xF3a. T\u1EA5t c\u1EA3 kh\xF3a ch\u1EC9 n\u1EB1m tr\xEAn thi\u1EBFt b\u1ECB."),pe("requestResult","Y\xEAu c\u1EA7u d\u1EEF li\u1EC7u khi Proof Relay s\u1EB5n s\xE0ng."),pe("proofHistory","Ch\u01B0a c\xF3 receipt \u0111\xE3 x\xE1c nh\u1EADn."),H2(e,()=>t===et&&be===e),dl();if(!recovered){let save=sessionSave(e,t);await Promise.race([save,new Promise(r=>setTimeout(r,2000))])}try{await Sr()}catch(n){if(be===e&&et===t)rr(autoText("Wallet unlocked locally. Network data unavailable: ","Ví đã mở khóa trên thiết bị. Chưa lấy được dữ liệu blockchain: ")+String(n.message||"").slice(0,180))}if(autoUnlockIntent&&autoReady){autoUnlockIntent=false;setTimeout(()=>{if(be===e&&et===t)void autoStart()},250)}}function It(e,t){Oe(e).onclick=async()=>{if(nr||sendIntent){rr("\u0110ang x\u1EED l\xFD y\xEAu c\u1EA7u tr\u01B0\u1EDBc, vui l\xF2ng ch\u1EDD.");return}nr=!0;let n=Oe(e);n.disabled=!0;for(let o of["startMine","pauseMine","resumeMine","requestData","send"])Oe(o).disabled=!0;let r=et;try{V2(),await t(r)}catch(o){rr(loginMessage(o)||"L\u1ED7i")}finally{nr=!1,["startMine","pauseMine","resumeMine","requestData","send"].includes(e)||(n.disabled=!1),be&&St&&hl(St),be&&ln&&(sendButtonPaint());if(e==="restore")restoreRender()}}}It("create",async e=>{if(localStorage.getItem(Yt))throw Error("\u0110\xE3 c\xF3 v\xED l\u01B0u. Kh\xF4ng ghi \u0111\xE8.");let t=jt("pass");if(t!==jt("confirm"))throw Error("M\u1EADt kh\u1EA9u kh\xF4ng kh\u1EDBp.");let n=await uc(S2());try{let r=await Vd(n.mnemonic,n.address,t);if(e!==et)return;await J2(null,r,n,e),await ll(n,e)}finally{if(be!==n){li(n);if(localStorage.getItem(Yt)){fl(["pass","confirm"]);onboardingPaint("unlock")}}}});It("unlock",async e=>{let t=localStorage.getItem(Yt),n=await Jd(t,jt("pass")),r=await uc(n.mnemonic);try{if(r.address!==n.address)throw Error("\u0110\u1ECBa ch\u1EC9 kh\xF4i ph\u1EE5c kh\xF4ng kh\u1EDBp.");if(e!==et)return;if(localStorage.getItem(Yt)!==t)throw Error("V\xED \u0111\xE3 thay \u0111\u1ED5i \u1EDF c\u1EEDa s\u1ED5 kh\xE1c. Kh\xF4ng ghi \u0111\xE8.");localStorage.setItem(cl,r.address),await ll(r,e)}finally{be!==r&&li(r)}});Oe("words").addEventListener("input",restoreSchedule);Oe("expected").addEventListener("input",restoreExpectedChanged);Oe("restore-check").onclick=()=>void restorePreviewRun();Oe("restore-confirm-address").onclick=restoreConfirmAddress;for(const id of ["newPass","newConfirm"])Oe(id).addEventListener("input",()=>{restoreFlow.error="";restoreRender()});It("restore",restoreSubmit);It("reveal",async e=>{if(!be)throw Error("M\u1EDF kh\xF3a tr\u01B0\u1EDBc.");let t=jt("revealPass");ts();let n=await Jd(localStorage.getItem(Yt),t);if(e!==et||!be||n.address!==be.address)throw Error("V\xED \u0111\xE3 kh\xF3a.");Oe("seedOut").value=n.mnemonic,Oe("privOut").value=di(be.privateKey),Oe("pubOut").value=di(be.publicKey),Oe("secrets").hidden=!1,il=setTimeout(ts,6e4)});Oe("hide").onclick=ts;Oe("lock").onclick=rs;It("copy",async()=>{be&&(await navigator.clipboard.writeText(be.address),rr("\u0110\xE3 sao ch\xE9p \u0111\u1ECBa ch\u1EC9 nh\u1EADn Hybrid TEST."))});It("refresh",Sr);It("check",async()=>{Oe("node-monitor-panel").open=true;void refreshMonitor(true);await ns()});Oe("send").onclick=()=>void sendReview();It("history",async e=>{let t=be;if(!t)throw Error("M\u1EDF kh\xF3a v\xED tr\u01B0\u1EDBc.");let n=await mt("history",{address:t.address});if(!(e!==et||be!==t)){if(n.address!==t.address)throw Error("\u0110\u1ECBa ch\u1EC9 l\u1ECBch s\u1EED kh\xF4ng kh\u1EDBp.");pe("historyResult",n.transactions.map(r=>"Block "+r.height+" \u2022 "+(r.code?"FAILED":"CONFIRMED")+`
`+r.hash).join(`

`)||"Ch\u01B0a c\xF3 giao d\u1ECBch.")}});// V16.15.1 — public Explorer reads never acquire the wallet/mining mutation lock.
const explorerCache=new Map(),explorerFlights=new Map(),explorerViews={block:{busy:false,last:null,active:null,next:null},tx:{busy:false,last:null,active:null,next:null}};
const EXPLORER_TTL=90000,EXPLORER_LIMIT=64;
const explorerHex=v=>typeof v==="string"&&/^[A-F0-9]{64}$/i.test(v);
const explorerHeight=v=>/^\d{1,18}$/.test(String(v))&&BigInt(v)>0n;
const explorerTime=v=>typeof v==="string"&&Number.isFinite(Date.parse(v))&&Date.parse(v)<=Date.now()+60000;
function explorerClear(){explorerCache.clear()}
function explorerBlockOK(t,h){
 return !!t&&t.chain_id===zr&&String(t.height)===h&&explorerHex(t.hash)&&Number.isSafeInteger(t.txs)&&t.txs>=0;
}
function explorerCompleteBlock(t,h){
 return explorerBlockOK(t,h)&&explorerTime(t.time)&&(t.txs===0?(t.tx_hashes===undefined||Array.isArray(t.tx_hashes)&&!t.tx_hashes.length):Array.isArray(t.tx_hashes)&&t.tx_hashes.length===t.txs&&t.tx_hashes.every(x=>explorerHex(x)&&x.toUpperCase()!==t.hash.toUpperCase())&&new Set(t.tx_hashes.map(x=>x.toUpperCase())).size===t.txs);
}
function explorerTxOK(t,h){return !!t&&t.chain_id===zr&&String(t.hash||"").toUpperCase()===h&&["confirmed","failed","not_found"].includes(t.status)}
function explorerCompleteTx(t,h){
 return explorerTxOK(t,h)&&t.status!=="not_found"&&explorerHeight(t.height)&&explorerHex(t.block_hash)&&explorerTime(t.time)&&Array.isArray(t.transfers)&&((t.status==="confirmed"&&t.code!==null&&t.code!==undefined&&Number(t.code)===0)||(t.status==="failed"&&Number(t.code)>0));
}
function explorerRemember(kind,id,t){
 if(!(kind==="block"?explorerCompleteBlock(t,id):explorerCompleteTx(t,id))||JSON.stringify(t).length>262144)return;
 let k=kind+":"+id,old=explorerCache.get(k);
 if(old&&kind==="block"&&old.value.hash.toUpperCase()!==t.hash.toUpperCase())explorerClear();
 explorerCache.delete(k);explorerCache.set(k,{at:Date.now(),value:JSON.parse(JSON.stringify(t))});
 while(explorerCache.size>EXPLORER_LIMIT)explorerCache.delete(explorerCache.keys().next().value);
}
function explorerGet(kind,id){
 const k=kind+":"+id,r=explorerCache.get(k),head=freshLiveHead();
 if(!r)return null;
 if(!head||Date.now()-r.at>=EXPLORER_TTL||BigInt(r.value.height)>BigInt(head.height)){explorerCache.delete(k);return null}
 explorerCache.delete(k);explorerCache.set(k,r);return JSON.parse(JSON.stringify(r.value));
}
function explorerRead(kind,id,fresh=false){
 V2();
 const key=kind+":"+id;
 if(!fresh){let hit=explorerGet(kind,id);if(hit)return Promise.resolve(hit)}
 if(explorerFlights.has(key))return explorerFlights.get(key).then(v=>JSON.parse(JSON.stringify(v)));
 const job=mt(kind==="block"?"block":"transfer-tx",kind==="block"?{height:id}:{hash:id}).then(t=>{
  if(!(kind==="block"?explorerBlockOK(t,id):explorerTxOK(t,id)))throw Error(kind==="block"?autoText("Block response mismatch","Phản hồi block không khớp"):autoText("TX hash mismatch","Sai TX hash phản hồi"));
  explorerRemember(kind,id,t);return t;
 }).finally(()=>explorerFlights.delete(key));
 explorerFlights.set(key,job);return job.then(v=>JSON.parse(JSON.stringify(v)));
}
function explorerRenderBlock(t,h){
 let box=Oe("blockResult");box.replaceChildren();
 box.append(uxNode("strong",autoText("Confirmed block #","Block đã xác nhận #")+h),uxNode("p",uxTime(t.time)),uxNode("small",autoText("Block hash (not a TX hash)","Block hash (không phải TX hash)")),uxNode("p",t.hash,"ux-hash-text"),uxNode("strong",autoText("Transactions: ","Giao dịch: ")+t.txs));
 if(t.txs===0)return;
 if(!Array.isArray(t.tx_hashes)||t.tx_hashes.length!==t.txs||t.tx_hashes.some(x=>!explorerHex(x)||x.toUpperCase()===t.hash.toUpperCase())||new Set(t.tx_hashes.map(x=>x.toUpperCase())).size!==t.txs){box.append(uxNode("p",autoText("TX hash list unavailable. Do not use the block hash to look up a transaction.","Chưa có danh sách TX hash. Không dùng block hash để tra giao dịch."),"warn"));return}
 for(let [i,x] of t.tx_hashes.entries()){let row=uxNode("article","","ux-history-row");row.append(uxNode("small","TX "+(i+1)),ledgerTx(x.toUpperCase()));box.append(row)}
}
function explorerInput(kind){
 let raw=jt(kind==="block"?"blockHeight":"txHash").trim();
 return kind==="block"&&explorerHeight(raw)?BigInt(raw).toString():kind==="tx"?raw.toUpperCase():raw;
}
// V16.15.2 — read the committed EndBlock reward separately from the transaction count.
const EXPLORER_REWARD_POLICY="exact-finalized-round-v1";
function explorerRewardAvailable(){let p=freshLiveHead()?.block_reward_observation;return p?.policy===EXPLORER_REWARD_POLICY&&p.read_only===true&&p.reward_changed===false}
function explorerRewardValid(r,t){
 if(!r||r.chain_id!==zr||r.source!==EXPLORER_REWARD_POLICY||String(r.height)!==String(t.height)||!explorerHex(r.block_hash)||r.block_hash.toUpperCase()!==t.hash.toUpperCase()||!["finalized","no_round","unavailable"].includes(r.status))return false;
 if(r.status!=="finalized")return r.net_uibn===undefined&&r.gross_uibn===undefined&&r.fee_uibn===undefined;
 const a=[r.net_uibn,r.gross_uibn,r.fee_uibn];
 if(!a.every(x=>typeof x==="string"&&/^\d{1,14}$/.test(x)&&BigInt(x)<=21000000000000n))return false;
 const [net,gross,fee]=a.map(BigInt);return net+fee===gross;
}
function explorerReadReward(t){
 V2();
 const h=String(t.height),bh=t.hash.toUpperCase(),id=h+":"+bh,k="reward:"+id;
 const cached=explorerGet("reward",id);
 if(cached&&explorerRewardValid(cached,t))return Promise.resolve(cached);
 if(!explorerRewardAvailable())return Promise.resolve(null);
 if(explorerFlights.has(k))return explorerFlights.get(k).then(x=>JSON.parse(JSON.stringify(x)));
 const job=mt("block-reward",{height:h,block_hash:bh}).then(r=>{
  if(!explorerRewardValid(r,t))throw Error("Reward response mismatch");
  if(r.status==="finalized"||r.status==="no_round"){
   explorerCache.delete(k);explorerCache.set(k,{at:Date.now(),value:JSON.parse(JSON.stringify(r))});
   while(explorerCache.size>EXPLORER_LIMIT)explorerCache.delete(explorerCache.keys().next().value);
  }
  return r;
 }).finally(()=>explorerFlights.delete(k));
 explorerFlights.set(k,job);return job.then(x=>JSON.parse(JSON.stringify(x)));
}
function explorerRewardAmount(v){
 const n=BigInt(v);
 return (n/1000000n).toString()+"."+(n%1000000n).toString().padStart(6,"0")+" IBN";
}
function explorerRenderReward(last){
 let box=Oe("blockResult"),r=last.reward;
 let row=uxNode("article","","ux-history-row");
 row.append(uxNode("small",autoText("Auto-PoB reward (on-chain, not a TX)","Thưởng Auto-PoB (on-chain, không phải TX)")));
 if(last.rewardBusy){row.append(uxNode("p",autoText("Reading finalized reward…","Đang đọc thưởng đã chốt…"),"fine"))}
 else if(r&&explorerRewardValid(r,last.data)&&r.status==="finalized"){
  let n=BigInt(r.net_uibn);row.append(uxNode("strong",(n>0n?"+":"")+explorerRewardAmount(r.net_uibn),n>0n?"reward-amount":"fine"));
  let d=uxNode("details","");d.append(uxNode("summary",autoText("Details","Chi tiết")),uxNode("small",autoText("Gross ","Thưởng gốc ")+explorerRewardAmount(r.gross_uibn)+" • "+autoText("Reserve fee ","Phí về quỹ ")+explorerRewardAmount(r.fee_uibn)));row.append(d);
 }else if(r&&explorerRewardValid(r,last.data)&&r.status==="no_round"){
  row.append(uxNode("p",autoText("No finalized reward record for this block.","Không có bản ghi chốt thưởng ở block này."),"fine"));
 }else row.append(uxNode("p",autoText("Reward not yet verified.","Thưởng chưa xác minh."),"fine"));
 box.append(row);
}
function explorerLoadReward(state,id,block){
 let item=state.last;if(!item||item.id!==id||item.data!==block)return;
 if(!explorerRewardAvailable()){item.rewardBusy=false;return}
 item.rewardBusy=true;explorerPaintLast("block");
 void Promise.resolve().then(()=>explorerReadReward(block)).then(r=>{
  if(state.last!==item||explorerInput("block")!==id)return;
  item.reward=r;
 }).catch(()=>{}).finally(()=>{
  if(state.last===item&&explorerInput("block")===id){item.rewardBusy=false;explorerPaintLast("block")}
 });
}
function explorerMatchesView(kind,id){
 const last=explorerViews[kind].last,input=explorerInput(kind);
 return input===id||(kind==="tx"&&input===""&&last?.id===id&&last.inputCleared===true)
}
function explorerPaintLast(kind){
 const last=explorerViews[kind].last;if(!last||!explorerMatchesView(kind,last.id))return;
 if(kind==="block"){explorerRenderBlock(last.data,last.id);explorerRenderReward(last)}else uxLookupDetails(last.data);
}
function explorerLanguage(){explorerPaintLast("block");explorerPaintLast("tx")}
async function explorerLookup(kind){
 const state=explorerViews[kind],id=explorerInput(kind),box=Oe(kind==="block"?"blockResult":"lookupResult"),btn=Oe(kind==="block"?"block":"lookup");
 if(state.busy){if(id!==state.active){state.next=id;state.last=null;box.replaceChildren(uxNode("p",kind==="block"?autoText("Reading block #","Đang đọc block #")+id:autoText("Reading transaction…","Đang đọc giao dịch…"),"fine"))}return}
 state.last=null;box.replaceChildren();
 if(!(kind==="block"?explorerHeight(id):explorerHex(id))){box.append(uxNode("p",kind==="block"?autoText("Enter a positive block height","Nhập chiều cao block hợp lệ"):autoText("Enter a 64-character TX hash.","Nhập TX hash 64 ký tự."),"warn"));return}
 state.busy=true;state.active=id;state.next=null;btn.disabled=true;box.setAttribute("aria-busy","true");
 box.append(uxNode("p",kind==="block"?autoText("Reading block #","Đang đọc block #")+id:autoText("Reading transaction…","Đang đọc giao dịch…"),"fine"));
 const current=()=>explorerMatchesView(kind,id);
 try{
  // Reconciliation must always use a fresh authenticated wallet context, not cached TX data.
  const wallet=be,epoch=et,pending=kind==="tx"&&!!wallet&&(Br()===id||minePending()===id);
  let t=await explorerRead(kind,id,pending);
  if(current()){
   state.last={id,data:t,reward:null,rewardBusy:kind==="block"&&explorerRewardAvailable()};
   // The displayed immutable receipt carries its own hash. User may immediately enter a new query.
   if(kind==="tx"&&["confirmed","failed"].includes(t.status)&&explorerHex(t.hash)&&t.hash.toUpperCase()===id&&explorerHeight(t.height)&&explorerHex(t.block_hash)){
    state.last.inputCleared=true;Oe("txHash").value="";
   }
   explorerPaintLast(kind);if(kind==="block")explorerLoadReward(state,id,t)
  }
  if(kind==="tx"){
   // Render the verified TX immediately. Its optional time is filled only from a matching committed block.
   if(!explorerTime(t.time)&&t.status!=="not_found"&&explorerHeight(t.height)&&explorerHex(t.block_hash)){
    void explorerRead("block",String(t.height)).then(b=>{
     if(b.hash.toUpperCase()!==t.block_hash.toUpperCase()||!explorerTime(b.time)||!Array.isArray(b.tx_hashes)||!b.tx_hashes.some(x=>explorerHex(x)&&x.toUpperCase()===id))return;
     let next={...t,time:b.time};explorerRemember("tx",id,next);
     if(current()&&state.last?.id===id&&state.last.data===t){state.last={...state.last,data:next};explorerPaintLast(kind)}
    }).catch(()=>{});
   }
   if(pending&&!nr&&be===wallet&&et===epoch&&t.hash===id&&["confirmed","failed"].includes(t.status)){
    if(Br()===id)void finishSendReceipt(t,wallet,epoch,id).catch(()=>{});
    else if(minePending()===id&&explorerHeight(t.height)&&explorerHex(t.block_hash)&&((t.status==="confirmed"&&t.code!==null&&t.code!==undefined&&Number(t.code)===0)||(t.status==="failed"&&Number(t.code)>0))){es(mineKey(wallet.address),id);void Sr().catch(()=>{})}
   }
  }
 }catch(err){
  if(current())box.replaceChildren(uxNode("p",(kind==="block"?autoText("Could not read this block: ","Không đọc được block này: "):autoText("Could not read this transaction: ","Không đọc được giao dịch này: "))+String(err.message||"").slice(0,180),"warn"));
 }finally{
  state.busy=false;state.active=null;btn.disabled=false;box.setAttribute("aria-busy","false");
  if(!current()&&!state.last)box.replaceChildren();
  const queued=state.next;state.next=null;if(queued&&queued===explorerInput(kind))void explorerLookup(kind);
 }
}
Oe("block").onclick=()=>void explorerLookup("block");Oe("lookup").onclick=()=>void explorerLookup("tx");
for(const [kind,input] of [["block","blockHeight"],["tx","txHash"]]){
 Oe(input).addEventListener("input",()=>{const state=explorerViews[kind];state.last=null;if(!state.busy)Oe(kind==="block"?"blockResult":"lookupResult").replaceChildren()});
 Oe(input).addEventListener("keydown",e=>{if(e.key==="Enter"){e.preventDefault();void explorerLookup(kind)}})
}
window.addEventListener("offline",explorerClear);
function z2(e){let t=BigInt(e),n=(t/1000000n).toLocaleString("en-US"),r=(t%1000000n).toString().padStart(6,"0").replace(/0+$/,"");return n+(r?"."+r:"")+" IBN"}It("policy",async()=>{let e=(await mt("policy",{})).policy;pe("supply",z2(e.supply_uibn)),pe("reserve",z2(e.reserve_remaining_uibn)),pe("difficulty",Number(e.state.difficulty_milli||0)/1e3+"\xD7"),pe("era",e.state.halving_era??e.halving_era??"\u2014")});It("profile-save",async e=>{let t=be;await j2(t,()=>e===et&&be===t)});It("recentBlocks",async()=>{let e=await ns(),t=BigInt(e.height),n=[];pe("recentBlockList","\u0110ang \u0111\u1ECDc c\xE1c block\u2026");for(let r=0n;r<10n&&t-r>0n;r++)try{let o=await mt("block",{height:String(t-r)});o.height===String(t-r)&&n.push(o)}catch{break}K2(n),n.length<Math.min(10,Number(t))&&rr("Kh\xF4ng \u0111\u1ECDc \u0111\u1EE7 block. C\xF3 th\u1EC3 th\u1EED l\u1EA1i.")});D2({hideSecrets:ts,lock:rs});Oe("reload").onclick=()=>{};document.addEventListener("visibilitychange",()=>{if(document.hidden){ts();if(!walletDeleteBusy)walletDeleteReset()}});window.addEventListener("pagehide",()=>rs(true));window.addEventListener("pageshow",e=>{if(e.persisted)void sessionRestore()});window.addEventListener("offline",()=>{sl(!1,"M\u1EA5t k\u1EBFt n\u1ED1i m\u1EA1ng"),ul(),wc()});function wc(){St=null,yo=0,mi=0;for(let e of["startMine","pauseMine","resumeMine","requestData","mineRate"])Oe(e).disabled=!0;Oe("relayIndicator").dataset.online="no",pe("relayIndicator","No connect"),pe("cycleRemain","\u2014"),ibnHybridCounter("cycleBytes",null,null),ibnHybridCounter("cycleJobs",null,null),pe("earnedProof","\u2014");for(let id of ["legacyRate","legacyTotalReward","legacyLastReward","legacyRewardBlock"])hi(id,"—")}
/* Hybrid V16.8.3 data counters: use exact decimal strings for raw byte counts. */
function ibnHybridScale(value,bytes){
 let n;if(typeof value==='bigint'&&value>=0n)n=value;else if(typeof value==='string'&&/^\d{1,40}$/.test(value))n=BigInt(value);else if(typeof value==='number'&&Number.isSafeInteger(value)&&value>=0)n=BigInt(value);else return null;
 const base=bytes?1024n:1000n,units=bytes?['B','KiB','MiB','GiB','TiB','PiB','EiB']:['','K','M','G','T','P','E'],precision=bytes?1000n:100n;
 let u=0,d=1n;while(u<units.length-1&&n>=d*base){u++;d*=base;}
 let scaled=(n*precision+d/2n)/d;if(u<units.length-1&&scaled>=base*precision){u++;d*=base;scaled=(n*precision+d/2n)/d;}
 const shown=u===0?n.toString()+(units[0]?' '+units[0]:''):(scaled/precision).toString()+'.'+(scaled%precision).toString().padStart(bytes?3:2,'0')+' '+units[u];
 return {shown,exact:n.toString()+(bytes?' B':'')};
}
function ibnHybridCounter(id,short,exact){
 const el=Oe(id);if(!el)return;
 if(!short||!exact){pe(id,'—');el.removeAttribute('title');el.removeAttribute('tabindex');el.removeAttribute('role');delete el.dataset.hybridExact;delete el.dataset.hybridShort;delete el.dataset.hybridExpanded;return;}
 el.dataset.hybridExact=exact;el.dataset.hybridShort=short;el.title=exact;el.tabIndex=0;el.setAttribute('role','button');pe(id,el.dataset.hybridExpanded==='1'?exact:short);
 if(!el.dataset.hybridBound){el.dataset.hybridBound='1';const toggle=()=>{if(!el.dataset.hybridExact)return;el.dataset.hybridExpanded=el.dataset.hybridExpanded==='1'?'0':'1';pe(id,el.dataset.hybridExpanded==='1'?el.dataset.hybridExact:el.dataset.hybridShort);};el.addEventListener('click',toggle);el.addEventListener('keydown',e=>{if(e.key==='Enter'||e.key===' '){e.preventDefault();toggle();}});}
}
function metricCount(id,n,bytes=false){let r=ibnHybridScale(n,bytes);ibnHybridCounter(id,r?.shown,r?.exact)}
function metricCoin(id,n){try{if(!/^\d{1,40}$/.test(String(n)))throw Error();let x=BigInt(n),d=1000000n,u=0,units=["","K","M","G","T","P","E"];while(u<units.length-1&&x>=d*1000n){d*=1000n;u++}let exact=gi(x),short=exact;if(u){let z=(x*1000n+d/2n)/d;if(z>=1000000n&&u<units.length-1){u++;d*=1000n;z=(x*1000n+d/2n)/d}short="≈ "+(z/1000n)+"."+String(z%1000n).padStart(3,"0")+" "+units[u]+" IBN"}ibnHybridCounter(id,short,exact)}catch{ibnHybridCounter(id,null,null)}}
function metricSpeed(k){try{if(!/^\d{1,40}$/.test(String(k)))return "—";let n=BigInt(k),u=1,d=1000n,units=["kbps","Mbps","Gbps","Tbps","Pbps","Ebps"];while(u<units.length-1&&n>=d*1000n){u++;d*=1000n}let v=(n*1000n+d/2n)/d;return String(v/1000n)+"."+String(v%1000n).padStart(3,"0")+" "+units[u]}catch{return "—"}}
function ibnHybridCycleMetric(t){let a=ibnHybridScale(t.verified_bytes,true),b=ibnHybridScale(t.reserved_bytes,true),j=ibnHybridScale(t.paid_jobs,false);ibnHybridCounter('cycleBytes',a&&b?a.shown+' / '+b.shown:null,a&&b?a.exact+' / '+b.exact:null);ibnHybridCounter('cycleJobs',j?.shown,j?.exact);}

function hl(e){if(!be||e.address!==be.address)return;St=e;let t=e.cycle,n=!!t&&Number(e.remaining_seconds)>0;hi("legacyRate",t?.rate_mbps?String(t.rate_mbps)+" Mbps":"—"),mi=n?performance.now()+Number(e.remaining_seconds)*1e3:0,Oe("mineRate").disabled=n&&!t.paused,n&&!t.paused&&(Oe("mineRate").value=String(t.rate_mbps)),Oe("startMine").disabled=autoReady||nr||!e.relay_ready||n||!!walletPending(),Oe("pauseMine").disabled=autoReady||nr||!e.relay_ready||!n||t.paused||!!walletPending(),Oe("resumeMine").disabled=autoReady||nr||!e.relay_ready||!n||!t.paused||!!walletPending(),Oe("requestData").disabled=true,t&&(ibnHybridCycleMetric(t)),pe("relayExplain",e.relay_ready?"Proof TEST \u0111\xE3 s\u1EB5n s\xE0ng. Ch\u1EC9 th\u01B0\u1EDFng c\xE1c c\xF4ng vi\u1EC7c c\xF3 x\xE1c nh\u1EADn tr\xEAn chain.":e.proof_active?"Proof chain \u0111\xE3 n\xE2ng c\u1EA5p. Relay TEST ch\u01B0a \u0111\u01B0\u1EE3c b\u1EADt tr\xEAn PC.":"Blockchain ch\u01B0a n\xE2ng c\u1EA5p proof; gi\u1EEF nguy\xEAn v0.3.1 TEST.")}async function f3(e,t,sendProof=null){
 await loginCheck();if(be!==t)throw Error("Wallet locked");if(e.autoKind==="proof"&&(!autoRun||!miningExecutionAllowed()))throw Error("Mining paused");
 let n=e.autoKind&&fairFees?mineKey(t.address):IBN_VAULT_BASE+":pending:"+t.address;
 if(await G2(n,e.hash,t),be!==t)throw es(n,e.hash),Error("Wallet locked");
 if(e.autoKind&&fairFees){try{localStorage.setItem(n+":meta",JSON.stringify({hash:e.hash,kind:e.autoKind,draw:e.autoDraw||"",height:String(autoState?.height||"0"),rate:e.autoRate||0,paused:e.autoPaused===true,start:e.autoStart===true}));if(JSON.parse(localStorage.getItem(n+":meta")).hash!==e.hash)throw Error("Unable to save mining transaction metadata")}catch(ex){es(n,e.hash);throw ex}}
 if(e.autoKind==="proof"&&(!autoRun||!miningExecutionAllowed()||!loginUsable())){es(n,e.hash);throw Error("Mining paused before submission")}try{let r=sendProof?await sendProof(e.raw):await mt("broadcast",{tx:e.raw});if(r.hash!==e.hash)throw Error("Sai TX hash");if(e.autoKind&&autoRun&&be===t)runtimeSignal(t.address);if(r.status==="rejected"&&Number(r.code)!==0)throw es(n,e.hash),Error("CheckTx t\u1EEB ch\u1ED1i: "+r.log);for(let o=0;o<10;o++){await new Promise(s=>setTimeout(s,1500));let i=await mt("tx",{hash:e.hash});if(e.autoKind&&autoRun&&be===t&&i.hash===e.hash)runtimeSignal(t.address);if(i.hash===e.hash&&["confirmed","failed"].includes(i.status)){if(es(n,e.hash),i.status!=="confirmed")throw Error("TX b\u1ECB t\u1EEB ch\u1ED1i t\u1EA1i block");return}}throw Error("TX ch\u01B0a r\xF5. Tra c\u1EE9u hash tr\u01B0\u1EDBc khi thao t\xE1c l\u1EA1i.")}catch(r){throw dl(),r}}async function gc(e,t,n){if(await Sr(),be!==t||n!==et)throw Error("Wallet or chain not ready");if(!ln?.exists)throw Error(autoText("Wallet saved. Zero-balance mining registration is not active in this blockchain version yet.","Ví đã lưu. Phiên bản blockchain này chưa kích hoạt đăng ký đào từ số dư 0 IBN."));let r=e(ln);if(r.autoKind&&fairFees?minePending():walletPending())throw Error("Pending transaction in this queue");if(pe("miningResult","\u0110ang ch\u1EDD block: "+r.hash),await f3(r,t),be!==t||n!==et)throw Error("V\xED \u0111\xE3 kh\xF3a.");await Sr()}It("startMine",async e=>{let t=be,n=Number(jt("mineRate"));if(!t||!St?.relay_ready)throw Error("Relay chưa sẵn sàng.");await Sr();if(be!==t||e!==et||!St?.relay_ready||!ln?.exists||Br())throw Error(autoText("Wallet or chain not ready.","Ví hoặc blockchain chưa sẵn sàng."));if(autoReady||St.cycle&&Number(St.remaining_seconds)>0)throw Error(autoText("Mining cycle already exists","Đã có chu kỳ mining"));let need=BigInt(ho)*BigInt(!St.offer||Number(St.offer.price_per_mib)!==1e6?2:1);if(BigInt(ln.balance)<need)throw Error(autoText("Insufficient IBN TEST for mining transaction fees.","Không đủ IBN TEST trả phí giao dịch mining."));confirm(Er==="ko"?ibnTranslateUI(!St.offer||Number(St.offer.price_per_mib)!==1e6?"Start TEST mining for 24 hours? Register provider + open cycle: 0.04 IBN total fees.":"Start TEST mining for 24 hours? Open cycle: 0.02 IBN fee.","ko"):Er==="en"?(!St.offer||Number(St.offer.price_per_mib)!==1e6?"Start TEST mining for 24 hours? Register provider + open cycle: 0.04 IBN total fees.":"Start TEST mining for 24 hours? Open cycle: 0.02 IBN fee."):(!St.offer||Number(St.offer.price_per_mib)!==1e6?"Bắt đầu mining TEST 24 giờ? Đăng ký provider + mở chu kỳ: tổng phí 0,04 IBN.":"Bắt đầu mining TEST 24 giờ? Mở chu kỳ: phí 0,02 IBN."))&&((!St.offer||Number(St.offer.price_per_mib)!==1e6)&&await gc(r=>O2(t,r),t,e),await gc(r=>I2(t,n,r),t,e),pe("miningResult","Chu k\u1EF3 24 gi\u1EDD \u0111\xE3 x\xE1c nh\u1EADn. \u0110ang t\xECm vi\u1EC7c th\u1EADt."))});It("pauseMine",async e=>{let t=be;if(!t||!St?.cycle)throw Error("Ch\u01B0a c\xF3 chu k\u1EF3");if(autoReady)throw Error("Wrong mining mode");await Sr();if(be!==t||e!==et||!St?.relay_ready||!St.cycle||Number(St.remaining_seconds)<=0)throw Error(autoText("No active cycle","Không còn chu kỳ"));if(St.cycle.paused)throw Error(autoText("Already paused","Đã tạm dừng"));if(!confirm(autoText("Pause current Relay mining? Fee 0.02 IBN.","Tạm dừng Mining Relay? Phí 0,02 IBN.")))return;await gc(n=>qd(t,Number(St.cycle.rate_mbps),!0,n),t,e),pe("miningResult","\u0110\xE3 t\u1EA1m d\u1EEBng, kh\xF4ng \u0111\u1EB7t l\u1EA1i chu k\u1EF3.")});It("resumeMine",async e=>{let t=be;if(!t||!St?.cycle)throw Error("Ch\u01B0a c\xF3 chu k\u1EF3");if(autoReady)throw Error("Wrong mining mode");await Sr();if(be!==t||e!==et||!St?.relay_ready||!St.cycle||Number(St.remaining_seconds)<=0)throw Error(autoText("No active cycle","Không còn chu kỳ"));if(!St.cycle.paused)throw Error(autoText("Already active","Đang hoạt động"));if(!confirm(autoText("Resume or change rate? Fee 0.02 IBN.","Tiếp tục hoặc đổi mức? Phí 0,02 IBN.")))return;await gc(n=>qd(t,Number(jt("mineRate")),!1,n),t,e),pe("miningResult","\u0110\xE3 ti\u1EBFp t\u1EE5c, gi\u1EEF nguy\xEAn th\u1EDDi gian.")});// Single browser mining lease: no private seed stored in the lease. Web Locks prevent cloned tabs.
// Wallet authorization and mining permission are separate. No password/seed is transmitted.
let loginToken="",loginWallet="",loginLockRelease=null,loginChecked=0,loginBeat=null,loginGeneration=0,loginVerified=false,loginRetryAt=0,loginBackoff=5000,pendingMiningRelease="",miningReleaseTask=null;
function sessionRevoked(e){return e?.httpStatus===401||/^(WALLET_LOGIN_REVOKED|WALLET_LOGIN_REPLACED|WALLET_LOGIN_EXPIRED)$/.test(String(e?.message||e))}
function sessionTransportError(e){return ["AbortError","TimeoutError","TypeError","SyntaxError","NetworkError"].includes(e?.name)||e?.httpStatus===408||e?.httpStatus===429||Number(e?.httpStatus)>=500||String(e?.message||e)==="WALLET_SESSION_PENDING"}
function loginUsable(){return !!be&&!!loginToken&&loginWallet===be.address&&loginVerified&&performance.now()-loginChecked<=15000&&navigator.onLine!==false}
function loginRender(){
 let msg=!be?"":loginUsable()?autoText("Wallet session verified","Phiên ví đã xác minh"):autoText("Connection interrupted — wallet remains open; signing/mining wait for session verification.","Kết nối gián đoạn — ví vẫn mở; ký giao dịch và Mining chờ xác minh lại phiên.");
 hi("wallet-session-state",msg);
 sendButtonPaint()
}
function loginSuspend(err){
 loginVerified=false;loginChecked=0;po="";runtimeInvalidate();autoRawSample=null;
 if(Date.now()>=loginRetryAt){loginRetryAt=Date.now()+(err?.httpStatus===429?30000:loginBackoff);loginBackoff=Math.min(30000,loginBackoff*2)}
 loginRender();if(autoReady)dashboardMiningStatus(autoState)
}
const loginStoreKey=a=>"ibn-wallet-online-login-v2:"+a;
function savedLogin(a){try{let t=sessionStorage.getItem(loginStoreKey(a));return /^[A-Za-z0-9_-]{43}$/.test(t||"")?t:null}catch{return null}}
function storeLogin(a,t){try{if(t){sessionStorage.setItem(loginStoreKey(a),t);if(sessionStorage.getItem(loginStoreKey(a))!==t)throw Error("Login storage unavailable")}else sessionStorage.removeItem(loginStoreKey(a))}catch(e){if(t)throw e}}
function loginMessage(e){let msg=String(e?.message||e);if(sessionTransportError(e))return autoText("Connection interrupted. Wallet session will be checked again.","Kết nối gián đoạn. Hệ thống sẽ kiểm tra lại phiên ví.");if(msg.includes("WALLET_LOGIN_ACTIVE")||msg.includes("PROFILE_TAB_ACTIVE"))return autoText("This wallet is already open in another tab. Close or lock it first.","Ví này đang đăng nhập ở tab khác. Hãy khóa hoặc đóng tab đó trước.");if(e?.httpStatus===401||msg.includes("WALLET_LOGIN_REVOKED")||msg.includes("WALLET_LOGIN_REPLACED"))return autoText("Wallet logged in elsewhere; this session is locked.","Ví đã đăng nhập ở thiết bị khác; phiên này đã bị khóa.");if(msg.includes("WALLET_LOGIN_EXPIRED"))return autoText("Wallet session expired. Unlock again.","Phiên ví hết hạn. Hãy mở khóa lại.");return msg}
function dropLogin(){let f=loginLockRelease;loginLockRelease=null;if(f)f()}
async function acquireWalletTab(a,epoch){
 if(!navigator.locks?.request)throw Error(autoText("Secure wallet login requires browser tab locking.","Đăng nhập ví an toàn cần trình duyệt hỗ trợ khóa tab."));
 await new Promise((resolve,reject)=>navigator.locks.request("ibn-wallet-login-v2:"+a,{ifAvailable:true},lock=>{
  if(!lock){reject(Error("PROFILE_TAB_ACTIVE"));return}if(epoch!==et){reject(Error("Wallet locked"));return}
  let hold=new Promise(r=>{loginLockRelease=r});resolve();return hold;
 }).catch(reject));
}
async function loginAuthorize(e,epoch,recovered){
 await ns();if(stageHealth?.single_wallet_login!==true)throw Error(autoText("Online wallet login API upgrade required.","Cần cập nhật API đăng nhập ví."));
 await acquireWalletTab(e.address,epoch);let token="";
 try{if(!localStorage.getItem(Yt)||localStorage.getItem(cl)!==e.address||epoch!==et)throw Error("Wallet storage changed");let profile=await minerProfileID(),resume=savedLogin(e.address);if(recovered&&!resume)throw Error("WALLET_LOGIN_EXPIRED");
  let r=await mt("relay-challenge",{address:e.address});if(r.address!==e.address||!/^[a-f0-9]{32}$/.test(r.nonce)||epoch!==et)throw Error("Invalid login challenge");
  let sig=Wi(e,gr.encode("IBN-RELAY-SESSION-V032|"+zr+"|"+e.address+"|"+r.nonce+"|PROFILE|"+profile+"|WALLET-LOGIN-V2"));
  let q=await mt("relay-session",{address:e.address,nonce:r.nonce,public_key:wr(e.publicKey),signature:wr(sig),profile_id:profile,...(resume?{resume_token:resume}:{})});
  if(q.wallet_login!==true||q.address!==e.address||!/^[-_A-Za-z0-9]{43}$/.test(q.token)||q.lease_seconds!==120)throw Error("Invalid login response");token=q.token;
  if(epoch!==et)throw Error("Wallet locked");storeLogin(e.address,token);loginToken=token;loginWallet=e.address;loginChecked=performance.now();loginVerified=true;loginRetryAt=0;loginBackoff=5000;loginGeneration++;
 }catch(err){if(token)void mt("relay-logout",{},token).catch(()=>{});if(String(err.message).includes("WALLET_LOGIN_EXPIRED")||String(err.message).includes("WALLET_LOGIN_REPLACED"))storeLogin(e.address,null);dropLogin();throw Error(loginMessage(err))}
}
function walletLost(err){let msg=loginMessage(err);rs();$d("wallet");rr(msg);}
async function loginCheck(){
 let token=loginToken,a=loginWallet,gen=loginGeneration;if(!token||!be||be.address!==a)throw Error("WALLET_LOGIN_REVOKED");
 if(loginBeat)return loginBeat;
 if(navigator.onLine===false||Date.now()<loginRetryAt){if(loginVerified)loginSuspend(Error("WALLET_SESSION_PENDING"));throw Error("WALLET_SESSION_PENDING")}
 let task=(async()=>{try{
  let x=await mt("relay-heartbeat",{},token);
  if(gen!==loginGeneration||token!==loginToken)throw Error("WALLET_LOGIN_REVOKED");
  if(x.address!==a||x.wallet_login!==true)throw Error("WALLET_LOGIN_REVOKED");
  loginChecked=performance.now();loginVerified=true;loginRetryAt=0;loginBackoff=5000;loginRender();
  if(pendingMiningRelease===token&&!autoRun&&!minerIntent)void releaseMiningToken(token);
  return token
 }catch(err){
  if(gen===loginGeneration&&token===loginToken){if(sessionRevoked(err))walletLost(err);else loginSuspend(err)}
  throw sessionRevoked(err)?err:Error("WALLET_SESSION_PENDING")
 }})();loginBeat=task;try{return await task}finally{if(loginBeat===task)loginBeat=null}
}
function loginRelease(){
 let t=loginToken,a=loginWallet;loginGeneration++;loginToken="";loginWallet="";loginChecked=0;loginVerified=false;loginRetryAt=0;loginBackoff=5000;loginBeat=null;pendingMiningRelease="";dropLogin();
 if(a)storeLogin(a,null);if(t)void mt("relay-logout",{},t).catch(()=>{})
}
function loginSigningCheck(e){if(!e||e!==be||!loginUsable())throw Error("WALLET_SESSION_PENDING")}
let minerBrowserRelease=null,minerBrowserWallet="",minerBrowserPending=null,minerIntent=false;
const minerTokenKey=a=>"ibn-hybrid-mining-resume-v1:"+a;
function minerStored(a){try{let t=sessionStorage.getItem(minerTokenKey(a));return /^[A-Za-z0-9_-]{43}$/.test(t||"")?t:null}catch{return null}}
function minerStore(a,t){try{if(t)sessionStorage.setItem(minerTokenKey(a),t);else sessionStorage.removeItem(minerTokenKey(a))}catch{}}
async function minerBrowserClaim(a,epoch){
 if(minerBrowserWallet===a&&minerBrowserRelease)return;
 if(!navigator.locks?.request)throw Error(autoText("Mining requires a browser with secure tab locking. Wallet access remains available.","Mining cần trình duyệt hỗ trợ khóa tab an toàn. Ví vẫn sử dụng được."));
 if(!minerBrowserPending){let pending=new Promise((resolve,reject)=>{
 navigator.locks.request("ibn-single-miner-v1:origin-profile",{ifAvailable:true},lock=>{
  if(!lock){reject(Error(autoText("This browser profile already has a mining session in another tab.","Trình duyệt này đã có phiên Mining ở tab khác.")));return}
  if(!be||be.address!==a||epoch!==et){reject(Error("Wallet locked"));return}
  let hold=new Promise(release=>{minerBrowserRelease=release;minerBrowserWallet=a});resolve();return hold;
 }).catch(reject)});minerBrowserPending=pending;pending.finally(()=>{if(minerBrowserPending===pending)minerBrowserPending=null}).catch(()=>{})}
 await minerBrowserPending;if(minerBrowserWallet!==a||epoch!==et)throw Error("Wallet locked")
}
function minerBrowserDrop(){let done=minerBrowserRelease;minerBrowserRelease=null;minerBrowserWallet="";if(done)done()}
async function releaseMiningToken(t){
 if(!t||t!==loginToken||!loginUsable())return;
 if(miningReleaseTask)return miningReleaseTask;
 let task=(async()=>{try{await mt("relay-release-mining",{},t);if(pendingMiningRelease===t)pendingMiningRelease=""}catch{}})();
 miningReleaseTask=task;try{await task}finally{if(miningReleaseTask===task)miningReleaseTask=null}
}
async function minerRelease(a){
 minerIntent=false;po="";let t=loginToken;
 try{if(t&&minerBrowserWallet===a){pendingMiningRelease=t;await releaseMiningToken(t)}}finally{minerBrowserDrop()}
}
async function minerProfileID(){return navigator.locks.request("ibn-mining-profile-id-v1",()=>{let k="ibn-mining-profile-id-v1",id=localStorage.getItem(k);if(!/^[a-f0-9]{32}$/.test(id||"")){id=di(crypto.getRandomValues(new Uint8Array(16)));localStorage.setItem(k,id);if(localStorage.getItem(k)!==id)throw Error("Mining profile storage unavailable")}return id})}
async function pl(e,t){
 if(be!==e||et!==t)throw Error("Wallet locked");await loginCheck();if(miningReleaseTask)await miningReleaseTask;pendingMiningRelease="";if(be!==e||et!==t||!loginUsable())throw Error("WALLET_SESSION_PENDING");await minerBrowserClaim(e.address,t);
 try{if(!po){let r=await mt("relay-claim-mining",{},loginToken);if(r.address!==e.address||r.mining_claimed!==true||be!==e||et!==t)throw Error("Mining lease rejected");po=loginToken}return po}
 catch(err){po="";if(!sessionTransportError(err)&&loginUsable()){minerBrowserDrop();minerIntent=false;autoRun=false;sessionMine(false)}throw Error(String(err.message).includes("PROFILE_MINING_ACTIVE")?autoText("This browser already has a mining session.","Trình duyệt này đang đào bằng ví khác."):loginMessage(err))}}
It("requestData",async()=>{throw Error("Yêu cầu dữ liệu thủ công đã tắt.")});async function u3(){if(autoReady||!be||!St?.relay_ready||yc||nr||document.hidden)return;let e=be,t=et;yc=!0;try{let n=await pl(e,t),r=await mt("relay-poll",{},n);if(be!==e||t!==et)return;hl({...r.state,relay_ready:!0}),yo=r.online?performance.now():0;uxCaptureRewards(r.jobs,e.address);let o=0n,i=[];for(let s of r.jobs){if(s.state==="paid"&&s.receiver===e.address&&pe("requestResult","D\u1EEF li\u1EC7u \u0111\xE3 x\xE1c minh, blockchain \u0111\xE3 thanh to\xE1n. Block "+s.receipt?.block_height),s.state==="paid"&&s.miner===e.address&&s.receipt){let a=BigInt(s.receipt.reward_uibn),c=BigInt(s.receipt.amount_uibn)-BigInt(s.receipt.burned_uibn),d=a+c;BigInt(s.job.cycle_started_unix)===BigInt(St.cycle?.started_unix||0)&&(o+=d),i.push("\u2713 Block "+s.receipt.block_height+" \u2022 Nh\u1EADn "+gi(d)+" (bonus "+gi(a)+") \u2022 "+s.id),s.id===mc&&(pe("miningResult","Blockchain \u0111\xE3 x\xE1c nh\u1EADn th\u01B0\u1EDFng \u2022 Block "+s.receipt.block_height),mc="")}if(be!==e||t!==et)break;if(s.miner===e.address&&s.state==="open"){let a=await mt("relay-source",{id:s.id},n);if(be!==e||t!==et||a.job.provider!==e.address||a.job.session_id!==s.id)continue;let c=Dd(a.data);if(c.length!==Number(a.job.expected_bytes)||di((0,ol.sha256)(c))!==a.job.data_sha256)throw Error("Hash d\u1EEF li\u1EC7u kh\xF4ng kh\u1EDBp.");let d=Wi(e,_2(a.job,"provider"));await mt("relay-upload",{id:s.id,data:wr(c),public_key:wr(e.publicKey),signature:wr(d)},n),mc=s.id,pe("miningResult","\u0110\xE3 chuy\u1EC3n ti\u1EBFp "+c.length+" bytes, ch\u1EDD b\xEAn nh\u1EADn x\xE1c nh\u1EADn.")}else if(s.receiver===e.address&&s.state==="uploaded"){let a=await mt("relay-download",{id:s.id},n);if(be!==e||t!==et||a.job.session_id!==s.id)continue;let c=Dd(a.data);if(c.length!==Number(a.job.expected_bytes)||di((0,ol.sha256)(c))!==a.job.data_sha256)throw Error("D\u1EEF li\u1EC7u nh\u1EADn sai hash.");let d=gr.encode("IBN-RELAY-RECEIPT-V032|"+zr+"|"+e.address+"|"+a.job.session_id+"|"+a.job.data_sha256+"|"+a.job.expected_bytes),u=Wi(e,d);await mt("relay-receipt",{id:s.id,public_key:wr(e.publicKey),signature:wr(u)},n),pe("requestResult","\u0110\xE3 nh\u1EADn "+c.length+" bytes v\xE0 x\xE1c minh SHA256. \u0110ang ch\u1EDD blockchain.")}}be===e&&t===et&&(pe("earnedProof",gi(o)),pe("proofHistory",i.join(`
`)||"Ch\u01B0a c\xF3 receipt \u0111\xE3 x\xE1c nh\u1EADn."))}catch(n){yo=0,po="",be===e&&pe("miningResult",n.message)}finally{yc=!1}}setInterval(()=>{if(autoReady)return;let e=!!yo&&performance.now()-yo<2e4&&!document.hidden&&!!St?.cycle&&!St.cycle.paused&&Number(St.remaining_seconds)>0,t=St&&!St.relay_ready;if(Oe("relayIndicator").dataset.online=t?"waiting":e?"yes":"no",pe("relayIndicator",t?"Ch\u01B0a b\u1EADt":e?"Online":"No connect"),mi){let n=Math.max(0,Math.ceil((mi-performance.now())/1e3));pe("cycleRemain",[Math.floor(n/3600),Math.floor(n%3600/60),n%60].map(r=>String(r).padStart(2,"0")).join(":")),n===0&&(mi=0,yo=0,be&&Sr().catch(()=>{}))}},1e3);setInterval(u3,5e3);var rl=!1;async function $2(){if(!(rl||nr||yc||!miningExecutionAllowed()||!(bc||al))){rl=!0;try{let e=St?.relay_ready,t=await ns();be&&t.mining_ready!==e&&await Sr()}catch{}finally{rl=!1}}}setInterval(()=>renderNextRetarget(stageHealth),6000);new MutationObserver(()=>renderNextRetarget(stageHealth)).observe(document.documentElement,{attributes:true,attributeFilter:["lang"]});document.addEventListener("visibilitychange",()=>{if(!document.hidden){renderActiveMinerCount(null);$2()}});window.addEventListener("offline",()=>renderActiveMinerCount(null));// Integrated inside the existing noncustodial Hybrid wallet closure.
// Explicit user activation, no proof fee from miner balance. TEST only.
var fairFees=false,autoReady=false,autoRun=false,autoBusy=false,autoState=null,autoProbe=null,autoWallet="",autoError="",autoClockShown=null,autoClockTarget=null,autoPhase="",autoUnlockIntent=false,autoRetryAt=0;
// Local runtime clock. UI only: never used by signing, rewards or PoB proofs.
// Atomic IndexedDB read/write serializes tabs sharing this origin and wallet.
// One elapsed foreground tick per wall-second bucket; never reconstruct gaps.
function createMiningRuntimeStore(dbName="ibn-hybrid-local-mining-clock-v1"){
 let dbPromise=null;
 const open=()=>dbPromise||(dbPromise=new Promise((resolve,reject)=>{
  let r=indexedDB.open(dbName,1);
  r.onupgradeneeded=()=>{r.result.createObjectStore("clock")};
  r.onsuccess=()=>resolve(r.result);r.onerror=()=>reject(r.error);r.onblocked=()=>reject(Error("Mining clock storage blocked"));
 }));
 return async (wallet,baseline,bucket,increment,gate=null)=>{
  const db=await open();
  return new Promise((resolve,reject)=>{
   let tx=db.transaction("clock","readwrite"),table=tx.objectStore("clock"),read=table.get(wallet),result;
   tx.oncomplete=()=>resolve(result);tx.onabort=tx.onerror=()=>reject(tx.error||Error("Mining clock storage unavailable"));
   read.onsuccess=()=>{
    let r=read.result;
    if(!r||!Number.isSafeInteger(r.seconds)||r.seconds<0||!Number.isSafeInteger(r.last)||r.last<0){
     r={seconds:baseline,last:bucket,stopped:gate===true};
     table.put(r,wallet);
    }else if(gate!==null){
     r={seconds:r.seconds,last:Math.max(r.last,bucket),stopped:gate===true};
     table.put(r,wallet);
    }else if(increment&&!r.stopped&&bucket>r.last&&r.seconds<Number.MAX_SAFE_INTEGER){
     r={seconds:r.seconds+1,last:bucket,stopped:false};
     table.put(r,wallet);
    }
    result=r.seconds;
   };
  });
 };
}
const autoRuntimeStore=createMiningRuntimeStore();
let autoRuntimeWallet="",autoRuntimeSeconds=null,autoRuntimeLast=null,autoRuntimeFresh=null,autoRuntimeBusy=false,autoRuntimeFailed=false;
function mobileMiningDevice(){return navigator.userAgentData?.mobile===true||/Android|iPhone|iPad|iPod|Mobile/i.test(navigator.userAgent)||(/Mac/i.test(navigator.platform||"")&&navigator.maxTouchPoints>1)}
function miningExecutionAllowed(){return !document.hidden||(!mobileMiningDevice()&&(autoRun||sessionResumePending))}
var screenWake=null,screenWakeTask=null,screenWakeGeneration=0,screenWakeRetry=0,screenWakeDenied=false;
function screenWakeWanted(){return mobileMiningDevice()&&!!be&&autoRun&&!document.hidden}
function wakeStatus(){
 const n=Oe("wake-lock-status");if(!n)return;n.hidden=!mobileMiningDevice()||!autoRun;if(n.hidden)return;
 if(screenWake&&!screenWake.released)hi("wake-lock-status",autoText("Screen stays awake","Đang giữ màn hình sáng"));
 else if(!navigator.wakeLock?.request||screenWakeDenied)hi("wake-lock-status",autoText("Keep the display on during Mining","Hãy giữ màn hình sáng khi Mining"));
 else hi("wake-lock-status",autoText("Keeping display awake…","Đang giữ màn hình sáng…"))
}
function releaseScreenWake(){screenWakeGeneration++;let w=screenWake;screenWake=null;if(w)void w.release().catch(()=>{});screenWakeDenied=false;screenWakeRetry=0}
async function updateScreenWake(){
 if(!screenWakeWanted()){if(screenWake||screenWakeTask)releaseScreenWake();wakeStatus();return}
 if(!navigator.wakeLock?.request){wakeStatus();return}
 if(screenWake&&!screenWake.released||screenWakeTask||Date.now()<screenWakeRetry){wakeStatus();return}
 let generation=screenWakeGeneration;
 let task=(async()=>{try{
  let w=await navigator.wakeLock.request("screen");
  if(generation!==screenWakeGeneration||!screenWakeWanted()){await w.release();return}
  screenWake=w;screenWakeDenied=false;w.addEventListener("release",()=>{if(screenWake===w){screenWake=null;screenWakeRetry=Date.now()+1000;wakeStatus()}},{once:true})
 }catch{if(generation===screenWakeGeneration){screenWakeDenied=true;screenWakeRetry=Date.now()+30000}}})();
 screenWakeTask=task;try{await task}finally{if(screenWakeTask===task)screenWakeTask=null;wakeStatus()}
}
function runtimeInvalidate(){autoRuntimeFresh=null;autoRuntimeLast=null}
function runtimeSignal(address){if(be?.address===address&&miningExecutionAllowed()&&loginUsable()&&navigator.onLine!==false)autoRuntimeFresh={address,time:performance.now()}}
function runtimeScope(){
 let a=autoReady&&be?.address||"";
 if(autoRuntimeWallet!==a){autoRuntimeWallet=a;autoRuntimeSeconds=null;autoRuntimeLast=null;autoRuntimeFailed=false;if(autoRuntimeFresh?.address!==a)autoRuntimeFresh=null}
 return a;
}
async function runtimeGate(stop){
 const a=runtimeScope(),c=autoState?.cycle;if(!a||!c||autoWallet!==a)return;
 autoRuntimeLast=null;
 let seed=Number(BigInt(c.active_ns||"0")/1000000000n);
 if(!Number.isSafeInteger(seed)||seed<0)return;
 try{let n=await autoRuntimeStore(a,seed,Math.floor(Date.now()/1000),false,stop);if(runtimeScope()===a){autoRuntimeSeconds=n;runtimeRender()}}
 catch{if(runtimeScope()===a){autoRuntimeFailed=true;runtimeRender()}}
}
function runtimeLabel(){return autoRuntimeSeconds===null?"—":autoFmt(BigInt(autoRuntimeSeconds)*1000000000n)}
function runtimeRender(){if(!autoReady)return;let label=runtimeLabel();hi("auto-clock",label);hi("dash-cycle",label);hi("auto-runtime-note",autoRuntimeFailed?autoText("Device clock unavailable","Đồng hồ thiết bị chưa khả dụng"):autoText("Device runtime, not a proof or reward.","Thời gian thiết bị, không phải proof hay thưởng."))}
async function runtimeTick(){
 const a=runtimeScope(),c=autoState?.cycle;
 if(autoRuntimeBusy||!a||!c||autoWallet!==a)return;
 const now=performance.now(),bucket=Math.floor(Date.now()/1000);
 const online=autoRuntimeFresh?.address===a&&now-autoRuntimeFresh.time<=8000;
 const eligible=!!(autoRun&&!c.paused&&autoFeeOK(autoState)&&miningExecutionAllowed()&&loginUsable()&&navigator.onLine!==false&&online);
 const elapsed=autoRuntimeLast!==null?now-autoRuntimeLast:0;
 const increment=eligible&&elapsed>=500&&elapsed<=1800;
 autoRuntimeLast=eligible?now:null;
 if(!increment&&autoRuntimeSeconds!==null&&(!eligible||autoRuntimeFailed))return;
 let seed=Number(BigInt(c.active_ns||"0")/1000000000n);
 if(!Number.isSafeInteger(seed)||seed<0)return;
 autoRuntimeBusy=true;
 try{
  const count=await autoRuntimeStore(a,seed,bucket,increment);
  if(runtimeScope()===a){autoRuntimeSeconds=count;autoRuntimeFailed=false;runtimeRender()}
 }catch{if(runtimeScope()===a){autoRuntimeFailed=true;autoRuntimeSeconds=null;runtimeRender()}}
 finally{autoRuntimeBusy=false}
}

// Display raw signed witness round-trip goodput separately from capped consensus speed.
var autoRawSample=null;
function rawWitnessKbps(proof,n){
 try{
  if(!Number.isInteger(n)||n<3||n>5||!Array.isArray(proof?.observations)||proof.observations.length!==n)return null;
  let seen=new Set(),rates=[];
  for(let o of proof.observations){
   let key=String(o.key_index),bs=String(o.bytes_round_trip),ns=String(o.elapsed_ns);
   if(!/^[0-4]$/.test(key)||seen.has(key)||!/^\d{1,7}$/.test(bs)||!/^\d{1,11}$/.test(ns))return null;
   seen.add(key);let b=BigInt(bs),elapsed=BigInt(ns);
   if(b<32768n||b>524288n||elapsed<1000000n||elapsed>12000000000n)return null;
   rates.push(b*8n*1000000n/elapsed);
  }
  rates.sort((a,b)=>a<b?-1:a>b?1:0);
  return rates[Math.floor((rates.length-1)/2)];
 }catch{return null}
}
// Three distinct values: a fresh witness sample, the wallet's chosen limit,
 // and the latest finalized credited amount from one exact consensus draw.
function bandwidthUInt(x,max){
 if(!/^(0|[1-9][0-9]{0,18})$/.test(String(x)))return null;
 let n=BigInt(x);return n<=max?n:null
}
function selectConfirmedBandwidth(s,d,address){
 if(!address)return null;
 const max=1000000n, heightMax=9223372036854775807n;
 let result=null,conflict=false;
 function take(draw,measured,credited){
  const h=bandwidthUInt(draw,heightMax),m=bandwidthUInt(measured,max),c=bandwidthUInt(credited,max);
  if(h===null||h===0n||m===null||c===null||c>m)return;
  if(result&&h===result.draw&&(m!==result.measured||c!==result.credited)){conflict=true;return}
  if(!result||h>result.draw){result={draw:h,measured:m,credited:c};conflict=false}
 }
 if(s?.chain_id===zr&&s.cycle?.miner===address&&s.last_round?.finalized===true){
  const h=bandwidthUInt(s.last_round.draw_height,heightMax),head=bandwidthUInt(s.height,heightMax);
  if(h!==null&&head!==null&&h<=head)take(h,s.last_round.measured_kbps,s.last_round.credited_kbps)
 }
 if(d?.ready===true&&d.chain_id===zr&&d.address===address&&Array.isArray(d.proofs)){
  const indexed=bandwidthUInt(d.indexed_height,heightMax);
  for(const r of d.proofs){
   const h=bandwidthUInt(r.draw,heightMax);
   if(r.miner!==address||String(r.code)!=="0"||!["won","accepted_no_win"].includes(r.result)||!(/^[a-fA-F0-9]{64}$/).test(String(r.draw_hash))||h===null||indexed===null||h>indexed)continue;
   take(h,r.measured,r.credited)
  }
 }
 return conflict?null:result
}
function autoRawPaint(s){
 const address=be?.address,own=!!address&&autoWallet===address&&s?.chain_id===zr&&s?.cycle?.miner===address,c=own?s.cycle:null;
 let sample=autoRawSample;
 if(!autoReady||!own||!autoRun||!miningExecutionAllowed()||!loginUsable()||navigator.onLine===false||c.paused||!sample||sample.address!==address||sample.revision!==String(c.revision)||sample.epoch!==et||performance.now()-sample.at>25000||Oe("connected").dataset.online!=="yes")sample=null;
 hi("auto-speed",sample?metricSpeed(sample.kbps):"—");
 hi("auto-speed-detail",sample?autoText(sample.confirmed?"Accepted • target #":"Pending • target #",sample.confirmed?"Đã nhận • mục tiêu #":"Chờ xác nhận • mục tiêu #")+sample.draw:autoText("Waiting for fresh sample","Chờ mẫu đo mới"));
 const cap=bandwidthUInt(c?.rate_mbps,1000n);
 hi("auto-current-rate",cap!==null&&cap>0n?cap+" Mbps":"—");
 hi("auto-ratecap",cap!==null&&cap>0n?cap+" Mbps":"—");
 const r=selectConfirmedBandwidth(own?s:null,ledgerData,address);
 hi("auto-credit",r?metricSpeed(r.credited):"—");
 hi("auto-credit-detail",r?autoText("Finalized draw #","Block đã chốt #")+r.draw:autoText("No finalized proof","Chưa có proof đã chốt"));
 hi("auto-capped-speed",r?metricSpeed(r.measured):"—");
}
function autoText(en,vi){return ibnGlobalText(en,vi)}
function autoFeeOK(s){return fairFees?s?.fee_free===true&&s.proof_fee_uibn==="0"&&s.reward_receipt_fee_uibn==="100":s?.fee_sponsored===true}
var witnessModeHealth=null,stageHealth=null,rtcWitnessHealth=null,rtcWitnessHealthAt=0,rtcWitnessHealthBusy=false;
// Consensus V2 retarget: PoBAdvanceV2 checks floor((height-activation)/1000) at EndBlock.
// A displayed head is always a fresh node observation. No local extrapolation.
var liveHead=null,liveHigh=0n,liveReceived=0,liveFetch=null,livePollAt=0,livePollBusy=false,liveObservedHeight=0n,liveObservedMono=0;
function validLiveHead(h,now=Date.now()){
 try{let height=bandwidthUInt(h?.height,9223372036854775807n),age=now-Date.parse(h?.block_time);
  return !!h&&h.chain_id===zr&&h.hybrid===true&&h.wallet_version===15&&h.catching_up===false&&height!==null&&height>0n&&Number.isFinite(age)&&age>=-60000&&age<20000
 }catch{return false}
}
function liveHealthRead(){if(!liveFetch)liveFetch=mt("health").finally(()=>{liveFetch=null});return liveFetch}
function liveObserve(h){
 if(!validLiveHead(h))return false;
 let n=BigInt(h.height);if(n<liveHigh){explorerClear();return false;}
 if(n>liveObservedHeight){liveObservedHeight=n;liveObservedMono=performance.now()}
 liveHigh=n;liveHead=h;liveReceived=Date.now();rtcWitnessObserve(h);return true
}
function liveUnavailable(){liveHead=null;liveReceived=0;rtcWitnessObserve(null);renderLiveHead()}
function freshLiveHead(){return navigator.onLine!==false&&liveHead&&Date.now()-liveReceived<=15000&&validLiveHead(liveHead)?liveHead:null}
function compactHeight(id,v){
 let n=bandwidthUInt(v,9223372036854775807n);
 if(n===null||n===0n){ibnHybridCounter(id,null,null);return}
 let exact=n.toLocaleString(ibnLocale(true));
 let compact=n<1000000n?exact:ibnHybridScale(n,false)?.shown;
 ibnHybridCounter(id,compact,exact)
}
function retargetFmt(n){return String(n).replace(/\B(?=(\d{3})+(?!\d))/g,Er==="vi"?".":",")}
function currentConsensus(h){
 try{
  if(!h)return null;const s=h.consensus_snapshot;
  if(s?.status!=="ready"||s.source!=="consensus_rest"||s.retarget_window_blocks!==1000)return null;
  const max=9223372036854775807n,at=bandwidthUInt(s.state_height,max),head=bandwidthUInt(h.height,max),a=bandwidthUInt(s.retarget_activation_height,max),diff=bandwidthUInt(s.difficulty_milli,2000000n),next=bandwidthUInt(s.next_retarget_height,max);
  if(at===null||head===null||a===null||diff===null||next===null||a<=0n||at<a||diff<1000n||a!==BigInt(h.retarget_activation_height)||at>head+3n||head>at+3n||next!==a+((at-a)/1000n+1n)*1000n||head>=next)return null;
  return {s,at,diff,next,remain:next-at}
 }catch{return null}
}
function renderNextRetarget(){renderConsensusSnapshot()}
function renderConsensusSnapshot(){
 const h=freshLiveHead(),r=currentConsensus(h),s=r?.s;
 // Points are the exact integer difficulty_milli; 1000 points = baseline 1.000x.
 metricCount("auto-diff",r?.diff);
 hi("auto-diff-source",r?autoText("State #","Trạng thái #")+retargetFmt(r.at):"—");
 hi("mine-retarget",r?"Block #"+retargetFmt(r.next):"—");
 hi("mine-retarget-note",r?autoText("Remaining ","Còn ")+retargetFmt(r.remain)+autoText(" blocks"," block"):"—");
 metricCoin("auto-total",s?.paid_uibn);compactHeight("auto-draw",s?.next_draw_height);
 const rp=s&&s.reward_policy?.height===s.state_height?s.reward_policy:null;
 for(const [id,value] of [["auto-supply",rp?.supply_uibn],["auto-reserve",rp?.reserve_remaining_uibn],["supply",rp?.supply_uibn],["reserve",rp?.reserve_remaining_uibn],["hybridDistributed",rp?.distributed_uibn],["hybridBudget",rp?.block_budget_uibn]])metricCoin(id,value);
 let outside=null;try{if(rp&&BigInt(rp.supply_uibn)>=BigInt(rp.reserve_remaining_uibn))outside=BigInt(rp.supply_uibn)-BigInt(rp.reserve_remaining_uibn)}catch{}
 metricCoin("auto-outside",outside);
 hi("auto-era",rp?.halving_era??"—");hi("era",rp?.halving_era??"—");
 if(rp){hi("hybridPolicyStatus",autoText("On-chain","Trên blockchain"));Oe("hybridPolicyStatus").dataset.status="live";hi("hybridPolicyBlock","Block #"+retargetFmt(r.at))}
 else{hi("hybridPolicyStatus",autoText("Awaiting verified policy","Chờ chính sách xác minh"));Oe("hybridPolicyStatus").dataset.status="waiting";hi("hybridPolicyBlock","—")}
}
function renderLiveHead(){
 const h=freshLiveHead();
 for(const id of ["height","dash-height","miningLiveHeight","auto-height","pending-height"])compactHeight(id,h?.height);
 hi("live-head-note",h?new Date(h.block_time).toLocaleTimeString(ibnLocale(),{timeZone:"Asia/Ho_Chi_Minh",hour12:false}):autoText("Awaiting live node","Chờ node trực tiếp"));
 hi("hybridLastBlockTime",h?new Date(h.block_time).toLocaleTimeString(ibnLocale(),{timeZone:"Asia/Ho_Chi_Minh",hour12:false}):"—");
 pe("apiVersion",h?.platform_release||"—");hi("settingsApiVersion",h?.platform_release||"API —");
 pe("proofVersion",h?h.auto_pob_ready===true&&h.witness_quorum_ready===true?autoText("Online","Đang hoạt động"):autoText("Not ready","Chưa sẵn sàng"):"—");
 sl(!!h,h?zr:autoText("Unverified","Chưa xác minh"));
 renderActiveMinerCount(h);renderWitnessMode(h);renderConsensusSnapshot();rtcWitnessPaint();renderLedgerAnchor();if(monitorVisible())liveRoundRender()
}
async function refreshLiveHealth(force=false){
 if(!miningExecutionAllowed()||navigator.onLine===false||livePollBusy||(!force&&Date.now()-livePollAt<4500))return;
 livePollBusy=true;livePollAt=Date.now();
 try{let h=await liveHealthRead();if(!liveObserve(h))throw Error("stale health");stageHealth=h;if(!autoReady||!fairFees)autoMode(h);renderLiveHead()}
 catch{liveUnavailable()}finally{livePollBusy=false}
}
function renderStage(h){
 stageHealth=h;renderConsensusSnapshot();
 hi("nativeConsensusStatus",h?.native_consensus_pq===true&&h.native_consensus_key_type==="ML-DSA-65"&&/^\d+$/.test(String(h.native_consensus_observed_height))?autoText("Native consensus: ML-DSA-65 • node-reported commit #","Đồng thuận gốc: ML-DSA-65 • commit node ghi nhận #")+h.native_consensus_observed_height:autoText("Native consensus: last live verification unavailable.","Đồng thuận gốc: chưa lấy được xác minh mới nhất."));
 const live=!!h&&h.auto_pob_ready===true&&h.witness_quorum_ready===true&&h.witness_miner_auth===true&&fairFees;
 let banner=Oe("stageBanner");banner.hidden=live;
 if(live){hi("hybridStage",autoText("Auto-PoB online","Auto-PoB đang hoạt động"));return}
 if(!h){hi("hybridStage",autoText("Network not verified","Chưa xác minh kết nối"));hi("hybridStageDetail",autoText("Check the connection to the Hybrid node.","Kiểm tra kết nối node Hybrid."));return}
 hi("hybridStage",autoText("Mining not ready","Mining chưa sẵn sàng"));
 hi("hybridStageDetail",!h.auto_pob_ready?autoText("Auto-PoB is unavailable.","Auto-PoB chưa khả dụng."):!h.witness_quorum_ready||!h.witness_miner_auth?autoText("Witness verification is not ready.","Xác minh witness chưa sẵn sàng."):autoText("Network fee policy is not verified.","Chính sách phí mạng chưa được xác minh."));
}
function renderWitnessMode(h){
 const ok=h&&h.witness_mode==="separate-local-process"&&h.witness_miner_auth===true,ready=ok&&h.witness_quorum_ready===true;
 let n=Number(h?.witness_workers),q=Number(h?.witness_threshold);
 hi("witnessWorkerStatus",ready&&Number.isInteger(n)&&n>=q&&q>=3?autoText("Witness online: ","Witness online: ")+n+autoText(" • Minimum signatures: "," • Chữ ký tối thiểu: ")+q+autoText(" • Miner authenticated"," • Xác thực miner"):autoText("Witness verification unavailable","Xác minh witness chưa khả dụng"));
}
function refreshFeeCopy(){
 const verified=fairFees&&!!stageHealth;
 hi("transferFeeNote",verified?autoText("Network fee: 0.0005 IBN. Both signatures are created on this device.","Phí giao dịch: 0,0005 IBN. Hai chữ ký được tạo trên thiết bị."):autoText("Waiting for verified network fee.","Đang chờ xác minh phí mạng."));
 hi("miningFeeNote",verified?autoText("Mining: 0 IBN. Reward receipt fee: 0.0001 IBN, deducted from the reward.","Phí đào: 0 IBN. Phí nhận thưởng: 0,0001 IBN, trừ trong phần thưởng."):autoText("Waiting for verified mining fee policy.","Đang chờ xác minh chính sách phí đào."));
}
function renderActiveMinerCount(h){
 let a=h?.active_miners_24,ok=false;try{ok=navigator.onLine!==false&&Number.isFinite(Date.parse(h?.block_time))&&Math.abs(Date.now()-Date.parse(h.block_time))<45000&&a?.status==="ready"&&a.window===24&&Number.isSafeInteger(a.count)&&a.count>=0&&BigInt(a.end_height)===BigInt(h.height)-1n&&BigInt(a.start_height)===BigInt(a.end_height)-23n&&BigInt(a.indexed_height)>=BigInt(a.end_height)}catch{}
 hi("dash-active-miners",ok?new Intl.NumberFormat(ibnLocale(true)).format(a.count):"—");
 hi("dash-active-miners-detail",ok?autoText("Verified committed blocks #","Block đã xác minh #")+a.start_height+"–"+a.end_height:a?.status==="index_lag"?autoText("Index catching up; count unavailable","Đang đồng bộ chỉ mục; chưa có số liệu"):a?.status==="insufficient_history"?autoText("Waiting for 24 indexed blocks","Chờ đủ 24 block đã lập chỉ mục"):autoText("Verified count unavailable","Chưa có số liệu xác minh"));
}
function autoMode(h){renderActiveMinerCount(h);witnessModeHealth={witness_mode:h.witness_mode,witness_workers:h.witness_workers,witness_threshold:h.witness_threshold,witness_miner_auth:h.witness_miner_auth,witness_quorum_ready:h.witness_quorum_ready};renderWitnessMode(witnessModeHealth);
 autoReady=h.auto_pob_ready===true;fairFees=autoReady&&h.fair_fees_active===true&&h.transfer_fee_uibn==="500"&&h.proof_fee_uibn==="0"&&h.reward_receipt_fee_uibn==="100";ho=fairFees?"500":"20000";renderStage(h);refreshFeeCopy();
 Oe("auto-card").hidden=!autoReady;Oe("auto-proof-card").hidden=!autoReady;Oe("auto-reward-card").hidden=!autoReady;Oe("network-pob-ledger").hidden=!autoReady;
 for(const id of ["legacy-mining-card","legacy-start-actions","legacy-auto-note","legacy-request-card","legacy-receipt-card"])Oe(id).hidden=true;Oe("difficulty").parentElement.hidden=true;
 hi("auto-home-label",autoText("Device mining time","Thời gian đào (thiết bị)"));
 if(!autoReady){autoRun=false;autoState=null;autoClockShown=autoClockTarget=null;hi("auto-home-subtitle",autoText("Mining unavailable","Mining chưa khả dụng"))}else hi("auto-home-subtitle",autoText("Continuous Auto-PoB","Auto-PoB liên tục"));
 autoPaint(autoState);
}
function autoFmt(ns){let s=BigInt(ns||"0")/1000000000n;return String(s/3600n)+"h:"+String(s/60n%60n).padStart(2,"0")+(Er==="ko"?"분":Er==="en"?"m":"p")+":"+String(s%60n).padStart(2,"0")+"s"}
let rawStatsWallet="",rawStatsSamples=[];
function captureRawStats(sample){
 if(!sample?.confirmed||sample.address!==be?.address)return;
 if(rawStatsWallet!==sample.address){rawStatsWallet=sample.address;rawStatsSamples=[]}
 if(!rawStatsSamples.some(x=>x.draw===sample.draw))rawStatsSamples=[{draw:sample.draw,kbps:sample.kbps},...rawStatsSamples].slice(0,20)
}
function renderRawStats(){
 let samples=be?.address===rawStatsWallet?rawStatsSamples:[];
 hi("miner-avg-raw",samples.length?metricSpeed(samples.reduce((sum,x)=>sum+x.kbps,0n)/BigInt(samples.length)):"—");
 hi("miner-avg-raw-count",autoText("Current session samples: ","Mẫu phiên này: ")+samples.length);
}
// Dashboard only: current device/wallet status, not consensus state.
function dashboardMiningStatus(s){
 const c=be&&autoWallet===be.address?s?.cycle:null;
 const connected=Oe("connected").dataset.online==="yes";
 const fresh=!!be&&autoRuntimeFresh?.address===be.address&&performance.now()-autoRuntimeFresh.time<=8000;
 let state,label;
 if(!be){state="locked";label=autoText("Wallet locked","Ví đang khóa")}
 else if(c?.paused||(!autoRun&&c)){state="paused";label=autoText("Paused / stopped","Đã tạm dừng / dừng")}
 else if(navigator.onLine===false||!connected||autoRun&&!fresh&&!!autoError){state="no";label=autoText("No connection","Mất kết nối")}
 else if(!loginUsable()){state="no";label=autoText("Session verification pending","Chờ xác minh lại phiên")}
 else if(!miningExecutionAllowed()){state="paused";label=autoText("Mobile app not visible","App điện thoại không hiển thị")}
 else if(autoRun&&c&&fresh){state="yes";label=autoText("Online • Mining","Online • Đang Mining")}
 else if(autoRun||autoBusy){state="waiting";label=autoText("Connecting / verifying","Đang kết nối / xác minh")}
 else{state="waiting";label=autoText("Ready • start Mining","Sẵn sàng • Bấm Mining")}
 for(const id of ["relayIndicator","dash-relay"]){let el=Oe(id);if(el){el.dataset.online=state;el.textContent=label}}
}
// Latest wallet proof page only, no inferred lifetime percentages.
function dashboardProofStats(d,w){
 const rows=w&&Array.isArray(d?.proofs)?d.proofs:[];
 const accepted=new Set(["accepted_pending","accepted_no_win","won"]);
 let seen=new Set(),draws=new Set(),pending=0,rejected=0,duplicates=0,unknown=0,final=0,wins=0,ok=0,measured=[],credited=[];
 for(const r of rows){
  let tx=String(r.hash||"");if(!tx||seen.has(tx))continue;seen.add(tx);
  if(r.result==="duplicate"){duplicates++;continue}
  if(r.result==="rejected"){rejected++;continue}
  if(!accepted.has(r.result)){unknown++;continue}
  let draw=String(r.draw);if(draws.has(draw)){duplicates++;continue}draws.add(draw);ok++;
  if(r.result==="accepted_pending"){pending++;continue}
  final++;if(r.result==="won"&&/^\d+$/.test(String(r.draw_net))&&BigInt(r.draw_net)>0n)wins++;
  for(const [field,out] of [["measured",measured],["credited",credited]]){if(r[field]!=null&&/^\d+$/.test(String(r[field])))out.push(Number(r[field]))}
 }
 const avg=x=>x.length?(x.reduce((t,n)=>t+n,0)/x.length/1000).toFixed(3)+" Mbps":"—";
 const pct=(n,t)=>t?(100*n/t).toFixed(1)+"% ("+n+"/"+t+")":"—";
 hi("miner-accepted-rate",pct(ok,ok+rejected));
 hi("miner-win-rate",pct(wins,final));
 hi("miner-avg-measured",avg(measured));hi("miner-avg-credited",avg(credited));
 hi("miner-avg-measured-count",autoText("Finalized samples: ","Mẫu đã chốt: ")+measured.length);
 hi("miner-avg-credited-count",autoText("Finalized samples: ","Mẫu đã chốt: ")+credited.length);
 hi("miner-stats-scope",w?autoText("Latest wallet proof page only • indexed through #","Chỉ trang proof mới nhất của ví • đối chiếu đến #")+d.indexed_height+autoText(" • "," • ")+seen.size+autoText(" committed transactions"," giao dịch đã ghi"):autoText("Waiting for this wallet's verified ledger","Chờ sổ cái đã xác minh của ví"));
 hi("miner-stats-pending",autoText("Accepted awaiting draw: ","Đã nhận chờ chốt: ")+pending+autoText(" • Committed duplicates: "," • Trùng đã ghi: ")+duplicates+autoText(" • Other/unknown: "," • Khác/chưa rõ: ")+unknown+autoText(" • CheckTx/gateway records are not confirmed proofs."," • CheckTx/cổng kết nối không phải proof xác nhận."));
}

var autoReadError="";
function autoPaint(s){
 let c=be?s?.cycle:null,live=!!c&&!c.paused&&autoRun&&!!be;
 runtimeScope();
 let clock=runtimeLabel();
 hi("auto-clock",clock);
 hi("auto-chain-active",c?autoFmt(c.active_ns):"—");
 runtimeRender();
 hi("auto-lastproof",c&&BigInt(c.last_proof_draw||0)>0n?String(c.last_proof_draw):"—");
 let lastLedger=ledgerData?.address===be?.address?ledgerData?.rewards?.[0]:null;
 hi("auto-round-detail",lastLedger?autoText("Finalized reward #","Block thưởng đã xác nhận #")+lastLedger.height+" • "+autoText("Gross ","Thưởng gốc ")+ledgerAmount(lastLedger.gross)+" − "+autoText("Fee ","Phí ")+ledgerAmount(lastLedger.fee)+" = "+ledgerAmount(lastLedger.net):s?.last_round?.finalized?autoText("Finalized draw ","Lượt đã xác nhận ")+s.last_round.draw_height+" • "+autoText("Net reward ","Thưởng thực nhận ")+gi(String(s.last_round.reward_uibn||0))+(Number(s.last_round.receipt_fee_uibn)>0?" • "+autoText("Gross ","Thưởng gốc ")+gi(s.last_round.gross_reward_uibn)+" • "+autoText("Reserve fee ","Phí về quỹ ")+gi(s.last_round.receipt_fee_uibn):""):s?.last_round&&!s.last_round.finalized?autoText("Latest proof targets block #","Proof mới nhất chờ chốt block #")+s.last_round.draw_height:autoText("Awaiting verified reward history","Đang tải lịch sử thưởng đã xác minh"));
 hi("auto-verified",c?autoFmt(c.verified_ns):"—");
 autoRawPaint(s);
 

 
 renderConsensusSnapshot();
 hi("auto-status",!be?autoText("Start Mining to connect your wallet securely","Bấm Mining để kết nối ví an toàn"):autoPhase||(!autoFeeOK(s)?autoText("Checking mining fee policy","Đang kiểm tra chính sách phí"):live?autoText("Mining • searching for next eligible block","Đang đào • tìm block hợp lệ tiếp theo"):c?.paused?autoText("Paused","Đã tạm dừng"):autoText("Click Mining to start","Bấm Mining để bắt đầu")));
 hi("auto-error",autoError);
 hi("auto-data-status",!be?autoText("Open a TEST wallet to view your own mining history.","Mở ví TEST để xem lịch sử đào của riêng ví."):autoReadError?autoText("Mining state temporarily unavailable: ","Chưa lấy được trạng thái mining: ")+autoReadError:!s?autoText("Waiting for verified mining state.","Đang chờ trạng thái mining đã xác minh."):!c?autoText("No registered mining session yet. Press Mining to begin.","Chưa có phiên mining đăng ký. Bấm Mining để bắt đầu."):autoText("Verified mining state; fresh speed requires actual proof transfer.","Đã đọc trạng thái mining; tốc độ thực chỉ hiện khi có proof truyền dữ liệu mới."));
 Oe("auto-data-status").hidden=!autoReadError;
 let legacy=autoReady&&fairFees&&be&&Br();let old=Oe("old-pending-warning");old.hidden=!legacy;if(legacy){hi("old-pending-message",autoText("Older unresolved TX retained. Mining continues, but wallet transfers remain blocked until verified.","TX cũ chưa rõ được giữ nguyên. Mining vẫn tiếp tục; chức năng gửi IBN chờ đối soát."));hi("old-pending-hash",legacy);Oe("old-pending-hash").onclick=()=>{Oe("txHash").value=legacy;$d("network","tx-card");void explorerLookup("tx")}}
 hi("dash-cycle",clock);
 dashboardMiningStatus(s);renderRawStats();
 let hw=be&&ledgerData?.ready===true&&ledgerData.address===be.address?ledgerData.wallet:null;metricCount("dash-jobs",hw?.shares);metricCoin("dash-earned",hw?.net);
 hi("auto-home-reward-label",autoText("Confirmed mining rewards","Tổng thưởng đào xác nhận"));hi("auto-home-draw-label",autoText("Confirmed proofs","Proof đã xác nhận"));hi("auto-mining-title","Mining Auto-PoB");
 hi("auto-home-label",autoText("Device mining time","Thời gian đào (thiết bị)"));hi("auto-home-subtitle",autoText("Continuous Auto-PoB","Auto-PoB liên tục"));
 hi("auto-start",live?autoText("Mining Auto-PoB active","Đang Mining Auto-PoB"):autoText("Start Mining","Bắt đầu Mining"));Oe("auto-start").disabled=autoBusy||live||!autoReady;
 Oe("auto-pause").disabled=autoBusy||!be||!c||c.paused;
 Oe("auto-probe").disabled=autoBusy||!be||live;
 renderRateChoice(s,live);Oe("auto-rate").disabled=autoBusy||live||!scopedRateDraft(autoProbe,be?.address,et);
}
// Draft rate selection is local to this unlocked wallet. It never represents
 // the blockchain limit until the configuration transaction is confirmed.
var rateProbeSummary=null;
function validRate(n){return Number.isInteger(n)&&n>=1&&n<=1000}
function scopedRateDraft(p,address,epoch){return !!address&&p?.owner===address&&p.epoch===epoch&&validRate(p.low)&&validRate(p.high)&&p.low<=p.high}
function rateAction(c,rate){
 if(!validRate(rate))throw Error(autoText("Invalid mining limit","Giới hạn Mining không hợp lệ"));
 if(!c)return "register";
 if(!validRate(Number(c.rate_mbps)))throw Error(autoText("Invalid on-chain rate","Giới hạn blockchain không hợp lệ"));
 if(c.paused===true)return "resume";
 if(Number(c.rate_mbps)!==rate)return "pause_then_resume";
 return "continue"
}
function renderRateChoice(s,live){
 const address=be?.address,c=address&&autoWallet===address&&s?.cycle?.miner===address?s.cycle:null,sel=Oe("auto-rate");
 const scoped=scopedRateDraft(autoProbe,address,et);
 if(live||!scoped){
  if(live||autoProbe&&!scoped)autoProbe=null;
  let value=c&&validRate(Number(c.rate_mbps))?String(c.rate_mbps):"";
  let label=value?autoText("Current blockchain limit","Giới hạn blockchain")+ " • "+value+" Mbps":"—";
  if(sel.value!==value||sel.options.length!==1||sel.options[0]?.textContent!==label){let op=document.createElement("option");op.value=value;op.textContent=label;sel.replaceChildren(op)}
  hi("auto-rate-label",autoText("Contribution limit","Giới hạn đóng góp"));
 }else{
  hi("auto-rate-label",autoText("Proposed limit (apply on Mining)","Mức dự kiến (áp dụng khi Mining)"));
 }
 const result=rateProbeSummary?.owner===address&&rateProbeSummary?.epoch===et?rateProbeSummary:null;
 hi("auto-measured",result?autoText("Last measurement: ","Kết quả kiểm tra gần nhất: ")+result.low/1000+" – "+result.high/1000+" Mbps":autoText("Measure to choose MIN/MAX","Đo băng thông để chọn MIN/MAX"));
}
async function confirmedMiningConfig(z,rate,paused,minHeight=0n){
 const deadline=performance.now()+20000;
 while(performance.now()<deadline){
  if(be!==z.e||et!==z.epoch)throw Error("Wallet locked");
  const v=await autoRead(),c=v?.s.cycle;
  if(c&&c.miner===z.e.address&&Number(c.rate_mbps)===rate&&c.paused===paused&&/^\d+$/.test(String(v.s.height))&&BigInt(v.s.height)>=minHeight&&(/^\d+$/.test(String(c.changed_height)))&&BigInt(c.changed_height)<=BigInt(v.s.height))return v;
  await new Promise(r=>setTimeout(r,1250));
 }
 throw Error(autoText("Configuration not yet confirmed. Mining remains stopped; check again.","Cấu hình chưa được xác nhận. Mining vẫn dừng; kiểm tra lại."))
}
async function autoRead(){
 if(!autoReady||!be||!miningExecutionAllowed())return null;
 let e=be,epoch=et,token,s;try{token=await pl(e,epoch);s=await mt("auto-state",{},token)}catch(err){runtimeInvalidate();if(e===be&&epoch===et)autoReadError=loginMessage(err).slice(0,140);throw err}
 if(e!==be||epoch!==et)throw Error("Wallet locked");
 if(autoWallet!==e.address){autoWallet=e.address;autoRun=false;autoProbe=null;autoClockShown=autoClockTarget=null}
 autoReadError="";autoState=s;runtimeSignal(e.address);
 autoPaint(s);return {e,epoch,token,s};
}
/* IBN V16.14.21: bounded automatic WebRTC TEST relay, telemetry only, no reward. */
const rtcPilot={pc:null,ch:null,job:null,owner:null,busy:false,next:0,epoch:0,finished:false,signal:false,answer:false,started:false,received:0,buffer:null,last:null,state:'idle',abort:null,pingAbort:null,lastContact:0,lastPulse:0,failedJob:null};
function rtcPilotEligible(){return !!(stageHealth?.rtc_relay_pilot===true&&stageHealth?.light_node_pilot===true&&stageHealth?.light_anchor_hash==="C2E9B801ACBB4858A588C74139DF93A066FC3D9C0A3D954AF04E72A1AF79E465"&&stageHealth.rtc_relay_scope==='internet-stun-turn'&&stageHealth.rtc_relay_reward===false&&autoReady&&autoRun&&be&&autoWallet===be.address&&autoState?.cycle&&!autoState.cycle.paused&&loginUsable()&&minerBrowserRelease&&miningExecutionAllowed()&&navigator.onLine!==false&&autoRuntimeFresh?.address===be.address&&performance.now()-autoRuntimeFresh.time<=18000&&window.RTCPeerConnection&&crypto.subtle)}
// Witness presence is based on a fresh read of the authenticated gateway observation,
 // not mining activity, browser pairing or a cached stage banner.
function rtcWitnessObserve(h){
 rtcWitnessHealth=h||null;rtcWitnessHealthAt=h?Date.now():0;
}
function rtcWitnessStatus(h,received,now){
 const r=h?.rtc_relay_observation,w=r?.independent_witness,age=now-received,blockAge=now-Date.parse(h?.block_time);
 if(!h||!received||age<0||age>12000||!Number.isFinite(blockAge)||blockAge< -60000||blockAge>=45000||
 h.chain_id!==zr||h.hybrid!==true||h.catching_up!==false||h.rtc_relay_pilot!==true||h.rtc_relay_reward!==false||r?.status!=='ready'||
 !w||w.identity!=='singapore-relay-witness-1'||w.signature!=='Ed25519+ML-DSA-65'||w.reward!==false||typeof w.online!=='boolean')return {kind:'unknown',w:null};
 if(w.online===false)return {kind:'offline',w};
 let top=Number(h.height),tip=w.sentry_height;
 if(!Number.isSafeInteger(top)||top<=0||!Number.isSafeInteger(tip)||tip<=0||Math.abs(top-tip)>12)return {kind:'unknown',w};
 return {kind:'online',w};
}
function rtcWitnessPaint(){
 const x=navigator.onLine===false?{kind:'unknown',w:null}:rtcWitnessStatus(rtcWitnessHealth,rtcWitnessHealthAt,Date.now()),w=x.w;
 const el=Oe('rtc-witness-status');el.dataset.online=x.kind==='online'?'yes':x.kind==='offline'?'no':'waiting';
 hi('rtc-witness-status',x.kind==='online'?'Online':x.kind==='offline'?'Offline':autoText('Unverified','Chưa xác minh'));
 const n=w&&Number.isSafeInteger(w.verified_jobs)&&w.verified_jobs>=0&&Number.isSafeInteger(w.verified_bytes)&&w.verified_bytes>=0&&w.persistent===true;
 const small=n?' • '+ibnHybridScale(w.verified_jobs,false).shown+autoText(' verified blocks • ',' block xác minh • ')+ibnHybridScale(w.verified_bytes,true).shown:null;const exact=n?' • '+w.verified_jobs.toLocaleString()+autoText(' verified blocks • ',' block xác minh • ')+w.verified_bytes.toLocaleString()+' B':null;ibnHybridCounter('rtc-witness-count',small,exact);if(!n)hi('rtc-witness-count','');monitorWitnessRegistryPaint();
}
async function rtcWitnessRefresh(){return refreshLiveHealth()}
setInterval(()=>{renderLiveHead();void refreshLiveHealth()},5000);
window.addEventListener("offline",()=>liveUnavailable());
window.addEventListener("online",()=>{void refreshLiveHealth(true)});
document.addEventListener("visibilitychange",()=>{if(!document.hidden){liveUnavailable();void refreshLiveHealth(true)}});
Oe("policy").onclick=()=>void refreshLiveHealth(true);
// Light verifier bootstrap: pinned block already cross-checked on both PC
// validators and Singapore Sentry. Fixed roster TEST; no dynamic trust changes.
const LIGHT_PIN={chainId:zr,height:"50507",hash:"C2E9B801ACBB4858A588C74139DF93A066FC3D9C0A3D954AF04E72A1AF79E465"};
let lightAnchorPromise=null,lightTrustUntil=0,lightKey=null,lightLatest=null,lightFailure="",lightOwner=null;
// V16.15.16 verified block RAM cache, shadow only. No new fetch/mission/receipt/reward.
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

/* Separate useful source, optional; normal wallet/mining errors unaffected. */
const useful24SourceContract=(()=>{
'use strict';
// Browser PWA candidate only. Not injected into live V19. No signaling endpoint or network listener here.
const CHAIN='ibn-consensus-test-1',CAP=131072,MAX_LEASE=15000,CHUNK=16384;
function need(x,m){if(!x)throw Error(m)}
function canon(x){if(x===null||typeof x!=='object')return JSON.stringify(x);if(Array.isArray(x))return '['+x.map(canon).join(',')+']';return '{'+Object.keys(x).sort().map(k=>JSON.stringify(k)+':'+canon(x[k])).join(',')+'}'}
const exact=(x,k)=>x&&typeof x==='object'&&!Array.isArray(x)&&Object.keys(x).sort().join()===k.split(' ').sort().join();
const id=x=>typeof x==='string'&&/^[a-f0-9]{32}$/.test(x),hash=x=>typeof x==='string'&&/^[A-F0-9]{64}$/.test(x);
function dehex(s,n){need(typeof s==='string'&&s.length===2*n&&/^[a-fA-F0-9]+$/.test(s),'signature/key format');return Uint8Array.from(s.match(/../g),x=>parseInt(x,16))}
function metadata(m){need(exact(m,'height block digest bytes')&&Number.isSafeInteger(m.height)&&m.height>1&&hash(m.block)&&hash(m.digest)&&Number.isSafeInteger(m.bytes)&&m.bytes>0&&m.bytes<=CAP,'metadata invalid')}
const te=new TextEncoder();
async function verify(k,e,alg){need(exact(e,'body signature')&&e.body&&typeof e.body==='object','signed envelope');return crypto.subtle.verify(alg,k,dehex(e.signature,64),te.encode(canon(e.body)))}
function createBrowserSource({cache,context,brokerKey,sessionScope,signSource,now=Date.now,delay=ms=>new Promise(r=>setTimeout(r,ms))}){
 // brokerKey is a pre-authorized pinned Ed25519 public key; no trust-on-first-use.
 need(brokerKey&&brokerKey.algorithm.name==='Ed25519'&&id(sessionScope)&&typeof signSource==='function','trusted configuration');
 let active=false;const used=new Map();
 return Object.freeze({
 async serve(assignment,request,ch){
  if(active)return {status:'BUSY',reward:false};
  active=true;let raw=null;
  try{
   const a=assignment.body,t=now();
   need(await verify(brokerKey,assignment,'Ed25519'),'broker signature');
   need(exact(a,'domain chain kind source receiver receiver_key job nonce need meta issued expires')&&a.domain==='IBN-USEFUL-SIGNAL-V21'&&a.chain===CHAIN&&a.kind==='assignment'&&a.source===sessionScope&&id(a.receiver)&&a.receiver!==a.source&&id(a.job)&&id(a.nonce)&&id(a.need)&&Number.isSafeInteger(a.issued)&&Number.isSafeInteger(a.expires)&&a.issued<=t+1000&&a.expires>t&&a.expires-a.issued<=MAX_LEASE,'assignment scope');
   metadata(a.meta);
   for(const [k,e] of used)if(e<=t)used.delete(k);need(!used.has(a.job)&&used.size<32,'lease replay/cap');
   const r=request.body,key=await crypto.subtle.importKey('raw',dehex(a.receiver_key,65),{name:'ECDSA',namedCurve:'P-256'},false,['verify']);
   need(await verify(key,request,{name:'ECDSA',hash:'SHA-256'}),'receiver signature');
   need(exact(r,'domain chain kind source receiver job nonce need meta')&&r.domain===a.domain&&r.chain===CHAIN&&r.kind==='receive'&&['source','receiver','job','nonce','need','meta'].every(k=>canon(r[k])===canon(a[k])),'request scope');
   const ctx=context();need(ctx?.active&&ctx.scope===sessionScope&&ch?.label==='ibn-useful-v21'&&ch.readyState==='open','source/channel unavailable');
   used.set(a.job,a.expires);raw=cache.readForLease(a.meta,ctx);if(!raw)return {status:'CACHE_MISS',reward:false};
   const still=()=>{const c=context();return c?.active&&c.scope===sessionScope&&c.session===ctx.session&&now()<a.expires&&ch.readyState==='open'};
   need(still(),'lease expired');
   const header={domain:a.domain,chain:CHAIN,kind:'source-header',source:a.source,receiver:a.receiver,job:a.job,nonce:a.nonce,need:a.need,meta:a.meta};
   const signed=await signSource(header);need(still(),'source ended');ch.send(canon(signed));
   for(let i=0;i<raw.length;i+=CHUNK){
    let rounds=0;while(ch.bufferedAmount>65536){need(still()&&rounds++<80,'bounded backpressure');await delay(25)}
    need(still(),'lease expired');ch.send(raw.slice(i,i+CHUNK));
   }
   // Sending/queueing bytes is NOT a verified delivery or route. Receiver and witness required.
   return {status:'SOURCE_BYTES_QUEUED',bytes:raw.length,verified_delivery:false,route:null,reward:false};
  }catch{return {status:'DENIED_OR_UNAVAILABLE',verified_delivery:false,reward:false}}
  finally{if(raw)raw.fill(0);active=false}
 }});
}
return {createBrowserSource,canon};
})();
let useful24State=null,useful24Registering=null,useful24Job=null,useful24Generation=0,useful24Retry=0;
function useful24Cap(){try{return useful24.health(stageHealth?.useful_sync_shadow)}catch{return null}}
function useful24SourceActive(){return !!(rtcPilotEligible()&&useful24Cap()&&loginToken&&usefulCacheContext().active)}
function useful24Reset(){useful24Generation++;if(useful24Job)useful24.close(useful24Job.pc);useful24Job=null;useful24State=null;useful24Registering=null;useful24Retry=0}
async function useful24SourceRegister(){
 if(!useful24SourceActive())return null;
 const h=useful24Cap(),token=loginToken,session=et,owner=be.address;
 if(useful24State&&(useful24State.token!==token||useful24State.boot!==h.boot||useful24State.session!==session||useful24State.owner!==owner||useful24State.brokerPub!==h.broker_pub))useful24Reset();
 if(useful24State)return useful24State;if(useful24Registering)return useful24Registering;
 if(Date.now()<useful24Retry)return null;useful24Retry=Date.now()+6000;
 const gen=useful24Generation,active=()=>gen===useful24Generation&&useful24SourceActive()&&et===session&&be?.address===owner&&loginToken===token&&useful24Cap()?.boot===h.boot&&useful24Cap()?.broker_pub===h.broker_pub;
 const pending=(async()=>{try{const k=await useful24.key(),p=await useful24.pub(k.publicKey),s=await useful24.register(c3,token,h,k.privateKey,p,'source',null,active);if(!active())return null;
 s.session=session;s.owner=owner;s.brokerPub=h.broker_pub;s.advertised=new Set();s.used=new Map();s.contract=useful24SourceContract.createBrowserSource({cache:usefulVerifiedCache,context:()=>({...usefulCacheContext(),active:active(),scope:s.scope}),brokerKey:s.broker,sessionScope:s.scope,signSource:b=>useful24.sign(s.key,b)});useful24State=s;return s}catch{return null}})();
 useful24Registering=pending;try{return await pending}finally{if(useful24Registering===pending)useful24Registering=null}
}
async function useful24Advert(m){try{
 const s=await useful24SourceRegister();if(!s?.active())return;useful24.meta(m);
 const k=m.height+':'+m.digest;if(s.advertised.has(k))return;if(s.advertised.size>=32)s.advertised.delete(s.advertised.values().next().value);
 // Recheck private current cache possession; never advertise raw bytes.
 const raw=usefulVerifiedCache.readForLease(m,usefulCacheContext());if(!raw)return;raw.fill(0);
 s.advertised.add(k);try{await useful24.call(s,'advert',{meta:m})}catch{s.advertised.delete(k)}
}catch{}}
async function useful24SourceOffer(s,w){
 const a=await useful24.assignment(s,w,'source');if(useful24Job||!s.active())return;
 for(const [k,t]of s.used)if(t<=Date.now())s.used.delete(k);
 if(s.used.has(a.job)||s.used.size>=32)return;s.used.set(a.job,a.expires);
 const pc=new RTCPeerConnection({iceServers:[]});const j={pc,a};useful24Job=j;
 let timer,finish;
 try{
  const dc=pc.createDataChannel('ibn-useful-v21',{ordered:true});dc.binaryType='arraybuffer';
  const served=new Promise((ok,no)=>{finish=no;let once=false;dc.onmessage=async e=>{if(once)return;once=true;try{useful24.need(typeof e.data==='string'&&e.data.length<=12000&&useful24.live(s,a),'receive request unavailable');const q=await s.contract.serve(w.assignment,JSON.parse(e.data),dc);useful24.need(q.status==='SOURCE_BYTES_QUEUED','cache unavailable');const r=await useful24.receipt(s,a,'source_queued',null);useful24.need(r.status==='source_queued_not_verified','source receipt not accepted');while(dc.bufferedAmount>0&&useful24.live(s,a))await useful24.sleep(15);ok()}catch(x){no(x)}};dc.onerror=()=>no(Error('datachannel'));timer=setTimeout(()=>no(Error('useful lease expired')),Math.max(1,a.expires-Date.now()))});served.catch(()=>{});
  await pc.setLocalDescription(await pc.createOffer());await useful24.signal(s,a,'offer',await useful24.gather(pc,s,a));await pc.setRemoteDescription(await useful24.read(s,a,'answer'));await served;
 }finally{clearTimeout(timer);if(finish)finish(Error('closed'));useful24.close(pc);if(useful24Job===j)useful24Job=null}
}
function useful24Poll(j){
 // Only invoked from incumbent RTC poll response, never adds a miner poll.
 if(!useful24SourceActive()){if(useful24State||useful24Job)useful24Reset();return}
 void (async()=>{try{const s=await useful24SourceRegister();if(!s?.active())return;
 for(const m of usefulVerifiedCache.metadata(usefulCacheContext()))void useful24Advert(m);
 if(j?.useful_assignment&&!useful24Job)await useful24SourceOffer(s,j.useful_assignment)
 }catch{}})();
}

const usefulCacheLimits=Object.freeze({entries:4,bytes:524288,perBlock:131072,ttl:180000,window:40});
function createUsefulVerifiedCache(now=()=>performance.now(),schedule=fn=>setTimeout(fn,0),onInsert=()=>{}){
 const entries=new Map();let scope=null,pending=null,generation=0,total=0,conflict=false;
 const drop=k=>{const v=entries.get(k);if(v){total-=v.raw.byteLength;v.raw.fill(0);entries.delete(k)}};
 function clear(){generation++;for(const k of entries.keys())drop(k);if(pending){pending.raw.fill(0);pending=null}scope=null;conflict=false;total=0}
 function sync(ctx){
  if(!ctx?.active||!Number.isSafeInteger(ctx.session)||!Number.isSafeInteger(ctx.head)||ctx.head<=0){clear();return false}
  if(scope!==ctx.session){clear();scope=ctx.session}
  const t=now();for(const [k,v] of entries){if(t-v.at<0||t-v.at>=usefulCacheLimits.ttl||v.height>ctx.head+12||v.height<ctx.head-usefulCacheLimits.window)drop(k)}
  if(pending&&(t-pending.at<0||t-pending.at>=usefulCacheLimits.ttl||pending.height>ctx.head+12||pending.height<ctx.head-usefulCacheLimits.window)){pending.raw.fill(0);pending=null;generation++}
  return !conflict
 }
 function recordVerified(raw,meta,verified,contextFn){
  // Called only after rtcPilotVerify's existing SHA-256, chain/height/block/hash,
  // native PQ commit/tx validation and current authenticated mining session checks.
  // Never await or do networking here. One detached copy max, queued insertion.
  try{
   const ctx=contextFn();if(!sync(ctx)||pending)return false;
   if(!ArrayBuffer.isView(raw)||!Number.isSafeInteger(meta?.height)||meta.height<=0||meta.height>ctx.head+12||meta.height<ctx.head-usefulCacheLimits.window||!Number.isSafeInteger(meta.bytes)||meta.bytes<=0||meta.bytes>usefulCacheLimits.perBlock||raw.byteLength!==meta.bytes||!/^[A-F0-9]{64}$/.test(meta.block)||!/^[A-F0-9]{64}$/.test(meta.digest)||verified?.hash!==meta.block||String(verified.height)!==String(meta.height)||!Array.isArray(meta.txs)||JSON.stringify(verified.txHashes)!==JSON.stringify(meta.txs))return false;
   const at=now(),key=String(meta.height),prior=entries.get(key);
   if(prior){if(prior.block===meta.block&&prior.digest===meta.digest)return false;clear();scope=ctx.session;conflict=true;return false}
   while(entries.size>=usefulCacheLimits.entries||total+meta.bytes>usefulCacheLimits.bytes){const first=entries.keys().next().value;if(first===undefined)return false;drop(first)}
   const rawCopy=new Uint8Array(raw.buffer,raw.byteOffset,raw.byteLength).slice();const g=generation;
   pending={key,height:meta.height,block:meta.block,digest:meta.digest,at,raw:rawCopy};
   try{schedule(()=>{
    try{if(g!==generation||!pending||pending.raw!==rawCopy)return;const v=pending;pending=null;const ctx=contextFn();if(!sync(ctx)||g!==generation){rawCopy.fill(0);return}const t=now();if(t-v.at<0||t-v.at>=usefulCacheLimits.ttl||v.height>ctx.head+12||v.height<ctx.head-usefulCacheLimits.window){rawCopy.fill(0);return}if(entries.has(v.key)){rawCopy.fill(0);return}entries.set(v.key,v);total+=v.raw.byteLength;try{onInsert({height:v.height,block:v.block,digest:v.digest,bytes:v.raw.byteLength},ctx)}catch{}}catch{rawCopy.fill(0);clear()}
   })}catch{rawCopy.fill(0);pending=null;return false}
   return true
  }catch{return false}
 }
 function snapshot(ctx){try{if(!sync(ctx))return {state:conflict?'unknown':'waiting',entries:0,bytes:0,rewardChanged:false};return {state:entries.size?'ready':'waiting',entries:entries.size,bytes:total,rewardChanged:false}}catch{return {state:'unknown',entries:0,bytes:0,rewardChanged:false}}}
 function readForLease(meta,ctx){try{if(!sync(ctx)||!meta||!Number.isSafeInteger(meta.height))return null;const v=entries.get(String(meta.height));if(!v||v.block!==meta.block||v.digest!==meta.digest||v.raw.byteLength!==meta.bytes)return null;return v.raw.slice()}catch{return null}}
 function metadata(ctx){try{if(!sync(ctx))return [];return [...entries.values()].map(v=>({height:v.height,block:v.block,digest:v.digest,bytes:v.raw.byteLength}))}catch{return []}}
 return Object.freeze({recordVerified,snapshot,clear,readForLease,metadata});
}
// V16.15.19: event-driven metadata HINT only, never a block upload, job or reward.
let usefulHintFlight=null;
function usefulCacheHint(m,ctx){
 try{
  const h=freshLiveHead(),cap=h?.verified_cache_hints;
  if(usefulHintFlight||!ctx?.active||ctx.session!==et||!rtcPilotEligible()||!loginToken||cap?.policy!=='verified-cache-metadata-hints-v1'||cap.enabled!==true||cap.reward_changed!==false||cap.possession_verified!==false||cap.demand_enabled!==false)return;
  const token=loginToken,ctrl=new AbortController(),timer=setTimeout(()=>ctrl.abort(),2000);
  usefulHintFlight=ctrl;
  // Separate nonblocking request, not mt(): optional hint errors cannot suspend wallet/mining.
  void fetch(c3+'/rtc-cache-hint',{method:'POST',headers:{'Content-Type':'application/json',Authorization:'Bearer '+token},body:JSON.stringify(m),cache:'no-store',credentials:'omit',referrerPolicy:'no-referrer',signal:ctrl.signal}).catch(()=>{}).finally(()=>{clearTimeout(timer);if(usefulHintFlight===ctrl)usefulHintFlight=null});
 }catch{}
}
function usefulCancelHint(){try{if(usefulHintFlight)usefulHintFlight.abort()}catch{}}
const usefulVerifiedCache=createUsefulVerifiedCache(undefined,undefined,(m,c)=>{usefulCacheHint(m,c);void useful24Advert(m)});
function usefulCacheContext(){
 const h=freshLiveHead(),height=Number(h?.height);
 return {active:!!(rtcPilotEligible()&&be&&lightOwner===be.address&&lightTrustUntil>Date.now()&&h?.chain_id===zr&&Number.isSafeInteger(height)),session:et,head:height}
}
function usefulCachePaint(){try{
 const s=usefulVerifiedCache.snapshot(usefulCacheContext()),el=Oe('verified-cache-status');if(!el)return;
 const text=Er==='vi'?(s.state==='ready'?`${s.entries}/4 block • ${s.bytes.toLocaleString()} B (chỉ RAM)`:'Chờ block đã xác minh') : Er==='ko'?(s.state==='ready'?`${s.entries}/4 블록 • ${s.bytes.toLocaleString()} B (RAM 전용)`:'검증된 블록 대기 중') : (s.state==='ready'?`${s.entries}/4 blocks • ${s.bytes.toLocaleString()} B (RAM only)`:'Awaiting verified block');
 el.textContent=s.state==='unknown'?(Er==='vi'?'Chưa xác minh':Er==='ko'?'미검증':'Unverified'):text;
}catch{}}
function usefulCacheRecord(raw,m,verified){try{usefulVerifiedCache.recordVerified(raw,m,verified,usefulCacheContext)}catch{}}

function lightWipe(){useful24Reset();usefulCancelHint();try{usefulVerifiedCache.clear()}catch{}if(lightKey?.secretKey)lightKey.secretKey.fill(0);lightKey=null;lightLatest=null;lightFailure="";lightOwner=null}
let lightRenewAt=0,lightVerifiedPin=null;
async function lightAnchor(){
 if(lightVerifiedPin&&Date.now()<lightRenewAt&&Date.now()<lightTrustUntil)return lightVerifiedPin;
 if(!lightAnchorPromise){
  lightAnchorPromise=(async()=>{
   const a=await mt("light-anchor",{}),time=Date.parse(a.header?.time);rtcPilotNeed(a.reward===false&&a.trust==="pinned-testnet-checkpoint-v1"&&Number.isFinite(time)&&time<=Date.now()+60000,"trusted root unavailable");
   const pin=await globalThis.IBNLightVerifier.pinAnchor(a,LIGHT_PIN),roll=await globalThis.IBNRollingTrust.accept(a.rolling_trust??null,pin,globalThis.IBNLightVerifier,(sig,msg,pub)=>ic.verify(sig,msg,pub,{}));
   lightTrustUntil=roll.until;lightVerifiedPin=pin;lightRenewAt=Date.now()+6*3600000+Math.floor(Math.random()*600000);return pin;
  })();
 }
 const f=lightAnchorPromise;try{return await f}catch(e){if(lightVerifiedPin&&Date.now()<lightTrustUntil){lightRenewAt=Date.now()+60000;return lightVerifiedPin}throw e}finally{if(lightAnchorPromise===f)lightAnchorPromise=null}
}
function lightSignedMsg(j,route,address){
 return gr.encode(["IBN-LIGHT-RECEIPT-V1",zr,j.job,address,j.role,String(j.meta.height),j.meta.block,String(j.meta.bytes),j.meta.digest,route,LIGHT_PIN.hash].join("\n"))
}
function lightDeviceKey(address){
 if(lightOwner!==address){lightWipe();lightOwner=address}
 if(!lightKey){const seed=crypto.getRandomValues(new Uint8Array(32));try{lightKey=ic.keygen(seed)}finally{seed.fill(0)}}
 return lightKey
}
function lightReceipt(j,route,epoch){
 rtcPilotNeed(epoch===rtcPilot.epoch&&rtcPilotEligible()&&rtcPilot.light?.job===j.job&&rtcPilot.light.hash===j.meta.block,"light proof not verified for this job");
 const key=lightDeviceKey(be.address),sig=ic.sign(lightSignedMsg(j,route,be.address),key.secretKey,{});
 rtcPilotNeed(key.publicKey.length===1952&&sig.length===3309,"invalid light receipt signature");
 return {scheme:"ML-DSA-65",pub:btoa(String.fromCharCode(...key.publicKey)),sig:btoa(String.fromCharCode(...sig)),anchor_hash:LIGHT_PIN.hash}
}

function rtcNewPersonal(){return {sent:0n,sentBytes:0n,received:0n,receivedBytes:0n,signed:0n,route:{direct:{count:0n,bytes:0n},relay:{count:0n,bytes:0n},unknown:{count:0n,bytes:0n}},seen:new Set()}}
function rtcPersonalAccept(j,route,r,epoch){
 const x=rtcPilot;
 if(r.light_signed!==true||!['reported','complete'].includes(r.status)||epoch!==x.epoch||!rtcPilotEligible()||x.owner!==be?.address||x.job!==j.job||!rtcPilotMeta(j.meta)||!['sender','receiver'].includes(j.role)||!['direct','relay','unknown'].includes(route))return false;
 const p=x.personal||(x.personal=rtcNewPersonal());
 if(p.seen.has(j.job))return true;
 if(p.seen.size>=512)p.seen.delete(p.seen.values().next().value);
 p.seen.add(j.job);const n=BigInt(j.meta.bytes);p.signed++;
 if(j.role==='sender'){p.sent++;p.sentBytes+=n}else{p.received++;p.receivedBytes+=n}
 p.route[route].count++;p.route[route].bytes+=n;return true;
}
function rtcPersonalPaint(){
 const x=rtcPilot,p=be?.address&&x.owner===be.address?x.personal:null;
 const pair=(id,count,bytes)=>{const c=ibnHybridScale(count,false),b=ibnHybridScale(bytes,true);ibnHybridCounter(id,c&&b?c.shown+autoText(' jobs • ',' lượt • ')+b.shown:null,c&&b?c.exact+autoText(' jobs • ',' lượt • ')+b.exact:null)};
 pair('personal-sent',p?.sent,p?.sentBytes);pair('personal-received',p?.received,p?.receivedBytes);
 for(const [k,id] of [['direct','personal-direct'],['relay','personal-turn'],['unknown','personal-unknown']])pair(id,p?.route[k].count,p?.route[k].bytes);
 metricCount('personal-receipts',p?.signed);
 const d=be?.address&&x.owner===be.address?x.iceDiag:null;
 const desc=v=>v?'mDNS '+v.mdns+' • IPv6 '+v.host6+' • STUN4 '+v.srflx4+' • STUN6 '+v.srflx6+' • TURN '+v.relay:'—';
 hi('personal-ice-mode',d?.mode==='direct-first'?autoText('Direct first','Ưu tiên trực tiếp'):d?.mode==='turn-fallback'?autoText('TURN fallback','TURN dự phòng'):d?.mode==='normal'?autoText('Automatic','Tự động'):'—');
 hi('personal-ice-local',desc(d?.local));hi('personal-ice-peer',desc(d?.peer));
 hi('personal-ice-filtered',d?.filtered!==undefined?String(d.filtered):'—');
 hi('personal-ice-selected',d?.selected?d.selected.local+' / '+d.selected.remote:'—');
 let state='—';
 if(d?.selected?.route==='direct')state=autoText('Direct path selected','Đã chọn P2P trực tiếp');
 else if(d?.selected?.route==='relay'){
  state=d.mode==='turn-fallback'?autoText('TURN fallback selected after direct attempt','Đã chọn TURN dự phòng sau lượt trực tiếp'):autoText('TURN selected by ICE','ICE đã chọn TURN');
 }else if(d?.failed)state=autoText('Connection failed; no receipt counted','Kết nối thất bại; không tính biên nhận');
 hi('personal-ice-result',state);
 const prev=d?.mode==='direct-first'?d:be?.address&&x.owner===be.address?x.lastDirectDiag:null;
 hi('personal-last-direct-local',desc(prev?.local));hi('personal-last-direct-peer',desc(prev?.peer));
 let directResult='—';
 if(prev){directResult=prev.selected?.route==='direct'?autoText('Direct path selected','Đã chọn đường trực tiếp'):prev.fallback?autoText('Switched to TURN','Đã chuyển sang TURN'):prev.failed?autoText('No confirmed direct transfer','Chưa có truyền trực tiếp xác nhận'):autoText('Direct attempt','Đang thử kết nối trực tiếp')}
 hi('personal-last-direct-result',directResult);
}
function rtcHostV6(t){return t[7]==='host'&&/^[23][0-9a-f]{0,3}:[0-9a-f:]+$/i.test(t[4]||'')&&Number(t[5])>=1024}
function rtcDirectPolicy(){return stageHealth?.rtc_relay_observation?.direct_first?.policy==='miner-direct-first-v1'&&stageHealth.rtc_relay_observation.direct_first.reward===false}
function rtcMode(j){return j.witness_job===false&&['direct-first','turn-fallback'].includes(j.ice_mode)?j.ice_mode:'normal'}
function rtcConfig(j){const ice=rtcWanIce(j),mode=rtcMode(j);return {iceServers:mode==='direct-first'?[{urls:['stun:[2001:19f0:4400:250b:5400:7ff:fe36:3866]:3478']},ice[0]]:mode==='turn-fallback'?ice.slice(1):ice,iceTransportPolicy:mode==='turn-fallback'?'relay':'all'}}
function rtcIceCounts(sdp){const r={mdns:0,host6:0,srflx:0,srflx4:0,srflx6:0,relay:0,other:0};for(const l of String(sdp||'').split(/\r?\n/)){if(!l.startsWith('a=candidate:'))continue;const t=l.split(/\s+/);if(t[2]?.toLowerCase()!=='udp'){r.other++;continue}if(t[7]==='host'&&/\.local$/i.test(t[4]||''))r.mdns++;else if(rtcHostV6(t))r.host6++;else if(t[7]==='srflx'){r.srflx++;r[String(t[4]).includes(':')?'srflx6':'srflx4']++;}else if(t[7]==='relay')r.relay++;else r.other++}return r}
function rtcIcePeer(sdp){if(rtcPilot.iceDiag)rtcPilot.iceDiag.peer=rtcIceCounts(sdp?.sdp)}

function lightUiPaint(){
 rtcPersonalPaint();usefulCachePaint();
 const a=be?.address,active=!!a&&lightOwner===a&&lightLatest&&performance.now()-lightLatest.at<=180000;
 const el=Oe("light-node-status");
 if(el){el.dataset.online=active&&!lightFailure?"yes":lightFailure?"no":"waiting";hi("light-node-status",lightFailure?autoText("Not verified","Chưa xác minh"):active?autoText("Verified #","Đã xác minh #")+lightLatest.height:autoText("Awaiting block","Chờ block"))}
 hi("light-node-detail",lightFailure?lightFailure:active?autoText("ML-DSA-65 commit + TX hashes; fixed roster TEST. Local verification, not state execution.","Chữ ký ML-DSA-65 + hash TX; roster TEST cố định. Xác minh tại thiết bị, không thực thi state."):"—");
 const o=freshLiveHead()?.rtc_relay_observation;
 function valid(n){return Number.isSafeInteger(n)&&n>=0}
 const routes=o?.client_reported_route_pair_counts,bytes=o?.client_reported_route_bytes;
 let ok=o?.status==="ready"&&routes&&bytes&&["direct","relay","unknown"].every(k=>valid(routes[k])&&valid(bytes[k]));
 for(const [key,id] of [["direct","p2p-direct"],["relay","p2p-turn"],["unknown","p2p-unknown"]]){
  const exact=ok?String(routes[key])+autoText(" jobs • "," lượt • ")+String(bytes[key])+" B":null;
  const short=ok?ibnHybridScale(routes[key],false).shown+autoText(" jobs • "," lượt • ")+ibnHybridScale(bytes[key],true).shown:null;
  ibnHybridCounter(id,short,exact)
 }
 hi("relay-registered",o?.status==="ready"&&valid(o?.registered)?ibnHybridScale(o.registered,false).shown:"—");
 hi("light-receipts",o?.status==="ready"&&valid(o?.light_client_signed_receipts)?ibnHybridScale(o.light_client_signed_receipts,false).shown:"—")
}
function rtcPilotPaint(){rtcWitnessPaint();lightUiPaint();const label={idle:['Idle','Chờ Mining'],waiting:['Waiting for peer','Chờ kết nối'],paired:['Connecting','Đang kết nối'],sending:['Transferring','Đang truyền'],reported:['Awaiting confirmation','Chờ xác nhận'],complete:['Completed','Hoàn tất'],cooldown:['Next relay pending','Chờ lượt tiếp theo'],unavailable:['Retrying','Chờ kết nối lại'],capacity:['Pilot full','Đủ lượt thử']}[rtcPilot.state]||['Unavailable','Chưa kết nối'];hi('rtc-pilot-status',autoText(...label));const x=rtcPilot.last;hi('rtc-pilot-result',x?` • #${x.height} • ${x.bytes.toLocaleString()} B • ${x.role==='sender'?autoText('sent','đã gửi'):autoText('received','đã nhận')}`:'');hi('rtc-pilot-hash',x?`#${x.height} • ${x.path||'—'} • SHA256 ${x.digest}`:'—')}
function rtcPilotClose(){rtcPilot.epoch++;if(rtcPilot.abort)rtcPilot.abort.abort();if(rtcPilot.pingAbort)rtcPilot.pingAbort.abort();rtcPilot.abort=rtcPilot.pingAbort=null;const p=rtcPilot.pc,c=rtcPilot.ch;rtcPilot.pc=rtcPilot.ch=rtcPilot.job=rtcPilot.buffer=rtcPilot.light=null;rtcPilot.finished=rtcPilot.signal=rtcPilot.answer=rtcPilot.started=false;rtcPilot.received=0;if(c)try{c.close()}catch{}if(p)try{p.close()}catch{}}
async function rtcPilotCall(body,epoch=rtcPilot.epoch,presence=false){if(!rtcPilotEligible()||epoch!==rtcPilot.epoch)throw Error('pilot no longer active');const token=loginToken;const c=new AbortController(),timer=setTimeout(()=>c.abort(),9000);const slot=presence?"pingAbort":"abort";rtcPilot[slot]=c;try{const r=await fetch(c3+'/rtc-relay',{method:'POST',headers:{'Content-Type':'application/json',Authorization:'Bearer '+token},body:JSON.stringify({...body,...(body.op==='poll'&&rtcDirectPolicy()?{direct_v2:true}:{}),v:21}),credentials:'omit',cache:'no-store',signal:c.signal});if(!r.ok)throw Error('pilot HTTP '+r.status);const j=await r.json();if(j.chain_id!==zr||epoch!==rtcPilot.epoch||!rtcPilotEligible()||token!==loginToken)throw Error('pilot session changed');rtcPilot.lastContact=performance.now();if(body.op==="poll")useful24Poll(j);return j}finally{clearTimeout(timer);if(rtcPilot[slot]===c)rtcPilot[slot]=null}}
// Keep the actual authenticated server lease alive during a slow ICE exchange.
async function rtcPilotHeartbeat(){const x=rtcPilot,n=performance.now();if(!x.busy||!x.job||x.pingAbort||!rtcPilotEligible()||n-Math.max(x.lastContact,x.lastPulse)<10000)return;x.lastPulse=n;try{await rtcPilotCall({op:"poll"},x.epoch,true)}catch{} }
const rtcPilotNeed=(ok,msg)=>{if(!ok)throw Error(msg)};
async function rtcPilotHash(x){return Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',x)),b=>b.toString(16).padStart(2,'0')).join('').toUpperCase()}
function rtcPilotMeta(m){return !!(m&&Number.isSafeInteger(m.height)&&m.height>0&&Number.isSafeInteger(m.bytes)&&m.bytes>0&&m.bytes<=131072&&/^[A-F0-9]{64}$/.test(m.block)&&/^[A-F0-9]{64}$/.test(m.digest)&&Array.isArray(m.txs)&&m.txs.length<=1024&&m.txs.every(x=>/^[A-F0-9]{64}$/.test(x)))}
async function rtcPilotVerify(raw,m,job,epoch){
 try{
  rtcPilotNeed(rtcPilotMeta(m)&&raw.byteLength===m.bytes&&await rtcPilotHash(raw)===m.digest,"relay byte/hash mismatch");
  const x=JSON.parse(new TextDecoder("utf-8",{fatal:true}).decode(raw));
  rtcPilotNeed(x.format==="ibn-confirmed-block-json-v1"&&x.chain_id===zr&&x.height===m.height&&x.block_hash===m.block,"relay block mismatch");
  const time=Date.parse(x.block?.header?.time),head=freshLiveHead();
  rtcPilotNeed(Number.isFinite(time)&&time<=Date.now()+60000&&Date.now()-time<=180000,"relay block stale");
  rtcPilotNeed(head&&BigInt(m.height)<=BigInt(head.height)+12n&&BigInt(m.height)>=BigInt(head.height)-40n,"relay block outside live window");
  const pin=await lightAnchor(),verified=await globalThis.IBNLightVerifier.verifyRelay(x,pin,(sig,msg,pub)=>ic.verify(sig,msg,pub,{}));
  rtcPilotNeed(verified.hash===m.block&&verified.height===String(m.height)&&JSON.stringify(verified.txHashes)===JSON.stringify(m.txs)&&JSON.stringify(x.tx_hashes)===JSON.stringify(m.txs),"light proof metadata mismatch");
  rtcPilotNeed(epoch===rtcPilot.epoch&&rtcPilot.job===job&&rtcPilotEligible(),"relay session changed");
  lightDeviceKey(be.address);
  if(lightLatest){rtcPilotNeed(BigInt(verified.height)>=BigInt(lightLatest.height),"relay block regressed");if(verified.height===lightLatest.height)rtcPilotNeed(verified.hash===lightLatest.hash,"conflicting verified block")}
  rtcPilot.light={job,hash:verified.hash,height:verified.height};
  lightLatest={height:verified.height,hash:verified.hash,at:performance.now()};lightFailure="";usefulCacheRecord(raw,m,verified);lightUiPaint()
 }catch(e){if(epoch===rtcPilot.epoch){lightFailure=String(e.message||"light verification failed").slice(0,100);rtcPilot.light=null;lightUiPaint()}throw e}
}
function rtcWanIce(j){const v=j.ice_servers,ip='66.42.51.180';rtcPilotNeed(Array.isArray(v)&&v.length===2&&JSON.stringify(v[0].urls)===JSON.stringify(['stun:'+ip+':3478'])&&JSON.stringify(v[1].urls)===JSON.stringify(['turn:'+ip+':3478?transport=udp','turn:'+ip+':3478?transport=tcp'])&&/^\d{10,13}:[a-f0-9]{32}$/.test(v[1].username)&&/^[A-Za-z0-9+/]{27}=$/.test(v[1].credential),'TURN config invalid');return v}
async function rtcPilotRoute(p){try{const s=await p.getStats();const ids=[...new Set([...s.values()].filter(r=>r.type==='transport'&&r.selectedCandidatePairId).map(r=>r.selectedCandidatePairId))];if(ids.length>1)return 'unknown';let c=ids.length===1?s.get(ids[0]):null;if(ids.length===0){const pairs=[...s.values()].filter(r=>r.type==='candidate-pair'&&r.state==='succeeded'&&r.nominated);if(pairs.length===1)c=pairs[0]}if(!c||c.type!=='candidate-pair'||c.state!=='succeeded')return 'unknown';const a=s.get(c.localCandidateId),b=s.get(c.remoteCandidateId);const types=['host','srflx','prflx','relay'];if(!types.includes(a?.candidateType)||!types.includes(b?.candidateType))return 'unknown';const route=a.candidateType==='relay'||b.candidateType==='relay'?'relay':'direct';if(p===rtcPilot.pc&&rtcPilot.iceDiag)rtcPilot.iceDiag.selected={local:a.candidateType,remote:b.candidateType,route};return route}catch{return 'unknown'}}
function rtcPilotRouteLabel(route){return route==='direct'?autoText('Direct P2P','P2P trực tiếp'):route==='relay'?'TURN Singapore':'—'}
async function rtcPilotPath(p){return rtcPilotRouteLabel(await rtcPilotRoute(p))}
async function rtcPilotGather(p){if(p.iceGatheringState!=='complete')await new Promise((ok,no)=>{let fn=()=>{if(p.iceGatheringState==='complete'){clearTimeout(t);p.removeEventListener('icegatheringstatechange',fn);ok()}};let t=setTimeout(()=>{p.removeEventListener('icegatheringstatechange',fn);no(Error('ICE gathering timed out'))},20000);p.addEventListener('icegatheringstatechange',fn);fn()});const d=p.localDescription.toJSON(),lines=d.sdp.split(/\r?\n/).filter(l=>{if(!l.startsWith('a=candidate:'))return true;let t=l.split(/\s+/);const mode=rtcPilot.iceDiag?.mode||'normal',direct=t[7]==='srflx'||(t[7]==='host'&&/\.local$/i.test(t[4]||''))||(mode==='direct-first'&&rtcHostV6(t));return t[2]?.toLowerCase()==='udp'&&(mode==='turn-fallback'?t[7]==='relay':mode==='direct-first'?direct:direct||t[7]==='relay')});if(p===rtcPilot.pc&&rtcPilot.iceDiag){const before=rtcIceCounts(d.sdp),after=rtcIceCounts(lines.join('\r\n'));rtcPilot.iceDiag.local=after;rtcPilot.iceDiag.filtered=before.mdns+before.host6+before.srflx+before.relay+before.other-after.mdns-after.host6-after.srflx-after.relay-after.other;}rtcPilotNeed(lines.some(l=>l.startsWith('a=candidate:')),'No compatible ICE route');return {type:d.type,sdp:lines.join('\r\n')}}
function rtcPilotFail(){const x=rtcPilot;if(x.job)x.failedJob=x.job;if(x.iceDiag)x.iceDiag.failed=true;rtcPilotClose();x.state='unavailable';x.next=performance.now()+5500;rtcPilotPaint()}
async function rtcPilotReport(j,epoch){const route=await rtcPilotRoute(rtcPilot.pc),light=lightReceipt(j,route,epoch);const r=await rtcPilotCall({op:'receipt',job:j.job,bytes:j.meta.bytes,digest:j.meta.digest,route,light},epoch);rtcPilotNeed(rtcPersonalAccept(j,route,r,epoch),'light receipt not accepted');rtcPilot.last={...j.meta,role:j.role,path:rtcPilotRouteLabel(route)};rtcPilot.finished=true;rtcPilot.state=r.status==='complete'?'complete':'reported';rtcPilotPaint()}
function rtcPilotAttach(ch,j,epoch){rtcPilot.ch=ch;ch.binaryType='arraybuffer';ch.onopen=async()=>{if(epoch!==rtcPilot.epoch)return;rtcPilot.state='sending';rtcPilotPaint();if(j.role!=='sender'||rtcPilot.started)return;rtcPilot.started=true;try{const q=await rtcPilotCall({op:'payload',job:j.job},epoch);rtcPilotNeed(typeof q.data==='string'&&q.data.length<=174764,'payload size');const raw=Uint8Array.from(atob(q.data),v=>v.charCodeAt(0));await rtcPilotVerify(raw,j.meta,j.job,epoch);const limit=performance.now()+15000;for(let i=0;i<raw.length;i+=16384){while(ch.bufferedAmount>65536){rtcPilotNeed(rtcPilotEligible()&&ch.readyState==='open'&&performance.now()<limit&&epoch===rtcPilot.epoch,'relay paused');await new Promise(r=>setTimeout(r,10))}rtcPilotNeed(rtcPilotEligible()&&epoch===rtcPilot.epoch&&ch.readyState==='open','relay paused');ch.send(raw.subarray(i,i+16384))}}catch(e){if(epoch===rtcPilot.epoch)rtcPilotFail()}};ch.onmessage=async ev=>{if(epoch!==rtcPilot.epoch||rtcPilot.finished)return;try{rtcPilotNeed(rtcPilotEligible(),'mining stopped');if(j.role==='sender'){rtcPilotNeed(rtcPilot.started&&typeof ev.data==='string'&&ev.data.length<500,'invalid receipt');const r=JSON.parse(ev.data);rtcPilotNeed(r.job===j.job&&r.bytes===j.meta.bytes&&r.digest===j.meta.digest,'receipt mismatch');rtcPilot.finished=true;await rtcPilotReport(j,epoch);return}rtcPilotNeed(ev.data instanceof ArrayBuffer&&ev.data.byteLength>0&&ev.data.byteLength<=16384&&rtcPilot.received+ev.data.byteLength<=j.meta.bytes,'payload size mismatch');rtcPilot.buffer.set(new Uint8Array(ev.data),rtcPilot.received);rtcPilot.received+=ev.data.byteLength;if(rtcPilot.received===j.meta.bytes){rtcPilot.finished=true;await rtcPilotVerify(rtcPilot.buffer,j.meta,j.job,epoch);rtcPilotNeed(epoch===rtcPilot.epoch&&rtcPilotEligible()&&ch.readyState==='open','relay stopped');ch.send(JSON.stringify({job:j.job,bytes:j.meta.bytes,digest:j.meta.digest}));await rtcPilotReport(j,epoch)}}catch(e){if(epoch===rtcPilot.epoch)rtcPilotFail()}};ch.onerror=()=>{if(epoch===rtcPilot.epoch)rtcPilotFail()};ch.onclose=()=>{if(epoch===rtcPilot.epoch&&!rtcPilot.finished)rtcPilotFail()}}
async function rtcPilotStep(j){const x=rtcPilot;if(j.status==='complete'){x.failedJob=null;x.state='complete';if(x.job){rtcPilotClose();x.next=performance.now()+5500}return}if(j.status!=='paired'){x.failedJob=null;if(x.job)rtcPilotClose();x.state=j.status==='source_unavailable'?'unavailable':j.status;return}if(x.failedJob===j.job){x.state='unavailable';return}x.failedJob=null;rtcPilotNeed(/^[a-f0-9]{32}$/.test(j.job)&&['sender','receiver'].includes(j.role)&&rtcPilotMeta(j.meta)&&j.reward===false,'invalid relay job');if(x.job!==j.job){if(x.iceDiag?.mode==='direct-first'){const d=x.iceDiag;x.lastDirectDiag={local:d.local?{...d.local}:null,peer:d.peer?{...d.peer}:null,selected:d.selected?{...d.selected}:null,failed:!!d.failed,fallback:rtcMode(j)==='turn-fallback'}}rtcPilotClose();x.job=j.job;x.state='paired';x.iceDiag={local:null,peer:null,selected:null,failed:false,mode:rtcMode(j)};x.pc=new RTCPeerConnection(rtcConfig(j));x.buffer=j.role==='receiver'?new Uint8Array(j.meta.bytes):null;const epoch=x.epoch,p=x.pc;p.onconnectionstatechange=()=>{if(epoch===x.epoch&&p.connectionState==='failed')rtcPilotFail()};if(j.role==='sender')rtcPilotAttach(p.createDataChannel('ibn-auto-relay-v1',{ordered:true}),j,epoch);else p.ondatachannel=e=>{if(epoch!==x.epoch||x.ch||e.channel.label!=='ibn-auto-relay-v1'){e.channel.close();return}rtcPilotAttach(e.channel,j,epoch)}}const p=x.pc,epoch=x.epoch;if(j.role==='sender'&&!x.signal){await p.setLocalDescription(await p.createOffer());const sdp=await rtcPilotGather(p);const r=await rtcPilotCall({op:'offer',job:j.job,sdp},epoch);if(r.status==='direct_wait'){x.iceDiag.failed=true;x.state='unavailable'}x.signal=true}else if(j.role==='receiver'&&j.offer&&!x.signal){rtcIcePeer(j.offer);await p.setRemoteDescription(j.offer);await p.setLocalDescription(await p.createAnswer());const sdp=await rtcPilotGather(p);const r=await rtcPilotCall({op:'answer',job:j.job,sdp},epoch);if(r.status==='direct_wait'){x.iceDiag.failed=true;x.state='unavailable'}x.signal=true}else if(j.role==='sender'&&j.answer&&!x.answer){rtcIcePeer(j.answer);await p.setRemoteDescription(j.answer);x.answer=true}}
async function rtcPilotTick(){const x=rtcPilot;const owner=be?.address||null;if(owner!==x.owner){rtcPilotClose();lightWipe();x.owner=owner;x.last=null;x.personal=owner?rtcNewPersonal():null;x.iceDiag=null;x.lastDirectDiag=null;x.failedJob=null;x.lastContact=x.lastPulse=0;x.next=0}if(!rtcPilotEligible()){if(useful24State||useful24Job)useful24Reset();usefulCancelHint();try{usefulVerifiedCache.clear()}catch{}if(x.job){x.failedJob=x.job;rtcPilotClose()}x.state='idle';rtcPilotPaint();return}if(x.busy){void rtcPilotHeartbeat();return}if(performance.now()<x.next)return;x.busy=true;x.next=performance.now()+5500;try{const j=await rtcPilotCall({op:'poll'});await rtcPilotStep(j)}catch(e){rtcPilotFail()}finally{x.busy=false;rtcPilotPaint()}}
setInterval(rtcPilotTick,1500);document.addEventListener('visibilitychange',()=>{if(!rtcPilotEligible()&&rtcPilot.job){rtcPilot.failedJob=rtcPilot.job;rtcPilotClose()}});window.addEventListener('pagehide',()=>{rtcPilotClose();lightWipe()});window.addEventListener('offline',rtcPilotClose);new MutationObserver(rtcPilotPaint).observe(document.documentElement,{attributes:true,attributeFilter:['lang']});

function autoConfig(e,rate,paused,meta,start){
 if(!Number.isInteger(rate)||rate<1||rate>1000)throw Error("Invalid rate");
 let w=Qi.BinaryWriter.create().uint32(10).string(e.address).uint32(16).uint32(rate);
 if(!start)w.uint32(24).bool(paused);
 return Object.assign(dc(e,start?"/ibn.ibn.v1.MsgStartAutoPoB":"/ibn.ibn.v1.MsgConfigureAutoPoB",w.finish(),meta,"IBN TEST auto mining registration"),fairFees?{autoKind:"config",autoRate:rate,autoPaused:paused,autoStart:start}:{});
}
/* Enrollment admission work is one-time anti-spam, not mining or a fee. */
async function autoEnroll(z,rate,meta){
 const e=z.e,epoch=z.epoch,s=z.s;
 if(!fairFees||s.enrollment_ready!==true||!/^\d{1,20}$/.test(String(s.enrollment_anchor_height))||!Number.isInteger(rate)||rate<1||rate>1000||meta.exists!==false||meta.address!==e.address||meta.balance!=="0")throw Error(autoText("Zero-balance registration is not active or node data is invalid.","Chưa bật đăng ký ví số dư 0 hoặc dữ liệu node không hợp lệ."));
 const height=BigInt(s.enrollment_anchor_height),hash=autoBytes(s.enrollment_anchor_hash,32),address=(0,br.fromBech32)(e.address,90).data;
 if(height<=0n||address.length!==32)throw Error("Invalid enrollment anchor");
 const chain=gr.encode(zr),domain=gr.encode("IBN-HYBRID-ENROLL-V1\0"),data=new Uint8Array(domain.length+4+chain.length+8+32+32+4+8),dv=new DataView(data.buffer);let off=0;
 data.set(domain,off);off+=domain.length;dv.setUint32(off,chain.length);off+=4;data.set(chain,off);off+=chain.length;dv.setBigUint64(off,height);off+=8;data.set(hash,off);off+=32;data.set(address,off);off+=32;dv.setUint32(off,rate);off+=4;
 autoPhase=autoText("One-time anti-spam registration","Xác minh chống spam một lần");autoPaint(s);
 const seed=crypto.getRandomValues(new Uint32Array(2)),start=(BigInt(seed[0])<<32n)|BigInt(seed[1]);let found=null,started=performance.now();
 for(let i=0;i<1000000;i++){
  if(i%2048===0){if(be!==e||et!==epoch||document.hidden||performance.now()-started>18000)throw Error(autoText("Registration interrupted or timed out; retry Mining.","Đăng ký gián đoạn hoặc hết hạn; bấm Mining để thử lại."));await new Promise(r=>setTimeout(r,0))}
  let nonce=(start+BigInt(i))&((1n<<64n)-1n);dv.setBigUint64(off,nonce);let digest=(0,Bt.sha256)(data);
  if(digest[0]===0&&digest[1]===0){found=nonce;break}
 }
 if(found===null)throw Error("Enrollment proof not found, retry");
 if(be!==e||et!==epoch||document.hidden)throw Error("Wallet locked or inactive");
 const w=Qi.BinaryWriter.create().uint32(10).string(e.address).uint32(16).uint32(rate);
 let tx=Object.assign(dc(e,"/ibn.ibn.v1.MsgStartAutoPoB",w.finish(),{chain_id:zr,address:e.address,exists:false,balance:"0",account_number:"0",sequence:"0",enrollmentVerified:true},"ibn-enroll-v1:"+height+":"+found),{autoKind:"enroll",autoDraw:String(height),autoRate:rate,autoPaused:false,autoStart:true});
 await f3(tx,e);if(be!==e||et!==epoch)throw Error("Wallet locked");await Sr();
 if(!ln?.exists)throw Error(autoText("Waiting for blockchain registration confirmation","Chờ blockchain xác nhận đăng ký ví"));
}
function autoBytes(b,n){
 if(typeof b!=="string"||b.length>4*Math.ceil(n/3))throw Error("Invalid proof encoding");
 let x=Uint8Array.from(atob(b),c=>c.charCodeAt(0));if(x.length!==n)throw Error("Invalid proof length");return x;
}
function autoCert(e,proof,meta,sponsor,draw){
 if(proof.miner!==e.address||String(proof.draw_height)!==String(draw)||(fairFees?sponsor!=="":!ui(sponsor))||!Array.isArray(proof.observations)||proof.observations.length<3||proof.observations.length>5)throw Error("Invalid sponsored proof");
 let w=Qi.BinaryWriter.create().uint32(10).string(e.address).uint32(16).uint64(BigInt(proof.draw_height)).uint32(26).bytes(autoBytes(proof.anchor_hash,32)).uint32(32).uint64(BigInt(proof.cycle_started_unix)).uint32(40).uint64(BigInt(proof.cycle_revision)).uint32(48).uint32(proof.rate_mbps).uint32(58).bytes(autoBytes(proof.group_tag,32));
 for(let o of proof.observations){let x=Qi.BinaryWriter.create().uint32(8).uint32(o.key_index).uint32(18).bytes(autoBytes(o.challenge_digest,32)).uint32(24).uint64(BigInt(o.bytes_round_trip)).uint32(32).uint64(BigInt(o.elapsed_ns)).uint32(42).bytes(autoBytes(o.signature,3373)).finish();w.uint32(66).bytes(x)}
 return Object.assign(dc(e,"/ibn.ibn.v1.MsgSubmitAutoPoB",w.finish(),meta,"IBN TEST Auto-PoB",sponsor),fairFees?{autoKind:"proof",autoDraw:String(draw)}:{});
}
// Old pending hash may be a payment: never remove it on a not-found response.
// Zero-fee mining has a separate intent/queue, and never rebroadcasts it.
var legacyReconcileBusy=false;
function clearConfirmedSendForm(r,e,epoch){
 if(be!==e||et!==epoch||r?.status!=="confirmed"||!Array.isArray(r.transfers))return false;
 try{
  const recipient=jt("to").trim(),amount=k2(jt("amount").trim());
  if(!r.transfers.some(t=>t.from===e.address&&t.to===recipient&&String(t.amount_uibn)===amount))return false;
  Oe("amount").value="";Oe("to").value="";uxSendPreview();return true
 }catch{return false}
}
async function finishSendReceipt(r,e,epoch,hash){
 if(be!==e||et!==epoch||Br()!==hash||r.chain_id!==zr||r.hash!==hash||!["confirmed","failed"].includes(r.status)||!/^\d{1,18}$/.test(String(r.height))||!/^([A-Fa-f0-9]{64})$/.test(String(r.block_hash))||!(r.status==="confirmed"?r.code!==null&&r.code!==undefined&&Number(r.code)===0:Number(r.code)>0))return false;
 if(r.status==="confirmed"&&(!Array.isArray(r.transfers)||!r.transfers.some(t=>t.from===e.address)))return false;
 es(IBN_VAULT_BASE+":pending:"+e.address,hash);lastSendResult={wallet:e.address,hash,height:r.height,status:r.status,receipt:r};ln=null;Oe("send").disabled=true;
 // Store only a public hash pointer, never a receipt claimed from local data. Re-query after reload.
 if(r.status==="confirmed"){try{localStorage.setItem(IBN_VAULT_BASE+":last-confirmed-send:"+e.address,hash)}catch{}clearConfirmedSendForm(r,e,epoch)}
 // Latest receipt is from the exact chain lookup; history renders it separately until indexed.
 openSendHistory();
 if(!explorerTime(r.time)){
  void explorerRead("block",String(r.height)).then(b=>{
   if(be!==e||et!==epoch||lastSendResult?.hash!==hash||!explorerCompleteBlock(b,String(r.height))||b.hash.toUpperCase()!==r.block_hash.toUpperCase()||!b.tx_hashes?.some(x=>x.toUpperCase()===hash))return;
   lastSendResult.receipt={...r,time:b.time};openSendHistory()
  }).catch(()=>{})
 }
 sendSetNotice(r.status==="confirmed"?"confirmed":"failed",r.height);
 try{await Sr()}catch{}if(be===e&&et===epoch){openSendHistory();refreshTransferWallet(true);autoPaint(autoState)}return true
}
// A finalized receipt can safely resolve a legacy non-transfer. An unknown hash cannot.
const pendingReleaseText={
 vi:"Cả hai truy vấn blockchain chưa tìm thấy giao dịch cũ. Bỏ trạng thái chờ trên thiết bị để nhập yêu cầu mới? Việc này KHÔNG hủy giao dịch trên blockchain. Giao dịch cũ vẫn có thể xuất hiện sau; không gửi lại cùng khoản tiền nếu chưa chắc chắn. Mã cũ được lưu nội bộ. Không tự gửi tiền.",
 en:"Neither blockchain query found the previous transaction. Clear the local wait to allow a new request? This does NOT cancel a blockchain transaction. The old transaction might still appear; do not resend the same payment unless you are certain. The hash is retained locally. Nothing is sent automatically.",
 ko:"두 블록체인 조회에서 이전 거래를 찾지 못했습니다. 새 요청을 위해 기기의 대기를 해제할까요? 블록체인 거래가 취소되는 것은 아닙니다. 이전 거래가 나중에 나타날 수 있으므로 확실하지 않으면 같은 금액을 다시 보내지 마세요. 해시는 기기에 보관되며 자동 송금되지 않습니다."
};
function pendingMissing(r,hash){return r?.chain_id===zr&&r.hash===hash&&r.status==="not_found"}
async function releaseLegacyWait(r,e,epoch,hash){
 const current=()=>be===e&&et===epoch&&Br()===hash;
 if(!current()||!explorerHex(hash))return false;
 // Confirmed non-outgoing TX: require exact canonical block membership before unlocking.
 if(r?.chain_id===zr&&r.hash===hash&&r.status==="confirmed"&&r.code!==null&&r.code!==undefined&&Number(r.code)===0&&explorerHeight(r.height)&&explorerHex(r.block_hash)&&Array.isArray(r.transfers)&&!r.transfers.some(t=>t.from===e.address)){
  const b=await explorerRead("block",String(r.height),true);
  if(!current()||!explorerCompleteBlock(b,String(r.height))||b.hash.toUpperCase()!==r.block_hash.toUpperCase()||!b.tx_hashes?.some(x=>x.toUpperCase()===hash))return false;
  es(IBN_VAULT_BASE+":pending:"+e.address,hash);sendSetNotice("settled");try{await Sr()}catch{}return true;
 }
 if(!pendingMissing(r,hash))return false;
 const generic=await mt("tx",{hash});
 const h=await liveHealthRead();
 if(!current()||!pendingMissing(generic,hash)||!validLiveHead(h)||!liveObserve(h))return false;
 if(!await askWalletApproval("release")){sendSetNotice("unknown");return true;}
 // Recheck after the user reads the confirmation. Never silently discard a possibly committed payment.
 const again=await mt("transfer-tx",{hash}),exact=await mt("tx",{hash});
 if(!current())return false;
 if(await finishSendReceipt(again,e,epoch,hash))return true;
 if(!pendingMissing(again,hash)||!pendingMissing(exact,hash))return false;
 const fresh=await liveHealthRead();if(!current()||!validLiveHead(fresh)||!liveObserve(fresh))return false;
 const key=IBN_VAULT_BASE+":pending:"+e.address,archive=key+":unresolved";
 const save=()=>{
  if(!current())return false;
  let old;try{old=JSON.parse(localStorage.getItem(archive)||"[]")}catch{return false}
  if(!Array.isArray(old)||old.length>=50)return false;
  const next=JSON.stringify([...old.filter(x=>x?.hash!==hash),{hash,checked_height:String(fresh.height),released_at:new Date().toISOString(),status:"unknown"}]);
  localStorage.setItem(archive,next);if(localStorage.getItem(archive)!==next)return false;
  es(key,hash);return Br()!==hash
 };
 const done=navigator.locks?.request?await navigator.locks.request("ibn-tx:"+key,save):save();
 if(!done)return false;
 lastSendResult=null;sendSetNotice("released");openSendHistory();try{await Sr()}catch{}return true;
}
async function reconcileLegacy(){
 let e=be,epoch=et,hash=Br();if(!e||!hash||legacyReconcileBusy||document.hidden||nr||sendIntent)return;
 if(sendPollHash!==hash){sendPollHash=hash;sendPollNext=0;sendPollDelay=5000;sendPollStarted=Date.now()}if(Date.now()<sendPollNext)return;
 legacyReconcileBusy=true;try{
  let r=await mt("transfer-tx",{hash});if(await finishSendReceipt(r,e,epoch,hash)){sendPollHash="";sendPollNext=0;return}
 }catch{}finally{legacyReconcileBusy=false;if(Br()===hash){sendPollNext=Date.now()+sendPollDelay;sendPollDelay=Math.min(60000,sendPollDelay*2)}}
}
setInterval(reconcileLegacy,5000);
document.addEventListener("visibilitychange",()=>{if(!document.hidden){sendPollHash="";sendPollNext=0;void reconcileLegacy()}});
async function autoReconcile(){
 let e=be,epoch=et,hash=fairFees?minePending():Br();if(!e||!hash)return true;
 let key=fairFees?mineKey(e.address):IBN_VAULT_BASE+":pending:"+e.address,m=fairFees?mineMeta():null;
 autoPhase=autoText("Checking mining transaction ","Đang đối soát TX Mining ")+hash.slice(0,12)+"…";autoPaint(autoState);
 let r=await mt("tx",{hash});
 if(be!==e||et!==epoch||localStorage.getItem(key)!==hash)return false;
 if(r.hash===hash&&["confirmed","failed"].includes(r.status)){
   es(key,hash);autoPhase="";if(r.status==="failed")autoError=autoText("Previous mining transaction rejected in block","TX Mining trước bị blockchain từ chối");
   await Sr();return true
 }
 if(fairFees&&r.hash===hash&&r.status==="not_found"&&m?.hash===hash){
  if(m.kind==="proof"&&/^\d{1,20}$/.test(m.draw)){
   let h=await ns();if(be!==e||et!==epoch||minePending()!==hash)return false;
   if(BigInt(h.height)>BigInt(m.draw)+2n){
    // Verified head has passed the protocol's immutable draw deadline.
    // This proof can no longer earn a reward. Keep a local record, no replay.
    try{let k=IBN_VAULT_BASE+":expired-mining:"+e.address,arr=JSON.parse(localStorage.getItem(k)||"[]");if(!Array.isArray(arr))arr=[];localStorage.setItem(k,JSON.stringify([{hash,draw:m.draw,height:String(h.height)},...arr].slice(0,20)))}catch{}
    es(key,hash);autoPhase=autoText("Old proof expired; obtaining next block","Proof cũ hết hạn, chuyển sang block mới");await Sr();return true
   }
  }else if(m.kind==="enroll"&&/^\d{1,20}$/.test(m.draw)){
   let z=await autoRead();if(be!==e||et!==epoch||minePending()!==hash)return false;
   await Sr();if(be!==e||et!==epoch||minePending()!==hash)return false;
   if(ln?.exists&&z?.s.cycle){es(key,hash);return true}
   if(BigInt(z?.s.height||0)>BigInt(m.draw)+6n&&ln&&ln.address===e.address){es(key,hash);autoPhase=autoText("Old registration expired; retry Mining","Đăng ký cũ hết hạn; bấm Mining lại");autoRun=false;sessionMine(false);return true}
  }else if(m.kind==="config"){
   let z=await autoRead();if(be!==e||et!==epoch||minePending()!==hash)return false;
   if(z?.s.cycle&&z.s.cycle.paused===m.paused&&Number(z.s.cycle.rate_mbps)===m.rate){es(key,hash);autoPhase=autoText("Mining configuration verified on-chain","Đã đối chiếu trạng thái cấu hình trên blockchain");return true}
  }
 }
 autoError=autoText("Pending mining transaction retained; checking again. No duplicate submission.","TX Mining còn chờ; tự đối soát, không gửi trùng.");return false
}
async function autoDo(fn){
 if(sendIntent||autoBusy||nr||yc)return;autoBusy=true;nr=true;autoError="";autoPaint(autoState);
 try{await fn()}catch(e){runtimeInvalidate();autoPhase=autoRun?autoText("Retrying mining automatically","Tự thử mining lại"):"";autoError=autoText("Node/work request: ","Node / công việc: ")+loginMessage(e);po="";}finally{nr=false;autoBusy=false;autoPaint(autoState);sendButtonPaint()}
}
async function autoMeasure(z){
 autoPhase=autoText("Measuring actual bandwidth","Đang đo băng thông thực");autoPaint(autoState);
 let values=[];
 for(let i=0;i<3;i++){let p=await mt("auto-probe-start",{},z.token);let r=await mt("auto-probe-finish",{id:p.id,echo:p.data},z.token);values.push(Number(r.measured_kbps))}
 let low=Math.max(1,Math.min(100,Math.floor(Math.min(...values)/1000))),high=Math.max(low,Math.min(100,Math.floor(Math.max(...values)/1000)));
 if(values.length!==3||values.some(x=>!Number.isFinite(x)||x<=0)||!validRate(low)||!validRate(high)||be!==z.e||et!==z.epoch)throw Error("Invalid bandwidth sample");
 autoProbe={low,high,owner:z.e.address,epoch:z.epoch};rateProbeSummary={owner:z.e.address,epoch:z.epoch,low:Math.min(...values),high:Math.max(...values)};let sel=Oe("auto-rate");sel.replaceChildren();
 for(let [rate,name] of [[low,"MIN"],[high,"MAX"]]){let opt=document.createElement("option");opt.value=rate;opt.textContent=name+" • "+rate+" Mbps";sel.append(opt)}
 autoPhase="";autoPaint(z.s)
}
Oe("auto-probe").onclick=()=>autoDo(async()=>{minerIntent=true;let z=await autoRead();if(!z)throw Error("Unlock Hybrid wallet");await autoMeasure(z)});
async function autoStart(){
 if(!be){autoUnlockIntent=true;$d("wallet");onboardingPaint(onboardingView,true);return}
 return autoDo(async()=>{
 minerIntent=true;
 if(!await autoReconcile()){autoRun=false;sessionMine(false);autoPhase=autoText("Waiting for prior configuration","Chờ xác nhận cấu hình trước");return}
 let z=await autoRead();if(!z||!autoFeeOK(z.s))throw Error(autoText("Mining fee policy not ready","Chính sách phí Mining chưa sẵn sàng"));
 let c=z.s.cycle;
 if(!c&&!scopedRateDraft(autoProbe,z.e.address,z.epoch))await autoMeasure(z);
 const draft=scopedRateDraft(autoProbe,z.e.address,z.epoch)?autoProbe:null;
 const rate=draft?Number(jt("auto-rate")):Number(c?.rate_mbps);
 if(draft&&rate!==draft.low&&rate!==draft.high)throw Error("Invalid selected bandwidth");
 const action=rateAction(c,rate);
 if(!fairFees&&!confirm(autoText("Apply TEST mining configuration?","Áp dụng cấu hình Mining TEST?")))return;
 autoRun=false;sessionMine(false);runtimeInvalidate();
 if(action!=="continue"){
  autoPhase=autoText("Applying mining limit on blockchain","Đang xác nhận giới hạn Mining");autoPaint(autoState);
  await Sr();if(be!==z.e||et!==z.epoch)throw Error("Wallet locked");
  if(action==="pause_then_resume"){
   // Existing consensus rejects changing the rate of a non-paused cycle.
   const old=Number(c.rate_mbps);
   await gc(m=>autoConfig(z.e,old,true,m,false),z.e,z.epoch);
   const paused=await confirmedMiningConfig(z,old,true);
   // One configuration per block; do not send the resume in the same block.
   z=await confirmedMiningConfig(z,old,true,BigInt(paused.s.cycle.changed_height)+1n);
   c=z.s.cycle;
   if(!c.paused||Number(c.rate_mbps)!==old)throw Error("Configuration changed during pause");
  }
  if(!ln?.exists){if(c)throw Error("Invalid account and cycle state");let fresh=await autoRead();if(!fresh)throw Error("Node unavailable");await autoEnroll(fresh,rate,ln)}
  else await gc(m=>autoConfig(z.e,rate,false,m,!c),z.e,z.epoch)
 }
 const ready=await confirmedMiningConfig(z,rate,false);
 if(!autoFeeOK(ready.s))throw Error("Mining fee policy changed");
 // Discard local candidate selection only after the chain confirms the limit.
 autoProbe=null;autoRun=true;sessionMine(true);void updateScreenWake();autoPhase="";await runtimeGate(false);autoPaint(ready.s);
 });
}
Oe("auto-start").onclick=()=>autoStart();
Oe("auto-pause").onclick=()=>{
 if(!be||autoBusy||nr)return;let a=be.address;
 autoRun=false;minerIntent=false;autoRawSample=null;runtimeInvalidate();sessionMine(false);releaseScreenWake();wakeStatus();
 return autoDo(async()=>{
  try{
   await runtimeGate(true);let z=await autoRead();if(!z||!z.s.cycle)return;
   if(!fairFees&&!confirm(autoText("Pause mining on-chain? Fee 0.02 IBN.","Tạm dừng mining trên blockchain? Phí 0,02 IBN.")))return;
   autoPhase=autoText("Pausing mining","Đang tạm dừng mining");await gc(m=>autoConfig(z.e,Number(z.s.cycle.rate_mbps),true,m,false),z.e,z.epoch);autoPhase=""
  }finally{await minerRelease(a)}
 })
};
// Miner explicitly signs each challenge response; excludes wallet private keys.
function autoWitnessEcho(z,j,x){
 loginSigningCheck(z.e);
 if(!j.witness_miner_auth||!x.core||x.id!==j.id||!/^[0-9a-f]{32}$/.test(x.challenge||""))throw Error("Witness authentication required");
 let p=x.core,c=z.s.cycle;
 if(p.miner!==z.e.address||String(p.draw_height)!==String(j.draw_height)||String(p.cycle_started_unix)!==String(c.started_unix)||String(p.cycle_revision)!==String(c.revision)||Number(p.rate_mbps)!==Number(c.rate_mbps)||!Number.isInteger(x.key_index)||x.key_index<0||x.key_index>4)throw Error("Witness core mismatch");
 autoBytes(p.anchor_hash,32);autoBytes(p.group_tag,32);
 let raw=autoBytes(x.data,131072),dig=btoa(String.fromCharCode(...(0,Bt.sha256)(raw)));
 let msg=["IBN-WITNESS-ECHO-V1",zr,p.miner,String(p.draw_height),p.anchor_hash,String(p.cycle_started_unix),String(p.cycle_revision),String(p.rate_mbps),p.group_tag,j.id,String(x.key_index),x.challenge,dig].join("\n");
 if(be!==z.e||et!==z.epoch||!miningExecutionAllowed()||!autoRun||!loginUsable())throw Error("Wallet session changed");
 return {id:j.id,index:x.index,echo:x.data,challenge:x.challenge,pub:btoa(String.fromCharCode(...z.e.publicKey)),auth:btoa(String.fromCharCode(...Wi(z.e,gr.encode(msg))))}
}
//TEST shadow only; never await from ordinary mining or change receipt/reward.
const sgAssocInflight=new Set();
// Both aliases can be dual-stack; only the observer-signed family is authoritative.
const sgAssocHosts=Object.freeze(["https://assoc6.atncrypto.com/v1/observe","https://assoc4.atncrypto.com/v1/observe"]);
const sgAssocB64=x=>btoa(String.fromCharCode(...new Uint8Array(x)));
const sgAssocCanonical=x=>JSON.stringify(Object.fromEntries(Object.keys(x).sort().map(k=>[k,x[k]])));
async function sgAssocFetch(url,body,token,ms){
 const c=new AbortController(),timer=setTimeout(()=>c.abort(),ms);
 try{
  const headers={"Content-Type":"application/json"};if(token)headers.Authorization="Bearer "+token;
  const r=await fetch(url,{method:"POST",headers,body:JSON.stringify(body),credentials:"omit",cache:"no-store",redirect:"error",signal:c.signal,referrerPolicy:"no-referrer"});
  if(!r.ok)throw Error("association unavailable");const s=await r.text();if(s.length>8192)throw Error("association response too large");return JSON.parse(s);
 }finally{clearTimeout(timer)}
}
async function sgAssociate(z,j){
 if(stageHealth?.sg_association_shadow?.enabled!==true||sgAssocInflight.size>=1||!crypto?.subtle)return;
 const jid=j.id;if(!/^[a-f0-9]{32}$/.test(jid)||sgAssocInflight.has(jid))return;
 sgAssocInflight.add(jid);
 const active=()=>be===z.e&&et===z.epoch&&autoRun&&loginUsable()&&loginToken===z.token&&miningExecutionAllowed();
 try{
  if(!active())return;
  const keys=await crypto.subtle.generateKey({name:"ECDSA",namedCurve:"P-256"},false,["sign","verify"]);
  if(keys.privateKey.extractable!==false||!active())return;
  const client=sgAssocB64(await crypto.subtle.exportKey("raw",keys.publicKey));
  const r=await sgAssocFetch(c3+"/auto-assoc-begin",{id:jid,client},z.token,1800);
  if(!active()||r.chain_id!==zr||r.ticket?.body?.client!==client||String(r.ticket.body.draw)!==String(j.draw_height)||r.ticket.body.chain!==zr||r.ticket.body.domain!=="IBN-SG-ASSOC-TICKET-TEST-V1")return;
  const body=r.ticket.body,digest=new Uint8Array(await crypto.subtle.digest("SHA-256",new TextEncoder().encode(sgAssocCanonical(body))));
  const prefix=new TextEncoder().encode("IBN-SG-ASSOC-POSSESSION-TEST-V1\0"),msg=new Uint8Array(prefix.length+digest.length);msg.set(prefix);msg.set(digest,prefix.length);
  const raw=await crypto.subtle.sign({name:"ECDSA",hash:"SHA-256"},keys.privateKey,msg);if(raw.byteLength!==64||!active())return;
  const proof=sgAssocB64(raw);
  for(const url of sgAssocHosts){
   if(!active())return;
   let rec;try{rec=await sgAssocFetch(url,{ticket:r.ticket,proof},null,1800)}catch{continue}
   if(!active()||![4,6].includes(rec?.body?.family)||rec.body.subject!==body.subject||rec.body.nonce!==body.nonce||rec.body.chain!==zr||rec.body.domain!=="IBN-SG-ASSOC-RECEIPT-TEST-V1")return;
   await sgAssocFetch(c3+"/auto-assoc-submit",{id:jid,receipt:rec},z.token,1800);return;
  }
 }catch{}finally{sgAssocInflight.delete(jid)}
}

async function autoTick(){
 if(!autoReady||!be||!miningExecutionAllowed()||sendIntent||autoBusy||nr||yc||(!minerIntent&&!autoRun&&!sessionResumePending))return;
 if(fairFees&&Br()){void reconcileLegacy();return}
 if(fairFees?minePending():Br()){await autoDo(async()=>{await autoReconcile();await autoRead()});return}
 if(!autoRun){autoBusy=true;try{let z=await autoRead();if(sessionResumePending&&z){if(z.s.cycle?.paused||!z.s.cycle){sessionResumePending=false;sessionMine(false)}else if(autoFeeOK(z.s)){sessionResumePending=false;autoRun=true;void updateScreenWake();autoPhase=autoText("Restored mining session","Đã phục hồi phiên Mining")}}}catch(e){po="";autoReadError=String(e.message||"Mining session unavailable").slice(0,160);if(!minerBrowserRelease&&loginUsable()){minerIntent=false;sessionResumePending=false;sessionMine(false)}}finally{autoBusy=false;autoPaint(autoState)}return}
 await autoDo(async()=>{
  let z=await autoRead();if(!z||!z.s.cycle||z.s.cycle.paused){autoRun=false;sessionMine(false);autoPhase="";return}
  if(!autoFeeOK(z.s)){autoPhase=autoText("Checking fee policy","Đang kiểm tra chính sách phí");return}
  if(BigInt(z.s.next_draw_height)<=BigInt(z.s.cycle.last_proof_draw||0)){autoPhase=autoText("Previous proof accepted • awaiting next block","Proof trước đã chấp nhận • chờ block mới");return}
  autoPhase=autoText("Obtaining next block challenge","Đang lấy thử thách block mới");autoPaint(autoState);
  let j=await mt("auto-begin",{},z.token);runtimeSignal(z.e.address);void sgAssociate(z,j);
  if(j.sponsor!==z.s.sponsor||j.fee_uibn!==(fairFees?"0":"62500")||j.gas_limit!=="2500000")throw Error("Invalid fee sponsorship");
  autoPhase=autoText("Transferring real data for block #","Đang truyền dữ liệu thật cho block #")+j.draw_height;autoPaint(autoState);
  let observations=await Promise.all(Array.from({length:j.witness_count},async(_,i)=>{let x=await mt("auto-source",{id:j.id,index:i},z.token);runtimeSignal(z.e.address);let y=await mt("auto-upload",autoWitnessEcho(z,j,x),z.token);runtimeSignal(z.e.address);return y}));
  let proof=observations.find(x=>x.ready)?.proof;if(!proof||!autoRun||!miningExecutionAllowed()||!loginUsable()||be!==z.e||et!==z.epoch)throw Error("Proof interrupted");
  let rawKbps=rawWitnessKbps(proof,j.witness_count);
  autoRawSample=rawKbps===null?null:{address:z.e.address,epoch:z.epoch,revision:String(z.s.cycle.revision),at:performance.now(),draw:String(j.draw_height),kbps:rawKbps,confirmed:false};autoRawPaint(autoState);
  let meta=await mt("account",{address:z.e.address});if(!autoRun||be!==z.e||et!==z.epoch)return;
  let tx=autoCert(z.e,proof,meta,j.sponsor,j.draw_height);
  autoPhase=autoText("Submitting proof for block #","Đang gửi proof cho block #")+j.draw_height;autoPaint(autoState);
  try{await f3(tx,z.e,raw=>mt("auto-submit",{id:j.id,tx:raw},z.token))}
  catch(e){if(autoRawSample?.draw===String(j.draw_height)&&autoRawSample?.address===z.e.address)autoRawSample=null;throw e}
  if(autoRawSample?.draw===String(j.draw_height)&&autoRawSample?.address===z.e.address&&autoRawSample.epoch===et){autoRawSample.confirmed=true;captureRawStats(autoRawSample);renderRawStats()}
  autoPhase=autoText("Blockchain accepted proof • block #","Blockchain đã chấp nhận proof • block #")+j.draw_height;await autoRead()
 });
}
setInterval(autoTick,5000);setInterval(()=>{if(be&&loginToken)void loginCheck().catch(()=>{})},5000);document.addEventListener("visibilitychange",()=>{if(!document.hidden&&be&&loginToken)void loginCheck().catch(()=>{})});
setInterval(()=>{if(autoReady)autoRawPaint(autoState)},1000);
document.addEventListener("visibilitychange",()=>{if(!miningExecutionAllowed())autoRawSample=null;if(autoReady)autoRawPaint(autoState)});
window.addEventListener("offline",()=>{autoRawSample=null;if(autoReady)autoRawPaint(autoState)});
setInterval(runtimeTick,1000);
setInterval(()=>{if(autoReady){dashboardMiningStatus(autoState);loginRender();void updateScreenWake()}},1000);
document.addEventListener("visibilitychange",()=>{runtimeInvalidate();screenWakeRetry=0;if(document.hidden)releaseScreenWake();else void updateScreenWake();if(miningExecutionAllowed())autoTick().catch(()=>{})});
window.addEventListener("offline",()=>{runtimeInvalidate();if(be&&loginToken)loginSuspend(Error("WALLET_SESSION_PENDING"))});
window.addEventListener("online",()=>{runtimeInvalidate();loginRetryAt=0;if(be&&loginToken)void loginCheck().then(()=>autoTick()).catch(()=>{});$2()});
window.addEventListener("pagehide",runtimeInvalidate);


/* Wallet UX only. Existing signed transaction path unchanged. No secret persistence. */
var walletTarget="receive-card",uxHistory=[],uxHistoryWallet="",uxHistoryBusy=false;
function walletPane(target){
 let allowed=["receive-card","send-card","history-card","security-card","swap-card"];
 if(allowed.includes(target))walletTarget=target;else if(!target||target==="locked")walletTarget=walletTarget||"receive-card";
 for(let id of allowed){let el=Oe(id);el.hidden=id!==walletTarget}
 Oe("wallet-tabs").hidden=!be;
 for(let el of document.querySelectorAll("#wallet-tabs [data-target]"))el.setAttribute("aria-pressed",String(el.dataset.target===walletTarget));
 if(walletTarget!=="receive-card")uxQR("");
 if(be&&walletTarget==="history-card")void uxLoadHistory();if(walletTarget!=="send-card")qrStop();
}
function uxQR(addr){let q=Oe("receive-qr"),btn=Oe("toggle-qr");if(!addr||!be||walletTarget!=="receive-card"){q.hidden=true;let c=q.getContext("2d");c?.clearRect(0,0,q.width,q.height);btn.setAttribute("aria-expanded","false");hi("toggle-qr",autoText("Show QR code","Hiện mã QR"));return}if(!q.hidden)window.IBNDrawQR(q,addr)}
Oe("toggle-qr").onclick=()=>{if(!be)return;let q=Oe("receive-qr"),btn=Oe("toggle-qr");if(!q.hidden){uxQR("");return}q.hidden=!window.IBNDrawQR(q,be.address);btn.setAttribute("aria-expanded",String(!q.hidden));hi("toggle-qr",q.hidden?autoText("Show QR code","Hiện mã QR"):autoText("Hide QR code","Ẩn mã QR"))};
function uxSendPreview(){
 const {n,total,left,error}=sendAmountReview(),t=sendWords();
 hi("sendBalance",n===null?"—":gi(n));hi("sendFee",fairFees&&stageHealth?gi(ho):"—");
 hi("sendTotal",total===null?"—":gi(total));hi("sendRemaining",left===null?"—":gi(left));
 const w=Oe("sendWarning");w.hidden=!error;w.textContent=error?t[error]:"";
 sendButtonPaint();
}
function uxTime(t){
 if(typeof t!=="string"||!Number.isFinite(Date.parse(t)))return autoText("Time unavailable","Chưa có thời gian");
 return new Intl.DateTimeFormat(ibnLocale(),{timeZone:"Asia/Ho_Chi_Minh",year:"numeric",month:"2-digit",day:"2-digit",hour:"2-digit",minute:"2-digit",second:"2-digit",hour12:false}).format(new Date(t))+" (UTC+7)"
}
const uxActions={
 "/cosmos.bank.v1beta1.MsgSend":["Send / receive","Gửi / nhận"],
 "/ibn.ibn.v1.MsgRegisterProvider":["Register provider","Đăng ký provider"],
 "/ibn.ibn.v1.MsgStartMiningCycle":["Open legacy mining cycle","Mở chu kỳ khai thác cũ"],
 "/ibn.ibn.v1.MsgConfigureMiningCycle":["Change legacy mining state","Đổi trạng thái mining cũ"],
 "/ibn.ibn.v1.MsgStartAutoPoB":["Start continuous mining","Bắt đầu khai thác liên tục"],
 "/ibn.ibn.v1.MsgConfigureAutoPoB":["Pause / resume mining","Tạm dừng / tiếp tục mining"],
 "/ibn.ibn.v1.MsgSubmitAutoPoB":["Verified mining proof","Bằng chứng mining đã xác minh"],
 "/ibn.ibn.v1.MsgPayBandwidth":["Proof service settlement","Thanh toán dịch vụ proof"],
 "/ibn.ibn.v1.MsgOpenProofJob":["Open proof escrow","Mở ký quỹ proof"],
 "/ibn.ibn.v1.MsgRefundProofJob":["Refund proof escrow","Hoàn ký quỹ proof"]
};
function uxAction(a){let x=uxActions[a];return x?autoText(x[0],x[1]):String(a||"").split(".").pop()}
function uxNode(tag,txt,cl){let x=document.createElement(tag);if(cl)x.className=cl;x.textContent=pi(txt);return x}
// Public committed transfers; separate from mining rewards and pending proof history.
let transferViews={send:{data:null,busy:false,error:"",generation:0},receive:{data:null,busy:false,error:"",generation:0},explorer:{data:null,busy:false,error:"",generation:0}};
// Lazy live network monitor. Only public chain/index material, no address/IP topology metadata.
var monitorData=null,monitorBusy=false,monitorLast=0,monitorError=false,monitorPages={miners:1,peers:1,validators:1};
function monitorVisible(){return Oe("node-monitor-panel").open&&!document.hidden&&!document.querySelector('[data-view="network"]').hidden}
function monitorRows(kind,d){
 let box=Oe("monitor-"+kind+"-rows"),pages=Oe("monitor-"+kind+"-pages");box.replaceChildren();pages.replaceChildren();
 if(!d||d.status!=="ready"){box.append(uxNode("p",autoText("Not verified yet","Chưa xác minh được"),"fine"));return}
 let rows=d.rows,pg=Math.min(monitorPages[kind],Math.max(1,Math.ceil(rows.length/10)));monitorPages[kind]=pg;
 if(!rows.length)box.append(uxNode("p",autoText("No records in this observation","Không có dữ liệu trong lần quan sát này"),"fine"));
 for(let x of rows.slice((pg-1)*10,pg*10)){
  let row=uxNode("article","","ux-history-row");if(kind==="miners"){
   row.append(uxNode("strong",autoText(x.recent?"Recent accepted proof":"No recent proof",x.recent?"Có proof gần đây":"Không có proof gần đây")),uxNode("p",x.address,"ux-hash-text"),uxNode("small",autoText("Last accepted block #","Proof hợp lệ cuối #")+x.last_height),uxNode("small",transferTime(x.last_time)));
  }else if(kind==="peers"){row.append(uxNode("strong",autoText("Connected","Đang kết nối")),uxNode("p",x.id.slice(0,8)+"…"+x.id.slice(-6),"ux-hash-text"))}
  else {row.append(uxNode("strong",autoText(x.signed_commit?"Signed commit":"No vote recorded",x.signed_commit?"Đã ký commit":"Chưa ghi nhận chữ ký")),uxNode("p",x.id,"ux-hash-text"),uxNode("small",autoText("Voting power: ","Quyền biểu quyết: ")+x.power))}
  box.append(row)
 }
 const totalPages=Math.ceil(rows.length/10);if(kind==="validators"&&totalPages>10){let prev=uxNode("button",monitorSentryText("Previous","Trước","이전"),"secondary"),next=uxNode("button",monitorSentryText("Next","Sau","다음"),"secondary");prev.type=next.type="button";prev.disabled=pg===1;next.disabled=pg===totalPages;prev.onclick=()=>{monitorPages[kind]=pg-1;monitorRows(kind,d)};next.onclick=()=>{monitorPages[kind]=pg+1;monitorRows(kind,d)};pages.append(prev,uxNode("small",pg+"/"+totalPages,"fine"),next)}else for(let i=1;rows.length>10&&i<=totalPages;i++){let b=uxNode("button",String(i),"secondary");b.type="button";b.disabled=i===pg;b.onclick=()=>{monitorPages[kind]=i;monitorRows(kind,d)};pages.append(b)}
 if(d.truncated)pages.append(uxNode("small",autoText("Latest/first 100 displayed","Hiển thị tối đa 100 bản ghi"),"fine"))
}

const monitorSentryID="f46ad233b177f22c755d64c214ce20ae32e773f3";
function monitorSentryText(en,vi,ko){return Er==="ko"?ko:Er==="vi"?vi:en}
function registryName(x){return typeof x==="string"&&/^IBN-[A-Za-z0-9-]{1,40}$/.test(x)}
function registryNat(x){return typeof x==="number"&&Number.isSafeInteger(x)&&x>=0||typeof x==="string"&&/^\d{1,40}$/.test(x)}
function registryEl(tag,text,cls=""){const e=document.createElement(tag);if(cls)e.className=cls;if(text!==undefined)e.textContent=text;return e}
function registryDraw(id,summary,rows){
 const box=Oe(id);if(!box)return;const keep=new Map(Array.from(box.querySelectorAll("details[data-registry-name]")).map(e=>[e.dataset.registryName,e.open]));
 const cards=[],pageCount=Math.max(1,Math.ceil(rows.length/10));let page=Math.max(0,Math.min(pageCount-1,Number(box.dataset.registryPage)||0));box.dataset.registryPage=String(page);
 for(const z of rows.slice(page*10,page*10+10)){
  const article=registryEl("article",undefined,"ux-history-row"),title=registryEl("strong",z.name),state=registryEl("p",z.status,z.tone==="confirmed"?"reward-amount":z.tone==="insufficient"?"warn":"fine");
  state.setAttribute("role","status");article.append(title,state);
  if(z.note)article.append(registryEl("small",z.note,"fine"));
  if(z.role)article.append(registryEl("p",z.role,"fine"));
  if(z.fields.length){const d=registryEl("details");d.dataset.registryName=z.name;d.open=keep.get(z.name)===true;d.append(registryEl("summary",monitorSentryText("Node details","Chi tiết node","노드 상세")));
   for(const [label,value] of z.fields)d.append(registryEl("small",label,"fine"),registryEl("p",String(value)));article.append(d)}
  cards.push(article)
 }
 if(pageCount>1){const nav=registryEl("div",undefined,"share-controls"),prev=registryEl("button",monitorSentryText("Previous","Trước","이전"),"secondary"),next=registryEl("button",monitorSentryText("Next","Sau","다음"),"secondary");prev.type=next.type="button";prev.disabled=page===0;next.disabled=page+1===pageCount;prev.addEventListener("click",()=>{box.dataset.registryPage=String(page-1);registryDraw(id,summary,rows)});next.addEventListener("click",()=>{box.dataset.registryPage=String(page+1);registryDraw(id,summary,rows)});nav.append(prev,registryEl("small",(page+1)+"/"+pageCount,"fine"),next);cards.push(nav)}
 box.replaceChildren(...cards);hi(id+"-count",summary)
}
function monitorSentryRender(s,nodes,head){
 const txt=monitorSentryText,now=Date.now(),names=new Set(),out=[];let active=0;
 const valid=Array.isArray(nodes)&&nodes.every(z=>z&&registryName(z.name)&&!names.has(z.name)&&names.add(z.name)&&z.policy==="ibn-sentry-status-v1"&&z.role==="sentry_full_node"&&Array.isArray(z.capabilities)&&z.capabilities.length>=2&&z.capabilities.length<=3&&new Set(z.capabilities).size===z.capabilities.length&&z.capabilities.includes("sync")&&z.capabilities.includes("verify")&&z.capabilities.every(x=>["sync","verify","relay"].includes(x))&&["connecting","syncing","verified","offline","unknown"].includes(z.status));
 if(valid){
  for(const z of nodes){
   const age=now-Date.parse(z.observed_at),fresh=Number.isFinite(age)&&age>=-60000&&age<=60000,role=z.capabilities.includes("relay")?txt("Synchronizes and verifies blockchain; supports P2P and relay.","Đồng bộ, xác minh blockchain; hỗ trợ P2P và relay.","블록체인 동기화 및 검증; P2P와 릴레이 지원."):txt("Synchronizes and verifies blockchain.","Đồng bộ và xác minh blockchain.","블록체인 동기화 및 검증.");
   const row={name:z.name,status:txt("Not verified","Chưa xác minh","검증되지 않음"),note:txt("No fresh matching canonical block","Chưa có block chuẩn mới trùng khớp","최근 일치하는 정규 블록 없음"),role,tone:"unknown",fields:[[txt("Voting power","Quyền biểu quyết","투표 권한"),"—"]]};
   if(z.status==="offline"){row.status=txt("Offline","Ngoại tuyến","오프라인");row.note=txt("No fresh authenticated observation","Chưa có quan sát xác thực mới","최근 인증 관측 없음")}
   else if(fresh&&z.status==="connecting"){row.status=txt("Connecting","Đang kết nối","연결 중");row.note=txt("Awaiting valid block observation","Chờ đối chiếu block hợp lệ","유효한 블록 관측 대기")}
   else if(fresh&&(z.status==="verified"||z.status==="syncing")&&z.verified===true&&z.voting_power===0&&registryNat(z.verified_height)&&registryNat(head)&&registryNat(z.canonical_head)&&registryNat(z.lag_blocks)&&BigInt(z.canonical_head)-BigInt(z.verified_height)===BigInt(z.lag_blocks)&&BigInt(head)>=BigInt(z.verified_height)&&BigInt(z.canonical_head)<=BigInt(head)+5n&&BigInt(head)<=BigInt(z.canonical_head)+5n){
    const lag=BigInt(head)-BigInt(z.verified_height),good=z.status==="verified"&&lag<=3n;active++;
    row.status=good?txt("Verified","Đã xác minh","검증 완료"):txt("Syncing","Đang đồng bộ","동기화 중");
    row.note=txt("Verified block #","Block xác minh #","검증 블록 #")+z.verified_height+" · "+txt("Lag ","Chậm ","지연 ")+lag.toString()+txt(" blocks"," block"," 블록");row.tone=good?"confirmed":"insufficient";row.fields[0][1]="0";
   }
   out.push(row)
  }
  registryDraw("monitor-sentry-registry",active+"/"+nodes.length+" "+txt("nodes with verified blocks","node có block xác minh","검증 블록이 있는 노드"),out);return
 }
 // Old SG peer observation is a fallback only, never a remote block count.
 if(s&&registryName(s.name)&&s.id===monitorSentryID&&s.role==="sentry_full_node"&&s.source==="validator_2_observed_p2p"&&s.node_height===null&&s.status==="connected"&&Number.isFinite(Date.parse(s.observed_at))&&now-Date.parse(s.observed_at)<=45000&&now-Date.parse(s.observed_at)>=-60000){
  out.push({name:s.name,status:txt("Connected","Đã kết nối","연결됨"),note:txt("Peer observed · remote block not yet verified","Đã thấy peer · chưa xác minh block từ xa","피어 관측 · 원격 블록 미검증"),role:"",tone:"unknown",fields:[[txt("Voting power","Quyền biểu quyết","투표 권한"),s.voting_power==="0"?"0":"—"]]})
 }
 registryDraw("monitor-sentry-registry",txt("Awaiting authenticated registry","Chờ danh sách node được xác thực","인증된 노드 목록 대기"),out)
}
function monitorWitnessRegistryPaint(){
 const txt=monitorSentryText,h=rtcWitnessHealth,r=h?.rtc_relay_observation,g=r?.relay_witnesses,now=Date.now(),age=now-rtcWitnessHealthAt,blockAge=now-Date.parse(h?.block_time),names=new Set(),out=[];
 const valid=navigator.onLine!==false&&h&&rtcWitnessHealthAt&&age>=0&&age<=12000&&Number.isFinite(blockAge)&&blockAge>=-60000&&blockAge<45000&&h.chain_id===zr&&h.hybrid===true&&h.catching_up===false&&h.rtc_relay_pilot===true&&h.rtc_relay_reward===false&&r?.status==="ready"&&g?.policy==="authenticated-relay-witness-registry-v1"&&g.reward===false&&Array.isArray(g.rows)&&g.rows.every(z=>z&&registryName(z.name)&&!names.has(z.name)&&names.add(z.name)&&z.role==="relay_witness"&&typeof z.online==="boolean"&&typeof z.persistent==="boolean"&&(z.last_seen_seconds===null||registryNat(z.last_seen_seconds)));
 if(!valid){registryDraw("monitor-witness-registry",txt("Awaiting authenticated witness registry","Chờ danh sách witness xác thực","인증된 위트니스 목록 대기"),[]);return}
 let active=0;
 for(const z of g.rows){
  const online=z.online&&registryNat(z.last_seen_seconds)&&Number(z.last_seen_seconds)+age/1000<=40;
  if(online)active++;
  const role=txt("Verifies real relay transfers; no voting or separate reward.","Xác minh truyền dữ liệu relay thật; không biểu quyết hay thưởng riêng.","실제 릴레이 전송 검증; 투표권 및 별도 보상 없음.");
  let j="—",b="—",height="—";
  if(z.persistent&&registryNat(z.verified_jobs)&&registryNat(z.verified_bytes)){j=ibnHybridScale(z.verified_jobs,false)?.exact||"—";b=ibnHybridScale(z.verified_bytes,true)?.exact||"—";if(BigInt(z.verified_jobs)>0n&&registryNat(z.latest_verified_height))height="#"+z.latest_verified_height}
  out.push({name:z.name,status:online?txt("Online (signed)","Đang kết nối (đã ký)","온라인 (서명됨)"):z.online?txt("Not verified","Chưa xác minh","검증되지 않음"):txt("Offline","Ngoại tuyến","오프라인"),note:"",role,tone:online?"confirmed":"unknown",fields:[[txt("Verified jobs (total)","Tổng lượt xác minh","검증 작업 합계"),j],[txt("Verified bytes (total)","Tổng dữ liệu xác minh","검증 데이터 합계"),b],[txt("Latest verified block","Block xác minh gần nhất","최근 검증 블록"),height]]})
 }
 registryDraw("monitor-witness-registry",active+"/"+g.rows.length+" "+txt("authenticated online witnesses","witness đang kết nối xác thực","인증된 온라인 위트니스"),out)
}
// V16.15.3: a fresh, complete node-reported commit must have strictly >2/3 voting power.
// Count of signatures alone is NOT a finality threshold.
function monitorConsensusState(d,good){
 try{
  const v=d?.validators;
  if(!good||!v||d.chain_id!==zr||d.read_only!==true||v.status!=="ready"||v.source!=="primary_rpc_validators_commit")return "unknown";
  if(!/^\d{1,18}$/.test(String(d.height))||!/^\d{1,18}$/.test(String(v.height))||BigInt(v.height)+1n!==BigInt(d.height)||!/^([A-Fa-f0-9]{64})$/.test(v.block_hash))return "unknown";
  const age=Date.now()-Date.parse(d.block_time);if(!Number.isFinite(age)||age>45000||age< -60000)return "unknown";
  if(!Number.isSafeInteger(v.count)||v.count<1||!Number.isSafeInteger(v.signed)||v.signed<0||v.signed>v.count||!Array.isArray(v.rows)||v.rows.length!==v.count)return "unknown";
  if(!/^\d{1,24}$/.test(String(v.total_power))||!/^\d{1,24}$/.test(String(v.signed_power)))return "unknown";
  let total=0n,signed=0n,n=0,ids=new Set();
  for(const x of v.rows){
   if(!x||!/^([A-Fa-f0-9]{40})$/.test(x.id)||ids.has(x.id.toUpperCase())||!/^\d{1,24}$/.test(String(x.power))||BigInt(x.power)<=0n||typeof x.signed_commit!=="boolean")return "unknown";
   ids.add(x.id.toUpperCase());const p=BigInt(x.power);total+=p;
   if(x.signed_commit){signed+=p;n++}
  }
  if(total<=0n||total!==BigInt(v.total_power)||signed!==BigInt(v.signed_power)||n!==v.signed)return "unknown";
  return signed*3n>total*2n?"confirmed":"insufficient";
 }catch{return "unknown"}
}
function monitorTone(id,state){
 const el=Oe(id);el.classList.toggle("reward-amount",state==="confirmed");el.classList.toggle("warn",state==="insufficient");el.classList.toggle("fine",state==="unknown");el.dataset.status=state;
}
function monitorConsensusRender(d,good){
 const status=monitorConsensusState(d,good);
 hi("monitor-consensus-status",status==="confirmed"?autoText("Confirmed","Đã xác nhận"):status==="insufficient"?autoText("Insufficient quorum","Chưa đủ đồng thuận"):autoText("Not verified","Chưa xác minh"));
 monitorTone("monitor-consensus-status",status);
 hi("monitor-consensus-height",status==="unknown"?"—":"Block #"+retargetFmt(d.validators.height));
}
function monitorRender(){
 let d=monitorData,good=d&&navigator.onLine!==false&&Date.now()-Date.parse(d.observed_at)<=20000&&Date.now()-Date.parse(d.observed_at)>=-60000&&!monitorError;
 let m=good?d.miners:null,p=good?d.peers:null,v=good?d.validators:null;
 monitorConsensusRender(d,good);
 hi("monitor-status",good?autoText("Node observation • block #","Node quan sát • block #")+d.height+" • "+transferTime(d.observed_at):monitorBusy?autoText("Reading node…","Đang đọc node…"):autoText("Latest observation unavailable","Chưa có quan sát mới xác minh được"));
 for(let [id,x] of [["monitor-miner-count",m?.count],["monitor-miner-active",m?.active],["monitor-miner-inactive",m?.inactive],["monitor-peer-count",p?.count],["monitor-validator-count",v?.count],["monitor-validator-signed",v?.signed]])metricCount(id,x);
 hi("monitor-miner-note",m?.status==="ready"?autoText("Last 24 blocks: #","24 block gần nhất: #")+m.start_height+"–#"+m.end_height:m?.status==="index_lag"?autoText("Proof index catching up; counts unknown","Đang đồng bộ chỉ mục; chưa xác minh số lượng"):autoText("Proof history not verified","Chưa xác minh được lịch sử proof"));
 hi("monitor-commit-note",v?.status==="ready"?"Block #"+v.height+" • "+autoText("Signed voting power ","Quyền biểu quyết đã ký ")+v.signed_power+"/"+v.total_power:autoText("Commit not verified","Chưa xác minh được commit"));
 monitorRows("miners",m);monitorRows("peers",p);monitorRows("validators",v);monitorSentryRender(good?d.sentry:null,good?d.sentry_nodes:null,good?d.height:null)
}
function monitorValid(d){
 if(!d||d.chain_id!==zr||d.read_only!==true||!/^\d{1,18}$/.test(String(d.height))||!Number.isFinite(Date.parse(d.observed_at)))return false;
 for(let k of ["miners","peers","validators"]){let a=d[k];if(!a||!Array.isArray(a.rows)||(k!=="validators"&&a.rows.length>100)||typeof a.status!=="string")return false;if(a.status==="ready"){
   if(!Number.isSafeInteger(a.count)||a.count<0||(k==="validators"?(a.count<1||a.rows.length!==a.count):a.rows.length>Math.min(a.count,100)))return false;
   if(k==="miners"&&(!Number.isSafeInteger(a.active)||!Number.isSafeInteger(a.inactive)||a.active+a.inactive!==a.count||a.rows.some(x=>!ui(x.address)||typeof x.recent!=="boolean"||!/^\d{1,18}$/.test(String(x.last_height))||!Number.isFinite(Date.parse(x.last_time)))))return false;
   if(k==="peers"&&a.rows.some(x=>!/^([a-fA-F0-9]{40})$/.test(x.id)))return false;
   if(k==="validators"&&(!Number.isSafeInteger(a.signed)||a.signed<0||a.signed>a.count||!/^\d+$/.test(a.total_power)||!/^\d+$/.test(a.signed_power)||a.rows.some(x=>!/^([a-fA-F0-9]{40})$/.test(x.id)||!/^\d+$/.test(x.power)||typeof x.signed_commit!=="boolean")))return false
  }}
 return true
}
async function refreshMonitor(force=false){
 if(!monitorVisible()||monitorBusy||(!force&&Date.now()-monitorLast<10000))return;
 monitorBusy=true;monitorLast=Date.now();monitorRender();
 try{let d=await mt("node-monitor",{});if(!monitorValid(d))throw Error("Invalid monitor response");monitorData=d;monitorError=false}catch{monitorError=true;monitorData=null}finally{monitorBusy=false;monitorRender()}
}
Oe("node-monitor-panel").addEventListener("toggle",()=>{if(monitorVisible())void refreshMonitor(true)});
setInterval(()=>{if(monitorVisible()){monitorRender();void refreshMonitor()}},10000);
setInterval(()=>{if(monitorVisible()){const d=monitorData,age=d?Date.now()-Date.parse(d.observed_at):Infinity;monitorConsensusRender(d,!!d&&navigator.onLine!==false&&!monitorError&&age>=-60000&&age<=20000)}},2000);
window.addEventListener("offline",()=>{if(Oe("node-monitor-panel").open)monitorRender()});
document.addEventListener("visibilitychange",()=>{if(monitorVisible())void refreshMonitor()});
new MutationObserver(()=>{if(Oe("node-monitor-panel").open)monitorRender()}).observe(document.documentElement,{attributes:true,attributeFilter:["lang"]});

// V16.15.5 — read the actual live CometBFT round state, not latest_height + 1.
let liveRound=null,liveRoundAt=0,liveRoundBusy=false,liveRoundNext=0,liveRoundHigh=0n,chainClock=null;
function chainClockNow(){
 const p=performance.now();
 if(!chainClock)chainClock={ms:Date.now(),at:p};
 return chainClock.ms+Math.max(0,p-chainClock.at)
}
function chainClockObserve(ms){
 if(!Number.isFinite(ms)||Math.abs(Date.now()-ms)>60000)return;
 const p=performance.now(),old=chainClockNow();
 // Keep elapsed seconds monotonic between observations; do not invent a block.
 chainClock={ms:Math.max(old,ms),at:p}
}
const pendingText={
 vi:{unknown:"Chưa xác minh",waiting:"Chờ mở vòng",newround:"Bắt đầu vòng đồng thuận",propose:"Đang đề xuất block",prevote:"Đang biểu quyết sơ bộ",precommit:"Đang biểu quyết xác nhận",commit:"Đang chốt block",round:"Vòng",observed:"Quan sát"},
 en:{unknown:"Not verified",waiting:"Waiting to open round",newround:"Starting consensus round",propose:"Proposing block",prevote:"Prevoting",precommit:"Precommitting",commit:"Finalizing block",round:"Round",observed:"Observed"},
 ko:{unknown:"검증되지 않음",waiting:"라운드 시작 대기",newround:"합의 라운드 시작",propose:"블록 제안 중",prevote:"예비 투표 중",precommit:"확정 투표 중",commit:"블록 확정 중",round:"라운드",observed:"관측"}
};
function pendingLanguage(){return pendingText[document.documentElement.lang]||pendingText.vi}
function liveRoundValid(r,now=Date.now()){
 try{
  const age=now-Date.parse(r?.observed_at),ba=now-Date.parse(r?.block_time);
  return r?.chain_id===zr&&r.source==="rpc-round-state-v1"&&r.read_only===true&&r.status==="ready"&&Number.isFinite(age)&&age>=-60000&&age<=8000&&Number.isFinite(ba)&&ba>=-60000&&ba<=30000&&
   /^[1-9][0-9]{0,17}$/.test(r.height)&&/^[1-9][0-9]{0,17}$/.test(r.pending_height)&&BigInt(r.pending_height)===BigInt(r.height)+1n&&Number.isSafeInteger(r.round)&&r.round>=0&&Number.isInteger(r.step)&&r.step>=1&&r.step<=8&&typeof r.has_proposal==="boolean"
 }catch{return false}
}
function liveRoundCurrent(h=freshLiveHead()){
 const r=liveRound;
 if(!r||navigator.onLine===false||performance.now()-liveRoundAt>6500||!liveRoundValid(r)||!h||BigInt(h.height)!==BigInt(r.height))return null;
 return r
}
function liveRoundVisible(){
 if(monitorVisible())return true;
 const panel=Oe("hybridLivePanel"),network=document.querySelector('[data-view="network"]');
 return !!(panel?.open&&network&&!network.hidden&&!document.hidden)
}
function liveRoundRender(){
 const t=pendingLanguage(),r=liveRoundCurrent(),valid=!!r;
 const put=(id,text)=>{const el=Oe(id);if(el.textContent!==text)el.textContent=text};
 if(!valid){put("monitor-pending-block","—");put("monitor-pending-phase",t.unknown);put("monitor-pending-observed","—");return}
 // Step is node-reported. No proposal means only a height being worked on, not an existing block.
 let phase=r.step===1?"waiting":r.step===2?"newround":r.step===3?(r.has_proposal?"propose":"waiting"):r.step<=5?"prevote":r.step<=7?"precommit":"commit";
 put("monitor-pending-block",(r.has_proposal?"Block #":"#")+retargetFmt(r.pending_height));
 put("monitor-pending-phase",t[phase]+" • "+t.round+" "+r.round);
 put("monitor-pending-observed",t.observed+" "+new Date(r.observed_at).toLocaleTimeString(ibnLocale(),{timeZone:"Asia/Ho_Chi_Minh",hour12:false}));
}
async function refreshLiveRound(){
 if(!liveRoundVisible()||navigator.onLine===false||liveRoundBusy||performance.now()<liveRoundNext)return;
 const h=freshLiveHead();if(h?.live_consensus_observation?.policy!=="rpc-round-state-v1"||h?.live_consensus_observation?.read_only!==true){liveRound=null;liveRoundRender();return}
 liveRoundBusy=true;liveRoundNext=performance.now()+2500;
 try{
  let r=await mt("consensus-live",{});
  if(!liveRoundVisible())return;
  if(!liveRoundValid(r)||BigInt(r.pending_height)<liveRoundHigh)throw Error("invalid or stale round observation");
  const head=freshLiveHead();if(head&&BigInt(head.height)>=BigInt(r.pending_height))throw Error("already confirmed");
  liveRound=r;liveRoundHigh=BigInt(r.pending_height);liveRoundAt=performance.now();chainClockObserve(Date.parse(r.observed_at))
 }catch(e){liveRound=null;if(e.httpStatus===429)liveRoundNext=performance.now()+30000}
 finally{liveRoundBusy=false;if(liveRoundVisible())liveRoundRender()}
}
Oe("node-monitor-panel").addEventListener("toggle",()=>{if(monitorVisible()){liveRoundRender();void refreshLiveRound()}});
Oe("hybridLivePanel").addEventListener("toggle",()=>{if(liveRoundVisible()){liveRoundRender();void refreshLiveRound()}});
setInterval(()=>{if(liveRoundVisible()){liveRoundRender();void refreshLiveRound()}},500);
document.addEventListener("visibilitychange",()=>{if(liveRoundVisible()){liveRoundRender();void refreshLiveRound()}});
window.addEventListener("offline",()=>{liveRound=null;liveRoundRender()});
new MutationObserver(()=>{if(monitorVisible())liveRoundRender()}).observe(document.documentElement,{attributes:true,attributeFilter:["lang"]});

function transferClearWallet(){for(let k of ["send","receive"]){let x=transferViews[k];x.generation++;x.data=null;x.busy=false;x.error="";Oe(k+"-transfer-panel").open=false;renderTransfers(k)}}
function transferLink(hash,block=false){let n=uxNode("button",hash,"ux-hash");n.type="button";n.title=autoText("Open transaction details","Mở chi tiết giao dịch");n.onclick=()=>{Oe("txHash").value=hash;$d("network","tx-card");void explorerLookup("tx")};return n}
function transferAddr(box,label,a){if(!ui(a))return;box.append(uxNode("small",label));let n=uxNode("p",a,"ux-hash-text");box.append(n);let b=uxNode("button",autoText("Copy address","Sao chép địa chỉ"),"text-button");b.type="button";b.onclick=async()=>{try{await navigator.clipboard.writeText(a);b.textContent=autoText("Copied","Đã sao chép")}catch{b.textContent=autoText("Copy unavailable","Chưa sao chép được")}};box.append(b)}
function transferTime(t){
 if(typeof t!=="string"||!Number.isFinite(Date.parse(t)))return autoText("Time unavailable","Chưa có thời gian xác nhận");
 let parts=new Intl.DateTimeFormat(ibnLocale(),{timeZone:"Asia/Ho_Chi_Minh",weekday:"long",year:"numeric",month:"2-digit",day:"2-digit",hour:"2-digit",minute:"2-digit",second:"2-digit",hourCycle:"h23"}).formatToParts(new Date(t)),p=Object.fromEntries(parts.map(x=>[x.type,x.value]));
 return p.weekday+", "+(Er==="ko"?p.year+"-"+p.month+"-"+p.day:p.day+"/"+p.month+"/"+p.year)+" • "+p.hour+":"+p.minute+":"+p.second+" (UTC+7)"
}
function transferCard(r,viewAddress,includeLink=true){let row=uxNode("article","","ux-history-row");if(!r||!/^\d{1,18}$/.test(String(r.height))||!/^([A-Fa-f0-9]{64})$/.test(String(r.hash))||!/^([A-Fa-f0-9]{64})$/.test(String(r.block_hash)))return row;
 row.append(uxNode("strong",autoText(r.status==="confirmed"?"CONFIRMED TRANSFER":"FAILED TRANSACTION",r.status==="confirmed"?"CHUYỂN/NHẬN ĐÃ XÁC NHẬN":"GIAO DỊCH THẤT BẠI")),uxNode("small",transferTime(r.time)),uxNode("small",autoText("Confirmed block #","Block xác nhận #")+r.height));
 if(r.status==="confirmed")for(let f of r.transfers||[]){if(!ui(f.from)||!ui(f.to)||!/^\d{1,30}$/.test(String(f.amount_uibn)))continue;let dir=f.from===viewAddress&&f.to===viewAddress?autoText("SELF TRANSFER","TỰ CHUYỂN"):f.from===viewAddress?autoText("SEND","GỬI"):f.to===viewAddress?autoText("RECEIVE","NHẬN"):autoText("TRANSFER","CHUYỂN");let amount=uxNode("strong",dir+" • "+gi(f.amount_uibn));amount.className="reward-amount";row.append(amount);transferAddr(row,autoText("Sender","Người gửi"),f.from);transferAddr(row,autoText("Recipient","Người nhận"),f.to)}
 row.append(uxNode("small",autoText("TX fee: ","Phí TX: ")+(r.fee_uibn!==null&&/^\d{1,30}$/.test(String(r.fee_uibn))?gi(r.fee_uibn):autoText("Not verified","Chưa xác minh"))));
 if(r.fee_payer&&ui(r.fee_payer)&&!r.transfers?.some(t=>t.from===r.fee_payer))row.append(uxNode("small",autoText("Fee payer: ","Ví trả phí: ")+r.fee_payer,"ux-hash-text"));row.append(uxNode("small",autoText("Block hash","Mã hash block")),uxNode("p",r.block_hash,"ux-hash-text"));if(includeLink){row.append(uxNode("small","TX hash"),transferLink(r.hash))}return row}
function openSendHistory(refresh=true){
 if(!be)return;
 const p=Oe("send-transfer-panel");p.open=true;
 renderTransfers("send");
 if(refresh&&!transferViews.send.busy)void loadTransfers("send",1)
}
var sendReceiptRequeryBusy=false,sendReceiptRequeryKey="";
async function requeryLastSend(d){
 if(!be||Br()||sendReceiptRequeryBusy)return;
 const e=be,epoch=et;let hash="";try{hash=localStorage.getItem(IBN_VAULT_BASE+":last-confirmed-send:"+e.address)||""}catch{return}
 if(!explorerHex(hash)||d?.indexed_wallet_transfers?.some(x=>x.hash.toUpperCase()===hash))return;
 const key=epoch+":"+hash;if(sendReceiptRequeryKey===key)return;
 sendReceiptRequeryKey=key;sendReceiptRequeryBusy=true;
 try{
  const t=await explorerRead("tx",hash,true);
  if(be!==e||et!==epoch||Br()||sendIntent||!explorerCompleteTx(t,hash)||t.status!=="confirmed"||!t.transfers.some(x=>x.from===e.address))return;
  lastSendResult={wallet:e.address,hash,height:t.height,status:t.status,receipt:t};renderTransfers("send")
 }catch{sendReceiptRequeryKey=""}
 finally{sendReceiptRequeryBusy=false}
}
function renderLatestSend(box,d){
 if(!be)return false;
 const hash=Br(),r=lastSendResult?.wallet===be.address?lastSendResult:null;
 if(hash&&explorerHex(hash)){
  const labels=sendWords(),status=r?.hash===hash&&r.status==="submitted"?labels.historyPending:r?.hash===hash&&r.status==="submitting"?labels.historySending:labels.historyUnknown;
  const row=uxNode("article","","ux-history-row");row.append(uxNode("strong",status),uxNode("small","TX hash"),transferLink(hash));box.append(row);return true
 }
 const t=r?.receipt;
 if(d?.page>1)return false;
 if(r?.status==="confirmed"&&explorerCompleteTx(t,r.hash)&&t.transfers.some(x=>x.from===be.address)&&!d?.indexed_wallet_transfers?.some(x=>x.hash.toUpperCase()===r.hash)){
  box.append(transferCard(t,be.address));return true
 }
 if(r?.status==="failed"&&explorerCompleteTx(t,r.hash)){
  const row=uxNode("article","","ux-history-row");row.append(uxNode("strong",sendWords().historyFailed),uxNode("small","Block #"+t.height),transferLink(r.hash));box.append(row);return true
 }
 return false
}
function renderTransfers(which){let x=transferViews[which],prefix=which+"-transfer",box=Oe(prefix+"-rows"),pages=Oe(prefix+"-pages");if(!box||!pages)return;box.replaceChildren();pages.replaceChildren();let d=x.data;const latest=which==="send"&&renderLatestSend(box,d);if(x.busy){box.append(uxNode("p",autoText("Reading committed wallet transfers…","Đang đọc giao dịch đã xác nhận…"),"fine"));if(!d)return}if(x.error){box.append(uxNode("p",x.error,"warn"));return}if(!d){box.append(uxNode("p",autoText("Open or refresh to read confirmed transfers.","Mở hoặc tải lại để đọc giao dịch đã xác nhận."),"fine"));return}if(!d.indexed_wallet_transfers.length&&!latest)box.append(uxNode("p",autoText("No matching transfers found. Search older records by TX hash.","Chưa tìm thấy giao dịch phù hợp. Tra giao dịch cũ bằng TX hash."),"fine"));for(let r of d.indexed_wallet_transfers)box.append(transferCard(r,d.address));for(let n=1;n<=d.available_pages;n++){let b=uxNode("button",String(n),"secondary");b.type="button";b.disabled=n===d.page;b.setAttribute("aria-current",n===d.page?"page":"false");b.onclick=()=>void loadTransfers(which,n,true);pages.append(b)}if(/^\d{1,18}$/.test(String(d.observed_height)))pages.append(uxNode("small",autoText("History updated through block #","Lịch sử cập nhật đến block #")+d.observed_height,"fine"));if(d.truncated)pages.append(uxNode("small",autoText("Older records: search TX hash.","Xem giao dịch cũ bằng TX hash."),"fine"));}
function transferListValid(d,address,counterparty,direction){
 if(!/^\d{1,18}$/.test(String(d?.observed_height))||!Array.isArray(d?.indexed_wallet_transfers))return false;
 const seen=new Set();
 for(const r of d.indexed_wallet_transfers){
  if(!r||r.status!=="confirmed"||r.code===undefined||r.code===null||Number(r.code)!==0||!explorerHeight(r.height)||BigInt(r.height)>BigInt(d.observed_height)||!explorerHex(r.hash)||!explorerHex(r.block_hash)||r.hash.toUpperCase()===r.block_hash.toUpperCase()||!explorerTime(r.time)||seen.has(r.hash.toUpperCase())||!Array.isArray(r.transfers)||!r.transfers.length)return false;
  seen.add(r.hash.toUpperCase());
  for(const t of r.transfers){
   if(!t||!ui(t.from)||!ui(t.to)||!/^([1-9][0-9]{0,29})$/.test(String(t.amount_uibn))||address!==t.from&&address!==t.to)return false;
   if(counterparty&&!((address===t.from&&counterparty===t.to)||(address===t.to&&counterparty===t.from)))return false;
   const dir=t.from===t.to?"self":t.from===address?"send":"receive";
   if(t.direction!==dir||direction!=="all"&&dir!=="self"&&dir!==direction)return false;
  }
 }
 return true;
}
async function loadTransfers(which,page=1,retain=false){let x=transferViews[which],wallet=which!=="explorer",a=wallet?be?.address:jt("explorer-transfer-address").trim(),b=wallet?null:(jt("explorer-transfer-counterparty").trim()||null),direction=wallet?which:"all";if(!a||!ui(a)||b&&!ui(b)){x.error=autoText("Enter a valid IBN wallet address.","Nhập địa chỉ ví IBN hợp lệ.");x.data=null;renderTransfers(which);return}if(x.busy)return;let gen=++x.generation,epoch=et,snapshot=(retain||page>1)&&x.data?.address===a&&x.data?.counterparty===b?x.data.observed_height:null;x.busy=true;x.error="";renderTransfers(which);
 try{let d=await mt("transfers",{address:a,page,counterparty:b,direction,...(snapshot?{snapshot}:{})});if(gen!==x.generation||wallet&&(et!==epoch||be?.address!==a))return;if(d.direction!==direction||d.address!==a||d.counterparty!==b||d.page!==page||d.bounded!==true||!Number.isInteger(d.available_pages)||d.available_pages<0||d.available_pages>5||!Array.isArray(d.indexed_wallet_transfers)||d.indexed_wallet_transfers.length>10||!transferListValid(d,a,b,direction))throw Error("Transfer response mismatch; update PC API");x.data=d;if(which==="send"&&page===1)void requeryLastSend(d)}catch(e){if(gen===x.generation){x.error=autoText("Transfer history unavailable; check PC API and try again.","Chưa đọc được lịch sử; kiểm tra API PC và thử lại.");x.data=null}}finally{if(gen===x.generation){x.busy=false;renderTransfers(which)}}}
var transferRefreshAt=0;
function refreshTransferWallet(force=false){if(!be||document.hidden||nr&&!force)return;let now=Date.now();if(!force&&now-transferRefreshAt<15000)return;let which=["send","receive"].find(k=>Oe(k+"-transfer-panel").open&&!transferViews[k].busy&&(force||!transferViews[k].data||transferViews[k].data.page===1&&String(transferViews[k].data.observed_height)!==String(stageHealth?.height)));if(which){transferRefreshAt=now;void loadTransfers(which,1)}}
setInterval(()=>refreshTransferWallet(),15000);
document.addEventListener("visibilitychange",()=>{if(!document.hidden)refreshTransferWallet()});
for(let which of ["send","receive","explorer"]){let prefix=which+"-transfer";Oe(prefix+"-search").onclick=()=>void loadTransfers(which,1);if(which!=="explorer")Oe(prefix+"-panel").addEventListener("toggle",()=>{if(Oe(prefix+"-panel").open&&be&&(!transferViews[which].data||transferViews[which].data.page===1))void loadTransfers(which,1)})}
// Offline QR decode: pinned jsQR v1.4.0, image bytes are never uploaded.
var qrStream=null,qrTimer=null,qrEpoch=0,qrScanning=false;
function qrAllowed(){return !!be&&!!loginToken&&walletTarget==="send-card"&&!Oe("send-card").hidden&&!document.querySelector('[data-view="wallet"]').hidden&&!document.hidden}
function qrStatus(en,vi){hi("qr-scan-status",autoText(en,vi))}
function qrStop(close=true){qrEpoch++;qrScanning=false;clearTimeout(qrTimer);qrTimer=null;if(qrStream){for(let t of qrStream.getTracks())t.stop();qrStream=null}let v=Oe("qr-scan-video");try{v.pause();v.srcObject=null}catch{}let c=Oe("qr-scan-canvas");c.width=c.height=1;v.hidden=true;if(close)Oe("qr-scan-panel").hidden=true}
function qrDecodeImage(src,w,h){if(!window.jsQR||!Number.isFinite(w)||!Number.isFinite(h)||w<1||h<1)return null;let c=Oe("qr-scan-canvas"),scale=Math.min(1,960/Math.max(w,h));c.width=Math.max(1,Math.round(w*scale));c.height=Math.max(1,Math.round(h*scale));let ctx=c.getContext("2d",{willReadFrequently:true});if(!ctx)return null;ctx.drawImage(src,0,0,c.width,c.height);let d=ctx.getImageData(0,0,c.width,c.height);try{return window.jsQR(d.data,d.width,d.height,{inversionAttempts:"attemptBoth"})?.data||null}finally{d.data.fill(0);ctx.clearRect(0,0,c.width,c.height)}}
function qrAccept(raw){if(typeof raw!=="string"||raw.length!==62||!ui(raw,true)){qrStatus("QR is not a valid Hybrid IBN address. Paste the address manually.","QR không phải địa chỉ IBN Hybrid hợp lệ. Hãy dán địa chỉ thủ công.");return false}if(!qrAllowed()){qrStop();return false}Oe("to").value=raw;Oe("to").dispatchEvent(new Event("input",{bubbles:true}));qrStop();qrStatus("Address scanned. Review recipient and amount before sending.","Đã quét địa chỉ. Kiểm tra người nhận và số tiền trước khi gửi.");return true}
async function qrStartCamera(){if(!qrAllowed())return;qrStop(false);Oe("qr-scan-panel").hidden=false;if(!isSecureContext||!navigator.mediaDevices?.getUserMedia||!window.jsQR){qrStatus("Camera unavailable. Choose a QR image or paste address.","Camera không khả dụng. Chọn ảnh QR hoặc dán địa chỉ.");return}let epoch=qrEpoch;qrStatus("Allow camera access to scan the recipient QR.","Cho phép camera để quét QR người nhận.");try{let stream=await navigator.mediaDevices.getUserMedia({audio:false,video:{facingMode:{ideal:"environment"},width:{ideal:640},height:{ideal:480}}});if(epoch!==qrEpoch||!qrAllowed()){stream.getTracks().forEach(t=>t.stop());return}qrStream=stream;let v=Oe("qr-scan-video");v.srcObject=stream;v.hidden=false;await v.play();if(epoch!==qrEpoch||!qrAllowed()){qrStop();return}qrScanning=true;qrStatus("Point the camera at an IBN Hybrid address QR.","Đưa camera vào QR địa chỉ IBN Hybrid.");let loop=()=>{if(!qrAllowed()||!qrScanning||epoch!==qrEpoch){qrStop();return}try{if(v.readyState>=2){let raw=qrDecodeImage(v,v.videoWidth,v.videoHeight);if(raw&&qrAccept(raw))return}}catch{}qrTimer=setTimeout(loop,220)};loop()}catch{if(epoch===qrEpoch){qrStop(false);qrStatus("Camera denied or unavailable. Choose a QR image or paste address.","Camera bị từ chối hoặc không khả dụng. Chọn ảnh QR hoặc dán địa chỉ.")}}}
async function qrReadFile(file){if(!qrAllowed()||!file)return;qrStop(false);Oe("qr-scan-panel").hidden=false;let epoch=qrEpoch;if(!["image/png","image/jpeg","image/webp"].includes(file.type)||file.size>8*1024*1024){qrStatus("Choose a PNG/JPEG/WebP image up to 8 MB.","Chọn ảnh PNG/JPEG/WebP tối đa 8 MB.");return}try{let img,url=null;try{if(typeof createImageBitmap==="function"){try{img=await createImageBitmap(file)}catch{}}if(!img){url=URL.createObjectURL(file);img=await new Promise((resolve,reject)=>{let i=new Image();i.onload=()=>resolve(i);i.onerror=reject;i.src=url})}if(epoch!==qrEpoch||!qrAllowed())return;let raw=qrDecodeImage(img,img.naturalWidth||img.width,img.naturalHeight||img.height);if(!raw||!qrAccept(raw))qrStatus("No valid Hybrid address QR in image. Paste manually.","Ảnh không chứa QR địa chỉ Hybrid hợp lệ. Hãy dán thủ công.")}finally{img?.close?.();if(url)URL.revokeObjectURL(url)}}catch{if(epoch===qrEpoch)qrStatus("Cannot read image. Paste address manually.","Không đọc được ảnh. Hãy dán địa chỉ thủ công.")}}
Oe("qr-scan-open").onclick=()=>{if(qrAllowed()){Oe("qr-scan-panel").hidden=false;void qrStartCamera()}};Oe("qr-scan-retry").onclick=()=>void qrStartCamera();Oe("qr-scan-close").onclick=()=>qrStop();Oe("qr-scan-file").onchange=e=>{let file=e.target.files?.[0];e.target.value="";void qrReadFile(file)};document.addEventListener("visibilitychange",()=>{if(document.hidden)qrStop()});window.addEventListener("pagehide",()=>qrStop());

var uxRewards=[],uxRewardsWallet="",uxRewardTimes=new Map();
function uxCaptureRewards(jobs,a){
 if(!be||be.address!==a||!Array.isArray(jobs))return;
 let rows=[];for(let j of jobs){let r=j.receipt;if(j.state!=="paid"||j.miner!==a||!r||!/^[a-f0-9]{32}$/i.test(j.id)||!/^\d+$/.test(String(r.block_height)))continue;
 try{let bonus=BigInt(r.reward_uibn),gross=BigInt(r.amount_uibn),burn=BigInt(r.burned_uibn);if(bonus<0n||gross<burn||burn<0n)continue;rows.push({id:j.id,height:String(r.block_height),hash:/^[A-F0-9]{64}$/i.test(j.txhash||"")?j.txhash:"",earned:String(gross-burn+bonus),bonus:String(bonus)})}catch{}
 }rows.sort((x,y)=>Number(y.height)-Number(x.height));uxRewards=rows;uxRewardsWallet=a;
 hi("legacyTotalReward",gi(rows.reduce((n,r)=>n+BigInt(r.earned),0n)));hi("legacyLastReward",rows.length?gi(rows[0].earned):"—");hi("legacyRewardBlock",rows[0]?.height||"—");
 if(walletTarget==="history-card")uxRenderRewards();
}

var ledgerData=null,ledgerPage=1,ledgerBusy=false,ledgerError="",ledgerArchive=null,ledgerArchiveBusy=false,ledgerArchiveError="",rewardPage=1,rewardArchive=null,rewardArchiveBusy=false,rewardArchiveError="";
var sharePages={mine:{page:1,archive:null,busy:false},network:{page:1,archive:null,busy:false}};
function shareReset(){for(let k of ["mine","network"])sharePages[k]={page:1,archive:null,busy:false}}
function shareIsFailure(r){return ["duplicate","rejected","checktx_rejected","checktx_duplicate","gateway_rejected","gateway_duplicate","checktx_expired"].includes(r.result)}
function ledgerAmount(n){return /^\d+$/.test(String(n))?gi(String(n)):"—"}
function ledgerBytes(n){return ibnHybridScale(String(n),true)?.shown||"—"}
function ledgerBlock(h){let x=uxNode("button",autoText("View block #","Xem block #")+h,"ux-hash");x.type="button";x.onclick=()=>{Oe("blockHeight").value=String(h);$d("network","blocks-card");void explorerLookup("block")};return x}
function ledgerTx(hash){let b=uxNode("button",hash,"ux-hash");b.type="button";b.onclick=()=>{Oe("txHash").value=hash;$d("network","tx-card");void explorerLookup("tx")};return b}
function rewardRow(r){
 let n=uxNode("article","","ux-history-row reward-row");
 n.append(uxNode("strong","+"+ledgerAmount(r.net),"reward-amount"));
 n.append(uxNode("small",uxTime(r.time)),ledgerBlock(r.height));
 let detail=uxNode("details","");detail.append(uxNode("summary",autoText("Details","Chi tiết")),uxNode("small",autoText("Gross ","Thưởng gốc ")+ledgerAmount(r.gross)+" • "+autoText("Reserve fee ","Phí về quỹ ")+ledgerAmount(r.fee)),uxNode("small","Block hash: "+r.hash,"ux-hash-text"));n.append(detail);return n
}
function shareLabels(r){
 return ({accepted_pending:autoText("ACCEPTED • awaiting reward draw","CHẤP NHẬN • chờ block chốt thưởng"),
 accepted_no_win:autoText("ACCEPTED • no reward in this draw","CHẤP NHẬN • không trúng lượt này"),
 won:autoText("ACCEPTED • WON","CHẤP NHẬN • TRÚNG THƯỞNG"),
 duplicate:autoText("DUPLICATE • committed failure","TRÙNG LẶP • blockchain từ chối trong block"),
 rejected:autoText("REJECTED • committed failure","TỪ CHỐI • trong block đã xác nhận"),
 checktx_pending:autoText("NODE ACCEPTED TX • awaiting block confirmation","NODE NHẬN TX • chưa xác nhận block"),
 checktx_rejected:autoText("REJECTED • CheckTx, not on-chain","TỪ CHỐI • CheckTx, chưa vào blockchain"),
 checktx_duplicate:autoText("DUPLICATE • CheckTx, not on-chain","TRÙNG LẶP • CheckTx, chưa vào blockchain"),
 gateway_rejected:autoText("REJECTED • gateway before submission","TỪ CHỐI • cổng kết nối, chưa gửi blockchain"),
 gateway_duplicate:autoText("DUPLICATE • gateway before submission","TRÙNG LẶP • cổng kết nối, chưa gửi blockchain"),
 checktx_expired:autoText("EXPIRED • target passed without inclusion","HẾT HẠN • đã qua block mục tiêu, chưa được ghi"),
 draw:r.net>0?autoText("FINALIZED BLOCK • reward","BLOCK ĐÃ CHỐT • TRẢ THƯỞNG"):autoText("FINALIZED BLOCK • no reward","BLOCK ĐÃ CHỐT • không trả thưởng")})[r.result]||"—"
}
function paintShareStream(d,valid){
 let rows=valid?[...(d.recent_proofs||[]),...(d.recent_checktx||[]),...(d.recent_draws||[]).map(x=>({...x,result:"draw"}))]:[];
 rows.sort((a,b)=>Date.parse(b.time)-Date.parse(a.time)||Number(b.height||0)-Number(a.height||0));
 for(let prefix of ["mine","network"]){
  let box=Oe(prefix+"-share-feed"),sel=Oe(prefix+"-share-filter");if(!box||!sel)continue;
  let f=sel.value,failed=f==="rejected"||f==="duplicate",pg=sharePages[prefix],hist=pg.page===1?d?.failure_history:pg.archive?.address===(be?.address||null)?pg.archive?.failure_history:null;
  let items=failed&&pg.page>1&&!hist?[]:failed&&valid&&hist?hist[f]||[]:rows.filter(r=>f==="all"||f==="draw"&&r.result==="draw"||f==="accepted"&&["accepted_pending","accepted_no_win","won"].includes(r.result)||f==="duplicate"&&["duplicate","checktx_duplicate","gateway_duplicate"].includes(r.result)||f==="rejected"&&["rejected","checktx_rejected","gateway_rejected","checktx_expired"].includes(r.result)).slice(0,20);
  box.replaceChildren();
  let st=valid?autoText("Chain indexed to #","Blockchain đã đối chiếu đến #")+d.indexed_height+(d.complete?autoText(" • live, latest confirmed records"," • trực tiếp, dữ liệu xác nhận mới nhất"):autoText(" • index catching up"," • đang đồng bộ chỉ mục")):autoText("Waiting for ledger API; no invented shares","Đang kết nối API sổ cái; không hiển thị share giả");
  hi(prefix+"-share-status",st);
  let ctl=Oe(prefix+"-failure-pages");ctl.hidden=!failed;let total=BigInt(hist?.[f+"_total"]||0),known=valid&&!!hist;
  if(failed){hi(prefix+"-failure-info",known?autoText("Page ","Trang ")+pg.page+" • "+total+autoText(" recorded attempts"," lần nộp đã ghi")+(pg.page>1?autoText(" • historical view"," • đang xem lịch sử"):""):autoText("Waiting for rejection archive","Chờ chỉ mục từ chối"));Oe(prefix+"-failure-new").disabled=pg.page===1;Oe(prefix+"-failure-prev").disabled=pg.page===1||pg.busy;Oe(prefix+"-failure-next").disabled=!known||BigInt(pg.page*20)>=total||pg.busy}
  if(!items.length){box.append(uxNode("p",known&&failed?autoText("No recorded attempts in this category on this page.","Chưa có lần nộp nào đã ghi thuộc nhóm này trên trang này."):valid?autoText("No matching records in latest feed.","Chưa có bản ghi phù hợp trong luồng mới nhất."):autoText("Waiting for confirmed data","Chờ dữ liệu xác nhận"),"fine"));continue}
  for(let r of items){
   let row=uxNode("article","","ux-history-row live-share-row"),rejected=shareIsFailure(r);
   row.append(uxNode("strong",shareLabels(r),rejected?"warn":r.result==="won"||r.result==="draw"&&r.net>0?"reward-amount":"share-accepted"));
   let isNode=r.result.startsWith("checktx_"),isGateway=r.result.startsWith("gateway_");
   if(r.result==="draw"){
    row.append(uxNode("small","Block #"+r.height+" • "+uxTime(r.time)+" • "+r.candidates+autoText(" eligible proofs"," proof hợp lệ")));
    if(r.winner)row.append(uxNode("small",autoText("Winner: ","Ví trúng: ")+r.winner,"ux-hash-text"));
    if(r.net>0)row.append(uxNode("strong",ledgerAmount(r.gross)+" − "+ledgerAmount(r.fee)+" = +"+ledgerAmount(r.net),"reward-amount"));else row.append(uxNode("strong",autoText("Reward: 0.000000 IBN","Thưởng: 0.000000 IBN"),"fine"));row.append(ledgerBlock(r.height));box.append(row);continue
   }
   row.append(uxNode("small",(isGateway?autoText("Gateway response time (not submitted): ","Giờ cổng kết nối phản hồi (chưa gửi): "):isNode?autoText("Node response time (not a block): ","Giờ node phản hồi (chưa có block): "):"Block #"+r.height+" • ")+uxTime(r.time)+" • "+autoText("Target #","Block mục tiêu #")+r.draw));
   if(r.miner)row.append(uxNode("small",autoText("Miner: ","Ví miner: ")+r.miner,"ux-hash-text"));
   if(!isNode&&!isGateway&&!rejected&&!r.code)row.append(uxNode("small",ledgerBytes(r.bytes)+" • "+r.witnesses+" witness"+(r.credited==null?"":" • "+(Number(r.credited)/1000).toFixed(3)+" Mbps")));
   if(r.result==="won")row.append(uxNode("strong",ledgerAmount(r.draw_gross)+" − "+ledgerAmount(r.draw_fee)+" = +"+ledgerAmount(r.draw_net),"reward-amount"));
   else if(rejected||r.result==="accepted_no_win")row.append(uxNode("strong",autoText("Reward for this attempt: 0.000000 IBN","Thưởng lần nộp này: 0.000000 IBN"),rejected?"warn":"fine"));
   if(rejected&&r.result.includes("duplicate"))row.append(uxNode("small",autoText("This duplicate receives no reward; any earlier valid reward is unchanged.","Lần nộp trùng không được thưởng; không thay đổi thưởng proof hợp lệ trước đó."),"fine"));
   if(rejected&&r.result==="checktx_expired")row.append(uxNode("p",autoText("Target passed; proof not found in the confirmed ledger.","Đã qua block mục tiêu; không có proof trong sổ cái đã xác nhận."),"fine"));
   else if(rejected)row.append(uxNode("p",autoText("Reason: ","Lý do: ")+String(r.log||r.code||"—"),"fine"));
   if(r.hash)row.append(ledgerTx(r.hash));if(!isNode&&!isGateway&&r.height)row.append(ledgerBlock(r.height));if(r.draw_hash&&r.draw!==r.height&&!rejected)row.append(ledgerBlock(r.draw));box.append(row)
  }
 }
}
async function failurePage(prefix,n){
 let pg=sharePages[prefix];if(n<1||pg.busy)return;pg.page=n;pg.archive=null;pg.busy=n>1;ledgerPaint();
 if(n===1){void ledgerRefresh(true);return}
 let wallet=be?.address||null,epoch=et;
 try{let d=await mt("auto-ledger",{address:wallet,page:1,failure_page:n});if(d.chain_id===zr&&d.address===wallet&&et===epoch&&pg.page===n&&sharePages[prefix]===pg)pg.archive=d}
 catch{}finally{pg.busy=false;ledgerPaint()}
}

function renderLedgerAnchor(){
 let d=ledgerData,h=freshLiveHead(),at=bandwidthUInt(d?.indexed_height,9223372036854775807n),top=bandwidthUInt(h?.height,9223372036854775807n);
 let ok=d?.chain_id===zr&&d.ready===true&&d.address===(be?.address||null)&&at!==null&&at>0n;
 let gap=ok&&top!==null&&top>at?top-at:null;
 hi("auto-ledger-anchor",ok?autoText("Confirmed ledger #","Sổ cái xác nhận #")+retargetFmt(at)+(gap!==null&&gap>1n?autoText(" • index lag "," • chỉ mục chậm ")+retargetFmt(gap)+autoText(" blocks"," block"):top===null||ledgerError?autoText(" • last snapshot"," • mốc gần nhất"):""):autoText("Awaiting confirmed ledger","Chờ sổ cái xác nhận"))
}
function ledgerPaint(){
 let d=ledgerData,status=Oe("ledger-index-status");if(!status)return;
 let current=!!d&&d.chain_id===zr&&d.ready===true&&d.address===(be?.address||null)&&bandwidthUInt(d.indexed_height,9223372036854775807n)!==null;
 let w=current&&d.address&&be?.address===d.address?d.wallet:null, net=current?d.network:null;
 let label=current?autoText("Blockchain indexed through block ","Đã đối chiếu blockchain đến block ")+d.indexed_height+(d.complete?autoText(" • current"," • đã theo kịp"):autoText(" • syncing, totals below are partial"," • đang đồng bộ, số liệu dưới đây chưa đầy đủ")):autoText("Waiting for confirmed ledger","Chờ dữ liệu sổ cái đã xác nhận");
 if(ledgerError)label+=" • "+ledgerError;
 hi("ledger-index-status",label);hi("network-index-status",label);
 metricCount("ledger-bytes",w?.bytes,true);metricCount("ledger-shares",w?.shares);metricCoin("ledger-wallet-net",w?.net);metricCount("ledger-wins",w?.wins);
 metricCount("net-ledger-wallets",net?.wallets);metricCount("net-ledger-shares",net?.shares);metricCount("net-ledger-bytes",net?.bytes,true);metricCount("net-ledger-wins",net?.wins);metricCoin("net-ledger-reward",net?.net);metricCoin("net-ledger-fees",net?.fees);let fc=d?.failure_history?.counts,nn=(...ks)=>ks.reduce((sum,k)=>sum+BigInt(fc?.[k]||0),0n).toString();hi("net-reject-count",net&&fc?autoText("Committed failures: ","Từ chối trong block: ")+nn("rejected")+autoText(" • duplicate: "," • trùng: ")+nn("duplicate")+autoText(" | CheckTx rejects: "," | Node CheckTx từ chối: ")+nn("checktx_rejected","checktx_duplicate")+autoText(" | Gateway rejects: "," | Cổng kết nối từ chối: ")+nn("gateway_rejected","gateway_duplicate")+autoText(" | Expired: "," | Hết hạn: ")+nn("checktx_expired"):net&&net.rejected!=null?autoText("Committed rejected proofs: ","Proof bị từ chối trong block: ")+net.rejected:"—");paintShareStream(d,current);
 let latestProofs=w&&Array.isArray(d.proofs)?d.proofs:[],latestRewards=w&&Array.isArray(d.rewards)?d.rewards:[];
 dashboardProofStats(d,w);
 let hist=ledgerPage===1?d:ledgerArchive?.page===ledgerPage&&ledgerArchive?.address===be?.address?ledgerArchive:null;
 let rew=rewardPage===1?d:rewardArchive?.page===rewardPage&&rewardArchive?.address===be?.address?rewardArchive:null;
 let proofs=w&&Array.isArray(hist?.proofs)?hist.proofs:[],rewards=w&&Array.isArray(rew?.rewards)?rew.rewards:[];
 hi("ledger-page-info",autoText("Proof page ","Trang proof ")+ledgerPage+(hist?.indexed_height?autoText(" • snapshot through #"," • dữ liệu đến block #")+hist.indexed_height:"")+(ledgerPage>1?autoText(" • archived view, live counters above"," • đang xem lịch sử, số liệu phía trên vẫn trực tiếp"):"")+(ledgerArchiveError?" • "+ledgerArchiveError:""));
 hi("reward-page-info",autoText("Page ","Trang ")+rewardPage+(rewardArchiveError?" • "+rewardArchiveError:""));
 {let last=latestRewards[0];metricCoin("auto-reward",last?.net??(w&&d.complete&&String(w.wins)==="0"?"0":null));hi("auto-reward-block",last?"Block #"+retargetFmt(last.height):"—");metricCoin("dash-earned",w?.net);metricCount("dash-jobs",w?.shares);if(last)hi("auto-round-detail",autoText("Finalized reward #","Block thưởng đã xác nhận #")+last.height+" • "+ledgerAmount(last.gross)+" − "+ledgerAmount(last.fee)+" = "+ledgerAmount(last.net));autoRawPaint(autoState)}
 let box=Oe("auto-proof-log");box.replaceChildren();
 for(let r of proofs){
  let row=uxNode("article","","ux-history-row");
  let labels={accepted_pending:autoText("ACCEPTED • awaiting draw","ĐÃ CHẤP NHẬN • chờ chốt block"),accepted_no_win:autoText("ACCEPTED • no reward for this draw","ĐÃ CHẤP NHẬN • không trúng lượt này"),won:autoText("ACCEPTED • WON","ĐÃ CHẤP NHẬN • TRÚNG THƯỞNG"),rejected:autoText("FAILED in committed block","BỊ TỪ CHỐI trong block đã xác nhận"),duplicate:autoText("DUPLICATE in committed block","TRÙNG LẶP trong block đã xác nhận")};
  row.append(uxNode("strong",labels[r.result]||"—",r.result==="won"?"reward-amount":["rejected","duplicate"].includes(r.result)?"warn":""));
  row.append(uxNode("small",autoText("Proof inclusion #","Block nhận proof #")+r.height+" • "+autoText("Target #","Block cạnh tranh #")+r.draw+" • "+uxTime(r.time)));
  row.append(uxNode("small",autoText("Witness round-trip ","Dữ liệu truyền qua witness ")+ledgerBytes(r.bytes)+" • "+r.witnesses+" witness"+(r.measured==null?"":" • "+autoText("Proof speed after cap ","Tốc độ proof sau áp trần ")+(Number(r.measured)/1000).toFixed(3)+" Mbps")+(r.credited==null?"":" • "+autoText("Credited ","Tính thưởng ")+(Number(r.credited)/1000).toFixed(3)+" Mbps")));
  if(r.result==="won")row.append(uxNode("strong","+"+ledgerAmount(r.draw_net)+" • "+autoText("Fee ","Phí thu thưởng ")+ledgerAmount(r.draw_fee),"reward-amount"));
  if(r.code!==0){row.append(uxNode("p",autoText("Chain error: ","Blockchain từ chối: ")+String(r.log||r.code)));row.append(uxNode("strong",autoText("Reward: 0.000000 IBN","Thưởng: 0.000000 IBN"),"warn"))}else if(r.result==="accepted_no_win")row.append(uxNode("strong",autoText("Reward: 0.000000 IBN","Thưởng: 0.000000 IBN"),"fine"));
  row.append(ledgerTx(r.hash));if(r.draw_hash)row.append(ledgerBlock(r.draw));box.append(row)
 }
 if(!proofs.length)box.append(uxNode("p",ledgerArchiveBusy?autoText("Loading proof history","Đang tải lịch sử proof"):autoText("No indexed proof on this page yet.","Chưa có proof xác nhận trên trang này."),"fine"));
 for(let id of ["auto-reward-log","wallet-auto-rewards"]){let el=Oe(id),rows=id==="wallet-auto-rewards"?latestRewards:rewards;el.replaceChildren();for(let r of rows)el.append(rewardRow(r));if(!rows.length&&autoReady)el.append(uxNode("small",rewardArchiveBusy&&id==="auto-reward-log"?autoText("Loading reward history","Đang tải lịch sử thưởng"):autoText("No indexed Auto-PoB reward on this page.","Chưa có thưởng Auto-PoB đã đối chiếu trên trang này.")))}
 renderConsensusSnapshot();renderLedgerAnchor();
 let nw=Oe("network-draw-log");nw.replaceChildren();for(let r of current?d.recent_draws||[]:[]){let row=uxNode("article","","ux-history-row");row.append(uxNode("strong",autoText("Finalized block #","Block đã chốt #")+r.height+(r.net>0?" • "+ledgerAmount(r.net):autoText(" • no reward"," • không trả thưởng"))));row.append(uxNode("small",uxTime(r.time)+" • "+r.candidates+autoText(" eligible proofs"," proof hợp lệ")+" • "+(Number(r.weight)/1000).toFixed(3)+" Mbps"));if(r.winner)row.append(uxNode("small",autoText("Winner: ","Ví trúng: ")+r.winner,"ux-hash-text"));row.append(ledgerBlock(r.height));nw.append(row)}
 Oe("ledger-older").disabled=!w||proofs.length<20||ledgerArchiveBusy;Oe("ledger-new").disabled=ledgerPage===1;Oe("ledger-prev").disabled=ledgerPage===1||ledgerArchiveBusy;
 Oe("reward-older").disabled=!w||rewards.length<20||rewardArchiveBusy;Oe("reward-new").disabled=rewardPage===1;Oe("reward-prev").disabled=rewardPage===1||rewardArchiveBusy;
}
async function ledgerRefresh(force=false){
 if(!autoReady||document.hidden||ledgerBusy)return;
 let wallet=be?.address||null,epoch=et;ledgerBusy=true;
 try{
  let acct=wallet?await mt("account",{address:wallet}).catch(()=>null):null;
  {if(acct&&be?.address===wallet&&acct.address===wallet&&et===epoch&&/^\d+$/.test(String(acct.balance))){pe("balance",gi(acct.balance));if(!nr&&loginUsable()&&(!ln||ln.address===wallet)){ln=acct;uxSendPreview();loginRender()}}}
  let d=await mt("auto-ledger",{address:wallet,page:1});
  if(d.chain_id!==zr||d.address!==wallet||be?.address!== (wallet||undefined)||et!==epoch)return;
  ledgerData=d;ledgerError=d.error||"";ledgerPaint();
  // Account balance refreshed independently of proof ledger.
 }catch(e){ledgerError=autoText("Ledger unavailable, keep last confirmed values","Chưa kết nối chỉ mục, giữ số xác nhận cuối");ledgerPaint()}
 finally{ledgerBusy=false}
}
async function archivedPage(kind,page){
 let wallet=be?.address,epoch=et;if(!wallet||!autoReady||page<1)return;
 let pr=kind==="proof";if(pr?ledgerArchiveBusy:rewardArchiveBusy)return;
 if(pr){ledgerPage=page;ledgerArchive=null;ledgerArchiveError="";ledgerArchiveBusy=page>1}else{rewardPage=page;rewardArchive=null;rewardArchiveError="";rewardArchiveBusy=page>1}
 ledgerPaint();if(page===1){void ledgerRefresh(true);return}
 try{let d=await mt("auto-ledger",{address:wallet,page});if(d.chain_id!==zr||d.address!==wallet||be?.address!==wallet||epoch!==et||!d.ready)return;
  if(pr&&ledgerPage===page)ledgerArchive={...d,page};if(!pr&&rewardPage===page)rewardArchive={...d,page}
 }catch(e){if(pr&&ledgerPage===page)ledgerArchiveError=autoText("Archive unavailable","Chưa tải được lịch sử");if(!pr&&rewardPage===page)rewardArchiveError=autoText("Archive unavailable","Chưa tải được lịch sử")}
 finally{if(pr)ledgerArchiveBusy=false;else rewardArchiveBusy=false;ledgerPaint()}
}
Oe("ledger-new").onclick=()=>void archivedPage("proof",1);Oe("ledger-prev").onclick=()=>void archivedPage("proof",ledgerPage-1);Oe("ledger-older").onclick=()=>void archivedPage("proof",ledgerPage+1);
Oe("reward-new").onclick=()=>void archivedPage("reward",1);Oe("reward-prev").onclick=()=>void archivedPage("reward",rewardPage-1);Oe("reward-older").onclick=()=>void archivedPage("reward",rewardPage+1);
for(let prefix of ["mine","network"]){Oe(prefix+"-share-filter").onchange=()=>{sharePages[prefix]={page:1,archive:null,busy:false};ledgerPaint()};Oe(prefix+"-failure-new").onclick=()=>void failurePage(prefix,1);Oe(prefix+"-failure-prev").onclick=()=>void failurePage(prefix,sharePages[prefix].page-1);Oe(prefix+"-failure-next").onclick=()=>void failurePage(prefix,sharePages[prefix].page+1)}
setInterval(()=>ledgerRefresh(),5000);

function uxRenderRewards(){
 let box=Oe("rewardHistory");if(!box)return;box.replaceChildren();
 let rows=be&&uxRewardsWallet===be.address?uxRewards:[];
 box.hidden=autoReady&&!rows.length;if(!rows.length){box.append(uxNode("p",autoText("No confirmed Relay reward receipts loaded.","Chưa có biên nhận thưởng Relay đã xác nhận."),"fine"));return}
 for(let r of rows){
 let row=uxNode("article","","ux-history-row reward-row");row.append(uxNode("strong",autoText("REWARD RECEIVED","THƯỞNG ĐÃ NHẬN")+" • +"+gi(r.earned),"reward-amount"));
 row.append(uxNode("small",autoText("Confirmed • Block ","Đã xác nhận • Block ")+r.height+" • "+autoText("Bonus ","Thưởng thêm ")+gi(r.bonus)));
 let time=uxHistory.find(x=>String(x.height)===r.height)?.time||uxRewardTimes.get(r.height);if(time)row.append(uxNode("small",uxTime(time)));
 let link=uxNode("button",r.hash||autoText("View confirmed block","Xem block xác nhận"),"ux-hash");link.type="button";link.onclick=()=>{if(r.hash){Oe("txHash").value=r.hash;$d("network","tx-card");void explorerLookup("tx")}else{Oe("blockHeight").value=r.height;$d("network","blocks-card");void explorerLookup("block")}};row.append(link);box.append(row)
 }
}
async function uxRewardTimesLoad(){
 if(!be||be.address!==uxRewardsWallet)return;let a=be.address;for(let r of uxRewards.slice(0,12)){if(uxRewardTimes.has(r.height))continue;uxRewardTimes.set(r.height,null);try{let q=await mt("block",{height:r.height});if(q.height===r.height&&q.time)uxRewardTimes.set(r.height,q.time)}catch{}if(be?.address!==a)return}if(walletTarget==="history-card")uxRenderRewards()
}

function uxRenderHistory(){
 uxRenderRewards();
 let box=Oe("historyResult");box.replaceChildren();
 if(!uxHistory.length){box.append(uxNode("p",autoText("No confirmed transactions yet.","Chưa có giao dịch xác nhận."),"fine"));return}
 for(let r of uxHistory){
  if(!Number(r.code)&&r.actions?.includes("/cosmos.bank.v1beta1.MsgSend"))continue;
  if(!/^[A-F0-9]{64}$/i.test(r.hash)||!/^[0-9]{1,20}$/.test(String(r.height)))continue;
  let row=uxNode("article","","ux-history-row");row.append(uxNode("strong",(Number(r.code)?autoText("FAILED","THẤT BẠI"):autoText("CONFIRMED","ĐÃ XÁC NHẬN"))+" • Block "+r.height));
  row.append(uxNode("small",uxTime(r.time)));
  if(Array.isArray(r.actions)&&r.actions.length)row.append(uxNode("p",r.actions.map(uxAction).join(" • ")));
  if(r.fee_uibn===null&&fairFees&&Array.isArray(r.actions)&&r.actions.includes("/ibn.ibn.v1.MsgSubmitAutoPoB"))row.append(uxNode("small",autoText("Mining proof fee: 0 IBN","Phí giao dịch proof: 0 IBN")));
  if(r.fee_uibn!==null&&r.fee_uibn!==undefined&&/^[0-9]{1,30}$/.test(String(r.fee_uibn))){
   let paid=r.fee_payer===uxHistoryWallet,other=r.fee_payer&&r.fee_payer!==uxHistoryWallet;
   row.append(uxNode("small",autoText("Fee: ","Phí: ")+gi(r.fee_uibn)+(paid?autoText(" • paid by this wallet"," • ví này trả"):other?autoText(" • paid by another account"," • ví khác trả"):"")));
  }
  if(!Number(r.code)&&Array.isArray(r.transfers)&&Array.isArray(r.actions)&&r.actions.includes("/cosmos.bank.v1beta1.MsgSend"))for(let f of r.transfers){
   if(!/^[0-9]{1,30}$/.test(String(f.amount_uibn)))continue;
   if(f.from!==uxHistoryWallet&&f.to!==uxHistoryWallet)continue;
   row.append(uxNode("small",f.from===uxHistoryWallet?autoText("Out ","Gửi ")+gi(f.amount_uibn):autoText("In ","Nhận ")+gi(f.amount_uibn)));
  }
  let link=uxNode("button",r.hash,"ux-hash");link.type="button";link.title=autoText("Look up transaction","Tra cứu giao dịch");
  link.onclick=()=>{Oe("txHash").value=r.hash;$d("network","tx-card");void explorerLookup("tx")};row.append(link);
  box.append(row)
 }
}
async function uxLoadHistory(){
 if(uxHistoryBusy||!be||document.hidden)return;
 let e=be,epoch=et;uxHistoryBusy=true;uxHistoryWallet=e.address;Oe("history").disabled=true;
 try{
  let j=await mt("history",{address:e.address});
  if(j.address!==e.address||be!==e||et!==epoch)return;
  let rows=Array.isArray(j.transactions)?j.transactions.slice(0,20):[];
  // Backward-compatible: if gateway is old, get confirmed block timestamps directly.
  const cache=new Map();
  for(let i=0;i<rows.length;i+=3)await Promise.all(rows.slice(i,i+3).map(async r=>{
    if(r.time||!/^\d{1,20}$/.test(String(r.height)))return;
    let h=String(r.height);if(!cache.has(h))cache.set(h,mt("block",{height:h}).then(x=>x.height===h?x.time:null).catch(()=>null));
    r.time=await cache.get(h)
  }));
  if(be===e&&et===epoch){uxHistory=rows;uxRenderHistory();void uxRewardTimesLoad()}
 }catch(e){if(be&&et===epoch)Oe("historyResult").replaceChildren(uxNode("p",autoText("History unavailable; try again.","Chưa đọc được lịch sử; thử lại."),"fine"))}
 finally{uxHistoryBusy=false;if(be)Oe("history").disabled=false}
}
Oe("history").onclick=()=>{void uxLoadHistory();void ledgerRefresh(true)};
Oe("amount").addEventListener("input",uxSendPreview);
Oe("to").addEventListener("input",uxSendPreview);
new MutationObserver(()=>uxSendPreview()).observe(document.documentElement,{attributes:true,attributeFilter:["lang"]});
function uxRefreshed(){uxSendPreview();if(be)uxQR(be.address)}
// No full-page reload for the in-app refresh button. Explicit lock and actual
// browser unload still clear private keys. Hide recovery material on tab changes.
let settingsRefreshBusy=false;
function settingsFeedback(en,vi){hi("settings-refresh-result",autoText(en,vi))}
function settingsRefreshError(e){
 if(navigator.onLine===false)return ["No Internet connection.","Không có kết nối Internet."];
 if(e?.name==="AbortError")return ["The API did not respond in time. Try again.","API phản hồi quá thời gian. Hãy thử lại."];
 if(Number.isInteger(e?.httpStatus))return ["API request failed (HTTP "+e.httpStatus+").","Không đọc được API (HTTP "+e.httpStatus+")."];
 if(e?.message==="Hybrid node not synchronized"||e?.message==="Unverified live state")return ["No current verified block. Try again.","Chưa xác minh được block hiện tại. Hãy thử lại."];
 return ["Unable to refresh verified data. Check connection and retry.","Chưa cập nhật được dữ liệu xác minh. Kiểm tra mạng rồi thử lại."];
}
async function settingsRefresh(){
 if(settingsRefreshBusy)return;
 if(nr){settingsFeedback("Wallet is busy. Try again shortly.","Ví đang xử lý, hãy thử lại sau.");return}
 const btn=Oe("reload"),owner=be,epoch=et;
 settingsRefreshBusy=true;btn.disabled=true;btn.setAttribute("aria-busy","true");
 settingsFeedback("Reading live blockchain…","Đang đọc blockchain trực tiếp…");
 try{
  if(navigator.onLine===false)throw Error("Offline");
  if(owner){await Sr();if(be!==owner||et!==epoch)throw Error("Wallet changed");uxRefreshed();if(walletTarget==="history-card")await uxLoadHistory()}
  else await ns();
  const h=freshLiveHead();
  if(!h)throw Error("Unverified live state");
  const at=new Date().toLocaleTimeString(ibnLocale(),{timeZone:"Asia/Ho_Chi_Minh",hour12:false});
  settingsFeedback("Updated • Block #"+h.height+" • "+at+" (VN)","Đã cập nhật • Block #"+h.height+" • "+at+" (VN)");
 }catch(e){settingsFeedback(...settingsRefreshError(e))}
 finally{settingsRefreshBusy=false;btn.disabled=false;btn.removeAttribute("aria-busy")}
}
function settingsReloadApp(){
 if(nr||autoBusy||settingsRefreshBusy||walletPending()||autoRun||sessionResumePending||minerIntent){
   settingsFeedback("Pause Mining and wait for pending transactions before reloading.","Tạm dừng Mining và chờ giao dịch đang xử lý trước khi tải lại.");return;
 }
 if(!window.confirm(autoText("Reload the app? You may need to unlock your wallet again.","Tải lại ứng dụng? Có thể cần mở khóa ví lại.")))return;
 settingsFeedback("Loading application…","Đang tải lại ứng dụng…");
 location.replace(location.origin+"/hybrid/?refresh="+Date.now());
}
Oe("reload").onclick=settingsRefresh;
Oe("reload-app").onclick=settingsReloadApp;
function uxLookupDetails(t){
 let box=Oe("lookupResult");box.replaceChildren();
 if(!t||t.status==="not_found"){box.append(uxNode("p",autoText("Transaction not found. A block hash is not a TX hash. Use a block height to list its TXs; do not resend automatically.","Chưa tìm thấy TX. Block hash không phải TX hash. Nhập chiều cao block để xem các TX; không tự gửi lại.")));return}
 if(t.status==="confirmed"&&t.transfers?.length){
  box.append(uxNode("small",autoText("Transaction hash (TX)","Mã giao dịch (TX)")),uxNode("p",t.hash,"ux-hash-text"),transferCard(t,be?.address,false));return
 }
 box.append(uxNode("strong",autoText(t.status==="confirmed"?"CONFIRMED":"FAILED",t.status==="confirmed"?"ĐÃ XÁC NHẬN":"THẤT BẠI")+" • Block "+t.height));box.append(uxNode("p",uxTime(t.time)));box.append(uxNode("p",t.hash,"ux-hash-text"));
 if(t.actions?.length)box.append(uxNode("p",t.actions.map(uxAction).join(" • ")));
 {box.append(uxNode("p",t.status==="failed"?autoText("Failed TX — no completed transfer credited.","TX thất bại — không ghi nhận chuyển tiền thành công."):autoText("No native wallet-to-wallet IBN transfer in this TX.","TX này không có chuyển/nhận IBN giữa ví."),"fine"));if(t.block_hash)box.append(uxNode("small",autoText("Block hash","Mã hash block")),uxNode("p",t.block_hash,"ux-hash-text"))}
 if(t.fee_uibn!==null&&t.fee_uibn!==undefined)box.append(uxNode("small",autoText("Fee: ","Phí: ")+gi(t.fee_uibn)))
}

/* Tab-scoped encrypted unlock envelope. A nonextractable AES key is
   structured-cloned into IndexedDB, never exported. Ciphertext + id are
   only in sessionStorage, deliberately survive same-tab reload. Explicit
   lock removes the envelope immediately and deletes the key. */
var IBN_SESSION_KEY=IBN_VAULT_BASE+":tab-unlock-v1",sessionResumePending=false,sessionRestoring=false;
function sessionRecord(){try{let raw=sessionStorage.getItem(IBN_SESSION_KEY);if(!raw)return null;let r=JSON.parse(raw);return r&&r.v===1&&/^[a-f0-9]{32}$/.test(r.id)&&/^[a-f0-9]{64}$/.test(r.vault)&&ui(r.address,true)&&typeof r.ct==="string"&&r.ct.length<4096&&typeof r.iv==="string"&&r.iv.length<40?r:null}catch{return null}}
function sessionDb(){return new Promise((resolve,reject)=>{let q=indexedDB.open("ibn-hybrid-tab-unlock-v1",1);q.onupgradeneeded=()=>{if(!q.result.objectStoreNames.contains("keys"))q.result.createObjectStore("keys")};q.onsuccess=()=>resolve(q.result);q.onerror=()=>reject(q.error);q.onblocked=()=>reject(Error("Session store unavailable"))})}
async function sessionKeyOp(action,id,key){let db=await sessionDb();try{return await new Promise((resolve,reject)=>{let tx=db.transaction("keys",action==="get"?"readonly":"readwrite"),st=tx.objectStore("keys"),q=action==="get"?st.get(id):action==="put"?st.put(key,id):st.delete(id);tx.oncomplete=()=>resolve(q.result);tx.onerror=()=>reject(tx.error);tx.onabort=()=>reject(tx.error||Error("Session store aborted"))})}finally{db.close()}}
function sessionForget(){let r=sessionRecord();sessionResumePending=false;try{sessionStorage.removeItem(IBN_SESSION_KEY)}catch{}if(r)sessionKeyOp("delete",r.id).catch(()=>{})}
async function vaultDigest(){let v=localStorage.getItem(Yt);if(!v)throw Error("Wallet missing");let bytes=gr.encode(v);try{return di(new Uint8Array(await crypto.subtle.digest("SHA-256",bytes)))}finally{bytes.fill(0)}}
function sessionAAD(r){return gr.encode("IBN-HYBRID-TAB-V1|"+location.origin+"|"+zr+"|"+r.id+"|"+r.address+"|"+r.vault)}
async function sessionSave(e,epoch){
 let id="",old=sessionRecord(),mine=old?.address===e.address&&old.mine===true||autoRun;
 try{
  if(!isSecureContext||!e.mnemonic||be!==e||et!==epoch)return;
  let r={v:1,id:di(crypto.getRandomValues(new Uint8Array(16))),address:e.address,vault:await vaultDigest(),mine:!!mine};id=r.id;
  let key=await crypto.subtle.generateKey({name:"AES-GCM",length:256},false,["encrypt","decrypt"]),iv=crypto.getRandomValues(new Uint8Array(12)),plain=gr.encode(e.mnemonic);
  try{r.iv=wr(iv);r.ct=wr(new Uint8Array(await crypto.subtle.encrypt({name:"AES-GCM",iv,additionalData:sessionAAD(r)},key,plain)))}finally{plain.fill(0)}
  await sessionKeyOp("put",r.id,key);
  if(be!==e||et!==epoch){await sessionKeyOp("delete",r.id);return}
  r.mine=!!(r.mine||autoRun);sessionStorage.setItem(IBN_SESSION_KEY,JSON.stringify(r));
  if(old&&old.id!==r.id)sessionKeyOp("delete",old.id).catch(()=>{})
 }catch{if(id)sessionKeyOp("delete",id).catch(()=>{});/* Unsupported storage fails closed on reload. */}
}
function sessionMine(active){try{let r=sessionRecord();if(r&&be?.address===r.address){r.mine=!!active;sessionStorage.setItem(IBN_SESSION_KEY,JSON.stringify(r))}}catch{}if(!active)sessionResumePending=false}
async function sessionRestore(){
 if(sessionRestoring||be)return;let r=sessionRecord();if(!r)return;sessionRestoring=true;let epoch=et,plain=null,e=null;
 try{
  if(!isSecureContext||r.vault!==await vaultDigest()||localStorage.getItem(cl)!==r.address)throw Error("Wallet changed");
  let key=await sessionKeyOp("get",r.id);if(!key||key.extractable||key.algorithm?.name!=="AES-GCM")throw Error("Session expired");
  plain=new Uint8Array(await crypto.subtle.decrypt({name:"AES-GCM",iv:Dd(r.iv),additionalData:sessionAAD(r)},key,Dd(r.ct)));
  e=await uc(new TextDecoder().decode(plain));if(e.address!==r.address||et!==epoch||be||sessionRecord()?.id!==r.id){li(e);return}
  await ll(e,epoch,true);if(be===e&&et===epoch){sessionResumePending=r.mine===true;rr(autoText("Trusted tab session restored. Lock wallet when finished.","Đã phục hồi ví trên tab này. Khi dùng xong hãy khóa ví."));void autoTick()}
 }catch(err){if(epoch===et&&!be){sessionForget();rr(loginMessage(err));$d("wallet")}if(e&&e!==be)li(e)}
 finally{plain?.fill(0);sessionRestoring=false}
}
Oe("walletProfiles").onchange=()=>profileSelect(Oe("walletProfiles").value);
Oe("newWalletSlot").onclick=()=>{try{V2();newProfileSlot()}catch(e){rr(e.message)}};
window.addEventListener("storage",e=>{
 if(!validProfileSlot(e.key))return;
 if(e.key===Yt&&localStorage.getItem(Yt)===null){
  let slots=savedProfileSlots();useProfileSlot(slots[0]||IBN_VAULT_BASE);if(slots.length)saveProfileSelection();
  rs();walletDeleteMessage("Wallet removed in another tab.","Ví đã được xóa ở tab khác.");
 }else if(e.key===Yt&&(be||sessionRestoring||nr))rs();else if(!be){profilePaint();if(e.key===Yt)onboardingPaint()}
});
const walletHoldButton=Oe("wallet-delete-open");
walletHoldButton.addEventListener("pointerdown",walletHoldBegin);
walletHoldButton.addEventListener("pointermove",walletHoldMove);
for(const e of ["pointerup","pointercancel","lostpointercapture","pointerleave"])walletHoldButton.addEventListener(e,walletHoldCancel);
walletHoldButton.addEventListener("contextmenu",e=>e.preventDefault());
walletHoldButton.onclick=e=>{if(e.detail===0)walletDeleteOpen()};
Oe("wallet-delete-cancel").onclick=()=>{if(!walletDeleteBusy){walletDeleteReset();walletDeleteMessage("","");walletDeletePaint()}};
Oe("wallet-delete-confirm").onclick=()=>void walletDeleteConfirm();
Oe("onboard-existing").onclick=()=>onboardingChoose("restore");Oe("onboard-new").onclick=()=>onboardingChoose("create");Oe("onboard-recover").onclick=()=>onboardingChoose("restore");Oe("onboard-back").onclick=()=>onboardingChoose(localStorage.getItem(Yt)?"unlock":"choice");rs(true);if(bc||al){void ns().catch(()=>{});void sessionRestore()};
/* IBN Hybrid V16.8.2 — confirmed blocks from the existing read-only API only. */
(function(){
 'use strict';
 if(window.self!==window.top||location.origin!=='https://ibn.atncrypto.com'||!window.isSecureContext)return;
 var by=function(id){return document.getElementById(id);};
 var network=document.querySelector('[data-view="network"]'),list=by('recentBlockList'),manual=by('recentBlocks'),panel=by('hybridLivePanel');
 if(!network||!list||!manual||!panel)return;
 var CHAIN='ibn-consensus-test-1',COUNT=6;
 var strings={
  vi:{waiting:'Đang đồng bộ',live:'Trực tiếp',partial:'Đồng bộ lịch sử',creating:'Đang tạo Block',stale:'Chưa có block mới',offline:'Mất kết nối',limited:'Đang chờ cập nhật',overdue:'Chờ xác nhận',estimating:'Đang tính dự kiến',eta:'Dự kiến từ nhịp block đã xác nhận; 0 giây = chờ block mới',ago:'trước',s:'giây',m:'phút',h:'giờ',now:'Vừa tạo',tx:'giao dịch',newest:'Mới nhất',updated:'Đồng bộ lúc',none:'Chưa có block xác minh',note:'Tự động đồng bộ khi mở Mạng.',open:'Xem chi tiết block'},
  en:{waiting:'Synchronizing',live:'Live',partial:'Syncing history',creating:'Creating block',stale:'No new block',offline:'Offline',limited:'Waiting to refresh',overdue:'Awaiting confirmation',estimating:'Estimating',eta:'Estimated from confirmed block cadence; 0 sec = awaiting a new block',ago:'ago',s:'sec',m:'min',h:'hr',now:'Just created',tx:'transactions',newest:'Latest',updated:'Synced at',none:'No verified blocks yet',note:'Auto-refreshes about every 6 seconds while Network is open.',open:'View block details'},
  ko:{waiting:'동기화 중',live:'실시간',partial:'내역 동기화 중',creating:'블록 생성 중',stale:'새 블록 없음',offline:'오프라인',limited:'갱신 대기 중',overdue:'확정 대기 중',estimating:'예상 시간 계산 중',eta:'확정 블록 간격 기준 예상 시간; 0초는 새 블록 대기',ago:'전',s:'초',m:'분',h:'시간',now:'방금 생성됨',tx:'거래',newest:'최신',updated:'확인 시각',none:'검증된 블록이 없습니다',note:'네트워크 화면에서 약 6초마다 자동 갱신됩니다.',open:'블록 상세 보기'}
 };
 var cache=new Map(),latest=0,latestMs=0,latestObservedMono=0,stableInterval=null,checked=0,phase='waiting',inflight=null,timer=null,nextDelay=6000,retryNotBefore=0,renderKey='',ageTimer=null,manualPending=false;
 var lang=function(){return document.documentElement.lang==='ko'?'ko':document.documentElement.lang==='en'?'en':'vi';},d=function(){return strings[lang()];};
 var active=function(){return !network.hidden&&!document.hidden&&panel.open===true;};
 function text(id,value){var e=by(id);if(e&&e.textContent!==String(value))e.textContent=String(value);}
 function validHeight(v){var q=String(v);return /^\d{1,15}$/.test(q)&&Number.isSafeInteger(Number(q))&&Number(q)>0;}
 function validTime(v){var t=Date.parse(v);return typeof v==='string'&&Number.isFinite(t)&&t>0&&t<=Date.now()+60000;}
 function healthOK(o){return o&&o.chain_id===CHAIN&&o.hybrid===true&&o.wallet_version===15&&o.catching_up===false&&validHeight(o.height)&&validTime(o.block_time);}
 function blockOK(o,h){return o&&o.chain_id===CHAIN&&validHeight(o.height)&&Number(o.height)===h&&/^[A-Fa-f0-9]{64}$/.test(o.hash)&&validTime(o.time)&&Number.isSafeInteger(o.txs)&&o.txs>=0;}
 function fmtTime(ms,full){var opts={hour:'2-digit',minute:'2-digit',second:'2-digit',hour12:false,timeZone:'Asia/Ho_Chi_Minh'};if(full){opts.day='2-digit';opts.month='2-digit';}return new Intl.DateTimeFormat(lang()==='ko'?'ko-KR':lang()==='en'?'en-GB':'vi-VN',opts).format(new Date(ms));}
 function age(ms){var secs=Math.max(0,Math.floor((chainClockNow()-ms)/1000)),t=d();var val=secs<60?secs+' '+t.s:secs<3600?Math.floor(secs/60)+' '+t.m:Math.floor(secs/3600)+' '+t.h;return lang()==='vi'?val+' '+t.ago:val+' '+t.ago;}
 function make(tag,clazz,txt){var el=document.createElement(tag);if(clazz)el.className=clazz;if(txt!==undefined)el.textContent=txt;return el;}
 function applyHead(q){
  if(!healthOK(q)||!validLiveHead(q))return false;
  var h=Number(q.height);if(h<latest||h===latest&&latestMs!==Date.parse(q.block_time))return false;
  if(h>latest){
   // The header timestamp can refer to the preceding commit. Anchor ETA to when this exact height was first observed.
   latestObservedMono=typeof liveObservedHeight!=="undefined"&&liveObservedHeight===BigInt(h)?liveObservedMono:performance.now();
   stableInterval=estimatedBlockIntervalFor(h,Date.parse(q.block_time));
  }
  latest=h;latestMs=Date.parse(q.block_time);checked=liveReceived||Date.now();
  return true;
 }
 function shown(){return Array.from(cache.values()).filter(function(b){return b.height<=latest;}).sort(function(a,b){return b.height-a.height;}).slice(0,COUNT);}
 function estimatedBlockIntervalFor(height,stamp){
  const times=new Map(Array.from(cache.values()).filter(x=>x.height>=height-12&&x.height<=height).map(x=>[x.height,x.ms]));
  times.set(height,stamp);
  const gaps=[];
  for(const [h,ms] of times){const prev=times.get(h-1);if(Number.isFinite(prev)&&Number.isFinite(ms)&&ms>prev)gaps.push(ms-prev)}
  if(gaps.length<1)return null;
  gaps.sort((a,b)=>a-b);const i=Math.floor(gaps.length/2);
  return gaps.length%2?gaps[i]:(gaps[i-1]+gaps[i])/2
 }
 function estimatedBlockText(headOK,t){
  if(!headOK)return "—";
  // Freeze a measured cadence for one observed height. Reset only on a genuinely higher height.
  if(stableInterval===null)stableInterval=estimatedBlockIntervalFor(latest,latestMs);
  if(stableInterval===null)return "—";
  const elapsed=Math.max(0,performance.now()-latestObservedMono);
  const remaining=stableInterval-elapsed;
  const n=Math.max(0,Math.ceil(remaining/1000));
  return n+" "+t.s
 }
 function paint(force){
  var t=d(),head=freshLiveHead(),headOK=applyHead(head),rows=shown(),round=headOK?liveRoundCurrent(head):null;
  // History pagination is separate from actual block creation. Only a fresh RPC round can say creating.
  var display=navigator.onLine===false?'offline':!headOK?'waiting':round?'creating':phase==='limited'?'limited':phase==='offline'?'waiting':'live';
  var badge=by('hybridLiveStatus');if(badge){badge.dataset.status=display;badge.textContent=t[display];}
  text('hybridLiveChecked',checked?t.updated+' '+fmtTime(checked,false)+' (UTC+7)':'—');
  text('hybridLiveHint',t.note);
  // Counter is exact current confirmed node health, independent of detail lookup/backoff.
  text('hybridLiveLatest',headOK?'#'+latest:'—');
  text('hybridLiveAge',estimatedBlockText(headOK,t));
  const eta=by('hybridLiveAge');if(eta)eta.title=t.eta;
  var key=lang()+'|'+latest+'|'+rows.map(function(x){return x.height+':'+x.hash;}).join('|');
  if(force||renderKey!==key){
   renderKey=key;list.replaceChildren();
   if(!rows.length)list.append(make('p','fine',t.none));
   rows.forEach(function(row){
    var item=make('button','hybrid-live-row');item.type='button';item.dataset.blockHeight=String(row.height);item.setAttribute('aria-label',t.open+' '+row.height);
    var left=make('span','hybrid-live-num','#'+row.height);
    if(row.height===latest)left.append(make('small','hybrid-live-new',t.newest));
    var middle=make('span','hybrid-live-time',fmtTime(row.ms,true));middle.title=row.hash;
    var right=make('span','hybrid-live-right',String(row.txs)+' TX'),elapsed=make('small','hybrid-live-elapsed',age(row.ms));elapsed.dataset.time=String(row.ms);right.append(elapsed);
    item.append(left,middle,right);
    item.addEventListener('click',function(){var input=by('blockHeight'),btn=by('block');if(input&&btn){input.value=String(row.height);void explorerLookup("block");var card=by('blocks-card');if(card)card.scrollIntoView({block:'nearest'});}});
    list.append(item);
   });
  }
  list.querySelectorAll('[data-time]').forEach(function(el){el.textContent=age(Number(el.dataset.time));});
 }
 function clearSchedule(){if(timer!==null){clearTimeout(timer);timer=null;}}
 function schedule(ms){clearSchedule();if(active())timer=setTimeout(tick,Math.max(ms,retryNotBefore-Date.now(),0));}
 async function tick(){
  clearSchedule();if(!active()||inflight)return;
  var ctl={cancelled:false};inflight=ctl;
  try{
   var q=freshLiveHead();
   if(!q){q=await liveHealthRead();if(!validLiveHead(q)||!liveObserve(q))throw new Error('wrong or stale node');renderLiveHead();}
   if(ctl.cancelled||!active())return;
   if(!applyHead(q))throw new Error('wrong or stale node');
   // Prioritize the newest real block, then at most one missing older row per cycle.
   // A rate limit never clears real rows or fabricates a new height.
   var h=latest,missing=[];for(var n=h;n>Math.max(0,h-COUNT);n--)if(!cache.has(n))missing.push(n);
   for(var n of missing.slice(0,2)){
    if(ctl.cancelled||!active())break;
    var v=await explorerRead("block",String(n));
    if(!blockOK(v,n))throw new Error('wrong block');
    if(n===h&&Math.abs(Date.parse(v.time)-Date.parse(q.block_time))>1000)throw new Error('block time mismatch');
    if(ctl.cancelled||!active())break;
    cache.set(n,{height:n,hash:v.hash.toUpperCase(),ms:Date.parse(v.time),txs:v.txs});
   }
   var newest=Array.from(cache.keys()).sort((x,y)=>y-x);
   for(var n of newest.slice(24))cache.delete(n);
   phase=cache.has(latest)&&shown().length>=Math.min(COUNT,latest)?'live':'partial';
   nextDelay=6000;retryNotBefore=0;
  }catch(e){
   if(!active()||ctl.cancelled)return;
   var limited=e.httpStatus===429||e.code===429||String(e.message).includes('HTTP 429');
   phase=limited?'limited':navigator.onLine===false?'offline':'partial';
   nextDelay=limited?30000:Math.min(30000,Math.max(9000,nextDelay*1.5));
   if(limited)retryNotBefore=Date.now()+30000;
  }finally{
   inflight=null;if(active())paint(false);
   var again=manualPending;manualPending=false;schedule(again?1000:nextDelay);
  }
 }
 function startStop(){
  if(active()){if(ageTimer===null)ageTimer=setInterval(function(){paint(false);},250);paint(false);if(!inflight)schedule(0);}
  else{clearSchedule();if(ageTimer!==null){clearInterval(ageTimer);ageTimer=null;}if(inflight)inflight.cancelled=true;}
 }
 // Replace manual old block-list loader only; check node, transaction search and wallet unchanged.
 manual.onclick=function(){if(!active())return;if(inflight){manualPending=true;return;}schedule(0);};
 by('check').addEventListener('click',function(){if(!active())return;if(inflight)manualPending=true;else schedule(0);});
 new MutationObserver(startStop).observe(network,{attributes:true,attributeFilter:['hidden']});panel.addEventListener('toggle',startStop);
 new MutationObserver(function(){if(active())paint(true);}).observe(document.documentElement,{attributes:true,attributeFilter:['lang']});
 document.addEventListener('visibilitychange',startStop);
 window.addEventListener('pagehide',function(){clearSchedule();if(ageTimer!==null)clearInterval(ageTimer);if(inflight)inflight.cancelled=true;});
 window.addEventListener('online',startStop);window.addEventListener('offline',function(){phase='offline';paint(false);});
 startStop();
})();
})();

/*! Bundled license information:

@scure/base/index.js:
  (*! scure-base - MIT License (c) 2022 Paul Miller (paulmillr.com) *)

@scure/bip39/index.js:
  (*! scure-bip39 - MIT License (c) 2022 Patricio Palladino, Paul Miller (paulmillr.com) *)

@noble/curves/utils.js:
@noble/curves/abstract/modular.js:
@noble/curves/abstract/curve.js:
@noble/curves/abstract/edwards.js:
@noble/curves/abstract/montgomery.js:
@noble/curves/abstract/oprf.js:
@noble/curves/ed25519.js:
@noble/curves/abstract/der.js:
@noble/curves/abstract/weierstrass.js:
@noble/curves/secp256k1.js:
  (*! noble-curves - MIT License (c) 2022 Paul Miller (paulmillr.com) *)

@noble/ciphers/utils.js:
  (*! noble-ciphers - MIT License (c) 2023 Paul Miller (paulmillr.com) *)

@noble/post-quantum/_hashes.js:
@noble/post-quantum/utils.js:
@noble/post-quantum/ml-dsa.js:
  (*! noble-post-quantum - MIT License (c) 2024 Paul Miller (paulmillr.com) *)
*/

