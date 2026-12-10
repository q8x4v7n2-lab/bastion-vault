'use strict';
// Web Crypto only. The worker has no storage, telemetry or network operations.
// PBKDF2 remains compatible with the original PWA. The v2 data key is independent.
const subtle = crypto.subtle;
const utf = new TextEncoder();
const rand = n => crypto.getRandomValues(new Uint8Array(n));
const iterations = 600000;
const maxBytes = 64_000_000;
const maxPiece = 100_000;
const maxManifest = 8_000_000;
const groups = ['entries','trash','history','totp'];
const tokenFormat = /^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/;
function b64(bytes) {
  if (bytes.toBase64) return bytes.toBase64();
  let s = '';
  for (let i=0;i<bytes.length;i+=8192) s+=String.fromCharCode(...bytes.subarray(i,i+8192));
  return btoa(s);
}
function decode(s) {
  if (Uint8Array.fromBase64) return Uint8Array.fromBase64(s);
  const bytes=atob(s), a=new Uint8Array(bytes.length);
  for (let i=0;i<a.length;i++) a[i]=bytes.charCodeAt(i);
  return a;
}
const importKey = bytes => subtle.importKey('raw',bytes,'AES-GCM',false,['encrypt','decrypt']);
async function derive(master, salt) {
  const bytes=utf.encode(master);
  try {
    const input=await subtle.importKey('raw',bytes,'PBKDF2',false,['deriveKey']);
    return await subtle.deriveKey({name:'PBKDF2',salt,iterations,hash:'SHA-256'},input,
      {name:'AES-GCM',length:256},false,['encrypt','decrypt']);
  } finally { bytes.fill(0); }
}
function aad(r,wrap=false) {
  if (r.version===1) return utf.encode('BASTION-VAULT/v1');
  const fields=['BASTION-VAULT/v2',r.format,r.version,r.iterations,r.salt];
  return utf.encode(JSON.stringify(wrap?[...fields,'key']:[...fields,'payload',r.purpose,r.keyIv,r.wrapped]));
}
const params = (r,wrap=false) => ({name:'AES-GCM',tagLength:128,iv:decode(wrap?r.keyIv:r.iv),additionalData:aad(r,wrap)});
async function open(record, master, wrappingKey) {
  if (![1,2].includes(record.version)||record.iterations!==iterations||record.data.length>maxBytes) throw Error();
  const kek=wrappingKey||await derive(master,decode(record.salt));
  let newKey=kek;
  if (record.version===2) {
    const raw=new Uint8Array(await subtle.decrypt(params(record,true),kek,decode(record.wrapped)));
    try {
      if(raw.byteLength!==32)throw Error();
      newKey=await importKey(raw);
    } finally { raw.fill(0); }
  }
  const bytes=new Uint8Array(await subtle.decrypt(params(record),newKey,decode(record.data)));
  try {return {newKey,decoded:JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(bytes))};}
  finally {bytes.fill(0);}
}
async function seal(value,key,header,purpose='vault') {
  if(![2,3].includes(header.version)||!['vault','sync','transfer'].includes(purpose))throw Error();
  const {format,iterations,salt,keyIv,wrapped}=header;
  const r={format,version:2,iterations,salt,keyIv,wrapped,purpose,iv:b64(rand(12))};
  const bytes=utf.encode(JSON.stringify(value));
  try {
    if(bytes.length+16>maxBytes*3/4)throw RangeError();
    r.data=b64(new Uint8Array(await subtle.encrypt(params(r),key,bytes)));
    return r;
  } finally {bytes.fill(0);}
}
async function fresh(value,master,purpose) {
  const salt=rand(16),kek=await derive(master,salt);
  const header={format:'bastion-vault',version:2,iterations,salt:b64(salt),keyIv:b64(rand(12))};
  const raw=rand(32);
  try {
    header.wrapped=b64(new Uint8Array(await subtle.encrypt(params(header,true),kek,raw)));
    const record=await seal(value,await importKey(raw),header,purpose);
    // Verify the exact data and wrapped key before a new vault, migration or rekey can commit.
    const {decoded,newKey}=await open(record,null,kek);
    if(JSON.stringify(decoded)!==JSON.stringify(value))throw Error();
    return {record,newKey};
  } finally {raw.fill(0);}
}
// The wrapper stays v2-compatible for encrypted portable backups and WebAuthn PRF.
// Local v3 has an independent AAD domain for the manifest and each opaque piece.
function localParams(header,iv,domain,token='') {
  return {name:'AES-GCM',tagLength:128,iv:decode(iv),additionalData:utf.encode(JSON.stringify(
    ['BASTION-VAULT/v3',header.format,header.iterations,header.salt,header.keyIv,header.wrapped,domain,token]))};
}
async function localKey(header,master,wrappingKey) {
  const kek=wrappingKey||await derive(master,decode(header.salt));
  const raw=new Uint8Array(await subtle.decrypt(params({...header,version:2},true),kek,decode(header.wrapped)));
  try {if(raw.length!==32)throw Error();return await importKey(raw);}
  finally{raw.fill(0);}
}
async function sealLocal(header,key,value,domain,token,limit) {
  const bytes=utf.encode(JSON.stringify(value));
  try {
    if(bytes.length+16>limit*3/4)throw RangeError();
    const iv=b64(rand(12));
    return {iv,data:b64(new Uint8Array(await subtle.encrypt(localParams(header,iv,domain,token),key,bytes)))};
  }finally{bytes.fill(0);}
}
async function openLocal(header,key,rec,domain,token,limit) {
  if(typeof rec?.iv!=='string'||rec.iv.length!==16||
     typeof rec.data!=='string'||rec.data.length>limit||rec.data.length<24)throw Error();
  const raw=new Uint8Array(await subtle.decrypt(localParams(header,rec.iv,domain,token),key,decode(rec.data)));
  try{return JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(raw));}
  finally{raw.fill(0);}
}
function checkIndex(index) {
  if(!index||Array.isArray(index)||typeof index!=='object')throw Error();
  const tokens=new Set();
  let chars=0;
  for(const g of groups){
    if(index[g]===undefined)continue;
    if(!Array.isArray(index[g])||index[g].length>20_000)throw Error();
    for(const ref of index[g]){
      if(!ref||!tokenFormat.test(ref.p)||typeof ref.iv!=='string'||ref.iv.length!==16||
         !Number.isInteger(ref.n)||ref.n<24||ref.n>maxPiece||tokens.has(ref.p))throw Error();
      chars+=ref.n;
      if(chars>maxBytes)throw RangeError();
      tokens.add(ref.p);
    }
  }
  if(!Array.isArray(index.entries))throw Error();
  return tokens;
}
async function makeLocal(record,key,p,master) {
  if(!record){
    const salt=rand(16),kek=await derive(master,salt),raw=rand(32);
    try{
      record={format:'bastion-vault',version:2,iterations,salt:b64(salt),keyIv:b64(rand(12))};
      record.wrapped=b64(new Uint8Array(await subtle.encrypt(params(record,true),kek,raw)));
      key=await importKey(raw);
    }finally{raw.fill(0);}
  }
  const header={format:record.format,version:3,iterations:record.iterations,
    salt:record.salt,keyIv:record.keyIv,wrapped:record.wrapped,purpose:'vault'};
  const rows=[];
  for(const g of groups){
    if(!Array.isArray(p.localIndex[g]))continue;
    const refs=p.localIndex[g];
    for(let i=0;i<refs.length;i+=48){
      await Promise.all(refs.slice(i,i+48).map(async (ref,sub)=>{
        if(Object.hasOwn(ref,'value')){
          if(!tokenFormat.test(ref.p))throw Error();
          const sealed=await sealLocal(header,key,ref.value,'piece',ref.p,maxPiece);
          refs[i+sub]={p:ref.p,iv:sealed.iv,n:sealed.data.length};
          rows.push([ref.p,sealed]);
        }
      }));
    }
  }
  checkIndex(p.localIndex);
  const sealed=await sealLocal(header,key,{index:p.localIndex,meta:p.meta},'manifest','',maxManifest);
  return {record:{...header,...sealed},newKey:key,localIndex:p.localIndex,rows};
}
async function readLocal(record,master,wrappingKey,rows) {
  const newKey=await localKey(record,master,wrappingKey);
  const {index,meta}=await openLocal(record,newKey,record,'manifest','',maxManifest);
  const expected=checkIndex(index);
  const mapped=new Map(rows);
  if(mapped.size!==expected.size||rows.length!==expected.size||
     !meta||typeof meta!=='object'||Array.isArray(meta)||groups.some(g=>Object.hasOwn(meta,g)))throw Error();
  const decoded={...meta};
  for(const g of groups){
    if(!Array.isArray(index[g]))continue;
    const refs=index[g], values=[];
    for(let i=0;i<refs.length;i+=48){
      values.push(...await Promise.all(refs.slice(i,i+48).map(ref=>{
        const row=mapped.get(ref.p);
        if(!row||row.iv!==ref.iv||typeof row.data!=='string'||row.data.length!==ref.n)throw Error();
        return openLocal(record,newKey,row,'piece',ref.p,maxPiece);
      })));
    }
    decoded[g]=values;
  }
  return {newKey,decoded,localIndex:index};
}
async function execute({op,master,record,key,value,purpose,plan,rows}) {
  if(op==='local-seal')return makeLocal(record,key,plan,master);
  if(op==='local-open')return readLocal(record,master,key,rows);
  if(op==='fresh')return fresh(value,master,purpose);
  if(op==='open')return open(record,master,key);
  if(op==='seal')return seal(value,key,record,purpose);
  throw Error();
}
if (typeof module!=='undefined') module.exports={execute};
else self.onmessage=async({data})=>{
  try { self.postMessage({id:data.id,result:await execute(data)}); }
  catch(e) { self.postMessage({id:data.id,error:e instanceof RangeError?'size':'failed'}); }
};
