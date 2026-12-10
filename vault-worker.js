'use strict';
// Web Crypto only. The worker has no storage, telemetry or network operations.
// PBKDF2 remains compatible with the original PWA. The v2 data key is independent.
const subtle = crypto.subtle;
const utf = new TextEncoder();
const rand = n => crypto.getRandomValues(new Uint8Array(n));
const iterations = 600000;
const maxBytes = 16000000;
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
  if(header.version!==2||!['vault','sync','transfer'].includes(purpose))throw Error();
  const {format,version,iterations,salt,keyIv,wrapped}=header;
  const r={format,version,iterations,salt,keyIv,wrapped,purpose,iv:b64(rand(12))};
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
async function execute({op,master,record,key,value,purpose}) {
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
