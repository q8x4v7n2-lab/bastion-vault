
'use strict';

(() => {

// BASTION VAULT 2.3 Emerald test build
const FORMAT = 'bastion-vault';

const ITERATIONS = 600_000;
const DB_NAME = 'bastion-vault-local-v1';
const STORE_NAME = 'encrypted';
const RECORD_ID = 'vault-v3';
const V2_RECORD_ID = 'vault-v2';
const PIECE_PREFIX = 'vault-v3/piece/';
const LOCAL_GROUPS = {entries:'id',trash:'tid',history:'hid',totp:'id'};
let localIndex = null;
const AAD = new TextEncoder().encode('BASTION-VAULT/v1');
// Non-sensitive UI preference; never changes the encrypted vault or Face ID keys.
const LOCK_PREF = 'bastion-idle-lock-v07';
const LOCK_CHOICES = [0, 1, 5, 15];
function idleLockMinutes() { if(strict())return 1;
  try { const saved=localStorage.getItem(LOCK_PREF); if(saved===null)return 5; const n=Number(saved); return LOCK_CHOICES.includes(n) ? n : 5; }
  catch { return 5; }
}
function idleLockMilliseconds() { return idleLockMinutes()*60_000; }

// Bounds cover ciphertext in base64 and its small JSON header.
const MAX_BACKUP_BYTES = 64_000_000;
const MAX_BACKUP_FILE_BYTES = MAX_BACKUP_BYTES + 1024;
const MAX_PASSWORD_LENGTH = 128;
let verifiedBackup = null;

const $ = (id) => document.getElementById(id);
let db;
let hasVault = false;
let vault = null;
let key = null;
let envelope = null;
let editingId = null;
let pendingImport = null;
let busy = false;
let lastActivity = Date.now();
let sessionGeneration = 0;
let vaultChannel = null;

function activeSession(generation) {
  return generation === sessionGeneration && !document.hidden;
}
function requireSession(generation) {
  if (!activeSession(generation)) throw new Error(translateText("Сейф заблокирован."));
}
let toastTimer;

function toast(message) {
  if (document.hidden) return;
  const node = $('toast'); (Array.from(document.querySelectorAll('dialog[open]')).pop()||document.querySelector('main')).append(node);
  node.textContent = message;
  node.classList.remove('hidden');
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => node.classList.add('hidden'), 4100);
}
function setBusy(value, button) {
  busy = value;
  if (button) button.disabled = value;

}
function randomBytes(length) { return crypto.getRandomValues(new Uint8Array(length)); }
function base64(bytes) {
  let result = '';
  for (let i = 0; i < bytes.length; i += 8192) result += String.fromCharCode(...bytes.subarray(i, i + 8192));
  return btoa(result);
}
function bytesFromBase64(str) {
  const binary = atob(str);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  return bytes;
}
const commonFields = ['format','version','iterations','salt','iv','data'];
const v2Fields = [...commonFields,'keyIv','wrapped','purpose'];
const fieldsFor = r => r.version===1 ? commonFields : v2Fields;
function validEnvelope(r,local=false) {
  if(!r || r.format!==FORMAT || !(local?[3]:[1,2]).includes(r.version) || r.iterations!==ITERATIONS) return false;
  const fixed=(s,len)=>typeof s==='string' && s.length===4*Math.ceil(len/3) && bytesFromBase64(s).length===len;
  try {
    if(!fixed(r.salt,16)||!fixed(r.iv,12)||typeof r.data!=='string'||r.data.length<24||
       r.data.length%4!==0||r.data.length>(local?8_000_000:MAX_BACKUP_BYTES)||/[^a-zA-Z0-9+/=]/.test(r.data))return false;
    return r.version===1 || (fixed(r.keyIv,12)&&fixed(r.wrapped,48)&&(local?r.purpose==='vault':['vault','sync','transfer'].includes(r.purpose)));
  } catch {return false;}
}
function cleanEnvelope(r,local=false) {
  if(!validEnvelope(r,local))throw Error(translateText("Неподдерживаемый или повреждённый формат копии."));
  return Object.fromEntries(fieldsFor(r).map(k=>[k,r[k]]));
}
function sameEnvelope(a,b) {
  if(a==null || b==null)return a==null && b==null;
  return fieldsFor(a).every(k=>a[k]===b[k]);
}
let worker, taskId=0;
const jobs=new Map();
function stopWorker() {
  worker?.terminate();
  worker=null;
  for(const task of jobs.values())task.reject(Error(translateText("Сейф заблокирован.")));
  jobs.clear();
}
function runCrypto(data) {
  return new Promise((resolve,reject)=>{
    if(!worker) {
      worker=new Worker('./vault-worker.js?v=220e1');
      worker.onerror=stopWorker;
      worker.onmessageerror=stopWorker;
      worker.onmessage=({data:{id,error,result}})=>{
        const job=jobs.get(id);
        if(!job)return;
        jobs.delete(id);
        if(error) job.reject(Error(translateText(error==='size'?'Сейф превышает допустимый размер.':'Неверный пароль либо повреждённые данные.')));
        else job.resolve(result);
      };
    }
    const id=++taskId;
    jobs.set(id,{resolve,reject});
    try{worker.postMessage({...data,id});}
    catch(e){jobs.delete(id);reject(e);}
  });
}
async function createEnvelope(value,master,purpose='vault'){
  if(!validVault(value))throw Error(translateText('Несовместимые данные или превышен лимит.'));
  const result=await runCrypto({op:'fresh',value,master,purpose});
  result.record=cleanEnvelope(result.record);
  return result;
}
async function decryptEnvelope(record,master,wrappingKey) {
  let result;
  if(record?.version===3){
    const generation=sessionGeneration;
    const rows=await readLocalRows(record);
    requireSession(generation);
    result=await runCrypto({op:'local-open',record:cleanEnvelope(record,true),master,key:wrappingKey,rows});
  }else result=await runCrypto({op:'open',record:cleanEnvelope(record),master,key:wrappingKey});
  if(!validVault(result.decoded))throw Error(translateText('Повреждённые или несовместимые записи.'));
  return result;
}
function encryptVault(value,key,record,purpose='vault') {
  return runCrypto({op:'seal',value,key,record,purpose});
}

function validEntry(entry) {
 if(!entry||entry.category!==undefined&&(typeof entry.category!=='string'||entry.category.length>60)||entry.tint!==undefined&&!['','0','1','2','3','4'].includes(entry.tint)||entry.due!==undefined&&(typeof entry.due!=='string'||entry.due.length>10)||entry.pin!==undefined&&typeof entry.pin!=='boolean')return false;
  if (!entry || !validId(entry.id) || !['service','login','password','url','notes'].every((name,index) =>
    typeof entry[name] === 'string' && entry[name].length <= [100,200,1024,1000,3000][index])) return false;
  if (entry.kind !== undefined && (typeof entry.kind !== 'string' || !Object.hasOwn(EVO_KINDS, entry.kind))) return false;
  if ([entry.ghost, entry.favorite].some(value => value !== undefined && typeof value !== 'boolean')) return false;
  if ([entry.createdAt,entry.updatedAt].some(date => date !== undefined && date !== null &&
      !(typeof date === 'string' && date.length <= 64) && !(typeof date === 'number' && Number.isFinite(date)))) return false;
  const r = entry.recovery;
  return r === undefined || !!r && typeof r.email === 'string' && r.email.length <= 254 &&
    typeof r.phone === 'string' && r.phone.length <= 40 && ['','Google','Apple','VK','Microsoft','Другое'].includes(r.provider);
}
function validId(value) { return typeof value === 'string' && value.length > 0 && value.length <= 70; }
function validVault(value) {
  if (!value || value.schema !== 1 || !Array.isArray(value.entries) || value.entries.length > 20_000 ||
      !value.entries.every(validEntry) || new Set(value.entries.map(e => e.id)).size !== value.entries.length) return false;
  if(value.trash!==undefined&&(!Array.isArray(value.trash)||!value.trash.every(t=>t&&validId(t.tid)&&Number.isFinite(t.at)&&validEntry(t.entry))))return false;
 const pref=value.preferences;
 if(pref!==undefined&&(!pref||![undefined,5,10,15].includes(pref.revealTime)||![undefined,7,30,90].includes(pref.trashDays)||![undefined,0,7,30].includes(pref.backupDays)))return false;
 const step = value.oneProgress;
  if (step !== undefined && (!step || !validId(step.id) || ![0,1,2,3].includes(step.step))) return false;
  const codes = value.totp;
  if (codes !== undefined && (!Array.isArray(codes) || codes.length > 2000 || !codes.every(validTotp) ||
      new Set(codes.map(t => t.id)).size !== codes.length)) return false;
  if (value.historyDays !== undefined && ![0,7,30,90].includes(value.historyDays)) return false;
  if(value.deadlines!==undefined&&(!Array.isArray(value.deadlines)||value.deadlines.length>500||!value.deadlines.every(validDeadline)||new Set(value.deadlines.map(d=>d.id)).size!==value.deadlines.length))return false;
  const list = value.history;
  return list === undefined || (Array.isArray(list) && list.length <= 1000 &&
    list.every(h => h && validId(h.hid) && Number.isFinite(h.at) && ['change','delete'].includes(h.reason) && validEntry(h.entry)) &&
    new Set(list.map(h => h.hid)).size === list.length);
}
function openDB() {
  return new Promise((resolve, reject) => {
    const request = indexedDB.open(DB_NAME, 1);
    request.onupgradeneeded = () => request.result.createObjectStore(STORE_NAME);
    request.onsuccess = () => {
      const connection = request.result;
      connection.onversionchange = () => { connection.close(); lockVault(false); };
      resolve(connection);
    };
    request.onerror = () => reject(request.error);
    request.onblocked = () => reject(new Error(translateText("Другая вкладка блокирует базу.")));
  });
}
// Keep legacy v1 and v2 records intact. Prefer v3 unconditionally, even when damaged.
function readEncrypted() {
  return new Promise((resolve,reject)=>{
    const tx=db.transaction(STORE_NAME,'readonly');
    const store=tx.objectStore(STORE_NAME);
    const get=(id,version)=>{
      const r=store.get(id);
      r.onerror=()=>reject(r.error);
      r.onsuccess=()=>{
        if(r.result===undefined){
          if(version===2)return get('vault',1);
          if(version===1)return resolve(null);
          const orphan=store.getKey(localPieceRange());
          orphan.onerror=()=>reject(orphan.error);
          orphan.onsuccess=()=>{if(orphan.result!==undefined)reject(Error(translateText("Повреждён индекс сейфа.")));else get(V2_RECORD_ID,2);};
          return;
        }
        try {
          const record=cleanEnvelope(r.result,version===3);
          if(record.version!==version || (version>=2&&record.purpose!=='vault'))throw Error();
          resolve(record);
        } catch(e){reject(e);}
      };
    };
    get(RECORD_ID,3);
  });
}
function localPieceRange(){return IDBKeyRange.bound(PIECE_PREFIX,PIECE_PREFIX+'\uffff');}
function readLocalRows(expected){
  return new Promise((resolve,reject)=>{
    const tx=db.transaction(STORE_NAME,'readonly'), store=tx.objectStore(STORE_NAME);
    const header=store.get(RECORD_ID);
    const ids=store.getAllKeys(localPieceRange());
    const rows=store.getAll(localPieceRange());
    tx.onabort=()=>reject(tx.error||Error(translateText("Не удалось прочитать данные.")));
    tx.oncomplete=()=>{
      if(!sameEnvelope(header.result,expected)||ids.result.length!==rows.result.length)
        return reject(Error(translateText("Сейф изменился в другой вкладке.")));
      resolve(ids.result.map((id,i)=>[id.slice(PIECE_PREFIX.length),rows.result[i]]));
    };
  });
}
function planIndex(next,previous,current){
  const nextIndex={}, deleted=[], meta={...next};
  for(const [group,identity] of Object.entries(LOCAL_GROUPS)){
    delete meta[group];
    const left=current?.[group]||[], values=previous?.[group]||[];
    if(left.length!==values.length)throw Error(translateText("Повреждён индекс сейфа."));
    const seen=new Set(), oldMap=new Map(values.map((value,i)=>[value[identity],{value,ref:left[i]}]));
    if(oldMap.size!==left.length)throw Error(translateText("Повреждён индекс сейфа."));
    if(next[group]!==undefined){
      if(!Array.isArray(next[group]))throw Error(translateText("Несовместимые данные."));
      nextIndex[group]=next[group].map(value=>{
        const id=value[identity];
        if(!validId(id)||seen.has(id))throw Error(translateText("Повреждённые или повторяющиеся записи."));
        seen.add(id);
        const old=oldMap.get(id);
        if(old){
          oldMap.delete(id);
          if(old.value===value||JSON.stringify(old.value)===JSON.stringify(value))return old.ref;
        }
        // Keep the random slot for edited records; the manifest binds its new IV to this revision.
        return {p:old?.ref.p||crypto.randomUUID(),value};
      });
    }
    for(const {ref} of oldMap.values())deleted.push(ref.p);
  }
  return {localIndex:nextIndex,deleted,meta};
}
async function createLocalVault(value,master){
  if(!validVault(value))throw Error(translateText("Несовместимые данные или превышен лимит."));
  const plan=planIndex(value,null,null);
  return {...await runCrypto({op:'local-seal',master,plan}),replace:true,deleted:[]};
}
// Export remains portable and backward-compatible within older builds' size caps.
async function makePortableBackup(){
  if(!vault||!key||!envelope)throw Error(translateText("Сейф заблокирован."));
  if(envelope.version===2)return cleanEnvelope(envelope);
  return cleanEnvelope(await encryptVault(vault,key,envelope));
}
function sameVaultSnapshot(a,b){
  if(Object.is(a,b))return true;
  if(!a||!b||typeof a!=='object'||typeof b!=='object')return false;
  if(Array.isArray(a)||Array.isArray(b))
    return Array.isArray(a)&&Array.isArray(b)&&a.length===b.length&&a.every((v,i)=>sameVaultSnapshot(v,b[i]));
  const keys=Object.keys(a).filter(k=>a[k]!==undefined);
  return keys.length===Object.keys(b).filter(k=>b[k]!==undefined).length&&
    keys.every(k=>Object.hasOwn(b,k)&&sameVaultSnapshot(a[k],b[k]));
}
let pendingTx=null;
function writeEncrypted(plan,expected,canCommit) {
  const record=cleanEnvelope(plan.record,true);
  return new Promise((resolve,reject)=>{
    const tx=db.transaction(STORE_NAME,'readwrite');
    pendingTx=tx;
    const store=tx.objectStore(STORE_NAME);
    let reason;
    function write(previous) {
      if(!canCommit()||!sameEnvelope(previous,expected)){
        reason=Error(translateText("Сейф изменился или был закрыт. Открой его снова."));
        tx.abort();
        return;
      }
      try{
        if(plan.replace)store.delete(localPieceRange());
        else for(const token of plan.deleted)store.delete(PIECE_PREFIX+token);
        for(const [token,sealed] of plan.rows)store.put(sealed,PIECE_PREFIX+token);
        store.put(record,RECORD_ID);
      }catch(e){reason=e;tx.abort();}
    }
    function check(id,next) {
      const req=store.get(id);
      req.onsuccess=()=>{if(req.result===undefined&&next)next();else write(req.result);};
    }
    check(RECORD_ID,()=>check(V2_RECORD_ID,()=>check('vault')));
    tx.oncomplete=()=>{
      pendingTx=null;
      hasVault=true;
      try{vaultChannel?.postMessage('changed');}catch{}
      resolve(record);
    };
    tx.onabort=()=>{pendingTx=null;reject(reason||tx.error||Error(translateText('Не удалось сохранить данные.')));};
  });
}

async function deriveKeyBytes(master, salt, iterations = ITERATIONS) {
  const encoded = new TextEncoder().encode(master);
  try {
    const input = await crypto.subtle.importKey('raw', encoded, 'PBKDF2', false, ['deriveBits']);
    const bits = await crypto.subtle.deriveBits({name:'PBKDF2', salt, iterations, hash:'SHA-256'}, input, 256);
    return new Uint8Array(bits);
  } finally { encoded.fill(0); }
}
function importVaultKey(bytes) {
  return crypto.subtle.importKey('raw', bytes, 'AES-GCM', false, ['encrypt', 'decrypt']);
}

async function persistVault(nextVault) {
  const generation = sessionGeneration, original = envelope, currentKey = key;
  if (!currentKey || !original) throw new Error(translateText("Сейф заблокирован."));
  requireSession(generation);
  if (!validVault(nextVault)) throw new Error(translateText("Несовместимые данные или превышен лимит."));
  nextVault = evolveHistory(vault, nextVault);
  if (!validVault(nextVault)) throw new Error(translateText("Несовместимая история."));
  nextVault={...nextVault,trash:liveTrash(nextVault)};
  const incremental=original.version===3&&!!localIndex;
  if(original.version===3&&!incremental)throw Error(translateText("Повреждён индекс сейфа."));
  const plan=planIndex(nextVault,incremental?vault:null,incremental?localIndex:null);
  const updated=await runCrypto({op:'local-seal',record:original,key:currentKey,plan});
  const committed=await writeEncrypted({...updated,replace:!incremental,deleted:plan.deleted}, original,
    () => activeSession(generation) && envelope === original);
  requireSession(generation);
  envelope = committed;
  localIndex = updated.localIndex;
  vault = nextVault;invalidate();verifiedBackup=null;
  refreshBackupStatus();
}
async function acceptUnlock(record, result, generation, stillActive = () => true) {
  const current = await readEncrypted();
  requireSession(generation);
  if (!stillActive() || !sameEnvelope(record, current)) throw new Error(translateText("Сейф изменился или был закрыт. Открой его снова."));
  vault = result.decoded;
  key = result.newKey;
  envelope = record;
  localIndex = result.localIndex || null;
  verifiedBackup = null;
  showApp();
}
async function checkOtherWindow() {
  if (!db) return;
  const previous = envelope, generation = sessionGeneration;
  try {
    const stored = await readEncrypted();
    if (generation !== sessionGeneration || previous !== envelope) return;
    hasVault = !!stored;
    if (previous && !sameEnvelope(previous, stored)) {
      lockVault(false);
      toast(translateText("Сейф изменился или был закрыт. Открой его снова."));
    } else if (!vault && !busy) showGate(stored ? 'unlock' : 'create');
  } catch {
    lockVault(false);
  }
}
function showGate(mode) {
  $('gate').classList.toggle('hidden', !$('languageSetup').classList.contains('hidden'));
  $('app').classList.add('hidden');
  $('lockBtn').classList.add('hidden');
  $('createView').classList.toggle('hidden', mode !== 'create');
  $('unlockView').classList.toggle('hidden', mode !== 'unlock');
}
function showApp() {
  hasVault=true;
  autoBioAttempted=true;
  if(document.hidden){lockVault(false);return;}
  $('gate').classList.add('hidden');
  $('app').classList.toggle('hidden', !$('languageSetup').classList.contains('hidden'));
  $('lockBtn').classList.remove('hidden');
  $('search').value = '';
  $('favoritesOnly').checked=false;
  $('vaultKindFilter').value='all';
  lastActivity = Date.now();
  renderEntries();
  bioUi();
invalidate();resetFilters();selectTab('vault');
  refreshBackupStatus();
}
function closeDialogs() {
  for (const id of ['editor','importDialog','masterDialog','bioDialog']) if ($(id).open) $(id).close();
  $('secret').value = '';
  $('newMaster').value = '';
  $('confirmMaster').value = '';
  $('betaConsent').checked = false;
  $('unlockMaster').value = '';
  $('importMaster').value = '';
  $('masterNew').value = '';
  $('masterConfirm').value = '';
  pendingImport = null;
  clearRestorePreview();
}
function lockVault(showMessage=true,notify=true){
 if(notify&&vault){
  try{vaultChannel?.postMessage('lock');}catch{}
  try{localStorage.setItem('bastion-emerald-lock',crypto.randomUUID());}catch{}
 }
  ++sessionGeneration;
  cancelAutoRequest();
  clearTimeout(toastTimer);
  $('toast').textContent = '';
  $('toast').classList.add('hidden');
  if ($('onePicker').open) $('onePicker').close();
$('onePickerList').replaceChildren();clearEmerald();
  resetBioSetup();
  clearTitan();
  clearInfinity();
  clearEvolution();
  closeDialogs();
  $('entryList').replaceChildren();

  $('search').value = '';
  for (const id of ['service','login','notes','siteUrl','generatedOutput']) $(id).value='';
  $('entryHistory').textContent='';
  $('dnaEntry').replaceChildren();

  masterGrant = null;
  restoreGrant = null;
  vault = null;
  key = null;
  editingId = null;
  envelope = null;
  localIndex = null;
  verifiedBackup = null;
  refreshBackupStatus();
  showGate(hasVault ? 'unlock' : 'create');
  bioUi();
  if (showMessage) toast(translateText("Сейф заблокирован."));
}
function make(tag, className = '', value = '') {
  const el = document.createElement(tag);
  if (className) el.className = className;
  if (value) el.textContent = value;
  return el;
}
function getInitial(s) { return Array.from(s.trim())[0]?.toLocaleUpperCase('ru') || '◆'; }
async function copyToClipboard(value, what) {
  try {
    if (!vault || document.hidden) return;
    if (navigator.clipboard && navigator.clipboard.writeText) await navigator.clipboard.writeText(value);
    else {
      const temp = make('textarea');
      temp.value = value;
      temp.setAttribute('readonly','');
      temp.className = 'visually-hidden';
      document.body.append(temp);
      try {
        temp.select();
        if (!document.execCommand('copy')) throw new Error('Clipboard');
      } finally { temp.value = ''; temp.remove(); }
    }
    toast(formatText("{0} скопирован. Буфер обмена доступен другим приложениям.",[what]));
  } catch { toast(translateText("Копирование не удалось: попробуй Safari по HTTPS.")); }
}
function ensureHttps(raw) {
  if (!raw.trim()) return '';
  const parsed = new URL(raw.trim());
  if (parsed.protocol !== 'https:' || !parsed.hostname || parsed.username || parsed.password) throw new Error(translateText("Разрешены только HTTPS-ссылки без логина в адресе."));
  return parsed.href;
}

async function toggleFavorite(id) {
  if (!vault || busy) return;
  const current = vault.entries.find(e=>e.id===id);
  if (!current) return;
  busy=true;
  try {
    const entries=vault.entries.map(e=>e.id===id ? {...e,favorite:e.favorite!==true} : e);
    await persistVault({...vault,entries});
    renderEntries();
  } catch(e) {toast(localizedError(e)||translateText("Не удалось сохранить избранное."));}
  finally {setBusy(false);}
}
function randomIndex(max) {
  const maxValue = Math.floor(256 / max) * max;
  const x = new Uint8Array(1);
  do { crypto.getRandomValues(x); } while (x[0] >= maxValue);
  return x[0] % max;
}
function generatePassword(len, allowSymbols,opts) {
  if (!Number.isInteger(len) || len < 12 || len > MAX_PASSWORD_LENGTH) {
    throw new Error(translateText("Длина пароля должна быть от 12 до 128 символов."));
  }
  const groups = ['abcdefghijkmnopqrstuvwxyz','ABCDEFGHJKLMNPQRSTUVWXYZ','23456789'];
  if (allowSymbols) groups.push('!@#$%^&*()-_=+[]{}?');
  if(opts)for(let i=groups.length-1;i>=0;i--)if(!opts[i])groups.splice(i,1);if(!groups.length)throw Error();const all=groups.join('');
  const chars = groups.map(group => group[randomIndex(group.length)]);
  while (chars.length < len) chars.push(all[randomIndex(all.length)]);
  for (let i=chars.length-1;i>0;i--) {const j=randomIndex(i+1);[chars[i],chars[j]]=[chars[j],chars[i]];}
  return chars.join('');
}
function openEditor(id = null, approved = false) {
  if (!vault || busy) return;
  if(id && !approved && protectedEntry(id)) return ghostAuthorize(()=>openEditor(id,true));
  clearEditorPilot();
  editingId = id;
  const item = id ? vault.entries.find(e => e.id === id) : null;
  $('editorTitle').textContent = item ? translateText("Изменить запись") : translateText("Новая запись");
  $('deleteEntry').classList.toggle('hidden', !item);
  $('service').value = item?.service ?? '';
  $('login').value = item?.login ?? '';
  $('secret').value = item?.password ?? '';
  $('secret').type = 'password';
  $('showSecret').textContent = translateText(translateText("Показать"));
  $('siteUrl').value = item?.url ?? '';
  $('notes').value = item?.notes ?? '';
  $('entryKind').value=item?.kind||'login'; $('entryGhost').checked=!!item?.ghost; applyEntryKind();
  const fmt = date => {if(!date)return '—';const d=new Date(date);return Number.isNaN(d.valueOf())?'—':new Intl.DateTimeFormat(uiLanguage,{dateStyle:'medium',timeStyle:'short'}).format(d);};
  $('entryHistory').classList.toggle('hidden',!item);
  $('entryHistory').textContent = item ? (translateText(translateText("Создано"))+': '+fmt(item.createdAt)+'  •  '+translateText(translateText("Изменено"))+': '+fmt(item.updatedAt)) : '';
  
  $('category').value=item?.category||'';$('tint').value=item?.tint||'';$('due').value=item?.due||'';$('pin').checked=!!item?.pin;$('extras').open=false;
 if(!item&&pageName==='vault'&&$('vaultKindFilter').value!=='all'){$('entryKind').value=$('vaultKindFilter').value;$('entryKind').dispatchEvent(new Event('change'));}
 $('editor').showModal();
}

function acceptsNewMaster(pass) {
  return Array.from(pass).length >= 16 && !!pass.trim() && new Set(pass).size > 1;
}
async function onCreate(event) {
  event.preventDefault(); if (busy) return;
  const first = $('newMaster').value;
  const again = $('confirmMaster').value;
  if (!acceptsNewMaster(first)) return toast(translateText("Используй фразу от 16 символов. Один повторяющийся символ или одни пробелы не подходят."));
  if (!$('betaConsent').checked) return;
  if (first !== again) return toast(translateText("Мастер-пароли не совпадают."));
  const generation = sessionGeneration;
  setBusy(true,$('createBtn'));
  try {
    if (await readEncrypted()) throw new Error(translateText("Сейф уже создан; перезагрузи приложение."));
const data={schema:1,entries:[],started:Date.now()};const fresh=await createLocalVault(data,first);
    const record=await writeEncrypted(fresh, null, () => activeSession(generation));
    if (!activeSession(generation)) { showGate('unlock'); return; }
    key = fresh.newKey;vault = data;envelope = record;localIndex=fresh.localIndex;
    $('newMaster').value = ''; $('confirmMaster').value = '';
    showApp(); toast(translateText("Сейф создан. Сделай резервную копию после добавления записей."));
  } catch(e) {toast(localizedError(e) || translateText("Ошибка создания сейфа."));}
  finally {setBusy(false,$('createBtn'));}
}
async function onUnlock(event) {
  event.preventDefault(); if (busy) return;
  const pass = $('unlockMaster').value;
  $('unlockMaster').value = '';
  const generation = sessionGeneration;
  setBusy(true,$('unlockBtn'));
  try {
    const record = await readEncrypted();
    if (!record) throw new Error(translateText("Сейф не найден. Перезапусти приложение."));
    const result = await decryptEnvelope(record,pass);
requireSession(generation);
 if(record.version===1){
  const rows=result.decoded.entries, notes=rows.filter(e=>e.kind==='note').length;
  if(!confirm('Старое хранилище проверено. Записей: '+rows.length+'; защищённых заметок: '+notes+'; кодов 2FA: '+(result.decoded.totp||[]).length+'. Перенести? Старые данные останутся отдельно. Перед переходом сохрани копию в старой версии. Face ID потребуется настроить заново.'))return;
  const fresh=await createLocalVault(result.decoded,pass);
  const committed=await writeEncrypted(fresh,record,()=>activeSession(generation));
  await acceptUnlock(committed,{decoded:result.decoded,newKey:fresh.newKey,localIndex:fresh.localIndex},generation);
 }else await acceptUnlock(record,result,generation);
    toast(translateText("Сейф открыт."));
  } catch(e) {toast(localizedError(e) || translateText("Ошибка разблокировки."));}
  finally {setBusy(false,$('unlockBtn'));}
}
async function onSaveEntry(event) {
  event.preventDefault(); if (!vault || busy) return;
  const service = $('service').value.trim();
  const login = $('login').value.trim();
  const password = $('secret').value;
  const notes = $('notes').value;
  if (!service) return toast(translateText("Укажи название сервиса."));
  if (!password && $('entryKind').value==='login') return toast(translateText("Укажи пароль или сгенерируй его."));
  if (!password && !notes && !login) return toast(translateText("Заполни хотя бы одно поле."));
  if (password.length > 1024 || service.length > 100 || login.length > 200 || notes.length > 3000)
    return toast(translateText("Одно из полей превышает допустимую длину."));
  let url;
  try { url = ensureHttps($('siteUrl').value); if (url.length > 1000) throw new Error(translateText("Ссылка слишком длинная.")); }
  catch(e) {return toast(localizedError(e));}
  const now = new Date().toISOString();
  const old = editingId ? vault.entries.find(x => x.id === editingId) : null;
  if (editingId && !old) return toast(translateText("Запись не найдена."));
  const entry = {...(old||{}),category:$('category').value.trim(),pin:$('pin').checked,tint:$('tint').value,due:$('due').value,id: old?.id || crypto.randomUUID(),service,login,password,url,notes,kind:$('entryKind').value,ghost:$('entryGhost').checked,createdAt:old?.createdAt || now,updatedAt:now};
  const nextEntries = old ? vault.entries.map(x=>x.id===old.id?entry:x) : [...vault.entries,entry];
  setBusy(true,$('saveEntry'));
  try {
    await persistVault({...vault,entries:nextEntries});
    $('editor').close(); $('secret').value = '';
    resetFilters(); selectTab('vault');
    toast(translateText("Запись зашифрована и сохранена на устройстве."));
  } catch(e) {toast(translateText("Не удалось сохранить запись: ")+ (localizedError(e)||translateText("ошибка хранилища")));}
  finally {setBusy(false,$('saveEntry'));}
}
async function deleteEditingEntry() {
  if (!vault || !editingId || busy) return;
  const entry = vault.entries.find(e => e.id === editingId);
if(!entry||!confirm('Переместить запись в корзину?'))return;
  setBusy(true);
  try {
    await persistVault({...vault,trash:[{tid:crypto.randomUUID(),at:Date.now(),entry},...liveTrash(vault)],entries:vault.entries.filter(e=>e.id!==editingId),totp:(vault.totp||[]).map(t=>t.entryId===entry.id&&entry.ghost?{...t,ghost:true}:t)});
    $('editor').close();$('secret').value='';renderEntries();toast(translateText("Запись удалена."));
  }catch(e){toast(localizedError(e)||translateText("Ошибка удаления."));}finally{setBusy(false);}
}

const proofStorageKey='bastion-emerald-verified-copy-21';
const maxSealedProofChars=4_000_000;
const proofAAD=new TextEncoder().encode('BASTION-VAULT/v3/local-backup-verification/status');
const jsonUTF8 = new TextEncoder();
let backupProofGeneration=0, backupProofState=null, proofInMemory=null, preparedBackup=null;
let entryDigests=new WeakMap();

function canonicalBackupJSON(value) {
  return JSON.stringify(value,(_,v)=>{
    if(!v || typeof v!=='object' || Array.isArray(v))return v;
    return Object.fromEntries(Object.keys(v).sort().map(k=>[k,v[k]]));
  });
}
async function backupDigest(value) {
  const bytes=jsonUTF8.encode(canonicalBackupJSON(value));
  try {return base64(new Uint8Array(await crypto.subtle.digest('SHA-256',bytes)));}
  finally {bytes.fill(0);}
}
async function changedEntryDigests(entries) {
  const pairs=[];
  for(let i=0;i<entries.length;i+=100){
    await Promise.all(entries.slice(i,i+100).map(async entry=>{
      let task=entryDigests.get(entry);
      if(!task){task=backupDigest(entry);entryDigests.set(entry,task);}
      pairs.push([entry.id,await task]);
    }));
  }
  return pairs;
}
function clearPreparedBackup() {
  if(preparedBackup)URL.revokeObjectURL(preparedBackup.url);
  preparedBackup=null;
  $('saveBackupFile').classList.add('hidden');
}
function updateBackupBadge(state) {
  const badge=$('backupBadge');
  if(!badge)return;
  badge.classList.toggle('hidden',!vault);
  const label=state?.current ? translateText('Копия актуальна')
    : state?.changed ? formatText('Копия устарела · изменений: {0}',[state.changed])
    : state ? translateText('Копия устарела') : translateText('Копия не проверена');
  // Keep the decorative SVG prepended by the existing icon renderer.
  let caption=badge.querySelector('span');
  if(!caption){for(const node of Array.from(badge.childNodes))if(node.nodeType===3)node.remove();caption=document.createElement('span');badge.append(caption);}
  caption.textContent=label;
  badge.setAttribute('aria-label',translateText('Резервная копия')+': '+label);
}
function setProofState(state) {
  backupProofState=state;
  updateBackupBadge(state);
  refreshReminders();
}
async function readBackupProof(snapshotKey,salt) {
  if(proofInMemory?.key===snapshotKey)return proofInMemory.proof;
  let stored;
  try {stored=JSON.parse(localStorage.getItem(proofStorageKey)||'null');}
  catch {return null;}
  if(stored?.salt!==salt || typeof stored.data!=='string' || stored.data.length>maxSealedProofChars ||
     typeof stored.iv!=='string' || stored.iv.length!==16)return null;
  let bytes;
  try {
    bytes=new Uint8Array(await crypto.subtle.decrypt({name:'AES-GCM',iv:bytesFromBase64(stored.iv),additionalData:proofAAD},snapshotKey,bytesFromBase64(stored.data)));
    const proof=JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(bytes));
    if(proof.version!==1||!Number.isFinite(proof.at)||proof.at<=0||proof.at>Date.now()||
       typeof proof.revision!=='string'||proof.revision.length!==16||
       (proof.entries!==null&&(!Array.isArray(proof.entries)||proof.entries.length>20_000||
       !proof.entries.every(r=>Array.isArray(r)&&r.length===2&&validId(r[0])&&typeof r[1]==='string'&&r[1].length===44))))return null;
    return proof;
  }catch{return null;}
  finally {bytes?.fill(0);}
}
async function persistSealedProof(proof,snapshotKey,salt,stillActive){
  const bytes=jsonUTF8.encode(JSON.stringify(proof));
  const iv=randomBytes(12);
  try {
    if(Math.ceil((bytes.length+16)/3)*4>maxSealedProofChars)return false;
    const sealed=await crypto.subtle.encrypt({name:'AES-GCM',iv,additionalData:proofAAD},snapshotKey,bytes);
    if(!stillActive())return false;
    const encoded=JSON.stringify({salt,iv:base64(iv),data:base64(new Uint8Array(sealed))});
    localStorage.setItem(proofStorageKey,encoded);
    return localStorage.getItem(proofStorageKey)===encoded;
  }catch{return false;} // A denied or full localStorage never implies freshness.
  finally {bytes.fill(0);}
}
async function rememberBackupProof(snapshotKey,record,snapshot,stillActive) {
  const entries=await changedEntryDigests(snapshot.entries);
  if(!stillActive())return false;
  // The random nonce identifies the already authenticated manifest revision.
  const proof={version:1,revision:record.iv,entries,at:Date.now()};
  let saved=await persistSealedProof(proof,snapshotKey,record.salt,stillActive);
  if(!saved&&stillActive())saved=await persistSealedProof({...proof,entries:null},snapshotKey,record.salt,stillActive);
  if(!stillActive())return false;
  proofInMemory={key:snapshotKey,proof,saved};
  return true;
}
function refreshBackupStatus() {
  const stamp=++backupProofGeneration;
  const node=$('backupHealth');
  if(!node)return;
  if(preparedBackup?.record!==envelope || !vault)clearPreparedBackup();
  if(!vault||!key||!envelope){
    proofInMemory=null;entryDigests=new WeakMap();backupProofState=null;node.textContent='';updateBackupBadge(null);
    return;
  }
  const snapshot=vault,snapshotKey=key,snapshotRecord=envelope;
  const active=()=>stamp===backupProofGeneration&&vault===snapshot&&key===snapshotKey&&
     envelope===snapshotRecord&&!document.hidden;
  setProofState(null);
  node.textContent=translateText('Актуальная копия не подтверждена.');
  void (async()=>{
    try {
      const proof=await readBackupProof(snapshotKey,snapshotRecord.salt);
      if(!proof||!active())return;
      if(proofInMemory?.key!==snapshotKey)proofInMemory={key:snapshotKey,proof,saved:true};
      const suffix=proofInMemory.saved===false
        ? ' '+translateText('Отметка доступна только в этом сеансе.') : '';
      if(proof.revision===snapshotRecord.iv){
        setProofState({at:proof.at,current:true});
        node.textContent=translateText('Копия проверена и соответствует текущему сейфу.')+suffix;
        return;
      }
      if(proof.entries===null){
        setProofState({at:proof.at,current:false});
        node.textContent=translateText('Копия устарела. Сохрани и проверь свежую копию.')+suffix;
        return;
      }
      const current=new Map(await changedEntryDigests(snapshot.entries));
      if(!active())return;
      const before=new Map(proof.entries);
      let added=0,edited=0,removed=0;
      for(const [id,digest] of current)if(!before.has(id))added++;else if(before.get(id)!==digest)edited++;
      for(const id of before.keys())if(!current.has(id))removed++;
      setProofState({at:proof.at,current:false,changed:added+edited+removed});
      node.textContent=(added||edited||removed
        ? formatText('Копия устарела. После проверки: добавлено {0}, изменено {1}, удалено {2} записей.',[added,edited,removed])
        : translateText('Копия устарела. Изменились другие данные сейфа, например настройки, история или 2FA.'))+suffix;
    } catch { /* No persisted proof is preferable to a stale or false status. */ }
  })();
}
async function refreshStorageStatus() {
  const node=$('storageHealth'), button=$('persistStorageBtn');
  if (!navigator.storage?.persisted || !navigator.storage?.persist) {
    node.textContent='Постоянное хранение недоступно. / Persistent storage unavailable.';
    button.disabled=true;return;
  }
  try {
    const granted=await navigator.storage.persisted();
    node.textContent=granted?'Браузер разрешил постоянное хранение. / Persistent storage granted.'
      :'Браузер может очистить данные. / Browser may evict local data.';
    button.disabled=granted;
  } catch {
    node.textContent='Не удалось проверить хранилище. / Storage status unknown.';
    button.disabled=false;
  }
}
async function requestPersistentStorage() {
  if (!vault || document.hidden || !navigator.storage?.persist) return;
  const button=$('persistStorageBtn');button.disabled=true;
  try { await navigator.storage.persist(); }
  catch { /* The status below reports actual browser support or denial. */ }
  await refreshStorageStatus();
}

async function downloadBackup() {
  if (!envelope || !vault || busy) return;
  const generation=sessionGeneration,original=envelope;
  clearPreparedBackup();setBusy(true,$('exportBtn'));
  try {
    const portable=await makePortableBackup();
    if(!activeSession(generation)||original!==envelope||!vault)return;
    const blob=new Blob([JSON.stringify(cleanEnvelope(portable))],{type:'application/json'});
    preparedBackup={record:original,url:URL.createObjectURL(blob)};
    $('saveBackupFile').classList.remove('hidden');
    toast(translateText('Копия подготовлена. Нажми «Сохранить файл», затем проверь сохранённый файл.'));
  }catch(error){if(activeSession(generation))toast(localizedError(error));}
  finally {setBusy(false,$('exportBtn'));}
}
function savePreparedBackup() {
  if(!vault||busy||document.hidden||!preparedBackup||envelope!==preparedBackup.record)return;
  const a=document.createElement('a');
  a.href=preparedBackup.url;a.download='BASTION-encrypted-'+new Date().toISOString().slice(0,10)+'.json';
  document.body.append(a);a.click();a.remove();
  toast(translateText('После сохранения выбери этот файл в «Проверить файл».'));
}
let masterGrant = null, restoreGrant = null, restorePreview=null;
let restorePreviewTimer;
function issueGrant() {
  return {generation:sessionGeneration, record:envelope, expires:performance.now() + 120_000};
}
function validGrant(grant) {
  return !!grant && activeSession(grant.generation) && grant.record === envelope && performance.now() <= grant.expires;
}
function clearRestorePreview() {
  clearTimeout(restorePreviewTimer);
  restorePreview=null;
  $('importReview').classList.add('hidden');
  $('importSummary').replaceChildren();
  $('importPasswordStep').classList.remove('hidden');
}
function authorizeRestore(record) {
  openReauth('restore');
  ghostPending = () => { restoreGrant = issueGrant(); showImportPrompt(record); };
}
function portableVaultFile(record) {
  return record.version===1 || (record.version===2&&record.purpose==='vault');
}
function showImportPrompt(record) {
  clearRestorePreview();
  pendingImport = record;
  $('importMaster').value = '';
  $('importDialog').showModal();
}
async function prepareImport(event) {
  const file = event.target.files?.[0];
  event.target.value = '';
  if (!file || busy || document.hidden) return;
  if (file.size > MAX_BACKUP_FILE_BYTES) return toast(translateText('Файл слишком большой для этой версии.'));
  const generation = sessionGeneration, original = envelope;
  setBusy(true);
  let record;
  try {
    record=cleanEnvelope(JSON.parse(await file.text()));
    if(!portableVaultFile(record))throw Error(translateText('Выбери полную копию сейфа, а не файл переноса или изменений.'));
  }
  catch (error) {if(activeSession(generation))toast(localizedError(error));return;}
  finally {setBusy(false);}
  if (!activeSession(generation) || original !== envelope) return;
  if (!vault) {
    if (hasVault) return toast(translateText('Сначала разблокируй текущий сейф.'));
    showImportPrompt(record);
    return;
  }
  if(verifiedBackup!==original)return toast(translateText('Сначала сохрани и проверь актуальную копию текущего сейфа в этом сеансе.'));
  authorizeRestore(record);
}
function restoreAllowed(context) {
  return activeSession(context.generation) && $('importDialog').open &&
    pendingImport===context.record && envelope===context.original &&
    (context.original ? validGrant(context.grant)&&verifiedBackup===context.original : !hasVault);
}
function expiredRestore() {
  clearRestorePreview();
  $('importDialog').close();
  toast(translateText('Проверка истекла или текущий сейф изменился. Выбери файл и проверь снова.'));
}
function showRestoreCounts(decoded) {
  const root=$('importSummary');
  const notes=decoded.entries.filter(e=>e.kind==='note').length;
  const counts=[
    ['Записи всего',decoded.entries.length],
    ['Из них защищённых заметок',notes],
    ['Коды 2FA',decoded.totp?.length||0],
    ['Записи в корзине',decoded.trash?.length||0],
    ['Предыдущие версии в истории',decoded.history?.length||0]
  ];
  root.replaceChildren(...counts.map(([label,count])=>make('li','',translateText(label)+': '+count)));
}
async function onImport(event) {
  event.preventDefault();
  if (busy || !pendingImport || restorePreview || !$('importDialog').open) return;
  const pass = $('importMaster').value;
  const context={record:pendingImport,original:envelope,generation:sessionGeneration,grant:restoreGrant};
  $('importMaster').value = '';
  if(!restoreAllowed(context))return expiredRestore();
  setBusy(true,$('confirmImport'));
  try {
    const result=await decryptEnvelope(context.record,pass);
    if(!restoreAllowed(context))return expiredRestore();
    // Prepare and validate the new encrypted vault, but write nothing until the second tap.
    const plan=await createLocalVault(result.decoded,pass);
    if(!restoreAllowed(context))return expiredRestore();
    restorePreview={context,plan,decoded:result.decoded};
    const limit=context.grant ? Math.min(120_000,context.grant.expires-performance.now()) : 120_000;
    restorePreviewTimer=setTimeout(()=>{if($('importDialog').open&&restorePreview?.context===context)expiredRestore();},Math.max(0,limit));
    $('importSourceType').textContent=translateText(context.record.version===1?'Старая копия BASTION (формат v1)':'Полная копия BASTION (формат v2)');
    $('importReplaceNote').textContent=translateText(context.original
      ? 'После подтверждения текущий сейф будет заменён. Твой исходный файл и сохранённая копия не изменятся.'
      : 'После подтверждения будет создан сейф. Исходный файл останется без изменений.');
    showRestoreCounts(result.decoded);
    $('importPasswordStep').classList.add('hidden');
    $('importReview').classList.remove('hidden');
    $('applyImport').focus();
  } catch (error) {if(restoreAllowed(context))toast(localizedError(error));}
  finally {setBusy(false,$('confirmImport'));}
}
async function applyRestore() {
  const preview=restorePreview;
  if(busy||!preview)return;
  const {context,plan,decoded}=preview;
  const allowed=()=>restorePreview===preview&&restoreAllowed(context);
  if(!allowed())return expiredRestore();
  setBusy(true,$('applyImport'));
  try {
    const committed=await writeEncrypted(plan,context.original,allowed);
    removeBioConfig();
    if(!activeSession(context.generation)){showGate('unlock');return;}
    closeDialogs();
    restoreGrant=null;
    clearRestorePreview();
    await acceptUnlock(committed,{decoded,newKey:plan.newKey,localIndex:plan.localIndex},context.generation);
    toast(translateText('Копия восстановлена. Настрой быстрый вход заново и проверь новую резервную копию.'));
  }catch(error){if(activeSession(context.generation))toast(localizedError(error));}
  finally {setBusy(false,$('applyImport'));}
}
async function onChangeMaster(event) {
  event.preventDefault();
  if (busy || !vault || !$('masterDialog').open) return;
  const grant = masterGrant, original = envelope, snapshot = vault;
  const allowed = () => validGrant(grant) && masterGrant === grant && $('masterDialog').open;
  if (!allowed()) {
    $('masterDialog').close();
    openReauth('master');
    return;
  }
  const first = $('masterNew').value, second = $('masterConfirm').value;
  if (!acceptsNewMaster(first)) return toast(translateText("Используй фразу от 16 символов. Один повторяющийся символ или одни пробелы не подходят."));
  if (first !== second) return toast(translateText("Новые мастер-пароли не совпадают."));
  setBusy(true, $('confirmMasterChange'));
  try {
const fresh=await createLocalVault(snapshot,first);
    const nextRecord=await writeEncrypted(fresh,original,allowed);
    removeBioConfig();
    masterGrant = null;
    if (!activeSession(grant.generation)) return;
    key = fresh.newKey;
    envelope = nextRecord;
    localIndex = fresh.localIndex;
    verifiedBackup=null;
    refreshBackupStatus();
    $('masterDialog').close();
    $('masterNew').value = $('masterConfirm').value = '';
    bioUi();
    toast(translateText("Мастер-пароль заменён. Скачай новую резервную копию."));
  } catch (error) { toast(localizedError(error)); }
  finally { setBusy(false, $('confirmMasterChange')); }
}
// Optional local passkey PRF unlock. Requires browser support; never replaces the master password.
const BIO_STORAGE = 'bastion-emerald-prf-v2';
function bioConfig() {
  try {
    const config = JSON.parse(localStorage.getItem(BIO_STORAGE) || 'null');
    if (!config || config.version!==2) return null;
    const {credential, salt, iv, data, vaultSalt} = config;
    if ([credential, salt, iv, data, vaultSalt].some(v => typeof v !== 'string') ||
        !credential.length || credential.length > 1368 || salt.length !== 44 || iv.length !== 16 ||
        vaultSalt.length !== 24 || !data.length || data.length > MAX_BACKUP_BYTES) return null;
    const idLength = bytesFromBase64(credential).length;
    if (idLength < 1 || idLength > 1023 || bytesFromBase64(salt).length !== 32 ||
        bytesFromBase64(vaultSalt).length !== 16 || bytesFromBase64(iv).length !== 12) return null;
    const size = bytesFromBase64(data).length;
    if (config.version === 2 ? size !== 48 : size < 17) return null;
    return {version:config.version, credential, salt, iv, data, vaultSalt};
  } catch { return null; }
}
function removeBioConfig() {
  try { localStorage.removeItem(BIO_STORAGE); return localStorage.getItem(BIO_STORAGE) === null; }
  catch { return false; }
}
function bioAvailable() { return !!(window.PublicKeyCredential && navigator.credentials && window.isSecureContext); }
function bioUi() {
  const config = bioConfig(), has = !!config;
  const available = bioAvailable();$('faceState').textContent=has&&available?'Вкл.':'Выкл.';$('bioControls').classList.toggle('hidden',!has);
  $('bioUnlockBtn').classList.toggle('hidden', !has || !available);
  // Keep setup action visible, explain why biometric unlock may be unavailable.
  $('bioSetupBtn').classList.remove('hidden');
  $('bioSetupBtn').disabled = !available;
  $('bioRemoveBtn').classList.toggle('hidden', !has);
  const status = $('bioStatus');
  if(status) status.textContent = translateText(!available
    ? translateText("Быстрый вход недоступен в этом браузере. Используйте установленное приложение и мастер-пароль.")
    : has && config.version !== 2 ? translateText("Войди один раз по ключу доступа для обновления защиты быстрого входа.")
    : has ? translateText("Ключ доступа найден. Проверьте быстрый вход: Face ID, Touch ID или код устройства.")
          : translateText("Быстрый вход ещё не настроен. Нажмите кнопку настройки биометрии."));
  document.documentElement.dataset.bastionBio = has ? (available ? 'ready' : 'unsupported') : 'not-configured';
}

const bioAAD = config => new TextEncoder().encode(JSON.stringify(
  ['BASTION/biometric-key/v2', config.credential, config.salt, config.vaultSalt]
));
let enrollment = null, enrollmentTimer, enrollmentRevision = 0, setupRequest = null, reauthRequest = null;

function resetBioSetup() {
  ++enrollmentRevision;
  clearTimeout(enrollmentTimer);
  setupRequest?.abort();
  enrollment?.bytes.fill(0);
  enrollment = null;
  $('bioMaster').value = '';
  $('bioActionBtn').classList.add('hidden');
  $('bioActionBtn').textContent = translateText("Продолжить настройку Face ID");
}
function bioFocusReady() {
  if (document.visibilityState === 'visible' && document.hasFocus()) return true;
  toast(translateText("Safari неактивен. Вернись на вкладку и нажми кнопку ещё раз."));
  return false;
}
function setupBiometric() {
  if (busy || !vault || !bioAvailable()) return;
  resetBioSetup();
  $('bioDialog').showModal();
}
async function verifyBioMaster(event) {
  event.preventDefault();
  if (busy || !vault || !$('bioDialog').open) return;
  const pass = $('bioMaster').value, record = envelope, generation = sessionGeneration;
  resetBioSetup();
  const revision = enrollmentRevision;
  setBusy(true, $('bioVerifyBtn'));
  let bytes;
  try {
    bytes = await deriveKeyBytes(pass, bytesFromBase64(record.salt));
await decryptEnvelope(record,null,await importVaultKey(bytes));
    if (!activeSession(generation) || revision !== enrollmentRevision || !$('bioDialog').open || envelope !== record) return;
    enrollment = {bytes, vaultSalt:record.salt, salt:randomBytes(32), credential:null, previousBinding:bioConfig()?.data};
    bytes = null;
    enrollmentTimer = setTimeout(resetBioSetup, 120_000);
    $('bioActionBtn').classList.remove('hidden');
    $('bioActionBtn').textContent = translateText("Создать ключ доступа");
    toast(translateText("Пароль подтверждён. Теперь нажми «Создать ключ доступа»."));
  } catch (error) { toast(localizedError(error)); }
  finally { bytes?.fill(0); setBusy(false, $('bioVerifyBtn')); }
}
async function prfWrappingKey(result) {
  const output = result?.getClientExtensionResults()?.prf?.results?.first;
  if (!output || output.byteLength !== 32) throw new Error(translateText("Safari не вернул ключ PRF. Разблокируй мастер-паролем."));
  const bytes = new Uint8Array(output);
  try { return await crypto.subtle.importKey('raw', bytes, 'AES-GCM', false, ['encrypt','decrypt']); }
  finally { bytes.fill(0); }
}
async function wrapVaultKey(bytes, wrappingKey, config) {
  const iv = randomBytes(12);
  const encrypted = await crypto.subtle.encrypt({name:'AES-GCM', iv, additionalData:bioAAD(config)}, wrappingKey, bytes);
  return {version:2, credential:config.credential, salt:config.salt, vaultSalt:config.vaultSalt,
    iv:base64(iv), data:base64(new Uint8Array(encrypted))};
}
function requestAssertion(config, controller, timeout=60000) {
  // Call directly in the button handler so Safari retains its user gesture.
  return navigator.credentials.get({signal:controller.signal, publicKey:{
    challenge:randomBytes(32), allowCredentials:[{type:'public-key', id:bytesFromBase64(config.credential)}],
    userVerification:'required', timeout, extensions:{prf:{eval:{first:bytesFromBase64(config.salt)}}}
  }});
}
function checkAssertion(result, credential) {
  const flags = result?.response?.authenticatorData;
  if (result?.type !== 'public-key' || !flags || flags.byteLength < 37 ||
      (new Uint8Array(flags)[32] & 5) !== 5 || base64(new Uint8Array(result.rawId)) !== credential)
    throw new Error(translateText("Не удалось подтвердить биометрию. Используй мастер-пароль."));
}
async function performBioSetup() {
  if (busy || !vault || !enrollment || !bioFocusReady()) return;
  const stage = enrollment, generation = sessionGeneration;
  const controller = new AbortController();
  setupRequest = controller;
  const active = () => activeSession(generation) && enrollment === stage && $('bioDialog').open && !controller.signal.aborted;
  setBusy(true, $('bioActionBtn'));
  try {
    const creating = !stage.credential;
    const result = creating ? await navigator.credentials.create({signal:controller.signal, publicKey:{
      challenge:randomBytes(32), rp:{name:'BASTION VAULT'},
      user:{id:randomBytes(24), name:'local-vault', displayName:'BASTION VAULT'},
      pubKeyCredParams:[{type:'public-key',alg:-7},{type:'public-key',alg:-257}],
      authenticatorSelection:{authenticatorAttachment:'platform',userVerification:'required',residentKey:'preferred'},
      timeout:60000, attestation:'none', extensions:{prf:{eval:{first:stage.salt}}}
    }}) : await requestAssertion({credential:stage.credential, salt:base64(stage.salt)}, controller);
    if (!active()) return;
    if (result?.type !== 'public-key' || !result.rawId?.byteLength || result.rawId.byteLength > 1023)
      throw new Error(translateText("Ключ доступа не создан."));
    if (!creating) checkAssertion(result, stage.credential);
    stage.credential = base64(new Uint8Array(result.rawId));
    if (creating && !result.getClientExtensionResults()?.prf?.results?.first) {
      $('bioActionBtn').textContent = translateText("Завершить настройку Face ID");
      toast(translateText("Ключ создан. Нажми «Завершить настройку Face ID»."));
      return;
    }
    const wrappingKey = await prfWrappingKey(result);
    if (!active()) return;
    const config = await wrapVaultKey(stage.bytes, wrappingKey, {
      credential:stage.credential, salt:base64(stage.salt), vaultSalt:stage.vaultSalt
    });
    const stored = await readEncrypted();
    if (!active() || !sameEnvelope(stored,envelope) || bioConfig()?.data !== stage.previousBinding) return;
    localStorage.setItem(BIO_STORAGE, JSON.stringify(config));
    resetBioSetup();
    $('bioDialog').close();
    bioUi();
    toast(translateText("Ключ доступа настроен. Проверь разблокировку после блокировки сейфа."));
  } catch (error) {
    if (!controller.signal.aborted) toast(error.name === 'NotAllowedError' ?
      translateText("Операция отменена или запрещена Safari.") : localizedError(error));
  } finally { setupRequest = null; setBusy(false, $('bioActionBtn')); }
}
async function openWithPasskey(assertion, config, record, stillActive) {
  if (!record || record.salt !== config.vaultSalt)
    throw new Error(translateText("Сейф изменён. Войди мастер-паролем и настрой биометрию заново."));
  checkAssertion(assertion, config.credential);
  const wrapping = await prfWrappingKey(assertion);
  const params = {name:'AES-GCM', iv:bytesFromBase64(config.iv)};
  if (config.version === 2) params.additionalData = bioAAD(config);
  let raw, bytes;
  try {
    raw = new Uint8Array(await crypto.subtle.decrypt(params, wrapping, bytesFromBase64(config.data)));
    if (!stillActive()) throw new Error(translateText("Сейф заблокирован."));
bytes=raw; const result=await decryptEnvelope(record,null,await importVaultKey(bytes));

    if (!stillActive()) throw new Error(translateText("Сейф заблокирован."));
    const current = bioConfig();
    if (!current || current.data !== config.data || current.iv !== config.iv)
      throw new Error(translateText("Используй мастер-пароль."));

    return result;
  } finally { raw?.fill(0); bytes?.fill(0); }
}
async function unlockBiometric(auto=false) {
  if (busy || vault || !bioAvailable() || document.hidden) return;
  const config = bioConfig();
  if (!config) return;
  const controller = new AbortController(), generation = sessionGeneration;
  const active = () => activeSession(generation) && !controller.signal.aborted;
  activeBioRequest = controller;
  setBusy(true, $('bioUnlockBtn'));
  $('cancelAutoBio').classList.toggle('hidden', auto !== true);
  try {
    const assertion = await requestAssertion(config, controller, auto === true ? 15000 : 60000);
    if (!active()) return;
    const stored = await readEncrypted();
    const result = await openWithPasskey(assertion, config, stored, active);
    if (!active()) return;
    await acceptUnlock(stored, result, generation, active);
    toast(translateText("Сейф открыт."));
  } catch (error) {
    if (active() && auto !== true) toast(localizedError(error));
  } finally {
    activeBioRequest = null;
    setBusy(false, $('bioUnlockBtn'));
    $('cancelAutoBio').classList.add('hidden');
  }
}
function attachHandlers() {
  document.querySelectorAll('[data-tab]').forEach(button => button.addEventListener('click', () => selectTab(button.dataset.tab)));

  $('generatedLength').addEventListener('input',()=>{$('generatedLengthLabel').textContent=$('generatedLength').value;});
  $('generateStandalone').addEventListener('click',generateStandalonePassword);
  $('copyGenerated').addEventListener('click',()=> $('generatedOutput').value ? copyToClipboard($('generatedOutput').value,translateText("Пароль")) : toast(translateText("Сначала создайте пароль.")));

  $('bioUnlockBtn').addEventListener('click',unlockBiometric);
  $('bioSetupBtn').addEventListener('click',setupBiometric);
  $('bioVerifyForm').addEventListener('submit',verifyBioMaster);
  $('bioActionBtn').addEventListener('click',performBioSetup);
  $('bioCancelBtn').addEventListener('click',()=>{$('bioDialog').close();resetBioSetup();});
  $('bioDialog').addEventListener('close',() => { if (!$('bioDialog').open) resetBioSetup(); });
  $('bioRemoveBtn').addEventListener('click', () => {
    if (!vault || busy || !confirm(translateText("Отключить быстрый вход? Для следующего входа понадобится мастер-пароль."))) return;
    ghostAuthorize(() => {
      const removed = removeBioConfig();
      bioUi();
      toast(translateText(removed ? "Быстрая разблокировка отключена." : "Не удалось сохранить настройку."));
    });
  });
  window.addEventListener('storage', event => {
    if (event.key !== BIO_STORAGE && event.key !== null) return;
    cancelAutoRequest();
    reauthRequest?.abort();
    if (enrollment) resetBioSetup();
    bioUi();
  });
  $('createForm').addEventListener('submit',onCreate);
  $('unlockForm').addEventListener('submit',onUnlock);
  $('editorForm').addEventListener('submit',onSaveEntry);
  $('importForm').addEventListener('submit',onImport);
  $('masterForm').addEventListener('submit',onChangeMaster);
  $('lockBtn').addEventListener('click',() => lockVault());
  $('addBtn').addEventListener('click',()=>openEditor());
  $('search').addEventListener('input',renderEntries);
  $('favoritesOnly').addEventListener('change',renderEntries);
  $('idleLockSelect').value=String(idleLockMinutes());
  $('idleLockSelect').addEventListener('change',()=>{
    const n=Number($('idleLockSelect').value);
    if(!LOCK_CHOICES.includes(n))return;
    try {localStorage.setItem(LOCK_PREF,String(n));}catch {toast(translateText("Не удалось сохранить настройку."));return;}
    lastActivity=Date.now();
    toast(translateText(translateText("Настройка автоблокировки сохранена.")));
  });

  $('exportBtn').addEventListener('click',()=>openReauth('export'));
  $('saveBackupFile').addEventListener('click',savePreparedBackup);
  $('applyImport').addEventListener('click',applyRestore);
  $('verifyBackupSettings').addEventListener('click',()=>openInfinity('verifyDialog'));
  $('persistStorageBtn').addEventListener('click',requestPersistentStorage);
  $('importFile').addEventListener('change',prepareImport);
  $('changeMasterBtn').addEventListener('click',()=>openReauth('master'));
  $('clearClipBtn').addEventListener('click',async()=>{
    try {await navigator.clipboard.writeText('');toast(translateText("Буфер обмена очищен."));}
    catch {toast(translateText("Не удалось очистить буфер."));}
  });
  $('showSecret').addEventListener('click',()=>{
    const show=$('secret').type==='password';$('secret').type=show?'text':'password';
    $('showSecret').textContent=translateText(show?translateText("Скрыть"):translateText("Показать"));
    clearTimeout(ghostTimer);if(show)ghostTimer=setTimeout(maskGhost,displayTime());
  });

  $('deleteEntry').addEventListener('click',deleteEditingEntry);
  $('generateBtn').addEventListener('click',()=>{
    try {
      $('secret').value=generatePassword(Number($('length').value),$('symbols').checked);
      $('secret').type='password';$('showSecret').textContent=translateText(translateText("Показать"));
      toast(translateText("Новый пароль создан. Он ещё не изменён на сайте!"));
    } catch (e) { toast(localizedError(e)); }
  });
  for(const id of ['closeEditor','cancelEditor']) $(id).addEventListener('click',()=>{$('editor').close();$('secret').value='';});
  for(const id of ['cancelImport','dismissImport','cancelImportPreview']) $(id).addEventListener('click',()=>{pendingImport=null;restoreGrant=null;clearRestorePreview();$('importDialog').close();$('importMaster').value='';});
  for(const id of ['cancelMaster','dismissMaster']) $(id).addEventListener('click',()=>{$('masterDialog').close();$('masterNew').value='';$('masterConfirm').value='';});
  for(const dialog of [$('editor'),$('importDialog'),$('masterDialog')]) dialog.addEventListener('close',()=>{
    if (dialog.open) return;
    if (dialog === $('editor')) $('secret').value = '';
    if (dialog === $('importDialog')) $('importMaster').value = '';
    if (dialog === $('masterDialog')) $('masterNew').value = $('masterConfirm').value = '';
    if(dialog===$('importDialog')) { pendingImport = null; restoreGrant = null; clearRestorePreview(); }
    if(dialog===$('masterDialog')) masterGrant = null;
    if(dialog===$('editor')){maskGhost();for(const id of ['service','login','notes','siteUrl'])$(id).value='';}
  });
  function noteActivity() {
    const now = Date.now(), limit = idleLockMilliseconds();
    if (vault && limit && now - lastActivity >= limit) lockVault();
    lastActivity = now;
  }
  document.addEventListener('pointerdown', noteActivity, {passive:true});
  document.addEventListener('keydown', noteActivity, {passive:true});
  function suspend() {
    document.documentElement.classList.add('privacy-locked');
    lockVault(false);
  }
  function resume() {
    if (document.hidden) return;
    document.documentElement.classList.remove('privacy-locked');
    checkOtherWindow();
  }
  document.addEventListener('visibilitychange', () => document.hidden ? suspend() : resume());
  window.addEventListener('pagehide', suspend);
  window.addEventListener('pageshow', resume);
  setInterval(() => {
    const limit = idleLockMilliseconds();
    if (vault && limit && Date.now() - lastActivity >= limit) lockVault();
  }, 1000);
}
async function init() {
  if (window.top !== window.self) {
    document.body.replaceChildren();
    return;
  }
  document.documentElement.classList.remove('booting');
  attachHandlers();
  attachEmerald();
  attachDeadlines();
  attachTitan();
  attachInfinity();
  attachEvolution();
  captureStaticLanguage();
  initLanguage();
  // Version label is authored directly in index.html.
  if (!window.isSecureContext || !crypto?.subtle || !window.indexedDB) {
    $('gate').classList.add('hidden');$('unsupported').classList.remove('hidden');return;
  }
  try {
    db = await openDB();
    if ('BroadcastChannel' in window) {
      try {
        vaultChannel = new BroadcastChannel(DB_NAME);
        vaultChannel.onmessage = event => { if(event.data==='lock')lockVault(false,false);else if (event.data === 'changed') checkOtherWindow(); };
      } catch { /* The transactional check also works without a cross-window channel. */ }
    }
    const current = await readEncrypted();
    hasVault=!!current;
    showGate(current ? 'unlock' : 'create');
    bioUi();
    if(current) tryAutoBio();
  } catch(e) {
    $('gate').classList.add('hidden');
    $('unsupported').classList.remove('hidden');
    $('unsupported').append(make('p','',localizedError(e)||translateText("Локальное хранилище недоступно.")));
  }
  if('serviceWorker' in navigator) navigator.serviceWorker.register('./sw.js', {updateViaCache:'none'}).catch(()=>{});
}

// GLOBAL offline localization. User content is never translated.
const LANG_KEY = 'bastion-ui-language-v05';
let uiLanguage = 'ru';
let languageMode = 'system';
const UI_CATALOG=Object.create(null);
UI_CATALOG.ru={name:'Русский',dir:'ltr',strings:BASTION_RU_OVERRIDES};
function validLanguagePack(code,pack){
 if(!/^[a-zA-Z]{2,8}(?:-[a-zA-Z0-9]{1,8})*$/.test(code)||!pack||typeof pack.name!=='string'||!['ltr','rtl'].includes(pack.dir)||!pack.strings)return false;
 return BASTION_LOCALE_KEYS.every(k=>Object.hasOwn(pack.strings,k)&&typeof pack.strings[k]==='string'&&pack.strings[k].trim().length>0&&JSON.stringify((k.match(/\{\d+\}/g)||[]).sort())===JSON.stringify((pack.strings[k].match(/\{\d+\}/g)||[]).sort()));
}
for(const [code,pack] of Object.entries(BASTION_LOCALE_PACKS))if(validLanguagePack(code,pack))UI_CATALOG[code]=pack;
Object.freeze(UI_CATALOG);
let staticLanguageNodes=[],staticLanguageAttrs=[];
function captureStaticLanguage(){
 // Preserve implicit option values before translating their labels.
 for(const option of document.querySelectorAll('option:not([value])'))option.value=option.value;
 const w=document.createTreeWalker(document.body,NodeFilter.SHOW_TEXT);let n;while(n=w.nextNode()){if(n.parentElement&&!n.parentElement.closest('script,style,#toast'))staticLanguageNodes.push([n,n.nodeValue]);}
 for(const e of document.querySelectorAll('[placeholder],[aria-label],[title]'))for(const a of ['placeholder','aria-label','title'])if(e.hasAttribute(a))staticLanguageAttrs.push([e,a,e.getAttribute(a)]);
}
function systemLanguage(){for(const l of navigator.languages||[navigator.language||'en']){const tag=l.toLowerCase();if(Object.hasOwn(UI_CATALOG,tag))return tag;const code=tag.split('-')[0];if(Object.hasOwn(UI_CATALOG,code))return code;}return Object.hasOwn(UI_CATALOG,'en')?'en':'ru';}
function translateText(input){
 if(typeof input!=='string')return input;const pack=UI_CATALOG[uiLanguage]?.strings;
 if(pack&&Object.hasOwn(pack,input))return pack[input];
 const match=/^(\s*)([\s\S]*?)(\s*)$/.exec(input);const core=match[2];
 if(pack&&Object.hasOwn(pack,core))return match[1]+pack[core]+match[3];return input;
}
function formatText(key,args){return translateText(key).replace(/\{(\d+)\}/g,(_,i)=>String(args[Number(i)]??''));}
function localizedError(error){
 const msg=error?.message;
 if(typeof msg==='string'&&(BASTION_LOCALE_KEYS.includes(msg)||Object.values(UI_CATALOG[uiLanguage]?.strings||{}).includes(msg)))return msg;
 return translateText('Операция не выполнена. Проверь данные и повтори.');
}
function applyLanguage(lang){
 uiLanguage=Object.hasOwn(UI_CATALOG,lang)?lang:(Object.hasOwn(UI_CATALOG,'en')?'en':'ru');
 document.documentElement.lang=uiLanguage;document.documentElement.dir=UI_CATALOG[uiLanguage].dir;
 document.title=translateText('BASTION VAULT — приватный сейф');
 for(const [node,src] of staticLanguageNodes)if(node.isConnected)node.nodeValue=translateText(src);
 for(const [node,attr,src] of staticLanguageAttrs)if(node.isConnected)node.setAttribute(attr,translateText(src));
 invalidate();bioUi();$('langLabel').textContent=uiLanguage.toUpperCase();
 if(vault)renderEntries();
}
function languageSearchNames(code){let names=code;for(const locale of [uiLanguage,'en','ru'])try{names+=' '+new Intl.DisplayNames([locale],{type:'language'}).of(code);}catch{}return names.toLowerCase();}
function showLanguageSetup(){
  cancelAutoRequest();
  if(vault && busy)return;
  $('languageSetup').classList.remove('hidden');
  $('gate').classList.add('hidden');$('app').classList.add('hidden');
  $('languageSearch').value='';for(const o of $('languageSelect').options)o.hidden=false; $('languageSelect').value=uiLanguage;
 for(const id of ['languageSelect','languageSelectLabel','languageSearch','languageSearchLabel'])$(id).classList.toggle('hidden',languageMode!=='manual');
}
function initLanguage(){
  $('languageSelect').replaceChildren(...Object.entries(UI_CATALOG).map(([code,pack])=>new Option(pack.name,code)));
  let saved=null;try{saved=JSON.parse(localStorage.getItem(LANG_KEY)||'null');}catch{}
  languageMode=saved?.mode==='manual'?'manual':'system';
  applyLanguage(languageMode==='manual'?saved?.language:systemLanguage());
  $('langSettingsBtn').addEventListener('click',showLanguageSetup);
  $('changeLanguageBtn').addEventListener('click',showLanguageSetup);
  $('systemLanguageBtn').addEventListener('click',()=>{languageMode='system';$('languageSelect').classList.add('hidden');$('languageSelectLabel').classList.add('hidden');$('languageSearch').classList.add('hidden');$('languageSearchLabel').classList.add('hidden');});
  $('manualLanguageBtn').addEventListener('click',()=>{languageMode='manual';$('languageSelect').classList.remove('hidden');$('languageSelectLabel').classList.remove('hidden');$('languageSearch').classList.remove('hidden');$('languageSearchLabel').classList.remove('hidden');});
  $('languageContinueBtn').addEventListener('click',()=>{
    const lang=languageMode==='system'?systemLanguage():$('languageSelect').value;
    try{localStorage.setItem(LANG_KEY,JSON.stringify({mode:languageMode,language:lang}));}catch{}
    $('languageSetup').classList.add('hidden');
    applyLanguage(lang);
    if(vault)showApp();else {showGate(hasVault?'unlock':'create');if(hasVault)tryAutoBio();}
  });
  
}

// Emerald view helpers. User strings are always text nodes.
const glyphs={
 search:'M18 10a8 8 0 1 1-16 0 8 8 0 1 1 16 0 M16 16l6 6',
 filter:'M3 7h3m5 0h10M3 17h10m5 0h3M11 7a2.5 2.5 0 1 1-5 0 2.5 2.5 0 0 1 5 0M18 17a2.5 2.5 0 1 1-5 0 2.5 2.5 0 0 1 5 0',
 bolt:'M14 2 4 14h7l-1 8 10-13h-7Z',
 back:'M15 4 7 12l8 8', next:'M9 5l7 7-7 7',
 key:'M21 8a6 6 0 1 1-12 0 6 6 0 1 1 12 0 M11 12l-9 9h5m0-5 3 3 M16 6h.4',
 more:'M5 12h.2M12 12h.2M19 12h.2',
 lock:'M6 10h12q2 0 2 2v8q0 2-2 2H6q-2 0-2-2v-8q0-2 2-2M7 10V7a5 5 0 0 1 10 0v3',
 shield:'M12 2 3 6v5q1 7 9 11 8-4 9-11V6Z',
 clock:'M22 12a10 10 0 1 1-20 0 10 10 0 1 1 20 0M12 6v6l4 2',
 face:'M3 8V5q0-2 2-2h3m8 0h3q2 0 2 2v3m0 8v3q0 2-2 2h-3m-8 0H5q-2 0-2-2v-3M8 9v1m8-1v1m-4-1v4h-1m-3 2q4 4 8 0',
 layers:'M2 7l10-5 10 5-10 5ZM2 12l10 5 10-5M2 17l10 5 10-5',
 alert:'M10 4 2 18q-1 3 2 3h16q3 0 2-3L14 4q-2-3-4 0M12 9v5m0 3v.2',
 copy:'M5 7h9q2 0 2 2v11q0 2-2 2H5q-2 0-2-2V9q0-2 2-2ZM8 4q0-2 2-2h9q2 0 2 2v12q0 2-2 2',
 eye:'M2 12q10-16 20 0-10 16-20 0M15 12a3 3 0 1 0-6 0 3 3 0 0 0 6 0',
 plus:'M4 12h16M12 4v16', x:'M5 5l14 14M5 19 19 5',
 star:'m12 2 3 6.5 7 .9-5.2 5 .9 7.1L12 18l-6.1 3.5 1-7.1L2 9.4l7-.9Z',
 sun:'M17 12a5 5 0 1 1-10 0 5 5 0 0 1 10 0M12 2v2m0 16v2M2 12h2m16 0h2M5 5l1 1m12 12 1 1M5 19l1-1M18 6l1-1',
 globe:'M22 12a10 10 0 1 1-20 0 10 10 0 1 1 20 0M2 12h20M12 2q8 10 0 20-8-10 0-20Z',
 phone:'M7 2h10q2 0 2 2v16q0 2-2 2H7q-2 0-2-2V4q0-2 2-2M11 19h2',
 grid:'M3 3h7v7H3ZM14 3h7v7h-7ZM3 14h7v7H3ZM14 14h2m5 0v4h-7v3m5 0h2',
 trash:'M3 6h18M6 6l1 15h10l1-15M10 10v7m4-7v7M9 6V3h6v3',
 image:'M3 4h18v16H3ZM3 16l5-5 4 4 3-3 6 6M16 8h.1',
 note:'M4 3h16v13l-5 5H4ZM15 21v-6h5M8 8h8m-8 4h5',
 save:'M12 2v13m-5-5 5 5 5-5M4 16v5h16v-5',
 restore:'M12 16V3m-5 5 5-5 5 5M4 16v5h16v-5',
 refresh:'M3 10a9 9 0 0 1 16-4l2 2m0-5v5h-5m5 6a9 9 0 0 1-16 4l-2-2m0 5v-5h5',
 link:'M8 16l8-8M9 8l4-4a5 5 0 1 1 7 7l-4 4m-1 1-4 4a5 5 0 1 1-7-7l4-4',
 calendar:'M3 5h18v16H3ZM3 10h18M8 3v4m8-4v4M8 14h2m4 0h2m-8 3h2',
 info:'M22 12a10 10 0 1 1-20 0 10 10 0 1 1 20 0M12 16v-5h-1m1-4v.2'
};
function icon(name,extra=''){
 const svg=document.createElementNS('http://www.w3.org/2000/svg','svg');
 for(const [k,v] of Object.entries({viewBox:'0 0 24 24',fill:'none',stroke:'currentColor','stroke-linecap':'round','stroke-linejoin':'round','aria-hidden':'true',class:'icon '+extra}))svg.setAttribute(k,v);
 const path=document.createElementNS(svg.namespaceURI,'path');
 path.setAttribute('d',glyphs[name]);
 if(name==='more')path.setAttribute('stroke-width','4');
 svg.append(path);
 return svg;
}
function tool(name,label,action){
 const button=make('button');
 button.type='button';
 button.setAttribute('aria-label',translateText(label));
 button.append(icon(name)); button.onclick=action;return button;
}
let searchIndex=null, auditIndex=null, selectedId=null, viewTimer, phrase=false, historyFor=null;
let pageName='vault',pageStack=[],dateStamp='';
const day=86400000;
function today(){
 const d=new Date();return new Date(+d-d.getTimezoneOffset()*60000).toISOString().slice(0,10);
}
const prefs=()=>vault?.preferences||{};
const strict=()=>!!prefs().strictMode;
const conceal=()=>strict()||!!prefs().hideLogins;
const displayTime=()=>1000*(strict()?5:(prefs().revealTime||15));
function tile(e,big=false){
 const index=e.tint || String((e.service.codePointAt(0)||0)%5);
 const el=make('span','tile t'+index,getInitial(e.service));
 el.setAttribute('aria-hidden','true');return el;
}
function invalidate(){
 searchIndex=null;auditIndex=null;
}
function inspectEntries(){
 if(auditIndex)return auditIndex;
 const weak=new Set(),reuse=new Set(),duplicates=new Set(),passwords=new Map(),identities=new Map();
 function repeat(map,k,set,id){
  if(map.has(k)){set.add(map.get(k));set.add(id);}
  else map.set(k,id);
 }
 for(const e of vault.entries){
  repeat(identities,entryIdentity(e),duplicates,e.id);
  if(e.kind && !['login','wifi'].includes(e.kind))continue;
  const p=e.password;
  if(Array.from(p).length<14 || new Set(p).size<5 || /^(password|qwerty|123456|пароль)[\d!@.]*$/iu.test(p))weak.add(e.id);
  if(p)repeat(passwords,p,reuse,e.id);
 }
 return auditIndex={weak,reuse,duplicates};
}
function renderAudit(){
 for(const [k,s] of Object.entries(inspectEntries()))$(k+'Count').textContent=String(s.size);
 $('idleState').textContent=idleLockMinutes()?idleLockMinutes()+' '+translateText('мин'):translateText('Фон');
 bioUi();
}
function resetFilters(){
 $('search').value='';$('favoritesOnly').checked=false;
 $('vaultKindFilter').value='all';$('smart').value='all';$('folder').value='';
}
function indexEntries(){
 const collator=new Intl.Collator(uiLanguage,{sensitivity:'base',numeric:true});
 const source=vault.entries.map(e=>({e,needle:[e.service,e.ghost||strict()?'':e.login,e.ghost||strict()?'':e.url].join(' ').toLowerCase()}));
 const rank=e=>(e.pin?2:0)+(e.favorite?1:0);
 source.sort((a,b)=>rank(b.e)-rank(a.e)||collator.compare(a.e.service,b.e.service));
 const categories=[...new Set(vault.entries.map(e=>e.category).filter(Boolean))].sort(collator.compare);
 const folder=$('folder'),was=folder.value;
 folder.replaceChildren(new Option(translateText('Все категории'),''));
 $('folders').replaceChildren();
 for(const group of categories){
  folder.add(new Option(group,group));
  $('folders').append(new Option(group,group));
 }
 if(categories.includes(was))folder.value=was;
 return source;
}
function recordButton(e,subtitle){
 const btn=make('button','record');
 const body=make('span','meta');
 const hint=e.ghost||conceal()?translateText(EVO_KINDS[e.kind||'login'][0]):e.login||translateText(EVO_KINDS[e.kind||'login'][0]);
 body.append(make('strong','',e.service),make('small','',subtitle||hint));
 btn.append(tile(e),body);
 if(e.favorite||e.pin||e.ghost)btn.append(icon(e.ghost?'lock':'star','pin'));
 btn.append(icon('next','end'));btn.onclick=()=>openDetail(e.id);
 return btn;
}
function renderEntries(){
 if(!vault)return;
 if(!searchIndex)searchIndex=indexEntries();
 const root=$('entryList'),q=$('search').value.toLowerCase().trim(),fav=$('favoritesOnly').checked;
 const kind=$('vaultKindFilter').value,folder=$('folder').value,smart=$('smart').value,now=today();
 const filtered=!!(q||fav||kind!=='all'||folder||smart!=='all');
 $('filters').classList.toggle('active',filtered);
 $('clearFilters').classList.toggle('hidden',!filtered);
 const labels={weak:'Короткие или простые пароли. Замени их на сайте.',reuse:'Выбери уникальный пароль для каждого сайта.',duplicates:'Совпадают сайт и логин. Сравни записи перед объединением.'};
 const tip=labels[smart];
 const matches=tip?inspectEntries()[smart]:null;
 const hits=searchIndex.filter(({e,needle})=>
  (!q||needle.includes(q))&&(!fav||e.favorite)&&(kind==='all'||(e.kind||'login')===kind)&&
  (!folder||folder===e.category)&&(!matches||matches.has(e.id))&&
  (smart!=='due'||(e.due&&e.due<=now))&&
  (smart!=='recent'||new Date(e.updatedAt||e.createdAt).getTime()>=Date.now()-day*7));
 root.replaceChildren();
 if(tip)root.append(make('p','pad',translateText(tip)));
 if(!hits.length){
  const box=make('div','empty');
  box.append(icon(filtered?'search':'shield'),make('strong','',translateText(filtered?'Ничего не найдено':'Здесь появятся твои аккаунты')),
   make('span','',translateText(filtered?'Попробуй другой запрос.':'Добавь первую запись. Она будет зашифрована на устройстве.')));
  root.append(box);
 }
 let pos=0;
 function more(){
  const fragment=document.createDocumentFragment(),end=Math.min(pos+50,hits.length);
  for(;pos<end;pos++)fragment.append(recordButton(hits[pos].e));
  root.append(fragment);
  if(pos<hits.length){
   const b=infButton(translateText('Показать ещё')+' · '+(hits.length-pos),()=>{b.remove();more();},'ghost full');root.append(b);
  }
 }
 more();
 refreshReminders();
}
function secretField(label,text,secret=false,copy=false){
 const line=make('div','field'),body=make('div'),value=make('span','',secret?'••••••••••••':text);
 body.append(make('small','',translateText(label)),value);line.append(body);
 if(secret){
  const eye=tool('eye','Показать',()=>{
   const visible=eye.getAttribute('aria-pressed')==='true';
   const hide=()=>{value.textContent='••••••••••••';eye.setAttribute('aria-pressed','false');eye.setAttribute('aria-label',translateText('Показать'));};
   if(visible){hide();return;}
   value.textContent=text;eye.setAttribute('aria-pressed','true');eye.setAttribute('aria-label',translateText('Скрыть'));
   setTimeout(hide,displayTime());
  });
  line.append(eye);
 }
 if(copy)line.append(tool('copy','Копировать',()=>copyToClipboard(text,translateText(label))));
 return line;
}
function showFields(root,e){
 const labels=EVO_KINDS[e.kind||'login'];
 root.replaceChildren();
 if(e.url)root.append(secretField('Сайт',e.url));
 if(e.login)root.append(secretField(labels[1],e.login,false,true));
 if(e.password)root.append(secretField(labels[2],e.password,true));
 if(e.notes)root.append(secretField(labels[3],e.notes,true,true));
 if(e.category)root.append(secretField('Категория',e.category));
 if(e.due)root.append(secretField('Напоминание',e.due));
}
function openDetail(id,ok=false){
 if(!vault||busy)return;
 if(!ok&&protectedEntry(id))return ghostAuthorize(()=>openDetail(id,true));
 const e=vault.entries.find(x=>x.id===id);if(!e)return;
 selectedId=id;
 const identity=$('identity'),title=make('h2','',e.service);
 const star=tool('star',e.favorite?'Убрать из избранного':'В избранное',async()=>{
  if(busy)return;
  await toggleFavorite(id);
  if(vault && $('detail').open && selectedId===id)openDetail(id,true);
 });
 star.classList.toggle('accent',!!e.favorite);
 star.setAttribute('aria-pressed',String(!!e.favorite));
 const name=make('div','name-row');name.append(title,star);
 identity.replaceChildren(tile(e),name);
 showFields($('fields'),e);
 const copy=$('detailCopy');
 copy.replaceChildren(icon('copy'),document.createTextNode(translateText(e.password?'Скопировать пароль':'Копировать текст')));
 copy.classList.toggle('hidden',!e.password&&!e.notes);
 $('detailOne').classList.toggle('hidden',!!e.kind&&e.kind!=='login');
 if(!$('detail').open)$('detail').showModal();
}
function clearDetail(){
 selectedId=null;$('identity').replaceChildren();$('fields').replaceChildren();
}
function clearEmerald(){
 clearDeadlines();
 stopWorker();
 try {pendingTx?.abort();}catch{}
 invalidate();pageStack=[];historyFor=null;clearDetail();
 for(const d of document.querySelectorAll('dialog[open]'))d.close();
 for(const id of ['eventsList','trashList','past','folders','folder','lastBackup','reminder','weakCount','reuseCount','duplicatesCount','eventsCount'])$(id).replaceChildren();
 for(const id of ['due','category','importFile'])$(id).value='';
 resetFilters();
 $('brand').classList.remove('hidden');$('backPage').classList.add('hidden');
 $('langSettingsBtn').classList.remove('hidden');$('reminder').classList.add('hidden');
}
function refreshReminders(){
 if(!vault)return;
 const now=today(),due=vault.entries.filter(e=>e.due&&e.due<=now).length;
 dateStamp=now;
 const last=backupProofState?.at||0,days=prefs().backupDays??7;
 const copyDue=!!(days&&vault.entries.length&&(last?Date.now()-last>=days*day:Date.now()-Number(vault.started||0)>=days*day));
 const msg=due?translateText('Напоминания')+' · '+due:copyDue?translateText('Пора создать резервную копию'):'';
 $('eventsCount').textContent=due?String(due):'';
 $('reminder').textContent=msg;$('reminder').classList.toggle('hidden',!msg);
 $('lastBackup').textContent=last?translateText('Последняя проверка')+' · '+new Date(last).toLocaleDateString(uiLanguage):translateText('Нет проверенной копии на этом устройстве');
}
function renderEvents(){
 const root=$('eventsList');root.replaceChildren();
 for(const e of vault.entries.filter(e=>e.due).sort((a,b)=>a.due.localeCompare(b.due)))root.append(recordButton(e,e.due));
 if(!root.childElementCount)root.append(make('p','pad',translateText('Нет напоминаний')));
}
function renderTrash(){
 const root=$('trashList');root.replaceChildren();
 $('trashDays').value=String(prefs().trashDays||30);
 for(const row of liveTrash(vault)){
  const card=make('article','titan-card'),{entry,at,tid}=row;
  const remove=async restore=>{
   if(!vault||busy||!liveTrash(vault).some(t=>t.tid===tid))return;
   const next={...vault,trash:liveTrash(vault).filter(t=>t.tid!==tid)};
   if(restore){
    const conflict=vault.entries.some(e=>e.id===entry.id);
    next.entries=[...vault.entries,{...entry,id:conflict?crypto.randomUUID():entry.id,updatedAt:new Date().toISOString()}];
   }else{
    if(!confirm(translateText('Окончательно удалить из корзины и истории? Внешние копии не изменятся.')))return;
    if(!vault.entries.some(e=>e.id===entry.id))next.history=(vault.history||[]).filter(h=>h.entry.id!==entry.id);
   }
   if(await evoSave(next,translateText('Готово')))renderTrash();
  };
  card.append(make('strong','',entry.service),make('span','titan-muted',new Date(at).toLocaleDateString(uiLanguage)),
   infButton(translateText('Восстановить'),()=>ghostAuthorize(()=>remove(true))),
   infButton(translateText('Удалить навсегда'),()=>ghostAuthorize(()=>remove(false)),'danger'));
  root.append(card);
 }
 if(!root.childElementCount)root.append(make('p','',translateText('Корзина пуста')));
}
function readPrefs(){
 for(const id of ['hideLogins','strictMode'])$(id).checked=!!prefs()[id];
 $('hideLogins').disabled=strict();if(strict())$('hideLogins').checked=true;
 $('revealTime').value=String(prefs().revealTime||15);
 $('backupDays').value=String(prefs().backupDays??7);
 $('trashDays').value=String(prefs().trashDays||30);
 $('idleLockSelect').value=String(idleLockMinutes());
 $('idleLockSelect').disabled=strict();
}
async function setPreference(id,value){
 if(!vault||busy){if(vault)readPrefs();return;}
 await evoSave({...vault,preferences:{...prefs(),[id]:value}},translateText('Настройка сохранена.'));
 if(!vault)return;
 readPrefs();if(id==='trashDays')renderTrash();
}
function selectTab(tab,returning=false){
 if(!vault||!$(tab+'Page'))return;
 const rootTabs=['vault','generator','audit','settings'];
 const root=rootTabs.includes(tab);
 if(root)pageStack=[];
 else if(!returning && tab!==pageName)pageStack.push(pageName);
 pageName=tab;
 for(const el of document.querySelectorAll('#app>.tab-page'))el.classList.toggle('hidden',el.id!==tab+'Page');
 $('backPage').classList.toggle('hidden',root);$('brand').classList.toggle('hidden',!root);
 $('langSettingsBtn').classList.add('hidden');
 const section=root?tab:(['face','lock','privacy'].includes(tab)?'audit':'settings');
 for(const b of document.querySelectorAll('#bottomNav button')){
  b.classList.toggle('active',b.dataset.tab===section);b.setAttribute('aria-current',b.dataset.tab===section?'page':'false');
 }
 if(tab!=='auth'){$('totpList').replaceChildren();++totpGeneration;}
 if(tab!=='generator')$('generatedOutput').value='';
 if(tab==='generator'&&!$('generatedOutput').value)generateStandalonePassword();
 if(tab==='auth')renderTotp();
 if(tab==='connect')renderConnect();
 if(tab==='audit')renderAudit();
 if(tab==='face')bioUi();
 if(tab==='backup')refreshBackupStatus();
 if(tab==='deadlines')renderDeadlines();
 if(tab==='vault')$('deadlineHomeLabel').textContent=(vault.deadlines||[]).length?'Сроки и подписки · '+vault.deadlines.length:'Сроки и подписки';
 if(tab!=='deadlines')$('deadlineList').replaceChildren();
 if(tab==='about'){
  refreshStorageStatus();
  $('offlineStatus').textContent=translateText(navigator.serviceWorker?.controller?'Автономная оболочка активна':'Автономный режим пока не подтверждён');
 }
 if(tab==='events')renderEvents();else $('eventsList').replaceChildren();
 if(tab==='trash')renderTrash();else $('trashList').replaceChildren();
 if(tab==='vault')renderEntries();else refreshReminders();
 readPrefs();window.scrollTo(0,0);
}
function pickSmart(name){
 resetFilters();$('smart').value=name;selectTab('vault');
}
const phraseWords=('able acorn actor amber anchor angel apple april aqua arch arrow atlas autumn bacon badge bamboo bay beach bell berry bird blade blue boat bold book box brass bread brick bridge brook brown brush bubble cable cactus cake calm camel camp candle candy cargo cave cedar chair charm cherry chess clay clear cliff cloud coast cocoa coin coral crane cream crown cube dance dawn delta desert diamond door dream drum duck eagle earth east echo ember field fire fish flare flower fog forest fox frost garden gem glass gold grape grass green grove harbor heart hill honey house ice island jade jazz jewel kite lake lamp leaf light lime lion lotus magic maple march marble meadow mint moon moss mountain navy north ocean olive orange owl paper park peach pearl pine planet plum pond rain raven red reef rice river road rock rose ruby salt sand sea shadow sky snow song south spark spring star stone storm sun swift tea tiger tree tulip velvet wave west wind wing wood yellow zen').split(' ');
function generateStandalonePassword(){
 const out=$('generatedOutput');out.value='';
 try{
  const opts=['lower','upper','digits','generatedSymbols'].map(id=>$(id).checked);
  if(!phrase&&!opts.some(Boolean))return toast(translateText('Выбери набор символов.'));
  const existing=new Set(vault.entries.map(e=>e.password));
  for(let i=0;i<8;i++){
   const result=phrase?Array.from({length:Number($('wordCount').value)},()=>phraseWords[randomIndex(phraseWords.length)]).join($('separator').value)
    :generatePassword(Number($('generatedLength').value),opts[3],opts);
   if(!existing.has(result)){out.value=result;return;}
  }
 }catch{}
 toast(translateText('Не удалось создать пароль.'));
}
function setMode(mode){
 phrase=mode;
 $('passwordOptions').classList.toggle('hidden',phrase);$('phraseOptions').classList.toggle('hidden',!phrase);
 $('passwordMode').setAttribute('aria-pressed',String(!phrase));$('phraseMode').setAttribute('aria-pressed',String(phrase));
 generateStandalonePassword();
}
function theme(mode){
 if(!['dark','light','system'].includes(mode))mode='dark';
 const light=mode==='light'||mode==='system'&&matchMedia('(prefers-color-scheme: light)').matches;
 document.documentElement.classList.toggle('light',light);
 document.querySelector('meta[name=theme-color]').content=light?'#f4f9fa':'#050B09';
 for(const el of document.querySelectorAll('[name=theme]'))el.checked=el.value===mode;
}
function attachEmerald(){
 for(const b of document.querySelectorAll('[data-icon]')){
  b.prepend(icon(b.dataset.icon));
  if(b.classList.contains('line'))b.append(icon('next','end'));
 }
 for(const b of document.querySelectorAll('[data-close]'))b.onclick=()=>b.closest('dialog').close();
 for(const d of document.querySelectorAll('dialog'))d.addEventListener('close',()=>{
  if(!d.open&&d.contains($('toast')))document.querySelector('main').append($('toast'));
 });
 let mode='dark';try{mode=localStorage.getItem('bastion-theme')||mode;}catch{}
 theme(mode);
 for(const el of document.querySelectorAll('[name=theme]'))el.onchange=()=>{
  mode=el.value;theme(mode);try{localStorage.setItem('bastion-theme',mode);}catch{}
 };
 matchMedia('(prefers-color-scheme: light)').addEventListener('change',()=>theme(mode));
 $('backPage').onclick=()=>selectTab(pageStack.pop()||'settings',true);
 $('lockNow').onclick=()=>lockVault();
 $('filters').onclick=()=>$('filterDialog').showModal();
 for(const id of ['folder','smart','vaultKindFilter'])$(id).onchange=renderEntries;
 $('clearFilters').onclick=()=>{resetFilters();renderEntries();};
 $('openNotes').onclick=()=>{resetFilters();$('vaultKindFilter').value='note';selectTab('vault');};
 for(const id of ['weak','reuse','duplicates'])$(id).onclick=()=>pickSmart(id);
 $('detail').onclose=()=>{if(!$('detail').open)clearDetail();};
 $('version').onclose=()=>$('past').replaceChildren();
 $('detailCopy').onclick=()=>{
  const e=vault?.entries.find(x=>x.id===selectedId);
  if(e)copyToClipboard(e.password||e.notes,translateText(e.password?'Пароль':'Текст'));
 };
 $('editItem').onclick=()=>{if(!busy){$('detail').close();openEditor(selectedId,true);}};
 $('detailHistory').onclick=()=>{if(!busy)showHistory(selectedId);};
 $('detailOne').onclick=()=>openOne(selectedId,true);
 $('passwordMode').onclick=()=>setMode(false);$('phraseMode').onclick=()=>setMode(true);
 $('generatedLength').onchange=generateStandalonePassword;
 for(const id of ['lower','upper','digits','generatedSymbols','wordCount','separator'])$(id).onchange=generateStandalonePassword;
 $('useGenerated').onclick=()=>{
  if(!vault||busy||!$('generatedOutput').value)return;
  openEditor();$('secret').value=$('generatedOutput').value;
 };
 for(const id of ['hideLogins','strictMode','revealTime','trashDays','backupDays'])$(id).onchange=()=>{
  const v=$(id).type==='checkbox'?$(id).checked:Number($(id).value);
  if((id==='strictMode'&&!v)||(id==='trashDays'&&v<(prefs().trashDays||30))){
   readPrefs();
   ghostAuthorize(()=>{if(id!=='trashDays'||confirm(translateText('Удалить записи с истёкшим сроком?')))setPreference(id,v);});
  }else setPreference(id,v);
 };
 $('emptyRestore').onclick=()=>$('importFile').click();
 $('restoreFile').onclick=()=>{
  if(!verifiedBackup||verifiedBackup!==envelope)return toast(translateText('Сначала сохрани и проверь актуальную копию текущего сейфа в этом сеансе.'));
  $('importFile').click();
 };
 $('homeOne').onclick=onePicker;
 $('onePickerClose').onclick=()=>$('onePicker').close();
 $('onePicker').addEventListener('close',()=>$('onePickerList').replaceChildren());
 $('autoBioPref').checked=autoBioEnabled();
 $('autoBioPref').onchange=()=>{try{localStorage.setItem(AUTO_BIO_KEY,$('autoBioPref').checked?'on':'off');}catch{$('autoBioPref').checked=autoBioEnabled();}};
 $('cancelAutoBio').onclick=cancelAutoRequest;
 $('unlockMaster').addEventListener('focus',cancelAutoRequest);
 $('languageSearch').addEventListener('input',()=>{
  const q=$('languageSearch').value.trim().toLowerCase();
  for(const o of $('languageSelect').options)o.hidden=!!q&&!o.textContent.toLowerCase().includes(q)&&!o.value.includes(q)&&!languageSearchNames(o.value).includes(q);
  const found=[...$('languageSelect').options].find(o=>!o.hidden);if(found)$('languageSelect').value=found.value;
 });
 window.addEventListener('storage',e=>{
  if(e.key==='bastion-emerald-lock')lockVault(false,false);
  if(e.key===LOCK_PREF&&vault)readPrefs();
 });
 document.addEventListener('visibilitychange',()=>{if(!document.hidden&&!autoBioAttempted)tryAutoBio();});
}

// TITAN: TOTP RFC 4226/6238, account guides, and local device verification.
const B32='ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
function decodeBase32(input){
  const raw=String(input).toUpperCase().replace(/[\s-]/g,'').replace(/=+$/,'');
  if(raw.length<16||raw.length>256||!/^[A-Z2-7]+$/.test(raw))throw new Error(translateText("Нужен ключ Base32 (буквы A–Z и цифры 2–7), от 16 символов."));
  let bits=0,n=0,out=[];for(const ch of raw){n=(n<<5)|B32.indexOf(ch);bits+=5;if(bits>=8){bits-=8;out.push((n>>bits)&255);}}
  if(bits>=5||(bits&&((n&((1<<bits)-1))!==0)))throw new Error(translateText("Ключ неполный или повреждён."));
  return Uint8Array.from(out);
}
function parseTotp(input){
  let secret=input.trim(),name='',algorithm='SHA-1',digits=6,period=30;
  if(/^otpauth:/i.test(secret)){
    const u=new URL(secret);if(u.protocol!=='otpauth:'||u.hostname!=='totp')throw new Error(translateText("Поддерживаются только коды TOTP, не HOTP."));
    for(const param of ['secret','algorithm','digits','period'])if(u.searchParams.getAll(param).length>1)throw new Error(translateText("Повторяющиеся параметры QR."));
    name=decodeURIComponent(u.pathname.slice(1)).slice(0,100);secret=u.searchParams.get('secret')||'';
    const a=(u.searchParams.get('algorithm')||'SHA1').toUpperCase().replace('-','');algorithm=({SHA1:'SHA-1',SHA256:'SHA-256',SHA512:'SHA-512'})[a];
    digits=Number(u.searchParams.get('digits')||6);period=Number(u.searchParams.get('period')||30);
  }
  secret=secret.toUpperCase().replace(/[\s-]/g,'').replace(/=+$/,'');decodeBase32(secret);
  if(!['SHA-1','SHA-256','SHA-512'].includes(algorithm)||![6,8].includes(digits)||!Number.isInteger(period)||period<15||period>120)throw new Error(translateText("Неподдерживаемые параметры TOTP."));
  return {secret,name,algorithm,digits,period};
}
function validTotp(t){try{return !!t&&validId(t.id)&&(t.ghost===undefined||typeof t.ghost==='boolean')&&typeof t.name==='string'&&t.name.length>0&&t.name.length<=100&&typeof t.secret==='string'&&t.secret.length<=256&&decodeBase32(t.secret).length>=10&&['SHA-1','SHA-256','SHA-512'].includes(t.algorithm)&&[6,8].includes(t.digits)&&Number.isInteger(t.period)&&t.period>=15&&t.period<=120&&typeof t.entryId==='string'&&t.entryId.length<=70;}catch{return false;}}
async function totpCode(t,seconds=Math.floor(Date.now()/1000)){
  const counter=new ArrayBuffer(8);new DataView(counter).setBigUint64(0,BigInt(Math.floor(seconds/t.period)));
  const k=await crypto.subtle.importKey('raw',decodeBase32(t.secret),{name:'HMAC',hash:t.algorithm},false,['sign']);
  const bytes=new Uint8Array(await crypto.subtle.sign('HMAC',k,counter));const o=bytes[bytes.length-1]&15;
  const n=((bytes[o]&127)<<24)|(bytes[o+1]<<16)|(bytes[o+2]<<8)|bytes[o+3];return String(n%10**t.digits).padStart(t.digits,'0');
}
let totpGeneration=0,qrStream=null,qrTimer=null,qrGeneration=0,pilotStep=0,pilotMode='auth',pilotActive=false;
function stopQr(){++qrGeneration;clearTimeout(qrTimer);qrTimer=null;if(qrStream){qrStream.getTracks().forEach(t=>t.stop());qrStream=null;}$('qrVideo').srcObject=null;$('qrVideo').classList.add('hidden');}
function clearTotpForm(){stopQr();$('totpForm').reset();$('totpEntry').replaceChildren();$('pilotInline').classList.add('hidden');document.querySelectorAll('.pilot-highlight').forEach(n=>n.classList.remove('pilot-highlight'));}
function clearTitan(){clearEditorPilot();clearSettingsPilot();clearReauth();++totpGeneration;stopQr();for(const id of ['totpDialog','pilotDialog'])if($(id).open)$(id).close();clearTotpForm();$('totpList').replaceChildren();$('connectList').replaceChildren();pilotActive=false;}
function openTotp(name='',guide=false){if(!vault||busy)return;clearTotpForm();$('totpName').value=name;const select=$('totpEntry');select.add(new Option(translateText("Без связи"),''));for (const e of vault.entries) select.add(new Option(e.ghost||conceal() ? e.service : e.service + ' — ' + e.login, e.id));$('totpDialog').showModal();pilotActive=guide;if(guide)pilotHint();}
function pilotHint(){if(!pilotActive||!$('totpDialog').open)return;const n=$('totpName'),s=$('totpSecret');document.querySelectorAll('.pilot-highlight').forEach(x=>x.classList.remove('pilot-highlight'));let field=n,msg=translateText("1. Введи название аккаунта в подсвеченное поле.");if(n.value.trim()){field=s;msg=translateText("2. Вставь секретный ключ из настроек сервиса. Для QR нажми «Прочитать QR с фото» или «Сканировать камерой».");try{parseTotp(s.value);field=$('totpSave');msg=translateText("3. Ключ распознан. При желании выбери запись сейфа, затем нажми «Сохранить 2FA».");}catch{}}field.classList.add('pilot-highlight');$('pilotInline').textContent=msg;$('pilotInline').classList.remove('hidden');}
async function saveTotp(e){e.preventDefault();if(!vault||busy)return;let t;try{t=parseTotp($('totpSecret').value);t.name=$('totpName').value.trim()||t.name;if(!t.name)throw new Error(translateText("Введи название аккаунта."));t.id=crypto.randomUUID();t.entryId=$('totpEntry').value;if(!validTotp(t))throw new Error(translateText("Проверь поля."));if((vault.totp||[]).length>=2000)throw new Error(translateText("Достигнут лимит кодов."));}catch(err){return toast(localizedError(err));}
  setBusy(true,$('totpSave'));try{await persistVault({...vault,totp:[...(vault.totp||[]),t]});$('totpDialog').close();clearTotpForm();pilotActive=false;if(vault){selectTab('auth');toast(translateText("Код сохранён. Введи его в исходном сервисе для подтверждения."));}}catch(err){toast(localizedError(err)||translateText("Ошибка сохранения."));}finally{setBusy(false,$('totpSave'));}}
function protectedCode(code) {
  if(strict())return true; if (code.ghost || !code.entryId) return !!code.ghost;
  const owner = vault?.entries.find(entry => entry.id === code.entryId);
  return !owner || !!owner.ghost;
}
async function copyProtectedCode(id) {
  if (!vault || document.hidden) return;
  const current = vault.totp?.find(code => code.id === id);
  if (!current) return;
  const generation = sessionGeneration;
  try {
    if (window.ClipboardItem && navigator.clipboard?.write) {
      // Start clipboard access during the user's gesture. Resolve the TOTP only in the same session.
      const text = totpCode(current).then(value => {
        requireSession(generation);
        return new Blob([value], {type:'text/plain'});
      });
      await navigator.clipboard.write([new ClipboardItem({'text/plain':text})]);
      if (activeSession(generation)) toast(formatText("{0} скопирован. Буфер обмена доступен другим приложениям.",[translateText("Код 2FA")]));
    } else {
      const value = await totpCode(current);
      if (activeSession(generation)) await copyToClipboard(value, translateText("Код 2FA"));
    }
  } catch { if (activeSession(generation)) toast(translateText("Не удалось завершить действие. Проверь буфер и повтори.")); }
}
async function removeTotp(id) {
  if (!vault || busy || !confirm(translateText("Удалить код только из BASTION? Сначала убедись, что есть другой способ входа в аккаунт."))) return;
  setBusy(true);
  try {
    await persistVault({...vault,totp:vault.totp.filter(code => code.id !== id)});
    renderTotp();
  } catch (error) { toast(localizedError(error)); }
  finally { setBusy(false); }
}
function renderTotp() {
  const list = $('totpList');
  ++totpGeneration;
  list.replaceChildren();
  if (!vault) return;
  const entries = vault.totp || [];
  if (!entries.length) {
    list.append(make('div','empty',translateText("Пока нет кодов. Нажми «Добавить код 2FA» или запусти помощника.")));
    return;
  }
  for (const t of entries) {
    const card=make('article','titan-card'), code=make('div','titan-code','••• •••');
    code.dataset.totpId=t.id;
    const progress=make('progress','titan-time'), time=make('span','titan-muted');
    progress.max=t.period; progress.value=0; time.dataset.totpTime=t.id;
    const copy=infButton(translateText("Копировать"), () => {
      if (!vault || document.hidden) return;
      if (protectedCode(t)) return ghostAuthorize(() => copyProtectedCode(t.id));
      if (code.dataset.code && code.dataset.slot === String(Math.floor(Date.now()/1000/t.period)))
        copyToClipboard(code.dataset.code,translateText("Код 2FA"));
      else toast(translateText("Код обновляется. Нажми ещё раз."));
    });
    const remove=infButton(translateText("Удалить"), () => {
      if (protectedCode(t)) ghostAuthorize(() => removeTotp(t.id));
      else removeTotp(t.id);
    }, 'ghost');
    const linked=vault.entries.find(entry=>entry.id===t.entryId), actions=make('div','titan-actions');
    actions.append(copy,remove);
    card.append(make('strong','',t.name),make('span','titan-muted',linked ? translateText("Связь: ")+linked.service : translateText("Одноразовый код")),code,progress,time,actions);
    list.append(card);
  }
  refreshTotp();
}
async function refreshTotp(){if(!vault||document.hidden||$('authPage').classList.contains('hidden'))return;const generation=totpGeneration;const now=Math.floor(Date.now()/1000);for(const node of $('totpList').querySelectorAll('[data-totp-id]')){const t=vault?.totp?.find(x=>x.id===node.dataset.totpId);if(!t)return;if(protectedCode(t)){node.textContent=translateText("Скрыт");delete node.dataset.code;delete node.dataset.slot;continue;}const slot=String(Math.floor(now/t.period));const left=t.period-now%t.period;node.nextElementSibling.value=left;node.nextElementSibling.nextElementSibling.textContent=translateText("Обновление через ")+left+translateText(" сек.");if(node.dataset.slot===slot)continue;try{const code=await totpCode(t,now);if(!vault||document.hidden||generation!==totpGeneration)return;node.textContent=code.slice(0,Math.ceil(code.length/2))+' '+code.slice(Math.ceil(code.length/2));node.dataset.code=code;node.dataset.slot=slot;}catch{node.textContent=translateText("Ошибка");}}}
function acceptQr(raw){const parsed=parseTotp(raw);$('totpSecret').value=raw;if(parsed.name)$('totpName').value=parsed.name;$('qrStatus').textContent=translateText("QR распознан. Проверь название и сохрани код.");pilotHint();stopQr();}
async function photoQr(file){if(!vault||!file||file.size>15e6)return toast(translateText("Выбери изображение до 15 МБ."));const generation=++qrGeneration;let bitmap;try{bitmap=await createImageBitmap(file);if(bitmap.width*bitmap.height>25e6)throw new Error(translateText("Изображение слишком большое."));let raw;if(window.BarcodeDetector){try{const results=await new BarcodeDetector({formats:['qr_code']}).detect(bitmap);if(results.length===1)raw=results[0].rawValue;}catch{}}if(!raw&&typeof decodeCleanQR==='function')raw=decodeCleanQR(bitmap);if(!raw)throw new Error(translateText("QR не распознан. Обрежь скриншот до одного QR с белой рамкой или вставь ключ вручную."));if(vault&&$('totpDialog').open&&generation===qrGeneration)acceptQr(raw);}catch(e){if(generation===qrGeneration)$('qrStatus').textContent=localizedError(e);}finally{bitmap?.close();}}
async function cameraQr(){if(!vault||!$('totpDialog').open)return;stopQr();const generation=qrGeneration;if(!window.BarcodeDetector||!navigator.mediaDevices?.getUserMedia){$('qrStatus').textContent=translateText("Камера-сканер не поддерживается браузером. Сделай скриншот QR, загрузи фото или вставь ключ вручную.");return;}try{const stream=await navigator.mediaDevices.getUserMedia({video:{facingMode:{ideal:'environment'}},audio:false});if(generation!==qrGeneration||!vault||!$('totpDialog').open){stream.getTracks().forEach(t=>t.stop());return;}qrStream=stream;const video=$('qrVideo');video.srcObject=stream;video.classList.remove('hidden');await video.play();const detector=new BarcodeDetector({formats:['qr_code']});async function scan(){if(generation!==qrGeneration||!vault)return;try{const results=await detector.detect(video);if(generation!==qrGeneration)return;if(results.length===1){acceptQr(results[0].rawValue);return;}}catch(e){if(generation===qrGeneration){stopQr();$('qrStatus').textContent=translateText("Не удалось распознать QR. Используй фото или ключ.");}return;}qrTimer=setTimeout(scan,250);}scan();}catch(e){if(generation===qrGeneration){stopQr();$('qrStatus').textContent=translateText("Камера недоступна. Проверь разрешения или вставь ключ вручную.");}}}
const SERVICES=[{name:'Google',url:'https://myaccount.google.com/security',auth:true,path:'Безопасность → Двухэтапная аутентификация → Authenticator.'},{name:'Instagram',url:'https://www.instagram.com/',auth:true,path:'Профиль → меню → Центр аккаунтов → Пароль и безопасность → Двухфакторная аутентификация → Приложение для аутентификации.'},{name:'VK',url:'https://id.vk.com/',auth:true,path:'VK ID → Безопасность и вход → Двухфакторная аутентификация. Если есть вариант приложения-аутентификатора, выбери его.'},{name:'Telegram',url:'https://telegram.org/',auth:false,path:'В приложении Telegram: Настройки → Конфиденциальность → Двухэтапная аутентификация. Настрой дополнительный пароль и почту восстановления; входные коды Telegram не являются TOTP.'},{name:'GitHub',url:'https://github.com/settings/security',auth:true,path:'Settings → Password and authentication → Two-factor authentication → Authenticator app.'},{name:'Apple Account',url:'https://account.apple.com/',auth:false,path:'В настройках iPhone: Apple Account → Вход и безопасность → Двухфакторная аутентификация. Apple использует доверенные устройства, а не обычный TOTP.'}];
function renderConnect(){const list=$('connectList');list.replaceChildren();if(!vault)return;for(const service of SERVICES){const card=make('article','titan-card');const matching=vault.entries.filter(e=>e.service.toLowerCase().includes(service.name.toLowerCase()));const linked=(vault.totp||[]).filter(t=>matching.some(e=>e.id===t.entryId));card.append(make('strong','',service.name),make('span','titan-muted',formatText("Записей: {0} · связанных 2FA: {1}. Защита на сайте не проверена.",[matching.length,linked.length])));const btn=make('button','btn secondary',translateText("Настроить с помощником"));btn.type='button';btn.addEventListener('click',()=>openPilot('auth',service.name));card.append(btn);list.append(card);}}
function openPilot(mode='auth',service='Google'){if(!vault||busy)return;pilotMode=mode;pilotStep=0;const sel=$('pilotService');sel.replaceChildren();for(const s of SERVICES)sel.add(new Option(s.name,s.name));sel.value=service;sel.classList.toggle('hidden',mode!=='auth');sel.previousElementSibling.classList.toggle('hidden',mode!=='auth');$('pilotDialog').showModal();renderPilot();}
function renderPilot(){const s=SERVICES.find(x=>x.name===$('pilotService').value)||SERVICES[0];const steps=pilotMode==='settings'?[[translateText("Резервная копия"),translateText("Открой настройки и нажми «Экспорт зашифрованной копии». Сохрани файл в «Файлы». Не отправляй его в GitHub.")],[translateText("Биометрия"),translateText("В настройках нажми «Настроить Face ID / Touch ID / код устройства», введи мастер-пароль, затем создай ключ доступа.")],[translateText("Проверка входа"),translateText("Нажми «Проверить быстрый вход». Сейф закроется. Используй кнопку биометрии; мастер-пароль остаётся запасным способом.")]]:[[translateText("Открой настройки сервиса"),translateText(s.path)+translateText(" Названия пунктов могут отличаться в твоей версии приложения.")],[s.auth?translateText("Подготовь секретный ключ"):translateText("Настрой защиту в сервисе"),s.auth?translateText("Выбери приложение-аутентификатор. На одном телефоне удобнее скопировать ключ настройки или сделать скриншот QR. Не делись этим ключом."):translateText("Выполни шаги в самом сервисе. BASTION не может получить доступ к его настройкам.")],[s.auth?translateText("Добавь ключ в BASTION"):translateText("Сохрани запись"),s.auth?translateText("Нажми кнопку ниже. Помощник подсветит нужные поля. После сохранения введи код в сервисе и удали скриншот QR."):translateText("Нажми кнопку ниже, чтобы открыть редактор записи. Не сохраняй непроверенный новый пароль.")]];const step=steps[pilotStep];$('pilotProgress').textContent=formatText("Шаг {0} из {1}",[pilotStep+1,steps.length]);$('pilotTitle').textContent=step[0];$('pilotText').textContent=step[1];$('pilotLink').classList.toggle('hidden',pilotMode!=='auth'||pilotStep!==0);$('pilotLink').href=s.url;$('pilotBack').disabled=pilotStep===0;$('pilotAction').textContent=pilotStep===steps.length-1?(pilotMode==='settings'?translateText("Открыть настройки"):s.auth?translateText("Добавить 2FA"):translateText("Открыть редактор")):translateText("Далее");}
function advancePilot(){if(!vault)return;if(pilotStep<2){++pilotStep;renderPilot();return;}const s=SERVICES.find(x=>x.name===$('pilotService').value)||SERVICES[0];$('pilotDialog').close();if(pilotMode==='settings'){selectTab('settings');startSettingsPilot();return;}if(s.auth){selectTab('auth');openTotp(s.name,true);}else{selectTab('vault');openEditor();$('service').value=s.name;startEditorPilot();}}
function attachTitan(){attachReauth();attachExtraPilot();
  $('addTotp').onclick=()=>openTotp();$('authPilot').onclick=()=>openPilot();$('pilotStart').onclick=()=>openPilot();$('settingsPilot').onclick=()=>openPilot('settings');$('pilotClose').onclick=()=>$('pilotDialog').close();$('pilotService').onchange=()=>{pilotStep=0;renderPilot();};$('pilotBack').onclick=()=>{if(pilotStep){--pilotStep;renderPilot();}};$('pilotAction').onclick=advancePilot;
  $('totpClose').onclick=()=>$('totpDialog').close();$('totpDialog').addEventListener('close',()=>{clearTotpForm();pilotActive=false;});$('totpForm').addEventListener('submit',saveTotp);$('totpName').addEventListener('input',pilotHint);$('totpSecret').addEventListener('input',pilotHint);$('qrPhoto').onclick=()=>$('qrFile').click();$('qrFile').onchange=()=>{const file=$('qrFile').files?.[0];$('qrFile').value='';if(file)photoQr(file);};$('qrCamera').onclick=cameraQr;
  $('bioTestBtn').onclick=()=>{if(!vault||busy)return;if(!bioConfig())return toast(translateText("Сначала настрой быстрый вход."));lockVault(false);toast(translateText("Нажми кнопку биометрии, чтобы проверить вход."));};
  setInterval(refreshTotp,500);document.addEventListener('visibilitychange',()=>{if(document.hidden)stopQr();});
}

let editorGuide=false,settingsGuideStep=-1;
function clearEditorPilot(){editorGuide=false;$('editorHint').classList.add('hidden');$('editor').querySelectorAll('.pilot-highlight').forEach(x=>x.classList.remove('pilot-highlight'));}
function updateEditorPilot(){if(!editorGuide)return;const steps=[['service',translateText("1. Введи название сайта или приложения.")],['login',translateText("2. Введи логин или почту. Если их нет, можно оставить поле пустым.")],['secret',translateText("3. Вставь действующий пароль. Для нового аккаунта можно нажать «Генерировать», затем установить пароль в сервисе.")],['siteUrl',translateText("4. При желании добавь HTTPS-адрес.")],['notes',translateText("5. При желании добавь заметку.")],['saveEntry',translateText("6. Нажми «Сохранить». Запись будет зашифрована.")]];const current=editorGuide-1;const [id,msg]=steps[current];$('editor').querySelectorAll('.pilot-highlight').forEach(x=>x.classList.remove('pilot-highlight'));$(id).classList.add('pilot-highlight');$('editorHint').replaceChildren(make('span','',msg));if(current<steps.length-1){const b=make('button','btn secondary small',translateText("Далее"));b.type='button';b.onclick=()=>{editorGuide++;updateEditorPilot();};$('editorHint').append(b);} $('editorHint').classList.remove('hidden');$(id).scrollIntoView({block:'nearest'});}
function startEditorPilot(){editorGuide=1;updateEditorPilot();}
function clearSettingsPilot(){settingsGuideStep=-1;$('settingsHint').classList.add('hidden');$('settingsPage').querySelectorAll('.pilot-highlight').forEach(x=>x.classList.remove('pilot-highlight'));}
function startSettingsPilot(){settingsGuideStep=0;updateSettingsPilot();}
function updateSettingsPilot(){if(settingsGuideStep<0)return;const steps=[['exportBtn',translateText("1. Нажми подсвеченную кнопку, подтверди личность и сохрани копию в «Файлы». Затем вернись сюда.")],['bioSetupBtn',translateText("2. Нажми подсвеченную кнопку, введи мастер-пароль и создай ключ доступа. Если уже настроено, можно пропустить.")],['idleLockSelect',translateText("3. Выбери время автоблокировки. Рекомендуем 1 или 5 минут.")],['bioTestBtn',translateText("4. Проверь быстрый вход. Сейф заблокируется, а ты сможешь войти с помощью биометрии или мастер-пароля.")]];$('settingsPage').querySelectorAll('.pilot-highlight').forEach(x=>x.classList.remove('pilot-highlight'));const [id,msg]=steps[settingsGuideStep];selectTab(({exportBtn:'backup',idleLockSelect:'lock'})[id]||'face');$(id).classList.add('pilot-highlight');const hint=$('settingsHint');hint.replaceChildren(make('span','',msg));if(settingsGuideStep<3){const btn=make('button','btn secondary small',translateText("Далее"));btn.type='button';btn.onclick=()=>{settingsGuideStep++;updateSettingsPilot();};hint.append(btn);}hint.classList.remove('hidden');$(id).scrollIntoView({block:'nearest'});}
function attachExtraPilot(){$('editorPilot').onclick=startEditorPilot;$('editor').addEventListener('close',clearEditorPilot);}
let reauthAction = '', reauthOK = null, reauthEpoch = 0;
function clearReauth() {
  reauthRequest?.abort();
  ghostPending = null;
  ++reauthEpoch;
  reauthAction = '';
  reauthOK = null;
  $('reauthMaster').value = '';
  $('reauthContinue').classList.add('hidden');
  if ($('reauthDialog').open) $('reauthDialog').close();
}
function openReauth(action) {
  if (!vault || busy || document.hidden) return;
  clearReauth();
  reauthAction = action;
  const messages = {
    export:"Подтверди личность для экспорта зашифрованной копии.",
    transfer:"Подтверди личность для создания файла переноса.",
    master:"Введи действующий мастер-пароль для его смены.",
    restore:"Подтверди доступ к текущему сейфу перед его заменой."
  };
  $('reauthMessage').textContent = translateText(messages[action] || "Подтверди личность для доступа к защищённым данным.");
  $('reauthBio').classList.toggle('hidden', action === 'master' || !bioAvailable() || !bioConfig());
  $('reauthDialog').showModal();
}
function approveReauth(epoch) {
  if (epoch !== reauthEpoch || !vault || document.hidden || !$('reauthDialog').open) return;
  reauthOK = performance.now();
  $('reauthMessage').textContent = translateText("Личность подтверждена. Нажми «Продолжить» в течение 30 секунд.");
  $('reauthContinue').classList.remove('hidden');
}
async function reauthMaster(event) {
  event.preventDefault();
  if (!vault || busy || !$('reauthDialog').open) return;
  const pass = $('reauthMaster').value, epoch = reauthEpoch;
  $('reauthMaster').value = '';
  setBusy(true, $('reauthVerify'));
  try { await decryptEnvelope(envelope, pass); approveReauth(epoch); }
  catch { toast(translateText("Мастер-пароль не подошёл.")); }
  finally { setBusy(false, $('reauthVerify')); }
}
async function reauthBio() {
  if (!vault || busy || !bioAvailable() || reauthAction === 'master') return;
  const config = bioConfig(), epoch = reauthEpoch, record = envelope;
  if (!config || config.vaultSalt !== record.salt) return toast(translateText("Используй мастер-пароль."));
  const controller = new AbortController();
  const active = () => epoch === reauthEpoch && !controller.signal.aborted && !!vault && !document.hidden && $('reauthDialog').open;
  reauthRequest = controller;
  setBusy(true, $('reauthBio'));
  try {
    const result = await requestAssertion(config, controller);
    if (!active()) return;
    await openWithPasskey(result, config, record, active);
    if (active()) approveReauth(epoch);
  } catch { if (active()) toast(translateText("Не удалось подтвердить биометрию. Используй мастер-пароль.")); }
  finally { reauthRequest = null; setBusy(false, $('reauthBio')); }
}
function attachReauth() {
  $('reauthClose').onclick = clearReauth;
  $('reauthDialog').addEventListener('close', () => { if (!$('reauthDialog').open) clearReauth(); });
  $('reauthForm').addEventListener('submit', reauthMaster);
  $('reauthBio').onclick = reauthBio;
  $('reauthContinue').onclick = () => {
    if (!vault || busy || document.hidden || !$('reauthDialog').open || reauthOK === null ||
        performance.now() - reauthOK > 30_000) return toast(translateText("Подтверди личность ещё раз."));
    const action = reauthAction, callback = ghostPending;
    clearReauth();
    if (callback) callback();
    else if (action === 'transfer') { $('transferDialog').showModal(); createTransfer(); }
    else if (action === 'export') downloadBackup();
    else if (action === 'master') { masterGrant = issueGrant(); $('masterDialog').showModal(); }
  };
}
// INFINITY — local tools. No network or third-party data access.
let infinityEpoch=0, incoming=null, transfer=null, migration=null, oneId='';
const activeInfinity=(epoch)=>!!vault&&!document.hidden&&epoch===infinityEpoch;
function infButton(text,fn,style='secondary'){const b=make('button','btn '+style,text);b.type='button';b.onclick=fn;return b;}
function infStatus(id,text){$(id).textContent=text;}
function clearInfinity(){++infinityEpoch;clearAppleImport();if($('applePasswordDialog').open)$('applePasswordDialog').close();incoming=null;transfer=null;migration=null;oneId='';for(const id of ['oneDialog','dnaDialog','migrationDialog','transferDialog','verifyDialog','autofillDialog'])if($(id).open)$(id).close();for(const id of ['oneContent','dnaList','migrationPreview','transferCode','transferStatus','verifyStatus'])$(id).replaceChildren();for(const id of ['dnaEmail','dnaPhone','dnaProvider','transferPass','verifyPass','migrationFile','transferFile','verifyFile','transferQRFile'])$(id).value='';$('transferCanvas').width=1;$('transferCanvas').height=1;$('transferSave').disabled=true;$('migrationCommit').disabled=true;$('transferReceive').disabled=true;}
function openInfinity(id){if(!vault||busy)return;$(id).showModal();}
function entryForOne(){return vault?.entries.find(e=>e.id===oneId);}
function openOne(id,approved=false){if(!vault||busy)return;if(!approved&&protectedEntry(id))return ghostAuthorize(()=>openOne(id,true));oneId=id;renderOne();$('oneDialog').showModal();}
function renderOne(){const e=entryForOne();if(!e)return;const root=$('oneContent');root.replaceChildren(make('h3','',e.service));const step=Number(vault.oneProgress?.id===e.id?vault.oneProgress.step:0);root.append(make('p','pilot-inline', [translateText("1. Скопируй логин и вставь его в сервис."),translateText("2. Скопируй пароль и вставь в сервис."),translateText("3. При запросе кода 2FA скопируй его."),translateText("4. Проверь, что вход выполнен.")][Math.min(3,step)]));const linked=(vault.totp||[]).filter(t=>t.entryId===e.id);const a=infButton(translateText("Копировать логин"),()=>oneCopy('login',1));a.disabled=!e.login;const b=infButton(translateText("Копировать пароль"),()=>oneCopy('password',2));const url=infButton(translateText("Открыть сохранённый сайт"),()=>{try{const u=ensureHttps(e.url);if(!u)return toast(translateText("Добавь адрес сайта в записи."));if(confirm(translateText("Открыть ")+new URL(u).hostname+translateText("? Проверь адрес перед вводом пароля.")))window.open(u,'_blank','noopener,noreferrer');}catch{toast(translateText("Проверь адрес сайта."));}});url.disabled=!e.url;root.append(url,a,b);for(const t of linked)root.append(infButton(translateText("Копировать 2FA: ")+t.name,()=>oneCopy('totp',3,t.id)));root.append(infButton(translateText("Вход выполнен / начать заново"),()=>saveOneStep(e.id,0)),make('p','titan-muted',translateText("Прогресс зашифрован. BASTION не видит, что происходит на стороннем сайте.")));
}
async function saveOneStep(id,step){if(!vault||busy)return;setBusy(true);try{await persistVault({...vault,oneProgress:{id,step}});if(vault&&$('oneDialog').open)renderOne();}catch(e){toast(localizedError(e));}finally{setBusy(false);}}
async function oneCopy(field,step,tid,approved=false){const e=entryForOne();if(!e||busy)return;
  if (field === 'totp' && !approved && vault.totp?.some(t => t.id===tid && t.entryId===e.id && t.ghost))
    return ghostAuthorize(() => oneCopy(field,step,tid,true));
  const epoch=infinityEpoch;setBusy(true);try{let value=e[field];if(!activeInfinity(epoch)||!navigator.clipboard?.writeText)return;if(field==='totp'){const t=(vault.totp||[]).find(t=>t.id===tid&&t.entryId===e.id);if(!t)return;if(window.ClipboardItem&&navigator.clipboard.write){await navigator.clipboard.write([new ClipboardItem({'text/plain':totpCode(t).then(code=>{if(!activeInfinity(epoch))throw Error(translateText("Сейф закрыт."));return new Blob([code],{type:'text/plain'});})})]);}else{value=await totpCode(t);if(!activeInfinity(epoch))return;await navigator.clipboard.writeText(value);}}else{if(!value)return;await navigator.clipboard.writeText(value);}if(!vault||epoch!==infinityEpoch)return;await persistVault({...vault,oneProgress:{id:e.id,step}});if(activeInfinity(epoch)&&$('oneDialog').open)renderOne();toast(translateText("Скопировано. Вставь в нужном сервисе."));}catch(e){toast(translateText("Не удалось завершить действие. Проверь буфер и повтори."));}finally{setBusy(false);}}
function dnaFields(e){return {email:e?.recovery?.email||'',phone:e?.recovery?.phone||'',provider:e?.recovery?.provider||''};}
function openDNA(approved = false) {
  if (!vault || busy) return;
  if (approved !== true && (strict()||vault.entries.some(entry => entry.ghost))) return ghostAuthorize(() => openDNA(true));
  const select = $('dnaEntry');
  select.replaceChildren(new Option(translateText("Выбери аккаунт"),''));
  for (const entry of vault.entries) select.add(new Option(entry.service + ' — ' + entry.login, entry.id));
  loadDNA();
  renderDNA();
  openInfinity('dnaDialog');
}
function loadDNA(){const e=vault?.entries.find(e=>e.id===$('dnaEntry').value);const f=dnaFields(e);$('dnaEmail').value=f.email;$('dnaPhone').value=f.phone;$('dnaProvider').value=f.provider;$('dnaSave').disabled=!e;$('dnaHint').textContent=e&&e.login.includes('@')?translateText("Логин похож на почту. Укажи её как почту восстановления только если это действительно так."):translateText("Укажи только проверенные связи из настроек аккаунта.");}
function renderDNA(){const root=$('dnaList');root.replaceChildren();if(!vault)return;const groups=new Map();for(const e of vault.entries){const f=dnaFields(e);for(const [kind,val] of [['Почта',f.email],['Телефон',f.phone],['Вход через',f.provider]])if(val){const normal=kind==='Телефон'?val.replace(/[^\d+]/g,''):val.trim().toLowerCase();if(!normal)continue;const k=translateText(kind)+': '+(kind==='Вход через'&&normal==='другое'?translateText('Другое'):normal);if(!groups.has(k))groups.set(k,[]);groups.get(k).push(e);}}if(!groups.size)root.append(make('p','titan-muted',translateText("Связей пока нет. Добавь их для аккаунтов выше.")));for(const [label,entries] of groups){const card=make('article','titan-card');card.append(make('strong','',label),make('p','',entries.length+translateText(" аккаунтов: при изменении этой связи проверь каждый.")));for(const e of entries)card.append(make('span','',e.service+' — '+e.login));root.append(card);}}
async function saveDNA(){if(!vault||busy)return;const id=$('dnaEntry').value;if(!vault.entries.some(e=>e.id===id))return;const recovery={email:$('dnaEmail').value.trim(),phone:$('dnaPhone').value.trim(),provider:$('dnaProvider').value};if(recovery.email.length>254)return toast(translateText("Слишком длинный адрес."));if(recovery.email&&!/^[^\s@]+@[^\s@]+$/.test(recovery.email))return toast(translateText("Проверь адрес почты."));if(recovery.phone&&!/^\+?[\d\s().-]{5,40}$/.test(recovery.phone))return toast(translateText("Проверь номер телефона."));setBusy(true);try{await persistVault({...vault,entries:vault.entries.map(e=>e.id===id?{...e,recovery}:e)});if(vault)renderDNA();toast(translateText("Связи сохранены."));}catch(e){toast(localizedError(e));}finally{setBusy(false);}}
// RFC4180-style parser: quoted fields, escaped quotes, embedded newlines; rejects malformed input.
function parseCSV(text){text=text.replace(/^\uFEFF/,'');let rows=[],row=[],field='',state=0;for(let i=0;i<text.length;i++){if (row.length >= 256 || rows.length >= 20_001) throw Error(translateText("Слишком много записей."));
    const c=text[i];if(state===1){if(c==='"'){if(text[i+1]==='"'){field+='"';i++;}else state=2;}else field+=c;continue;}if(c===','||c==='\n'||c==='\r'){row.push(field);field='';state=0;if(c!==','){if(c==='\r'&&text[i+1]==='\n')i++;if(row.some(x=>x!==''))rows.push(row);row=[];}continue;}if(state===2)throw Error(translateText("Некорректный CSV после кавычек."));if(c==='"'){if(field)throw Error(translateText("Некорректные кавычки CSV."));state=1;}else field+=c;}if(state===1)throw Error(translateText("Незакрытая кавычка CSV."));if(field||row.length){row.push(field);if(row.some(x=>x!==''))rows.push(row);}if(rows.length<2)throw Error(translateText("В файле нет записей."));if(rows.length>20001)throw Error(translateText("Слишком много записей."));return rows;}
function migrationEntries(text){const rows=parseCSV(text),headers=rows.shift().map(h=>h.trim().toLowerCase());const idx=(...names)=>names.map(n=>headers.indexOf(n)).find(i=>i>=0)??-1;const p=idx('password','login_password','пароль'),n=idx('title','name','account','название'),u=idx('url','login_uri','website','адрес'),l=idx('username','login_username','login','user name','login name','логин'),notes=idx('notes','note','comments','заметки'),type=idx('type'),otp=idx('otp','login_totp','totp','otpauth');if(p<0||(n<0&&u<0))throw Error('Не распознаны столбцы названия/сайта и пароля.');let skipped=0;const entries=[],totp=[];const get=(row,i)=>i<0?'':row[i]??'';for(const r of rows){if(r.length!==headers.length|| (type>=0&&get(r,type)&&get(r,type).toLowerCase()!=='login')){skipped++;continue;}const password=get(r,p),login=get(r,l),note=get(r,notes),raw=get(r,u).trim();let url='',service=get(r,n).trim();try{if(raw)url=ensureHttps(raw);}catch{skipped++;continue;}if(!service&&url)service=new URL(url).hostname;if(!service||!password||service.length>100||login.length>200||password.length>1024||note.length>3000||url.length>1000){skipped++;continue;}const id=crypto.randomUUID(),now=new Date().toISOString();const e={id,service,login,password,url,notes:note,createdAt:now,updatedAt:now};const secret=get(r,otp).trim();if(secret){try{const t={...parseTotp(secret),id:crypto.randomUUID(),entryId:id};if(!t.name)t.name=service;if(!validTotp(t))throw Error();totp.push(t);}catch{skipped++;continue;}}entries.push(e);}return {entries,totp,skipped};}
function entryIdentity(e){let site=e.service.trim().toLowerCase();try{if(e.url)site=new URL(e.url).hostname.toLowerCase();}catch{}return JSON.stringify([e.kind||"login",site,e.login]);}
function mergeImported(current,source){const entries=[...current.entries],totp=[...(current.totp||[])],idMap=new Map(),byIdentity=new Map(entries.map(e=>[entryIdentity(e),e])),ids=new Set(entries.map(e=>e.id));let duplicates=0,conflicts=0,added=0,addedTotp=0;for(const e of source.entries){const match=byIdentity.get(entryIdentity(e));if(match){if(match.password===e.password&&match.notes===e.notes&&match.url===e.url&&JSON.stringify(match.recovery||{})===JSON.stringify(e.recovery||{})){duplicates++;idMap.set(e.id,match.id);}else conflicts++;continue;}const id=ids.has(e.id)?crypto.randomUUID():e.id;const next={...e,id};ids.add(id);idMap.set(e.id,id);entries.push(next);byIdentity.set(entryIdentity(e),next);added++;}
  const hiddenIds = new Set(source.entries.filter(e => e.ghost).map(e => e.id));
  for(const t of source.totp||[]){const entryId=t.entryId?idMap.get(t.entryId):'';if(t.entryId&&!entryId){conflicts++;continue;}if(totp.some(x=>x.entryId===entryId&&x.secret===t.secret&&x.algorithm===t.algorithm&&x.period===t.period&&x.digits===t.digits)){duplicates++;continue;}if(totp.some(x=>x.entryId===entryId&&x.name===t.name)){conflicts++;continue;}totp.push({...t,id:crypto.randomUUID(),entryId,ghost:!!t.ghost || hiddenIds.has(t.entryId)});addedTotp++;}const result={...current,entries,totp};if(!validVault(result))throw Error(translateText("Превышен лимит или данные несовместимы."));return {result,added,addedTotp,duplicates,conflicts};}
function mergeMessage(m){return formatText("Новых паролей: {0}. Новых 2FA: {1}. Повторов: {2}. Конфликтов (пропущено): {3}.",[m.added,m.addedTotp,m.duplicates,m.conflicts]) ;}
let applePending = null, appleTimer = 0;
function clearAppleImport() {
  clearTimeout(appleTimer);
  applePending = null;
  $('applePasswordFile').value = '';
  $('applePasswordConflicts').checked = false;
  $('appleConflictOption').classList.add('hidden');
  $('applePasswordCommit').disabled = true;
  infStatus('applePasswordStatus', '');
}
function appleRows(text) {
  const rows = parseCSV(text);
  const h = rows.shift().map(x => x.trim().toLowerCase());
  const required = ['title','url','username','password'];
  if (new Set(h).size !== h.length || !required.every(x=>h.includes(x)))
    throw Error('Это не экспорт Apple «Пароли»: не найдены столбцы Title, URL, Username и Password.');
  const fields = Object.fromEntries([...required,'notes','otpauth'].map(k=>[k,h.indexOf(k)]));
  const result = {entries:[], skipped:0, detached:0, otp:0};
  const now = new Date().toISOString();
  for (const row of rows) {
    if (row.length !== h.length) { result.skipped++; continue; }
    const get = k => row[fields[k]] ?? '';
    if (get('otpauth').trim()) result.otp++;
    const raw = get('url').trim(), password = get('password');
    if (!password || /\u0000/.test(row.join(''))) { result.skipped++; continue; }
    let url = '', site = '', notes = get('notes');
    if (raw) {
      try {
        url = ensureHttps(raw);
        if (url.length > 1000) url = '';
        if (url) site = new URL(url).hostname;
      } catch {}
      if (!url) notes += (notes ? '\n\n' : '') + 'Адрес из Apple (не ссылка): ' + raw;
    }
    const entry = {
      id:crypto.randomUUID(), service:get('title').trim() || site || raw,
      login:get('username'), password, url, notes, kind:'login', createdAt:now, updatedAt:now
    };
    if (!entry.service || !validEntry(entry)) { result.skipped++; continue; }
    if (raw && !url) result.detached++;
    result.entries.push(entry);
  }
  return result;
}
function applePlan(current, source, keepConflicts) {
  const entries = current.entries.slice();
  const keys = new Set(), exact = new Set();
  const signature = (key,e) => JSON.stringify([key,e.password,e.url,e.notes]);
  for (const e of entries) {
    const k=entryIdentity(e);
    keys.add(k); exact.add(signature(k,e));
  }
  const plan = {entries, added:0, duplicates:0, conflicts:0, kept:0, overflow:false};
  for (const e of source.entries) {
    const k=entryIdentity(e), sig=signature(k,e);
    if (exact.has(sig)) { plan.duplicates++; continue; }
    if (keys.has(k)) {
      plan.conflicts++;
      if (!keepConflicts) continue;
      plan.kept++;
    }
    exact.add(sig); keys.add(k);
    entries.push(e); plan.added++;
  }
  plan.overflow = entries.length > 20_000;
  return plan;
}
function showApplePreview() {
  if (!applePending || !vault || document.hidden || !$('applePasswordDialog').open) return;
  const source = applePending.source;
  const p = applePlan(vault, source, $('applePasswordConflicts').checked);
  $('appleConflictOption').classList.toggle('hidden', !p.conflicts);
  $('applePasswordCommit').disabled = busy || !p.added || p.overflow;
  infStatus('applePasswordStatus',
    'Готово к добавлению: '+p.added+'. Точных повторов: '+p.duplicates+
    '. Совпадений с отличиями: '+p.conflicts+' (будут пропущены: '+(p.conflicts-p.kept)+
    '). Пустых или неподдерживаемых строк: '+source.skipped+'.'+
    (source.detached ? ' Адресов сохранено в заметках вместо ссылки: '+source.detached+'.':'')+
    (source.otp ? ' Коды 2FA не переносятся (столбец заполнен в '+source.otp+' строках).':'')+
    (p.overflow ? ' Не помещается: лимит сейфа 20 000 записей.':''));
}
async function previewAppleImport() {
  const file=$('applePasswordFile').files?.[0];
  clearAppleImport();
  if (!file || !vault || busy || !$('applePasswordDialog').open) return;
  const epoch=infinityEpoch;
  setBusy(true);
  $('applePasswordFile').disabled=true;
  infStatus('applePasswordStatus','Читаю файл на устройстве…');
  try {
    const text=await BastionApplePasswords.read(file);
    if (!activeInfinity(epoch) || !$('applePasswordDialog').open) return;
    applePending={source:appleRows(text),expires:Date.now()+300000};
    appleTimer=setTimeout(()=>{
      if (!$('applePasswordDialog').open || !applePending) return;
      clearAppleImport();
      infStatus('applePasswordStatus','Предпросмотр истёк. Выбери файл снова.');
    },300000);
  } catch(e) {
    if (activeInfinity(epoch) && $('applePasswordDialog').open) {
      // Only fixed messages may be rendered, never a file name or input contents.
      const messages=[
        'ZIP повреждён или имеет неподдерживаемый формат. Распакуй его в «Файлах» и выбери CSV.',
        'Нужен один CSV с паролями. Распакуй ZIP в «Файлах» и выбери файл с паролями.',
        'Выбери непустой ZIP или CSV размером до 16 МБ.',
        'Файл не читается как CSV в UTF-8. Экспортируй пароли заново.',
        'Это не экспорт Apple «Пароли»: не найдены столбцы Title, URL, Username и Password.',
        ...['Слишком много записей.','В файле нет записей.','Некорректный CSV после кавычек.',
            'Некорректные кавычки CSV.','Незакрытая кавычка CSV.'].map(translateText)
      ];
      infStatus('applePasswordStatus',messages.includes(e?.message) ? e.message :
        'Не удалось прочитать файл. Экспортируй только пароли или выбери CSV из ZIP.');
    }
  } finally {
    setBusy(false);
    $('applePasswordFile').disabled=false;
    if (activeInfinity(epoch) && $('applePasswordDialog').open) showApplePreview();
  }
}
async function commitAppleImport() {
  if (!vault || busy || document.hidden || !$('applePasswordDialog').open || !applePending) return;
  if (Date.now() >= applePending.expires) {
    clearAppleImport();
    return infStatus('applePasswordStatus','Предпросмотр истёк. Выбери файл снова.');
  }
  const p=applePlan(vault,applePending.source,$('applePasswordConflicts').checked);
  if (!p.added || p.overflow) return showApplePreview();
  const generation=sessionGeneration;
  setBusy(true);
  $('applePasswordCommit').disabled=true;
  $('applePasswordFile').disabled=true;
  $('applePasswordClose').disabled=true;
  $('applePasswordConflicts').disabled=true;
  try {
    await persistVault({...vault,entries:p.entries});
    if (activeSession(generation) && $('applePasswordDialog').open) {
      clearAppleImport();
      renderEntries();
      infStatus('applePasswordStatus','Добавлено паролей: '+p.added+'. Существующие записи не заменены. Если всё на месте, удали ZIP и CSV из «Файлов» и «Недавно удалённых».');
    }
  } catch {
    if (activeSession(generation) && $('applePasswordDialog').open) {
      clearAppleImport();
      infStatus('applePasswordStatus','Не удалось подтвердить сохранение. Проверь список записей перед повторным импортом.');
    }
  } finally {
    setBusy(false);
    for(const id of ['applePasswordFile','applePasswordClose','applePasswordConflicts']) $(id).disabled=false;
  }
}
function attachAppleImport() {
  const dialog=$('applePasswordDialog');
  $('applePasswordBtn').onclick=()=>{if(vault && !busy){clearAppleImport();dialog.showModal();}};
  $('applePasswordClose').onclick=()=>dialog.close();
  $('applePasswordFile').onchange=previewAppleImport;
  $('applePasswordConflicts').onchange=showApplePreview;
  $('applePasswordCommit').onclick=commitAppleImport;
  dialog.addEventListener('cancel',e=>{if($('applePasswordClose').disabled)e.preventDefault();});
  dialog.addEventListener('close',()=>{if(!dialog.open){++infinityEpoch;clearAppleImport();}});
}

async function previewMigration(){if(!vault||busy)return;const file=$('migrationFile').files?.[0];$('migrationFile').value='';migration=null;$('migrationCommit').disabled=true;if(!file)return;if(file.size>MAX_BACKUP_BYTES)return toast(translateText("Файл слишком большой."));const epoch=infinityEpoch;setBusy(true);try{const source=migrationEntries(await file.text());if(!activeInfinity(epoch)||!$('migrationDialog').open)return;const m=mergeImported(vault,source);migration={source};$('migrationPreview').textContent=mergeMessage(m)+translateText(" Не поддержано строк: ")+source.skipped+translateText(". Старые записи не изменятся.");$('migrationCommit').disabled=!m.added&&!m.addedTotp;}catch(e){infStatus('migrationPreview',localizedError(e));}finally{setBusy(false);}}
async function commitMigration(){if(!vault||busy||!migration)return;const m=mergeImported(vault,migration.source);if(!confirm(mergeMessage(m)+translateText(" Добавить в сейф?")))return;setBusy(true);try{await persistVault(m.result);migration=null;$('migrationCommit').disabled=true;renderEntries();infStatus('migrationPreview',translateText("Готово. ")+mergeMessage(m)+translateText(" Удали незашифрованный CSV из «Файлов» и «Недавно удалённых»."));}catch(e){toast(localizedError(e));}finally{setBusy(false);}}
function downloadInfinity(record,name){const url=URL.createObjectURL(new Blob([JSON.stringify(cleanEnvelope(record))],{type:'application/json'}));const a=make('a');a.href=url;a.download=name;document.body.append(a);a.click();a.remove();setTimeout(()=>URL.revokeObjectURL(url),10000);}
async function createTransfer(){if(!vault||busy)return;const epoch=infinityEpoch;setBusy(true);try{const code=Array.from(randomBytes(24),b=>b.toString(16).padStart(2,'0')).join('');const {record}=await createEnvelope(vault,code,'transfer');if(!validEnvelope(record))throw Error(translateText("Файл слишком большой."));if(!activeInfinity(epoch)||!$('transferDialog').open)return;transfer=record;infStatus('transferCode',code);drawInfinityQR(code,$('transferCanvas'));$('transferSave').disabled=false;infStatus('transferStatus',translateText("Сохрани файл и передай его на новый телефон. QR/код передай отдельно. Не фотографируй их без необходимости."));}catch(e){toast(localizedError(e));}finally{setBusy(false);}}
async function selectEncryptedFile(id,kind){const file=$(id).files?.[0];$(id).value='';if(!vault||busy||!file)return;incoming=null;const epoch=infinityEpoch;const status=kind==='verify'?'verifyStatus':'transferStatus';if(kind==='transfer')$('transferReceive').disabled=true;if(file.size>MAX_BACKUP_FILE_BYTES)return infStatus(status,translateText("Файл слишком большой."));setBusy(true);try{const rec=cleanEnvelope(JSON.parse(await file.text()));if(!activeInfinity(epoch)||!$(kind==='verify'?'verifyDialog':'transferDialog').open)return;incoming={kind,rec};infStatus(status,translateText("Файл выбран. Введи ")+(kind==='verify'?translateText("мастер-пароль копии."):translateText("код переноса.")));if(kind==='transfer')$('transferReceive').disabled=false;}catch(e){infStatus(status,localizedError(e));}finally{setBusy(false);}}
function matchingRecords(current,backup) {
  const byId=new Map(backup.map(item=>[item.id,item]));
  return current.filter(item=>byId.has(item.id)&&canonicalBackupJSON(item)===canonicalBackupJSON(byId.get(item.id))).length;
}
async function verifyInfinity(event) {
  event.preventDefault();
  if(!vault||busy||incoming?.kind!=='verify')return toast(translateText('Сначала выбери файл копии.'));
  const pass=$('verifyPass').value,epoch=infinityEpoch,selected=incoming;
  const snapshot=vault,record=envelope,snapshotKey=key;
  const active=()=>incoming===selected&&activeInfinity(epoch)&&$('verifyDialog').open&&
    vault===snapshot&&envelope===record&&key===snapshotKey;
  $('verifyPass').value='';
  setBusy(true);
  try {
    if(!portableVaultFile(selected.rec))throw Error(translateText('Для проверки выбери полную копию сейфа.'));
    const {decoded}=await decryptEnvelope(selected.rec,pass);
    if(!active())return;
    const matches=matchingRecords(snapshot.entries,decoded.entries);
    const liveCodes=snapshot.totp||[],backupCodes=decoded.totp||[];
    const codes=matchingRecords(liveCodes,backupCodes);
    const sameKey=selected.rec.version===2&&['salt','keyIv','wrapped'].every(k=>selected.rec[k]===record[k]);
    const exact=sameKey&&sameVaultSnapshot(decoded,snapshot);
    if(exact) {
      // The destructive restore guard remains session-only and requires testing an actual file.
      verifiedBackup=record;
      try{await rememberBackupProof(snapshotKey,record,snapshot,active);}catch{}
      if(!active())return;
    }
    refreshBackupStatus();
    const counts=formatText('Копия расшифрована. Записей: {0}; 2FA: {1}. Совпадает: {2} из {3} записей; {4} из {5} кодов.',
      [decoded.entries.length,backupCodes.length,matches,snapshot.entries.length,codes,liveCodes.length]);
    infStatus('verifyStatus',counts+' '+translateText(exact
      ? 'Копия актуальна. Текущий сейф не изменён.'
      : 'Файл читается, но это не актуальная копия текущего сейфа. Текущий сейф не изменён.'));
  } catch (error) {if(active())infStatus('verifyStatus',localizedError(error));}
  finally {setBusy(false);}
}
async function receiveInfinity(e){e.preventDefault();if(!vault||busy||incoming?.kind!=='transfer')return;const pass=$('transferPass').value.trim().toLowerCase();$('transferPass').value='';if(!/^[0-9a-f]{48}$/.test(pass))return toast(translateText("Нужен код из 48 символов."));const epoch=infinityEpoch;setBusy(true);try{const r=await decryptEnvelope(incoming.rec,pass);if(!activeInfinity(epoch)||!$('transferDialog').open)return;const m=!vault.entries.length&&!(vault.totp||[]).length&&!(vault.history||[]).length?{result:r.decoded,added:r.decoded.entries.length,addedTotp:(r.decoded.totp||[]).length,duplicates:0,conflicts:0}:mergeImported(vault,r.decoded);if(!confirm(mergeMessage(m)+translateText(" Добавить в сейф? Существующие записи не будут заменены.")))return;await persistVault(m.result);incoming=null;$('transferReceive').disabled=true;renderEntries();infStatus('transferStatus',translateText("Перенос завершён. ")+mergeMessage(m)+translateText(" Удали временный файл и код."));}catch(err){infStatus('transferStatus',localizedError(err));}finally{setBusy(false);}}
async function transferQR(){const file=$('transferQRFile').files?.[0];$('transferQRFile').value='';if(!file||!vault||busy||file.size>15e6)return;const epoch=infinityEpoch;let bmp;setBusy(true);try{bmp=await createImageBitmap(file);if(bmp.width*bmp.height>25e6)throw Error(translateText("Изображение слишком большое."));let raw;try{if(window.BarcodeDetector){const a=await new BarcodeDetector({formats:['qr_code']}).detect(bmp);if(a.length===1)raw=a[0].rawValue;}}catch{}if(!raw)raw=decodeCleanQR(bmp);if(!/^[0-9a-f]{48}$/.test(raw||''))throw Error(translateText("QR не распознан. Введи код вручную."));if(activeInfinity(epoch)&&$('transferDialog').open)$('transferPass').value=raw;}catch(e){toast(localizedError(e));}finally{bmp?.close();setBusy(false);}}
function attachInfinity(){attachAppleImport();for(const id of ['oneDialog','dnaDialog','migrationDialog','transferDialog','verifyDialog','autofillDialog']){$(id).querySelector('.inf-close').onclick=()=>$(id).close();$(id).addEventListener('close',()=>{if($(id).open)return;++infinityEpoch;if(id==='oneDialog'){$('oneContent').replaceChildren();oneId='';}if(id==='dnaDialog'){for(const x of ['dnaEmail','dnaPhone','dnaProvider'])$(x).value='';$('dnaEntry').replaceChildren();$('dnaList').replaceChildren();}if(id==='migrationDialog'){migration=null;$('migrationFile').value='';$('migrationCommit').disabled=true;infStatus('migrationPreview','');}if(id==='verifyDialog'){incoming=null;$('verifyPass').value='';infStatus('verifyStatus','');}if(id==='transferDialog'){incoming=null;transfer=null;$('transferPass').value='';infStatus('transferCode','');infStatus('transferStatus','');$('transferCanvas').width=1;$('transferCanvas').height=1;$('transferSave').disabled=true;$('transferReceive').disabled=true;}});}
$('dnaBtn').onclick=openDNA;$('dnaEntry').onchange=loadDNA;$('dnaSave').onclick=saveDNA;$('migrationBtn').onclick=()=>openInfinity('migrationDialog');$('migrationFile').onchange=previewMigration;$('migrationCommit').onclick=commitMigration;$('transferBtn').onclick=()=>openInfinity('transferDialog');$('transferCreate').onclick=()=>{$('transferDialog').close();openReauth('transfer');};$('transferSave').onclick=()=>{if(vault&&transfer)downloadInfinity(transfer,'BASTION-transfer.bastion');};$('transferFile').onchange=()=>selectEncryptedFile('transferFile','transfer');$('transferForm').onsubmit=receiveInfinity;$('transferQRFile').onchange=transferQR;$('verifyFile').onchange=()=>selectEncryptedFile('verifyFile','verify');$('verifyForm').onsubmit=verifyInfinity;$('autofillBtn').onclick=()=>openInfinity('autofillDialog');$('autofillOne').onclick=()=>$('autofillDialog').close();}

// EVOLUTION: local-only, same encrypted envelope and origin.
const EVO_KINDS={login:['Аккаунт','Логин / e-mail','Пароль','Заметки'],wifi:['Wi-Fi','Имя сети (SSID)','Пароль Wi-Fi','Заметки'],card:['Карта','Последние 4 цифры / название','Номер карты (без CVV)','Срок действия / заметки'],document:['Документ','Тип / владелец','Номер документа','Текст документа (без вложений)'],api:['API-ключ','Имя ключа / проекта','Секретный ключ','Права / срок действия'],recovery:['Коды восстановления','Аккаунт','Код (необязательно)','Список кодов'],note:['Заметка','Тема','Секрет (необязательно)','Текст заметки'],pin:['PIN','Назначение','PIN-код','Заметки']};
let ghostPending=null,ghostTimer=0,evoEpoch=0,syncRecord=null,syncIncoming=null;

function liveTrash(v){return (v.trash||[]).filter(t=>t.at>=Date.now()-(v.preferences?.trashDays||30)*day);}
function historyDays(v){return v?.historyDays||0;}
function entrySnapshot(e){const {id,service,login,password,url,notes,kind,ghost,favorite,createdAt,updatedAt,recovery}=e;return {category:e.category,tint:e.tint,due:e.due,pin:e.pin,id,service,login,password,url,notes,kind:kind||'login',ghost:!!ghost,favorite:!!favorite,createdAt,updatedAt,recovery};}
function entryValue(e){return JSON.stringify([e.service,e.login,e.password,e.url,e.notes,e.kind||'login',!!e.ghost,e.recovery||{},e.category,e.due,e.pin,e.tint]);}
function pruneHistory(list,days,now=Date.now()){if(!days)return [];const counts=new Map();return [...list].filter(h=>h.at>=now-days*86400000&&h.at<=now).sort((a,b)=>b.at-a.at).filter(h=>{let c=counts.get(h.entry.id)||0;counts.set(h.entry.id,c+1);return c<5;}).slice(0,1000);}
function evolveHistory(old,next){const days=historyDays(next);if(!days)return next.history||next.historyDays!==undefined?{...next,history:[]}:next;let history=[...(next.history||[])];if(old){const byId=new Map(next.entries.map(e=>[e.id,e]));for(const e of old.entries){const n=byId.get(e.id);if(!n||entryValue(e)!==entryValue(n))history.unshift({hid:crypto.randomUUID(),at:Date.now(),reason:n?'change':'delete',entry:entrySnapshot(e)});}}return {...next,history:pruneHistory(history,days)};}
function protectedEntry(id){return strict()||!!vault?.entries.find(e=>e.id===id)?.ghost;}
function ghostAuthorize(callback,action='ghost'){if(!vault||busy||document.hidden)return;openReauth(action);ghostPending=callback;$('reauthMessage').textContent=translateText("Подтверди личность для доступа к защищённым данным.");}
function ghostCopy(id,field){const run=()=>{const e=vault?.entries.find(x=>x.id===id);if(e&&e[field])copyToClipboard(e[field],field==='login'?translateText("Логин"):translateText("Секрет"));};if(protectedEntry(id))ghostAuthorize(run);else run();}
function maskGhost(){clearTimeout(ghostTimer);$('secret').type='password';$('showSecret').textContent=translateText(translateText("Показать"));}
function applyEntryKind(){const k=$('entryKind').value,labels=EVO_KINDS[k]||EVO_KINDS.login;for(const [i,id] of ['login','secret','notes'].entries()){const l=document.querySelector('label[for="'+id+'"]');if(l)l.textContent=translateText(labels[i+1]);} $('secret').placeholder=translateText(labels[2]);}
function clearEvolution(){++evoEpoch;ghostPending=null;maskGhost();syncRecord=null;syncIncoming=null;for(const id of ['historyDialog','syncDialog','mergeDialog'])if($(id).open)$(id).close();for(const id of ['historyList','syncEntries','syncReview','mergeList'])$(id).replaceChildren();$('syncPass').value='';$('syncFile').value='';$('syncStatus').textContent='';$('syncApply').disabled=true;}
function showHistory(id=null){historyFor=typeof id==='string'?id:null;if(!vault||busy)return;$('historyRetention').value=String(historyDays(vault));renderHistory();$('historyDialog').showModal();}
function renderHistory(){const root=$('historyList');root.replaceChildren();if(!vault)return;const list=pruneHistory(vault.history||[],historyDays(vault)).filter(h=>!historyFor||h.entry.id===historyFor);if(!list.length)root.append(make('p','titan-muted',translateText("Нет сохранённых версий.")));for(const h of list){const card=make('article','titan-card');card.append(make('strong','',h.entry.service),make('p','titan-muted',(h.reason==='delete'?translateText("Удалена"):translateText("Предыдущая версия"))+' · '+new Date(h.at).toLocaleString('ru-RU')),infButton('Просмотр',()=>ghostAuthorize(()=>{showFields($('past'),h.entry);$('version').showModal();})),infButton(translateText("Восстановить"),()=>{ $('detail').close();$('historyDialog').close();ghostAuthorize(()=>restoreHistory(h.hid)); }));root.append(card);}}
async function restoreHistory(hid){if(!vault||busy)return;const h=pruneHistory(vault.history||[],historyDays(vault)).find(x=>x.hid===hid);if(!h)return;const old=vault.entries.find(x=>x.id===h.entry.id);if(!confirm(translateText("Восстановить «")+h.entry.service+'»? '+(old?translateText("Текущая версия будет заменена, а её копия останется в истории."):translateText("Будет возвращена удалённая запись."))))return;const entry={...h.entry,ghost:!!old?.ghost||!!h.entry.ghost,updatedAt:new Date().toISOString()};await evoSave({...vault,entries:old?vault.entries.map(e=>e.id===entry.id?entry:e):[...vault.entries,entry]},translateText("Запись восстановлена. Проверь актуальность пароля и 2FA."));}
async function evoSave(next,msg){if(!vault||busy)return false;setBusy(true);try{await persistVault(next);if(vault){renderEntries();toast(msg);}return true;}catch(e){toast(localizedError(e)||translateText("Не удалось сохранить."));return false;}finally{setBusy(false);}}
function syncEntries(){const root=$('syncEntries');root.replaceChildren();if(!vault)return;const cutoff=$('syncSince').value?new Date($('syncSince').value+'T00:00:00').valueOf():0;for(const e of vault.entries){if(cutoff&&Date.parse(e.updatedAt||e.createdAt||'')<cutoff)continue;const l=make('label','checklabel');const c=make('input');c.type='checkbox';c.value=e.id;c.className='sync-choice';l.append(c,document.createTextNode(e.service+(e.ghost?' · GHOST':'')));root.append(l);}}
function syncSubset(v,ids){const set=new Set(ids);return {schema:1,entries:v.entries.filter(e=>set.has(e.id)),totp:(v.totp||[]).filter(t=>set.has(t.entryId))};}
async function exportSync(ids){if(!vault||busy)return;setBusy(true);const k=key,salt=bytesFromBase64(envelope.salt),epoch=evoEpoch;try{const snapshot=syncSubset(vault,ids);const record=await encryptVault(snapshot,k,envelope,'sync');if(!validEnvelope(record))throw Error(translateText("Файл слишком большой."));if(vault&&key===k&&!document.hidden&&epoch===evoEpoch)downloadInfinity(record,'BASTION-sync-'+new Date().toISOString().slice(0,10)+'.bastion');}catch(e){toast(localizedError(e));}finally{setBusy(false);}}
function syncPlan(current,source){const byId=new Map(current.entries.map(e=>[e.id,e]));const byIdentity=new Map(current.entries.map(e=>[entryIdentity(e),e]));return source.entries.map(e=>{const old=byId.get(e.id);const match=byIdentity.get(entryIdentity(e));return {entry:e,old,kind:old?(match&&match.id!==old.id?'conflict':entryValue(old)===entryValue(e)?'same':'update'):match?'conflict':'new'};});}
function applySync(current,source,selected){const ids=new Set(selected),plan=syncPlan(current,source),entries=[...current.entries],idMap=new Map();let updates=0,added=0,addedTotp=0,skipped=0;for(const p of plan){const e=p.entry;if(!ids.has(e.id)||p.kind==='conflict'){skipped++;continue;}if(p.kind==='new'){if(entries.some(x=>entryIdentity(x)===entryIdentity(e))){skipped++;continue;}entries.push(e);added++;}else if(p.kind==='update'){const idx=entries.findIndex(x=>x.id===e.id);if(entries.some(x=>x.id!==e.id&&entryIdentity(x)===entryIdentity(e))){skipped++;continue;}entries[idx]={...e,ghost:!!e.ghost||!!entries[idx].ghost,favorite:!!e.favorite||!!entries[idx].favorite,updatedAt:new Date().toISOString()};updates++;}idMap.set(e.id,e.id);}const totp=[...(current.totp||[])];for(const t of source.totp||[]){if(!idMap.has(t.entryId))continue;if(totp.some(x=>x.id===t.id||x.entryId===t.entryId&&x.name===t.name)){skipped++;continue;}totp.push(t);addedTotp++;}return {result:{...current,entries,totp},added,updates,addedTotp,skipped};}
function reviewSync(){const root=$('syncReview');root.replaceChildren();if(!vault||!syncIncoming)return;for(const p of syncPlan(vault,syncIncoming)){const l=make('label','checklabel');const c=make('input');c.type='checkbox';c.value=p.entry.id;c.className='sync-review-choice';c.disabled=p.kind==='conflict';c.checked=p.kind==='new'||p.kind==='same';l.append(c,document.createTextNode(p.entry.service+' — '+({new:translateText("новая запись"),same:translateText("без изменения, проверить 2FA"),update:translateText("замена текущих данных (подтверди вручную)"),conflict:translateText("другой ID / совпадение, используй MERGE")}[p.kind])));root.append(l);}$('syncApply').disabled=false;}
async function readSync(){const file=$('syncFile').files?.[0];$('syncFile').value='';if(!file||!vault||busy)return;syncRecord=null;syncIncoming=null;$('syncReview').replaceChildren();$('syncApply').disabled=true;if(file.size>MAX_BACKUP_FILE_BYTES)return toast(translateText("Файл слишком большой."));const epoch=evoEpoch;setBusy(true);try{const r=cleanEnvelope(JSON.parse(await file.text()));if(vault&&epoch===evoEpoch&&$('syncDialog').open){syncRecord=r;$('syncStatus').textContent=translateText("Файл выбран. Введи мастер-пароль источника.");}}catch(e){toast(localizedError(e));}finally{setBusy(false);}}
async function decryptSync(e){e.preventDefault();if(!vault||busy||!syncRecord)return toast(translateText("Выбери файл."));const pass=$('syncPass').value,epoch=evoEpoch;$('syncPass').value='';setBusy(true);try{const r=await decryptEnvelope(syncRecord,pass);if(!vault||epoch!==evoEpoch||!$('syncDialog').open)return;syncIncoming=r.decoded;reviewSync();$('syncStatus').textContent=translateText("Проверь список. Изменённые записи по умолчанию не выбраны.");}catch(err){toast(localizedError(err));}finally{setBusy(false);}}
function mergePairs(v){const groups=new Map();for(const e of v.entries){const k=entryIdentity(e);if(!groups.has(k))groups.set(k,[]);groups.get(k).push(e);}return [...groups.values()].filter(g=>g.length>1);}
function mergePair(v,keepId,dropId){const a=v.entries.find(e=>e.id===keepId),b=v.entries.find(e=>e.id===dropId);if(!a||!b||a===b||entryIdentity(a)!==entryIdentity(b))throw Error(translateText("Записи не совпадают."));const merged={...a,ghost:!!a.ghost||!!b.ghost,favorite:!!a.favorite||!!b.favorite,updatedAt:new Date().toISOString()};for(const k of ['password','url','notes','login'])if(!merged[k])merged[k]=b[k];if(!a.recovery&&b.recovery)merged.recovery=b.recovery;const totp=(v.totp||[]).map(t=>t.entryId===dropId?{...t,entryId:keepId}:t);return {...v,entries:v.entries.filter(e=>e.id!==dropId).map(e=>e.id===keepId?merged:e),totp,oneProgress:v.oneProgress?.id===dropId?{id:keepId,step:0}:v.oneProgress};}
function renderMerge(){const root=$('mergeList');root.replaceChildren();if(!vault)return;const groups=mergePairs(vault);if(!groups.length)root.append(make('p','titan-muted',translateText("Совпадающих записей не найдено.")));for(const group of groups){const a=group[0];for(const b of group.slice(1)){const card=make('article','titan-card');card.append(make('strong','',a.service+' / '+b.service),make('p','titan-muted',translateText("Пароли: ")+(a.password===b.password?translateText("совпадают"):translateText("различаются"))+translateText(" · заметки: ")+(a.notes===b.notes?translateText("совпадают"):translateText("различаются"))),make('p','titan-muted',translateText("Первая: ")+(a.updatedAt||translateText("дата неизвестна"))+translateText(" / Вторая: ")+(b.updatedAt||translateText("дата неизвестна"))));for(const [keep,drop,label] of [[a,b,translateText("Оставить первую")],[b,a,translateText("Оставить вторую")]])card.append(infButton(label,()=>{$('mergeDialog').close();ghostAuthorize(async()=>{if(!vault||!confirm(translateText("Объединить? Различающиеся поля второй записи не сохранятся в основной карточке.")))return;try{await evoSave(mergePair(vault,keep.id,drop.id),translateText("Записи объединены. 2FA сохранены."));}catch(e){toast(localizedError(e));}});}));root.append(card);}}}
function attachEvolution(){ $('entryKind').onchange=()=>{applyEntryKind();if(['card','document','api','recovery','pin'].includes($('entryKind').value))$('entryGhost').checked=true;};for(const id of ['historyDialog','syncDialog','mergeDialog']){$(id).querySelector('.evo-close').onclick=()=>$(id).close();$(id).addEventListener('close',()=>{if($(id).open)return;if(id==='syncDialog'){++evoEpoch;syncRecord=null;syncIncoming=null;$('syncPass').value='';$('syncReview').replaceChildren();$('syncEntries').replaceChildren();$('syncApply').disabled=true;$('syncStatus').textContent='';}else $(id==='historyDialog'?'historyList':'mergeList').replaceChildren();});}
 $('historyBtn').onclick=showHistory;$('historyPolicy').onclick=async()=>{if(!vault)return;const days=Number($('historyRetention').value);if(!days&&!confirm(translateText("Выключить и удалить всю историю?")))return;if(await evoSave({...vault,historyDays:days},translateText("Настройка сохранена.")))renderHistory();};$('historyPurge').onclick=async()=>{if(vault&&confirm(translateText("Удалить все прошлые версии из текущего сейфа?"))){await evoSave({...vault,history:[]},translateText("История очищена."));renderHistory();}};
 $('syncBtn').onclick=()=>{if(!vault||busy)return;syncEntries();$('syncDialog').showModal();};$('syncSince').onchange=syncEntries;$('syncAll').onclick=()=>{for(const c of $('syncEntries').querySelectorAll('input'))c.checked=true;};$('syncExport').onclick=()=>{const ids=[...$('syncEntries').querySelectorAll('input:checked')].map(x=>x.value);if(!ids.length)return toast(translateText("Выбери записи."));$('syncDialog').close();ghostAuthorize(()=>exportSync(ids),'sync');};$('syncFile').onchange=readSync;$('syncForm').onsubmit=decryptSync;$('syncApply').onclick=() => {
    if (!vault || busy || !syncIncoming) return;
    const selected = [...$('syncReview').querySelectorAll('input:checked')].map(input => input.value);
    const source = syncIncoming;
    const apply = async () => {
      if (!vault || busy || source !== syncIncoming || !$('syncDialog').open) return;
      const result = applySync(vault,source,selected);
      if (!confirm(formatText("Новых: {0}, замен: {1}, новых 2FA: {2}. Применить?",[result.added,result.updates,result.addedTotp]))) return;
      if (await evoSave(result.result,translateText("Изменения сохранены. Пропущено: ")+result.skipped)) {
        syncIncoming=null; syncRecord=null; $('syncReview').replaceChildren(); $('syncApply').disabled=true; syncEntries();
      }
    };
    if (selected.some(protectedEntry)) ghostAuthorize(apply); else apply();
  };
 $('mergeBtn').onclick = () => {
   if (!vault || busy) return;
   const show = () => { renderMerge(); $('mergeDialog').showModal(); };
   if (strict()||mergePairs(vault).some(entries => entries.some(entry => entry.ghost))) ghostAuthorize(show);
   else show();
 };
}

// FORTRESS GLASS — local interface and automatic opt-out passkey request.
const AUTO_BIO_KEY='bastion-auto-bio-v092';
let activeBioRequest=null, autoBioAttempted=false;
function autoBioEnabled(){try{return localStorage.getItem(AUTO_BIO_KEY)!=='off';}catch{return false;}}
function cancelAutoRequest(){if(activeBioRequest)activeBioRequest.abort();}
function tryAutoBio(){
 if(autoBioAttempted||!autoBioEnabled()||!hasVault||!bioAvailable()||!bioConfig()||vault||busy||document.hidden||!$('languageSetup').classList.contains('hidden')||$('unlockView').classList.contains('hidden'))return;
 autoBioAttempted=true;unlockBiometric(true);
}

function onePicker(){if(!vault||busy)return;const root=$('onePickerList');root.replaceChildren();for(const e of vault.entries.filter(e=>!e.kind||e.kind==='login')){const b=make('button','btn secondary',e.service);b.type='button';b.onclick=()=>{$('onePicker').close();openOne(e.id);};root.append(b);}if(!root.children.length)root.append(make('p','',translateText(translateText("Нет аккаунтов для входа."))));$('onePicker').showModal();}

let deadlineEditId=null, deadlineSelected=null, deadlineAnalysis=null, deadlineEpoch=0;
function validDeadlineDate(s) {
 if(typeof s!=='string'||!/^\d{4}-\d{2}-\d{2}$/.test(s)||s<'1900-01-01'||s>'2199-12-31')return false;
 const d=new Date(s+'T00:00:00Z');return Number.isFinite(+d)&&d.toISOString().slice(0,10)===s;
}
function validDeadlineZone(s){
 if(s==='Z')return true;
 const m=typeof s==='string'&&s.match(/^[+-](\d\d):(\d\d)$/);
 return !!m&&(+m[1]<14&&+m[2]<60||m[1]==='14'&&m[2]==='00');
}
function validDeadline(x){
 return !!x&&validId(x.id)&&typeof x.title==='string'&&!!x.title.trim()&&x.title.length<=100&&validDeadlineDate(x.date)&&
  typeof x.time==='string'&&(x.time===''?x.zone==='':/^([01]\d|2[0-3]):[0-5]\d$/.test(x.time)&&validDeadlineZone(x.zone));
}
function deadlineLocalZone(date,time){
 const f=date+'T'+time; const d=new Date(f);
 if(!Number.isFinite(+d))return '';
 const z=n=>String(n).padStart(2,'0');
 if(d.getFullYear()+'-'+z(d.getMonth()+1)+'-'+z(d.getDate())+'T'+z(d.getHours())+':'+z(d.getMinutes())!==f)return '';
 const off=-d.getTimezoneOffset(),abs=Math.abs(off);
 return (off<0?'-':'+')+z(Math.floor(abs/60))+':'+z(abs%60);
}
function deadlineDescribe(x){
 const date=x.date.split('-').reverse().join('.');
 return x.time ? date+' · '+x.time+' · '+(x.zone==='Z'?'UTC':x.zone?'UTC'+x.zone:'пояс устройства, если не изменить') : date+' · время не указано';
}
function deadlineFeedback(s){
 $('deadlineFeedback').textContent=s;
 $('deadlineFeedback').classList.toggle('hidden',!s);
}
function clearDeadlineInput(){
 deadlineAnalysis?.abort();deadlineAnalysis=null;++deadlineEpoch;deadlineEditId=null;
 $('deadlineForm').reset();$('deadlinePaste').open=false;
 $('deadlineImage').value=$('deadlineMail').value='';
 $('deadlineFound').classList.add('hidden');$('deadlineCandidates').replaceChildren();deadlineFeedback('');
 for(const id of ['deadlinePickImage','deadlinePickMail','deadlineAnalyze','deadlineSave'])$(id).disabled=false;
}
function clearDeadlines(){
 clearDeadlineInput();deadlineSelected=null;$('deadlineList').replaceChildren();
 $('deadlineDialog').close();$('deadlineAppleDialog').close();
 $('deadlineAppleTitle').textContent='';$('deadlineAppleDetails').textContent='';
}
function openDeadlineEditor(item){
 if(!vault||busy)return;
 clearDeadlineInput();
 deadlineEditId=item?.id||null;
 $('deadlineHeading').textContent=item?'Изменить срок':'Новый срок';
 if(item){
  $('deadlineTitle').value=item.title;$('deadlineDate').value=item.date;$('deadlineTime').value=item.time;$('deadlineZone').value=item.zone;
 }
 $('deadlineDialog').showModal();
}
function deadlineCandidates(text){
 const root=$('deadlineCandidates');root.replaceChildren();
 let list=[];
 try{list=globalThis.BastionDeadlineParse.extract(text).slice(0,6);}catch{}
 for(const obj of list){
  if(!validDeadlineDate(obj.date))continue;
  const btn=infButton(deadlineDescribe(obj),()=>{
   $('deadlineDate').value=obj.date;$('deadlineTime').value=obj.time||'';$('deadlineZone').value=obj.zone||'';
   root.replaceChildren();$('deadlineFound').classList.add('hidden');
   deadlineFeedback(obj.time?(obj.zone?'Проверь дату, время и пояс.':'Часовой пояс не найден. Укажи его или подтверди пояс устройства при сохранении.'):'Найдена только дата. Если знаешь точное время, добавь его вручную.');
   $('deadlineTitle').focus();
  },'btn secondary full');
  if(obj.label)btn.append(make('small','deadline-context',obj.label));
  root.append(btn);
 }
 $('deadlineFound').classList.toggle('hidden',!root.childElementCount);
 deadlineFeedback(root.childElementCount?'Нажми на нужную дату. Ничего ещё не сохранено.':'Не нашёл полную дату с годом. Введи её вручную.');
}
async function runDeadlineInput(mode,file){
 if(!vault||!$('deadlineDialog').open)return;
 deadlineAnalysis?.abort();const controller=new AbortController();deadlineAnalysis=controller;
 const attempt=++deadlineEpoch;
 const active=()=>attempt===deadlineEpoch&&!!vault&&$('deadlineDialog').open&&!document.hidden&&!controller.signal.aborted;
 $('deadlineFound').classList.add('hidden');$('deadlineCandidates').replaceChildren();
 for(const id of ['deadlinePickImage','deadlinePickMail','deadlineAnalyze','deadlineSave'])$(id).disabled=true;
 try{
  let text;
  if(mode==='image'){
   deadlineFeedback('Читаю скриншот на устройстве…');
   text=await globalThis.BastionDeadlineOCR.read(file,{signal:controller.signal,onProgress:({status,progress})=>{if(active()&&typeof progress==='number'&&/recognizing/i.test(status))deadlineFeedback('Распознаю текст · '+Math.round(progress*100)+'%');}});
  }else if(mode==='file'){
   deadlineFeedback('Читаю выбранный файл…');
   text=await globalThis.BastionDeadlineParse.readTextFile(file);
  }else text=$('deadlineText').value;
  if(active()){
   $('deadlineText').value='';$('deadlinePaste').open=false;
   deadlineCandidates(String(text||''));
  }
 }catch{
  if(active())deadlineFeedback(mode==='image'?'Не удалось прочитать скрин. Попробуй PNG или JPEG без мелкого размытого текста, либо вставь текст.':'Файл не удалось прочитать. Скопируй текст письма и вставь сюда.');
 }finally{
  if(active())for(const id of ['deadlinePickImage','deadlinePickMail','deadlineAnalyze','deadlineSave'])$(id).disabled=false;
 }
}
function renderDeadlines(){
 const root=$('deadlineList');root.replaceChildren();if(!vault)return;
 const items=[...(vault.deadlines||[])];
 const temp=x=>+new Date(x.date+'T'+(x.time||'23:59')+(x.zone||''));
 items.sort((a,b)=>(temp(a)<Date.now())-(temp(b)<Date.now())||temp(a)-temp(b));
 $('deadlineHomeLabel').textContent=items.length?'Сроки и подписки · '+items.length:'Сроки и подписки';
 for(const item of items){
  const card=make('article','deadline-card');
  const label=make('div','deadline-card-title',item.title);
  const due=make('div','deadline-due',deadlineDescribe(item));
  due.dataset.overdue=String(temp(item)<Date.now());
  const actions=make('div','deadline-actions');
  actions.append(infButton('Добавить в iPhone',()=>openAppleDeadline(item),'btn secondary'),infButton('Изменить',()=>openDeadlineEditor(item),'btn secondary'));
  const remove=infButton('Удалить',async()=>{
   if(!vault||busy||!confirm('Удалить срок из BASTION? Записи в Календаре или Напоминаниях это не удалит.'))return;
   if(await evoSave({...vault,deadlines:(vault.deadlines||[]).filter(x=>x.id!==item.id)},'Срок удалён.'))renderDeadlines();
  },'ghost');
  remove.setAttribute('aria-label','Удалить срок: '+item.title);
  card.append(label,due,actions,remove);root.append(card);
 }
 if(!items.length)root.append(make('p','pad','Добавь первый срок из письма или скриншота.'));
}
function openAppleDeadline(item){
 if(!vault)return;deadlineSelected=item;
 $('deadlineAppleTitle').textContent=item.title;$('deadlineAppleDetails').textContent=deadlineDescribe(item);
 $('deadlineAppleRealTitle').checked=false;
 $('deadlineCalendarAlert').value='0';$('deadlineCalendarAlert').disabled=!item.time;
 $('deadlineAppleStatus').textContent='';
 $('deadlineAppleDialog').showModal();
}
function attachDeadlines(){
 $('deadlineAdd').onclick=()=>openDeadlineEditor();
 $('deadlineClose').onclick=()=>$('deadlineDialog').close();
 $('deadlineDialog').addEventListener('close',()=>{if(!$('deadlineDialog').open)clearDeadlineInput();});
 $('deadlinePickImage').onclick=()=>$('deadlineImage').click();
 $('deadlinePickMail').onclick=()=>$('deadlineMail').click();
 for(const [id,mode] of [['deadlineImage','image'],['deadlineMail','file']])$(id).onchange=e=>{
  const file=e.target.files?.[0];e.target.value='';if(file)runDeadlineInput(mode,file);
 };
 $('deadlineAnalyze').onclick=()=>runDeadlineInput('paste');
 $('deadlineForm').onsubmit=async e=>{
  e.preventDefault();if(!vault||busy||!$('deadlineDialog').open)return;
  const title=$('deadlineTitle').value.trim(),date=$('deadlineDate').value,time=$('deadlineTime').value;
  const typedZone=$('deadlineZone').value.trim().toUpperCase();
  let zone='';
  try{if(time)zone=typedZone||BastionDeadlineApple.resolvedOffset(date,time);}
  catch{return deadlineFeedback('Это местное время неоднозначно или не существует. Укажи точный часовой пояс, например +04:00.');}
  const item={id:deadlineEditId||crypto.randomUUID(),title,date,time,zone};
  if(!validDeadline(item))return deadlineFeedback(time?'Проверь дату, время и пояс. Пример пояса: +04:00.':'Проверь название и дату.');
  if(time&&!typedZone&&!confirm('Сохранить время '+time+' с часовым поясом устройства UTC'+zone+'?'))return;
  const old=vault.deadlines||[];
  if(!deadlineEditId&&old.length>=500)return deadlineFeedback('В сейфе уже 500 сроков.');
  const next=deadlineEditId?old.map(x=>x.id===deadlineEditId?item:x):[...old,item];
  $('deadlineSave').disabled=true;
  const saved=await evoSave({...vault,deadlines:next},'Срок сохранён.');
  if(saved&&vault){$('deadlineDialog').close();renderDeadlines();}
  $('deadlineSave').disabled=false;
 };
 $('deadlineAppleClose').onclick=()=>$('deadlineAppleDialog').close();
 $('deadlineAppleDialog').addEventListener('close',()=>{if(!$('deadlineAppleDialog').open){deadlineSelected=null;$('deadlineAppleTitle').textContent='';$('deadlineAppleDetails').textContent='';}});
 const options=()=>({includeTitle:$('deadlineAppleRealTitle').checked,alertDays:Number($('deadlineCalendarAlert').value)});
 $('deadlineCalendar').onclick=async()=>{
  if(!deadlineSelected||!vault)return;
  try{
   const item=deadlineSelected, opts=options();
   if(!await BastionDeadlineApple.shareCalendar(item,opts)){
    if(!vault)return;
    BastionDeadlineApple.downloadCalendar(item,opts);
    $('deadlineAppleStatus').textContent='Файл подготовлен. Открой его для добавления в Календарь.';
   }else if(vault) $('deadlineAppleStatus').textContent='Файл передан. Проверь, что событие добавлено в Календарь.';
  }catch(e){if(vault&&e?.name!=='AbortError')$('deadlineAppleStatus').textContent='Не удалось передать событие. Проверь дату и время.';}
 };
 $('deadlineCopyIos').onclick=()=>{if(vault&&deadlineSelected)copyToClipboard(BastionDeadlineApple.reminderText(deadlineSelected,options()),'Срок');};
 $('deadlineReminder').onclick=()=>{
  if(!deadlineSelected||!vault)return;
  try{location.href=BastionDeadlineApple.reminderURL(deadlineSelected,options());}
  catch{$('deadlineAppleStatus').textContent='Не удалось открыть «Команды». Проверь настройку и время.';}
 };
}

init();
})();