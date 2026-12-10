/* Local date and mail-text reader; does not execute HTML or issue requests. */
(function (root) {
  'use strict';
  const maxFile = 1024 * 1024;
  const maxText = 80_000;
  const ru = [
    'январь|января|янв', 'февраль|февраля|фев', 'март|марта|мар',
    'апрель|апреля|апр', 'май|мая', 'июнь|июня|июн',
    'июль|июля|июл', 'август|августа|авг', 'сентябрь|сентября|сент|сен',
    'октябрь|октября|окт', 'ноябрь|ноября|ноя', 'декабрь|декабря|дек'
  ];
  const en = [
    'january|jan', 'february|feb', 'march|mar', 'april|apr', 'may', 'june|jun',
    'july|jul', 'august|aug', 'september|sept|sep', 'october|oct', 'november|nov', 'december|dec'
  ];
  const monthMap = new Map();
  [...ru, ...en].forEach((words, i) => words.split('|').forEach(w => monthMap.set(w, i % 12 + 1)));
  const months = [...monthMap.keys()].sort((a,b) => b.length-a.length).join('|');
  const start = '(?<![\\p{L}\\p{N}])';
  const end = '(?![\\p{L}\\p{N}])';
  const patterns = [
    [new RegExp(start + '(\\d{4})[-.](\\d{1,2})[-.](\\d{1,2})(?=$|T\\d|[^\\p{L}\\p{N}])','giu'),
      m => [[m[1], m[2], m[3]]]],
    [new RegExp(start + '(\\d{1,2})([./-])(\\d{1,2})\\2(\\d{4})' + end,'giu'), m => {
      const [,d,sep,mo,y] = m;
      if (sep === '/' && +mo > 12) return [[y,d,mo]];
      const first = [y,mo,d];
      return sep === '/' && +d <= 12 && +mo <= 12 && +d !== +mo ? [first,[y,d,mo]] : [first];
    }],
    [new RegExp(start + '(\\d{1,2})(?:st|nd|rd|th)?\\s+(' + months + ')\\.?(?:\\s*,)?\\s+(\\d{4})' + end,'giu'),
      m => [[m[3], monthMap.get(m[2].toLowerCase()), m[1]]]],
    [new RegExp(start + '(' + en.join('|') + ')\\.?\\s+(\\d{1,2})(?:st|nd|rd|th)?(?:\\s*,)?\\s+(\\d{4})' + end,'giu'),
      m => [[m[3], monthMap.get(m[1].toLowerCase()), m[2]]]]
  ];
  const pad = n => String(n).padStart(2,'0');
  function toDate(y,mo,d) {
    y=+y;mo=+mo;d=+d;
    if (y<1000 || y>9999 || mo<1 || mo>12 || d<1 || d>31) return '';
    const x=new Date(Date.UTC(y,mo-1,d));
    return x.getUTCFullYear()===y && x.getUTCMonth()===mo-1 && x.getUTCDate()===d ?
      String(y)+'-'+pad(mo)+'-'+pad(d) : '';
  }
  function offset(raw) {
    if (!raw) return '';
    const normalized = raw.replace(/\s+/gu,'').replace(/−/gu,'-').toUpperCase();
    if (normalized==='Z' || normalized==='UTC' || normalized==='GMT') return 'Z';
    if (normalized==='МСК' || normalized==='MSK') return '+03:00';
    const match = /^(?:UTC|GMT)?([+-])(\d{1,2})(?::?(\d{2}))?$/u.exec(normalized);
    if (!match) return '';
    const [,sign,h,m='00']=match;
    return +h<=14 && +m<60 && (+h!==14 || +m===0) ? sign+pad(+h)+':'+m : '';
  }
  function timeAfter(text, i) {
    const tail=text.slice(i,i+110);
    const m=/^(?:[ \t]*(?:г\.|года(?=[ \t,;]|$)|г(?=[ \t]))(?=[ \t,;]|$))?(?:(?:[ \t]*T(?=\d))|(?:[ \t]*(?:[,;][ \t]*)?(?:в[ \t]+|at[ \t]+)?))(?:(\d{1,2})[:.](\d{2})(?::\d{2}(?:\.\d+)?)?(?:[ \t]*(a\.?m\.?|p\.?m\.?)(?![a-z]))?|(\d{1,2})[ \t]*(a\.?m\.?|p\.?m\.?)(?![a-z]))(?!\d)/iu.exec(tail);
    if(!m) return {time:'',zone:'',used:0};
    // A dotted number may be a price, not a time; require an explicit time word.
    if(m[1] && m[0].includes(m[1]+'.'+m[2]) && !/(?:в|at)[ \t]+\d{1,2}\./iu.test(m[0]))
      return {time:'',zone:'',used:0};
    let h=+(m[1]??m[4]), min=+(m[2]??0);
    const pm=m[3]??m[5];
    if(pm){if(h<1||h>12)return {time:'',zone:'',used:0}; h=h%12+(pm.toLowerCase().startsWith('p')?12:0);}
    if(h>23 || min>59) return {time:'',zone:'',used:0};
    const tz=/^[ \t]*(?:\([ \t]*)?((?:UTC|GMT)(?:[ \t]*[+−-][ \t]*\d{1,2}(?::?\d{2})?)?|[+−-]\d{2}(?::?\d{2})|Z|МСК|MSK)(?![\p{L}\p{N}:])/iu.exec(tail.slice(m[0].length));
    return {time:pad(h)+':'+pad(min),zone:offset(tz?.[1]),used:m[0].length+(tz?.[0].length??0)};
  }
  const pos=/истека|заканчива|продле|обновит|окончани|действ(?:ует|ителен|ительна) до|списа|окончит|оплачено к|пробный период.{0,18}(?:до|истек)|оплати(?:ть|те) до|\b(?:expires?|expiration|expir(?:es|ing)|renews?|renewal|next (?:charge|payment|billing)|valid (?:to|until|through)|ends?|due|deadline|charged on)\b/giu;
  const neg=/начина|начало|письмо от|оформлен|счет от|счёт от|оплачено|успешная оплата|\b(?:issued|starts?|created|purchased|paid|sent|invoice date|receipt date)\b/giu;
  function relevance(text) {
    const excerpt = text.replace(/\s+/gu,' ').trim();
    return {score:[...excerpt.matchAll(pos)].length*4-[...excerpt.matchAll(neg)].length*3};
  }
  function extract(value) {
    if(typeof value !== 'string')return [];
    const text=value.slice(0,maxText).normalize('NFKC').replace(/\r\n?/gu,'\n').replace(/[\u00a0\u202f]/gu,' ');
    const found=[];
    for(const [re,todates] of patterns){
      for(const m of text.matchAll(re)){
        const dates=todates(m);
        const dateEnd=m.index+m[0].length;
        const {time,zone,used}=timeAfter(text,dateEnd);
        let sepLeft=Math.max(text.lastIndexOf('\n', m.index-1),text.lastIndexOf(';',m.index-1));
        const firstLeft=text.slice(Math.max(sepLeft+1,m.index-140),m.index);
        // Keep context local to the same sentence where possible; don't split dotted dates.
        const lastSentence=firstLeft.search(/(?:[.!?]\s+)(?!.*[.!?]\s+)/u);
        if(lastSentence>=0) sepLeft=Math.max(sepLeft,m.index-firstLeft.length+lastSentence);
        let sepRight=text.indexOf('\n',dateEnd+used);
        if(sepRight<0)sepRight=text.length;
        const duration=text.slice(dateEnd+used,Math.min(sepRight,dateEnd+used+100));
        const nextSentence=duration.search(/[!?;]|\.\s/u);
        if(nextSentence>=0)sepRight=Math.min(sepRight,dateEnd+used+nextSentence);
        const excerpt=text.slice(Math.max(sepLeft+1,m.index-135),Math.min(sepRight,dateEnd+used+85)).replace(/\s+/gu,' ').trim();
        const {score}=relevance(excerpt);
        for(const [y,mo,d] of dates){
          const date=toDate(y,mo,d);if(!date)continue;
          const label=(dates.length>1?'Неоднозначный формат даты. ':'')+excerpt.slice(0,200);
          found.push({date,time,zone,label,score:score+(time?1:0)+(zone?1:0),i:m.index});
        }
      }
    }
    found.sort((a,b)=>b.score-a.score||a.i-b.i);
    const seen=new Set(),out=[];
    for(const {date,time,zone,label} of found){
      const key=[date,time,zone].join('|');
      if(seen.has(key))continue;
      seen.add(key);out.push({date,time,zone,label});
      if(out.length>=12)break;
    }
    return out;
  }

  const pasteError='Не удалось прочитать обычный текст письма. Открой письмо и вставь сюда нужный фрагмент.';
  function splitEntity(raw) {
    const at = raw.indexOf('\n\n');
    if(at<0 || at>16384) throw Error(pasteError);
    const unfolded=raw.slice(0,at).replace(/\n[\t ]+/gu,' ');
    const headers=new Map();
    for(const line of unfolded.split('\n')){
      const m=/^([A-Za-z0-9-]+):\s*(.*)$/u.exec(line);
      if(!m)continue;
      const key=m[1].toLowerCase();
      if(!headers.has(key))headers.set(key,m[2]);
    }
    if(!headers.size)throw Error(pasteError);
    return {headers,body:raw.slice(at+2)};
  }
  function parameter(header,name) {
    const m=new RegExp('(?:^|;)\\s*'+name+'\\s*=\\s*(?:"([^"\\r\\n]*)"|([^;\\s]+))','iu').exec(header);
    return (m?.[1]??m?.[2]??'');
  }
  function decodeBody(body, encoding, charset) {
    let bytes;
    const c=charset?.toLowerCase()||'utf-8';
    if(!/^(?:utf-?8|us-ascii|ascii|windows-1251|cp1251|koi8-r|iso-8859-[15]|windows-1252)$/u.test(c))throw Error(pasteError);
    if(encoding==='base64'){
      const base=body.replace(/\s+/gu,'');
      if(base.length>maxFile||!/^[A-Za-z0-9+/]*={0,2}$/u.test(base))throw Error(pasteError);
      try {bytes=Uint8Array.from(atob(base),x=>x.charCodeAt(0));}catch{throw Error(pasteError);}
    } else if(encoding==='quoted-printable'){
      const str=body.replace(/=\n/gu,'');
      const buf=[];
      for(let i=0;i<str.length;i++){
        const pair=str.slice(i+1,i+3);
        if(str[i]==='='&&/^[\da-f]{2}$/iu.test(pair)){buf.push(parseInt(pair,16));i+=2;}
        else buf.push(str.charCodeAt(i));
      }
      bytes=Uint8Array.from(buf);
    } else if(!encoding || ['7bit','8bit','binary'].includes(encoding)){
      if (body.includes('\ufffd') || /[^\u0000-\u00ff]/u.test(body)) {
        if(c==='utf-8'||c==='utf8')return body;
      }
      bytes=Uint8Array.from(body,x=>x.charCodeAt(0));
    } else throw Error(pasteError);
    try{return new TextDecoder(c,{fatal:true}).decode(bytes);}catch{throw Error(pasteError);}
  }
  function mailEntity(raw, depth, scope) {
    if (depth>5 || ++scope.count>50)return '';
    const {headers,body}=splitEntity(raw);
    const ctype=headers.get('content-type')||'text/plain';
    const disp=headers.get('content-disposition')||'';
    if(/^attachment\b/iu.test(disp)||parameter(disp,'filename')||parameter(ctype,'name'))return '';
    if(/^multipart\//iu.test(ctype)){
      const boundary=parameter(ctype,'boundary');
      if(!boundary||boundary.length>120)return '';
      let part=null;
      for(const line of body.split('\n')){
        const trim=line.trimEnd();
        if(trim==='--'+boundary||trim==='--'+boundary+'--'){
          if(part!==null){
            try{
              const selected=mailEntity(part.join('\n'),depth+1,scope);
              if(selected.trim())return selected;
            }catch{/* skip unreadable sibling and try another content part */}
          }
          if(trim.endsWith(boundary+'--'))break;
          part=[];
        } else if(part!==null)part.push(line);
      }
      return '';
    }
    if(!/^text\/plain(?:\s*;|\s*$)/iu.test(ctype))return '';
    return decodeBody(body,(headers.get('content-transfer-encoding')||'').trim().toLowerCase(),parameter(ctype,'charset'));
  }
  async function readTextFile(file) {
    if(!file || typeof file.arrayBuffer!=='function' || file.size>maxFile || file.size===0)throw Error('Выбери текстовый файл или письмо размером до 1 МБ.');
    if(!/\.(?:txt|eml)$/iu.test(file.name||''))throw Error('Поддерживаются .txt и .eml. Можно также вставить текст письма.');
    const bytes=await file.arrayBuffer();
    let result;
    if(/\.eml$/iu.test(file.name)){
      // Preserve source bytes when inspecting MIME boundaries and headers.
      const u=new Uint8Array(bytes);
      let raw='';
      for(let i=0;i<u.length;i+=8192)raw+=String.fromCharCode(...u.subarray(i,i+8192));
      result=mailEntity(raw.replace(/^\xef\xbb\xbf/u,'').replace(/\r\n?/gu,'\n'),0,{count:0});
    } else {
      try {result=new TextDecoder('utf-8',{fatal:true}).decode(bytes);}
      catch {result=new TextDecoder('windows-1251',{fatal:true}).decode(bytes);}
    }
    result=result.replace(/\0/gu,'').trim();
    if(!result || /[\u0001-\u0008\u000e-\u001f]/u.test(result))throw Error(pasteError);
    return result.slice(0,maxText);
  }
  const api=Object.freeze({extract,readTextFile});
  if(typeof module==='object'&&module.exports)module.exports=api;
  if(root)root.BastionDeadlineParse=api;
})(typeof globalThis==='undefined'?undefined:globalThis);
