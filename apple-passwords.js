'use strict';
/* Local reader for Apple's Safari password export. No network or storage APIs. */
globalThis.BastionApplePasswords = (() => {
  const maxBytes = 16 * 1024 * 1024;
  const badZip = () => Error('ZIP повреждён или имеет неподдерживаемый формат. Распакуй его в «Файлах» и выбери CSV.');
  function crc32(bytes) {
    let c = 0xffffffff;
    for (const b of bytes) {
      c ^= b;
      for (let k = 0; k < 8; k++) c = (c >>> 1) ^ ((c & 1) ? 0xedb88320 : 0);
    }
    return (c ^ 0xffffffff) >>> 0;
  }
  async function unzipCsv(bytes) {
    if (bytes.length < 22) throw badZip();
    const d = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    const w = i => d.getUint16(i, true), u = i => d.getUint32(i, true);
    let end = bytes.length - 22;
    for (; end >= Math.max(0, bytes.length - 65557); end--) {
      if (u(end) === 0x06054b50 && end + 22 + w(end + 20) === bytes.length) break;
    }
    if (end < Math.max(0, bytes.length - 65557)) throw badZip();
    const count = w(end + 10), start = u(end + 16);
    if (w(end + 4) || w(end + 6) || w(end + 8) !== count || count > 256 || start + u(end + 12) !== end) throw badZip();
    let at = start;
    const matches = [];
    for (let n = 0; n < count; n++) {
      if (at + 46 > end || u(at) !== 0x02014b50) throw badZip();
      const nameLength = w(at + 28);
      const next = at + 46 + nameLength + w(at + 30) + w(at + 32);
      if (next > end || w(at + 34)) throw badZip();
      const nameBytes = bytes.subarray(at + 46, at + 46 + nameLength);
      const name = new TextDecoder().decode(nameBytes);
      if (/\.csv$/i.test(name) && !name.split('/').some(s => s === '__MACOSX' || s.startsWith('._'))) {
        matches.push({nameBytes, flags:w(at+8), method:w(at+10), crc:u(at+16), packed:u(at+20), size:u(at+24), offset:u(at+42)});
      }
      at = next;
    }
    if (at !== end) throw badZip();
    if (matches.length !== 1) throw Error('Нужен один CSV с паролями. Распакуй ZIP в «Файлах» и выбери файл с паролями.');
    const {nameBytes,flags,method,crc,packed,size,offset} = matches[0];
    if ((flags & 0x2041) || size > maxBytes || offset + 30 > start || u(offset) !== 0x04034b50 ||
        w(offset+6) !== flags || w(offset+8) !== method || w(offset+26) !== nameBytes.length) throw badZip();
    const dataStart = offset + 30 + nameBytes.length + w(offset+28);
    if (dataStart + packed > start || nameBytes.some((x,i) => x !== bytes[offset+30+i])) throw badZip();
    const source = bytes.subarray(dataStart, dataStart + packed);
    let plain;
    if (method === 0 && packed === size) plain = source;
    else if (method === 8) {
      let decoder;
      try { decoder = new DecompressionStream('deflate-raw'); } catch { throw badZip(); }
      const reader = new Blob([source]).stream().pipeThrough(decoder).getReader();
      plain = new Uint8Array(size);
      let pos = 0;
      try {
        for (;;) {
          const {value,done} = await reader.read();
          if (done) break;
          if (pos + value.length > size) throw badZip();
          plain.set(value, pos);
          pos += value.length;
        }
        if (pos !== size) throw badZip();
      } catch {
        plain.fill(0);
        await reader.cancel().catch(() => {});
        throw badZip();
      } finally { reader.releaseLock(); }
    } else throw badZip();
    if (crc32(plain) !== crc) { plain.fill(0); throw badZip(); }
    return plain;
  }
  async function read(file) {
    if (file.size < 1 || file.size > maxBytes) throw Error('Выбери непустой ZIP или CSV размером до 16 МБ.');
    const bytes = new Uint8Array(await file.arrayBuffer());
    let plain = bytes;
    try {
      if (/\.zip$/i.test(file.name) || (bytes[0] === 80 && bytes[1] === 75 && bytes[2] === 3 && bytes[3] === 4)) {
        plain = await unzipCsv(bytes);
      }
      try { return new TextDecoder('utf-8', {fatal:true}).decode(plain); }
      catch { throw Error('Файл не читается как CSV в UTF-8. Экспортируй пароли заново.'); }
    } finally { plain.fill(0); if (plain !== bytes) bytes.fill(0); }
  }
  return Object.freeze({read});
})();
