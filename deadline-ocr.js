'use strict';
// BASTION OCR: self-hosted Tesseract worker, no screenshot upload or persistence.
(() => {
  const sources = new URL('./ocr/', document.currentScript.src);
  const maxBytes = 15 * 1024 * 1024;
  const maxInputPixels = 32_000_000;
  const allowedTypes = new Set(['image/png','image/jpeg','image/webp','image/heic','image/heif']);
  const maxSide = 2600;
  const maxPixels = 3_900_000;
  const timeoutMs = 45_000;
  let active;
  const abortError = () => new DOMException('Распознавание отменено.', 'AbortError');
  async function prepare(file) {
    if (!(file instanceof Blob) || !file.size || file.size > maxBytes) {
      throw new Error('Выбери изображение размером не более 15 МБ.');
    }
    const normalized = file.type.toLowerCase();
    if (normalized && !allowedTypes.has(normalized)) {
      throw new Error('Выбери скриншот PNG, JPEG, WebP или HEIC.');
    }
    // Browser decoding avoids embedding metadata or processing arbitrary file formats in OCR.
    let bitmap;
    let canvas;
    try {
      if (typeof createImageBitmap !== 'function') {
        throw new Error('Этот браузер не умеет читать скриншоты. Вставь текст вручную.');
      }
      try { bitmap = await createImageBitmap(file); }
      catch { throw new Error('Этот формат изображения не открылся. Попробуй скриншот PNG или вставь текст.'); }
      const {width, height} = bitmap;
      if (!width || !height || width * height > maxInputPixels) {
        throw new Error('Скриншот слишком большой. Обрежь его до блока с датой.');
      }
      const scale = Math.min(1, maxSide / Math.max(width, height), Math.sqrt(maxPixels / (width * height)));
      canvas = document.createElement('canvas');
      canvas.width = Math.max(1, Math.round(width * scale));
      canvas.height = Math.max(1, Math.round(height * scale));
      const ctx = canvas.getContext('2d', {alpha:false});
      if (!ctx) throw new Error('Не удалось обработать изображение.');
      ctx.fillStyle = '#fff';
      ctx.fillRect(0,0,canvas.width,canvas.height);
      ctx.drawImage(bitmap,0,0,canvas.width,canvas.height);
      const encoded = await new Promise(resolve => canvas.toBlob(resolve,'image/png'));
      if (!encoded) throw new Error('Не удалось обработать изображение.');
      return new Uint8Array(await encoded.arrayBuffer());
    } finally {
      bitmap?.close();
      if (canvas) { canvas.width=0; canvas.height=0; }
    }
  }
  async function read(file, {signal,onProgress}={}) {
    if (active) throw new Error('Уже читаю другой скриншот.');
    if (signal?.aborted || document.hidden) throw abortError();
    const id = 'deadline-local-ocr';
    let worker, pending, sequence = 0, timer;
    let rejectStopped;
    const stopped = new Promise((_,reject) => { rejectStopped=reject; });
    const abort = () => rejectStopped(abortError());
    const hidden = () => { if (document.hidden) abort(); };
    active = {abort};
    signal?.addEventListener('abort',abort,{once:true});
    document.addEventListener('visibilitychange',hidden);
    window.addEventListener('pagehide',abort,{once:true});
    timer = setTimeout(() => rejectStopped(new Error(
      'Распознавание заняло слишком много времени. Обрежь скриншот или вставь текст.')),timeoutMs);
    function report(status,progress) {
      if (typeof onProgress === 'function') {
        try { onProgress({status,progress}); } catch {}
      }
    }
    function run(action,payload,transfer=[]) {
      const jobId = ++sequence;
      return new Promise((resolve,reject) => {
        pending = {resolve,reject,action,jobId};
        worker.postMessage({workerId:id,jobId,action,payload},transfer);
      });
    }
    try {
      report('preparing image',0);
      const image = await Promise.race([prepare(file),stopped]);
      worker = new Worker(new URL('worker.min.js',sources));
      worker.onmessage = ({data}) => {
        if (!pending || data?.workerId!==id || data.jobId!==pending.jobId || data.action!==pending.action) return;
        if (data.status==='progress') {
          report(data.data?.status, Math.max(0,Math.min(1,Number(data.data?.progress)||0)));
          return;
        }
        const {resolve,reject} = pending; pending=undefined;
        if(data.status==='resolve') resolve(data.data);
        else reject(new Error('Распознавание не запустилось. Проверь, что файлы OCR установлены.'));
      };
      worker.onerror = worker.onmessageerror = () => rejectStopped(new Error('Не удалось открыть встроенный OCR.'));
      await Promise.race([run('load',{options:{lstmOnly:true,logging:false,corePath:new URL('tesseract-core-lstm.js',sources).href}}),stopped]);
      const langs=['rus','eng'];
      await Promise.race([run('loadLanguage',{langs,options:{cacheMethod:'none',gzip:true,lstmOnly:true,langPath:sources.href}}),stopped]);
      await Promise.race([run('initialize',{langs,oem:1,config:{}}),stopped]);
      const result = await Promise.race([run('recognize',{image,options:{tessedit_pageseg_mode:11},output:{text:true}},[image.buffer]),stopped]);
      return String(result?.text||'').trim().slice(0,20_000);
    } finally {
      if (worker) worker.terminate();
      clearTimeout(timer);
      signal?.removeEventListener('abort',abort);
      document.removeEventListener('visibilitychange',hidden);
      window.removeEventListener('pagehide',abort);
      active=undefined;
    }
  }
  window.BastionDeadlineOCR=Object.freeze({read,cancel:()=>active?.abort()});
})();
