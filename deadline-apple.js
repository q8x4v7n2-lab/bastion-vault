'use strict';
(function (root) {
  const titleDefault = 'Срок · BASTION';
  const shortcutName = 'BASTION Напоминание';
  const EOL = '\r\n';
  const encoder = new TextEncoder();
  const pad = (n, width = 2) => String(n).padStart(width, '0');

  function safeTitle(item, includeTitle) {
    if (includeTitle !== true || typeof item?.title !== 'string') return titleDefault;
    const clean = item.title.replace(/[\u0000-\u001f\u007f-\u009f\u2028\u2029\u202a-\u202e\u2066-\u2069]/g, ' ')
      .replace(/\s+/gu, ' ').trim();
    return Array.from(clean).slice(0, 100).join('') || titleDefault;
  }

  function dateParts(date) {
    const m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(date || '');
    if (!m) throw Error('Выбери полную дату с годом.');
    const y = Number(m[1]), month = Number(m[2]), day = Number(m[3]);
    const utc = new Date(Date.UTC(y, month - 1, day));
    if (y < 1900 || y > 9998 || utc.getUTCFullYear() !== y || utc.getUTCMonth() + 1 !== month || utc.getUTCDate() !== day)
      throw Error('Такой даты нет.');
    return { y, month, day, utc };
  }

  function timeParts(time) {
    const m = /^(\d{2}):(\d{2})$/.exec(time || '');
    if (!m || +m[1] > 23 || +m[2] > 59) throw Error('Укажи время в формате ЧЧ:ММ.');
    return { h:+m[1], min:+m[2] };
  }

  function offsetMinutes(zone) {
    if (zone === 'Z') return 0;
    const m = /^([+-])(\d{2}):(\d{2})$/.exec(zone || '');
    if (!m || +m[2] > 14 || +m[3] > 59 || (+m[2] === 14 && +m[3] !== 0))
      throw Error('Часовой пояс должен быть UTC или смещением вроде +04:00.');
    return (m[1] === '-' ? -1 : 1) * (+m[2] * 60 + +m[3]);
  }

  // A local input is resolved against the device zone only after a user action.
  // Never guess a DST gap/overlap: two possible instants require an explicit offset.
  function localInstant(date, time) {
    const {y, month, day} = date, {h, min} = time;
    const base = Date.UTC(y, month - 1, day, h, min);
    const offsets = new Set();
    for (let hour = -36; hour <= 36; hour += 6)
      offsets.add(new Date(base + hour * 3600000).getTimezoneOffset());
    const matches = [];
    for (const offset of offsets) {
      const dt = new Date(base + offset * 60000);
      if (dt.getFullYear() === y && dt.getMonth() === month - 1 && dt.getDate() === day &&
          dt.getHours() === h && dt.getMinutes() === min) matches.push(dt);
    }
    if (!matches.length) throw Error('Такого местного времени нет из-за перевода часов. Проверь время или задай смещение.');
    if (matches.length > 1) throw Error('Это время повторяется при переводе часов. Задай смещение, например +03:00.');
    return matches[0];
  }

  function instant(item) {
    const date = dateParts(item?.date);
    if (!item.time) return null;
    const time = timeParts(item.time);
    if (!item.zone) return localInstant(date, time);
    return new Date(Date.UTC(date.y, date.month - 1, date.day, time.h, time.min) - offsetMinutes(item.zone)*60000);
  }

  function resolvedOffset(date, time) {
    const minutes = -localInstant(dateParts(date), timeParts(time)).getTimezoneOffset();
    return (minutes < 0 ? '-' : '+') + pad(Math.floor(Math.abs(minutes) / 60)) + ':' + pad(Math.abs(minutes) % 60);
  }

  function compactDate(dt) {
    return pad(dt.getUTCFullYear(), 4) + pad(dt.getUTCMonth() + 1) + pad(dt.getUTCDate());
  }
  function compactStamp(dt) {
    return compactDate(dt) + 'T' + pad(dt.getUTCHours()) + pad(dt.getUTCMinutes()) + pad(dt.getUTCSeconds()) + 'Z';
  }
  const icalText = (s) => s.replace(/\\/g,'\\\\').replace(/,/g,'\\,').replace(/;/g,'\\;').replace(/\n/g,'\\n');

  function fold(line) {
    let count = 0, out = '';
    for (const cp of line) {
      const bytes = encoder.encode(cp).length;
      if (count + bytes > 75) { out += EOL + ' '; count = 1; }
      count += bytes;
      out += cp;
    }
    return out;
  }

  function toICS(item, {includeTitle = false, alertDays = 0} = {}) {
    const dt = instant(item);
    const title = icalText(safeTitle(item, includeTitle));
    if (![0,1,7].includes(alertDays)) throw Error('Доступные уведомления: за день, за неделю или без уведомления.');
    if (!dt && alertDays) throw Error('Чтобы поставить уведомление к точному времени, сначала укажи время срока.');
    const id = /^[\da-f]{8}-(?:[\da-f]{4}-){3}[\da-f]{12}$/i.test(item.id || '') ? item.id : root.crypto.randomUUID();
    const lines = [
      'BEGIN:VCALENDAR', 'VERSION:2.0', 'PRODID:-//BASTION VAULT//Deadlines//RU', 'CALSCALE:GREGORIAN',
      'BEGIN:VEVENT', 'UID:' + id.toLowerCase() + '@bastion.invalid',
      'DTSTAMP:' + compactStamp(new Date()), 'SUMMARY:' + title,
    ];
    if (dt) {
      lines.push('DTSTART:' + compactStamp(dt));
      lines.push('DURATION:PT1M');
    } else {
      const {utc} = dateParts(item.date);
      lines.push('DTSTART;VALUE=DATE:' + compactDate(utc));
      lines.push('DTEND;VALUE=DATE:' + compactDate(new Date(utc.getTime() + 86400000)));
      lines.push('TRANSP:TRANSPARENT');
    }
    if (alertDays) lines.push('BEGIN:VALARM','ACTION:DISPLAY','TRIGGER:-P' + alertDays + 'D','DESCRIPTION:Срок · BASTION','END:VALARM');
    lines.push('END:VEVENT','END:VCALENDAR','');
    return lines.map(fold).join(EOL);
  }

  function fileName() { return 'BASTION-deadline.ics'; }

  function downloadCalendar(item, options) {
    const file = new Blob([toICS(item, options)], {type:'text/calendar'});
    const url = URL.createObjectURL(file);
    const a = root.document.createElement('a');
    a.href = url; a.download = fileName();
    root.document.body.append(a);
    try { a.click(); } finally {
      a.remove();
      root.setTimeout(() => URL.revokeObjectURL(url), 30000);
    }
  }

  async function shareCalendar(item, options) {
    if (typeof root.File !== 'function' || typeof root.navigator?.canShare !== 'function' || typeof root.navigator?.share !== 'function') return false;
    const file = new root.File([toICS(item, options)], fileName(), {type:'text/calendar'});
    const data = {files:[file]};
    if (!root.navigator.canShare(data)) return false;
    await root.navigator.share(data);
    return true;
  }

  function reminderURL(item, {includeTitle = false} = {}) {
    const dt = instant(item);
    const payload = JSON.stringify({title: safeTitle(item, includeTitle), date: dt ? dt.toISOString().replace('.000Z','Z') : item.date, timed: !!dt});
    return 'shortcuts://run-shortcut?name=' + encodeURIComponent(shortcutName) + '&input=text&text=' + encodeURIComponent(payload);
  }

  function reminderText(item, {includeTitle = false} = {}) {
    const dt = instant(item);
    const d = dateParts(item.date);
    const dateLabel = pad(d.day) + '.' + pad(d.month) + '.' + pad(d.y,4);
    return safeTitle(item, includeTitle) + '\n' + dateLabel + (dt ? ' в ' + item.time + ' UTC' +
      (item.zone === 'Z' ? '+00:00' : item.zone || resolvedOffset(item.date,item.time)) : ' · без времени');
  }

  const api = Object.freeze({toICS, downloadCalendar, shareCalendar, reminderURL, reminderText, resolvedOffset, shortcutName});
  if (typeof module === 'object' && module.exports) module.exports = api;
  else root.BastionDeadlineApple = api;
})(globalThis);
