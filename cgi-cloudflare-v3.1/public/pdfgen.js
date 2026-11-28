/* CGI · generador de PDF (informe general y resumen de informes).
   Se ejecuta en el navegador de quien lo genera con pdf-lib (vendor/pdf-lib.min.js): el servidor solo entrega los datos que esa persona puede ver y deja constancia en el log.
   Plantilla: portada, aviso de confidencialidad, índice con enlaces, secciones numeradas con tablas, informes (su PDF adjunto incorporado) y notas informativas. */
(function (root) {
  'use strict';
  const L = root.PDFLib, { PDFDocument, StandardFonts, rgb, PDFName, PDFString } = L;
  const PW = 595.28, PH = 841.89, MX = 51, CW = PW - 2 * MX, TOP = 68, BOT = 62, MM = 2.8346;
  const hx = (h) => rgb(parseInt(h.slice(1, 3), 16) / 255, parseInt(h.slice(3, 5), 16) / 255, parseInt(h.slice(5, 7), 16) / 255);
  const K = { NAVY: hx('#12233f'), GOLD: hx('#b8923a'), INK: hx('#1d2433'), MUTE: hx('#5d6678'), LINE: hx('#cfd5e0'), ZEBRA: hx('#f3f5f9'), BLUE: hx('#1f4e9c'), RED: hx('#a8322d'), GREEN: hx('#1f7a4f'), AMBER: hx('#9a6a12'), WHITE: hx('#ffffff'), PALE: hx('#c9d2e4') };
  const AVISO = ['El presente documento contiene información clasificada de carácter sensible y reservado. Su contenido está destinado exclusivamente al personal autorizado del Cuerpo Nacional de Policía (CNP) debidamente acreditado y con acceso validado según la normativa vigente en materia de seguridad, protección de datos y control de información sensible del Estado.',
    'Queda estrictamente prohibida cualquier forma de copia, reproducción total o parcial, divulgación, modificación, distribución, transmisión, almacenamiento externo o utilización con fines no autorizados. Cualquier intento de acceso o uso indebido será considerado una vulneración grave y podrá constituir infracción administrativa, disciplinaria y/o delito conforme al ordenamiento jurídico andaluz, incluyendo la legislación sobre secretos oficiales y protección de información de carácter clasificado.',
    'La revelación no autorizada del contenido podrá interpretarse como una amenaza a la seguridad nacional y, cuando proceda, como acto de deslealtad o traición frente a los intereses del Estado y al juramento de servicio público, derivando en las responsabilidades penales correspondientes.',
    'Si usted ha recibido este archivo por error o no es el destinatario autorizado, deberá detener de inmediato cualquier lectura o manipulación de su contenido, notificar la incidencia a la Comisaría General de Información y proceder a la eliminación segura de cualquier copia digital almacenada en sistemas, dispositivos o soportes externos.'];
  const MAPCH = { '→': '->', '←': '<-', '≥': '>=', '≤': '<=', '≠': '!=', '✓': 'v', '✔': 'v', '✗': 'x', '✘': 'x', '▶': '>', '►': '>', '’': '’', ' ': ' ', '​': '', '️': '', ' ': '\n' };
  const TZ = 'Europe/Madrid';
  const fdt = (t) => { if (!t) return '-'; const d = new Date(t); if (isNaN(d)) return String(t); return new Intl.DateTimeFormat('es-ES', { timeZone: TZ, day: '2-digit', month: '2-digit', year: 'numeric', hour: '2-digit', minute: '2-digit' }).format(d).replace(',', ''); };
  const fd = (t) => { if (!t) return '-'; const s = /^\d{4}-\d{2}-\d{2}$/.test(t) ? t + 'T12:00:00' : t, d = new Date(s); if (isNaN(d)) return String(t); return new Intl.DateTimeFormat('es-ES', { timeZone: TZ, day: '2-digit', month: '2-digit', year: 'numeric' }).format(d); };
  const kb = (n) => n >= 1048576 ? (n / 1048576).toFixed(1) + ' MB' : Math.max(1, Math.round(n / 1024)) + ' KB';
  const dataBytes = (u) => { const b = atob(u.slice(u.indexOf(',') + 1)), a = new Uint8Array(b.length); for (let i = 0; i < b.length; i++) a[i] = b.charCodeAt(i); return a; };

  async function build(kind, d, ctx) {
    ctx = ctx || {};
    const o = d.opts || {}, general = kind === 'general', simple = kind === 'sospecha' || kind === 'expediente'; // simple = ficha de sospecha / expediente de aspirante (v3.1)
    const doc = await PDFDocument.create();
    const FN = { r: await doc.embedFont(StandardFonts.Helvetica), b: await doc.embedFont(StandardFonts.HelveticaBold), i: await doc.embedFont(StandardFonts.HelveticaOblique), t: await doc.embedFont(StandardFonts.TimesRomanBold) };
    const sets = new Map();
    const safe = (font, s) => {
      let set = sets.get(font); if (!set) { set = new Set(font.getCharacterSet()); sets.set(font, set); }
      let out = ''; s = String(s == null ? '' : s).replace(/\r\n?/g, '\n').replace(/\t/g, '    ');
      for (const ch of s) { const cp = ch.codePointAt(0); if (ch === '\n') { out += ch; continue; } if (cp < 32) continue; if (set.has(cp)) out += ch; else out += (MAPCH[ch] !== undefined ? MAPCH[ch] : '?'); }
      return out;
    };
    const wid = (font, size, s) => font.widthOfTextAtSize(s, size);
    // ajuste de línea (respeta saltos de línea y parte las palabras demasiado largas)
    const wrap = (txt, font, size, w) => {
      const out = [];
      for (const para of String(txt).split('\n')) {
        if (!para.trim()) { out.push(''); continue; }
        let cur = '';
        for (const tok of para.split(/(\s+)/)) {
          if (!tok) continue;
          if (wid(font, size, cur + tok) <= w) { cur += tok; continue; }
          if (/^\s+$/.test(tok)) { if (cur) { out.push(cur.replace(/\s+$/, '')); cur = ''; } continue; }
          if (cur.trim()) { out.push(cur.replace(/\s+$/, '')); cur = ''; }
          let t = tok;
          while (wid(font, size, t) > w) { let k = t.length; while (k > 1 && wid(font, size, t.slice(0, k)) > w) k--; out.push(t.slice(0, k)); t = t.slice(k); }
          cur = t;
        }
        out.push(cur.replace(/\s+$/, ''));
      }
      return out;
    };
    // imágenes (JPEG/PNG directas; WebP/GIF se pasan a JPEG con un canvas del navegador)
    const imgCache = new Map();
    const embed = async (src) => {
      if (!src || typeof src !== 'string') return null;
      if (imgCache.has(src)) return imgCache.get(src);
      let r = null;
      try {
        if (/^data:image\/jpeg/.test(src)) r = await doc.embedJpg(dataBytes(src));
        else if (/^data:image\/png/.test(src)) r = await doc.embedPng(dataBytes(src));
        else if (ctx.toJpeg) r = await doc.embedJpg(dataBytes(await ctx.toJpeg(src)));
      } catch (e) { r = null; }
      imgCache.set(src, r);
      return r;
    };
    const fit = (im, mw, mh) => { const k = Math.min(mw / im.width, mh / im.height, 1); return { w: im.width * k, h: im.height * k }; };

    const logo = ctx.logo ? await doc.embedPng(ctx.logo).catch(() => null) : null, placa = ctx.placa ? await doc.embedPng(ctx.placa).catch(() => null) : null;
    const gen = d.gen || {}, inv = d.inv || {}, ref = d.ref || '', docs = [], lvlMax = { v: 0 };
    const title = simple ? (d.title || 'Documento') : general ? 'Informe general de investigación' : 'Informes de la investigación';
    doc.setTitle(`${title} - ${inv.name || ''}`); doc.setAuthor(gen.name || 'CGI'); doc.setSubject(`${title} ${ref}`); doc.setCreator('CGI · Andalucía RP'); doc.setProducer('pdf-lib');

    // ---------- control de páginas y cursor
    const own = new Set(), imported = new Map(), toc = [];
    let page = null, cy = 0;
    const newPage = () => { page = doc.addPage([PW, PH]); own.add(page); cy = TOP; return page; };
    const need = (h) => { if (!page || cy + h > PH - BOT) newPage(); };
    const link = (pg, x, yTop, w, h, url) => {
      try { const ctxp = doc.context, a = ctxp.obj({ Type: 'Annot', Subtype: 'Link', Rect: [x, PH - yTop - h, x + w, PH - yTop], Border: [0, 0, 0], A: { Type: 'Action', S: 'URI', URI: PDFString.of(url) } }); const ref2 = ctxp.register(a); let an = pg.node.Annots(); if (!an) { an = ctxp.obj([]); pg.node.set(PDFName.of('Annots'), an); } an.push(ref2); } catch (e) { /* un enlace roto no impide el PDF */ }
    };
    const glink = (pg, x, yTop, w, h, target) => {
      try { const ctxp = doc.context, a = ctxp.obj({ Type: 'Annot', Subtype: 'Link', Rect: [x, PH - yTop - h, x + w, PH - yTop], Border: [0, 0, 0], Dest: [target.ref, PDFName.of('Fit')] }); const ref2 = ctxp.register(a); let an = pg.node.Annots(); if (!an) { an = ctxp.obj([]); pg.node.set(PDFName.of('Annots'), an); } an.push(ref2); } catch (e) { }
    };
    const txt = (pg, s, x, yTop, size, font, color, u) => { // yTop = línea base medida desde arriba
      s = safe(font, s); if (!s) return; pg.drawText(s, { x, y: PH - yTop, size, font, color });
      if (u) { const w = wid(font, size, s); pg.drawLine({ start: { x, y: PH - yTop - 1.4 }, end: { x: x + w, y: PH - yTop - 1.4 }, thickness: .5, color: K.BLUE }); link(pg, x, yTop - size, w, size + 3, u); }
    };
    const rect = (pg, x, yTop, w, h, fill, border) => pg.drawRectangle({ x, y: PH - yTop - h, width: w, height: h, color: fill, borderColor: border, borderWidth: border ? .6 : 0 });

    // párrafo suelto (con opción de justificar)
    const para = (s, o2) => {
      o2 = o2 || {}; const size = o2.size || 9.5, lh = o2.lh || size * 1.42, font = o2.font || FN.r, w = o2.w || CW, x0 = o2.x == null ? MX : o2.x, col = o2.color || K.INK;
      const lines = wrap(safe(font, s), font, size, w);
      for (let i = 0; i < lines.length; i++) {
        need(lh); const ln = lines[i];
        if (o2.justify && i < lines.length - 1 && ln.includes(' ')) { const ws = ln.split(' '), tw = ws.reduce((a, b) => a + wid(font, size, b), 0), gap = (w - tw) / (ws.length - 1); let x = x0; ws.forEach((wd) => { page.drawText(wd, { x, y: PH - (cy + size), size, font, color: col }); x += wid(font, size, wd) + gap; }); }
        else txt(page, ln, x0, cy + size, size, font, col, o2.url);
        cy += lh;
      }
      cy += (o2.after == null ? 4 : o2.after);
    };
    const h1 = (s, lvl) => { need(60); cy += 8; const e = { t: s, page: page, lvl: lvl || 0 }; toc.push(e); txt(page, s, MX, cy + 16, 16, FN.t, K.NAVY); cy += 22; page.drawLine({ start: { x: MX, y: PH - cy }, end: { x: MX + 46, y: PH - cy }, thickness: 1.4, color: K.GOLD }); cy += 9; };
    const h2 = (s) => { need(44); cy += 6; txt(page, s, MX, cy + 12, 12, FN.t, K.NAVY); cy += 19; };
    const mut = (s) => para(s, { size: 8.5, color: K.MUTE, after: 5 });

    // ---------- tablas
    const prepCell = async (c, w, head, sz, lh, pad, bold) => {
      if (c && typeof c === 'object' && !Array.isArray(c) && c.img) return { img: true, imgE: c.imgE, w: c.w, h: c.h, height: c.h + 2 * pad };
      const segs = Array.isArray(c) ? c : [c]; const lines = [];
      for (const s0 of segs) {
        const s = s0 !== null && typeof s0 === 'object' ? s0 : { t: s0 }; if (s.img) { lines.push({ img: s.img, w: s.w, h: s.h }); continue; }
        const font = head || s.b || bold ? FN.b : s.i ? FN.i : FN.r;
        for (const ln of wrap(safe(font, s.t == null ? '' : s.t), font, s.sz || sz, w - 2 * pad)) lines.push({ t: ln, font, size: s.sz || sz, c: head ? K.WHITE : (s.c || K.INK), u: s.u });
      }
      let h = 0; for (const l of lines) h += l.img ? l.h + 3 : (l.size || sz) * 1.3; return { lines, height: Math.max(h, lh) + 2 * pad, lh };
    };
    const table = async (head, rows, fr, opt) => {
      opt = opt || {}; const sum = fr.reduce((a, b) => a + b, 0), w = fr.map((x) => x * CW / sum), pad = 5, sz = opt.sz || 8.5, lh = sz * 1.3, kv = !!opt.kv, kv4 = !!opt.kv4;
      const maxH = PH - TOP - BOT - 30;
      const drawRow = (cells, top, rh, idx, isHead) => {
        let x = MX;
        if (isHead) rect(page, MX, top, CW, rh, K.NAVY); else if (kv) { rect(page, MX, top, w[0], rh, K.ZEBRA); } else if (kv4) { rect(page, MX, top, w[0], rh, K.ZEBRA); rect(page, MX + w[0] + w[1], top, w[2], rh, K.ZEBRA); } else if (idx % 2 === 1) rect(page, MX, top, CW, rh, K.ZEBRA);
        cells.forEach((cell, ci) => {
          if (cell.img) { if (cell.imgE) page.drawImage(cell.imgE, { x: x + pad, y: PH - top - pad - cell.h, width: cell.w, height: cell.h }); }
          else { let yy = top + pad; for (const l of cell.lines) { if (l.img) { page.drawImage(l.img, { x: x + pad, y: PH - yy - l.h, width: l.w, height: l.h }); yy += l.h + 3; continue; } txt(page, l.t, x + pad, yy + l.size * .86, l.size, l.font, l.c, l.u); yy += l.size * 1.3; } }
          x += w[ci];
        });
        page.drawLine({ start: { x: MX, y: PH - top - rh }, end: { x: MX + CW, y: PH - top - rh }, thickness: .4, color: K.LINE });
        if (kv) { /* nada más */ }
      };
      const frame = (top, bottom) => { page.drawRectangle({ x: MX, y: PH - bottom, width: CW, height: bottom - top, borderColor: K.LINE, borderWidth: .6 }); };
      let hc = null; if (head) hc = await Promise.all(head.map((c, i) => prepCell(c, w[i], true, sz, lh, pad)));
      const hh = hc ? Math.max(...hc.map((c) => c.height)) : 0;
      let started = false, startTop = 0;
      const begin = () => { need(hh + 30); startTop = cy; started = true; if (hc) { drawRow(hc, cy, hh, 0, true); cy += hh; } };
      for (let ri = 0; ri < rows.length; ri++) {
        const cells = await Promise.all(rows[ri].map((c, i) => prepCell(c, w[i], false, sz, lh, pad, (kv && i === 0) || (kv4 && (i === 0 || i === 2)))));
        for (const c of cells) if (c.lines) { // una fila nunca puede ser más alta que una página
          let acc = 0, keep = 0; for (const l of c.lines) { const hl = l.img ? l.h + 3 : l.size * 1.3; if (acc + hl + 2 * pad > maxH) break; acc += hl; keep++; }
          if (keep < c.lines.length) { c.lines = c.lines.slice(0, Math.max(1, keep - 1)); c.lines.push({ t: '[…]', font: FN.i, size: sz, c: K.MUTE }); c.height = acc + 2 * pad; }
        }
        const rh = Math.max(...cells.map((c) => c.height));
        if (!started) begin(); else if (cy + rh > PH - BOT) { frame(startTop, cy); newPage(); begin(); }
        drawRow(cells, cy, rh, ri, false); cy += rh;
      }
      if (!started) begin();
      frame(startTop, cy); cy += 10;
    };
    const kvt = (rows) => table(null, rows.map((r) => [r[0], r[1]]), [3, 7], { kv: true });
    const cimg = async (src, mw, mh) => { const im = await embed(src); if (!im) return null; const s = fit(im, mw, mh); return { img: true, imgE: im, w: s.w, h: s.h }; };

    // ---------- portada
    const cover = doc.addPage([PW, PH]);
    cover.drawRectangle({ x: 0, y: PH - 176, width: PW, height: 176, color: K.NAVY }); cover.drawRectangle({ x: 0, y: PH - 182, width: PW, height: 6, color: K.GOLD });
    if (logo) { const s = fit(logo, 102, 102); cover.drawImage(logo, { x: MX, y: PH - 40 - s.h - (102 - s.h) / 2, width: s.w, height: s.h }); }
    cover.drawText(safe(FN.t, 'Comisaría General de'), { x: MX + 125, y: PH - 79, size: 19, font: FN.t, color: K.WHITE }); cover.drawText('Información', { x: MX + 125, y: PH - 105, size: 19, font: FN.t, color: K.WHITE });
    cover.drawText(safe(FN.r, 'Andalucía RP · Documento interno'), { x: MX + 125, y: PH - 128, size: 9, font: FN.r, color: K.PALE });
    const spaced = (pg, s, x, y, size, font, color, sp) => { s = safe(font, s); for (const ch of s) { pg.drawText(ch, { x, y, size, font, color }); x += wid(font, size, ch) + sp; } };
    spaced(cover, (simple ? String(d.title || '').toUpperCase() : general ? 'INFORME GENERAL DE INVESTIGACIÓN' : 'RESUMEN DE INFORMES DE LA INVESTIGACIÓN'), MX, PH - 232, 10.5, FN.b, K.GOLD, 2.2);
    let ts = 31, tl = wrap(safe(FN.t, inv.name || ''), FN.t, ts, CW); while (tl.length > 2 && ts > 20) { ts -= 3; tl = wrap(safe(FN.t, inv.name || ''), FN.t, ts, CW); }
    tl.slice(0, 3).forEach((ln, i) => cover.drawText(ln, { x: MX, y: PH - 278 - i * (ts + 5), size: ts, font: FN.t, color: K.NAVY }));
    const baseY = 278 + (Math.min(tl.length, 3) - 1) * (ts + 5);
    if (inv.org) cover.drawText(safe(FN.r, `Objetivo: ${inv.org}${inv.orgTipo ? ' (' + inv.orgTipo.toLowerCase() + ')' : ''}`), { x: MX, y: PH - baseY - 24, size: 11, font: FN.r, color: K.MUTE });
    const lvBox = baseY + 46;
    // placa tenue de fondo
    if (placa) { const s = fit(placa, 125, 173); cover.drawImage(placa, { x: PW / 2 - s.w / 2, y: 68, width: s.w, height: s.h, opacity: .13 }); }
    const disc = 'Documento de uso exclusivo de Andalucía RP. Ficción de rol: no es un documento oficial de la CGI ni de la Policía Nacional.';
    cover.drawText(safe(FN.r, disc), { x: (PW - wid(FN.r, 7.5, safe(FN.r, disc))) / 2, y: 40, size: 7.5, font: FN.r, color: K.MUTE });
    own.add(cover);

    // ---------- aviso (página 2) y reserva del índice
    const lvlTxt = () => 'NIVEL ' + (lvlMax.v || 3);
    // Nivel de clasificación = el más alto de los documentos incluidos (3 si no hay ninguno)
    const incl = []; (d.reports || []).forEach((r) => incl.push(r.lvl || 3)); if (general) (d.notes || []).forEach((n) => incl.push(n.lvl || 3)); lvlMax.v = simple ? (d.lvl || 3) : incl.length ? Math.max(...incl) : 3;
    cover.drawRectangle({ x: MX, y: PH - lvBox - 28, width: 190, height: 28, borderColor: K.RED, borderWidth: 1.6 });
    cover.drawText(`${lvlTxt()} · CONFIDENCIAL`, { x: MX + (190 - wid(FN.b, 10, `${lvlTxt()} · CONFIDENCIAL`)) / 2, y: PH - lvBox - 18, size: 10, font: FN.b, color: K.RED });
    // tabla de datos de la portada (se pinta con el motor de tablas sobre la propia portada)
    page = cover; cy = lvBox + 62;
    const nRep = (d.reports || []).length, nNot = general ? (d.notes || []).length : 0;
    const modeTxt = general ? ((o.repMode === 'contenido' ? 'Informes: texto, tablas e imágenes' : o.repMode === 'texto' ? 'Informes: páginas del PDF' : 'Informes: solo enlace') + ' · ' + (o.noteMode === 'texto' ? 'Notas: texto completo' : 'Notas: solo enlace')) : 'PDF de cada informe, uno detrás de otro';
    if (simple) await kvt(d.cover || []); else await kvt([['Referencia', ref], ['Estado y fase', `${inv.st || '-'} · ${inv.ph || '-'}`], ['Prioridad', inv.pr || '-'], ['Responsable', inv.leadName || '-'], ['Generado por', `${gen.name || '-'}${gen.plate ? ' (placa ' + gen.plate + ')' : ''} · ${fdt(gen.when)}`], ['Contenido', general ? `${nRep} informe(s) y ${nNot} nota(s) informativa(s)` : `${nRep} informe(s)`], ['Documentos', modeTxt]]);
    page = null;

    const avisoPg = newPage(); cy = TOP;
    txt(page, 'Aviso de confidencialidad - CGI', MX, cy + 20, 20, FN.t, K.NAVY); cy += 30; page.drawLine({ start: { x: MX, y: PH - cy }, end: { x: MX + CW, y: PH - cy }, thickness: 1.2, color: K.GOLD }); cy += 14;
    rect(page, MX, cy, CW, 22, K.RED); txt(page, `CLASIFICACIÓN: ${lvlTxt()} · CONFIDENCIAL`, MX + 8, cy + 15, 8.5, FN.b, K.WHITE); cy += 36;
    AVISO.forEach((a) => para(a, { size: 10, lh: 15, after: 9, justify: true }));
    cy += 2; para('La ignorancia de este aviso no exime de responsabilidad.', { size: 10, lh: 15, font: FN.b, color: K.NAVY, after: 3 });
    para('El manejo responsable de esta documentación contribuye a la protección institucional y a la defensa del interés general.', { size: 10, lh: 15, font: FN.b, color: K.NAVY, after: 3 });

    // Número de entradas del índice (para reservar sus páginas antes de componer el resto)
    const secs = simple ? [] : general ? (o.secs || []) : ['informes'];
    const entries = secs.length + nRep + nNot + 1, tocPages = simple ? 0 : Math.max(1, Math.ceil(entries / 31)), tocFirst = doc.getPageCount();
    for (let i = 0; i < tocPages; i++) newPage();
    page = null;

    // ---------- bloques de documentos
    const info = { fail: [], noPdf: [], ok: 0 };
    const classBar = (label, lvl) => { need(120); rect(page, MX, cy, CW, 20, K.NAVY); txt(page, label, MX + 7, cy + 14, 8.5, FN.b, K.WHITE); const t = 'NIVEL ' + lvl; txt(page, t, MX + CW - 7 - wid(FN.b, 8.5, t), cy + 14, 8.5, FN.b, K.WHITE); cy += 20; };
    const metaT = async (rows) => table(null, rows, [2, 5, 2, 5], { kv: true, sz: 8.5 });
    const reportBlock = async (r, n) => {
      h1c(`Informe ${n}${r.doc ? ' · ' + r.doc : ''}`, 1);
      classBar('INFORME ' + n, r.lvl || 3);
      await metaT4([['Autor', r.byName || '-', 'Fecha', fdt(r.ts)], ['Nivel', 'Nivel ' + (r.lvl || 3), 'Investigación', ref], ['Doc. Nº', r.doc || '-', 'Estado', r.st || 'Validado']]);
      cy += 2; para(r.context || '', { size: 9.5 }); cy += 2;
      const full = o.repMode === 'texto' || o.repMode === 'contenido' || !general;
      const pdfOk = !!r.pdf;
      if (full && pdfOk && ctx.fetchPdf) {
        let bytes = null; try { bytes = await ctx.fetchPdf(r.id); } catch (e) { bytes = null; }
        // v3.1: texto, tablas e imágenes del informe recompuestos con el formato del informe general
        if (bytes && general && o.repMode === 'contenido' && ctx.readPdf) {
          let rd = null; try { rd = await ctx.readPdf(bytes.slice(0)); } catch (e) { rd = null; }
          if (rd && rd.chars >= 40) {
            mut(`Contenido del PDF del informe (${rd.pages} página${rd.pages > 1 ? 's' : ''}): texto, tablas e imágenes recompuestos con el formato de este documento.`);
            for (const b of rd.blocks) {
              if (b.h) { need(40); cy += 4; para(b.h, { size: 11, font: FN.b, color: K.NAVY, after: 3 }); }
              else if (b.p) para(b.p, { size: 9.5, justify: true });
              else if (b.table) { const nc = Math.max(...b.table.map((r2) => r2.length)), rows = b.table.map((r2) => { const x = r2.slice(); while (x.length < nc) x.push(''); return x; }); await table(rows[0], rows.slice(1).length ? rows.slice(1) : [rows[0].map(() => '')], rows[0].map(() => 1), { sz: nc > 5 ? 7.5 : 8.5 }); }
              else if (b.img) { const im = await embed(b.img); if (im) { const sz = fit(im, 400, 300); need(sz.h + 12); page.drawImage(im, { x: MX + (CW - sz.w) / 2, y: PH - cy - sz.h, width: sz.w, height: sz.h }); cy += sz.h + 10; } }
            }
            info.ok++; info.content = (info.content || 0) + 1; cy += 8; return;
          }
          (info.scan || (info.scan = [])).push(n); para('Este PDF no tiene texto que se pueda extraer (por ejemplo, es un documento escaneado): se incorporan sus páginas tal cual.', { size: 8.5, color: K.MUTE });
        }
        let src = null, idx = [], copied = null; try { if (bytes) { src = await PDFDocument.load(bytes, { ignoreEncryption: true }); idx = src.getPageIndices(); if (!idx.length) src = null; } } catch (e) { src = null; }
        if (src) { try { copied = await doc.copyPages(src, idx); } catch (e) { copied = null; } }
        if (copied) {
          const first = doc.getPageCount() + 1;
          para(`El texto completo del informe se incorpora a continuación (${idx.length} página${idx.length > 1 ? 's' : ''}, desde la página ${first + 1}).`, { size: 8.5, color: K.MUTE });
          page = null; copied.forEach((p) => { doc.addPage(p); imported.set(p, `Informe ${n}${r.doc ? ' · ' + r.doc : ''}`); }); info.ok++; page = null; return;
        }
        info.fail.push(n); para('No se ha podido incorporar el PDF de este informe (archivo dañado, protegido o no disponible). Enlace al documento:', { size: 8.5, color: K.RED });
      } else if (full && !pdfOk) { info.noPdf.push(n); para(r.st === 'Validado' ? 'Este informe no tiene PDF adjunto, por lo que no se puede incluir su texto. Quien lo corrigió o su autor puede subirlo desde la pestaña «PDF» del informe.' : `Este informe está «${r.st}»: su PDF solo se adjunta cuando queda validado. Enlace al documento:`, { size: 8.5, color: K.AMBER }); }
      else para('Solo enlace (el contenido no se incluye en este PDF):', { size: 8.5, color: K.MUTE });
      if (r.url) para('Documento completo: ' + r.url, { size: 8.5, color: K.BLUE, url: r.url });
      cy += 8;
    };
    const metaT4 = (rows) => table(null, rows, [2, 5, 2.2, 4.8], { kv4: true, sz: 8.5 });
    function h1c(s, lvl) { need(150); const e = { t: s, page, lvl, y: cy }; toc.push(e); }
    const noteBlock = async (nn, n) => {
      h1c(`Nota informativa ${nn.num || nn.id}`, 1);
      classBar('NOTA INFORMATIVA ' + (nn.num || nn.id), nn.lvl || 3);
      await metaT4([['Autor', nn.byName || '-', 'Fecha', fdt(nn.when)], ['Nivel', 'Nivel ' + (nn.lvl || 3), 'Investigación', ref]]);
      cy += 2;
      if (o.noteMode === 'texto') {
        para(nn.event || '', { size: 9.5 });
        const fs = nn.files || [];
        for (let i = 0; i < fs.length; i++) { const im = await embed(fs[i]); if (!im) continue; const s = fit(im, 340, 260); need(s.h + 24); page.drawImage(im, { x: MX, y: PH - cy - s.h, width: s.w, height: s.h }); cy += s.h + 3; para(`Archivo ${i + 1}`, { size: 8, font: FN.i, color: K.MUTE, after: 6 }); }
      } else {
        para(nn.event.length > 260 ? nn.event.slice(0, 260).trim() + '…' : nn.event, { size: 9.5 });
        const u = (ctx.origin || '') + '/#nota=' + nn.id; para('Nota completa (requiere acceso a la web): ' + u, { size: 8.5, color: K.BLUE, url: u }); if ((nn.files || []).length) para(`Contiene ${nn.files.length} archivo(s) que no se incluyen en este PDF.`, { size: 8, color: K.MUTE });
      }
      cy += 8;
    };

    // ---------- secciones
    let sn = 0; const S = (s) => `${++sn}. ${s}`;
    if (general) {
      const has = (k) => secs.includes(k);
      if (has('datos')) { h1(S('Datos generales')); await kvt([['Nombre', inv.name], ['Referencia', ref], ['Tipo de objetivo', inv.orgTipo || '-'], ['Organización investigada', inv.org || '-'], ['Estado', inv.st], ['Fase actual', inv.ph], ['Prioridad', inv.pr], ['Responsable', inv.leadName], ['Apertura', fd(inv.ts)], ['Última actividad', fd(inv.last)]]); if (inv.desc) para('Descripción. ' + inv.desc); }
      if (has('equipo') && d.team) { h1(S('Equipo investigador')); await table(['Nombre', 'Rango', 'Placa', 'Función', 'Incorporación'], d.team.map((t) => [t.name, t.rank || '-', t.plate || '-', t.func, fd(t.since)]), [5, 3.4, 2, 3.4, 3.6]); }
      if (has('fases') && d.phases) { h1(S('Fases de la investigación')); const cm = { Completada: K.GREEN, 'En curso': K.BLUE, Pendiente: K.MUTE }; await table(['Fase', 'Estado', 'Inicio', 'Fin'], d.phases.map((p) => [p.name, { t: p.st, b: 1, c: cm[p.st] }, fd(p.start), fd(p.end)]), [5, 4, 4.2, 4.2]); }
      if (has('org')) {
        h1(S('Organización investigada'));
        if (!d.org) para('No se ha definido ninguna organización en esta investigación.', { color: K.MUTE });
        else {
          const crim = ['Organización criminal', 'Banda'].includes(d.org.tipo), ppl = d.people || [], known = ppl.filter((p) => p.rank).length;
          await kvt([['Nombre', d.org.name], ['Tipo', d.org.tipo], ['Integrantes identificados', `${known} de ${ppl.length} persona(s) registradas${ppl.length - known ? ` (${ppl.length - known} con ${crim ? 'rango' : 'cargo'} desconocido)` : ''}`], ['Descripción', d.org.desc || '-']]);
          h2(crim ? 'Estructura de rangos' : 'Estructura de cargos');
          const mem = (a) => a.length ? a.map((p) => ({ t: p.name + (o.dniNum && p.dni ? ' · DNI ' + p.dni : '') })) : '-';
          const rows = d.org.ranks.map((r, i) => { const m = ppl.filter((p) => p.rank === r.id); return [String(i + 1), { t: r.name, b: 1 }, r.desc || '-', mem(m), String(m.length)]; });
          const unk = ppl.filter((p) => !p.rank); rows.push(['-', { t: 'Desconocido', b: 1 }, `Personas cuyo ${crim ? 'rango' : 'cargo'} aún no se ha podido determinar.`, mem(unk), String(unk.length)]);
          await table(['Nivel', crim ? 'Rango' : 'Cargo', 'Descripción', 'Integrantes', 'Nº'], rows, [1.3, 2.7, 5.2, 7, 1.1]);
        }
      }
      if (has('personas')) {
        h1(S('Personas involucradas'));
        const ppl = d.people || [];
        if (!ppl.length) para('No hay personas registradas.', { color: K.MUTE });
        else {
          const head = [], fr = []; if (o.dniImg) { head.push('Foto (DNI)'); fr.push(2.6); } head.push('Nombre y alias'); fr.push(4.2); if (o.dniNum) { head.push('DNI'); fr.push(2.6); } head.push(d.org && !['Organización criminal', 'Banda'].includes(d.org.tipo) ? 'Cargo' : 'Rango'); fr.push(2.8); head.push('Condición'); fr.push(2.6); head.push('Otros datos'); fr.push(4.4);
          const rows = []; for (const p of ppl) { const r = []; if (o.dniImg) r.push(p.img ? (await cimg(p.img, 62, 78)) || '-' : '-'); r.push([{ t: p.name, b: 1 }, { t: p.alias ? 'Alias: ' + p.alias : '' }]); if (o.dniNum) r.push(p.dni || 'No consta'); r.push(p.rankName); r.push(p.cond || '-'); r.push(p.notes || '-'); rows.push(r); }
          await table(head, rows, fr);
          if (o.photos) { // hasta 12 fotos adicionales por persona, en cuadrícula de 3
            for (const p of ppl) {
              const embs = []; for (const src of (p.photos || [])) { const im = await embed(src); if (im) embs.push(im); }
              if (!embs.length) continue;
              const cw3 = (CW - 16) / 3, bh = 125;
              need(bh + 70); h2(`Fotos de ${p.name}${p.alias ? ' «' + p.alias + '»' : ''}${o.dniNum && p.dni ? ' · DNI ' + p.dni : ''}`);
              for (let k = 0; k < embs.length; k += 3) {
                need(bh + 22);
                for (let c = 0; c < 3 && k + c < embs.length; c++) { const im = embs[k + c], sz2 = fit(im, cw3, bh), x = MX + c * (cw3 + 8); page.drawImage(im, { x, y: PH - cy - sz2.h, width: sz2.w, height: sz2.h }); txt(page, `Foto ${k + c + 1}`, x, cy + bh + 9, 7.5, FN.i, K.MUTE); }
                cy += bh + 16;
              }
              cy += 4;
            }
          }
        }
      }
      if (has('claves')) {
        h1(S('Datos clave')); const info2 = d.info || [], fm = { Confirmado: K.GREEN, Probable: K.AMBER, 'Sin confirmar': K.MUTE };
        if (!info2.length) para('No hay datos registrados.', { color: K.MUTE });
        else {
          const rows = [], proofs = [], dim = [];
          info2.forEach((x, i) => {
            const det = [{ t: x.det || '-' }];
            if (x.conf) { if (x.conf.text) det.push({ t: 'Cómo se confirmó: ' + x.conf.text, i: 1 }); (x.conf.yt || []).forEach((u) => det.push({ t: u, u, c: K.BLUE, sz: 7.5 })); if (x.conf.imgs && x.conf.imgs.length) { det.push({ t: `Imágenes de prueba: ${x.conf.imgs.length} (ver tras la tabla)`, i: 1, c: K.MUTE }); proofs.push([i + 1, x]); } else if (x.conf.nImg) det.push({ t: `${x.conf.nImg} imagen(es) de prueba (no incluidas)`, i: 1, c: K.MUTE }); }
            if (x.imgs && x.imgs.length) { det.push({ t: `Imágenes del dato: ${x.imgs.length} (ver tras la tabla)`, i: 1, c: K.MUTE }); dim.push([i + 1, x]); } else if (x.nImgs) det.push({ t: `${x.nImgs} imagen(es) del dato (no incluidas)`, i: 1, c: K.MUTE });
            const fi = [{ t: x.rel, b: 1, c: fm[x.rel] }]; if (x.unj) fi.push({ t: 'Confirmado sin justificar', c: K.RED, b: 1, sz: 7.5 });
            rows.push([String(i + 1), [{ t: x.k, b: 1 }, { t: x.v }], det, fi, [{ t: x.src || '-' }, { t: x.date ? fd(x.date) : '' }]]);
          });
          await table(['Nº', 'Dato', 'Detalle', 'Fiabilidad', 'Fuente y fecha'], rows, [.8, 3.6, 6.2, 2.5, 3.6]);
          for (const [n, x] of dim) { let first = true; for (let k = 0; k < x.imgs.length; k++) { const im = await embed(x.imgs[k]); if (!im) continue; const s = fit(im, 300, 230); need(s.h + 20 + (first ? 50 : 0)); if (first) { h2(`Imágenes del dato ${n}: ${x.k}`); first = false; } page.drawImage(im, { x: MX, y: PH - cy - s.h, width: s.w, height: s.h }); cy += s.h + 3; para(`Imagen ${k + 1}`, { size: 8, font: FN.i, color: K.MUTE, after: 6 }); } }
          for (const [n, x] of proofs) { let first = true; for (let k = 0; k < x.conf.imgs.length; k++) { const im = await embed(x.conf.imgs[k]); if (!im) continue; const s = fit(im, 300, 230); need(s.h + 20 + (first ? 50 : 0)); if (first) { h2(`Imágenes de prueba · dato ${n}: ${x.k}`); first = false; } page.drawImage(im, { x: MX, y: PH - cy - s.h, width: s.w, height: s.h }); cy += s.h + 3; para(`Prueba ${k + 1}`, { size: 8, font: FN.i, color: K.MUTE, after: 6 }); } }
        }
      }
      if (has('bd')) {
        h1(S('Base de datos vinculada')); mut('Fichas de la Base de datos vinculadas a esta investigación. Solo se muestran las que puede ver quien genera el informe.');
        const fs = d.fichas || [], P2 = fs.filter((f) => f.type === 'Persona'), V = fs.filter((f) => f.type === 'Vehículo'), B = fs.filter((f) => f.type === 'Banda');
        if (!fs.length) para('No hay fichas vinculadas.', { color: K.MUTE });
        if (P2.length) { h2('Personas'); const head = ['Nombre']; const fr = [4]; if (o.dniNum) { head.push('DNI'); fr.push(2.6); } head.push('Alias', 'Notas'); fr.push(3, 5.4); await table(head, P2.map((f) => { const r = [f.name]; if (o.dniNum) r.push(f.dni || 'No consta'); r.push(f.alias || '-', f.notes || '-'); return r; }), fr); }
        if (V.length) { h2('Vehículos'); await table(['Matrícula', 'Vehículo', 'Notas'], V.map((f) => [f.plate || '-', f.name, f.notes || '-']), [2.4, 3.6, 7]); }
        if (B.length) { h2('Bandas (ficha archivada)'); await table(['Nombre', 'Notas'], B.map((f) => [f.name, f.notes || '-']), [4, 9]); }
      }
    }
    if (simple) { // contenido libre por bloques
      for (const b of d.blocks || []) {
        if (b.h1) h1(b.h1); else if (b.h2) h2(b.h2); else if (b.kv) await kvt(b.kv); else if (b.kv4) await metaT4(b.kv4); else if (b.mut) mut(b.mut); else if (b.bar) classBar(b.bar, b.lvl || d.lvl || 3);
        else if (b.table) await table(b.head || null, b.table, b.fr || b.table[0].map(() => 1));
        else if (b.imgs) { for (let k = 0; k < b.imgs.length; k++) { const im = await embed(b.imgs[k]); if (!im) continue; const sz = fit(im, b.mw || 340, b.mh || 260); need(sz.h + 22); page.drawImage(im, { x: MX, y: PH - cy - sz.h, width: sz.w, height: sz.h }); cy += sz.h + 3; para(`${b.cap || 'Imagen'} ${k + 1}`, { size: 8, font: FN.i, color: K.MUTE, after: 6 }); } }
        else if (b.p !== undefined) para(b.p || '-', { size: 9.5, justify: !!b.j, color: b.c ? K[b.c] : undefined });
        if (b.gap) cy += b.gap;
      }
    }
    if (!simple && (secs.includes('informes') || !general)) {
      h1(S(general ? 'Informes' : 'Informes de la investigación'));
      const reps = d.reports || [];
      if (!reps.length) para('No se ha seleccionado ningún informe.', { color: K.MUTE });
      else { mut(`Se incluyen ${reps.length} informe(s) asociados a la investigación y accesibles para quien genera este documento.`); let n = 0; for (const r of reps) { n++; r._n = n; docs.push({ k: 'Informe', n, t: r.doc ? `${r.doc} · ${r.context.slice(0, 60)}` : r.context.slice(0, 70), lvl: r.lvl, by: r.byName, ts: r.ts, st: r.st }); await reportBlock(r, n); } }
    }
    if (general && secs.includes('notas')) {
      h1(S('Notas informativas')); const nts = d.notes || [];
      if (!nts.length) para('No se ha seleccionado ninguna nota informativa.', { color: K.MUTE });
      else { mut(`Se incluyen ${nts.length} nota(s) informativa(s) asociadas a la investigación y accesibles para quien genera este documento.`); for (const nn of nts) { docs.push({ k: 'Nota', n: nn.num || nn.id, t: (nn.event || '').slice(0, 70), lvl: nn.lvl, by: nn.byName, ts: nn.when }); await noteBlock(nn, nn.num || nn.id); } }
    }
    if (general && secs.includes('crono')) { h1(S('Cronología')); const tl2 = d.timeline || []; if (!tl2.length) para('Sin actividad registrada.', { color: K.MUTE }); else await table(['Fecha y hora', 'Autor', 'Evento'], tl2.map((x) => [fdt(x.ts), x.who || '-', x.act + (x.det ? ': ' + x.det : '')]), [3.6, 3.6, 9.4]); }
    if (general && secs.includes('anexo')) {
      h1(S('Anexo: índice de documentos y registro de generación'));
      if (docs.length) await table(['Documento', 'Título', 'Nivel', 'Autor', 'Fecha'], docs.map((x) => [`${x.k} ${x.n}`, x.t, 'Nivel ' + (x.lvl || 3), x.by || '-', fd(x.ts)]), [2.4, 6.6, 1.6, 3.4, 2.4]);
      cy += 4;
      await table(['Opción', 'Valor'], [['Informes', o.repMode === 'contenido' ? 'Texto, tablas e imágenes de cada informe con el formato de este documento' : o.repMode === 'texto' ? 'Páginas del PDF de cada informe tal cual (si lo tiene adjunto)' : 'Solo descripción y enlace'], ['Notas informativas', o.noteMode === 'texto' ? 'Texto completo e imágenes' : 'Solo descripción y enlace'], ['Número de DNI', o.dniNum ? 'Incluido' : 'No incluido'], ['Imagen del DNI', o.dniImg ? 'Incluida' : 'No incluida'], ['Fotos adicionales de las personas', o.photos ? 'Incluidas' : 'No incluidas'], ['Imágenes de prueba', o.proofs ? 'Incluidas' : 'No incluidas'], ['Imágenes de los datos', o.dimgs ? 'Incluidas' : 'No incluidas'], ['Generado por', `${gen.name || '-'} · ${fdt(gen.when)}`], ['Clasificación del PDF', `${lvlTxt()} (el más alto de los documentos incluidos)`], ['Alcance', 'Solo contenido que puede ver quien genera el informe']], [4, 9]);
    }

    // ---------- índice (páginas reservadas)
    if (!simple) {
    const tocPgs = []; for (let i = 0; i < tocPages; i++) tocPgs.push(doc.getPage(tocFirst + i));
    let ti = 0, tp = 0, ty = TOP;
    const tocHead = (pg) => { txt(pg, 'Índice', MX, TOP + 20, 20, FN.t, K.NAVY); return TOP + 40; };
    ty = tocHead(tocPgs[0]);
    const pageNo = (p) => doc.getPages().indexOf(p) + 1;
    for (const e of toc) {
      if (ty + 20 > PH - BOT - 30) { tp++; ty = tocHead(tocPgs[Math.min(tp, tocPgs.length - 1)]); }
      const pg = tocPgs[Math.min(tp, tocPgs.length - 1)], n = pageNo(e.page), sub = e.lvl > 0, f = sub ? FN.r : FN.b, sz = sub ? 9.5 : 10.5, x = MX + (sub ? 16 : 0);
      const label = safe(f, e.t); let shown = label; while (wid(f, sz, shown) > CW - 60 - (sub ? 16 : 0) && shown.length > 4) shown = shown.slice(0, -2); if (shown !== label) shown += '…';
      txt(pg, shown, x, ty + sz, sz, f, K.INK); const nw = wid(FN.r, sz, String(n)); pg.drawText(String(n), { x: MX + CW - nw, y: PH - ty - sz, size: sz, font: FN.r, color: K.INK });
      const lw = wid(f, sz, shown) + 6, dots = Math.floor((CW - (sub ? 16 : 0) - lw - nw - 6) / wid(FN.r, sz, '.'));
      if (dots > 2) pg.drawText('.'.repeat(dots), { x: x + lw, y: PH - ty - sz, size: sz, font: FN.r, color: K.LINE });
      glink(pg, MX, ty, CW, sz + 5, e.page); ty += sub ? 17 : 20;
    }
    { const pg = tocPgs[Math.min(tp, tocPgs.length - 1)]; ty += 8; const t0 = general ? 'Las secciones siguen el orden de la investigación en la web. Cada línea del índice lleva a su página. Los informes se incorporan desde su PDF adjunto cuando existe y las notas informativas con el texto de la web.' : 'Cada informe aparece con su ficha y, a continuación, el PDF adjunto tal cual se guardó en la web.'; wrap(safe(FN.r, 'Cómo leer este documento. ' + t0), FN.r, 8.5, CW).forEach((l, i) => txt(pg, l, MX, ty + 8.5 + i * 12, 8.5, FN.r, K.MUTE)); }
    }

    // ---------- cabeceras y pies
    const N = doc.getPageCount(), pages = doc.getPages(), foot = simple ? (d.title || '') : general ? 'Informe general de investigación' : 'Resumen de informes de la investigación';
    let nm = String(inv.name || ''); { const full = nm; while (nm.length > 4 && wid(FN.r, 7.5, safe(FN.r, `${ref} · ${nm}`)) > 175) nm = nm.slice(0, -2); if (nm !== full) nm = nm.trimEnd() + '…'; }
    pages.forEach((pg, i) => {
      if (i === 0) return;
      const num = `Página ${i + 1} de ${N}`;
      if (!own.has(pg)) { // PDF incorporado: solo un sello discreto al pie, sin tocar su contenido
        const s = pg.getSize(), r = pg.getRotation().angle; if (r) return; const t = safe(FN.r, `${ref} · ${imported.get(pg) || 'Documento incorporado'} · ${num}`); pg.drawText(t, { x: Math.max(14, (s.width - wid(FN.r, 6.5, t)) / 2), y: 7, size: 6.5, font: FN.r, color: K.MUTE }); return;
      }
      if (logo) { const s = fit(logo, 25.5, 25.5); pg.drawImage(logo, { x: MX, y: PH - 43, width: s.w, height: s.h }); }
      pg.drawText(safe(FN.t, 'Comisaría General de Información'), { x: MX + 34, y: PH - 31, size: 10, font: FN.t, color: K.NAVY });
      pg.drawText(safe(FN.r, `${foot} · ${ref}`), { x: MX + 34, y: PH - 41, size: 8, font: FN.r, color: K.MUTE });
      const lt = `${lvlTxt()} · CONFIDENCIAL`; pg.drawText(lt, { x: PW - MX - wid(FN.b, 8, lt), y: PH - 32.5, size: 8, font: FN.b, color: K.RED });
      pg.drawLine({ start: { x: MX, y: PH - 49.6 }, end: { x: PW - MX, y: PH - 49.6 }, thickness: 1, color: K.GOLD });
      pg.drawLine({ start: { x: MX, y: 45 }, end: { x: PW - MX, y: 45 }, thickness: .5, color: K.LINE });
      pg.drawText(safe(FN.r, `${ref} · ${nm}`), { x: MX, y: 32.6, size: 7.5, font: FN.r, color: K.MUTE });
      const gt = safe(FN.r, `Generado por ${gen.name || '-'} · ${fdt(gen.when)}`); pg.drawText(gt, { x: (PW - wid(FN.r, 7.5, gt)) / 2 + 28, y: 32.6, size: 7.5, font: FN.r, color: K.MUTE });
      pg.drawText(num, { x: PW - MX - wid(FN.r, 7.5, num), y: 32.6, size: 7.5, font: FN.r, color: K.MUTE });
      const dd = safe(FN.r, disc); pg.drawText(dd, { x: (PW - wid(FN.r, 6.6, dd)) / 2, y: 21, size: 6.6, font: FN.r, color: K.MUTE });
    });
    const bytes = await doc.save();
    return { bytes, pages: N, info, docs: docs.length };
  }

  root.CGIPDF = { build, version: '2.8' };
})(typeof window !== 'undefined' ? window : globalThis);
