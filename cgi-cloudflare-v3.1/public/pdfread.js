/* CGI · lector de PDF de informes (v3.1).
   Extrae el TEXTO, las TABLAS y las IMÁGENES de un PDF para recomponerlos con el formato del informe general.
   Usa pdf.js (Mozilla, Apache 2.0) en vendor/pdfjs. Todo ocurre en el navegador de quien genera el informe.
   Devuelve bloques en orden de lectura: {h:texto} título, {p:texto} párrafo, {table:[[celdas]...]}, {img:dataURL}. */
(function (root) {
  'use strict';
  let LIB = null;
  const lib = async () => {
    if (LIB) return LIB;
    const base = new URL('vendor/pdfjs/', document.baseURI).href;
    LIB = await import(base + 'pdf.min.mjs');
    LIB.GlobalWorkerOptions.workerSrc = base + 'pdf.worker.min.mjs';
    return LIB;
  };
  const mul = (m, n) => [m[0] * n[0] + m[2] * n[1], m[1] * n[0] + m[3] * n[1], m[0] * n[2] + m[2] * n[3], m[1] * n[2] + m[3] * n[3], m[0] * n[4] + m[2] * n[5] + m[4], m[1] * n[4] + m[3] * n[5] + m[5]];
  const norm = (s) => String(s || '').replace(/\d+/g, '#').replace(/\s+/g, ' ').trim().toLowerCase();
  const getObj = (page, id) => new Promise((ok) => { let done = false; const fin = (v) => { if (!done) { done = true; ok(v); } }; setTimeout(() => fin(null), 4000); try { const store = String(id).startsWith('g_') ? page.commonObjs : page.objs; store.get(id, fin); } catch (e) { fin(null); } });
  const toUrl = (img) => {
    try {
      const w = img.width, h = img.height; if (!w || !h) return null;
      const k = Math.min(1, 1200 / Math.max(w, h)), c = document.createElement('canvas'); c.width = Math.max(1, Math.round(w * k)); c.height = Math.max(1, Math.round(h * k));
      const x = c.getContext('2d'); x.fillStyle = '#fff'; x.fillRect(0, 0, c.width, c.height);
      if (img.bitmap) x.drawImage(img.bitmap, 0, 0, c.width, c.height);
      else if (img.data) {
        const t = document.createElement('canvas'); t.width = w; t.height = h; const tx = t.getContext('2d'), id = tx.createImageData(w, h), src = img.data, dst = id.data, n = w * h;
        if (src.length >= n * 4) dst.set(src.subarray(0, n * 4));
        else if (src.length >= n * 3) { for (let i = 0, j = 0; i < n; i++, j += 3) { dst[i * 4] = src[j]; dst[i * 4 + 1] = src[j + 1]; dst[i * 4 + 2] = src[j + 2]; dst[i * 4 + 3] = 255; } }
        else { // 1 bit por píxel (blanco y negro)
          const rb = (w + 7) >> 3; for (let y = 0; y < h; y++) for (let xx = 0; xx < w; xx++) { const bit = (src[y * rb + (xx >> 3)] >> (7 - (xx & 7))) & 1, v = bit ? 255 : 0, i = (y * w + xx) * 4; dst[i] = dst[i + 1] = dst[i + 2] = v; dst[i + 3] = 255; }
        }
        tx.putImageData(id, 0, 0); x.drawImage(t, 0, 0, c.width, c.height);
      } else return null;
      return c.toDataURL('image/jpeg', 0.85);
    } catch (e) { return null; }
  };

  async function read(bytes, opt) {
    opt = opt || {};
    const L = await lib();
    const pdf = await L.getDocument({ data: bytes, isEvalSupported: false, disableFontFace: true, useSystemFonts: false }).promise;
    const total = pdf.numPages, N = Math.min(total, opt.maxPages || 60), pages = [];
    // 1) líneas de texto e imágenes de cada página, con su posición vertical
    for (let pn = 1; pn <= N; pn++) {
      const page = await pdf.getPage(pn), vp = page.getViewport({ scale: 1 }), H = vp.height;
      const tc = await page.getTextContent();
      const items = tc.items.filter((it) => it.str && it.str.trim()).map((it) => { const t = it.transform, size = Math.hypot(t[2], t[3]) || it.height || 10; return { s: it.str, x: t[4], y: H - t[5], w: it.width, size }; });
      items.sort((a, b) => a.y - b.y || a.x - b.x);
      const lines = [];
      for (const it of items) { const l = lines.find((q) => Math.abs(q.y - it.y) <= Math.max(2, q.size * 0.45)); if (l) { l.items.push(it); l.size = Math.max(l.size, it.size); } else lines.push({ y: it.y, size: it.size, items: [it] }); }
      for (const l of lines) {
        l.items.sort((a, b) => a.x - b.x); const segs = []; let cur = null;
        for (const it of l.items) {
          const gap = cur ? it.x - (cur.x + cur.w) : 0;
          if (cur && gap < Math.max(10, l.size * 1.6)) { cur.s += (gap > l.size * 0.18 && !/\s$/.test(cur.s) && !/^\s/.test(it.s) ? ' ' : '') + it.s; cur.w = it.x + it.w - cur.x; }
          else { cur = { s: it.s, x: it.x, w: it.w }; segs.push(cur); }
        }
        l.segs = segs.map((g) => ({ ...g, s: g.s.replace(/\s+/g, ' ').trim() })).filter((g) => g.s); l.x = l.segs.length ? l.segs[0].x : 0; l.text = l.segs.map((g) => g.s).join('   ');
      }
      // imágenes: posición según la matriz de transformación vigente
      const imgs = [];
      try {
        const ops = await page.getOperatorList(), O = L.OPS, st = []; let m = [1, 0, 0, 1, 0, 0];
        for (let i = 0; i < ops.fnArray.length; i++) {
          const fn = ops.fnArray[i], a = ops.argsArray[i];
          if (fn === O.save) st.push(m.slice()); else if (fn === O.restore) m = st.pop() || [1, 0, 0, 1, 0, 0];
          else if (fn === O.transform) m = mul(m, a);
          else if (fn === O.paintImageXObject || fn === O.paintInlineImageXObject) {
            const dw = Math.hypot(m[0], m[1]), dh = Math.hypot(m[2], m[3]); if (dw < 40 || dh < 30) continue;
            const top = H - Math.max(m[5], m[5] + m[3]);
            imgs.push({ id: fn === O.paintImageXObject ? a[0] : null, inline: fn === O.paintInlineImageXObject ? a[0] : null, y: top, dw, dh });
          }
        }
        for (const im of imgs) { const o = im.inline || (await getObj(page, im.id)); im.w = o && o.width; im.h = o && o.height; im.obj = o && o.width >= 48 && o.height >= 48 ? 1 : null; im.src = im.obj ? toUrl(o) : null; } // se convierte ya: al limpiar la página se liberan las imágenes
      } catch (e) { /* sin imágenes */ }
      pages.push({ H, lines: lines.filter((l) => l.text), imgs: imgs.filter((im) => im.obj && im.w >= 48 && im.h >= 48) });
      page.cleanup && page.cleanup();
    }
    // 2) quitar cabeceras y pies repetidos (texto en el 8 % superior/inferior que se repite en la mitad de las páginas) y números de página
    const rep = new Map();
    pages.forEach((p) => p.lines.forEach((l) => { if (l.y < p.H * 0.08 || l.y > p.H * 0.92) { const k = norm(l.text); rep.set(k, (rep.get(k) || 0) + 1); } }));
    const imgRep = new Map(); pages.forEach((p) => p.imgs.forEach((im) => { const k = im.w + 'x' + im.h + ':' + Math.round(im.dw); imgRep.set(k, (imgRep.get(k) || 0) + 1); }));
    const half = Math.max(2, Math.ceil(N / 2));
    // 3) recomponer bloques en orden de lectura
    const out = []; let para = null, table = null, cols = null, last = null, nImg = 0;
    const flush = () => { if (para) { out.push(para.h ? { h: para.t } : { p: para.t }); para = null; } if (table) { if (table.length >= 2) out.push({ table: table.map((r) => r.map((c) => c.trim())) }); else out.push({ p: table[0].filter(Boolean).join('   ') }); table = null; cols = null; } };
    const sizes = []; pages.forEach((p) => p.lines.forEach((l) => sizes.push(Math.round(l.size)))); sizes.sort((a, b) => a - b); const body = sizes.length ? sizes[Math.floor(sizes.length / 2)] : 10;
    for (const p of pages) {
      const ents = [...p.lines.map((l) => ({ k: 'l', y: l.y, l })), ...p.imgs.map((im) => ({ k: 'i', y: im.y, im }))].sort((a, b) => a.y - b.y);
      last = null;
      for (const e of ents) {
        if (e.k === 'i') {
          const im = e.im, key = im.w + 'x' + im.h + ':' + Math.round(im.dw); if (N > 1 && (imgRep.get(key) || 0) >= half) continue; // logotipos repetidos en cada página
          if (nImg >= (opt.maxImgs || 30)) continue; const src = im.src; if (!src) continue; flush(); out.push({ img: src }); nImg++; last = null; continue;
        }
        const l = e.l, k = norm(l.text);
        if ((l.y < p.H * 0.08 || l.y > p.H * 0.92) && N > 1 && (rep.get(k) || 0) >= half) continue;
        if (/^(p[aá]gina|page)?\s*#(\s*(de|of|\/)\s*#)?$/.test(k)) continue;
        const gap = last ? l.y - last.y : 999, isHead = l.size >= body * 1.25 && l.text.length < 140;
        // tablas: varias columnas separadas por huecos amplios
        if (l.segs.length >= 2 && !isHead) {
          if (table && cols && gap < l.size * 2.6) {
            const row = cols.map(() => ''); l.segs.forEach((g) => { let bi = 0, bd = 1e9; cols.forEach((cx, ci) => { const dd = Math.abs(cx - g.x); if (dd < bd) { bd = dd; bi = ci; } }); if (bi >= cols.length) bi = cols.length - 1; row[bi] = (row[bi] ? row[bi] + ' ' : '') + g.s; });
            if (gap < l.size * 1.35 && l.segs.length < cols.length) { const prev = table[table.length - 1]; row.forEach((c, i) => { if (c) prev[i] = (prev[i] ? prev[i] + ' ' : '') + c; }); }
            else table.push(row);
            if (l.segs.length > cols.length) { /* fila con más columnas: se añaden */ l.segs.slice(cols.length).forEach((g) => cols.push(g.x)); table.forEach((r) => { while (r.length < cols.length) r.push(''); }); }
          } else { flush(); cols = l.segs.map((g) => g.x); table = [l.segs.map((g) => g.s)]; }
          last = l; continue;
        }
        if (table && cols && gap < l.size * 1.35) { // línea suelta dentro de una celda (texto que ocupa varias líneas)
          let bi = 0, bd = 1e9; cols.forEach((cx, ci) => { const dd = Math.abs(cx - l.x); if (dd < bd) { bd = dd; bi = ci; } });
          if (bd < 14) { const prev = table[table.length - 1]; prev[bi] = (prev[bi] ? prev[bi] + ' ' : '') + l.text; last = l; continue; }
        }
        if (table) flush();
        if (isHead) { flush(); para = { t: l.text, h: true }; flush(); last = l; continue; }
        if (para && !para.h && gap < l.size * 1.75 && gap > 0) { para.t += (/-$/.test(para.t) ? '' : ' ') + l.text; if (/-$/.test(para.t)) para.t = para.t; }
        else { flush(); para = { t: l.text }; }
        last = l;
      }
      flush();
    }
    flush();
    try { pdf.destroy(); } catch (e) {}
    const chars = out.reduce((n, b) => n + (b.p || b.h || '').length + (b.table ? b.table.flat().join('').length : 0), 0);
    return { blocks: out, chars, images: nImg, pages: total };
  }
  root.CGIPDFREAD = { read };
})(typeof window !== 'undefined' ? window : globalThis);
