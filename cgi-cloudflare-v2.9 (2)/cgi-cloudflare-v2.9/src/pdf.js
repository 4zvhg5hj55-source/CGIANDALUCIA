// PDF adjunto de los informes: rutas binarias GET/PUT /api/reports/:id/pdf (no pasan por el router JSON).
// Almacenamiento: R2 si el binding PDFS está activado en wrangler.jsonc; si no, una tabla aparte de la base de datos (no entra en los puntos de restauración).
// Sin dependencias de Cloudflare para poder probarlo en local.
const MAX = 10 * 1024 * 1024; // 10 MB por PDF

const jr = (code, o) => new Response(JSON.stringify(o), { status: code, headers: { 'Content-Type': 'application/json; charset=utf-8' } });

async function readBytes(request, max) {
  if ((+request.headers.get('content-length') || 0) > max) return null;
  if (!request.body) return new Uint8Array(0);
  const reader = request.body.getReader(), parts = [];
  let n = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    n += value.length;
    if (n > max) { try { await reader.cancel(); } catch {} return null; }
    parts.push(value);
  }
  const out = new Uint8Array(n);
  let o = 0;
  for (const p of parts) { out.set(p, o); o += p.length; }
  return out;
}

const rnd = () => Array.from(crypto.getRandomValues(new Uint8Array(6)), (b) => b.toString(16).padStart(2, '0')).join('');

// Borra de R2 los PDF que han quedado sin informe (sustituidos o de informes eliminados). Los de la base de datos se borran al momento dentro del núcleo.
export async function flushDeletes(core, env) {
  const keys = core.takeDeletes();
  if (!keys.length) return;
  if (!env.PDFS) return;
  try { await env.PDFS.delete(keys); } catch (e) { console.error('No se pudo borrar un PDF de R2:', e && e.stack || e); }
}

export async function handlePdf(core, env, request, id) {
  const m = request.method;
  if (m !== 'GET' && m !== 'PUT') return jr(405, { e: 'Método no permitido' });
  const g = core.pdfGate(request, id, m === 'PUT' ? 'put' : 'get');
  if (g.err) return jr(g.err.code, { e: g.err.e });

  if (m === 'GET') {
    const p = g.r.pdf;
    let body = null;
    try {
      if (p.loc === 'r2') { const o = env.PDFS && await env.PDFS.get(p.key); if (o) body = await o.arrayBuffer(); }
      else body = core.pdfDbGet(p.key);
    } catch (e) { console.error('Lectura de PDF fallida:', e && e.stack || e); }
    if (!body) return jr(404, { e: 'El PDF ya no está disponible: súbelo de nuevo.' });
    core.pdfOpened(g, request);
    return new Response(body, { status: 200, headers: { 'Content-Type': 'application/pdf', 'Content-Disposition': `inline; filename="informe-${id}.pdf"`, 'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff' } });
  }

  // PUT: adjuntar o sustituir
  const buf = await readBytes(request, MAX);
  if (!buf) return jr(413, { e: 'El PDF supera los 10 MB' });
  if (buf.length < 8 || String.fromCharCode(buf[0], buf[1], buf[2], buf[3], buf[4]) !== '%PDF-') return jr(400, { e: 'El archivo no es un PDF válido' });
  const key = `informes/${id}-${Date.now().toString(36)}-${rnd()}.pdf`;
  let loc = 'db';
  if (env.PDFS) {
    try { await env.PDFS.put(key, buf, { httpMetadata: { contentType: 'application/pdf' } }); loc = 'r2'; }
    catch (e) { console.error('R2 no disponible, el PDF se guarda en la base de datos:', e && e.stack || e); }
  }
  if (loc === 'db') core.pdfDbPut(key, buf);
  let name = '';
  try { name = decodeURIComponent(request.headers.get('x-filename') || '').replace(/[\u0000-\u001f<>"]/g, '').slice(0, 120); } catch {}
  const r = core.pdfCommit(g, { loc, key, size: buf.length, name });
  if (r.err) { // algo cambió durante la subida: el archivo recién guardado no se usa
    if (loc === 'r2') { try { await env.PDFS.delete(key); } catch {} } else core.pdfDbDel(key);
    return jr(409, { e: r.err });
  }
  await flushDeletes(core, env);
  return jr(200, { ok: true, pdf: r.pdf });
}
