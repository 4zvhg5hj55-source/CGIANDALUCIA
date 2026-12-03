// PORTAL RETIRADO · Sustituye a src/worker.js de la web antigua (solo si esa web era una copia de la CGI en Cloudflare Workers).
// - Cualquier página muestra el aviso «Portal no disponible» (public/index.html).
// - La API deja de funcionar: nadie puede entrar ni sacar datos, aunque tenga usuario y contraseña.
// - Se mantiene la clase CGI vacía para que Cloudflare NO borre los datos guardados (por si algún día hacen falta).
//   Si quieres borrarlos para siempre, elimina el Worker entero desde el panel de Cloudflare (no se puede deshacer).
import { DurableObject } from 'cloudflare:workers';

const GONE = () => new Response(JSON.stringify({ e: 'Este portal ya no está disponible.' }), {
  status: 410,
  headers: { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store', 'x-robots-tag': 'noindex, nofollow' },
});

export class CGI extends DurableObject {
  async fetch() { return GONE(); }
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (url.pathname.startsWith('/api/')) return GONE();
    if (env.ASSETS) {
      const page = await env.ASSETS.fetch(new Request(new URL('/index.html', url)));
      return new Response(page.body, { status: 410, headers: { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store', 'x-robots-tag': 'noindex, nofollow', 'x-frame-options': 'DENY' } });
    }
    return new Response('Portal no disponible.', { status: 410, headers: { 'content-type': 'text/plain; charset=utf-8' } });
  },
};
