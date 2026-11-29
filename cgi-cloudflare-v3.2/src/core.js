// CGI · Andalucía RP — lógica del servidor (uso exclusivo del servidor de rol Andalucía RP, no oficial)
// Versión para Cloudflare Workers + Durable Object (SQLite): los datos persisten aunque el servidor se reinicie.
import crypto from 'node:crypto';
import { Buffer } from 'node:buffer';
import { makeApp } from './mini-express.js';
import { Store } from './store.js';
import { makeZip } from './zip.js';

export function createCore(sql, env = {}) {
const C = crypto;
// Una foto válida es EXACTAMENTE un data URL de imagen en base64 (nada detrás): evita que se cuele código en atributos HTML
const IMG=/^data:image\/(jpeg|png|webp|gif);base64,[A-Za-z0-9+/]+={0,2}$/;
const R={Aspirante:0.5,Alumno:1,Analista:2,Coordinador:3,'Secretario General':4,'Comisario General':5,'Facciones Legales':6,Staff:6,DAO:6,SAO:6,'Co-Desarrollador':7,Desarrollador:7,UCO:0,UAIL:0,FGE:0};
// Títulos especiales (DAO, Co-Desarrollador, Desarrollador): conservan su poder y ADEMÁS pueden llevar un rango CGI (u.rank),
// salir en las placas y llevar/estar en investigaciones como un agente más. Jerarquía: Desarrollador > FL > Staff > Co-Desarrollador > DAO.
// Staff (v3.1): mismo acceso que Facciones Legales, un escalón por debajo en la jerarquía.
// Desarrollador y Co-Desarrollador tienen "modo desarrollador": solo con él activado tienen poder total; si no, solo el de su rango CGI.
const SP=['DAO','SAO','Co-Desarrollador','Desarrollador'],DEVM=['Co-Desarrollador','Desarrollador'],RANKS=['Alumno','Analista','Coordinador','Secretario General','Comisario General'];
const rk=u=>SP.includes(u.role)?(RANKS.includes(u.rank)?R[u.rank]:0):R[u.role];
const effLv=(u,dm)=>DEVM.includes(u.role)?(dm?7:(rk(u)||1)):(u.role==='DAO'||u.role==='SAO')?6:R[u.role];
const lvOf=u=>u.lv??R[u.role]; // nivel efectivo del usuario que hace la petición (lo fija auth)
const store = new Store(sql);
const D = store.load();
const save = () => store.flush(D, false), saveAll = () => store.flush(D, true);
// Migración de datos antiguos (idempotente, no borra nada; mantiene n.cls como espejo para poder volver a la versión anterior sin abrir notas): notas "cls" -> niveles 1-3 y autor por id; informes -> nivel 3 (como se comportaban hasta ahora).
const migrate=()=>{let ch=false;
for(const n of D.notes){if(n.lvl==null){n.lvl=(n.cls==null||n.cls==0)?1:3;if(n.cls==2)n.minRank=4;ch=true}
{const lc=n.minRank?2:n.lvl==1?0:1;if(n.cls!==lc){n.cls=lc;ch=true}}
if(n.byId===undefined){const a=D.users.find(u=>u.user===n.by);n.byId=a?a.id:null;ch=true}
if(!Array.isArray(n.shared)){n.shared=[];ch=true}}
for(const r of D.reports){if(r.lvl==null){r.lvl=3;ch=true}if(r.byId===undefined){r.byId=r.by;ch=true}if(!Array.isArray(r.shared)){r.shared=[];ch=true}}
// v2.8: informes anteriores = validados (ya estaban en uso); datos y personas de investigaciones con los campos nuevos; las fichas «Banda» antiguas se conservan archivadas.
for(const r of D.reports){if(!r.st){r.st='Validado';r.leg=true;ch=true}if(r.doc===undefined){r.doc='';ch=true}}
for(const i of D.invs){if(i.org===undefined){i.org=null;ch=true}
for(const x of i.info)if(x.rel===undefined){x.rel='Sin confirmar';x.det='';x.src='';x.date='';ch=true}
for(const p of i.people)if(p.cond===undefined){p.cond=p.role||'';p.alias='';p.dni='';p.rank='';ch=true}}
for(const f of D.fichas)if(f.dni===undefined){f.dni='';ch=true}
for(const u of D.users)if('pe' in u){delete u.pe;ch=true} // se eliminan las contraseñas cifradas recuperables de versiones anteriores
if(ch)store.flush(D,true)};migrate();
// Sesiones (persistentes: no se pierden cuando el servidor se "duerme")
const S = {
  m: new Map(store.loadSess()),
  get(k) { return this.m.get(k); },
  set(k, v) { v.pt = Date.now(); this.m.set(k, v); store.putSess(k, { id: v.id, t: v.t, dm: !!v.dm, at: v.at, ua: v.ua, ip: v.ip }); },
  delete(k) { if (this.m.delete(k)) store.delSess(k); },
  touch(k, v) { if (Date.now() - (v.pt || 0) > 6e4) { v.pt = Date.now(); store.putSess(k, { id: v.id, t: v.t, dm: !!v.dm, at: v.at, ua: v.ua, ip: v.ip }); } },
};
const skey = (tk) => C.createHash('sha1').update(tk).digest('hex').slice(0, 12);
const killSess = (uid, except) => { let n = 0; for (const [k, v] of [...S.m]) if (v.id == uid && k !== except) { S.delete(k); n++; } return n; };
const hash=(p,s=C.randomBytes(16).toString('hex'))=>({s,h:C.pbkdf2Sync(p,s,30000,32,'sha256').toString('hex')});
const chk=(p,u)=>{const a=Buffer.from(C.pbkdf2Sync(p,u.s,30000,32,'sha256').toString('hex')),b=Buffer.from(u.h);return a.length==b.length&&C.timingSafeEqual(a,b)};
// Clave de cifrado de contraseñas recuperables: variable CGI_KEY o, si no existe, una clave aleatoria guardada en la base de datos
let K;
if(env.CGI_KEY)K=C.createHash('sha256').update(String(env.CGI_KEY)).digest();
else{let kx=store.getSecret('key');if(!kx){kx=C.randomBytes(32).toString('hex');store.putSecret('key',kx)}K=Buffer.from(kx,'hex')}
// Clave del servidor (secret.key en la base de datos, o la variable CGI_KEY). Ya NO se usa para contraseñas (no hay contraseñas recuperables):
// solo sirve para generar los códigos que sustituyen a las IP reales en logs y sesiones.

const setPw=(u,p)=>{Object.assign(u,hash(p));delete u.pe};
// Cuenta de Desarrollador inicial: se crea si no existe. Para restablecerla (si te quedas sin acceso) pon DEV_RESET = "1" en wrangler.jsonc, despliega y quítalo después.
const DEV_USER='dev',DEFAULT_PASS='CGI-Dev#2026!Atlas',DEV_PASS=env.DEV_PASS?String(env.DEV_PASS):DEFAULT_PASS;
// Mejor: define el secreto DEV_PASS (npx wrangler secret put DEV_PASS) antes del primer despliegue. Si la cuenta dev sigue con la contraseña del LEEME, se le obliga a cambiarla al entrar (mustChange).
const ensureDev=()=>{let d=D.users.find(u=>u.user.toLowerCase()===DEV_USER);
if(!d){d={id:++D.seq.u,user:DEV_USER,discord:'',role:'Desarrollador',name:'Desarrollador CGI',plate:'000',inv:[]};D.users.push(d);setPw(d,DEV_PASS);d.mustChange=DEV_PASS===DEFAULT_PASS;saveAll()}
else if(env.DEV_RESET==='1'){setPw(d,DEV_PASS);d.role='Desarrollador';d.susp=false;d.mustChange=DEV_PASS===DEFAULT_PASS;saveAll()}
else if(d.mustChange===undefined){d.mustChange=chk(DEFAULT_PASS,d);saveAll()}};
ensureDev();

const HOOK=/^https:\/\/(discord|discordapp)\.com\/api\/webhooks\//;
// Avisos al canal de Discord (webhook): solo si el Desarrollador ha configurado la URL
const hook=(a,d,u)=>{const h=D.settings.hook;if(!h||!HOOK.test(h)||typeof fetch!='function')return;fetch(h,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({embeds:[{title:String(a).slice(0,200),description:String(d||'—').slice(0,1500),color:/FALLIDO|BLOQUEADO|SUSPEND|ELIMINAD|RESTAURAD/i.test(a)?0xc8102e:/NIVEL 3|Acceso de|Modo desarrollador|Inactividad/i.test(a)?0xe8832a:0x0a3a82,footer:{text:u?`${u.name} · ${u.role}${u.plate?' · '+u.plate:''}`:'Sin identificar'},timestamp:new Date().toISOString()}]})}).catch(()=>{})};
// v3.0: la web externa (otro Worker) se identifica con el secreto EXT_KEY y nos pasa la IP real del visitante en x-client-ip (solo se hace caso si la clave es correcta)
const EXTK=env.EXT_KEY?String(env.EXT_KEY):'',eh=v=>C.createHash('sha256').update(String(v)).digest(),extOk=q=>{const h=q.headers['x-ext-key'];return !!EXTK&&!!h&&C.timingSafeEqual(eh(h),eh(EXTK))};
const FL=new Map(),ip=r=>String((extOk(r)&&r.headers['x-client-ip'])||r.headers['cf-connecting-ip']||r.headers['x-forwarded-for']||(r.socket&&r.socket.remoteAddress)||'').split(',')[0].trim();
// Las IP reales NUNCA se guardan: en logs y sesiones solo queda un código (HMAC con la clave del servidor). Sirve para reconocer actividad desde la misma red, pero no permite recuperar la IP.
const IPX=/^IP-[0-9A-F]{10}$/,ipx=v=>{v=String(v||'').trim();return !v?'':IPX.test(v)?v:'IP-'+C.createHmac('sha256',K).update('ip|'+v).digest('hex').slice(0,10).toUpperCase()};
const pub=u=>({id:u.id,user:u.user,discord:u.discord,role:u.role,rank:SP.includes(u.role)?(u.rank||''):'',name:u.name,plate:u.plate,inv:u.inv||[],susp:!!u.susp});
const meOf=(u,dm)=>({...pub(u),dm:!!dm,lv:effLv(u,dm),canDev:DEVM.includes(u.role),mustChange:!!u.mustChange,dmBtn:DEVM.includes(u.role)?!!u.dmBtn:undefined,wmOn:u.role==='Desarrollador'?!!u.wmOn:undefined});
const nm=id=>(D.users.find(u=>u.id==id)||{name:'(eliminado)'}).name;
const staff=u=>{const r=rk(u);return r>=1&&r<6};
const LX=q=>{try{return !!(q&&q.headers&&extOk(q))}catch(e){return false}};
const L=(q,type,act,det,inv)=>{const u=q.u;D.logs.push({id:++D.seq.l,ts:new Date().toISOString(),type,act,det:det||'',inv:inv||null,user:u?u.user:(q.lu||'—'),name:u?u.name:'',role:u?u.role:'',plate:u?u.plate:'',ip:ipx(ip(q)),...(LX(q)?{ext:1}:{})});if(/FALLIDO|BLOQUEADO|SUSPEND|ELIMINAD|creada|creado|enviado|asociad[oa]|Cambio de mando|Ajustes|Copia|reactivada|Modo desarrollador|Acceso de|RESTAURAD|Punto de restauración|Datos de perfiles|Informe validado|Informe devuelto|Informe general|Resumen de informes|Sospecha recibida|Sospecha actualizada/i.test(act))hook(act,det,u);save()};
const inInv=(i,u)=>i.lead==u.id||i.team.includes(u.id)||(R[u.role]===0&&(u.inv||[]).includes(i.id)),vis=(i,u)=>inInv(i,u)||lvOf(u)>=3; // Coordinador o superior ve TODAS las investigaciones
const mg=(i,u)=>i.lead==u.id||lvOf(u)>=3; // ...y las gestiona (editar, equipo, fases, datos). Borrar una investigación: solo Comisario General o superior
// v3.1: todo el que participa en la investigación edita sus datos (nombre, descripción, estado, datos, personas, organización, vínculos con la base de datos);
// BORRAR cualquier cosa dentro de ella: solo Coordinador o superior. Equipo e informe general: responsable o Coordinador+. Eliminar la investigación: Comisario General+.
const ed=(i,u)=>mg(i,u)||i.team.includes(u.id),edI=ed,dl=(i,u)=>lvOf(u)>=3;
// Niveles de notas e informes: 1 = todos los miembros (incl. alumnos) · 2 = Analista o superior · 3 = Coordinador o superior.
// Además lo ve: su autor, quien un Coordinador+ haya autorizado (d.shared), quien pueda ver la investigación asociada (informes) y FL/DAO/Desarrollador.
// d.minRank solo existe en notas antiguas "Secreto" (Secretario General o superior): se mantiene para no abrirlas a más gente.
const own=(d,u)=>d.byId!=null&&d.byId==u.id;
const dOk=(d,u)=>{const l=lvOf(u);return l>=6||own(d,u)||(d.shared||[]).includes(u.id)||!!(d.inv&&D.invs.some(i=>i.id==d.inv&&inInv(i,u)))||(l>=1&&l>=Math.max(d.lvl||3,d.minRank||0))};
const lcls=n=>n.minRank?2:n.lvl==1?0:1,canR=dOk,nOk=dOk,lvlIn=v=>[1,2,3].includes(+v)?+v:null,okIds=a=>[...new Set((a||[]).map(Number))].filter(x=>D.users.some(u=>u.id==x));
// Historial de versiones: antes de cada edición se guarda lo anterior (máx. 30). Solo lo ven quienes pueden editar.
// Cada versión guardada recuerda quién la escribió y cuándo (by/ts) y quién la sustituyó y cuándo (repBy/repTs).
const HMAX=30,pushH=(o,snap,q)=>{const now=new Date().toISOString();(o.hist||(o.hist=[])).push({ts:o.vTs||o.ts||null,by:o.vBy||String(o.byName||o.by||'').replace(/ \(.*\)$/,''),repBy:q.u.name,repTs:now,...snap});o.vBy=q.u.name;o.vTs=now;if(o.hist.length>HMAX)o.hist.splice(0,o.hist.length-HMAX)};
// Solo el rol Desarrollador puede gestionar cuentas Desarrollador (así nadie puede dejar fuera al dueño de la web)
// SAO: mismos poderes que el DAO pero por debajo de él: el DAO (y el Desarrollador) pueden gestionar perfiles SAO; un SAO no puede gestionar a ningún DAO.
const can=(q,role)=>R[role]!==undefined&&(R[role]>=6?(q.lv>=7&&(role!=='Desarrollador'||q.u.role==='Desarrollador'))||(role==='SAO'&&q.u.role==='DAO'&&q.lv>=6):q.lv>=5);
// Convierte a código las IP reales que aún hubiera en logs y sesiones antiguas (se ejecuta al arrancar y tras restaurar copias)
const migrateIps=()=>{let n=0;for(const l of D.logs)if(l.ip&&!IPX.test(l.ip)){l.ip=ipx(l.ip);store._write('logs',String(l.id),JSON.stringify(l));n++}
for(const[k,v]of S.m)if(v.ip&&!IPX.test(v.ip)){v.ip=ipx(v.ip);store.putSess(k,{id:v.id,t:v.t,dm:!!v.dm,at:v.at,ua:v.ua,ip:v.ip})}return n};migrateIps();
// ---------- Puntos de restauración (copias dentro de la propia base de datos) ----------
sql.exec('CREATE TABLE IF NOT EXISTS snaps(sid TEXT NOT NULL, coll TEXT NOT NULL, id TEXT NOT NULL, part INTEGER NOT NULL, v TEXT NOT NULL, PRIMARY KEY(sid,coll,id,part))');
sql.exec('CREATE TABLE IF NOT EXISTS snapmeta(sid TEXT PRIMARY KEY, ts TEXT NOT NULL, kind TEXT NOT NULL, note TEXT, bytes INTEGER, lseq INTEGER)');
const SNAP_KEEP={auto:7,manual:6,pre:4},DATA="coll NOT IN ('sess','secret')";
const pruneSnaps=()=>{for(const[k,n]of Object.entries(SNAP_KEEP))for(const r of sql.exec('SELECT sid FROM snapmeta WHERE kind=? ORDER BY ts DESC',k).toArray().slice(n)){sql.exec('DELETE FROM snaps WHERE sid=?',r.sid);sql.exec('DELETE FROM snapmeta WHERE sid=?',r.sid)}};
const snapNow=(kind,note)=>{saveAll();const ts=new Date().toISOString(),sid=ts.replace(/\D/g,'').slice(0,14)+'-'+C.randomBytes(2).toString('hex');
sql.exec(`INSERT INTO snaps(sid,coll,id,part,v) SELECT ?,coll,id,part,v FROM items WHERE ${DATA}`,sid);
const b=sql.exec('SELECT COALESCE(SUM(LENGTH(v)),0) AS b FROM snaps WHERE sid=?',sid).toArray()[0].b;
sql.exec('INSERT INTO snapmeta(sid,ts,kind,note,bytes,lseq) VALUES(?,?,?,?,?,?)',sid,ts,kind,note||'',b,D.seq.l);pruneSnaps();return sid};
// Copia diaria automática (la dispara la alarma del Durable Object): solo si ha habido actividad desde la última
const autoSnap=()=>{const last=sql.exec("SELECT lseq FROM snapmeta WHERE kind='auto' ORDER BY ts DESC LIMIT 1").toArray()[0];return last&&last.lseq===D.seq.l?null:snapNow('auto','Copia automática diaria')};
const reload=()=>{const f=store.load();for(const k of Object.keys(D))delete D[k];Object.assign(D,f);migrate();migrateIps();ensureDev()};
const restoreSnap=sid=>{if(!sql.exec('SELECT sid FROM snapmeta WHERE sid=?',sid).toArray().length)return false;snapNow('pre','Antes de restaurar el punto '+sid);
sql.exec(`DELETE FROM items WHERE ${DATA}`);sql.exec('INSERT INTO items(coll,id,part,v) SELECT coll,id,part,v FROM snaps WHERE sid=?',sid);reload();return true};
const badBackup=b=>{if(!b||typeof b!=='object')return 'El archivo no es una copia válida';if(b.kind==='externo')return 'Ese archivo es la copia de la web EXTERNA, no la principal';
for(const k of['users','notes','reports','invs'])if(!Array.isArray(b[k]))return `Falta «${k}» en la copia`;
if(!b.users.every(u=>u&&u.user&&u.s&&u.h&&u.id!=null&&Object.hasOwn(R,u.role)))return 'Hay perfiles no válidos en la copia';
if(!b.invs.every(i=>i&&Array.isArray(i.team)&&Array.isArray(i.info)&&Array.isArray(i.people))||!b.notes.every(n=>n&&Array.isArray(n.files)))return 'Hay investigaciones o notas con un formato no válido';
if(!b.users.some(u=>u.role==='Desarrollador'&&!u.susp))return 'La copia no contiene ninguna cuenta Desarrollador activa (te quedarías sin acceso)';return ''};
const maxId=a=>a.reduce((m,x)=>Math.max(m,+x.id||0),0);
// v3.0: la copia se divide en dos partes. PRINCIPAL = todo lo de la CGI. EXTERNA = lo de la web de aspirantes y sospechas (cuentas de aspirante, códigos, sospechas y notas de aspirante).
const isAsp=u=>u.role==='Aspirante',EXTS=['sp','ec','an'];
const partMain=d=>({...d,kind:'principal',v:3,users:d.users.filter(u=>!isAsp(u)),ecodes:undefined,susp:undefined,anotes:undefined,seq:Object.fromEntries(Object.entries(d.seq||{}).filter(([k])=>!EXTS.includes(k)))});
const partExt=d=>({kind:'externo',v:3,ts:new Date().toISOString(),users:(d.users||[]).filter(isAsp),ecodes:d.ecodes||[],susp:d.susp||[],anotes:d.anotes||[],seq:Object.fromEntries(EXTS.map(k=>[k,(d.seq||{})[k]||0]))});
const badExt=b=>{if(!b||typeof b!=='object')return 'El archivo no es una copia válida';if(b.kind==='principal')return 'Ese archivo es la copia de la parte PRINCIPAL, no la de la web externa';
for(const k of['users','ecodes','susp','anotes'])if(!Array.isArray(b[k]))return `Falta «${k}» en la copia de la web externa`;
if(!b.users.every(u=>u&&u.user&&u.s&&u.h&&u.id!=null&&u.role==='Aspirante'))return 'Hay cuentas de aspirante no válidas en la copia';if(!b.ecodes.every(c=>c&&c.h&&c.id!=null)||!b.susp.every(t=>t&&t.id!=null&&Array.isArray(t.files)&&Array.isArray(t.people)&&Array.isArray(t.adds))||!b.anotes.every(n=>n&&Array.isArray(n.files)))return 'Hay códigos, sospechas o notas con un formato no válido';return ''};
const applyBackup=(b0,part='all')=>{snapNow('pre','Antes de restaurar desde archivo'+(part==='all'?'':part==='main'?' (parte principal)':' (parte externa)'));let b=b0;
// Restauración parcial: se conserva tal cual la otra parte (las cuentas de aspirante que ya sean Alumno en la parte principal no se vuelven a crear)
if(part==='main')b={...b0,users:[...b0.users.filter(u=>!isAsp(u)),...D.users.filter(isAsp)],ecodes:D.ecodes,susp:D.susp,anotes:D.anotes,seq:{...(b0.seq||{}),...Object.fromEntries(EXTS.map(k=>[k,D.seq[k]||0]))}};
else if(part==='ext'){const keep=D.users.filter(u=>!isAsp(u)),ids=new Set(keep.map(u=>u.id));b={users:[...keep,...b0.users.filter(u=>isAsp(u)&&!ids.has(u.id))],notes:D.notes,reports:D.reports,invs:D.invs,fichas:D.fichas,logs:D.logs,shifts:D.shifts,tasks:D.tasks,pnotes:D.pnotes,settings:D.settings,ecodes:b0.ecodes,susp:b0.susp,anotes:b0.anotes,seq:{...D.seq,...Object.fromEntries(EXTS.map(k=>[k,(b0.seq||{})[k]||0]))}}}
sql.exec(`DELETE FROM items WHERE ${DATA}`);store.cache={};store.logN=0;
const pns=Array.isArray(b.pnotes)?b.pnotes:[],ans=Array.isArray(b.anotes)?b.anotes:[],ecs=Array.isArray(b.ecodes)?b.ecodes:[],sps=Array.isArray(b.susp)?b.susp:[],sb=Array.isArray(b.shifts)?b.shifts:[],tkk=Array.isArray(b.tasks)?b.tasks:[],fi=Array.isArray(b.fichas)?b.fichas:[],lg=Array.isArray(b.logs)?b.logs:[],sq=b.seq&&typeof b.seq==='object'?b.seq:{};
const nd={users:b.users,notes:b.notes,reports:b.reports,invs:b.invs,fichas:fi,logs:lg,shifts:sb,tasks:tkk,pnotes:pns,anotes:ans,ecodes:ecs,susp:sps,settings:{name:String(b.settings?.name||'Comisaría General de Información').slice(0,60),welcome:String(b.settings?.welcome||'Acceso autorizado').slice(0,100),hook:HOOK.test(b.settings?.hook||'')?b.settings.hook:'',minWeek:b.settings?.minWeek,minMonth:b.settings?.minMonth},
seq:{...sq,u:Math.max(+sq.u||0,maxId(b.users)),n:Math.max(+sq.n||0,maxId(b.notes)),r:Math.max(+sq.r||0,maxId(b.reports)),i:Math.max(+sq.i||0,maxId(b.invs)),l:Math.max(+sq.l||0,maxId(lg)),f:Math.max(+sq.f||0,maxId(fi)),sh:Math.max(+sq.sh||0,maxId(sb)),tk:Math.max(+sq.tk||0,maxId(tkk)),tg:Math.max(+sq.tg||0,tkk.reduce((m,t)=>Math.max(m,+t.gid||0),0)),pn:Math.max(+sq.pn||0,maxId(pns)),an:Math.max(+sq.an||0,maxId(ans)),ec:Math.max(+sq.ec||0,maxId(ecs)),sp:Math.max(+sq.sp||0,maxId(sps))}};
for(const k of Object.keys(D))delete D[k];Object.assign(D,nd);migrate();migrateIps();ensureDev();store.flush(D,true)};
const snapList=()=>sql.exec('SELECT sid,ts,kind,note,bytes FROM snapmeta ORDER BY ts DESC').toArray().map(r=>({...r,counts:Object.fromEntries(sql.exec('SELECT coll,COUNT(DISTINCT id) AS n FROM snaps WHERE sid=? GROUP BY coll',r.sid).toArray().map(x=>[x.coll,x.n]))}));
const storageInfo=()=>({pdfBytes:sql.exec('SELECT COALESCE(SUM(LENGTH(v)),0) AS b FROM pdfs').toArray()[0].b,coll:sql.exec(`SELECT coll,COUNT(DISTINCT id) AS n,COALESCE(SUM(LENGTH(v)),0) AS b FROM items WHERE ${DATA} GROUP BY coll`).toArray(),snapBytes:sql.exec('SELECT COALESCE(SUM(LENGTH(v)),0) AS b FROM snaps').toArray()[0].b});
const E=(s,m,c)=>s.status(c||400).json({e:m});

const app=makeApp();
const auth=(min=0)=>(q,s,n)=>{const k=(q.headers.authorization||'').slice(7),ss=S.get(k),u=ss&&Date.now()-ss.t<18e5&&D.users.find(x=>x.id==ss.id&&!x.susp);if(!u){S.delete(k);return E(s,'Sesión no válida',401)}ss.t=Date.now();S.touch(k,ss);q.u=u;q.ss=ss;q.dm=!!ss.dm&&DEVM.includes(u.role);q.lv=effLv(u,q.dm);Object.defineProperty(u,'lv',{value:q.lv,writable:true,configurable:true,enumerable:false});if(u.mustChange&&q.url!=='/api/me'&&q.url!=='/api/logout')return E(s,'Debes cambiar la contraseña inicial antes de continuar',403);
// Un aspirante solo puede usar su cuenta y la zona de notas de aspirantes
if(u.role==='Aspirante'){if(!extOk(q))return E(s,'Las cuentas de aspirante entran por la web de aspirantes',403);if(!/^\/api\/(me|logout|sessions(\/[^/]+)?|aspirantes\/.+)$/.test(q.url))return E(s,'Tu rango de aspirante solo permite acceder a tus notas de aspirante',403)}if(q.lv<min)return E(s,'Sin permisos',403);n()};

// ---------- Sesión ----------
app.post('/api/login',(q,s)=>{const{u,p}=q.body||{},x=D.users.find(a=>a.user.toLowerCase()===String(u||'').toLowerCase()),k=ip(q),f=FL.get(k)||{n:0,t:0},rec=Date.now()-f.t<6e5;q.lu=String(u||'').slice(0,40);
if(f.n>=8&&rec){L(q,'auth','Inicio de sesión BLOQUEADO','Demasiados intentos fallidos desde esta IP');return E(s,'Demasiados intentos. Espera 10 minutos.',429)}
if(!x||!chk(String(p||''),x)){FL.set(k,{n:(rec?f.n:0)+1,t:Date.now()});L(q,'auth','Intento de inicio de sesión FALLIDO',x?'Contraseña incorrecta':'Usuario inexistente');return E(s,'Usuario o contraseña incorrectos',401)}
FL.delete(k);if(x.susp){L(q,'auth','Intento de acceso con cuenta SUSPENDIDA','');return E(s,'Cuenta suspendida. Contacta con el mando.',403)}if(x.role==='Aspirante'){L(q,'auth','Intento de acceso de aspirante en la CGI','Debe usar la web de aspirantes');return E(s,'Las cuentas de aspirante entran por la web de aspirantes, no por esta página.',403)}const tk=C.randomBytes(24).toString('hex'),dm0=DEVM.includes(x.role)&&!x.dmBtn;S.set(tk,{id:x.id,t:Date.now(),at:Date.now(),ua:String(q.headers['user-agent']||'').slice(0,200),ip:ipx(k),dm:dm0});q.u=x;L(q,'auth','Inicio de sesión correcto',dm0?'Modo desarrollador siempre activo':'');s.json({tk,me:meOf(x,dm0)})});
app.post('/api/logout',auth(),(q,s)=>{L(q,'auth','Cierre de sesión');S.delete(q.headers.authorization.slice(7));s.json({})});
app.get('/api/me',auth(),(q,s)=>s.json(meOf(q.u,q.dm)));
// Modo desarrollador (solo Desarrollador y Co-Desarrollador): activado = poder total; desactivado = solo el de su rango CGI. Se apaga en cada inicio de sesión.
app.put('/api/devmode',auth(),(q,s)=>{if(!DEVM.includes(q.u.role))return E(s,'Sin permisos',403);const on=!!q.body.on;q.ss.dm=on;S.set(q.headers.authorization.slice(7),q.ss);q.dm=on;q.lv=effLv(q.u,on);
L(q,'dev',on?'Modo desarrollador ACTIVADO':'Modo desarrollador desactivado','');s.json(meOf(q.u,on))});
// Marca de agua: solo el rango Desarrollador (no Co-Desarrollador) puede quitársela; por defecto la tiene quitada
app.put('/api/me/wm',auth(),(q,s)=>{if(q.u.role!=='Desarrollador')return E(s,'Sin permisos',403);const on=!!q.body.on;if(!!q.u.wmOn!==on){q.u.wmOn=on;L(q,'dev',on?'Marca de agua ACTIVADA en su cuenta':'Marca de agua quitada en su cuenta','');saveAll()}s.json(meOf(q.u,q.dm))});
// Preferencia de Desarrollador / Co-Desarrollador: sin botón = modo desarrollador siempre activo al entrar; con botón = se activa y desactiva a mano
app.put('/api/me/devpref',auth(),(q,s)=>{if(!DEVM.includes(q.u.role))return E(s,'Sin permisos',403);const btn=!!q.body.btn;if(!!q.u.dmBtn===btn)return s.json(meOf(q.u,q.dm));q.u.dmBtn=btn;if(!btn){q.ss.dm=true;S.set(q.headers.authorization.slice(7),q.ss);q.dm=true}
L(q,'dev',btn?'Modo desarrollador: con botón para activarlo/desactivarlo':'Modo desarrollador: siempre activo (sin botón)','');saveAll();s.json(meOf(q.u,q.dm))});
app.put('/api/me',auth(),(q,s)=>{const b=q.body,u=q.u;if(!chk(String(b.cur||''),u)){L(q,'auth','Intento fallido de edición de cuenta propia','Contraseña actual incorrecta');return E(s,'La contraseña actual no es correcta')}
if(u.mustChange&&(!b.pass||String(b.pass).length<8))return E(s,'Elige una nueva contraseña de al menos 8 caracteres');if(b.pass&&String(b.pass)===DEFAULT_PASS)return E(s,'Elige una contraseña distinta de la inicial');if(b.pass&&String(b.pass)===String(b.cur))return E(s,'La nueva contraseña debe ser distinta de la actual');
const ch=[],nu=String(b.user||'').trim();
if(nu&&nu!==u.user){if(D.users.some(x=>x.id!=u.id&&x.user.toLowerCase()==nu.toLowerCase()))return E(s,'Ese usuario ya existe');u.user=nu;ch.push('usuario')}
if(b.pass){if(String(b.pass).length<6)return E(s,'La contraseña debe tener al menos 6 caracteres');setPw(u,String(b.pass));u.mustChange=false;killSess(u.id,q.headers.authorization.slice(7));ch.push('contraseña')}
if(!ch.length)return E(s,'No has cambiado nada');L(q,'usuarios','Edición de cuenta propia','Ha editado: '+ch.join(' y '));saveAll();s.json(meOf(u,q.dm))});
// Ajustes de la web (lectura pública para el login; solo Desarrollador puede cambiarlos)
app.get('/api/settings',(q,s)=>s.json({name:D.settings.name,welcome:D.settings.welcome,shield:D.settings.shield!==false}));
app.get('/api/settings/hook',auth(7),(q,s)=>s.json({hook:D.settings.hook||''}));
app.get('/api/snaps',auth(5),(q,s)=>s.json({snaps:snapList(),storage:storageInfo(),offsite:{enabled:!!env.BACKUPS,last:D.seq.off||null}}));
app.post('/api/snaps',auth(5),(q,s)=>{const note=String(q.body.note||'').slice(0,100),sid=snapNow('manual',note);L(q,'dev','Punto de restauración creado',`${sid}${note?' · '+note:''}`);s.json({sid})});
app.delete('/api/snaps/:sid',auth(7),(q,s)=>{if(!sql.exec('SELECT sid FROM snapmeta WHERE sid=?',q.params.sid).toArray().length)return E(s,'No existe',404);sql.exec('DELETE FROM snaps WHERE sid=?',q.params.sid);sql.exec('DELETE FROM snapmeta WHERE sid=?',q.params.sid);L(q,'dev','Punto de restauración eliminado',q.params.sid);s.json({})});
app.post('/api/snaps/:sid/restore',auth(7),(q,s)=>{if(!restoreSnap(q.params.sid))return E(s,'No existe ese punto de restauración',404);L(q,'dev','Datos RESTAURADOS desde un punto de restauración',q.params.sid);s.json({})});
app.post('/api/restore',auth(7),(q,s)=>{const part=['main','ext'].includes(q.body.part)?q.body.part:'all';let d=q.body.data;
if(part==='ext'&&d&&typeof d==='object'&&!d.kind&&Array.isArray(d.users))d=partExt(d); // un archivo completo antiguo también sirve para restaurar solo la parte externa
const e=part==='ext'?badExt(d):badBackup(d);if(e)return E(s,e);applyBackup(d,part);
L(q,'dev',`Datos RESTAURADOS desde un archivo de copia${part==='all'?'':part==='main'?' (parte principal)':' (parte externa)'}`,`${D.users.length} perfiles · ${D.notes.length} notas · ${D.reports.length} informes · ${D.invs.length} investigaciones · ${D.susp.length} sospechas · ${D.ecodes.length} códigos`);s.json({})});
// Desarrollador: copia COMPLETA. Comisario General / FL: copia «de consulta» sin hashes de contraseñas ni webhook, que además NO se puede importar.
app.get('/api/backup',auth(5),(q,s)=>{const full=q.lv>=7;L(q,'dev','Copia de seguridad descargada',full?'data.json completo':'copia de consulta (sin contraseñas ni webhook; no importable)');
const d=full?D:{...D,users:D.users.map(u=>{const y={...u};delete y.h;delete y.s;return y}),settings:{...D.settings,hook:''},pnotes:[]};
s.set({'Content-Type':'application/json','Content-Disposition':`attachment; filename="cgi-${full?'backup':'copia-consulta'}-${new Date().toISOString().slice(0,10)}.json"`}).send(JSON.stringify(d))});
app.get('/api/backup/zip',auth(5),(q,s)=>{const full=q.lv>=7;L(q,'dev','Copia de seguridad descargada',full?'zip con principal.json y externo.json (completa)':'zip de consulta (sin contraseñas ni webhook; no importable)');
const d=full?D:{...D,users:D.users.map(u=>{const y={...u};delete y.h;delete y.s;return y}),settings:{...D.settings,hook:''},pnotes:[],ecodes:D.ecodes.map(c=>({...c,h:undefined}))},day=new Date().toISOString().slice(0,10);
const zip=makeZip([{name:'principal.json',data:JSON.stringify(partMain(d))},{name:'externo.json',data:JSON.stringify(partExt(d))},{name:'LEEME.txt',data:'Copia de la CGI (v3.0)\r\n\r\nprincipal.json = todo lo de la web de la CGI.\r\nexterno.json = lo de la web externa: cuentas de aspirante, códigos, sospechas y notas de aspirante.\r\nAl restaurar puedes elegir una de las dos partes o las dos a la vez.\r\n'+(full?'':'COPIA DE CONSULTA: no incluye contraseñas y no se puede importar.\r\n')}]);
s.set({'Content-Type':'application/zip','Content-Disposition':`attachment; filename="cgi-${full?'copia':'copia-consulta'}-${day}.zip"`}).send(zip)});
app.put('/api/settings',auth(7),(q,s)=>{const n=String(q.body.name||'').trim().slice(0,60),w=String(q.body.welcome||'').trim().slice(0,100);if(!n)return E(s,'El nombre del portal no puede estar vacío');
const h=String(q.body.hook||'').trim();if(h&&!HOOK.test(h))return E(s,'El webhook debe ser una URL de webhook de Discord');
D.settings={...D.settings,name:n,welcome:w||'Acceso autorizado',hook:h,...(q.body.shield!==undefined?{shield:!!q.body.shield}:{})};L(q,'dev','Ajustes de la web modificados',`nombre: ${n} | bienvenida: ${D.settings.welcome} | webhook de Discord: ${h?'configurado':'desactivado'} | ocultar al cambiar de ventana: ${D.settings.shield!==false?'sí':'no'}`);if(h)hook('Webhook conectado','✅ El registro de la CGI enviará avisos a este canal.');saveAll();s.json({name:n,welcome:D.settings.welcome,shield:D.settings.shield!==false})});
app.get('/api/stats',auth(),(q,s)=>s.json({inv:D.invs.filter(i=>vis(i,q.u)).length,notes:q.lv?D.notes.filter(n=>nOk(n,q.u)).length:0,reports:D.reports.filter(r=>canR(r,q.u)).length,members:D.users.filter(staff).length,tp:D.tasks.filter(t=>t.to==q.u.id&&t.st==='Pendiente').length,sp:q.lv>=1?D.susp.filter(t=>tipNew(t,q.u)).length:0,rev:D.reports.filter(r=>r.st==='En revisión'&&canR(r,q.u)&&rv(r,q.u)).length}));
app.get('/api/dir',auth(1),(q,s)=>s.json(D.users.filter(u=>R[u.role]===0||staff(u)).map(u=>({id:u.id,name:u.name,plate:u.plate,role:SP.includes(u.role)?u.rank:u.role,title:SP.includes(u.role)?u.role:'',discord:u.discord}))));

// ---------- Perfiles ----------
const icVisible=u=>R[u.role]<6||(SP.includes(u.role)&&RANKS.includes(u.rank));
const visU=(q,u,dev)=>dev||icVisible(u)||(q.u.role==='DAO'&&u.role==='SAO'); // el DAO ve siempre a los SAO (aunque no tengan rango IC) para poder gestionarlos // rango IC: Aspirante…Comisario General, agencias externas, y Desarrollador/Co-Desarrollador/DAO con rango secundario. FL y títulos sin rango no.
app.get('/api/users',auth(5),(q,s)=>{const dev=q.query.scope=='dev';if(dev&&q.lv<7)return E(s,'Sin permisos',403);s.json(D.users.filter(u=>visU(q,u,dev)).map(u=>{const x=pub(u);if(q.lv<7)delete x.user;x.limited=R[u.role]>=6&&!can(q,u.role);return x}))}); // x.limited: perfil privilegiado que este usuario solo puede editar en placa, Discord y rango secundario
// Descarga de datos de perfiles (CSV para Excel). Nunca incluye contraseñas; el usuario de acceso solo se incluye en el Panel Desarrollador.
const csv=rows=>'\ufeff'+rows.map(r=>r.map(v=>{v=String(v??'');if(/^[=+\-@\t\r]/.test(v))v="'"+v;return '"'+v.replace(/"/g,'""')+'"'}).join(',')).join('\r\n');
app.get('/api/users/export',auth(5),(q,s)=>{const dev=q.query.scope=='dev';if(dev&&q.lv<7)return E(s,'Sin permisos',403);const a=D.users.filter(u=>visU(q,u,dev));
const rows=[[...(dev?['usuario']:[]),'id','nombre','placa','rango','titulo_especial','rango_cgi_del_titulo','discord','estado','investigaciones_externo'],...a.map(u=>[...(dev?[u.user]:[]),u.id,u.name,u.plate,SP.includes(u.role)?'':u.role,SP.includes(u.role)?u.role:'',SP.includes(u.role)?(u.rank||''):'',u.discord,u.susp?'suspendida':'activa',(u.inv||[]).map(i=>(D.invs.find(x=>x.id==i)||{}).name||i).join(' | ')])];
L(q,dev?'dev':'usuarios','Datos de perfiles descargados',`${a.length} perfil(es) · ${dev?'incluye usuarios de acceso':'sin usuarios ni contraseñas'}`);
s.set({'Content-Type':'text/csv; charset=utf-8','Content-Disposition':'attachment; filename="perfiles-cgi.csv"'}).send(csv(rows))});
app.post('/api/users',auth(5),(q,s)=>{const b=q.body;if(!can(q,b.role))return E(s,'No puedes gestionar ese rango',403);
if(!b.user||!b.pass||!b.name)return E(s,'Usuario, contraseña y nombre completo son obligatorios');
if(D.users.some(x=>x.user.toLowerCase()==String(b.user).toLowerCase()))return E(s,'Ese usuario ya existe');
const u={id:++D.seq.u,user:String(b.user).trim(),...hash(String(b.pass)),mustChange:true,ts:new Date().toISOString(),discord:b.discord||'',role:b.role,name:b.name,plate:b.plate||'',inv:R[b.role]===0?(b.inv||[]).map(Number):[],...(SP.includes(b.role)&&RANKS.includes(b.rank)?{rank:b.rank}:{})};
D.users.push(u);L(q,R[u.role]>=6?'dev':'usuarios','Perfil creado',`${u.name} · ${u.role} · placa ${u.plate}`);saveAll();s.json(pub(u))});
app.put('/api/users/:id',auth(5),(q,s)=>{const u=D.users.find(x=>x.id==q.params.id),b=q.body;if(!u)return E(s,'No existe',404);
// Perfiles privilegiados (FL, DAO, Co-Desarrollador, Desarrollador) editados por un Comisario General o superior SIN poder de Desarrollador:
// solo se pueden editar placa, Discord y el rango CGI secundario (el de la división). Lo demás (nombre, título, usuario, contraseña, suspender, borrar) sigue siendo del Desarrollador.
if(R[u.role]>=6&&!can(q,u.role)){const nr=SP.includes(u.role)&&b.rank!==undefined?(RANKS.includes(b.rank)?b.rank:''):null;if(nr!==null&&nr!==(u.rank||'')&&u.id==q.u.id)return E(s,'No puedes cambiar tu propio rango');
const lc=[],pl=b.plate!==undefined?String(b.plate).slice(0,20):u.plate,dc=b.discord!==undefined?String(b.discord).slice(0,60):u.discord;
if(pl!==u.plate){lc.push(`placa: ${u.plate} → ${pl}`);u.plate=pl}if(dc!==u.discord){lc.push(`discord: ${u.discord} → ${dc}`);u.discord=dc}
if(nr!==null&&nr!==(u.rank||'')){lc.push(`rango CGI: ${u.rank||'sin rango'} → ${nr||'sin rango'}`);if(nr)u.rank=nr;else delete u.rank}
L(q,'dev','Perfil editado',`${u.name}: ${lc.join(' | ')||'sin cambios'}`);saveAll();return s.json(pub(u))}
if(!can(q,u.role)||!can(q,b.role||u.role))return E(s,'No puedes gestionar ese rango',403);
if(u.id==q.u.id&&b.role&&b.role!==u.role)return E(s,'No puedes cambiar tu propio rango');
if(b.user&&q.lv>=7&&b.user.toLowerCase()!=u.user.toLowerCase()&&D.users.some(x=>x.user.toLowerCase()==b.user.toLowerCase()))return E(s,'Ese usuario ya existe');
const ch=[];(q.lv>=7?['user','discord','name','plate','role']:['discord','name','plate','role']).forEach(k=>{if(b[k]!==undefined&&b[k]!==u[k]){ch.push(k=='user'?'usuario modificado':`${k}: ${u[k]} → ${b[k]}`);u[k]=b[k]}});
if(!SP.includes(u.role)){if(u.rank){delete u.rank;ch.push('rango CGI retirado')}}
else if(b.rank!==undefined&&(q.lv>=7||(q.u.role==='DAO'&&u.role==='SAO'))){const nr=RANKS.includes(b.rank)?b.rank:'';if(nr!==(u.rank||'')){ch.push(`rango CGI: ${u.rank||'sin rango'} → ${nr||'sin rango'}`);if(nr)u.rank=nr;else delete u.rank}}
if(b.pass&&q.lv>=7){setPw(u,String(b.pass));u.mustChange=u.id!==q.u.id;killSess(u.id);ch.push('contraseña modificada')}
if(R[u.role]===0&&b.inv){u.inv=b.inv.map(Number);ch.push('accesos a investigaciones: '+u.inv.join(','))}
L(q,R[u.role]>=6?'dev':'usuarios','Perfil editado',`${u.name}: ${ch.join(' | ')||'sin cambios'}`);saveAll();s.json(pub(u))});
app.put('/api/users/:id/susp',auth(5),(q,s)=>{const u=D.users.find(x=>x.id==q.params.id);if(!u)return E(s,'No existe',404);if(!can(q,u.role))return E(s,'No puedes gestionar ese rango',403);if(u.id==q.u.id)return E(s,'No puedes suspenderte a ti mismo');
u.susp=!!q.body.susp;L(q,R[u.role]>=6?'dev':'usuarios',u.susp?'Cuenta SUSPENDIDA':'Cuenta reactivada',`${u.name} · ${u.role}`);saveAll();s.json(pub(u))});
// ---------- Sesiones: ver y cerrar las de otros dispositivos ----------
app.get('/api/sessions',auth(),(q,s)=>{const me=q.headers.authorization.slice(7);s.json([...S.m].filter(([k,v])=>v.id==q.u.id).map(([k,v])=>({sid:skey(k),current:k===me,at:v.at||null,last:v.t,ua:v.ua||'',ip:v.ip||''})).sort((a,b)=>b.last-a.last))});
app.delete('/api/sessions/others',auth(),(q,s)=>{const n=killSess(q.u.id,q.headers.authorization.slice(7));L(q,'auth','Sesiones cerradas',`Ha cerrado ${n} sesión(es) en otros dispositivos`);s.json({n})});
app.delete('/api/sessions/:sid',auth(),(q,s)=>{const me=q.headers.authorization.slice(7),e=[...S.m].find(([k,v])=>v.id==q.u.id&&k!==me&&skey(k)===q.params.sid);if(!e)return E(s,'No existe esa sesión',404);S.delete(e[0]);L(q,'auth','Sesión cerrada','Ha cerrado una sesión de otro dispositivo');s.json({})});
app.delete('/api/users/:id/sessions',auth(5),(q,s)=>{const u=D.users.find(x=>x.id==q.params.id);if(!u)return E(s,'No existe',404);if(!can(q,u.role)||u.id==q.u.id)return E(s,'No puedes gestionar las sesiones de ese perfil',403);const n=killSess(u.id);L(q,R[u.role]>=6?'dev':'usuarios','Sesiones de un perfil cerradas',`${u.name}: ${n} sesión(es)`);s.json({n})});
// NADIE puede ver contraseñas (ni el Desarrollador): solo se pueden RESTABLECER. La nueva es provisional y la persona debe cambiarla al entrar.
app.post('/api/users/:id/reset-password',auth(7),(q,s)=>{const u=D.users.find(x=>x.id==q.params.id);if(!u)return E(s,'No existe',404);if(u.id==q.u.id)return E(s,'Para cambiar tu propia contraseña usa «Mi cuenta»');if(!can(q,u.role))return E(s,'No puedes gestionar ese perfil',403);
const al='ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789';let p='';for(let i=0;i<12;i++)p+=al[C.randomInt(al.length)];setPw(u,p);u.mustChange=true;const n=killSess(u.id);
L(q,'dev','Contraseña restablecida por el Desarrollador',`Perfil: ${u.name} (${n} sesión(es) cerradas)`);saveAll();s.json({pass:p})});
app.delete('/api/users/:id',auth(5),(q,s)=>{const u=D.users.find(x=>x.id==q.params.id);if(!u)return E(s,'No existe',404);
if(!can(q,u.role))return E(s,'No puedes gestionar ese rango',403);if(u.id==q.u.id)return E(s,'No puedes eliminar tu propio perfil');
D.users=D.users.filter(x=>x!==u);D.invs.forEach(i=>{i.team=i.team.filter(x=>x!=u.id)});L(q,R[u.role]>=6?'dev':'usuarios','Perfil eliminado',`${u.name} · ${u.role}`);saveAll();s.json({})});

// ---------- Logs (solo lectura: no existe ninguna ruta para editar o borrar) ----------
const flt=(Q,lv)=>{const{q:t,type,user,inv,from,to,ext:ex}=Q;let a=D.logs.map(l=>lv>=7?l:{...l,user:l.name||'(no identificado)'});
if(ex)a=a.filter(l=>l.ext);if(type)a=a.filter(l=>l.type==type);if(user)a=a.filter(l=>l.user==user);if(inv)a=a.filter(l=>l.inv==inv);
if(from)a=a.filter(l=>l.ts.slice(0,10)>=from);if(to)a=a.filter(l=>l.ts.slice(0,10)<=to);
if(t){const w=t.toLowerCase();a=a.filter(l=>JSON.stringify(l).toLowerCase().includes(w))}
return a};
app.get('/api/logs',auth(3),(q,s)=>{const a=flt(q.query,q.lv);s.json({total:a.length,rows:a.slice(-500).reverse(),users:[...new Set(flt({},q.lv).map(l=>l.user))],invs:D.invs.map(i=>({id:i.id,name:i.name}))})});
// Exportación CSV (respeta los filtros; las celdas que empiezan por = + - @ se neutralizan)
app.get('/api/logs/export',auth(3),(q,s)=>{const a=flt(q.query,q.lv).slice().reverse(),c=v=>{v=String(v??'');if(/^[=+\-@\t\r]/.test(v))v="'"+v;return '"'+v.replace(/"/g,'""')+'"'};
const csv=['id,fecha_utc,tipo,usuario,nombre,rango,placa,accion,detalle,ip',...a.map(l=>[l.id,l.ts,l.type,l.user,l.name,l.role,l.plate,l.act,l.det,l.ip].map(c).join(','))].join('\r\n');
L(q,'logs','Logs exportados a CSV',`${a.length} registro(s)`);s.set({'Content-Type':'text/csv; charset=utf-8','Content-Disposition':'attachment; filename="logs-cgi.csv"'}).send('\ufeff'+csv)});

// ---------- Notas informativas (niveles 1-3) ----------
const nSum=n=>({id:n.id,num:n.id,when:n.when,event:n.event,byName:n.byName,files:n.files.length,lvl:n.lvl||3,legacy:!!n.minRank,inv:n.inv||null,invName:n.invName||'',edited:(n.hist||[]).length});
app.get('/api/notes',auth(1),(q,s)=>{const w=(q.query.q||'').toLowerCase();s.json(D.notes.filter(n=>nOk(n,q.u)&&(!w||`${n.id} ${n.event} ${n.byName} ${n.invName||''}`.toLowerCase().includes(w))).reverse().map(nSum))});
// Abierta también a externos (UCO/UAIL/FGE) SOLO si la nota está asociada a una investigación a la que tienen acceso (lo decide nOk)
const nEd=(n,u)=>own(n,u)||lvOf(u)>=3;
app.get('/api/notes/:id',auth(),(q,s)=>{const n=D.notes.find(x=>x.id==q.params.id);n&&nOk(n,q.u)?s.json({...n,by:undefined,num:n.id,lvl:n.lvl||3,shared:q.lv>=3?(n.shared||[]):undefined,canEdit:q.lv>=1&&nEd(n,q.u),hist:nEd(n,q.u)?(n.hist||[]).slice().reverse():undefined}):E(s,'No existe',404)});
app.put('/api/notes/:id',auth(1),(q,s)=>{const n=D.notes.find(x=>x.id==q.params.id);if(!n||!nOk(n,q.u))return E(s,'No existe',404);if(!nEd(n,q.u))return E(s,'Solo el autor o un Coordinador o superior puede editar la nota',403);const b=q.body,when=String(b.when||n.when),ev=String(b.event||'').trim().slice(0,20000);if(!ev)return E(s,'El suceso no puede estar vacío');
if(ev===n.event&&when===n.when)return s.json({});pushH(n,{when:n.when,event:n.event},q);n.when=when;n.event=ev;L(q,'notas','Nota informativa EDITADA',`Nº ${n.id} · versión ${n.hist.length+1}`,n.inv);saveAll();s.json({})});
// Crea una nota informativa (la usan el formulario normal y las tareas de tipo «nota»). o: inv (forzada), lvl (forzado), needLvl (obliga a elegir), trusted (la investigación la fijó quien encargó la tarea)
const mkNote=(q,b,o={})=>{if(!b.when||!b.event)return{e:'Indica día/hora y suceso'};const iid=o.inv!==undefined?o.inv:b.inv,i=iid?D.invs.find(x=>x.id==iid):null;if(iid&&(!i||!(o.trusted||vis(i,q.u)||q.lv>=3)))return{e:'Investigación no válida'};
const lvl=lvlIn(o.lvl!==undefined?o.lvl:b.lvl);if(o.needLvl&&!lvl)return{e:'Elige el nivel de clasificación'};const files=(b.files||[]).filter(f=>IMG.test(f)).slice(0,12);
const n={id:++D.seq.n,lvl:lvl||1,when:b.when,event:String(b.event).slice(0,20000),files,by:q.u.user,byId:q.u.id,byName:`${q.u.name} (${q.u.plate})`,inv:i?i.id:null,invName:i?i.name:'',shared:q.lv>=3?okIds(b.shared).filter(x=>x!=q.u.id):[],ts:new Date().toISOString()};n.cls=lcls(n);return{n,files,i}};
const noteLog=(q,x,extra)=>L(q,'notas',x.n.lvl==3?'Nota informativa creada (NIVEL 3)':'Nota informativa creada',`Nº ${x.n.id} · Nivel ${x.n.lvl} · ${x.files.length} archivo(s)${x.i?' · investigación '+x.i.name:''}${x.n.shared.length?' · acceso especial: '+x.n.shared.map(nm).join(', '):''}${extra||''}`,x.n.inv);
app.post('/api/notes',auth(1),(q,s)=>{const x=mkNote(q,q.body);if(x.e)return E(s,x.e);D.notes.push(x.n);noteLog(q,x);saveAll();s.json({id:x.n.id})});
app.put('/api/notes/:id/inv',auth(3),(q,s)=>{const n=D.notes.find(x=>x.id==q.params.id),i=q.body.inv?D.invs.find(x=>x.id==q.body.inv):null;if(!n||!nOk(n,q.u))return E(s,'No existe',404);if(q.body.inv&&!i)return E(s,'Investigación no válida');
const old=n.invName||'ninguna';n.inv=i?i.id:null;n.invName=i?i.name:'';L(q,'notas','Nota asociada a investigación',`Nº ${n.id}: ${old} → ${n.invName||'ninguna'}${i?' (quien pueda ver la investigación ya puede ver la nota)':''}`,n.inv);saveAll();s.json({})});
// Un Coordinador o superior cambia el nivel y/o autoriza a personas concretas aunque su rango no llegue al nivel
app.put('/api/notes/:id/access',auth(3),(q,s)=>{const n=D.notes.find(x=>x.id==q.params.id);if(!n||!nOk(n,q.u))return E(s,'No existe',404);const l=lvlIn(q.body.lvl)||n.lvl||3,sh=okIds(q.body.users).filter(x=>x!=n.byId),was=n.lvl||3;
n.lvl=l;n.shared=sh;delete n.minRank;n.cls=lcls(n);L(q,'notas','Acceso de nota modificado',`Nº ${n.id}: Nivel ${was} → Nivel ${l} · acceso especial: ${sh.map(nm).join(', ')||'nadie'}`,n.inv);saveAll();s.json({})});
app.delete('/api/notes/:id',auth(3),(q,s)=>{const n=D.notes.find(x=>x.id==q.params.id);if(!n||!nOk(n,q.u))return E(s,'No existe',404);
D.notes=D.notes.filter(x=>x!==n);L(q,'notas','Nota informativa ELIMINADA',`Nº ${n.id} de ${n.byName}: ${n.event.slice(0,120)}`,n.inv);saveAll();s.json({})});

// ---------- Base de datos común: personas y vehículos ----------
// Las «Bandas» ya no existen como tipo de ficha: la organización se define dentro de cada investigación. Las bandas antiguas se conservan ARCHIVADAS (solo lectura)
// y solo las ve quien tiene acceso a una investigación que las tenga vinculada (o un Coordinador o superior).
const FT=['Persona','Vehículo'],nrm=v=>String(v||'').toLowerCase().replace(/[\s.\-_/]/g,'');
const fVis=(f,u)=>f.type!=='Banda'||lvOf(u)>=3||D.invs.some(i=>(i.fichas||[]).includes(f.id)&&vis(i,u));
const dupF=f=>{const k=f.type==='Persona'?'dni':f.type==='Vehículo'?'plate':null;if(!k||!nrm(f[k]))return[];return D.fichas.filter(x=>x.id!==f.id&&x.type===f.type&&nrm(x[k])===nrm(f[k])).map(x=>({id:x.id,name:x.name}))};
const fv=(q,s)=>{const b=q.body;if(!b.name){E(s,'Indica el nombre');return null}if(!FT.includes(b.type)){E(s,b.type==='Banda'?'Las bandas ya no se crean en la Base de datos: la organización se define dentro de la investigación':'Tipo no válido');return null}
return{type:b.type,name:String(b.name).slice(0,80),alias:String(b.alias||'').slice(0,80),dni:b.type==='Persona'?String(b.dni||'').trim().slice(0,20):'',plate:String(b.plate||'').slice(0,20),op:String(b.op||'').slice(0,120),notes:String(b.notes||'').slice(0,1500),files:(b.files||[]).filter(f=>IMG.test(f)).slice(0,b.type==='Persona'?1:6)}};
app.get('/api/fichas',auth(1),(q,s)=>{const w=(q.query.q||'').toLowerCase(),t=q.query.t;s.json(D.fichas.filter(f=>fVis(f,q.u)&&(!t||f.type==t)&&(!w||`${f.name} ${f.alias} ${f.dni||''} ${f.plate} ${f.op} ${f.notes}`.toLowerCase().includes(w))).reverse().map(f=>({...f,hist:undefined,files:f.files.slice(0,1),arch:f.type==='Banda'})))});
app.get('/api/fichas/:id',auth(1),(q,s)=>{const f=D.fichas.find(x=>x.id==q.params.id);f&&fVis(f,q.u)?s.json({...f,arch:f.type==='Banda',hist:q.lv>=2?(f.hist||[]).slice().reverse():undefined,invs:D.invs.filter(i=>(i.fichas||[]).includes(f.id)&&vis(i,q.u)).map(i=>({id:i.id,name:i.name}))}):E(s,'No existe',404)});
app.post('/api/fichas',auth(2),(q,s)=>{const v=fv(q,s);if(!v)return;const f={id:D.seq.f=(D.seq.f||0)+1,...v,by:q.u.name,ts:new Date().toISOString()};D.fichas.push(f);L(q,'fichas','Ficha creada',`${f.type}: ${f.name}`);saveAll();s.json({id:f.id,dup:dupF(f)})});
app.put('/api/fichas/:id',auth(2),(q,s)=>{const f=D.fichas.find(x=>x.id==q.params.id);if(!f||!fVis(f,q.u))return E(s,'No existe',404);if(f.type==='Banda')return E(s,'Las bandas archivadas son de solo lectura');const v=fv(q,s);if(!v)return;
if(f.type==='Persona'&&(f.files||[]).length>1&&v.files[0]===f.files[0])v.files=f.files; // fichas antiguas con varias fotos: no se pierden las demás salvo que se cambie la imagen
if(['type','name','alias','dni','plate','op','notes'].some(k=>v[k]!==(f[k]||'')))pushH(f,{type:f.type,name:f.name,alias:f.alias,dni:f.dni||'',plate:f.plate,op:f.op,notes:f.notes},q);Object.assign(f,v);L(q,'fichas','Ficha editada',`${f.type}: ${f.name}`);saveAll();s.json({dup:dupF(f)})});
app.delete('/api/fichas/:id',auth(3),(q,s)=>{const f=D.fichas.find(x=>x.id==q.params.id);if(!f||!fVis(f,q.u))return E(s,'No existe',404);D.fichas=D.fichas.filter(x=>x!==f);D.invs.forEach(i=>{if(i.fichas)i.fichas=i.fichas.filter(x=>x!=f.id)});L(q,'fichas','Ficha ELIMINADA',`${f.type}: ${f.name}`);saveAll();s.json({})});

// ---------- Informes (niveles 1-3) ----------
// Los informes se redactan en Google Docs; aquí se registran el enlace y, una vez VALIDADOS (corregidos), se adjunta su PDF.
// Estados: Borrador -> En revisión -> Validado, o Devuelto (con correcciones). Los informes anteriores a la v2.8 quedan como Validado.
// Quién revisa (validar / devolver): Coordinador o superior (aunque no haya tarea); si el informe es de una investigación, además quien la tiene a cargo.
// Quién adjunta el PDF (solo Validado): su autor y quien puede revisarlo. Se puede sustituir: el PDF anterior se borra automáticamente.
const rEd=(r,u)=>own(r,u)||lvOf(u)>=3;
const rv=(r,u)=>lvOf(u)>=3||(!!r.inv&&D.invs.some(i=>i.id==r.inv&&i.lead==u.id));
const rPdfOk=(r,u)=>(r.st||'Validado')==='Validado'&&(own(r,u)||rv(r,u));
const rPush=(r,q,act,comment)=>{(r.rev||(r.rev=[])).push({ts:new Date().toISOString(),by:q.u.name,act,comment:String(comment||'').slice(0,1000)});if(r.rev.length>60)r.rev.splice(0,r.rev.length-60)};
const rOut=(r,u)=>({...r,url:undefined,hist:undefined,rev:undefined,pdf:undefined,retBy:undefined,retTs:undefined,retComment:undefined,valBy:undefined,valTs:undefined,valById:undefined,nHist:rEd(r,u)?(r.hist||[]).length:0,canEdit:rEd(r,u),lvl:r.lvl||3,shared:lvOf(u)>=3?(r.shared||[]):undefined,
st:r.st||'Validado',doc:r.doc||'',pdf:r.pdf?{size:r.pdf.size,ts:r.pdf.ts,by:r.pdf.by,name:r.pdf.name||'',n:r.pdf.n||1}:null,canReview:rv(r,u),canPdf:rPdfOk(r,u),canSubmit:own(r,u)&&(r.st==='Borrador'||r.st==='Devuelto'),
ret:r.st==='Devuelto'?{by:r.retBy||'',ts:r.retTs||null,comment:r.retComment||''}:null,val:r.st==='Validado'&&r.valBy?{by:r.valBy,ts:r.valTs}:null,nRev:(r.rev||[]).length});
const URLD=/^https:\/\/(docs|drive)\.google\.com\//;
// Registra un informe (lo usan el formulario normal y las tareas de tipo «informe»). o: inv (forzada), lvl (forzado), needLvl (obliga a elegir), trusted (investigación fijada por quien encargó la tarea), st
const mkReport=(q,b,o={})=>{if(!URLD.test(b.url||''))return{e:'Pega un enlace válido de Google Docs'};if(!b.context)return{e:'Escribe el contexto del informe'};
const iid=o.inv!==undefined?o.inv:b.inv,i=iid?D.invs.find(x=>x.id==iid):null;if(iid&&(!i||!(o.trusted||vis(i,q.u)||q.lv>=3)))return{e:'Investigación no válida'};
const lvl=lvlIn(o.lvl!==undefined?o.lvl:b.lvl);if(o.needLvl&&!lvl)return{e:'Elige el nivel de clasificación'};
const r={id:++D.seq.r,url:b.url,doc:String(b.doc||'').trim().slice(0,40),inv:i?i.id:null,invName:i?i.name:'',context:String(b.context).slice(0,3000),lvl:lvl||3,by:q.u.id,byId:q.u.id,byName:`${q.u.name} (${q.u.plate})`,ts:new Date().toISOString(),shared:q.lv>=3?okIds(b.shared).filter(x=>x!=q.u.id):[],st:o.st||(b.draft?'Borrador':'En revisión'),rev:[]};
return{r,i}};
app.get('/api/reports',auth(1),(q,s)=>s.json(D.reports.filter(r=>canR(r,q.u)).reverse().map(r=>rOut(r,q.u))));
app.get('/api/reports/:id',auth(1),(q,s)=>{const r=D.reports.find(x=>x.id==q.params.id);if(!r||!canR(r,q.u))return E(s,'No existe',404);s.json({...rOut(r,q.u),rev:(r.rev||[]).slice().reverse()})});
app.post('/api/reports',auth(1),(q,s)=>{const x=mkReport(q,q.body);if(x.e)return E(s,x.e);const r=x.r;D.reports.push(r);L(q,'informes',r.lvl==3?'Informe enviado (NIVEL 3)':'Informe enviado',`Nº ${r.id} · Nivel ${r.lvl} · ${r.st}${x.i?' · investigación '+x.i.name:''}`,r.inv);saveAll();s.json(rOut(r,q.u))});
app.get('/api/reports/:id/history',auth(1),(q,s)=>{const r=D.reports.find(x=>x.id==q.params.id);if(!r||!canR(r,q.u)||!rEd(r,q.u))return E(s,'No existe',404);s.json({cur:{url:r.url,context:r.context,doc:r.doc||''},hist:(r.hist||[]).slice().reverse()})});
app.put('/api/reports/:id',auth(1),(q,s)=>{const r=D.reports.find(x=>x.id==q.params.id);if(!r||!canR(r,q.u))return E(s,'No existe',404);if(!rEd(r,q.u))return E(s,'Solo el autor o un Coordinador o superior puede editar el informe',403);const b=q.body,url=String(b.url??r.url),ctx=String(b.context??r.context).trim().slice(0,3000),doc=b.doc===undefined?(r.doc||''):String(b.doc).trim().slice(0,40);
if(!URLD.test(url))return E(s,'Pega un enlace válido de Google Docs');if(!ctx)return E(s,'Escribe el contexto del informe');if(url===r.url&&ctx===r.context&&doc===(r.doc||''))return s.json({});pushH(r,{url:r.url,context:r.context,doc:r.doc||''},q);r.url=url;r.context=ctx;r.doc=doc;
if(r.st==='Validado'&&!rv(r,q.u)){r.st='En revisión';rPush(r,q,'Editado tras la validación: vuelve a revisión','')}
L(q,'informes','Informe EDITADO',`Nº ${r.id} · versión ${r.hist.length+1}`,r.inv);saveAll();s.json({})});
app.post('/api/reports/:id/open',auth(),(q,s)=>{const r=D.reports.find(x=>x.id==q.params.id);if(!r||!canR(r,q.u))return E(s,'No tienes acceso a este informe',403);
L(q,'informes','Informe abierto',`Nº ${r.id}${r.invName?' · '+r.invName:''}`,r.inv);s.json({url:r.url})});
// Enviar a revisión (su autor): desde Borrador o Devuelto
app.post('/api/reports/:id/submit',auth(1),(q,s)=>{const r=D.reports.find(x=>x.id==q.params.id);if(!r||!canR(r,q.u))return E(s,'No existe',404);if(!own(r,q.u))return E(s,'Solo su autor puede enviarlo a revisión',403);
if(!['Borrador','Devuelto'].includes(r.st))return E(s,r.st==='En revisión'?'El informe ya está en revisión':'El informe ya está validado');r.st='En revisión';rPush(r,q,'Enviado a revisión',q.body.comment);L(q,'informes','Informe enviado a revisión',`Nº ${r.id}`,r.inv);saveAll();s.json(rOut(r,q.u))});
// Revisión: validar (queda «corregido» y aparece la pestaña para adjuntar el PDF) o devolver con correcciones (el motivo es obligatorio)
app.post('/api/reports/:id/review',auth(1),(q,s)=>{const r=D.reports.find(x=>x.id==q.params.id);if(!r||!canR(r,q.u))return E(s,'No existe',404);if(!rv(r,q.u))return E(s,'Solo un Coordinador o superior'+(r.inv?' o quien tiene a cargo la investigación':'')+' puede revisar este informe',403);
const act=q.body.act,cm=String(q.body.comment||'').trim().slice(0,1000);
if(act==='validate'){if(r.st==='Validado')return E(s,'El informe ya está validado');r.st='Validado';r.valBy=q.u.name;r.valById=q.u.id;r.valTs=new Date().toISOString();delete r.leg;rPush(r,q,'Validado',cm);L(q,'informes','Informe validado',`Nº ${r.id}${r.invName?' · '+r.invName:''}`,r.inv)}
else if(act==='return'){if(r.st==='Devuelto')return E(s,'El informe ya está devuelto con correcciones');if(cm.length<3)return E(s,'Indica qué hay que corregir');r.st='Devuelto';r.retBy=q.u.name;r.retTs=new Date().toISOString();r.retComment=cm;rPush(r,q,'Devuelto con correcciones',cm);L(q,'informes','Informe devuelto con correcciones',`Nº ${r.id}${r.invName?' · '+r.invName:''}: ${cm.slice(0,200)}`,r.inv)}
else return E(s,'Acción no válida');saveAll();s.json(rOut(r,q.u))});
app.put('/api/reports/:id/inv',auth(3),(q,s)=>{const r=D.reports.find(x=>x.id==q.params.id),i=q.body.inv?D.invs.find(x=>x.id==q.body.inv):null;if(!r)return E(s,'No existe',404);if(q.body.inv&&!i)return E(s,'Investigación no válida');
const old=r.invName||'ninguna';r.inv=i?i.id:null;r.invName=i?i.name:'';L(q,'informes','Informe asociado a investigación',`Nº ${r.id}: ${old} → ${r.invName||'ninguna'}${i?' (quien pueda ver la investigación ya puede ver el informe)':''}`,r.inv);saveAll();s.json({})});
// Un Coordinador o superior cambia el nivel y/o autoriza a personas concretas aunque su rango no llegue al nivel
app.put('/api/reports/:id/access',auth(3),(q,s)=>{const r=D.reports.find(x=>x.id==q.params.id);if(!r)return E(s,'No existe',404);const l=lvlIn(q.body.lvl)||r.lvl||3,sh=okIds(q.body.users).filter(x=>x!=r.byId),was=r.lvl||3;
r.lvl=l;r.shared=sh;L(q,'informes','Acceso de informe modificado',`Nº ${r.id}: Nivel ${was} → Nivel ${l} · acceso especial: ${sh.map(nm).join(', ')||'nadie'}`,r.inv);saveAll();s.json({})});
app.delete('/api/reports/:id',auth(3),(q,s)=>{const r=D.reports.find(x=>x.id==q.params.id);if(!r)return E(s,'No existe',404);
D.reports=D.reports.filter(x=>x!==r);if(r.pdf)queueDel(r.pdf);L(q,'informes','Informe ELIMINADO',`Nº ${r.id} de ${r.byName}`,r.inv);saveAll();s.json({})});

// ---------- PDF adjunto de los informes (el archivo va a R2 si está activado el binding PDFS; si no, a una tabla aparte de la base de datos) ----------
// Esa tabla NO forma parte de los puntos de restauración (así los PDF no se multiplican en las copias internas). Las rutas binarias las atiende src/pdf.js.
sql.exec('CREATE TABLE IF NOT EXISTS pdfs(key TEXT NOT NULL, part INTEGER NOT NULL, v TEXT NOT NULL, PRIMARY KEY(key,part))');
const PCH=900000,DEL=[];
const pdfDbPut=(key,buf)=>{const b64=Buffer.from(buf).toString('base64');sql.exec('DELETE FROM pdfs WHERE key=?',key);for(let i=0,p=0;i<b64.length;i+=PCH,p++)sql.exec('INSERT INTO pdfs(key,part,v) VALUES(?,?,?)',key,p,b64.slice(i,i+PCH))};
const pdfDbGet=key=>{const rows=sql.exec('SELECT v FROM pdfs WHERE key=? ORDER BY part',key).toArray();return rows.length?Buffer.from(rows.map(x=>x.v).join(''),'base64'):null};
const pdfDbDel=key=>{sql.exec('DELETE FROM pdfs WHERE key=?',key)};
const queueDel=p=>{if(!p)return;if(p.loc==='r2')DEL.push(p.key);else pdfDbDel(p.key)};
const fbyt=n=>n>=1048576?(n/1048576).toFixed(1)+' MB':Math.max(1,Math.round(n/1024))+' KB';
// Comprueba sesión y permisos de una petición binaria (get: ver el PDF · put: adjuntarlo/sustituirlo)
const pdfGate=(request,id,mode)=>{const headers={};request.headers.forEach((v,k)=>{headers[k]=v});headers['x-forwarded-for']=request.headers.get('cf-connecting-ip')||'';const url=new URL(request.url),
q={method:request.method,url:url.pathname,headers,params:{id},query:Object.fromEntries(url.searchParams),body:{},socket:{}};let out=null;
const s={status(c){this.c=c;return this},json(o){out={err:{code:this.c||200,e:o.e}};return this}};
auth(1)(q,s,()=>{const r=D.reports.find(x=>x.id==id);if(!r||!canR(r,q.u)){out={err:{code:404,e:'No existe'}};return}
if(mode==='get'){out=r.pdf?{ok:1,q,r}:{err:{code:404,e:'Este informe no tiene PDF adjunto'}};return}
if((r.st||'Validado')!=='Validado'){out={err:{code:409,e:'El informe tiene que estar validado (corregido) para adjuntar su PDF'}};return}
out=rPdfOk(r,q.u)?{ok:1,q,r}:{err:{code:403,e:'Solo su autor o quien puede revisar el informe puede adjuntar el PDF'}}});
return out||{err:{code:500,e:'Error'}}};
const pdfOpened=(g,request)=>{const q=g.q,r=g.r,gen=new URL(request.url).searchParams.get('gen');if(gen&&r.inv&&D.invs.some(i=>i.id==r.inv&&mg(i,q.u)))return;L(q,'informes','Informe PDF abierto',`Nº ${r.id}${r.invName?' · '+r.invName:''}`,r.inv)};
// Tras guardar el archivo: se vuelve a comprobar (pudo cambiar algo durante la subida), se actualiza el informe y se borra el PDF anterior
const pdfCommit=(g,m)=>{const q=g.q,r=D.reports.find(x=>x.id===g.r.id);if(!r||(r.st||'Validado')!=='Validado'||!rPdfOk(r,q.u))return{err:'El informe ha cambiado mientras subías el PDF: vuelve a intentarlo'};
const old=r.pdf||null;r.pdf={loc:m.loc,key:m.key,size:m.size,name:m.name||'',by:q.u.name,byId:q.u.id,ts:new Date().toISOString(),n:(old?old.n||1:0)+1};if(old)queueDel(old);
L(q,'informes',old?'Informe: PDF sustituido':'Informe: PDF adjuntado',`Nº ${r.id} · ${fbyt(m.size)}${old?' (el anterior se ha borrado)':''}`,r.inv);saveAll();return{pdf:{size:r.pdf.size,ts:r.pdf.ts,by:r.pdf.by,name:r.pdf.name,n:r.pdf.n}}};

// ---------- Investigaciones ----------
const okStaff=id=>D.users.some(u=>u.id==id&&staff(u));
const PH=['Apertura','Vigilancia','Análisis','Operativo','Cierre'],phOf=i=>PH.includes(i.ph)?i.ph:(i.st==='Cerrada'?'Cierre':'Apertura');
const ARCH_DAYS=30; // las investigaciones Cerradas pasan solas a «Archivadas» a los 30 días (siguen accesibles, buscables y se pueden reabrir)
const lastMap=()=>{const m=new Map();for(const l of D.logs)if(l.inv&&(l.type=='investigaciones'||l.type=='informes'||l.type=='notas'))m.set(l.inv,l.ts);return m};
const invSum=(i,u,lm)=>{const last=lm.get(i.id)||i.ts;return{id:i.id,name:i.name,canEdit:ed(i,u),desc:i.desc,st:i.st||'Abierta',pr:i.pr||'Media',ph:phOf(i),lead:i.lead,team:i.team,leadName:nm(i.lead),members:[i.lead,...i.team].map(id=>({id,name:nm(id)})),nInfo:i.info.length,nPeople:i.people.length,orgName:i.org?i.org.name:'',nRep:D.reports.filter(r=>r.inv==i.id&&canR(r,u)).length,nNotes:D.notes.filter(n=>n.inv==i.id&&nOk(n,u)).length,nFichas:(i.fichas||[]).filter(id=>D.fichas.some(f=>f.id==id)).length,ts:i.ts,last,mine:inInv(i,u),arch:(i.st||'Abierta')==='Cerrada'&&Date.now()-Date.parse(i.closedAt||last)>ARCH_DAYS*864e5}};
// Cronología: acciones sobre la investigación + informes que el usuario puede ver. En borrados/ediciones no se muestra el contenido anterior.
const tl=(i,u,n=40)=>[...D.logs.filter(l=>l.inv==i.id&&(l.type=='investigaciones'||(l.type=='informes'&&/validado|devuelto|PDF (adjuntado|sustituido)/i.test(l.act)))).slice(-n).map(l=>({ts:l.ts,act:l.act,who:l.name||'Sistema',det:/ELIMINAD|EDITAD|retirado/i.test(l.act)?'':String(l.det||'').replace(i.name+': ','')})),
...D.reports.filter(r=>r.inv==i.id&&canR(r,u)).map(r=>({ts:r.ts,act:`Informe Nº ${r.id} añadido`,who:String(r.byName).replace(/ \(.*\)$/,''),det:r.context.slice(0,90)})),
...D.notes.filter(x=>x.inv==i.id&&nOk(x,u)).map(x=>({ts:x.ts,act:`Nota informativa Nº ${x.id} añadida`,who:String(x.byName).replace(/ \(.*\)$/,''),det:x.event.slice(0,90)}))].sort((a,b)=>a.ts<b.ts?1:-1).slice(0,n);
app.get('/api/inv',auth(),(q,s)=>{const lm=lastMap();s.json(D.invs.filter(i=>(q.query.all&&q.lv>=3)||vis(i,q.u)).map(i=>invSum(i,q.u,lm)))});
app.post('/api/inv',auth(2),(q,s)=>{const b=q.body,lead=+b.lead;if(!b.name||!okStaff(lead))return E(s,'Indica nombre y mando a cargo');
const i={id:++D.seq.i,name:String(b.name).slice(0,100),desc:String(b.desc||'').slice(0,500),lead,team:[...new Set((b.team||[]).map(Number))].filter(x=>x!=lead&&okStaff(x)),info:[],people:[],st:'Abierta',pr:'Media',ph:'Apertura',ts:new Date().toISOString()};
D.invs.push(i);L(q,'investigaciones','Investigación creada',`${i.name} · mando: ${nm(lead)} · investigadores: ${i.team.map(nm).join(', ')||'—'}`,i.id);saveAll();s.json({id:i.id})});
const gi=(q,s)=>{const i=D.invs.find(x=>x.id==q.params.id);if(!i||!vis(i,q.u)){E(s,'No existe o no tienes acceso',404);return null}return i};
// Un dato con su «cómo se confirmó»: en las listas NO viajan las imágenes de prueba (se piden una a una); sí el texto y los enlaces de YouTube.
const infoOut=(x,withHist)=>{const c=x.conf||{text:'',proofs:[]},pr=c.proofs||[],ok=x.rel==='Confirmado';return{id:x.id,k:x.k,v:x.v,det:x.det||'',src:x.src||'',date:x.date||'',rel:x.rel||'Sin confirmar',by:x.by,ts:x.ts||'',
nImgs:(x.imgs||[]).length,conf:ok?{text:c.text||'',yt:pr.filter(p=>p.t==='yt').map(p=>p.url),nImg:pr.filter(p=>p.t==='img').length}:null,unj:ok&&!(c.text||'').trim()&&!pr.length,hist:withHist?(x.hist||[]).slice().reverse():undefined}};
app.get('/api/inv/:id',auth(),(q,s)=>{const i=gi(q,s);if(!i)return;const u=q.u;
s.json({...i,info:i.info.map(x=>infoOut(x,edI(i,u))),people:i.people.map(x=>({...x,photos:undefined,nPhotos:(x.photos||[]).length,hist:ed(i,u)?(x.hist||[]).slice().reverse():undefined})),org:i.org||null,ph:phOf(i),timeline:tl(i,u),notes:D.notes.filter(n=>n.inv==i.id&&nOk(n,u)).reverse().map(nSum),
fichas:(i.fichas||[]).map(id=>D.fichas.find(f=>f.id===id)).filter(Boolean).map(f=>({...f,hist:undefined,files:f.files.slice(0,1),arch:f.type==='Banda'})),leadName:nm(i.lead),teamNames:i.team.map(id=>({id,name:nm(id)})),
reports:D.reports.filter(r=>r.inv==i.id&&canR(r,u)).map(r=>rOut(r,u)),canManage:mg(i,u),canDelete:lvOf(u)>=5,canEdit:ed(i,u),canEditInfo:edI(i,u),canGeneral:mg(i,u),canDel:dl(i,u)})});
const W=(p,m,perm,fn)=>app[m]('/api/inv/:id'+p,auth(),(q,s)=>{const i=gi(q,s);if(!i)return;if(perm&&!perm(i,q.u))return E(s,m==='delete'?'Solo un Coordinador o superior puede borrar dentro de una investigación':'No tienes permisos para hacer esto',403);fn(q,s,i)});
const rid=()=>C.randomBytes(4).toString('hex');
// ----- Datos: título, valor, detalle, fuente, fecha, fiabilidad y, si están CONFIRMADOS, cómo se confirmó (explicación + pruebas: imágenes y enlaces de YouTube) -----
const DIMAX=8,REL=['Confirmado','Probable','Sin confirmar'],YT=/^https:\/\/(?:www\.|m\.)?(?:youtube\.com\/(?:watch\?v=|shorts\/|live\/)|youtu\.be\/)[A-Za-z0-9_-]{6,20}(?:[?&#][A-Za-z0-9_=&%.#-]{0,120})?$/;
const confIn=(c,old)=>{c=c&&typeof c==='object'?c:{};const op=(old&&old.conf&&old.conf.proofs)||[],oi=op.filter(p=>p.t==='img'),oy=op.filter(p=>p.t==='yt').map(p=>p.url);
const text=c.text===undefined?((old&&old.conf&&old.conf.text)||''):String(c.text).slice(0,3000);
const yt=[...new Set((c.yt===undefined?oy:(Array.isArray(c.yt)?c.yt:[])).map(x=>String(x).trim()).filter(Boolean))];if(yt.length>10||yt.some(x=>!YT.test(x)))return{e:'Solo se admiten enlaces de YouTube (máximo 10)'};
const keep=c.keep===undefined?oi.map((_,k)=>k):[...new Set((Array.isArray(c.keep)?c.keep:[]).map(Number))].filter(k=>oi[k]);
const add=Array.isArray(c.add)?c.add:[];if(add.some(x=>typeof x!=='string'||x.length>1.6e6||!IMG.test(x)))return{e:'Alguna imagen de prueba no es válida o es demasiado grande'};
const im=[...keep.map(k=>oi[k]),...add.map(src=>({t:'img',src}))];if(im.length>8)return{e:'Máximo 8 imágenes de prueba'};if(im.reduce((t,p)=>t+p.src.length,0)>8e6)return{e:'Las imágenes de prueba ocupan demasiado'};
return{conf:{text,proofs:[...yt.map(url=>({t:'yt',url})),...im]}}};
const infoIn=(b,old)=>{const k=String(b.k??'').trim().slice(0,80),v=String(b.v??'').trim().slice(0,500);if(!k||!v)return{e:'Completa el título y el valor'};
const pk=(key,n)=>b[key]===undefined&&old?(old[key]||''):String(b[key]??'').trim().slice(0,n),date=pk('date',10);if(date&&!/^\d{4}-\d{2}-\d{2}$/.test(date))return{e:'Fecha no válida'};
const rel=b.rel===undefined&&old?(old.rel||'Sin confirmar'):(REL.includes(b.rel)?b.rel:'Sin confirmar'),v2={k,v,det:b.det===undefined&&old?(old.det||''):String(b.det??'').trim().slice(0,3000),src:pk('src',200),date,rel};
if(rel==='Confirmado'){const c=confIn(b.conf,old);if(c.e)return c;v2.conf=c.conf}
// v3.0: imágenes del dato (hasta 8, con cualquier fiabilidad). {keep:[índices que se conservan], add:[imágenes nuevas]}; sin el campo no se tocan.
const oi=(old&&old.imgs)||[];let im=oi;if(b.imgs!==undefined){const g=b.imgs&&typeof b.imgs==='object'?b.imgs:{},keep=[...new Set((Array.isArray(g.keep)?g.keep:[]).map(Number))].filter(n=>Number.isInteger(n)&&n>=0&&n<oi.length).sort((x,y)=>x-y),add=Array.isArray(g.add)?g.add:[];
if(add.some(x=>!isI(x)))return{e:'Alguna imagen del dato no es válida o es demasiado grande'};im=[...keep.map(n=>oi[n]),...add];if(im.length>DIMAX)return{e:`Máximo ${DIMAX} imágenes por dato`};if(im.reduce((t,x)=>t+x.length,0)>9e6)return{e:'Las imágenes del dato ocupan demasiado'}}
if(im.length)v2.imgs=im;return{v:v2}};
W('/info','post',ed,(q,s,i)=>{const r=infoIn(q.body,null);if(r.e)return E(s,r.e);i.info.push({id:rid(),...r.v,by:q.u.name,ts:new Date().toISOString()});L(q,'investigaciones','Dato añadido',`${i.name}: ${r.v.k} = ${r.v.v} · ${r.v.rel}${r.v.imgs?` · ${r.v.imgs.length} imagen(es)`:''}`,i.id);saveAll();s.json({})});
W('/info/:x','put',edI,(q,s,i)=>{const d=i.info.find(x=>x.id==q.params.x);if(!d)return E(s,'No existe',404);const r=infoIn(q.body,d);if(r.e)return E(s,r.e);
if(['k','v','det','src','date','rel'].every(k=>r.v[k]===(d[k]||(k==='rel'?'Sin confirmar':'')))&&JSON.stringify(r.v.conf||null)===JSON.stringify(d.conf||null)&&JSON.stringify(r.v.imgs||null)===JSON.stringify(d.imgs||null))return s.json({});
L(q,'investigaciones','Dato EDITADO',`${i.name}: ${d.k} = ${d.v} → ${r.v.k} = ${r.v.v}${r.v.rel!==(d.rel||'Sin confirmar')?' · '+(d.rel||'Sin confirmar')+' → '+r.v.rel:''}${(r.v.imgs||[]).length!==(d.imgs||[]).length?` · imágenes del dato: ${(d.imgs||[]).length} → ${(r.v.imgs||[]).length}`:''}`,i.id);
pushH(d,{k:d.k,v:d.v,det:d.det||'',src:d.src||'',date:d.date||'',rel:d.rel||'Sin confirmar',confText:(d.conf&&d.conf.text)||''},q);Object.assign(d,r.v);if(!r.v.conf)delete d.conf;if(!r.v.imgs)delete d.imgs;saveAll();s.json({})});
W('/info/:x','delete',dl,(q,s,i)=>{const d=i.info.find(x=>x.id==q.params.x);i.info=i.info.filter(x=>x!==d);L(q,'investigaciones','Dato ELIMINADO',`${i.name}: ${d?d.k+' = '+d.v:q.params.x}`,i.id);saveAll();s.json({})});
W('/info/:x/img/:n','get',null,(q,s,i)=>{const d=i.info.find(x=>x.id==q.params.x),f=d&&(d.imgs||[])[+q.params.n];if(!f)return E(s,'No existe',404);s.json({src:f})});
W('/info/:x/proof/:n','get',null,(q,s,i)=>{const d=i.info.find(x=>x.id==q.params.x),p=((d&&d.conf&&d.conf.proofs)||[]).filter(x=>x.t==='img')[+q.params.n];if(!p)return E(s,'No existe',404);s.json({src:p.src})});

// ----- Organización de la investigación (una por investigación): criminal u otra (ayuntamiento, fiscalía, tribunal, empresa…) con rangos o cargos ordenados -----
const ORG_T=['Organización criminal','Banda','Ayuntamiento','Fiscalía','Tribunal','Empresa','Otra institución'];
W('/org','put',ed,(q,s,i)=>{const b=q.body,name=String(b.name||'').trim().slice(0,100);if(!name)return E(s,'Indica el nombre de la organización');const tipo=ORG_T.includes(b.tipo)?b.tipo:'Organización criminal';
const old=new Map(((i.org&&i.org.ranks)||[]).map(r=>[r.id,r])),seen=new Set(),ranks=[];
for(const r of (Array.isArray(b.ranks)?b.ranks:[]).slice(0,25)){const n=String(r&&r.name||'').trim().slice(0,60);if(!n)continue;const id=r.id&&old.has(r.id)&&!seen.has(r.id)?r.id:rid();seen.add(id);ranks.push({id,name:n,desc:String(r.desc||'').trim().slice(0,200)})}
let moved=0;for(const p of i.people)if(p.rank&&!seen.has(p.rank)){p.rank='';moved++}
const was=i.org,cr=['Organización criminal','Banda'].includes(tipo);i.org={name,tipo,desc:String(b.desc||'').trim().slice(0,600),ranks};
L(q,'investigaciones',was?'Organización editada':'Organización definida',`${i.name}: ${name} (${tipo}) · ${ranks.length} ${cr?'rango(s)':'cargo(s)'}${moved?` · ${moved} persona(s) pasan a «Desconocido»`:''}`,i.id);saveAll();s.json({})});
W('/org','delete',dl,(q,s,i)=>{if(!i.org)return E(s,'No hay organización definida',404);i.people.forEach(p=>{p.rank=''});const n=i.org.name;i.org=null;L(q,'investigaciones','Organización ELIMINADA',`${i.name}: ${n}`,i.id);saveAll();s.json({})});

// ----- Personas: imagen del DNI (una), nombre, alias, número de DNI, rango en la organización, condición y otros datos -----
const imgs=a=>(a||[]).filter(f=>IMG.test(f)).slice(0,6),str=(v,n)=>String(v??'').trim().slice(0,n);
const pIn=(i,b,old)=>{const name=str(b.name,80);if(!name)return{e:'Indica el nombre'};const rank=b.rank===undefined&&old?(old.rank||''):str(b.rank,20);if(rank&&!((i.org&&i.org.ranks)||[]).some(r=>r.id===rank))return{e:'Ese rango no existe en la organización de la investigación'};
const g=(k,n)=>b[k]===undefined&&old?(old[k]||''):str(b[k],n);return{v:{name,alias:g('alias',80),dni:g('dni',20),cond:g('cond',60),rank,notes:g('notes',1500)}}};
// Fotos adicionales de la persona (hasta 12, aparte de la imagen del DNI). Se editan con {keep:[índices que se conservan], add:[imágenes nuevas]}; sin el campo no se tocan.
const PHMAX=12;
const phIn=(b,old)=>{if(b===undefined||b===null)return null;const cur=(old&&old.photos)||[],ok=a=>(Array.isArray(a)?a:[]).slice(0,60).filter(f=>IMG.test(f));let keep=[],add;
if(Array.isArray(b))add=ok(b);else if(typeof b==='object'){keep=[...new Set((Array.isArray(b.keep)?b.keep:[]).map(Number))].filter(n=>Number.isInteger(n)&&n>=0&&n<cur.length).sort((x,y)=>x-y);add=ok(b.add)}else return null;
if(keep.length+add.length>PHMAX)return{e:`Máximo ${PHMAX} fotos por persona (además de la imagen del DNI)`};
return{photos:[...keep.map(n=>cur[n]),...add],added:add.length,removed:cur.length-keep.length}};
const dupP=(i,dni,self)=>!nrm(dni)?[]:[...D.fichas.filter(f=>f.type==='Persona'&&nrm(f.dni)===nrm(dni)).map(f=>({where:'la Base de datos',name:f.name})),...i.people.filter(p=>p.id!==self&&nrm(p.dni)===nrm(dni)).map(p=>({where:'esta investigación',name:p.name}))];
W('/people','post',ed,(q,s,i)=>{const r=pIn(i,q.body,null);if(r.e)return E(s,r.e);const files=imgs(q.body.files).slice(0,1),ph=phIn(q.body.photos,null);if(ph&&ph.e)return E(s,ph.e);const p={id:rid(),...r.v,role:r.v.cond,files,photos:ph?ph.photos:[],by:q.u.name,ts:new Date().toISOString()};i.people.push(p);
L(q,'investigaciones','Persona involucrada añadida',`${i.name}: ${p.name}${files.length?' · con imagen del DNI':''}${p.photos.length?` · ${p.photos.length} foto(s)`:''}`,i.id);saveAll();s.json({id:p.id,dup:dupP(i,p.dni,p.id)})});
W('/people/:x','put',ed,(q,s,i)=>{const d=i.people.find(x=>x.id==q.params.x);if(!d)return E(s,'No existe',404);const r=pIn(i,q.body,d);if(r.e)return E(s,r.e);const ph=phIn(q.body.photos,d);if(ph&&ph.e)return E(s,ph.e);
const snap={name:d.name,alias:d.alias||'',dni:d.dni||'',cond:d.cond||'',rank:d.rank||'',notes:d.notes||''},ch=[],dniCh=r.v.dni!==(d.dni||'');
for(const k of['name','alias','cond','dni','rank','notes'])if(r.v[k]!==(d[k]||''))ch.push(['dni','rank','notes'].includes(k)?({dni:'DNI modificado',rank:'rango en la organización',notes:'otros datos'})[k]:`${k}: ${d[k]||'—'} → ${r.v[k]||'—'}`);
if(ch.length)pushH(d,snap,q);Object.assign(d,r.v);d.role=r.v.cond;
if(q.body.files!==undefined){const f=imgs(q.body.files).slice(0,1),cur=d.files||[];if(f[0]!==cur[0]){ch.push(f.length?(cur.length?'imagen del DNI cambiada':'imagen del DNI añadida'):'imagen del DNI quitada');d.files=f}} // si la imagen no cambia, no se tocan fotos antiguas
if(ph){d.photos=ph.photos;if(ph.added)ch.push(`+${ph.added} foto(s)`);if(ph.removed)ch.push(`-${ph.removed} foto(s)`)}
L(q,'investigaciones','Persona involucrada EDITADA',`${i.name} · ${d.name}: ${ch.join(' | ')||'sin cambios'}`,i.id);saveAll();s.json({dup:dniCh?dupP(i,d.dni,d.id):[]})});
W('/people/:x/photo/:n','get',null,(q,s,i)=>{const p=i.people.find(x=>x.id==q.params.x),f=p&&(p.photos||[])[+q.params.n];if(!f)return E(s,'No existe',404);s.json({src:f})});
W('/people/:x','delete',dl,(q,s,i)=>{const d=i.people.find(x=>x.id==q.params.x);i.people=i.people.filter(x=>x!==d);L(q,'investigaciones','Persona involucrada ELIMINADA',`${i.name}: ${d?d.name:q.params.x}`,i.id);saveAll();s.json({})});
W('/fichas','post',ed,(q,s,i)=>{const f=D.fichas.find(x=>x.id==q.body.fid);if(!f)return E(s,'La ficha no existe',404);i.fichas=i.fichas||[];if(i.fichas.includes(f.id))return E(s,'Esa ficha ya está vinculada');i.fichas.push(f.id);L(q,'investigaciones','Ficha vinculada',`${i.name}: ${f.type} · ${f.name}`,i.id);saveAll();s.json({})});
W('/fichas/:x','delete',dl,(q,s,i)=>{const f=D.fichas.find(x=>x.id==q.params.x);i.fichas=(i.fichas||[]).filter(x=>x!=q.params.x);L(q,'investigaciones','Ficha desvinculada',`${i.name}: ${f?f.type+' · '+f.name:q.params.x}`,i.id);saveAll();s.json({})});
// Convierte a una persona de la investigación en ficha reutilizable de la Base de datos y la vincula (como crear una ficha: Analista o superior)
// La Base de datos la ven TODOS los miembros: solo se copian nombre, alias, DNI e imagen del DNI; las notas, la condición y el rango de la investigación NO se copian.
// Si ya existe una ficha con ese DNI no se duplica: se vincula la existente.
W('/people/:x/ficha','post',ed,(q,s,i)=>{if(q.lv<2)return E(s,'Necesitas ser Analista o superior para crear fichas',403);const p=i.people.find(x=>x.id==q.params.x);if(!p)return E(s,'No existe',404);
const ex=nrm(p.dni)?D.fichas.find(f=>f.type==='Persona'&&nrm(f.dni)===nrm(p.dni)):null;i.fichas=i.fichas||[];
if(ex){if(!i.fichas.includes(ex.id)){i.fichas.push(ex.id);L(q,'investigaciones','Ficha vinculada',`${i.name}: Persona · ${ex.name} (ya existía una ficha con ese DNI)`,i.id);saveAll()}return s.json({id:ex.id,existed:true})}
const f={id:D.seq.f=(D.seq.f||0)+1,type:'Persona',name:p.name,alias:p.alias||'',dni:p.dni||'',plate:'',op:'',notes:'',files:(p.files||[]).slice(0,1),by:q.u.name,ts:new Date().toISOString()};
D.fichas.push(f);i.fichas.push(f.id);L(q,'fichas','Ficha creada',`Persona: ${f.name} (desde la investigación ${i.name})`,i.id);saveAll();s.json({id:f.id})});
W('/team','put',mg,(q,s,i)=>{const lead=+q.body.lead,ids=[...new Set((q.body.team||[]).map(Number))].filter(x=>x!=lead&&okStaff(x));if(!okStaff(lead))return E(s,'Mando no válido');
const add=ids.filter(x=>!i.team.includes(x)),rem=i.team.filter(x=>!ids.includes(x));
if(lead!=i.lead)L(q,'investigaciones','Cambio de mando a cargo',`${i.name}: ${nm(i.lead)} → ${nm(lead)}`,i.id);
add.forEach(x=>L(q,'investigaciones','Investigador añadido',`${i.name}: ${nm(x)}`,i.id));rem.forEach(x=>L(q,'investigaciones','Investigador retirado (pierde el acceso)',`${i.name}: ${nm(x)}`,i.id));
i.lead=lead;i.team=ids;saveAll();s.json({})});
W('','put',ed,(q,s,i)=>{const n=String(q.body.name||'').trim().slice(0,100),d=String(q.body.desc||'').trim().slice(0,500);if(!n)return E(s,'Indica el nombre de la investigación');const ch=[];
if(n!==i.name){ch.push(`nombre: ${i.name} → ${n}`);D.reports.forEach(r=>{if(r.inv==i.id)r.invName=n});D.notes.forEach(x=>{if(x.inv==i.id)x.invName=n});i.name=n}if(d!==i.desc){ch.push('descripción modificada');i.desc=d}
const b=q.body;if(['Abierta','En espera','Cerrada'].includes(b.st)&&b.st!==(i.st||'Abierta')){ch.push(`estado: ${i.st||'Abierta'} → ${b.st}`);i.st=b.st;if(b.st==='Cerrada')i.closedAt=new Date().toISOString();else delete i.closedAt}if(['Baja','Media','Alta'].includes(b.pr)&&b.pr!==(i.pr||'Media')){ch.push(`prioridad: ${i.pr||'Media'} → ${b.pr}`);i.pr=b.pr}
if(PH.includes(b.ph)&&b.ph!==phOf(i)){ch.push(`fase: ${phOf(i)} → ${b.ph}`);i.ph=b.ph}
L(q,'investigaciones','Investigación editada',`${i.name}: ${ch.join(' | ')||'sin cambios'}`,i.id);saveAll();s.json({})});
// ----- Informe general / resumen de informes: el PDF se monta en el navegador. Aquí solo se comprueba el permiso (quien tiene a cargo la investigación o Coordinador o superior),
// se entregan ÚNICAMENTE los datos marcados que esa persona puede ver (DNI y pruebas solo si lo pide) y se deja constancia en el log (sin guardar el contenido). -----
const SECS=['datos','equipo','fases','org','personas','claves','bd','informes','notas','crono','anexo'],pad4=n=>String(n).padStart(4,'0'),rkName=u=>u?(SP.includes(u.role)?(RANKS.includes(u.rank)?u.rank:u.role):u.role):'';
const phaseDates=i=>{const st={Apertura:i.ts},en={};for(const l of D.logs){if(l.inv!==i.id||l.act!=='Investigación editada')continue;const x=/fase: (\S+) → (\S+)/.exec(l.det||'');if(x){en[x[1]]=l.ts;st[x[2]]=l.ts}}return{st,en}};
W('/general','post',mg,(q,s,i)=>{const b=q.body||{},kind=b.kind==='informes'?'informes':'general',o=b.opts&&typeof b.opts==='object'?b.opts:{},u=q.u,secs=kind==='general'?SECS.filter(x=>(Array.isArray(o.secs)?o.secs:[]).includes(x)):[],has=x=>secs.includes(x),
idset=a=>new Set((Array.isArray(a)?a:[]).map(Number)),rI=idset(o.reports),nI=idset(o.notes),reps=D.reports.filter(r=>r.inv==i.id&&canR(r,u)&&rI.has(r.id)),nts=kind==='general'&&has('notas')?D.notes.filter(n=>n.inv==i.id&&nOk(n,u)&&nI.has(n.id)):[];
const dniNum=!!o.dniNum,dniImg=!!o.dniImg,proofs=!!o.proofs,phot=!!o.photos,dimg=!!o.dimgs,rankOf=id=>((i.org&&i.org.ranks)||[]).find(r=>r.id===id);
const out={kind,gen:{name:u.name,plate:u.plate,rank:rkName(u),when:new Date().toISOString()},ref:'INV-'+pad4(i.id),inv:{id:i.id,name:i.name,desc:i.desc||'',st:i.st||'Abierta',pr:i.pr||'Media',ph:phOf(i),ts:i.ts,last:lastMap().get(i.id)||i.ts,leadName:nm(i.lead),org:i.org?i.org.name:'',orgTipo:i.org?i.org.tipo:''},
reports:reps.map(r=>({id:r.id,doc:r.doc||'',context:r.context,lvl:r.lvl||3,byName:String(r.byName).replace(/ \(.*\)$/,''),ts:r.ts,st:r.st||'Validado',url:r.url,pdf:r.pdf&&(r.st||'Validado')==='Validado'?{size:r.pdf.size,ts:r.pdf.ts}:null}))};
if(has('equipo')){const jn=id=>{const u2=D.users.find(x=>x.id==id),l=D.logs.find(x=>x.inv===i.id&&x.act==='Investigador añadido'&&u2&&String(x.det).endsWith(': '+u2.name));return l?l.ts:''};
out.team=[i.lead,...i.team].map(id=>{const x=D.users.find(z=>z.id==id);return{name:x?x.name:'(eliminado)',rank:rkName(x),plate:x?x.plate:'',func:id==i.lead?'Responsable':'Investigador',since:id==i.lead?i.ts:jn(id)}})}
if(has('fases')){const pd=phaseDates(i),cur=PH.indexOf(phOf(i));out.phases=PH.map((p,k)=>({name:p,st:k<cur?'Completada':k==cur?'En curso':'Pendiente',start:k<=cur?(pd.st[p]||''):'',end:k<cur?(pd.en[p]||''):''}))}
if(has('org')||has('personas')){out.org=i.org||null;out.people=i.people.map(p=>{const rk2=rankOf(p.rank),r={id:p.id,name:p.name,alias:p.alias||'',rank:p.rank||'',rankName:rk2?rk2.name:'Desconocido',cond:p.cond||p.role||''};
if(dniNum)r.dni=p.dni||'';if(has('personas')){r.notes=p.notes||'';if(dniImg&&(p.files||[])[0])r.img=p.files[0];if(phot&&(p.photos||[]).length)r.photos=p.photos}return r})}
if(has('claves'))out.info=i.info.map(x=>{const c=infoOut(x,false),pr=(x.conf&&x.conf.proofs)||[];if(c.conf)c.conf.imgs=proofs?pr.filter(p=>p.t==='img').map(p=>p.src):[];if(dimg&&(x.imgs||[]).length)c.imgs=x.imgs;return c});
if(has('bd'))out.fichas=(i.fichas||[]).map(id=>D.fichas.find(f=>f.id===id)).filter(f=>f&&fVis(f,u)).map(f=>({type:f.type,name:f.name,alias:f.alias||'',plate:f.plate||'',notes:(f.notes||'').slice(0,200),...(dniNum&&f.type==='Persona'?{dni:f.dni||''}:{})}));
if(has('notas'))out.notes=nts.map(n=>({id:n.id,when:n.when,byName:String(n.byName).replace(/ \(.*\)$/,''),lvl:n.lvl||3,event:n.event,files:n.files,inv:n.invName||''}));
if(has('crono'))out.timeline=tl(i,u,300);
L(q,'investigaciones',kind==='general'?'Informe general generado':'Resumen de informes generado',kind==='general'?`${i.name}: apartados ${secs.join(', ')||'ninguno'} · ${reps.length} informe(s) · ${nts.length} nota(s) · DNI: ${dniNum?'número':'no'}${dniImg?' + imagen':''}${phot?' · con fotos de las personas':''}${proofs?' · con imágenes de prueba':''}${dimg?' · con imágenes de los datos':''}`:`${i.name}: ${reps.length} informe(s) reunidos en un PDF`,i.id);s.json(out)});
W('','delete',(i,u)=>lvOf(u)>=5,(q,s,i)=>{D.invs=D.invs.filter(x=>x!==i);D.users.forEach(u=>{u.inv=(u.inv||[]).filter(x=>x!=i.id)});L(q,'investigaciones','Investigación ELIMINADA',i.name,i.id);saveAll();s.json({})});

// ---------- Actividad: servicio (fichaje), horas y tareas ----------
// Las horas se reparten por día natural en horario de España (Europe/Madrid). Un servicio olvidado se cierra solo a las 12 h.
const TZ='Europe/Madrid',FMT=new Intl.DateTimeFormat('en-GB',{timeZone:TZ,year:'numeric',month:'2-digit',day:'2-digit',hour:'2-digit',minute:'2-digit',second:'2-digit',hourCycle:'h23'});
const lparts=t=>{const o={};for(const p of FMT.formatToParts(new Date(t)))if(p.type!=='literal')o[p.type]=+p.value;return o},pad=n=>String(n).padStart(2,'0'),dkey=t=>{const o=lparts(t);return `${o.year}-${pad(o.month)}-${pad(o.day)}`};
const nextMid=t=>{const o=lparts(t);return t+((24-o.hour)*3600-o.minute*60-o.second)*1000},addDays=(k,n)=>new Date(Date.parse(k+'T00:00:00Z')+n*864e5).toISOString().slice(0,10),fmtH=ms=>`${Math.floor(ms/36e5)} h ${pad(Math.round(ms%36e5/6e4))} min`;
const MAX_SHIFT=12*36e5,sEnd=(x,now)=>x.end?Date.parse(x.end):Math.min(now,Date.parse(x.start)+MAX_SHIFT);
const perDay=(x,now,m)=>{let a=Date.parse(x.start);const b=sEnd(x,now);while(a<b){let n=Math.min(b,nextMid(a));if(n<=a)n=a+1000;const k=dkey(a);m[k]=(m[k]||0)+(n-a);a=n}return m};
const th=(t,type,q,text)=>{(t.hist||(t.hist=[])).push({ts:new Date().toISOString(),type,byName:q.u.name,text:text||''})};
const nid=k=>D.seq[k]=(D.seq[k]||0)+1,saveAct=()=>store.flush(D,false,true),isKey=v=>/^\d{4}-\d{2}-\d{2}$/.test(v||'');
const closeStale=()=>{const now=Date.now();let ch=false;for(const x of D.shifts)if(!x.end&&Date.parse(x.start)+MAX_SHIFT<now){x.end=new Date(Date.parse(x.start)+MAX_SHIFT).toISOString();x.auto=true;ch=true}if(ch)saveAct()};
const refreshTasks=()=>{const now=Date.now();let ch=false;for(const t of D.tasks)if(t.st==='Pendiente'&&t.due&&Date.parse(t.due)<now){t.st='No completada';t.missedAt=t.due;ch=true}if(ch)saveAct()};
const dayMap=(uid,now)=>{const m={};for(const x of D.shifts)if(x.uid==uid)perDay(x,now,m);return m},sumR=(m,a,b)=>Object.entries(m).reduce((t,[k,v])=>k>=a&&k<=b?t+v:t,0);
const periods=now=>{const t=dkey(now),wd=(new Date(t+'T00:00:00Z').getUTCDay()+6)%7,mon=addDays(t,-wd);return{today:[t,t],week:[mon,addDays(mon,6)],month:[t.slice(0,8)+'01',t.slice(0,8)+'31']}};
// Horas mínimas configurables: semanal (por defecto 3 h) y mensual (por defecto sin mínimo). 0 = sin mínimo.
const rules=()=>({week:D.settings.minWeek==null?3:Math.max(0,+D.settings.minWeek||0),month:Math.max(0,+D.settings.minMonth||0)}),prevWeek=now=>{const a=addDays(periods(now).week[0],-7);return[a,addDays(a,6)]},prevMonth=now=>{const b=addDays(periods(now).month[0],-1);return[b.slice(0,8)+'01',b]};
// Inactividad: menos de 3 h en la semana anterior (lunes a domingo). No se marca a cuentas suspendidas ni a quien se incorporó durante esa semana.
// Inactivo = por debajo del mínimo semanal (semana anterior) o mensual (mes anterior). No se marca a suspendidos, a EXENTOS ni a quien se incorporó durante ese periodo.
const inactiveOf=(u,h,now)=>{const R_=rules(),pw=prevWeek(now),pm=prevMonth(now),prev=sumR(h.days,...pw),prevM=sumR(h.days,...pm),ex=!!u.exempt,cr=u.ts?dkey(Date.parse(u.ts)):'',base=!u.susp&&!ex;return{prev,prevM,exempt:ex,inactive:base&&R_.week>0&&(!u.ts||cr<pw[0])&&prev<R_.week*36e5,inactiveM:base&&R_.month>0&&(!u.ts||cr<pm[0])&&prevM<R_.month*36e5}};
const hoursOf=(uid,now)=>{const m=dayMap(uid,now),p=periods(now);return{today:sumR(m,...p.today),week:sumR(m,...p.week),month:sumR(m,...p.month),total:sumR(m,'0000','9999'),days:m}};
const canSup=(q,u)=>staff(u)&&u.id!==q.u.id&&(q.lv>=6||rk(u)<q.lv); // a quién puede encargar tareas: solo a rangos inferiores (FL/DAO/Desarrollador con modo activo: a todos)
// Corregir servicios: lo mismo, y además un Desarrollador / Co-Desarrollador con el modo activo puede editar los SUYOS.
const canShift=(q,u)=>staff(u)&&(u.id!==q.u.id?(q.lv>=6||rk(u)<q.lv):q.lv>=7);
const shOut=(x,now)=>({id:x.id,uid:x.uid,start:x.start,end:x.end||null,open:!x.end,auto:!!x.auto,manual:!!x.manual,note:x.note||'',ms:sEnd(x,now)-Date.parse(x.start)});
const tStats=a=>{const r={total:a.length,done:0,late:0,pending:0,missed:0,cancelled:0};for(const t of a){if(t.st==='Completada'){r.done++;if(t.late)r.late++}else if(t.st==='Pendiente')r.pending++;else if(t.st==='No completada')r.missed++;else r.cancelled++}return r};
const tOut=t=>({id:t.id,gid:t.gid,title:t.title,desc:t.desc||'',by:t.by,byName:nm(t.by),to:t.to,toName:nm(t.to),ts:t.ts,due:t.due||null,pr:t.pr,st:t.st,doneAt:t.doneAt||null,late:!!t.late,note:t.note||'',inv:t.inv||null,invName:t.invName||'',kind:t.kind||'normal',lvl:t.lvl||null,invFree:!!t.invFree,doc:t.doc||null,hist:t.hist||[],returns:t.returns||0,returnReason:t.returnReason||'',returnedBy:t.returnedBy||'',returnedAt:t.returnedAt||null});
const rangeOf=q=>{const p=periods(Date.now()),pr=q.query.p;let a,b;if(pr==='today')[a,b]=p.today;else if(pr==='week')[a,b]=[p.week[0],p.today[1]];else if(pr==='lastmonth'){b=addDays(p.month[0],-1);a=b.slice(0,8)+'01'}else{a=isKey(q.query.from)?q.query.from:p.month[0];b=isKey(q.query.to)?q.query.to:p.today[1]}if(a>b)[a,b]=[b,a];return[a,b]};
const inR=(ts,a,b)=>{const k=dkey(Date.parse(ts));return k>=a&&k<=b};
const teamRows=(q,a,b)=>{const now=Date.now();return D.users.filter(staff).map(u=>{const h=hoursOf(u.id,now),o=D.shifts.find(x=>x.uid==u.id&&!x.end),mine=D.shifts.filter(x=>x.uid==u.id),ia=inactiveOf(u,h,now);
return{...ia,id:u.id,name:u.name,plate:u.plate,rank:rk(u)?RANKS[rk(u)-1]:'',title:SP.includes(u.role)?u.role:'',susp:!!u.susp,inService:!!o,since:o?o.start:null,today:h.today,week:h.week,month:h.month,period:sumR(h.days,a,b),shifts:mine.filter(x=>Object.keys(perDay(x,now,{})).some(k=>k>=a&&k<=b)).length,got:tStats(D.tasks.filter(t=>t.to==u.id&&inR(t.ts,a,b))),sent:tStats(D.tasks.filter(t=>t.by==u.id&&inR(t.ts,a,b))),canSup:canSup(q,u),canShift:canShift(q,u)}}).sort((x,y)=>y.period-x.period)};
// Avisos a Discord (los dispara la alarma diaria): uno por semana (<mínimo semanal) y otro por mes (<mínimo mensual). Solo se envían si hay alguien por debajo.
const weeklyInactivity=()=>{closeStale();const now=Date.now(),p=periods(now),mon=p.week[0],mk=p.month[0],R_=rules(),out=[],all=D.users.filter(staff).map(u=>({u,...inactiveOf(u,hoursOf(u.id,now),now)})),who=(r,v)=>`• ${r.u.name} (${r.u.plate}) · ${RANKS[rk(r.u)-1]||''}: ${fmtH(v)}`;let done=false;
if(D.seq.wk!==mon){D.seq.wk=mon;done=true;const pw=prevWeek(now),rows=all.filter(r=>r.inactive).sort((x,y)=>x.prev-y.prev);if(rows.length)out.push({n:rows.length,title:'Inactividad semanal',text:`Semana ${pw[0]} → ${pw[1]}: ${rows.length} agente(s) por debajo de ${R_.week} h.\n`+rows.slice(0,25).map(r=>who(r,r.prev)).join('\n')})}
if(D.seq.mk!==mk){D.seq.mk=mk;done=true;const pm=prevMonth(now),rows=all.filter(r=>r.inactiveM).sort((x,y)=>x.prevM-y.prevM);if(rows.length)out.push({n:rows.length,title:'Inactividad mensual',text:`Mes ${pm[0].slice(0,7)}: ${rows.length} agente(s) por debajo de ${R_.month} h.\n`+rows.slice(0,25).map(r=>who(r,r.prevM)).join('\n')})}
if(!done)return null;save();for(const o of out)hook(o.title,o.text,{name:'Sistema',role:'Actividad',plate:''});return{n:out.reduce((t,o)=>t+o.n,0),text:out.map(o=>o.text).join('\n\n')}};
const shIn=b=>{const st=Date.parse(b.start),en=Date.parse(b.end);if(!(st>0)||!(en>0)||en<=st||en-st>24*36e5||en>Date.now()+6e4)return null;return[new Date(st).toISOString(),new Date(en).toISOString()]};
app.get('/api/activity/me',auth(1),(q,s)=>{closeStale();refreshTasks();const now=Date.now(),u=q.u,h=hoursOf(u.id,now),o=D.shifts.find(x=>x.uid==u.id&&!x.end),k0=dkey(now),last=[];for(let i=13;i>=0;i--){const k=addDays(k0,-i);last.push({d:k,ms:h.days[k]||0})}
s.json({canServe:staff(u),weekMin:rules().week,monthMin:rules().month,...inactiveOf(u,h,now),open:o?{id:o.id,start:o.start}:null,now:new Date(now).toISOString(),today:h.today,week:h.week,month:h.month,total:h.total,last,recent:D.shifts.filter(x=>x.uid==u.id).slice(-25).reverse().map(x=>shOut(x,now)),tasks:{pending:D.tasks.filter(t=>t.to==u.id&&t.st==='Pendiente').length,missed:D.tasks.filter(t=>t.to==u.id&&t.st==='No completada').length}})});
app.post('/api/activity/start',auth(1),(q,s)=>{if(!staff(q.u))return E(s,'Necesitas un rango CGI para registrar servicio',403);closeStale();if(D.shifts.some(x=>x.uid==q.u.id&&!x.end))return E(s,'Ya tienes un servicio iniciado');const x={id:nid('sh'),uid:q.u.id,start:new Date().toISOString(),end:null};D.shifts.push(x);L(q,'actividad','Servicio iniciado','');saveAct();s.json({id:x.id,start:x.start})});
app.post('/api/activity/stop',auth(1),(q,s)=>{const x=D.shifts.find(y=>y.uid==q.u.id&&!y.end);if(!x)return E(s,'No tienes ningún servicio iniciado');x.end=new Date().toISOString();x.note=String(q.body.note||'').slice(0,200);const d=sEnd(x,Date.now())-Date.parse(x.start);L(q,'actividad','Servicio finalizado',`Duración ${fmtH(d)}`);saveAct();s.json({ms:d})});
// --- zona de supervisión (Coordinador o superior) ---
app.get('/api/activity/team',auth(3),(q,s)=>{closeStale();refreshTasks();const[a,b]=rangeOf(q),rows=teamRows(q,a,b);s.json({from:a,to:b,rows,weekMin:rules().week,monthMin:rules().month,totals:{period:rows.reduce((t,r)=>t+r.period,0),inService:rows.filter(r=>r.inService).length,inactive:rows.filter(r=>r.inactive||r.inactiveM).length}})});
app.get('/api/activity/export',auth(3),(q,s)=>{closeStale();refreshTasks();const[a,b]=rangeOf(q),h=ms=>(ms/36e5).toFixed(2).replace('.',',');
const rows=[['nombre','placa','rango','titulo_especial','en_servicio','horas_periodo','horas_hoy','horas_semana','horas_mes','turnos_periodo','tareas_recibidas','completadas','completadas_fuera_de_plazo','pendientes','no_completadas','canceladas','tareas_enviadas','enviadas_completadas','enviadas_pendientes','enviadas_no_completadas','horas_semana_pasada','inactivo_semana_pasada','horas_mes_pasado','inactivo_mes_pasado','exento'],...teamRows(q,a,b).map(r=>[r.name,r.plate,r.rank,r.title,r.inService?'sí':'no',h(r.period),h(r.today),h(r.week),h(r.month),r.shifts,r.got.total,r.got.done,r.got.late,r.got.pending,r.got.missed,r.got.cancelled,r.sent.total,r.sent.done,r.sent.pending,r.sent.missed,h(r.prev),r.inactive?'sí':'no',h(r.prevM),r.inactiveM?'sí':'no',r.exempt?'sí':'no'])];
L(q,'actividad','Informe de actividad descargado',`Periodo ${a} → ${b} · ${rows.length-1} perfiles`);s.set({'Content-Type':'text/csv; charset=utf-8','Content-Disposition':`attachment; filename="actividad-cgi-${a}_${b}.csv"`}).send(csv(rows))});
app.get('/api/activity/user/:id',auth(3),(q,s)=>{closeStale();refreshTasks();const u=D.users.find(x=>x.id==q.params.id);if(!u||!staff(u))return E(s,'No existe',404);const now=Date.now(),[a,b]=rangeOf(q),h=hoursOf(u.id,now);
s.json({id:u.id,name:u.name,plate:u.plate,exempt:!!u.exempt,from:a,to:b,period:sumR(h.days,a,b),days:Object.entries(h.days).filter(([k])=>k>=a&&k<=b).sort().map(([d,ms])=>({d,ms})),shifts:D.shifts.filter(x=>x.uid==u.id&&Object.keys(perDay(x,now,{})).some(k=>k>=a&&k<=b)).reverse().map(x=>shOut(x,now)),tasks:D.tasks.filter(t=>t.to==u.id||t.by==u.id).slice(-60).reverse().map(tOut),canSup:canSup(q,u),canShift:canShift(q,u)})});
app.post('/api/activity/shifts',auth(3),(q,s)=>{const u=D.users.find(x=>x.id==q.body.uid);if(!u||!canShift(q,u))return E(s,'No puedes gestionar la actividad de ese perfil',403);const r=shIn(q.body);if(!r)return E(s,'Fechas no válidas (máximo 24 h por turno y no en el futuro)');
const x={id:nid('sh'),uid:u.id,start:r[0],end:r[1],manual:true,note:String(q.body.note||'').slice(0,200),by:q.u.id};D.shifts.push(x);L(q,'actividad','Turno añadido manualmente',`${u.name}: ${fmtH(Date.parse(r[1])-Date.parse(r[0]))}`);saveAct();s.json({id:x.id})});
const shGet=(q,s)=>{const x=D.shifts.find(y=>y.id==q.params.id),u=x&&D.users.find(z=>z.id==x.uid);if(!x||!u){E(s,'No existe',404);return null}if(!canShift(q,u)){E(s,'No puedes gestionar la actividad de ese perfil',403);return null}return[x,u]};
app.put('/api/activity/shifts/:id',auth(3),(q,s)=>{const g=shGet(q,s);if(!g)return;const[x,u]=g;if(!x.end)return E(s,'Ese servicio sigue abierto: ciérralo primero');const r=shIn(q.body);if(!r)return E(s,'Fechas no válidas (máximo 24 h por turno y no en el futuro)');
const old=fmtH(sEnd(x,Date.now())-Date.parse(x.start));x.start=r[0];x.end=r[1];x.manual=true;x.note=String(q.body.note??x.note??'').slice(0,200);L(q,'actividad','Turno corregido',`${u.name}: ${old} → ${fmtH(Date.parse(r[1])-Date.parse(r[0]))}`);saveAct();s.json({})});
app.delete('/api/activity/shifts/:id',auth(3),(q,s)=>{const g=shGet(q,s);if(!g)return;const[x,u]=g;D.shifts=D.shifts.filter(y=>y!==x);L(q,'actividad','Turno ELIMINADO',`${u.name}: ${fmtH(sEnd(x,Date.now())-Date.parse(x.start))} (${x.start.slice(0,10)})`);saveAct();s.json({})});
app.post('/api/activity/user/:id/stop',auth(3),(q,s)=>{const u=D.users.find(x=>x.id==q.params.id);if(!u||!canShift(q,u))return E(s,'No puedes gestionar la actividad de ese perfil',403);const x=D.shifts.find(y=>y.uid==u.id&&!y.end);if(!x)return E(s,'Ese perfil no está en servicio');
x.end=new Date().toISOString();x.note='Cerrado por '+q.u.name;L(q,'actividad','Servicio cerrado por un superior',`${u.name}: ${fmtH(sEnd(x,Date.now())-Date.parse(x.start))}`);saveAct();s.json({})});
// Comisario General o superior: fija los mínimos y exime a quien no deba cumplirlos
app.put('/api/activity/rules',auth(5),(q,s)=>{const w=+q.body.week,m=+q.body.month;if(!(w>=0&&w<=168)||!(m>=0&&m<=744))return E(s,'Indica horas válidas: semanal de 0 a 168 y mensual de 0 a 744 (0 = sin mínimo)');const old=rules();D.settings.minWeek=Math.round(w*4)/4;D.settings.minMonth=Math.round(m*4)/4;
L(q,'actividad','Horas mínimas modificadas',`semanal: ${old.week} → ${D.settings.minWeek} h · mensual: ${old.month} → ${D.settings.minMonth} h`);saveAll();s.json(rules())});
app.put('/api/activity/exempt/:id',auth(5),(q,s)=>{const u=D.users.find(x=>x.id==q.params.id);if(!u||!staff(u))return E(s,'No existe',404);if(u.id===q.u.id&&q.lv<7)return E(s,'No puedes eximirte a ti mismo/a',403);const ex=!!q.body.exempt;if(ex===!!u.exempt)return s.json({});if(ex)u.exempt=true;else delete u.exempt;
L(q,'actividad',ex?'Exención de horas mínimas concedida':'Exención de horas mínimas retirada',u.name);save();s.json({})});
// --- tareas ---
app.get('/api/tasks',auth(1),(q,s)=>{refreshTasks();const sc=q.query.scope,me=q.u.id;let a=D.tasks;if(sc==='sent')a=a.filter(t=>t.by==me);else if(sc==='all'){if(q.lv<3)return E(s,'Sin permisos',403)}else a=a.filter(t=>t.to==me);s.json(a.slice().reverse().map(tOut))});
// Tareas con tipo: normal, informe o nota informativa. En las de informe / nota, al completarlas se abre directamente el formulario y se crea el documento y se completa la tarea de una vez.
// Quien encarga la tarea puede FIJAR el nivel (1-3) y la investigación (quien redacta ya no puede cambiarlos) o dejarlos a elección de quien redacta (entonces debe elegirlos).
const TKIND=['normal','informe','nota'],docOf=t=>t.doc?(t.doc.k==='informe'?D.reports.find(r=>r.id==t.doc.id):D.notes.find(n=>n.id==t.doc.id)):null;
app.post('/api/tasks',auth(3),(q,s)=>{const b=q.body,title=String(b.title||'').trim().slice(0,120);if(!title)return E(s,'Escribe el título de la tarea');const ids=[...new Set((b.to||[]).map(Number))].slice(0,30);if(!ids.length)return E(s,'Elige a quién encargas la tarea');
const us=ids.map(id=>D.users.find(u=>u.id==id));if(us.some(u=>!u||!canSup(q,u)))return E(s,'Solo puedes encargar tareas a tus subordinados',403);
let due=null;if(b.due){const d=Date.parse(b.due);if(!(d>Date.now()))return E(s,'El plazo debe ser una fecha futura');due=new Date(d).toISOString()}
const kind=TKIND.includes(b.kind)?b.kind:'normal';let lvl=null,free=false,iv=b.inv;if(kind!=='normal'){if(b.lvl!==''&&b.lvl!=null){lvl=lvlIn(b.lvl);if(!lvl)return E(s,'Nivel no válido')}free=b.inv==='*';if(free)iv=''}
const i=iv?D.invs.find(x=>x.id==iv):null;if(iv&&(!i||!(vis(i,q.u)||q.lv>=3)))return E(s,'Investigación no válida');
const gid=nid('tg'),ts=new Date().toISOString();for(const u of us){const t={id:nid('tk'),gid,title,desc:String(b.desc||'').slice(0,1500),by:q.u.id,to:u.id,ts,due,pr:['Baja','Media','Alta'].includes(b.pr)?b.pr:'Media',st:'Pendiente',inv:i?i.id:null,invName:i?i.name:'',kind,lvl,invFree:free};th(t,'asignada',q,due?'Plazo '+due:'Sin plazo');D.tasks.push(t)}
L(q,'actividad','Tarea asignada',`«${title}» → ${us.map(u=>u.name).join(', ')}${due?' · plazo '+due:''}${kind!=='normal'?` · tipo: ${kind}${lvl?' · nivel '+lvl:' · nivel a elección'}${free?' · investigación a elección':''}`:''}`,i?i.id:undefined);saveAct();s.json({n:us.length,gid})});
app.post('/api/tasks/:id/done',auth(1),(q,s)=>{refreshTasks();const t=D.tasks.find(x=>x.id==q.params.id);if(!t||t.to!=q.u.id)return E(s,'No existe',404);if(t.st==='Completada'||t.st==='Cancelada')return E(s,'Esta tarea ya está cerrada');
const kind=t.kind||'normal',b=q.body||{};let made=false;
if(kind!=='normal'){const ex=docOf(t);
if(ex){if(t.doc.k==='informe'&&ex.st==='Devuelto'){ex.st='En revisión';rPush(ex,q,'Enviado a revisión (tarea completada de nuevo)','')}} // tarea devuelta: el documento ya existe, se corrige donde está
else{const o={lvl:t.lvl||b.lvl,needLvl:!t.lvl,inv:t.inv?t.inv:(t.invFree?(b.inv||null):null),trusted:!!t.inv,st:'En revisión'};
if(kind==='informe'){const x=mkReport(q,b,o);if(x.e)return E(s,x.e);D.reports.push(x.r);t.doc={k:'informe',id:x.r.id};L(q,'informes',x.r.lvl==3?'Informe enviado (NIVEL 3)':'Informe enviado',`Nº ${x.r.id} · Nivel ${x.r.lvl} · En revisión · desde la tarea «${t.title}»${x.i?' · investigación '+x.i.name:''}`,x.r.inv)}
else{const x=mkNote(q,b,o);if(x.e)return E(s,x.e);D.notes.push(x.n);t.doc={k:'nota',id:x.n.id};noteLog(q,x,` · desde la tarea «${t.title}»`)}made=true}}
const now=Date.now();t.late=!!t.due&&now>Date.parse(t.due);t.st='Completada';t.doneAt=new Date(now).toISOString();t.note=String(b.note||'').slice(0,500);delete t.returnReason;th(t,'completada',q,t.note+(t.late?' (fuera de plazo)':'')+(made?` · ${kind==='informe'?'informe':'nota'} Nº ${t.doc.id} creado`:''));
L(q,'actividad','Tarea completada',`«${t.title}»${t.late?' (FUERA DE PLAZO)':''} · encargada por ${nm(t.by)}`);if(made)saveAll();else saveAct();s.json(tOut(t))});
const tGet=(q,s)=>{const t=D.tasks.find(x=>x.id==q.params.id),u=t&&D.users.find(z=>z.id==t.to);if(!t){E(s,'No existe',404);return null}if(!(t.by==q.u.id||q.lv>=7||(q.lv>=4&&u&&canSup(q,u)))){E(s,'Solo quien la encargó (o un superior) puede modificarla',403);return null}return t};
app.put('/api/tasks/:id',auth(3),(q,s)=>{refreshTasks();const t=tGet(q,s);if(!t)return;if(t.st==='Completada'||t.st==='Cancelada')return E(s,'La tarea ya está cerrada: reábrela para modificarla');const b=q.body,ch=[];
const ti=String(b.title??t.title).trim().slice(0,120);if(!ti)return E(s,'El título no puede estar vacío');if(ti!==t.title){ch.push('título');t.title=ti}
if(b.desc!==undefined&&String(b.desc).slice(0,1500)!==t.desc){t.desc=String(b.desc).slice(0,1500);ch.push('descripción')}
if(['Baja','Media','Alta'].includes(b.pr)&&b.pr!==t.pr){t.pr=b.pr;ch.push('prioridad')}
if(b.due!==undefined){let d=null;if(b.due){const x=Date.parse(b.due);if(!(x>Date.now()))return E(s,'El plazo debe ser una fecha futura');d=new Date(x).toISOString()}if(d!==t.due){ch.push(`plazo: ${t.due||'sin plazo'} → ${d||'sin plazo'}`);t.due=d;if(t.st==='No completada'){t.st='Pendiente';delete t.missedAt}}}
if(ch.length)L(q,'actividad','Tarea modificada',`«${t.title}» (${nm(t.to)}): ${ch.join(', ')}`);saveAct();s.json(tOut(t))});
app.post('/api/tasks/:id/cancel',auth(3),(q,s)=>{refreshTasks();const t=tGet(q,s);if(!t)return;if(t.st==='Completada'||t.st==='Cancelada')return E(s,'La tarea ya está cerrada');t.st='Cancelada';t.cancelledAt=new Date().toISOString();th(t,'cancelada',q,'');L(q,'actividad','Tarea cancelada',`«${t.title}» (${nm(t.to)})`);saveAct();s.json(tOut(t))});
app.post('/api/tasks/:id/reopen',auth(3),(q,s)=>{refreshTasks();const t=tGet(q,s);if(!t)return;if(t.st==='Pendiente')return E(s,'La tarea ya está abierta');let d=null;if(q.body.due){const x=Date.parse(q.body.due);if(!(x>Date.now()))return E(s,'El plazo debe ser una fecha futura');d=new Date(x).toISOString()}
t.st='Pendiente';t.due=d;t.late=false;delete t.doneAt;th(t,'reabierta',q,d?'Nuevo plazo '+d:'Sin plazo');delete t.missedAt;delete t.cancelledAt;L(q,'actividad','Tarea reabierta',`«${t.title}» (${nm(t.to)})${d?' · nuevo plazo '+d:''}`);saveAct();s.json(tOut(t))});

// Solo un Desarrollador / Co-Desarrollador (modo activo) puede ELIMINAR tareas (de prueba o erróneas): se borran y queda constancia en los logs
app.delete('/api/tasks/:id',auth(7),(q,s)=>{const t=D.tasks.find(x=>x.id==q.params.id);if(!t)return E(s,'No existe',404);D.tasks=D.tasks.filter(x=>x!==t);L(q,'actividad','Tarea ELIMINADA',`«${t.title}» · asignada a ${nm(t.to)} por ${nm(t.by)} · estado ${t.st}`);saveAct();s.json({})});
// Devolver una tarea dada por completada pero no hecha correctamente: el motivo es obligatorio y lo ve quien la hizo
app.post('/api/tasks/:id/return',auth(3),(q,s)=>{refreshTasks();const t=tGet(q,s);if(!t)return;if(t.st!=='Completada')return E(s,'Solo se pueden devolver tareas completadas');const reason=String(q.body.reason||'').trim().slice(0,500);if(reason.length<3)return E(s,'Indica el motivo de la devolución');
let d=t.due;if(q.body.due){const x=Date.parse(q.body.due);if(!(x>Date.now()))return E(s,'El plazo debe ser una fecha futura');d=new Date(x).toISOString()}else if(t.due&&Date.parse(t.due)<Date.now())return E(s,'El plazo anterior ya venció: indica un nuevo plazo');
t.st='Pendiente';t.due=d||null;t.late=false;t.returns=(t.returns||0)+1;t.returnReason=reason;t.returnedBy=q.u.name;t.returnedAt=new Date().toISOString();delete t.doneAt;th(t,'devuelta',q,reason);{const rd=t.doc&&t.doc.k==='informe'?D.reports.find(r=>r.id==t.doc.id):null;if(rd&&rd.st!=='Devuelto'){rd.st='Devuelto';rd.retBy=q.u.name;rd.retTs=new Date().toISOString();rd.retComment=reason;rPush(rd,q,'Devuelto con correcciones (tarea devuelta)',reason);saveAll()}}
L(q,'actividad','Tarea devuelta',`«${t.title}» (${nm(t.to)}): ${reason}`);saveAct();s.json(tOut(t))});

// ---------- Anotaciones personales (desde Coordinador) ----------
// Cada persona ve SOLO las suyas. Facciones Legales y Desarrollador / Co-Desarrollador (modo activo) pueden CONSULTAR las de todos (solo lectura; queda en el log).
const PN_COLORS=['gris','azul','verde','ambar','rojo','morado'],pnAll=u=>u.role==='Facciones Legales'||u.role==='Staff'||(DEVM.includes(u.role)&&lvOf(u)>=7);
const pnSum=(n,u)=>({id:n.id,by:n.by,byName:n.byName,title:n.title,desc:n.desc,color:n.color,pinned:!!n.pinned,ts:n.ts,upd:n.upd||n.ts,nFiles:n.files.length,snippet:n.text.slice(0,200),mine:n.by==u.id});
const pnGet=(q,s)=>{const n=D.pnotes.find(x=>x.id==q.params.id);if(!n||!(n.by==q.u.id||pnAll(q.u))){E(s,'No existe',404);return null}return n};
const pnImgs=a=>(Array.isArray(a)?a:[]).filter(x=>typeof x==='string'&&x.length<=1.6e6&&IMG.test(x));
app.get('/api/pnotes',auth(3),(q,s)=>{const canAll=pnAll(q.u),all=canAll&&q.query.all==='1',w=String(q.query.q||'').toLowerCase();let a=D.pnotes.filter(n=>all||n.by==q.u.id);
const authors=all?Object.values(a.reduce((m,n)=>{(m[n.by]=m[n.by]||{id:n.by,name:n.byName,n:0}).n++;return m},{})):undefined;if(all&&q.query.by)a=a.filter(n=>n.by==q.query.by);if(w)a=a.filter(n=>`${n.title} ${n.desc} ${n.text} ${n.byName}`.toLowerCase().includes(w));
s.json({canAll,authors,notes:a.slice().sort((x,y)=>(y.pinned?1:0)-(x.pinned?1:0)||(y.upd||y.ts).localeCompare(x.upd||x.ts)).map(n=>pnSum(n,q.u))})});
app.get('/api/pnotes/:id',auth(3),(q,s)=>{const n=pnGet(q,s);if(!n)return;if(n.by!=q.u.id)L(q,'anotaciones','Anotación personal consultada',`Nº ${n.id} de ${n.byName}`);s.json({...n,files:undefined,nFiles:n.files.length,mine:n.by==q.u.id})});
app.get('/api/pnotes/:id/photo/:n',auth(3),(q,s)=>{const n=pnGet(q,s);if(!n)return;const src=n.files[+q.params.n];if(!src)return E(s,'No existe',404);s.json({src})});
// Las imágenes se piden una a una (no viajan dentro de la ficha). Al editar: keep = posiciones que se conservan, add = imágenes nuevas.
const pnBody=(b,old)=>{const g=(k,v)=>b[k]===undefined&&old?old[k]:v,title=String(b.title===undefined&&old?old.title:b.title||'').trim().slice(0,120);if(!title)return{e:'Escribe un título'};const add=Array.isArray(b.add)?b.add:[],ok=pnImgs(add);if(ok.length!==add.length)return{e:'Alguna imagen no es válida o es demasiado grande'};
const keep=old?[...new Set(Array.isArray(b.keep)?b.keep.map(Number):old.files.map((_,i)=>i))].filter(i=>old.files[i]):[],files=[...keep.map(i=>old.files[i]),...ok];if(files.length>12)return{e:'Máximo 12 imágenes por anotación'};if(files.reduce((t,x)=>t+x.length,0)>8e6)return{e:'Las imágenes ocupan demasiado'};
return{title,desc:g('desc',String(b.desc||'').trim().slice(0,300)),text:g('text',String(b.text||'').slice(0,20000)),files,color:g('color',PN_COLORS.includes(b.color)?b.color:'gris'),pinned:g('pinned',!!b.pinned)}};
app.post('/api/pnotes',auth(3),(q,s)=>{const r=pnBody(q.body,null);if(r.e)return E(s,r.e);const n={id:nid('pn'),by:q.u.id,byName:q.u.name,...r,ts:new Date().toISOString()};n.upd=n.ts;D.pnotes.push(n);L(q,'anotaciones','Anotación personal creada',`Nº ${n.id}`);saveAll();s.json({id:n.id})});
app.put('/api/pnotes/:id',auth(3),(q,s)=>{const n=pnGet(q,s);if(!n)return;if(n.by!=q.u.id)return E(s,'Solo su autor puede editar una anotación personal',403);const r=pnBody(q.body,n);if(r.e)return E(s,r.e);Object.assign(n,r,{upd:new Date().toISOString()});L(q,'anotaciones','Anotación personal editada',`Nº ${n.id}`);saveAll();s.json({})});
app.delete('/api/pnotes/:id',auth(3),(q,s)=>{const n=pnGet(q,s);if(!n)return;if(n.by!=q.u.id)return E(s,'Solo su autor puede eliminar una anotación personal',403);D.pnotes=D.pnotes.filter(x=>x!==n);L(q,'anotaciones','Anotación personal eliminada',`Nº ${n.id}`);saveAll();s.json({})});
// ---------- Notas informativas de aspirantes ----------
// Rango «Aspirante» (el más bajo): solo accede a esta zona y solo ve SUS notas. Coordinador o superior ve las de todos. La numeración es común a todos los aspirantes.
const anSum=n=>({id:n.id,by:n.by,byName:n.byName,when:n.when,ts:n.ts,event:n.event.slice(0,260),nFiles:n.files.length,cgi:n.cgi||null,fb:n.fb?n.fb.ts:null,fbNew:!!(n.fb&&!(n.fbSeen>=n.fb.ts))});
app.get('/api/aspirantes/notes',auth(),(q,s)=>{const all=q.lv>=3;if(!all&&q.u.role!=='Aspirante')return E(s,'Sin permisos',403);const w=String(q.query.q||'').toLowerCase();let a=D.anotes.filter(n=>all||n.by==q.u.id);
const authors=all?Object.values(a.reduce((m,n)=>{(m[n.by]=m[n.by]||{id:n.by,name:n.byName,n:0}).n++;return m},{})):undefined;if(q.query.by)a=a.filter(n=>n.by==q.query.by);if(w)a=a.filter(n=>`${n.id} ${n.event} ${n.byName}`.toLowerCase().includes(w));s.json({notes:a.slice().reverse().map(anSum),authors})});
// Comentario del mando (voluntario) en una nota de aspirante: lo ve el aspirante en la web externa. Vacío = se quita.
app.put('/api/aspirantes/notes/:id/fb',auth(3),(q,s)=>{const n=D.anotes.find(x=>x.id==q.params.id);if(!n)return E(s,'No existe',404);const x=String((q.body||{}).text||'').trim().slice(0,1500);if(x===((n.fb&&n.fb.text)||''))return s.json({fb:n.fb||null});if(x)n.fb={text:x,by:q.u.name,ts:new Date().toISOString()};else delete n.fb;L(q,'aspirantes',x?'Comentario en nota de aspirante':'Comentario de nota de aspirante quitado',`Nº ${n.id} · ${n.byName}`);saveAll();s.json({fb:n.fb||null})});
app.get('/api/aspirantes/notes/:id',auth(),(q,s)=>{const n=D.anotes.find(x=>x.id==q.params.id);if(!n||!(q.lv>=3||n.by==q.u.id))return E(s,'No existe',404);if(n.fb&&n.by==q.u.id&&!(n.fbSeen>=n.fb.ts)){n.fbSeen=new Date().toISOString();saveAll()}s.json(n)});
app.post('/api/aspirantes/notes',auth(),(q,s)=>{if(q.u.role!=='Aspirante')return E(s,'Solo los aspirantes envían notas de aspirante',403);const b=q.body,ev=String(b.event||'').trim().slice(0,20000);if(!b.when||!ev)return E(s,'Indica día/hora y suceso');
const files=(b.files||[]).filter(f=>IMG.test(f)).slice(0,12),n={id:nid('an'),by:q.u.id,byName:`${q.u.name}${q.u.plate?` (${q.u.plate})`:''}`,when:String(b.when).slice(0,40),event:ev,files,ts:new Date().toISOString()};
D.anotes.push(n);L(q,'aspirantes','Nota de aspirante creada',`Nº ${n.id} · ${files.length} archivo(s)`);saveAll();s.json({id:n.id})});
app.delete('/api/aspirantes/notes/:id',auth(5),(q,s)=>{const n=D.anotes.find(x=>x.id==q.params.id);if(!n)return E(s,'No existe',404);D.anotes=D.anotes.filter(x=>x!==n);L(q,'aspirantes','Nota de aspirante ELIMINADA',`Nº ${n.id} de ${n.byName}`);saveAll();s.json({})});

// ---------- Búsqueda global (solo muestra lo que el usuario puede ver) ----------
app.get('/api/search',auth(),(q,s)=>{const w=String(q.query.q||'').trim().toLowerCase().slice(0,60);if(w.length<2)return s.json({groups:[]});const u=q.u,has=(...a)=>a.join(' ').toLowerCase().includes(w),cut=t=>{t=String(t||'');const i=t.toLowerCase().indexOf(w),a=Math.max(0,i-40);return i<0?t.slice(0,110):(a?'…':'')+t.slice(a,a+110)};
const g=[],add=(k,label,rows)=>{if(rows.length)g.push({k,label,rows:rows.slice(0,8)})};
add('invs','Investigaciones',D.invs.filter(i=>vis(i,u)&&has(i.name,i.desc,nm(i.lead),i.org?i.org.name:'',...i.info.map(x=>x.k+' '+x.v+' '+(x.det||'')),...i.people.map(p=>p.name+' '+(p.alias||'')+' '+(p.dni||'')+' '+(p.cond||p.role||'')+' '+p.notes))).map(i=>{const di=i.info.find(x=>has(x.k,x.v,x.det||'')),pe=i.people.find(p=>has(p.name,p.alias||'',p.dni||'',p.cond||p.role||'',p.notes));return{id:i.id,title:i.name,sub:has(i.name,i.desc)?`${i.st||'Abierta'} · ${phOf(i)}`:di?`Dato · ${di.k}: ${di.v}`:pe?`Persona · ${pe.name}`:`Mando · ${nm(i.lead)}`}}));
if(q.lv>=1)add('notes','Notas informativas',D.notes.filter(n=>nOk(n,u)&&has(n.id,n.event,n.byName,n.invName||'')).reverse().map(n=>({id:n.id,title:`Nota Nº ${n.id} · ${n.byName}`,sub:cut(n.event),lvl:n.lvl||3})));
add('reports','Informes',D.reports.filter(r=>canR(r,u)&&has(r.id,r.context,r.byName,r.invName||'')).reverse().map(r=>({id:r.id,title:`Informe Nº ${r.id}${r.invName?' · '+r.invName:''}`,sub:cut(r.context),lvl:r.lvl||3})));
if(q.lv>=1){add('fichas','Base de datos',D.fichas.filter(f=>fVis(f,u)&&has(f.name,f.alias,f.dni||'',f.plate,f.op,f.notes)).reverse().map(f=>({id:f.id,title:`${f.type} · ${f.name}`,sub:f.alias||f.dni||f.plate||cut(f.notes)||f.op})));
add('plates','Placas CGI',D.users.filter(x=>staff(x)&&has(x.name,x.plate,x.discord)).map(x=>({id:x.id,title:`${x.name} · ${x.plate}`,sub:SP.includes(x.role)?`${x.role} · ${x.rank}`:x.role})));
 add('tips','Sospechas',D.susp.filter(t=>has(t.id,t.reason,t.desc,t.when,t.name,t.discord,t.roblox,t.plate,t.dni,...t.people.map(p=>[p.roblox,p.discord,p.dni,p.desc,p.weapon,p.fines,p.notes].join(' ')),...(t.adds||[]).map(a=>a.text))).reverse().map(t=>{const pp=t.people.find(p=>has(p.roblox,p.discord,p.dni,p.desc,p.notes));return{id:t.id,title:`Sospecha Nº ${t.id} · ${t.reason}`,sub:pp?`Sospechoso · ${pp.roblox||pp.discord||pp.dni}`:has(t.name,t.discord,t.roblox,t.dni)?`Informante · ${t.name}`:cut(t.desc)}}));
 add('tasks','Tareas',D.tasks.filter(t=>(q.lv>=3||t.to==u.id||t.by==u.id)&&has(t.title,t.desc||'',nm(t.to))).reverse().map(t=>({id:t.id,title:t.title,sub:`${t.st} · para ${nm(t.to)}`})));
 if(q.lv>=3)add('pnotes','Mis anotaciones personales',(D.pnotes||[]).filter(n=>n.by==u.id&&has(n.title||'',n.desc||'',n.text||'')).reverse().map(n=>({id:n.id,title:n.title||'Anotación',sub:n.desc||cut(n.text)})))}
if(q.lv>=3)add('anotes','Notas de aspirantes',D.anotes.filter(n=>has(n.id,n.event,n.byName)).reverse().map(n=>({id:n.id,title:`Nota de aspirante Nº ${n.id} · ${n.byName}`,sub:cut(n.event)})));
s.json({groups:g})});

// ---------- v3.2 · Seguridad: lo que el navegador permite detectar (Impr Pant, imprimir, copiar, guardar imagen/página, herramientas de desarrollador) queda en el registro
const SECT={printscreen:'Posible captura de pantalla (tecla Impr Pant)',print:'Intento de imprimir la página',copy:'Texto copiado de la web',saveimg:'Intento de guardar o copiar una imagen',save:'Intento de guardar la página',devtools:'Intento de abrir las herramientas de desarrollador',viewsrc:'Intento de ver el código fuente'},SECW=new Map();
app.post('/api/sec',auth(),(q,s)=>{const b=q.body||{},t=String(b.t||'');if(!SECT[t])return E(s,'Tipo no válido');const k=q.u.id+'|'+t,now=Date.now();if(now-(SECW.get(k)||0)<2000)return s.json({ok:true,dup:true});SECW.set(k,now);if(SECW.size>5000)SECW.clear();
const pg=String(b.page||'').replace(/[^\wáéíóúñÁÉÍÓÚÑ ·\-#º]/g,'').slice(0,60),det=String(b.det||'').replace(/\s+/g,' ').trim().slice(0,240);L(q,'seguridad',SECT[t],[pg&&`página: ${pg}`,det&&(t==='copy'?`texto: «${det}»`:det)].filter(Boolean).join(' · '));s.json({ok:true,ts:new Date(now).toISOString()})});

// ---------- v3.2 · Pantalla de inicio: tablón de la Dirección, avisos, mis tareas, últimas notas, mis informes y agentes en servicio ----------
const BOARD_LV=5; // Comisario General o superior (incluye Facciones Legales, Staff, DAO/SAO y desarrolladores)
app.get('/api/home',auth(),(q,s)=>{closeStale();refreshTasks();const u=q.u,now=Date.now(),lv=q.lv,b=D.settings.board||null,al=[],A=(k,n,label,go,red)=>{if(n>0)al.push({k,n,label,go,red:!!red})};
if(lv>=1){A('sp',D.susp.filter(t=>tipNew(t,u)).length,'sospecha(s) nueva(s) o con información añadida','tips');
 A('rev',D.reports.filter(r=>r.st==='En revisión'&&canR(r,u)&&rv(r,u)).length,'informe(s) esperando tu revisión','reports');
 A('ret',D.reports.filter(r=>own(r,u)&&r.st==='Devuelto').length,'informe(s) tuyo(s) devuelto(s) para corregir','reports',1);
 A('pdf',D.reports.filter(r=>own(r,u)&&(r.st||'Validado')==='Validado'&&!r.pdf).length,'informe(s) validado(s) sin el PDF adjunto','reports',1);
 A('miss',D.tasks.filter(t=>t.to==u.id&&t.st==='No completada').length,'tarea(s) tuya(s) no completada(s) a tiempo','activity',1)}
if(lv>=3){A('late',D.susp.filter(t=>!t.team.length&&!['Completada','Archivada'].includes(t.st)&&now-Date.parse(t.ts)>3*864e5).length,'sospecha(s) sin investigador desde hace más de 3 días','tips',1);
 A('codes',D.ecodes.filter(c=>cSt(c)==='pendiente'&&Date.parse(c.exp)-now<864e5).length,'código(s) de sospecha que caducan en menos de 24 h','tips');
 A('asp',D.anotes.filter(n=>now-Date.parse(n.ts)<864e5).length,'nota(s) de aspirante en las últimas 24 h','aspirantes');
 A('tlate',D.tasks.filter(t=>t.st==='Pendiente'&&t.due&&Date.parse(t.due)<now).length,'tarea(s) del equipo con el plazo vencido','activity',1)}
const tasks=D.tasks.filter(t=>t.to==u.id&&t.st==='Pendiente').sort((a,c)=>(a.due?Date.parse(a.due):9e15)-(c.due?Date.parse(c.due):9e15)).slice(0,8).map(t=>({id:t.id,title:t.title,pr:t.pr,due:t.due||null,st:t.st,desc:String(t.desc||'').slice(0,160),byName:t.byName||nm(t.by)}));
const notes=lv>=1?D.notes.filter(n=>nOk(n,u)).slice(-5).reverse().map(n=>({id:n.id,byName:n.byName,ts:n.ts,when:n.when,lvl:n.lvl||3,event:String(n.event||'').slice(0,140)})):[];
const reps=D.reports.filter(r=>own(r,u)).slice(-6).reverse().map(r=>({id:r.id,doc:r.doc||'',context:String(r.context||'').slice(0,120),st:r.st||'Validado',ts:r.ts,lvl:r.lvl||3,pdf:!!r.pdf}));
const duty=lv>=1?D.shifts.filter(x=>!x.end).map(x=>{const v=D.users.find(y=>y.id==x.uid);return v?{name:v.name,plate:v.plate||'',rank:SP.includes(v.role)?(v.rank||v.role):v.role,start:x.start}:null}).filter(Boolean).sort((a,c)=>a.start<c.start?-1:1):[];
s.json({board:b,canBoard:lv>=BOARD_LV,alerts:al,tasks,notes,reports:reps,duty,canCodes:lv>=3})});
app.put('/api/board',auth(BOARD_LV),(q,s)=>{const t=String((q.body||{}).text||'').trim().slice(0,2000);const o=D.settings.board;if(t===((o&&o.text)||''))return s.json({board:o||null});
if(t)D.settings.board={text:t,by:q.u.name,role:SP.includes(q.u.role)&&q.u.rank?q.u.rank:q.u.role,ts:new Date().toISOString()};else delete D.settings.board;
L(q,'usuarios',t?'Tablón de la Dirección actualizado':'Tablón de la Dirección vaciado',t.slice(0,200));saveAll();s.json({board:D.settings.board||null})});

// ---------- v3.0 · Web externa: sospechas con código de un solo uso y cuentas de aspirante ----------
// La web externa (otro Worker) NO guarda datos: reenvía aquí con la clave secreta EXT_KEY (cabecera x-ext-key) y la IP real del visitante (x-client-ip).
// Todo vive en esta base de datos: colecciones «ecodes» (códigos), «susp» (sospechas), «anotes» (notas de aspirante) y los usuarios con rango Aspirante.
const ext=fn=>(q,s)=>{if(!EXTK)return E(s,'La web externa no está configurada en la CGI (falta el secreto EXT_KEY)',503);if(!extOk(q))return E(s,'No autorizado',403);fn(q,s)};
const TIP_REASONS=['Actividad criminal sospechosa','Posible corrupción o abuso de autoridad','Filtración de información o infiltración','Comportamiento sospechoso de un agente','Otro motivo'],TIP_ST=['Nueva','En revisión','Investigando','Completada','Archivada'];
const PUBST={Nueva:'Recibida','En revisión':'Recibida · en revisión',Investigando:'Se está investigando',Completada:'Completada',Archivada:'Archivada'},TFMAX=7,TAMAX=10,TCAP=9e6;
const tf=(v,n)=>String(v==null?'':v).trim().slice(0,n),isI=x=>typeof x==='string'&&x.length<=1.6e6&&IMG.test(x);
// Comparación flexible: sin mayúsculas, tildes ni signos. El nombre IC puede cambiar, así que solo se exige que las palabras de uno estén en el otro.
const nz=v=>String(v||'').normalize('NFD').replace(/[̀-ͯ]/g,'').toLowerCase().replace(/[^a-z0-9]+/g,' ').trim(),nk=v=>nz(v).replace(/ /g,''),dcN=v=>nk(String(v||'').replace(/^@/,'').replace(/#\d{4}$/,''));
const nameOk=(a,b)=>{const x=nz(a).split(' ').filter(Boolean),y=nz(b).split(' ').filter(Boolean);if(!x.length||!y.length)return false;const[sm,lg]=x.length<=y.length?[x,y]:[y,x];return sm.every(w=>lg.includes(w))};
const cmpF=(f,cd)=>({discord:dcN(f.discord)===dcN(cd.discord),plate:nk(f.plate)===nk(cd.plate),dni:nk(f.dni)===nk(cd.dni),name:nameOk(f.name,cd.name)});
// Códigos: 10 caracteres sin ambigüedades (sin 0/O/1/I/L). Solo se guarda su huella (SHA-256): se muestran UNA vez al crearlos.
const CA='23456789ABCDEFGHJKLMNPQRSTUVWXYZ',cNorm=v=>String(v||'').toUpperCase().replace(/[^A-Z0-9]/g,''),cHash=v=>C.createHash('sha256').update('cgi-code|'+cNorm(v)).digest('hex');
const newCode=()=>{let c='';for(const x of C.randomBytes(10))c+=CA[x%32];return c.slice(0,5)+'-'+c.slice(5)};
const cSt=c=>c.st==='revocado'?'revocado':c.st==='usado'?'usado':Date.parse(c.exp)<Date.now()?'caducado':'pendiente';
// 3 intentos con un código incorrecto; al tercer fallo, 15 minutos sin poder probar más (por IP; la IP real nunca se guarda)
const CAT=new Map(),CMAX=3,CLOCK=15*6e4,catKey=q=>ip(q)||'anon';
const catWait=q=>{const f=CAT.get(catKey(q));return f&&f.n>=CMAX&&Date.now()-f.t<CLOCK?Math.ceil((CLOCK-(Date.now()-f.t))/6e4):0};
const catFail=q=>{const k=catKey(q),f=CAT.get(k),now=Date.now(),n=f&&now-f.t<CLOCK?f.n+1:1;CAT.set(k,{n,t:now});if(CAT.size>5000)for(const[x,v]of CAT)if(now-v.t>=CLOCK)CAT.delete(x);return n};
const findCode=(q,s,raw)=>{const w=catWait(q);if(w){E(s,`Demasiados intentos con códigos incorrectos. Inténtalo de nuevo en ${w} minuto(s).`,429);return null}
const c=cNorm(raw).length>=8?D.ecodes.find(x=>x.h===cHash(raw)):null;
if(!c){const n=catFail(q);E(s,n>=CMAX?`Código incorrecto. Has agotado los ${CMAX} intentos: espera ${CLOCK/6e4} minutos.`:`Código incorrecto. Te ${CMAX-n===1?'queda 1 intento':'quedan '+(CMAX-n)+' intentos'}.`,n>=CMAX?429:404);return null}
CAT.delete(catKey(q));q.lu='código '+c.tail;return c};
// Salida para quien hizo la sospecha: solo su estado, el mensaje de la CGI y lo que él mismo envió (nunca investigadores ni comentarios internos)
const pubOut=t=>({num:t.id,ts:t.ts,state:PUBST[t.st]||t.st,done:t.st==='Completada',closed:t.st==='Completada'||t.st==='Archivada',investigating:t.st==='Investigando',msg:t.msg||'',msgTs:t.msgTs||null,canAdd:!['Completada','Archivada'].includes(t.st)&&t.adds.length<TAMAX,left:Math.max(0,TAMAX-t.adds.length),reason:t.reason,when:t.when,desc:t.desc,nFiles:t.files.length,nPeople:t.people.length,adds:t.adds.map(a=>({ts:a.ts,text:a.text,nFiles:a.files.length}))});
const tipOf=c=>D.susp.find(x=>x.id===c.sp);
// Historial interno de cada sospecha (el informante no lo ve) y cambios de estado que sí ve el informante
const tH=(t,by,act)=>{(t.hist||(t.hist=[])).push({ts:new Date().toISOString(),by,act});if(t.hist.length>300)t.hist.splice(0,t.hist.length-300)};
const setSt=(t,ns)=>{if(t.st===ns)return;if(PUBST[t.st]!==PUBST[ns])t.stPubTs=new Date().toISOString();t.st=ns};
// Novedades desde la última vez que el informante entró con su código (mensaje nuevo o cambio de estado)
const pubSeen=t=>{const v=t.infSeen||t.ts,o={msg:!!(t.msg&&t.msgTs&&t.msgTs>v),state:!!(t.stPubTs&&t.stPubTs>v)};t.infSeen=new Date().toISOString();saveAll();return o};
app.get('/api/ext/susp/config',ext((q,s)=>s.json({reasons:TIP_REASONS,maxFiles:TFMAX,maxAdds:TAMAX})));
app.post('/api/ext/susp/check',ext((q,s)=>{const c=findCode(q,s,(q.body||{}).code);if(!c)return;const st=cSt(c);
if(st==='revocado')return E(s,'Este código ha sido revocado. Pide uno nuevo a la CGI.',403);
if(st==='usado'){const t=tipOf(c);return t?s.json({mode:'status',...pubOut(t),news:pubSeen(t)}):E(s,'No se encuentra la sospecha de este código',404)}
if(st==='caducado')return E(s,'Este código ha caducado. Pide uno nuevo a la CGI.',410);
s.json({mode:'form',reasons:TIP_REASONS,maxFiles:TFMAX,exp:c.exp,draft:c.draft||null})}));
// Borrador: quien tiene el código puede guardar el formulario a medias y seguir otro día con el mismo código (se borra al enviar o al revocar el código)
app.post('/api/ext/susp/draft',ext((q,s)=>{const b=q.body||{};const c=findCode(q,s,b.code);if(!c)return;const st=cSt(c);if(st!=='pendiente')return E(s,st==='usado'?'Este código ya se ha usado.':st==='caducado'?'Este código ha caducado. Pide uno nuevo a la CGI.':'Este código ha sido revocado.',st==='usado'?409:410);
if(b.clear){delete c.draft;saveAll();return s.json({ok:true})}const d=b.draft||{},fl=Array.isArray(d.files)?d.files.slice(0,TFMAX):[];if(!fl.every(isI))return E(s,'Alguna foto no es válida o es demasiado grande');
const people=(Array.isArray(d.people)?d.people:[]).slice(0,10).map(p=>({roblox:tf(p&&p.roblox,60),discord:tf(p&&p.discord,60),dni:tf(p&&p.dni,30),dniPhoto:p&&p.dniPhoto&&isI(p.dniPhoto)?p.dniPhoto:'',desc:tf(p&&p.desc,1000),weapon:tf(p&&p.weapon,200),fines:tf(p&&p.fines,300),notes:tf(p&&p.notes,1000)}));
if(fl.reduce((t,x)=>t+x.length,0)+people.reduce((t,p)=>t+p.dniPhoto.length,0)>TCAP)return E(s,'Las fotos ocupan demasiado');
c.draft={discord:tf(d.discord,60),roblox:tf(d.roblox,60),plate:tf(d.plate,20),name:tf(d.name,80),dni:tf(d.dni,30),rank:tf(d.rank,40),reason:tf(d.reason,80),when:tf(d.when,200),desc:tf(d.desc,4000),files:fl,people,ts:new Date().toISOString()};
L(q,'sospechas','Borrador de sospecha guardado',`código …${c.tail} · ${fl.length} foto(s) · ${people.length} sospechoso(s)`);saveAll();s.json({ok:true,ts:c.draft.ts})}));
app.post('/api/ext/susp/new',ext((q,s)=>{const b=q.body||{};if(b.web)return s.json({ok:true,num:0});const c=findCode(q,s,b.code);if(!c)return;const st=cSt(c);
if(st!=='pendiente')return E(s,st==='usado'?'Este código ya se ha usado: entra con él para ver el estado de tu sospecha.':st==='caducado'?'Este código ha caducado. Pide uno nuevo a la CGI.':'Este código ha sido revocado.',st==='usado'?409:410);
const now=Date.now();if(D.susp.filter(t=>now-Date.parse(t.ts)<864e5).length>=200)return E(s,'El servicio está saturado. Inténtalo de nuevo más tarde.',429);
const f={discord:tf(b.discord,60),roblox:tf(b.roblox,60),plate:tf(b.plate,20),name:tf(b.name,80),dni:tf(b.dni,30),rank:tf(b.rank,40)},reason=tf(b.reason,80),when=tf(b.when,200),desc=tf(b.desc,4000);
if(f.discord.length<2)return E(s,'Indica tu usuario de Discord');if(f.roblox.length<2)return E(s,'Indica tu usuario de Roblox');if(!f.plate)return E(s,'Indica tu número de placa');if(f.name.length<2)return E(s,'Indica tu nombre IC');if(!f.dni)return E(s,'Indica tu DNI');if(!f.rank)return E(s,'Indica tu rango');
if(!TIP_REASONS.includes(reason))return E(s,'Selecciona el motivo del informe');if(desc.length<10)return E(s,'Describe qué has observado (mínimo 10 caracteres)');
const fl=Array.isArray(b.files)?b.files:[];if(fl.length>TFMAX)return E(s,`Máximo ${TFMAX} fotos`);if(!fl.every(isI))return E(s,'Alguna foto no es válida o es demasiado grande');
const people=(Array.isArray(b.people)?b.people:[]).slice(0,10).map(p=>({roblox:tf(p&&p.roblox,60),discord:tf(p&&p.discord,60),dni:tf(p&&p.dni,30),dniPhoto:p&&p.dniPhoto?p.dniPhoto:'',desc:tf(p&&p.desc,1000),weapon:tf(p&&p.weapon,200),fines:tf(p&&p.fines,300),notes:tf(p&&p.notes,1000)})).filter(p=>p.roblox||p.discord||p.dni||p.dniPhoto||p.desc||p.weapon||p.fines||p.notes);
if(people.some(p=>p.dniPhoto&&!isI(p.dniPhoto)))return E(s,'Alguna foto del DNI no es válida o es demasiado grande');
if(fl.reduce((t,x)=>t+x.length,0)+people.reduce((t,p)=>t+p.dniPhoto.length,0)>TCAP)return E(s,'Las fotos ocupan demasiado');
const cd={discord:c.discord,plate:c.plate,name:c.name,dni:c.dni},t={id:nid('sp'),ts:new Date(now).toISOString(),st:'Nueva',ec:c.id,tail:c.tail,cd,...f,reason,when,desc,files:fl,people,adds:[],msg:'',flags:cmpF(f,cd),team:[],comments:[],seen:{},infSeen:new Date(now).toISOString(),hist:[{ts:new Date(now).toISOString(),by:'Informante',act:'Sospecha recibida desde la web externa'}]};
D.susp.push(t);c.st='usado';c.usedTs=t.ts;c.sp=t.id;delete c.draft;L(q,'sospechas','Sospecha recibida',`Nº ${t.id} · ${reason}`);saveAll();s.json({ok:true,num:t.id})}));
app.post('/api/ext/susp/status',ext((q,s)=>{const c=findCode(q,s,(q.body||{}).code);if(!c)return;if(c.st==='revocado')return E(s,'Este código ha sido revocado.',403);const t=c.st==='usado'?tipOf(c):null;if(!t)return E(s,'Con este código todavía no se ha enviado ninguna sospecha',404);s.json({...pubOut(t),news:pubSeen(t)})}));
app.post('/api/ext/susp/add',ext((q,s)=>{const b=q.body||{};const c=findCode(q,s,b.code);if(!c)return;if(c.st==='revocado')return E(s,'Este código ha sido revocado.',403);const t=c.st==='usado'?tipOf(c):null;if(!t)return E(s,'Con este código todavía no se ha enviado ninguna sospecha',404);
if(['Completada','Archivada'].includes(t.st))return E(s,'Esta sospecha ya está cerrada y no admite más información',409);if(t.adds.length>=TAMAX)return E(s,`Has llegado al máximo de ${TAMAX} aportaciones`,409);
const text=tf(b.text,3000),fl=Array.isArray(b.files)?b.files:[];if(text.length<3)return E(s,'Escribe la información que quieres añadir');if(fl.length>TFMAX)return E(s,`Máximo ${TFMAX} fotos`);if(!fl.every(isI)||fl.reduce((n,x)=>n+x.length,0)>TCAP)return E(s,'Alguna foto no es válida o es demasiado grande');
t.adds.push({ts:new Date().toISOString(),text,files:fl});tH(t,'Informante',`Añade información (aportación ${t.adds.length}${fl.length?', '+fl.length+' foto(s)':''})`);t.infSeen=new Date().toISOString();L(q,'sospechas','Sospecha actualizada',`Nº ${t.id} · aportación ${t.adds.length} (${fl.length} foto(s))`);saveAll();s.json(pubOut(t))}));
// Gestión dentro de la CGI. Desde Alumno todos ven TODAS las sospechas; quien investiga (o un Coordinador o superior) cambia el estado, comenta y escribe al informante.
// Un Coordinador o superior asigna investigadores y vincula la sospecha a una investigación. Borrar: Comisario General o superior.
const tipTeam=t=>(t.team||[]).map(id=>{const u=D.users.find(x=>x.id==id);return u?{id:u.id,name:u.name,plate:u.plate,rank:SP.includes(u.role)?u.rank:u.role}:null}).filter(Boolean);
const tipNew=(t,u)=>{const v=(t.seen||{})[u.id];return v===undefined||v<t.adds.length};
const tipSum=(t,u)=>({id:t.id,ts:t.ts,st:t.st,reason:t.reason,discord:t.discord,roblox:t.roblox,plate:t.plate,name:t.name,dni:t.dni,rank:t.rank,nFiles:t.files.length,nPeople:t.people.length,nAdds:t.adds.length,nComments:(t.comments||[]).length,team:tipTeam(t),mine:(t.team||[]).includes(u.id),unseen:tipNew(t,u),warn:!(t.flags.discord&&t.flags.plate&&t.flags.dni),link:t.link?{inv:t.link.inv,invName:t.link.invName}:null});
const tipWork=(t,u)=>lvOf(u)>=3||(t.team||[]).includes(u.id);
const tipGet=(q,s)=>{const t=D.susp.find(x=>x.id==q.params.id);if(!t)E(s,'No existe',404);return t};
app.get('/api/tips',auth(1),(q,s)=>{const st=q.query.st;s.json(D.susp.filter(t=>!st||t.st===st).slice().reverse().map(t=>tipSum(t,q.u)))});
app.get('/api/tips/:id',auth(1),(q,s)=>{const t=tipGet(q,s);if(!t)return;if(tipNew(t,q.u)){if((t.seen||{})[q.u.id]===undefined)tH(t,q.u.name,'La abre por primera vez');(t.seen||(t.seen={}))[q.u.id]=t.adds.length;saveAll()}
s.json({id:t.id,ts:t.ts,st:t.st,reason:t.reason,discord:t.discord,roblox:t.roblox,plate:t.plate,name:t.name,dni:t.dni,rank:t.rank,when:t.when,desc:t.desc,cd:t.cd,flags:t.flags,tail:t.tail,nFiles:t.files.length,people:t.people.map(p=>({...p,dniPhoto:undefined,hasDni:!!p.dniPhoto})),adds:t.adds.map(a=>({ts:a.ts,text:a.text,nFiles:a.files.length})),msg:t.msg||'',msgTs:t.msgTs||null,msgBy:t.msgBy||'',
team:tipTeam(t),mine:(t.team||[]).includes(q.u.id),comments:t.comments||[],canWork:tipWork(t,q.u),canJoin:staff(q.u),canManage:q.lv>=3,canDelete:q.lv>=5,link:t.link||null,states:TIP_ST,hist:(t.hist||[]).slice().reverse()})});
// Imágenes bajo demanda (el detalle solo lleva los números)
// Registro de PDF generados (el PDF se monta en el navegador)
app.post('/api/tips/:id/pdflog',auth(1),(q,s)=>{const t=tipGet(q,s);if(!t)return;tH(t,q.u.name,'Genera el PDF de la sospecha');L(q,'sospechas','PDF de sospecha generado',`Nº ${t.id}`);saveAll();s.json({})});
app.post('/api/asp/accounts/:id/pdflog',auth(3),(q,s)=>{const u=D.users.find(x=>x.id==q.params.id&&x.role==='Aspirante');if(!u)return E(s,'No existe',404);L(q,'aspirantes','Expediente de aspirante generado (PDF)',u.name);s.json({})});
app.get('/api/tips/:id/file/:n',auth(1),(q,s)=>{const t=tipGet(q,s);if(!t)return;const f=t.files[+q.params.n];f?s.json({src:f}):E(s,'No existe',404)});
app.get('/api/tips/:id/person/:k',auth(1),(q,s)=>{const t=tipGet(q,s);if(!t)return;const p=t.people[+q.params.k];p&&p.dniPhoto?s.json({src:p.dniPhoto}):E(s,'No existe',404)});
app.get('/api/tips/:id/add/:j/file/:n',auth(1),(q,s)=>{const t=tipGet(q,s);if(!t)return;const a=t.adds[+q.params.j],f=a&&a.files[+q.params.n];f?s.json({src:f}):E(s,'No existe',404)});
app.put('/api/tips/:id',auth(1),(q,s)=>{const t=tipGet(q,s);if(!t)return;if(!tipWork(t,q.u))return E(s,'Solo quien investiga la sospecha (o un Coordinador o superior) puede cambiar el estado',403);if(!TIP_ST.includes(q.body.st))return E(s,'Estado no válido');if(t.st!==q.body.st){const o=t.st;setSt(t,q.body.st);tH(t,q.u.name,`Cambia el estado: ${o} → ${t.st}`);L(q,'sospechas','Sospecha: estado cambiado',`Nº ${t.id}: ${o} → ${t.st}`)}saveAll();s.json({})});
app.put('/api/tips/:id/msg',auth(1),(q,s)=>{const t=tipGet(q,s);if(!t)return;if(!tipWork(t,q.u))return E(s,'Solo quien investiga la sospecha (o un Coordinador o superior) puede escribir al informante',403);const m=String(q.body.msg||'').trim().slice(0,1000);if(m===(t.msg||''))return s.json({});t.msg=m;t.msgTs=new Date().toISOString();t.msgBy=q.u.name;tH(t,q.u.name,m?'Escribe un mensaje para el informante':'Borra el mensaje para el informante');L(q,'sospechas','Sospecha: mensaje para el informante',`Nº ${t.id}${m?'':' (borrado)'}`);saveAll();s.json({})});
app.post('/api/tips/:id/comment',auth(1),(q,s)=>{const t=tipGet(q,s);if(!t)return;if(!tipWork(t,q.u))return E(s,'Solo quien investiga la sospecha (o un Coordinador o superior) puede comentar',403);const x=String(q.body.text||'').trim().slice(0,1000);if(!x)return E(s,'Escribe el comentario');(t.comments||(t.comments=[])).push({ts:new Date().toISOString(),by:q.u.name,text:x});tH(t,q.u.name,'Añade un comentario interno');L(q,'sospechas','Sospecha: comentario añadido',`Nº ${t.id}`);saveAll();s.json({})});
app.post('/api/tips/:id/join',auth(1),(q,s)=>{const t=tipGet(q,s);if(!t)return;if(!staff(q.u))return E(s,'Necesitas un rango CGI para investigar',403);t.team=t.team||[];if(t.team.includes(q.u.id))return s.json({});t.team.push(q.u.id);tH(t,q.u.name,'Se asigna como investigador/a');if(t.st==='Nueva'||t.st==='En revisión')setSt(t,'Investigando');L(q,'sospechas','Sospecha: investigador asignado',`Nº ${t.id}: ${q.u.name} se asigna como investigador/a`);saveAll();s.json({})});
app.post('/api/tips/:id/leave',auth(1),(q,s)=>{const t=tipGet(q,s);if(!t)return;if(!(t.team||[]).includes(q.u.id))return s.json({});t.team=t.team.filter(x=>x!=q.u.id);tH(t,q.u.name,'Deja de investigar');L(q,'sospechas','Sospecha: investigador retirado',`Nº ${t.id}: ${q.u.name} deja de investigar`);saveAll();s.json({})});
app.put('/api/tips/:id/team',auth(3),(q,s)=>{const t=tipGet(q,s);if(!t)return;const ids=okIds(q.body.users).filter(id=>staff(D.users.find(u=>u.id==id)));t.team=ids;tH(t,q.u.name,`Asigna el equipo: ${ids.map(nm).join(', ')||'nadie'}`);if(ids.length&&(t.st==='Nueva'||t.st==='En revisión'))setSt(t,'Investigando');L(q,'sospechas','Sospecha: equipo de investigación modificado',`Nº ${t.id}: ${ids.map(nm).join(', ')||'nadie'}`);saveAll();s.json({})});
app.delete('/api/tips/:id',auth(5),(q,s)=>{const t=tipGet(q,s);if(!t)return;D.susp=D.susp.filter(x=>x!==t);L(q,'sospechas','Sospecha ELIMINADA',`Nº ${t.id} · ${t.reason}`);saveAll();s.json({})});
// Pasar la sospecha a una investigación: el texto, el motivo y las imágenes van a «Datos» (como dato sin confirmar) y cada sospechoso a «Personas» (condición «Sospechoso»)
app.post('/api/tips/:id/link',auth(1),(q,s)=>{const t=tipGet(q,s);if(!t)return;if(!tipWork(t,q.u))return E(s,'Solo quien investiga la sospecha (o un Coordinador o superior) puede pasarla a una investigación',403);
if(t.link)return E(s,`Esta sospecha ya está vinculada a «${t.link.invName}»`);const i=D.invs.find(x=>x.id==q.body.inv);if(!i||!vis(i,q.u)||!ed(i,q.u))return E(s,'Elige una investigación en la que puedas añadir datos y personas');
const now=new Date().toISOString(),all=[...t.files,...t.adds.flatMap(a=>a.files)],asP=q.body.people!==false;
const det=[`Motivo: ${t.reason}`,t.when?`Fecha y lugar: ${t.when}`:'',`Descripción: ${t.desc}`,...t.adds.map((a,k)=>`Información añadida ${k+1} (${a.ts.slice(0,10)}): ${a.text}`)].filter(Boolean).join('\n').slice(0,3000);
const dato={id:rid(),k:`Sospecha Nº ${t.id} · ${t.reason}`.slice(0,80),v:`Recibida el ${t.ts.slice(0,10)}`,det,src:`Sospecha Nº ${t.id} (web externa)`,date:t.ts.slice(0,10),rel:'Sin confirmar',...(all.length?{imgs:all.slice(0,DIMAX)}:{}),by:q.u.name,ts:now};i.info.push(dato);
const ids=[];let merged=0;if(asP)t.people.forEach((p,k)=>{const ex=p.dni&&i.people.find(x=>x.dni&&nk(x.dni)===nk(p.dni));if(ex){const add=[`[Sospecha Nº ${t.id}]`,p.roblox&&`Roblox: ${p.roblox}`,p.discord&&`Discord: ${p.discord}`,p.desc,p.weapon&&`Arma: ${p.weapon}`,p.fines&&`Multas: ${p.fines}`,p.notes].filter(Boolean).join(' · ');ex.notes=((ex.notes?ex.notes+'\n':'')+add).slice(0,1500);if(p.dniPhoto&&!(ex.files||[]).includes(p.dniPhoto)&&(ex.files||[]).length<12)(ex.files||(ex.files=[])).push(p.dniPhoto);if(!ids.includes(ex.id))ids.push(ex.id);merged++;return}const name=(p.roblox||p.discord||`Sospechoso ${k+1}`).slice(0,80),notes=[p.desc,p.weapon&&`Arma: ${p.weapon}`,p.fines&&`Multas: ${p.fines}`,p.notes,p.roblox&&p.discord?`Discord: ${p.discord}`:''].filter(Boolean).join('\n').slice(0,1500),id=rid();
i.people.push({id,name,alias:p.roblox&&p.discord?p.discord.slice(0,80):'',dni:p.dni.slice(0,20),cond:'Sospechoso',role:'Sospechoso',rank:'',notes,files:p.dniPhoto?[p.dniPhoto]:[],photos:[],by:q.u.name,ts:now});ids.push(id)});
t.link={inv:i.id,invName:i.name,dato:dato.id,people:ids,ts:now,by:q.u.name};tH(t,q.u.name,`La pasa a la investigación «${i.name}»`);if(t.st==='Nueva'||t.st==='En revisión')setSt(t,'Investigando');
L(q,'sospechas','Sospecha vinculada a una investigación',`Nº ${t.id} → ${i.name}: 1 dato y ${ids.length} persona(s)${merged?` (${merged} ya existían y se completaron)`:''}`,i.id);saveAll();s.json({inv:i.id,invName:i.name,people:ids.length-merged,merged,imgs:Math.min(DIMAX,all.length),leftOut:Math.max(0,all.length-DIMAX)})});
// Códigos de un solo uso (Coordinador o superior). Cada código va ligado a una persona: usuario de Discord, nº de placa, nombre IC y DNI.
const expOf=b=>{const t=b.until?Date.parse(b.until):Date.now()+(+b.hours||0)*36e5;return t>Date.now()+3e5&&t<Date.now()+400*864e5?new Date(t).toISOString():null};
const cOut=c=>({id:c.id,tail:c.tail,discord:c.discord,plate:c.plate,name:c.name,dni:c.dni,byName:c.byName,ts:c.ts,exp:c.exp,st:cSt(c),usedTs:c.usedTs||null,sp:c.sp||null,revBy:c.revBy||'',revTs:c.revTs||null,draft:c.draft?c.draft.ts:null});
app.get('/api/tcodes',auth(3),(q,s)=>s.json({ext:!!EXTK,codes:D.ecodes.slice().reverse().map(cOut)}));
app.post('/api/tcodes',auth(3),(q,s)=>{const b=q.body||{},f={discord:tf(b.discord,60),plate:tf(b.plate,20),name:tf(b.name,80),dni:tf(b.dni,30)};
if(f.discord.length<2||!f.plate||f.name.length<2||!f.dni)return E(s,'Indica el usuario de Discord, el número de placa, el nombre IC y el DNI de la persona');const exp=expOf(b);if(!exp)return E(s,'Elige cuándo caduca el código (entre 5 minutos y 400 días desde ahora)');
let code;do code=newCode();while(D.ecodes.some(x=>x.h===cHash(code)));const c={id:nid('ec'),h:cHash(code),tail:cNorm(code).slice(-3),...f,by:q.u.id,byName:q.u.name,ts:new Date().toISOString(),exp,st:'pendiente'};D.ecodes.push(c);
L(q,'sospechas','Código de sospecha creado',`…${c.tail} · ${f.name} (${f.discord}, placa ${f.plate}) · caduca ${exp.slice(0,16).replace('T',' ')} UTC`);saveAll();s.json({code,c:cOut(c)})});
app.post('/api/tcodes/:id/revoke',auth(3),(q,s)=>{const c=D.ecodes.find(x=>x.id==q.params.id);if(!c)return E(s,'No existe',404);if(c.st==='revocado')return s.json(cOut(c));c.st='revocado';delete c.draft;c.revBy=q.u.name;c.revTs=new Date().toISOString();L(q,'sospechas','Código de sospecha REVOCADO',`…${c.tail} · ${c.name}${c.sp?' · sospecha Nº '+c.sp:''}`);saveAll();s.json(cOut(c))});
app.delete('/api/tcodes/:id',auth(3),(q,s)=>{const c=D.ecodes.find(x=>x.id==q.params.id);if(!c)return E(s,'No existe',404);if(c.st==='usado'||c.sp)return E(s,'Un código ya usado no se puede borrar (está ligado a una sospecha). Puedes revocarlo.');D.ecodes=D.ecodes.filter(x=>x!==c);L(q,'sospechas','Código de sospecha eliminado',`…${c.tail} · ${c.name}`);saveAll();s.json({})});
// ----- Aspirantes: entran SOLO por la web externa, con usuario y contraseña. Las cuentas y las notas se gestionan aquí (Coordinador o superior). -----
app.post('/api/ext/a/login',ext((q,s)=>{const{u,p}=q.body||{},x=D.users.find(a=>a.user.toLowerCase()===String(u||'').toLowerCase()),k='a|'+ip(q),f=FL.get(k)||{n:0,t:0},rec=Date.now()-f.t<6e5;q.lu=String(u||'').slice(0,40);
if(f.n>=8&&rec){L(q,'auth','Inicio de sesión BLOQUEADO','Web de aspirantes: demasiados intentos fallidos');return E(s,'Demasiados intentos. Espera 10 minutos.',429)}
const rv=!!x&&DEVM.includes(x.role); // Desarrollador / Co-Desarrollador pueden entrar en la web externa para revisarla
if(!x||!(x.role==='Aspirante'||rv)||!chk(String(p||''),x)){FL.set(k,{n:(rec?f.n:0)+1,t:Date.now()});L(q,'auth','Intento de inicio de sesión FALLIDO','Web de aspirantes');return E(s,'Usuario o contraseña incorrectos',401)}
FL.delete(k);if(x.susp){L(q,'auth','Intento de acceso con cuenta SUSPENDIDA','Web de aspirantes');return E(s,'Cuenta suspendida. Contacta con el mando.',403)}
const tk=C.randomBytes(24).toString('hex');S.set(tk,{id:x.id,t:Date.now(),at:Date.now(),ua:String(q.headers['user-agent']||'').slice(0,200),ip:ipx(ip(q)),dm:rv});q.u=x;L(q,'auth','Inicio de sesión correcto',rv?'Web externa · revisión de desarrollador':'Web de aspirantes');s.json({tk,me:{...meOf(x,rv),review:rv}})}));
const tmpPass=()=>{const A='abcdefghijkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789';let p='';for(const x of C.randomBytes(10))p+=A[x%A.length];return p};
const aspOut=u=>{const n=D.anotes.filter(x=>x.by==u.id);return{id:u.id,user:u.user,name:u.name,plate:u.plate,discord:u.discord,susp:!!u.susp,must:!!u.mustChange,ts:u.ts||null,nNotes:n.length,last:n.length?n[n.length-1].ts:null}};
const aspGet=(q,s)=>{const u=D.users.find(x=>x.id==q.params.id&&x.role==='Aspirante');if(!u)E(s,'No existe esa cuenta de aspirante',404);return u};
app.get('/api/asp/accounts',auth(3),(q,s)=>s.json({ext:!!EXTK,accounts:D.users.filter(u=>u.role==='Aspirante').map(aspOut)}));
app.post('/api/asp/accounts',auth(3),(q,s)=>{const b=q.body||{},user=tf(b.user,30),name=tf(b.name,80);if(!/^[A-Za-z0-9._-]{3,30}$/.test(user))return E(s,'El usuario debe tener entre 3 y 30 caracteres (letras, números, punto, guion o guion bajo)');if(name.length<2)return E(s,'Indica el nombre completo');
if(D.users.some(x=>x.user.toLowerCase()==user.toLowerCase()))return E(s,'Ese usuario ya existe');const pass=tmpPass(),u={id:++D.seq.u,user,...hash(pass),mustChange:true,ts:new Date().toISOString(),discord:tf(b.discord,60),role:'Aspirante',name,plate:tf(b.plate,20),inv:[]};D.users.push(u);
L(q,'usuarios','Cuenta de aspirante creada',`${u.name} · usuario ${u.user}`);saveAll();s.json({...aspOut(u),pass})});
app.post('/api/asp/accounts/:id/reset',auth(3),(q,s)=>{const u=aspGet(q,s);if(!u)return;const pass=tmpPass();setPw(u,pass);u.mustChange=true;killSess(u.id);L(q,'usuarios','Contraseña de aspirante restablecida',u.name);saveAll();s.json({pass})});
app.put('/api/asp/accounts/:id/susp',auth(3),(q,s)=>{const u=aspGet(q,s);if(!u)return;u.susp=!!q.body.susp;if(u.susp)killSess(u.id);L(q,'usuarios',u.susp?'Cuenta SUSPENDIDA':'Cuenta reactivada',`${u.name} · Aspirante`);saveAll();s.json(aspOut(u))});
// Una nota de aspirante puede pasar TAMBIÉN a las notas informativas de la CGI (se conserva la del aspirante). Autor = el aspirante.
const toCgi=(q,a,lvl,iid)=>{const au=D.users.find(x=>x.id==a.by),i=iid?D.invs.find(x=>x.id==iid):null,n={id:++D.seq.n,lvl,when:a.when,event:a.event,files:(a.files||[]).slice(0,12),by:au?au.user:'',byId:au?au.id:null,byName:a.byName,inv:i?i.id:null,invName:i?i.name:'',shared:[],ts:new Date().toISOString(),fromA:a.id};n.cls=lcls(n);D.notes.push(n);a.cgi=n.id;
L(q,'notas','Nota de aspirante pasada a las notas de la CGI',`Aspirante Nº ${a.id} → nota Nº ${n.id} · Nivel ${lvl}${i?' · investigación '+i.name:''}`,n.inv);return n};
app.post('/api/asp/notes/:id/to-cgi',auth(3),(q,s)=>{const a=D.anotes.find(x=>x.id==q.params.id);if(!a)return E(s,'No existe',404);if(a.cgi)return E(s,`Esta nota ya pasó a la nota Nº ${a.cgi} de la CGI`);const lvl=lvlIn(q.body.lvl)||1,iid=q.body.inv||null;if(iid&&!D.invs.some(x=>x.id==iid))return E(s,'Investigación no válida');
const n=toCgi(q,a,lvl,iid);saveAll();s.json({id:n.id})});
app.post('/api/asp/accounts/:id/promote',auth(3),(q,s)=>{const u=aspGet(q,s);if(!u)return;const b=q.body||{},plate=tf(b.plate,20)||u.plate;if(!plate)return E(s,'Indica el número de placa del nuevo alumno');
const lvl=lvlIn(b.lvl)||1,ids=[...new Set((Array.isArray(b.notes)?b.notes:[]).map(Number))],ns=D.anotes.filter(x=>ids.includes(+x.id)&&x.by==u.id&&!x.cgi);
u.role='Alumno';u.plate=plate;u.mustChange=false;killSess(u.id);const made=ns.map(a=>toCgi(q,a,lvl,b.inv||null));
L(q,'usuarios','Aspirante ascendido a Alumno',`${u.name} · placa ${u.plate}${made.length?` · ${made.length} nota(s) pasadas a la CGI (Nivel ${lvl})`:''}`);saveAll();s.json({notes:made.length})});

return { handle: (request) => app.handle(request), pdfGate, pdfOpened, pdfCommit, pdfDbPut, pdfDbGet, pdfDbDel, takeDeletes: () => DEL.splice(0), autoSnapshot: autoSnap, backupJson: () => JSON.stringify(D), weeklyInactivity, noteOffsite: (o) => { D.seq.off = o; save(); } };
}
