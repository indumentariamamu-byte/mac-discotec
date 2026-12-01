const root = '/sellos-mac';
const headers = {
  'cache-control': 'no-store',
  'referrer-policy': 'no-referrer',
  'x-content-type-options': 'nosniff',
};
const json = (data, status = 200) => Response.json(data, { status, headers });
const validCode = value => typeof value === 'string' && /^[a-f0-9]{32}$/.test(value);

function seasonInfo(now, startMonth = '1') {
  const start = Number(startMonth);
  if (!Number.isInteger(start) || start < 1 || start > 12) throw new Error('Invalid season start');
  const [year, month] = new Intl.DateTimeFormat('en-CA', {
    timeZone: 'America/Montevideo', year: 'numeric', month: 'numeric',
  }).formatToParts(now).filter(part => ['year', 'month'].includes(part.type))
    .sort((a, b) => a.type === 'year' ? -1 : b.type === 'year' ? 1 : 0)
    .map(part => Number(part.value));
  const season = month < start ? year - 1 : year;
  return { season, starts: `${season}-${String(start).padStart(2, '0')}-01`,
    endsBefore: `${season + 1}-${String(start).padStart(2, '0')}-01` };
}

async function authorized(request, env) {
  const actual = request.headers.get('authorization') ?? '';
  if (!env.MAC_ADMIN_KEY || env.MAC_ADMIN_KEY.length < 32 || actual.length > 256) return false;
  const encoder = new TextEncoder();
  const digest = value => crypto.subtle.digest('SHA-256', encoder.encode(value));
  const [received, expected] = await Promise.all([digest(actual), digest('Bearer ' + env.MAC_ADMIN_KEY)]);
  return crypto.subtle.timingSafeEqual(received, expected);
}


async function chat(request, url, db, env, action) {
  const writes = request.method === 'POST';
  if (!writes && request.method !== 'GET') return json({error:'Operación inválida.'},405);
  if (writes && request.headers.get('origin') !== url.origin) return json({error:'Origen inválido.'},403);
  const staff = action === 'chat-admin';
  if (staff && !await authorized(request, env)) return json({error:'Clave de administración inválida.'},401);
  const thread = request.headers.get('x-mac-thread');
  if (staff && !thread && !writes) {
    const {results} = await db.prepare(
      'SELECT thread, MAX(id) AS latest FROM mac_chat_messages GROUP BY thread ORDER BY latest DESC LIMIT 60'
    ).all();
    return json({threads:results});
  }
  if (!validCode(thread)) return json({error:'Conversación inválida.'},400);
  if (writes) {
    let data;
    try {data = await request.json();} catch {return json({error:'Mensaje inválido.'},400);}
    const body = typeof data?.body === 'string' ? data.body.trim() : '';
    if (!body || body.length > 600) return json({error:'Escribí un mensaje de hasta 600 caracteres.'},400);
    const result = await db.prepare(
      'INSERT INTO mac_chat_messages (thread,sender,body) SELECT ?,?,? WHERE (SELECT COUNT(*) FROM mac_chat_messages WHERE thread=? AND sender=?) < 50'
    ).bind(thread,staff?'mac':'client',body,thread,staff?'mac':'client').run();
    if (!result.meta.changes) return json({error:'Esta conversación alcanzó su límite de mensajes.'},429);
  }
  const {results} = await db.prepare(
    'SELECT sender, body FROM mac_chat_messages WHERE thread=? ORDER BY id LIMIT 100'
  ).bind(thread).all();
  return json({messages:results});
}

export async function onRequest({ request, env }) {
  const url = new URL(request.url);
  const action = url.searchParams.get('action');
  if (request.method === 'GET' && !action) {
    return new Response(page, { headers: { ...headers, 'content-type': 'text/html; charset=utf-8',
      'content-security-policy': "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; frame-src https://open.spotify.com; base-uri 'none'; frame-ancestors 'none'; img-src 'self'; style-src-elem 'unsafe-inline' https://fonts.googleapis.com; font-src https://fonts.gstatic.com" } });
  }
  try {
    const period = seasonInfo(new Date(), env.MAC_SEASON_START_MONTH);
    const db = env.MAC_SEALS_DB;
    if (!db) return json({ error: 'La base de datos aún no está conectada.' }, 503);
    if (['chat','chat-admin'].includes(action)) return await chat(request,url,db,env,action);
    if (action === 'like' && ['GET', 'POST'].includes(request.method)) {
      const visitor = url.searchParams.get('visitor');
      if (!validCode(visitor)) return json({ error: 'Identificador inválido.' }, 400);
      if (request.method === 'POST') {
        if (request.headers.get('origin') !== url.origin) return json({ error: 'Origen inválido.' }, 403);
        const liked = url.searchParams.get('liked');
        if (!['0', '1'].includes(liked)) return json({ error: 'Reacción inválida.' }, 400);
        const change = liked === '1'
          ? 'INSERT OR IGNORE INTO mac_promo_likes (season, visitor) VALUES (?, ?)'
          : 'DELETE FROM mac_promo_likes WHERE season = ? AND visitor = ?';
        await db.prepare(change).bind(period.season, visitor).run();
      }
      const result = await db.prepare(
        'SELECT COUNT(*) AS likes, COALESCE(MAX(visitor = ?), 0) AS liked FROM mac_promo_likes WHERE season = ?'
      ).bind(visitor, period.season).first();
      return json({ ...result, liked: Boolean(result.liked) });
    }
    if (request.method === 'GET' && action === 'balance') {
      const code = url.searchParams.get('code');
      if (!validCode(code)) return json({ error: 'Código inválido.' }, 400);
      const card = await db.prepare(`
        SELECT COALESCE(COUNT(e.card_id) + SUM(CASE WHEN e.kind = 'event' AND e.extras >= 3 THEN 1 ELSE 0 END), 0) AS stamps
        FROM mac_stamp_cards c
        LEFT JOIN mac_stamp_entries e ON e.card_id = c.id AND e.season = ?
        WHERE c.code = ? GROUP BY c.id
      `).bind(period.season, code).first();
      if (!card) return json({ error: 'Tarjeta no encontrada.' }, 404);
      return json({ ...period, stamps: card.stamps });
    }
    if (request.method !== 'POST' || !['create', 'record'].includes(action)) {
      return json({ error: 'Operación inválida.' }, 405);
    }
    if (!await authorized(request, env)) return json({ error: 'Clave de administración inválida.' }, 401);
    if (action === 'create') {
      const code = crypto.randomUUID().replaceAll('-', '');
      await db.prepare('INSERT INTO mac_stamp_cards (id, code) VALUES (?, ?)')
        .bind(crypto.randomUUID(), code).run();
      return json({ code, link: url.origin + root + '#tarjeta=' + code }, 201);
    }
    const raw = await request.text();
    if (raw.length > 2048) return json({ error: 'Solicitud demasiado grande.' }, 413);
    let data;
    try { data = JSON.parse(raw); } catch { return json({ error: 'Solicitud inválida.' }, 400); }
    const { code, kind, extras } = data ?? {};
    const booking = typeof data?.booking === 'string' ? data.booking.trim().toUpperCase() : '';
    if (!validCode(code) || !['event', 'referral'].includes(kind) ||
      !/^[A-Z0-9_-]{1,64}$/.test(booking) || !Number.isSafeInteger(extras) ||
      extras < 0 || (kind === 'referral' && extras !== 0)) {
      return json({ error: 'Revisá la tarjeta, la referencia y los extras.' }, 400);
    }
    const card = await db.prepare('SELECT id FROM mac_stamp_cards WHERE code = ?').bind(code).first();
    if (!card) return json({ error: 'Tarjeta no encontrada.' }, 404);
    const inserted = await db.prepare(`
      INSERT INTO mac_stamp_entries (card_id, season, booking, kind, extras)
      VALUES (?, ?, ?, ?, ?) ON CONFLICT (booking, kind) DO NOTHING
    `).bind(card.id, period.season, booking, kind, extras).run();
    if (!inserted.meta.changes) return json({ error: 'Esa reserva ya fue registrada para ese tipo de sello.' }, 409);
    return json({ added: 1 + Number(kind === 'event' && extras >= 3), ...period }, 201);
  } catch {
    return json({ error: 'No se pudo completar la operación. Volvé a intentar.' }, 500);
  }
}

const page = `<!doctype html>
<html lang="es-UY"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Sellos de Descuentos | MAC Discoteque</title><meta name="description" content="Sumá sellos con MAC Discoteque y disfrutá un 5% fijo en cada servicio extra."><meta property="og:title" content="Sellos de Descuentos | MAC Discoteque"><meta property="og:description" content="Sumá sellos y disfrutá un 5% fijo en cada servicio extra.">
<link href="https://fonts.googleapis.com/css2?family=Archivo+Black&family=Manrope:wght@400;600;700;800&display=swap" rel="stylesheet">
<style>
*{box-sizing:border-box}
label{display:block;margin:12px 0}
input,select{width:100%;padding:12px;border-radius:8px;font:inherit;margin-top:5px;border:1px solid}
button{font:inherit;cursor:pointer}
output{display:block;margin-top:12px;overflow-wrap:anywhere}
summary{cursor:pointer;font-weight:800}
.actions{display:flex;gap:10px;flex-wrap:wrap}
:root{color-scheme:dark;--bg:#070a12;--panel:#0e1425;--text:#f6f8ff;--muted:#aab6cf;--cyan:#19d9e8;--blue:#3978ff;--violet:#8e4cff;--pink:#ed39c9;--line:rgba(255,255,255,.13)}
body{background:var(--bg);color:var(--text);font:16px/1.55 Manrope,system-ui,sans-serif}
header{border-bottom:1px solid var(--line);padding:18px max(20px,calc((100% - 1060px)/2))}
header a{display:inline-block;color:var(--text);font:1.05rem 'Archivo Black',system-ui;text-decoration:none}
header small{display:block;color:var(--cyan);font:800 .65rem Manrope,system-ui;letter-spacing:.18em}
main{max-width:1100px;padding:24px 20px 64px}
section,details{margin:0;padding:clamp(18px,4vw,32px);background:linear-gradient(145deg,#121b31,var(--panel));border:1px solid var(--line);border-radius:24px;min-width:0}
h1,h2{font-family:'Archivo Black',system-ui;letter-spacing:-.045em}
h1{font-size:clamp(2.35rem,6vw,4.8rem);text-transform:uppercase}
h2{font-size:1.55rem;line-height:1.12}
p,li{color:var(--muted)}
.promo{background:radial-gradient(ellipse at 100% 0%,rgba(142,76,255,.32),transparent 65%),radial-gradient(ellipse at 0% 100%,rgba(57,120,255,.21),transparent 65%),#10172b;border-color:var(--line);margin-bottom:16px}
.promo strong{color:var(--cyan)}
input,select{background:var(--bg);color:var(--text);border-color:#547093}
button,.action-link{background:var(--cyan);color:var(--bg);border:1px solid transparent;border-radius:999px;min-height:46px;font-weight:800;padding:10px 18px}
.action-link{display:inline-flex;align-items:center;text-decoration:none}
button:disabled{opacity:.65;cursor:wait}
.promo button,.promo a,.card-actions button{background:#15213a;color:var(--text);border-color:#576b8d;width:auto}
.promo button[aria-pressed="true"]{background:#291c42;border-color:var(--pink);color:var(--text)}
:focus-visible{outline:3px solid var(--cyan);outline-offset:3px}
.card-actions{display:flex;gap:10px;flex-wrap:wrap;margin:12px 0 20px}.card-actions[hidden]{display:none}
.card-actions a{color:var(--bg)}output:empty{display:none}
#admin{margin:16px 0}#cardLink a{color:var(--cyan)}

:root{--gold:#fac449;--muted:#c8cde3}
body{background:radial-gradient(ellipse at 95% 20%,#27134e,transparent 48%),radial-gradient(ellipse at 5% 50%,#101f44,transparent 52%),#070a12}
header{background:#090a14}header small,.promo strong{color:var(--gold)}
.promo{position:relative;isolation:isolate;overflow:hidden;display:grid;grid-template-columns:minmax(0,1fr) minmax(180px,.65fr);align-items:center;gap:24px;min-height:345px;background:linear-gradient(95deg,#080911 10%,rgba(10,9,23,.93) 42%,rgba(25,13,58,.52)),url('/hero-dj.webp') center/cover;border-color:#6d5164}
.promo h1{max-width:670px}.promo .neon{display:block;color:var(--gold);background:linear-gradient(180deg,#ffdc72 14%,#ffac39 49%,#ed39c9 95%);background-clip:text;-webkit-text-fill-color:transparent}
.promo p{max-width:490px;color:#f2edff}.promo .ticket-cta{background:linear-gradient(100deg,#ffe184,var(--gold));color:#130f12;border-color:transparent}
.promo-orbit{justify-self:center;perspective:650px;padding:20px;color:#ffe18b}
.promo-medal{width:clamp(138px,21vw,230px);aspect-ratio:1;display:grid;place-content:center;text-align:center;border:7px double #ffda73;border-radius:50%;background:radial-gradient(circle at 35% 23%,#4b2674,#1b123c 52%,#0b0b18 82%);box-shadow:0 8px 0 #8b5616,0 13px 0 #42270f,0 16px 48px #c92ba779,inset 0 0 22px #a76d44;transform:rotateY(-19deg) rotateZ(-10deg);animation:medal-float 6s ease-in-out infinite}
.promo-medal strong{font:clamp(2.5rem,5.8vw,4.8rem)/1 'Archivo Black',system-ui;text-shadow:0 4px 0 #814714}.promo-medal span{font-weight:800;letter-spacing:.15em;font-size:.75rem}
@keyframes medal-float{50%{transform:translateY(-10px) rotateY(13deg) rotateZ(-5deg)}}
button,.action-link{background:var(--gold)}
@keyframes stamp-reveal{from{opacity:0;transform:scale(.96)}to{opacity:1;transform:scale(1)}}
@media(max-width:650px){.promo{grid-template-columns:1fr;gap:8px;background-position:65% center}.promo-orbit{grid-row:1;padding:4px 0 10px;justify-self:start}}
@media(prefers-reduced-motion:reduce){.promo-medal,.stamp:not([hidden]){animation:none}}

#game,#client-chat{margin-bottom:16px}
.spotify-game{margin-top:20px;padding:clamp(16px,4vw,24px);border:1px solid #326c52;border-radius:18px;background:#101c1a}
.spotify-game h3{margin-top:0;color:#79ecab}
.spotify-game iframe{display:block;width:100%;height:352px;border:0;border-radius:12px;margin-bottom:14px}
.spotify-game .game-music-actions{display:flex;gap:8px;flex-wrap:wrap;margin-top:12px}
.spotify-game .action-link,.spotify-game button{background:#1ed760;color:#12211a}
.spotify-game .action-link[hidden]{display:none}
.spotify-game textarea{min-height:130px}
.spotify-game output{display:block;margin-top:8px}
.game-grid{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:12px}
.game-option{position:relative;isolation:isolate;overflow:hidden;text-align:left;border:1px solid #705273;border-radius:17px;padding:15px;min-height:124px;background:#16172c;color:white;display:flex;align-items:end}
.game-option img{position:absolute;inset:0;width:100%;height:100%;object-fit:cover;z-index:-2}
.game-option::after{content:'';position:absolute;inset:0;background:linear-gradient(0deg,#0b0a18 5%,rgba(10,7,26,.22));z-index:-1}
.game-option[data-show-stamps] img{object-fit:contain;object-position:center 35%;background:#0a0813}
.game-option.is-stamped{border-color:var(--gold);animation:stamp-reveal .35s ease-out}
.game-option.is-stamped span{color:var(--gold)}
textarea{display:block;width:100%;min-height:90px;padding:10px;margin-top:5px;border:1px solid #547093;border-radius:8px;background:var(--bg);color:var(--text);font:inherit}
.chat-log{max-height:320px;overflow:auto}.chat-log p{white-space:pre-wrap;overflow-wrap:anywhere;border-radius:10px;background:#18223b;padding:8px 12px;margin:6px 0}
#refresh-client{margin-top:10px}#admin h2{margin-top:30px}
@media(max-width:560px){.game-grid{grid-template-columns:repeat(2,minmax(0,1fr))}.game-option{min-height:110px}}
@media(prefers-reduced-motion:reduce){.game-option.is-stamped{animation:none}}

main{max-width:1700px}
.promo-layout{display:grid;grid-template-columns:minmax(0,1fr) minmax(290px,360px);gap:18px;margin-bottom:16px}
.promo-layout .promo{margin:0}
.stamp-board{min-width:0;padding:22px;border-radius:24px;border:1px solid #8f6593;background:radial-gradient(ellipse at 90% 0%,#602968,transparent 56%),linear-gradient(145deg,#321c56,#141027);box-shadow:inset 0 0 28px #d364f21a}
.stamp-board h2{margin:0;color:#ffe79b}
.stamp-board p{margin:6px 0 14px;font-size:.9rem}
.stamp-tier{display:grid;grid-template-columns:65px 1fr;gap:10px;align-items:center;margin:10px 0}
.stamp-tier h3{margin:0;font-size:.87rem;color:#f3ebff}
.stamp-slots{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:8px}
.stamp-slot{display:grid;place-items:center;min-height:43px;border:2px solid var(--rim);border-radius:9px;background:var(--metal);color:#21132a;font-weight:900;box-shadow:0 3px 0 var(--edge),inset 0 1px 3px #fff9;opacity:.68}
.stamp-slot.silver{--rim:#d9ddec;--edge:#666d8b;--metal:linear-gradient(135deg,#f8faff,#a1adc8 50%,#f2f3fa)}
.stamp-slot.bronze{--rim:#eeaa7b;--edge:#65331f;--metal:linear-gradient(135deg,#ffce9f,#bd6f4d 53%,#f0ac80)}
.stamp-slot.gold,.stamp-slot.champion{--rim:#ffda74;--edge:#8d5917;--metal:linear-gradient(145deg,#fff4b1,#f6ba39 53%,#ffe791);clip-path:polygon(7% 0,93% 0,100% 19%,100% 81%,93% 100%,7% 100%,0 81%,0 19%)}
.stamp-slot.is-confirmed,.stamp-slot.is-pending{opacity:1}
.stamp-slot.is-confirmed{outline:2px solid #fff4d0;outline-offset:2px}
.stamp-slot.is-pending{border-style:dashed}
.stamp-board{position:relative}
#instagram-reward{margin-top:16px;padding-top:14px;border-top:1px solid #8f6593}
#instagram-reward button,#instagram-reward .action-link,#return-instagram{margin-top:10px}
#return-instagram[hidden]{display:none}
#instagram-confirmation{margin-top:12px}
#instagram-followed{display:inline-block;width:auto;margin:0 6px 0 0;accent-color:var(--gold)}
#stamp-reward{display:block;margin-top:10px;color:#ffe79b;font-weight:800}
#stamp-reward:empty{display:none}
.stamp-sparks{pointer-events:none;position:absolute;inset:0;overflow:hidden;border-radius:inherit}
.stamp-sparks i{position:absolute;width:5px;height:5px;border-radius:50%;box-shadow:0 0 7px currentColor;background:currentColor}
.stamp-final{grid-template-columns:1fr 1fr;padding-top:10px;border-top:1px solid #ffffff30}
.stamp-slot.champion{position:relative;min-height:76px;opacity:1;background:linear-gradient(115deg,#d87f14,#ffe587 36%,#fff9d8 50%,#f4b324 61%,#fdd766);border-width:3px}
.champion img{border-radius:50%;object-fit:cover;border:2px solid #ffefac}
.champion span{position:absolute;right:8px;bottom:3px}
.champion.is-confirmed{animation:stamp-reveal .45s ease-out;filter:brightness(1.16)}
@media(max-width:1080px){.promo-layout{grid-template-columns:minmax(0,1fr) minmax(275px,310px)}.promo-layout .promo{grid-template-columns:1fr}.promo-layout .promo-orbit{display:none}}
@media(max-width:760px){.promo-layout{grid-template-columns:1fr}.stamp-board{margin-bottom:0}}
@media(prefers-reduced-motion:reduce){.champion.is-confirmed{animation:none}}
</style>
<header><a href="/" aria-label="Volver a MAC Discoteque">MAC DISCOTEC<small>PRODUCCIONES</small></a></header>
<main><div class="promo-layout"><section class="promo"><div><h1>Tu fiesta. <span class="neon">Tus sellos.</span></h1><p>Sumá sellos con tus fiestas y referidos. Durante la promo anual tenés <strong>5% de descuento en cada extra.</strong></p>
<div class="actions"><a class="action-link ticket-cta" href="#game">Empezá a jugar</a><button type="button" id="like">♡ Me gusta</button><button type="button" id="share">Compartir promoción</button><a class="action-link" id="promoWhatsapp" target="_blank" rel="noopener noreferrer" referrerpolicy="no-referrer">WhatsApp</a></div>
<output id="socialResult" aria-live="polite"></output></div><div class="promo-orbit" aria-hidden="true"><div class="promo-medal"><strong>5%</strong><span>EN EXTRAS</span></div></div></section><aside class="stamp-board" aria-labelledby="board-title" tabindex="-1">
<h2 id="board-title">Tus 10 sellos</h2>
<p id="board-progress" aria-live="polite">Abrí el enlace que te envió MAC para ver tus sellos confirmados.</p>
<div class="stamp-tier"><h3>Plata</h3><div class="stamp-slots"><div class="stamp-slot silver" data-slot="1" aria-label="Sello 1 de Plata, sin confirmar">1</div><div class="stamp-slot silver" data-slot="2" aria-label="Sello 2 de Plata, sin confirmar">2</div><div class="stamp-slot silver" data-slot="3" aria-label="Sello 3 de Plata, sin confirmar">3</div></div></div>
<div class="stamp-tier"><h3>Bronce</h3><div class="stamp-slots"><div class="stamp-slot bronze" data-slot="4" aria-label="Sello 4 de Bronce, sin confirmar">4</div><div class="stamp-slot bronze" data-slot="5" aria-label="Sello 5 de Bronce, sin confirmar">5</div><div class="stamp-slot bronze" data-slot="6" aria-label="Sello 6 de Bronce, sin confirmar">6</div></div></div>
<div class="stamp-tier"><h3>Oro</h3><div class="stamp-slots"><div class="stamp-slot gold" data-slot="7" aria-label="Sello 7 de Oro, sin confirmar">7</div><div class="stamp-slot gold" data-slot="8" aria-label="Sello 8 de Oro, sin confirmar">8</div><div class="stamp-slot gold" data-slot="9" aria-label="Sello 9 de Oro, sin confirmar">9</div></div></div>
<div class="stamp-tier stamp-final"><h3>Sello máximo</h3><div class="stamp-slot champion" data-slot="10" aria-label="Sello 10, máximo MAC, sin confirmar"><img src="/mac-discotec-logo.jpg" alt="Logo oficial de MAC Discoteque" width="62" height="62"><span aria-hidden="true">10</span></div></div>
<form id="instagram-reward">
<h3>Seguí a MAC y ganá un sello de plata</h3>
<label>Tu usuario de Instagram<input name="customer" type="text" maxlength="60" autocomplete="username" autocapitalize="none" spellcheck="false" required></label>
<p>Entrá a Instagram y tocá <strong>Seguir</strong> en <strong>@djmario3582</strong>. Volvé acá, ingresá tu usuario y confirmá que seguís la cuenta.</p>
<a class="action-link" id="open-instagram" href="https://www.instagram.com/djmario3582/" target="_blank" rel="noopener noreferrer">Abrir Instagram</a>
<div id="instagram-confirmation">
<label><input id="instagram-followed" type="checkbox"> Ya sigo a @djmario3582 en Instagram</label>
<button id="claim-instagram-stamp" type="button" disabled>Recibir mi sello de plata</button>
</div>
</form>
<a class="action-link" id="return-instagram" href="https://www.instagram.com/djmario3582/" target="_blank" rel="noopener noreferrer" hidden>Volver a abrir Instagram</a>
<output id="stamp-reward" aria-live="polite"></output>
<div class="stamp-sparks" aria-hidden="true"></div>
</aside></div>
<section id="game" aria-labelledby="game-title"><h2 id="game-title">¿Cuántos descuentos podés usar?</h2><p>Elegí qué querés hacer. Tenés un 5% en cada extra y podés sumar sellos con tus fiestas y referidos.</p><div class="game-grid"><button type="button" class="game-option" data-message="Hola, quiero organizar una fiesta con MAC." data-stamp="true"><img src="/hero-dj.webp" alt="" loading="lazy"><span>Hacer una fiesta</span></button><button type="button" class="game-option" data-message="Hola, quiero consultar cómo registrar un referido." data-stamp="true"><img src="/service-dj.webp" alt="" loading="lazy"><span>Quiero pasar un referido</span></button><button type="button" class="game-option" data-message="Hola, ya hice una fiesta con MAC y quiero consultar por mis sellos." data-stamp="true"><img src="/service-lighting.webp" alt="" loading="lazy"><span>Yo ya hice una fiesta con ustedes</span></button><button type="button" class="game-option" data-message="Hola, quiero pedir un presupuesto."><img src="/service-setup.webp" alt="" loading="lazy"><span>Pedir presupuesto</span></button><button type="button" class="game-option" data-message="Hola, quiero consultar disponibilidad para una fecha."><img src="/service-screen.webp" alt="" loading="lazy"><span>Consultar una fecha</span></button><button type="button" class="game-option" data-message="Hola, quiero ayuda para elegir los extras de mi fiesta."><img src="/service-sound.webp" alt="" loading="lazy"><span>Elegir mis extras</span></button><button type="button" class="game-option" data-message="Hola, quiero consultar cómo usar el 5% en extras."><img src="/service-lighting.webp" alt="" loading="lazy"><span>Consultar mi 5%</span></button><button type="button" class="game-option" data-show-stamps><img src="/mac-discotec-vinyl.jpg" alt="" loading="lazy"><span>Ver mis sellos</span></button><button type="button" class="game-option" data-message="Hola, quiero hablar con el equipo de MAC."><img src="/service-microphones.webp" alt="" loading="lazy"><span>Hablar con MAC</span></button></div>
<div class="spotify-game" aria-labelledby="spotify-game-title">
<h3 id="spotify-game-title">Spotify · Elegí hasta 10 canciones</h3>
<iframe title="Playlist de MAC Discoteque en Spotify" src="https://open.spotify.com/embed/playlist/7paXbcY1MkFlVkRU2oRJYi" loading="lazy" allow="autoplay; encrypted-media; fullscreen; picture-in-picture"></iframe>
<a class="action-link" href="https://open.spotify.com/playlist/7paXbcY1MkFlVkRU2oRJYi" target="_blank" rel="noopener noreferrer">Abrir playlist en Spotify</a>
<p id="song-instructions">Escribí el título y el artista o pegá un enlace de Spotify. Poné una canción por línea y compartí tus propuestas con MAC.</p>
<label>Tus canciones<textarea id="spotify-songs" maxlength="2500" rows="5" aria-describedby="song-instructions spotify-count"></textarea></label>
<output id="spotify-count" aria-live="polite">0 de 10 canciones</output>
<div class="game-music-actions">
<button id="copy-songs" type="button" disabled>Copiar canciones</button>
<a class="action-link" id="share-songs" target="_blank" rel="noopener noreferrer" hidden>Compartir por WhatsApp</a>
</div>
<output id="spotify-feedback" aria-live="polite"></output>
</div></section>
<section id="client-chat" hidden><h2>Chat con MAC</h2><p>Dejanos tu consulta acá. Volvé desde este navegador para ver nuestra respuesta.</p><div id="client-messages" class="chat-log"></div><form id="client-form"><label>Tu mensaje<textarea name="message" maxlength="600" required></textarea></label><button>Enviar a MAC</button></form><button type="button" id="refresh-client">Ver respuestas</button><output id="client-status" aria-live="polite"></output></section>
<details id="admin" hidden><summary>Administración MAC</summary><label>Clave de administración<input id="key" type="password" autocomplete="off"></label>
<button id="create" type="button">Crear tarjeta</button><output id="cardLink" aria-live="polite"></output><div class="card-actions" id="cardActions" hidden><a class="action-link" id="cardWhatsapp" target="_blank" rel="noopener noreferrer" referrerpolicy="no-referrer">Enviar tarjeta por WhatsApp</a><button type="button" id="copyCard">Copiar enlace de tarjeta</button></div>
<form id="record"><label>Código de tarjeta<input name="code" required maxlength="32"></label>
<label>Referencia de reserva<input name="booking" required maxlength="64" pattern="[A-Za-z0-9_\\-]+" title="Letras, números, guion o guion bajo"></label>
<label>Motivo<select name="kind"><option value="event">Fiesta propia</option><option value="referral">Referido</option></select></label>
<label>Extras contratados<input type="number" name="extras" min="0" step="1" value="0" required></label>
<button>Registrar sellos</button></form><output id="recordResult" aria-live="polite"></output><h2>Conversaciones de clientes</h2><button type="button" id="inbox">Actualizar bandeja</button><label>Conversación<select id="threads"><option value="">Elegí una conversación</option></select></label><div id="staff-messages" class="chat-log"></div><form id="staff-form"><label>Respuesta<textarea name="message" maxlength="600" required></textarea></label><button>Responder al cliente</button></form><output id="staff-status" aria-live="polite"></output></details>
</main><script>
const el = id => document.getElementById(id);
const like = el('like');
const social = el('socialResult');
const rewardForm = el('instagram-reward');
const rewardMessage = el('stamp-reward');
const claimStamp = el('claim-instagram-stamp');
const followConfirmed = el('instagram-followed');
followConfirmed.onchange = () => { claimStamp.disabled = !followConfirmed.checked; };
let rewardName = '';
const instagramAttemptKey = 'mac-instagram-attempt';
const customer = rewardForm.elements.customer;
try {
  rewardName = localStorage.getItem('mac-instagram-stamp') || '';
  const attempt = localStorage.getItem(instagramAttemptKey);
  if (attempt && !rewardName) customer.value = attempt;
} catch {}

function showReward() {
  rewardForm.hidden = true;
  el('return-instagram').hidden = false;
  rewardMessage.textContent = '¡' + rewardName + ', sumaste un sello de plata!';
}

function celebrateStamp() {
  if (!matchMedia('(prefers-reduced-motion: reduce)').matches) {
    const sparks = document.querySelector('.stamp-sparks');
    const colors = ['#fff4d0', '#cbd9ee', '#fba94d', '#e685ff'];
    for (let burst = 0; burst < 3; burst++) {
      for (let ray = 0; ray < 16; ray++) {
        const spark = document.createElement('i');
        spark.style.left = [26, 74, 50][burst] + '%';
        spark.style.top = [66, 62, 42][burst] + '%';
        spark.style.color = colors[(ray + burst) % colors.length];
        sparks.append(spark);
        const angle = ray * Math.PI / 8;
        const radius = 38 + Math.random() * 60;
        const x = Math.cos(angle) * radius;
        const y = Math.sin(angle) * radius;
        const animation = spark.animate([
          { opacity: 0, transform: 'scale(.4)' },
          { opacity: 1, offset: .15 },
          { opacity: 0, transform: 'translate(' + x + 'px,' + y + 'px) scale(.3)' },
        ], { duration: 780, delay: burst * 150 });
        animation.onfinish = () => spark.remove();
      }
    }
  }
  try {
    const audio = new AudioContext();
    audio.resume().then(() => {
      const duration = .85;
      const buffer = audio.createBuffer(1, audio.sampleRate * duration, audio.sampleRate);
      const samples = buffer.getChannelData(0);
      for (let index = 0; index < samples.length; index++) {
        const t = index / audio.sampleRate;
        const burst = (t % .23);
        samples[index] = (Math.random() * 2 - 1) * Math.exp(-burst * 34) * (1 - t / duration) * .19;
      }
      const sound = audio.createBufferSource();
      sound.buffer = buffer;
      sound.connect(audio.destination);
      sound.onended = () => audio.close();
      sound.start();
    }).catch(() => audio.close());
  } catch {}
}

like.onclick = () => {
  if (rewardName) {
    showReward();
    el('return-instagram').focus();
    return;
  }
  customer.focus();
};

rewardForm.onsubmit = event => {
  event.preventDefault();
  if (!claimStamp.disabled) claimStamp.click();
};

el('open-instagram').onclick = () => {
  const name = customer.value.trim();
  if (name) {
    try { localStorage.setItem(instagramAttemptKey, name); } catch {}
  }
};

claimStamp.onclick = () => {
  if (!followConfirmed.checked) return;
  const name = customer.value.trim();
  if (!name || rewardName) {
    customer.focus();
    customer.reportValidity();
    return;
  }
  rewardName = name;
  try {
    localStorage.setItem('mac-instagram-stamp', rewardName);
    localStorage.removeItem(instagramAttemptKey);
  } catch {}
  showReward();
  updateBoard(pending.size);
  const board = document.querySelector('.stamp-board');
  board.scrollIntoView({ block: 'nearest' });
  board.focus({ preventScroll: true });
  celebrateStamp();
};
const whatsapp = message => 'https://wa.me/?text=' + encodeURIComponent(message);
const songDraft = el('spotify-songs');
const copySongs = el('copy-songs');
const shareSongs = el('share-songs');
const spotifyFeedback = el('spotify-feedback');
const songKey = 'mac-spotify-songs';
let songMessage = '';
try { songDraft.value = localStorage.getItem(songKey) || ''; } catch {}

function updateSongList() {
  const songs = songDraft.value.split('\\n').map(song => song.trim()).filter(Boolean);
  const valid = songs.length > 0 && songs.length <= 10;
  el('spotify-count').textContent = songs.length + ' de 10 canciones' +
    (songs.length > 10 ? ' · Dejá hasta 10 para compartir.' : '');
  songDraft.setAttribute('aria-invalid', String(songs.length > 10));
  copySongs.disabled = !valid;
  shareSongs.hidden = !valid;
  if (valid) {
    songMessage = 'Hola, MAC. Estas son mis propuestas para la playlist:\\n' +
      songs.map((song, index) => (index + 1) + '. ' + song).join('\\n');
    shareSongs.href = whatsapp(songMessage);
  } else {
    shareSongs.removeAttribute('href');
  }
}

songDraft.oninput = () => {
  spotifyFeedback.textContent = '';
  updateSongList();
  try { localStorage.setItem(songKey, songDraft.value); } catch {}
};
copySongs.onclick = async () => {
  try {
    await navigator.clipboard.writeText(songMessage);
    spotifyFeedback.textContent = 'Canciones copiadas.';
  } catch {
    songDraft.select();
    spotifyFeedback.textContent = 'Seleccionamos tus canciones para que las copies.';
  }
};
updateSongList();
const promoLink = location.origin + '/sellos-mac';
el('promoWhatsapp').href = whatsapp('Conocé Sellos de Descuentos de MAC Discoteque y el 5% en extras: ' + promoLink);
let cardUrl = '';
el('copyCard').onclick = async () => {
  try {
    await navigator.clipboard.writeText(cardUrl);
    el('copyCard').textContent = 'Enlace copiado';
  } catch {
    el('cardLink').querySelector('a').focus();
  }
};
el('share').onclick = async () => {
  const link = location.origin + '/sellos-mac';
  try {
    if (navigator.share) await navigator.share({ title: 'Sellos de Descuentos | MAC Discoteque', url: link });
    else {
      await navigator.clipboard.writeText(link);
      social.textContent = 'Enlace copiado. Podés pegarlo en Instagram o WhatsApp.';
    }
  } catch (error) {
    if (error.name !== 'AbortError') social.textContent = link;
  }
};
const stampSlots = [...document.querySelectorAll('[data-slot]')];
let confirmedStamps = null;
const pending = new Set();
function updateBoard(provisional = 0) {
  const confirmed = (confirmedStamps ?? 0) + Number(Boolean(rewardName));
  stampSlots.forEach((slot, index) => {
    const state = index < confirmed ? 'confirmado' : index < confirmed + provisional ? 'por confirmar' : 'sin confirmar';
    const tier = slot.closest('.stamp-tier').querySelector('h3').textContent;
    slot.classList.toggle('is-confirmed', state === 'confirmado');
    slot.classList.toggle('is-pending', state === 'por confirmar');
    slot.setAttribute('aria-label', 'Sello ' + (index + 1) + ' · ' + tier + ' · ' + state);
  });
  const progress = confirmedStamps === null && !rewardName ? 'Abrí el enlace que te envió MAC para ver tus sellos confirmados.' :
    Math.min(confirmed, 10) + ' de 10 sellos' + (confirmed >= 10 ? ' · ¡Sello máximo alcanzado!' : '.');
  el('board-progress').textContent = progress + (provisional ? ' ' + provisional + ' por confirmar.' : '');
}
if (rewardName) {
  showReward();
  updateBoard();
}
const record = el('record');
const hash = new URLSearchParams(location.hash.slice(1));
document.querySelector('.ticket-cta').addEventListener('click', event => {
  event.preventDefault();
  el('game').scrollIntoView();
  el('game').querySelector('button').focus({ preventScroll: true });
});
el('admin').hidden = !hash.has('admin');
el('admin').open = hash.has('admin');
record.elements.kind.onchange = () => {
  const extras = record.elements.extras;
  extras.disabled = record.elements.kind.value === 'referral';
  if (extras.disabled) extras.value = '0';
};
async function call(action, data) {
  const params = new URLSearchParams({ action });
  const request = { cache: 'no-store' };
  if (action === 'balance') params.set('code', data.code);
  else Object.assign(request, { method: 'POST', headers: {
    authorization: 'Bearer ' + el('key').value, 'content-type': 'application/json',
  }, body: JSON.stringify(data) });
  const response = await fetch(location.pathname + '?' + params, request);
  const result = await response.json();
  if (!response.ok) throw Error(result.error || 'No se pudo completar la operación.');
  return result;
}
async function run(button, output, work) {
  button.disabled = true;
  output.textContent = 'Procesando…';
  try { await work(output); } catch (error) { output.textContent = error.message; }
  finally { button.disabled = false; }
}
el('create').onclick = () => {
  el('cardActions').hidden = true;
  return run(el('create'), el('cardLink'), async output => {
    const { code, link } = await call('create', {});
    const anchor = document.createElement('a');
    anchor.href = link;
    anchor.textContent = 'Abrir tarjeta del cliente';
    cardUrl = link;
    el('cardWhatsapp').href = whatsapp('¡Hola! Esta es tu tarjeta de Sellos MAC. Abrila para consultar tus sellos: ' + link);
    el('copyCard').textContent = 'Copiar enlace de tarjeta';
    el('cardActions').hidden = false;
    output.replaceChildren(anchor);
    record.elements.code.value = code;
  });
};
record.onsubmit = event => {
  event.preventDefault();
  run(record.querySelector('button'), el('recordResult'), async output => {
    const { added } = await call('record', { code: record.elements.code.value.trim().toLowerCase(),
      booking: record.elements.booking.value, kind: record.elements.kind.value,
      extras: Number(record.elements.extras.value) });
    output.textContent = added + (added === 1 ? ' sello registrado.' : ' sellos registrados.');
  });
};
const cardCode = hash.get('tarjeta')?.trim().toLowerCase();
if (cardCode && /^[a-f0-9]{32}$/.test(cardCode)) {
  call('balance', { code: cardCode }).then(result => {
    confirmedStamps = result.stamps;
    updateBoard(pending.size);
  }).catch(error => {
    el('board-progress').textContent = error.message;
  });
}

const clientChat = el('client-chat');
const clientForm = el('client-form');
const staffForm = el('staff-form');
const threads = el('threads');
const options = [...document.querySelectorAll('.game-option')];
let thread = '';
try { thread = localStorage.getItem('mac-chat-thread') || ''; } catch {}
const browserThread = () => {
  if (!/^[a-f0-9]{32}$/.test(thread)) {
    thread = crypto.randomUUID().replaceAll('-', '');
    try { localStorage.setItem('mac-chat-thread',thread); } catch {}
  }
  return thread;
};

async function chatRequest(staff, id, body) {
  const headers = {};
  if (staff) headers.authorization = 'Bearer ' + el('key').value;
  if (id) headers['x-mac-thread'] = id;
  if (body !== undefined) headers['content-type'] = 'application/json';
  const response = await fetch('?action=' + (staff?'chat-admin':'chat'), {
    method: body === undefined ? 'GET' : 'POST', headers,
    body: body === undefined ? undefined : JSON.stringify({body}), cache:'no-store'
  });
  const data = await response.json();
  if (!response.ok) throw Error(data.error || 'El chat aún no está disponible.');
  return data;
}

function showMessages(id, messages) {
  const container = el(id);
  container.replaceChildren(...messages.map(message => {
    const line = document.createElement('p');
    line.textContent = (message.sender === 'mac' ? 'MAC: ' : 'Cliente: ') + message.body;
    return line;
  }));
  container.scrollTop = container.scrollHeight;
}

options.forEach(option => option.onclick = () => {
  if (option.hasAttribute('data-show-stamps')) {
    const board = document.querySelector('.stamp-board');
    board.scrollIntoView();
    board.focus({ preventScroll: true });
    return;
  }
  if (option.dataset.stamp && !pending.has(option)) {
    pending.add(option);
    updateBoard(pending.size);
    option.classList.add('is-stamped');
    option.querySelector('span').textContent += ' · Sello por confirmar';
  }
  clientChat.hidden = false;
  browserThread();
  const message = clientForm.elements.message;
  if (!message.value.trim()) message.value = option.dataset.message;
  message.focus();
});

const loadClient = button => run(button, el('client-status'), async output => {
  const data = await chatRequest(false,browserThread());
  showMessages('client-messages',data.messages);
  output.textContent = data.messages.length ? '' : 'Todavía no hay mensajes.';
});
el('refresh-client').onclick = () => loadClient(el('refresh-client'));
if (/^[a-f0-9]{32}$/.test(thread)) {
  clientChat.hidden = false;
  loadClient(el('refresh-client'));
}
clientForm.onsubmit = event => {
  event.preventDefault();
  run(clientForm.querySelector('button'),el('client-status'),async output => {
    const data = await chatRequest(false,browserThread(),clientForm.elements.message.value);
    showMessages('client-messages',data.messages);
    clientForm.reset();
    output.textContent = 'Mensaje enviado a MAC.';
  });
};
el('inbox').onclick = () => run(el('inbox'),el('staff-status'),async output => {
  const data = await chatRequest(true);
  const selected = threads.value;
  threads.replaceChildren(new Option('Elegí una conversación',''), ...data.threads.map(item =>
    new Option('Conversación ' + item.thread.slice(0,8),item.thread)));
  threads.value = data.threads.some(item => item.thread === selected) ? selected : '';
  if (threads.value) showMessages('staff-messages',(await chatRequest(true,threads.value)).messages);
  else showMessages('staff-messages',[]);
  output.textContent = data.threads.length ? '' : 'Todavía no hay conversaciones.';
});
threads.onchange = async () => {
  const selected = threads.value;
  showMessages('staff-messages',[]);
  if (!selected) return;
  try {
    const data = await chatRequest(true,selected);
    if (threads.value === selected) showMessages('staff-messages',data.messages);
  } catch (error) { el('staff-status').textContent = error.message; }
};
staffForm.onsubmit = event => {
  event.preventDefault();
  const selected = threads.value;
  run(staffForm.querySelector('button'),el('staff-status'),async output => {
    if (!selected) throw Error('Elegí una conversación.');
    const data = await chatRequest(true,selected,staffForm.elements.message.value);
    if (threads.value === selected) showMessages('staff-messages',data.messages);
    staffForm.reset();
    output.textContent = 'Respuesta enviada.';
  });
};

</script></html>`;
