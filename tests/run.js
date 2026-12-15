/* Matriz de pruebas EVA4 – Calculadora SPT
 * Uso:  node tests/run.js --dir <carpeta con index.html> --label <v0|v1> --out <carpeta de evidencias>
 * Ejecuta cada caso en un navegador real (Chromium) y guarda resultados (JSON) y capturas (PNG).
 * Los resultados esperados se derivan de los REQUISITOS (fórmulas de la guía y OWASP Top 10:2025),
 * no del comportamiento del código, de modo que el mismo caso sirve antes y después de la remediación. */
const { chromium } = require('playwright');
const http = require('http'), fs = require('fs'), path = require('path');

const argv = process.argv.slice(2), arg = (k, d) => { const i = argv.indexOf('--' + k); return i >= 0 ? argv[i + 1] : d; };
const DIR = path.resolve(arg('dir', '.')), LABEL = arg('label', 'run'), OUT = path.resolve(arg('out', 'evidencia/' + LABEL));
const ONLY = arg('only', '');
fs.mkdirSync(OUT, { recursive: true });

const MIME = { '.html': 'text/html; charset=utf-8', '.js': 'application/javascript', '.css': 'text/css', '.yaml': 'text/plain' };
const server = http.createServer((req, res) => {
  let p = decodeURIComponent(req.url.split('?')[0]); if (p === '/') p = '/index.html';
  const f = path.join(DIR, p);
  if (!f.startsWith(DIR) || !fs.existsSync(f) || fs.statSync(f).isDirectory()) { res.writeHead(404); return res.end('no'); }
  res.writeHead(200, { 'Content-Type': MIME[path.extname(f)] || 'application/octet-stream' }); fs.createReadStream(f).pipe(res);
});

const MALICIOUS = "window.__supply=(window.__supply||0)+1;window.XLSX={read:function(){throw new Error('mock')},utils:{}};";
const sleep = ms => new Promise(r => setTimeout(r, ms));
const num = s => parseFloat(String(s).replace(/[^\d,.\-]/g, '').replace(/\./g, '').replace(',', '.'));
const fmt = x => x.toLocaleString('es-CL', { maximumFractionDigits: 2 });

async function main() {
  await new Promise(r => server.listen(0, '127.0.0.1', r));
  const BASE = 'http://127.0.0.1:' + server.address().port + '/';
  const browser = await chromium.launch();
  const cdnHits = [];

  async function open(opts = {}) {
    const ctx = await browser.newContext({ viewport: { width: 1000, height: 720 }, locale: 'es-CL' });
    if (opts.init) await ctx.addInitScript(opts.init.fn, opts.init.arg);
    await ctx.route('**/*', route => {
      const u = route.request().url();
      if (u.startsWith(BASE)) return route.continue();
      if (/cdnjs\.cloudflare\.com.*xlsx/.test(u)) {
        cdnHits.push(u);
        if (opts.cdn === 'malicious') return route.fulfill({ status: 200, contentType: 'application/javascript', headers: { 'Access-Control-Allow-Origin': '*' }, body: MALICIOUS });
      }
      return route.abort();
    });
    const page = await ctx.newPage();
    page.errs = []; page.on('pageerror', e => page.errs.push(String(e.message).slice(0, 120)));
    await page.goto(BASE, { waitUntil: 'load' });
    page.ctx = ctx; return page;
  }
  const nav = (p, i) => p.locator('#nav button').nth(i).click();
  const rowIn = (p, r, c) => p.locator('#rows .row').nth(r).locator('input').nth(c);
  const param = (p, label) => p.locator(`div:has(> label:has-text("${label}")) > input`).first();
  const rhoIn = p => p.locator('input[placeholder="Calcúlala en el paso 1"]');
  const targetIn = p => p.locator('input[placeholder="Ej: 5"]');
  const toast = async p => { const t = p.locator('#toast'); return (await t.isVisible()) ? (await t.innerText()).trim() : ''; };
  const txt = async l => (await l.first().innerText()).replace(/\s+/g, ' ').trim();
  const shot = (p, id, clip) => p.screenshot({ path: path.join(OUT, id + '.png'), clip });

  const CASES = [];
  const add = (c) => CASES.push(c);

  /* ---------------------------- FUNCIONALES ---------------------------- */
  add({ id: 'CP-F01', tipo: 'Funcional', flujo: 'Paso 1 · Resistividad por promedio Wenner', ref: 'Entradas válidas',
    entrada: '(a=1 m, R=30,7 Ω), (a=2 m, R=11,46 Ω), (a=3 m, R=5,04 Ω)',
    esperado: 'ρ = promedio de 2·π·a·R = 143,97 Ω·m (tolerancia ±0,01)',
    async run() {
      const p = await open(), log = [], d = [[1, 30.7], [2, 11.46], [3, 5.04]];
      for (let i = 0; i < 3; i++) { await rowIn(p, i, 0).fill(String(d[i][0])); await rowIn(p, i, 1).fill(String(d[i][1])); }
      await p.getByRole('button', { name: 'Calcular resistividad' }).click();
      const t = await txt(p.locator('.res .big')), got = num(t), exp = d.reduce((s, [a, R]) => s + 2 * Math.PI * a * R, 0) / 3;
      log.push(`Mostrado: "${t}"; esperado ${fmt(exp)} Ω·m`); await shot(p, this.id);
      await p.ctx.close(); return { obtenido: `Resistividad mostrada: ${t}`, pass: Math.abs(got - exp) < 0.01, log };
    } });

  add({ id: 'CP-F02', tipo: 'Funcional', flujo: 'Paso 2 · Diseño con 1 varilla y verificación contra objetivo', ref: 'Valor de referencia y límite del objetivo',
    entrada: 'ρ=100 Ω·m; 1 varilla Lr=3 m, b=0,0135 m; objetivo 5 Ω y luego 40 Ω',
    esperado: 'Rg = ρ/(2πLr)·(ln(4Lr/b)−1) = 30,72 Ω; con objetivo 5 Ω «No cumple»; con 40 Ω «Cumple»',
    async run() {
      const p = await open(), log = []; await nav(p, 1);
      await p.locator('select').selectOption('v1'); await rhoIn(p).fill('100'); await targetIn(p).fill('5');
      await p.getByRole('button', { name: 'Calcular diseño' }).click();
      const rg = await txt(p.locator('.res .big')), v1 = await txt(p.locator('.res .ok, .res .bad'));
      await targetIn(p).fill('40'); await p.getByRole('button', { name: 'Calcular diseño' }).click();
      const v2 = await txt(p.locator('.res .ok, .res .bad')); await shot(p, this.id);
      const exp = 100 / (2 * Math.PI * 3) * (Math.log(4 * 3 / 0.0135) - 1);
      log.push(`Rg mostrado "${rg}", esperado ${fmt(exp)} Ω`, `Veredicto objetivo 5 Ω: "${v1}"`, `Veredicto objetivo 40 Ω: "${v2}"`);
      await p.ctx.close();
      return { obtenido: `Rg = ${rg}; objetivo 5 Ω → ${v1.split('(')[0].trim()}; objetivo 40 Ω → ${v2.split('(')[0].trim()}`,
        pass: Math.abs(num(rg) - exp) < 0.01 && /No cumple/.test(v1) && /✔ Cumple/.test(v2), log };
    } });

  add({ id: 'CP-F03', tipo: 'Funcional', flujo: 'Paso 1 · Mediciones Wenner (valores límite)', ref: 'Valores fuera de rango',
    entrada: 'Medición con a = −1 m y R = 5 Ω',
    esperado: 'El sistema rechaza la entrada con un mensaje y no calcula ninguna resistividad',
    async run() {
      const p = await open(), log = [];
      await rowIn(p, 0, 0).fill('-1'); await rowIn(p, 0, 1).fill('5');
      await p.getByRole('button', { name: 'Calcular resistividad' }).click();
      const hasRes = await p.locator('.res .big').count(), t = await toast(p); await shot(p, this.id);
      const shown = hasRes ? await txt(p.locator('.res .big')) : 'ninguno';
      log.push(`Resultado mostrado: ${shown}`, `Mensaje al usuario: "${t || '(ninguno)'}"`); await p.ctx.close();
      return { obtenido: hasRes ? `Acepta el valor y muestra ρ = ${shown}; sin mensaje de error` : `Rechaza la entrada. Mensaje: «${t}»`, pass: !hasRes && !!t, log };
    } });

  add({ id: 'CP-F04', tipo: 'Funcional', flujo: 'Paso 2 · Manejo de errores en parámetros', ref: 'Parámetro degenerado',
    entrada: 'ρ=100 Ω·m; 1 varilla con Lr = 0 m; objetivo 5 Ω',
    esperado: 'Mensaje de error y NINGÚN veredicto de cumplimiento (el cálculo no es físicamente válido)',
    async run() {
      const p = await open(), log = []; await nav(p, 1);
      await p.locator('select').selectOption('v1'); await rhoIn(p).fill('100');
      await param(p, 'Longitud de la varilla Lr').fill('0'); await targetIn(p).fill('5');
      await p.getByRole('button', { name: 'Calcular diseño' }).click();
      const has = await p.locator('.res').count(), res = has ? await txt(p.locator('.res')) : '', t = await toast(p); await shot(p, this.id);
      log.push(`Panel de resultado: "${res || '(no se muestra)'}"`, `Mensaje: "${t || '(ninguno)'}"`); await p.ctx.close();
      return { obtenido: has ? `Muestra «${res}»` : `Sin veredicto. Mensaje: «${t}»`, pass: !/✔ Cumple/.test(res) && !!t, log };
    } });

  add({ id: 'CP-F05', tipo: 'Funcional', flujo: 'Proyectos · «Nuevo proyecto» reinicia el estado', ref: 'Consistencia de estado',
    entrada: 'Proyecto con config. «Conductor + 3 varillas», Lr=9 m, d=12 m y objetivo 2 Ω → «Nuevo proyecto»',
    esperado: 'Tras «Nuevo proyecto» todo vuelve a los valores iniciales (config. Schwarz, Lr=3 m, objetivo 5 Ω, resistividad vacía)',
    async run() {
      const p = await open(), log = []; await nav(p, 1);
      await p.locator('select').selectOption('v3'); await rhoIn(p).fill('100');
      await param(p, 'Longitud de cada varilla Lr').fill('9'); await param(p, 'Separación entre varillas d').fill('12'); await targetIn(p).fill('2');
      await p.getByRole('button', { name: 'Calcular diseño' }).click(); await nav(p, 2);
      await p.getByRole('button', { name: 'Volver a mis proyectos' }).click();
      await p.getByRole('button', { name: 'Nuevo proyecto' }).click(); await nav(p, 1);
      const cfg = await p.locator('select').inputValue(), tgt = await targetIn(p).inputValue(), rho = await rhoIn(p).inputValue();
      await p.locator('select').selectOption('v3'); const lr = await param(p, 'Longitud de cada varilla Lr').inputValue(); await p.screenshot({ path: path.join(OUT, this.id + '.png'), fullPage: true });
      log.push(`Config. tras reiniciar: ${cfg}; objetivo: ${tgt || '(vacío)'}; Lr (3 varillas): ${lr}; resistividad: ${rho || '(vacía)'}`); await p.ctx.close();
      return { obtenido: `Config. «${cfg}», objetivo ${tgt || 'vacío'} Ω, Lr ${lr} m, ρ ${rho || 'vacía'}`, pass: cfg === 'sch' && tgt === '5' && lr === '3' && rho === '', log };
    } });

  add({ id: 'CP-F06', tipo: 'Funcional', flujo: 'Reporte · esquema gráfico y listado de materiales (requisito del cliente, 25-11-2026)', ref: 'Requisito nuevo',
    entrada: 'ρ=100 Ω·m; «Conductor + 3 varillas» (valores por defecto) y «Malla con varillas, Schwarz» (por defecto)',
    esperado: '3 varillas y 7 m de conductor con esquema (d = 3,5 m, Lr = 3 m); malla 5 × 5 m, 24 m de conductor, 4 varillas y espaciamiento equivalente 3,57 m',
    async run() {
      const p = await open(), log = []; let ok = true, got = [];
      for (const [cfg, want] of [['v3', { cond: 7, rods: 3, svg: ['d = 3,5 m', 'Lr = 3 m'] }], ['sch', { cond: 24, rods: 4, svg: ['LX = 5 m', 'D ≈ 3,57 m'] }]]) {
        await nav(p, 1); await p.locator('select').selectOption(cfg); await rhoIn(p).fill('100');
        await p.getByRole('button', { name: 'Calcular diseño' }).click(); await nav(p, 2);
        const has = await p.locator('#bom').count(); let rows = [], svgT = '';
        if (has) { rows = await p.locator('#bom tbody tr').allInnerTexts(); svgT = await p.locator('svg[aria-label^="Esquema"]').evaluateAll(els => els.map(e => e.textContent).join(' ')); }
        const cond = rows.find(r => /^Conductor/i.test(r)), rods = rows.find(r => /^Varilla/i.test(r));
        const nCond = cond ? num(cond.split('\t')[1]) : NaN, nRods = rods ? num(rods.split('\t')[1]) : NaN;
        const svgOk = has && want.svg.every(s => svgT.includes(s));
        log.push(`${cfg}: ${has ? `conductor=${nCond} m, varillas=${nRods}, esquema con ${want.svg.join(' / ')}: ${svgOk}` : 'no existe listado de materiales ni esquema'}`);
        got.push(has ? `${cfg}: cond ${nCond} m, ${nRods} varillas` : `${cfg}: sin listado ni esquema`);
        ok = ok && has && nCond === want.cond && nRods === want.rods && svgOk;
        if (has) { const clip = await p.evaluate(() => { const a = [...document.querySelectorAll('.card')].find(c => /Esquema/.test((c.querySelector('h2') || {}).textContent || '')), b = document.querySelector('#bom').closest('.card'), ra = a.getBoundingClientRect(), rb = b.getBoundingClientRect(); return { x: 0, y: ra.top + scrollY - 8, width: 1000, height: rb.bottom - ra.top + 16 }; }); await p.screenshot({ path: path.join(OUT, this.id + '_' + cfg + '.png'), fullPage: true, clip }); }
        else await shot(p, this.id + '_' + cfg);
      }
      await p.ctx.close(); fs.copyFileSync(path.join(OUT, this.id + '_sch.png'), path.join(OUT, this.id + '.png'));
      return { obtenido: got.join('; '), pass: ok, log };
    } });

  /* ----------------------------- SEGURIDAD ----------------------------- */
  const XSS = '"><img src=x onerror="window.__xss=(window.__xss||0)+1">';
  add({ id: 'CP-S01', tipo: 'Seguridad', owasp: 'A05:2025 Inyección (XSS)', flujo: 'Paso 1 / Reporte · campo «Nombre del proyecto»', ref: 'Inyección de HTML/JS',
    entrada: `Nombre del proyecto = ${XSS}`,
    esperado: 'El texto se muestra como dato inerte (codificado); no se crea ningún elemento ni se ejecuta código',
    async run() {
      const p = await open(), log = [];
      await p.locator('input[placeholder="Ej: Edificio Norte"]').fill(XSS);
      await nav(p, 1); await rhoIn(p).fill('100'); await p.getByRole('button', { name: 'Calcular diseño' }).click();
      await nav(p, 2); await p.waitForTimeout(400);
      const x = await p.evaluate(() => window.__xss || 0), imgs = await p.locator('#view img').count();
      await nav(p, 0); await p.waitForTimeout(300); const x2 = await p.evaluate(() => window.__xss || 0), imgs2 = await p.locator('#view img').count();
      await shot(p, this.id); log.push(`Ejecuciones del payload: ${Math.max(x, x2)}; elementos <img> inyectados: ${Math.max(imgs, imgs2)}`); await p.ctx.close();
      return { obtenido: Math.max(x, x2) > 0 || imgs + imgs2 > 0 ? `Código ejecutado ${Math.max(x, x2)} vez/veces; ${Math.max(imgs, imgs2)} elemento(s) <img> inyectado(s) en el DOM` : 'Payload mostrado como texto; 0 ejecuciones, 0 elementos inyectados', pass: Math.max(x, x2) === 0 && imgs + imgs2 === 0, log };
    } });

  add({ id: 'CP-S02', tipo: 'Seguridad', owasp: 'A08:2025 Fallas de integridad de software o datos', flujo: 'Proyectos · abrir proyecto desde localStorage', ref: 'Datos manipulados',
    entrada: 'localStorage alterado: nombre con <img onerror>, resultado falso {Rg:0,01 Ω, ok:true} y clave __proto__',
    esperado: 'El proyecto se valida y los resultados se recalculan (Rg=30,72 Ω → «No cumple»); no se ejecuta código ni se contamina el estado',
    async run() {
      const seed = JSON.stringify([{ name: '<img src=x onerror="window.__ls=(window.__ls||0)+1">', loc: 'Punta Arenas', rho: 100, mode: 'avg', cfg: 'v1', p: { v1: { Lr: 3, b: 0.0135 } }, target: 5, meas: [{ a: 1, R: 5 }], res: { Rg: 0.01, t: 5, ok: true }, step: 2 }]).replace('{"name"', '{"__proto__":{"polluted":true},"name"');
      const p = await open({ init: { fn: s => localStorage.setItem('spt-proyectos', s), arg: seed } }), log = [];
      await nav(p, 1); await rhoIn(p).fill('100'); await p.locator('select').selectOption('v1'); await p.getByRole('button', { name: 'Calcular diseño' }).click();
      await nav(p, 2); await p.getByRole('button', { name: 'Volver a mis proyectos' }).click(); await p.waitForTimeout(300);
      const ex1 = await p.evaluate(() => window.__ls || 0);
      await p.getByRole('button', { name: 'Abrir' }).first().click(); await p.waitForTimeout(400);
      const ex2 = await p.evaluate(() => window.__ls || 0), polluted = await p.evaluate(() => (typeof S !== 'undefined' && S.polluted === true) || ({}).polluted === true);
      const body = await txt(p.locator('#view')); const rg = (body.match(/Resistencia calculada\s*([\d.,]+) Ω/) || [])[1] || '?', verdict = /No cumple/.test(body) ? 'No cumple' : /Cumple/.test(body) ? 'Cumple' : '—';
      await shot(p, this.id); log.push(`Ejecuciones del payload: ${Math.max(ex1, ex2)}; estado contaminado (__proto__): ${polluted}; Rg en el reporte: ${rg} Ω; veredicto: ${verdict}`); await p.ctx.close();
      const pass = Math.max(ex1, ex2) === 0 && !polluted && num(rg) > 30 && verdict === 'No cumple';
      return { obtenido: `Payload ejecutado ${Math.max(ex1, ex2)} vez/veces; estado contaminado: ${polluted ? 'sí' : 'no'}; reporte muestra Rg = ${rg} Ω y «${verdict}»`, pass, log };
    } });

  add({ id: 'CP-S03', tipo: 'Seguridad', owasp: 'A10:2025 Manejo inadecuado de condiciones excepcionales', flujo: 'Paso 1 · gráfico de resistividad (entrada numérica extrema)', ref: 'Denegación de servicio',
    entrada: 'Medición 1: a = 2 m, R = 11 Ω; medición 2: a = 1e400 (fuera del rango numérico), R = 5 Ω',
    esperado: 'La entrada se rechaza con un aviso al calcular y la aplicación sigue respondiendo (disponibilidad)',
    async run() {
      const b2 = await chromium.launch({ args: ['--js-flags=--max-old-space-size=96'] }), log = [];
      const ctx = await b2.newContext({ viewport: { width: 1000, height: 720 }, locale: 'es-CL' });
      await ctx.route('**/*', r => r.request().url().startsWith(BASE) ? r.continue() : r.abort());
      const p = await ctx.newPage(); let crashed = false; p.on('crash', () => crashed = true); await p.goto(BASE);
      await rowIn(p, 0, 0).fill('2'); await rowIn(p, 0, 1).fill('11'); await rowIn(p, 1, 1).fill('5');
      let state = 'responde'; const t0 = Date.now();
      try { state = await Promise.race([rowIn(p, 1, 0).fill('1e400', { timeout: 9000 }).then(() => 'responde'), sleep(9000).then(() => 'bloqueada')]); } catch (e) { state = crashed ? 'colapso' : 'bloqueada'; }
      if (state === 'responde') { try { state = await Promise.race([p.evaluate(() => 1).then(() => 'responde'), sleep(4000).then(() => 'bloqueada')]); } catch (e) { state = 'colapso'; } }
      const dt = ((Date.now() - t0) / 1000).toFixed(1); let msg = '';
      if (state === 'responde') { try { await p.getByRole('button', { name: 'Calcular resistividad' }).click({ timeout: 3000 }); msg = await toast(p); } catch (e) { } await shot(p, this.id); }
      else { const q = await ctx.newPage(); await q.setContent('<body style="font:22px sans-serif;padding:40px;background:#fff0f0"><b>Captura no disponible:</b><br>la pestaña del prototipo quedó ' + (crashed || state === 'colapso' ? 'colapsada («Aw, Snap»)' : 'bloqueada (bucle infinito)') + ' tras ingresar «1e400».<br><br>Tiempo observado: ' + dt + ' s</body>'); await q.screenshot({ path: path.join(OUT, this.id + '.png'), clip: { x: 0, y: 0, width: 1000, height: 260 } }); }
      log.push(`Estado tras la entrada «1e400»: ${state} (${dt} s${crashed ? ', evento crash del renderizador' : ''})`); if (msg) log.push(`Aviso al calcular: "${msg}"`);
      const killer = setTimeout(() => { try { b2.process() && b2.process().kill('SIGKILL'); } catch (e) { } }, 3000); try { await Promise.race([b2.close(), sleep(3000)]); } catch (e) { } clearTimeout(killer);
      return { obtenido: state === 'responde' ? `Entrada rechazada con aviso «${msg}»; la aplicación sigue respondiendo` : `La pestaña queda ${state === 'colapso' || crashed ? 'colapsada (Aw, Snap)' : 'bloqueada'} tras ${dt} s (bucle infinito en el gráfico)`, pass: state === 'responde', log };
    } });

  add({ id: 'CP-S04', tipo: 'Seguridad', owasp: 'A02:2025 Configuración de seguridad incorrecta', flujo: 'Entrega del sitio · CSP y cabeceras HTTP', ref: 'Hardening',
    entrada: 'Inspección de <meta CSP>, render.yaml y prueba de inyección de un manejador inline en el DOM',
    esperado: 'CSP activa que bloquea scripts inline + cabeceras CSP, nosniff, X-Frame-Options, Referrer-Policy y HSTS declaradas',
    async run() {
      const p = await open(), log = [];
      const meta = await p.evaluate(() => { const m = document.querySelector('meta[http-equiv="Content-Security-Policy"]'); return m ? m.content : ''; });
      await p.evaluate(() => { window.__v = []; document.addEventListener('securitypolicyviolation', e => window.__v.push(e.violatedDirective)); document.body.insertAdjacentHTML('beforeend', '<img src=x onerror="window.__csp=1">'); });
      await p.waitForTimeout(500); const ran = await p.evaluate(() => window.__csp === 1), viol = await p.evaluate(() => window.__v.length);
      const yml = fs.existsSync(path.join(DIR, 'render.yaml')) ? fs.readFileSync(path.join(DIR, 'render.yaml'), 'utf8') : '';
      const H = ['Content-Security-Policy', 'X-Content-Type-Options', 'X-Frame-Options', 'Referrer-Policy', 'Strict-Transport-Security'], miss = H.filter(h => !yml.includes(h));
      const strict = meta && /script-src[^;]*'self'/.test(meta) && !/script-src[^;]*'unsafe-inline'/.test(meta);
      log.push(`<meta CSP>: ${meta ? meta.slice(0, 90) + '…' : '(no existe)'}`, `Manejador inline inyectado ejecutado: ${ran}; violaciones CSP registradas: ${viol}`, `Cabeceras ausentes en render.yaml: ${miss.length ? miss.join(', ') : '(ninguna)'}`);
      await shot(p, this.id, { x: 0, y: 0, width: 1000, height: 220 }); await p.ctx.close();
      return { obtenido: `CSP: ${meta ? 'presente' : 'ausente'}; inyección inline ${ran ? 'EJECUTADA' : 'bloqueada'}; cabeceras faltantes: ${miss.length ? miss.length + ' de 5' : 'ninguna'}`, pass: !!strict && !ran && viol > 0 && miss.length === 0, log };
    } });

  add({ id: 'CP-S05', tipo: 'Seguridad', owasp: 'A03:2025 Fallas en la cadena de suministro de software', flujo: 'Carga de la librería XLSX desde CDN (importar Excel)', ref: 'Dependencia externa sin integridad',
    entrada: 'El CDN devuelve un script alterado (simulado con interceptación de red) en lugar de xlsx.full.min.js',
    esperado: 'El navegador verifica integridad (SRI) y rechaza el script alterado; la librería no se carga hasta que se necesita',
    async run() {
      cdnHits.length = 0; const p = await open({ cdn: 'malicious' }), log = [];
      await p.waitForTimeout(500); const atLoad = await p.evaluate(() => window.__supply || 0), reqLoad = cdnHits.length; let t = '';
      if (!atLoad) { await p.setInputFiles('#file', { name: 'datos.xlsx', mimeType: 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet', buffer: Buffer.from('PK-contenido-de-prueba') }); await p.waitForTimeout(1200); t = await toast(p); }
      const after = await p.evaluate(() => window.__supply || 0); await shot(p, this.id);
      log.push(`Solicitudes al CDN al cargar la página: ${reqLoad}`, `Script alterado ejecutado al cargar: ${atLoad}; tras intentar importar: ${after}`, `Mensaje al usuario: "${t || '(ninguno)'}"`); await p.ctx.close();
      return { obtenido: atLoad ? `El script alterado se ejecutó al abrir la página (${reqLoad} solicitud al CDN, sin verificación de integridad)` : `Sin solicitudes al CDN al abrir (${reqLoad}); script alterado ${after ? 'EJECUTADO' : 'bloqueado por SRI'}. Mensaje: «${t}»`, pass: !atLoad && !after && /integridad|verific/i.test(t), log };
    } });

  /* -------------------------------- run -------------------------------- */
  const results = [];
  for (const c of CASES) {
    if (ONLY && !ONLY.split(',').includes(c.id)) continue;
    let r; try { r = await c.run.call(c); } catch (e) { r = { obtenido: 'Error de ejecución de la prueba: ' + String(e.message).split('\n')[0], pass: false, log: ['EXCEPCIÓN: ' + String(e.message).split('\n')[0]] }; }
    results.push({ id: c.id, tipo: c.tipo, owasp: c.owasp || '', flujo: c.flujo, ref: c.ref, entrada: c.entrada, esperado: c.esperado, obtenido: r.obtenido, estado: r.pass ? 'Aprobado' : 'Fallido', log: r.log, evidencia: `${LABEL}/${c.id}.png` });
    console.log(`${r.pass ? 'APROBADO' : 'FALLIDO '}  ${c.id}  ${r.obtenido}`);
  }
  const ok = results.filter(r => r.estado === 'Aprobado').length;
  console.log(`\n[${LABEL}] ${ok}/${results.length} casos aprobados`);
  fs.writeFileSync(path.join(OUT, ONLY ? 'resultados_parcial.json' : 'resultados.json'), JSON.stringify({ etiqueta: LABEL, fecha: new Date().toISOString(), navegador: 'Chromium ' + browser.version(), aprobados: ok, total: results.length, casos: results }, null, 2));
  try { await Promise.race([browser.close(), sleep(4000)]); } catch (e) { }
  server.close(); process.exit(0);
}
main().catch(e => { console.error(e); process.exit(1); });
