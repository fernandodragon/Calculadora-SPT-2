const P=Math.PI,$=s=>document.querySelector(s);
/* Entrada numérica estricta: solo números decimales finitos (rechaza «12abc», «Infinity», «1e400»). ISO/IEC 27002:2022 8.28 */
const NUM_RE=/^[+-]?(\d+([.,]\d*)?|[.,]\d+)([eE][+-]?\d+)?$/;
/* Codificación de salida: todo dato del usuario se inserta como texto, nunca como HTML (OWASP A05:2025; ISO/IEC 27002:2022 8.28) */
const ESC={'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;','`':'&#96;'};
const esc=s=>String(s==null?'':s).replace(/[&<>"'`]/g,c=>ESC[c]);
const N=v=>{if(typeof v==='number')return isFinite(v)?v:NaN;const s=String(v==null?'':v).trim();if(!NUM_RE.test(s))return NaN;const x=Number(s.replace(',','.'));return isFinite(x)?x:NaN};
const F=(x,d=2)=>(typeof x==='number'&&isFinite(x))?x.toLocaleString('es-CL',{maximumFractionDigits:d}):'—';
/* Límites físicos/operativos de las entradas (ISO/IEC 27002:2022 8.26 requisitos de seguridad de las aplicaciones) */
const LIM={a:1e4,R:1e7,rho:1e5,target:1e4};
const PL={Lr:[0,200,1],b:[0,1,1],d:[0,1000,1],h:[0,100,1],a:[0,1,1],K1:[0,100,0],K2:[0,100,0],Lt:[0,1e5,1],LX:[0,1e4,1],LY:[0,1e4,1],Lc:[0,1e5,1],dc:[0,1,1],nr:[1,1000,0],dr:[0,1,1]};
const LYL={r1:[0,1e5,'ρ1'],e1:[0,1e3,'E1'],f2:[0,1e3,'FMρ2'],fe2:[0,1e3,'FME2'],f3:[0,1e3,'FMρ3'],A:[0,1e6,'S'],h:[0,100,'h']};
const nf=x=>x.toLocaleString('es-CL');
const chk=(x,lo,hi,loEx)=>{if(!isFinite(x))return'debe ser un número válido';if(loEx?x<=lo:x<lo)return`debe ser ${loEx?'mayor que':'al menos'} ${nf(lo)}`;if(x>hi)return`no puede superar ${nf(hi)}`;return''};
const comb=(R1,R2,Rm)=>({R1,R2,Rm,Rg:(R1*R2-Rm*Rm)/(R1+R2-2*Rm)});
const C={
v1:{n:'1 varilla (electrodo único)',f:[['Lr','Longitud de la varilla Lr (m)',3],['b','Radio del electrodo b (m)',0.0135]],
 k:(r,p)=>({Rg:r/(2*P*p.Lr)*(Math.log(4*p.Lr/p.b)-1)})},
v2:{n:'Conductor + 2 varillas',f:[['Lr','Longitud de cada varilla Lr (m)',3],['d','Separación entre varillas d (m), d > Lr',3.5],['h','Profundidad del conductor h (m)',0.8],['a','Radio del conductor a (m)',0.07],['K1','Coeficiente K1',1.1],['b','Radio del electrodo b (m)',0.0135]],
 k:(r,p)=>{const R1=r/(P*p.d)*(Math.log(2*p.d/Math.sqrt(p.a*2*p.h))-1),R2=r/(4*P*p.Lr)*(Math.log(4*p.Lr/p.b)-1+(8*p.K1*p.Lr/p.d)*(Math.SQRT2-1)**2),Rm=R1-r/(P*p.d)*(Math.log(p.Lr/Math.sqrt(p.h*2*p.a))-1);return comb(R1,R2,Rm)}},
v3:{n:'Conductor + 3 varillas',f:[['Lr','Longitud de cada varilla Lr (m)',3],['d','Separación entre varillas d (m), d > Lr',3.5],['h','Profundidad del conductor h (m)',1],['a','Radio del conductor a (m)',0.07],['K1','Coeficiente K1',1.1],['K2','Coeficiente K2',4.88],['b','Radio del electrodo b (m)',0.0135]],
 k:(r,p)=>{const R1=r/(2*P*p.d)*(Math.log(4*p.d/Math.sqrt(p.a*2*p.h))+4*p.K1-p.K2),R2=r/(6*P*p.Lr)*(Math.log(4*p.Lr/p.b)-1+(4*p.K1*p.Lr/p.d)*(Math.sqrt(3)-1)**2),Rm=R1-r/(2*P*p.d)*(Math.log(p.Lr/Math.sqrt(p.a*2*p.h))-1);return comb(R1,R2,Rm)}},
sv:{n:'Malla: fórmula de Sverak (IEEE 80)',f:[['Lt','Largo total de conductores Lt (m)',25],['LX','Largo de la malla LX (m)',5],['LY','Ancho de la malla LY (m)',5],['h','Profundidad de la malla h (m)',1]],
 k:(r,p)=>{const A=p.LX*p.LY;return{Rg:r*(1/p.Lt+1/Math.sqrt(20*A)*(1+1/(1+p.h*Math.sqrt(20/A))))}}},
sch:{n:'Malla con varillas: fórmulas de Schwarz',f:[['Lc','Largo total de conductores Lc (m)',24],['LX','Largo de la malla LX (m)',5],['LY','Ancho de la malla LY (m)',5],['h','Profundidad de la malla h (m)',0.5],['dc','Diámetro del conductor dc (m)',0.0074],['nr','Número de varillas nr',4],['Lr','Longitud de cada varilla Lr (m)',3],['dr','Diámetro de varilla dr (m)',0.016]],
 k:(r,p)=>{const A=p.LX*p.LY,K1=-0.05*p.LX/p.LY+1.2,K2=0.1*p.LX/p.LY+4.68,sA=Math.sqrt(A);
  const R1=r/(P*p.Lc)*(Math.log(2*p.Lc/Math.sqrt(p.dc*p.h))-K1*p.Lc/sA-K2),
  R2=r/(2*P*p.nr*p.Lr)*(Math.log(8*p.Lr/p.dr)-1+2*K1*p.Lr/sA-(Math.sqrt(p.nr)-1)**2),
  Rm=r/(P*p.Lc)*(Math.log(2*p.Lc/p.Lr)+K1*p.Lc/sA-K2+1);return comb(R1,R2,Rm)}}};
const fresh=()=>{const s={name:'',loc:'',meas:[{a:'',R:''},{a:'',R:''},{a:'',R:''}],mode:'avg',ly:{r1:200,e1:1.8,f2:0.4,fe2:2,f3:1,A:40,h:1},rho:NaN,note:'',cfg:'sch',p:{},target:5,res:null,step:0};
 Object.keys(C).forEach(k=>{s.p[k]={};C[k].f.forEach(f=>s.p[k][f[0]]=f[2])});return s};
const S=fresh();
const rhoA=m=>{const a=N(m.a),R=N(m.R);return(!chk(a,0,LIM.a,true)&&!chk(R,0,LIM.R,true))?2*P*a*R:NaN};

const lyNum=()=>{const o={};for(const k in S.ly)o[k]=N(S.ly[k]);return o};
function layers(ly){const{r1,e1,f2,fe2,f3,A,h}=ly||lyNum();const r=Math.sqrt(A/P),r0s=r*r-h*h,q2=2*r*(r+h);
 if(!(r0s>0))return null;const r0=Math.sqrt(r0s);
 const Fd=H=>{const t=q2+H*H+r0s,v2=(t-Math.sqrt(t*t-4*q2*r0s))/2;return Math.sqrt(Math.max(r0s-v2,0))/r0};
 const p=[r1,r1*f2,r1*f2*f3],E=[e1,e1*fe2],F1=Fd(E[0]),F2=Fd(E[0]+E[1]);
 return{p,E,F:[F1,F2],req:1/(F1/p[0]+(F2-F1)/p[1]+(1-F2)/p[2])}}

function readMeas(){const out=[],errs=[];S.meas.forEach((m,i)=>{const sa=String(m.a==null?'':m.a).trim(),sR=String(m.R==null?'':m.R).trim();if(!sa&&!sR)return;
 const a=N(sa),R=N(sR),ea=chk(a,0,LIM.a,true),eR=chk(R,0,LIM.R,true);
 if(ea)errs.push(`Medición ${i+1}: la separación a ${ea}.`);else if(eR)errs.push(`Medición ${i+1}: la resistencia R ${eR}.`);else out.push({a,R})});return{out,errs}}
function readLy(){const v={};for(const k in LYL){const x=N(S.ly[k]),[lo,hi,nm]=LYL[k],e=k==='h'?(isFinite(x)&&x>=0&&x<=hi?'':'debe ser un número entre 0 y '+nf(hi)):chk(x,lo,hi,true);if(e)return{err:`Capas: ${nm} ${e}.`};v[k]=x}return{v}}
function calcRho(){S.res=null;
 if(S.mode==='avg'){const{out,errs}=readMeas();if(errs.length){toast(errs[0]);return false}
  if(!out.length){toast('Agrega al menos una medición con separación y resistencia.');return false}
  S.rho=out.map(m=>2*P*m.a*m.R).reduce((a,b)=>a+b)/out.length;S.note=`Promedio de ${out.length} mediciones`}
 else{const ly=readLy();if(ly.err){toast(ly.err);return false}const L=layers(ly.v);if(!L||!isFinite(L.req)||!(L.req>0)){toast('Revisa los datos de las capas: la profundidad h debe ser menor que el radio equivalente.');return false}
  S.rho=L.req;S.note='Burgsdorf–Yakobs, 3 capas'}
 if(!(S.rho>0&&S.rho<=LIM.rho)){S.rho=NaN;toast('La resistividad calculada está fuera del rango admitido (0 a '+nf(LIM.rho)+' Ω·m).');return false}
 return true}

function calcDesign(){S.res=null;const r=N(S.rho);if(!(r>0)){toast('Falta la resistividad del terreno.');return false}
 const er=chk(r,0,LIM.rho,true);if(er){toast('La resistividad '+er+'.');return false}
 const p={};for(const f of C[S.cfg].f){const x=N(S.p[S.cfg][f[0]]);if(!isFinite(x)){toast(`Completa «${f[1]}» con un número válido.`);return false}
  const[lo,hi,ex]=PL[f[0]],e=chk(x,lo,hi,!!ex);if(e){toast(`«${f[1]}» ${e}.`);return false}p[f[0]]=x}
 if(('d' in p)&&('Lr' in p)&&!(p.d>p.Lr)){toast('La separación entre varillas d debe ser mayor que la longitud de la varilla Lr.');return false}
 if(('nr' in p)&&!Number.isInteger(p.nr)){toast('El número de varillas debe ser un entero.');return false}
 const ts=String(S.target==null?'':S.target).trim(),t=ts===''?NaN:N(ts);
 if(ts!==''){const e=chk(t,0,LIM.target,true);if(e){toast('La resistencia objetivo '+e+'.');return false}}
 const o=C[S.cfg].k(r,p);
 if(!isFinite(o.Rg)||!(o.Rg>0)||['R1','R2','Rm'].some(k=>k in o&&!isFinite(o[k]))){toast('El cálculo no produjo una resistencia físicamente válida: revisa que los parámetros sean coherentes entre sí.');return false}
 S.res={...o,t,ok:isFinite(t)?o.Rg<=t:null};return true}

function toast(m){const t=$('#toast');t.textContent=m;t.style.display='block';clearTimeout(t._t);t._t=setTimeout(()=>t.style.display='none',5000)}

function chart(){const pts=S.meas.map(m=>[N(m.a),rhoA(m)]).filter(p=>p[0]>0&&p[1]>0);
 if(pts.length<2)return'<p class="mut">La curva de resistividad aparente aparece cuando hay dos o más mediciones.</p>';
 const W=480,H=230,m=34,lg=Math.log10,xs=pts.map(p=>p[0]),ys=pts.map(p=>p[1]);
 const x0=Math.floor(lg(Math.min(...xs))),x1=Math.max(x0+1,Math.ceil(lg(Math.max(...xs)))),y0=Math.floor(lg(Math.min(...ys))),y1=Math.max(y0+1,Math.ceil(lg(Math.max(...ys))));
 if(![x0,x1,y0,y1].every(isFinite)||x1-x0>12||y1-y0>12)return'<p class="mut">Los valores están fuera del rango que se puede graficar.</p>';
 const X=v=>m+(lg(v)-x0)/(x1-x0)*(W-m-8),Y=v=>H-m-(lg(v)-y0)/(y1-y0)*(H-m-8);let g='';
 for(let i=x0;i<=x1;i++)g+=`<line x1="${X(10**i)}" x2="${X(10**i)}" y1="8" y2="${H-m}" stroke="var(--line)"/><text x="${X(10**i)}" y="${H-m+14}" text-anchor="middle">${10**i}</text>`;
 for(let i=y0;i<=y1;i++)g+=`<line y1="${Y(10**i)}" y2="${Y(10**i)}" x1="${m}" x2="${W-8}" stroke="var(--line)"/><text x="${m-4}" y="${Y(10**i)+3}" text-anchor="end">${10**i}</text>`;
 const d=pts.map((p,i)=>(i?'L':'M')+X(p[0])+' '+Y(p[1])).join(' ');
 return`<svg viewBox="0 0 ${W} ${H}" width="100%" role="img" aria-label="Curva de resistividad aparente, escala logarítmica">${g}<path d="${d}" fill="none" stroke="var(--acc)" stroke-width="2"/>${pts.map(p=>`<circle cx="${X(p[0])}" cy="${Y(p[1])}" r="3.5" fill="var(--acc)"/>`).join('')}<text x="${W/2}" y="${H-2}" text-anchor="middle">a (m)</text><text x="10" y="14">ρa (Ω·m)</text></svg>`}

const inp=(l,v,path,ro)=>`<div><label>${l}</label><input inputmode="decimal" value="${esc(v)}" ${ro?'readonly':''} data-bind="${path}"></div>`;
const STEPS=['Datos del terreno','Diseño del SPT','Reporte'];

function render(){const n=$('#nav');n.innerHTML=STEPS.map((s,i)=>`<button class="${S.step===i?'on':''}" data-act="step" data-i="${i}">${i+1}. ${s}</button>`).join('');
 $('#view').innerHTML=[v1,v2,v3,v4][S.step]();window.scrollTo(0,0)}

function v1(){const L=S.mode==='by'?layers(lyNum()):null;
 return`<div class="cols"><div><div class="card"><h2>Datos del terreno</h2>
 <label>Nombre del proyecto</label><input value="${esc(S.name)}" placeholder="Ej: Edificio Norte" data-bind="name">
 <label>Ubicación</label><input value="${esc(S.loc)}" placeholder="Ej: Punta Arenas" data-bind="loc">
 <div class="noprint"><button class="b" data-act="pickfile">Importar Excel</button><button class="b" data-act="example">Cargar ejemplo</button></div></div>
 <div class="card"><h2>Mediciones (método Wenner)</h2>
 <div class="row h"><span>Separación a (m)</span><span>Resistencia R (Ω)</span><span class="rho">ρa (Ω·m)</span><span></span></div>
 <div id="rows">${S.meas.map(rowH).join('')}</div>
 <button class="b" data-act="addrow">+ Agregar medición</button>
 <div id="ch" style="margin-top:12px">${chart()}</div></div></div><div class="sticky"><div class="card"><h2>Resistividad del terreno</h2>
 <label>Cómo obtener la resistividad</label><select data-sel="mode"><option value="avg" ${S.mode==='avg'?'selected':''}>Promedio de las mediciones</option><option value="by" ${S.mode==='by'?'selected':''}>Resistividad equivalente por capas (Burgsdorf–Yakobs)</option></select>
 ${S.mode==='by'?`<p class="mut">Ingresa los valores que sacaste al calzar la curva con las curvas patrón de Orellana–Mooney: cruz de campo (ρ1, E1) y factores multiplicativos.</p><div class="g2">
 ${[['r1','ρ1 cruz de campo (Ω·m)'],['e1','E1 cruz de campo (m)'],['f2','FMρ2'],['fe2','FME2'],['f3','FMρ3'],['A','Superficie de la malla S (m²)'],['h','Profundidad de la malla h (m)']].map(([k,l])=>inp(l,S.ly[k],'ly.'+k)).join('')}</div>
 ${L?`<table class="s" style="margin-top:10px"><tr><th>Capa</th><th>ρ (Ω·m)</th><th>E (m)</th></tr>${[0,1,2].map(i=>`<tr><td>${i+1}</td><td>${F(L.p[i])}</td><td>${i<2?F(L.E[i]):'∞'}</td></tr>`).join('')}</table>`:''}`:''}
 <button class="b p" data-act="calcrho">Calcular resistividad</button>
 ${isFinite(S.rho)?`<div class="res"><div class="mut">Resistividad del terreno</div><div class="big">${F(S.rho)} Ω·m</div><div class="mut">${S.note}</div><button class="b p noprint" data-act="step" data-i="1">Continuar al diseño</button></div>`:''}</div></div></div>`}

function rowH(m,i){return`<div class="row"><input inputmode="decimal" value="${esc(m.a)}" data-bind="meas.${i}.a"><input inputmode="decimal" value="${esc(m.R)}" data-bind="meas.${i}.R"><span class="rho" id="ra${i}">${F(rhoA(m))}</span><button class="x" aria-label="Quitar medición" data-act="delrow" data-i="${i}">×</button></div>`}
function ejemplo(){const R=[30.7,11.46,5.04,2.74,1.67,1.02,0.84,0.84,0.83,0.8];S.meas=R.map((r,i)=>({a:i+1,R:r}));S.name=S.name||'Ejemplo de la guía';S.mode='by';render();toast('Ejemplo cargado: 10 mediciones y datos de capas de la guía.')}

function v2(){const c=C[S.cfg],r=S.res;
 return`<div class="cols"><div class="card"><h2>Diseño del SPT</h2>
 <label>Resistividad del terreno (Ω·m)</label><input inputmode="decimal" value="${isFinite(S.rho)?+S.rho.toFixed(2):''}" placeholder="Calcúlala en el paso 1" data-bind="rho">
 <label>Tipo de configuración</label><select data-sel="cfg">${Object.keys(C).map(k=>`<option value="${k}" ${k===S.cfg?'selected':''}>${C[k].n}</option>`).join('')}</select>
 <div class="g2">${c.f.map(f=>inp(f[1],S.p[S.cfg][f[0]],'p.'+S.cfg+'.'+f[0])).join('')}</div>
 <label>Resistencia objetivo (Ω)</label><input inputmode="decimal" value="${esc(S.target)}" placeholder="Ej: 5" data-bind="target">
 <button class="b p" data-act="calcdesign">Calcular diseño</button>
 <div class="noprint"><button class="b" data-act="pickfile">Importar Excel</button></div></div><div class="sticky"><div class="card"><h2>Resultado</h2>${r?`<div class="res"><div class="mut">Resistencia calculada</div><div class="big">${F(r.Rg)} Ω</div>
 <div class="${r.ok?'ok':'bad'}" style="font-weight:700">${r.ok===null?'Define una resistencia objetivo':r.ok?'✔ Cumple':'✘ No cumple'} <span class="mut">(objetivo ${F(r.t)} Ω)</span></div>
 ${r.R1!==undefined?`<table class="s" style="margin-top:8px"><tr><td>R1, conductores</td><td>${F(r.R1)} Ω</td></tr><tr><td>R2, varillas</td><td>${F(r.R2)} Ω</td></tr><tr><td>Rm, resistencia mutua</td><td>${F(r.Rm)} Ω</td></tr></table>`:''}</div>`:'<p class="mut">Calcula el diseño para ver la resistencia y si cumple con el objetivo.</p>'}</div></div></div>`}

function v3base(){const r=S.res;if(!r)return`<div class="card"><h2>Reporte</h2><p>Aún no hay un diseño calculado. Completa el paso 2 para generar el reporte.</p><button class="b p" data-act="step" data-i="1">Ir al diseño</button></div>`;
 return`<div class="cols"><div class="card"><h2>Resumen del cálculo</h2><table class="s">
 <tr><td>Proyecto</td><td>${esc(S.name||'—')}</td></tr><tr><td>Ubicación</td><td>${esc(S.loc||'—')}</td></tr>
 <tr><td>Resistividad</td><td>${F(S.rho)} Ω·m</td></tr><tr><td>Configuración</td><td>${C[S.cfg].n}</td></tr>
 ${C[S.cfg].f.map(f=>`<tr><td class="mut">${f[1]}</td><td>${esc(S.p[S.cfg][f[0]])}</td></tr>`).join('')}
 <tr><td>Resistencia calculada</td><td>${F(r.Rg)} Ω</td></tr><tr><td>Resistencia objetivo</td><td>${F(r.t)} Ω</td></tr>
 <tr><td>Resultado</td><td class="${r.ok?'ok':'bad'}">${r.ok===null?'—':r.ok?'Cumple':'No cumple'}</td></tr></table></div><div class="sticky noprint"><div class="card"><h2>Acciones</h2><button class="b p" data-act="print">Exportar PDF</button><button class="b" data-act="save">Guardar proyecto</button><button class="b" data-act="step" data-i="3">Volver a mis proyectos</button></div></div></div>`}

/* Los datos de localStorage son NO confiables (pueden ser alterados): lista blanca de campos, tipos y rangos (OWASP A08:2025; ISO/IEC 27002:2022 8.28) */
const MAXP=50;
const cleanTxt=(v,n)=>(typeof v==='string'?v:'').replace(/[\u0000-\u001f\u007f]/g,'').trim().slice(0,n);
const own=(o,k)=>o!=null&&typeof o==='object'&&Object.prototype.hasOwnProperty.call(o,k);
/* ===== Mejoras pedidas por el cliente (correo del 25-11-2026): esquema gráfico y listado de materiales ===== */
const nums=()=>{const p={};for(const f of C[S.cfg].f)p[f[0]]=N(S.p[S.cfg][f[0]]);return p};
function meshGeom(L,LX,LY){const den=L-LX-LY,D=den>0?2*LX*LY/den:NaN,nx=isFinite(D)?Math.max(1,Math.round(LX/D)):1,ny=isFinite(D)?Math.max(1,Math.round(LY/D)):1,Lg=(nx+1)*LY+(ny+1)*LX;
 let note='';if(!(L>=2*(LX+LY)))note='El largo total de conductor no alcanza para cerrar el perímetro de la malla; revisa los datos.';
 else if(Math.abs(Lg-L)/L>0.1)note=`El largo total (${F(L)} m) no corresponde exactamente a una malla uniforme de ${nx} × ${ny} divisiones (${F(Lg)} m); el esquema es aproximado.`;
 return{D,nx,ny,Lg,note}}
function bomOf(cfg,p){const rows=[];let note='';
 const rods=(n,L)=>rows.push(['Varilla de puesta a tierra',n,'u',`Longitud ${F(L)} m c/u · total ${F(n*L)} m`]);
 if(cfg==='v1')rods(1,p.Lr);
 else if(cfg==='v2'){rods(2,p.Lr);rows.push(['Conductor horizontal',p.d,'m',`Une las 2 varillas, enterrado a ${F(p.h)} m`])}
 else if(cfg==='v3'){rods(3,p.Lr);rows.push(['Conductor horizontal',2*p.d,'m',`2 tramos de ${F(p.d)} m que unen las 3 varillas, enterrado a ${F(p.h)} m`])}
 else{const L=cfg==='sv'?p.Lt:p.Lc,g=meshGeom(L,p.LX,p.LY);note=g.note;
  rows.push(['Conductor de malla',L,'m',`Largo total de conductores, enterrado a ${F(p.h)} m`]);
  rows.push(['Malla reticulada',1,'u',`${F(p.LX)} × ${F(p.LY)} m · espaciamiento equivalente D ≈ ${F(g.D)} m · ${g.nx} × ${g.ny} divisiones`]);
  if(cfg==='sch')rods(p.nr,p.Lr)}
 return{rows,note}}
function schemaSvg(cfg,p){const W=480,H=240;let g='',lab='';
 if(cfg==='sv'||cfg==='sch'){const L=cfg==='sv'?p.Lt:p.Lc,m=meshGeom(L,p.LX,p.LY),k=Math.min(300/p.LX,150/p.LY),x0=70,y0=24,w=p.LX*k,h=p.LY*k;
  for(let i=0;i<=m.nx;i++){const x=x0+i*w/m.nx;g+=`<line x1="${x}" y1="${y0}" x2="${x}" y2="${y0+h}" stroke="var(--acc)" stroke-width="2"/>`}
  for(let j=0;j<=m.ny;j++){const y=y0+j*h/m.ny;g+=`<line x1="${x0}" y1="${y}" x2="${x0+w}" y2="${y}" stroke="var(--acc)" stroke-width="2"/>`}
  if(cfg==='sch'){const per=2*(p.LX+p.LY);for(let i=0;i<p.nr;i++){let t=i*per/p.nr,x,y;if(t<=p.LX){x=t;y=0}else if(t<=p.LX+p.LY){x=p.LX;y=t-p.LX}else if(t<=2*p.LX+p.LY){x=p.LX-(t-p.LX-p.LY);y=p.LY}else{x=0;y=p.LY-(t-2*p.LX-p.LY)}
   g+=`<circle cx="${x0+x*k}" cy="${y0+y*k}" r="5" fill="var(--bad)"/>`}}
  lab=`<text x="${x0+w/2}" y="${y0+h+16}" text-anchor="middle">LX = ${F(p.LX)} m</text><text x="${x0-6}" y="${y0+h/2}" text-anchor="end">LY = ${F(p.LY)} m</text><text x="${x0+w+10}" y="${y0+14}">D ≈ ${F(m.D)} m</text><text x="${x0+w+10}" y="${y0+30}">${m.nx} × ${m.ny} divisiones</text><text x="${x0+w+10}" y="${y0+46}">h = ${F(p.h)} m</text>`+(cfg==='sch'?`<text x="${x0+w+10}" y="${y0+62}">● ${p.nr} varillas · Lr = ${F(p.Lr)} m</text>`:'');
  return`<svg viewBox="0 0 ${W} ${H}" width="100%" role="img" aria-label="Esquema en planta de la malla de puesta a tierra">${g}${lab}</svg>`}
 const n=cfg==='v1'?1:cfg==='v2'?2:3,span=(n-1)*(p.d||0),k=Math.min(span>0?280/span:1e9,170/(p.h+p.Lr)),x0=90,ys=40;
 g+=`<line x1="20" y1="${ys}" x2="${W-20}" y2="${ys}" stroke="var(--mut)" stroke-dasharray="4 3"/><text x="22" y="${ys-6}">Superficie del terreno</text>`;
 const yc=ys+p.h*k,yb=yc+p.Lr*k;
 if(n>1)g+=`<line x1="${x0}" y1="${yc}" x2="${x0+span*k}" y2="${yc}" stroke="var(--acc)" stroke-width="3"/>`;
 for(let i=0;i<n;i++){const x=x0+i*(p.d||0)*k;g+=`<line x1="${x}" y1="${ys}" x2="${x}" y2="${yb}" stroke="var(--acc)" stroke-width="5"/>`}
 if(n>1)lab+=`<text x="${x0+span*k/2}" y="${yc-8}" text-anchor="middle">d = ${F(p.d)} m</text>`;
 lab+=`<text x="${x0+span*k+14}" y="${(yc+yb)/2}">Lr = ${F(p.Lr)} m</text><text x="${x0-10}" y="${(ys+yc)/2+4}" text-anchor="end">h = ${F(p.h||0)} m</text>`;
 return`<svg viewBox="0 0 ${W} ${H}" width="100%" role="img" aria-label="Esquema en elevación de las varillas y el conductor">${g}${lab}</svg>`}
function v3(){const base=v3base();if(!S.res)return base;const p=nums(),b=bomOf(S.cfg,p);
 return base+`<div class="card"><h2>Esquema del diseño</h2>${schemaSvg(S.cfg,p)}${b.note?`<p class="mut">${esc(b.note)}</p>`:''}</div>
 <div class="card"><h2>Listado de materiales</h2><table class="s" id="bom"><thead><tr><th>Ítem</th><th>Cantidad</th><th>Unidad</th><th>Detalle</th></tr></thead><tbody>${b.rows.map(r=>`<tr><td>${esc(r[0])}</td><td>${esc(F(r[1]))}</td><td>${esc(r[2])}</td><td>${esc(r[3])}</td></tr>`).join('')}</tbody></table>
 <p class="mut">Cantidades netas de diseño, sin holguras, conectores ni soldaduras. El material y el calibre se definen según la normativa aplicable y el criterio del proyectista.</p></div>`}
function load(){try{const a=JSON.parse(localStorage.getItem('spt-proyectos')||'[]');return Array.isArray(a)?a.filter(x=>x&&typeof x==='object'&&!Array.isArray(x)).slice(0,MAXP):[]}catch(e){return[]}}
function cleanProject(r){if(!r||typeof r!=='object')return null;const s=fresh();s.name=cleanTxt(r.name,80);s.loc=cleanTxt(r.loc,120);if(!s.name)return null;
 if(Array.isArray(r.meas))s.meas=r.meas.slice(0,100).map(m=>{const a=N(own(m,'a')?m.a:''),R=N(own(m,'R')?m.R:'');return{a:isFinite(a)?a:'',R:isFinite(R)?R:''}});
 s.mode=r.mode==='by'?'by':'avg';
 for(const k of Object.keys(s.ly)){const v=own(r.ly,k)?N(r.ly[k]):NaN;if(isFinite(v))s.ly[k]=v}
 s.cfg=own(C,r.cfg)?r.cfg:'sch';
 for(const c of Object.keys(C))for(const f of C[c].f){const v=own(r.p,c)&&own(r.p[c],f[0])?N(r.p[c][f[0]]):NaN;if(isFinite(v))s.p[c][f[0]]=v}
 const t=N(r.target);s.target=isFinite(t)?t:5;const rho=N(r.rho);s.rho=(rho>0&&rho<=LIM.rho)?rho:NaN;return s}
function save(){try{if(!S.name){toast('Ponle un nombre al proyecto en el paso 1.');return}
 const d={name:cleanTxt(S.name,80),loc:cleanTxt(S.loc,120),meas:S.meas.slice(0,100),mode:S.mode,ly:S.ly,rho:S.rho,cfg:S.cfg,p:S.p,target:S.target};
 const l=load(),i=l.findIndex(x=>x.name===d.name);if(i>=0)l[i]=d;else if(l.length>=MAXP){toast('Límite de '+MAXP+' proyectos guardados.');return}else l.push(d);
 localStorage.setItem('spt-proyectos',JSON.stringify(l));toast('Proyecto guardado en este dispositivo.')}catch(e){toast('No se pudo guardar en este navegador.')}}
function v4(){const l=load();return`<div class="card"><h2>Mis proyectos</h2>${l.length?l.map((p,i)=>`<div class="row" style="grid-template-columns:1fr auto auto"><span>${esc(p.name)}<br><span class="mut">${esc(p.loc||'')} · ${F(p.rho)} Ω·m</span></span><button class="b" data-act="open" data-i="${i}">Abrir</button><button class="x" aria-label="Eliminar" data-act="del" data-i="${i}">×</button></div>`).join(''):'<p class="mut">Aún no hay proyectos guardados.</p>'}
 <button class="b p" data-act="new">Nuevo proyecto</button></div>`}
function openP(i){const s=cleanProject(load()[i]);if(!s){toast('El proyecto guardado está dañado o fue alterado: no se pudo abrir.');return}
 for(const k of Object.keys(S))delete S[k];Object.assign(S,s);/* el resultado se recalcula, nunca se confía en el guardado */
 S.step=isFinite(S.rho)&&calcDesign()?2:1;render()}
function delP(i){const l=load();l.splice(i,1);try{localStorage.setItem('spt-proyectos',JSON.stringify(l))}catch(e){}render()}
function nuevo(){for(const k of Object.keys(S))delete S[k];Object.assign(S,fresh());render()}

/* Carga diferida de la librería XLSX con verificación de integridad (SRI). Si el archivo del CDN no coincide con el hash, el navegador lo bloquea.
   OWASP A03:2025 (cadena de suministro); ISO/IEC 27002:2022 5.21 y 8.8. Verificar el hash con tools/verificar-sri.sh */
const XLSX_URL='https://cdnjs.cloudflare.com/ajax/libs/xlsx/0.18.5/xlsx.full.min.js';
const XLSX_SRI='sha384-vtjasyidUo0kW94K5MXDXntzOJpQgBKXmE7e2Ga4LG0skTTLeBi97eFAXsqewJjw';
let xlsxP=null;
function loadXLSX(){if(window.XLSX)return Promise.resolve(window.XLSX);if(xlsxP)return xlsxP;
 xlsxP=new Promise((ok,no)=>{const s=document.createElement('script');s.src=XLSX_URL;s.integrity=XLSX_SRI;s.crossOrigin='anonymous';s.referrerPolicy='no-referrer';
  s.onload=()=>window.XLSX?ok(window.XLSX):no(new Error('sin XLSX'));s.onerror=()=>{s.remove();xlsxP=null;no(new Error('integridad'))};document.head.appendChild(s)});return xlsxP}
const MAX_FILE=2*1024*1024,EXT=/\.(xlsx|xls|csv)$/i;
// Importar Excel: detecta tabla de mediciones y parámetros de las hojas de cálculo del curso
$('#file').onchange=async e=>{const f=e.target.files[0];e.target.value='';if(!f)return;
 if(!EXT.test(f.name)){toast('Formato no admitido: usa .xlsx, .xls o .csv.');return}
 if(f.size>MAX_FILE){toast('El archivo supera el máximo de 2 MB.');return}
 let XLSX;try{XLSX=await loadXLSX()}catch(err){toast('No se pudo cargar o verificar la integridad de la librería de Excel. Importación cancelada.');return}
 try{const wb=XLSX.read(await f.arrayBuffer());let gotM=0,gotD=0,rhoX=NaN;
  for(const sn of wb.SheetNames.slice(0,20)){const rows=XLSX.utils.sheet_to_json(wb.Sheets[sn],{header:1,defval:null});
   if(!gotM)for(let i=0;i<rows.length&&!gotM;i++){const r=rows[i].map(c=>String(c??'').trim());
    const ca=r.findIndex(c=>/distancia|^a\s*\(m\)$/i.test(c)),cr=r.findIndex(c=>/^resistencia\s*r|^r\s*\(/i.test(c));
    if(ca>=0&&cr>=0){const m=[];for(let j=i+1;j<rows.length;j++){const a=rows[j][ca],R=rows[j][cr];if(typeof a==='number'&&typeof R==='number'&&m.length<100)m.push({a,R});else break}
     if(m.length){S.meas=m;gotM=m.length}}}
   const cid=/schwarz/i.test(sn)?'sch':/general/i.test(sn)?'sv':/3\s*elec/i.test(sn)?'v3':/2\s*elec/i.test(sn)?'v2':/1\s*elec/i.test(sn)?'v1':null;
   if(cid&&!gotD){const keys=C[cid].f.map(x=>x[0]);let n=0;
    rows.forEach(r=>r.forEach((c,i)=>{if(typeof c!=='string'||typeof r[i+1]!=='number')return;const k=c.trim();
     if(keys.includes(k)){S.p[cid][k]=r[i+1];n++}else if(k==='ρ')rhoX=r[i+1]}));
    if(n){gotD=n;S.cfg=cid}}}
  if(!gotM&&!gotD){toast('No encontré mediciones ni parámetros de diseño en ese Excel.');return}
  let msg=[];S.mode='avg';
  if(gotM){calcRho();msg.push(`${gotM} mediciones → ρ = ${F(S.rho)} Ω·m`)}
  else if(isFinite(rhoX)){S.rho=rhoX;S.note='Importada del Excel'}
  if(gotD)msg.push(`diseño: ${C[S.cfg].n}`);
  if(isFinite(S.rho)&&calcDesign())msg.push(`Rg = ${F(S.res.Rg)} Ω`);
  S.step=S.res?2:0;render();toast('Excel importado: '+msg.join(' · '))}
 catch(err){toast('No pude leer ese archivo. Usa .xlsx o .csv.')}};
/* Delegación de eventos: sin manejadores inline, para poder aplicar una CSP estricta (OWASP A02:2025; ISO/IEC 27002:2022 8.9) */
const PATH_RE=/^(name|loc|target|rho|ly\.[A-Za-z0-9]+|p\.[a-z0-9]+\.[A-Za-z0-9]+|meas\.\d{1,3}\.[aR])$/;
function bind(el){const path=el.dataset.bind;if(!PATH_RE.test(path))return;const seg=path.split('.');
 let o=S;for(let i=0;i<seg.length-1;i++){if(!own(o,seg[i]))return;o=o[seg[i]]}
 const k=seg[seg.length-1];if(!own(o,k))return;
 o[k]=path==='rho'?N(el.value):el.value.slice(0,path==='loc'?120:path==='name'?80:60);
 if(seg[0]==='meas'){const i=+seg[1];$('#ra'+i).textContent=F(rhoA(S.meas[i]));$('#ch').innerHTML=chart()}}
const ACT={
 step:el=>{const i=+el.dataset.i;S.step=[0,1,2,3].includes(i)?i:0;render()},
 pickfile:()=>$('#file').click(),
 example:()=>ejemplo(),
 addrow:()=>{if(S.meas.length>=100){toast('Máximo 100 mediciones.');return}S.meas.push({a:'',R:''});$('#rows').innerHTML=S.meas.map(rowH).join('')},
 delrow:el=>{S.meas.splice(+el.dataset.i,1);$('#rows').innerHTML=S.meas.map(rowH).join('');$('#ch').innerHTML=chart()},
 calcrho:()=>{if(calcRho()){render();toast('Resistividad calculada.')}},
 calcdesign:()=>{calcDesign();render()},
 print:()=>window.print(),
 save:()=>save(),
 open:el=>openP(+el.dataset.i),
 del:el=>delP(+el.dataset.i),
 new:()=>nuevo()};
const SEL={mode:el=>{S.mode=el.value==='by'?'by':'avg';render()},cfg:el=>{if(own(C,el.value)){S.cfg=el.value;S.res=null;render()}}};
document.addEventListener('click',e=>{const el=e.target.closest('[data-act]');if(el&&own(ACT,el.dataset.act))ACT[el.dataset.act](el)});
document.addEventListener('input',e=>{const el=e.target.closest('[data-bind]');if(el)bind(el)});
document.addEventListener('change',e=>{const el=e.target.closest('[data-sel]');if(el&&own(SEL,el.dataset.sel))SEL[el.dataset.sel](el)});
render();
