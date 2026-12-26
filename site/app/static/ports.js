/* kyslog — écran « Ports » (Administration › Ports) : flux réseau (tableau), schémas de déploiement, règles de pare-feu.
   Données et SVG générés par tools/docs/schema-ports.py dans ports-data.js (window.PORTS_DATA, FR et EN) ; les
   couleurs des schémas viennent des variables --ps-* ci-dessous (styles.css, .ports-ecran). En tête : les ports
   réellement ouverts par cette instance (/api/reglages, ecoute). */
'use strict';

function ecranPorts(app, ctx) {
  const D = (window.PORTS_DATA || {})[LANGUE] || (window.PORTS_DATA || {}).en;
  if (!D) { app.innerHTML = htmlErreur(new Error('ports-data.js')); return; }
  const tableau = `<table class="tbl tbl-ports"><thead><tr>${D.entetes.map(h => `<th>${esc(h)}</th>`).join('')}</tr></thead>
    <tbody>${D.lignes.map(l => `<tr>${l.map((c, i) => `<td${i === 2 || i === 3 ? ' class="mono"' : ''}>${esc(c)}</td>`).join('')}</tr>`).join('')}</tbody></table>`;
  app.innerHTML = `<div class="ports-ecran">
    <div class="ph"><div class="ph-txt"><h1>${esc(t('ecran.ports'))}</h1><span class="releve" id="ports-ecoute"></span></div></div>
    <p class="ports-intro">${esc(D.intro)}</p>
    <section class="card">
      <div class="card-head">${ICO.serveur}<span class="card-title">${esc(D.flux_titre)}</span></div>
      <div class="card-body flush tbl-wrap">${tableau}</div>
      ${D.notes.length ? `<div class="card-body"><ul class="ports-notes">${D.notes.map(n => `<li>${esc(n)}</li>`).join('')}</ul></div>` : ''}
    </section>
    ${D.schemas.map(s => `<section class="card">
      <div class="card-head"><span class="card-title">${esc(s.titre)}<small>${esc(s.desc)}</small></span></div>
      <div class="card-body ports-schema">${s.svg}</div></section>`).join('')}
    ${D.parefeu.length ? `<section class="card"><div class="card-head"><span class="card-title">${esc(D.pf_titre)}</span></div>
      <div class="card-body">${D.parefeu.map((f, i) => `<div class="code"><div class="etiq">${esc(f.titre)}</div><pre>${esc(f.code)}</pre>
        <button type="button" class="btn btn-sm copier" data-pf="${i}">${esc(t('commun.copier'))}</button></div>`).join('')}</div></section>` : ''}
  </div>`;
  $$('[data-pf]', app).forEach(b => b.addEventListener('click', () => copier(D.parefeu[+b.dataset.pf].code)));
  api('/api/v1/settings', { signal: ctx.signal }).then(reg => {
    if (!ctx.actif()) return;
    const ec = reg.ecoute || {};
    const p = [];
    if (ec.udp) p.push(`${ec.udp}/UDP`);
    if (ec.tcp) p.push(`${ec.tcp}/TCP`);
    $('#ports-ecoute').textContent = t('ports.ecoute', { p: p.join(' · ') || '—' });
  }).catch(() => { /* information facultative */ });
}
