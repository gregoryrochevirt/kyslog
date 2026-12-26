/* kyslog — écran « Ports » (Administration › Ports) : composant commun de la section Ports v2 (ports-view.js,
   identique dans toutes les applis) : schémas par mode de déploiement, tableau Source → Destination | Port | Protocole.
   Données générées par tools/docs/schema-ports.py dans ports-data.js (window.PORTS_DATA, FR et EN, CSS compris).
   Langue = LANGUE de l'appli ; thème = celui de l'appli (kyTheme), suivi en direct. En tête : les ports réellement
   ouverts par cette instance (/api/v1/settings, ecoute). */
'use strict';

let portsVue = null;   // élément affiché (un seul écran Ports à la fois)

function themePorts() {
  return window.kyTheme && window.kyTheme.actuel() === 'clair' ? 'light' : 'dark';
}

if (window.kyTheme) {
  window.kyTheme.surChangement(() => {
    if (portsVue && portsVue.isConnected && window.PortsView) {
      portsVue.classList.remove('psv-auto', 'psv-light', 'psv-dark');
      portsVue.classList.add('psv-' + themePorts());
    }
  });
}

function ecranPorts(app, ctx) {
  if (!window.PORTS_DATA || !window.PortsView) { app.innerHTML = htmlErreur(new Error('ports-data.js')); return; }
  app.innerHTML = `<div class="ports-ecran">
    <div class="ph"><div class="ph-txt"><h1>${esc(t('ecran.ports'))}</h1><span class="releve" id="ports-ecoute"></span></div></div>
    <section class="card"><div class="card-body" id="ports-vue"></div></section>
  </div>`;
  portsVue = $('#ports-vue', app);
  window.PortsView.render(portsVue, window.PORTS_DATA, LANGUE === 'fr' ? 'fr' : 'en', themePorts());
  api('/api/v1/settings', { signal: ctx.signal }).then(reg => {
    if (!ctx.actif()) return;
    const ec = reg.ecoute || {};
    const p = [];
    if (ec.udp) p.push(`${ec.udp}/UDP`);
    if (ec.tcp) p.push(`${ec.tcp}/TCP`);
    $('#ports-ecoute').textContent = t('ports.ecoute', { p: p.join(' · ') || '—' });
  }).catch(() => { /* information facultative */ });
}
