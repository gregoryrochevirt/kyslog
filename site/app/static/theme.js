/* kyslog — thème clair / sombre. Chargé de façon synchrone dans <head> (CSP script-src 'self', pas de script
   inline) : pose data-theme sur <html> avant le premier rendu (aucun flash). Préférence Auto / Clair / Sombre
   mémorisée dans localStorage « kyslog.theme » (propre au navigateur) ; Auto suit le système en direct
   (prefers-color-scheme). API : kyTheme.pref(), kyTheme.choisir('auto'|'clair'|'sombre'), kyTheme.html(). */
'use strict';
(function () {
  const CLE = 'kyslog.theme';
  const mq = window.matchMedia ? window.matchMedia('(prefers-color-scheme: dark)') : null;
  const ecouteurs = [];
  function lirePref() {
    try { const v = localStorage.getItem(CLE); return ['auto', 'clair', 'sombre'].includes(v) ? v : 'auto'; } catch (e) { return 'auto'; }
  }
  function effectif(p) { return p === 'auto' ? (mq && !mq.matches ? 'clair' : 'sombre') : p; }
  function appliquer() {
    const p = lirePref(), th = effectif(p);
    document.documentElement.setAttribute('data-theme', th);
    document.documentElement.setAttribute('data-theme-pref', p);
    ecouteurs.forEach(fn => { try { fn(th, p); } catch (e) { console.error(e); } });
  }
  appliquer();
  if (mq) {
    const suivre = () => { if (lirePref() === 'auto') appliquer(); };
    if (mq.addEventListener) mq.addEventListener('change', suivre); else if (mq.addListener) mq.addListener(suivre);
  }
  window.addEventListener('storage', e => { if (e.key === CLE) appliquer(); });   /* autres onglets */
  window.kyTheme = {
    pref: lirePref,
    actuel: () => effectif(lirePref()),
    choisir(p) { try { localStorage.setItem(CLE, p); } catch (e) { /* stockage refusé : pour cette page seulement */ } appliquer(); },
    surChangement(fn) { ecouteurs.push(fn); },
    /* boutons Auto / Clair / Sombre (libellés par t() si i18n est chargé) */
    html() {
      const p = lirePref();
      const lib = k => (typeof t === 'function' ? t(`theme.${k}`) : k);
      return `<div class="theme-choix" role="group" aria-label="${lib('titre')}">${['auto', 'clair', 'sombre'].map(k =>
        `<button type="button" data-theme-choix="${k}" aria-pressed="${k === p}">${lib(k)}</button>`).join('')}</div>`;
    },
    brancher(racine) {
      racine.querySelectorAll('[data-theme-choix]').forEach(b => b.addEventListener('click', ev => {
        ev.stopPropagation();
        window.kyTheme.choisir(b.dataset.themeChoix);
        racine.querySelectorAll('[data-theme-choix]').forEach(x => x.setAttribute('aria-pressed', String(x === b)));
      }));
    },
  };
})();
