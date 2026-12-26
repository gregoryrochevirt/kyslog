/* SPDX-License-Identifier: AGPL-3.0-or-later
   Socle — préférences du navigateur : thème et langue (socle § 3.2). Chargé de façon synchrone dans <head> (CSP
   script-src 'self', pas de script inline) : pose data-theme et lang sur <html> avant le premier rendu (aucun flash).
   Nom de l'appli : attribut data-appli de <html> (clés localStorage « <appli>.theme » et « <appli>.lang »).
   Thème : Automatique (prefers-color-scheme, suivi en direct) / Clair / Sombre. Langue : choix mémorisé, sinon
   langue du navigateur (fr si navigator.languages commence par fr, sinon en) ; suivie entre onglets.
   API : kyTheme.pref(), .choisir('auto'|'clair'|'sombre'), .html(), .brancher(racine), .surChangement(fn) ;
         kyLangue.actuelle(), .choisir('fr'|'en') (recharge la page), .html(), .brancher(racine). */
'use strict';
(function () {
  const appli = document.documentElement.dataset.appli || 'appli';
  const CLE = appli + '.theme', CLE_LANGUE = appli + '.lang';
  const mq = window.matchMedia ? window.matchMedia('(prefers-color-scheme: dark)') : null;
  const ecouteurs = [];
  const lire = (k) => { try { return localStorage.getItem(k); } catch (e) { return null; } };
  const ecrire = (k, v) => { try { localStorage.setItem(k, v); } catch (e) { /* stockage refusé : pour cette page */ } };
  function lirePref() { const v = lire(CLE); return ['auto', 'clair', 'sombre'].includes(v) ? v : 'auto'; }
  function effectif(p) { return p === 'auto' ? (mq && !mq.matches ? 'clair' : 'sombre') : p; }
  function appliquer() {
    const p = lirePref(), th = effectif(p);
    document.documentElement.setAttribute('data-theme', th);
    document.documentElement.setAttribute('data-theme-pref', p);
    ecouteurs.forEach(fn => { try { fn(th, p); } catch (e) { console.error(e); } });
  }
  function langueNavigateur() {
    const l = (navigator.languages && navigator.languages.length ? navigator.languages : [navigator.language || 'en']);
    for (const x of l) { const c = String(x).slice(0, 2).toLowerCase(); if (c === 'fr' || c === 'en') return c; }
    return 'en';
  }
  function langue() { const v = lire(CLE_LANGUE); return v === 'fr' || v === 'en' ? v : langueNavigateur(); }
  appliquer();
  document.documentElement.lang = langue();
  if (mq) {
    const suivre = () => { if (lirePref() === 'auto') appliquer(); };
    if (mq.addEventListener) mq.addEventListener('change', suivre); else if (mq.addListener) mq.addListener(suivre);
  }
  window.addEventListener('storage', e => {
    if (e.key === CLE) appliquer();
    if (e.key === CLE_LANGUE && e.newValue && e.newValue !== document.documentElement.lang) location.reload();
  });
  const lib = k => (typeof t === 'function' ? t(k) : k);
  window.kyTheme = {
    pref: lirePref,
    actuel: () => effectif(lirePref()),
    choisir(p) { ecrire(CLE, p); appliquer(); },
    surChangement(fn) { ecouteurs.push(fn); },
    html() {
      const p = lirePref();
      return `<div class="theme-choix" role="group" aria-label="${lib('theme.titre')}">${['auto', 'clair', 'sombre'].map(k =>
        `<button type="button" data-theme-choix="${k}" aria-pressed="${k === p}">${lib(`theme.${k}`)}</button>`).join('')}</div>`;
    },
    brancher(racine) {
      racine.querySelectorAll('[data-theme-choix]').forEach(b => b.addEventListener('click', ev => {
        ev.stopPropagation();
        window.kyTheme.choisir(b.dataset.themeChoix);
        racine.querySelectorAll('[data-theme-choix]').forEach(x => x.setAttribute('aria-pressed', String(x === b)));
      }));
    },
  };
  window.kyLangue = {
    actuelle: langue,
    choisir(code) { if (code !== langue()) { ecrire(CLE_LANGUE, code); location.reload(); } },
    html() {
      const l = langue();
      return `<div class="theme-choix langue-choix" role="group" aria-label="Langue / Language">${[['fr', 'Français'], ['en', 'English']].map(([c, n]) =>
        `<button type="button" lang="${c}" data-langue-choix="${c}" aria-pressed="${c === l}">${n}</button>`).join('')}</div>`;
    },
    brancher(racine) {
      racine.querySelectorAll('[data-langue-choix]').forEach(b => b.addEventListener('click', ev => {
        ev.stopPropagation();
        window.kyLangue.choisir(b.dataset.langueChoix);
      }));
    },
  };
})();
