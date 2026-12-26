/* SPDX-License-Identifier: AGPL-3.0-or-later
   Socle — interface commune de l'administration des applis locales (docs/socle.md) :
   connexion en deux temps (mot de passe, puis code TOTP si le compte l'a activé), assistant de premier démarrage
   (Code d'enrôlement → Compte administrateur → Double authentification → Accès centralisé → Terminé), menu
   utilisateur (Mon compte, Langue, Thème, À propos, Déconnexion), entrées « Administration » dans l'ordre du socle
   § 3.2 et leurs pages : Accès & sécurité, Système, Mises à jour, Configuration, Alertes, Journal d'audit, À propos.

   L'appli fournit (noyau commun aux applis de la charte) : $, $$, esc, t, tn, nf, api (erreurs ErreurApi {status, cle}),
   toast, copier, champJetons, htmlChargement, htmlErreur, fmtDateHeure, relatif, estAnnulation, octets, MOI, aLeRole,
   LANGUE ; et règle window.SOCLE = { appli: '<appli>', marque: grand => html, accueil: '#/…', fonctions: [html…] }.
   Les secrets (secret Keycloak, mot de passe de liaison AD, mot de passe SMTP) ne sont jamais renvoyés par l'API :
   champs vides = inchangé, case « effacer » = suppression. Le SVG du QR code est parsé, jamais injecté tel quel. */
'use strict';

const ts = (cle, p) => t(cle, Object.assign({ appli: SOCLE.appli }, p || {}));
let ERREUR_RETOUR = null;   /* motif d'un refus Keycloak (?erreur=…), posé par l'appli au démarrage */

const ICA = {
  cle: '<svg class="ico" viewBox="0 0 24 24"><circle cx="8" cy="15" r="4"/><path d="M10.8 12.2L20 3M16 7l3 3M14 9l2 2"/></svg>',
  bouclier: '<svg class="ico" viewBox="0 0 24 24"><path d="M12 3l7.5 3v5.5c0 4.6-3.2 8.2-7.5 9.5-4.3-1.3-7.5-4.9-7.5-9.5V6z"/><path d="M8.8 12l2.2 2.2 4.4-4.4"/></svg>',
  annuaire: '<svg class="ico" viewBox="0 0 24 24"><rect x="4" y="3.5" width="16" height="17" rx="1.5"/><path d="M8 3.5v17M11.5 8h5M11.5 12h5M11.5 16h3"/></svg>',
  personne: '<svg class="ico" viewBox="0 0 24 24"><circle cx="12" cy="8.5" r="3.8"/><path d="M4.5 20.5c.8-3.8 3.8-6 7.5-6s6.7 2.2 7.5 6"/></svg>',
  passerelle: '<svg class="ico" viewBox="0 0 24 24"><path d="M3 12h18M12 3a14 14 0 0 1 0 18M12 3a14 14 0 0 0 0 18"/><circle cx="12" cy="12" r="9"/></svg>',
  entrer: '<svg class="ico" viewBox="0 0 24 24"><path d="M10 4H5.5A1.5 1.5 0 0 0 4 5.5v13A1.5 1.5 0 0 0 5.5 20H10M14 16l4-4-4-4M18 12H8"/></svg>',
  sortir: '<svg class="ico" viewBox="0 0 24 24"><path d="M14 4h4.5A1.5 1.5 0 0 1 20 5.5v13a1.5 1.5 0 0 1-1.5 1.5H14M10 16l-4-4 4-4M6 12h10"/></svg>',
  coche: '<svg class="ico" viewBox="0 0 24 24"><path d="M5 12.5l4.5 4.5L19 7.5"/></svg>',
  suite: '<svg class="ico" viewBox="0 0 24 24"><path d="M9 5l7 7-7 7"/></svg>',
  plus: '<svg class="ico" viewBox="0 0 24 24"><path d="M12 5v14M5 12h14"/></svg>',
  poubelle: '<svg class="ico" viewBox="0 0 24 24"><path d="M4.5 7h15M9.5 7V4.5h5V7M6.5 7l1 13h9l1-13M10 11v5.5M14 11v5.5"/></svg>',
  test: '<svg class="ico" viewBox="0 0 24 24"><path d="M9 3.5h6M10 3.5v6L4.8 18.3A1.5 1.5 0 0 0 6.1 20.5h11.8a1.5 1.5 0 0 0 1.3-2.2L14 9.5v-6"/><path d="M7.5 14.5h9"/></svg>',
  info: '<svg class="ico" viewBox="0 0 24 24"><circle cx="12" cy="12" r="9"/><path d="M12 11v5.5M12 7.5h.01"/></svg>',
  alerte: '<svg class="ico" viewBox="0 0 24 24"><path d="M12 3.5l9.5 16.5h-19z"/><path d="M12 10v4.5M12 17.5h.01"/></svg>',
  horloge: '<svg class="ico" viewBox="0 0 24 24"><circle cx="12" cy="12" r="9"/><path d="M12 7v5l3.5 2"/></svg>',
  serveur: '<svg class="ico" viewBox="0 0 24 24"><rect x="4" y="4" width="16" height="6.5" rx="1"/><rect x="4" y="13.5" width="16" height="6.5" rx="1"/><path d="M7.5 7.25h.01M7.5 16.75h.01"/></svg>',
  telecharger: '<svg class="ico" viewBox="0 0 24 24"><path d="M12 4v11M7 10.5l5 5 5-5M5 19.5h14"/></svg>',
  envoyer: '<svg class="ico" viewBox="0 0 24 24"><path d="M3.5 11.5L20.5 4l-6 16.5-3.2-6.8z"/><path d="M11.3 13.7L20.5 4"/></svg>',
  /* menu Administration (formes inspirées des icônes lucide citées par le socle § 3.2) */
  m_acces: '<svg class="ico" viewBox="0 0 24 24"><path d="M12 3l7.5 3v5.5c0 4.6-3.2 8.2-7.5 9.5-4.3-1.3-7.5-4.9-7.5-9.5V6z"/><path d="M8.8 12l2.2 2.2 4.4-4.4"/></svg>',
  m_reglages: '<svg class="ico" viewBox="0 0 24 24"><circle cx="12" cy="12" r="3"/><path d="M12 2.5v3M12 18.5v3M2.5 12h3M18.5 12h3M5.3 5.3l2.1 2.1M16.6 16.6l2.1 2.1M5.3 18.7l2.1-2.1M16.6 7.4l2.1-2.1"/></svg>',
  m_systeme: '<svg class="ico" viewBox="0 0 24 24"><rect x="3.5" y="3.5" width="17" height="7" rx="1"/><rect x="3.5" y="13.5" width="10" height="7" rx="1"/><path d="M7 7h.01M7 17h.01"/><circle cx="18" cy="17" r="2.5"/></svg>',
  m_maj: '<svg class="ico" viewBox="0 0 24 24"><circle cx="12" cy="12" r="9"/><path d="M12 16.5v-9M8 11l4-4 4 4"/></svg>',
  m_config: '<svg class="ico" viewBox="0 0 24 24"><rect x="3" y="4" width="18" height="4.5" rx="1"/><path d="M5 8.5v10A1.5 1.5 0 0 0 6.5 20h11a1.5 1.5 0 0 0 1.5-1.5v-10M10 12.5h4"/></svg>',
  m_alertes: '<svg class="ico" viewBox="0 0 24 24"><path d="M6 16.5V11a6 6 0 0 1 12 0v5.5l1.5 2h-15z"/><path d="M10 20.5a2 2 0 0 0 4 0"/></svg>',
  m_audit: '<svg class="ico" viewBox="0 0 24 24"><path d="M7 3.5h10.5A1.5 1.5 0 0 1 19 5v14.5a1 1 0 0 1-1 1H7.5A2.5 2.5 0 0 1 5 18V5.5"/><path d="M9 8h6M9 11.5h6M9 15h4"/></svg>',
  m_ports: '<svg class="ico" viewBox="0 0 24 24"><rect x="3.5" y="9" width="5" height="6" rx="1"/><rect x="15.5" y="4" width="5" height="6" rx="1"/><rect x="15.5" y="14" width="5" height="6" rx="1"/><path d="M8.5 12h3.5M12 7v10M12 7h3.5M12 17h3.5"/></svg>',
  m_apropos: '<svg class="ico" viewBox="0 0 24 24"><circle cx="12" cy="12" r="9"/><path d="M12 11v5.5M12 7.5h.01"/></svg>',
};

/* entrées Administration (socle § 3.2) : route, clé de libellé, icône, rôle minimum (null = sans session) */
const SOCLE_MENU = [
  { route: 'access', cle: 'adm.acces', ico: 'm_acces', role: 'admin' },
  { route: 'settings', cle: 'adm.reglages', ico: 'm_reglages', role: 'admin' },
  { route: 'system', cle: 'adm.systeme', ico: 'm_systeme', role: 'reader' },
  { route: 'updates', cle: 'adm.maj', ico: 'm_maj', role: 'reader' },
  { route: 'config', cle: 'adm.config', ico: 'm_config', role: 'admin' },
  { route: 'alerts', cle: 'adm.alertes', ico: 'm_alertes', role: 'admin' },
  { route: 'audit', cle: 'adm.audit', ico: 'm_audit', role: 'reader' },
  { route: 'ports', cle: 'adm.ports', ico: 'm_ports', role: 'reader' },
];
/* écrans du socle, à fusionner dans la table de routage de l'appli */
const SOCLE_ECRANS = {
  access: { fn: (a, c) => ecranAccesSecurite(a, c), titre: 'adm.acces', role: 'admin' },
  system: { fn: (a, c) => ecranSysteme(a, c), titre: 'adm.systeme', role: 'reader' },
  updates: { fn: (a, c) => ecranMisesAJour(a, c), titre: 'adm.maj', role: 'reader' },
  config: { fn: (a, c) => ecranConfiguration(a, c), titre: 'adm.config', role: 'admin' },
  alerts: { fn: (a, c) => ecranAlertes(a, c), titre: 'adm.alertes', role: 'admin' },
  audit: { fn: (a, c) => ecranAudit(a, c), titre: 'adm.audit', role: 'reader' },
  about: { fn: (a, c) => ecranAPropos(a, c), titre: 'adm.apropos', role: 'reader' },
};
/* HTML du groupe « Administration » de la barre latérale ; sansReglages : l'appli n'a pas de page Réglages */
function socleNavAdmin({ sansReglages = false } = {}) {
  return `<div class="nav-group-title">${esc(t('adm.groupe'))}</div>` + SOCLE_MENU
    .filter(m => !(sansReglages && m.route === 'settings') && aLeRole(m.role))
    .map(m => `<a class="nav-item" href="#/${m.route}" data-route="${m.route}">${ICA[m.ico].replace('class="ico"', 'class="ico ico-violet"')}<span>${esc(t(m.cle))}</span></a>`).join('');
}

/* ------------------------------------------------------------------ utilitaires */
function texteRefus(e) {
  if (!e) return t('refus.inconnu');
  if (e.status === 0) return e.message;
  const d = String(e.message || e).replace(/[.\s]+$/, '');
  return d.charAt(0).toUpperCase() + d.slice(1) + '.';
}
function dateEpoch(s) {
  if (s === null || s === undefined || s === '' || Number.isNaN(Number(s))) return null;
  return new Date(Number(s) * 1000).toISOString();
}
const quand = s => { const d = dateEpoch(s); return d ? `${fmtDateHeure(d)} <span class="faible">(${esc(relatif(d))})</span>` : '<span class="faible">—</span>'; };
function libRole(r) { return ['admin', 'operator', 'reader'].includes(r) ? t(`role.${r}`) : String(r || '—'); }
function libMethode(m) { return ['passerelle', 'local', 'oidc', 'ad', 'dev', 'jeton', 'console'].includes(m) ? t(`source.${m}`) : String(m || '—'); }
function insererQr(conteneur, svgTexte) {
  if (!svgTexte) return false;
  const doc = new DOMParser().parseFromString(svgTexte, 'image/svg+xml');
  const svg = doc.documentElement;
  if (!svg || svg.nodeName.toLowerCase() !== 'svg' || doc.querySelector('parsererror')) return false;
  svg.querySelectorAll('script, foreignObject').forEach(n => n.remove());
  svg.querySelectorAll('*').forEach(n => [...n.attributes].forEach(a => { if (/^on/i.test(a.name) || /^\s*javascript:/i.test(a.value)) n.removeAttribute(a.name); }));
  svg.setAttribute('role', 'img');
  svg.setAttribute('aria-label', t('wiz.qr_aria'));
  conteneur.appendChild(document.importNode(svg, true));
  return true;
}
const groupes4 = s => String(s || '').replace(/(.{4})(?=.)/g, '$1 ');
function focusDiffere(el, zone) {
  setTimeout(() => {
    const a = document.activeElement;
    if (el && el.isConnected && (!a || a === document.body || !zone.contains(a))) el.focus();
  }, 30);
}
async function executer(bt, fn) {
  bt.disabled = true;
  try { return await fn(); } finally { bt.disabled = false; }
}
function dialogue({ titre, large = false, surFermer } = {}) {
  const precedent = document.activeElement;
  const voile = document.createElement('div');
  voile.className = 'voile voile-dlg';
  const d = document.createElement('div');
  d.className = 'dlg' + (large ? ' dlg-large' : '');
  d.setAttribute('role', 'dialog');
  d.setAttribute('aria-modal', 'true');
  d.setAttribute('aria-label', titre);
  d.innerHTML = `<div class="dlg-tete"><h2>${esc(titre)}</h2><button type="button" class="btn-fermer" title="${esc(t('commun.fermer_echap'))}">×</button></div><div class="dlg-corps"></div>`;
  function echap(e) { if (e.key === 'Escape') { e.stopPropagation(); fermer(); } }
  function fermer() {
    document.removeEventListener('keydown', echap, true);
    voile.remove(); d.remove();
    if (precedent && precedent.focus) precedent.focus();
    if (surFermer) surFermer();
  }
  voile.addEventListener('click', fermer);
  $('.btn-fermer', d).addEventListener('click', fermer);
  document.addEventListener('keydown', echap, true);
  document.body.append(voile, d);
  return { el: $('.dlg-corps', d), fermer };
}
function confirmer(titre, texte, libelle = t('commun.confirmer')) {
  return new Promise(res => {
    let reponse = false;
    const dl = dialogue({ titre, surFermer: () => res(reponse) });
    dl.el.innerHTML = `<p class="dlg-texte"></p><div class="btn-ligne"><button type="button" class="btn btn-ghost" data-r="non">${esc(t('commun.annuler'))}</button>
      <button type="button" class="btn btn-danger-plein" data-r="oui">${esc(libelle)}</button></div>`;
    $('.dlg-texte', dl.el).textContent = texte;
    dl.el.addEventListener('click', e => {
      const b = e.target.closest('[data-r]');
      if (!b) return;
      reponse = b.dataset.r === 'oui';
      dl.fermer();
    });
    $('[data-r="non"]', dl.el).focus();
  });
}
/* ré-authentification (socle § 3.4) : 401 auth.reauth -> mot de passe ou code TOTP, puis nouvel essai */
function demanderReauth() {
  return new Promise(res => {
    let valeur = null;
    const dl = dialogue({ titre: t('reauth.titre'), surFermer: () => res(valeur) });
    dl.el.innerHTML = `<form class="form-pile" novalidate><p class="dlg-texte">${esc(t('reauth.texte'))}</p>
      <div class="champ"><label for="ra-v">${esc(t('reauth.champ'))}</label><input class="input" id="ra-v" type="password" autocomplete="current-password" required></div>
      <div class="btn-ligne"><button type="button" class="btn btn-ghost" data-r="non">${esc(t('commun.annuler'))}</button><button type="submit" class="btn btn-primary">${esc(t('commun.confirmer'))}</button></div></form>`;
    const f = $('form', dl.el);
    $('[data-r="non"]', f).addEventListener('click', () => dl.fermer());
    f.addEventListener('submit', e => { e.preventDefault(); const v = $('#ra-v', f).value; if (v) { valeur = v; dl.fermer(); } });
    focusDiffere($('#ra-v', f), dl.el);
  });
}
async function avecReauth(appel) {
  try { return await appel({}); }
  catch (e) {
    if (e.cle !== 'auth.reauth') throw e;
    const v = await demanderReauth();
    if (v === null) { const a = new Error('annulé'); a.name = 'AbortError'; throw a; }
    return appel({ confirmation: v });
  }
}
const resultatOk = lignes => `<div class="resultat ok">${ICA.coche}<dl>${lignes.map(([k, v]) => `<dt>${esc(k)}</dt><dd>${v}</dd>`).join('')}</dl></div>`;
const resultatKo = ex => `<div class="resultat ko" role="alert">${ICA.alerte}<span>${esc(t('ac.test_ko', { e: texteRefus(ex) }))}</span></div>`;
const pillEtat = actif => actif ? `<span class="pill pill-ok">${esc(t('commun.actif'))}</span>` : `<span class="pill">${esc(t('commun.inactif'))}</span>`;
function entetePage(titre, actions = '') {
  return `<div class="ph"><div class="ph-txt"><h1>${esc(titre)}</h1><span class="releve" id="releve"></span></div>${actions ? `<div class="ph-actions">${actions}</div>` : ''}</div>`;
}
function releve() { const r = $('#releve'); if (r) r.textContent = t('commun.releve', { h: new Date().toLocaleTimeString(LANGUE === 'fr' ? 'fr-FR' : 'en-GB') }); }
/* bloc QR code + clé + lien otpauth replié (socle § 2.3 étape 3) */
function htmlBlocTotp() {
  return `<div class="totp-bloc"><div class="qr" data-qr></div>
      <ol class="totp-instr"><li>${esc(t('wiz.totp_1'))}</li><li>${esc(t('wiz.totp_2'))}</li><li>${esc(t('wiz.totp_3'))}</li></ol></div>
    <div class="champ"><span class="lbl">${esc(t('wiz.cle'))}</span>
      <div class="secret-ligne"><code class="secret" data-secret></code><button type="button" class="btn btn-sm" data-copier-secret>${esc(t('commun.copier'))}</button></div></div>
    <details class="avance"><summary>${esc(t('wiz.lien'))} otpauth://</summary><div class="secret-ligne"><code class="secret petit" data-uri></code><button type="button" class="btn btn-sm" data-copier-uri>${esc(t('commun.copier'))}</button></div></details>`;
}
function remplirBlocTotp(zone, b) {
  const qr = $('[data-qr]', zone);
  if (!insererQr(qr, b.qr_svg)) qr.replaceWith(Object.assign(document.createElement('div'), { className: 'qr-absent', textContent: t('wiz.qr_absent') }));
  $('[data-secret]', zone).textContent = groupes4(b.totp_secret);
  $('[data-uri]', zone).textContent = b.otpauth || '';
  $('[data-copier-secret]', zone).addEventListener('click', () => copier(b.totp_secret || ''));
  $('[data-copier-uri]', zone).addEventListener('click', () => copier(b.otpauth || ''));
}
const champCode6 = (id, aide = 'wiz.totp_aide') => `<div class="champ"><label for="${id}">${esc(t('wiz.code6'))}</label>
  <input class="input mono input-totp" id="${id}" inputmode="numeric" autocomplete="one-time-code" maxlength="6" pattern="[0-9]{6}" required aria-describedby="${id}-aide">
  <span class="aide" id="${id}-aide">${esc(t(aide))}</span></div>`;
function suiviMdp(champ, aide) {
  champ.addEventListener('input', () => {
    const l = champ.value.length;
    aide.textContent = l === 0 ? t('wiz.mdp_min') : l < 12 ? t('wiz.mdp_compte', { n: l }) : t('wiz.mdp_ok', { n: l });
    aide.classList.toggle('ok-txt', l >= 12);
  });
}
const preferences = () => `<div class="socle-prefs">${kyLangue.html()}${kyTheme.html()}</div>`;
function brancherPreferences(z) { kyTheme.brancher(z); kyLangue.brancher(z); }

/* ================================================================== connexion (deux temps) */
function ecranConnexion(hote, etat, { ancre = '', expiree = false, surConnecte }) {
  const formulaire = etat.local || etat.ad;
  const suivant = '/' + (ancre && ancre.startsWith('#/') ? ancre : SOCLE.accueil);
  const aideId = t(etat.ad && etat.local ? 'cnx.aide_id_mixte' : etat.ad ? 'cnx.aide_id_ad' : 'cnx.aide_id_local');
  const erreurRetour = ERREUR_RETOUR;
  ERREUR_RETOUR = null;
  hote.innerHTML = `<div class="auth-wrap">
    <aside class="auth-side">
      <div>${SOCLE.marque(true)}<p class="tagline">${esc(t('cnx.tagline'))}</p>
        <div class="auth-feats">${(SOCLE.fonctions || []).map(f => `<div class="auth-feat">${f}</div>`).join('')}<div class="auth-feat">${ICA.bouclier}Keycloak, Active Directory</div></div></div>
      <div class="auth-bas"><div class="auth-host">${ICA.serveur}<span>${esc(etat.hote || location.host)}</span></div>${preferences()}</div>
    </aside>
    <main class="auth-main"><div class="auth-card" id="cx-carte"></div></main></div>`;
  brancherPreferences(hote);
  const carte = $('#cx-carte', hote);

  function premier() {
    carte.innerHTML = `<h1>${esc(t('cnx.titre'))}</h1><p class="lead">${esc(ts('cnx.lead'))}</p>
      ${expiree ? `<div class="note note-warn">${ICA.horloge}<span>${esc(t('cnx.expiree'))}</span></div>` : ''}
      <div id="cx-retour"></div>
      ${etat.oidc ? `<a class="btn btn-primary btn-grand btn-block" id="cx-oidc" href="/auth/oidc?suivant=${esc(encodeURIComponent(suivant))}">${ICA.cle}${esc(t('cnx.keycloak'))}</a>` : ''}
      ${etat.oidc && formulaire ? `<div class="ou">${esc(t(etat.local && !etat.ad ? 'cnx.ou_local' : 'cnx.ou_mdp'))}</div>` : ''}
      ${formulaire ? `<form class="form-pile" id="f-cnx" novalidate>
        <div class="champ"><label for="cx-u">${esc(t('cnx.identifiant'))}</label>
          <input class="input" id="cx-u" autocomplete="username" autocapitalize="none" spellcheck="false" required aria-describedby="cx-u-aide">
          <span class="aide" id="cx-u-aide">${esc(aideId)}</span></div>
        <div class="champ"><label for="cx-p">${esc(t('cnx.mdp'))}</label>
          <input class="input" id="cx-p" type="password" autocomplete="current-password" required></div>
        <div class="form-erreur" id="cx-err" role="alert"></div>
        <button class="btn btn-primary btn-grand btn-block" type="submit">${ICA.entrer}${esc(t('cnx.entrer'))}</button>
      </form>` : ''}
      ${!etat.oidc && !formulaire ? `<div class="note note-warn">${ICA.alerte}<span>${esc(ts(etat.passerelle ? 'cnx.aucune_methode_portail' : 'cnx.aucune_methode'))}</span></div>` : ''}
      ${etat.passerelle ? `<p class="auth-pied">${ICA.passerelle}<span>${esc(ts('cnx.portail'))}</span></p>` : ''}
      <p class="auth-pied"><button type="button" class="lien-btn" id="cx-apropos">${esc(t('apropos.menu'))}</button><span class="faible">· v${esc(etat.version || '')}</span></p>`;
    $('#cx-apropos', carte).addEventListener('click', () => ouvrirAPropos());
    if (erreurRetour) {
      $('#cx-retour', carte).innerHTML = `<div class="note note-danger" role="alert">${ICA.alerte}<span></span></div>`;
      $('#cx-retour span', carte).textContent = t('cnx.refus_keycloak', { e: erreurRetour });
    }
    const form = $('#f-cnx', carte);
    if (!form) { const k = $('#cx-oidc', carte); if (k) k.focus(); return; }
    const u = $('#cx-u', form), p = $('#cx-p', form), err = $('#cx-err', form);
    focusDiffere(u, carte);
    form.addEventListener('input', () => { err.textContent = ''; });
    form.addEventListener('submit', async e => {
      e.preventDefault();
      const username = u.value.trim();
      if (!username) { err.textContent = t('cnx.err_id'); u.focus(); return; }
      if (!p.value) { err.textContent = t('cnx.err_mdp'); p.focus(); return; }
      await executer($('button[type="submit"]', form), async () => {
        try {
          const r = await api('/api/v1/auth/login', { method: 'POST', body: { username, password: p.value }, publique: true });
          if (r.etape) deuxieme(r); else surConnecte(r);
        } catch (ex) {
          err.textContent = texteRefus(ex);
          p.value = '';
          (ex.status === 429 ? u : p).focus();
        }
      });
    });
  }

  /* deuxième écran : code TOTP, ou enregistrement de l'application (compte créé « TOTP à la première connexion ») */
  function deuxieme(r) {
    const enrol = r.etape === 'totp_enrolement';
    carte.innerHTML = `<h1>${esc(t(enrol ? 'cnx.enrol_titre' : 'cnx.totp_titre'))}</h1><p class="lead">${esc(t(enrol ? 'cnx.enrol_lead' : 'cnx.totp_lead'))}</p>
      <form class="form-pile" id="f-totp" novalidate>${enrol ? htmlBlocTotp() : ''}${champCode6('cx-t', enrol ? 'wiz.totp_aide' : 'cnx.totp_aide')}
        <div class="form-erreur" id="cx-err" role="alert"></div>
        <div class="btn-ligne"><button type="button" class="btn btn-ghost" id="cx-retour-1">${esc(t('commun.revenir'))}</button>
          <button class="btn btn-primary" type="submit">${ICA.entrer}${esc(t(enrol ? 'wiz.activer' : 'cnx.valider'))}</button></div></form>`;
    const f = $('#f-totp', carte), c = $('#cx-t', f), err = $('#cx-err', f);
    if (enrol) remplirBlocTotp(f, r);
    focusDiffere(c, carte);
    $('#cx-retour-1', f).addEventListener('click', premier);
    f.addEventListener('submit', async e => {
      e.preventDefault();
      const code = c.value.replace(/\s+/g, '');
      if (!/^\d{6}$/.test(code)) { err.textContent = t('cnx.err_totp'); c.focus(); return; }
      await executer($('button[type="submit"]', f), async () => {
        try { surConnecte(await api('/api/v1/auth/totp', { method: 'POST', body: { ticket: r.ticket, code }, publique: true })); }
        catch (ex) {
          c.value = '';
          if (ex.status === 400) { premier(); toast(texteRefus(ex), true); return; }
          err.textContent = texteRefus(ex); c.focus();
        }
      });
    });
  }
  premier();
}

/* ================================================================== assistant de premier démarrage (socle § 2.3) */
function ecranAssistant(hote, statut, { surFin, methodes }) {
  /* frise : étapes présentes seulement, numérotées dans l'ordre du socle (4 Machine : appliances seulement) */
  const ETAPES = [['code', 'wiz.e_code'], ['account', 'wiz.e_compte'], ['totp', 'wiz.e_totp'], ['access', 'wiz.e_acces'], ['done', 'wiz.e_fin']]
    .filter(([id]) => (statut.steps || []).includes(id));
  let session = null, cocheTotp = statut.totp_default !== false, nomCompte = statut.admin_user || `${SOCLE.appli}-admin`, totpActif = false;
  hote.innerHTML = `<div class="setup-wrap">
    <div class="setup-marque">${SOCLE.marque()}<span class="setup-sous">${esc(t('wiz.titre_page'))}</span><span class="setup-hote mono">${esc(statut.hostname || location.host)}</span></div>
    <section class="card setup-carte">
      <div class="card-head">${ICA.bouclier}<span class="card-title">${esc(t('wiz.titre_page'))}</span>${preferences()}</div>
      <div class="wiz"><ol class="wiz-etapes"></ol><div class="wiz-main"></div></div>
    </section></div>`;
  brancherPreferences(hote);
  const liste = $('.wiz-etapes', hote), main = $('.wiz-main', hote);

  function cadre(id, lead, corps, cible) {
    const n = ETAPES.findIndex(([x]) => x === id);
    liste.innerHTML = ETAPES.map(([, lib], i) => `<li class="wiz-etape${i === n ? ' cur' : i < n ? ' fait' : ''}"${i === n ? ' aria-current="step"' : ''}>
      <span class="n">${i < n ? ICA.coche : i + 1}</span><span class="t">${esc(t(lib))}</span></li>`).join('');
    main.innerHTML = `<h3>${esc(t(ETAPES[n][1]))}</h3>${lead ? `<p class="wiz-lead">${esc(lead)}</p>` : ''}${corps}`;
    const f = (cible && $(cible, main)) || $('input:not([disabled]):not([type="hidden"]):not([type="checkbox"])', main) || $('button[type="submit"]', main);
    if (f) focusDiffere(f, main);
  }
  function erreurSession(ex, err) {
    if (ex.status === 400) {
      err.innerHTML = `${esc(texteRefus(ex))} <button type="button" class="btn btn-sm" data-recommencer>${esc(t('wiz.recommencer'))}</button>`;
      $('[data-recommencer]', err).addEventListener('click', () => location.reload());
    } else err.textContent = texteRefus(ex);
  }

  function etapeCode() {
    const autre = methodes && (methodes.oidc || methodes.ad || methodes.passerelle);
    cadre('code', ts('wiz.code_lead'), `<form class="form-pile" id="w-f" novalidate>
        <div class="champ"><label for="w-code">${esc(t('wiz.e_code'))}</label>
          <input class="input code-input mono" id="w-code" autocomplete="off" autocapitalize="characters" spellcheck="false" maxlength="19" placeholder="XXXX-XXXX-XXXX-XXXX" required aria-describedby="w-code-aide">
          <span class="aide" id="w-code-aide">${esc(ts('wiz.code_aide'))}</span></div>
        <div class="note">${ICA.info}<span>${esc(t('wiz.code_nouveau'))} <code>docker exec ${esc(SOCLE.appli)} ${esc(SOCLE.appli)}-ctl enroll-code --new</code></span></div>
        <div class="form-erreur" id="w-err" role="alert"></div>
        <div class="btn-ligne">${autre ? `<button type="button" class="btn btn-ghost" id="w-cnx">${esc(t('wiz.vers_cnx'))}</button>` : ''}
          <button class="btn btn-primary" type="submit">${esc(t('wiz.continuer'))}${ICA.suite}</button></div></form>`);
    const f = $('#w-f', main), champ = $('#w-code', f), err = $('#w-err', f);
    const cnx = $('#w-cnx', f);
    if (cnx) cnx.addEventListener('click', () => surFin(null));
    /* mise en forme XXXX-XXXX-XXXX-XXXX pendant la saisie */
    champ.addEventListener('input', () => {
      const brut = champ.value.toUpperCase().replace(/[^0-9A-F]/g, '').slice(0, 16);
      champ.value = brut.replace(/(.{4})(?=.)/g, '$1-');
      err.textContent = '';
    });
    f.addEventListener('submit', async e => {
      e.preventDefault();
      const code = champ.value.replace(/-/g, '');
      if (!code) { err.textContent = t('wiz.err_code_vide'); return; }
      await executer($('button[type="submit"]', f), async () => {
        try { session = (await api('/api/v1/setup/start', { method: 'POST', body: { code }, publique: true })).session; etapeCompte(); }
        catch (ex) {
          if (ex.status === 409) {
            err.innerHTML = `${esc(texteRefus(ex))} <button type="button" class="btn btn-sm" id="w-vers-cnx">${esc(t('wiz.vers_cnx'))}</button>`;
            $('#w-vers-cnx', f).addEventListener('click', () => location.reload());
          } else err.textContent = texteRefus(ex);
        }
      });
    });
  }

  function etapeCompte() {
    cadre('account', t('wiz.compte_lead'), `<form class="form-pile" id="w-f" novalidate>
        <div class="champ"><label for="w-u">${esc(t('cnx.identifiant'))}</label>
          <input class="input" id="w-u" autocomplete="username" autocapitalize="none" spellcheck="false" value="${esc(nomCompte)}" required aria-describedby="w-u-aide">
          <span class="aide" id="w-u-aide">${esc(t('wiz.id_aide'))}</span></div>
        <div class="champ"><label for="w-p">${esc(t('cnx.mdp'))}</label>
          <input class="input" id="w-p" type="password" autocomplete="new-password" minlength="12" required aria-describedby="w-p-aide">
          <span class="aide" id="w-p-aide">${esc(t('wiz.mdp_min'))}</span></div>
        <div class="champ"><label for="w-p2">${esc(t('wiz.mdp_conf'))}</label>
          <input class="input" id="w-p2" type="password" autocomplete="new-password" required></div>
        <label class="case case-forte"><input type="checkbox" id="w-totp"${cocheTotp ? ' checked' : ''}> ${esc(t('wiz.case_totp'))}</label>
        <span class="aide">${esc(t('wiz.case_totp_aide'))}</span>
        <div class="form-erreur" id="w-err" role="alert"></div>
        <div class="btn-ligne"><button class="btn btn-primary" type="submit">${esc(t('wiz.continuer'))}${ICA.suite}</button></div></form>`, '#w-p');
    const f = $('#w-f', main), u = $('#w-u', f), p = $('#w-p', f), p2 = $('#w-p2', f), err = $('#w-err', f);
    suiviMdp(p, $('#w-p-aide', f));
    f.addEventListener('input', () => { err.textContent = ''; });
    f.addEventListener('submit', async e => {
      e.preventDefault();
      const username = u.value.trim();
      cocheTotp = $('#w-totp', f).checked;
      if (!/^[a-z][a-z0-9_-]{2,31}$/.test(username)) { err.textContent = t('wiz.err_id'); u.focus(); return; }
      if (p.value.length < 12) { err.textContent = t('wiz.err_mdp'); p.focus(); return; }
      if (p.value !== p2.value) { err.textContent = t('wiz.err_conf'); p2.focus(); return; }
      await executer($('button[type="submit"]', f), async () => {
        try {
          const r = await api('/api/v1/setup/account', { method: 'POST', body: { session, username, password: p.value, confirmation: p2.value, totp: cocheTotp }, publique: true });
          nomCompte = username;
          if (r && r.totp_secret) etapeTotp(r); else suiteApresTotp();
        } catch (ex) { erreurSession(ex, err); }
      });
    });
  }

  function etapeTotp(b) {
    cadre('totp', t('wiz.totp_lead'), `<form class="form-pile" id="w-f" novalidate>${htmlBlocTotp()}
        <div class="note">${ICA.horloge}<span>${esc(t('wiz.cle_note'))}</span></div>
        ${champCode6('w-t')}
        <div class="form-erreur" id="w-err" role="alert"></div>
        <div class="btn-ligne"><button class="btn btn-primary" type="submit">${ICA.bouclier}${esc(t('wiz.activer'))}</button></div></form>`, '#w-t');
    const f = $('#w-f', main), c = $('#w-t', f), err = $('#w-err', f);
    remplirBlocTotp(f, b);
    f.addEventListener('submit', async e => {
      e.preventDefault();
      const code = c.value.replace(/\s+/g, '');
      if (!/^\d{6}$/.test(code)) { err.textContent = t('cnx.err_totp'); c.focus(); return; }
      await executer($('button[type="submit"]', f), async () => {
        try { await api('/api/v1/setup/totp', { method: 'POST', body: { session, code }, publique: true }); totpActif = true; suiteApresTotp(); }
        catch (ex) { c.value = ''; if (ex.status === 401) { err.textContent = t('wiz.err_totp'); c.focus(); } else erreurSession(ex, err); }
      });
    });
  }
  function suiteApresTotp() { if (ETAPES.some(([x]) => x === 'access')) etapeAcces(); else etapeFin(); }

  /* étape 5 : Keycloak et/ou Active Directory, mêmes champs que la page Accès & sécurité */
  function etapeAcces() {
    cadre('access', ts('wiz.acces_lead'), `<div class="form-pile">
      <details class="avance" open><summary>${ICA.cle} Keycloak (OIDC)</summary><div id="w-oidc"></div></details>
      <details class="avance"><summary>${ICA.annuaire} Active Directory (LDAPS)</summary><div id="w-ad"></div></details>
      <div class="form-erreur" id="w-err" role="alert"></div>
      <div class="btn-ligne"><button type="button" class="btn btn-ghost" id="w-passer">${esc(t('wiz.passer'))}</button>
        <button type="button" class="btn btn-primary" id="w-suite">${esc(t('wiz.continuer'))}${ICA.suite}</button></div></div>`, '#w-suite');
    const err = $('#w-err', main);
    const ecrire = async (quoi, corps) => (await api('/api/v1/setup/access', { method: 'PUT', body: { session, [quoi]: corps }, publique: true })).access;
    const tester = (quoi, extra) => api('/api/v1/setup/access/test', { method: 'POST', body: Object.assign({ session, kind: quoi }, extra || {}), publique: true });
    api('/api/v1/auth/methods', { publique: true }).catch(() => null);
    formOidc($('#w-oidc', main), { oidc: Object.assign({ actif: false, emetteur: '', client_id: SOCLE.appli, portees: 'openid profile email', claim_groupes: 'groups', claim_utilisateur: 'preferred_username', url_publique: '', groupes_admin: [], groupes_operateur: [], groupes_lecture: [], secret_defini: false }) },
      { enregistrer: c => ecrire('oidc', c), tester: () => tester('oidc'), erreur: e => erreurSession(e, err) });
    formAd($('#w-ad', main), { ad: { actif: false, serveurs: [], starttls: false, verifier_tls: true, ca_pem: '', base_dn: '', compte_liaison: '', attribut_utilisateur: 'sAMAccountName', groupes_admin: [], groupes_operateur: [], groupes_lecture: [], mot_de_passe_defini: false } },
      { enregistrer: c => ecrire('ad', c), tester: x => tester('ad', x), erreur: e => erreurSession(e, err) });
    $('#w-passer', main).addEventListener('click', etapeFin);
    $('#w-suite', main).addEventListener('click', etapeFin);
  }

  function etapeFin() {
    const adresse = location.origin;
    cadre('done', ts('wiz.fin_lead'), `<ul class="specs">
        <li><span class="k">${esc(t('wiz.r_adresse'))}</span><span class="v mono">${esc(adresse)}</span></li>
        <li><span class="k">${esc(t('wiz.r_compte'))}</span><span class="v">${esc(nomCompte)} · ${esc(t('role.admin'))}</span></li>
        <li><span class="k">${esc(t('wiz.r_totp'))}</span><span class="v">${esc(t(totpActif ? 'commun.oui' : 'commun.non'))}</span></li>
        <li><span class="k">${esc(t('wiz.r_secours'))}</span><span class="v"><code>docker exec ${esc(SOCLE.appli)} ${esc(SOCLE.appli)}-ctl reset-admin</code></span></li>
        <li><span class="k">${esc(t('wiz.r_liens'))}</span><span class="v"><a href="#/ports" data-fin="#/ports">${esc(t('adm.ports'))}</a> · <a href="#/access" data-fin="#/access">${esc(t('adm.acces'))}</a></span></li>
      </ul><div class="form-erreur" id="w-err" role="alert"></div>
      <div class="btn-ligne"><button type="button" class="btn btn-primary" id="w-ouvrir">${ICA.entrer}${esc(t('wiz.ouvrir'))}</button></div>`, '#w-ouvrir');
    const err = $('#w-err', main);
    const finir = async ancre => {
      try {
        const moi = await api('/api/v1/setup/finish', { method: 'POST', body: { session }, publique: true });
        surFin(moi, ancre);
        toast(ts('wiz.bienvenue', { u: nomCompte }));
      } catch (ex) { erreurSession(ex, err); }
    };
    $('#w-ouvrir', main).addEventListener('click', e => executer(e.currentTarget, () => finir('#/access')));
    main.querySelectorAll('[data-fin]').forEach(a => a.addEventListener('click', e => { e.preventDefault(); finir(a.dataset.fin); }));
  }

  if (ETAPES.some(([x]) => x === 'code')) etapeCode(); else etapeCompte();
}

/* ================================================================== formulaires Keycloak / Active Directory
   (page Accès & sécurité et étape « Accès centralisé » de l'assistant) ;
   fonctions : enregistrer(corps) -> config publique, tester(extra) -> résultat, erreur(ex) facultatif */
function htmlSecret(id, libelle, defini) {
  return `<div class="champ"><label for="${id}">${esc(libelle)} ${defini ? `<span class="pill pill-ok">${esc(t('ac.defini'))}</span>` : `<span class="pill pill-warn">${esc(t('ac.non_defini'))}</span>`}</label>
    <input class="input" id="${id}" type="password" autocomplete="new-password" spellcheck="false" placeholder="${esc(t(defini ? 'ac.secret_inchange' : 'ac.secret_saisir'))}">
    ${defini ? `<label class="case"><input type="checkbox" id="${id}-effacer"> ${esc(t('ac.effacer'))}</label>` : ''}</div>`;
}
function lireSecret(form, id) {
  const eff = $(`#${id}-effacer`, form);
  if (eff && eff.checked) return '';
  const v = $(`#${id}`, form).value;
  return v ? v : undefined;
}
function suivi(form, marque) {
  let sale = false;
  const maj = v => { sale = v; marque.hidden = !v; };
  form.addEventListener('input', e => { if (!e.target.closest('[data-hors-suivi]')) maj(true); });
  form.addEventListener('change', e => { if (!e.target.closest('[data-hors-suivi]')) maj(true); });
  return { sale: () => sale, propre: () => maj(false), toucher: () => maj(true) };
}
function champsGroupes(prefixe, o, s, aideAdmin) {
  const ex = { ga: `dl-${SOCLE.appli}-admins`, go: `dl-${SOCLE.appli}-operateurs`, gl: `dl-${SOCLE.appli}-lecture` };
  const j = (cle, id, v) => champJetons({ valeurs: v || [], titre: t(cle) + ' ' + t('ac.entree_ajouter'), id: `${prefixe}-${id}`, placeholder: t('ac.ex_groupe', { g: ex[id] }), surChangement: s.toucher });
  const r = { a: j('ac.g_admin', 'ga', o.groupes_admin), o: j('ac.g_operateur', 'go', o.groupes_operateur), l: j('ac.g_lecture', 'gl', o.groupes_lecture) };
  const html = `<div class="form-3">
    <div class="champ"><label>${esc(t('ac.g_admin'))}</label><div data-j="${prefixe}-ga"></div><span class="aide">${esc(aideAdmin)}</span></div>
    <div class="champ"><label>${esc(t('ac.g_operateur'))}</label><div data-j="${prefixe}-go"></div><span class="aide">${esc(t('ac.g_operateur_aide'))}</span></div>
    <div class="champ"><label>${esc(t('ac.g_lecture'))}</label><div data-j="${prefixe}-gl"></div><span class="aide">${esc(t('ac.g_lecture_aide'))}</span></div></div>`;
  return { html, poser: f => { $(`[data-j="${prefixe}-ga"]`, f).replaceWith(r.a.el); $(`[data-j="${prefixe}-go"]`, f).replaceWith(r.o.el); $(`[data-j="${prefixe}-gl"]`, f).replaceWith(r.l.el); },
    valeurs: () => ({ groupes_admin: r.a.valeurs(), groupes_operateur: r.o.valeurs(), groupes_lecture: r.l.valeurs() }) };
}
function formOidc(z, cfg, fx) {
  const o = cfg.oidc;
  const g = { toucher() {} };
  z.innerHTML = `<form class="form-pile" novalidate>
    <label class="case case-forte"><input type="checkbox" data-c="actif"${o.actif ? ' checked' : ''}> ${esc(t('ac.o_activer'))}</label>
    <div class="champ"><label>${esc(t('ac.o_emetteur'))}</label>
      <input class="input mono" data-c="emetteur" type="url" spellcheck="false" placeholder="https://keycloak.exemple.lan/realms/monrealm" value="${esc(o.emetteur)}">
      <span class="aide">${esc(t('ac.o_emetteur_aide'))}</span></div>
    <div class="form-2">
      <div class="champ"><label>Client ID</label><input class="input mono" data-c="client_id" spellcheck="false" placeholder="${esc(SOCLE.appli)}" value="${esc(o.client_id)}"></div>
      ${htmlSecret(`${z.id}-sec`, t('ac.o_secret'), o.secret_defini)}
    </div>
    <div class="form-3">
      <div class="champ"><label>${esc(t('ac.o_portees'))}</label><input class="input mono" data-c="portees" spellcheck="false" value="${esc(o.portees)}"></div>
      <div class="champ"><label>${esc(t('ac.o_claim_groupes'))}</label><input class="input mono" data-c="claim_groupes" spellcheck="false" value="${esc(o.claim_groupes)}"></div>
      <div class="champ"><label>${esc(t('ac.o_claim_util'))}</label><input class="input mono" data-c="claim_utilisateur" spellcheck="false" value="${esc(o.claim_utilisateur)}"></div>
    </div>
    <div data-groupes></div>
    <div class="champ"><label>${esc(ts('ac.o_url'))} <span class="aide">— ${esc(t('commun.facultatif'))}</span></label>
      <input class="input mono" data-c="url_publique" type="url" spellcheck="false" placeholder="https://${esc(SOCLE.appli)}.exemple.lan" value="${esc(o.url_publique)}">
      <span class="aide">${esc(t('ac.o_url_aide'))}</span></div>
    <div class="a-declarer">
      <div class="ad-titre">${esc(t('ac.o_declarer'))}</div>
      <div class="ad-ligne"><span class="k">Valid redirect URI</span><code data-redir></code><button type="button" class="btn btn-sm" data-copie="redir">${esc(t('commun.copier'))}</button></div>
      <div class="ad-ligne"><span class="k">Post logout redirect URI</span><code data-postlo></code><button type="button" class="btn btn-sm" data-copie="postlo">${esc(t('commun.copier'))}</button></div>
      <div class="ad-aide">${esc(t('ac.o_declarer_aide'))}</div>
    </div>
    <div class="form-erreur" role="alert" data-err></div><div data-res></div>
    <div class="btn-ligne"><span class="non-enreg" data-sale hidden>${esc(t('ac.non_enreg'))}</span>
      <button type="button" class="btn" data-tester title="${esc(t('ac.o_tester_titre'))}">${ICA.test}${esc(t('ac.tester'))}</button>
      <button type="submit" class="btn btn-primary">${esc(t('commun.enregistrer'))}</button></div>
  </form>`;
  const f = $('form', z);
  const s = suivi(f, $('[data-sale]', f));
  g.toucher = s.toucher;
  const gr = champsGroupes(`${z.id}-o`, o, s, t('ac.g_admin_aide_o'));
  $('[data-groupes]', f).outerHTML = gr.html;
  gr.poser(f);
  const c = n => $(`[data-c="${n}"]`, f);
  const majRedir = () => {
    const base = (c('url_publique').value.trim() || location.origin).replace(/\/+$/, '');
    $('[data-redir]', f).textContent = base + '/auth/callback';
    $('[data-postlo]', f).textContent = base + '/';
  };
  majRedir();
  c('url_publique').addEventListener('input', majRedir);
  f.addEventListener('click', e => { const b = e.target.closest('[data-copie]'); if (b) copier($(`[data-${b.dataset.copie}]`, f).textContent); });
  f.addEventListener('submit', async e => {
    e.preventDefault();
    const err = $('[data-err]', f);
    err.textContent = ''; $('[data-res]', f).innerHTML = '';
    const corps = Object.assign({ actif: c('actif').checked }, ...['emetteur', 'client_id', 'portees', 'claim_groupes', 'claim_utilisateur', 'url_publique'].map(k => ({ [k]: c(k).value.trim() })), gr.valeurs());
    const sec = lireSecret(f, `${z.id}-sec`);
    if (sec !== undefined) corps.secret = sec;
    await executer($('button[type="submit"]', f), async () => {
      try {
        const n = await fx.enregistrer(corps);
        formOidc(z, n, fx);
        toast(t(n.oidc.actif ? 'ac.o_ok_actif' : 'ac.o_ok_inactif'));
        if (fx.apres) fx.apres(n);
      } catch (ex) { if (estAnnulation(ex)) return; if (fx.erreur && ex.status === 400) fx.erreur(ex); else err.textContent = t('commun.refuse', { e: texteRefus(ex) }); }
    });
  });
  $('[data-tester]', f).addEventListener('click', async ev => {
    const res = $('[data-res]', f);
    if (s.sale()) { res.innerHTML = `<div class="resultat attention">${ICA.info}<span>${esc(t('ac.test_sale'))}</span></div>`; return; }
    res.innerHTML = htmlChargement(t('ac.o_decouverte'));
    await executer(ev.currentTarget, async () => {
      try {
        const r = await fx.tester();
        res.innerHTML = resultatOk([[t('ac.o_r_emetteur'), `<span class="mono">${esc(r.emetteur)}</span>`], [t('ac.o_r_autorisation'), `<span class="mono">${esc(r.autorisation)}</span>`],
          [t('ac.o_secret'), r.secret_defini ? esc(t('ac.defini')) : `<span class="warn-txt">${esc(t('ac.non_defini'))}</span>`]]);
      } catch (ex) { if (!estAnnulation(ex)) res.innerHTML = resultatKo(ex); }
    });
  });
}
function formAd(z, cfg, fx) {
  const a = cfg.ad;
  const attrs = ['sAMAccountName', 'userPrincipalName', 'uid', 'mail'];
  z.innerHTML = `<form class="form-pile" novalidate>
    <label class="case case-forte"><input type="checkbox" data-c="actif"${a.actif ? ' checked' : ''}> ${esc(t('ac.a_activer'))}</label>
    <div class="champ"><label>${esc(t('ac.a_serveurs'))}</label><div data-j="srv"></div><span class="aide">${esc(t('ac.a_serveurs_aide'))}</span></div>
    <div class="cases-ligne">
      <label class="case"><input type="checkbox" data-c="starttls"${a.starttls ? ' checked' : ''}> ${esc(t('ac.a_starttls'))}</label>
      <label class="case"><input type="checkbox" data-c="verifier_tls"${a.verifier_tls ? ' checked' : ''}> ${esc(t('ac.a_verif'))}</label>
    </div>
    <div class="champ"><label>${esc(t('ac.a_ca'))} <span class="aide">— ${esc(t('commun.facultatif'))}</span></label>
      <textarea class="input mono zone-pem" data-c="ca_pem" rows="4" spellcheck="false" placeholder="-----BEGIN CERTIFICATE-----&#10;…&#10;-----END CERTIFICATE-----">${esc(a.ca_pem)}</textarea>
      <span class="aide">${esc(t('ac.a_ca_aide'))}</span></div>
    <div class="form-2">
      <div class="champ"><label>Base DN</label><input class="input mono" data-c="base_dn" spellcheck="false" placeholder="DC=exemple,DC=lan" value="${esc(a.base_dn)}"></div>
      <div class="champ"><label>${esc(t('ac.a_attr'))}</label><select class="input" data-c="attribut_utilisateur">${attrs.map(x => `<option value="${x}"${x === a.attribut_utilisateur ? ' selected' : ''}>${x}</option>`).join('')}</select></div>
      <div class="champ"><label>${esc(t('ac.a_compte'))}</label><input class="input mono" data-c="compte_liaison" spellcheck="false" autocomplete="off" placeholder="${esc(ts('ac.a_compte_ex'))}" value="${esc(a.compte_liaison)}">
        <span class="aide">${esc(t('ac.a_compte_aide'))}</span></div>
      ${htmlSecret(`${z.id}-mdp`, t('ac.a_mdp'), a.mot_de_passe_defini)}
    </div>
    <div data-groupes></div>
    <div class="form-erreur" role="alert" data-err></div>
    <div class="btn-ligne"><span class="non-enreg" data-sale hidden>${esc(t('ac.non_enreg'))}</span><button type="submit" class="btn btn-primary">${esc(t('commun.enregistrer'))}</button></div>
  </form>
  <form class="test-ad" novalidate data-test>
    <div class="ad-titre">${esc(t('ac.a_tester_titre'))}</div>
    <div class="form-ligne">
      <div class="champ"><label>${esc(t('ac.a_t_util'))} <span class="aide">— ${esc(t('commun.facultatif'))}</span></label><input class="input" data-t="u" autocomplete="off" spellcheck="false" placeholder="${esc(t('ac.a_t_util_ex'))}"></div>
      <div class="champ"><label>${esc(t('cnx.mdp'))} <span class="aide">— ${esc(t('commun.facultatif'))}</span></label><input class="input" data-t="p" type="password" autocomplete="new-password"></div>
      <button type="submit" class="btn">${ICA.test}${esc(t('ac.tester'))}</button>
    </div>
    <span class="aide">${esc(t('ac.a_tester_aide'))}</span><div data-res></div>
  </form>`;
  const f = $('form', z), ft = $('[data-test]', z);
  const s = suivi(f, $('[data-sale]', f));
  const jS = champJetons({ valeurs: a.serveurs, titre: t('ac.a_serveurs') + ' ' + t('ac.entree_ajouter'), id: `${z.id}-srv`, placeholder: 'ldaps://dc01.exemple.lan:636', surChangement: s.toucher });
  $('[data-j="srv"]', f).replaceWith(jS.el);
  const gr = champsGroupes(`${z.id}-a`, a, s, t('ac.a_groupes_aide'));
  $('[data-groupes]', f).outerHTML = gr.html;
  gr.poser(f);
  const c = n => $(`[data-c="${n}"]`, f);
  f.addEventListener('submit', async e => {
    e.preventDefault();
    const err = $('[data-err]', f);
    err.textContent = ''; $('[data-res]', ft).innerHTML = '';
    const corps = Object.assign({ actif: c('actif').checked, serveurs: jS.valeurs(), starttls: c('starttls').checked, verifier_tls: c('verifier_tls').checked,
      ca_pem: c('ca_pem').value.trim(), base_dn: c('base_dn').value.trim(), compte_liaison: c('compte_liaison').value.trim(), attribut_utilisateur: c('attribut_utilisateur').value }, gr.valeurs());
    const mdp = lireSecret(f, `${z.id}-mdp`);
    if (mdp !== undefined) corps.mot_de_passe = mdp;
    await executer($('button[type="submit"]', f), async () => {
      try {
        const n = await fx.enregistrer(corps);
        formAd(z, n, fx);
        toast(t(n.ad.actif ? 'ac.a_ok_actif' : 'ac.a_ok_inactif'));
        if (fx.apres) fx.apres(n);
      } catch (ex) { if (estAnnulation(ex)) return; if (fx.erreur && ex.status === 400) fx.erreur(ex); else err.textContent = t('commun.refuse', { e: texteRefus(ex) }); }
    });
  });
  ft.addEventListener('submit', async e => {
    e.preventDefault();
    const res = $('[data-res]', ft);
    if (s.sale()) { res.innerHTML = `<div class="resultat attention">${ICA.info}<span>${esc(t('ac.test_sale'))}</span></div>`; return; }
    const username = $('[data-t="u"]', ft).value.trim();
    res.innerHTML = htmlChargement(t('ac.a_interrogation'));
    await executer($('button[type="submit"]', ft), async () => {
      try {
        const r = await fx.tester(username ? { username, password: $('[data-t="p"]', ft).value } : {});
        const lignes = [[t('ac.a_r_serveur'), `<span class="mono">${esc(r.serveur || '—')}</span>`], [t('ac.a_compte'), `${esc(r.liaison || '—')} <span class="ok-txt">${esc(t('ac.a_r_accepte'))}</span>`], [t('ac.a_r_duree'), `${esc(nf(r.ms))} ms`]];
        if (r.utilisateur !== undefined) {
          lignes.push([t('ac.a_t_util'), esc(r.utilisateur)]);
          lignes.push([t('ac.a_r_groupes'), r.groupes && r.groupes.length ? r.groupes.map(g => `<span class="jeton-lu">${esc(g)}</span>`).join(' ') : `<span class="faible">${esc(t('ac.a_r_aucun'))}</span>`]);
          lignes.push([t('ac.a_r_role'), r.role ? `<b>${esc(libRole(r.role))}</b>` : `<span class="danger-txt">${esc(t('ac.a_r_sans_role'))}</span>`]);
        }
        res.innerHTML = resultatOk(lignes);
      } catch (ex) { if (!estAnnulation(ex)) res.innerHTML = resultatKo(ex); }
      finally { $('[data-t="p"]', ft).value = ''; }
    });
  });
}

/* ================================================================== Accès & sécurité (socle § 3.3 point 1) */
function ecranAccesSecurite(app, ctx) {
  app.innerHTML = `${entetePage(t('ac.titre'))}
    <section class="card"><div class="card-head">${ICA.bouclier}<span class="card-title">${esc(t('ac.methodes'))}<small>${esc(t('ac.methodes_sous'))}</small></span></div>
      <div class="card-body" id="ac-resume">${htmlChargement()}</div></section>
    <div class="grille grille-2">
      <section class="card"><div class="card-head">${ICA.cle}<span class="card-title">Keycloak (OIDC)</span><span id="ac-oidc-etat"></span></div><div class="card-body" id="ac-oidc">${htmlChargement()}</div></section>
      <section class="card"><div class="card-head">${ICA.annuaire}<span class="card-title">Active Directory (LDAPS)</span><span id="ac-ad-etat"></span></div><div class="card-body" id="ac-ad">${htmlChargement()}</div></section>
    </div>
    <section class="card"><div class="card-head">${ICA.personne}<span class="card-title">${esc(t('ac.locaux'))}<small>${esc(t('ac.locaux_sous'))}</small></span>
      <div class="card-actions"><button type="button" class="btn btn-sm" id="ac-ajout">${ICA.plus}${esc(t('ac.ajouter'))}</button></div></div>
      <div class="card-body flush" id="ac-locaux">${htmlChargement()}</div></section>
    <section class="card"><div class="card-head">${ICA.cle}<span class="card-title">${esc(t('jt.titre'))}<small>${esc(t('jt.sous'))}</small></span>
      <div class="card-actions"><button type="button" class="btn btn-sm" id="jt-creer">${ICA.plus}${esc(t('jt.creer'))}</button></div></div>
      <div class="card-body flush" id="ac-jetons">${htmlChargement()}</div></section>`;
  let cfg = null;
  function resume() {
    const o = cfg.oidc, a = cfg.ad;
    const oA = !!(o.actif && o.emetteur), aA = !!(a.actif && a.serveurs.length);
    const tuile = (ico, titre, actif, texte, toujours) => `<div class="methode${actif ? ' on' : ''}"><div class="m-tete">${ico}<b>${esc(titre)}</b>${toujours ? `<span class="pill pill-ok">${esc(t('ac.toujours'))}</span>` : pillEtat(actif)}</div><p>${texte}</p></div>`;
    $('#ac-resume').innerHTML = `<div class="methodes">
      ${tuile(ICA.cle, 'Keycloak (OIDC)', oA, esc(oA ? t('ac.oidc_on') : t('ac.a_parametrer')))}
      ${tuile(ICA.annuaire, 'Active Directory (LDAPS)', aA, esc(aA ? tn('ac.ad_on', a.serveurs.length, { n: nf(a.serveurs.length) }) : t('ac.a_parametrer')))}
      ${tuile(ICA.personne, t('ac.comptes_locaux'), true, esc(tn('ac.locaux_on', cfg.locaux.length, { n: nf(cfg.locaux.length) })), true)}
      ${tuile(ICA.passerelle, t('ac.passerelle'), cfg.passerelle, cfg.passerelle ? esc(t('ac.passerelle_on')) : `${esc(t('ac.passerelle_off'))} <code>${esc(SOCLE.appli.toUpperCase())}_CLE_PASSERELLE</code>).`)}
    </div>`;
    $('#ac-oidc-etat').innerHTML = pillEtat(oA);
    $('#ac-ad-etat').innerHTML = pillEtat(aA);
  }
  const majCfg = n => { cfg = n; resume(); locaux(); };
  function locaux() {
    const z = $('#ac-locaux');
    const moi = MOI && MOI.methode === 'local' ? MOI.utilisateur : null;
    const etatTotp = c => c.totp_etat === 'on' ? `<span class="pill pill-ok">${esc(t('ac.l_totp_on'))}</span>` : c.totp_etat === 'pending' ? `<span class="pill pill-warn">${esc(t('ac.l_totp_pending'))}</span>` : `<span class="pill">${esc(t('ac.l_totp_off'))}</span>`;
    z.innerHTML = `<div class="tbl-wrap"><table class="tbl"><thead><tr><th>${esc(t('ac.l_compte'))}</th><th>${esc(t('ac.l_role'))}</th><th>${esc(t('ac.l_totp'))}</th><th>${esc(t('ac.l_derniere'))}</th><th class="num"></th></tr></thead><tbody>
      ${cfg.locaux.map(c => `<tr><td><b>${esc(c.utilisateur)}</b>${c.utilisateur === moi ? ` <span class="pill">${esc(t('ac.l_vous'))}</span>` : ''}</td>
        <td><select class="input input-sm" data-role="${esc(c.utilisateur)}">${['admin', 'operator', 'reader'].map(r => `<option value="${r}"${r === c.role ? ' selected' : ''}>${esc(libRole(r))}</option>`).join('')}</select></td>
        <td>${etatTotp(c)}</td><td>${quand(c.derniere_connexion)}</td>
        <td class="num nowrap"><button type="button" class="btn btn-sm" data-reinit="${esc(c.utilisateur)}">${esc(t('ac.l_reinit'))}</button>
          <button type="button" class="btn btn-sm btn-danger" data-suppr="${esc(c.utilisateur)}">${ICA.poubelle}${esc(t('commun.supprimer'))}</button></td></tr>`).join('')}</tbody></table></div>`;
  }
  $('#ac-locaux').addEventListener('change', async e => {
    const s = e.target.closest('[data-role]');
    if (!s) return;
    const u = s.dataset.role;
    try {
      cfg.locaux = await api(`/api/v1/access/local/${encodeURIComponent(u)}`, { method: 'PATCH', body: { role: s.value }, signal: ctx.signal });
      toast(t('ac.l_role_ok', { u, r: libRole(s.value) }));
    } catch (ex) { if (!estAnnulation(ex)) toast(t('commun.refuse', { e: texteRefus(ex) }), true); }
    if (ctx.actif()) locaux();
  });
  $('#ac-locaux').addEventListener('click', async e => {
    const r = e.target.closest('[data-reinit]'), d = e.target.closest('[data-suppr]');
    if (r) {
      const u = r.dataset.reinit;
      if (!await confirmer(t('ac.l_reinit'), t('ac.l_reinit_texte', { u }), t('ac.l_reinit'))) return;
      try { cfg.locaux = await api(`/api/v1/access/local/${encodeURIComponent(u)}/totp/reset`, { method: 'POST', body: {}, signal: ctx.signal }); toast(t('ac.l_reinit_ok', { u })); if (ctx.actif()) locaux(); }
      catch (ex) { if (!estAnnulation(ex)) toast(t('commun.refuse', { e: texteRefus(ex) }), true); }
    } else if (d) {
      const u = d.dataset.suppr;
      if (!await confirmer(t('ac.l_suppr_titre'), t('ac.l_suppr_texte', { u }), t('commun.supprimer'))) return;
      try {
        cfg.locaux = await avecReauth(x => api(`/api/v1/access/local/${encodeURIComponent(u)}`, { method: 'DELETE', body: x, signal: ctx.signal }));
        if (ctx.actif()) { resume(); locaux(); }
        toast(t('ac.l_suppr_ok', { u }));
      } catch (ex) { if (!estAnnulation(ex)) toast(t('commun.refuse', { e: texteRefus(ex) }), true); }
    }
  });
  $('#ac-ajout').addEventListener('click', () => {
    const dl = dialogue({ titre: t('ac.l_ajout_titre') });
    dl.el.innerHTML = `<form class="form-pile" novalidate>
      <div class="champ"><label for="la-u">${esc(t('cnx.identifiant'))}</label><input class="input" id="la-u" autocomplete="off" autocapitalize="none" spellcheck="false" required><span class="aide">${esc(t('wiz.id_aide'))}</span></div>
      <div class="form-2"><div class="champ"><label for="la-p">${esc(t('cnx.mdp'))}</label><input class="input" id="la-p" type="password" autocomplete="new-password" required><span class="aide" id="la-p-aide">${esc(t('wiz.mdp_min'))}</span></div>
        <div class="champ"><label for="la-p2">${esc(t('wiz.mdp_conf'))}</label><input class="input" id="la-p2" type="password" autocomplete="new-password" required></div></div>
      <div class="champ"><label for="la-r">${esc(t('ac.l_role'))}</label><select class="input" id="la-r">${['reader', 'operator', 'admin'].map(r => `<option value="${r}">${esc(libRole(r))}</option>`).join('')}</select></div>
      <label class="case"><input type="checkbox" id="la-t" checked> ${esc(t('ac.l_totp_case'))}</label>
      <div class="form-erreur" role="alert" id="la-err"></div>
      <div class="btn-ligne"><button type="button" class="btn btn-ghost" data-annuler>${esc(t('commun.annuler'))}</button><button type="submit" class="btn btn-primary">${esc(t('ac.ajouter'))}</button></div></form>`;
    const f = $('form', dl.el), err = $('#la-err', f);
    suiviMdp($('#la-p', f), $('#la-p-aide', f));
    focusDiffere($('#la-u', f), dl.el);
    $('[data-annuler]', f).addEventListener('click', () => dl.fermer());
    f.addEventListener('submit', async e => {
      e.preventDefault();
      const username = $('#la-u', f).value.trim(), p = $('#la-p', f).value, p2 = $('#la-p2', f).value;
      if (!/^[a-z][a-z0-9_-]{2,31}$/.test(username)) { err.textContent = t('wiz.err_id'); return; }
      if (p.length < 12) { err.textContent = t('wiz.err_mdp'); return; }
      if (p !== p2) { err.textContent = t('wiz.err_conf'); return; }
      await executer($('button[type="submit"]', f), async () => {
        try {
          cfg.locaux = await api('/api/v1/access/local', { method: 'POST', body: { username, password: p, confirmation: p2, role: $('#la-r', f).value, totp: $('#la-t', f).checked } });
          dl.fermer(); toast(t('ac.l_ajout_ok', { u: username }));
          if (ctx.actif()) { resume(); locaux(); }
        } catch (ex) { err.textContent = texteRefus(ex); }
      });
    });
  });
  /* jetons d'API */
  async function jetons(liste) {
    const z = $('#ac-jetons');
    const l = liste || await api('/api/v1/access/tokens', { signal: ctx.signal });
    if (!ctx.actif()) return;
    z.innerHTML = l.length ? `<div class="tbl-wrap"><table class="tbl"><thead><tr><th>${esc(t('jt.nom'))}</th><th>${esc(t('jt.role'))}</th><th>${esc(t('jt.expire'))}</th><th>${esc(t('jt.dernier'))}</th><th>${esc(t('jt.cree_par'))}</th><th class="num"></th></tr></thead><tbody>
      ${l.map(j => `<tr><td><b>${esc(j.nom)}</b> <span class="faible mono">${esc(j.id)}</span></td><td>${esc(libRole(j.role))}</td><td>${j.expire ? quand(j.expire) : esc(t('jt.sans'))}</td>
        <td>${j.dernier ? quand(j.dernier) : `<span class="faible">${esc(t('jt.jamais'))}</span>`}</td><td>${esc(j.cree_par)}</td>
        <td class="num"><button type="button" class="btn btn-sm btn-danger" data-revoquer="${esc(j.id)}" data-nom="${esc(j.nom)}">${esc(t('jt.revoquer'))}</button></td></tr>`).join('')}</tbody></table></div>`
      : `<div class="vide">${esc(t('jt.vide'))}</div>`;
  }
  $('#ac-jetons').addEventListener('click', async e => {
    const b = e.target.closest('[data-revoquer]');
    if (!b) return;
    if (!await confirmer(t('jt.revoquer'), t('jt.revoquer_texte', { n: b.dataset.nom }), t('jt.revoquer'))) return;
    try { await jetons(await api(`/api/v1/access/tokens/${encodeURIComponent(b.dataset.revoquer)}`, { method: 'DELETE', signal: ctx.signal })); toast(t('jt.revoque', { n: b.dataset.nom })); }
    catch (ex) { if (!estAnnulation(ex)) toast(t('commun.refuse', { e: texteRefus(ex) }), true); }
  });
  $('#jt-creer').addEventListener('click', () => {
    const dl = dialogue({ titre: t('jt.creer') });
    dl.el.innerHTML = `<form class="form-pile" novalidate>
      <div class="champ"><label for="jt-n">${esc(t('jt.nom'))}</label><input class="input" id="jt-n" maxlength="64" required placeholder="supervision"></div>
      <div class="form-2"><div class="champ"><label for="jt-r">${esc(t('jt.role'))}</label><select class="input" id="jt-r">${['reader', 'operator', 'admin'].map(r => `<option value="${r}">${esc(libRole(r))}</option>`).join('')}</select></div>
        <div class="champ"><label for="jt-j">${esc(t('jt.jours'))}</label><input class="input" id="jt-j" type="number" min="0" max="3650" value="90"></div></div>
      <div class="form-erreur" role="alert" id="jt-err"></div><div id="jt-val"></div>
      <div class="btn-ligne"><button type="button" class="btn btn-ghost" data-annuler>${esc(t('commun.fermer'))}</button><button type="submit" class="btn btn-primary">${esc(t('jt.creer'))}</button></div></form>`;
    const f = $('form', dl.el);
    focusDiffere($('#jt-n', f), dl.el);
    $('[data-annuler]', f).addEventListener('click', () => dl.fermer());
    f.addEventListener('submit', async e => {
      e.preventDefault();
      const days = Number($('#jt-j', f).value || 0);
      await executer($('button[type="submit"]', f), async () => {
        try {
          const j = await api('/api/v1/access/tokens', { method: 'POST', body: { name: $('#jt-n', f).value.trim(), role: $('#jt-r', f).value, days } });
          $('button[type="submit"]', f).hidden = true;
          $('#jt-val', f).innerHTML = `<div class="resultat attention">${ICA.alerte}<span>${esc(t('jt.valeur'))}</span></div>
            <div class="secret-ligne"><code class="secret petit" id="jt-v"></code><button type="button" class="btn btn-sm" id="jt-c">${esc(t('commun.copier'))}</button></div>
            <span class="aide">${esc(t('jt.exemple'))} : <code>curl -H "Authorization: Bearer …" ${esc(location.origin)}/api/v1/me</code></span>`;
          $('#jt-v', f).textContent = j.valeur;
          $('#jt-c', f).addEventListener('click', () => copier(j.valeur));
          jetons().catch(() => {});
        } catch (ex) { $('#jt-err', f).textContent = texteRefus(ex); }
      });
    });
  });
  (async () => {
    try { cfg = await api('/api/v1/access', { signal: ctx.signal }); }
    catch (ex) {
      if (estAnnulation(ex) || !ctx.actif()) return;
      ['#ac-resume', '#ac-oidc', '#ac-ad', '#ac-locaux', '#ac-jetons'].forEach(s => { $(s).innerHTML = htmlErreur({ message: texteRefus(ex) }); });
      return;
    }
    if (!ctx.actif()) return;
    resume(); locaux(); jetons(cfg.jetons);
    formOidc($('#ac-oidc'), cfg, { enregistrer: c => api('/api/v1/access/oidc', { method: 'PUT', body: c, signal: ctx.signal }), tester: () => api('/api/v1/access/oidc/test', { method: 'POST', body: {}, signal: ctx.signal }), apres: majCfg });
    formAd($('#ac-ad'), cfg, { enregistrer: c => api('/api/v1/access/ad', { method: 'PUT', body: c, signal: ctx.signal }), tester: x => api('/api/v1/access/ad/test', { method: 'POST', body: x, signal: ctx.signal }), apres: majCfg });
    releve();
  })();
}

/* ================================================================== Système (socle § 3.3 point 3) */
function ecranSysteme(app, ctx) {
  app.innerHTML = `${entetePage(t('adm.systeme'))}<div id="sys-zone">${htmlChargement()}</div>`;
  (async () => {
    let s;
    try { s = await api('/api/v1/system', { signal: ctx.signal }); } catch (ex) { if (!estAnnulation(ex) && ctx.actif()) $('#sys-zone').innerHTML = htmlErreur(ex); return; }
    if (!ctx.actif()) return;
    const m = s.machine, mem = m.memoire || {};
    const ligne = (k, v) => `<li><span class="k">${esc(t(k))}</span><span class="v">${v}</span></li>`;
    const memoire = mem.utilisee ? esc(t('sys.memoire_val', { u: octets(mem.utilisee), l: mem.limite ? octets(mem.limite) : t('sys.sans_limite') })) : (mem.hote_total ? esc(octets(mem.hote_total)) : '—');
    const gere = k => `<section class="card"><div class="card-head">${ICA.serveur}<span class="card-title">${esc(t(k))}</span></div><div class="card-body"><div class="note">${ICA.info}<span>${esc(t('sys.hote_docker'))}</span></div></div></section>`;
    const cert = s.certificat.mode === 'proxy' ? t('sys.cert_proxy') : ts('sys.cert_http');
    $('#sys-zone').innerHTML = `<div class="grille grille-2">
      <section class="card"><div class="card-head">${ICA.serveur}<span class="card-title">${esc(t('sys.machine'))}${s.docker ? `<small>${esc(t('sys.conteneur'))}</small>` : ''}</span></div><div class="card-body"><ul class="specs">
        ${ligne('sys.hote', `<span class="mono">${esc(m.hote)}</span>`)}
        ${m.adresse ? ligne('sys.adresse', `<span class="mono">${esc(m.adresse)}</span>`) : ''}
        ${ligne('sys.systeme', esc(m.systeme))}${ligne('sys.noyau', esc(m.noyau))}
        ${ligne('sys.version', `${esc(m.appli)} ${esc(m.version)}`)}
        ${ligne('sys.depuis', quand(m.en_service_depuis))}
        ${ligne('sys.charge', m.charge ? esc(m.charge.join(' · ')) : '—')}
        ${ligne('sys.memoire', memoire)}
        ${ligne('sys.heure', esc(fmtDateHeure(m.heure)))}${ligne('sys.fuseau', esc(m.fuseau || '—'))}
        ${ligne('sys.ntp', esc(s.docker ? t('sys.ntp_hote') : (m.ntp || []).join(', ') || '—'))}
      </ul></div></section>
      <section class="card"><div class="card-head">${ICA.bouclier}<span class="card-title">${esc(t('sys.certificat'))}</span></div><div class="card-body"><div class="note">${ICA.info}<span>${esc(cert)}</span></div></div></section>
    </div>
    ${s.docker ? `<div class="grille grille-3">${gere('sys.reglages_machine')}${gere('sys.reseau')}${gere('sys.alimentation')}</div>` : ''}`;
    releve();
  })();
}

/* ================================================================== Mises à jour (socle § 3.3 point 4) */
let MAJ = null;
const isoMaj = v => v ? String(v).replace(/([+-]\d{2})(\d{2})$/, '$1:$2') : null;
async function chargerMaj() {
  try { MAJ = await api('/api/v1/updates'); } catch (e) { return; }
  signalMaj();
}
function signalMaj() {
  const dispo = !!(MAJ && MAJ.active && MAJ.maj_disponible && aLeRole('admin'));
  const bt = $('#tb-user');
  if (bt) {
    bt.classList.toggle('a-maj', dispo);
    bt.title = (bt.dataset.titre || bt.title) + (dispo ? ' · ' + t('maj.disponible_v', { v: MAJ.derniere }) : '');
  }
  const pied = $('#nav-maj');
  if (pied) { pied.hidden = !dispo; if (dispo) $('#nav-maj-txt').textContent = t('maj.disponible_v', { v: MAJ.derniere }); }
}
function htmlEtatMaj(m, commande) {
  const lien = (url, txt) => url ? `<a href="${esc(url)}" target="_blank" rel="noopener noreferrer">${esc(txt)}</a>` : '';
  if (!m.active) return `<div class="resultat attention">${ICA.info}<span>${esc(t('maj.desactivee'))}</span></div>`;
  if (m.erreur) return `<div class="resultat ko">${ICA.alerte}<span>${esc(t('maj.impossible', { e: m.erreur }))}</span></div>`;
  if (m.maj_disponible) return `<div class="resultat attention">${ICA.alerte}<div><b>${esc(t('maj.disponible_v', { v: m.derniere }))}</b>${m.publiee ? ` <span class="faible">· ${esc(t('maj.publiee', { d: fmtDateHeure(m.publiee) }))}</span>` : ''}<div>${lien(m.url, t('maj.voir_release'))}</div></div></div>
    ${m.notes ? `<div class="ap-sous">${esc(t('maj.notes'))}</div><pre class="ap-notes" data-notes></pre>` : ''}
    ${commande ? `<div class="ap-sous">${esc(t('maj.commande'))}</div><div class="code"><pre>${esc(commande)}</pre><button type="button" class="btn btn-sm copier" data-copier-cmd>${esc(t('commun.copier'))}</button></div><p class="aide ap-aide">${esc(ts('maj.commande_aide'))}</p>` : ''}`;
  if (m.derniere) return `<div class="resultat ok">${ICA.coche}<span>${esc(ts('maj.a_jour', { v: m.actuelle }))}</span></div>`;
  return `<div class="resultat attention">${ICA.info}<span>${esc(t('maj.pas_verifie'))}</span></div>`;
}
function brancherEtatMaj(z, m, commande) {
  const n = $('[data-notes]', z);
  if (n) n.textContent = m.notes;
  const c = $('[data-copier-cmd]', z);
  if (c) c.addEventListener('click', () => copier(commande));
}
function ecranMisesAJour(app, ctx) {
  app.innerHTML = `${entetePage(t('adm.maj'))}<div class="grille grille-2">
    <section class="card"><div class="card-head">${ICA.m_maj}<span class="card-title">${esc(t('adm.maj'))}</span></div><div class="card-body" id="mj-etat">${htmlChargement()}</div></section>
    <section class="card"><div class="card-head">${ICA.m_config}<span class="card-title">${esc(t('maj.source'))}</span></div><div class="card-body" id="mj-src">${htmlChargement()}</div></section></div>`;
  function etat(m) {
    MAJ = m; signalMaj();
    const v = isoMaj(m.verifie);
    const z = $('#mj-etat');
    z.innerHTML = `<ul class="specs"><li><span class="k">${esc(t('maj.installee'))}</span><span class="v">${esc(m.actuelle)}</span></li>
        <li><span class="k">${esc(t('maj.disponible'))}</span><span class="v">${esc(m.derniere || '—')}</span></li>
        <li><span class="k">${esc(t('maj.verifie', { d: '' }).replace(/[:\s]+$/, ''))}</span><span class="v">${v ? `${esc(fmtDateHeure(v))} <span class="faible">(${esc(relatif(v))})</span>` : esc(t('maj.jamais'))}</span></li></ul>
      ${htmlEtatMaj(m, m.commande_maj)}
      <div class="btn-ligne">${aLeRole('operator') && m.active ? `<button type="button" class="btn" id="mj-verif">${esc(t('maj.rechercher'))}</button>` : ''}</div>`;
    brancherEtatMaj(z, m, m.commande_maj);
    const b = $('#mj-verif', z);
    if (b) b.addEventListener('click', () => executer(b, async () => {
      b.textContent = t('maj.verification');
      try { etat(await api('/api/v1/updates/check', { method: 'POST', body: {}, signal: ctx.signal })); }
      catch (ex) { if (!estAnnulation(ex)) { b.textContent = t('maj.rechercher'); toast(t('maj.impossible', { e: texteRefus(ex) }), true); } }
    }));
  }
  function source(m) {
    const s = m.source || {}, admin = aLeRole('admin');
    const z = $('#mj-src');
    z.innerHTML = `<form class="form-pile" novalidate>
      ${['github', 'gitlab', 'http', 'aucune'].map(x => `<label class="case"><input type="radio" name="mj-type" value="${x}"${s.type === x ? ' checked' : ''}${admin ? '' : ' disabled'}> ${esc(t(`maj.src_${x}`))}</label>`).join('')}
      <div class="champ" data-pour="github"><label>${esc(t('maj.depot'))}</label><input class="input mono" data-c="depot" value="${esc(s.depot || '')}" placeholder="owner/${esc(SOCLE.appli)}"${admin ? '' : ' disabled'}></div>
      <div class="champ" data-pour="gitlab http"><label>${esc(t('maj.url'))}</label><input class="input mono" data-c="url" value="${esc(s.url || '')}" placeholder="https://gitlab.exemple.lan"${admin ? '' : ' disabled'}><span class="aide" data-pour="http">${esc(t('maj.http_aide'))}</span></div>
      <div class="champ" data-pour="gitlab"><label>${esc(t('maj.projet'))}</label><input class="input mono" data-c="projet" value="${esc(s.projet || '')}" placeholder="groupe/${esc(SOCLE.appli)}"${admin ? '' : ' disabled'}></div>
      <div class="note">${ICA.info}<span>${esc(t('maj.fichier_docker'))}</span></div>
      <div class="form-erreur" role="alert" data-err></div>
      ${admin ? `<div class="btn-ligne"><button type="submit" class="btn btn-primary">${esc(t('commun.enregistrer'))}</button></div>` : ''}</form>`;
    const f = $('form', z);
    const vis = () => { const ty = ($('input[name="mj-type"]:checked', f) || {}).value; $$('[data-pour]', f).forEach(e => { e.hidden = !e.dataset.pour.split(' ').includes(ty); }); };
    vis();
    f.addEventListener('change', vis);
    f.addEventListener('submit', async e => {
      e.preventDefault();
      const corps = { type: ($('input[name="mj-type"]:checked', f) || {}).value };
      ['depot', 'url', 'projet'].forEach(k => { corps[k] = $(`[data-c="${k}"]`, f).value.trim(); });
      await executer($('button[type="submit"]', f), async () => {
        try { const n = await api('/api/v1/updates/source', { method: 'PUT', body: corps, signal: ctx.signal }); etat(n); source(n); toast(t('maj.source_ok')); }
        catch (ex) { if (!estAnnulation(ex)) $('[data-err]', f).textContent = texteRefus(ex); }
      });
    });
  }
  api('/api/v1/updates', { signal: ctx.signal }).then(m => { if (ctx.actif()) { etat(m); source(m); releve(); } })
    .catch(ex => { if (!estAnnulation(ex) && ctx.actif()) { $('#mj-etat').innerHTML = htmlErreur(ex); $('#mj-src').innerHTML = ''; } });
}

/* ================================================================== Configuration (socle § 3.3 point 5) */
function ecranConfiguration(app, ctx) {
  app.innerHTML = `${entetePage(t('adm.config'))}<div class="grille grille-2">
    <section class="card"><div class="card-head">${ICA.telecharger}<span class="card-title">${esc(t('cfg.exporter'))}</span></div><div class="card-body" id="cf-exp">${htmlChargement()}</div></section>
    <section class="card"><div class="card-head">${ICA.m_config}<span class="card-title">${esc(t('cfg.importer'))}</span></div><div class="card-body" id="cf-imp"></div></section></div>
    <section class="card"><div class="card-head">${ICA.horloge}<span class="card-title">${esc(t('cfg.revisions'))}</span></div><div class="card-body flush" id="cf-rev">${htmlChargement()}</div></section>`;
  function telecharger(blob, nom) {
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob); a.download = nom;
    document.body.appendChild(a); a.click(); a.remove();
    setTimeout(() => URL.revokeObjectURL(a.href), 1000);
  }
  const nomFichier = r => ((r.headers.get('content-disposition') || '').match(/filename="([^"]+)"/) || [])[1] || `${SOCLE.appli}-config.yaml`;
  api('/api/v1/config/schema', { signal: ctx.signal }).then(sch => {
    if (!ctx.actif()) return;
    const z = $('#cf-exp');
    z.innerHTML = `<form class="form-pile" novalidate><p>${esc(t('cfg.exp_lead', { l: Object.keys(sch.sections).join(', ') }))}</p>
      <label class="case"><input type="radio" name="cf-s" value="sans" checked> ${esc(t('cfg.exp_sans'))}</label>
      <label class="case"><input type="radio" name="cf-s" value="avec"> ${esc(t('cfg.exp_avec'))}</label>
      <div class="champ" id="cf-ph" hidden><label for="cf-p">${esc(t('cfg.phrase'))}</label><input class="input" id="cf-p" type="password" autocomplete="new-password"></div>
      <div class="form-erreur" role="alert" data-err></div>
      <div class="btn-ligne"><button type="submit" class="btn btn-primary">${ICA.telecharger}${esc(t('cfg.telecharger'))}</button></div></form>`;
    const f = $('form', z);
    f.addEventListener('change', () => { $('#cf-ph', f).hidden = $('input[name="cf-s"]:checked', f).value !== 'avec'; });
    f.addEventListener('submit', async e => {
      e.preventDefault();
      const avec = $('input[name="cf-s"]:checked', f).value === 'avec';
      await executer($('button[type="submit"]', f), async () => {
        try {
          const r = avec ? await api('/api/v1/config/export', { method: 'POST', body: { passphrase: $('#cf-p', f).value }, brut: true, signal: ctx.signal })
            : await api('/api/v1/config/export', { brut: true, signal: ctx.signal });
          telecharger(await r.blob(), nomFichier(r));
          $('[data-err]', f).textContent = '';
        } catch (ex) { if (!estAnnulation(ex)) $('[data-err]', f).textContent = texteRefus(ex); }
      });
    });
  }).catch(ex => { if (!estAnnulation(ex) && ctx.actif()) $('#cf-exp').innerHTML = htmlErreur(ex); });

  const zi = $('#cf-imp');
  zi.innerHTML = `<form class="form-pile" novalidate><p>${esc(t('cfg.imp_lead'))}</p>
    <div class="champ"><label for="cf-f">${esc(t('cfg.fichier'))}</label><input class="input" id="cf-f" type="file" accept=".yaml,.yml,text/yaml"></div>
    <div class="champ"><label for="cf-ip">${esc(t('cfg.phrase_imp'))}</label><input class="input" id="cf-ip" type="password" autocomplete="off"></div>
    <div class="form-erreur" role="alert" data-err></div>
    <div class="btn-ligne"><button type="submit" class="btn">${esc(t('cfg.apercu'))}</button></div><div id="cf-diff"></div></form>`;
  const fi = $('form', zi);
  fi.addEventListener('submit', async e => {
    e.preventDefault();
    const err = $('[data-err]', fi), zd = $('#cf-diff', fi);
    err.textContent = ''; zd.innerHTML = '';
    const fichier = $('#cf-f', fi).files[0];
    if (!fichier) { err.textContent = t('cfg.fichier'); return; }
    const yaml = await fichier.text();
    await executer($('button[type="submit"]', fi), async () => {
      try {
        const a = await api('/api/v1/config/preview', { method: 'POST', body: { yaml, passphrase: $('#cf-ip', fi).value || null }, signal: ctx.signal });
        const val = v => `<code>${esc(typeof v === 'string' ? v : JSON.stringify(v))}</code>`;
        zd.innerHTML = (a.differences.length ? `<div class="tbl-wrap"><table class="tbl"><thead><tr><th>${esc(t('cfg.d_section'))}</th><th>${esc(t('cfg.d_champ'))}</th><th>${esc(t('cfg.d_avant'))}</th><th>${esc(t('cfg.d_apres'))}</th></tr></thead><tbody>
          ${a.differences.map(d => `<tr><td>${esc(d.section)}</td><td class="mono">${esc(d.champ)}</td><td>${val(d.avant)}</td><td>${val(d.apres)}</td></tr>`).join('')}</tbody></table></div>` : `<div class="vide">${esc(t('cfg.aucune_diff'))}</div>`)
          + (a.secrets.length ? `<p class="aide">${esc(t('cfg.secrets', { l: a.secrets.join(', ') }))}</p>` : '')
          + (a.differences.length || a.secrets.length ? `<div class="btn-ligne"><button type="button" class="btn btn-primary" id="cf-app">${esc(t('cfg.appliquer'))}</button></div>` : '');
        const b = $('#cf-app', zd);
        if (b) b.addEventListener('click', () => executer(b, async () => {
          try {
            const r = await avecReauth(x => api('/api/v1/config/apply', { method: 'POST', body: Object.assign({ id: a.id }, x), signal: ctx.signal }));
            zd.innerHTML = `<div class="resultat ok">${ICA.coche}<span>${esc(t('cfg.applique', { r: r.resume }))}</span></div>`;
            revisions();
          } catch (ex) { if (!estAnnulation(ex)) err.textContent = texteRefus(ex); }
        }));
      } catch (ex) { if (!estAnnulation(ex)) err.textContent = texteRefus(ex); }
    });
  });
  async function revisions() {
    let l;
    try { l = await api('/api/v1/config/revisions', { signal: ctx.signal }); } catch (ex) { if (!estAnnulation(ex) && ctx.actif()) $('#cf-rev').innerHTML = htmlErreur(ex); return; }
    if (!ctx.actif()) return;
    $('#cf-rev').innerHTML = l.length ? `<div class="tbl-wrap"><table class="tbl"><thead><tr><th>n°</th><th>${esc(t('cfg.r_date'))}</th><th>${esc(t('cfg.r_auteur'))}</th><th>${esc(t('cfg.r_resume'))}</th><th>${esc(t('cfg.r_etat'))}</th><th class="num"></th></tr></thead><tbody>
      ${l.map(r => `<tr><td>${esc(r.id)}</td><td>${quand(r.ts)}</td><td>${esc(r.auteur)}</td><td>${esc(r.resume)}</td>
        <td>${r.etat === 'appliquee' ? `<span class="pill pill-ok">${esc(t('cfg.e_appliquee'))}</span>` : `<span class="pill">${esc(t('cfg.e_defaite'))}</span>`}</td>
        <td class="num">${r.etat === 'appliquee' ? `<button type="button" class="btn btn-sm" data-defaire="${esc(r.id)}">${esc(t('cfg.defaire'))}</button>` : ''}</td></tr>`).join('')}</tbody></table></div>`
      : `<div class="vide">${esc(t('cfg.r_vide'))}</div>`;
    releve();
  }
  $('#cf-rev').addEventListener('click', async e => {
    const b = e.target.closest('[data-defaire]');
    if (!b) return;
    const n = b.dataset.defaire;
    if (!await confirmer(t('cfg.defaire_titre', { n }), t('cfg.defaire_titre', { n }) + ' ?', t('cfg.defaire'))) return;
    try { await avecReauth(x => api(`/api/v1/config/revisions/${encodeURIComponent(n)}/revert`, { method: 'POST', body: x, signal: ctx.signal })); toast(t('cfg.defaite_ok', { n })); revisions(); }
    catch (ex) { if (!estAnnulation(ex)) toast(texteRefus(ex), true); }
  });
  revisions();
}

/* ================================================================== Alertes (socle § 3.3 point 6) */
function ecranAlertes(app, ctx) {
  app.innerHTML = `${entetePage(t('adm.alertes'))}
    <section class="card"><div class="card-head">${ICA.m_alertes}<span class="card-title">${esc(t('al.problemes'))}</span></div><div class="card-body flush" id="al-pb">${htmlChargement()}</div></section>
    <div class="grille grille-2">
      <section class="card"><div class="card-head">${ICA.envoyer}<span class="card-title">${esc(t('al.serveur_titre'))}</span><span id="al-etat"></span></div><div class="card-body" id="al-srv"></div></section>
      <div>
        <section class="card"><div class="card-head">${ICA.cle}<span class="card-title" id="al-auth-titre">${esc(t('al.mdp'))}</span></div><div class="card-body" id="al-sec"></div></section>
        <section class="card"><div class="card-head">${ICA.horloge}<span class="card-title">${esc(t('al.rapport'))}</span></div><div class="card-body" id="al-rap"></div></section>
      </div>
    </div>`;
  let cfg = null;
  const L = () => (LANGUE === 'en' ? 'titre_en' : 'titre_fr');
  function problemes(l) {
    const z = $('#al-pb');
    z.innerHTML = l.length ? `<div class="tbl-wrap"><table class="tbl"><tbody>${l.map(p => `<tr><td><span class="pill ${p.niveau === 'danger' ? 'pill-danger' : 'pill-warn'}">${esc(p.niveau)}</span></td>
      <td>${esc(p[L()])}<br><span class="faible">${esc(t('al.depuis', { d: fmtDateHeure(dateEpoch(p.depuis)) }))}${p.envoye ? ' · ' + esc(t('al.envoye')) : ''}</span></td>
      <td class="num">${p.acquitte ? `<span class="faible">${esc(t('al.acquitte', { u: p.acquitte }))}</span>` : `<button type="button" class="btn btn-sm" data-ack="${esc(p.cle)}">${esc(t('al.acquitter'))}</button>`}</td></tr>`).join('')}</tbody></table></div>`
      : `<div class="vide">${esc(t('al.aucun'))}</div>`;
  }
  $('#al-pb').addEventListener('click', async e => {
    const b = e.target.closest('[data-ack]');
    if (!b) return;
    try { problemes(await api(`/api/v1/alerts/problems/${encodeURIComponent(b.dataset.ack)}/ack`, { method: 'POST', body: {}, signal: ctx.signal })); }
    catch (ex) { if (!estAnnulation(ex)) toast(texteRefus(ex), true); }
  });
  async function poser(corps, ok) {
    cfg = await api('/api/v1/alerts', { method: 'PUT', body: corps, signal: ctx.signal });
    if (!ctx.actif()) return;
    tout();
    if (ok) toast(ok);
  }
  function serveur() {
    const c = cfg, z = $('#al-srv');
    const opt = (k, v, lib) => `<option value="${v}"${c[k] === v ? ' selected' : ''}>${esc(lib)}</option>`;
    z.innerHTML = `<form class="form-pile" novalidate>
      <label class="case case-forte"><input type="checkbox" data-c="actif"${c.actif ? ' checked' : ''}> ${esc(t('al.activer'))}</label>
      <div class="champ"><label>${esc(t('al.fournisseur'))}</label><select class="input" data-c="fournisseur">${Object.keys(c.fournisseurs).map(f => opt('fournisseur', f, t(`al.f_${f}`))).join('')}</select></div>
      <div class="form-3"><div class="champ"><label>${esc(t('al.serveur'))}</label><input class="input mono" data-c="serveur" value="${esc(c.serveur)}" placeholder="smtp.exemple.lan"></div>
        <div class="champ"><label>${esc(t('al.port'))}</label><input class="input" type="number" min="1" max="65535" data-c="port" value="${esc(c.port)}"></div>
        <div class="champ"><label>${esc(t('al.securite'))}</label><select class="input" data-c="securite">${['starttls', 'tls', 'aucune'].map(s => opt('securite', s, t(`al.s_${s}`))).join('')}</select></div></div>
      <div class="form-2"><div class="champ"><label>${esc(t('al.auth'))}</label><select class="input" data-c="auth">${['aucune', 'login', 'xoauth2'].map(s => opt('auth', s, t(`al.a_${s}`))).join('')}</select></div>
        <div class="champ"><label>${esc(t('al.utilisateur'))}</label><input class="input mono" data-c="utilisateur" value="${esc(c.utilisateur)}" placeholder="alertes@exemple.lan"></div></div>
      <div class="form-2"><div class="champ"><label>${esc(t('al.expediteur'))}</label><input class="input mono" data-c="expediteur" value="${esc(c.expediteur)}"><span class="aide">${esc(t('al.expediteur_aide'))}</span></div>
        <div class="champ"><label>${esc(t('al.langue'))}</label><select class="input" data-c="langue">${opt('langue', 'fr', 'Français')}${opt('langue', 'en', 'English')}</select></div></div>
      <label class="case"><input type="checkbox" data-c="verifier_tls"${c.verifier_tls ? ' checked' : ''}> ${esc(t('al.verif_tls'))}</label>
      <div class="champ"><label>${esc(t('al.dest'))}</label><div data-j="dest"></div><span class="aide">${esc(t('al.dest_aide'))}</span></div>
      <div class="form-erreur" role="alert" data-err></div>
      <div class="btn-ligne"><button type="button" class="btn" data-essai>${ICA.envoyer}${esc(t('al.essai'))}</button><button type="submit" class="btn btn-primary">${esc(t('commun.enregistrer'))}</button></div></form>`;
    const f = $('form', z);
    const jd = champJetons({ valeurs: c.destinataires, titre: t('al.dest'), id: 'al-dest', placeholder: 'admin@exemple.lan' });
    $('[data-j="dest"]', f).replaceWith(jd.el);
    const v = k => $(`[data-c="${k}"]`, f);
    v('fournisseur').addEventListener('change', async () => {
      try { await poser({ fournisseur: v('fournisseur').value }); } catch (ex) { if (!estAnnulation(ex)) $('[data-err]', f).textContent = texteRefus(ex); }
    });
    f.addEventListener('submit', async e => {
      e.preventDefault();
      const corps = { actif: v('actif').checked, serveur: v('serveur').value.trim(), port: Number(v('port').value), securite: v('securite').value, auth: v('auth').value,
        utilisateur: v('utilisateur').value.trim(), expediteur: v('expediteur').value.trim(), langue: v('langue').value, verifier_tls: v('verifier_tls').checked, destinataires: jd.valeurs() };
      await executer($('button[type="submit"]', f), async () => {
        try { await poser(corps, t('al.enregistre')); } catch (ex) { if (!estAnnulation(ex)) $('[data-err]', f).textContent = texteRefus(ex); }
      });
    });
    $('[data-essai]', f).addEventListener('click', ev => executer(ev.currentTarget, async () => {
      try { const r = await api('/api/v1/alerts/test', { method: 'POST', body: {}, signal: ctx.signal }); toast(t('al.essai_ok', { d: r.destinataires.join(', ') })); }
      catch (ex) { if (!estAnnulation(ex)) $('[data-err]', f).textContent = texteRefus(ex); }
    }));
    $('#al-etat').innerHTML = pillEtat(c.actif);
  }
  function secret() {
    const c = cfg, z = $('#al-sec');
    if (c.auth === 'xoauth2') {
      $('#al-auth-titre').textContent = t('al.oauth_titre');
      z.innerHTML = `<form class="form-pile" novalidate><p class="aide">${esc(t('al.oauth_aide'))}</p>
        <div class="form-2"><div class="champ"><label>${esc(t('al.tenant'))}</label><input class="input mono" data-c="oauth_tenant" value="${esc(c.oauth_tenant)}"></div>
          <div class="champ"><label>${esc(t('al.client_id'))}</label><input class="input mono" data-c="oauth_client_id" value="${esc(c.oauth_client_id)}" placeholder="00000000-0000-0000-0000-000000000000"></div></div>
        <p>${c.oauth_connecte ? `<span class="pill pill-ok">${esc(t('al.oauth_connecte'))}</span>` : `<span class="pill pill-warn">${esc(t('al.oauth_non'))}</span>`}</p>
        <div data-code></div><div class="form-erreur" role="alert" data-err></div>
        <div class="btn-ligne">${c.oauth_connecte ? `<button type="button" class="btn btn-danger" data-oublier>${esc(t('al.oauth_oublier'))}</button>` : ''}
          <button type="button" class="btn" data-connecter>${esc(t('al.oauth_connecter'))}</button><button type="submit" class="btn btn-primary">${esc(t('commun.enregistrer'))}</button></div></form>`;
      const f = $('form', z), err = $('[data-err]', f);
      f.addEventListener('submit', async e => { e.preventDefault(); try { await poser({ oauth_tenant: $('[data-c="oauth_tenant"]', f).value.trim(), oauth_client_id: $('[data-c="oauth_client_id"]', f).value.trim() }, t('al.enregistre')); } catch (ex) { if (!estAnnulation(ex)) err.textContent = texteRefus(ex); } });
      $('[data-connecter]', f).addEventListener('click', ev => executer(ev.currentTarget, async () => {
        try {
          const r = await api('/api/v1/alerts/oauth/start', { method: 'POST', body: {}, signal: ctx.signal });
          const zc = $('[data-code]', f);
          zc.innerHTML = `<div class="resultat attention">${ICA.info}<span></span></div><div class="btn-ligne"><button type="button" class="btn btn-primary" data-fin>${esc(t('al.oauth_confirmer'))}</button></div>`;
          $('span', zc).innerHTML = esc(t('al.oauth_code', { u: '§U', c: '§C' })).replace('§U', `<a href="${esc(r.verification_uri)}" target="_blank" rel="noopener noreferrer">${esc(r.verification_uri)}</a>`).replace('§C', `<b class="mono">${esc(r.user_code)}</b>`);
          $('[data-fin]', zc).addEventListener('click', ev2 => executer(ev2.currentTarget, async () => {
            try { await api('/api/v1/alerts/oauth/finish', { method: 'POST', body: {}, signal: ctx.signal }); toast(t('al.oauth_ok')); cfg = await api('/api/v1/alerts', { signal: ctx.signal }); tout(); }
            catch (ex) { if (!estAnnulation(ex)) err.textContent = texteRefus(ex); }
          }));
        } catch (ex) { if (!estAnnulation(ex)) err.textContent = texteRefus(ex); }
      }));
      const o = $('[data-oublier]', f);
      if (o) o.addEventListener('click', async () => { try { cfg = await api('/api/v1/alerts/oauth', { method: 'DELETE', signal: ctx.signal }); tout(); } catch (ex) { if (!estAnnulation(ex)) err.textContent = texteRefus(ex); } });
      return;
    }
    $('#al-auth-titre').textContent = t('al.mdp');
    z.innerHTML = `<form class="form-pile" novalidate>${htmlSecret('al-mdp', t('al.mdp'), c.mot_de_passe_defini)}
      ${c.fournisseur === 'gmail' ? `<p class="aide">${esc(t('al.mdp_gmail'))}</p>` : ''}
      <div class="form-erreur" role="alert" data-err></div><div class="btn-ligne"><button type="submit" class="btn btn-primary">${esc(t('al.mdp_enreg'))}</button></div></form>`;
    const f = $('form', z);
    f.addEventListener('submit', async e => {
      e.preventDefault();
      const v = lireSecret(f, 'al-mdp');
      if (v === undefined) return;
      await executer($('button[type="submit"]', f), async () => {
        try { cfg = await api('/api/v1/alerts/secret', { method: 'PUT', body: { password: v }, signal: ctx.signal }); tout(); toast(t('al.mdp_ok')); }
        catch (ex) { if (!estAnnulation(ex)) $('[data-err]', f).textContent = texteRefus(ex); }
      });
    });
  }
  function rapport() {
    const r = cfg.rapport || {}, z = $('#al-rap');
    z.innerHTML = `<form class="form-ligne" novalidate><label class="case"><input type="checkbox" data-c="actif"${r.actif ? ' checked' : ''}> ${esc(t('al.rapport_activer'))}</label>
      <div class="champ"><label>${esc(t('al.rapport_heure'))}</label><input class="input" type="time" data-c="heure" value="${esc(r.heure || '08:00')}"></div>
      <button type="submit" class="btn btn-primary">${esc(t('commun.enregistrer'))}</button></form>
      ${cfg.dernier_rapport ? `<p class="aide">${esc(t('al.rapport_dernier', { d: cfg.dernier_rapport }))}</p>` : ''}<div class="form-erreur" role="alert" data-err></div>`;
    const f = $('form', z);
    f.addEventListener('submit', async e => {
      e.preventDefault();
      try { await poser({ rapport: { actif: $('[data-c="actif"]', f).checked, heure: $('[data-c="heure"]', f).value } }, t('al.enregistre')); }
      catch (ex) { if (!estAnnulation(ex)) $('[data-err]', z).textContent = texteRefus(ex); }
    });
  }
  function tout() { problemes(cfg.problemes); serveur(); secret(); rapport(); releve(); }
  api('/api/v1/alerts', { signal: ctx.signal }).then(c => { if (ctx.actif()) { cfg = c; tout(); } })
    .catch(ex => { if (!estAnnulation(ex) && ctx.actif()) $('#al-pb').innerHTML = htmlErreur(ex); });
  ctx.intervalle(() => api('/api/v1/alerts', { signal: ctx.signal }).then(c => { if (ctx.actif()) { cfg.problemes = c.problemes; problemes(c.problemes); } }).catch(() => {}), 60000);
}

/* ================================================================== Journal d'audit (socle § 3.3 point 8) */
function ecranAudit(app, ctx) {
  const filtres = [['', 'au.f_tous'], ['ok', 'au.f_ok'], ['echec', 'au.f_echec'], ['changements', 'au.f_changements'], ['connexions', 'au.f_connexions']];
  let filtre = ctx.params.get('filtre') || '', q = '';
  app.innerHTML = `${entetePage(t('adm.audit'), `<button type="button" class="btn" id="au-verif">${ICA.bouclier}${esc(t('au.verifier'))}</button>`)}
    <div id="au-chaine"></div>
    <section class="card"><div class="card-head"><div class="seg" id="au-f">${filtres.map(([v, k]) => `<button type="button" data-f="${v}"${v === filtre ? ' class="on"' : ''}>${esc(t(k))}</button>`).join('')}</div>
      <div class="card-actions"><input class="input input-sm" id="au-q" type="search" placeholder="${esc(t('au.recherche'))}" maxlength="100"></div></div>
      <div class="card-body flush" id="au-liste">${htmlChargement()}</div></section>`;
  let suivant = null, lignes = [];
  const detail = d => d === null || d === undefined ? '' : `<code class="petit">${esc(typeof d === 'string' ? d : JSON.stringify(d))}</code>`;
  function dessiner() {
    $('#au-liste').innerHTML = lignes.length ? `<div class="tbl-wrap"><table class="tbl"><thead><tr><th>${esc(t('au.date'))}</th><th>${esc(t('au.acteur'))}</th><th>${esc(t('au.methode'))}</th><th>${esc(t('au.action'))}</th><th>${esc(t('au.objet'))}</th><th>${esc(t('au.resultat'))}</th><th>${esc(t('au.adresse'))}</th></tr></thead><tbody>
      ${lignes.map(e => `<tr><td class="nowrap">${esc(fmtDateHeure(dateEpoch(e.ts)))}</td><td>${esc(e.acteur)}</td><td>${esc(libMethode(e.methode))}</td><td class="mono">${esc(e.action)}</td>
        <td>${esc(e.objet)} ${detail(e.detail)}</td><td>${e.resultat === 'ok' ? `<span class="pill pill-ok">${esc(t('au.ok'))}</span>` : `<span class="pill pill-danger">${esc(t('au.echec'))}</span>`}</td><td class="mono">${esc(e.adresse)}</td></tr>`).join('')}
      </tbody></table></div>${suivant ? `<div class="btn-ligne"><button type="button" class="btn btn-sm" id="au-plus">${esc(t('au.plus'))}</button></div>` : ''}` : `<div class="vide">${esc(t('au.vide'))}</div>`;
    const p = $('#au-plus');
    if (p) p.addEventListener('click', () => charger(true));
  }
  async function charger(plus = false) {
    const p = new URLSearchParams({ limite: '200' });
    if (filtre) p.set('filtre', filtre);
    if (q) p.set('q', q);
    if (plus && suivant) p.set('avant_id', suivant);
    try {
      const r = await api('/api/v1/audit?' + p, { signal: ctx.signal });
      if (!ctx.actif()) return;
      lignes = plus ? lignes.concat(r.entrees) : r.entrees;
      suivant = r.suivant_avant_id;
      dessiner(); releve();
    } catch (ex) { if (!estAnnulation(ex) && ctx.actif()) $('#au-liste').innerHTML = htmlErreur(ex); }
  }
  $('#au-f').addEventListener('click', e => {
    const b = e.target.closest('[data-f]');
    if (!b) return;
    filtre = b.dataset.f;
    $$('#au-f button').forEach(x => x.classList.toggle('on', x === b));
    charger();
  });
  let minuterie = null;
  $('#au-q').addEventListener('input', e => { clearTimeout(minuterie); minuterie = setTimeout(() => { q = e.target.value.trim(); charger(); }, 300); });
  ctx.surNettoyage(() => clearTimeout(minuterie));
  $('#au-verif').addEventListener('click', ev => executer(ev.currentTarget, async () => {
    const z = $('#au-chaine');
    try {
      const v = await api('/api/v1/audit/verify', { signal: ctx.signal });
      z.innerHTML = v.ok ? `<div class="resultat ok">${ICA.coche}<span>${esc(t('au.chaine_ok', { n: nf(v.entrees) }))}</span></div>`
        : `<div class="resultat ko">${ICA.alerte}<span>${esc(t('au.chaine_ko', { id: v.rupture, d: fmtDateHeure(dateEpoch(v.ts)) }))}</span></div>`;
    } catch (ex) { if (!estAnnulation(ex)) z.innerHTML = htmlErreur(ex); }
  }));
  charger();
}

/* ================================================================== À propos (page, et fenêtre sans session) */
function htmlAPropos(ap) {
  const lien = (url, txt) => url ? `<a href="${esc(url)}" target="_blank" rel="noopener noreferrer">${esc(txt)}</a>` : '<span class="faible">—</span>';
  return `<div class="apropos">
    <div class="ap-tete">${SOCLE.marque(true)}<span class="ap-version">${esc(t('apropos.version', { v: ap.version }))}</span></div>
    <p class="ap-desc">${esc(t('apropos.desc'))}</p>
    <dl class="ap-infos">
      <dt>${esc(t('apropos.auteurs'))}</dt><dd>${esc((ap.auteurs || []).join(` ${t('apropos.et')} `) || '—')}<q class="ap-slogan">${esc(t('apropos.slogan'))}</q><span class="ap-slogan-detail">${esc(ts('apropos.slogan_detail'))}</span></dd>
      <dt>${esc(t('apropos.licence'))}</dt><dd>${lien(ap.url_licence, ap.licence)}</dd>
      <dt>${esc(t('apropos.source'))}</dt><dd>${ap.url_depot ? `<a class="ap-source" href="${esc(ap.url_depot)}" target="_blank" rel="noopener noreferrer">${esc(ap.url_depot.replace(/^https:\/\//, ''))}</a><div class="aide ap-aide">${esc(t('apropos.source_aide'))}</div>` : '<span class="faible">—</span>'}</dd>
      <dt>${esc(t('apropos.releases'))}</dt><dd>${lien(ap.url_releases, t('apropos.releases_lien'))}</dd>
    </dl><div class="ap-maj" data-maj></div></div>`;
}
function remplirMajAPropos(z, ap, signal) {
  const m = ap.maj || { active: false };
  const v = isoMaj(m.verifie);
  z.innerHTML = `<div class="ap-sous">${esc(t('maj.titre'))}</div>${htmlEtatMaj(m, ap.commande_maj)}
    <div class="ap-pied"><span class="faible">${esc(t('maj.verifie', { d: v ? `${fmtDateHeure(v)} (${relatif(v)})` : t('maj.jamais') }))}</span>
      ${aLeRole('operator') && m.active ? `<button type="button" class="btn btn-sm" data-verifier>${esc(t('maj.rechercher'))}</button>` : ''}</div>`;
  brancherEtatMaj(z, m, ap.commande_maj);
  const b = $('[data-verifier]', z);
  if (b) b.addEventListener('click', () => executer(b, async () => {
    b.textContent = t('maj.verification');
    try { MAJ = await api('/api/v1/updates/check', { method: 'POST', body: {}, signal }); signalMaj(); remplirMajAPropos(z, Object.assign({}, ap, { maj: MAJ }), signal); }
    catch (e) { if (!estAnnulation(e)) { b.textContent = t('maj.rechercher'); toast(t('maj.impossible', { e: e.message }), true); } }
  }));
}
function ecranAPropos(app, ctx) {
  app.innerHTML = `${entetePage(t('adm.apropos'))}<section class="card"><div class="card-body" id="ap-z">${htmlChargement()}</div></section>`;
  api('/api/v1/about', { signal: ctx.signal }).then(ap => {
    if (!ctx.actif()) return;
    MAJ = ap.maj || MAJ; signalMaj();
    $('#ap-z').innerHTML = htmlAPropos(ap);
    remplirMajAPropos($('[data-maj]', $('#ap-z')), ap, ctx.signal);
  }).catch(ex => { if (!estAnnulation(ex) && ctx.actif()) $('#ap-z').innerHTML = htmlErreur(ex); });
}
async function ouvrirAPropos() {
  const dl = dialogue({ titre: ts('apropos.titre') });
  dl.el.parentElement.classList.add('dlg-apropos');
  dl.el.innerHTML = htmlChargement();
  try {
    const ap = await api('/api/v1/about', { publique: true });
    dl.el.innerHTML = htmlAPropos(ap);
    remplirMajAPropos($('[data-maj]', dl.el), ap);
  } catch (e) { dl.el.innerHTML = htmlErreur(e); }
}

/* ================================================================== Mon compte */
async function ouvrirMonCompte() {
  const dl = dialogue({ titre: t('compte.titre') });
  async function rendu() {
    dl.el.innerHTML = htmlChargement();
    let m;
    try { m = await api('/api/v1/me'); } catch (e) { dl.el.innerHTML = htmlErreur(e); return; }
    const local = m.methode === 'local';
    dl.el.innerHTML = `<ul class="specs"><li><span class="k">${esc(t('compte.identifiant'))}</span><span class="v">${esc(m.utilisateur)}</span></li>
        <li><span class="k">${esc(t('compte.role'))}</span><span class="v">${esc(libRole(m.role))}</span></li>
        <li><span class="k">${esc(t('compte.methode'))}</span><span class="v">${esc(libMethode(m.methode))}</span></li></ul>
      ${local ? `${m.doit_changer_mdp ? `<div class="note note-warn">${ICA.alerte}<span>${esc(t('compte.doit_changer'))}</span></div>` : ''}
        <h3 class="dlg-sous">${esc(t('compte.mdp_titre'))}</h3>
        <form class="form-pile" id="mc-mdp" novalidate>
          <div class="champ"><label for="mc-a">${esc(t('compte.mdp_actuel'))}</label><input class="input" id="mc-a" type="password" autocomplete="current-password" required></div>
          <div class="form-2"><div class="champ"><label for="mc-n">${esc(t('compte.mdp_nouveau'))}</label><input class="input" id="mc-n" type="password" autocomplete="new-password" required><span class="aide" id="mc-n-aide">${esc(t('wiz.mdp_min'))}</span></div>
            <div class="champ"><label for="mc-c">${esc(t('wiz.mdp_conf'))}</label><input class="input" id="mc-c" type="password" autocomplete="new-password" required></div></div>
          <div class="form-erreur" role="alert" data-err></div><div class="btn-ligne"><button type="submit" class="btn btn-primary">${esc(t('commun.enregistrer'))}</button></div></form>
        <h3 class="dlg-sous">${esc(t('compte.totp_titre'))} ${m.totp ? `<span class="pill pill-ok">${esc(t('compte.totp_on'))}</span>` : `<span class="pill">${esc(t('compte.totp_off'))}</span>`}</h3>
        <div id="mc-totp"></div>`
      : `<div class="note">${ICA.info}<span>${esc(t('compte.externe', { m: libMethode(m.methode) }))}</span></div>`}`;
    if (!local) return;
    const f = $('#mc-mdp', dl.el);
    suiviMdp($('#mc-n', f), $('#mc-n-aide', f));
    f.addEventListener('submit', async e => {
      e.preventDefault();
      const err = $('[data-err]', f);
      const n = $('#mc-n', f).value, c = $('#mc-c', f).value;
      if (n.length < 12) { err.textContent = t('wiz.err_mdp'); return; }
      if (n !== c) { err.textContent = t('wiz.err_conf'); return; }
      await executer($('button[type="submit"]', f), async () => {
        try { const r = await api('/api/v1/me/password', { method: 'POST', body: { current: $('#mc-a', f).value, password: n, confirmation: c } }); toast(r.detail); rendu(); }
        catch (ex) { err.textContent = texteRefus(ex); }
      });
    });
    const z = $('#mc-totp', dl.el);
    if (m.totp) {
      z.innerHTML = `<form class="form-ligne" novalidate>${champCode6('mc-t', 'compte.totp_desac_aide')}<button type="submit" class="btn btn-danger">${esc(t('compte.totp_desactiver'))}</button></form><div class="form-erreur" role="alert" data-err></div>`;
      $('form', z).addEventListener('submit', async e => {
        e.preventDefault();
        try { const r = await api('/api/v1/me/totp/disable', { method: 'POST', body: { code: $('#mc-t', z).value.trim() } }); toast(r.detail); rendu(); }
        catch (ex) { $('[data-err]', z).textContent = texteRefus(ex); }
      });
    } else {
      z.innerHTML = `<button type="button" class="btn" id="mc-act">${ICA.bouclier}${esc(t('compte.totp_activer'))}</button><div class="form-erreur" role="alert" data-err></div>`;
      $('#mc-act', z).addEventListener('click', async () => {
        try {
          const b = await api('/api/v1/me/totp/start', { method: 'POST', body: {} });
          z.innerHTML = `<form class="form-pile" novalidate>${htmlBlocTotp()}${champCode6('mc-t')}<div class="form-erreur" role="alert" data-err></div>
            <div class="btn-ligne"><button type="submit" class="btn btn-primary">${esc(t('wiz.activer'))}</button></div></form>`;
          const f2 = $('form', z);
          remplirBlocTotp(f2, b);
          focusDiffere($('#mc-t', f2), z);
          f2.addEventListener('submit', async e => {
            e.preventDefault();
            try { const r = await api('/api/v1/me/totp/enable', { method: 'POST', body: { code: $('#mc-t', f2).value.trim() } }); toast(r.detail); rendu(); }
            catch (ex) { $('[data-err]', f2).textContent = texteRefus(ex); }
          });
        } catch (ex) { $('[data-err]', z).textContent = texteRefus(ex); }
      });
    }
  }
  rendu();
}

/* ================================================================== menu utilisateur (socle § 3.2) */
function remplirMenuUtilisateur(menu, moi) {
  const nom = (moi && moi.utilisateur) || '?';
  const methode = moi && moi.methode;
  menu.innerHTML = `<div class="mu-tete"><span class="avatar avatar-lg">${esc(nom.replace(/^.*\\/, '').replace(/@.*/, '').slice(0, 1).toUpperCase() || '?')}</span>
      <span class="mu-ident"><b>${esc(nom)}</b><span>${esc(libRole(moi && moi.role))}${methode ? ' · ' + esc(libMethode(methode)) : ''}</span></span></div>
    <button type="button" class="mu-item" role="menuitem" data-act="compte">${ICA.personne}${esc(t('menu.compte'))}</button>
    <div class="mu-langue"><span class="mu-theme-lib">${esc(t('menu.langue'))}</span>${kyLangue.html()}</div>
    <div class="mu-langue"><span class="mu-theme-lib">${esc(t('theme.titre'))}</span>${kyTheme.html()}</div>
    <button type="button" class="mu-item" role="menuitem" data-act="apropos">${ICA.info}${esc(t('apropos.menu'))}</button>
    ${methode === 'passerelle' || methode === 'dev'
      ? `<div class="mu-note">${esc(t(methode === 'passerelle' ? 'menu.note_passerelle' : 'menu.note_dev'))}</div>`
      : `<button type="button" class="mu-item" role="menuitem" data-act="deconnexion">${ICA.sortir}${esc(t('menu.deconnexion'))}</button>`}`;
  brancherPreferences(menu);
}
async function deconnecterSocle() {
  try {
    const r = await api('/api/v1/auth/logout', { method: 'POST', body: {}, publique: true });
    location.href = (r && r.redirection) || '/';
  } catch (e) { toast(t('menu.deconnexion_ko', { e: e.message }), true); }
}
