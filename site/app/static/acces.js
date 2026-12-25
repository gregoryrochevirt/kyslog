/* kyslog — accès : écran de connexion, assistant de premier démarrage (code d'installation -> TOTP -> compte),
   et Réglages › Accès (Keycloak / OIDC, Active Directory, comptes locaux de secours, passerelle SSO).
   Les secrets (secret du client Keycloak, mot de passe de liaison AD) ne sont jamais renvoyés par l'API :
   leurs champs restent vides ; vide = inchangé, case « effacer » = suppression. */
'use strict';

/* motif d'un refus Keycloak (?erreur=… sur l'URL de retour), posé par app.js au démarrage */
let ERREUR_RETOUR = null;

const ICA = {
  cle: '<svg class="ico" viewBox="0 0 24 24"><circle cx="8" cy="15" r="4"/><path d="M10.8 12.2L20 3M16 7l3 3M14 9l2 2"/></svg>',
  bouclier: '<svg class="ico" viewBox="0 0 24 24"><path d="M12 3l7.5 3v5.5c0 4.6-3.2 8.2-7.5 9.5-4.3-1.3-7.5-4.9-7.5-9.5V6z"/><path d="M8.8 12l2.2 2.2 4.4-4.4"/></svg>',
  annuaire: '<svg class="ico" viewBox="0 0 24 24"><rect x="4" y="3.5" width="16" height="17" rx="1.5"/><path d="M8 3.5v17M11.5 8h5M11.5 12h5M11.5 16h3"/></svg>',
  personne: '<svg class="ico" viewBox="0 0 24 24"><circle cx="12" cy="8.5" r="3.8"/><path d="M4.5 20.5c.8-3.8 3.8-6 7.5-6s6.7 2.2 7.5 6"/></svg>',
  passerelle: '<svg class="ico" viewBox="0 0 24 24"><path d="M3 12h18M12 3a14 14 0 0 1 0 18M12 3a14 14 0 0 0 0 18"/><circle cx="12" cy="12" r="9"/></svg>',
  telephone: '<svg class="ico" viewBox="0 0 24 24"><rect x="6.5" y="2.5" width="11" height="19" rx="2"/><path d="M11 18.5h2"/></svg>',
  entrer: '<svg class="ico" viewBox="0 0 24 24"><path d="M10 4H5.5A1.5 1.5 0 0 0 4 5.5v13A1.5 1.5 0 0 0 5.5 20H10M14 16l4-4-4-4M18 12H8"/></svg>',
  coche: '<svg class="ico" viewBox="0 0 24 24"><path d="M5 12.5l4.5 4.5L19 7.5"/></svg>',
  suite: '<svg class="ico" viewBox="0 0 24 24"><path d="M9 5l7 7-7 7"/></svg>',
  plus: '<svg class="ico" viewBox="0 0 24 24"><path d="M12 5v14M5 12h14"/></svg>',
  poubelle: '<svg class="ico" viewBox="0 0 24 24"><path d="M4.5 7h15M9.5 7V4.5h5V7M6.5 7l1 13h9l1-13M10 11v5.5M14 11v5.5"/></svg>',
  test: '<svg class="ico" viewBox="0 0 24 24"><path d="M9 3.5h6M10 3.5v6L4.8 18.3A1.5 1.5 0 0 0 6.1 20.5h11.8a1.5 1.5 0 0 0 1.3-2.2L14 9.5v-6"/><path d="M7.5 14.5h9"/></svg>',
};

/* ------------------------------------------------------------------ utilitaires communs */
function marqueKyslog(grand = false) {
  return `<span class="marque${grand ? ' marque-lg' : ''}"><span class="logo">LOG</span><span class="product">kyslog</span></span>`;
}
/* message lisible pour un refus de l'API d'accès */
function texteRefus(e) {
  if (!e) return t('refus.inconnu');
  const d = String(e.message || e).replace(/^HTTP \d+ ?: /, '').replace(/[.\s]+$/, '');
  const m = d.charAt(0).toUpperCase() + d.slice(1);
  switch (e.status) {
    case 0: return e.message;
    case 401: return t('refus.401', { d });
    case 403: return t('refus.403', { d });
    case 409: return `${m}.`;
    case 429: return t('refus.429', { d });
    case 503: return `${m}.`;   /* le détail dit déjà quoi (annuaire, Keycloak) est injoignable */
    default: return `${m}.`;
  }
}
function dateEpoch(s) {
  if (s === null || s === undefined || s === '' || Number.isNaN(Number(s))) return null;
  return new Date(Number(s) * 1000).toISOString();
}
/* insère le SVG du QR code renvoyé par l'API (parsé en SVG : aucun script ni gestionnaire ne passe) */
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

/* fenêtre modale : { titre, large } -> { el (corps), fermer() } ; Échap et clic sur le voile ferment */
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

/* ================================================================== écran de connexion */
function ecranConnexion(hote, etat, { ancre = '', expiree = false, surConnecte }) {
  const formulaire = etat.local || etat.ad;
  const suivant = '/' + (ancre && ancre.startsWith('#/') ? ancre : '#/tableau');
  const aideId = t(etat.ad && etat.local ? 'cnx.aide_id_mixte' : etat.ad ? 'cnx.aide_id_ad' : 'cnx.aide_id_local');
  const erreurRetour = ERREUR_RETOUR;
  ERREUR_RETOUR = null;

  hote.innerHTML = `<div class="auth-wrap">
    <aside class="auth-side">
      <div>
        ${marqueKyslog(true)}
        <p class="tagline">${esc(t('cnx.tagline'))}</p>
        <div class="auth-feats">
          <div class="auth-feat">${ICO.prise}${esc(t('cnx.f_reception'))}</div>
          <div class="auth-feat">${ICO.liste}${esc(t('cnx.f_recherche'))}</div>
          <div class="auth-feat">${ICO.direct}${esc(t('cnx.f_direct'))}</div>
          <div class="auth-feat">${ICO.serveur}${esc(t('cnx.f_muettes'))}</div>
          <div class="auth-feat">${ICO.histo}${esc(t('cnx.f_tableau'))}</div>
          <div class="auth-feat">${ICA.bouclier}Keycloak, Active Directory</div>
        </div>
      </div>
      <div class="auth-bas"><div class="auth-host">${ICO.serveur}<span>${esc(location.host)}</span></div>${kyTheme.html()}</div>
    </aside>
    <main class="auth-main"><div class="auth-card">
      <h1>${esc(t('cnx.titre'))}</h1>
      <p class="lead">${esc(t('cnx.lead'))}</p>
      ${expiree ? `<div class="note note-warn">${ICO.horloge}<span>${esc(t('cnx.expiree'))}</span></div>` : ''}
      <div id="cx-retour"></div>
      ${etat.oidc ? `<a class="btn btn-primary btn-grand btn-block" id="cx-oidc" href="/auth/oidc?suivant=${esc(encodeURIComponent(suivant))}">${ICA.cle}${esc(t('cnx.keycloak'))}</a>` : ''}
      ${etat.oidc && formulaire ? `<div class="ou">${esc(t(etat.local && !etat.ad ? 'cnx.ou_local' : 'cnx.ou_mdp'))}</div>` : ''}
      ${formulaire ? `<form class="form-pile" id="f-cnx" novalidate>
        <div class="champ"><label for="cx-u">${esc(t('cnx.identifiant'))}</label>
          <input class="input" id="cx-u" name="utilisateur" autocomplete="username" autocapitalize="none" spellcheck="false" required aria-describedby="cx-u-aide">
          <span class="aide" id="cx-u-aide">${esc(aideId)}</span></div>
        <div class="champ"><label for="cx-p">${esc(t('cnx.mdp'))}</label>
          <input class="input" id="cx-p" name="mot_de_passe" type="password" autocomplete="current-password" required></div>
        ${etat.local ? `<div class="champ"><label for="cx-t">${esc(t('cnx.totp'))} <span class="aide">— ${esc(t('cnx.totp_local'))}</span></label>
          <input class="input mono input-totp" id="cx-t" name="totp" inputmode="numeric" autocomplete="one-time-code" maxlength="6" pattern="[0-9]{6}" aria-describedby="cx-t-aide">
          <span class="aide" id="cx-t-aide">${esc(t(etat.ad ? 'cnx.totp_aide_ad' : 'cnx.totp_aide'))}</span></div>` : ''}
        <div class="form-erreur" id="cx-err" role="alert"></div>
        <button class="btn btn-primary btn-grand btn-block" type="submit">${ICA.entrer}${esc(t('cnx.entrer'))}</button>
      </form>` : ''}
      ${!etat.oidc && !formulaire ? `<div class="note note-warn">${ICO.alerte}<span>${esc(t(etat.passerelle ? 'cnx.aucune_methode_portail' : 'cnx.aucune_methode'))}</span></div>` : ''}
      ${etat.passerelle ? `<p class="auth-pied">${ICA.passerelle}<span>${esc(t('cnx.portail'))}</span></p>` : ''}
    </div></main>
  </div>`;
  kyTheme.brancher(hote);

  if (erreurRetour) {
    $('#cx-retour', hote).innerHTML = `<div class="note note-danger" role="alert">${ICO.alerte}<span></span></div>`;
    $('#cx-retour span', hote).textContent = t('cnx.refus_keycloak', { e: erreurRetour });
  }
  const form = $('#f-cnx', hote);
  if (!form) { const k = $('#cx-oidc', hote); if (k) k.focus(); return; }
  const u = $('#cx-u', form), p = $('#cx-p', form), ct = $('#cx-t', form), err = $('#cx-err', form);
  focusDiffere(u, hote);
  form.addEventListener('input', () => { err.textContent = ''; });
  form.addEventListener('submit', async e => {
    e.preventDefault();
    err.textContent = '';
    const utilisateur = u.value.trim();
    const code = ct ? ct.value.replace(/\s+/g, '') : '';
    if (!utilisateur) { err.textContent = t('cnx.err_id'); u.focus(); return; }
    if (!p.value) { err.textContent = t('cnx.err_mdp'); p.focus(); return; }
    if (ct && !etat.ad && !/^\d{6}$/.test(code)) { err.textContent = t('cnx.err_totp'); ct.focus(); return; }
    if (ct && code && !/^\d{6}$/.test(code)) { err.textContent = t('cnx.err_totp_ad'); ct.focus(); return; }
    const bt = $('button[type="submit"]', form);
    bt.disabled = true;
    try {
      const moi = await api('/api/acces/connexion', { method: 'POST', body: { utilisateur, mot_de_passe: p.value, totp: code }, publique: true });
      surConnecte(moi);
    } catch (ex) {
      err.textContent = texteRefus(ex);
      p.value = '';
      if (ct) ct.value = '';
      (ex.status === 429 ? u : p).focus();
    } finally { bt.disabled = false; }
  });
}

/* ================================================================== assistant de compte local (TOTP obligatoire)
   mode 'installation' : premier démarrage, 3 étapes (code d'installation -> application TOTP -> compte) ;
   mode 'ajout' : admin connecté, pas de code (2 étapes). surFin(moi) une fois le compte créé. */
/* focus initial différé (après le rendu) : jamais s'il y a déjà un champ actif dans la zone, sinon la frappe
   en cours (ou un remplissage automatique) partirait dans un autre champ */
function focusDiffere(el, zone) {
  setTimeout(() => {
    const a = document.activeElement;
    if (el.isConnected && (!a || a === document.body || !zone.contains(a))) el.focus();
  }, 30);
}

function assistantCompte(zone, { mode, surFin }) {
  const install = mode === 'installation';
  const etapes = (install ? ['wiz.e_code', 'wiz.e_totp', 'wiz.e_admin'] : ['wiz.e_totp', 'wiz.e_local']).map(k => t(k));
  let n = 0;
  let session = null;

  zone.innerHTML = `<div class="wiz"><ol class="wiz-etapes"></ol><div class="wiz-main"></div></div>`;
  const liste = $('.wiz-etapes', zone), main = $('.wiz-main', zone);

  function cadre(titre, lead, corps, cible) {
    liste.innerHTML = etapes.map((lib, i) => `<li class="wiz-etape${i === n ? ' cur' : i < n ? ' fait' : ''}"${i === n ? ' aria-current="step"' : ''}>
      <span class="n">${i < n ? ICA.coche : i + 1}</span><span class="t">${esc(lib)}</span></li>`).join('');
    main.innerHTML = `<h3>${esc(titre)}</h3>${lead ? `<p class="wiz-lead">${esc(lead)}</p>` : ''}`;
    main.insertAdjacentHTML('beforeend', corps);
    const f = (cible && $(cible, main)) || $('input:not([disabled]):not([type="hidden"])', main) || $('button[type="submit"]', main);
    if (f) focusDiffere(f, main);
  }

  function etapeCode() {
    n = 0;
    cadre(t('wiz.e_code'), t('wiz.code_lead'), `
      <form class="form-pile" id="w-f-code" novalidate>
        <div class="note">${ICO.info}<span>${esc(t('wiz.code_note1'))} <code>docker logs kyslog</code> ${esc(t('wiz.code_note2'))} <code>secrets/code-installation</code> ${esc(t('wiz.code_note3'))}</span></div>
        <div class="champ"><label for="w-code">${esc(t('wiz.e_code'))}</label>
          <input class="input code-input" id="w-code" autocomplete="off" autocapitalize="characters" spellcheck="false" maxlength="32" required aria-describedby="w-code-aide">
          <span class="aide" id="w-code-aide">${esc(t('wiz.code_aide'))}</span></div>
        <div class="form-erreur" id="w-err" role="alert"></div>
        <div class="btn-ligne"><button class="btn btn-primary" type="submit">${esc(t('wiz.continuer'))}${ICA.suite}</button></div>
      </form>`);
    const f = $('#w-f-code', main);
    f.addEventListener('submit', async e => {
      e.preventDefault();
      const err = $('#w-err', f);
      const code = $('#w-code', f).value.replace(/\s+/g, '').toUpperCase();
      err.textContent = '';
      if (!code) { err.textContent = t('wiz.err_code_vide'); return; }
      const bt = $('button[type="submit"]', f);
      bt.disabled = true;
      try {
        session = await api('/api/acces/installation/debut', { method: 'POST', body: { code }, publique: true });
        etapeTotp();
      } catch (ex) {
        bt.disabled = false;
        if (ex.status === 409) {
          err.innerHTML = `${esc(texteRefus(ex))} <button type="button" class="btn btn-sm" id="w-vers-cnx">${esc(t('wiz.vers_cnx'))}</button>`;
          $('#w-vers-cnx', f).addEventListener('click', () => location.reload());
        } else err.textContent = ex.status === 401 ? t('wiz.err_code') : texteRefus(ex);
      }
    });
  }

  function etapeTotp() {
    n = install ? 1 : 0;
    cadre(t('wiz.totp_titre'), t('wiz.totp_lead'), `
      <form class="form-pile" id="w-f-totp" novalidate>
        <div class="totp-bloc">
          <div class="qr" id="w-qr"></div>
          <ol class="totp-instr">
            <li>${esc(t('wiz.totp_1'))}</li>
            <li>${esc(t('wiz.totp_2'))}</li>
            <li>${esc(t('wiz.totp_3'))}</li>
          </ol>
        </div>
        <div class="champ"><span class="lbl">${esc(t('wiz.cle'))}</span>
          <div class="secret-ligne"><code class="secret" id="w-secret"></code><button type="button" class="btn btn-sm" id="w-copier">${esc(t('commun.copier'))}</button></div></div>
        <details class="avance"><summary>${esc(t('wiz.lien'))} otpauth://</summary><div class="secret-ligne"><code class="secret petit" id="w-uri"></code><button type="button" class="btn btn-sm" id="w-copier-uri">${esc(t('commun.copier'))}</button></div></details>
        <div class="note">${ICO.horloge}<span>${esc(t('wiz.cle_note'))}</span></div>
        <div class="btn-ligne"><button class="btn btn-primary" type="submit">${esc(t('wiz.totp_suite'))}${ICA.suite}</button></div>
      </form>`);
    const f = $('#w-f-totp', main);
    if (!insererQr($('#w-qr', f), session.qr_svg)) $('#w-qr', f).replaceWith(Object.assign(document.createElement('div'), { className: 'qr-absent', textContent: t('wiz.qr_absent') }));
    $('#w-secret', f).textContent = groupes4(session.totp_secret);
    $('#w-uri', f).textContent = session.otpauth_uri || '';
    $('#w-copier', f).addEventListener('click', () => copier(session.totp_secret || ''));
    $('#w-copier-uri', f).addEventListener('click', () => copier(session.otpauth_uri || ''));
    f.addEventListener('submit', e => { e.preventDefault(); etapeCompte(); });
  }

  function etapeCompte() {
    n = install ? 2 : 1;
    cadre(t(install ? 'wiz.e_admin' : 'wiz.e_local'), t(install ? 'wiz.compte_lead' : 'wiz.compte_lead_ajout'), `
      <form class="form-pile" id="w-f-compte" novalidate>
        <div class="form-2">
          <div class="champ"><label for="w-u">${esc(t('cnx.identifiant'))}</label>
            <input class="input" id="w-u" autocomplete="username" autocapitalize="none" spellcheck="false" value="${install ? 'admin' : ''}" required aria-describedby="w-u-aide">
            <span class="aide" id="w-u-aide">${esc(t('wiz.id_aide'))}</span></div>
          <div class="champ"><label for="w-t">${esc(t('cnx.totp'))}</label>
            <input class="input mono input-totp" id="w-t" inputmode="numeric" autocomplete="one-time-code" maxlength="6" pattern="[0-9]{6}" required aria-describedby="w-t-aide">
            <span class="aide" id="w-t-aide">${esc(t('wiz.totp_aide'))}</span></div>
          <div class="champ"><label for="w-p">${esc(t('cnx.mdp'))}</label>
            <input class="input" id="w-p" type="password" autocomplete="new-password" minlength="12" required aria-describedby="w-p-aide">
            <span class="aide" id="w-p-aide">${esc(t('wiz.mdp_min'))}</span></div>
          <div class="champ"><label for="w-p2">${esc(t('wiz.mdp_conf'))}</label>
            <input class="input" id="w-p2" type="password" autocomplete="new-password" required></div>
        </div>
        <div class="form-erreur" id="w-err" role="alert"></div>
        <div class="btn-ligne">
          <button class="btn btn-ghost" type="button" id="w-retour">${esc(t('wiz.revoir_qr'))}</button>
          <button class="btn btn-primary" type="submit">${ICA.bouclier}${esc(t(install ? 'wiz.creer_entrer' : 'wiz.creer'))}</button>
        </div>
      </form>`, install ? '#w-p' : null);
    const f = $('#w-f-compte', main);
    const u = $('#w-u', f), ct = $('#w-t', f), p = $('#w-p', f), p2 = $('#w-p2', f), err = $('#w-err', f);
    p.addEventListener('input', () => {
      const l = p.value.length;
      $('#w-p-aide', f).textContent = l === 0 ? t('wiz.mdp_min') : l < 12 ? t('wiz.mdp_compte', { n: l }) : t('wiz.mdp_ok', { n: l });
      $('#w-p-aide', f).classList.toggle('ok-txt', l >= 12);
    });
    $('#w-retour', f).addEventListener('click', etapeTotp);
    f.addEventListener('input', () => { err.textContent = ''; });
    f.addEventListener('submit', async e => {
      e.preventDefault();
      err.textContent = '';
      const utilisateur = u.value.trim();
      const code = ct.value.replace(/\s+/g, '');
      if (!/^[a-z][a-z0-9_.-]{2,31}$/.test(utilisateur)) { err.textContent = t('wiz.err_id'); u.focus(); return; }
      if (p.value.length < 12) { err.textContent = t('wiz.err_mdp'); p.focus(); return; }
      if (p.value !== p2.value) { err.textContent = t('wiz.err_conf'); p2.focus(); return; }
      if (!/^\d{6}$/.test(code)) { err.textContent = t('cnx.err_totp'); ct.focus(); return; }
      const bt = $('button[type="submit"]', f);
      bt.disabled = true;
      try {
        const moi = await api('/api/acces/installation/fin', { method: 'POST', body: { jeton: session.jeton, utilisateur, mot_de_passe: p.value, totp: code }, publique: true });
        surFin(moi, utilisateur);
      } catch (ex) {
        bt.disabled = false;
        ct.value = '';
        if (ex.status === 400 && /expir/i.test(ex.message)) {
          err.innerHTML = `${esc(texteRefus(ex))} <button type="button" class="btn btn-sm" id="w-recommencer">${esc(t('wiz.recommencer'))}</button>`;
          $('#w-recommencer', f).addEventListener('click', () => { session = null; install ? etapeCode() : demarrerAjout(); });
        } else {
          err.textContent = ex.status === 400 ? t('wiz.err_totp') : texteRefus(ex);
          (ex.status === 422 && /identifiant|username/i.test(ex.message)) || ex.status === 409 ? u.focus() : ct.focus();
        }
      }
    });
  }

  async function demarrerAjout() {
    main.innerHTML = htmlChargement(t('wiz.preparation'));
    try {
      session = await api('/api/acces/installation/debut', { method: 'POST', body: {} });
      etapeTotp();
    } catch (ex) { main.innerHTML = htmlErreur({ message: texteRefus(ex) }); }
  }

  if (install) etapeCode(); else demarrerAjout();
}

/* plein écran du premier démarrage */
function ecranAssistant(hote, { surFin }) {
  hote.innerHTML = `<div class="setup-wrap">
    <div class="setup-marque">${marqueKyslog()}<span class="setup-sous">${esc(t('wiz.titre_page'))}</span></div>
    <section class="card setup-carte">
      <div class="card-head">${ICA.bouclier}<span class="card-title">${esc(t('wiz.titre'))}<small>${esc(t('wiz.titre_sous'))}</small></span></div>
      <div id="w-zone"></div>
    </section>
    <p class="setup-pied">${esc(t('wiz.pied'))}</p>
  </div>`;
  assistantCompte($('#w-zone', hote), {
    mode: 'installation',
    surFin: (moi, nom) => { surFin(moi); toast(t('wiz.bienvenue', { u: nom })); },
  });
}

/* ================================================================== Réglages › Accès */
function ecranAcces(zone, ctx) {
  zone.innerHTML = `
    <section class="card"><div class="card-head">${ICA.bouclier}<span class="card-title">${esc(t('ac.methodes'))}<small>${esc(t('ac.methodes_sous'))}</small></span></div>
      <div class="card-body" id="ac-resume">${htmlChargement()}</div></section>
    <div class="grille grille-2">
      <section class="card"><div class="card-head">${ICA.cle}<span class="card-title">Keycloak / OIDC</span><span id="ac-oidc-etat"></span></div>
        <div class="card-body" id="ac-oidc">${htmlChargement()}</div></section>
      <section class="card"><div class="card-head">${ICA.annuaire}<span class="card-title">Active Directory</span><span id="ac-ad-etat"></span></div>
        <div class="card-body" id="ac-ad">${htmlChargement()}</div></section>
    </div>
    <section class="card"><div class="card-head">${ICA.personne}<span class="card-title">${esc(t('ac.locaux'))}<small>${esc(t('ac.locaux_sous'))}</small></span>
      <div class="card-actions"><button type="button" class="btn btn-sm" id="ac-ajout">${ICA.plus}${esc(t('ac.ajouter'))}</button></div></div>
      <div class="card-body flush" id="ac-locaux">${htmlChargement()}</div></section>`;

  let cfg = null;
  const pillEtat = actif => actif ? `<span class="pill pill-ok">${esc(t('commun.actif'))}</span>` : `<span class="pill">${esc(t('commun.inactif'))}</span>`;
  const libRole = r => (['admin', 'lecture'].includes(r) ? t(`role.${r}`) : r);

  function resume() {
    const o = cfg.oidc, a = cfg.ad;
    const oActif = o.actif && o.emetteur, aActif = a.actif && a.serveurs.length;
    const tuile = (ico, titre, actif, texte) => `<div class="methode${actif ? ' on' : ''}"><div class="m-tete">${ico}<b>${esc(titre)}</b>${pillEtat(actif)}</div><p>${texte}</p></div>`;
    $('#ac-resume').innerHTML = `<div class="methodes">
      ${tuile(ICA.passerelle, t('ac.passerelle'), cfg.passerelle, cfg.passerelle
        ? esc(t('ac.passerelle_on'))
        : `${esc(t('ac.passerelle_off1'))} <code>KYSLOG_CLE_PASSERELLE</code> ${esc(t('ac.passerelle_off2'))}`)}
      ${tuile(ICA.cle, 'Keycloak / OIDC', oActif, esc(oActif ? t('ac.oidc_on') : t('ac.a_parametrer')))}
      ${tuile(ICA.annuaire, 'Active Directory', aActif, esc(aActif ? tn('ac.ad_on', a.serveurs.length, { n: nf(a.serveurs.length) }) : t('ac.a_parametrer')))}
      ${tuile(ICA.personne, t('ac.comptes_locaux'), cfg.locaux.length > 0, esc(cfg.locaux.length ? tn('ac.locaux_on', cfg.locaux.length, { n: nf(cfg.locaux.length) }) : t('ac.locaux_aucun')))}
    </div>`;
    $('#ac-oidc-etat').innerHTML = pillEtat(oActif);
    $('#ac-ad-etat').innerHTML = pillEtat(aActif);
  }

  /* champ secret : jamais pré-rempli ; vide = inchangé ; case = effacer */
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
  /* suivi des modifications non enregistrées d'un formulaire */
  function suivi(form, marque) {
    let sale = false;
    const maj = v => { sale = v; marque.hidden = !v; };
    form.addEventListener('input', e => { if (!e.target.closest('[data-hors-suivi]')) maj(true); });
    form.addEventListener('change', e => { if (!e.target.closest('[data-hors-suivi]')) maj(true); });
    return { sale: () => sale, propre: () => maj(false), toucher: () => maj(true) };
  }
  async function executer(bt, fn) {
    bt.disabled = true;
    try { return await fn(); } finally { bt.disabled = false; }
  }
  const resultatOk = lignes => `<div class="resultat ok">${ICA.coche}<dl>${lignes.map(([k, v]) => `<dt>${esc(k)}</dt><dd>${v}</dd>`).join('')}</dl></div>`;
  const resultatKo = ex => `<div class="resultat ko" role="alert">${ICO.alerte}<span>${esc(t('ac.test_ko', { e: texteRefus(ex) }))}</span></div>`;
  const avantTest = () => `<div class="resultat attention">${ICO.info}<span>${esc(t('ac.test_sale'))}</span></div>`;
  const jetonsGroupes = (valeurs, cle, id, s) => champJetons({ valeurs, titre: t(cle) + ' ' + t('ac.entree_ajouter'), id, placeholder: t('ac.ex_groupe', { g: id.endsWith('ga') ? 'kyslog-admins' : 'kyslog-lecture' }), surChangement: s.toucher });

  /* ---------------------------------------------------------------- Keycloak / OIDC */
  function oidc() {
    const o = cfg.oidc;
    const z = $('#ac-oidc');
    z.innerHTML = `<form class="form-pile" id="f-oidc" novalidate>
      <label class="case case-forte"><input type="checkbox" id="o-actif"${o.actif ? ' checked' : ''}> ${esc(t('ac.o_activer'))}</label>
      <div class="champ"><label for="o-em">${esc(t('ac.o_emetteur'))}</label>
        <input class="input mono" id="o-em" type="url" spellcheck="false" placeholder="https://keycloak.exemple.lan/realms/monrealm" value="${esc(o.emetteur)}">
        <span class="aide">${esc(t('ac.o_emetteur_aide'))}</span></div>
      <div class="form-2">
        <div class="champ"><label for="o-cid">Client ID</label><input class="input mono" id="o-cid" spellcheck="false" placeholder="kyslog" value="${esc(o.client_id)}"></div>
        ${htmlSecret('o-sec', t('ac.o_secret'), o.secret_defini)}
      </div>
      <div class="form-3">
        <div class="champ"><label for="o-por">${esc(t('ac.o_portees'))}</label><input class="input mono" id="o-por" spellcheck="false" value="${esc(o.portees)}"></div>
        <div class="champ"><label for="o-cg">${esc(t('ac.o_claim_groupes'))}</label><input class="input mono" id="o-cg" spellcheck="false" value="${esc(o.claim_groupes)}"></div>
        <div class="champ"><label for="o-cu">${esc(t('ac.o_claim_util'))}</label><input class="input mono" id="o-cu" spellcheck="false" value="${esc(o.claim_utilisateur)}"></div>
      </div>
      <div class="form-2">
        <div class="champ"><label for="o-ga">${esc(t('ac.g_admin'))}</label><div data-j="o-ga"></div><span class="aide">${esc(t('ac.g_admin_aide'))}</span></div>
        <div class="champ"><label for="o-gl">${esc(t('ac.g_lecture'))}</label><div data-j="o-gl"></div><span class="aide">${esc(t('ac.g_lecture_aide'))}</span></div>
      </div>
      <div class="champ"><label for="o-url">${esc(t('ac.o_url'))} <span class="aide">— ${esc(t('commun.facultatif'))}</span></label>
        <input class="input mono" id="o-url" type="url" spellcheck="false" placeholder="https://kyslog.exemple.lan" value="${esc(o.url_publique)}">
        <span class="aide">${esc(t('ac.o_url_aide'))}</span></div>
      <div class="a-declarer">
        <div class="ad-titre">${esc(t('ac.o_declarer'))}</div>
        <div class="ad-ligne"><span class="k">Valid redirect URI</span><code id="o-redir"></code><button type="button" class="btn btn-sm" data-copie="o-redir">${esc(t('commun.copier'))}</button></div>
        <div class="ad-ligne"><span class="k">Post logout redirect URI</span><code id="o-postlo"></code><button type="button" class="btn btn-sm" data-copie="o-postlo">${esc(t('commun.copier'))}</button></div>
        <div class="ad-aide">${esc(t('ac.o_declarer_aide'))}</div>
      </div>
      <div class="form-erreur" id="o-err" role="alert"></div>
      <div id="o-res"></div>
      <div class="btn-ligne"><span class="non-enreg" id="o-sale" hidden>${esc(t('ac.non_enreg'))}</span>
        <button type="button" class="btn" id="o-tester" title="${esc(t('ac.o_tester_titre'))}">${ICA.test}${esc(t('ac.tester'))}</button>
        <button type="submit" class="btn btn-primary">${esc(t('commun.enregistrer'))}</button></div>
    </form>`;
    const f = $('#f-oidc', z);
    const s = suivi(f, $('#o-sale', f));
    const jA = jetonsGroupes(o.groupes_admin, 'ac.g_admin', 'o-ga', s);
    const jL = jetonsGroupes(o.groupes_lecture, 'ac.g_lecture', 'o-gl', s);
    $('[data-j="o-ga"]', f).replaceWith(jA.el);
    $('[data-j="o-gl"]', f).replaceWith(jL.el);
    const majRedir = () => {
      const base = ($('#o-url', f).value.trim() || location.origin).replace(/\/+$/, '');
      $('#o-redir', f).textContent = base + '/auth/callback';
      $('#o-postlo', f).textContent = base + '/';
    };
    majRedir();
    $('#o-url', f).addEventListener('input', majRedir);
    f.addEventListener('click', e => { const b = e.target.closest('[data-copie]'); if (b) copier($('#' + b.dataset.copie, f).textContent); });
    f.addEventListener('submit', async e => {
      e.preventDefault();
      const err = $('#o-err', f);
      err.textContent = ''; $('#o-res', f).innerHTML = '';
      const corps = {
        actif: $('#o-actif', f).checked, emetteur: $('#o-em', f).value.trim(), client_id: $('#o-cid', f).value.trim(),
        portees: $('#o-por', f).value.trim(), claim_groupes: $('#o-cg', f).value.trim(), claim_utilisateur: $('#o-cu', f).value.trim(),
        groupes_admin: jA.valeurs(), groupes_lecture: jL.valeurs(), url_publique: $('#o-url', f).value.trim(),
      };
      const sec = lireSecret(f, 'o-sec');
      if (sec !== undefined) corps.secret = sec;
      await executer($('button[type="submit"]', f), async () => {
        try {
          cfg = await api('/api/acces/oidc', { method: 'PUT', body: corps, signal: ctx.signal });
          if (!ctx.actif()) return;
          resume(); oidc();
          toast(t(cfg.oidc.actif ? 'ac.o_ok_actif' : 'ac.o_ok_inactif'));
        } catch (ex) { if (!estAnnulation(ex)) err.textContent = t('commun.refuse', { e: texteRefus(ex) }); }
      });
    });
    $('#o-tester', f).addEventListener('click', async ev => {
      const res = $('#o-res', f);
      if (s.sale()) { res.innerHTML = avantTest(); return; }
      res.innerHTML = htmlChargement(t('ac.o_decouverte'));
      await executer(ev.currentTarget, async () => {
        try {
          const r = await api('/api/acces/oidc/tester', { method: 'POST', body: {}, signal: ctx.signal });
          res.innerHTML = resultatOk([[t('ac.o_r_emetteur'), `<span class="mono">${esc(r.emetteur)}</span>`], [t('ac.o_r_autorisation'), `<span class="mono">${esc(r.autorisation)}</span>`],
            [t('ac.o_secret'), r.secret_defini ? esc(t('ac.defini')) : `<span class="warn-txt">${esc(t('ac.non_defini'))}</span>`]]);
        } catch (ex) { if (!estAnnulation(ex)) res.innerHTML = resultatKo(ex); }
      });
    });
  }

  /* ---------------------------------------------------------------- Active Directory */
  function ad() {
    const a = cfg.ad;
    const z = $('#ac-ad');
    const attrs = ['sAMAccountName', 'userPrincipalName', 'uid', 'mail'];
    z.innerHTML = `<form class="form-pile" id="f-ad" novalidate>
      <label class="case case-forte"><input type="checkbox" id="a-actif"${a.actif ? ' checked' : ''}> ${esc(t('ac.a_activer'))}</label>
      <div class="champ"><label for="a-srv">${esc(t('ac.a_serveurs'))}</label><div data-j="a-srv"></div>
        <span class="aide">${esc(t('ac.a_serveurs_aide'))}</span></div>
      <div class="cases-ligne">
        <label class="case"><input type="checkbox" id="a-stls"${a.starttls ? ' checked' : ''}> ${esc(t('ac.a_starttls'))}</label>
        <label class="case"><input type="checkbox" id="a-verif"${a.verifier_tls ? ' checked' : ''}> ${esc(t('ac.a_verif'))}</label>
      </div>
      <div class="champ"><label for="a-ca">${esc(t('ac.a_ca'))} <span class="aide">— ${esc(t('commun.facultatif'))}</span></label>
        <textarea class="input mono zone-pem" id="a-ca" rows="4" spellcheck="false" placeholder="-----BEGIN CERTIFICATE-----&#10;…&#10;-----END CERTIFICATE-----">${esc(a.ca_pem)}</textarea>
        <span class="aide">${esc(t('ac.a_ca_aide'))}</span></div>
      <div class="form-2">
        <div class="champ"><label for="a-base">Base DN</label><input class="input mono" id="a-base" spellcheck="false" placeholder="DC=exemple,DC=lan" value="${esc(a.base_dn)}"></div>
        <div class="champ"><label for="a-attr">${esc(t('ac.a_attr'))}</label><select class="input" id="a-attr">
          ${attrs.map(x => `<option value="${x}"${x === a.attribut_utilisateur ? ' selected' : ''}>${x}</option>`).join('')}</select></div>
        <div class="champ"><label for="a-cpt">${esc(t('ac.a_compte'))}</label><input class="input mono" id="a-cpt" spellcheck="false" autocomplete="off" placeholder="${esc(t('ac.a_compte_ex'))}" value="${esc(a.compte_liaison)}">
          <span class="aide">${esc(t('ac.a_compte_aide'))}</span></div>
        ${htmlSecret('a-mdp', t('ac.a_mdp'), a.mot_de_passe_defini)}
      </div>
      <div class="form-2">
        <div class="champ"><label for="a-ga">${esc(t('ac.g_admin'))}</label><div data-j="a-ga"></div><span class="aide">${esc(t('ac.a_groupes_aide'))}</span></div>
        <div class="champ"><label for="a-gl">${esc(t('ac.g_lecture'))}</label><div data-j="a-gl"></div><span class="aide">${esc(t('ac.g_lecture_aide'))}</span></div>
      </div>
      <div class="form-erreur" id="a-err" role="alert"></div>
      <div class="btn-ligne"><span class="non-enreg" id="a-sale" hidden>${esc(t('ac.non_enreg'))}</span>
        <button type="submit" class="btn btn-primary">${esc(t('commun.enregistrer'))}</button></div>
    </form>
    <form class="test-ad" id="f-ad-test" novalidate>
      <div class="ad-titre">${esc(t('ac.a_tester_titre'))}</div>
      <div class="form-ligne">
        <div class="champ"><label for="t-u">${esc(t('ac.a_t_util'))} <span class="aide">— ${esc(t('commun.facultatif'))}</span></label><input class="input" id="t-u" autocomplete="off" spellcheck="false" placeholder="${esc(t('ac.a_t_util_ex'))}"></div>
        <div class="champ"><label for="t-p">${esc(t('cnx.mdp'))} <span class="aide">— ${esc(t('commun.facultatif'))}</span></label><input class="input" id="t-p" type="password" autocomplete="new-password"></div>
        <button type="submit" class="btn">${ICA.test}${esc(t('ac.tester'))}</button>
      </div>
      <span class="aide">${esc(t('ac.a_tester_aide'))}</span>
      <div id="a-res"></div>
    </form>`;
    const f = $('#f-ad', z);
    const s = suivi(f, $('#a-sale', f));
    const jS = champJetons({ valeurs: a.serveurs, titre: t('ac.a_serveurs') + ' ' + t('ac.entree_ajouter'), id: 'a-srv', placeholder: 'ldaps://dc01.exemple.lan:636', surChangement: s.toucher });
    const jA = jetonsGroupes(a.groupes_admin, 'ac.g_admin', 'a-ga', s);
    const jL = jetonsGroupes(a.groupes_lecture, 'ac.g_lecture', 'a-gl', s);
    $('[data-j="a-srv"]', f).replaceWith(jS.el);
    $('[data-j="a-ga"]', f).replaceWith(jA.el);
    $('[data-j="a-gl"]', f).replaceWith(jL.el);
    f.addEventListener('submit', async e => {
      e.preventDefault();
      const err = $('#a-err', f);
      err.textContent = ''; $('#a-res', z).innerHTML = '';
      const corps = {
        actif: $('#a-actif', f).checked, serveurs: jS.valeurs(), starttls: $('#a-stls', f).checked, verifier_tls: $('#a-verif', f).checked,
        ca_pem: $('#a-ca', f).value.trim(), base_dn: $('#a-base', f).value.trim(), compte_liaison: $('#a-cpt', f).value.trim(),
        attribut_utilisateur: $('#a-attr', f).value, groupes_admin: jA.valeurs(), groupes_lecture: jL.valeurs(),
      };
      const mdp = lireSecret(f, 'a-mdp');
      if (mdp !== undefined) corps.mot_de_passe = mdp;
      await executer($('button[type="submit"]', f), async () => {
        try {
          cfg = await api('/api/acces/ad', { method: 'PUT', body: corps, signal: ctx.signal });
          if (!ctx.actif()) return;
          resume(); ad();
          toast(t(cfg.ad.actif ? 'ac.a_ok_actif' : 'ac.a_ok_inactif'));
        } catch (ex) { if (!estAnnulation(ex)) err.textContent = t('commun.refuse', { e: texteRefus(ex) }); }
      });
    });
    const ft = $('#f-ad-test', z);
    ft.addEventListener('submit', async e => {
      e.preventDefault();
      const res = $('#a-res', ft);
      if (s.sale()) { res.innerHTML = avantTest(); return; }
      const utilisateur = $('#t-u', ft).value.trim();
      const corps = utilisateur ? { utilisateur, mot_de_passe: $('#t-p', ft).value } : {};
      res.innerHTML = htmlChargement(t('ac.a_interrogation'));
      await executer($('button[type="submit"]', ft), async () => {
        try {
          const r = await api('/api/acces/ad/tester', { method: 'POST', body: corps, signal: ctx.signal });
          const lignes = [[t('ac.a_r_serveur'), `<span class="mono">${esc(r.serveur || '—')}</span>`], [t('ac.a_compte'), `${esc(r.liaison || '—')} <span class="ok-txt">${esc(t('ac.a_r_accepte'))}</span>`], [t('ac.a_r_duree'), `${esc(nf(r.ms))} ms`]];
          if (r.utilisateur !== undefined) {
            lignes.push([t('ac.a_t_util'), esc(r.utilisateur)]);
            lignes.push([t('ac.a_r_groupes'), r.groupes && r.groupes.length ? r.groupes.map(g => `<span class="jeton-lu">${esc(g)}</span>`).join(' ') : `<span class="faible">${esc(t('ac.a_r_aucun'))}</span>`]);
            lignes.push([t('ac.a_r_role'), r.role ? `<b>${esc(libRole(r.role))}</b>` : `<span class="danger-txt">${esc(t('ac.a_r_sans_role'))}</span>`]);
          }
          res.innerHTML = resultatOk(lignes);
        } catch (ex) { if (!estAnnulation(ex)) res.innerHTML = resultatKo(ex); }
        finally { $('#t-p', ft).value = ''; }
      });
    });
  }

  /* ---------------------------------------------------------------- comptes locaux */
  function locaux() {
    const z = $('#ac-locaux');
    if (!cfg.locaux.length) {
      z.innerHTML = `<div class="vide">${esc(t('ac.l_vide'))}</div>`;
      return;
    }
    const moi = MOI && MOI.source === 'local' ? MOI.utilisateur : null;
    z.innerHTML = `<div class="tbl-wrap"><table class="tbl"><thead><tr><th>${esc(t('ac.l_compte'))}</th><th>${esc(t('ac.l_cree'))}</th><th>${esc(t('ac.l_derniere'))}</th><th class="num">${esc(t('ac.l_action'))}</th></tr></thead><tbody>
      ${cfg.locaux.map(c => {
        const cree = dateEpoch(c.cree), der = dateEpoch(c.derniere_connexion);
        return `<tr><td><b>${esc(c.utilisateur)}</b>${c.utilisateur === moi ? ` <span class="pill">${esc(t('ac.l_vous'))}</span>` : ''}</td>
          <td>${cree ? esc(fmtDateHeure(cree)) : '—'}</td>
          <td>${der ? `${esc(fmtDateHeure(der))} <span class="faible">(${esc(relatif(der))})</span>` : `<span class="faible">${esc(t('ac.l_jamais'))}</span>`}</td>
          <td class="num"><button type="button" class="btn btn-sm btn-danger" data-suppr="${esc(c.utilisateur)}">${ICA.poubelle}${esc(t('commun.supprimer'))}</button></td></tr>`;
      }).join('')}</tbody></table></div>`;
  }
  $('#ac-locaux').addEventListener('click', async e => {
    const b = e.target.closest('[data-suppr]');
    if (!b) return;
    const nom = b.dataset.suppr;
    const moi = MOI && MOI.source === 'local' && MOI.utilisateur === nom;
    const ok = await confirmer(t('ac.l_suppr_titre'), t(moi ? 'ac.l_suppr_texte_moi' : 'ac.l_suppr_texte', { u: nom }), t('commun.supprimer'));
    if (!ok || !ctx.actif()) return;
    try {
      cfg = await api(`/api/acces/locaux/${encodeURIComponent(nom)}`, { method: 'DELETE', signal: ctx.signal });
      if (!ctx.actif()) return;
      resume(); locaux();
      toast(t('ac.l_suppr_ok', { u: nom }));
    } catch (ex) { if (!estAnnulation(ex)) toast(t('commun.refuse', { e: texteRefus(ex) }), true); }
  });
  $('#ac-ajout').addEventListener('click', () => {
    const dl = dialogue({ titre: t('ac.l_ajout_titre'), large: true });
    assistantCompte(dl.el, {
      mode: 'ajout',
      surFin: async (moi, nom) => {
        dl.fermer();
        toast(t('ac.l_ajout_ok', { u: nom }));
        try { cfg = await api('/api/acces/config', { signal: ctx.signal }); if (ctx.actif()) { resume(); locaux(); } } catch (ex) { /* l'écran se rafraîchira au prochain passage */ }
      },
    });
  });

  (async () => {
    try { cfg = await api('/api/acces/config', { signal: ctx.signal }); }
    catch (ex) {
      if (estAnnulation(ex) || !ctx.actif()) return;
      ['#ac-resume', '#ac-oidc', '#ac-ad', '#ac-locaux'].forEach(sel => { $(sel).innerHTML = htmlErreur({ message: texteRefus(ex) }); });
      return;
    }
    if (!ctx.actif()) return;
    resume(); oidc(); ad(); locaux();
    $('#releve').textContent = t('commun.releve', { h: fmtHeure(new Date()) });
  })();
}
