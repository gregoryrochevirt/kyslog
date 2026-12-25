/* kyslog — démarrage de la SPA : état d'accès (assistant de premier démarrage, connexion), routage par ancre
   (#/tableau, #/journaux?…, #/direct?…, #/sources, #/reglages[?onglet=acces], #/ports), barre du haut (utilisateur, menu,
   état du service), pied de la colonne latérale. */
'use strict';

const ECRANS = {
  tableau: { fn: ecranTableau, titre: 'ecran.tableau' },
  journaux: { fn: ecranJournaux, titre: 'ecran.journaux' },
  direct: { fn: ecranDirect, titre: 'ecran.direct' },
  sources: { fn: ecranSources, titre: 'ecran.sources' },
  reglages: { fn: ecranReglages, titre: 'ecran.reglages' },
  ports: { fn: ecranPorts, titre: 'ecran.ports' },
};
let _sortie = null;   /* nettoyage de l'écran courant */

function route() {
  if (document.body.classList.contains('mode-plein')) return;   /* connexion ou assistant affiché */
  const brut = location.hash.replace(/^#\/?/, '');
  const i = brut.indexOf('?');
  const nom = (i < 0 ? brut : brut.slice(0, i)) || 'tableau';
  const qs = i < 0 ? '' : brut.slice(i + 1);
  if (!ECRANS[nom]) { location.replace('#/tableau'); return; }
  if (nom === 'reglages' && !estAdmin()) { location.replace('#/tableau'); return; }   /* rôle lecture */

  if (_sortie) { _sortie(); _sortie = null; }
  fermerDetail();
  masquerBandeau();

  const ctrl = new AbortController();
  const nettoyages = [];
  let actif = true;
  const ctx = {
    params: new URLSearchParams(qs),
    signal: ctrl.signal,
    actif: () => actif,
    surNettoyage: fn => nettoyages.push(fn),
    intervalle: (fn, ms) => { const id = setInterval(() => { if (actif && !document.hidden) fn(); }, ms); nettoyages.push(() => clearInterval(id)); },
  };
  _sortie = () => {
    actif = false;
    ctrl.abort();
    nettoyages.forEach(fn => { try { fn(); } catch (e) { console.error(e); } });
  };

  /* entrée active de la colonne : écran courant, ou raccourci dont l'URL correspond exactement */
  $$('#sidenav .nav-item').forEach(a => a.classList.remove('active'));
  const exact = $$('#sidenav [data-raccourci]').find(a => a.getAttribute('href') === location.hash);
  (exact || $(`#sidenav [data-route="${nom}"]`))?.classList.add('active');
  document.title = `${t(ECRANS[nom].titre)} · kyslog`;

  const app = $('#app');
  app.innerHTML = '';
  window.scrollTo(0, 0);
  try { ECRANS[nom].fn(app, ctx); }
  catch (e) { console.error(e); app.innerHTML = htmlErreur(e); }
}

function majPied(reg) {
  const ec = reg.ecoute || {};
  const adr = adresseServeur(reg);
  const ports = [];
  if (ec.udp !== null && ec.udp !== undefined && ec.udp !== false) ports.push(`UDP ${ec.udp === true ? 514 : ec.udp}`);
  if (ec.tcp !== null && ec.tcp !== undefined && ec.tcp !== false) ports.push(`TCP ${ec.tcp === true ? 514 : ec.tcp}`);
  $('#nav-foot').innerHTML = `${esc(t('pied.serveur'))} <b>${esc(adr)}</b><br>${esc(t('pied.ecoute'))} <b>${esc(ports.join(' · ') || '—')}</b><br>${esc(t('pied.retention'))} <b>${esc(nf(reg.retention_jours))} ${esc(t('unite.j'))}</b> · version <b>${esc(reg.version || '—')}</b>`;
  $('#tb-ecoute').textContent = `${adr}${ports.length ? ' · ' + ports.join(' / ') : ''}`;
}

async function etatService() {
  const el = $('#tb-etat');
  try {
    const s = await api('/api/sante');
    el.innerHTML = s && s.ok
      ? `<span class="point ok"></span>${esc(t('etat.actif', { n: nf(s.recus) }))}`
      : `<span class="point ko"></span>${esc(t('etat.degrade'))}`;
    el.title = s && s.demarre ? t('etat.titre', { d: fmtDateHeure(s.demarre), n: nf(s.rejetes) }) : t('etat.service');
  } catch (e) {
    el.innerHTML = `<span class="point ko"></span>${esc(t('etat.injoignable'))}`;
    el.title = e.message;
  }
}

/* ------------------------------------------------------------------ utilisateur : barre du haut et menu */
const SOURCES_ACCES = ['passerelle', 'local', 'oidc', 'ad', 'dev'];

function majUtilisateur(moi) {
  MOI = moi;
  const nom = (moi && moi.utilisateur) || t('menu.utilisateur');
  const role = moi && moi.role ? (['admin', 'lecture'].includes(moi.role) ? t(`role.${moi.role}`) : moi.role) : '';
  $('#tb-nom').textContent = nom;
  $('#tb-role').textContent = role;
  $('#tb-avatar').textContent = nom.replace(/^.*\\/, '').replace(/@.*/, '').slice(0, 1).toUpperCase() || '?';
  $('#tb-user').dataset.titre = $('#tb-user').title = t('menu.connecte', { u: nom + (role ? ' · ' + role : '') });
  document.body.classList.toggle('role-lecture', !estAdmin());
  $('#nav-admin').hidden = !estAdmin();
  const source = moi && moi.source;
  const menu = $('#menu-user');
  menu.innerHTML = `<div class="mu-tete"><span class="avatar avatar-lg">${esc($('#tb-avatar').textContent)}</span>
      <span class="mu-ident"><b>${esc(nom)}</b><span>${esc(role)}${source ? ' · ' + esc(SOURCES_ACCES.includes(source) ? t(`source.${source}`) : source) : ''}</span></span></div>
    <div class="mu-langue"><label for="mu-langue">Langue / Language</label>
      <select class="input" id="mu-langue"${estAdmin() ? '' : ` disabled title="${esc(t('langue.note_lecture'))}"`}>${LANGUES.map(l => `<option value="${l.code}"${l.code === LANGUE ? ' selected' : ''}>${esc(l.nom)}</option>`).join('')}</select></div>
    <div class="mu-langue"><span class="mu-theme-lib">${esc(t('theme.titre'))}</span>${kyTheme.html()}</div>
    <button type="button" class="mu-item mu-maj" role="menuitem" id="mu-maj" data-act="apropos" hidden><span class="pastille-maj"></span><span class="mu-maj-txt"></span></button>
    <button type="button" class="mu-item" role="menuitem" data-act="apropos"><svg class="ico" viewBox="0 0 24 24"><circle cx="12" cy="12" r="9"/><path d="M12 11v5.5M12 7.5h.01"/></svg>${esc(t('apropos.menu'))}</button>
    ${source === 'passerelle' || source === 'dev'
      ? `<div class="mu-note">${esc(t(source === 'passerelle' ? 'menu.note_passerelle' : 'menu.note_dev'))}</div>`
      : `<button type="button" class="mu-item" role="menuitem" data-act="deconnexion"><svg class="ico" viewBox="0 0 24 24"><path d="M14 4h4.5A1.5 1.5 0 0 1 20 5.5v13a1.5 1.5 0 0 1-1.5 1.5H14M10 16l-4-4 4-4M6 12h10"/></svg>${esc(t('menu.deconnexion'))}</button>`}`;
  kyTheme.brancher(menu);
  signalMaj();
}

function basculerMenu(ouvrir) {
  const menu = $('#menu-user');
  const bt = $('#tb-user');
  const ouvert = ouvrir === undefined ? menu.hidden : ouvrir;
  menu.hidden = !ouvert;
  bt.setAttribute('aria-expanded', String(ouvert));
  if (ouvert) { const p = $('[role="menuitem"]:not([hidden])', menu); if (p) p.focus(); }
}

async function deconnecter() {
  basculerMenu(false);
  try {
    const r = await api('/api/acces/deconnexion', { method: 'POST', body: {}, publique: true });
    location.href = (r && r.redirection) || '/';
  } catch (e) { toast(t('menu.deconnexion_ko', { e: e.message }), true); }
}

/* langue : réglage global enregistré côté serveur, puis rechargement propre (même ancre) */
async function changerLangue(code) {
  if (code === LANGUE) return;
  await api('/api/reglages', { method: 'PUT', body: { langue: code } });
  location.reload();
}

function initMenu() {
  $('#tb-user').addEventListener('click', e => { e.stopPropagation(); basculerMenu(); });
  $('#nav-maj').addEventListener('click', () => ouvrirAPropos());
  $('#menu-user').addEventListener('click', e => {
    e.stopPropagation();
    if (e.target.closest('[data-act="deconnexion"]')) deconnecter();
    else if (e.target.closest('[data-act="apropos"]')) { basculerMenu(false); $('#tb-user').focus(); ouvrirAPropos(); }
  });
  $('#menu-user').addEventListener('change', e => {
    if (e.target.id !== 'mu-langue') return;
    const sel = e.target;
    sel.disabled = true;
    changerLangue(sel.value).catch(ex => { sel.disabled = false; sel.value = LANGUE; toast(t('commun.refuse', { e: ex.message }), true); });
  });
  document.addEventListener('click', () => { if (!$('#menu-user').hidden) basculerMenu(false); });
  document.addEventListener('keydown', e => {
    if (e.key === 'Escape' && !$('#menu-user').hidden) { basculerMenu(false); $('#tb-user').focus(); }
  });
}

/* ------------------------------------------------------------------ entrée dans l'appli / retour à la connexion */
let _appliLancee = false;
let _ancreRetour = '';

function entrerAppli(moi, ancre) {
  SESSION_EXPIREE = false;
  majUtilisateur(moi);
  const plein = $('#plein');
  plein.innerHTML = '';
  plein.hidden = true;
  document.body.classList.remove('mode-plein');
  /* replaceState ne déclenche pas hashchange : un seul rendu, par route() ci-dessous */
  if (ancre && ancre !== '#' && ancre !== '#/' && location.hash !== ancre) history.replaceState(null, '', location.pathname + ancre);
  if (!_appliLancee) {
    _appliLancee = true;
    initMenu();
    window.addEventListener('hashchange', route);
    setInterval(() => { if (!document.hidden && !SESSION_EXPIREE) etatService(); }, 60000);
    /* mises à jour : lues au démarrage puis toutes les heures (le serveur contrôle GitHub toutes les 6 h) */
    setInterval(() => { if (!SESSION_EXPIREE && estAdmin()) chargerMaj(); }, 3600000);
  }
  if (!location.hash || location.hash === '#' || location.hash === '#/') history.replaceState(null, '', location.pathname + '#/tableau');
  route();
  api('/api/reglages').then(majPied).catch(() => { /* l'écran courant signale déjà l'erreur */ });
  etatService();
  if (estAdmin()) chargerMaj();
}

/* 401 sur un appel : l'écran courant est arrêté et la connexion s'affiche ; après connexion on revient à l'ancre */
function sessionPerdue() {
  if (SESSION_EXPIREE) return;
  SESSION_EXPIREE = true;
  _ancreRetour = location.hash;
  if (_sortie) { _sortie(); _sortie = null; }
  fermerDetail();
  basculerMenu(false);
  afficherAcces(true);
}

/* écran plein : assistant (pas encore installé) ou connexion */
async function afficherAcces(expiree = false) {
  document.body.classList.add('mode-plein');
  const plein = $('#plein');
  plein.hidden = false;
  let etat;
  try { etat = await api('/api/acces/etat', { publique: true }); }
  catch (e) {
    plein.innerHTML = `<div class="plein-erreur">${htmlErreur(e)}<button type="button" class="btn btn-primary" id="b-reessayer">${esc(t('commun.reessayer'))}</button></div>`;
    $('#b-reessayer').addEventListener('click', () => afficherAcces(expiree));
    return;
  }
  definirLangue(etat.langue);
  if (etat.connecte) { entrerAppli(etat.connecte, _ancreRetour || location.hash); return; }
  const ancre = _ancreRetour || location.hash;
  const surConnecte = moi => entrerAppli(moi, ancre);
  document.title = `${t(etat.installe ? 'cnx.titre' : 'wiz.titre_page')} · kyslog`;
  if (!etat.installe) ecranAssistant(plein, { mode: 'installation', surFin: surConnecte });
  else ecranConnexion(plein, etat, { ancre, expiree, surConnecte });
}

async function demarrer() {
  /* motif d'un refus Keycloak (?erreur=…) : lu une fois, puis retiré de l'URL */
  const qs = new URLSearchParams(location.search);
  const erreur = qs.get('erreur');
  if (erreur !== null) {
    ERREUR_RETOUR = erreur;
    history.replaceState(null, '', location.pathname + location.hash);
  }
  afficherAcces();
}

demarrer();
