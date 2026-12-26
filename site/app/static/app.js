/* kyslog — démarrage de la SPA : état d'accès (assistant de premier démarrage, connexion : socle/socle.js), routage
   par ancre (#/tableau, #/journaux?…, #/direct?…, #/sources ; Administration du socle § 3.2 : #/access, #/settings,
   #/system, #/updates, #/config, #/alerts, #/audit, #/ports, #/about), barre du haut (utilisateur, menu, état du
   service), pied de la colonne latérale. Anciennes ancres 1.x redirigées : #/reglages -> #/settings,
   #/reglages?onglet=acces -> #/access. */
'use strict';

window.SOCLE = {
  appli: 'kyslog',
  accueil: '#/tableau',
  marque: grand => `<span class="marque${grand ? ' marque-lg' : ''}"><span class="logo">LOG</span><span class="product">kyslog</span></span>`,
  get fonctions() {
    return [`${ICO.prise}${esc(t('cnx.f_reception'))}`, `${ICO.liste}${esc(t('cnx.f_recherche'))}`, `${ICO.direct}${esc(t('cnx.f_direct'))}`,
      `${ICO.serveur}${esc(t('cnx.f_muettes'))}`, `${ICO.histo}${esc(t('cnx.f_tableau'))}`];
  },
};

const ECRANS = Object.assign({
  tableau: { fn: ecranTableau, titre: 'ecran.tableau', role: 'reader' },
  journaux: { fn: ecranJournaux, titre: 'ecran.journaux', role: 'reader' },
  direct: { fn: ecranDirect, titre: 'ecran.direct', role: 'reader' },
  sources: { fn: ecranSources, titre: 'ecran.sources', role: 'reader' },
  settings: { fn: ecranReglages, titre: 'adm.reglages', role: 'admin' },
  ports: { fn: ecranPorts, titre: 'adm.ports', role: 'reader' },
}, SOCLE_ECRANS);
const ANCIENNES = { reglages: 'settings' };
let _sortie = null;   /* nettoyage de l'écran courant */

function route() {
  if (document.body.classList.contains('mode-plein')) return;   /* connexion ou assistant affiché */
  const brut = location.hash.replace(/^#\/?/, '');
  const i = brut.indexOf('?');
  let nom = (i < 0 ? brut : brut.slice(0, i)) || 'tableau';
  const qs = i < 0 ? '' : brut.slice(i + 1);
  if (ANCIENNES[nom]) { location.replace(new URLSearchParams(qs).get('onglet') === 'acces' ? '#/access' : `#/${ANCIENNES[nom]}`); return; }
  if (!ECRANS[nom] || !aLeRole(ECRANS[nom].role)) { location.replace('#/tableau'); return; }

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
  $('#nav-foot').innerHTML = `${esc(t('pied.serveur'))} <b>${esc(adr)}</b><br>${esc(t('pied.ecoute'))} <b>${esc(ports.join(' · ') || '—')}</b><br>${esc(t('pied.retention'))} <b>${esc(nf(reg.retention_jours))} ${esc(t('unite.j'))}</b> · <a href="#/about">${esc(t('adm.apropos'))}</a> · v<b>${esc(reg.version || '—')}</b>`;
  $('#tb-ecoute').textContent = `${adr}${ports.length ? ' · ' + ports.join(' / ') : ''}`;
}

async function etatService() {
  const el = $('#tb-etat');
  try {
    const s = await api('/api/v1/health');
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
function majUtilisateur(moi) {
  MOI = moi;
  const nom = (moi && moi.utilisateur) || '?';
  const role = moi ? libRole(moi.role) : '';
  $('#tb-nom').textContent = nom;
  $('#tb-role').textContent = role;
  $('#tb-avatar').textContent = nom.replace(/^.*\\/, '').replace(/@.*/, '').slice(0, 1).toUpperCase() || '?';
  $('#tb-user').dataset.titre = $('#tb-user').title = t('menu.connecte', { u: nom + (role ? ' · ' + role : '') });
  document.body.classList.toggle('role-lecture', !aLeRole('operator'));
  $('#nav-admin').innerHTML = socleNavAdmin();
  remplirMenuUtilisateur($('#menu-user'), moi);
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

function initMenu() {
  $('#tb-user').addEventListener('click', e => { e.stopPropagation(); basculerMenu(); });
  $('#nav-maj').addEventListener('click', () => naviguer('#/updates'));
  $('#menu-user').addEventListener('click', e => {
    e.stopPropagation();
    const a = e.target.closest('[data-act]');
    if (!a) return;
    basculerMenu(false);
    if (a.dataset.act === 'deconnexion') deconnecterSocle();
    else if (a.dataset.act === 'compte') ouvrirMonCompte();
    else if (a.dataset.act === 'apropos') naviguer('#/about');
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
  if (!moi) { afficherAcces(false, true); return; }   /* « Aller à la connexion » depuis l'assistant */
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
    /* mises à jour : lues au démarrage puis toutes les heures (le serveur contrôle la source toutes les 6 h) */
    setInterval(() => { if (!SESSION_EXPIREE && estAdmin()) chargerMaj(); }, 3600000);
  }
  if (!location.hash || location.hash === '#' || location.hash === '#/') history.replaceState(null, '', location.pathname + '#/tableau');
  route();
  api('/api/v1/settings').then(majPied).catch(() => { /* l'écran courant signale déjà l'erreur */ });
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

/* écran plein : assistant (aucun administrateur local encore) ou connexion */
async function afficherAcces(expiree = false, forcerConnexion = false) {
  document.body.classList.add('mode-plein');
  const plein = $('#plein');
  plein.hidden = false;
  let etat, statut = null;
  try {
    etat = await api('/api/v1/auth/methods', { publique: true });
    if (etat.needs_enrollment && !etat.connecte && !forcerConnexion) statut = await api('/api/v1/setup/status', { publique: true });
  } catch (e) {
    plein.innerHTML = `<div class="plein-erreur">${htmlErreur(e)}<button type="button" class="btn btn-primary" id="b-reessayer">${esc(t('commun.reessayer'))}</button></div>`;
    $('#b-reessayer').addEventListener('click', () => afficherAcces(expiree));
    return;
  }
  if (etat.connecte) { entrerAppli(etat.connecte, _ancreRetour || location.hash); return; }
  const ancre = _ancreRetour || location.hash;
  document.title = `${t(statut ? 'wiz.titre_page' : 'cnx.titre')} · kyslog`;
  if (statut) ecranAssistant(plein, statut, { methodes: etat, surFin: (moi, vers) => entrerAppli(moi, vers || ancre) });
  else ecranConnexion(plein, etat, { ancre, expiree, surConnecte: moi => entrerAppli(moi, ancre) });
}

function demarrer() {
  definirLangue(kyLangue.actuelle());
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
