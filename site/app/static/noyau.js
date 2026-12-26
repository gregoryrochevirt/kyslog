/* kyslog — noyau commun de la SPA : utilitaires, appels API, filtres, composants (jetons, détail, bandeau).
   Règle de sécurité : les messages syslog viennent du réseau. Toute donnée passe par esc() quand elle est
   injectée en HTML, ou par textContent quand l'élément est construit en DOM. */
'use strict';

const $ = (s, r = document) => r.querySelector(s);
const $$ = (s, r = document) => Array.from(r.querySelectorAll(s));
/* adresse à donner aux équipements : `adresse_annoncee` de /api/reglages, sinon le nom utilisé dans le navigateur */
let ADRESSE_SERVEUR = location.hostname;
function adresseServeur(reg) {
  if (reg && reg.adresse_annoncee) ADRESSE_SERVEUR = String(reg.adresse_annoncee);
  return ADRESSE_SERVEUR;
}
/* identité courante (objet de /api/moi) */
let MOI = null;
/* rôles communs (socle § 3.3) : reader ⊂ operator ⊂ admin */
const NIVEAUX_ROLE = { reader: 1, operator: 2, admin: 3 };
function aLeRole(role) { return !!(MOI && (NIVEAUX_ROLE[MOI.role] || 0) >= (NIVEAUX_ROLE[role] || 9)); }
function estAdmin() { return aLeRole('admin'); }

/* nom = mot-clé RFC 5424 (jamais traduit) ; lib = libellé dans la langue de l'interface */
const GRAVITES = ['emerg', 'alert', 'crit', 'err', 'warning', 'notice', 'info', 'debug']
  .map((nom, n) => ({ n, nom, get lib() { return t(`grav.${n}`); } }));
/* couleurs des gravités = variables --g0..--g7 de styles.css (différentes en thème clair et sombre) : utilisées en
   style CSS (fill / background), elles suivent un changement de thème sans redessiner */
const COULEURS_GRAVITE = [0, 1, 2, 3, 4, 5, 6, 7].map(n => `var(--g${n})`);
const FACILITES = ['kern', 'user', 'mail', 'daemon', 'auth', 'syslog', 'lpr', 'news', 'uucp', 'cron', 'authpriv', 'ftp', 'ntp',
  'audit', 'alert', 'clock', 'local0', 'local1', 'local2', 'local3', 'local4', 'local5', 'local6', 'local7'];

/* ------------------------------------------------------------------ formatage */
function esc(v) {
  return String(v ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}
function nf(n) { return (n === null || n === undefined || Number.isNaN(Number(n))) ? '—' : new Intl.NumberFormat(locale()).format(n); }
function nfDec(n, d = 1) {
  if (n === null || n === undefined || Number.isNaN(Number(n))) return '—';
  return new Intl.NumberFormat(locale(), { maximumFractionDigits: d, minimumFractionDigits: 0 }).format(n);
}
function compact(n) {
  if (n >= 1e9) return nfDec(n / 1e9, 1) + ' G';
  if (n >= 1e6) return nfDec(n / 1e6, 1) + ' M';
  if (n >= 1e4) return nfDec(n / 1e3, 1) + ' k';
  return nf(n);
}
function octets(n) {
  if (n === null || n === undefined) return '—';
  const u = ['o', 'Ko', 'Mo', 'Go', 'To'].map((x, i) => t(`unite.octet.${i}`));
  let i = 0, v = Number(n);
  while (v >= 1024 && i < u.length - 1) { v /= 1024; i++; }
  return `${nfDec(v, i === 0 ? 0 : 1)} ${u[i]}`;
}
function dateDe(iso) {
  if (!iso) return null;
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? null : d;
}
const p2 = n => String(n).padStart(2, '0');
function fmtDateHeure(iso) {
  const d = dateDe(iso);
  if (!d) return '—';
  return `${p2(d.getDate())}/${p2(d.getMonth() + 1)}/${d.getFullYear()} ${p2(d.getHours())}:${p2(d.getMinutes())}:${p2(d.getSeconds())}`;
}
/* heure de visionneuse : jj/mm hh:mm:ss.mmm */
function fmtHeureLog(iso) {
  const d = dateDe(iso);
  if (!d) return '—';
  return `${p2(d.getDate())}/${p2(d.getMonth() + 1)} ${p2(d.getHours())}:${p2(d.getMinutes())}:${p2(d.getSeconds())}.${String(d.getMilliseconds()).padStart(3, '0')}`;
}
function fmtHeure(d) { return `${p2(d.getHours())}:${p2(d.getMinutes())}:${p2(d.getSeconds())}`; }
/* durée lisible depuis une date : « 3 h 12 min » / « 2 d 4 h » */
function ecart(iso) {
  const d = dateDe(iso);
  if (!d) return null;
  const s = Math.round((Date.now() - d.getTime()) / 1000);
  const a = Math.abs(s);
  const j = t('unite.j');
  let txt;
  if (a < 60) txt = `${a} s`;
  else if (a < 3600) txt = `${Math.floor(a / 60)} min`;
  else if (a < 86400) { const h = Math.floor(a / 3600), m = Math.floor((a % 3600) / 60); txt = m ? `${h} h ${m} min` : `${h} h`; }
  else { const nj = Math.floor(a / 86400), h = Math.floor((a % 86400) / 3600); txt = h ? `${nj} ${j} ${h} h` : `${nj} ${j}`; }
  return { txt, futur: s < 0 };
}
function relatif(iso) {
  const e = ecart(iso);
  if (!e) return '—';
  return t(e.futur ? 'rel.futur' : 'rel.passe', { d: e.txt });
}
/* ISO 8601 avec le décalage local (ex. 2026-12-20T14:03:12+01:00) : ce que l'API attend pour depuis/jusqua */
function isoLocal(d) {
  const off = -d.getTimezoneOffset();
  const sg = off >= 0 ? '+' : '-';
  const a = Math.abs(off);
  return `${d.getFullYear()}-${p2(d.getMonth() + 1)}-${p2(d.getDate())}T${p2(d.getHours())}:${p2(d.getMinutes())}:${p2(d.getSeconds())}${sg}${p2(Math.floor(a / 60))}:${p2(a % 60)}`;
}
/* valeur d'un <input type="datetime-local"> */
function versChampDate(iso) {
  const d = dateDe(iso);
  if (!d) return '';
  return `${d.getFullYear()}-${p2(d.getMonth() + 1)}-${p2(d.getDate())}T${p2(d.getHours())}:${p2(d.getMinutes())}`;
}
function badgeGravite(g, nom) {
  const n = Number.isInteger(g) && g >= 0 && g <= 7 ? g : null;
  if (n === null) return `<span class="grav grav-7">${esc(nom || '?')}</span>`;
  return `<span class="grav grav-${n}" title="${esc(GRAVITES[n].n + ' · ' + GRAVITES[n].lib)}">${esc(nom || GRAVITES[n].nom)}</span>`;
}
function appliPid(m) {
  if (!m.appli) return m.pid ? `[${m.pid}]` : '—';
  return m.pid ? `${m.appli}[${m.pid}]` : m.appli;
}

/* ------------------------------------------------------------------ bandeau d'erreur, toast */
/* vrai entre la perte de session (401) et la reconnexion : les écrans cessent de relancer leurs appels */
let SESSION_EXPIREE = false;
function bandeau(msg) {
  const b = $('#bandeau');
  $('#bandeau-txt').textContent = msg;
  $$('button', b).forEach(x => x.remove());
  const bt = document.createElement('button');
  bt.className = 'btn-fermer';
  bt.title = t('commun.fermer');
  bt.textContent = '×';
  bt.addEventListener('click', () => { b.hidden = true; });
  b.appendChild(bt);
  b.hidden = false;
}
function masquerBandeau() { $('#bandeau').hidden = true; }
function toast(msg, erreur = false) {
  const el = $('#toast');
  el.textContent = msg;
  el.className = 'toast' + (erreur ? ' erreur' : '');
  el.hidden = false;
  clearTimeout(toast._t);
  toast._t = setTimeout(() => { el.hidden = true; }, erreur ? 7000 : 3000);
}

/* ------------------------------------------------------------------ API */
class ErreurApi extends Error {
  constructor(msg, status, cle = null, data = null) { super(msg); this.status = status; this.cle = cle; this.data = data; }
}
function texteDetail(data, status) {
  if (data && typeof data === 'object' && data.detail !== undefined) {
    const d = data.detail;
    if (typeof d === 'string') return d;
    if (Array.isArray(d)) return d.map(x => (x && x.msg) ? `${(x.loc || []).filter(p => p !== 'query' && p !== 'body').join('.')} : ${x.msg}` : String(x)).join(' ; ');
    return JSON.stringify(d);
  }
  const connus = [400, 401, 403, 404, 409, 422, 429, 500, 502, 503, 504];
  return t('http.erreur', { s: status, lib: t(connus.includes(status) ? `http.${status}` : 'http.autre') });
}
/* Appel de l'API. La langue de l'interface (choix du navigateur) part dans X-Langue : le serveur rédige ses messages
   d'erreur dans cette langue ({detail, key}). Un 401 « auth.requis » (pas ou plus de session) renvoie à la connexion ;
   les autres 401 (code TOTP faux, ré-authentification « auth.reauth »…) sont des réponses à afficher.
   opts.publique : route de connexion ou d'assistant, dont le 401 n'est jamais une session perdue.
   opts.brut : rend la Response (téléchargement d'un fichier). */
async function api(chemin, opts = {}) {
  const methode = (opts.method || 'GET').toUpperCase();
  const o = { method: methode, credentials: 'same-origin', headers: { Accept: 'application/json', 'X-Langue': LANGUE }, signal: opts.signal };
  if (methode !== 'GET') {
    o.headers['X-Requested-With'] = 'kyslog';
    if (opts.body !== undefined) { o.headers['Content-Type'] = 'application/json'; o.body = JSON.stringify(opts.body); }
  }
  let r;
  try { r = await fetch(chemin, o); }
  catch (e) {
    if (e.name === 'AbortError') throw e;
    throw new ErreurApi(t('api.injoignable'), 0);
  }
  if (opts.brut && r.ok) return r;
  const ct = r.headers.get('content-type') || '';
  let data = null;
  try { data = ct.includes('json') ? await r.json() : await r.text(); } catch (e) { if (e.name === 'AbortError') throw e; data = null; }
  const cle = data && typeof data === 'object' ? data.key || null : null;
  if (r.status === 401 && !opts.publique && (!cle || cle === 'auth.requis')) {
    sessionPerdue();   /* app.js : retour à l'écran de connexion, l'ancre courante est conservée */
    throw new ErreurApi(t('api.session'), 401, cle);
  }
  if (!r.ok) throw new ErreurApi(texteDetail(data, r.status), r.status, cle, data);
  return data;
}
function estAnnulation(e) { return e && e.name === 'AbortError'; }

/* ------------------------------------------------------------------ filtres (URL <-> API) */
const PERIODES = [['15m', 900], ['1h', 3600], ['24h', 86400], ['7j', 604800], ['tout', null], ['libre', null]]
  .map(([id, s]) => ({ id, s, get lib() { return t(`per.${id}`); } }));
function filtresVides(periode = '24h') {
  return { q: '', hote: [], appli: [], facilite: [], ip: '', gravite_max: '', periode, depuis: '', jusqua: '' };
}
function filtresDepuisParams(p, periodeDefaut = '24h') {
  const f = filtresVides(periodeDefaut);
  f.q = p.get('q') || '';
  f.hote = p.getAll('hote').filter(Boolean);
  f.appli = p.getAll('appli').filter(Boolean);
  f.facilite = p.getAll('facilite').filter(Boolean);
  f.ip = p.get('ip') || '';
  const g = p.get('gravite_max');
  f.gravite_max = (g !== null && /^[0-7]$/.test(g)) ? g : '';
  f.depuis = p.get('depuis') || '';
  f.jusqua = p.get('jusqua') || '';
  const per = p.get('periode');
  if (per && PERIODES.some(x => x.id === per)) f.periode = per;
  else if (f.depuis || f.jusqua) f.periode = 'libre';
  return f;
}
/* paramètres communs (sans période) */
function _paramsBase(f) {
  const p = new URLSearchParams();
  if (f.q) p.set('q', f.q);
  f.hote.forEach(h => p.append('hote', h));
  f.appli.forEach(a => p.append('appli', a));
  if (f.ip) p.set('ip', f.ip);
  if (f.gravite_max !== '') p.set('gravite_max', f.gravite_max);
  f.facilite.forEach(x => p.append('facilite', x));
  return p;
}
/* forme lisible et partageable pour l'URL : période relative conservée telle quelle */
function filtresVersHash(f) {
  const p = _paramsBase(f);
  if (f.periode && f.periode !== 'libre') p.set('periode', f.periode);
  if (f.periode === 'libre') {
    if (f.depuis) p.set('depuis', f.depuis);
    if (f.jusqua) p.set('jusqua', f.jusqua);
  }
  return p.toString();
}
/* forme API : la période relative devient une date de début calculée maintenant */
function filtresVersApi(f, { sansPeriode = false } = {}) {
  const p = _paramsBase(f);
  if (sansPeriode) return p;
  const per = PERIODES.find(x => x.id === f.periode);
  if (per && per.s) p.set('depuis', isoLocal(new Date(Date.now() - per.s * 1000)));
  if (f.periode === 'libre') {
    if (f.depuis) p.set('depuis', f.depuis);
    if (f.jusqua) p.set('jusqua', f.jusqua);
  }
  return p;
}
function lienJournaux(partiel = {}) {
  const f = { ...filtresVides('24h'), ...partiel };
  return '#/journaux?' + filtresVersHash(f);
}
function filtresActifs(f) {
  return !!(f.q || f.hote.length || f.appli.length || f.facilite.length || f.ip || f.gravite_max !== '');
}

/* ------------------------------------------------------------------ navigation */
function naviguer(hash) {
  if (location.hash === hash) window.dispatchEvent(new HashChangeEvent('hashchange'));
  else location.hash = hash;
}

/* ------------------------------------------------------------------ caches légers pour les suggestions */
const _cache = {};
async function enCache(cle, dureeMs, fn) {
  const c = _cache[cle];
  if (c && Date.now() - c.t < dureeMs) return c.v;
  const v = await fn();
  _cache[cle] = { t: Date.now(), v };
  return v;
}
async function suggestionsHotes() {
  try {
    const s = await enCache('sources', 60000, () => api('/api/v1/sources'));
    return [...new Set((s || []).map(x => x.hote).filter(Boolean))].sort((a, b) => a.localeCompare(b, locale()));
  } catch (e) { return []; }
}
async function suggestionsApplis() {
  try {
    const s = await enCache('stats7j', 120000, () => api('/api/v1/stats?' + new URLSearchParams({ depuis: isoLocal(new Date(Date.now() - 604800000)) })));
    return (s.top_applis || []).map(x => x.appli).filter(Boolean).sort((a, b) => a.localeCompare(b, locale()));
  } catch (e) { return []; }
}

/* ------------------------------------------------------------------ composant : champ à jetons */
let _idListe = 0;
/* opts : { valeurs: [], suggestions: Promise<string[]> | null, choix: string[] | null, titre, id, placeholder, surChangement } */
function champJetons(opts) {
  const valeurs = [...opts.valeurs];
  const boite = document.createElement('div');
  boite.className = 'jetons';
  boite.title = opts.titre || '';
  let saisie;
  if (opts.choix) {
    saisie = document.createElement('select');
    const o0 = document.createElement('option');
    o0.value = ''; o0.textContent = opts.vide || t('jetons.ajouter');
    saisie.appendChild(o0);
    opts.choix.forEach(c => { const o = document.createElement('option'); o.value = c; o.textContent = c; saisie.appendChild(o); });
    saisie.addEventListener('change', () => { ajouter(saisie.value); saisie.value = ''; });
  } else {
    saisie = document.createElement('input');
    saisie.type = 'text';
    saisie.autocomplete = 'off';
    saisie.spellcheck = false;
    const idl = `liste-jetons-${++_idListe}`;
    saisie.setAttribute('list', idl);
    const dl = document.createElement('datalist');
    dl.id = idl;
    boite.appendChild(dl);
    if (opts.suggestions) opts.suggestions.then(liste => {
      liste.forEach(v => { const o = document.createElement('option'); o.value = v; dl.appendChild(o); });
    });
    saisie.addEventListener('keydown', e => {
      if ((e.key === 'Enter' || e.key === ',') && saisie.value.trim()) { e.preventDefault(); ajouter(saisie.value); saisie.value = ''; }
      else if (e.key === 'Backspace' && !saisie.value && valeurs.length) { valeurs.pop(); dessiner(); if (opts.surChangement) opts.surChangement(); }
    });
    saisie.addEventListener('change', () => { if (saisie.value.trim()) { ajouter(saisie.value); saisie.value = ''; } });
  }
  saisie.setAttribute('aria-label', opts.titre || '');
  if (opts.id) saisie.id = opts.id;
  if (opts.placeholder && saisie.tagName === 'INPUT') saisie.placeholder = opts.placeholder;
  boite.appendChild(saisie);
  boite.addEventListener('click', e => { if (e.target === boite) saisie.focus(); });

  function ajouter(v) {
    v = String(v || '').trim().replace(/,$/, '');
    if (v && !valeurs.includes(v)) { valeurs.push(v); dessiner(); if (opts.surChangement) opts.surChangement(); }
  }
  function dessiner() {
    $$('.jeton', boite).forEach(j => j.remove());
    valeurs.forEach((v, i) => {
      const j = document.createElement('span');
      j.className = 'jeton';
      const lib = document.createElement('span'); lib.textContent = v; lib.title = v;
      const x = document.createElement('button'); x.type = 'button'; x.textContent = '×'; x.title = t('jetons.retirer', { v });
      x.addEventListener('click', ev => { ev.stopPropagation(); valeurs.splice(i, 1); dessiner(); if (opts.surChangement) opts.surChangement(); });
      j.append(lib, x);
      boite.insertBefore(j, saisie);
    });
  }
  dessiner();
  return {
    el: boite,
    /* prend aussi le texte tapé mais pas encore validé */
    valeurs() { if (saisie.tagName === 'INPUT' && saisie.value.trim()) { ajouter(saisie.value); saisie.value = ''; } return [...valeurs]; },
  };
}

/* ------------------------------------------------------------------ composants HTML */
function htmlChargement(txt = t('commun.chargement')) { return `<div class="chargement"><span class="roue"></span>${esc(txt)}</div>`; }
function htmlErreur(e) {
  return `<div class="erreur-carte" role="alert"><svg class="ico" viewBox="0 0 24 24"><circle cx="12" cy="12" r="9"/><path d="M12 7.5v5.5M12 16.5h.01"/></svg><span>${esc(e && e.message ? e.message : String(e))}</span></div>`;
}
async function copier(texte) {
  try {
    if (navigator.clipboard && window.isSecureContext) await navigator.clipboard.writeText(texte);
    else {
      const ta = document.createElement('textarea');
      ta.value = texte; ta.setAttribute('readonly', ''); ta.style.position = 'fixed'; ta.style.opacity = '0';
      document.body.appendChild(ta); ta.select(); document.execCommand('copy'); ta.remove();
    }
    toast(t('copie.ok'));
  } catch (e) { toast(t('copie.ko', { e: e.message }), true); }
}

/* ------------------------------------------------------------------ panneau de détail d'un message */
let _detailCtrl = null;
function fermerDetail() {
  if (_detailCtrl) { _detailCtrl.abort(); _detailCtrl = null; }
  $$('.voile, .detail').forEach(x => x.remove());
  $$('.logs tr.sel').forEach(tr => tr.classList.remove('sel'));
  document.removeEventListener('keydown', _echapDetail);
}
function _echapDetail(e) { if (e.key === 'Escape') fermerDetail(); }
async function ouvrirDetail(id, apercu) {
  fermerDetail();
  const voile = document.createElement('div');
  voile.className = 'voile';
  voile.addEventListener('click', fermerDetail);
  const p = document.createElement('aside');
  p.className = 'detail';
  p.setAttribute('role', 'dialog');
  p.setAttribute('aria-label', t('detail.aria'));
  p.innerHTML = `<div class="detail-head"><h2>${esc(t('detail.titre', { n: nf(id) }))}</h2><button class="btn-fermer" type="button" title="${esc(t('commun.fermer_echap'))}">×</button></div>
    <div class="detail-body">${htmlChargement()}</div>`;
  $('.btn-fermer', p).addEventListener('click', fermerDetail);
  document.body.append(voile, p);
  document.addEventListener('keydown', _echapDetail);
  _detailCtrl = new AbortController();
  const corps = $('.detail-body', p);
  let m;
  try { m = await api(`/api/v1/messages/${encodeURIComponent(id)}`, { signal: _detailCtrl.signal }); }
  catch (e) {
    if (estAnnulation(e)) return;
    corps.innerHTML = htmlErreur(e);
    if (apercu) corps.insertAdjacentHTML('beforeend', htmlChampsMessage(apercu));
    return;
  }
  const lignes = [];
  if (m.hote) lignes.push(`<button class="btn btn-sm" data-act="hote">${esc(t('detail.filtrer_hote'))}</button>`);
  if (m.appli) lignes.push(`<button class="btn btn-sm" data-act="appli">${esc(t('detail.filtrer_appli'))}</button>`);
  if (m.hote && m.recu) lignes.push(`<button class="btn btn-sm" data-act="contexte" title="${esc(t('detail.contexte_titre'))}">${esc(t('detail.contexte'))}</button>`);
  lignes.push(`<button class="btn btn-sm btn-ghost" data-act="copier">${esc(t('detail.copier'))}</button>`);
  corps.innerHTML = `<div class="detail-actions">${lignes.join('')}</div>
    ${htmlChampsMessage(m)}
    <h3>${esc(t('detail.message'))}</h3><pre class="pre-msg"></pre>
    <h3>${esc(t('detail.brut'))}</h3><pre class="pre-brut"></pre>`;
  $('.pre-msg', corps).textContent = m.message ?? '';
  $('.pre-brut', corps).textContent = (m.brut === null || m.brut === undefined || m.brut === '') ? t('detail.brut_absent') : String(m.brut);
  corps.addEventListener('click', ev => {
    const b = ev.target.closest('[data-act]');
    if (!b) return;
    const act = b.dataset.act;
    if (act === 'copier') { copier(m.message ?? ''); return; }
    let hash;
    if (act === 'hote') hash = lienJournaux({ hote: [m.hote] });
    else if (act === 'appli') hash = lienJournaux({ appli: [m.appli] });
    else {
      const ms = dateDe(m.recu).getTime();
      hash = lienJournaux({ hote: [m.hote], periode: 'libre', depuis: isoLocal(new Date(ms - 300000)), jusqua: isoLocal(new Date(ms + 300000)) });
    }
    fermerDetail();
    naviguer(hash);
  });
}
function htmlChampsMessage(m) {
  const g = Number.isInteger(m.gravite) ? m.gravite : null;
  const ligne = (k, v) => `<dt>${esc(t(k))}</dt><dd>${v}</dd>`;
  const val = v => (v === null || v === undefined || v === '') ? '<span class="faible">—</span>' : esc(v);
  return `<dl class="champs">
    ${ligne('champ.recu', `${esc(fmtHeureLog(m.recu))} <span class="faible">(${esc(relatif(m.recu))})</span>`)}
    ${ligne('champ.horodatage', m.horodatage ? esc(fmtDateHeure(m.horodatage)) + ` <span class="faible mono">${esc(m.horodatage)}</span>` : val(null))}
    ${ligne('champ.hote', val(m.hote))}
    ${ligne('champ.ip', m.ip_source ? `<span class="mono">${esc(m.ip_source)}</span>` : val(null))}
    ${ligne('champ.gravite', g !== null ? `${badgeGravite(g, m.gravite_nom)} <span class="faible">${esc(g + ' · ' + GRAVITES[g].lib)}</span>` : val(m.gravite_nom))}
    ${ligne('champ.facilite', m.facilite_nom ? `${esc(m.facilite_nom)} <span class="faible">(${esc(m.facilite)})</span>` : val(m.facilite))}
    ${ligne('champ.appli', val(m.appli))}
    ${ligne('champ.pid', val(m.pid))}
    ${ligne('champ.msgid', val(m.msgid))}
    ${ligne('champ.protocole', m.protocole ? esc(String(m.protocole).toUpperCase()) : val(null))}
    ${ligne('champ.format', val(m.format))}
    ${ligne('champ.id', esc(nf(m.id)))}
  </dl>`;
}
