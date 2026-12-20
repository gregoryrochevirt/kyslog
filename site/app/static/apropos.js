/* kyslog — fenêtre « À propos » (version, auteurs, dépôt) et signal de mise à jour (dernière release GitHub).
   kyslog ne se met pas à jour seul : la fenêtre donne la commande à lancer à la racine du dépôt cloné.
   Les notes de version viennent de GitHub : affichées en texte (textContent), jamais en HTML. */
'use strict';

let MAJ = null;   /* dernier objet de /api/maj */

/* « 2026-12-20T13:00:00+0100 » (strftime %z) -> ISO lisible par Date */
function isoMaj(v) { return v ? String(v).replace(/([+-]\d{2})(\d{2})$/, '$1:$2') : null; }

async function chargerMaj() {
  try { MAJ = await api('/api/maj'); } catch (e) { return; }   /* signal facultatif : silence si indisponible */
  signalMaj();
}

/* pastille sur le bouton utilisateur, ligne du menu, ligne du pied de colonne : admins seulement */
function signalMaj() {
  const dispo = !!(MAJ && MAJ.active && MAJ.maj_disponible && estAdmin());
  $('#tb-user').classList.toggle('a-maj', dispo);
  const ligne = $('#mu-maj');
  if (ligne) {
    ligne.hidden = !dispo;
    if (dispo) $('.mu-maj-txt', ligne).textContent = t('maj.disponible_v', { v: MAJ.derniere });
  }
  const pied = $('#nav-maj');
  pied.hidden = !dispo;
  if (dispo) $('#nav-maj-txt').textContent = t('maj.disponible_v', { v: MAJ.derniere });
  const bt = $('#tb-user');
  bt.title = (bt.dataset.titre || bt.title) + (dispo ? ' · ' + t('maj.disponible_v', { v: MAJ.derniere }) : '');
}

async function ouvrirAPropos() {
  const dl = dialogue({ titre: t('apropos.titre') });
  dl.el.parentElement.classList.add('dlg-apropos');
  $('.btn-fermer', dl.el.parentElement).focus();
  dl.el.innerHTML = htmlChargement();
  let ap;
  try { ap = await api('/api/a-propos'); }
  catch (e) { if (!estAnnulation(e)) dl.el.innerHTML = htmlErreur(e); return; }
  MAJ = ap.maj || MAJ;
  signalMaj();
  const lien = (url, txt) => url ? `<a href="${esc(url)}" target="_blank" rel="noopener noreferrer">${esc(txt)}</a>` : '<span class="faible">—</span>';
  const auteurs = (ap.auteurs || []).join(` ${t('apropos.et')} `);
  dl.el.innerHTML = `<div class="apropos">
    <div class="ap-tete">${marqueKyslog(true)}<span class="ap-version">${esc(t('apropos.version', { v: ap.version }))}</span></div>
    <p class="ap-desc">${esc(t('apropos.desc'))}</p>
    <dl class="ap-infos">
      <dt>${esc(t('apropos.auteurs'))}</dt><dd>${esc(auteurs || '—')}<q class="ap-slogan">${esc(t('apropos.slogan'))}</q><span class="ap-slogan-detail">${esc(t('apropos.slogan_detail'))}</span></dd>
      <dt>${esc(t('apropos.licence'))}</dt><dd>${ap.licence ? (ap.url_depot ? lien(ap.url_depot + '/blob/main/LICENSE', ap.licence) : esc(ap.licence)) : '<span class="faible">—</span>'}</dd>
      <dt>${esc(t('apropos.source'))}</dt><dd>${ap.url_depot ? `<a class="ap-source" href="${esc(ap.url_depot)}" target="_blank" rel="noopener noreferrer">${esc(ap.url_depot.replace(/^https:\/\//, ''))}</a>
        <div class="aide ap-aide">${esc(t('apropos.source_aide'))}</div>` : '<span class="faible">—</span>'}</dd>
      <dt>${esc(t('apropos.releases'))}</dt><dd>${lien(ap.url_releases, t('apropos.releases_lien'))}</dd>
    </dl>
    <div class="ap-maj" id="ap-maj"></div>
  </div>`;

  function etatMaj(m) {
    const z = $('#ap-maj', dl.el);
    const verifie = isoMaj(m.verifie);
    let bloc;
    if (!m.active) bloc = `<div class="resultat attention">${ICO.info}<span>${esc(t('maj.desactivee'))}</span></div>`;
    else if (m.erreur) bloc = `<div class="resultat ko">${ICO.alerte}<span>${esc(t('maj.impossible', { e: m.erreur }))}</span></div>`;
    else if (m.maj_disponible) bloc = `<div class="resultat attention ap-dispo">${ICO.alerte}<div>
        <b>${esc(t('maj.disponible_v', { v: m.derniere }))}</b>${m.publiee ? ` <span class="faible">· ${esc(t('maj.publiee', { d: fmtDateHeure(m.publiee) }))}</span>` : ''}
        <div>${lien(m.url, t('maj.voir_release'))}</div></div></div>
      ${m.notes ? `<div class="ap-sous">${esc(t('maj.notes'))}</div><pre class="ap-notes" id="ap-notes"></pre>` : ''}
      ${ap.commande_maj ? `<div class="ap-sous">${esc(t('maj.commande'))}</div>
        <div class="code"><pre>${esc(ap.commande_maj)}</pre><button type="button" class="btn btn-sm copier" id="ap-copier">${esc(t('commun.copier'))}</button></div>
        <p class="aide ap-aide">${esc(t('maj.commande_aide'))}</p>` : ''}`;
    else if (m.derniere) bloc = `<div class="resultat ok">${ICA.coche}<span>${esc(t('maj.a_jour', { v: m.actuelle }))}</span></div>`;
    else bloc = `<div class="resultat attention">${ICO.info}<span>${esc(t('maj.pas_verifie'))}</span></div>`;
    z.innerHTML = `<div class="ap-sous">${esc(t('maj.titre'))}</div>${bloc}
      <div class="ap-pied"><span class="faible">${esc(t('maj.verifie', { d: verifie ? `${fmtDateHeure(verifie)} (${relatif(verifie)})` : t('maj.jamais') }))}</span>
        ${estAdmin() && m.active ? `<button type="button" class="btn btn-sm" id="ap-verifier">${esc(t('maj.rechercher'))}</button>` : ''}</div>`;
    const notes = $('#ap-notes', z);
    if (notes) notes.textContent = m.notes;
    const cp = $('#ap-copier', z);
    if (cp) cp.addEventListener('click', () => copier(ap.commande_maj));
    const bv = $('#ap-verifier', z);
    if (bv) bv.addEventListener('click', async () => {
      bv.disabled = true;
      bv.textContent = t('maj.verification');
      try { MAJ = await api('/api/maj/verifier', { method: 'POST', body: {} }); signalMaj(); etatMaj(MAJ); }
      catch (e) { bv.disabled = false; bv.textContent = t('maj.rechercher'); toast(t('maj.impossible', { e: e.message }), true); }
    });
  }
  etatMaj(ap.maj || { active: false });
}
