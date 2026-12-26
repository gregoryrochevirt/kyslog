/* kyslog — les cinq écrans : tableau de bord, journaux (recherche), direct (SSE), sources, réglages.
   Chaque écran reçoit (app, ctx) : ctx.params (URLSearchParams du hash), ctx.signal (annulé en quittant l'écran),
   ctx.surNettoyage(fn), ctx.intervalle(fn, ms). */
'use strict';

const ICO = {
  histo: '<svg class="ico ico-cyan" viewBox="0 0 24 24"><path d="M4 20V10M9.5 20V5M15 20v-7M20.5 20V8"/></svg>',
  serveur: '<svg class="ico ico-green" viewBox="0 0 24 24"><rect x="4" y="4" width="16" height="6.5" rx="1"/><rect x="4" y="13.5" width="16" height="6.5" rx="1"/><path d="M7.5 7.25h.01M7.5 16.75h.01"/></svg>',
  appli: '<svg class="ico ico-violet" viewBox="0 0 24 24"><rect x="3.5" y="4.5" width="17" height="15" rx="1.5"/><path d="M3.5 9h17M7 6.8h.01M9.5 6.8h.01"/></svg>',
  alerte: '<svg class="ico ico-orange" viewBox="0 0 24 24"><path d="M12 3.5l9 16H3z"/><path d="M12 10v4.5M12 17h.01"/></svg>',
  liste: '<svg class="ico ico-orange" viewBox="0 0 24 24"><path d="M8 6h12M8 12h12M8 18h12M4 6h.01M4 12h.01M4 18h.01"/></svg>',
  direct: '<svg class="ico ico-magenta" viewBox="0 0 24 24"><path d="M3 12h4l2.5-6 5 12 2.5-6h4"/></svg>',
  base: '<svg class="ico ico-cyan" viewBox="0 0 24 24"><ellipse cx="12" cy="6" rx="7.5" ry="2.8"/><path d="M4.5 6v12c0 1.5 3.4 2.8 7.5 2.8s7.5-1.3 7.5-2.8V6M4.5 12c0 1.5 3.4 2.8 7.5 2.8s7.5-1.3 7.5-2.8"/></svg>',
  horloge: '<svg class="ico ico-violet" viewBox="0 0 24 24"><circle cx="12" cy="12" r="8.5"/><path d="M12 7v5l3.5 2"/></svg>',
  prise: '<svg class="ico ico-green" viewBox="0 0 24 24"><path d="M9 3v5M15 3v5M6.5 8h11v3a5.5 5.5 0 0 1-11 0zM12 16.5V21"/></svg>',
  outil: '<svg class="ico ico-magenta" viewBox="0 0 24 24"><path d="M14.5 6.5a4 4 0 0 0 4.9 4.9L21 13l-8 8-4.5-4.5 8-8zM3 21l5.5-5.5"/></svg>',
  info: '<svg class="ico" viewBox="0 0 24 24"><circle cx="12" cy="12" r="9"/><path d="M12 11v5.5M12 7.5h.01"/></svg>',
  langue: '<svg class="ico ico-cyan" viewBox="0 0 24 24"><circle cx="12" cy="12" r="8.5"/><path d="M3.5 12h17M12 3.5c2.4 2.3 3.6 5.2 3.6 8.5s-1.2 6.2-3.6 8.5c-2.4-2.3-3.6-5.2-3.6-8.5s1.2-6.2 3.6-8.5z"/></svg>',
};

/* ================================================================== formulaire de filtres commun */
function formulaireFiltres(hote, f, { avecPeriode = true, libelle = t('filtres.rechercher'), surValider, surRaz, actionsSupp = '' }) {
  let periode = f.periode;
  hote.innerHTML = `<form class="filtres" autocomplete="off" novalidate>
    <div class="champ champ-q"><label for="ff-q">${esc(t('filtres.texte'))} <span class="aide">— ${esc(t('filtres.texte_aide'))}</span></label>
      <input class="input mono" id="ff-q" name="q" type="search" spellcheck="false" value="${esc(f.q)}"></div>
    <div class="champ"><span class="lbl">${esc(t('filtres.hotes'))}</span><div data-j="hote"></div></div>
    <div class="champ"><span class="lbl">${esc(t('filtres.applis'))}</span><div data-j="appli"></div></div>
    <div class="champ"><label for="ff-ip">${esc(t('champ.ip'))}</label><input class="input mono" id="ff-ip" name="ip" spellcheck="false" value="${esc(f.ip)}"></div>
    <div class="champ"><label for="ff-grav">${esc(t('filtres.gravite_max'))}</label><select class="input" id="ff-grav" name="gravite_max">
      <option value="">${esc(t('filtres.toutes'))}</option>
      ${GRAVITES.map(g => `<option value="${g.n}"${String(g.n) === f.gravite_max ? ' selected' : ''}>≤ ${g.n} · ${esc(g.nom)} (${esc(g.lib)})</option>`).join('')}
    </select></div>
    <div class="champ"><span class="lbl">${esc(t('filtres.facilites'))}</span><div data-j="facilite"></div></div>
    <div class="ligne-periode">
      ${avecPeriode ? `<div class="champ"><span class="lbl">${esc(t('filtres.periode'))}</span><div class="seg" data-seg="periode">
        ${PERIODES.map(p => `<button type="button" data-per="${p.id}"${p.id === periode ? ' class="on"' : ''}>${esc(p.lib)}</button>`).join('')}</div></div>
      <div class="plage" data-plage${periode === 'libre' ? '' : ' hidden'}>
        <div class="champ"><label for="ff-depuis">${esc(t('filtres.du'))}</label><input class="input" type="datetime-local" id="ff-depuis" name="depuis" value="${esc(versChampDate(f.depuis))}"></div>
        <div class="champ"><label for="ff-jusqua">${esc(t('filtres.au'))}</label><input class="input" type="datetime-local" id="ff-jusqua" name="jusqua" value="${esc(versChampDate(f.jusqua))}"></div>
      </div>` : ''}
      <span class="form-erreur" data-erreur></span>
      <span class="spacer"></span>
      <button type="button" class="btn btn-ghost" data-act="raz">${esc(t('filtres.raz'))}</button>
      ${actionsSupp}
      <button type="submit" class="btn btn-primary">${esc(libelle)}</button>
    </div>
  </form>`;
  const form = $('form', hote);
  const jHote = champJetons({ valeurs: f.hote, suggestions: suggestionsHotes(), titre: t('filtres.hotes_titre') });
  const jAppli = champJetons({ valeurs: f.appli, suggestions: suggestionsApplis(), titre: t('filtres.applis_titre') });
  const jFac = champJetons({ valeurs: f.facilite, choix: FACILITES, vide: t('jetons.ajouter'), titre: t('filtres.facilites') });
  $('[data-j="hote"]', form).replaceWith(jHote.el);
  $('[data-j="appli"]', form).replaceWith(jAppli.el);
  $('[data-j="facilite"]', form).replaceWith(jFac.el);
  const champ = n => form.elements.namedItem(n);
  const zoneErreur = $('[data-erreur]', form);

  function lire() {
    const f2 = filtresVides(periode);
    f2.q = champ('q').value.trim();
    f2.hote = jHote.valeurs();
    f2.appli = jAppli.valeurs();
    f2.facilite = jFac.valeurs();
    f2.ip = champ('ip').value.trim();
    f2.gravite_max = champ('gravite_max').value;
    if (avecPeriode && periode === 'libre') {
      const d = champ('depuis').value, j = champ('jusqua').value;
      if (!d && !j) throw new Error(t('filtres.err_plage'));
      const dd = d ? new Date(d) : null, dj = j ? new Date(j) : null;
      if ((dd && Number.isNaN(dd.getTime())) || (dj && Number.isNaN(dj.getTime()))) throw new Error(t('filtres.err_date'));
      if (dd && dj && dd >= dj) throw new Error(t('filtres.err_ordre'));
      f2.depuis = dd ? isoLocal(dd) : '';
      f2.jusqua = dj ? isoLocal(dj) : '';
    }
    return f2;
  }
  function valider() {
    zoneErreur.textContent = '';
    let f2;
    try { f2 = lire(); } catch (e) { zoneErreur.textContent = e.message; return; }
    surValider(f2);
  }
  form.addEventListener('submit', e => { e.preventDefault(); valider(); });
  $('[data-act="raz"]', form).addEventListener('click', surRaz);
  if (avecPeriode) {
    $('[data-seg="periode"]', form).addEventListener('click', e => {
      const b = e.target.closest('[data-per]');
      if (!b) return;
      periode = b.dataset.per;
      $$('[data-per]', form).forEach(x => x.classList.toggle('on', x === b));
      $('[data-plage]', form).hidden = periode !== 'libre';
      if (periode === 'libre') champ('depuis').focus();
      else valider();
    });
  }
  return { form, lire };
}

/* ================================================================== 1. tableau de bord */
const PERIODES_TDB = PERIODES.filter(p => ['1h', '24h', '7j'].includes(p.id));

function ecranTableau(app, ctx) {
  const per = PERIODES_TDB.find(p => p.id === ctx.params.get('periode')) || PERIODES_TDB[1];
  app.innerHTML = `
    <div class="ph">
      <div class="ph-txt"><h1>${esc(t('ecran.tableau'))}</h1><span class="releve" id="releve"></span></div>
      <div class="ph-actions"><div class="seg" id="seg-tdb">${PERIODES_TDB.map(p => `<button type="button" data-per="${p.id}"${p === per ? ' class="on"' : ''}>${esc(p.lib)}</button>`).join('')}</div></div>
    </div>
    <div class="kpi-row" id="kpis">${['kpi.messages', 'kpi.debit', 'kpi.erreurs', 'kpi.sources', 'kpi.taille'].map(k => `<div class="kpi"><div class="top">${esc(t(k))}</div><div class="big">…</div><div class="sub">&nbsp;</div></div>`).join('')}</div>
    <section class="card">
      <div class="card-head">${ICO.histo}<span class="card-title">${esc(t('tdb.histo'))}<small id="histo-sous"></small></span>
        <div class="card-actions"><a class="btn btn-sm btn-ghost" href="${esc(lienJournaux({ periode: per.id }))}">${esc(t('tdb.voir'))}</a></div></div>
      <div class="card-body"><div class="histo" id="histo">${htmlChargement()}</div><div id="legende"></div></div>
    </section>
    <div class="grille grille-2">
      <section class="card"><div class="card-head">${ICO.serveur}<span class="card-title">${esc(t('tdb.top_hotes'))}<small>${esc(per.lib)}</small></span></div><div class="card-body flush" id="top-hotes">${htmlChargement()}</div></section>
      <section class="card"><div class="card-head">${ICO.appli}<span class="card-title">${esc(t('tdb.top_applis'))}<small>${esc(per.lib)}</small></span></div><div class="card-body flush" id="top-applis">${htmlChargement()}</div></section>
    </div>
    <section class="card">
      <div class="card-head">${ICO.alerte}<span class="card-title">${esc(t('tdb.dernieres'))}<small>${esc(t('tdb.dernieres_sous'))}</small></span>
        <div class="card-actions"><a class="btn btn-sm btn-ghost" href="${esc(lienJournaux({ periode: per.id, gravite_max: '3' }))}">${esc(t('tdb.toutes_erreurs'))}</a></div></div>
      <div class="card-body flush" id="dernieres">${htmlChargement()}</div>
    </section>`;

  $('#seg-tdb').addEventListener('click', e => {
    const b = e.target.closest('[data-per]');
    if (b) naviguer(`#/tableau?periode=${b.dataset.per}`);
  });
  let nettoyerHisto = null;
  ctx.surNettoyage(() => { if (nettoyerHisto) nettoyerHisto(); });

  async function charger() {
    const depuis = new Date(Date.now() - per.s * 1000);
    const pd = new URLSearchParams({ depuis: isoLocal(depuis) });
    const pe = new URLSearchParams({ gravite_max: '3', limite: '12', depuis: isoLocal(depuis) });
    const [rs, rsrc, rreg, rerr] = await Promise.allSettled([
      api('/api/v1/stats?' + pd, { signal: ctx.signal }),
      api('/api/v1/sources', { signal: ctx.signal }),
      api('/api/v1/settings', { signal: ctx.signal }),
      api('/api/v1/messages?' + pe, { signal: ctx.signal }),
    ]);
    if (!ctx.actif()) return;
    const echecs = [rs, rsrc, rreg, rerr].filter(r => r.status === 'rejected' && !estAnnulation(r.reason));
    if (echecs.length && echecs[0].reason.status !== 401) bandeau(t('tdb.incomplet', { e: echecs[0].reason.message }));
    else if (!echecs.length) masquerBandeau();

    const stats = rs.status === 'fulfilled' ? rs.value : null;
    const sources = rsrc.status === 'fulfilled' ? (rsrc.value || []) : null;
    const reg = rreg.status === 'fulfilled' ? rreg.value : null;
    kpis(stats, sources, reg, depuis);

    if (nettoyerHisto) { nettoyerHisto(); nettoyerHisto = null; }
    const histo = $('#histo');
    if (stats) {
      $('#histo-sous').textContent = t('tdb.pas', { per: per.lib, pas: dureeLisible(stats.pas_secondes) });
      nettoyerHisto = histogramme(histo, stats, (s, d, fin) => naviguer(lienJournaux({ periode: 'libre', depuis: isoLocal(d), jusqua: isoLocal(fin) })));
      $('#legende').innerHTML = legendeGravites(stats.par_gravite);
      classement($('#top-hotes'), (stats.top_hotes || []).map(x => ({ nom: x.hote, n: x.n, lien: x.hote ? lienJournaux({ hote: [x.hote], periode: per.id }) : null })), t('tdb.aucun_hote'));
      classement($('#top-applis'), (stats.top_applis || []).map(x => ({ nom: x.appli, n: x.n, lien: x.appli ? lienJournaux({ appli: [x.appli], periode: per.id }) : null })), t('tdb.aucune_appli'));
    } else {
      histo.innerHTML = htmlErreur(rs.reason);
      $('#legende').innerHTML = '';
      $('#top-hotes').innerHTML = htmlErreur(rs.reason);
      $('#top-applis').innerHTML = htmlErreur(rs.reason);
    }
    const der = $('#dernieres');
    if (rerr.status === 'fulfilled') tableauCompact(der, rerr.value.messages || [], t('tdb.aucune_erreur'));
    else der.innerHTML = htmlErreur(rerr.reason);
    $('#releve').textContent = t('commun.releve_30', { h: fmtHeure(new Date()) });
  }

  function kpis(stats, sources, reg, depuis) {
    const cartes = [];
    if (stats) {
      const pg = stats.par_gravite || [];
      const err = (pg[0] || 0) + (pg[1] || 0) + (pg[2] || 0) + (pg[3] || 0);
      cartes.push(`<a class="kpi" href="${esc(lienJournaux({ periode: per.id }))}"><div class="top">${esc(t('kpi.messages'))} (${esc(per.lib)})</div><div class="big">${esc(nf(stats.total))}</div><div class="sub">${esc(t('kpi.messages_sous'))}</div></a>`);
      cartes.push(`<div class="kpi"><div class="top">${esc(t('kpi.debit'))}</div><div class="big">${esc(nfDec(stats.debit_minute, 1))}<span class="unite">msg/min</span></div><div class="sub">${esc(t('kpi.debit_sous'))}</div></div>`);
      cartes.push(`<a class="kpi" href="${esc(lienJournaux({ periode: per.id, gravite_max: '3' }))}"><div class="top">${esc(t('kpi.erreurs'))} (${esc(per.lib)})</div><div class="big${err ? ' alerte' : ''}">${esc(nf(err))}</div><div class="sub">${esc(t('kpi.erreurs_sous'))}</div></a>`);
    } else {
      ['kpi.messages', 'kpi.debit', 'kpi.erreurs'].forEach(k => cartes.push(`<div class="kpi"><div class="top">${esc(t(k))}</div><div class="big">—</div><div class="sub">${esc(t('commun.indisponible'))}</div></div>`));
    }
    if (sources) {
      const actives = sources.filter(s => { const d = dateDe(s.dernier); return d && d >= depuis; }).length;
      const muettes = sources.filter(s => { const d = dateDe(s.dernier); return !d || Date.now() - d.getTime() > 3600000; }).length;
      cartes.push(`<a class="kpi" href="#/sources"><div class="top">${esc(t('kpi.sources'))} (${esc(per.lib)})</div><div class="big">${esc(nf(actives))}<span class="unite">/ ${esc(nf(sources.length))}</span></div><div class="sub${muettes ? ' warn-txt' : ''}">${esc(muettes ? tn('kpi.muettes', muettes, { n: nf(muettes) }) : t('kpi.aucune_muette'))}</div></a>`);
    } else cartes.push(`<div class="kpi"><div class="top">${esc(t('kpi.sources'))}</div><div class="big">—</div><div class="sub">${esc(t('commun.indisponible'))}</div></div>`);
    if (reg) {
      const [o, f] = estAdmin() ? ['<a class="kpi" href="#/settings">', '</a>'] : ['<div class="kpi">', '</div>'];   /* rôle lecture : pas de Réglages */
      cartes.push(`${o}<div class="top">${esc(t('kpi.taille'))}</div><div class="big">${esc(octets(reg.taille_base_octets))}</div><div class="sub">${esc(t('kpi.taille_sous', { n: nf(reg.nb_messages), j: nf(reg.retention_jours) }))}</div>${f}`);
    }
    else cartes.push(`<div class="kpi"><div class="top">${esc(t('kpi.taille'))}</div><div class="big">—</div><div class="sub">${esc(t('commun.indisponible'))}</div></div>`);
    $('#kpis').innerHTML = cartes.join('');
  }

  charger();
  ctx.intervalle(charger, 30000);
}

function dureeLisible(s) {
  s = Number(s) || 0;
  if (s < 60) return `${s} s`;
  if (s < 3600) return `${Math.round(s / 60)} min`;
  if (s < 86400) return `${Math.round(s / 3600)} h`;
  return `${Math.round(s / 86400)} ${t('unite.j')}`;
}

function classement(conteneur, lignes, vide) {
  if (!lignes.length) { conteneur.innerHTML = `<div class="vide">${esc(vide)}</div>`; return; }
  const max = Math.max(...lignes.map(l => l.n || 0), 1);
  conteneur.innerHTML = `<ol class="classement">${lignes.map(l => {
    const contenu = `<span class="nom" title="${esc(l.nom || t('commun.sans_nom'))}">${l.nom ? esc(l.nom) : `<span class="faible">${esc(t('commun.sans_nom'))}</span>`}</span><span class="n">${esc(nf(l.n))}</span><span class="barre"><i data-pct="${(100 * (l.n || 0) / max).toFixed(1)}"></i></span>`;
    return `<li>${l.lien ? `<a href="${esc(l.lien)}">${contenu}</a>` : `<a>${contenu}</a>`}</li>`;
  }).join('')}</ol>`;
  $$('[data-pct]', conteneur).forEach(i => { i.style.width = `${i.dataset.pct}%`; });
}

/* tableau compact (dernières erreurs) : clic = panneau de détail */
function tableauCompact(conteneur, messages, vide) {
  if (!messages.length) { conteneur.innerHTML = `<div class="vide">${esc(vide)}</div>`; return; }
  conteneur.innerHTML = `<table class="logs"><thead><tr><th class="c-heure">${esc(t('col.heure'))}</th><th class="c-hote">${esc(t('champ.hote'))}</th><th class="c-grav">${esc(t('champ.gravite'))}</th><th class="c-app">${esc(t('champ.appli'))}</th><th class="c-msg">${esc(t('detail.message'))}</th></tr></thead><tbody></tbody></table>`;
  const tb = $('tbody', conteneur);
  const frag = document.createDocumentFragment();
  messages.forEach(m => frag.appendChild(ligneLog(m, false)));
  tb.appendChild(frag);
  tb.addEventListener('click', e => {
    const tr = e.target.closest('tr');
    if (tr && tr._m) { $$('tr.sel', tb).forEach(x => x.classList.remove('sel')); tr.classList.add('sel'); ouvrirDetail(tr._m.id, tr._m); }
  });
}

/* une ligne de visionneuse, construite en DOM (textContent : aucun HTML issu du réseau) */
function ligneLog(m, avecFacilite) {
  const tr = document.createElement('tr');
  tr._m = m;
  const g = Number.isInteger(m.gravite) && m.gravite >= 0 && m.gravite <= 7 ? m.gravite : 7;
  const td = (cls, txt, titre) => { const c = document.createElement('td'); c.className = cls; c.textContent = txt; if (titre) c.title = titre; return c; };
  const h = td('c-heure', fmtHeureLog(m.recu), m.horodatage ? t('col.horodatage_titre', { d: fmtDateHeure(m.horodatage) }) : '');
  h.classList.add(`gfil-${g}`);
  tr.appendChild(h);
  tr.appendChild(td('c-hote', m.hote || m.ip_source || '—', m.ip_source || ''));
  const cg = document.createElement('td');
  cg.className = 'c-grav';
  const b = document.createElement('span');
  b.className = `grav grav-${g}`;
  b.textContent = m.gravite_nom || GRAVITES[g].nom;
  cg.appendChild(b);
  tr.appendChild(cg);
  if (avecFacilite) tr.appendChild(td('c-fac', m.facilite_nom || (m.facilite ?? '—')));
  const ap = appliPid(m);
  tr.appendChild(td('c-app', ap, ap));
  tr.appendChild(td('c-msg', m.message ?? ''));
  return tr;
}

/* ================================================================== 2. journaux */
function ecranJournaux(app, ctx) {
  const f = filtresDepuisParams(ctx.params, '24h');
  const retour = localStorage.getItem('kyslog.retour') === '1';
  const pDirect = new URLSearchParams(filtresVersApi(f, { sansPeriode: true }));
  app.innerHTML = `
    <div class="ph">
      <div class="ph-txt"><h1>${esc(t('ecran.journaux'))}</h1><span class="releve" id="releve"></span></div>
      <div class="ph-actions"><a class="btn btn-sm" href="#/direct${pDirect.toString() ? '?' + esc(pDirect.toString()) : ''}">${ICO.direct}${esc(t('journaux.suivre'))}</a></div>
    </div>
    <section class="card"><div class="card-body" id="zone-filtres"></div></section>
    <section class="card">
      <div class="card-head">${ICO.liste}<span class="card-title">${esc(t('kpi.messages'))}<small id="j-compte"></small></span>
        <div class="card-actions"><label class="case"><input type="checkbox" id="c-retour"${retour ? ' checked' : ''}>${esc(t('journaux.retour_ligne'))}</label></div></div>
      <div class="card-body flush">
        <table class="logs${retour ? ' retour' : ''}" id="j-table"><thead><tr>
          <th class="c-heure">${esc(t('champ.recu'))}</th><th class="c-hote">${esc(t('champ.hote'))}</th><th class="c-grav">${esc(t('champ.gravite'))}</th><th class="c-fac">${esc(t('champ.facilite'))}</th><th class="c-app">${esc(t('champ.appli'))}[pid]</th><th class="c-msg">${esc(t('detail.message'))}</th>
        </tr></thead><tbody id="j-corps"></tbody></table>
        <div class="logs-pied" id="j-pied"></div>
      </div>
    </section>`;

  formulaireFiltres($('#zone-filtres'), f, {
    avecPeriode: true,
    libelle: t('filtres.rechercher'),
    actionsSupp: `<a class="btn" id="b-csv" download="kyslog.csv" title="${esc(t('journaux.csv_titre'))}">${esc(t('journaux.csv'))}</a>`,
    surValider: f2 => naviguer('#/journaux?' + filtresVersHash(f2)),
    surRaz: () => naviguer('#/journaux'),
  });
  /* l'export reprend les filtres appliqués (ceux de l'URL), période relative recalculée au clic */
  $('#b-csv').addEventListener('click', e => {
    const p = filtresVersApi(f);
    p.set('limite', '100000');
    e.currentTarget.href = '/api/v1/export.csv?' + p.toString();
  });
  $('#c-retour').addEventListener('change', e => {
    localStorage.setItem('kyslog.retour', e.target.checked ? '1' : '0');
    $('#j-table').classList.toggle('retour', e.target.checked);
  });

  const corps = $('#j-corps'), pied = $('#j-pied');
  const base = filtresVersApi(f);   /* figé : la pagination reste cohérente même si l'heure avance */
  let avantId = null, enCours = false, fini = false, nb = 0;

  corps.addEventListener('click', e => {
    const tr = e.target.closest('tr');
    if (!tr || !tr._m) return;
    $$('tr.sel', corps).forEach(x => x.classList.remove('sel'));
    tr.classList.add('sel');
    ouvrirDetail(tr._m.id, tr._m);
  });

  function majCompte() {
    $('#j-compte').textContent = nb ? tn('journaux.affiches', nb, { n: nf(nb) }) + (fini ? '' : t('journaux.suite')) : '';
  }
  async function charger() {
    if (enCours || fini) return;
    enCours = true;
    pied.innerHTML = htmlChargement(nb ? t('journaux.plus_anciens') : t('journaux.recherche'));
    const p = new URLSearchParams(base);
    p.set('limite', '200');
    if (avantId !== null) p.set('avant_id', String(avantId));
    let r;
    try { r = await api('/api/v1/messages?' + p, { signal: ctx.signal }); }
    catch (e) {
      enCours = false;
      if (estAnnulation(e) || !ctx.actif()) return;
      pied.innerHTML = '';
      pied.insertAdjacentHTML('beforeend', htmlErreur(e));
      const bt = document.createElement('button');
      bt.className = 'btn btn-sm'; bt.textContent = t('commun.reessayer');
      bt.addEventListener('click', charger);
      pied.appendChild(bt);
      return;
    }
    if (!ctx.actif()) return;
    const msgs = r.messages || [];
    const frag = document.createDocumentFragment();
    msgs.forEach(m => frag.appendChild(ligneLog(m, true)));
    corps.appendChild(frag);
    nb += msgs.length;
    avantId = r.suivant_avant_id ?? null;
    fini = avantId === null || msgs.length === 0;
    enCours = false;
    majCompte();
    $('#releve').textContent = t('journaux.recherche_a', { h: fmtHeure(new Date()) });
    if (!nb) {
      pied.innerHTML = `<span>${esc(filtresActifs(f) ? t('journaux.aucun_filtre') : t('journaux.aucun'))}</span>`;
    } else if (fini) {
      pied.textContent = tn('journaux.fin', nb, { n: nf(nb) });
    } else {
      pied.innerHTML = '';
      const bt = document.createElement('button');
      bt.className = 'btn btn-sm'; bt.textContent = t('journaux.charger_plus');
      bt.addEventListener('click', charger);
      pied.appendChild(bt);
      /* le pied est encore visible (écran haut) : enchaîner sans attendre un défilement */
      if (pied.getBoundingClientRect().top < window.innerHeight + 300) charger();
    }
  }
  const io = new IntersectionObserver(ent => { if (ent.some(x => x.isIntersecting)) charger(); }, { rootMargin: '300px 0px' });
  io.observe(pied);
  ctx.surNettoyage(() => io.disconnect());
  charger();
}

/* ================================================================== 3. direct */
function ecranDirect(app, ctx) {
  const f = filtresDepuisParams(ctx.params, 'tout');
  let plafond = Number(localStorage.getItem('kyslog.plafond')) || 2000;
  if (![500, 1000, 2000, 5000].includes(plafond)) plafond = 2000;
  const pRech = filtresVersHash({ ...f, periode: '1h' });
  app.innerHTML = `
    <div class="ph">
      <div class="ph-txt"><h1>${esc(t('ecran.direct'))}</h1><span class="etat-cnx" id="d-etat"><span class="point reco"></span>${esc(t('direct.connexion'))}</span></div>
      <div class="ph-actions"><a class="btn btn-sm" href="#/journaux?${esc(pRech)}">${ICO.liste}${esc(t('direct.historique'))}</a></div>
    </div>
    <section class="card"><div class="card-body" id="zone-filtres"></div></section>
    <section class="card">
      <div class="card-head"><div class="barre-outils">
        <button type="button" class="btn btn-sm" id="b-pause">${esc(t('direct.pause'))}</button>
        <button type="button" class="btn btn-sm btn-ghost" id="b-vider">${esc(t('direct.vider'))}</button>
        <label class="case"><input type="checkbox" id="c-auto" checked>${esc(t('direct.auto'))}</label>
        <label class="case">${esc(t('direct.plafond'))} <select class="input" id="s-plafond">${[500, 1000, 2000, 5000].map(n => `<option value="${n}"${n === plafond ? ' selected' : ''}>${esc(t('direct.lignes', { n: nf(n) }))}</option>`).join('')}</select></label>
      </div>
      <span class="topbar-spacer"></span>
      <span class="compteur" id="d-compteur"></span></div>
      <div class="card-body flush"><div class="console" id="console" tabindex="0" aria-live="off"><div class="attente-vide">${esc(t('direct.attente'))}</div></div></div>
    </section>`;

  formulaireFiltres($('#zone-filtres'), f, {
    avecPeriode: false,
    libelle: t('direct.appliquer'),
    surValider: f2 => { const h = filtresVersHash({ ...f2, periode: '' }); naviguer('#/direct' + (h ? '?' + h : '')); },
    surRaz: () => naviguer('#/direct'),
  });

  const cons = $('#console');
  const url = '/api/v1/live' + (() => { const p = filtresVersApi(f, { sansPeriode: true }).toString(); return p ? '?' + p : ''; })();
  let es = null, etat = 'connexion', tentative = 0, minReco = null, recoA = 0;
  let pause = false, auto = true, recus = 0, recusSec = 0, debit = 0, affichees = 0;
  let tampon = [], attente = [], rafPrevu = false;

  function majEtat(e) {
    etat = e;
    const lib = {
      connexion: ['reco', t('direct.connexion')], ok: ['ok', t('direct.ok')], reco: ['reco', t('direct.reco')],
      coupe: ['ko', t('direct.coupe', { s: Math.max(0, Math.ceil((recoA - Date.now()) / 1000)) })],
      session: ['ko', t('direct.session')],
    }[e];
    const el = $('#d-etat');
    if (!el) return;
    el.innerHTML = `<span class="point ${lib[0]}"></span>${esc(lib[1])}${pause ? ` · <span class="warn-txt">${esc(t('direct.en_pause'))}</span>` : ''}`;
  }
  function majCompteur() {
    const el = $('#d-compteur');
    if (!el) return;
    el.innerHTML = `<b>${esc(nfDec(debit, 0))}</b> ${esc(t('direct.par_s'))} · <b>${esc(nf(recus))}</b> ${esc(t('direct.recus'))} · <b>${esc(nf(affichees))}</b> / ${esc(nf(plafond))} ${esc(t('direct.affiches'))}${pause ? ` · <span class="warn-txt"><b>${esc(nf(attente.length))}</b> ${esc(t('direct.en_attente'))}</span>` : ''}`;
  }
  function ligneConsole(m) {
    const d = document.createElement('div');
    d.className = 'ligne';
    d._m = m;
    const g = Number.isInteger(m.gravite) && m.gravite >= 0 && m.gravite <= 7 ? m.gravite : 7;
    const s = (cls, txt, titre) => { const e = document.createElement('span'); e.className = cls; e.textContent = txt; if (titre) e.title = titre; return e; };
    d.append(
      s('h', fmtHeureLog(m.recu).slice(6), fmtDateHeure(m.recu)),
      s('o', m.hote || m.ip_source || '—', m.ip_source || ''),
      s(`grav grav-${g}`, m.gravite_nom || GRAVITES[g].nom),
      s('a', appliPid(m), appliPid(m)),
      s('m', m.message ?? ''),
    );
    return d;
  }
  function afficher(liste) {
    if (!liste.length) return;
    const vide = $('.attente-vide', cons);
    if (vide) vide.remove();
    if (liste.length > plafond) liste = liste.slice(-plafond);
    const frag = document.createDocumentFragment();
    liste.forEach(m => frag.appendChild(ligneConsole(m)));
    cons.appendChild(frag);
    while (cons.childElementCount > plafond) cons.firstElementChild.remove();
    affichees = cons.childElementCount;
    if (auto) cons.scrollTop = cons.scrollHeight;
  }
  function vidage() {
    rafPrevu = false;
    if (!ctx.actif()) return;
    const l = tampon; tampon = [];
    afficher(l);
    majCompteur();
  }
  function recevoir(m) {
    recus++; recusSec++;
    if (pause) {
      attente.push(m);
      if (attente.length > plafond) attente.splice(0, attente.length - plafond);
      return;
    }
    tampon.push(m);
    if (!rafPrevu) { rafPrevu = true; requestAnimationFrame(vidage); }
  }
  function connecter() {
    clearTimeout(minReco);
    if (!ctx.actif() || SESSION_EXPIREE) return;
    majEtat(tentative ? 'reco' : 'connexion');
    es = new EventSource(url, { withCredentials: true });
    es.onopen = () => { tentative = 0; majEtat('ok'); };
    es.onmessage = ev => {
      let m;
      try { m = JSON.parse(ev.data); } catch (e) { return; }
      if (m && typeof m === 'object') recevoir(m);
    };
    es.onerror = () => {
      if (!ctx.actif()) return;
      if (es.readyState === EventSource.CLOSED) { es.close(); es = null; planifier(); }
      else majEtat('reco');   /* le navigateur relance de lui-même */
    };
  }
  function planifier() {
    const delai = [1, 2, 5, 10, 15][Math.min(tentative, 4)];
    tentative++;
    recoA = Date.now() + delai * 1000;
    majEtat('coupe');
    /* un flux fermé peut venir d'une session expirée : vérification avant de relancer */
    api('/api/v1/me', { signal: ctx.signal }).catch(e => {
      if (e.status === 401) { clearTimeout(minReco); majEtat('session'); }
    });
    minReco = setTimeout(connecter, delai * 1000);
  }

  $('#b-pause').addEventListener('click', e => {
    pause = !pause;
    e.currentTarget.textContent = pause ? t('direct.reprendre') : t('direct.pause');
    e.currentTarget.classList.toggle('btn-primary', pause);
    if (!pause) { const l = attente; attente = []; afficher(l); }
    majEtat(etat); majCompteur();
  });
  $('#b-vider').addEventListener('click', () => {
    cons.textContent = '';
    cons.insertAdjacentHTML('beforeend', `<div class="attente-vide">${esc(t('direct.attente'))}</div>`);
    attente = []; affichees = 0;
    majCompteur();
  });
  const cAuto = $('#c-auto');
  cAuto.addEventListener('change', () => { auto = cAuto.checked; if (auto) cons.scrollTop = cons.scrollHeight; });
  cons.addEventListener('scroll', () => {
    const enBas = cons.scrollHeight - cons.scrollTop - cons.clientHeight < 40;
    if (auto !== enBas) { auto = enBas; cAuto.checked = enBas; }
  });
  $('#s-plafond').addEventListener('change', e => {
    plafond = Number(e.target.value);
    localStorage.setItem('kyslog.plafond', String(plafond));
    while (cons.childElementCount > plafond) cons.firstElementChild.remove();
    affichees = $('.attente-vide', cons) ? 0 : cons.childElementCount;
    majCompteur();
  });
  cons.addEventListener('click', e => {
    const l = e.target.closest('.ligne');
    if (l && l._m && l._m.id !== undefined) ouvrirDetail(l._m.id, l._m);
  });

  ctx.intervalle(() => {
    debit = recusSec; recusSec = 0;
    majCompteur();
    if (etat === 'coupe') majEtat('coupe');
  }, 1000);
  ctx.surNettoyage(() => { clearTimeout(minReco); if (es) es.close(); es = null; });
  majCompteur();
  connecter();
}

/* ================================================================== 4. sources */
function ecranSources(app, ctx) {
  let tri = { col: 'dernier', sens: -1 };
  let filtre = '';
  let donnees = null;
  app.innerHTML = `
    <div class="ph">
      <div class="ph-txt"><h1>${esc(t('ecran.sources'))}</h1><span class="releve" id="releve"></span></div>
      <div class="ph-actions"><label class="case" for="f-src">${esc(t('sources.filtrer'))}</label><input class="input" id="f-src" type="search" spellcheck="false"></div>
    </div>
    <div class="kpi-row" id="src-kpis"></div>
    <section class="card">
      <div class="card-head">${ICO.serveur}<span class="card-title">${esc(t('sources.titre'))}<small>${esc(t('sources.titre_sous'))}</small></span></div>
      <div class="card-body flush tbl-wrap" id="src-table">${htmlChargement()}</div>
    </section>`;
  const champ = $('#f-src');
  champ.addEventListener('input', () => { filtre = champ.value.trim().toLowerCase(); dessiner(); });

  const COLS = [
    { id: 'hote', lib: t('champ.hote') }, { id: 'ip_source', lib: 'IP' }, { id: 'etat', lib: t('sources.etat') },
    { id: 'premier', lib: t('sources.premier') }, { id: 'dernier', lib: t('sources.dernier') },
    { id: 'total', lib: t('histo.total'), num: true }, { id: 'total_24h', lib: t('sources.messages_24'), num: true }, { id: 'erreurs_24h', lib: t('sources.erreurs_24'), num: true },
  ];
  function age(s) { const d = dateDe(s.dernier); return d ? Date.now() - d.getTime() : Infinity; }
  function valeur(s, col) {
    if (col === 'etat' || col === 'dernier') return -age(s);
    if (col === 'premier') { const d = dateDe(s.premier); return d ? d.getTime() : 0; }
    if (['total', 'total_24h', 'erreurs_24h'].includes(col)) return Number(s[col]) || 0;
    return String(s[col] || '').toLowerCase();
  }
  function dessiner() {
    const zone = $('#src-table');
    if (!donnees) return;
    let l = donnees.filter(s => !filtre || String(s.hote || '').toLowerCase().includes(filtre) || String(s.ip_source || '').includes(filtre));
    l = l.slice().sort((a, b) => {
      const va = valeur(a, tri.col), vb = valeur(b, tri.col);
      if (typeof va === 'string') return va.localeCompare(vb, locale()) * tri.sens;
      return (va - vb) * tri.sens;
    });
    if (!donnees.length) { zone.innerHTML = `<div class="vide">${esc(t('sources.aucune'))}</div>`; return; }
    if (!l.length) { zone.innerHTML = `<div class="vide">${esc(t('sources.aucune_filtre'))}</div>`; return; }
    zone.innerHTML = `<table class="tbl"><thead><tr>${COLS.map(c => `<th class="tri${c.num ? ' num' : ''}" data-col="${c.id}">${esc(c.lib)}${tri.col === c.id ? `<span class="sens">${tri.sens > 0 ? '▲' : '▼'}</span>` : ''}</th>`).join('')}</tr></thead><tbody>${l.map((s, i) => {
      const a = age(s);
      const cls = a > 86400000 ? 'muet-long' : a > 3600000 ? 'muet' : '';
      const muet = () => esc(t('sources.muet', { d: (ecart(s.dernier) || { txt: '—' }).txt }));
      const pill = a > 86400000 ? `<span class="pill pill-danger">${muet()}</span>`
        : a > 3600000 ? `<span class="pill pill-warn">${muet()}</span>`
          : `<span class="pill pill-ok">${esc(t('commun.actif'))}</span>`;
      return `<tr class="clic ${cls}" data-i="${i}">
        <td>${s.hote ? esc(s.hote) : `<span class="faible">${esc(t('commun.sans_nom'))}</span>`}</td>
        <td class="mono">${esc(s.ip_source || '—')}</td>
        <td>${pill}</td>
        <td title="${esc(fmtDateHeure(s.premier))}">${esc(fmtDateHeure(s.premier))}</td>
        <td title="${esc(fmtDateHeure(s.dernier))}">${esc(relatif(s.dernier))}</td>
        <td class="num">${esc(nf(s.total))}</td>
        <td class="num">${esc(nf(s.total_24h))}</td>
        <td class="num${s.erreurs_24h ? ' danger-txt' : ' faible'}">${esc(nf(s.erreurs_24h))}</td>
      </tr>`;
    }).join('')}</tbody></table>`;
    $('thead', zone).addEventListener('click', e => {
      const th = e.target.closest('[data-col]');
      if (!th) return;
      if (tri.col === th.dataset.col) tri.sens = -tri.sens;
      else tri = { col: th.dataset.col, sens: ['hote', 'ip_source'].includes(th.dataset.col) ? 1 : -1 };
      dessiner();
    });
    $('tbody', zone).addEventListener('click', e => {
      const tr = e.target.closest('tr[data-i]');
      if (!tr) return;
      const s = l[Number(tr.dataset.i)];
      naviguer(s.hote ? lienJournaux({ hote: [s.hote] }) : lienJournaux({ ip: s.ip_source || '' }));
    });
  }
  function kpis() {
    const n = donnees.length;
    const actives = donnees.filter(s => age(s) <= 3600000).length;
    const muettes = donnees.filter(s => age(s) > 3600000).length;
    const err = donnees.reduce((a, s) => a + (Number(s.erreurs_24h) || 0), 0);
    const tot = donnees.reduce((a, s) => a + (Number(s.total_24h) || 0), 0);
    $('#src-kpis').innerHTML = `
      <div class="kpi"><div class="top">${esc(t('sources.k_connues'))}</div><div class="big">${esc(nf(n))}</div><div class="sub">${esc(t('sources.k_connues_sous'))}</div></div>
      <div class="kpi"><div class="top">${esc(t('sources.k_actives'))}</div><div class="big">${esc(nf(actives))}</div><div class="sub">${esc(t('sources.k_actives_sous'))}</div></div>
      <div class="kpi"><div class="top">${esc(t('sources.k_muettes'))}</div><div class="big${muettes ? ' alerte' : ''}">${esc(nf(muettes))}</div><div class="sub">${esc(t('sources.k_muettes_sous'))}</div></div>
      <div class="kpi"><div class="top">${esc(t('sources.messages_24'))}</div><div class="big">${esc(nf(tot))}</div><div class="sub">${esc(t('sources.k_toutes'))}</div></div>
      <a class="kpi" href="${esc(lienJournaux({ gravite_max: '3' }))}"><div class="top">${esc(t('sources.erreurs_24'))}</div><div class="big${err ? ' alerte' : ''}">${esc(nf(err))}</div><div class="sub">${esc(t('sources.k_gravite'))}</div></a>`;
  }
  async function charger() {
    try {
      const r = await api('/api/v1/sources', { signal: ctx.signal });
      if (!ctx.actif()) return;
      donnees = Array.isArray(r) ? r : [];
      kpis();
      dessiner();
      $('#releve').textContent = t('commun.releve_30', { h: fmtHeure(new Date()) });
    } catch (e) {
      if (estAnnulation(e) || !ctx.actif()) return;
      if (!donnees) $('#src-table').innerHTML = htmlErreur(e);
      else bandeau(t('sources.maj_ko', { e: e.message }));
    }
  }
  charger();
  ctx.intervalle(charger, 30000);
}

/* ================================================================== 5. réglages */
function ecranReglages(app, ctx) {
  /* réglages propres à kyslog (socle § 3.3 point 2) : l'accès, la langue et l'administration commune n'y sont plus */
  app.innerHTML = `
    <div class="ph"><div class="ph-txt"><h1>${esc(t('ecran.reglages'))}</h1><span class="releve" id="releve"></span></div></div>
    <div class="grille grille-2">
      <section class="card"><div class="card-head">${ICO.horloge}<span class="card-title">${esc(t('reglages.conservation'))}</span></div>
        <div class="card-body" id="r-retention">${htmlChargement()}</div></section>
      <section class="card"><div class="card-head">${ICO.alerte}<span class="card-title">${esc(t('reglages.alertes'))}</span></div>
        <div class="card-body" id="r-alertes">${htmlChargement()}</div></section>
    </div>
    <div class="grille grille-2">
      <section class="card"><div class="card-head">${ICO.base}<span class="card-title">${esc(t('reglages.base'))}</span></div>
        <div class="card-body" id="r-base">${htmlChargement()}</div></section>
      <section class="card"><div class="card-head">${ICO.prise}<span class="card-title">${esc(t('reglages.service'))}</span></div>
        <div class="card-body" id="r-service">${htmlChargement()}</div></section>
    </div>
    <section class="card"><div class="card-head">${ICO.outil}<span class="card-title">${esc(t('recettes.titre'))}<small id="r-recettes-adr">${esc(t('recettes.sous'))}</small></span></div>
      <div class="card-body" id="r-recettes">${htmlChargement()}</div></section>`;

  function base(reg) {
    $('#r-base').innerHTML = `<ul class="specs">
      <li><span class="k">${esc(t('reglages.stockes'))}</span><span class="v">${esc(nf(reg.nb_messages))}</span></li>
      <li><span class="k">${esc(t('kpi.taille'))}</span><span class="v">${esc(octets(reg.taille_base_octets))}</span></li>
      <li><span class="k">${esc(t('reglages.plus_ancien'))}</span><span class="v">${reg.plus_ancien ? `${esc(fmtDateHeure(reg.plus_ancien))}<br><span class="faible">${esc(relatif(reg.plus_ancien))}</span>` : '—'}</span></li>
      <li><span class="k">${esc(t('reglages.retention_appliquee'))}</span><span class="v">${esc(t('reglages.jours', { n: nf(reg.retention_jours) }))}</span></li>
    </ul>`;
  }
  function retention(reg) {
    const z = $('#r-retention');
    z.innerHTML = `<form class="form-ligne" id="f-ret" novalidate>
        <div class="champ"><label for="i-ret">${esc(t('reglages.duree'))}</label>
          <input class="input" id="i-ret" type="number" min="1" max="3650" step="1" required value="${esc(reg.retention_jours)}"></div>
        <button class="btn btn-primary" type="submit">${esc(t('commun.enregistrer'))}</button>
      </form>
      <div class="form-erreur" id="e-ret" role="alert"></div>
      <div class="note">${ICO.info}<span>${esc(t('reglages.retention_note'))}</span></div>`;
    $('#f-ret').addEventListener('submit', async e => {
      e.preventDefault();
      const err = $('#e-ret');
      err.textContent = '';
      const v = $('#i-ret').value.trim();
      const n = Number(v);
      if (!/^\d+$/.test(v) || n < 1 || n > 3650) { err.textContent = t('reglages.retention_err'); return; }
      const bt = $('button[type="submit"]', e.currentTarget);
      bt.disabled = true;
      try {
        const r = await api('/api/v1/settings', { method: 'PUT', body: { retention_jours: n }, signal: ctx.signal });
        if (!ctx.actif()) return;
        base(r);
        $('#i-ret').value = r.retention_jours;
        majPied(r);
        toast(t('reglages.retention_ok', { n: nf(r.retention_jours) }));
      } catch (ex) {
        if (estAnnulation(ex)) return;
        err.textContent = t('commun.refuse', { e: ex.message });
      } finally { bt.disabled = false; }
    });
  }
  /* règles d'alerte : évaluées par le socle (Administration › Alertes envoie les e-mails) */
  function alertes(reg) {
    const z = $('#r-alertes');
    z.innerHTML = `<form class="form-pile" id="f-al" novalidate>
        <div class="form-2">
          <div class="champ"><label for="i-alg">${esc(t('reglages.al_gravite'))}</label>
            <select class="input" id="i-alg"><option value="-1"${reg.alerte_gravite_max === -1 ? ' selected' : ''}>${esc(t('reglages.al_gravite_jamais'))}</option>
              ${GRAVITES.map(g => `<option value="${g.n}"${g.n === reg.alerte_gravite_max ? ' selected' : ''}>${g.n} · ${esc(g.nom)} (${esc(g.lib)})</option>`).join('')}</select></div>
          <div class="champ"><label for="i-alm">${esc(t('reglages.al_muette'))}</label>
            <input class="input" id="i-alm" type="number" min="0" max="8760" step="1" value="${esc(reg.alerte_muette_heures)}"></div>
        </div>
        <div class="form-erreur" id="e-al" role="alert"></div>
        <div class="btn-ligne"><button class="btn btn-primary" type="submit">${esc(t('commun.enregistrer'))}</button></div>
      </form>
      <div class="note">${ICO.info}<span>${esc(t('reglages.al_note'))}</span></div>`;
    $('#f-al').addEventListener('submit', async e => {
      e.preventDefault();
      const err = $('#e-al');
      err.textContent = '';
      const v = $('#i-alm').value.trim();
      if (!/^\d+$/.test(v) || Number(v) > 8760) { err.textContent = t('reglages.al_err'); return; }
      const bt = $('button[type="submit"]', e.currentTarget);
      bt.disabled = true;
      try {
        await api('/api/v1/settings', { method: 'PUT', body: { alerte_gravite_max: Number($('#i-alg').value), alerte_muette_heures: Number(v) }, signal: ctx.signal });
        toast(t('reglages.al_ok'));
      } catch (ex) {
        if (!estAnnulation(ex)) err.textContent = t('commun.refuse', { e: ex.message });
      } finally { bt.disabled = false; }
    });
  }
  function service(reg, sante) {
    const port = v => (v === null || v === undefined || v === false) ? `<span class="faible">${esc(t('reglages.desactive'))}</span>` : esc(String(v === true ? 514 : v));
    const ec = reg.ecoute || {};
    $('#r-service').innerHTML = `<ul class="specs">
      <li><span class="k">${esc(t('reglages.adresse'))}</span><span class="v mono">${esc(adresseServeur(reg))}${reg.adresse_annoncee ? '' : `<br><span class="faible">${esc(t('reglages.adresse_repli'))}</span>`}</span></li>
      <li><span class="k">${esc(t('reglages.ecoute', { p: 'UDP' }))}</span><span class="v">${port(ec.udp)}</span></li>
      <li><span class="k">${esc(t('reglages.ecoute', { p: 'TCP' }))}</span><span class="v">${port(ec.tcp)}</span></li>
      <li><span class="k">Version</span><span class="v">${esc(reg.version || '—')}</span></li>
      ${sante ? `<li><span class="k">${esc(t('reglages.demarre'))}</span><span class="v">${esc(fmtDateHeure(sante.demarre))}<br><span class="faible">${esc(relatif(sante.demarre))}</span></span></li>
      <li><span class="k">${esc(t('reglages.recus'))}</span><span class="v">${esc(nf(sante.recus))}</span></li>
      <li><span class="k">${esc(t('reglages.rejetes'))}</span><span class="v${sante.rejetes ? ' warn-txt' : ''}">${esc(nf(sante.rejetes))}</span></li>` : `<li><span class="k">${esc(t('reglages.sante'))}</span><span class="v faible">${esc(t('commun.indisponible'))}</span></li>`}
    </ul>`;
  }
  function recettes(reg) {
    const ec = reg.ecoute || {};
    const pu = Number.isInteger(ec.udp) ? ec.udp : 514;
    const pt = Number.isInteger(ec.tcp) ? ec.tcp : 514;
    const ip = adresseServeur(reg);
    $('#r-recettes-adr').textContent = t('recettes.sous_adr', { ip });
    const liste = [
      { titre: 'Linux — rsyslog', texte: t('recettes.rsyslog'),
        codes: [
          { etiq: t('recettes.ligne', { p: 'UDP' }), txt: `*.* @${ip}:${pu}` },
          { etiq: t('recettes.ligne', { p: 'TCP' }), txt: `*.* @@${ip}:${pt}` },
          { etiq: t('recettes.une_commande'), txt: `echo '*.* @@${ip}:${pt}' | sudo tee /etc/rsyslog.d/90-kyslog.conf && sudo systemctl restart rsyslog` },
        ] },
      { titre: 'VMware ESXi', texte: t('recettes.esxi'),
        codes: [
          { etiq: 'UDP', txt: `esxcli system syslog config set --loghost=udp://${ip}:${pu}\nesxcli system syslog reload\nesxcli network firewall ruleset set --ruleset-id=syslog --enabled=true\nesxcli network firewall refresh` },
          { etiq: t('recettes.variante_tcp'), txt: `esxcli system syslog config set --loghost=tcp://${ip}:${pt}\nesxcli system syslog reload` },
        ] },
      { titre: 'MikroTik RouterOS', texte: t('recettes.mikrotik'),
        codes: [
          { etiq: t('recettes.terminal_ros'), txt: `/system logging action add name=syslog target=remote remote=${ip} remote-port=${pu} bsd-syslog=yes\n/system logging add topics=info action=syslog\n/system logging add topics=warning action=syslog\n/system logging add topics=error action=syslog\n/system logging add topics=critical action=syslog` },
        ] },
      { titre: 'VMware NSX', texte: t('recettes.nsx'),
        codes: [{ etiq: 'CLI NSX', txt: `set logging-server ${ip}:${pu} proto udp level info` }] },
      { titre: 'vCenter (VCSA)', texte: t('recettes.vcsa', { ip, pu, pt }),
        codes: [{ etiq: t('recettes.serveur_saisir'), txt: ip }] },
      { titre: 'Docker / Compose', texte: t('recettes.docker'),
        codes: [
          { etiq: t('recettes.docker_run'), txt: `--log-driver=syslog --log-opt syslog-address=udp://${ip}:${pu} --log-opt tag={{.Name}}` },
          { etiq: t('recettes.compose'), txt: `    logging:\n      driver: syslog\n      options:\n        syslog-address: "udp://${ip}:${pu}"\n        tag: "{{.Name}}"` },
        ] },
      { titre: t('recettes.tester'), texte: t('recettes.tester_texte'),
        codes: [
          { etiq: 'UDP', txt: `logger -n ${ip} -P ${pu} -d "${t('recettes.logger_msg')} $(hostname)"` },
          { etiq: 'TCP', txt: `logger -n ${ip} -P ${pt} -T "${t('recettes.logger_msg')} $(hostname)"` },
        ] },
    ];
    const z = $('#r-recettes');
    z.innerHTML = `<div class="recettes">${liste.map((r, i) => `<div class="recette"><h3>${esc(r.titre)}</h3><p>${esc(r.texte)}</p>
      ${r.codes.map((c, j) => `<div class="code"><div class="etiq">${esc(c.etiq)}</div><pre>${esc(c.txt)}</pre><button type="button" class="btn btn-sm copier" data-c="${i}-${j}">${esc(t('commun.copier'))}</button></div>`).join('')}</div>`).join('')}</div>`;
    z.addEventListener('click', e => {
      const b = e.target.closest('[data-c]');
      if (!b) return;
      const [i, j] = b.dataset.c.split('-').map(Number);
      copier(liste[i].codes[j].txt);
    });
  }
  async function charger() {
    const [rr, rs] = await Promise.allSettled([api('/api/v1/settings', { signal: ctx.signal }), api('/api/v1/health', { signal: ctx.signal })]);
    if (!ctx.actif()) return;
    if (rr.status === 'rejected') {
      if (estAnnulation(rr.reason)) return;
      ['#r-retention', '#r-alertes', '#r-base', '#r-service', '#r-recettes'].forEach(s => { $(s).innerHTML = htmlErreur(rr.reason); });
      return;
    }
    const reg = rr.value;
    retention(reg);
    alertes(reg);
    base(reg);
    service(reg, rs.status === 'fulfilled' ? rs.value : null);
    recettes(reg);
    $('#releve').textContent = t('commun.releve', { h: fmtHeure(new Date()) });
  }
  charger();
}
