/* kyslog — histogramme empilé par gravité, dessiné à la main en SVG (aucune bibliothèque).
   Gravité la plus grave en bas de chaque barre, couleurs COULEURS_GRAVITE (identiques aux badges). */
'use strict';

const SVGNS = 'http://www.w3.org/2000/svg';
function svgEl(nom, attrs = {}) {
  const e = document.createElementNS(SVGNS, nom);
  for (const [k, v] of Object.entries(attrs)) e.setAttribute(k, String(v));
  return e;
}
/* graduation « ronde » : 1, 2, 2,5 ou 5 × 10^n */
function pasRond(max, nb) {
  if (max <= 0) return 1;
  const brut = max / nb;
  const p = Math.pow(10, Math.floor(Math.log10(brut)));
  for (const m of [1, 2, 2.5, 5, 10]) if (m * p >= brut) return Math.max(1, m * p);
  return 10 * p;
}
function libelleTemps(d, longue) {
  return longue ? `${p2(d.getDate())}/${p2(d.getMonth() + 1)} ${p2(d.getHours())}:00` : `${p2(d.getHours())}:${p2(d.getMinutes())}`;
}

/* Dessine stats.histogramme dans conteneur. surClic(seau, debut:Date, fin:Date). Renvoie une fonction de nettoyage. */
function histogramme(conteneur, stats, surClic) {
  const seaux = stats.histogramme || [];
  const pas = Number(stats.pas_secondes) || 60;
  let bulle = null;

  function cacherBulle() { if (bulle) { bulle.remove(); bulle = null; } }
  function montrerBulle(ev, s, debut, fin) {
    cacherBulle();
    bulle = document.createElement('div');
    bulle.className = 'infobulle';
    const tete = document.createElement('div');
    tete.className = 't';
    const memeJour = debut.toDateString() === fin.toDateString();
    tete.textContent = `${p2(debut.getDate())}/${p2(debut.getMonth() + 1)} ${fmtHeure(debut).slice(0, 5)} → ${memeJour ? '' : p2(fin.getDate()) + '/' + p2(fin.getMonth() + 1) + ' '}${fmtHeure(fin).slice(0, 5)}`;
    bulle.appendChild(tete);
    const g = s.g || [];
    for (let i = 0; i < 8; i++) {
      if (!g[i]) continue;
      const l = document.createElement('div'); l.className = 'l';
      const c = document.createElement('i'); c.style.background = COULEURS_GRAVITE[i];   /* var(--gN) : suit le thème */
      const n = document.createElement('span'); n.textContent = GRAVITES[i].nom;
      const v = document.createElement('b'); v.textContent = nf(g[i]);
      l.append(c, n, v); bulle.appendChild(l);
    }
    const tot = document.createElement('div'); tot.className = 'l tot';
    const n = document.createElement('span'); n.textContent = t('histo.total');
    const v = document.createElement('b'); v.textContent = nf(s.total || 0);
    tot.append(n, v); bulle.appendChild(tot);
    document.body.appendChild(bulle);
    placerBulle(ev);
  }
  function placerBulle(ev) {
    if (!bulle) return;
    const w = bulle.offsetWidth, h = bulle.offsetHeight;
    let x = ev.clientX + 14, y = ev.clientY - h - 10;
    if (x + w > window.innerWidth - 8) x = ev.clientX - w - 14;
    if (y < 8) y = ev.clientY + 16;
    bulle.style.left = `${x}px`; bulle.style.top = `${y}px`;
  }

  function dessiner() {
    cacherBulle();
    conteneur.textContent = '';
    const total = seaux.reduce((a, s) => a + (s.total || 0), 0);
    if (!seaux.length || !total) {
      const v = document.createElement('div');
      v.className = 'vide';
      v.textContent = t('histo.vide');
      conteneur.appendChild(v);
      return;
    }
    const W = Math.max(320, conteneur.clientWidth || 800), H = 250;
    const m = { g: 56, d: 10, h: 12, b: 30 };
    const iw = W - m.g - m.d, ih = H - m.h - m.b;
    const max = Math.max(...seaux.map(s => s.total || 0));
    const pasY = pasRond(max, 4);
    const haut = Math.max(pasY, Math.ceil(max / pasY) * pasY);
    const svg = svgEl('svg', { viewBox: `0 0 ${W} ${H}`, width: W, height: H, role: 'img', 'aria-label': t('histo.aria') });

    for (let v = 0; v <= haut; v += pasY) {
      const y = m.h + ih - (v / haut) * ih;
      svg.appendChild(svgEl('line', { x1: m.g, x2: W - m.d, y1: y, y2: y, class: 'grille-h' }));
      const lib = svgEl('text', { x: m.g - 8, y: y + 4, 'text-anchor': 'end', class: 'axe' });
      lib.textContent = compact(v);
      svg.appendChild(lib);
    }
    const n = seaux.length;
    const pasX = iw / n;
    const ecart = pasX > 6 ? Math.min(3, pasX * 0.18) : 0;
    const larg = Math.max(1, pasX - ecart);
    const longue = n * pasX > 0 && (n * pas) > 36 * 3600;

    seaux.forEach((s, i) => {
      const x = m.g + i * pasX + ecart / 2;
      let y = m.h + ih;
      const g = s.g || [];
      for (let k = 0; k < 8; k++) {
        const v = g[k] || 0;
        if (!v) continue;
        const h = (v / haut) * ih;
        y -= h;
        svg.appendChild(svgEl('rect', { x, y, width: larg, height: Math.max(h, 0.5), style: `fill:${COULEURS_GRAVITE[k]}` }));
      }
    });
    /* étiquettes d'abscisse : environ une tous les 90 px */
    const chaque = Math.max(1, Math.ceil(90 / pasX));
    for (let i = 0; i < n; i += chaque) {
      const d = dateDe(seaux[i].t);
      if (!d) continue;
      const lib = svgEl('text', { x: m.g + i * pasX + pasX / 2, y: H - 9, 'text-anchor': 'middle', class: 'axe' });
      lib.textContent = libelleTemps(d, longue);
      svg.appendChild(lib);
    }
    /* zones de survol / clic pleine hauteur */
    seaux.forEach((s, i) => {
      const debut = dateDe(s.t);
      if (!debut) return;
      const fin = new Date(debut.getTime() + pas * 1000);
      const z = svgEl('rect', { x: m.g + i * pasX, y: m.h, width: pasX, height: ih, class: 'zone' });
      z.addEventListener('mouseenter', ev => montrerBulle(ev, s, debut, fin));
      z.addEventListener('mousemove', placerBulle);
      z.addEventListener('mouseleave', cacherBulle);
      z.addEventListener('click', () => { cacherBulle(); surClic(s, debut, fin); });
      svg.appendChild(z);
    });
    conteneur.appendChild(svg);
  }

  dessiner();
  let minuteur = null;
  let largeur = conteneur.clientWidth;
  const ro = new ResizeObserver(() => {
    if (Math.abs(conteneur.clientWidth - largeur) < 4) return;
    largeur = conteneur.clientWidth;
    clearTimeout(minuteur);
    minuteur = setTimeout(dessiner, 120);
  });
  ro.observe(conteneur);
  return () => { ro.disconnect(); clearTimeout(minuteur); cacherBulle(); };
}

function legendeGravites(parGravite) {
  return `<div class="legende">${GRAVITES.map(g => `<span title="${esc(g.n + ' · ' + g.lib)}"><i class="gfond-${g.n}"></i>${esc(g.nom)}${parGravite ? ` <b>${esc(nf(parGravite[g.n] || 0))}</b>` : ''}</span>`).join('')}</div>`;
}
