// Vue « Conformité » : score de posture de chaque hôte, contrôles en échec avec leurs corrections, historique, exceptions justifiées,
// mises à jour (analyse, application confirmée, sortie en direct) et rapports. Tout texte venu d'un hôte passe par textContent (ou h()), jamais par du balisage construit à la main.
// Les hôtes Windows et « agent seul » sont grisés avec leur raison (le serveur les refuse de toute façon : 409).
import { get, post, put, del, api } from '../api.js';
import { h, replace, formatDate } from '../ui/dom.js';
import { button, busy, badge, segmented, loadingState, emptyState, errorState, toast, toastError, confirmDialog, promptDialog, openDialog, checkbox, input } from '../ui/components.js';
import { state } from '../state.js';

const STATUS = { pass: ['Conforme', 'ok'], fail: ['Non conforme', 'danger'], unverifiable: ['Non vérifiable', 'warn'], na: ['Non applicable', ''], excepted: ['Exception justifiée', 'warn'] };
const SEVERITY = { critical: 'Critique', high: 'Élevée', medium: 'Moyenne', low: 'Faible' };
const REASON = { droits: 'droits insuffisants (sudo -n)', illisible: 'sortie illisible', absent: 'outil absent', erreur: 'erreur', profil: 'hors profil', systeme: 'système non pris en charge', delai: 'délai dépassé' };
const PROFILE = { workstation: 'Poste de travail', server: 'Serveur', pi: 'Raspberry Pi' };
const CATEGORY = { ssh: 'SSH', accounts: 'Comptes', sudo: 'sudo', firewall: 'Pare-feu', services: 'Services', permissions: 'Permissions', updates: 'Mises à jour', time: 'Horloge', logging: 'Journalisation', kernel: 'Noyau et isolation' };
const TERMINAL = new Set(['done', 'failed', 'rolled-back', 'lost', 'cancelled', 'succeeded', 'interrupted']);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const scoreBadge = (s) => (s === null || s === undefined ? badge('—') : badge(`${s}/100`, s >= 75 ? 'ok' : s >= 50 ? 'warn' : 'danger'));
const role = (id) => state.host(id)?.role || 'viewer';
const isAdminOn = (id) => role(id) === 'admin';
const canOperate = (id) => ['admin', 'operator'].includes(role(id));

/** Télécharge un rapport (authentifié par le cookie de session) sous forme de fichier : jamais d'URL à partager. */
async function download(url, name) {
  const res = await api('GET', url, undefined, { raw: true });
  const blob = await res.blob();
  const a = h('a', { href: URL.createObjectURL(blob), download: name });
  document.body.appendChild(a); a.click(); a.remove();
}

export default {
  mount(el) {
    const root = h('div', { class: 'stack' });
    el.appendChild(root);
    if (location.hash.includes('host=')) { const m = /host=([a-z0-9]+)/i.exec(location.hash); if (m) return void showHost(m[1]); }
    showFleet();

    // ---------- Parc ----------
    async function showFleet() {
      replace(root, loadingState('Chargement de la conformité…'));
      try {
        const [posture, updates] = await Promise.all([get('/api/posture/fleet'), get('/api/updates/fleet').catch(() => ({ hosts: [] }))]);
        const up = new Map(updates.hosts.map((x) => [x.hostId, x]));
        const s = posture.summary;
        const auditable = posture.hosts.filter((x) => x.applicable && canOperate(x.hostId));
        replace(root,
          h('h2', { class: 'section-title' }, 'Conformité du parc'),
          h('p', { class: 'dim' }, 'Contrôles en lecture seule, inspirés de bonnes pratiques (ils n\'attestent la conformité à aucun référentiel). Un contrôle « non vérifiable » ou « non applicable » ne pénalise pas le score : il est compté à part.'),
          h('div', { class: 'row' }, h('strong', null, s.average === null ? 'Aucune moyenne' : `Moyenne : ${s.average}/100`), h('span', { class: 'dim' }, `${s.scoredHosts} hôte(s) mesuré(s) sur ${s.hosts} (${s.excludedHosts} hors moyenne)`)),
          h('div', { class: 'row' },
            button({ label: 'Auditer les hôtes auditables', icon: 'search', onClick: (e) => busy(e.currentTarget, () => auditAll(auditable)) }),
            button({ label: 'Rapport du parc (HTML)', variant: 'ghost', icon: 'journal', onClick: () => download('/api/posture/report?format=html', 'corvus-posture-parc.html').catch(toastError) }),
            button({ label: 'JSON', variant: 'ghost', onClick: () => download('/api/posture/report?format=json', 'corvus-posture-parc.json').catch(toastError) })),
          posture.hosts.length ? h('ul', { class: 'list' }, posture.hosts.map((x) => fleetRow(x, up.get(x.hostId)))) : emptyState({ icon: 'server', title: 'Aucun hôte', text: 'Ajoutez un hôte pour auditer sa posture.' }),
          posture.hosts.some((x) => x.failing?.length) ? worst(s) : null);
      } catch (err) { replace(root, errorState(err, showFleet)); }
    }

    function worst(s) {
      if (!s.worstChecks.length) return null;
      return h('section', { class: 'stack' }, h('h3', { class: 'section-title' }, 'Contrôles les plus en échec'),
        h('ul', { class: 'list' }, s.worstChecks.slice(0, 8).map((w) => h('li', { class: 'list-item' }, h('span', { class: 'grow' }, w.id), badge(`${w.hostIds.length} hôte(s)`, 'warn')))));
    }

    function fleetRow(x, u) {
      const disabled = !x.applicable;
      const body = h('span', { class: 'grow' },
        h('div', { class: 'host-name' }, x.name, x.group ? h('span', { class: 'dim' }, ` · ${x.group}`) : null),
        disabled ? h('div', { class: 'dim' }, x.reason) : h('div', { class: 'dim' },
          x.audited ? `Audit du ${formatDate(x.at)} · profil ${PROFILE[x.profile] || x.profile} · couverture ${x.coverage ?? '—'} %` : 'Jamais audité',
          u?.scanned ? ` · ${u.count ?? '?'} mise(s) à jour${u.securityCount ? ` dont ${u.securityCount} de sécurité` : ''}${u.rebootRequired ? ' · redémarrage nécessaire' : ''}` : ''));
      const tail = disabled ? badge('Non applicable') : scoreBadge(x.score);
      if (disabled) return h('li', { class: 'list-item', 'aria-disabled': 'true', style: 'opacity:.55' }, body, tail);
      return h('li', null, h('button', { type: 'button', class: 'list-item clickable list-button', onclick: () => showHost(x.hostId) }, body, tail));
    }

    async function auditAll(list) {
      if (!list.length) { toast('Aucun hôte auditable avec vos droits.', 'info'); return; }
      const r = await post('/api/posture/fleet/audit', { hostIds: list.map((x) => x.hostId) }).catch((err) => { toastError(err); return null; });
      if (r) { toast(`${r.results.filter((x) => x.audit).length} audit(s) terminé(s)`, 'ok'); showFleet(); }
    }

    // ---------- Un hôte ----------
    async function showHost(hostId) {
      replace(root, loadingState('Chargement de l\'hôte…'));
      try {
        const host = state.host(hostId);
        const [p, hist, up] = await Promise.all([get(`/api/hosts/${hostId}/posture`), get(`/api/hosts/${hostId}/posture/history?limit=20`), get(`/api/hosts/${hostId}/updates`).catch(() => null)]);
        const back = button({ label: 'Parc', variant: 'ghost', icon: 'chevronLeft', onClick: showFleet });
        if (!p.applicable) { replace(root, back, h('h2', { class: 'section-title' }, host?.name || 'Hôte'), emptyState({ icon: 'shield', title: 'Non applicable', text: p.reason })); return; }
        const a = p.audit;
        const list = h('div', { class: 'stack' });
        let sev = 'all'; let only = 'issues';
        const draw = () => replace(list, ...(a ? results(a, hostId, sev, only, showHost) : [emptyState({ icon: 'search', title: 'Jamais audité', text: 'Lancez un audit pour voir le score de cet hôte.' })]));
        replace(root, back,
          h('h2', { class: 'section-title' }, host?.name || 'Hôte'),
          h('div', { class: 'row' }, a ? scoreBadge(a.score) : null, h('span', { class: 'dim' }, a ? `Audit du ${formatDate(a.at)} · couverture ${a.coverage ?? '—'} % · ${a.counts.pass} conforme(s), ${a.counts.fail} non conforme(s), ${a.counts.unverifiable} non vérifiable(s), ${a.counts.na} non applicable(s), ${a.counts.excepted} exception(s)` : 'Aucun audit')),
          h('div', { class: 'row' },
            canOperate(hostId) ? button({ label: 'Auditer maintenant', icon: 'search', onClick: (e) => busy(e.currentTarget, async () => { await post(`/api/hosts/${hostId}/posture/audit`); showHost(hostId); }).catch(toastError) }) : null,
            isAdminOn(hostId) ? button({ label: `Profil : ${PROFILE[p.profile]}`, variant: 'ghost', onClick: () => chooseProfile(hostId, p.profile) }) : h('span', { class: 'dim' }, `Profil : ${PROFILE[p.profile]}`),
            button({ label: 'Rapport (HTML)', variant: 'ghost', icon: 'journal', onClick: () => download(`/api/hosts/${hostId}/posture/report?format=html`, `corvus-posture-${host?.name || hostId}.html`).catch(toastError) }),
            button({ label: 'JSON', variant: 'ghost', onClick: () => download(`/api/hosts/${hostId}/posture/report?format=json`, `corvus-posture-${host?.name || hostId}.json`).catch(toastError) })),
          history(hist.history),
          a ? h('div', { class: 'row' }, segmented([{ value: 'all', label: 'Toutes gravités' }, { value: 'critical', label: 'Critique' }, { value: 'high', label: 'Élevée' }, { value: 'medium', label: 'Moyenne' }, { value: 'low', label: 'Faible' }], sev, (v) => { sev = v; draw(); }, { label: 'Filtrer par gravité' }),
            segmented([{ value: 'issues', label: 'À traiter' }, { value: 'all', label: 'Tout' }], only, (v) => { only = v; draw(); }, { label: 'Filtrer par état' })) : null,
          list, updatesBlock(hostId, up), p.exceptions.length ? exceptions(hostId, p.exceptions) : null);
        draw();
      } catch (err) { replace(root, errorState(err, () => showHost(hostId))); }
    }

    function history(items) {
      if (!items.length) return null;
      return h('details', null, h('summary', null, `Historique (${items.length} audit(s))`),
        h('ul', { class: 'list' }, items.map((i, k) => h('li', { class: 'list-item' }, h('span', { class: 'grow' }, formatDate(i.at), h('span', { class: 'dim' }, ` · ${PROFILE[i.profile] || i.profile}`)),
          k < items.length - 1 && Number.isInteger(i.score) && Number.isInteger(items[k + 1].score) ? h('span', { class: 'dim' }, `${i.score - items[k + 1].score >= 0 ? '+' : ''}${i.score - items[k + 1].score} `) : null, scoreBadge(i.score)))));
    }

    async function chooseProfile(hostId, current) {
      const r = await promptDialog({ title: 'Profil de l\'hôte', label: 'workstation, server ou pi', value: current, validate: (v) => (PROFILE[v] ? null : 'Profil inconnu') });
      if (!r) return;
      try { await put(`/api/hosts/${hostId}/posture/profile`, { profile: r }); showHost(hostId); } catch (err) { toastError(err); }
    }

    function results(a, hostId, sev, only, refresh) {
      const rows = a.results.filter((r) => (sev === 'all' || r.severity === sev) && (only === 'all' || ['fail', 'unverifiable', 'excepted'].includes(r.status)));
      if (!rows.length) return [emptyState({ icon: 'shield', title: 'Rien à traiter', text: 'Aucun contrôle ne correspond à ce filtre.' })];
      const groups = new Map();
      for (const r of rows) groups.set(r.category, [...(groups.get(r.category) || []), r]);
      return [...groups.entries()].map(([cat, items]) => h('section', { class: 'stack' }, h('h3', { class: 'section-title' }, CATEGORY[cat] || cat),
        h('ul', { class: 'list' }, items.map((r) => resultRow(r, hostId, refresh)))));
    }

    function resultRow(r, hostId, refresh) {
      const [label, kind] = STATUS[r.status] || [r.status, ''];
      return h('li', { class: 'list-item', style: 'display:block' },
        h('div', { class: 'row' }, h('strong', { class: 'grow' }, r.title), r.severity ? badge(SEVERITY[r.severity], r.severity === 'critical' || r.severity === 'high' ? 'danger' : 'warn') : null, badge(label, kind)),
        h('div', { class: 'dim' }, r.detail, r.reason ? ` (${REASON[r.reason] || r.reason})` : ''),
        r.evidence?.length ? h('ul', null, r.evidence.map((e) => h('li', { class: 'mono' }, e))) : null,
        r.justification ? h('div', { class: 'dim' }, `Justification : ${r.justification}`) : null,
        h('details', null, h('summary', null, 'Pourquoi et comment corriger'), h('p', null, r.why), h('p', null, r.how)),
        h('div', { class: 'row' },
          r.status === 'fail' && r.remediation && isAdminOn(hostId) ? button({ label: 'Corriger…', icon: 'play', onClick: () => fix(hostId, r, refresh) }) : null,
          r.status === 'fail' && isAdminOn(hostId) ? button({ label: 'Écarter (justifier)…', variant: 'ghost', onClick: () => except(hostId, r, refresh) }) : null,
          r.status === 'excepted' && isAdminOn(hostId) ? button({ label: 'Retirer l\'exception', variant: 'ghost', onClick: async () => { try { await del(`/api/hosts/${hostId}/posture/exceptions/${r.id}`); refresh(hostId); } catch (err) { toastError(err); } } }) : null));
    }

    async function except(hostId, r, refresh) {
      const text = await promptDialog({ title: 'Écarter ce contrôle', label: 'Justification (10 caractères au moins, visible dans les rapports)', hint: r.title, validate: (v) => (v.trim().length >= 10 ? null : 'Justification trop courte') });
      if (!text) return;
      try { await put(`/api/hosts/${hostId}/posture/exceptions`, { checkId: r.id, justification: text }); refresh(hostId); } catch (err) { toastError(err); }
    }

    function exceptions(hostId, list) {
      return h('details', null, h('summary', null, `Exceptions (${list.length})`), h('ul', { class: 'list' }, list.map((e) => h('li', { class: 'list-item', style: 'display:block' }, h('strong', null, e.checkId), ` — ${e.scope === 'all' ? 'tous les hôtes' : 'cet hôte'}`, h('div', { class: 'dim' }, e.justification)))));
    }

    // ---------- Correction guidée ----------
    async function fix(hostId, r, refresh) {
      let plan;
      try { plan = (await get(`/api/hosts/${hostId}/posture/fix/${r.id}`)).plan; } catch (err) { toastError(err); return; }
      const typed = input({ 'aria-label': 'Nom de l\'hôte', placeholder: plan.confirmName, autocomplete: 'off' });
      const go = button({ label: 'Appliquer la correction', icon: 'play', onClick: async () => {
        if (typed.value !== plan.confirmName) { toastError(new Error(`Retapez exactement « ${plan.confirmName} »`)); return; }
        dlg.close();
        try { const r2 = await post(`/api/hosts/${hostId}/posture/fix/${r.id}`, { confirm: true, hostName: typed.value }); await follow(hostId, r2.fixId, plan); refresh(hostId); } catch (err) { toastError(err); }
      } });
      const dlg = openDialog({ title: plan.title, wide: true, actions: [go], body: h('div', { class: 'stack' },
        plan.cutsAccess ? h('p', { class: 'dim' }, `Cette correction peut COUPER votre accès. Corvus pose d'abord un filet sur l'hôte : si l'accès ne revient pas, la configuration est restaurée automatiquement au bout de ${plan.timerSec} s.`) : h('p', { class: 'dim' }, 'Cette correction modifie la configuration de l\'hôte.'),
        h('p', { class: 'dim' }, `Pour annuler : ${plan.undo}`),
        h('details', null, h('summary', null, 'Commandes exécutées'), plan.steps.map((s) => h('div', null, h('strong', null, s.name), h('pre', { class: 'mono' }, s.run)))),
        h('label', null, `Pour confirmer, retapez le nom de l'hôte : ${plan.confirmName}`), typed) });
    }

    async function follow(hostId, fixId, plan) {
      const msg = h('p', null, 'Correction en cours…');
      const dlg = openDialog({ title: plan.title, body: msg, actions: [] });
      for (let i = 0; i < 400; i += 1) {
        await sleep(1500);
        let v;
        try { v = (await get(`/api/hosts/${hostId}/posture/fixes/${fixId}`)).fix; } catch { msg.textContent = 'Suivi interrompu (l\'hôte ne répond plus ?). La minuterie de l\'hôte rétablit l\'accès si besoin.'; continue; }
        msg.textContent = `${{ running: 'En cours…', verifying: 'Vérification de l\'accès par une nouvelle connexion…', waiting: 'Accès perdu : attente du retour arrière automatique…', done: 'Terminé.', failed: 'Échec.', 'rolled-back': 'Accès coupé : configuration restaurée automatiquement.', lost: 'ATTENTION : l\'hôte ne répond plus.' }[v.status] || v.status} ${v.message || ''}`;
        if (TERMINAL.has(v.status)) break;
      }
      dlg.close();
    }

    // ---------- Mises à jour ----------
    function updatesBlock(hostId, up) {
      const last = up?.last;
      const box = h('section', { class: 'stack' }, h('h3', { class: 'section-title' }, 'Mises à jour'));
      const out = h('pre', { class: 'mono', hidden: true, style: 'max-height:260px;overflow:auto' });
      const status = h('p', { class: 'dim' });
      box.append(status);
      const info = !last ? 'Pas encore analysé.' : last.status !== 'ok' ? `Non vérifiable : ${last.detail}` : `${last.manager} : ${last.count} mise(s) à jour${last.securityCount !== null && last.securityCount !== undefined ? ` dont ${last.securityCount} de sécurité` : ''} · redémarrage ${last.rebootRequired === null ? 'non détecté' : last.rebootRequired ? 'NÉCESSAIRE (jamais automatique)' : 'inutile'} · analysé le ${formatDate(last.at)}`;
      status.textContent = info;
      if (up && !up.inWindow) status.textContent += ' · hors de la fenêtre de maintenance';
      if (canOperate(hostId)) {
        box.append(h('div', { class: 'row' },
          button({ label: 'Analyser', icon: 'search', onClick: (e) => busy(e.currentTarget, async () => { await post(`/api/hosts/${hostId}/updates/scan`); showHost(hostId); }).catch(toastError) }),
          last?.status === 'ok' && last.canApply && last.count ? button({ label: 'Appliquer les mises à jour…', icon: 'play', onClick: () => applyUpdates(hostId, last, out, status) }) : null,
          state.isAdmin ? button({ label: 'Fenêtre de maintenance…', variant: 'ghost', onClick: setWindow }) : null));
        if (last?.status === 'ok' && !last.canApply) box.append(h('p', { class: 'dim' }, 'Ni root ni « sudo -n » : Corvus ne demande ni ne mémorise jamais de mot de passe sudo.'));
      }
      if (last?.pending?.length) box.append(h('details', null, h('summary', null, `${last.pending.length} paquet(s) en attente`), h('ul', { class: 'list' }, last.pending.slice(0, 100).map((p) => h('li', { class: 'list-item' }, h('span', { class: 'grow mono' }, p.name), h('span', { class: 'dim mono' }, `${p.from ? `${p.from} → ` : ''}${p.to}`), p.security ? badge('sécurité', 'danger') : null)))));
      box.append(out);
      return box;
    }

    async function setWindow() {
      const v = await promptDialog({ title: 'Fenêtre de maintenance', label: 'HH:MM-HH:MM (heure UTC), vide = aucune', value: '', hint: 'Hors fenêtre, appliquer des mises à jour est refusé (sauf dérogation d\'un administrateur).' });
      if (v === null || v === undefined) return;
      const m = /^(\d\d:\d\d)-(\d\d:\d\d)$/.exec(v.trim());
      if (v.trim() && !m) { toastError(new Error('Format attendu : 02:00-04:00')); return; }
      try { await put('/api/updates/window', { window: m ? { from: m[1], to: m[2], tz: 'UTC' } : null }); toast('Fenêtre enregistrée', 'ok'); } catch (err) { toastError(err); }
    }

    async function applyUpdates(hostId, last, out, status) {
      const host = state.host(hostId);
      const sec = checkbox('Correctifs de sécurité seulement', { disabled: !last.securityOnly && last.manager !== 'dnf' && last.manager !== 'zypper' });
      const ok = await new Promise((resolve) => {
        const dlg = openDialog({ title: `Mettre à jour ${host?.name || ''}`, body: h('div', { class: 'stack' },
          h('p', null, `${last.count} mise(s) à jour via ${last.manager}. Cela modifie l'hôte. Corvus ne redémarre jamais seul.`), sec,
          h('p', { class: 'dim' }, 'Annuler : prend effet entre deux transactions du gestionnaire de paquets, jamais au milieu.')),
        actions: [button({ label: 'Appliquer', icon: 'play', onClick: () => { dlg.close(); resolve(true); } })], onClose: () => resolve(false) });
      });
      if (!ok) return;
      try {
        const r = await post(`/api/hosts/${hostId}/updates/apply`, { confirm: true, securityOnly: !!sec.input.checked });
        const runId = r.runs[0].runId;
        out.hidden = false; out.textContent = '';
        const cancel = button({ label: 'Annuler (entre deux transactions)', variant: 'ghost', onClick: () => post(`/api/updates/runs/${runId}/cancel`).then(() => toast('Annulation demandée', 'info')).catch(toastError) });
        status.after(cancel);
        let since = 0;
        for (let i = 0; i < 2400; i += 1) {
          const { run } = await get(`/api/updates/runs/${runId}?since=${since}`);
          out.textContent += run.output; since = run.next; out.scrollTop = out.scrollHeight;
          if (run.status !== 'running') { cancel.remove(); status.textContent = `${run.status === 'done' ? 'Terminé' : run.status} : ${run.message || ''}`; break; }
          await sleep(1000);
        }
      } catch (err) { toastError(err); }
    }
  },
};
