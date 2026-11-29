// Rapports de posture : un objet JSON (liste blanche de champs, sans secret) et une page HTML AUTONOME et imprimable. Module PUR.
//
// La page HTML : aucun script, aucune ressource externe (ni image, ni police, ni feuille de style distante, ni lien sortant) ; une politique CSP stricte
// en méta ; TOUT texte venu d'un hôte (détails, preuves, justifications, noms) est échappé. Les rapports ne contiennent ni adresse, ni compte, ni secret :
// seulement le nom d'affichage de l'hôte, ses verdicts courts et ses exceptions justifiées.
import { clean } from './engine.js';
import { grade } from './score.js';

const STATUS_LABEL = { pass: 'Conforme', fail: 'Non conforme', unverifiable: 'Non vérifiable', na: 'Non applicable', excepted: 'Exception justifiée' };
const SEVERITY_LABEL = { critical: 'Critique', high: 'Élevée', medium: 'Moyenne', low: 'Faible' };
const REASON_LABEL = { droits: 'droits insuffisants', illisible: 'sortie illisible', absent: 'outil absent', erreur: 'erreur', profil: 'hors profil', systeme: 'système non pris en charge', delai: 'délai dépassé' };
const MAX_RESULTS = 60;
const MAX_HOSTS = 200;

export const escapeHtml = (v) => String(v ?? '').replace(/[&<>"'`]/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;', '`': '&#96;' }[c]));
const iso = (ms) => (Number.isFinite(ms) ? new Date(ms).toISOString().replace('T', ' ').slice(0, 16) + ' UTC' : '—');
const txt = (v, n = 300) => clean(v, n);

function resultView(r) {
  return {
    id: txt(r.id, 60), category: txt(r.category || '', 30), title: txt(r.title || r.id, 160), severity: SEVERITY_LABEL[r.severity] ? r.severity : null,
    status: STATUS_LABEL[r.status] ? r.status : 'unverifiable', reason: REASON_LABEL[r.reason] ? r.reason : null, detail: txt(r.detail, 300),
    evidence: (Array.isArray(r.evidence) ? r.evidence : []).slice(0, 25).map((e) => txt(e, 200)),
    ...(r.justification ? { justification: txt(r.justification, 500) } : {}), how: txt(r.how || '', 400),
  };
}

/** Rapport d'un hôte. `audit` = vue d'un audit (service.js), `updates` = dernière analyse (updates.js) ou null. */
export function hostReport({ host, audit, updates = null, exceptions = [], now = Date.now(), version = '0' }) {
  const results = (audit?.results || []).slice(0, MAX_RESULTS).map(resultView);
  return {
    kind: 'host', generatedAt: now, corvusVersion: txt(version, 20), host: { name: txt(host.name, 64), group: txt(host.group || '', 64) },
    audit: audit ? { at: audit.at, profile: txt(audit.profile, 20), score: audit.score, grade: grade(audit.score), coverage: audit.coverage, counts: audit.counts, os: txt(audit.context?.os?.name || '', 80), results } : null,
    updates: updates && updates.status === 'ok' ? { at: updates.at, manager: txt(updates.manager, 20), count: updates.count, securityCount: updates.securityCount, rebootRequired: updates.rebootRequired, lastUpdate: updates.lastUpdate } : (updates ? { at: updates.at, status: 'unverifiable', detail: txt(updates.detail, 200) } : null),
    exceptions: exceptions.slice(0, 100).map((e) => ({ checkId: txt(e.checkId, 60), justification: txt(e.justification, 500), scope: e.scope === 'all' ? 'all' : 'host' })),
  };
}

/** Rapport de parc : un résumé et une ligne par hôte (les hôtes non auditables sont listés avec leur raison, hors moyenne). */
export function fleetReport({ fleet, exceptions = [], now = Date.now(), version = '0' }) {
  return {
    kind: 'fleet', generatedAt: now, corvusVersion: txt(version, 20),
    summary: { average: fleet.summary.average, hosts: fleet.summary.hosts, scoredHosts: fleet.summary.scoredHosts, excludedHosts: fleet.summary.excludedHosts, worstChecks: fleet.summary.worstChecks.slice(0, 15).map((w) => ({ id: txt(w.id, 60), hosts: w.hostIds.length })) },
    hosts: fleet.hosts.slice(0, MAX_HOSTS).map((h) => ({
      name: txt(h.name, 64), group: txt(h.group || '', 64), applicable: !!h.applicable, reason: h.reason ? txt(h.reason, 200) : null, audited: !!h.audited, at: h.at ?? null,
      profile: h.profile ? txt(h.profile, 20) : null, score: h.score ?? null, grade: grade(h.score), coverage: h.coverage ?? null, counts: h.counts || null, failing: (h.failing || []).slice(0, 40).map((id) => txt(id, 60)),
    })),
    exceptions: exceptions.slice(0, 100).map((e) => ({ checkId: txt(e.checkId, 60), justification: txt(e.justification, 500), scope: e.scope === 'all' ? 'all' : 'host', host: e.host ? txt(e.host, 64) : null })),
  };
}

export const renderJson = (report) => `${JSON.stringify(report, null, 2)}\n`;

const CSS = 'body{font:14px/1.45 system-ui,Segoe UI,Arial,sans-serif;color:#111;background:#fff;margin:24px auto;max-width:960px;padding:0 16px}h1{font-size:22px;margin:0 0 4px}h2{font-size:16px;margin:24px 0 8px;border-bottom:1px solid #ccc;padding-bottom:4px}.meta{color:#555;font-size:12px}.score{font-size:40px;font-weight:700}table{border-collapse:collapse;width:100%;margin:8px 0}th,td{border:1px solid #ccc;padding:5px 8px;text-align:left;vertical-align:top;font-size:13px}th{background:#f2f2f2}.pass{color:#0a6b2d}.fail{color:#b00020;font-weight:600}.unverifiable,.na{color:#555}.excepted{color:#7a4b00}.note{background:#f7f7f7;border:1px solid #ddd;padding:8px;margin:8px 0;font-size:12px}ul{margin:4px 0;padding-left:18px}@media print{body{margin:0;max-width:none}h2{break-after:avoid}tr{break-inside:avoid}}';

const statusCell = (s) => `<span class="${escapeHtml(s)}">${escapeHtml(STATUS_LABEL[s] || s)}</span>`;
const counts = (c) => (c ? `${c.pass} conforme(s), ${c.fail} non conforme(s), ${c.unverifiable} non vérifiable(s), ${c.na} non applicable(s), ${c.excepted} exception(s)` : '—');

function exceptionsHtml(list) {
  if (!list.length) return '<p>Aucune exception.</p>';
  return `<table><tr><th>Contrôle</th><th>Portée</th><th>Justification</th></tr>${list.map((e) => `<tr><td>${escapeHtml(e.checkId)}</td><td>${e.scope === 'all' ? 'tous les hôtes' : (e.host ? escapeHtml(e.host) : 'cet hôte')}</td><td>${escapeHtml(e.justification)}</td></tr>`).join('')}</table>`;
}

function shell(title, body, report) {
  return `<!doctype html>\n<html lang="fr"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">`
    + `<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">`
    + `<meta name="referrer" content="no-referrer"><title>${escapeHtml(title)}</title><style>${CSS}</style></head><body>`
    + `<h1>${escapeHtml(title)}</h1><div class="meta">Généré le ${escapeHtml(iso(report.generatedAt))} par Corvus ${escapeHtml(report.corvusVersion)}. Contrôles inspirés de bonnes pratiques : ce rapport n'atteste la conformité à aucun référentiel.</div>`
    + `${body}<div class="note">Les contrôles « non vérifiables » (droits insuffisants, outil absent) et « non applicables » ne pénalisent pas le score mais sont comptés ci-dessus : un score élevé avec peu de contrôles vérifiés est à lire avec prudence. Les exceptions sont des choix justifiés par un administrateur.</div></body></html>\n`;
}

function hostHtml(r) {
  const a = r.audit;
  let body = '';
  if (!a) body += '<p>Aucun audit de posture n\'a encore été réalisé pour cet hôte.</p>';
  else {
    body += `<h2>Résultat</h2><div><span class="score">${escapeHtml(a.score ?? '—')}</span> / 100 — note ${escapeHtml(a.grade)} — couverture ${escapeHtml(a.coverage ?? '—')} %</div>`
      + `<p class="meta">Profil « ${escapeHtml(a.profile)} »${a.os ? `, système ${escapeHtml(a.os)}` : ''}, audit du ${escapeHtml(iso(a.at))}. ${escapeHtml(counts(a.counts))}.</p>`;
    body += `<h2>Contrôles</h2><table><tr><th>Contrôle</th><th>Gravité</th><th>Verdict</th><th>Détail</th></tr>${a.results.map((x) => `<tr><td>${escapeHtml(x.title)}<br><span class="meta">${escapeHtml(x.id)}</span></td><td>${escapeHtml(SEVERITY_LABEL[x.severity] || '—')}</td><td>${statusCell(x.status)}${x.reason ? `<br><span class="meta">${escapeHtml(REASON_LABEL[x.reason])}</span>` : ''}</td><td>${escapeHtml(x.detail)}${x.evidence.length ? `<ul>${x.evidence.map((e) => `<li>${escapeHtml(e)}</li>`).join('')}</ul>` : ''}${x.status === 'fail' && x.how ? `<br><span class="meta">À faire : ${escapeHtml(x.how)}</span>` : ''}${x.justification ? `<br><span class="excepted">Justification : ${escapeHtml(x.justification)}</span>` : ''}</td></tr>`).join('')}</table>`;
  }
  if (r.updates) {
    const u = r.updates;
    body += `<h2>Mises à jour</h2>${u.status === 'unverifiable' ? `<p>Non vérifiable : ${escapeHtml(u.detail)}</p>` : `<p>${escapeHtml(u.manager)} : ${escapeHtml(u.count)} mise(s) à jour en attente${u.securityCount !== null && u.securityCount !== undefined ? ` dont ${escapeHtml(u.securityCount)} de sécurité` : ''}. Redémarrage ${u.rebootRequired === null ? 'non détecté' : u.rebootRequired ? 'nécessaire' : 'inutile'}. Dernière mise à jour : ${escapeHtml(iso(u.lastUpdate))}. Analyse du ${escapeHtml(iso(u.at))}.</p>`}`;
  }
  body += `<h2>Exceptions justifiées</h2>${exceptionsHtml(r.exceptions)}`;
  return shell(`Posture de ${r.host.name}`, body, r);
}

function fleetHtml(r) {
  const s = r.summary;
  let body = `<h2>Parc</h2><div><span class="score">${escapeHtml(s.average ?? '—')}</span> / 100 de moyenne sur ${escapeHtml(s.scoredHosts)} hôte(s) mesuré(s) (${escapeHtml(s.hosts)} au total, ${escapeHtml(s.excludedHosts)} exclu(s) de la moyenne : Windows, « agent seul », jamais audités ou rien de mesurable).</div>`;
  body += `<table><tr><th>Hôte</th><th>Groupe</th><th>Score</th><th>Couverture</th><th>Dernier audit</th><th>Contrôles</th></tr>${r.hosts.map((h) => `<tr><td>${escapeHtml(h.name)}</td><td>${escapeHtml(h.group)}</td><td>${h.applicable ? escapeHtml(h.score ?? '—') : '—'}${h.applicable && h.score !== null ? ` (${escapeHtml(h.grade)})` : ''}</td><td>${h.coverage === null ? '—' : `${escapeHtml(h.coverage)} %`}</td><td>${h.applicable ? escapeHtml(iso(h.at)) : '—'}</td><td>${h.applicable ? (h.audited ? escapeHtml(counts(h.counts)) : 'jamais audité') : `Non applicable : ${escapeHtml(h.reason)}`}${h.failing.length ? `<br><span class="fail">Échecs : ${escapeHtml(h.failing.join(', '))}</span>` : ''}</td></tr>`).join('')}</table>`;
  if (s.worstChecks.length) body += `<h2>Contrôles les plus en échec</h2><table><tr><th>Contrôle</th><th>Hôtes concernés</th></tr>${s.worstChecks.map((w) => `<tr><td>${escapeHtml(w.id)}</td><td>${escapeHtml(w.hosts)}</td></tr>`).join('')}</table>`;
  body += `<h2>Exceptions justifiées</h2>${exceptionsHtml(r.exceptions)}`;
  return shell('Posture du parc', body, r);
}

export const renderHtml = (report) => (report.kind === 'fleet' ? fleetHtml(report) : hostHtml(report));
