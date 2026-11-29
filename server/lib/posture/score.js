// Score de posture. Module PUR (aucune E/S) : score pondéré, exceptions, différence entre deux audits, comparaison de parc.
//
// Règle centrale : « non applicable », « non vérifiable » et « exception justifiée » ne PÉNALISENT jamais — mais ils sont comptés et
// montrés, pour qu'un score de 100 obtenu en ne vérifiant presque rien ne passe pas pour une bonne santé (`coverage`).
import { STATUS, SEVERITY_WEIGHT } from './engine.js';

export const EXCEPTED = 'excepted';
export const ALL_STATUS = Object.freeze([STATUS.PASS, STATUS.FAIL, STATUS.UNVERIFIABLE, STATUS.NA, EXCEPTED]);

/**
 * Applique les exceptions (checkId → justification) : seul un ÉCHEC devient « excepted » ; un contrôle conforme reste conforme.
 * Le résultat d'origine est conservé (`was`) pour que les rapports montrent ce qui a été écarté, et pourquoi.
 */
export function applyExceptions(results, exceptions = new Map()) {
  return results.map((r) => {
    const ex = exceptions.get(r.id);
    return ex && r.status === STATUS.FAIL ? { ...r, status: EXCEPTED, was: STATUS.FAIL, justification: ex } : r;
  });
}

/** Compteurs par statut + score 0-100 (null s'il n'y a rien de mesurable) + couverture (part des contrôles applicables réellement mesurés). */
export function computeScore(results, severityOf) {
  const counts = Object.fromEntries(ALL_STATUS.map((s) => [s, 0]));
  let good = 0; let total = 0;
  for (const r of results) {
    if (!(r.status in counts)) continue;
    counts[r.status] += 1;
    if (r.status !== STATUS.PASS && r.status !== STATUS.FAIL) continue;
    const w = SEVERITY_WEIGHT[severityOf(r)] ?? 1;
    total += w;
    if (r.status === STATUS.PASS) good += w;
  }
  const applicable = counts.pass + counts.fail + counts.unverifiable + counts.excepted;
  const measured = counts.pass + counts.fail;
  return {
    score: total ? Math.round((good / total) * 100) : null,
    counts,
    coverage: applicable ? Math.round((measured / applicable) * 100) : null,
  };
}

export const grade = (score) => (score === null || score === undefined ? '—' : score >= 90 ? 'A' : score >= 75 ? 'B' : score >= 60 ? 'C' : score >= 40 ? 'D' : 'E');

/** Différence entre deux audits d'un même hôte : régressions, corrections, autres changements. */
export function diffAudits(before, after) {
  const was = new Map((before || []).map((r) => [r.id, r.status]));
  const out = { regressed: [], fixed: [], changed: [], added: [] };
  for (const r of after || []) {
    if (!was.has(r.id)) { out.added.push({ id: r.id, to: r.status }); continue; }
    const from = was.get(r.id);
    if (from === r.status) continue;
    if (from === STATUS.PASS && r.status === STATUS.FAIL) out.regressed.push({ id: r.id, from, to: r.status });
    else if (from === STATUS.FAIL && r.status === STATUS.PASS) out.fixed.push({ id: r.id, from, to: r.status });
    else out.changed.push({ id: r.id, from, to: r.status });
  }
  return out;
}

/**
 * Comparaison de parc : `entries` = [{ hostId, name, score, counts, results }]. Un hôte sans score (non applicable, jamais audité,
 * rien de mesurable) n'entre JAMAIS dans la moyenne. Rend aussi, par contrôle, les hôtes en échec (vue « quel contrôle échoue où »).
 */
export function compareFleet(entries) {
  const scored = entries.filter((e) => Number.isInteger(e.score));
  const average = scored.length ? Math.round(scored.reduce((a, e) => a + e.score, 0) / scored.length) : null;
  const byCheck = new Map();
  for (const e of entries) for (const r of e.results || []) {
    if (r.status !== STATUS.FAIL) continue;
    byCheck.set(r.id, [...(byCheck.get(r.id) || []), e.hostId]);
  }
  return {
    average, hosts: entries.length, scoredHosts: scored.length, excludedHosts: entries.length - scored.length,
    worstChecks: [...byCheck.entries()].map(([id, hostIds]) => ({ id, hostIds })).sort((a, b) => b.hostIds.length - a.hostIds.length || a.id.localeCompare(b.id)).slice(0, 15),
  };
}
