#!/usr/bin/env node
// Garde-fou de `npm test` : exécute la commande de test donnée en arguments, relaie sa sortie telle quelle, puis lit le résumé et ÉCHOUE si des tests ont
// été ANNULÉS (« cancelled » différent de 0) ou si le résumé est introuvable.
//
// Pourquoi : Node annule un test (sans le marquer « échoué ») quand sa boucle d'événements se vide pendant qu'il attend une promesse
// (« Promise resolution is still pending but the event loop has already resolved »). Le code de sortie peut alors rester 0 alors que des
// tests entiers (ici : toute la suite de bout en bout de l'exécuteur de playbooks) n'ont jamais tourné. Un test qui ne tourne pas ne doit
// JAMAIS passer pour un test réussi.
//
// Usage : node scripts/garde-tests.mjs node --test --test-concurrency=1 test/a.test.js test/b.test.js
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawn } from 'node:child_process';

/** Extrait le nombre de tests annulés d'une sortie « spec » (« ℹ cancelled N ») ou TAP (« # cancelled N »). null = résumé introuvable. */
export function cancelledCount(output) {
  const m = /^(?:ℹ|#)\s+cancelled\s+(\d+)\s*$/m.exec(String(output).replace(/\x1b\[[0-9;]*m/g, ''));
  return m ? Number(m[1]) : null;
}

export function verdict(output, exitCode) {
  const n = cancelledCount(output);
  if (n === null) return { code: exitCode || 1, message: 'garde-tests : résumé des tests introuvable (« cancelled N » absent) : impossible de garantir qu\'aucun test n\'a été annulé.' };
  if (n !== 0) return { code: 1, message: `garde-tests : ${n} test(s) ANNULÉ(S) (« cancelled ${n} »). Ils n'ont pas tourné : cherchez « Promise resolution is still pending » dans la sortie.` };
  return { code: exitCode, message: null };
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const [cmd, ...args] = process.argv.slice(2);
  if (!cmd) { console.error('Usage : node scripts/garde-tests.mjs <commande> [arguments…]'); process.exit(2); }
  const child = spawn(cmd === 'node' ? process.execPath : cmd, args, { stdio: ['inherit', 'pipe', 'pipe'], env: process.env });
  let out = '';
  child.stdout.on('data', (d) => { out += d; process.stdout.write(d); });
  child.stderr.on('data', (d) => { out += d; process.stderr.write(d); });
  child.on('error', (err) => { console.error(`garde-tests : commande impossible à lancer : ${err.message}`); process.exit(1); });
  child.on('close', (code) => {
    const v = verdict(out, code ?? 1);
    if (v.message) console.error(`\n${v.message}`);
    process.exit(v.code);
  });
}
