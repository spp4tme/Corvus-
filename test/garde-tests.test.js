// Garde-fou de `npm test` (scripts/garde-tests.mjs) : un test ANNULÉ ne doit jamais passer pour un succès.
import { test, describe } from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { fileURLToPath } from 'node:url';
import { cancelledCount, verdict } from '../scripts/garde-tests.mjs';

const run = promisify(execFile);
const here = path.dirname(fileURLToPath(import.meta.url));
const SCRIPT = path.join(here, '..', 'scripts', 'garde-tests.mjs');
const garde = (...cmd) => run(process.execPath, [SCRIPT, ...cmd]).then((r) => ({ code: 0, ...r }), (e) => ({ code: e.code, stdout: e.stdout, stderr: e.stderr }));

describe('lecture du résumé', () => {
  test('format « spec » (ℹ) et TAP (#), avec ou sans couleurs', () => {
    assert.equal(cancelledCount('ℹ tests 24\nℹ pass 24\nℹ cancelled 0\nℹ skipped 0\n'), 0);
    assert.equal(cancelledCount('ℹ tests 24\nℹ cancelled 9\n'), 9);
    assert.equal(cancelledCount('# tests 5\n# cancelled 2\n# skipped 0\n'), 2);
    assert.equal(cancelledCount('\x1b[34mℹ\x1b[39m cancelled 3\n'.replace('\x1b[34mℹ\x1b[39m', 'ℹ')), 3);
    assert.equal(cancelledCount('\x1b[36mℹ cancelled 4\x1b[0m\n'), 4);
  });

  test('résumé absent ou illisible : null (jamais 0 par défaut)', () => {
    for (const out of ['', 'rien', 'ℹ tests 3\nℹ pass 3\n', 'cancelled 0', 'ℹ cancelled x', null, undefined]) assert.equal(cancelledCount(out), null, String(out));
  });

  test('verdict : 0 annulé = on garde le code du lanceur ; annulé > 0 ou résumé absent = échec, même si le lanceur dit 0', () => {
    assert.equal(verdict('ℹ cancelled 0\n', 0).code, 0);
    assert.equal(verdict('ℹ cancelled 0\n', 1).code, 1, 'un vrai échec reste un échec');
    const a = verdict('ℹ pass 15\nℹ cancelled 9\n', 0);
    assert.equal(a.code, 1);
    assert.match(a.message, /9 test\(s\) ANNULÉ/);
    const b = verdict('rien du tout', 0);
    assert.equal(b.code, 1);
    assert.match(b.message, /introuvable/);
  });
});

describe('le script lui-même (processus réel)', () => {
  const fake = (summary, exit = 0) => ['node', '-e', `console.log(${JSON.stringify(summary)}); process.exit(${exit})`];

  test('aucun test annulé : succès, sortie relayée', async () => {
    const r = await garde(...fake('ℹ tests 2\nℹ cancelled 0'));
    assert.equal(r.code, 0);
    assert.match(r.stdout, /cancelled 0/);
  });

  test('DES TESTS ANNULÉS alors que le lanceur répond 0 : le garde-fou ÉCHOUE avec une explication', async () => {
    const r = await garde(...fake('ℹ tests 24\nℹ pass 15\nℹ cancelled 9', 0));
    assert.equal(r.code, 1);
    assert.match(r.stderr, /9 test\(s\) ANNULÉ/);
    assert.match(r.stdout, /cancelled 9/, 'la sortie du lanceur est quand même relayée');
  });

  test('résumé introuvable : échec', async () => {
    const r = await garde(...fake('bonjour', 0));
    assert.equal(r.code, 1);
    assert.match(r.stderr, /introuvable/);
  });

  test('un échec réel du lanceur reste un échec ; commande inconnue et appel sans commande : erreurs claires', async () => {
    assert.equal((await garde(...fake('ℹ cancelled 0', 3))).code, 3);
    const inconnue = await garde('commande-qui-nexiste-pas-xyz');
    assert.equal(inconnue.code, 1);
    assert.match(inconnue.stderr, /impossible à lancer/);
    const sans = await garde();
    assert.equal(sans.code, 2);
  });
});
