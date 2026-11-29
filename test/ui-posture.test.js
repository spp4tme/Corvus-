// Interface « Conformité » dans un vrai navigateur : parc, hôtes non applicables grisés avec leur raison, détail d'un hôte, filtre de gravité,
// contenu hostile d'un hôte affiché comme TEXTE, droits (un lecteur ne voit ni « Corriger », ni « Auditer »), exceptions justifiées.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { chromium } from 'playwright-core';
import { startCorvus, freshCode, makeUser } from './helpers/corvus.js';
import { fakeHost, debianGood, K } from './helpers/posture-host.js';

let env; let browser; let linux; let win; let solo; let ctx;

async function launch() {
  const channels = process.env.CORVUS_TEST_BROWSER ? [process.env.CORVUS_TEST_BROWSER] : ['msedge', 'chrome', 'chromium'];
  for (const channel of channels) { try { return await chromium.launch({ channel, headless: true }); } catch { /* suivant */ } }
  try { return await chromium.launch({ headless: true }); } catch { return null; }
}
async function login(page, user) {
  await page.goto(env.base);
  await page.getByLabel('Identifiant').fill(user.username);
  await page.getByLabel('Mot de passe', { exact: true }).fill(user.password);
  await page.getByLabel('Code à 6 chiffres').fill(freshCode(env.corvus, user));
  await page.getByRole('button', { name: 'Se connecter', exact: true }).click();
  await page.locator('.host-card').first().waitFor();
}
const newPage = async () => {
  const page = await (await browser.newContext({ viewport: { width: 1200, height: 1000 } })).newPage();
  const errors = [];
  page.on('pageerror', (e) => errors.push(String(e)));
  return { page, errors };
};

before(async () => {
  env = await startCorvus({ rateBackupPerMin: 1000 });
  ctx = env.corvus.ctx;
  const { hosts } = ctx;
  linux = hosts.create({ name: 'Serveur Linux', hostname: '127.0.0.1', port: 22, username: 'u', authType: 'password', password: 'p' });
  win = hosts.create({ name: 'Poste Windows', hostname: '127.0.0.1', port: 22, username: 'u', authType: 'password', password: 'p', os: 'windows' });
  solo = hosts.create({ name: 'PC agent seul', authType: 'none' });
  const f = debianGood();
  f[K(['sudo', '-n', 'sshd', '-T'])] = ['permitrootlogin yes\npasswordauthentication no\npermitemptypasswords no\nx11forwarding no\nmaxauthtries 4\nciphers aes256-gcm@openssh.com\nmacs hmac-sha2-512-etm@openssh.com\nkexalgorithms curve25519-sha256\n', 0];
  f[K(['ss', '-tulnH'])] = ['<b>gras</b> LISTEN 0 128 0.0.0.0:6379 0.0.0.0:*\n', 0];
  ctx.posture.execFor = () => fakeHost(f, { sudo: true });
  await ctx.posture.audit(linux, {});
  browser = await launch();
});
after(async () => { await browser?.close(); await env?.close(); });

test('Conformité : parc, non applicables grisés avec raison, détail, filtre de gravité, contenu hostile affiché comme TEXTE', async (t) => {
  if (!browser) return t.skip('aucun navigateur Chromium/Edge disponible');
  const { page, errors } = await newPage();
  await login(page, env.admin);
  await page.goto(`${env.base}/#/posture`);
  await page.getByText('Conformité du parc').waitFor();
  await page.getByText('Hôte Windows', { exact: false }).first().waitFor();
  await page.getByText('agent seul', { exact: false }).first().waitFor();
  assert.equal(await page.locator('li[aria-disabled="true"]').count(), 2, 'Windows et agent seul sont grisés');
  assert.equal(await page.locator('li[aria-disabled="true"] button').count(), 0, 'et ne mènent nulle part');

  await page.locator('button.list-item', { hasText: 'Serveur Linux' }).click();
  await page.getByText('Connexion SSH directe en root').waitFor();
  assert.ok(await page.getByText('PermitRootLogin yes').first().isVisible(), 'la preuve est affichée');
  // le contenu hostile est du TEXTE : aucune balise <b> n'a été créée
  await page.getByText('<b>gras</b>/6379', { exact: false }).first().waitFor();
  assert.equal(await page.locator('b', { hasText: 'gras' }).count(), 0);
  // filtre par gravité
  await page.getByRole('tab', { name: 'Critique' }).click();
  assert.equal(await page.getByText('Connexion SSH directe en root').count(), 0, 'élevée : masquée par le filtre « Critique »');
  await page.getByRole('tab', { name: 'Élevée' }).click();
  await page.getByText('Connexion SSH directe en root').waitFor();
  await page.getByRole('button', { name: 'Corriger…' }).first().waitFor();
  assert.deepEqual(errors, []);
});

test('Conformité : un exception se justifie (texte obligatoire) et apparaît ; un lecteur ne voit aucune action', async (t) => {
  if (!browser) return t.skip('aucun navigateur Chromium/Edge disponible');
  const { page, errors } = await newPage();
  await login(page, env.admin);
  await page.goto(`${env.base}/#/posture`);
  await page.locator('button.list-item', { hasText: 'Serveur Linux' }).click();
  await page.getByText('Connexion SSH directe en root').waitFor();
  await page.getByRole('button', { name: 'Écarter (justifier)…' }).first().click();
  const dlg = page.locator('dialog');
  await dlg.getByRole('textbox').fill('court');
  await dlg.getByRole('button', { name: 'Valider' }).click();
  await dlg.getByText('Justification trop courte').waitFor();
  await dlg.getByRole('textbox').fill('Accès root volontaire pour la sauvegarde nocturne');
  await dlg.getByRole('button', { name: 'Valider' }).click();
  await page.getByText('Justification : Accès root volontaire', { exact: false }).waitFor();
  assert.equal(ctx.posture.exceptionsOf(linux.id).length, 1);
  assert.deepEqual(errors, []);
  ctx.posture.removeException(linux, 'ssh.root-login', {});

  const viewer = makeUser(env.corvus, { username: 'lecteur-ui', password: 'mot-de-passe-lecteur-ui-test', role: 'viewer' });
  ctx.users.setGrants(viewer.id, [{ scope: 'host', target: linux.id, role: 'viewer' }]);
  const v = await newPage();
  await login(v.page, viewer);
  await v.page.goto(`${env.base}/#/posture`);
  await v.page.locator('button.list-item', { hasText: 'Serveur Linux' }).click();
  await v.page.getByText('Connexion SSH directe en root').waitFor();
  for (const name of ['Corriger…', 'Écarter (justifier)…', 'Auditer maintenant']) assert.equal(await v.page.getByRole('button', { name }).count(), 0, `un lecteur ne voit pas « ${name} »`);
  await v.page.getByRole('button', { name: 'Rapport (HTML)' }).waitFor();
  assert.deepEqual(v.errors, []);
});
