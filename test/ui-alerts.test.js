// Interface « Tout acquitter » (vue Journal) dans un vrai navigateur : décompte des alertes ouvertes, confirmation,
// acquittement effectif ; un lecteur ne voit pas le bouton. Réglages → Notifications : choix enregistrés par compte.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { chromium } from 'playwright-core';
import { startCorvus, freshCode, makeUser } from './helpers/corvus.js';

let env; let browser;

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
  await page.locator('.shell, .host-card, main').first().waitFor();
}
const newPage = async () => {
  const page = await (await browser.newContext({ viewport: { width: 1200, height: 900 } })).newPage();
  const errors = [];
  page.on('pageerror', (e) => errors.push(String(e)));
  return { page, errors };
};

before(async () => {
  env = await startCorvus();
  for (let i = 0; i < 3; i++) env.corvus.ctx.db.run("INSERT INTO alerts (ts, kind, severity, message) VALUES (?, 'agent.offline', 'warn', 'Agent hors ligne')", Date.now());
  browser = await launch();
});
after(async () => { await browser?.close(); await env?.close(); });

test('Journal : un lecteur ne voit pas « Tout acquitter »', async (t) => {
  if (!browser) return t.skip('aucun navigateur Chromium/Edge disponible');
  const ro = makeUser(env.corvus, { username: 'lecteur-ui', password: 'mot-de-passe-lecteur', role: 'viewer' });
  const { page, errors } = await newPage();
  await login(page, ro);
  await page.goto(`${env.base}/#/journal`);
  await page.getByRole('button', { name: "Vérifier l'intégrité" }).waitFor();
  await page.waitForTimeout(500);
  assert.equal(await page.getByRole('button', { name: 'Tout acquitter' }).count(), 0);
  assert.deepEqual(errors, []);
});

test('Journal : « Tout acquitter » demande confirmation puis acquitte les alertes ouvertes', async (t) => {
  if (!browser) return t.skip('aucun navigateur Chromium/Edge disponible');
  const { page, errors } = await newPage();
  await login(page, env.admin);
  await page.goto(`${env.base}/#/journal`);
  await page.getByText('3 alertes non acquittées').waitFor();
  await page.getByRole('button', { name: 'Tout acquitter' }).click();
  const dlg = page.locator('dialog[open]');
  await dlg.getByText('Tout acquitter ?').waitFor();
  // Annuler : rien ne change
  await dlg.getByRole('button', { name: 'Annuler' }).click();
  assert.equal(env.corvus.ctx.db.get('SELECT COUNT(*) AS n FROM alerts WHERE ack_at IS NULL').n, 3);
  await page.getByRole('button', { name: 'Tout acquitter' }).click();
  await page.locator('dialog[open]').getByRole('button', { name: 'Tout acquitter' }).click();
  await page.getByText('3 alerte(s) acquittée(s)', { exact: true }).waitFor(); // le message, pas la ligne du journal « … en bloc : … »
  await page.getByText('3 alertes non acquittées').waitFor({ state: 'detached' });
  assert.equal(env.corvus.ctx.db.get('SELECT COUNT(*) AS n FROM alerts WHERE ack_at IS NULL').n, 0);
  assert.equal(env.corvus.ctx.db.get('SELECT COUNT(*) AS n FROM alerts').n, 3, 'rien n\'est supprimé');
  assert.deepEqual(errors, []);
});

test('Réglages → Notifications : une catégorie se coche, l\'alerte critique ne se décoche pas, le choix est enregistré', async (t) => {
  if (!browser) return t.skip('aucun navigateur Chromium/Edge disponible');
  const { page, errors } = await newPage();
  await login(page, env.admin);
  await page.goto(`${env.base}/#/settings`);
  await page.getByText('Que recevoir ?').waitFor();
  const git = page.getByRole('checkbox', { name: 'Git', exact: true });
  assert.equal(await git.isChecked(), false);
  await git.check();
  const deadline = Date.now() + 5000;
  while (env.corvus.ctx.notifier.prefsOf(env.admin.id).git !== true && Date.now() < deadline) await page.waitForTimeout(100);
  assert.equal(env.corvus.ctx.notifier.prefsOf(env.admin.id).git, true);
  await page.locator('summary', { hasText: 'Alertes' }).first().locator('span.dim').click(); // déplie sans cocher
  const ransom = page.getByRole('checkbox', { name: /Rançongiciel/ });
  assert.equal(await ransom.isChecked(), true);
  assert.equal(await ransom.isDisabled(), true);
  assert.deepEqual(errors, []);
});
