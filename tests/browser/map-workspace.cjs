'use strict';

// Import, save and reopen a workspace in Chromium, including keyboard and narrow-screen navigation.
const assert = require('node:assert/strict');
const {execFileSync} = require('node:child_process');
const fs = require('node:fs/promises');
const os = require('node:os');
const path = require('node:path');
const {pathToFileURL} = require('node:url');
const {chromium} = require(process.env.PLAYWRIGHT_MODULE || 'playwright');

const example = path.resolve(__dirname, '../fixtures/bindings');
const files = ['before.json', 'after.json', 'before-cgroup.json', 'after-cgroup.json', 'after-counters.json'];
const finding = 'Program 74 does not list map 31.';

async function selectByName(control, name) {
  const option = control.getByRole('option', {name});
  await control.selectOption({label: await option.textContent()});
}

async function check(browser, directory, start) {
  const saved = path.join(directory, 'saved.html');
  const context = await browser.newContext({offline: true});
  const page = await context.newPage();
  await page.goto(pathToFileURL(start).href);
  await page.getByRole('heading', {name: 'Open a map observation'}).waitFor();
  const picking = page.waitForEvent('filechooser');
  await page.getByRole('button', {name: 'Choose files'}).click();
  await (await picking).setFiles(files.map(file => path.join(example, file)));
  await selectByName(page.getByLabel('Second observation', {exact: true}), /^after\.json/);
  for (const label of ['First program', 'Second program']) {
    await selectByName(page.getByLabel(label, {exact: true}), /cgroup_inet_ingress.*example\.service/);
  }
  await page.getByRole('heading', {name: finding}).waitFor();

  const attach = page.getByRole('button', {name: 'Attach native output'});
  await attach.focus();
  await page.keyboard.press('Enter');
  await page.getByRole('dialog').waitFor();
  await page.keyboard.press('Escape');
  await page.getByRole('dialog').waitFor({state: 'hidden'});
  // Escape hides the dialog before its close event reenables and focuses the opener.
  await attach.and(page.locator(':focus')).waitFor();

  const downloading = page.waitForEvent('download');
  await page.getByRole('button', {name: 'Save workspace'}).click();
  await (await downloading).saveAs(saved);
  await context.close();

  const fresh = await browser.newContext({offline: true, viewport: {width: 320, height: 720}});
  const reopened = await fresh.newPage();
  await reopened.goto(pathToFileURL(saved).href);
  await reopened.getByRole('heading', {name: finding}).waitFor();
  assert.match(await reopened.getByLabel('First program', {exact: true}).locator('option:checked').innerText(), /ingress.*#62/);
  assert.match(await reopened.getByLabel('Second program', {exact: true}).locator('option:checked').innerText(), /ingress.*#74/);
  assert.equal(await reopened.evaluate(() => document.documentElement.scrollWidth <= innerWidth), true);
  await fresh.close();
}

async function main() {
  const temp = await fs.mkdtemp(path.join(await fs.realpath(os.tmpdir()), 'map-workspace-'));
  let browser;
  try {
    const start = path.join(temp, 'empty.html');
    execFileSync(process.argv[2] || 'bpf-map-monitor', ['maps', 'explore', '--out', start]);
    browser = await chromium.launch({executablePath: process.env.CHROME, chromiumSandbox: true});
    await check(browser, temp, start);
    console.log('Passed offline capture import, role selection, keyboard dismissal, save and narrow-screen reopen.');
  } finally {
    if (browser) await browser.close();
    await fs.rm(temp, {recursive: true, force: true});
  }
}

main().catch(error => { console.error(error); process.exitCode = 1; });
