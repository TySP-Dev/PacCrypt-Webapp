// Dev helper: screenshots at phone (390) and desktop (1440) widths with the mock SDK.
// Usage: pnpm build && pnpm preview --port 4198, then
//   node scripts/screenshots.mjs http://localhost:4198/ <outdir> "?pw=framed" "?pw=off|<js to run first>"
import { chromium } from '@playwright/test';
import { readFileSync } from 'node:fs';
const [, , base, out, ...tabs] = process.argv;
const sdk = readFileSync('dev/__pw/sdk/v1/patchwork.js', 'utf8');
const b = await chromium.launch();
for (const [w, h, tag] of [
  [390, 844, 'p'],
  [1440, 900, 'd'],
]) {
  const ctx = await b.newContext({ viewport: { width: w, height: h }, deviceScaleFactor: 1 });
  const page = await ctx.newPage();
  await page.route('**/__pw/sdk/v1/patchwork.js', (r) =>
    r.fulfill({ contentType: 'text/javascript', body: sdk }),
  );
  for (const t of tabs) {
    const [q, action] = t.split('|');
    await page.goto(base + q);
    await page.locator('#dock, #lock, #pickup').first().waitFor();
    if (action) await page.evaluate(action);
    await page.waitForTimeout(900);
    await page.screenshot({
      path: `${out}/${tag}_${t.replace(/[^a-z0-9]/gi, '_').slice(0, 40)}.png`,
      fullPage: false,
    });
  }
  await ctx.close();
}
await b.close();
