import { test as base, type Page } from '@playwright/test';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';

const MOCK_SDK = readFileSync(resolve(process.cwd(), 'dev/__pw/sdk/v1/patchwork.js'), 'utf8');

/** Opens the app with the dev mock SDK in the given mode (`framed`, `off`, `direct-signedout`…). */
export async function openApp(page: Page, query = '?pw=framed', hash = '') {
  await page.route('**/__pw/sdk/v1/patchwork.js', (route) =>
    route.fulfill({ contentType: 'text/javascript', body: MOCK_SDK }),
  );
  await page.goto(`./${query}${hash}`);
}

export const test = base;
export { expect } from '@playwright/test';
