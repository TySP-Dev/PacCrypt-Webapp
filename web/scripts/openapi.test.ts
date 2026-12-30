import { readFileSync } from 'node:fs';
import { expect, test } from 'vitest';

test('docs/api/openapi.yaml lists exactly the calls the server answers', () => {
  const rust = readFileSync('../crates/paccrypt-server/src/lib.rs', 'utf8');
  const yaml = readFileSync('../docs/api/openapi.yaml', 'utf8');
  const server: string[] = [];
  for (const [, path, methods] of rust.matchAll(
    /\.route\(\s*"([^"]+)",([\s\S]*?)(?=\n\s+(?:\.route|\.layer|\.fallback|\/\/|;))/g,
  ))
    for (const [, m] of methods!.matchAll(/\b(get|post|put|delete)\(/g)) server.push(`${m} ${path}`);
  const docs: string[] = [];
  let path = '';
  for (const l of yaml.split('\n')) {
    path = /^ {2}(\/\S*):$/.exec(l)?.[1] ?? path;
    const m = /^ {4}(get|post|put|delete):$/.exec(l)?.[1];
    if (m) docs.push(`${m} ${path}`);
  }
  expect(server.length).toBeGreaterThan(50);
  expect(docs.sort()).toEqual(server.sort());
});
