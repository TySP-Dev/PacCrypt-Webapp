// Prints a release's dev log in Markdown, built from the commit messages. Needs the full history.
//   node web/scripts/release-notes.mjs v1.0.0-beta.8 https://git.example/owner/repo
// A beta lists what changed since the release before it; a full release, since the last full one.
import { execFileSync } from 'node:child_process';

const [tag, repo] = process.argv.slice(2);
if (!tag || !repo) throw new Error('usage: release-notes.mjs <tag> <repo url>');
const git = (...args) => execFileSync('git', args, { encoding: 'utf8' }).trim();

const head = git('rev-parse', 'HEAD');
const beta = (t) => /-beta\.\d+$/.test(t);
const releases = git('tag', '--merged', 'HEAD', '--sort=-creatordate', '--list', 'v[0-9]*')
  .split('\n')
  .filter((t) => t && t !== tag);
const lastFull = releases.find((t) => !beta(t));
const previous = beta(tag) ? releases[0] : lastFull;
// Before the first full release, the log starts where the rewrite did: the commit that added PLAN.md.
const start = lastFull ?? git('log', '--diff-filter=A', '--format=%H', '--', 'PLAN.md').split('\n').at(-1);

/** Joins wrapped lines, so a paragraph or bullet is one line, and drops trailers. */
function tidy(body) {
  const out = [];
  for (const line of body.split('\n')) {
    if (/^(co-authored-by|signed-off-by):/i.test(line)) continue;
    const last = out.at(-1);
    if (line.trim() && last?.trim() && !/^\s*([-*]|\d+\.)\s/.test(line))
      out.push(`${out.pop()} ${line.trim()}`);
    else out.push(line);
  }
  // Commit messages are plain text: "<run number>" must not be read as an HTML tag.
  return out.join('\n').trim().replaceAll('<', '&lt;');
}

function log(from) {
  return git(
    'log',
    '--no-merges',
    '--format=%H%x1f%cs%x1f%s%x1f%b%x1e',
    ...(from ? [`${from}..${head}`] : [head]),
  )
    .split('\x1e')
    .map((c) => c.trim().split('\x1f'))
    .filter(([hash, , subject]) => hash && !subject.includes('[skip ci]'))
    .map(([hash, date, subject, body = '']) =>
      `### ${subject.replaceAll('<', '&lt;')}\n\n${date} · [${hash.slice(0, 7)}](${repo}/commit/${hash})\n\n${tidy(body)}`.trim(),
    );
}

const fresh = log(previous ?? start);
const all = log(start);
const parts = [
  'Upload `web.zip` in Patchwork Dev Login.',
  `## What's new${previous ? ` since ${previous}` : ''}`,
  fresh.length ? fresh.join('\n\n') : 'No changes to the app.',
];
if (all.length > fresh.length)
  parts.push(
    `<details>\n<summary>Full dev log ${lastFull ? `since ${lastFull}` : 'so far'} (${all.length} changes)</summary>\n\n${all.join('\n\n')}\n\n</details>`,
  );
if (previous) parts.push(`[Compare the code](${repo}/compare/${previous}...${tag})`);
console.log(parts.join('\n\n'));
