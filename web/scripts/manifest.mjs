// Structural checks for patchwork.json, following the "Game settings" section of the SDK docs.
const FEATURES = new Set([
  'saves',
  'leaderboards',
  'achievements',
  'stats',
  'runs',
  'seats',
  'friends',
  'dm',
  'rooms',
  'channel',
  'invites',
  'support',
  'multiplayer',
  'direct',
]);
const TYPES = new Set(['boolean', 'integer', 'number', 'string', 'text', 'select', 'color']);
const SETTING_FIELDS = new Set([
  'key',
  'label',
  'description',
  'type',
  'default',
  'group',
  'min',
  'max',
  'step',
  'maxLength',
  'pattern',
  'options',
]);
const ID = /^[a-z0-9_-]{1,32}$/;

export function validateManifest(m) {
  const errors = [];
  const err = (s) => errors.push(s);
  if (m.version !== 1) err('version must be 1');
  for (const f of m.features ?? []) if (!FEATURES.has(f)) err(`unknown feature ${f}`);
  const settings = m.settings ?? [];
  if (settings.length > 50) err('more than 50 settings');
  const keys = new Set();
  for (const s of settings) {
    for (const k of Object.keys(s)) if (!SETTING_FIELDS.has(k)) err(`setting ${s.key}: unknown field ${k}`);
    if (!/^[A-Za-z][A-Za-z0-9_]{0,39}$/.test(s.key ?? '')) err(`bad setting key ${s.key}`);
    if (keys.has(s.key)) err(`duplicate setting ${s.key}`);
    keys.add(s.key);
    if (!s.label || s.label.length > 60) err(`setting ${s.key}: label missing or over 60 chars`);
    if (!TYPES.has(s.type)) err(`setting ${s.key}: bad type ${s.type}`);
    const d = s.default;
    if (s.type === 'boolean' && typeof d !== 'boolean') err(`setting ${s.key}: default must be boolean`);
    if (s.type === 'integer' && !Number.isInteger(d)) err(`setting ${s.key}: default must be integer`);
    if (
      (s.type === 'integer' || s.type === 'number') &&
      ((s.min != null && d < s.min) || (s.max != null && d > s.max))
    )
      err(`setting ${s.key}: default out of range`);
    if (s.type === 'select') {
      if (!Array.isArray(s.options) || s.options.length < 1 || s.options.length > 50)
        err(`setting ${s.key}: 1-50 options`);
      else if (!s.options.some((o) => o.value === d)) err(`setting ${s.key}: default not in options`);
    }
    if (s.type === 'color' && !/^#[0-9a-f]{6}$/i.test(d)) err(`setting ${s.key}: default must be #rrggbb`);
  }
  const boards = new Set();
  for (const b of m.leaderboards ?? []) {
    if (!ID.test(b.id) || !b.name) err(`bad leaderboard ${b.id}`);
    boards.add(b.id);
  }
  const stats = new Set();
  for (const s of m.stats ?? []) {
    if (!ID.test(s.id) || !s.name || !['sum', 'max'].includes(s.kind)) err(`bad stat ${s.id}`);
    stats.add(s.id);
  }
  const achIds = new Set();
  for (const a of m.achievements ?? []) {
    if (!ID.test(a.id) || !a.name || a.name.length > 60) err(`bad achievement ${a.id}`);
    if (achIds.has(a.id)) err(`duplicate achievement ${a.id}`);
    achIds.add(a.id);
    if (a.description && a.description.length > 200) err(`achievement ${a.id}: description over 200`);
    if (a.icon && !/^icons\/[\w-]+\.(png|jpe?g|webp)$/.test(a.icon))
      err(`achievement ${a.id}: bad icon ${a.icon}`);
    const t = a.trigger;
    if (t?.type === 'score' && !boards.has(t.board)) err(`achievement ${a.id}: unknown board ${t.board}`);
    if (t?.type === 'stat' && !stats.has(t.stat)) err(`achievement ${a.id}: unknown stat ${t.stat}`);
  }
  if (m.saves?.schema) {
    let nodes = 0;
    const ALLOWED = new Set([
      'type',
      'enum',
      'const',
      'minimum',
      'maximum',
      'minLength',
      'maxLength',
      'pattern',
      'items',
      'minItems',
      'maxItems',
      'properties',
      'required',
      'additionalProperties',
      'description',
      'title',
    ]);
    const walk = (n, depth) => {
      if (typeof n !== 'object' || n === null) return;
      nodes++;
      if (depth > 16) err('save schema deeper than 16');
      for (const k of Object.keys(n)) if (!ALLOWED.has(k)) err(`save schema: unsupported keyword ${k}`);
      if (n.pattern && !(n.maxLength <= 1000)) err('save schema: pattern needs maxLength <= 1000');
      for (const v of Object.values(n.properties ?? {})) walk(v, depth + 1);
      if (n.items) walk(n.items, depth + 1);
      if (typeof n.additionalProperties === 'object') walk(n.additionalProperties, depth + 1);
    };
    walk(m.saves.schema, 1);
    if (nodes > 500) err('save schema over 500 nodes');
  }
  return errors;
}
