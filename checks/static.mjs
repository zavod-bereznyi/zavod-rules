// ДОКУМЕНТ: checks/static.mjs — проверка «static» хранилища правил «Завода»
// ВЕРСИЯ: v0.3  СТАТУС: DRAFT
// ДАТА СОЗДАНИЯ: 2026-12-19 23:00 +02:00  ДАТА ОБНОВЛЕНИЯ: 2026-12-19 23:50 +02:00 (v0.3: REL481 L-481-CI-01 — папки zavod,
//   zavod/rules и все части пути реестра и файлов — не символические ссылки (lstat), проверка до чтения реестра;
//   v0.2: REL480 L-480-CI-01 — файлы правил
//   и всё в папке zavod/rules — только обычные файлы: символическая ссылка (в том числе наружу) — FILES_NOT_REGULAR)
// ИСПОЛНИТЕЛЬ: Claude (аккаунт 1, сервер)
// НАЗНАЧЕНИЕ: проверить реестр правил так же строго, как ядро (rules_gate.mjs parseRegistry), но своим кодом:
//   формат, список файлов (безопасные пути, без повторов, без самого реестра, все файлы есть), цепочка каждой
//   роли до OPERATOR без петель, ключ оператора — ровно одна строка ssh-ed25519 и входит в список файлов,
//   в папке zavod/rules нет файлов вне списка.
// ЗАПУСК: node checks/static.mjs <корень хранилища> [путь к реестру относительно корня] [файл ключа для образца]
// ВЫХОД: 0 — PASS; 1 — FAIL <код> <пояснение>; 2 — ошибка запуска.
import { readFileSync, existsSync, statSync, lstatSync, readdirSync } from 'node:fs';
import { join } from 'node:path';

const REGISTRY = 'zavod/rules/RULES_REGISTRY.json';
const KEY_FILE = 'zavod/rules/OPERATOR_RULES_KEY.pub';
const RULES_DIR = 'zavod/rules';

const root = process.argv[2];
const regRel = process.argv[3] || REGISTRY;
if (!root) { console.error('usage: node checks/static.mjs <root> [registry]'); process.exit(2); }

function fail(code, msg) { console.log(`FAIL ${code} ${msg}`); process.exit(1); }

function safePath(p) {
  if (typeof p !== 'string' || p.length === 0 || p.length > 200) return false;
  if (p.startsWith('/') || p.endsWith('/') || p.includes('\\') || p.includes('\0')) return false;
  return p.split('/').every((s) => s.length > 0 && s !== '.' && s !== '..');
}

function roleKey(k) {
  return typeof k === 'string' && /^0[1-9]_/.test(k) && k.length >= 4 && k.length <= 63
    && !k.includes('/') && !k.includes('\\');
}

function ed25519Line(text) {
  const lines = text.split('\n').filter((l) => l.trim() !== '');
  if (lines.length !== 1) return 'lines';
  const parts = lines[0].trim().split(/\s+/);
  if (parts[0] !== 'ssh-ed25519' || parts.length < 2) return 'type';
  const raw = Buffer.from(parts[1], 'base64');
  if (raw.toString('base64') !== parts[1]) return 'base64';
  // Строение: длина(4) "ssh-ed25519"(11) длина(4) ключ(32) = 51 байт.
  if (raw.length !== 51 || raw.readUInt32BE(0) !== 11 || raw.subarray(4, 15).toString() !== 'ssh-ed25519'
    || raw.readUInt32BE(15) !== 32) return 'blob';
  return null;
}

// v0.3 (REL481 L-481-CI-01): ни одна часть пути внутри хранилища — ни папка zavod, ни zavod/rules, ни сам файл — не может
// быть символической ссылкой: иначе ссылка на всю папку разыменовалась бы до walk() и чтения реестра.
function noLinkPath(rel) {
  const parts = rel.split('/');
  for (let i = 1; i <= parts.length; i += 1) {
    const p = parts.slice(0, i).join('/');
    const abs = join(root, p);
    const st = lstatOrNull(abs);   // висячая ссылка: existsSync = false, но lstat её видит
    if (st && st.isSymbolicLink()) fail('FILES_NOT_REGULAR', p);
  }
}
function lstatOrNull(abs) { try { return lstatSync(abs); } catch { return null; } }
if (!safePath(regRel)) fail('REGISTRY_READ', 'unsafe registry path');
noLinkPath(RULES_DIR);
noLinkPath(regRel);

let reg;
try { reg = JSON.parse(readFileSync(join(root, regRel), 'utf8')); } catch (e) { fail('REGISTRY_READ', e.message); }
if (!reg || typeof reg !== 'object' || Array.isArray(reg)) fail('REGISTRY_BAD', 'not object');
if (reg.format !== 'zavod-rules-registry@v1') fail('REGISTRY_BAD', 'format');
const extra = Object.keys(reg).filter((k) => !['format', 'files', 'role_parents'].includes(k));
if (extra.length) fail('REGISTRY_BAD', `unknown keys ${extra.join(',')}`);

if (!Array.isArray(reg.files) || reg.files.length === 0) fail('FILES_BAD', 'empty');
const seen = new Set();
for (const f of reg.files) {
  if (!safePath(f)) fail('FILES_BAD', `unsafe ${JSON.stringify(f)}`);
  if (f === REGISTRY) fail('FILES_BAD', 'registry listed in files');
  if (seen.has(f)) fail('FILES_BAD', `duplicate ${f}`);
  seen.add(f);
  const abs = join(root, f);
  noLinkPath(f);
  if (!existsSync(abs) || !statSync(abs).isFile()) fail('FILES_MISSING', f);
}
if (!seen.has(KEY_FILE)) fail('KEY_NOT_LISTED', KEY_FILE);

// Четвёртый аргумент — только для отрицательных образцов (engine-pg-probes): другой файл с текстом ключа.
const keyErr = ed25519Line(readFileSync(join(root, process.argv[4] || KEY_FILE), 'utf8'));
if (keyErr) fail('KEY_BAD', keyErr);

// Файлы в папке правил вне списка — отказ (иначе их не покрывает сумма реестра).
function walk(dir) {
  const out = [];
  for (const e of readdirSync(join(root, dir), { withFileTypes: true })) {
    const rel = `${dir}/${e.name}`;
    if (e.isSymbolicLink()) fail('FILES_NOT_REGULAR', rel);
    if (e.isDirectory()) out.push(...walk(rel)); else out.push(rel);
  }
  return out;
}
if (regRel === REGISTRY) {
  for (const f of walk(RULES_DIR)) if (f !== REGISTRY && !seen.has(f)) fail('FILES_UNLISTED', f);
}

const rp = reg.role_parents;
if (!rp || typeof rp !== 'object' || Array.isArray(rp) || Object.keys(rp).length === 0) fail('ROLES_BAD', 'empty');
for (const [k, v] of Object.entries(rp)) {
  if (!roleKey(k)) fail('ROLES_BAD', `key ${k}`);
  if (typeof v !== 'string' || (v !== 'OPERATOR' && !roleKey(v))) fail('ROLES_BAD', `parent of ${k}`);
}
for (const k of Object.keys(rp)) {
  const path = new Set([k]);
  let cur = rp[k];
  while (cur !== 'OPERATOR') {
    if (!Object.hasOwn(rp, cur)) fail('ROLES_CHAIN', `${k}: parent ${cur} unknown`);
    if (path.has(cur)) fail('ROLES_LOOP', `${k}: loop at ${cur}`);
    path.add(cur);
    cur = rp[cur];
  }
}
console.log(`PASS static files=${reg.files.length} roles=${Object.keys(rp).length}`);
