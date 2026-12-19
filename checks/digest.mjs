// ДОКУМЕНТ: checks/digest.mjs — первая половина проверки «engine-pg»: сумма реестра правил (registry digest)
// ВЕРСИЯ: v0.1  СТАТУС: DRAFT
// ДАТА СОЗДАНИЯ: 2026-12-19 23:00 +02:00
// ИСПОЛНИТЕЛЬ: Claude (аккаунт 1, сервер)
// НАЗНАЧЕНИЕ: посчитать сумму реестра тем же способом, что ядро (rules_gate.mjs readRules): файлы берутся из
//   объекта коммита git (не с диска), строки «путь<TAB>sha256(файла)\n» по возрастанию пути, сумма SHA-256 от
//   всех строк. Реестр сам входит в строки. Сверка с checks/EXPECTED_DIGEST.txt (одна строка, 64 hex).
//   Режим --sql-input печатает JSON {путь: base64 файла} для второй, независимой половины в PostgreSQL
//   (checks/engine_pg.sql).
// ЗАПУСК: node checks/digest.mjs <корень git> [коммит, по умолчанию HEAD] [--sql-input]
// ВЫХОД: 0 — PASS (или JSON); 1 — FAIL <код>; 2 — ошибка запуска.
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';

const REGISTRY = 'zavod/rules/RULES_REGISTRY.json';
const args = process.argv.slice(2);
const sqlInput = args.includes('--sql-input');
const [root, commit = 'HEAD'] = args.filter((a) => a !== '--sql-input');
if (!root) { console.error('usage: node checks/digest.mjs <root> [commit] [--sql-input]'); process.exit(2); }

const fail = (code, msg) => { console.log(`FAIL ${code} ${msg}`); process.exit(1); };
const sha = (b) => createHash('sha256').update(b).digest('hex');
const blob = (p) => {
  try { return execFileSync('git', ['-C', root, 'cat-file', 'blob', `${commit}:${p}`], { maxBuffer: 64 << 20 }); }
  catch { return null; }
};

const regBytes = blob(REGISTRY);
if (!regBytes) fail('REGISTRY_MISSING', `${REGISTRY} @ ${commit}`);
let reg;
try { reg = JSON.parse(regBytes.toString('utf8')); } catch { fail('REGISTRY_BAD', 'not json'); }
const contents = new Map([[REGISTRY, regBytes]]);
for (const f of reg.files || []) {
  const b = blob(f);
  if (!b) fail('FILE_MISSING', `${f} @ ${commit}`);
  contents.set(f, b);
}
const paths = [...contents.keys()].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));

if (sqlInput) {
  console.log(JSON.stringify(Object.fromEntries(paths.map((p) => [p, contents.get(p).toString('base64')]))));
  process.exit(0);
}
const digest = sha(paths.map((p) => `${p}\t${sha(contents.get(p))}\n`).join(''));
let expected;
try { expected = readFileSync(join(root, 'checks/EXPECTED_DIGEST.txt'), 'utf8').trim(); } catch { fail('EXPECTED_MISSING', `computed ${digest}`); }
if (!/^[0-9a-f]{64}$/.test(expected)) fail('EXPECTED_BAD', `not 64 hex; computed ${digest}`);
if (expected !== digest) fail('DIGEST_MISMATCH', `computed ${digest} expected ${expected}`);
console.log(`PASS digest ${digest} files=${paths.length}`);
