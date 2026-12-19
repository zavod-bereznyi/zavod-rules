-- ДОКУМЕНТ: checks/engine_pg.sql — вторая половина проверки «engine-pg»: сумма реестра средствами PostgreSQL 16
-- ВЕРСИЯ: v0.1  СТАТУС: DRAFT
-- ДАТА СОЗДАНИЯ: 2026-12-19 23:00 +02:00
-- ИСПОЛНИТЕЛЬ: Claude (аккаунт 1, сервер)
-- НАЗНАЧЕНИЕ: получить содержимое файлов (JSON {путь: base64}, из checks/digest.mjs --sql-input), самостоятельно
--   посчитать sha256 каждого файла и общую сумму «путь<TAB>sha256\n» по возрастанию пути (порядок байтов, COLLATE "C")
--   и сверить с ожидаемой суммой из checks/EXPECTED_DIGEST.txt.
-- ЗАПУСК: psql -v ON_ERROR_STOP=1 -v files="$(node checks/digest.mjs . HEAD --sql-input)"
--   -v expected="$(cat checks/EXPECTED_DIGEST.txt)" -f checks/engine_pg.sql
-- ВЫХОД psql: 0 — строка PASS; 3 — ошибка FAIL_<код>.
\set QUIET on
CREATE TEMP TABLE f AS
  SELECT key COLLATE "C" AS path, decode(value, 'base64') AS body FROM jsonb_each_text((:'files')::jsonb);
-- Переменные psql внутри DO $$ … $$ не подставляются — ожидаемая сумма идёт через временную таблицу.
CREATE TEMP TABLE exp AS SELECT trim(:'expected') AS e;

DO $$
DECLARE d text; e text := (SELECT e FROM exp);
BEGIN
  IF NOT EXISTS (SELECT 1 FROM f WHERE path = 'zavod/rules/RULES_REGISTRY.json') THEN
    RAISE EXCEPTION 'FAIL_REGISTRY_MISSING'; END IF;
  -- Состав файлов — ровно «реестр + его files» (сверка с содержимым реестра, а не со словами digest.mjs).
  IF (SELECT array_agg(path ORDER BY path) FROM f WHERE path <> 'zavod/rules/RULES_REGISTRY.json')
     IS DISTINCT FROM (SELECT array_agg(x COLLATE "C" ORDER BY x COLLATE "C") FROM f r,
       jsonb_array_elements_text(convert_from(r.body, 'UTF8')::jsonb->'files') x
       WHERE r.path = 'zavod/rules/RULES_REGISTRY.json') THEN
    RAISE EXCEPTION 'FAIL_FILESET_MISMATCH'; END IF;
  SELECT encode(sha256(convert_to(string_agg(path || E'\t' || encode(sha256(body), 'hex') || E'\n', '' ORDER BY path),
    'UTF8')), 'hex') INTO d FROM f;
  IF e !~ '^[0-9a-f]{64}$' THEN RAISE EXCEPTION 'FAIL_EXPECTED_BAD'; END IF;
  IF d <> e THEN RAISE EXCEPTION 'FAIL_DIGEST_MISMATCH computed % expected %', d, e; END IF;
END $$;
\set QUIET off
SELECT 'PASS engine-pg files=' || count(*) AS result FROM f;
