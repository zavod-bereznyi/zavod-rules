-- ДОКУМЕНТ: checks/pg16.sql — проверка «pg16» хранилища правил «Завода»
-- ВЕРСИЯ: v0.1  СТАТУС: DRAFT
-- ДАТА СОЗДАНИЯ: 2026-12-19 23:00 +02:00
-- ИСПОЛНИТЕЛЬ: Claude (аккаунт 1, сервер)
-- НАЗНАЧЕНИЕ: вторая, независимая от static.mjs проверка реестра средствами PostgreSQL 16: role_parents кладётся
--   в таблицу, цепочка каждой роли до OPERATOR и петли ищутся рекурсивным запросом; формат и список файлов —
--   функциями jsonb. Ничего не хранит: всё во временных таблицах сеанса.
-- ЗАПУСК: psql -v ON_ERROR_STOP=1 -v reg="$(cat zavod/rules/RULES_REGISTRY.json)" -f checks/pg16.sql
-- ВЫХОД psql: 0 — строка PASS; 3 — ошибка с кодом FAIL_<код> в тексте.
\set QUIET on
CREATE TEMP TABLE reg AS SELECT (:'reg')::jsonb AS j;

DO $$
DECLARE j jsonb := (SELECT j FROM reg); n int; bad text;
BEGIN
  IF jsonb_typeof(j) <> 'object' OR j->>'format' IS DISTINCT FROM 'zavod-rules-registry@v1' THEN
    RAISE EXCEPTION 'FAIL_REGISTRY_BAD format'; END IF;
  SELECT string_agg(k, ',') INTO bad FROM jsonb_object_keys(j) k WHERE k NOT IN ('format','files','role_parents');
  IF bad IS NOT NULL THEN RAISE EXCEPTION 'FAIL_REGISTRY_BAD unknown keys %', bad; END IF;
  IF jsonb_typeof(j->'files') IS DISTINCT FROM 'array' OR jsonb_array_length(j->'files') = 0 THEN
    RAISE EXCEPTION 'FAIL_FILES_BAD empty'; END IF;
  SELECT f::text INTO bad FROM jsonb_array_elements(j->'files') f WHERE jsonb_typeof(f) <> 'string'
    OR f->>0 !~ '^[^/\\]' OR f->>0 ~ '(^|/)\.\.?(/|$)' OR f->>0 ~ '//' OR f->>0 ~ '/$' OR f->>0 ~ '\\'
    OR f->>0 = 'zavod/rules/RULES_REGISTRY.json' LIMIT 1;
  IF bad IS NOT NULL THEN RAISE EXCEPTION 'FAIL_FILES_BAD %', bad; END IF;
  SELECT count(*) - count(DISTINCT f) INTO n FROM jsonb_array_elements_text(j->'files') f;
  IF n > 0 THEN RAISE EXCEPTION 'FAIL_FILES_BAD duplicate'; END IF;
  IF NOT (j->'files') ? 'zavod/rules/OPERATOR_RULES_KEY.pub' THEN RAISE EXCEPTION 'FAIL_KEY_NOT_LISTED'; END IF;
  IF jsonb_typeof(j->'role_parents') IS DISTINCT FROM 'object' OR j->'role_parents' = '{}'::jsonb THEN
    RAISE EXCEPTION 'FAIL_ROLES_BAD empty'; END IF;
END $$;

CREATE TEMP TABLE rp AS SELECT key AS role, value AS parent_j FROM reg, jsonb_each(j->'role_parents');

DO $$
DECLARE bad text;
BEGIN
  SELECT role INTO bad FROM rp WHERE role !~ '^0[1-9]_[^/\\]{1,60}$' OR jsonb_typeof(parent_j) <> 'string' LIMIT 1;
  IF bad IS NOT NULL THEN RAISE EXCEPTION 'FAIL_ROLES_BAD %', bad; END IF;
END $$;

-- Подъём от каждой роли: путь копится массивом; повтор в пути — петля; родитель не роль и не OPERATOR — обрыв.
CREATE TEMP TABLE walk AS
WITH RECURSIVE up(start, cur, path, loop) AS (
  SELECT role, parent_j->>0, ARRAY[role], false FROM rp
  UNION ALL
  SELECT u.start, r.parent_j->>0, u.path || r.role, r.role = ANY(u.path)
  FROM up u JOIN rp r ON r.role = u.cur
  WHERE u.cur <> 'OPERATOR' AND NOT u.loop
)
SELECT * FROM up;

DO $$
DECLARE bad text;
BEGIN
  SELECT start INTO bad FROM walk WHERE loop LIMIT 1;
  IF bad IS NOT NULL THEN RAISE EXCEPTION 'FAIL_ROLES_LOOP %', bad; END IF;
  SELECT r.role INTO bad FROM rp r WHERE NOT EXISTS (SELECT 1 FROM walk w WHERE w.start = r.role AND w.cur = 'OPERATOR') LIMIT 1;
  IF bad IS NOT NULL THEN RAISE EXCEPTION 'FAIL_ROLES_CHAIN %', bad; END IF;
END $$;

\set QUIET off
SELECT 'PASS pg16 roles=' || count(*) AS result FROM rp;
