#!/usr/bin/env bash
# ДОКУМЕНТ: checks/probes.sh — проверка «engine-pg-probes» хранилища правил «Завода»
# ВЕРСИЯ: v0.1  СТАТУС: DRAFT
# ДАТА СОЗДАНИЯ: 2026-12-19 23:00 +02:00
# ИСПОЛНИТЕЛЬ: Claude (аккаунт 1, сервер)
# НАЗНАЧЕНИЕ: отрицательные образцы (петля ролей, обрыв цепочки, путь «..», реестр в своём списке, повтор файла,
#   нет файла, плохое имя роли, ключ не в списке, чужой формат, плохой ключ, неверная сумма) обязаны получить
#   отказ с ожидаемым кодом и в static.mjs, и в PostgreSQL (pg16.sql, engine_pg.sql). Хоть один образец прошёл
#   или отказал не тем кодом — проверка FAIL. Подключение к PostgreSQL — обычными переменными PG*.
# ЗАПУСК: bash checks/probes.sh <корень хранилища>
set -u
ROOT="${1:?usage: probes.sh <root>}"
P="$ROOT/checks/probes"
fails=0; n=0

expect_static() { # образец ожидаемый_код [файл ключа]
  local out; out="$(node "$ROOT/checks/static.mjs" "$ROOT" "checks/probes/$1" ${3:+"$3"} 2>&1)"; n=$((n+1))
  if [[ "$out" == "FAIL $2"* ]]; then echo "ok   static $1 -> $2"; else echo "BAD  static $1: $out"; fails=$((fails+1)); fi
}
expect_pg() { # образец ожидаемый_код
  local out; out="$(psql -X -q -v ON_ERROR_STOP=1 -v reg="$(cat "$P/$1")" -f "$ROOT/checks/pg16.sql" 2>&1)"; n=$((n+1))
  if [[ "$out" == *"FAIL_$2"* ]]; then echo "ok   pg16   $1 -> $2"; else echo "BAD  pg16   $1: $out"; fails=$((fails+1)); fi
}

expect_static loop.json ROLES_LOOP;            expect_pg loop.json ROLES_LOOP
expect_static broken_chain.json ROLES_CHAIN;   expect_pg broken_chain.json ROLES_CHAIN
expect_static dotdot.json FILES_BAD;           expect_pg dotdot.json FILES_BAD
expect_static self_listed.json FILES_BAD;      expect_pg self_listed.json FILES_BAD
expect_static duplicate.json FILES_BAD;        expect_pg duplicate.json FILES_BAD
expect_static bad_role_key.json ROLES_BAD;     expect_pg bad_role_key.json ROLES_BAD
expect_static key_not_listed.json KEY_NOT_LISTED; expect_pg key_not_listed.json KEY_NOT_LISTED
expect_static bad_format.json REGISTRY_BAD;    expect_pg bad_format.json REGISTRY_BAD
expect_static missing_file.json FILES_MISSING
expect_static ../../zavod/rules/RULES_REGISTRY.json KEY_BAD checks/probes/bad_key_type.pub
expect_static ../../zavod/rules/RULES_REGISTRY.json KEY_BAD checks/probes/two_keys.pub

# Неверная ожидаемая сумма -> отказ в PostgreSQL.
out="$(psql -X -q -v ON_ERROR_STOP=1 -v files="$(node "$ROOT/checks/digest.mjs" "$ROOT" HEAD --sql-input)" \
  -v expected="$(printf '0%.0s' {1..64})" -f "$ROOT/checks/engine_pg.sql" 2>&1)"; n=$((n+1))
if [[ "$out" == *FAIL_DIGEST_MISMATCH* ]]; then echo "ok   engine-pg wrong digest -> DIGEST_MISMATCH"; else echo "BAD  engine-pg: $out"; fails=$((fails+1)); fi

echo "probes=$n fails=$fails"
if [[ $fails -eq 0 ]]; then echo "PASS engine-pg-probes"; exit 0; fi
echo "FAIL engine-pg-probes"; exit 1
