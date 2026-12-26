#!/bin/sh
# Runs once, when the PostgreSQL volume is first created.
# Two login roles, so a tool can never use the firewall's own credentials:
#   firewallagent_app      owns the firewall's tables and the demo data
#   firewallagent_tool_ro  used only by the database query tool; read-only, demo schema only
set -eu
psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname postgres \
  -v app_pw="$FIREWALLAGENT_APP_DB_PASSWORD" -v tool_pw="$FIREWALLAGENT_TOOL_DB_PASSWORD" <<'SQL'
CREATE ROLE firewallagent_app LOGIN PASSWORD :'app_pw';
CREATE ROLE firewallagent_tool_ro LOGIN PASSWORD :'tool_pw' CONNECTION LIMIT 20;
ALTER ROLE firewallagent_tool_ro SET default_transaction_read_only = on;
ALTER ROLE firewallagent_tool_ro SET statement_timeout = '3s';
CREATE DATABASE firewallagent OWNER firewallagent_app;
REVOKE ALL ON DATABASE firewallagent FROM PUBLIC;
GRANT CONNECT ON DATABASE firewallagent TO firewallagent_tool_ro;
SQL
