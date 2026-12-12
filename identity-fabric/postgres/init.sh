#!/bin/sh
# Crée les bases/utilisateurs de Keycloak et midPoint (exécuté une seule fois à l'initialisation du volume).
set -e
psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "postgres" <<EOSQL
CREATE USER keycloak WITH PASSWORD '${KC_DB_PASSWORD}';
CREATE DATABASE keycloak OWNER keycloak ENCODING 'UTF8';
CREATE USER midpoint WITH PASSWORD '${MP_DB_PASSWORD}';
CREATE DATABASE midpoint OWNER midpoint ENCODING 'UTF8' LC_COLLATE 'en_US.utf8' LC_CTYPE 'en_US.utf8' TEMPLATE template0;
EOSQL
