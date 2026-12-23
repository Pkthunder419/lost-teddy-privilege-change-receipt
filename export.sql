-- PostgreSQL 15+. Read-only metadata export, preferably from a disposable
-- migration rehearsal database. Edit the role/schema arrays to your exact scope.
-- psql -X -qAt -v ON_ERROR_STOP=1 -f export.sql > manifest.json
BEGIN READ ONLY;
SET LOCAL search_path = pg_catalog;
WITH
requested AS (
  SELECT ARRAY['visitor','member']::text[] AS roles, ARRAY['app']::text[] AS schemas
),
scope_roles AS (
  SELECT r.oid, r.rolname::text AS name FROM pg_catalog.pg_roles r, requested q
  WHERE r.rolname = ANY(q.roles)
),
scope_schemas AS (
  SELECT n.oid, n.nspname::text AS name FROM pg_catalog.pg_namespace n, requested q
  WHERE n.nspname = ANY(q.schemas)
),
objects AS (
  SELECT n.name AS schema, 'view'::text AS kind, c.relname::text AS name,
     ''::text AS signature, pg_catalog.pg_get_userbyid(c.relowner) AS owner,
     NOT EXISTS (
        SELECT 1 FROM pg_catalog.pg_options_to_table(c.reloptions)
        WHERE option_name='security_invoker' AND option_value::boolean
     ) AS privileged,
     NULL::text AS search_path,
     (SELECT jsonb_object_agg(r.name, jsonb_build_object(
        'schema_usage', pg_catalog.has_schema_privilege(r.oid,n.oid,'USAGE'),
        'object_access', pg_catalog.has_table_privilege(r.oid,c.oid,'SELECT')
              OR pg_catalog.has_any_column_privilege(r.oid,c.oid,'SELECT')
     )) FROM scope_roles r) AS grants
  FROM pg_catalog.pg_class c JOIN scope_schemas n ON n.oid=c.relnamespace
  WHERE c.relkind='v'
  UNION ALL
  SELECT n.name, 'function'::text, p.proname::text,
     pg_catalog.oidvectortypes(p.proargtypes), pg_catalog.pg_get_userbyid(p.proowner),
     p.prosecdef,
     (SELECT substr(cfg,13) FROM unnest(p.proconfig) cfg WHERE cfg LIKE 'search_path=%'),
     (SELECT jsonb_object_agg(r.name, jsonb_build_object(
        'schema_usage', pg_catalog.has_schema_privilege(r.oid,n.oid,'USAGE'),
        'object_access', pg_catalog.has_function_privilege(r.oid,p.oid,'EXECUTE')
     )) FROM scope_roles r)
  FROM pg_catalog.pg_proc p JOIN scope_schemas n ON n.oid=p.pronamespace
  WHERE p.prokind='f'
)
SELECT CASE
   WHEN cardinality(q.roles) = (SELECT count(*) FROM scope_roles)
    AND cardinality(q.schemas) = (SELECT count(*) FROM scope_schemas)
    AND cardinality(q.roles)>0 AND cardinality(q.schemas)>0
   THEN jsonb_build_object(
      'format','privilege-receipt/1',
      'pg_major', current_setting('server_version_num')::int / 10000,
      'roles', q.roles, 'schemas', q.schemas,
      'objects',(SELECT coalesce(jsonb_agg(to_jsonb(o) ORDER BY o.schema,o.kind,o.name,o.signature),'[]'::jsonb) FROM objects o)
   )
   ELSE 'null'::jsonb
END
FROM requested q;
ROLLBACK;
