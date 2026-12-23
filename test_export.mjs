/* Optional actual PostgreSQL 18.3/PGlite rehearsal. No database/network credentials. */
import assert from 'node:assert/strict';
import {readFileSync, writeFileSync, mkdtempSync, rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {fileURLToPath} from 'node:url';
import {spawnSync} from 'node:child_process';
const {PGlite} = await import(process.env.PGLITE_MODULE || '@electric-sql/pglite');
const root = fileURLToPath(new URL('.', import.meta.url));
const temp = mkdtempSync(join(tmpdir(), 'privilege-receipt-'));
const db = new PGlite();
const sql = readFileSync(join(root, 'export.sql'), 'utf8');
const exportManifest = async (query = sql) => {
  const result = await db.exec(query);
  return result.find(r => r.rows.length === 1).rows[0].case;
};
try {
  const version = await db.query('SELECT version()');
  console.log(version.rows[0].version);
  await db.exec(`
    CREATE ROLE visitor;
    CREATE ROLE member;
    CREATE ROLE group_reader;
    GRANT group_reader TO member;
    CREATE SCHEMA app;
    GRANT USAGE ON SCHEMA app TO visitor, member;
    CREATE TABLE app.data (value integer);
    CREATE VIEW app.report AS SELECT value FROM app.data;
    CREATE VIEW app.safe_report WITH (security_invoker=true) AS SELECT value FROM app.data;
    GRANT SELECT (value) ON app.report TO group_reader;
    GRANT SELECT ON app.safe_report TO visitor;
    CREATE FUNCTION app.example(integer) RETURNS integer LANGUAGE sql SECURITY DEFINER AS 'SELECT $1';
    CREATE FUNCTION app.example(text) RETURNS text LANGUAGE sql SECURITY DEFINER AS 'SELECT $1';
    REVOKE EXECUTE ON FUNCTION app.example(text) FROM PUBLIC;
    CREATE FUNCTION app.pinned() RETURNS integer LANGUAGE sql SECURITY DEFINER SET search_path='' AS 'SELECT 1';
  `);
  const before = await exportManifest();
  const by = (m, name, signature='') => m.objects.find(o => o.name===name && o.signature===signature);
  assert.equal(by(before,'example','integer').grants.visitor.object_access,true,'default PUBLIC function grant');
  assert.equal(by(before,'example','text').grants.visitor.object_access,false,'overload grant isolated');
  assert.equal(by(before,'report').grants.member.object_access,true,'inherited column-level SELECT');
  assert.equal(by(before,'report').grants.visitor.object_access,false);
  assert.equal(by(before,'safe_report').privileged,false,'security_invoker view');
  assert.equal(by(before,'pinned').search_path,'""','recorded empty search path');
  assert.equal(await exportManifest(sql.replace("'visitor','member'","'missing','member'")),null,'unknown role scope');
  assert.equal(await exportManifest(sql.replace("ARRAY['app']","ARRAY['missing']")),null,'unknown schema scope');
  await db.exec(`
    GRANT SELECT ON app.report TO visitor;
    GRANT EXECUTE ON FUNCTION app.example(text) TO visitor;
    REVOKE USAGE ON SCHEMA app FROM member;
    ALTER FUNCTION app.example(integer) SET search_path='';
  `);
  const after=await exportManifest();
  assert.equal(by(after,'report').grants.member.schema_usage,false);
  assert.equal(by(after,'report').grants.member.object_access,true,'object privilege still present');
  assert.equal(by(after,'report').grants.visitor.object_access,true);
  assert.equal(by(after,'example','text').grants.visitor.object_access,true);
  const paths=['before.json','after.json'].map((name,i)=>{
    const path=join(temp,name);
    writeFileSync(path,JSON.stringify([before,after][i]));
    return path;
  });
  const result=spawnSync('python3',['-B',join(root,'receipt.py'),...paths,'--strict','--json'],{encoding:'utf8'});
  assert.equal(result.status,1,result.stderr);
  const receipt=JSON.parse(result.stdout);
  assert.equal(receipt.blocked,3);
  const status=(name,signature,role)=>receipt.findings.find(f=>f.object.name===name&&f.object.signature===signature&&f.role===role)?.status;
  assert.equal(status('report','','member'),'resolved');
  assert.equal(status('report','','visitor'),'new');
  assert.equal(status('example','text','visitor'),'new');
  assert.equal(status('example','integer','visitor'),'changed');
  assert.equal(status('safe_report','','visitor'),undefined);
  console.log('Native PostgreSQL metadata semantics + real CLI strict exit verified.');
} finally {
  await db.close();
  rmSync(temp,{recursive:true,force:true});
}
