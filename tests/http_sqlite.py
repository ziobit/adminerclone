#!/usr/bin/env python3
"""Exercise a copied single-file deployment over HTTP using disposable fixtures."""
import base64
import csv
import hashlib
import html as html_module
import http.cookiejar
import io
import json
import os
from pathlib import Path
import re
import shutil
import socket
import sqlite3
import subprocess
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile

php = os.environ.get('PHP_BINARY', 'php')
php_command = [php, '-d', 'error_reporting=-1', '-d', 'display_errors=1', '-d', 'log_errors=1', '-d', 'html_errors=0']
source = Path(__file__).resolve().parents[1] / 'index.php'
checks = 0

def check(condition, message):
  global checks
  checks += 1
  if not condition:
    raise AssertionError(message)
  print('PASS ' + message)

with tempfile.TemporaryDirectory(prefix='ms-http-') as temporary:
  root = Path(temporary)
  public = root / 'public'
  databases = root / 'databases'
  sessions = root / 'sessions'
  public.mkdir()
  databases.mkdir()
  sessions.mkdir()
  php_command += ['-d', 'session.save_path=' + str(sessions)]
  app = public / 'index.php'
  shutil.copyfile(source, app)
  env = dict(os.environ, MS_SQLITE_ROOT=str(databases))
  fixture = databases / 'sample.sqlite'
  init = '''
    ini_set('session.save_path',sys_get_temp_dir());
    define('MS_LIBRARY_ONLY',true); require $argv[1];
    ms_update_cache_write(['checked_at'=>time(),'status'=>'current','remote_version'=>MS_VERSION]);
    $db = new PDO('sqlite:'.$argv[2]);
    $db->exec('CREATE TABLE items(id INTEGER PRIMARY KEY, name TEXT NOT NULL, qty NUMERIC DEFAULT 7, note TEXT, payload BLOB)');
    $db->exec("INSERT INTO items(name,note) VALUES ('first','one'),('second','two'),('third','three')");
    $db->exec('CREATE TABLE duplicates(value TEXT)');
    $db->exec("INSERT INTO duplicates VALUES ('same'),('same')");
    $db->exec('CREATE VIEW item_names AS SELECT id,name FROM items');
    echo password_hash('test-admin-password',PASSWORD_DEFAULT);
  '''
  result = subprocess.run(php_command + ['-r', init, str(app), str(fixture)], check=True, capture_output=True, text=True)
  if result.stderr or re.search(r'(Deprecated|Warning|Notice|Fatal error):', result.stdout):
    raise AssertionError('PHP startup diagnostics: ' + result.stderr + result.stdout)
  env['MS_SQLITE_PASSWORD_HASH'] = result.stdout.strip()
  with socket.socket() as probe:
    probe.bind(('127.0.0.1', 0))
    port = probe.getsockname()[1]
  base = 'http://127.0.0.1:' + str(port) + '/'
  jar = http.cookiejar.CookieJar()
  opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))
  log = open(root / 'server.log', 'w+')
  server = subprocess.Popen(php_command + ['-S', '127.0.0.1:' + str(port), '-t', str(public)], env=env, stdout=log, stderr=log)
  def request(query='', data=None):
    payload = None if data is None else urllib.parse.urlencode(data, doseq=True).encode()
    try:
      with opener.open(base + query, payload, timeout=15) as response:
        status, body = response.status, response.read().decode('utf-8', errors='replace')
    except urllib.error.HTTPError as error:
      status, body = error.code, error.read().decode('utf-8', errors='replace')
    if re.search(r'(Deprecated|Warning|Notice|Fatal error):', body):
      raise AssertionError('PHP diagnostics in HTTP response: ' + body[:2000])
    return status, body
  def token(html):
    return re.search(r'name="csrf" value="([a-f0-9]+)"', html).group(1)
  def upload(data, field, name, content):
    boundary = 'ms-regression-' + os.urandom(12).hex()
    parts = []
    for key, value in data.items():
      parts.append(('--' + boundary + '\r\nContent-Disposition: form-data; name="' + key + '"\r\n\r\n' + str(value) + '\r\n').encode())
    parts.append(('--' + boundary + '\r\nContent-Disposition: form-data; name="' + field + '"; filename="' + name + '"\r\nContent-Type: application/octet-stream\r\n\r\n').encode() + content + b'\r\n')
    parts.append(('--' + boundary + '--\r\n').encode())
    req = urllib.request.Request(base + '?page=import', b''.join(parts), {'Content-Type': 'multipart/form-data; boundary=' + boundary})
    try:
      with opener.open(req, timeout=30) as response:
        return response.status, response.read().decode()
    except urllib.error.HTTPError as error:
      return error.code, error.read().decode()
  def download(params):
    with opener.open(base + '?' + urllib.parse.urlencode(params, doseq=True), timeout=30) as response:
      check('attachment;' in response.headers.get('Content-Disposition', ''), 'Export has attachment headers')
      return response.read()
  def rows():
    command = '$d=new PDO("sqlite:".$argv[1]);echo json_encode($d->query("SELECT * FROM items ORDER BY id")->fetchAll(PDO::FETCH_ASSOC));'
    return json.loads(subprocess.run(php_command + ['-r',command,str(fixture)],check=True,capture_output=True,text=True).stdout)
  try:
    for attempt in range(100):
      try:
        status, html = request()
        break
      except (OSError, urllib.error.URLError):
        if server.poll() is not None:
          raise RuntimeError('PHP server failed to start')
        time.sleep(0.05)
    check(status == 200 and 'Database engine' in html, 'Login exposes database-engine selection')
    csrf = token(html)
    status, html = request(data={'action':'login','csrf':csrf,'engine':'sqlite','sqlite_file':'sample.sqlite','password':'wrong'})
    check('SQLite login failed' in html and 'Log out' not in html, 'Incorrect SQLite password is rejected')
    status, html = request(data={'action':'login','csrf':csrf,'engine':'sqlite','sqlite_file':'sample.sqlite','password':'test-admin-password'})
    check(status == 200 and 'SQLite: sample.sqlite' in html and 'Log out' in html, 'SQLite password connects to configured file')
    csrf = token(html)
    check('href="?page=users"' not in html and 'href="?page=processes"' not in html, 'MySQL server administration is absent')
    for page in ['database','sql','settings','global_search','diagnostics','import','export','structure&table=items','select&table=items','select&table=items&view_mode=cards','row&table=items&mode=insert']:
      status, html = request('?page=' + page)
      check(status == 200 and 'Operation failed' not in html and 'Warning:' not in html and 'Fatal error' not in html, 'Render page ' + page)
    # Guided DDL uses the same private fixture and never runs on a user database.
    status, html = request('?page=database')
    check('href="?page=create_table"' in html, 'SQLite database exposes Create table')
    status, html = request('?page=create_table')
    check(status == 200 and 'msSqliteCreateForm' in html and 'name="engine"' not in html, 'SQLite wizard renders without MySQL engine fields')
    def table_exists(name):
      with sqlite3.connect(fixture) as connection:
        return connection.execute('SELECT 1 FROM sqlite_master WHERE name=?', (name,)).fetchone() is not None
    wizard = {'action':'sqlite_create_preview','csrf':csrf,'name':'guided_http','definition_complete':'1',
              'columns[9][name]':'label','columns[9][type]':'TEXT','columns[9][unique]':'1',
              'columns[9][default_kind]':'text','columns[9][default_value]':"O'Brien <script>alert(1)</script>",
              'columns[2][name]':'id','columns[2][type]':'INTEGER','columns[2][primary]':'1'}
    status, html = request('?page=create_table', dict(wizard, csrf='invalid'))
    check(status == 403 and not table_exists('guided_http'), 'DDL preview requires CSRF')
    truncated = dict(wizard)
    del truncated['definition_complete']
    status, html = request('?page=create_table', truncated)
    check('definition was truncated' in html and not table_exists('guided_http'), 'Truncated form cannot generate a partial definition')
    status, html = request('?page=create_table', dict(wizard, name='items'))
    check('already exists' in html and len(rows()) == 3, 'Existing tables cannot be replaced by the wizard')
    invalid = dict(wizard, **{'columns[2][type]':'TEXT); DROP TABLE items; --'})
    status, html = request('?page=create_table', invalid)
    check('Choose a supported type' in html and 'value="guided_http"' in html and len(rows()) == 3, 'Validation preserves form input and refuses injected types')
    nested = dict(wizard)
    del nested['columns[2][name]']
    nested['columns[2][name][bad]'] = 'id'
    status, html = request('?page=create_table', nested)
    check('Invalid or oversized' in html and not table_exists('guided_http'), 'Malformed nested input fails without PHP diagnostics')
    status, html = request('?page=create_table', wizard)
    check(status == 200 and '3. Review and confirm' in html and not table_exists('guided_http'), 'Preview renders generated SQL without executing it')
    check('&lt;script&gt;alert(1)&lt;/script&gt;' in html and '<script>alert(1)</script>' not in html, 'Defaults are escaped in the form and SQL preview')
    preview_token = re.search(r'name="preview_token" value="([a-f0-9]+)"', html).group(1)
    execute = {'action':'sqlite_create_execute','csrf':csrf,'preview_token':preview_token}
    status, html = request('?page=create_table', execute)
    check('Confirm the SQL preview' in html and not table_exists('guided_http'), 'Execution requires explicit server-side confirmation')
    status, html = request('?page=create_table', dict(execute, create_confirm='1', csrf='invalid'))
    check(status == 403 and not table_exists('guided_http'), 'DDL execution requires CSRF')
    status, html = request('?page=create_table', dict(execute, create_confirm='1', preview_token='forged'))
    check('preview is missing' in html and not table_exists('guided_http'), 'Execution without an issued preview is rejected')
    status, html = request('?page=create_table', dict(execute, create_confirm='1', sql='DROP TABLE items', name='tampered'))
    check(status == 200 and 'SQLite table created.' in html and 'Structure: guided_http' in html and len(rows()) == 3, 'Confirmed execution uses server-side SQL and redirects to structure')
    with sqlite3.connect(fixture) as connection:
      cols = connection.execute('PRAGMA table_info(guided_http)').fetchall()
      check([c[1] for c in cols] == ['label','id'], 'Server preserves reordered sparse column indexes')
      connection.execute('INSERT INTO guided_http DEFAULT VALUES')
      check(connection.execute('SELECT label,id FROM guided_http').fetchone() == ("O'Brien <script>alert(1)</script>", 1), 'Created table has the reviewed defaults and INTEGER primary key')
      connection.execute('DROP TABLE guided_http')
    status, html = request('?page=create_table', dict(execute, create_confirm='1'))
    check('preview is missing' in html and not table_exists('guided_http'), 'Replaying a consumed preview cannot recreate the table')
    for action in ['create_table','alter_table','add_column','drop_table']:
      status, html = request('?page=create_table', {'action':action,'csrf':csrf,'name':'items','confirm_name':'items'})
      check('not yet available for SQLite' in html and len(rows()) == 3, 'MySQL DDL action stays guarded: ' + action)

    # Use a populated ordinary table so changes to the schema and pre-existing values are observable.
    with sqlite3.connect(fixture) as connection:
      connection.execute('CREATE TABLE alter_http(id INTEGER PRIMARY KEY, label TEXT)')
      connection.execute("INSERT INTO alter_http VALUES (1,'original')")
    structure = '?page=structure&table=alter_http'
    status, html = request(structure)
    edits = ['add_column','rename_column','rename_table']
    check(status == 200 and all('edit=' + edit in html for edit in edits), 'Structure exposes the three SQLite edits')
    for edit in edits:
      status, html = request(structure + '&edit=' + edit)
      check(status == 200 and 'id="msSqliteAlterForm"' in html and 'name="definition_complete"' in html and
            'id="msSqliteAlterConfirm"' not in html, 'Structure renders the editor without confirmation: ' + edit)
    status, html = request('?page=structure&table=item_names')
    check(status == 200 and not any('edit=' + edit in html for edit in edits), 'Views have no schema editing links')

    add_url = structure + '&edit=add_column'
    alter = {'action':'sqlite_alter_preview','csrf':csrf,'operation':'add_column','definition_complete':'1'}
    literal = "O'Brien <script>alert(2)</script>"
    add = {**alter, 'columns[0][name]':'note','columns[0][type]':'TEXT','columns[0][not_null]':'1',
           'columns[0][default_kind]':'text','columns[0][default_value]':literal}
    before = fixture.read_bytes()
    status, html = request(add_url, dict(add, csrf='bad'))
    check(status == 403 and 'name="preview_token"' not in html, 'ALTER preview requires CSRF')
    status, html = request(add_url.replace('alter_http','item_names'), add)
    check('name="preview_token"' not in html and 'id="msSqliteAlterForm"' not in html, 'Direct ALTER preview on a view is refused')
    truncated = dict(add)
    del truncated['definition_complete']
    nested = dict(add)
    nested['columns[0][name][bad]'] = nested.pop('columns[0][name]')
    for label, data in [('truncated', truncated), ('nested', nested), ('unsupported', dict(add, operation='drop_column'))]:
      status, html = request(add_url, data)
      check('name="preview_token"' not in html and fixture.read_bytes() == before, 'ALTER rejects ' + label + ' input without writing')

    expected_sql = {
      'add_column': """ADD COLUMN "note" TEXT NOT NULL DEFAULT 'O''Brien <script>alert(2)</script>';""",
      'rename_column': 'RENAME COLUMN "label" TO "title";',
      'rename_table': 'RENAME TO "edited_http";'
    }
    def alter_confirmation(url, data):
      original = fixture.read_bytes()
      status, body = request(url, data)
      check(status == 200 and 'id="msSqliteAlterPreview"' in body and 'id="msSqliteAlterConfirm"' in body and
            'name="alter_confirm"' in body and fixture.read_bytes() == original,
            'ALTER preview is read-only and requires confirmation: ' + data['operation'])
      sql = 'ALTER TABLE main."alter_http" ' + expected_sql[data['operation']]
      check(sql in html_module.unescape(body) and '<script>alert(2)</script>' not in body,
            'ALTER preview displays exact SQL with escaped HTML: ' + data['operation'])
      issued = re.search(r'name="preview_token" value="([a-f0-9]+)"', body).group(1)
      return {'action':'sqlite_alter_execute','csrf':csrf,'preview_token':issued,'alter_confirm':'1'}

    old = alter_confirmation(add_url, add)
    status, html = request(data={'action':'login','csrf':csrf,'engine':'sqlite','sqlite_file':'sample.sqlite','password':'test-admin-password'})
    csrf = token(html)
    alter['csrf'] = add['csrf'] = csrf
    status, html = request(add_url, dict(old, csrf=csrf))
    check('alert-danger' in html and fixture.read_bytes() == before, 'Reauthentication clears pending schema previews')
    confirm = alter_confirmation(add_url, add)
    status, html = request(add_url, dict(confirm, csrf='bad'))
    check(status == 403 and fixture.read_bytes() == before, 'ALTER execution requires CSRF')
    for label, url, data in [
        ('missing confirmation', add_url, dict(confirm, alter_confirm='')),
        ('forged token', add_url, dict(confirm, preview_token='forged')),
        ('different table', add_url.replace('alter_http','items'), confirm),
        ('different operation', structure + '&edit=rename_table', confirm)]:
      status, html = request(url, data)
      check('alert-danger' in html and fixture.read_bytes() == before, 'ALTER execution rejects ' + label)
    confirm = alter_confirmation(add_url, add)
    with sqlite3.connect(fixture) as connection:
      connection.execute('CREATE INDEX alter_http_label ON alter_http(label)')
    before = fixture.read_bytes()
    status, html = request(add_url, confirm)
    check('alert-danger' in html and 'id="msSqliteAlterConfirm"' not in html and fixture.read_bytes() == before,
          'An intervening index invalidates the ALTER preview')
    confirm = alter_confirmation(add_url, add)
    status, html = request(add_url, dict(confirm, sql='DROP TABLE items', new_name='tampered'))
    check(status == 200 and 'SQLite table updated.' in html and len(rows()) == 3, 'ALTER uses only the reviewed statement')
    before = fixture.read_bytes()
    status, html = request(add_url, confirm)
    check('alert-danger' in html and fixture.read_bytes() == before, 'Consumed ALTER confirmation cannot be replayed')
    for edit, fields in [('rename_column', {'column':'label','new_name':'title'}), ('rename_table', {'new_name':'edited_http'})]:
      url = structure + '&edit=' + edit
      status, html = request(url, alter_confirmation(url, dict(alter, operation=edit, **fields)))
      target = 'edited_http' if edit == 'rename_table' else 'alter_http'
      check(status == 200 and 'SQLite table updated.' in html and 'Structure: ' + target in html, 'Confirmed edit opens the correct structure: ' + edit)
    with sqlite3.connect(fixture) as connection:
      check(connection.execute('SELECT id,title,note FROM edited_http').fetchall() == [(1,'original',literal)], 'ALTER preserves existing rows and applies the displayed literal')
      connection.execute('DROP TABLE edited_http')

    status, html = request('?page=settings', {'action':'save_profile_settings','csrf':csrf,'selectRows':'50','sqlRows':'1000'})
    check(status == 200 and 'Settings saved for profile' in html, 'SQLite preserves the existing settings save action')
    status, html = request('?page=select&table=items&filter_col[]=qty&filter_op[]=%3D&filter_val[]=7&order_col[]=id&order_dir[]=DESC&limit=1&p=2')
    check(status == 200 and 'second' in html, 'HTTP browse applies filter, sorting and pagination')
    status, html = request('?page=row&table=items&mode=insert', {'action':'save_row','csrf':csrf,'value[id]':'','value[name]':"O'Brien ภาษาไทย",'value[qty]':'ignored','use_default[qty]':'1','value[note]':'inserted','is_null[payload]':'1'})
    check(status == 200 and rows()[-1]['name'] == "O'Brien ภาษาไทย" and float(rows()[-1]['qty']) == 7, 'HTTP insert preserves Unicode, quotes and default SQL')
    identity = base64.b64encode(b'a:1:{s:2:"id";i:4;}').decode()
    status, html = request('?page=row&table=items&mode=edit&id=' + urllib.parse.quote(identity), {'action':'save_row','csrf':csrf,'identity':identity,'value[id]':'4','value[name]':'changed','value[qty]':'9.5','value[note]':'edited','keep_blob[payload]':'1'})
    check(status == 200 and rows()[-1]['name'] == 'changed' and float(rows()[-1]['qty']) == 9.5, 'HTTP row update uses the original primary key')
    status, html = request('?page=select&table=items', {'action':'bulk_update','csrf':csrf,'row_id[]':identity,'column':'note','operation':'append','bulk_value':' + bulk'})
    check(status == 200 and rows()[-1]['note'] == 'edited + bulk', 'HTTP bulk update uses SQLite concatenation')
    status, html = request('?page=sql', {'action':'run_sql','csrf':csrf,'sql':'SELECT name,qty FROM items WHERE id=:id','param_name[]':'id','param_type[]':'number','param_value[]':'4'})
    check(status == 200 and 'changed' in html and '9.5' in html and 'Operation failed' not in html, 'HTTP SQL parameters and result rendering')
    status, html = request('?page=sql', {'action':'run_sql','csrf':csrf,'sql':'SELECT missing_column FROM items'})
    check('no such column' in html, 'HTTP SQL errors are shown')
    status, html = request('?page=select&table=items', {'action':'delete_row','csrf':csrf,'identity':identity})
    check(status == 200 and len(rows()) == 3, 'HTTP delete removes exactly one row')
    status, html = request('?page=select&table=duplicates')
    check(status == 200 and 'data-ms-column="_rowid_"' not in html, 'Implicit row identity stays out of visible table cells')
    row_ids = re.findall(r'name="row_id\[\]" value="([^"]+)"', html)
    check(len(set(row_ids)) == 2, 'Identical no-PK rows have different HTTP identities')
    status, html = request('?page=select&table=duplicates', {'action':'delete_rows','csrf':csrf,'row_id[]':row_ids[0]})
    check(status == 200, 'HTTP delete selected accepts implicit rowid')
    status, html = request('?page=select&table=item_names')
    check(status == 200 and 'title="Edit row"' not in html, 'SQLite views are browse-only')
    view_id = re.search(r'href="([^\"]*mode=view[^\"]*)"',html).group(1).replace('&amp;','&')
    status, html = request(view_id)
    check(status == 200 and 'View row: item_names' in html, 'Read-only view rows can be opened')
    for page in ['users','processes','variables','routines','events','repair_recipes']:
      status, html = request('?page=' + page)
      check(status == 500 and 'not yet available for SQLite' in html, 'Direct MySQL-only route guarded: ' + page)
    status, html = request('?page=database', {'action':'drop_database','csrf':csrf,'confirm_name':'main'})
    check('not yet available for SQLite' in html and len(rows()) == 3, 'Direct unsupported administrative POST is guarded')
    status, html = request('?page=select&table=items', {'action':'delete_rows','row_id[]':identity})
    check(status == 403 and len(rows()) == 3, 'CRUD requires a valid CSRF token')
    status, html = request('?page=sql', {'action':'run_sql','csrf':csrf,'sql':"ATTACH '/tmp/forbidden.sqlite' AS other"})
    check('other database files through SQL is disabled' in html, 'SQL editor refuses filesystem escape')

    query = {'page':'select','table':'items','filter_col[]':['qty'],'filter_op[]':['='],'filter_val[]':['7'],'order_col[]':['id'],'order_dir[]':['DESC'],'limit':'1','p':'2'}
    status, html = request('?' + urllib.parse.urlencode(dict(query, explain='1'), doseq=True))
    plan_sql = html_module.unescape(re.search(r'data-ms-explain-sql>(.*?)</pre>', html, re.S).group(1))
    check(status == 200 and 'EXPLAIN QUERY PLAN' in html and 'detail' in html and 'WHERE' in plan_sql and 'DESC' in plan_sql and re.search(r'LIMIT\s+1\s*,\s*1', plan_sql), 'Grid Explain displays the exact filtered/sorted paginated query')
    status, html = request('?page=sql', {'action':'run_sql','csrf':csrf,'sql':'DELETE FROM items','sql_submit':'explain'})
    check(status == 200 and 'EXPLAIN QUERY PLAN' in html and len(rows()) == 3, 'SQL editor Explain is non-mutating')
    for filtered in [False, True]:
      for scope in ['all', 'page']:
        for format in ['csv','tsv','sql']:
          for zipped in [False, True]:
            params = dict(query, download='select_result', export_scope=scope, format=format, zip='1' if zipped else '0')
            if filtered:
              params.update({'filter_col[]':['id'],'filter_val[]':['2']})
              params['p'] = '1'
            raw = download(params)
            if zipped:
              with zipfile.ZipFile(io.BytesIO(raw)) as archive:
                check(len(archive.namelist()) == 1 and archive.namelist()[0].endswith('.' + format), 'ZIP contains exactly the chosen export format')
                raw = archive.read(archive.namelist()[0])
            expected = 1 if filtered or scope == 'page' else 3
            if format == 'sql':
              memory = sqlite3.connect(':memory:')
              try:
                memory.executescript(raw.decode())
                actual = memory.execute('SELECT * FROM query_result').fetchall()
                headers = [column[1] for column in memory.execute('PRAGMA table_info(query_result)')]
              finally:
                memory.close()
            else:
              parsed = list(csv.reader(io.StringIO(raw.decode('utf-8-sig')), delimiter='\t' if format == 'tsv' else ','))
              headers, actual = parsed[0], parsed[1:]
            check(len(actual) == expected and headers == ['id','name','qty','note','payload'], f'Export {format}, ZIP={zipped}, filtered={filtered}, scope={scope} preserves rows and excludes identity metadata')
            if scope == 'page':
              check(str(actual[0][0]) == '2', 'Export current page matches grid ordering and offset')
    raw = download({'download':'export','format':'sql','tables[]':['items','duplicates','item_names'],'structure':'1','data':'1','drop':'1'})
    memory = sqlite3.connect(':memory:')
    try:
      memory.executescript(raw.decode())
      check(memory.execute('SELECT count(*) FROM item_names').fetchone()[0] == 3, 'Database SQL download restores tables and views')
    finally:
      memory.close()
    status, html = request('?page=sql', {'action':'run_sql','csrf':csrf,'sql':'SELECT id,name FROM items ORDER BY id'})
    export_token = re.search(r'name="token" value="([a-f0-9]{48})"', html).group(1)
    raw = download({'download':'sql_result','format':'csv','token':export_token})
    check(len(list(csv.reader(io.StringIO(raw.decode('utf-8-sig'))))) == 4, 'SQL editor result export works through its session token')

    request('?page=sql', {'action':'run_sql','csrf':csrf,'sql':'CREATE TABLE transfers(id INTEGER PRIMARY KEY, label TEXT NOT NULL UNIQUE)'} )
    status, html = upload({'action':'import_preview','csrf':csrf}, 'import_file', 'transfers.csv', 'id,label\n1,"hello, ภาษาไทย"\n2,second\n3,second\n'.encode())
    import_token = re.search(r'name="import_token" value="([a-f0-9]{32})"', html).group(1)
    check(status == 200 and '2. Map and import' in html and 'hello, ภาษาไทย' in html, 'CSV upload shows a mapping preview without writing rows')
    status, html = request('?page=import', {'action':'import_execute','csrf':csrf,'import_token':import_token,'import_table':'transfers','mapping[]':['id','label'],'import_mode':'insert'})
    check(status == 200 and '2 successful row(s)' in html and '1 rejected' in html, 'Mapped SQLite CSV import reports successful and rejected rows')
    error_token = re.search(r'download=import_errors&amp;token=([a-f0-9]{32})',html).group(1)
    raw = download({'download':'import_errors','token':error_token})
    rejected = list(csv.reader(io.StringIO(raw.decode('utf-8-sig'))))
    check(rejected[1][:3] == ['4','3','second'] and 'UNIQUE' in rejected[1][-1], 'Rejected rows download includes source row and constraint error')
    status, html = upload({'action':'sqlite_restore','csrf':csrf}, 'restore_file','restore.sql', b'CREATE TABLE restored(id INTEGER); INSERT INTO restored VALUES (42);')
    check('Confirm that the SQL file' in html, 'SQL restore requires server-side explicit confirmation')
    status, html = upload({'action':'sqlite_restore','csrf':csrf,'restore_confirm':'1'}, 'restore_file','restore.sql', b'CREATE TABLE restored(id INTEGER); INSERT INTO restored VALUES (42);')
    check(status == 200 and 'SQLite restore committed successfully' in html, 'Confirmed SQL restore commits through the normal release UI')
    status, html = upload({'action':'sqlite_restore','csrf':csrf,'restore_confirm':'1'}, 'restore_file','restore.sql', b'DELETE FROM restored; INSERT INTO missing VALUES (0);')
    check('no such table' in html, 'Broken SQL restore reports failure')
    status, html = request('?page=sql', {'action':'run_sql','csrf':csrf,'sql':'SELECT id FROM restored'})
    check('42' in html, 'Broken restore leaves previous data intact')

    status, html = request('?page=diagnostics')
    warning = 'These are regression tests. They do not touch the current DB, but you are not supposed to run them, but you can if you want. Continue?'
    check(warning in html and 'Run diagnostics' in html, 'Normal-release SQLite Diagnostics retains the requested warning')
    before = hashlib.sha256(fixture.read_bytes()).hexdigest()
    status, html = request('?page=diagnostics', {'action':'run_diagnostics','csrf':csrf})
    check(status == 200 and 'release gate: PASS' in html and '10 passed' in html, 'SQLite built-in Diagnostics passes over HTTP')
    check(before == hashlib.sha256(fixture.read_bytes()).hexdigest() and not list(databases.glob('ms-diagnostics-*')), 'Diagnostics leaves the current DB unchanged and removes its disposable directory')

    status, html = request(data={'action':'logout','csrf':csrf})
    check(status == 200 and 'Database engine' in html and 'Log out' not in html, 'Logout returns to engine selection')
    log.flush()
    log.seek(0)
    check(re.search(r'(Deprecated|Warning|Notice|Fatal error):', log.read()) is None, 'HTTP flow emits no PHP diagnostics with E_ALL')
    print(str(checks) + ' HTTP checks passed')
  except Exception:
    log.flush()
    log.seek(0)
    print(log.read()[-12000:])
    raise
  finally:
    server.terminate()
    server.wait(timeout=10)
    log.close()
    # All application runtime files are scoped to this disposable copied path.
    import hashlib
    prefix = 'mysql-studio-' + hashlib.sha1(str(app).encode()).hexdigest() + '-'
    for runtime in Path(tempfile.gettempdir()).glob(prefix + '*'):
      runtime.unlink()
