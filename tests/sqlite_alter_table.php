<?php
/** Visual SQLite ALTER TABLE regressions. Only disposable databases are opened. */
declare(strict_types=1);
require __DIR__ . '/deprecations.php';
ini_set('session.save_path', sys_get_temp_dir());
define('MS_LIBRARY_ONLY', true);
require dirname(__DIR__) . '/index.php';

$checks = 0; $failures = 0;
function check(string $name, callable $fn): void {
  global $checks, $failures;
  $checks++;
  try { $fn(); echo "PASS $name\n"; }
  catch (Throwable $e) { $failures++; echo "FAIL $name: " . $e->getMessage() . "\n"; }
}
function same($actual, $expected): void {
  if ($actual !== $expected) throw new RuntimeException('Expected ' . var_export($expected,true) . ', got ' . var_export($actual,true));
}
function rejects(callable $fn): void {
  try { $fn(); } catch (RuntimeException $e) { return; }
  throw new RuntimeException('Expected operation to fail.');
}
function adding(array $column = []): array {
  return ['operation'=>'add_column','columns'=>[$column + ['name'=>'note','type'=>'TEXT']]];
}
function apply_edit(MSDatabase $db, string $table, array $input): string {
  $preview = ms_sqlite_alter_preview($db,$table,$input);
  return ms_sqlite_alter_execute($db,$preview['token'],true);
}
function schema_state(MSDatabase $db): array {
  return [db_one($db,'PRAGMA schema_version'), db_all($db,'SELECT * FROM main.sqlite_master ORDER BY rowid')];
}

$root = sys_get_temp_dir() . '/ms-alter-test-' . bin2hex(random_bytes(8));
mkdir($root,0700);
putenv('MS_SQLITE_ROOT=' . $root);
$hash = password_hash('test-only',PASSWORD_DEFAULT);
putenv('MS_SQLITE_PASSWORD_HASH=' . $hash);
$db = $other = $second = $native = null;
try {
  foreach (['source','other'] as $name) {
    $native = new PDO('sqlite:' . $root . '/' . $name . '.sqlite');
    $native->setAttribute(PDO::ATTR_ERRMODE,PDO::ERRMODE_EXCEPTION);
    $native->exec("CREATE TABLE items(id INTEGER PRIMARY KEY AUTOINCREMENT, title TEXT NOT NULL);
      INSERT INTO items VALUES(1,'kept');
      CREATE INDEX by_title ON items(title);
      CREATE TABLE children(item INTEGER REFERENCES items(id));
      INSERT INTO children VALUES(1);
      CREATE TABLE audit(entry TEXT);
      CREATE TRIGGER log_changes AFTER UPDATE OF title ON items BEGIN INSERT INTO audit VALUES(new.title); END;
      CREATE VIEW titles AS SELECT title AS label FROM [items];");
    $native = null;
  }
  $_SESSION['ms_login'] = ['engine'=>'sqlite','path'=>$root . '/source.sqlite','sqlite_auth'=>hash('sha256',$hash)];
  $_SESSION['ms_db'] = 'main';
  $db = new MSSQLiteDatabase($root . '/source.sqlite');
  $other = new MSSQLiteDatabase($root . '/other.sqlite');
  $second = new MSSQLiteDatabase($root . '/source.sqlite');
  $canRenameTable = version_compare($db->server_info,'3.26.0','>=');
  $canRenameColumn = version_compare($db->server_info,'3.25.0','>=');

  check('Version gates use SQLite feature boundaries', static function (): void {
    foreach (['rename_table'=>['3.25.3','3.26.0'],'rename_column'=>['3.24.0','3.25.0'],'add_column'=>['3.1.6','3.2.0']] as $operation=>$versions) {
      same(ms_sqlite_alter_requirement($operation,$versions[0]) !== '',true);
      same(ms_sqlite_alter_requirement($operation,$versions[1]),'');
    }
  });
  check('Preview reports dependencies and leaves schema and rows unchanged', static function () use ($db,$canRenameTable): void {
    $before = schema_state($db);
    $rename = ['operation'=>'rename_table','new_name'=>'products'];
    if (!$canRenameTable) rejects(static fn() => ms_sqlite_alter_preview($db,'items',$rename));
    $p = ms_sqlite_alter_preview($db,'items',$canRenameTable ? $rename : adding());
    if ($canRenameTable) same($p['sql'],'ALTER TABLE main."items" RENAME TO "products";');
    $deps = implode("\n",$p['dependencies']);
    foreach (['by_title','log_changes','titles','children'] as $name) same(strpos($deps,$name) !== false,true);
    same(schema_state($db),$before);
    same(db_one($db,'SELECT title FROM items')['title'],'kept');
    same(db_all($db,'SELECT * FROM audit'),[]);
  });
  check('Confirmation and file scope hold even with identical schemas', static function () use ($db,$other): void {
    $before = schema_state($other);
    $p = ms_sqlite_alter_preview($db,'items',adding());
    rejects(static fn() => ms_sqlite_alter_execute($other,$p['token'],true));
    rejects(static fn() => ms_sqlite_alter_execute($db,$p['token'],false));
    same(schema_state($other),$before);
    same(schema_state($db),$before);
  });
  check('Unknown, expired and evicted tokens fail', static function () use ($db): void {
    $tokens = [];
    for ($i=0;$i<6;$i++) $tokens[] = ms_sqlite_alter_preview($db,'items',adding())['token'];
    same(count($_SESSION['ms_sqlite_alter_previews']),5);
    $_SESSION['ms_sqlite_alter_previews'][$tokens[5]]['expires'] = time() - 1;
    foreach (['unknown',$tokens[0],$tokens[5]] as $token) rejects(static fn() => ms_sqlite_alter_execute($db,$token,true));
  });
  check('A changed stored SQL statement cannot be executed', static function () use ($db): void {
    $before = schema_state($db);
    $token = ms_sqlite_alter_preview($db,'items',adding())['token'];
    $_SESSION['ms_sqlite_alter_previews'][$token]['sql'] = 'ALTER TABLE items ADD COLUMN unexpected TEXT;';
    rejects(static fn() => ms_sqlite_alter_execute($db,$token,true));
    same(schema_state($db),$before);
  });
  check('Legacy rename mode is refused', static function () use ($db): void {
    $db->sqlite()->exec('PRAGMA legacy_alter_table=ON');
    try {
      rejects(static fn() => ms_sqlite_alter_preview($db,'items',['operation'=>'rename_table','new_name'=>'products']));
    } finally { $db->sqlite()->exec('PRAGMA legacy_alter_table=OFF'); }
  });
  check('Column rename respects the version gate and preserves dependencies', static function () use ($db,$canRenameColumn): void {
    $rename = ['operation'=>'rename_column','column'=>'title','new_name'=>'caption'];
    if (!$canRenameColumn) {
      rejects(static fn() => ms_sqlite_alter_preview($db,'items',$rename));
      return;
    }
    $p = ms_sqlite_alter_preview($db,'items',$rename);
    same($p['sql'],'ALTER TABLE main."items" RENAME COLUMN "title" TO "caption";');
    same(ms_sqlite_alter_execute($db,$p['token'],true),'items');
    same(isset($_SESSION['ms_sqlite_alter_previews'][$p['token']]),false);
    rejects(static fn() => ms_sqlite_alter_execute($db,$p['token'],true));
    same(db_one($db,'SELECT label FROM titles')['label'],'kept');
    same(db_one($db,'PRAGMA index_info(by_title)')['name'],'caption');
    $db->run("UPDATE items SET caption='edited'");
    same(db_one($db,'SELECT entry FROM audit')['entry'],'edited');
  });
  if ($canRenameTable) check('Rename table updates foreign keys and retains sequence and triggers', static function () use ($db): void {
    same(apply_edit($db,'items',['operation'=>'rename_table','new_name'=>'products']),'products');
    same(db_one($db,'PRAGMA foreign_key_list(children)')['table'],'products');
    same(db_all($db,'PRAGMA foreign_key_check'),[]);
    rejects(static fn() => $db->run('DELETE FROM products'));
    $db->run("INSERT INTO products(caption) VALUES ('new')");
    same((string)db_one($db,"SELECT id FROM products WHERE caption='new'")['id'],'2');
    $db->run("UPDATE products SET caption='updated' WHERE id=1");
    same(db_one($db,'SELECT entry FROM audit ORDER BY rowid DESC')['entry'],'updated');
    same(db_one($db,"SELECT label FROM titles WHERE label='updated'")['label'],'updated');
  });
  check('Add one column, preserving old rows and applying literal defaults to new rows', static function () use ($db): void {
    $db->run('CREATE TABLE stock(id INTEGER PRIMARY KEY)');
    $db->run('INSERT INTO stock VALUES (1),(2)');
    $p = ms_sqlite_alter_preview($db,'stock',adding());
    same($p['sql'],'ALTER TABLE main."stock" ADD COLUMN "note" TEXT;');
    same(ms_sqlite_alter_execute($db,$p['token'],true),'stock');
    apply_edit($db,'stock',adding(['name'=>'qty','type'=>'INTEGER','not_null'=>'1','default_kind'=>'number','default_value'=>'-42']));
    apply_edit($db,'stock',adding(['name'=>'tag','default_kind'=>'text','default_value'=>'','not_null'=>'1']));
    $db->run('INSERT INTO stock DEFAULT VALUES');
    $rows = db_all($db,'SELECT note, CAST(qty AS TEXT) AS qty, tag FROM stock');
    same($rows,array_fill(0,3,['note'=>null,'qty'=>'-42','tag'=>'']));
    rejects(static fn() => $db->run('UPDATE stock SET qty=NULL'));
  });
  check('Unicode identifiers and SQL-like text remain quoted and literal', static function () use ($db,$canRenameTable): void {
    $table = 'ไทย " ; DROP TABLE stock; --';
    $column = 'a"b';
    $value = "O'Brien'); DROP TABLE stock; --";
    $db->run('CREATE TABLE ' . qi($canRenameTable ? 'original' : $table) . '(id INTEGER PRIMARY KEY)');
    if ($canRenameTable) same(apply_edit($db,'original',['operation'=>'rename_table','new_name'=>$table]),$table);
    $db->run('INSERT INTO ' . qi($table) . ' VALUES(1)');
    apply_edit($db,$table,adding(['name'=>$column,'default_kind'=>'text','default_value'=>$value,'collation'=>'NOCASE']));
    same(db_one($db,'SELECT * FROM ' . qi($table))[$column],$value);
    same((string)db_one($db,'SELECT count(*) AS n FROM stock')['n'],'3');
  });
  check('Unrelated DDL and identical replacement by another connection invalidate previews', static function () use ($db,$second): void {
    $second->run('CREATE TABLE target(id INTEGER)');
    foreach (['CREATE TABLE unrelated(x)','DROP TABLE target; CREATE TABLE target(id INTEGER)'] as $sql) {
      $p = ms_sqlite_alter_preview($db,'target',adding());
      $second->sqlite()->exec($sql);
      $before = schema_state($second);
      rejects(static fn() => ms_sqlite_alter_execute($db,$p['token'],true));
      same(schema_state($second),$before);
    }
  });
  check('Data-only writes by another connection survive confirmation', static function () use ($db,$second): void {
    $p = ms_sqlite_alter_preview($db,'target',adding(['default_kind'=>'text','default_value'=>'kept']));
    $second->run('INSERT INTO target VALUES(42)');
    same(ms_sqlite_alter_execute($db,$p['token'],true),'target');
    same(db_one($second,'SELECT note FROM target WHERE id=42')['note'],'kept');
  });
  check('Column additions that break a view, including a view of a view, roll back', static function () use ($db): void {
    $db->run('CREATE TABLE amounts(total INT)');
    $db->run('CREATE TABLE adjustments(delta INT)');
    $db->run('CREATE VIEW combined AS SELECT total FROM amounts CROSS JOIN adjustments');
    $db->run('CREATE VIEW all_adjustments AS SELECT * FROM adjustments');
    $db->run('CREATE VIEW fixed_width(delta) AS SELECT * FROM all_adjustments');
    $before = schema_state($db);
    foreach (['total'=>'combined','extra'=>'fixed_width'] as $name=>$view) {
      $p = ms_sqlite_alter_preview($db,'adjustments',adding(['name'=>$name]));
      same(strpos(implode("\n",$p['dependencies']),$view) !== false,true);
      rejects(static fn() => ms_sqlite_alter_execute($db,$p['token'],true));
      same(schema_state($db),$before);
    }
  });
  check('Adding a column cannot invalidate positional inserts inside triggers', static function () use ($db): void {
    $db->run('CREATE TABLE queue(item TEXT)');
    $db->run('CREATE TABLE logs(message TEXT)');
    foreach (['INSERT','UPDATE OF item','DELETE'] as $event) {
      $db->run("CREATE TRIGGER log_queue AFTER $event ON queue BEGIN INSERT INTO logs VALUES ('processed'); END");
      $before = schema_state($db);
      $p = ms_sqlite_alter_preview($db,'logs',adding());
      rejects(static fn() => ms_sqlite_alter_execute($db,$p['token'],true));
      same(schema_state($db),$before);
      same(db_all($db,'SELECT * FROM logs'),[]);
      $db->run('DROP TRIGGER log_queue');
    }
  });
  check('A fresh connection to a replacement file with identical schema requires a new preview', static function () use ($root): void {
    $path = $root . '/replacement.sqlite';
    copy($root . '/other.sqlite',$path);
    $original = new MSSQLiteDatabase($path);
    $p = ms_sqlite_alter_preview($original,'items',adding());
    $original->close();
    rename($path,$path . '.old');
    copy($path . '.old',$path);
    $replacement = new MSSQLiteDatabase($path);
    $before = schema_state($replacement);
    if (fileinode($path) !== fileinode($path . '.old')) {
      rejects(static fn() => ms_sqlite_alter_execute($replacement,$p['token'],true));
      same(schema_state($replacement),$before);
    }
    $replacement->close();
  });
  if ($canRenameColumn) check('Ambiguous column rename rolls back and releases the write lock', static function () use ($db,$second): void {
    $db->run('CREATE TABLE left_side(original TEXT)');
    $db->run('CREATE TABLE right_side(collision TEXT)');
    $db->run('CREATE VIEW joined AS SELECT original FROM left_side, right_side');
    $before = schema_state($db);
    $p = ms_sqlite_alter_preview($db,'left_side',['operation'=>'rename_column','column'=>'original','new_name'=>'collision']);
    rejects(static fn() => ms_sqlite_alter_execute($db,$p['token'],true));
    same(schema_state($db),$before);
    $second->run("INSERT INTO left_side(original) VALUES ('still writable')");
    same(db_one($db,'SELECT original FROM left_side')['original'],'still writable');
  });

  if (version_compare($db->server_info,'3.37.0','>=')) check('STRICT and WITHOUT ROWID restrictions survive edits', static function () use ($db): void {
    $db->run('CREATE TABLE strict_items(id TEXT PRIMARY KEY) STRICT, WITHOUT ROWID');
    rejects(static fn() => ms_sqlite_alter_preview($db,'strict_items',adding(['type'=>'NUMERIC'])));
    foreach (['INTEGER','REAL','BLOB'] as $type) {
      $badDefault = adding(['type'=>$type,'default_kind'=>'text','default_value'=>'not a number']);
      rejects(static fn() => ms_sqlite_alter_preview($db,'strict_items',$badDefault));
    }
    apply_edit($db,'strict_items',adding(['type'=>'ANY','default_kind'=>'null']));
    $db->run("INSERT INTO strict_items VALUES('key','001')");
    same(db_one($db,'SELECT note FROM strict_items')['note'],'001');
    rejects(static fn() => $db->run('SELECT rowid FROM strict_items'));
  });
  if (version_compare($db->server_info,'3.31.0','>=')) check('Generated columns cannot be renamed', static function () use ($db): void {
    $db->run('CREATE TABLE totals(n INTEGER, doubled INTEGER GENERATED ALWAYS AS (2*n) STORED)');
    rejects(static fn() => ms_sqlite_alter_preview($db,'totals',['operation'=>'rename_column','column'=>'doubled','new_name'=>'twice']));
  });
  check('New names cannot shadow implicit rowid aliases', static function () use ($db): void {
    foreach (['RowID','oID','_rowid_'] as $name) {
      rejects(static fn() => ms_sqlite_alter_preview($db,'audit',adding(['name'=>$name])));
      rejects(static fn() => ms_sqlite_alter_preview($db,'audit',['operation'=>'rename_column','column'=>'entry','new_name'=>$name]));
    }
  });
  check('Missing, internal, view and index targets are rejected', static function () use ($db): void {
    foreach (['missing','sqlite_master','sqlite_sequence','titles','by_title'] as $name) {
      rejects(static fn() => ms_sqlite_alter_preview($db,$name,adding()));
    }
  });
  if (db_one($db,"SELECT sqlite_compileoption_used('ENABLE_FTS5') AS fts")['fts']) {
    check('Virtual tables and their shadow tables are rejected', static function () use ($db): void {
      $db->run('CREATE VIRTUAL TABLE docs USING fts5(body)');
      if (version_compare($db->server_info,'3.26.0','>=')) {
        $db->run('CREATE TABLE t(body TEXT)');
        apply_edit($db,'t',['operation'=>'rename_table','new_name'=>'articles']);
        $db->run("CREATE VIRTUAL TABLE search USING fts5(body, content='articles')");
        rejects(static fn() => ms_sqlite_alter_preview($db,'articles',['operation'=>'rename_table','new_name'=>'news']));
      }
      foreach (['docs','docs_data','docs_content'] as $name) rejects(static fn() => ms_sqlite_alter_preview($db,$name,adding()));
    });
  }
  $bad = [
    'drop'=>['operation'=>'drop_column','column'=>'note'],
    'rebuild'=>['operation'=>'rebuild'],
    'mixed operations'=>['operation'=>'rename_table','new_name'=>'new_audit','columns'=>[['name'=>'bad','type'=>'INTEGER']]],
    'nested operation'=>['operation'=>['rename_table']],
    'reserved table'=>['operation'=>'rename_table','new_name'=>'SQLite_hidden'],
    'table collision'=>['operation'=>'rename_table','new_name'=>'AUDIT'],
    'view collision'=>['operation'=>'rename_table','new_name'=>'titles'],
    'missing source'=>['operation'=>'rename_column','column'=>'missing','new_name'=>'ok'],
    'no-op rename'=>['operation'=>'rename_column','column'=>'entry','new_name'=>'entry'],
    'multiple additions'=>['operation'=>'add_column','columns'=>[['name'=>'a','type'=>'TEXT'],['name'=>'b','type'=>'TEXT']]],
    'duplicate column'=>adding(['name'=>'ENTRY']),
    'invalid identifier'=>adding(['name'=>"bad\0name"]),
    'invalid UTF-8'=>adding(['name'=>"bad\xff"]),
    'nested input'=>adding(['name'=>['note']]),
    'type injection'=>adding(['type'=>'TEXT; DROP TABLE products; --']),
    'number injection'=>adding(['default_kind'=>'number','default_value'=>'1; DROP TABLE products']),
    'non-finite number'=>adding(['default_kind'=>'number','default_value'=>'1e999']),
    'unsupported collation'=>adding(['collation'=>'unknown']),
    'missing NOT NULL default'=>adding(['not_null'=>'1']),
    'NOT NULL DEFAULT NULL'=>adding(['not_null'=>'1','default_kind'=>'null']),
    'timestamp default'=>adding(['default_kind'=>'CURRENT_TIMESTAMP']),
    'expression default'=>adding(['default_kind'=>'expression','default_value'=>'1+2']),
    'CHECK'=>adding(['check'=>'1']),
    'generated expression'=>adding(['generated'=>'1+2']),
    'foreign key'=>adding(['ref_table'=>'stock','ref_column'=>'id'])
  ];
  foreach (['primary','unique','auto_increment'] as $flag) $bad[$flag] = adding([$flag=>'1']);
  foreach ($bad as $name=>$input) check('Reject ' . $name, static function () use ($db,$input): void {
    rejects(static fn() => ms_sqlite_alter_preview($db,'audit',$input));
  });
} finally {
  $db = $other = $second = $native = null;
  foreach (glob($root . '/*') ?: [] as $path) unlink($path);
  rmdir($root);
}
echo "$checks checks, $failures failures\n";
exit($failures ? 1 : 0);
