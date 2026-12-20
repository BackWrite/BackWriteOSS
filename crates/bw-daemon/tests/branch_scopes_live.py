#!/usr/bin/env python3
"""Opt-in real SQLite branch scope/policy qualification in an isolated test home."""
import json
import os
import sqlite3
from pathlib import Path
import time
import urllib.error
import urllib.parse
import urllib.request

home = Path(os.environ['BW_BRANCH_UI_TEST_HOME']).resolve()
assert home.name.endswith('_test') and home.is_dir(), 'Isolated test home required'
origin = os.environ.get('BW_BRANCH_UI_URL', 'http://127.0.0.1:17434')
assert urllib.parse.urlparse(origin).hostname == '127.0.0.1'
token = os.environ['BW_BRANCH_UI_TOKEN']
instance = 'app-db'
prefix = 'scope-qa/' + str(time.time_ns())
created = []


def call(method, path, body=None, expected=(200, 201)):
    request = urllib.request.Request(origin + path, method=method,
        data=None if body is None else json.dumps(body).encode(),
        headers={'Authorization': 'Bearer ' + token, 'Content-Type': 'application/json'})
    try:
        with urllib.request.urlopen(request, timeout=45) as response:
            status, raw = response.status, response.read()
    except urllib.error.HTTPError as error:
        status, raw = error.code, error.read()
    assert status in expected, (method, path, status, raw.decode()[:500])
    return json.loads(raw) if raw else None


def path(name, suffix=''):
    return '/v1/branches/' + urllib.parse.quote(name, safe='') + suffix


def sql(name, statement, expected=(200,)):
    return call('POST', path(name, '/exec'), {'instance': instance, 'sql': statement}, expected)


def create(suffix, parent, **settings):
    name = prefix + '/' + suffix
    result = call('POST', '/v1/branches', dict(instance=instance, name=name, **{'from': parent}, **settings))
    created.append(name)
    assert result['name'] == name
    assert Path(result['data_dir']).resolve().is_relative_to(home)
    return name


def count(name, table):
    return int(sql(name, 'SELECT count(*) FROM "' + table + '"')['rows'][0][0])


catalog = call('GET', '/v1/branches/overview?instance=' + instance)
main = next(branch for branch in catalog if branch['name'] == 'main')
assert main['engine'] == 'sqlite' and Path(main['data_dir']).resolve().is_relative_to(home)
try:
    source = create('source', 'main', ast_mode='permissive', assigned_role='read_write')
    sql(source, 'CREATE TABLE qa_people(id INTEGER PRIMARY KEY,email TEXT UNIQUE)')
    sql(source, 'CREATE TABLE qa_orders(id INTEGER PRIMARY KEY,person_id INTEGER REFERENCES qa_people(id),amount INTEGER)')
    sql(source, "INSERT INTO qa_people VALUES(1,'alice@example.test'),(2,'bob@example.test'),(3,'cara@example.test')")
    sql(source, 'INSERT INTO qa_orders VALUES(10,1,100),(11,2,200),(12,3,300)')
    sql(source, 'CREATE TABLE sqliteCustomers(id INTEGER PRIMARY KEY,email TEXT)')
    sql(source, "INSERT INTO sqliteCustomers VALUES(1,'private@example.test')")
    source_data = call('GET', path(source) + '?instance=' + instance)['branch']
    source_file = Path(source_data['data_dir']).resolve().joinpath('main.sqlite')
    assert source_file.is_relative_to(home)
    deleted_secret = 'deleted-source-private-payload-9481'.encode() * 100
    with sqlite3.connect(source_file) as database:
        database.execute('PRAGMA secure_delete=OFF')
        database.execute('CREATE TABLE qa_deleted_payload(id INTEGER PRIMARY KEY,payload TEXT)')
        database.executemany('INSERT INTO qa_deleted_payload VALUES(?,?)',
            [(index, deleted_secret.decode()) for index in range(1, 21)])
        database.execute('DELETE FROM qa_deleted_payload WHERE id < 20')
    with sqlite3.connect(source_file) as database:
        assert database.execute('PRAGMA wal_checkpoint(TRUNCATE)').fetchone()[0] == 0
    assert deleted_secret in source_file.read_bytes(), 'Missing real deleted-data fixture'
    full = create('full', source, scope_mode='full-cow')
    assert (count(full, 'qa_people'), count(full, 'qa_orders')) == (3, 3)
    assert count(full, 'sqliteCustomers') == 1
    schema = create('schema', source, scope_mode='schema-only')
    assert (count(schema, 'qa_people'), count(schema, 'qa_orders')) == (0, 0)
    assert count(schema, 'sqliteCustomers') == 0
    selected = create('selected-data', source, scope_mode='selected-with-data', selected_tables=['qa_orders'], auto_fk=True)
    assert (count(selected, 'qa_people'), count(selected, 'qa_orders')) == (3, 3)
    empty = create('selected-empty', source, scope_mode='selected-without-data', selected_tables=['qa_orders'], auto_fk=True)
    assert (count(empty, 'qa_people'), count(empty, 'qa_orders')) == (0, 0)
    subset = create('subset', source, scope_mode='subset', selected_tables=['qa_people'], row_limit=1, row_filter='id <= 2')
    assert count(subset, 'qa_people') == 1
    synthetic = create('synthetic', source, scope_mode='synthetic-seed', row_limit=2)
    assert (count(synthetic, 'qa_people'), count(synthetic, 'qa_orders')) == (2, 2)
    assert count(synthetic, 'sqliteCustomers') == 2
    synthetic_result = sql(synthetic, 'SELECT email FROM qa_people')
    # The masked-agent gateway must not expose the generated email values.
    assert len(synthetic_result['rows']) == 2
    assert all(row[0].startswith('bidx:') for row in synthetic_result['rows']), synthetic_result
    synthetic_data = call('GET', path(synthetic) + '?instance=' + instance)['branch']
    synthetic_file = Path(synthetic_data['data_dir']).resolve().joinpath('main.sqlite')
    assert synthetic_file.is_relative_to(home)
    with sqlite3.connect(synthetic_file.as_uri() + '?mode=ro', uri=True) as database:
        emails = database.execute('SELECT email FROM qa_people').fetchall()
        assert len(emails) == 2 and all(email.endswith('@example.test') for (email,) in emails)
        assert not {'alice@example.test', 'bob@example.test', 'cara@example.test'}.intersection(email for (email,) in emails)
        assert database.execute('PRAGMA foreign_key_check').fetchall() == []
    for zero_real_rows in (schema, empty, synthetic):
        directory = Path(call('GET', path(zero_real_rows) + '?instance=' + instance)['branch']['data_dir']).resolve()
        assert directory.is_relative_to(home)
        for sqlite_file in directory.glob('main.sqlite*'):
            assert deleted_secret not in sqlite_file.read_bytes(), (zero_real_rows, sqlite_file.name)
    override = create('override', source, scope_mode='subset', selected_tables=['qa_people'], schema_only_tables=['qa_people'], row_limit=1)
    assert count(override, 'qa_people') == 0
    readonly = create('readonly', source, assigned_role='read_only')
    sql(readonly, 'UPDATE qa_people SET email=\'changed@example.test\' WHERE id=1', expected=(400, 403))
    sql(full, 'DROP TABLE qa_people', expected=(400, 403, 409))
    scrubbed = create('scrubbed', source, pii_mode='scrub-clone')
    inspected = call('GET', path(scrubbed) + '?instance=' + instance)
    data = inspected.get('branch', inspected)
    file = Path(data['data_dir']).resolve().joinpath('main.sqlite')
    assert file.is_relative_to(home)
    with sqlite3.connect(file.as_uri() + '?mode=ro', uri=True) as database:
        assert database.execute('SELECT email FROM qa_people WHERE id=1').fetchone()[0] == 'a***@example.test'
        assert database.execute('SELECT email FROM sqliteCustomers WHERE id=1').fetchone()[0] == 'p***@example.test'
        assert database.execute('PRAGMA foreign_key_check').fetchall() == []
    assert (count(source, 'qa_people'), count(source, 'qa_orders')) == (3, 3)
    main_after = next(branch for branch in call('GET', '/v1/branches/overview?instance=' + instance) if branch['name'] == 'main')
    assert main_after['branch_id'] == main['branch_id']
    print('PASS: six real SQLite scopes, FK parents, per-table override, physical PII scrub, read-only/strict guards, source isolation')
finally:
    for name in reversed(created):
        call('DELETE', path(name) + '?instance=' + instance, expected=(200, 204))
