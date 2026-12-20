#!/usr/bin/env python3
"""Opt-in real SQLite snapshot lifecycle test against an isolated local daemon."""
import json
import os
from pathlib import Path
import time
import urllib.error
import urllib.parse
import urllib.request

home = Path(os.environ['BW_BRANCH_UI_TEST_HOME']).resolve()
assert home.name.endswith('_test') and home.is_dir(), 'An isolated existing test home is required'
base = os.environ.get('BW_BRANCH_UI_URL', 'http://127.0.0.1:17434')
assert urllib.parse.urlparse(base).hostname == '127.0.0.1'
token = os.environ['BW_BRANCH_UI_TOKEN']
instance = 'app-db'

def call(method, path, body=None, expected=(200, 201), auth=True):
    headers = {'Content-Type': 'application/json'}
    if auth:
        headers['Authorization'] = 'Bearer ' + token
    req = urllib.request.Request(base + path, data=None if body is None else json.dumps(body).encode(), headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=45) as response:
            status, raw = response.status, response.read()
    except urllib.error.HTTPError as error:
        status, raw = error.code, error.read()
    assert status in expected, (method, path, status, raw.decode()[:500])
    return json.loads(raw) if raw else None

def action(snapshot, kind, **extra):
    return call('POST', '/v1/snapshots/' + urllib.parse.quote(snapshot, safe='') + '/actions', dict(instance=instance, action=kind, **extra))

def branch_path(name, suffix=''):
    return '/v1/branches/' + urllib.parse.quote(name, safe='') + suffix

def sql(name, query):
    return call('POST', branch_path(name, '/exec'), dict(instance=instance, sql=query))

def restore(snapshot, branch, mode='fork', execute=False, **extra):
    return call('POST', '/v1/snapshots/restore', dict(instance=instance, snapshot=snapshot, branch=branch, mode=mode, execute=execute, **extra))

call('GET', '/v1/snapshots?instance=' + instance, expected=(401,), auth=False)
branches = call('GET', '/v1/branches/overview?instance=' + instance)
assert any(Path(b['data_dir']).resolve().is_relative_to(home) for b in branches)
assert next(b for b in branches if b['name'] == 'main')['engine'] == 'sqlite'
name = 'verify/snapshot-' + str(time.time_ns())
second = name + '-fork'
created_branches = []
created_snapshots = []
try:
    capture = call('POST', '/v1/snapshots', dict(instance=instance, branch='feat/billing', tag=name, trigger='pre-agent', pinned=True))
    snapshot = capture['snapshot']['snapshot_id']
    created_snapshots.append(snapshot)
    assert capture['verification']['verified'] is True
    assert capture['verification']['manifest_present'] is True
    call('POST', '/v1/snapshots/' + snapshot + '/actions', dict(instance='analytics_test', action='verify'), expected=(404,))
    call('POST', '/v1/snapshots/' + snapshot + '/actions', dict(instance=instance, action='delete', confirmation=snapshot), expected=(400, 409))
    assert restore(snapshot, name)['ready'] is True
    restore(snapshot, name, execute=True)
    created_branches.append(name)
    sql(name, "CREATE TABLE snapshot_review (id INTEGER PRIMARY KEY, value TEXT)")
    sql(name, "INSERT INTO snapshot_review VALUES (1,'before-rollback')")
    changed = call('POST', '/v1/snapshots', dict(instance=instance, branch=name, tag=name + '-changed'))['snapshot']['snapshot_id']
    created_snapshots.append(changed)
    sql(name, "UPDATE snapshot_review SET value='after-snapshot' WHERE id=1")
    plan = restore(changed, name, mode='inplace')
    assert plan['ready'] is True
    result = restore(changed, name, mode='inplace', execute=True, confirmation=name)
    safety = result['result']['safety_snapshot']['snapshot_id']
    created_snapshots.append(safety)
    assert result['result']['safety_snapshot']['pinned'] is True
    assert 'before-rollback' in json.dumps(sql(name, 'SELECT value FROM snapshot_review WHERE id=1'))
    restore(snapshot, second, execute=True)
    created_branches.append(second)
    difference = action(changed, 'diff', against=snapshot, against_snapshot=True)
    assert any(row['table'] == 'snapshot_review' and row['before']['rows'] == 1 and row['after'] is None for row in difference['schema_diff']['tables'])
    call('POST', '/v1/snapshots/restore', dict(instance=instance, snapshot=snapshot, branch=name, mode='fork'), expected=(409,))
    call('POST', '/v1/snapshots/restore', dict(instance=instance, snapshot=snapshot, branch='main', mode='inplace'), expected=(403,))
    call('POST', '/v1/snapshots/restore', dict(instance=instance, snapshot=snapshot, branch=name + '-missing', mode='inplace'), expected=(404,))
    unsupported = restore(snapshot, name + '-time', target_kind='time', coordinate='2026-12-16T00:00:00Z')
    assert unsupported['ready'] is False
    assert action(snapshot, 'verify')['verified'] is True
    print('PASS: genuine SQLite capture, manifests, scope, pin guards, clone, diff, safe fork, in-place safety snapshot, restored rows, preflight guards, and unsupported precise replay')
finally:
    for branch in reversed(created_branches):
        call('DELETE', branch_path(branch) + '?instance=' + instance, expected=(200, 204))
    for snapshot in reversed(created_snapshots):
        action(snapshot, 'pin', pinned=False)
        action(snapshot, 'delete', confirmation=snapshot)
