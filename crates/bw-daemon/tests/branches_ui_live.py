#!/usr/bin/env python3
"""Opt-in live branch API verification, only against an isolated local test daemon.
BW_BRANCH_UI_TEST_HOME must identify the daemon's isolated *_test home.
Uses real engine-backed branches; no mocked engine or fabricated telemetry.
"""
import json, os, pathlib, urllib.request, urllib.error, urllib.parse
home = pathlib.Path(os.environ['BW_BRANCH_UI_TEST_HOME']).resolve()
assert home.name.endswith('_test') and home.is_dir(), 'An existing isolated *_test home is required'
base = os.environ.get('BW_BRANCH_UI_URL','http://127.0.0.1:17434')
assert urllib.parse.urlparse(base).hostname == '127.0.0.1'
token = os.environ['BW_BRANCH_UI_TOKEN']
instance = 'app-db'

def call(method, path, body=None, expected=(200,201), auth=True):
    headers={'Content-Type':'application/json'}
    if auth: headers['Authorization']='Bearer '+token
    request=urllib.request.Request(base+path,data=None if body is None else json.dumps(body).encode(),headers=headers,method=method)
    try:
        with urllib.request.urlopen(request,timeout=45) as response: status=response.status; raw=response.read()
    except urllib.error.HTTPError as error: status=error.code;raw=error.read()
    assert status in expected,(method,path,status,raw.decode()[:300])
    return json.loads(raw) if raw else None

def branch_path(name,suffix=''):
    return '/v1/branches/'+urllib.parse.quote(name,safe='')+suffix+'?instance='+instance

def action(name, action, **payload):
    return call('POST',branch_path(name,'/'+action),{'instance':instance,**payload})

def create(name,parent='main'):
    return call('POST','/v1/branches',{'instance':instance,'name':name,'from':parent,'ttl_minutes':1440})

call('GET','/v1/branches/overview?instance='+instance,expected=(401,),auth=False)
start=call('GET','/v1/branches/overview?instance='+instance)
assert any(v['name']=='main' for v in start)
assert all(pathlib.Path(v['data_dir']).is_relative_to(home) for v in start), 'Daemon does not serve the declared test home'
assert all(v['instance']==instance for v in start)
assert not any(v['name'] in ('feat/billing','agent/codex-fix') for v in start), 'Use a fresh test home'
parent=create('feat/billing')
assert parent['parent_branch']=='main' and parent['engine']=='sqlite' and parent['port']==0
action('feat/billing','exec',sql='CREATE TABLE invoices(id INTEGER PRIMARY KEY, amount INTEGER)')
action('feat/billing','exec',sql='INSERT INTO invoices VALUES (1, 4200)')
child=create('agent/codex-fix','feat/billing')
assert child['parent_branch']=='feat/billing'
action('agent/codex-fix','exec',sql='ALTER TABLE invoices ADD COLUMN note TEXT')
action('agent/codex-fix','exec',sql="INSERT INTO invoices(id,amount,note) VALUES(2,1250,'isolated')")
# Compare the child against its real parent, rather than a synthetic schema fixture.
diff=call('GET',branch_path('agent/codex-fix','/diff')+'&against='+urllib.parse.quote('feat/billing',safe=''))
assert 'invoices' in diff['schema_diff']['ddl_changed_tables']
rows=diff['schema_diff']['row_count_deltas']
assert any(v['table']=='invoices' and v['rows_before']==1 and v['rows_after']==2 for v in rows)
snapshot=action('agent/codex-fix','snapshot',tag='before-review')
assert len(snapshot['tree_sha256'])==64
assert pathlib.Path(parent['data_dir']).is_dir()
action('agent/codex-fix','retention',pinned=True)
call('DELETE',branch_path('agent/codex-fix'),expected=(400,403,409))
assert call('GET',branch_path('agent/codex-fix'))['branch']['name']=='agent/codex-fix'
action('agent/codex-fix','retention',extend_minutes=1440)
values=call('GET','/v1/branches/overview?instance='+instance)
pinned=next(v for v in values if v['name']=='agent/codex-fix')
assert pinned['pinned'] and pinned['ttl_minutes']>=2880
assert 'disk_usage' in pinned and 'connection_uri' in pinned
assert 'cow_delta_bytes' not in pinned, 'Allocated bytes must not be presented as exclusive delta'
action('agent/codex-fix','sleep')
assert call('GET',branch_path('agent/codex-fix'))['branch']['state']=='SLEEPING'
action('agent/codex-fix','wake')
# Both independent lock APIs must block destructive HTTP actions.
call('POST','/v1/multiplayer/locks/claim',{'instance':instance,'branch':'agent/codex-fix','agent_id':'codex','ttl_sec':3600})
call('DELETE',branch_path('agent/codex-fix'),expected=(409,))
call('POST',branch_path('agent/codex-fix','/sleep'),{'instance':instance},expected=(409,))
call('POST','/v1/multiplayer/locks/release',{'instance':instance,'branch':'agent/codex-fix','agent_id':'codex'})
action('agent/codex-fix','retention',pinned=False)
# Leave the real branches and snapshot available for visual/UI verification.
print('PASS: real SQLite nested forks, schema/data isolation, snapshots, pin/delete protection, TTL, sleep/wake, multiplayer locks, and unpin')
