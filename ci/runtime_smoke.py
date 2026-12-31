"""Boot the built image and PostgreSQL on an internal network; no target scans."""
import json
from pathlib import Path
import subprocess
import sys
import time
import uuid

IMAGE = sys.argv[1] if len(sys.argv) > 1 else 'failsafe-security/artex:ci'
PG_IMAGE = 'postgres:16-alpine@sha256:0cefaabd882e42bcb2a2f3dc56d3ce4770560ba62fd7f197f1a2e008fd5731ab'
name = 'artex-smoke-' + uuid.uuid4().hex[:10]
pg, app, data, keys = (name + suffix for suffix in ('-pg', '-app', '-data', '-keys'))


def docker(*args, check=True, input=None):
    result = subprocess.run(['docker', *args], input=input, text=True, capture_output=True, timeout=180)
    if check and result.returncode:
        raise RuntimeError(f'docker {args[0]} failed ({result.returncode}):\n{result.stdout}\n{result.stderr}')
    return result


def api(path, method='GET', payload=None, token=None):
    # Values are serialized as Python literals, never interpolated into a shell.
    program = '''import json,urllib.request,urllib.error
request=urllib.request.Request('http://127.0.0.1:8787'+PATH,method=METHOD,
 data=None if PAYLOAD is None else json.dumps(PAYLOAD).encode(),
 headers={'Content-Type':'application/json',**({'Authorization':'Bearer '+TOKEN} if TOKEN else {})})
try:
 response=urllib.request.urlopen(request,timeout=10)
except urllib.error.HTTPError as error:
 response=error
raw=response.read().decode()
try: body=json.loads(raw)
except ValueError: body=raw
print(json.dumps({'status':response.status,'body':body}))
'''
    prelude = f'PATH={path!r}\nMETHOD={method!r}\nPAYLOAD={payload!r}\nTOKEN={token!r}\n'
    return json.loads(docker('exec', app, 'python3', '-c', prelude + program).stdout)


def expect(result, status):
    assert result['status'] == status, f'Expected HTTP {status}, got {result["status"]}'
    return result['body']


try:
    docker('network', 'create', '--internal', name)
    for volume in (data, keys):
        docker('volume', 'create', volume)
    docker('run', '-d', '--name', pg, '--network', name,
           '-e', 'POSTGRES_USER=artex', '-e', 'POSTGRES_PASSWORD=smoke-db-fixture',
           '-e', 'POSTGRES_DB=artex', PG_IMAGE)
    for attempt in range(60):
        if docker('exec', pg, 'pg_isready', '-U', 'artex', check=False).returncode == 0:
            break
        time.sleep(1)
    else:
        raise RuntimeError('PostgreSQL did not become ready')
    docker('run', '-d', '--name', app, '--network', name,
           '--security-opt', 'no-new-privileges:true', '--shm-size=1g',
           '-e', f'ARTEX_PG_DSN=postgres://artex:smoke-db-fixture@{pg}:5432/artex?sslmode=disable',
           '-v', data + ':/app/data', '-v', keys + ':/app/keys',
           '-v', str(Path(__file__).resolve().parent) + ':/ci:ro', IMAGE)
    for attempt in range(90):
        if docker('exec', app, 'curl', '-fsS', 'http://127.0.0.1:8787/api/health', check=False).returncode == 0:
            break
        time.sleep(1)
    else:
        raise RuntimeError('ARTEX did not become healthy')
    expect(api('/'), 200)
    expect(api('/api/tasks'), 401)
    password = 'ARTEX-smoke-fixture-2026!'
    token = expect(api('/api/auth/init', 'POST', {'password': password}), 200)['token']
    expect(api('/api/auth/login', 'POST', {'username': 'ARTEX', 'password': 'wrong', 'captcha': 'smoke-canary'}), 401)
    expect(api('/api/auth/login', 'POST', {'username': 'ARTEX', 'password': password}), 200)
    expect(api('/api/tasks', token=token), 200)
    # A fresh database holds the rules that put a runtime install in front of
    # the operator, and the image holds the inventory agents are told about.
    rules = expect(api('/api/intercept/rules', token=token), 200)
    rules = rules if isinstance(rules, list) else rules.get('rules', [])
    install_rules = [rule for rule in rules if rule['name'].startswith('[Built-in] Runtime install')]
    assert len(install_rules) == 4, [rule['name'] for rule in rules]
    assert all(rule['enabled'] and rule['action'] == 'ask' for rule in install_rules), install_rules
    docker('exec', app, 'test', '-s', '/app/tool-inventory.txt')
    # The same database bounds the assessment tools: denials for a limit raised
    # above its ceiling and for sqlmap's write and takeover options, an ask for
    # SQL of the agent's own. The image holds the defaults its wrapper applies.
    by_action = {'deny': set(), 'ask': set()}
    for rule in rules:
        if rule['name'].startswith(('[Built-in] Rate limit: ', '[Built-in] sqlmap: ', '[Built-in] Tool self-update: ', '[Built-in] nuclei: ',
                                    '[Built-in] Relay: ', '[Built-in] Account lockout: ', '[Built-in] Directory write: ',
                                    '[Built-in] Third-party disclosure: ')):
            assert rule['enabled'], rule
            by_action[rule['action']].add(rule['name'])
    # Nine denials for hydra, ffuf, httpx, nmap, masscan and sqlmap, eight for
    # nuclei, two for dnsx and subfinder. Two asks for sqlmap, four for the
    # internal-network tools, one for subfinder.
    assert len(by_action['deny']) == 19 and len(by_action['ask']) == 7, by_action
    # The internal-network tools start, by both names, from a running container.
    names = docker('exec', app, 'sh', '-c', 'for tool in nxc netexec certipy certipy-ad secretsdump.py impacket-secretsdump; do command -v "$tool"; done').stdout.split()
    assert len(names) == 6, names
    docker('exec', app, 'python3', '-c', 'import impacket, requests')
    docker('exec', app, 'test', '-s', '/app/tool-defaults.txt')
    wrapped = docker('exec', app, 'sh', '-c', 'for tool in hydra ffuf httpx nuclei dnsx subfinder; do readlink -f "$(command -v "$tool")"; done').stdout.split()
    assert wrapped == ['/usr/local/bin/artex-tool-wrapper'] * 6, wrapped
    # dnsx is given the running container's own name servers, not its built-in
    # list of public resolvers, also when its input comes from a pipe.
    resolvers = docker('exec', app, 'sh', '-c', "awk '$1 == \"nameserver\" { print $2 }' /etc/resolv.conf | paste -sd, -").stdout.strip()
    shown = docker('exec', app, 'sh', '-c', 'echo example.com | ARTEX_TOOL_SHOW=1 dnsx').stdout.split()
    assert resolvers and shown[-2:] == ['-r', resolvers], (resolvers, shown)
    names = docker('exec', app, 'sh', '-c', 'for tool in testssl testssl.sh sslscan; do command -v "$tool"; done').stdout.split()
    assert len(names) == 3, names
    # nuclei scans with the baked templates from inside a container that has no
    # route out: this network is internal, so a download would fail the run.
    listed = docker('exec', app, 'sh', '-c', 'nuclei -tl -silent | wc -l').stdout.strip()
    assert int(listed) > 5000, listed
    update = expect(api('/api/update/check?force=1', token=token), 200)
    assert update['disabled'] is True and update['has_update'] is False
    expect(api('/api/update/apply', 'POST', {}, token), 403)
    expect(api('/api/update/rollback', 'POST', {}, token), 403)
    print(docker('exec', app, 'node', '/ci/api-recon-smoke.js').stdout.strip())
    print(docker('exec', app, 'node', '/ci/browser-mcp-smoke.cjs').stdout.strip())
    raw_scan = docker('exec', app, 'nmap', '-sS', '-p', '8787', '127.0.0.1').stdout
    assert '8787/tcp open' in raw_scan, raw_scan
    stopped = time.monotonic()
    docker('stop', '--time', '15', app)
    state = json.loads(docker('inspect', '--format', '{{json .State}}', app).stdout)
    assert state['ExitCode'] == 0 and not state['OOMKilled'], state
    print(f'Graceful SIGTERM: exit 0 in {time.monotonic() - stopped:.2f}s')
    docker('start', app)
    for attempt in range(60):
        if docker('exec', app, 'curl', '-fsS', 'http://127.0.0.1:8787/api/health', check=False).returncode == 0:
            break
        time.sleep(1)
    else:
        raise RuntimeError('ARTEX did not become healthy after restart')
    expect(api('/api/tasks', token=token), 200)
    print('Runtime smoke: embedded UI, PostgreSQL, auth, updater, browsers, raw scan, shutdown and persisted JWT passed')
except Exception:
    for container in (app, pg):
        print(docker('logs', '--tail', '80', container, check=False).stderr, file=sys.stderr)
    raise
finally:
    for container in (app, pg):
        docker('rm', '-f', container, check=False)
    docker('network', 'rm', name, check=False)
    for volume in (data, keys):
        docker('volume', 'rm', volume, check=False)
