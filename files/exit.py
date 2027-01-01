"""Run locally on the new host only. No secret output."""
import json, os, re, secrets, sqlite3, subprocess, sys, uuid
from pathlib import Path
from urllib.request import build_opener, ProxyHandler, Request

def save(path, obj):
    tmp=path.with_suffix('.tmp')
    tmp.write_text(json.dumps(obj,indent=2)+'\n')
    tmp.replace(path)

def cli(*args):
    return subprocess.check_output(['./x-ui',*args],text=True)

def init(folder,db,domain):
    state=folder/'access.json'
    if not state.exists():
        if db.exists(): raise RuntimeError('Refusing to adopt an existing database')
        pair=subprocess.check_output(['bin/xray-linux-amd64','x25519'],text=True).splitlines()
        private,public=[x.split(':',1)[1].strip() for x in pair[:2]]
        if not all(re.fullmatch('[a-zA-Z0-9_-]{43}',v) for v in [private,public]): raise ValueError('key format')
        save(state,dict(domain=domain,private=private,public=public,shortId=secrets.token_hex(8),
                        uuid=str(uuid.uuid4()),user='admin'+secrets.token_hex(5),
                        password=secrets.token_urlsafe(27),path='/'+secrets.token_hex(16)+'/'))
    a=json.loads(state.read_text())
    if a['domain']!=domain: raise ValueError('Domain changed')
    if a.get('ready'):
        if not db.exists(): raise ValueError('Database missing')
        return
    cli('migrate')
    cli('setting','-listenIP','127.0.0.1','-port','25544','-webBasePath',a['path'],
        '-username',a['user'],'-password',a['password'])
    with sqlite3.connect(db) as con:
        con.execute("DELETE FROM settings WHERE key='subEnable'")
        con.execute("INSERT INTO settings(key,value) VALUES ('subEnable','false')")
        cfg=dict(con.execute('SELECT key,value FROM settings'))
        if cfg.get('webListen')!='127.0.0.1' or cfg.get('webPort')!='25544': raise RuntimeError('unsafe panel')
    a['token']=re.search(r'^apiToken:\s*(\S+)',cli('setting','-getApiToken','-tokenName','exit-bootstrap'),re.M)[1]
    a['ready']=True
    save(state,a)
    print('initialized')

def provision(folder,port=443,listen='0.0.0.0'):
    a=json.loads((folder/'access.json').read_text())
    def api(route,data=None):
        req=Request('http://127.0.0.1:25544'+a['path']+'panel/api/inbounds/'+route,
                    None if data is None else json.dumps(data).encode(),
                    headers={'Content-Type':'application/json','Authorization':'Bearer '+a['token']})
        with build_opener(ProxyHandler({})).open(req,timeout=12) as res: result=json.load(res)
        if not result.get('success'): raise RuntimeError('3x-ui API rejected '+route)
        return result.get('obj')
    def exists():
        rows=api('list')
        if not rows:return False
        if len(rows)!=1: raise RuntimeError('Unexpected inbounds')
        i=rows[0]
        s=i['streamSettings']
        r=s['realitySettings']
        clients=i['settings']['clients']
        if not (i['enable'] and i['protocol']=='vless' and i['port']==port and
                s['security']=='reality' and r['serverNames']==[a['domain']] and
                r['shortIds']==[a['shortId']] and len(clients)==1 and clients[0]['id']==a['uuid']):
            raise RuntimeError('Unexpected inbound, manual review required')
        return True
    if not exists():
        client=dict(id=a['uuid'],email='entry',enable=True,flow='',subId=secrets.token_hex(8))
        reality=dict(show=False,xver=0,target='127.0.0.1:8443',serverNames=[a['domain']],
                     privateKey=a['private'],shortIds=[a['shortId']],settings=dict(publicKey=a['public'],fingerprint='chrome',serverName=a['domain'],spiderX='/'))
        stream=dict(network='tcp',security='reality',realitySettings=reality,tcpSettings={'header':{'type':'none'}})
        api('add',dict(remark='exit',enable=True,listen=listen,port=port,protocol='vless',
              settings=json.dumps(dict(clients=[client],decryption='none')),
              streamSettings=json.dumps(stream),sniffing='{"enabled":false}'))
        if not exists(): raise RuntimeError('Missing inbound')
        print('created')
    save(folder/'entry.json',dict(protocol='vless',port=port,network='tcp',security='reality',
         serverName=a['domain'],publicKey=a['public'],fingerprint='chrome',id=a['uuid'],shortId=a['shortId'],encryption='none'))
if __name__=='__main__':
    os.umask(0o077)
    folder=Path('/etc/x-ui')
    if sys.argv[1]=='init': init(folder,folder/'x-ui.db',sys.argv[2])
    else: provision(folder)
