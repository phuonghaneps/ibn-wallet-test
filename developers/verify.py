"""Public TESTNET read example. No keys, credentials, or broadcast."""
import json, urllib.request
BASE='https://api-ibn.atncrypto.com/v03/public/'
CHAIN='ibn-consensus-test-1'
def read(path):
    req=urllib.request.Request(BASE+path,headers={'Accept':'application/json'})
    with urllib.request.urlopen(req,timeout=10) as r:
        v=json.load(r)
    if v.get('chain_id')!=CHAIN or v.get('network')!='testnet' or v.get('api_version')!='1' or v.get('read_only') is not True:
        raise RuntimeError('unexpected integration profile')
    return v
if __name__=='__main__':
    n=read('network'); h=int(n['height'])-1
    b=read('block/'+str(h))
    if b.get('height')!=str(h):raise RuntimeError('block height mismatch')
    print('IBN TEST API:',n['height'],'previous block:',b['hash'])
