"""Record genuine local HTTP execution; this is supplemental, not Postman evidence."""
import json
from pathlib import Path
import time
import requests
from common.operations import RateLimiter
from scripts.demo_tatiana import Demo, OWNED


def main():
    root=Path(__file__).resolve().parents[1]
    demo=Demo()
    transcripts={name:[] for name in OWNED}
    try:
        demo.start()
        tokens={}
        for username,password in [('admin','Admin@1234'),('employee','Employee@1234')]:
            r=requests.post('http://127.0.0.1:6001/users/login',json={'username':username,'password':password},timeout=10)
            r.raise_for_status()
            tokens[username]={'Authorization':'Bearer '+r.json()['data']['token']}
        for name in OWNED:
            base=f'http://127.0.0.1:{demo.servers[name].server_port}'
            path='/reports/summary' if name=='reports' else '/'+name
            def check(method,path,expected,headers=tokens['admin'],body=None):
                response=requests.request(method,base+path,headers=headers,json=body,timeout=15)
                entry={'request':method+' '+base+path,'input':body,'authorization':'present (redacted)' if headers else 'absent',
                       'expected':expected,'status':response.status_code,'body':response.json()}
                if response.headers.get('Retry-After'):entry['Retry-After']=response.headers['Retry-After']
                transcripts[name].append(entry)
                assert response.status_code==expected,entry
                return response
            check('GET',path,200)
            if name=='reports':check('GET',path+'?unsupported=1',400)
            else:check('POST',path,400,body={})
            check('GET',path,401,headers={})
            check('GET',path,403,headers=tokens['employee'])
            check('GET','/reports/missing' if name=='reports' else '/'+name+'/999999',404)
            for code in [500,503]:
                check('POST','/_demo/fault',200,body={'mode':code})
                check('GET',path,code)
                check('POST','/_demo/fault',200,body={'mode':None})
            check('GET',path,200)
            check('GET','/ready',200,headers={})
            demo.stop_peer('users')
            check('GET','/ready',503,headers={})
            demo.start_server('users')
            check('GET','/ready',200,headers={})
            app=demo.servers[name].app
            # The registered before_request closure uses the same limiter instance.
            limiter=app.extensions['rate_limiter']
            limiter.limit=2;limiter.window=2;limiter.buckets.clear()
            check('GET',path,200)
            check('GET',path,200)
            check('GET',path,429)
            check('GET','/health',200,headers={})
            time.sleep(2.1)
            check('GET',path,200)
            limiter.limit=120;limiter.window=60;limiter.buckets.clear()
            out=root/'evidence/Tatiana_Kaado/Sprint_II/additional_evidence'/name/'http-execution.json'
            out.parent.mkdir(parents=True,exist_ok=True)
            out.write_text(json.dumps(transcripts[name],indent=2)+'\n')
            print(name+': HTTP status contract, real dependency stop/recovery and throttling verified',flush=True)
    finally:
        demo.close()


if __name__=='__main__':main()
