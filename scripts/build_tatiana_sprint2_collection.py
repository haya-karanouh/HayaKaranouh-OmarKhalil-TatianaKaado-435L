"""Generate requests for student-captured Postman evidence; no response images."""
import json
from pathlib import Path


def item(name, method, url, status, body=None, token='admin_token', extra=None):
    headers=[]
    if token:headers.append({'key':'Authorization','value':'Bearer {{'+token+'}}'})
    request={'method':method,'header':headers,'url':url,'description':name+'; expected HTTP '+str(status)+'. Capture request, response body and status in Postman.'}
    if body is not None:
        request['body']={'mode':'raw','raw':json.dumps(body,indent=2),'options':{'raw':{'language':'json'}}}
        headers.append({'key':'Content-Type','value':'application/json'})
    script=[f'pm.test("HTTP {status}", function () {{ pm.response.to.have.status({status}); }});']
    if extra:script+=extra
    return {'name':name,'request':request,'event':[{'listen':'test','script':{'type':'text/javascript','exec':script}}]}


def main():
    folders=[]
    auth=[]
    for username,password in [('admin','Admin@1234'),('employee','Employee@1234')]:
        auth.append(item('Log in as '+username,'POST','{{users_url}}/users/login',200,{'username':username,'password':password},token=None,extra=[f'pm.collectionVariables.set("{username}_token", pm.response.json().data.token);']))
    folders.append({'name':'1. Authentication (temporary demo accounts)','item':auth})
    for name in ['threats','reports','vulnerabilities']:
        base='{{'+name+'_url}}'
        path='/reports/summary' if name=='reports' else '/'+name
        success=base+path
        bad=item('400 invalid request','GET',success+'?unsupported=1',400) if name=='reports' else item('400 missing required fields','POST',success,400,{})
        missing=base+'/reports/unknown' if name=='reports' else base+'/'+name+'/999999'
        requests=[item('200 successful operation','GET',success,200),bad,
                  item('401 no authentication','GET',success,401,token=None),
                  item('403 employee denied','GET',success,403,token='employee_token'),
                  item('404 missing resource or route','GET',missing,404)]
        for code in [500,503]:
            requests.append(item(f'Enable controlled {code} fault (isolated harness only)','POST',base+'/_demo/fault',200,{'mode':code}))
            requests.append(item(f'{code} observed on business request','GET',success,code))
            requests.append(item(f'Clear {code} fault','POST',base+'/_demo/fault',200,{'mode':None}))
        requests+=[item('200 recovery after fault','GET',success,200),item('Readiness with required dependencies available','GET',base+'/ready',200,token=None)]
        folders.append({'name':name.title()+' — Tatiana Kaado — HTTP errors and recovery','item':requests})
    folders.append({'name':'Rate-limit demonstration (run separately)','item':[
        {'name':'Instructions','request':{'method':'GET','url':'{{threats_url}}/health','description':'Restart the demo with THREATS_RATE_LIMIT=2 RATE_WINDOW_SECONDS=10. This setting is process-local. Obtain tokens first from users (unthrottled dependency). Within ten seconds send the following same business request three times: two return 200, the third returns 429 with Retry-After. After the window, a request returns 200. Capture each response manually; do not run the whole error collection under this low limit.'}},
        item('First permitted request','GET','{{threats_url}}/threats',200),
        item('Second permitted request','GET','{{threats_url}}/threats',200),
        item('Third request is throttled','GET','{{threats_url}}/threats',429)
    ]})
    data={'info':{'name':'Tatiana Kaado — Sprint II','schema':'https://schema.getpostman.com/json/collection/v2.1.0/collection.json','description':'Run python -m scripts.demo_tatiana first. Uses disposable data on ports 6001–6008. Fault controls exist only in this isolated harness. Capture screenshots yourself in Postman; no saved/fabricated responses are included.'},
          'variable':[{'key':name+'_url','value':f'http://127.0.0.1:{port}'} for name,port in [('users',6001),('threats',6004),('reports',6006),('vulnerabilities',6007)]]+[{'key':'admin_token','value':''},{'key':'employee_token','value':''}], 'item':folders}
    target=Path('postman/TatianaKaado-Sprint2.postman_collection.json')
    target.write_text(json.dumps(data,indent=2)+'\n')
    print(target)


if __name__=='__main__':main()
