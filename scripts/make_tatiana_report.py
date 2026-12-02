"""Build the Word report from captured measurements and optional student screenshots."""
import argparse
from pathlib import Path
import hashlib
import importlib.metadata
import json
import re
import subprocess
import textwrap
import xml.etree.ElementTree as ET

from docx import Document
from docx.shared import Inches, Pt, RGBColor
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from PIL import Image, ImageDraw, ImageFont

ROOT=Path(__file__).resolve().parents[1]
EVIDENCE=ROOT/'evidence/Sprint_II'
REPORTS=ROOT/'reports'
NAMES={'threats':'Threat Intelligence','reports':'Security Reports','vulnerabilities':'Vulnerability Management'}
FONT='/System/Library/Fonts/Menlo.ttc'


def output_images(name,title,text):
    """Render genuine captured text, explicitly identified as an output image."""
    lines=[]
    for line in text.splitlines():
        line=re.sub(r'\x1b\[[0-9;]*m','',line).expandtabs(4)
        lines.extend(textwrap.wrap(line,88,replace_whitespace=False,drop_whitespace=False) or [''])
    font=ImageFont.truetype(FONT,21) if Path(FONT).exists() else ImageFont.truetype('DejaVuSansMono.ttf',21)
    heading=ImageFont.truetype(FONT,24) if Path(FONT).exists() else font
    result=[]
    for offset in range(0,len(lines),30):
        chunk=lines[offset:offset+30]
        im=Image.new('RGB',(1200,115+len(chunk)*29),(248,250,253))
        draw=ImageDraw.Draw(im)
        draw.rectangle((0,0,1200,62),fill=(24,44,67))
        draw.text((24,17),title[:74],font=heading,fill='white')
        draw.text((24,72),'Captured output | '+str(offset+1)+'–'+str(offset+len(chunk)),font=font,fill=(85,99,113))
        for i,line in enumerate(chunk):draw.text((24,108+i*29),line,font=font,fill=(22,34,47))
        path=REPORTS/'images'/f'{name}-{offset//30+1}.png'
        path.parent.mkdir(parents=True,exist_ok=True);im.save(path)
        result.append(path)
    return result


class Report:
    def __init__(self, reuse_existing_figures=False):
        self.doc=Document();self.number=0
        self.reuse_existing_figures = reuse_existing_figures
        sec=self.doc.sections[0]
        sec.top_margin=sec.bottom_margin=Inches(.65)
        sec.left_margin=sec.right_margin=Inches(.7)
        sec.page_width=Inches(8.27);sec.page_height=Inches(11.69)
        normal=self.doc.styles['Normal'];normal.font.name='Calibri';normal.font.size=Pt(10.5)
        normal.paragraph_format.space_after=Pt(7)
        for style in ['Heading 1','Heading 2','Heading 3']:
            self.doc.styles[style].font.color.rgb=RGBColor.from_string('18334D')
        self.doc.core_properties.author='Tatiana Kaado'
        self.doc.core_properties.title='Sprint II — Tatiana Kaado'
        self.doc.core_properties.subject='Engineering enhancements and verified local evidence'
        footer=sec.footer.paragraphs[0];footer.alignment=2
        footer.add_run('Tatiana Kaado | Sprint II | ')
        field=OxmlElement('w:fldSimple');field.set(qn('w:instr'),'PAGE');footer._p.append(field)
        setting=OxmlElement('w:updateFields');setting.set(qn('w:val'),'true');self.doc.settings.element.append(setting)

    def h(self,text,level=1):self.doc.add_heading(text,level)
    def p(self,text):self.doc.add_paragraph(text)
    def page(self):self.doc.add_page_break()
    def table(self,headers,rows):
        t=self.doc.add_table(rows=1,cols=len(headers));t.style='Light Shading Accent 1'
        for c,v in zip(t.rows[0].cells,headers):c.text=str(v)
        for row in rows:
            for c,v in zip(t.add_row().cells,row):c.text=str(v)
    def figure(self,path,caption,explanation=None):
        self.number+=1
        self.doc.add_picture(str(path),width=Inches(6.65))
        self.doc.paragraphs[-1].paragraph_format.keep_with_next = True
        p=self.doc.add_paragraph(f'Figure {self.number}. {caption}',style='Caption')
        p.paragraph_format.keep_with_next=bool(explanation)
        if explanation:self.p(explanation)
    def output(self,name,title,text,service,requirement,explanation):
        paths = []
        if self.reuse_existing_figures:
            paths = sorted((REPORTS/'images').glob(f'{name}-[0-9]*.png'),
                           key=lambda path: int(path.stem.rsplit('-', 1)[1]))
        for i,path in enumerate(paths or output_images(name,title,text)):
            self.figure(path,f'Tatiana Kaado — {service} — {requirement} — {title}'+(f' (part {i+1})' if i else ''),explanation if i==0 else None)
    def external(self,kind,service):
        path=REPORTS/(kind+'-manifest.json')
        entries=json.loads(path.read_text(encoding='utf-8')) if path.exists() else []
        selected=[e for e in entries if e.get('service') in (service,'all')]
        for entry in selected:
            target=ROOT/entry['file']
            if not target.is_file():raise FileNotFoundError(target)
            self.figure(target,entry['caption'],entry.get('explanation'))
        return len(selected)


def summary_build(text):
    lines=text.splitlines()
    return '\n'.join(line for line in lines if line.startswith(('$ ','Working directory:','BUILD SUCCESSFUL','Package:','Exit code:','Validated','services/','TOTAL')) or re.search(r'\d+ passed',line))


def api_text(entries):
    lines=[]
    for e in entries:
        lines.append(e['request'])
        if e.get('input') is not None:lines.append('Input: '+json.dumps(e['input']))
        lines.append('Authorization: '+e['authorization'])
        lines.append('HTTP '+str(e['status'])+((' | Retry-After: '+e['Retry-After']) if 'Retry-After' in e else ''))
        if e['status']!=200 or '/ready' in e['request'] or '/health' in e['request']:
            lines.append(json.dumps(e['body'],ensure_ascii=False))
        else:lines.append('Successful response body retained in http-execution.json.')
        lines.append('')
    return '\n'.join(lines)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--reuse-existing-figures', action='store_true',
                        help='keep the original rendered figures for previously captured evidence')
    args = parser.parse_args()
    REPORTS.mkdir(exist_ok=True)
    r=Report(args.reuse_existing_figures)
    docker_manifest = REPORTS/'docker-manifest.json'
    docker_entries = json.loads(docker_manifest.read_text(encoding='utf-8')) if docker_manifest.exists() else []
    docker_verified = all(
        any(entry.get('service') == service and (ROOT/entry['file']).is_file()
            for entry in docker_entries)
        for service in NAMES
    )
    r.doc.add_paragraph('AMERICAN UNIVERSITY OF BEIRUT',style='Subtitle')
    r.doc.add_heading('Security Incident Detection and Response Management System',0)
    r.doc.add_heading('Sprint II',0)
    r.p('Professional Engineering Enhancements')
    r.p('EECE 435L — Software Tools Lab | Fall 2026–2027')
    r.p('Report owner: Tatiana Kaado')
    r.p('Assigned services: Threat Intelligence, Security Reports, Vulnerability Management')
    r.p('Team: Haya Karanouh • Omar Khalil • Tatiana Kaado')
    r.p('Prepared: 1 December 2026')
    r.p('Docker execution was verified on Omar Khalil’s machine.' if docker_verified
        else 'Docker execution evidence is pending for one or more assigned services.')
    r.p('Tatiana’s Postman and GitHub history screenshots remain pending until supplied in the evidence manifests.')
    r.page();r.h('Table of contents')
    p=r.doc.add_paragraph()
    begin=OxmlElement('w:fldChar');begin.set(qn('w:fldCharType'),'begin');p.add_run()._r.append(begin)
    instr=OxmlElement('w:instrText');instr.set(qn('xml:space'),'preserve');instr.text=' TOC \\o "1-3" \\h \\z \\u ';p.add_run()._r.append(instr)
    sep=OxmlElement('w:fldChar');sep.set(qn('w:fldCharType'),'separate');p.add_run()._r.append(sep)
    p.add_run('Word generates this table from the numbered headings. Update fields when opening if it does not refresh automatically.')
    end=OxmlElement('w:fldChar');end.set(qn('w:fldCharType'),'end');p.add_run()._r.append(end)
    r.page();r.h('Sprint II overview')
    r.p('This report covers Tatiana Kaado’s engineering work only. Threat Intelligence, Security Reports and Vulnerability Management retain the Sprint I APIs and gain repeatable builds, isolated automated tests, deployment definitions, measured read-path improvements, consistent HTTP failures and three operational/security enhancements. The original introduction and architecture are not repeated.')
    r.table(['Enhancement','Owner','Target services','Demonstration'],[
        ['Rate limiting and throttling','Tatiana Kaado','All three owned services','Allowed requests, HTTP 429, Retry-After, window reset'],
        ['Secure configuration management','Tatiana Kaado','All three owned services','Required environment/file key, 0600 configuration, key rotation'],
        ['Health and readiness checks','Tatiana Kaado','All three owned services','Database/dependency health, real peer shutdown, recovery']])
    r.p('The implementation stays in services/threats, services/reports and services/vulnerabilities. Shared helpers are placed in common/ and scripts/. Supporting services are used as dependencies without changing their service files. Existing work already committed by the other students is retained.')
    r.table(['Requirement','Verified in this environment','Remaining evidence'],[
        ['1 — Build automation','Per-service Make/PyBuilder build, tests and packages succeed','None for recorded local commands'],
        ['2 — Pytest','Isolated fixtures, positive/negative cases and regression suite pass','None for recorded local commands'],
        ['3 — Docker','Image builds, authenticated APIs, readiness, lifecycle and persistence verified on Omar Khalil’s machine' if docker_verified else 'Dockerfiles and Compose static checks pass','None for the recorded Docker operations' if docker_verified else 'Runtime evidence for any service without a capture'],
        ['4 — Profiling','cProfile, line_profiler, memory_profiler, coverage, parity and timing','Production-scale performance is not claimed'],
        ['5 — HTTP handling','Real local HTTP failures and recovery verified','Student-captured Postman request/response screenshots'],
        ['6 — Enhancements','Throttling, readiness and key-rotation execution verified','Optional additional student screenshots'],
        ['Git and submission','Sprint II branch and Sprint I tag published on GitHub','Tatiana’s GitHub history screenshots']])
    r.p('The evidence includes command output, measurements and screenshots of the Docker execution transcript. Postman and GitHub history use their own evidence manifests.')
    r.h('Environment and evidence provenance',2)
    environment = ''
    if not (args.reuse_existing_figures and (REPORTS/'images/environment-1.png').is_file()):
        versions={p:importlib.metadata.version(p) for p in ['Flask','SQLAlchemy','pytest','pytest-cov','pybuilder','line_profiler','memory_profiler','PyJWT','python-docx']}
        environment='\n'.join(k+' '+v for k,v in versions.items())
    r.output('environment','Installed tool versions',environment,'All three services','Requirements 1–6','Versions are read from the environment that ran the checks. Docker images target Python 3.11; profiling measurements use the local Python version shown in each result, so container performance has not been inferred.')

    r.page();r.h('1. Automated build — PyBuilder and Makefile')
    r.p('Each owned service has its own build.py and Makefile. Project metadata includes a service name, version 2.0.0, owner and runtime dependencies. PyBuilder tasks compile source, run the selected pytest suite and generate a runtime source archive. The shared task implementation avoids copying service code.')
    r.table(['Target','Purpose'],[['install','Install runtime and engineering dependencies'],['build','Compile the service and common Python modules'],['test','Run isolated service tests and write coverage XML'],['package','Build a runtime source tar.gz in artifacts/<service>/'],['clean','Remove only that service’s generated artifacts and local bytecode'],['profile','Run the controlled baseline/current profiling comparison']])
    for service,name in NAMES.items():
        r.h('1.'+str(list(NAMES).index(service)+1)+' '+name,2)
        log=(EVIDENCE/service/'build-test-package.txt').read_text(encoding='utf-8')
        r.output(service+'-build','Build, test and package execution',summary_build(log),name,'1 — Build automation','The command ran from services/'+service+'. BUILD SUCCESSFUL and exit code 0 are captured results. Full stdout is retained alongside the report. Packages are runtime source artifacts, not a combined course-submission ZIP.')
        r.output(service+'-package','Generated package contents',(EVIDENCE/service/'package-contents.txt').read_text(encoding='utf-8'),name,'1 — Generated files','This listing was obtained from the generated tar archive. It contains the service and shared runtime modules; .env, secrets, caches and demonstration databases are excluded.')
        r.p('Configuration files: services/'+service+'/build.py; services/'+service+'/Makefile. Their contents appear in Appendix A. Runtime dependencies are declared in requirements.txt; engineering dependencies are in requirements-engineering.txt.')

    r.page();r.h('2. Automated testing with pytest')
    r.p('Fixtures create disposable SQLite databases under pytest temporary directories. HTTP dependencies and side effects are controlled in unit tests, and a separate loopback harness verifies real HTTP behavior. Tests use pytest.raises for validation failures, parameterized CVSS/indicator boundaries, authentication and authorization assertions, missing resources, invalid input and explicit unexpected failures. Tests do not reset the demonstration database.')
    for service,name in NAMES.items():
        r.h(name,2)
        log=(EVIDENCE/service/'build-test-package.txt').read_text(encoding='utf-8')
        lines=[x for x in log.splitlines() if x.startswith(('services/','common/','TOTAL','Name','---')) or re.search(r'\d+ passed',x)]
        r.output(service+'-tests','Pytest and coverage output','\n'.join(lines),name,'2 — Automated testing','The selected suite includes shared HTTP/security contracts plus this service’s domain cases and relevant existing regression tests. Deselected tests belong to other service selections; they are not skipped tests. The reported run has zero failures and zero skipped tests.')
        detail={'threats':'Representative cases cover domain normalization, duplicate indicators (409), literal percent search, invalid IPv4/domain/hash indicators, critical notifications and supported hash lengths.',
                'reports':'Representative cases exercise all six reports, denied Service/Employee roles, aggregation totals and tie ordering, malformed source payloads, HTTP source failures and timeouts.',
                'vulnerabilities':'Representative cases cover CVSS boundaries 0/3.9/4/6.9/7/8.9/9/10, severity mismatch, linked-asset existence, sequential workflow transitions, resolution timestamps, filtering and deletion.'}[service]
        r.p(detail)
        r.p('Files: tests/test_'+service+'.py, tests/test_tatiana_services.py, tests/test_contracts.py, tests/test_operations.py, tests/test_secure_config.py and tests/conftest.py. Coverage omits build.py because build execution is demonstrated separately.')
    r.output('regression','Repository regression run',(EVIDENCE/'regression-tests.txt').read_text(encoding='utf-8'),'All three services','2 — Regression verification','The repository run also checks existing other-student tests for shared-helper compatibility. Those services were not extended as part of this scoped work.')

    r.page();r.h('3. Docker and containerization')
    r.p('Three Dockerfiles package the assigned services with Python 3.11, runtime dependencies and Gunicorn. They run as a non-root app user with one worker and four threads. A single worker is intentional because the rate limiter stores quotas in process memory. Signing keys come from environment substitution; no usable key is copied into an image.')
    r.table(['Service','Dockerfile','Host → container port'],[[name,'services/'+service+'/Dockerfile',str(port)+' → '+str(port)] for (service,name),port in zip(NAMES.items(),[5004,5006,5007])])
    r.p('compose.tatiana.yaml defines the security bridge network, DNS names for service-to-service HTTP, readiness health checks, a one-shot seed initializer and the security-data named volume at /data. SQLite is shared to preserve the existing persistence design. Supporting apps use deployment/Dockerfile.dependencies; their source is unchanged. The named volume persists across container replacement and compose down without --volumes.')
    r.output('docker-static','Deployment configuration checks',(EVIDENCE/'deployment-checks.txt').read_text(encoding='utf-8'),'All three services','3 — Static configuration validation','This preserved static check records the original preparation environment. The runtime evidence below comes from the later Docker Desktop run on Omar Khalil’s machine.')
    if docker_verified:
        r.p('On Omar Khalil’s Windows machine, Docker Desktop built the three service images and the shared dependency image. The seeded initializer exited successfully and the eight runtime containers reached healthy status. Users, Assets and Incidents used host ports 15001–15003 to coexist with Omar’s stack. Compose DNS continued to use ports 5001–5003 inside Tatiana’s bridge network.')
        r.p('The current Compose defaults publish those dependencies on 25001–25003. This leaves 15001–15003 available for Omar’s Postman demo. The screenshots and transcript preserve the original verification run.')
        r.p('The authenticated Reports summary demonstrates calls to six Compose peers. Stopping Threats or Vulnerabilities made Reports readiness and summary return HTTP 503. Both recovered after the stopped service returned. Each assigned service was stopped, started and replaced. The Threats and Vulnerabilities records and the Reports audit entry stayed available through the shared named volume.')
        r.p('The complete command output, access logs and HTTP verification are in evidence/Sprint_II/docker/execution.log. Captures show excerpts from that transcript. The host regression suite passed all 90 tests.')
        r.external('docker','deployment')
    for service,name in NAMES.items():
        r.h(name+' deployment evidence',2)
        if not r.external('docker',service):
            r.p('PENDING — required actual Docker execution screenshots for '+name+'. Run python -m scripts.capture_tatiana_docker on a Docker-capable machine, capture the build/image/container status, port mapping/network, logs and stop/start recovery, then add the images to reports/docker-manifest.json.')
        r.p('The service Dockerfile and compose.tatiana.yaml define the deployment. The capture script records command and API results and exits on a failed check.')

    r.page();r.h('4. Performance, memory and coverage profiling')
    r.p('scripts/profile_service.py reads the original service implementation directly from sprint1-final, uses a temporary database and compares the complete returned data before timing. Before/after use the same data and six alternating batches of five repetitions. CPU and line profiling are measured separately from the uninstrumented timing samples. The 3 ms dependency fixture delay is fixed and documented; it is not a measured external network latency.')
    r.table(['Service','Three optimization opportunities','Implemented change'],[
        ['Threat Intelligence','ORM materialization; indexes for selective filters; pagination for large lists','Read-only SQL mappings avoid constructing tracked ORM entities. Indexes/pagination are deferred because this workload is an unfiltered list and the v1 response contract is retained.'],
        ['Security Reports','Sequential source waits; caching repeated reports; source-side aggregate endpoints','Fetch six sources concurrently with a bounded six-thread executor. Caching and new aggregate APIs are deferred to avoid stale results or changes to peer services.'],
        ['Vulnerability Management','ORM materialization; repeated asset enrichment; pagination/indexes','Read-only mappings reduce allocations while retaining one asset lookup per list and the same returned asset metadata. Further lookup/API changes are deferred.']])
    metrics=[]
    for service,name in NAMES.items():
        d=json.loads((EVIDENCE/service/'profiling/comparison.json').read_text(encoding='utf-8'));metrics.append([name,f"{d['before']['median_ms']:.2f}",f"{d['after']['median_ms']:.2f}",f"{d['change_percent']:.1f}%"])
    r.table(['Service','Before median ms','After median ms','Observed latency reduction'],metrics)
    for service,name in NAMES.items():
        r.page();r.h(name+' profiling',2)
        folder=EVIDENCE/service/'profiling';d=json.loads((folder/'comparison.json').read_text(encoding='utf-8'))
        workload='A full list of 3,000 synthetic records' if service!='reports' else 'A summary over six deterministic source payloads, with a 3 ms delay per source call'
        r.p(workload+'. The same function, fixture, batch count and repeat count are used in both variants. Returned output parity is asserted before measurement. The reports fixture uses one source record per source; the database row parameter does not represent a 3,000-row report payload.')
        r.p('Environment: '+d['platform']+'; Python '+d['python']+'; SQLite '+d['sqlite']+'. Baseline commit: '+d['baseline_commit']+'.')
        short={key:d[key] for key in ['service','rows','repeat','batches','parity','dependency_fixture','before','after','change_percent']}
        r.output(service+'-profile-summary','Before/after measurements',json.dumps(short,indent=2),name,'4 — Workload and measurements','Medians are from six alternating batches, not a single best run. Lower timings are observed only for this workload. RSS is sampled process memory; Python allocation peak is a separate tracemalloc measurement.')
        for label in ['before','after']:
            r.output(service+'-'+label+'-cpu',label.title()+' cProfile',(folder/(label+'-cpu.txt')).read_text(encoding='utf-8'),name,'4 — CPU profiling','The cumulative-time table identifies measured call costs. In the report service, worker-thread internals are not fully represented by the main-thread cProfile capture; end-to-end timings include the thread work.')
            r.output(service+'-'+label+'-lines',label.title()+' line_profiler',(folder/(label+'-lines.txt')).read_text(encoding='utf-8'),name,'4 — Line profiling','This is the actual selected service function, not an unrelated profiling example. Instrumented line timings include profiler overhead and are not substituted for the uninstrumented latency comparison.')
        if service=='reports':
            r.p('Interpretation: concurrent source waits reduce latency for the controlled delayed sources, while thread creation adds allocation overhead. The result does not establish a production speedup, and faster/no-delay sources may benefit less. Source failures still propagate as 503; the executor waits for its running calls to finish.')
        else:
            r.p('Interpretation: direct mapping serialization reduces both the measured latency and Python allocation peak while preserving output values and order. RSS may remain unchanged or retain a higher baseline because Python/the allocator keep memory; zero sampled RSS delta does not mean the operation allocated no memory.')
        r.p('Coverage evidence and uncovered service lines are shown in Section 2. Raw .prof files, line reports and comparison.json remain in evidence/Sprint_II/'+service+'/profiling/.')

    r.page();r.h('5. HTTP status codes and error handling')
    r.table(['Status','Meaning','Demonstrated scenario'],[['400','Bad request','Missing required fields; unsupported report query'],['401','Unauthenticated','Protected request without a bearer token'],['403','Not permitted','Employee requests an administrator/auditor operation'],['404','Missing resource/route','Nonexistent indicator/finding; nonexistent report route'],['500','Unexpected server failure','Authenticated request with a controlled runtime fault in the isolated demo'],['503','Temporarily unavailable','Controlled SQLite-busy error; real required-peer outage in readiness']])
    r.p('Tatiana’s app factories register the new validation/error extensions. Validation now returns 400 in these services. Unexpected errors retain a generic Internal server error body, while diagnostic details remain in local server logs. The demo injects faults only in its own loopback process; normal deployed app entrypoints contain no fault-control route.')
    for service,name in NAMES.items():
        r.h(name+' status-code execution',2)
        entries=json.loads((EVIDENCE/service/'http-execution.json').read_text(encoding='utf-8'))
        selected=[e for e in entries if e['status'] in [400,401,403,404,500] or (e['status']==503 and '/ready' not in e['request'])]
        r.output(service+'-http','Real local HTTP responses',api_text(selected),name,'5 — HTTP errors','These requests were actually sent to the isolated services over loopback. Tokens are omitted from the transcript. This rendered HTTP transcript is supplemental and is not labeled as a Postman screenshot.')
        if not r.external('postman',service):
            r.p('PENDING — Tatiana’s own Postman screenshots for '+name+'. Use postman/TatianaKaado-Sprint2.postman_collection.json and the demo instructions in RUN_SPRINT_II.txt. Each screenshot must show the request, returned status and response body. Insert via reports/postman-manifest.json; no earlier generated Postman images are reused.')

    r.page();r.h('6. Professional cybersecurity enhancements')
    r.h('6.1 Rate limiting and throttling',2)
    r.p('Owner: Tatiana Kaado. Targets: all three assigned services. A thread-safe fixed-window limiter counts requests by socket peer address; it ignores untrusted X-Forwarded-For. RATE_LIMIT and RATE_WINDOW_SECONDS configure defaults, and THREATS_RATE_LIMIT, REPORTS_RATE_LIMIT and VULNERABILITIES_RATE_LIMIT override per-service quotas. A bounded bucket map prevents unbounded memory growth and refuses new peers when full rather than evicting an active quota.')
    for service,name in NAMES.items():
        entries=json.loads((EVIDENCE/service/'http-execution.json').read_text(encoding='utf-8'))
        r.output(service+'-rate','Allowed, rejected and recovered requests',api_text(entries[-5:]),name,'6.1 — Rate limiting','The live harness set a two-request/two-second window: two business requests succeeded, the third returned 429 with Retry-After, /health remained available and a request succeeded after the window. Unit tests separately cover configurable limits, boundary expiry and capacity exhaustion.')
    r.p('Limitation: quotas are per process and per IP. The image uses one Gunicorn worker to avoid multiple independent quotas. Multiple replicas need a shared store or gateway limiter; NAT can cause users to share a quota. Throttling is not claimed to be distributed DDoS protection.')
    r.h('6.2 Secure configuration management',2)
    r.p('Owner: Tatiana Kaado. Targets: all three assigned services and their shared JWT interoperability. A usable signing key is no longer embedded in source. JWT_SECRET or JWT_SECRET_FILE must supply at least 32 bytes; ambiguous, missing, short and known placeholder values are rejected. scripts/init_local.py generates a random 64-character key in an owner-only .env and refuses to replace an existing file without --rotate. Neither .env nor secrets/ is committed or copied into images.')
    r.output('rotation','Private configuration and key rotation',(EVIDENCE/'secure-config.txt').read_text(encoding='utf-8'),'Threat Intelligence / Security Reports / Vulnerability Management','6.2 — Secure configuration','This execution used a temporary configuration file. It demonstrated 0600 permissions, rejection of the old token after key replacement and acceptance of the new token without printing either secret or token. The project’s active .env was left unchanged.')
    r.p('Operational procedure: generate a new key, restart all cooperating services together, obtain fresh tokens, verify that an old token returns 401 and a new token succeeds, then revoke/remove the old key. Rotation is immediate invalidation, not a zero-downtime key-ring migration. Shared helpers must use the same key; unrelated service source files remain unchanged.')
    r.h('6.3 Health and readiness checks',2)
    r.p('Owner: Tatiana Kaado. Targets: all three assigned services. /health reports liveness. /ready queries the service’s own table (or the shared users table for Reports) through the database and checks required peer health endpoints with bounded timeouts. Threats requires Users for critical-indicator handling; Vulnerabilities requires Assets and Users; Reports requires its six source services. Optional best-effort audit/notification delivery is not treated as a hard dependency for every mutation.')
    for service,name in NAMES.items():
        entries=json.loads((EVIDENCE/service/'http-execution.json').read_text(encoding='utf-8'))
        r.output(service+'-ready','Dependency shutdown and recovery',api_text([e for e in entries if '/ready' in e['request']]),name,'6.3 — Readiness','The Users server was actually shut down in the isolated harness and then restarted. Readiness changed from 200 to 503 and back to 200. Missing-schema readiness is covered separately by an isolated pytest case.')
    r.p('An operator can remove an unready instance from routing while using liveness to distinguish a running process from a healthy dependency chain. The probes are operational indicators, not a proof that every downstream business operation or third-party provider is healthy.')

    r.page();r.h('Git preservation and history')
    r.p('All 370 files in the supplied Sprint I archive matched commit 41144c9. That existing final Sprint I commit is tagged sprint1-final. The sprint2 branch was created from that tag and retains existing repository commits before the scoped additions. The original Sprint I Word report was not modified. No separate directory containing copied Sprint I services was created.')
    for label,title in [('git-sprint1','Sprint I history and preservation tag'),('git-sprint2','Sprint II implementation commits')]:
        r.output(label,title,(EVIDENCE/(label+'.txt')).read_text(encoding='utf-8'),'All three assigned services','Git history',( 'Actual local Git output is embedded here. This capture precedes the final report/evidence commit, avoiding a self-referential image. It is not a screenshot of the GitHub web interface.'))
    r.p('The sprint2/tatiana-kaado branch and sprint1-final tag are published on GitHub.')
    if not r.external('github','all'):
        r.p('PENDING — Tatiana’s GitHub history screenshots. Add the GitHub UI captures through reports/github-manifest.json. The figures above document the earlier local Git history.')
    r.p('To inspect the Sprint I baseline, run git switch --detach sprint1-final. Continue Sprint II development with git switch sprint2/tatiana-kaado.')
    r.p('Original Sprint I report checksum: '+(EVIDENCE/'sprint1-report.sha256').read_text(encoding='utf-8').strip())

    r.page();r.h('Limitations and lessons learned')
    r.p('Tatiana’s own Postman and GitHub history screenshots remain pending until supplied.')
    if not docker_verified:
        r.p('Docker runtime evidence remains pending for services without a capture.')
    r.p('The backend retains shared SQLite persistence and best-effort auxiliary notifications. The rate limiter is local to one process. Readiness checks are sequential and add bounded probe latency. Profiling uses synthetic controlled data, not a production workload; source-delay fixtures isolate aggregation behavior. Report concurrency trades some allocation/thread overhead for lower latency. Memory sampling can miss short peaks; both RSS and Python allocation peaks are therefore reported.')
    r.p('The regression suite runs against an isolated host environment. The Docker checks exercise the built images through their deployed HTTP endpoints and container lifecycle.')
    r.h('References')
    references=[('Assignment','Final_Project_2026-2027-Sprint II.pdf, supplied by the course; instructor clarification supplied with the request.'),('PyBuilder','https://pybuilder.io/documentation/manual'),('pytest fixtures','https://docs.pytest.org/en/stable/how-to/fixtures.html'),('Docker Compose networking','https://docs.docker.com/compose/how-tos/networking/'),('Python 3.13 profiling','https://docs.python.org/3.13/library/profile.html'),('Flask error handling','https://flask.palletsprojects.com/en/stable/errorhandling/'),('SQLAlchemy mappings/results','https://docs.sqlalchemy.org/en/20/core/connections.html'),('line_profiler','https://github.com/pyutils/line_profiler'),('memory_profiler','https://github.com/pythonprofilers/memory_profiler'),('PyJWT','https://pyjwt.readthedocs.io/en/stable/'),('coverage.py','https://coverage.readthedocs.io/en/latest/'),('Repository','https://github.com/haya-karanouh/HayaKaranouh-OmarKhalil-TatianaKaado-435L')]
    for title,url in references:r.p(title+': '+url)

    r.page();r.h('Appendix A — Generated service configuration')
    r.p('The following configuration listings document delivered files. They are not used as proof of successful execution; the runtime/build evidence appears in the corresponding sections above.')
    for service,name in NAMES.items():
        r.h(name,2)
        for filename in ['build.py','Makefile','Dockerfile']:
            r.p('services/'+service+'/'+filename)
            p=r.doc.add_paragraph();run=p.add_run((ROOT/'services'/service/filename).read_text(encoding='utf-8'));run.font.name='Consolas';run.font.size=Pt(8)
    r.h('Compose configuration inventory',2)
    compose=json.loads((ROOT/'compose.tatiana.yaml').read_text(encoding='utf-8'))
    r.table(['Service','Image','Storage','Network'],[[key,v['image'],', '.join(v.get('volumes',[])),', '.join(v.get('networks',[]))] for key,v in compose['services'].items()])
    r.p('The full generated compose.tatiana.yaml is included in the repository. Its complete environment mapping is intentionally kept as variable references; a real signing key is never printed in the report.')
    r.h('Appendix B — Reproduction and completion')
    r.p((ROOT/'RUN_SPRINT_II.txt').read_text(encoding='utf-8'))
    target=REPORTS/'Tatiana_Kaado_Sprint_II_Report.docx'
    r.doc.save(target)
    print(f'{target}\nEmbedded figures: {r.number}')


if __name__=='__main__':main()
