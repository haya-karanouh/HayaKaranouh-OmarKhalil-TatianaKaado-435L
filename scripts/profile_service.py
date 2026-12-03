"""Profile actual service code against the recoverable Sprint I Git baseline.

Uses disposable SQLite and deterministic dependency fixtures. No live student data
is read or modified. Reports use a documented 3 ms simulated source delay; these
measurements describe aggregation overhead, not production network throughput.
"""
import argparse
import cProfile
import importlib
import io
import json
from pathlib import Path
import platform
import pstats
import sqlite3
import statistics
import subprocess
import tempfile
import time
import tracemalloc
import types

from flask import Flask
from line_profiler import LineProfiler
from memory_profiler import memory_usage
from sqlalchemy import insert
from common import config
from common.db import db, init_db
from common.constants import ADMIN
from common.models import Asset, Threat, User, Vulnerability

SERVICES = ('threats', 'reports', 'vulnerabilities')


def seed(rows):
    db.create_all()
    db.session.add(User(id=1, username='profile', full_name='Profile', email='profile@example.test', password_hash='unused', department='Lab', role=ADMIN))
    db.session.commit()
    db.session.add(Asset(id=1, name='Profile asset', asset_type='Server', owner_id=1, department='Lab', location='Lab', criticality='High'))
    db.session.commit()
    db.session.execute(insert(Threat), [dict(threat_type='Domain', threat_value=f'host{i}.example', description='Synthetic profiling record', severity='High', source='Profile') for i in range(rows)])
    db.session.execute(insert(Vulnerability), [dict(title=f'Finding {i}', description='Synthetic profiling record', cve_id='CVE-2026-1234', cvss_score=7.5, severity='High', asset_id=1, discovery_source='Profile') for i in range(rows)])
    db.session.commit()


def fixture_call(method, source, path, **kwargs):
    rows = {
        'users': [{'id': 1}], 'assets': [{'id': 1, 'name': 'Profile asset', 'status': 'Active'}],
        'incidents': [{'id': 1, 'status': 'Open'}],
        'threats': [{'id': 1, 'severity': 'Critical'}],
        'vulnerabilities': [{'id': 1, 'severity': 'Critical'}],
        'logs': [{'id': 1, 'timestamp': '2026-12-01T10:00:00', 'action': 'LOGIN_SUCCESS'}],
    }
    time.sleep(0.003)
    return types.SimpleNamespace(status_code=200, json=lambda: {'data': {source: rows[source]}})


def elapsed(run, repeat):
    start = time.perf_counter()
    for _ in range(repeat):
        run()
    return (time.perf_counter() - start) * 1000 / repeat


def measure(label, method, run, repeat, samples, output):
    cpu = cProfile.Profile()
    cpu.runcall(elapsed, run, repeat)
    cpu.dump_stats(str(output / f'{label}.prof'))
    stream = io.StringIO()
    pstats.Stats(cpu, stream=stream).strip_dirs().sort_stats('cumulative').print_stats(15)
    (output / f'{label}-cpu.txt').write_text(stream.getvalue())
    line = LineProfiler(method)
    line(elapsed)(run, repeat)
    stream = io.StringIO()
    line.print_stats(stream=stream)
    (output / f'{label}-lines.txt').write_text(stream.getvalue())
    tracemalloc.start()
    elapsed(run, repeat)
    _, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    rss = memory_usage((elapsed, (run, repeat)), interval=0.01, max_iterations=1)
    result = dict(median_ms=statistics.median(samples), batches_ms=samples, python_peak_mib=peak/1024**2,
                  rss_start_mib=rss[0], rss_peak_mib=max(rss), rss_delta_mib=max(rss)-rss[0])
    print(label.upper(), json.dumps(result, indent=2))
    print('CPU profile\n' + (output / f'{label}-cpu.txt').read_text())
    print('Line profile\n' + (output / f'{label}-lines.txt').read_text())
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('service', choices=SERVICES)
    parser.add_argument('--rows', type=int, default=3000)
    parser.add_argument('--repeat', type=int, default=5)
    parser.add_argument('--label', default='comparison', help='Output group; both baseline and current are always profiled')
    args = parser.parse_args()
    if args.rows < 1 or args.repeat < 1:
        parser.error('rows and repeat must be positive')
    root = Path(__file__).resolve().parents[1]
    output = root / 'evidence' / 'Tatiana_Kaado' / 'Sprint_II' / 'additional_evidence' / args.service / 'profiling'
    output.mkdir(parents=True, exist_ok=True)
    source = subprocess.check_output(['git','show',f'sprint1-final:services/{args.service}/service.py'], cwd=root)
    with tempfile.TemporaryDirectory(prefix='service-profile-') as directory:
        baseline_path = Path(directory) / 'baseline.py'
        baseline_path.write_bytes(source)
        baseline = types.ModuleType('baseline_service')
        exec(compile(source, str(baseline_path), 'exec'), baseline.__dict__)
        current = importlib.import_module(f'services.{args.service}.service')
        app = Flask(__name__)
        config.DATABASE_URL = 'sqlite:///' + str(Path(directory) / 'profile.db')
        init_db(app)
        with app.app_context():
            seed(args.rows)
            methods, runs = [], []
            for module in [baseline,current]:
                module.call_service = fixture_call
                obj = getattr(module, args.service.title()+'Service')()
                method = obj.summary if args.service == 'reports' else obj.list
                methods.append(method)
                def run(method=method):
                    db.session.remove()
                    return method()
                runs.append(run)
            assert runs[0]() == runs[1](), 'Result parity failed'
            samples = [[], []]
            for batch in range(6):
                for index in ([0,1] if batch%2 == 0 else [1,0]):
                    samples[index].append(elapsed(runs[index],args.repeat))
            result = dict(service=args.service, platform=platform.platform(), python=platform.python_version(), sqlite=sqlite3.sqlite_version,
                          rows=args.rows, repeat=args.repeat, batches=6, parity=True,
                          dependency_fixture='Deterministic payloads; 3 ms delay per call; no real network',
                          baseline_commit=subprocess.check_output(['git','rev-parse','sprint1-final^{commit}'],cwd=root,text=True).strip())
            for i,label in enumerate(['before','after']):
                result[label]=measure(label,methods[i],runs[i],args.repeat,samples[i],output)
            result['change_percent'] = 100*(result['before']['median_ms']-result['after']['median_ms'])/result['before']['median_ms']
            (output/'comparison.json').write_text(json.dumps(result,indent=2)+'\n')
            print('RESULT SUMMARY\n'+json.dumps(result,indent=2))
            db.session.remove()
            db.engine.dispose()


if __name__ == '__main__':
    main()
