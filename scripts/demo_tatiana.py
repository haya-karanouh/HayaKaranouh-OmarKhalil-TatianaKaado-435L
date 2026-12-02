"""Isolated loopback demo for Tatiana's Postman evidence; never a production entrypoint."""
import argparse
import importlib
import json
import os
from pathlib import Path
import signal
import sqlite3
import subprocess
import sys
import tempfile
from threading import Thread
import time

from flask import request
from sqlalchemy.exc import OperationalError
from werkzeug.serving import make_server
from common import config
from common.auth import require_roles
from common.constants import ADMIN
from common.errors import success_response, ValidationError

OWNED = ('threats', 'reports', 'vulnerabilities')
PEERS = ('users', 'assets', 'incidents', 'logs', 'notifications')


class Demo:
    def __init__(self, offset=1000):
        self.offset = offset
        self.servers = {}
        self.threads = {}
        self.states = {}
        self.directory = tempfile.TemporaryDirectory(prefix='tatiana-demo-')

    def start(self):
        config.DATABASE_URL = 'sqlite:///' + str(Path(self.directory.name) / 'demo.db')
        config.SERVICE_URLS.update({name: f'http://127.0.0.1:{port+self.offset}' for name, port in config.SERVICE_PORTS.items()})
        env = dict(os.environ, DATABASE_URL=config.DATABASE_URL)
        subprocess.run([sys.executable, '-m', 'database.seed'], env=env, check=True)
        for name in (*PEERS, *OWNED):
            app = importlib.import_module(f'services.{name}.app').create_app()
            if name in OWNED:
                self.add_fault_controls(app,name)
            server = make_server('127.0.0.1', config.SERVICE_PORTS[name]+self.offset, app, threaded=True)
            self.servers[name] = server
            self.start_server(name)
        print('Temporary database initialized; existing demonstration data is untouched.', flush=True)
        for name in (*PEERS, *OWNED):
            print(f'{name}: {config.SERVICE_URLS[name]}', flush=True)

    def start_server(self,name):
        old = self.servers[name]
        if old.fileno() < 0:
            self.servers[name] = make_server('127.0.0.1', old.server_port, old.app, threaded=True)
        thread=Thread(target=self.servers[name].serve_forever,daemon=True)
        thread.start()
        self.threads[name]=thread

    def add_fault_controls(self,app,name):
        self.states[name] = None
        @app.post('/_demo/fault')
        @require_roles(ADMIN)
        def configure_fault():
            body=request.get_json(silent=True)
            if not isinstance(body,dict) or body.get('mode') not in (None,500,503):
                raise ValidationError('mode must be null, 500 or 503')
            self.states[name]=body.get('mode')
            return success_response('Demo fault configured', {'mode': self.states[name]})

        @app.before_request
        def inject_fault():
            if not request.path.startswith('/'+name) or self.states[name] is None:
                return None
            @require_roles(ADMIN)
            def fail():
                if self.states[name] == 500:
                    raise RuntimeError('Private diagnostic detail from controlled demo fault')
                original=sqlite3.OperationalError('Controlled database busy fault')
                original.sqlite_errorcode=sqlite3.SQLITE_BUSY
                raise OperationalError(None,None,original)
            return fail()

    def stop_peer(self,name):
        self.servers[name].shutdown()
        self.threads[name].join(timeout=5)

    def close(self):
        for name,server in self.servers.items():
            if self.threads[name].is_alive():
                server.shutdown()
            server.server_close()
        self.directory.cleanup()


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--offset',type=int,default=1000)
    args=parser.parse_args()
    demo=Demo(args.offset)
    try:
        demo.start()
        print('Import TatianaKaado-Sprint2.postman_collection.json; run folders in order. Ctrl+C stops the demo.',flush=True)
        while True:time.sleep(1)
    except KeyboardInterrupt:
        pass
    finally:
        demo.close()


if __name__=='__main__':
    main()
