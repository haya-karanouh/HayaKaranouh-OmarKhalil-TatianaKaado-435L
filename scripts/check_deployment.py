"""Static Compose checks; these do not claim that Docker ran."""
import json
from pathlib import Path
import shutil
import yaml


def main():
    root=Path(__file__).resolve().parents[1]
    config=yaml.safe_load((root/'compose.tatiana.yaml').read_text())
    services=config['services']
    for name,port in [('threats',5004),('reports',5006),('vulnerabilities',5007)]:
        item=services[name]
        dockerfile=root/item['build']['dockerfile']
        assert dockerfile.exists()
        text=dockerfile.read_text()
        assert 'USER app' in text and '0.0.0.0:'+str(port) in text
        assert item['ports']==[f'127.0.0.1:{port}:{port}']
        assert 'security-data:/data' in item['volumes']
        assert item['environment']['JWT_SECRET'].startswith('${JWT_SECRET:?')
        assert item['environment']['DATABASE_URL']=='sqlite:////data/security_incidents.db'
        assert item['healthcheck']['test'][-1].find('/ready')>=0
        assert item['depends_on']['initialize']['condition']=='service_completed_successfully'
        print(f'{name}: Dockerfile, non-root user, port {port}, secret substitution, persistent volume, readiness and initialization: PASS')
    assert 'security' in config['networks'] and 'security-data' in config['volumes']
    print('Compose dependency service names:', ', '.join(services))
    print('Docker executable:',shutil.which('docker') or 'NOT INSTALLED')
    print('This is static validation only. Image builds and container execution still require Docker.')


if __name__=='__main__':main()
