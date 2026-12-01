"""Capture Docker execution when a Docker engine is available; never synthesize results."""
from pathlib import Path
import shutil
import subprocess
import sys


def main():
    if not shutil.which('docker'):
        raise SystemExit('Docker is not installed. No container evidence was generated.')
    root=Path(__file__).resolve().parents[1]
    target=root/'evidence/Sprint_II/docker'
    target.mkdir(parents=True,exist_ok=True)
    prefix=['docker','compose','-f','compose.tatiana.yaml']
    commands=[['docker','version'],prefix+['config','--no-interpolate'],prefix+['build'],prefix+['up','-d','--wait'],prefix+['ps'],prefix+['images']]
    for name in ['threats','reports','vulnerabilities']:
        commands.extend([prefix+['logs','--no-color','--tail','30',name],prefix+['stop',name],prefix+['start',name],prefix+['up','-d','--wait',name],prefix+['ps',name]])
    for i,command in enumerate(commands,1):
        result=subprocess.run(command,cwd=root,text=True,stdout=subprocess.PIPE,stderr=subprocess.STDOUT)
        (target/f'{i:02d}.txt').write_text('$ '+' '.join(command)+'\n'+result.stdout+'\nExit code: '+str(result.returncode)+'\n')
        print(' '.join(command), '->',result.returncode,flush=True)
        if result.returncode:raise SystemExit(result.returncode)
    print('Containers remain running. Preserve the named volume when stopping the stack.')


if __name__=='__main__':main()
