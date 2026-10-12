import sys,os,json,subprocess,tempfile,shutil,hashlib
from pathlib import Path
root=Path('/mnt/g/innovation/innovation')
python='/tmp/traceguard-regression-venv/bin/python'
results=[]
with tempfile.TemporaryDirectory(prefix='traceguard-p95-source-') as directory:
    local=Path(directory)
    for name in ['traceguard','demo','policies','tests','deploy']:
        shutil.copytree(root/name,local/name,ignore=shutil.ignore_patterns('__pycache__','*.pyc','.env','.env.live-mcp'))
    code="""
import sys
from demo.security_acceptance import run,load
original=load.run_load
sessions=int(sys.argv.pop(1))
def controlled_load(**kwargs):
    kwargs['sessions']=sessions
    return original(**kwargs)
load.run_load=controlled_load
run.main()
"""
    variants=[('mounted-4-a',root,4),('mounted-1-a',root,1),('mounted-1-b',root,1),('mounted-4-b',root,4),('native-4-a',local,4),('native-4-b',local,4)]
    for label,source,sessions in variants:
        out=root/'reports'/f'p95-recheck-{label}-20260920.json'
        cmd=[python,'-c',code,str(sessions),'--pg-bin','/tmp/traceguard-acceptance-binaries/root/usr/lib/postgresql/16/bin','--nginx','/tmp/traceguard-acceptance-binaries/root/usr/sbin/nginx','--library-path','/tmp/traceguard-acceptance-binaries/root/usr/lib/x86_64-linux-gnu','--load-smoke','--audit-pool-size','4','--load-requests','1000','--out',str(out)]
        env={**os.environ,'PATH':'/tmp/traceguard-regression-venv/bin:'+os.environ['PATH'],'PYTHONPATH':str(source)}
        with open('/tmp/traceguard-p95-'+label+'.log','w') as log:
            p=subprocess.run(cmd,cwd=source,env=env,stdout=log,stderr=subprocess.STDOUT)
        if p.returncode: raise SystemExit('Acceptance failed: '+label)
        r=json.loads(out.read_text());r['experiment']={'label':label,'source_location':'mounted_workspace' if source==root else 'native_temporary_copy','sessions_override':sessions,'production_source_changed':False,'profiler_enabled':False}
        out.write_text(json.dumps(r,indent=2)+'\n')
        print(label,json.dumps(r['load_smoke']),flush=True)
