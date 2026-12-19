"""Smoke check for the portable build, with no conda or venv in the child PATH."""
import os
from pathlib import Path
import tempfile
import subprocess
import core
import evaluation

with tempfile.TemporaryDirectory() as tmp:
    core.HOME=Path(tmp)
    core.init()
    exe=Path('dist/MalScope/MalScope.exe').absolute()
    env=dict(os.environ,MALSCOPE_HOME=tmp,QT_QPA_PLATFORM='offscreen',PATH=r'C:\Windows\System32;C:\Windows')
    subprocess.run([exe,'--smoke'],env=env,check=True,timeout=18)
    items=[core.infer(f,label='恶意' if f.stem=='positive' else '良性') for f in (core.ASSETS/'demo').iterdir()]
    job=core.create_job('合成演示',items)
    subprocess.run([exe,'--worker',str(job)],env=env,check=True,timeout=20)
    rs=core.records(job)
    assert len(rs)==4 and sum(bool(r['hits']) for r in rs)==2 and not any(r['error'] for r in rs),rs
    print('Portable build OK')
