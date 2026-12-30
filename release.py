"""Package application and source from an explicit allowlist."""
from zipfile import ZipFile,ZIP_DEFLATED
from pathlib import Path
import hashlib

root=Path(__file__).resolve().parent
def create(name,base,paths):
    dest=root/(name+'.zip')
    with ZipFile(dest,'w',compression=ZIP_DEFLATED,compresslevel=5) as z:
        for p in paths:
            if p.is_file():
                assert p.suffix.lower() not in {'.evtx','.docx','.sqlite','.db'}
                z.write(p,base+'/'+p.relative_to(root/'dist/MalScope' if base=='MalScope' and root/'dist/MalScope' in p.parents else root).as_posix())
    with ZipFile(dest) as z:
        assert z.testzip() is None
        print(name,len(z.namelist()),dest.stat().st_size)
    with dest.open('rb') as f:
        return hashlib.file_digest(f,'sha256').hexdigest()+'  '+dest.name

if __name__=='__main__':
    docs=[root/'README.md',root/'Install-ClamAV.ps1',*(root/'docs').glob('*')]
    packages=[
        create('MalScope-Windows-x64','MalScope',[*(root/'dist/MalScope').rglob('*'),*[f for f in docs if f.suffix!='.py']]),
        create('MalScope-Source','MalScope-source',[*docs,*root.glob('*.py'),root/'requirements.txt',root/'build.ps1',root/'.gitignore',*(root/'assets').rglob('*')])]
    (root/'SHA256SUMS.txt').write_text('\n'.join(packages)+'\n',encoding='ascii')
