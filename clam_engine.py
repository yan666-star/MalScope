"""Windows x64 libclamav 1.5.x binding. Load only inside the scan worker."""
import ctypes as ct
import hashlib
import os
from contextlib import chdir
from pathlib import Path
from urllib.parse import urlsplit
from urllib.request import getproxies


def location(home):
    root=Path(home)/'clamav'
    if os.environ.get('MALSCOPE_CLAMAV_DIR'):
        return Path(os.environ['MALSCOPE_CLAMAV_DIR']).resolve()
    for path in (root/'clamav-1.5.5.win.x64',root,Path(os.getenv('ProgramFiles',r'C:\Program Files'))/'ClamAV'):
        if (path/'libclamav.dll').is_file():
            return path
    raise ValueError('未找到 ClamAV 1.5.x x64，请运行随包的 Install-ClamAV.ps1')


def database(home):
    return (Path(home)/'clamav'/'database').resolve()


def update_command(home):
    exe=location(home)/'freshclam.exe'
    if not exe.is_file():
        raise ValueError('缺少 freshclam.exe，请检查 ClamAV 安装')
    db=database(home)
    db.mkdir(parents=True,exist_ok=True)
    cfg=db.parent/'malscope.conf'
    text='DatabaseMirror database.clamav.net\nMaxAttempts 2\nConnectTimeout 30\nReceiveTimeout 120\n'
    proxy=urlsplit(getproxies().get('https',''))
    if proxy.scheme=='http' and proxy.hostname in ('127.0.0.1','localhost') and proxy.port:
        text+=f'HTTPProxyServer {proxy.hostname}\nHTTPProxyPort {proxy.port}\n'
    cfg.write_text(text,'ascii')
    return str(exe),['--config-file='+str(cfg),'--datadir='+str(db),'--stdout','--quiet']


def snapshot(home):
    """Pin the loaded engine and CVD headers. Never resolve a DLL from a job."""
    dll=location(home)/'libclamav.dll'
    with dll.open('rb') as f:
        binary=hashlib.file_digest(f,'sha256').hexdigest()
    headers={}
    versions=[]
    for name in ('main','daily','bytecode'):
        parts=[p for p in (database(home)/(name+ext) for ext in ('.cld','.cvd')) if p.is_file()]
        if len(parts)!=1:
            raise ValueError('病毒库不完整或存在重复版本，请更新病毒库并检查 '+name)
        path=parts[0]
        with path.open('rb') as f:
            head=f.read(512)
        fields=head.split(b':')
        if len(head)!=512 or len(fields)<8 or fields[0]!=b'ClamAV-VDB' or not fields[2].isdigit():
            raise ValueError('病毒库头部异常，请重新更新 '+path.name)
        versions.append(name+' '+fields[2].decode())
        headers[path.name]=hashlib.sha256(head).hexdigest()
    return dict(binary=binary,headers=headers,version=' / '.join(versions))


def validated(home,expected):
    if snapshot(home)!=expected:
        raise ValueError('ClamAV 或病毒库已变化，请新建任务，避免混用旧结果')


class Options(ct.Structure):
    _fields_=[(k,ct.c_uint32) for k in ('general','parse','heuristic','mail','dev')]


class Scanner:
    """One compiled engine per worker. cl_scanmap_ex receives the same bytes as YARA."""
    def __init__(self,home,expected):
        validated(home,expected)
        folder=location(home)
        self.folder=os.add_dll_directory(str(folder))
        self.engine=None
        try:
            self.lib=ct.CDLL(str(folder/'libclamav.dll'))
            ptr,txt,num,ui=ct.c_void_p,ct.c_char_p,ct.c_int,ct.c_uint
            def bind(name,ret,*args):
                fn=getattr(self.lib,'cl_'+name)
                fn.restype=ret
                fn.argtypes=args
                return fn
            self.version=bind('retver',txt)().decode('ascii')
            if not self.version.startswith('1.5.'):
                raise ValueError('需要 ClamAV 1.5.x x64，当前版本 '+self.version)
            self.message=bind('strerror',txt,num)
            self.free=bind('engine_free',num,ptr)
            self.new_map=bind('fmap_open_memory',ptr,txt,ct.c_size_t)
            self.close_map=bind('fmap_close',None,ptr)
            self.inspect=bind('scanmap_ex',num,ptr,txt,ct.POINTER(num),ct.POINTER(txt),
                              ct.POINTER(ct.c_uint64),ptr,ct.POINTER(Options),ptr,txt,ptr,txt,txt,ptr)
            self.check(bind('init',num,ui)(0))
            self.engine=bind('engine_new',ptr)()
            if not self.engine:
                raise MemoryError('ClamAV 引擎初始化失败')
            # The host executable is Python or MalScope, not clamscan.exe.
            certs=str(folder/'certs').encode('utf8')
            self.check(bind('engine_set_str',num,ptr,num,txt)(self.engine,37,certs))
            setter=bind('engine_set_num',num,ptr,num,ct.c_longlong)
            # cl_engine_field in 1.5: scan bytes, individual size, depth, members, scan time (ms).
            for field,value in [(0,512<<20),(1,256<<20),(2,16),(3,10000),(31,60000)]:
                self.check(setter(self.engine,field,value))
            load=bind('load',num,txt,ptr,ct.POINTER(ui),ui)
            count=ui()
            # CL_DB_STDOPT | CL_DB_OFFICIAL_ONLY. Do not load loose signatures.
            # On Windows the C loader and Rust verifier use different path encodings.
            # Use ASCII relative paths only during startup, before creating scan threads.
            with chdir(database(home)):
                for name in sorted(expected['headers']):
                    self.check(load(('./'+name).encode('ascii'),self.engine,ct.byref(count),0x200A|0x1000))
            if not count.value:
                raise ValueError('ClamAV 未载入任何特征')
            self.check(bind('engine_compile',num,ptr)(self.engine))
            validated(home,expected)
            self.info=dict(version=self.version,database=expected['version'],count=count.value)
        except Exception:
            self.close()
            raise

    def check(self,code):
        if code:
            raise RuntimeError('ClamAV '+str(code)+' · '+self.message(code).decode('utf8','replace'))

    def close(self):
        if self.engine:
            self.free(self.engine)
            self.engine=None
        self.folder.close()

    def scan(self,data):
        if not data:
            return dict(self.info,status='空文件',signature='',scanned=0)
        mapping=self.new_map(data,len(data))
        if not mapping:
            raise RuntimeError('ClamAV 无法映射文件内容')
        try:
            verdict=ct.c_int()
            name=ct.c_char_p()
            size=ct.c_uint64()
            # Heuristics on, all supported parsers, flag exceeded limits and encryption.
            options=Options(4,0x1fff,0xc4,0,0)
            code=self.inspect(mapping,None,ct.byref(verdict),ct.byref(name),ct.byref(size),
                              self.engine,ct.byref(options),None,None,None,None,None,None)
            # Windows 1.5.5 can return CL_VIRUS in addition to writing the verdict.
            if code!=1:
                self.check(code)
            elif verdict.value not in (2,3):
                verdict.value=2
            sig=(name.value or b'').decode('utf8','replace')
            status={0:'未命中',1:'信任匹配',2:'命中',3:'潜在风险'}.get(verdict.value)
            if not status or (verdict.value in (2,3) and not sig):
                raise RuntimeError('ClamAV 返回了未知检测结果')
            if sig.startswith(('Heuristics.Encrypted','Heuristics.Limits.Exceeded')):
                status='检测不完整'
            return dict(self.info,status=status,signature=sig if verdict.value in (2,3) else '',scanned=size.value)
        finally:
            self.close_map(mapping)


def attach(result,scan):
    result['clam']=scan
    if scan['status']=='检测不完整':
        result['error']='ClamAV 检测不完整，内容加密或超出限制 · '+scan['signature']
    elif scan['signature']:
        sig=scan['signature']
        result['hits'].append(dict(engine='ClamAV',rule='ClamAV/'+sig,name=sig,count=1,
            desc='ClamAV '+scan['version']+' · '+scan['database']+' · '+scan['status'],
            tags=[],evidence=[]))

