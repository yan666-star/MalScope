"""Offline scanning, immutable job snapshots and local persistence."""
from pathlib import Path
import os
import sys
import json
import zlib
import hashlib
import re
import time
import sqlite3
import csv
import traceback
from concurrent.futures import ThreadPoolExecutor
from collections import defaultdict
from contextlib import closing
from functools import lru_cache
import evidence
import yara
import pefile
import yara_info
import clam_engine
from sigma_engine import analyze,compile_sigma

ASSETS=Path(__file__).resolve().parent/'assets'
HOME=Path(os.getenv('MALSCOPE_HOME') or Path(os.getenv('LOCALAPPDATA') or Path.home())/'MalScope')
COURSE=json.loads((ASSETS/'cases.json').read_text('utf8'))
CATALOG={x['name']:x for x in COURSE}
DEFAULT_LOG=Path.home()/'Desktop'/'恶意代码'/'sigma规则'
GROUPS=('自编','公共')
VERSION='1.4.0'
SUFFIXES=('.yar','.yara','.yml','.yaml')
LOG_EXT=('.evtx','.xml','.jsonl')


def pack(obj):
    return zlib.compress(json.dumps(obj,ensure_ascii=False,sort_keys=True,default=str).encode(),3)


def unpack(blob):
    return json.loads(zlib.decompress(blob))


def digest(data):
    return hashlib.sha256(data).hexdigest()


def db():
    HOME.mkdir(parents=True,exist_ok=True)
    con=sqlite3.connect(HOME/'lab.sqlite',timeout=15)
    con.row_factory=sqlite3.Row
    return con


def init():
    with closing(db()) as c:
        c.executescript("""
        pragma journal_mode=WAL;
        create table if not exists versions(id text primary key, sources blob);
        create table if not exists jobs(id integer primary key, created text, name text, version text, config blob, status text, seconds real default 0);
        create table if not exists results(job integer,pos integer, data blob, primary key(job,pos));
        create table if not exists edits(id integer primary key, key text, content text, enabled integer, stamp text default current_timestamp);
        """)


def current_rules():
    files={g+'/'+p.name:p.read_text('utf-8-sig') for g in GROUPS for p in sorted((ASSETS/g).iterdir()) if p.suffix.lower() in SUFFIXES}
    disabled=set()
    with closing(db()) as c:
        for key,src,enabled in c.execute('select key,content,enabled from edits where id in (select max(id) from edits group by key)'):
            files[key]=src
            if not enabled:
                disabled.add(key)
    return files,disabled


def edit(key,src,enabled):
    with closing(db()) as c:
        c.execute('insert into edits(key,content,enabled) values(?,?,?)',(key,src,int(enabled)))
        c.commit()


def is_yara(key):
    return key.lower().endswith(('.yar','.yara'))


def validate(key,src):
    if is_yara(key):
        names=[r.identifier for r in yara.compile(source=src,includes=False)]
        if not names:
            raise ValueError('空规则文件')
        return names
    return [compile_sigma(src)[2]['name']]


def jobs():
    with closing(db()) as c:
        return list(c.execute('select * from jobs order by id desc'))


@lru_cache(maxsize=256)
def _sigma_credit(source):
    meta=compile_sigma(source)[2]
    return meta['author'],meta['sigma_id']


def records(job):
    with closing(db()) as c:
        rows=[unpack(r[0]) for r in c.execute('select data from results where job=? order by pos',(job,))]
        # Historical jobs keep their original detection results and rule snapshots.
        missing=[h for r in rows if r['kind']=='日志' for h in r['hits']
                 if 'author' not in h and h['rule'].startswith('公共/')]
        if missing:
            sources=unpack(c.execute('select sources from versions join jobs on versions.id=jobs.version where jobs.id=?',(job,)).fetchone()[0])
            for hit in missing:
                hit['author'],hit['sigma_id']=_sigma_credit(sources[hit['rule']])
        return rows


def snapshot(version):
    with closing(db()) as c:
        return unpack(c.execute('select sources from versions where id=?',(version,)).fetchone()[0])


def create_job(name,items,groups=GROUPS,clam=False):
    files,off=current_rules()
    sources={k:v for k,v in files.items() if k not in off and k.split('/')[0] in groups}
    if not items:
        raise ValueError('没有可分析的文件')
    for flag in {it['kind']=='文件' for it in items}:
        for g in groups:
            if not any(is_yara(k)==flag and k.startswith(g+'/') for k in sources):
                raise ValueError(g+'组没有启用相应的 '+('YARA' if flag else 'Sigma')+' 规则')
    blob=pack(sources)
    version=digest(blob)
    config=dict(items=items,groups=groups,engine=VERSION,yara=yara.__version__)
    if clam and any(it['kind']=='文件' for it in items):
        config['clam']=clam_engine.snapshot(HOME)
    with closing(db()) as c:
        c.execute('insert or ignore into versions values(?,?)',(version,blob))
        cur=c.execute('insert into jobs(created,name,version,config,status) values(?,?,?,?,?)',
            (time.strftime('%Y-%m-%d %H:%M:%S'),name,version,pack(config),'排队'))
        c.commit()
        return cur.lastrowid


def status(job,state,seconds=0):
    with closing(db()) as c:
        c.execute('update jobs set status=?,seconds=seconds+? where id=?',(state,seconds,job))
        c.commit()


def targets_by_hash():
    known=defaultdict(list)
    for c in COURSE:
        if c['sha']:
            known[c['sha']].append(c['name'])
    return dict(known)


def read_package(path):
    return evidence.read_package(path, HOME, CATALOG)


def infer(path,kind=None,label='未知',case=''):
    path=Path(path).absolute()
    kind=kind or ('日志' if path.suffix.lower() in LOG_EXT else '文件')
    for c in COURSE:
        candidates=[c['name'],c.get('alias','')]
        if c['group']=='真实样本':
            candidates.append(c['name'][2:])
        if kind=='日志':
            candidates=[c['log'],c.get('session',''),c['name']+'.evtx']
            if sum(Path(v['name']).stem==Path(c['name']).stem for v in COURSE)==1:
                candidates.append(Path(c['name']).stem+'.evtx')
            if c['name']=='2-hrtg.exe':
                candidates+=['2-hrtg-sysmon.xml','2-hrtg-sysmon.evtx']
        if not case and path.name.lower() in [x.lower() for x in candidates]:
            case=c['name']
    return dict(path=str(path),kind=kind,label=label,case=case)


def read_csv(path):
    base=Path(path).parent
    items=[]
    with open(path,encoding='utf-8-sig',newline='') as f:
        for row in csv.DictReader(f):
            case=row.get('case_id','')
            if case and case not in CATALOG:
                raise ValueError('未知课程编号 '+case)
            label={'malicious':'恶意','benign':'良性','unknown':'未知'}.get(row.get('label'),row.get('label') or '未知')
            if label not in ('恶意','良性','未知'):
                raise ValueError('标签应为恶意、良性或未知')
            for key,kind in [('file_path','文件'),('evtx_path','日志')]:
                if row.get(key):
                    item=infer(base/row[key],kind,label,case)
                    item.update(expected=row.get('sha256','').strip().lower(),run_id=row.get('run_id',''))
                    item['split']=row.get('split','')
                    if kind=='日志' and case and item['run_id']:
                        manifest=Path(item['path']).with_suffix('.manifest.json')
                        if manifest.is_file():
                            item.update(evidence.manifest_fields(manifest.read_bytes(),case,item['expected'],
                                                                 item['run_id'],CATALOG[case]))
                    items.append(item)
    return items


class Engine:
    def __init__(self,sources):
        self.clam=None
        self.sigma=defaultdict(list)
        ys={}
        self.keys={}
        self.upstreams={}
        for i,(key,src) in enumerate(sources.items()):
            if is_yara(key):
                ns=f'ns{i}'
                self.keys[ns]=key
                self.upstreams[ns]=yara_info.upstream(key,src)
                ys[ns]=src
            else:
                ids,test,meta=compile_sigma(src)
                for eid in ids:
                    self.sigma[eid].append((key,test,meta))
        self.yara=yara.compile(sources=ys,includes=False) if ys else None

    def static(self,data):
        hits=[]
        for m in self.yara.match(data=data,timeout=30):
            if m.rule=='PMA_Lab01_FAMILY':
                continue
            meta=m.meta
            key=self.keys[m.namespace]
            hit=dict(rule=key+'#'+m.rule,name=m.rule,desc=meta.get('description',''),tags=re.findall(r'T\d{4}(?:\.\d+)?',str(meta.get('ttp',''))),evidence=[],count=1)
            hit.update(yara_info.classify(m.rule,meta,self.upstreams[m.namespace]))
            for s in m.strings[:18]:
                for inst in s.instances[:2]:
                    off=inst.offset
                    hit['evidence'].append(dict(id=s.identifier,offset=off,hex=data[max(0,off-8):off+32].hex(' '),sample=inst.matched_data[:80].decode('utf8','replace')))
            hits.append(hit)
        info={'hits':hits,'sections':[],'imports':[],'exports':[]}
        if self.clam:
            try:
                clam_engine.attach(info,self.clam.scan(data))
            except Exception as ex:
                info['error']='ClamAV 扫描失败 · '+str(ex)[:300]
                info['clam']=dict(self.clam.info,status='失败',signature='',scanned=0)
        if data.startswith(b'MZ'):
            pe=None
            try:
                pe=pefile.PE(data=data,fast_load=True)
                info.update(machine=hex(pe.FILE_HEADER.Machine),timestamp=pe.FILE_HEADER.TimeDateStamp,
                    entry=hex(pe.OPTIONAL_HEADER.AddressOfEntryPoint),sections=[(s.Name.rstrip(b'\0').decode('ascii','replace'),hex(s.VirtualAddress),s.SizeOfRawData,round(s.get_entropy(),3)) for s in pe.sections[:96]])
                pe.parse_data_directories(directories=[0,1])
                info['imports']=[x.dll.decode('ascii','replace')+'   '+', '.join((i.name or b'ordinal').decode('ascii','replace') for i in x.imports[:80]) for x in getattr(pe,'DIRECTORY_ENTRY_IMPORT',[])[:100]]
                if hasattr(pe,'DIRECTORY_ENTRY_EXPORT'):
                    info['exports']=[(x.name or b'ordinal').decode('ascii','replace') for x in pe.DIRECTORY_ENTRY_EXPORT.symbols[:100]]
            except Exception as ex:
                info['pe_warning']=str(ex)[:240]
            finally:
                if pe:
                    pe.close()
        info['strings']=[s.decode() for s in re.findall(rb'[\x20-\x7e]{6,100}',data[:524288])[:150]]
        return info

    def scan(self,it,targets):
        path=Path(it['path'])
        name=it['run_id']+'.evtx' if it.get('manifest_case') and it.get('log_sha') and path.name=='log-'+it['run_id']+'.evtx' else path.name
        r=dict(**it,name=name,hits=[],error='',sha='',size=0)
        start=time.monotonic()
        try:
            r['size']=path.stat().st_size
            if not path.is_file() or path.is_symlink():
                raise ValueError('只处理本地普通文件')
            if it['kind']=='文件':
                if r['size']>256*1024*1024:
                    raise ValueError('超过单文件上限 256 MiB')
                data=path.read_bytes()
                r['sha']=digest(data)
                expected=[it.get('expected'),CATALOG.get(it['case'],{}).get('sha')]
                if any(x and x!=r['sha'] for x in expected):
                    raise ValueError('与清单或课程 SHA-256 不符，请复核')
                names=targets.get(r['sha'],[])
                if isinstance(names,str):
                    names=[names]
                if len(names)==1:
                    r['case']=names[0]
                elif names and r['case'] not in names:
                    r['case']=''
                    r['note']='同哈希多课程，需核对文件名'
                r.update(self.static(data))
            else:
                with path.open('rb') as f:
                    r['sha']=hashlib.file_digest(f,'sha256').hexdigest()
                if it.get('log_sha') and it['log_sha']!=r['sha']:
                    raise ValueError('EVTX SHA-256 与会话清单不一致')
                data=analyze(path,self.sigma,targets)
                names={d['case'] for d in data['identities']}
                if it.get('manifest_case'):
                    if it['expected_count']!=data['total']:
                        raise ValueError('Sysmon 事件总数与清单不一致')
                    if it['manifest_case']!=it['case'] or not any(
                            d['case']==it['case'] and d['sha']==it['expected']
                            and d['path'].casefold()==it['sample_path'].casefold() for d in data['identities']):
                        raise ValueError('缺少与会话清单中路径及 SHA-256 一致的创建或加载事件')
                r.update(data)
                if len(names)==1 and (not r['case'] or not it.get('run_id') and r['case'] not in names):
                    r['case']=next(iter(names))
                if r['case'] or any(h.get('sample_ioc') for h in r['hits']):
                    r['note']=evidence.identity_label(r)+' · '+evidence.relation(r)
                if r['observations']:
                    r['note']=(r.get('note') or evidence.relation(r))+' · 有观察线索'
        except Exception as ex:
            r['error']=str(ex)[:500] or type(ex).__name__
        r['seconds']=round(time.monotonic()-start,4)
        return r


def run(job):
    row=next(j for j in jobs() if j['id']==job)
    conf=unpack(row['config'])
    engine=Engine(snapshot(row['version']))
    items=conf['items']
    known=targets_by_hash()
    started=time.monotonic()
    status(job,'分析中')
    with closing(db()) as c:
        done={r[0]:unpack(r[1]) for r in c.execute('select pos,data from results where job=?',(job,))}
        def save(pos,rec):
            c.execute('insert or replace into results values(?,?,?)',(job,pos,pack(rec)))
            c.commit()
            done[pos]=rec

        # Finish static tasks first. Bound pending futures to avoid buffering a
        # directory of evidence or several large PE files in the UI process.
        pending=[(i,it) for i,it in enumerate(items) if i not in done or done[i]['error']]
        files=[(i,it) for i,it in pending if it['kind']=='文件']
        if files and conf.get('clam'):
            engine.clam=clam_engine.Scanner(HOME,conf['clam'])
        try:
            with ThreadPoolExecutor(max_workers=2) as pool:
                for start in range(0,len(files),4):
                    batch=[(i,pool.submit(engine.scan,it,known)) for i,it in files[start:start+4]]
                    for pos,future in batch:
                        save(pos,future.result())
        finally:
            if engine.clam:
                engine.clam.close()
        for r in done.values():
            if r['case'] and r['kind']=='文件' and not r['error']:
                known.setdefault(r['sha'],[r['case']])
        for pos,it in pending:
            if it['kind']=='日志':
                targets=known.copy()
                if it.get('expected') and it['case'] and it['expected'] not in targets:
                    targets[it['expected']]=it['case']
                save(pos,engine.scan(it,targets))
        status(job,'有失败项' if any(x['error'] for x in done.values()) else '已完成',time.monotonic()-started)


def worker(job):
    try:
        run(job)
    except BaseException:
        (HOME/f'error-{job}.txt').write_text(traceback.format_exc(),'utf8')
        status(job,'异常')
        return 1
    return 0
