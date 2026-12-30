"""Validate a MalScope evidence archive. Never extract arbitrary archive paths."""
import csv
import hashlib
import io
import json
import re
import tempfile
import zipfile
from pathlib import Path, PureWindowsPath


def manifest_fields(data, case, expected, run, entry):
    m=json.loads(data.decode('utf-8-sig'))
    sha=m['SampleSha256'].lower()
    log_sha=m['EvtxSha256'].lower()
    path=m['SamplePath']
    valid_names={case.lower(),entry.get('alias',case).lower()}
    if (m['SessionId']!=run or m['HashVerified'] is not True
            or not re.fullmatch('[a-f0-9]{64}',sha) or not re.fullmatch('[a-f0-9]{64}',log_sha)
            or any(s and s.lower()!=sha for s in [expected,entry.get('sha'),m.get('ExpectedSha256')])
            or PureWindowsPath(path).name.lower() not in valid_names
            or m['Channel'].lower()!='microsoft-windows-sysmon/operational'):
        raise ValueError(f'{case} 样本、会话或哈希与清单不符')
    code=int(m['ExitCode']) if m.get('ExitCode') not in (None,'') else None
    return dict(expected=sha,log_sha=log_sha,expected_count=int(m['EventCount']),
                sample_path=path,exit_code=code,manifest_case=case)


def read_package(path, home, catalog):
    cache=Path(home)/'evidence'
    cache.mkdir(parents=True,exist_ok=True)
    with zipfile.ZipFile(path) as z, tempfile.TemporaryDirectory(dir=cache) as scratch:
        names=z.namelist()
        if len(names)>1024 or len(set(n.casefold() for n in names))!=len(names):
            raise ValueError('证据包条目过多或存在重名')
        def read(name,limit=1024*1024):
            if name not in names or z.getinfo(name).file_size>limit:
                raise ValueError(f'缺少 {name} 或文件过大')
            return z.read(name)
        table=io.StringIO(read('MalScope导入.csv').decode('utf-8-sig'),newline='')
        items=[]
        seen=set()
        size=0
        for row in csv.DictReader(table):
            case=row['case_id']
            run=row['run_id']
            name=row['evtx_path'].replace('\\','/')
            if (case not in catalog or not re.fullmatch('[A-Za-z0-9_-]{1,80}',run)
                    or name!=f'sessions/{run}.evtx' or row.get('file_path') or run.lower() in seen):
                raise ValueError('证据包中有未知课程、重复会话或无效日志路径')
            seen.add(run.lower())
            if not re.fullmatch('[A-Fa-f0-9]{64}',row['sha256']):
                raise ValueError(f'{run} 样本 SHA-256 缺失或无效')
            fields=manifest_fields(read(f'sessions/{run}.manifest.json'),case,row['sha256'],run,catalog[case])
            label={'恶意':'恶意','良性':'良性','未知':'未知','malicious':'恶意','benign':'良性','unknown':'未知'}[row['label']]
            size+=z.getinfo(name).file_size
            if size>512*1024*1024:
                raise ValueError('日志总量超出 512 MiB')
            data=read(name,128*1024*1024)
            if not data.startswith(b'ElfFile\x00') or hashlib.sha256(data).hexdigest()!=fields['log_sha']:
                raise ValueError(f'{run} EVTX 格式或 SHA-256 校验失败')
            # A fixed prefix also prevents Windows device names such as CON.
            dest=cache/fields['log_sha']/('log-'+run+'.evtx')
            (Path(scratch)/dest.name).write_bytes(data)
            items.append(dict(path=str(dest.absolute()),case=case,run_id=run,kind='日志',
                              label=label,split=row.get('split',''),**fields))
        if not items:
            raise ValueError('没有可导入的会话')
        for item in items:
            dest=Path(item['path'])
            dest.parent.mkdir(exist_ok=True)
            (Path(scratch)/dest.name).replace(dest)
        return items


STATIC_FIELDS={'family':'候选家族','cluster':'样本簇','behavior':'静态行为特征','indicator':'辅助指标'}


def static_labels(row):
    return ['、'.join(sorted({h[key] for h in row['hits'] if h.get(key)})) for key in STATIC_FIELDS]


def indicator_only(row,off=()):
    if row['kind']!='文件' or row['error']:
        return False
    active=[h for h in row['hits'] if h['rule'] not in off]
    return bool(active) and all(h.get('indicator') for h in active)


def identity_label(row):
    ids=row.get('identities',[])
    case=row.get('case')
    evidence=[d for d in ids if d['case']==case]
    if not evidence:
        return '进程已核验' if case and case in row.get('anchors',{}).values() else '待核验'
    return '模块已核验' if evidence[0]['eid']==7 else '进程已核验'


def relation(row):
    case=row.get('case')
    if row.get('error'):
        return '失败'
    if not row['hits']:
        return '无告警'
    other=[h for h in row['hits'] if not h.get('sample_ioc')]
    if not other:
        return '样本指纹告警'
    if any(h.get('linked',{}).get(case) for h in other):
        return '进程链关联'
    if any(h.get('hosted',{}).get(case) for h in other):
        return '同宿主待核验'
    return '仅会话命中'


def trace_lines(hit):
    for t in hit.get('traces',[]):
        path=' → '.join(t['chain']) or '无创建记录'
        detail=t.get('anchor') or t.get('missing','')
        yield f"首条 #{t['record'] or '—'} · {t['count']} 条　{path}　{t['reason']} {detail}".rstrip()
    if hit.get('trace_count',0)>len(hit.get('traces',[])):
        yield f"共 {hit['trace_count']} 组来源，仅展示前 {len(hit['traces'])} 组"


def gap_lines(row):
    for guid,n in row.get('missing_creations',{}).items():
        yield f"缺少 ID 1　{guid}　涉及 {n} 条去重告警事件"
    for d in row.get('identities',[]):
        if d.get('late_load'):
            yield f"{d['case']} 加载记录 #{d['record']} 晚于宿主终止记录 #{d['stop']}，不据此关联宿主行为"


def exit_label(row):
    code=row.get('exit_code')
    return '—' if code is None else str(code) if 0<=code<256 else f'0x{code & 0xffffffff:08X}'
