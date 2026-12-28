"""Strict local subset of Sigma for Windows Sysmon. No execution of query text."""
import json
import re
import xml.etree.ElementTree as ET
from collections import defaultdict
from datetime import datetime
from pathlib import PureWindowsPath

import evtx
import yaml

CATEGORIES = {
    'process_creation': [1], 'network_connection': [3], 'process_termination': [5],
    'driver_load': [6], 'image_load': [7], 'create_remote_thread': [8],
    'process_access': [10], 'file_event': [11], 'registry_event': [12, 13, 14],
    'registry_set': [13], 'registry_add': [12], 'registry_delete': [12],
    'registry_rename': [14], 'create_stream_hash': [15], 'pipe_created': [17,18],
    'dns_query': [22], 'file_delete': [23,26], 'process_tampering': [25],
}
FIELDS = ('UtcTime Image ParentImage TargetFilename TargetObject Details CommandLine '
          'ProcessGuid ParentProcessGuid ProcessId ParentProcessId Hashes ImageLoaded Signed SignatureStatus '
          'SourceProcessGuid SourceProcessGUID '
          'DestinationIp DestinationPort QueryName QueryStatus SystemTime User SourceImage TargetImage').split()


def field_test(key, value):
    field, *mods = key.split('|')
    every = 'all' in mods
    if every:
        mods.remove('all')
    op = mods[0] if mods else 'eq'
    if len(mods)>1 or op not in ('eq','startswith','endswith','contains'):
        raise ValueError(f'不支持字段修饰符 {key}')
    vals = value if isinstance(value, list) else [value]
    if not vals or any(not isinstance(v,(str,int)) for v in vals):
        raise ValueError(f'仅支持字面量和列表 {key}')
    vals = tuple(str(v).casefold() for v in vals)
    if any('*' in v or '?' in v for v in vals):
        import fnmatch
        left='*' if op in ('contains','endswith') else ''
        right='*' if op in ('contains','startswith') else ''
        tests=[re.compile(fnmatch.translate(left+v.replace('[','[[]')+right)).match for v in vals]
        return lambda e:field in e and (all if every else any)(fn(str(e[field]).casefold()) for fn in tests)
    def test(event):
        a=event.get(field)
        if a is None:
            return False
        a=str(a).casefold()
        if op=='eq':
            return all(a==v for v in vals) if every else a in vals
        method={'startswith':a.startswith,'endswith':a.endswith,'contains':a.__contains__}[op]
        return (all if every else any)(method(v) for v in vals)
    return test


def selection(obj):
    if isinstance(obj,list) and obj:
        parts=[selection(x) for x in obj]
        return lambda e:any(t(e) for t in parts)
    if not isinstance(obj,dict) or not obj:
        raise ValueError('selection 需要字段映射')
    tests=[field_test(k,v) for k,v in obj.items()]
    return lambda e:all(t(e) for t in tests)


def condition(expr, selections):
    # Compile the boolean grammar into short-circuiting predicates.
    tokens=re.findall(r'[\w*]+|[^\s]',expr)[::-1]
    def atom():
        t=tokens.pop()
        if t=='(':
            sub=disjunction()
            if tokens.pop()!=')':
                raise ValueError('括号错误')
            return sub
        if t=='not':
            sub=atom()
            return lambda e:not sub(e)
        if t in ('1','all') and tokens and tokens[-1]=='of':
            tokens.pop()
            pattern=tokens.pop()
            if pattern!='them' and not re.fullmatch(r'\w*\*',pattern):
                raise ValueError(pattern)
            group=[v for k,v in selections.items() if pattern=='them' or k.startswith(pattern[:-1])]
            if not group:
                raise ValueError('条件组为空')
            return lambda e:(any if t=='1' else all)(v(e) for v in group)
        return selections[t]
    def conjunction():
        terms=[atom()]
        while tokens and tokens[-1]=='and':
            tokens.pop()
            terms.append(atom())
        return terms[0] if len(terms)==1 else lambda e:all(t(e) for t in terms)
    def disjunction():
        terms=[conjunction()]
        while tokens and tokens[-1]=='or':
            tokens.pop()
            terms.append(conjunction())
        return terms[0] if len(terms)==1 else lambda e:any(t(e) for t in terms)
    try:
        pred=disjunction()
        if tokens:
            raise ValueError(tokens[-1])
        return pred
    except (IndexError,KeyError,ValueError) as error:
        raise ValueError(f'不支持或不完整的条件 {expr}') from error


class UniqueLoader(yaml.SafeLoader):
    def construct_mapping(self,node,deep=False):
        data=super().construct_mapping(node,deep)
        if len(data)!=len(node.value):
            raise ValueError('YAML 重复字段')
        return data


def compile_sigma(source):
    doc=yaml.load(source,Loader=UniqueLoader)
    log=doc['logsource']
    if log.get('product')!='windows' or log.get('service','sysmon')!='sysmon':
        raise ValueError('仅支持 Windows Sysmon')
    ids=CATEGORIES[log['category']] if 'category' in log else [0]
    det=doc['detection'].copy()
    expr=det.pop('condition')
    test=condition(expr,{k:selection(v) for k,v in det.items()})
    role=doc.get('malscope_role','alert')
    if role not in ('alert','observation','sample_ioc'):
        raise ValueError('未知的 malscope_role')
    if role=='sample_ioc':
        # Keep a portable Sigma selector, but require a whole Sysmon hash token locally.
        selector=det.get('selection')
        token=selector.get('Hashes|contains') if isinstance(selector,dict) else None
        if (ids not in ([1],[7]) or expr!='selection' or not isinstance(token,str)
                or not re.fullmatch(r'SHA256=[0-9a-f]{64}',token,re.I)):
            raise ValueError('样本指纹需要进程创建或模块加载，以及 selection 中的完整 SHA256')
        match=test
        expected=token[7:].lower()
        test=lambda event: match(event) and event_sha256(event)==expected
    meta=dict(name=doc['title'],desc=doc.get('description',''),level=doc.get('level',''),
              observation=role=='observation',sample_ioc=role=='sample_ioc',
              author=str(doc.get('author') or ''),sigma_id=str(doc.get('id') or ''),
              tags=[str(t).upper().replace('ATTACK.','') for t in doc.get('tags',[]) if re.fullmatch(r'attack\.t[0-9.]+',str(t),re.I)])
    return ids,test,meta


def normalize(raw):
    item=raw.get('Event',raw)
    system=item.get('System',{})
    d=item.get('EventData',item).copy()
    if system:
        d['EventID']=system['EventID']
        d['RecordID']=system.get('EventRecordID')
        d['Channel']=system.get('Channel','')
        d['SystemTime']=system.get('TimeCreated',{}).get('#attributes',{}).get('SystemTime','')
        d.setdefault('UtcTime',d['SystemTime'])
    if isinstance(d['EventID'],dict):
        d['EventID']=d['EventID']['#text']
    d['EventID']=int(d['EventID'])
    return d


def events(path):
    ext=path.suffix.lower()
    if ext=='.evtx':
        parser=evtx.PyEvtxParser(str(path))
        for row in parser.records_json():
            yield normalize(json.loads(row['data']))
    elif ext=='.xml':
        for _,node in ET.iterparse(path,events=('end',)):
            if node.tag.split('}')[-1]!='Event':
                continue
            d={v.get('Name'):v.text for v in node.findall('./{*}EventData/{*}Data')}
            for key in ['EventID','Channel','EventRecordID']:
                d[key]=node.findtext('./{*}System/{*}'+key)
            time=node.find('./{*}System/{*}TimeCreated')
            if time is not None:
                d['SystemTime']=time.get('SystemTime','')
            d['RecordID']=d.pop('EventRecordID')
            yield normalize(d)
            node.clear()
    elif ext=='.jsonl':
        with path.open(encoding='utf-8-sig') as f:
            for line in f:
                if line.strip():
                    yield normalize(json.loads(line))
    else:
        raise ValueError('需要 EVTX、XML 或 Sysmon JSONL')


def event_sha256(d):
    tokens=re.split(r'[,;\s]+',str(d.get('Hashes') or '').lower())
    values=[t[7:] for t in tokens if t.startswith('sha256=')]
    if len(values)==1 and re.fullmatch('[0-9a-f]{64}',values[0]):
        return values[0]


def identify(d,targets):
    eid=d['EventID']
    path=str(d.get('Image' if eid==1 else 'ImageLoaded') or '')
    sha=event_sha256(d)
    if sha:
        names=targets.get(sha,())
        if isinstance(names,str):
            names=[names]
        candidates=[n for n in names if n.lower().endswith('.dll')==(eid==7)]
        if len(candidates)>1:
            candidates=[n for n in candidates if n.lower()==PureWindowsPath(path).name.lower()]
        if len(candidates)==1:
            return dict(case=candidates[0],sha=sha,path=path,eid=eid,record=str(d.get('RecordID','')),
                        utc=str(d.get('UtcTime','')),guid=process_guid(d.get('ProcessGuid')))


def process_guid(value):
    guid=str(value or '').strip().lower()
    return '' if guid.strip('{}') in ('','-','0','00000000-0000-0000-0000-000000000000') else guid


def trace_process(guid,processes,created,anchors,tree):
    visited=set()
    chain=[]
    while guid:
        if guid in visited:
            return dict(chain=chain,reason='进程链循环')
        if guid not in processes:
            return dict(chain=chain,missing=guid,reason='父进程创建记录缺失' if chain else '进程创建记录缺失')
        visited.add(guid)
        if len(tree)<1200:
            tree[guid]=processes[guid]
        parent,image,_=processes[guid]
        chain.append(f"{PureWindowsPath(image).name or '未知进程'} #{created[guid] or '—'}")
        if guid in anchors:
            return dict(chain=chain,anchor=anchors[guid],reason='创建哈希已核验')
        guid=parent
    return dict(chain=chain,reason='未追溯到课程进程哈希' if chain else '缺少有效进程 GUID')


def clock_gap(d):
    try:
        # Both fields are UTC. Compare seconds without assuming the VM time zone.
        a,b=(datetime.fromisoformat(str(d[k])[:19]) for k in ('SystemTime','UtcTime'))
        return abs((a-b).total_seconds())>300
    except (KeyError,ValueError,TypeError):
        return False


def analyze(path, rules, targets):
    total=skew=matched=0
    counts=defaultdict(int)
    matches={}
    observations={}
    actors=defaultdict(int)
    processes={}
    anchors={}
    verified={}
    identities=[]
    modules=defaultdict(set)
    terminated={}
    created={}
    iocs=defaultdict(set)
    for d in events(path):
        if 'sysmon' not in str(d.get('Channel','sysmon' if path.suffix.lower()=='.jsonl' else '')).lower():
            continue
        total+=1
        eid=d['EventID']
        counts[eid]+=1
        skew+=clock_gap(d)
        guid=process_guid(d.get('ProcessGuid'))
        if eid in (8,10):
            guid=process_guid(d.get('SourceProcessGuid') or d.get('SourceProcessGUID')) or guid
        if eid==1 and guid:
            processes[guid]=(process_guid(d.get('ParentProcessGuid')),str(d.get('Image','')),d.get('ProcessId'))
            created[guid]=str(d.get('RecordID',''))
        if eid==5 and guid:
            terminated[guid]=str(d.get('RecordID',''))
            modules.pop(guid,None)
        identity=None
        if eid in (1,7) and guid:
            identity=identify(d,targets)
            if identity:
                identities.append(identity)
                if eid==1:
                    anchors[guid]=identity['case']
                    verified[guid]=identity['sha']
                elif guid not in terminated:
                    modules[guid].add(identity['case'])
                else:
                    identity['late_load']=True
        found=False
        for rid,test,meta in rules.get(eid,[])+rules.get(0,[]):
            if not test(d):
                continue
            bucket=observations if meta.get('observation') else matches
            rec=bucket.setdefault(rid,dict(**meta,rule=rid,count=0,events=[],guids={},linked={},hosted={}))
            rec['count']+=1
            actor=rec['guids'].setdefault(guid,dict(count=0,record=str(d.get('RecordID',''))))
            actor['count']+=1
            if meta.get('sample_ioc'):
                if identity:
                    identified=rec.setdefault('identified',{})
                    name=identity['case']
                    identified[name]=identified.get(name,0)+1
            else:
                for name in modules.get(guid,()):
                    rec['hosted'][name]=rec['hosted'].get(name,0)+1
            if len(rec['events'])<80:
                rec['events'].append({k:str(d[k])[:1024] for k in ['EventID','RecordID']+FIELDS if d.get(k)!=None})
            if bucket is observations:
                continue
            found=True
            for k in ('TargetFilename','TargetObject','DestinationIp','QueryName','ImageLoaded','Hashes'):
                if d.get(k) and len(iocs[k])<100:
                    iocs[k].add(str(d[k])[:512])
        if found:
            matched+=1
            actors[guid]+=1
    if not total:
        raise ValueError('未发现 Sysmon 事件，请检查输入日志源')
    tree={}
    for item in identities:
        guid=item['guid']
        item.update(start=created.get(guid,''),stop=terminated.get(guid,''))
        if guid in processes and len(tree)<1200:
            tree[guid]=processes[guid]
    # Resolve after replay, when delayed creation records are available.
    traces={}
    gaps=defaultdict(int)
    for rec in [*matches.values(),*observations.values()]:
        sources=rec.pop('guids')
        rec['traces']=[]
        rec['trace_count']=len(sources)
        for guid,actor in sources.items():
            if guid not in traces:
                traces[guid]=trace_process(guid,processes,created,anchors,tree)
                if actors.get(guid) and 'missing' in traces[guid]:
                    gaps[traces[guid]['missing']]+=actors[guid]
            trace=traces[guid]
            if 'anchor' in trace:
                name=trace['anchor']
                rec['linked'][name]=rec['linked'].get(name,0)+actor['count']
            if len(rec['traces'])<8:
                rec['traces'].append(dict(trace,**actor,guid=guid))
    return dict(total=total,counts=dict(counts),hits=list(matches.values()),tree=tree,
                observations=list(observations.values()),missing_creations=dict(gaps),
                anchors=anchors,verified=verified,identities=identities,clock_skew=skew,
                matched_events=matched,iocs={k:sorted(v) for k,v in iocs.items()})
