"""Strict local subset of Sigma for Windows Sysmon. No execution of query text."""
import json
import re
import xml.etree.ElementTree as ET
from collections import defaultdict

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
          'ProcessGuid ParentProcessGuid ProcessId ParentProcessId Hashes ImageLoaded '
          'DestinationIp DestinationPort QueryName User SourceImage TargetImage').split()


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
    meta=dict(name=doc['title'],desc=doc.get('description',''),level=doc.get('level',''),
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
        d.setdefault('UtcTime',system.get('TimeCreated',{}).get('#attributes',{}).get('SystemTime',''))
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


def analyze(path, rules, targets):
    total=0
    counts=defaultdict(int)
    matches={}
    processes={}
    anchors={}
    verified={}
    iocs=defaultdict(set)
    for d in events(path):
        if 'sysmon' not in str(d.get('Channel','sysmon' if path.suffix.lower()=='.jsonl' else '')).lower():
            continue
        total+=1
        eid=d['EventID']
        counts[eid]+=1
        guid=str(d.get('ProcessGuid') or '').lower()
        if eid==1 and guid:
            processes[guid]=(str(d.get('ParentProcessGuid','')).lower(),str(d.get('Image','')),d.get('ProcessId'))
            for sha in re.findall(r'SHA256=([0-9a-f]{64})',str(d.get('Hashes','')),re.I):
                if sha.lower() in targets:
                    anchors[guid]=targets[sha.lower()]
                    verified[guid]=sha.lower()
        for rid,test,meta in rules.get(eid,[])+rules.get(0,[]):
            if not test(d):
                continue
            rec=matches.setdefault(rid,dict(**meta,rule=rid,count=0,events=[],guids={},linked={}))
            rec['count']+=1
            rec['guids'][guid]=rec['guids'].get(guid,0)+1
            if len(rec['events'])<80:
                rec['events'].append({k:str(d[k])[:1024] for k in ['EventID','RecordID']+FIELDS if d.get(k)!=None})
            for k in ('TargetFilename','TargetObject','DestinationIp','QueryName','ImageLoaded','Hashes'):
                if d.get(k) and len(iocs[k])<100:
                    iocs[k].add(str(d[k])[:512])
    if not total:
        raise ValueError('未发现 Sysmon 事件，请检查输入日志源')
    tree={}
    for rec in matches.values():
        for guid,n in rec.pop('guids').items():
            visited=set()
            while guid and guid not in visited and guid in processes:
                visited.add(guid)
                if len(tree)<1200:
                    tree[guid]=processes[guid]
                if guid in anchors:
                    name=anchors[guid]
                    rec['linked'][name]=rec['linked'].get(name,0)+n
                    break
                guid=processes[guid][0]
    return dict(total=total,counts=dict(counts),hits=list(matches.values()),tree=tree,
                anchors=anchors,verified=verified,iocs={k:sorted(v) for k,v in iocs.items()})
