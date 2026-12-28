"""SHA-deduplicated file or session evaluation, never mix the two units."""
import csv
import evidence
import html
import math
from collections import Counter,defaultdict
from pathlib import Path


def vote(row, group='联合', off=()):
    return {h['rule'] for h in row['hits'] if h['rule'] not in off and
            (group=='联合' or h['rule'].startswith(group+'/'))}


def usable(rows,kind):
    by_hash=defaultdict(list)
    for r in rows:
        if r['kind']==kind and not r['error']:
            by_hash[r['sha']].append(r)
    result=[]
    conflicts=0
    for group in by_hash.values():
        labels={r['label'] for r in group}-{'未知'}
        if len(labels)>1:
            conflicts+=1
        elif labels:
            result.append(next(r for r in group if r['label'] in labels))
    return result,conflicts


def percent(n,d):
    return f'{100*n/d:.2f}%' if d else '—'


def paired(rows):
    logs=[r for r in rows if r['kind']=='日志' and not r['error']]
    results=[]
    seen=set()
    for f in rows:
        if f['kind']!='文件' or f['error'] or not f['case'] or (f['sha'],f['case']) in seen:
            continue
        relevant=[l for l in logs if (f['sha'] in l.get('verified',{}).values()
                  or any(d['sha']==f['sha'] and d['case']==f['case'] for d in l.get('identities',[])))
                  and f.get('run_id','')==l.get('run_id','') and (not l['case'] or l['case']==f['case'])]
        if not relevant:
            continue
        seen.add((f['sha'],f['case']))
        matched=any(h.get('identified' if h.get('sample_ioc') else 'linked',{}).get(f['case'])
                    for l in relevant for h in l['hits'])
        results.append([f['case'],len({l['sha'] for l in relevant}),*['命中' if b else '未命中' for b in (f['hits'],matched,f['hits'] or matched)]])
    return results


def interval(n,d):
    if not d:
        return '—'
    z=1.96
    p=n/d
    mid=p+z*z/(2*d)
    w=z*math.sqrt((p*(1-p)+z*z/(4*d))/d)
    return ' – '.join(percent(max(0,v),1+z*z/d) for v in (mid-w,mid+w))


METRICS=['规则组','TP','FP','TN','FN','检出率','误报率','精确率','F1','误报率 95% CI']
def credited(hit):
    return hit['rule']+(' · '+hit['author'] if hit.get('author') else '')


CONTRIB=['规则','恶意命中','独有检出','良性误报','独有误报','规则作者']
def evaluate(rows,kind,groups,off=()):
    samples,conflicts=usable(rows,kind)
    stats=[]
    for g in list(groups)+(['联合'] if len(groups)>1 else []):
        c=Counter((s['label'],bool(vote(s,g,off))) for s in samples)
        tp,fp,tn,fn=c['恶意',True],c['良性',True],c['良性',False],c['恶意',False]
        stats.append([g,tp,fp,tn,fn,percent(tp,tp+fn),percent(fp,fp+tn),percent(tp,tp+fp),
                      percent(2*tp,2*tp+fp+fn),interval(fp,fp+tn)])
    contribution=defaultdict(lambda:[0]*4)
    for s in samples:
        names=vote(s,off=off)
        for n in names:
            i=0 if s['label']=='恶意' else 2
            contribution[n][i]+=1
            if len(names)==1:
                contribution[n][i+1]+=1
    sub=[r for r in rows if r['kind']==kind]
    note=f'{kind}共 {len(sub)} 项    失败 {sum(bool(r["error"]) for r in sub)}    未知标签 {sum(r["label"]=="未知" for r in sub)}    冲突哈希 {conflicts}    去重后参评 {len(samples)}'
    if kind=='日志':
        only=sum(bool(active) and all(h.get('sample_ioc') for h in active)
                 for active in ([h for h in s['hits'] if h['rule'] not in off] for s in samples))
        if only:
            note+=f'    仅样本指纹告警 {only}'
    authors={h['rule']:h.get('author','') for r in samples for h in r['hits']}
    return stats,[[n,*v,authors[n]] for n,v in sorted(contribution.items())],note


def regression(old,new,kind):
    def index(rs):
        return {r['sha']:r for r in usable(rs,kind)[0]}
    a,b=index(old),index(new)
    results=[]
    for sha in sorted(a.keys() & b.keys()):
        x,y=a[sha],b[sha]
        if x['label']!=y['label']:
            continue
        before,after=vote(x),vote(y)
        what=('新增检出','丢失检出') if x['label']=='恶意' else ('新增误报','消除误报')
        status=what[0] if after and not before else what[1] if before and not after else '规则变化' if after!=before else '无变化'
        def labels(row,keys):
            return ', '.join(sorted(credited(h) for h in row['hits'] if h['rule'] in keys))
        results.append([status,y['name'],sha,labels(y,after-before),labels(x,before-after)])
    return results


SESSION_COLUMNS=['课程编号','身份核验','身份记录号','命中事件','告警归属','清单退出码','时差异常数']


def session_row(r):
    ids=[d for d in r.get('identities',[]) if d['case']==r['case']]
    refs=', '.join(f"ID {d['eid']} #{d['record']}" for d in ids[:5])
    return [r['case'] or r['name'],evidence.identity_label(r),refs or '—',
            r.get('matched_events','—'),evidence.relation(r),evidence.exit_label(r),r.get('clock_skew','—')]


def report(path,job,rows,groups):
    columns=['文件名','类型','课程编号','标签','SHA-256','状态','自编命中','公共命中','耗时 (s)']
    body=[]
    for r in rows:
        body.append([r['name'],r['kind'],r['case'],r['label'],r['sha'],r['error'] or r.get('note') or ('命中' if r['hits'] else '未命中'),
                     *[', '.join(sorted(credited(h) for h in r['hits'] if h['rule'].startswith(g+'/')))
                       if g in groups else '未启用' for g in ('自编','公共')],r['seconds']])
    path=Path(path)
    sessions=[r for r in rows if r['kind']=='日志' and not r['error']]
    if path.suffix.lower()=='.csv':
        columns.extend(['会话编号','数据划分',*SESSION_COLUMNS[1:],'观察线索（不计告警）','告警进程追溯','核验缺口','样本指纹告警'])
        for line,r in zip(body,rows):
            extra=session_row(r)[1:] if r['kind']=='日志' and not r['error'] else ['']*(len(SESSION_COLUMNS)-1)
            line.extend([r.get('run_id',''),r.get('split',''),*extra,
                         ' | '.join(f"{credited(h)} × {h['count']}" for h in r.get('observations',[])),
                         ' | '.join(h['rule']+' '+t for h in r['hits'] for t in evidence.trace_lines(h)),
                         ' | '.join(evidence.gap_lines(r)),
                         ' | '.join(h['name'] for h in r['hits'] if h.get('sample_ioc'))])
        with path.open('w',newline='',encoding='utf-8-sig') as f:
            w=csv.writer(f)
            for row in [columns]+body:
                w.writerow([("'"+s if s.lstrip().startswith(('=','+','-','@')) else s) for s in map(str,row)])
        return
    def esc(s):
        return html.escape(str(s))
    def table(header,items):
        return '<table>'+''.join('<tr>'+''.join('<td>'+esc(v)+'</td>' for v in row)+'</tr>' for row in [header,*items])+'</table>'
    out=['''<!doctype html><html lang="zh"><meta charset="utf-8"><meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'"><title>MalScope 分析报告</title>
    <meta name="viewport" content="width=device-width,initial-scale=1">
    <style>
    html{background:#f2f0e7;color:#233e36}
    body{font:14px/1.7 "Microsoft YaHei UI",sans-serif;max-width:1220px;margin:34px auto 60px;
        background:#fffef8;padding:34px clamp(16px,4vw,60px);border-top:5px solid #24554a}
    h1,h2,h3{font-family:KaiTi,STKaiti,SimSun,serif;line-height:1.4;color:#183f36;overflow-wrap:anywhere}
    h1{font-size:29px;border-bottom:1px solid #cfcbb9;padding:0 0 18px;margin:0 0 12px}
    h1::before{content:"鉴";display:inline-block;color:#fff7e0;background:#ac4934;border:1px solid #ac4934;
        box-shadow:inset 0 0 0 2px #fff5df;padding:0 6px;margin-right:12px;border-radius:4px}
    h2{font-size:23px;margin:32px 0 10px;border-left:4px solid #b35438;padding-left:10px}
    h3{font-size:19px;margin:22px 0 8px}
    table{width:100%;border-collapse:collapse;margin:12px 0}
    tr{break-inside:avoid}
    td{border:1px solid #dedfd1;vertical-align:top;overflow-wrap:anywhere;padding:9px 10px}
    tr:first-child{background:#214b42;color:#fff9e7;font-weight:bold}
    tr:nth-child(2n){background:#f6f7f0}
    tr:not(:first-child):hover{background:#e2eee4}
    p{color:#536b5d;max-width:95ch}
    @media print{html,body{background:white}body{margin:0;padding:0;font-size:10pt}
        h2,h3{break-after:avoid}tr:first-child{color:#214b42;background:#eee}}
    </style>''',
         '<h1>MalScope　'+esc(job['name'])+'</h1>',esc(job['created'])+'　'+esc(job['status'])+'　规则快照 '+esc(job['version']),
         '<p>按 SHA-256 去重。未知、冲突及失败项不计入混淆矩阵。日志按独立文件评测，命中表示会话告警，不自动归属于样本。— 表示无有效分母。区间使用 Wilson 方法。</p>']
    for kind in ('文件','日志'):
        if any(r['kind']==kind for r in rows):
            stats,cont,note=evaluate(rows,kind,groups)
            out+=['<h2>'+kind+'评测</h2>',note,table(METRICS,stats),'<h3>规则贡献</h3>',table(CONTRIB,cont)]
    if sessions:
        counts=Counter(evidence.relation(r) for r in sessions)
        summary='　'.join(f'{k} {v}' for k,v in counts.items())
        out+=['<h2>会话身份与告警归属</h2>', '<p>按成功回放的输入条目统计，'+summary+'。</p>',
              '<p>身份核验独立于行为检测。命中事件按原始事件计数，同一事件多条规则只计一次。同宿主仅表示模块加载后同一进程的线索。时差异常指事件与系统 UTC 字段相差超过五分钟。</p>',
              table(SESSION_COLUMNS,[session_row(r) for r in sessions])]
        if any(r.get('split')=='dev' for r in sessions):
            out+=['<p>本次含开发集会话，用于规则回归。不能作为独立留出集成绩。</p>']
        fingerprints=[[r['case'] or r['name'],h['name'],h['count'],e.get('RecordID','—'),e.get('Hashes','')]
                      for r in sessions for h in r['hits'] if h.get('sample_ioc') for e in h['events'][:1]]
        if fingerprints:
            out+=['<h3>样本指纹告警</h3><p>完整 SHA-256 命中计入会话告警，仅确认进程创建或模块加载，后续行为需另查。</p>',
                  table(['对象','规则','次数','首条记录','事件哈希'],fingerprints)]
        obs=[[r['case'] or r['name'],credited(h),h['count'],' / '.join(evidence.trace_lines(h))]
             for r in sessions for h in r.get('observations',[])]
        traces=[[r['case'] or r['name'],h['rule'],t] for r in sessions for h in r['hits'] for t in evidence.trace_lines(h)]
        gaps=[[r['case'] or r['name'],gap] for r in sessions for gap in evidence.gap_lines(r)]
        if obs:
            out+=['<h3>观察线索（不计告警）</h3>',table(['对象','规则','次数','事件与进程'],obs)]
        if traces:
            out+=['<h3>告警进程追溯</h3>',table(['对象','规则','事件进程 → 祖先'],traces)]
        if gaps:
            out+=['<h3>核验缺口</h3>',table(['对象','待核对内容'],gaps)]
    if paired(rows):
        out+=['<h2>静动态联查</h2>',table(['课程文件','哈希核验日志','YARA','关联 Sigma','综合结果'],paired(rows))]
    out+=['<h2>任务明细</h2>',table(columns,body),'<h2>命中依据</h2>',table(['对象','规则','作者','次数','技战术标签','证据定位'],(
        [r['name'],h['rule'],h.get('author',''),h['count'],', '.join(h['tags']),
         ', '.join(e['id']+' @ '+hex(e['offset']) for e in h.get('evidence',[])) or ', '.join('Event '+e.get('EventID','')+' #'+e.get('RecordID','') for e in h.get('events',[])[:5]) or '结构或条件匹配']
        for r in rows for h in r['hits'])),'</html>']
    path.write_text(''.join(out),'utf8')
