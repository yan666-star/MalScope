"""Read only saved event logs. Compare against the course results_v2 matrix."""
import sys
import csv
from pathlib import Path
from core import ASSETS, COURSE, analyze, Engine


def verify(root):
    rules=Engine({'自编/'+p.name:p.read_text('utf-8-sig') for p in (ASSETS/'自编').glob('*.yml')})
    targets={c['sha']:c['name'] for c in COURSE if c['sha']}
    with (root/'results_v2/detection-summary.csv').open(encoding='utf-8-sig') as f:
        table=list(csv.DictReader(f))
    for c in COURSE:
        if not c['log']:
            continue
        path=root/('2-hrtg-sysmon.xml' if c['log']=='hrtg.evtx' else c['log'])
        result=analyze(path,rules.sigma,targets)
        counts={x['rule'][3:]:x['count'] for x in result['hits']}
        column=Path(c['name']).stem
        diffs=[(row['规则文件'],row[column],counts.get(row['规则文件'],0)) for row in table if int(row[column])!=counts.get(row['规则文件'],0)]
        print(column,result['total'],len(result['anchors']),diffs,flush=True)
    for path in [root/'hrtg.evtx',root/'work/baseline-pre-hrtg.xml']:
        result=analyze(path,rules.sigma,targets)
        print(path.name,result['total'],len(result['anchors']),[(m['rule'],m['count'],sum(m['linked'].values())) for m in result['hits']],flush=True)


if __name__=='__main__':
    verify(Path(sys.argv[1]))
