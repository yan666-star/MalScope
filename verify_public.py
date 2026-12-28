"""Reproduce the public Sigma comparison on a local EVTX directory, offline."""
import argparse
import csv
from collections import defaultdict
from pathlib import Path

import core


def read_table(name):
    with (Path(__file__).parent/'docs'/name).open(encoding='utf-8-sig', newline='') as f:
        return list(csv.DictReader(f))


def verify(folder):
    inventory = read_table('公开Sysmon清单.csv')
    evidence = read_table('公共Sigma回放.csv')
    added = {r['规则文件'] for r in evidence if r['批次']=='新增'}
    expected = defaultdict(dict)
    for row in evidence:
        expected[row['日志路径']][row['规则文件']] = (
            row['首条EventID'], row['首条RecordID'], int(row['匹配次数']))
    rules = {p.name: p.read_text('utf-8-sig') for p in (core.ASSETS/'公共').glob('*.yml')}
    if len(added)!=174 or len(rules)!=235 or not added.issubset(rules) or len(inventory)!=192:
        raise ValueError('规则或日志清单与 1.2.1 快照不符')
    before = core.Engine({k:v for k,v in rules.items() if k not in added})
    after = core.Engine(rules)
    totals = [0, 0, 0]
    for row in inventory:
        rel = row['日志路径']
        path = folder/rel
        if not path.is_file():
            path = folder/Path(rel).name
        item = dict(core.infer(path, '日志'), log_sha=row['SHA256'])
        old, new = (engine.scan(item, {}) for engine in (before, after))
        if old['error'] or new['error']:
            raise ValueError(f"{rel}  {old['error'] or new['error']}")
        counts = [new['total'], old['matched_events'], new['matched_events']]
        actual = {h['rule']:(h['events'][0]['EventID'],h['events'][0]['RecordID'],h['count'])
                  for h in new['hits']}
        if (actual!=expected[rel] or
                counts!=[int(row[k]) for k in ('事件数','原库命中事件数','扩充后命中事件数')]):
            raise ValueError(f'{rel}  回放结果与清单不符')
        totals[0] += counts[0]
        totals[1] += bool(counts[1])
        totals[2] += bool(counts[2])
    print(f'核验通过，{len(inventory)} 份日志，{totals[0]} 条事件，'
          f'有告警的日志从 {totals[1]} 份增至 {totals[2]} 份')


if __name__=='__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('folder', type=Path, help='EVTX 仓库根目录或同名日志所在目录')
    verify(parser.parse_args().folder)

