"""Run from repository root with standard Python. No scan is performed."""
import csv
import json
from pathlib import Path

here=Path(__file__).resolve().parent
cases=json.loads((here.parent/'assets/cases.json').read_text('utf8'))
with (here/'课程清单模板.csv').open('w',encoding='utf-8-sig',newline='') as f:
    out=csv.writer(f)
    out.writerow(['case_id','dataset','label','file_path','evtx_path','sha256','run_id','source','split'])
    for x in cases:
        if x['group']=='扩展':
            continue
        out.writerow([x['name'],x['group'],'恶意','','',x['sha'],Path(x.get('session') or x['name']).stem,'课程实验','dev'])
with (here/'日志补充清单.csv').open('w',encoding='utf-8-sig',newline='') as f:
    out=csv.writer(f)
    out.writerow(['课程编号','日志状态','建议文件名或已有文件','证据线索','备注'])
    for x in cases:
        note='缺少父进程创建事件及哈希' if x['name'].startswith('1-Wanna') else '仅扩展项' if x['group']=='扩展' else ''
        session=x.get('session')
        if session:
            note='DLL 加载' if x['name'].endswith('.dll') else 'EXE 创建'
        state='已核验' if session else '已有' if x['log'] else '待补充'
        out.writerow([x['name'],state,session or x['log'] or x['name']+'.evtx',x['desc'],note])
