"""Static evidence labels. Never turn a structural match into a family verdict."""
from pathlib import Path
import hashlib
import json
import re


CATALOG=json.loads((Path(__file__).resolve().parent/'assets'/'YARA-sources.json').read_text('utf8'))
TYPES={'Ransomware':'勒索软件','Backdoor':'后门','Infostealer':'信息窃取',
       'Downloader':'下载器','Virus':'文件感染','Trojan':'木马','Exploit':'漏洞利用特征',
       'PUA':'潜在不受欢迎程序','Remote Access Trojan':'远控木马','KeyLogger':'键盘记录'}


def upstream(key,source):
    name=key.removeprefix('公共/')
    ref=CATALOG['files'].get(name)
    if not ref:
        return ''
    normalized=source.removeprefix('\ufeff').replace('\r\n','\n').encode()
    if hashlib.sha256(normalized).hexdigest()!=ref['sha256']:
        return ''
    repo=CATALOG['origins'][name.split('_')[0]]
    return f"{repo['repo']}/blob/{repo['commit']}/{ref['path']}"


def classify(name,meta,source):
    category=str(meta.get('tc_detection_type') or meta.get('maltype') or '')
    family=str(meta.get('family') or meta.get('malware') or '')
    cluster=str(meta.get('cluster') or '')
    behavior=str(meta.get('behavior') or TYPES.get(category,category))
    indicator=''
    if name=='UPX':
        indicator='UPX 打包特征'
    elif source and '/signature-base/' in source:
        if name=='MAL_Floxif_Generic':
            family,behavior='Floxif','文件感染'
        elif 'imphash' in name.lower():
            indicator='导入表或编译指纹'
        elif name.startswith('SUSP_'):
            indicator='可疑静态标识'
        elif not behavior:
            for pattern,label in [('ransom|locker','勒索软件'),('steal|keylog','信息窃取'),
                                  ('dropper|downloader','下载或释放'),('backdoor|_rat_','后门或远控'),
                                  ('wiper','破坏数据'),('miner','挖矿程序')]:
                if re.search(pattern,name,re.I):
                    behavior=label
                    break
    return dict(family=family,cluster=cluster,behavior=behavior,indicator=indicator,
                author=str(meta.get('author') or ''),upstream=source)
