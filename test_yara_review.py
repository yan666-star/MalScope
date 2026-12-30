"""Synthetic coverage for the public snapshots and batch detection labels."""
import csv
import tempfile
import unittest
from pathlib import Path

import core
import evidence
import evaluation
import yara_info


class YaraReview(unittest.TestCase):
    def test_only_indicators(self):
        row=dict(kind='文件',error='',label='未知',sha='abc',hits=[])
        self.assertFalse(evidence.indicator_only(row))
        row['hits'].append(dict(rule='pack',indicator='UPX'))
        self.assertTrue(evidence.indicator_only(row))
        self.assertIn('仅辅助指标 1',evaluation.evaluate([row,row],'文件',core.GROUPS)[2])
        row['hits'].append(dict(rule='other'))
        self.assertFalse(evidence.indicator_only(row))
        self.assertTrue(evidence.indicator_only(row,{'other'}))
        self.assertFalse(evidence.indicator_only(row,{'pack','other'}))

    def test_vendor_inventory(self):
        records=yara_info.CATALOG['files']
        self.assertEqual(len(records),387)
        self.assertEqual(sum(f['rules'] for f in records.values()),545)
        for vendor in yara_info.CATALOG['origins'].values():
            self.assertTrue((core.ASSETS/vendor['notice']).is_file())
        for file,item in records.items():
            src=(core.ASSETS/'公共'/file).read_text('utf-8-sig')
            key='公共/'+file
            self.assertTrue(yara_info.upstream(key,src).endswith(item['path']),file)
            self.assertFalse(yara_info.upstream(key,src+'\n// edited'),file)
            names=core.validate(key,src)
            self.assertEqual(len(names),item['rules'])

    def test_weak_indicators(self):
        rules={p.name:p.read_text('utf8') for p in (core.ASSETS/'自编').glob('Batch_PE_*.yar')}
        engine=core.Engine(rules)
        self.assertEqual(len(list(engine.yara)),10)
        self.assertFalse(engine.yara.warnings)
        for data in [b'MZ Kawaii-Unicorn.exe',b'MZ CreateRemoteThread WriteProcessMemory',
                     b'MZ UPX! OpenProcess',b'MZ VB5! xlAutoOpen',Path(core.sys.executable).read_bytes()]:
            self.assertFalse(engine.static(data)['hits'])
        label=yara_info.classify('UPX',{},'')
        self.assertTrue(label['indicator'])
        self.assertFalse(label['family'] or label['behavior'])

    def test_classes_and_report(self):
        rule='''rule Demo {
            meta:
                author="test author"
                behavior="download"
                cluster="group R"
            condition: true
        }'''
        hits=core.Engine({'自编/demo.yar':rule}).static(b'fixture')['hits']
        self.assertTrue(hits)
        r=dict(name='test',case='',kind='文件',error='',sha='abc',hits=hits,seconds=0,label='未知')
        stats=evaluation.yara_breakdown([r,r])
        self.assertEqual(len(stats),2)
        self.assertTrue(all(i[2:4]==[1,1] for i in stats))
        self.assertFalse(evaluation.yara_breakdown([r],{hits[0]['rule']}))
        self.assertFalse(evaluation.yara_breakdown([dict(r,hits=[{'rule':'legacy'}])]))
        with tempfile.TemporaryDirectory() as tmp:
            for suffix in ['html','csv']:
                path=Path(tmp)/('labels.'+suffix)
                evaluation.report(path,dict(name='test',created='',status='',version='test'),[r],core.GROUPS)
                text=path.read_text('utf-8-sig')
                for term in ('group R','download','test author','样本簇'):
                    self.assertIn(term,text)
                if suffix=='csv':
                    with path.open(encoding='utf-8-sig') as f:
                        row=next(csv.DictReader(f))
                        self.assertEqual(row['样本簇'],'group R')
                        self.assertEqual(row['候选家族'],'')

    def test_family_vs_cluster(self):
        meta=dict(tc_detection_type='Ransomware',malware='Example',author='Analyst')
        label=yara_info.classify('demo',meta,'')
        self.assertEqual((label['family'],label['behavior'],label['cluster']),('Example','勒索软件',''))
        self.assertEqual(yara_info.classify('MAL_Floxif_Generic',{},'')['family'],'')
