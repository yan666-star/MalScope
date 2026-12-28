"""Regression tests using synthetic events only."""
import json
import tempfile
import unittest
import zipfile
from pathlib import Path

import core
import evaluation
import evidence
import sigma_engine


class EvidenceTests(unittest.TestCase):
    def setUp(self):
        d=tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.folder=Path(d.name)
        self.names=['Lab01-01.dll','Lab07-03.dll']
        self.sha=core.CATALOG[self.names[0]]['sha']
        self.targets=core.targets_by_hash()
        self.rules=core.Engine({'rule.yml':"""title: synthetic
logsource: {product: windows, category: registry_set}
detection:
  key: {Details: probe}
  condition: key
"""}).sigma

    def analyze(self,rows):
        p=self.folder/'test.jsonl'
        p.write_text('\n'.join(json.dumps(dict({'ProcessGuid':'host','RecordID':i+1},**row))
                               for i,row in enumerate(rows)),'utf8')
        return sigma_engine.analyze(p,self.rules,self.targets)

    def test_ambiguous_dll(self):
        for name in self.names+['other.dll']:
            load=dict(EventID=7,ImageLoaded='C:\\'+name,Hashes='SHA256='+self.sha.upper())
            event=dict(EventID=13,Details='probe')
            r=self.analyze([dict(EventID=1),event,load,event,dict(EventID=5),event])
            self.assertFalse(r['anchors'])
            self.assertFalse(r['hits'][0]['linked'])
            self.assertEqual(r['hits'][0]['hosted'],{name:1} if name in self.names else {})
            self.assertEqual(r['matched_events'],3)
            if name in self.names:
                self.assertEqual(r['identities'][0]['record'],'3')
                self.assertEqual(r['identities'][0]['stop'],'5')
                f=dict(kind='文件',case=name,sha=self.sha,error='',hits=[])
                r.update(kind='日志',case=name,sha='evtx',error='')
                self.assertEqual(evaluation.paired([f,r])[0][-1],'未命中')

    def test_case_mapping(self):
        for c in core.COURSE:
            if c.get('session'):
                self.assertEqual(core.infer(c['session'])['case'],c['name'])
        self.assertEqual(core.infer('Lab07_01.exe')['case'],'Lab07-01.exe')
        self.assertFalse(core.infer('Lab11-03.evtx')['case'])

    def test_time_and_dedup(self):
        _,test,meta=self.rules[13][0]
        self.rules[13].append(('second.yml',test,meta))
        r=self.analyze([dict(EventID=13,Details='probe',SystemTime='2026-01-01T10:20:30Z',
                             UtcTime='2026-01-01 01:20:30')])
        self.assertEqual((r['matched_events'],r['clock_skew']),(1,1))

    def test_process_traces(self):
        parent=dict(EventID=1,ProcessGuid='Parent',Image='C:\\Lab01-02.exe')
        child=dict(EventID=1,Image='child.exe',ParentProcessGuid='PARENT')
        event=dict(EventID=13,Details='probe')
        r=self.analyze([child,event,dict(event,ProcessGuid='parent')])
        self.assertEqual(r['missing_creations'],{'parent':2})
        self.assertEqual(r['hits'][0]['traces'][0]['chain'],['child.exe #1'])
        self.assertFalse(self.analyze([parent,child,event])['hits'][0]['linked'])
        sha=core.CATALOG['Lab01-02.exe']['sha']
        verified=dict(parent,Hashes='SHA256='+sha)
        r=self.analyze([child,event,verified])
        self.assertEqual(r['hits'][0]['linked'],{'Lab01-02.exe':1})
        self.assertFalse(r['missing_creations'])
        loop=self.analyze([dict(parent,ParentProcessGuid='host'),child,event])
        self.assertIn('循环',loop['hits'][0]['traces'][0]['reason'])
        zero='{00000000-0000-0000-0000-000000000000}'
        r=self.analyze([dict(verified,ProcessGuid=zero),dict(event,ProcessGuid=zero)])
        self.assertFalse(r['hits'][0]['linked'])
        self.assertFalse(r['missing_creations'])

    def test_late_module(self):
        load=dict(EventID=7,ImageLoaded=self.names[0],Hashes='SHA256='+self.sha)
        r=self.analyze([dict(EventID=1),dict(EventID=5),load,dict(EventID=13,Details='probe')])
        self.assertTrue(r['identities'][0]['late_load'])
        self.assertFalse(r['hits'][0]['hosted'])
        self.assertIn('晚于',next(evidence.gap_lines(r)))

    def test_observations_and_artifacts(self):
        keys=['context_rundll32_unsigned.yml','context_werfault.yml','wanadecryptor_artifacts.yml']
        self.rules=core.Engine({'自编/'+k:(core.ASSETS/'自编'/k).read_text('utf8') for k in keys}).sigma
        module=dict(EventID=7,Image=r'C:\Windows\rundll32.exe',ImageLoaded=r'C:\Users\test\plugin.dll',
                    Signed='false',SignatureStatus='Unavailable')
        fault=dict(EventID=1,Image=r'C:\Windows\WerFault.exe',ParentImage=module['Image'])
        write=dict(EventID=11,Image='another.exe',TargetFilename=r'C:\work\@WanaDecryptor@.exe.lnk')
        r=self.analyze([module,fault])
        self.assertEqual(len(r['observations']),2)
        self.assertFalse(r['matched_events'] or r['iocs'] or evaluation.vote(r))
        self.assertEqual(evidence.relation(r),'无告警')
        r=self.analyze([dict(module,Signed=True),dict(module,ImageLoaded=r'C:\Windows\test.dll'),
                        dict(module,SignatureStatus=''),dict(fault,ParentImage=r'C:\Windows\svchost.exe'),
                        dict(write,TargetFilename=r'C:\work\@Please_Read_Me@.txt')])
        self.assertFalse(r['observations'] or r['hits'])
        r=self.analyze([module,write])
        self.assertEqual((len(r['hits']),r['matched_events']),(1,1))
        self.assertEqual(r['missing_creations'],{'host':1})
        r.update(case='',label='未知',error='',name='test',kind='日志',sha='test',seconds=0)
        for ext in ('csv','html'):
            out=self.folder/('report.'+ext)
            evaluation.report(out,dict(name='test',created='',status='',version=''),[r],core.GROUPS)
            report=out.read_text('utf-8-sig')
            for term in ('观察线索（不计告警）','进程创建记录缺失','缺少 ID 1',keys[0],keys[-1]):
                self.assertIn(term,report)

    def test_textbook_fingerprints(self):
        files={'自编/'+p.name:p.read_text('utf8') for p in (core.ASSETS/'自编').glob('Lab*_sha256.yml')}
        self.assertEqual(len(files),7)
        self.rules=core.Engine(files).sigma
        rules=set()
        for name in self.names+['Lab01-02.exe','Lab01-04.exe','Lab03-01.exe','Lab03-02.dll',
                               'Lab07-03.exe','Lab11-03.dll']:
            eid=7 if name.endswith('.dll') else 1
            sha=core.CATALOG[name]['sha']
            row=dict(EventID=eid,Hashes='MD5=abc, SHA256='+sha+',IMPHASH=abc')
            row['ImageLoaded' if eid==7 else 'Image']='C:\\'+name
            r=self.analyze([row])
            self.assertEqual((r['matched_events'],len(r['hits'])),(1,1))
            h=r['hits'][0]
            rules.add(h['rule'])
            self.assertTrue(h['sample_ioc'])
            self.assertEqual(h['identified'],{name:1})
            self.assertFalse(h['hosted'])
            r.update(case=name,error='',kind='日志',sha='log',label='恶意')
            self.assertEqual(evidence.relation(r),'样本指纹告警')
            f=dict(case=name,error='',kind='文件',sha=sha,hits=[])
            self.assertEqual(evaluation.paired([f,r])[0][-2],'命中')
            self.assertIn('仅样本指纹告警 1',evaluation.evaluate([r],'日志',core.GROUPS)[2])
            self.assertNotIn('仅样本指纹告警',evaluation.evaluate([r],'日志',core.GROUPS,[h['rule']])[2])
            wrong=dict(row,EventID=1 if eid==7 else 7)
            self.assertFalse(self.analyze([wrong])['hits'])
            for hashes in ('','SHA256='+'0'*64,'SHA256='+sha+'f','XSHA256='+sha,'SHA256='+sha+',SHA256='+'0'*64):
                self.assertFalse(self.analyze([dict(row,Hashes=hashes)])['hits'])
        self.assertEqual(len(rules),7)

    def test_shared_fingerprint_and_mixed_alerts(self):
        p=next((core.ASSETS/'自编').glob('Lab01_01_Lab07_03*_sha256.yml'))
        self.rules.update(core.Engine({p.name:p.read_text('utf8')}).sigma)
        load=dict(EventID=7,ImageLoaded='renamed.dll',Hashes='SHA256='+self.sha)
        r=self.analyze([load])
        self.assertEqual(len(r['hits']),1)
        self.assertFalse(r['identities'] or r['hits'][0].get('identified'))
        r=self.analyze([dict(load,ImageLoaded=self.names[0]),dict(EventID=13,Details='probe')])
        r.update(case=self.names[0],error='')
        self.assertEqual(evidence.relation(r),'同宿主待核验')
        self.assertEqual(r['matched_events'],2)

    def test_package(self):
        archive=self.folder/'test.zip'
        data=b'ElfFile\0synthetic'
        m=dict(SamplePath='C:\\'+self.names[0],SampleSha256=self.sha,EvtxSha256=core.digest(data),
               SessionId='run',HashVerified=True,EventCount=1,Channel='Microsoft-Windows-Sysmon/Operational')
        def write(path,raw):
            with zipfile.ZipFile(archive,'w') as z:
                z.writestr('MalScope导入.csv','case_id,run_id,evtx_path,sha256,label\n'
                           +f'{self.names[0]},run,{path},{self.sha},malicious\n')
                z.writestr(path,raw)
                z.writestr('sessions/run.manifest.json',json.dumps(m))
                z.writestr('../ignored.txt','ignore')
        for path,raw in [('../bad.evtx',data),('sessions/run.evtx',data+b'!')]:
            write(path,raw)
            with self.assertRaises(ValueError):
                evidence.read_package(archive,self.folder,core.CATALOG)
        write('sessions/run.evtx',data)
        items=evidence.read_package(archive,self.folder,core.CATALOG)
        self.assertEqual(len(items),1)
        self.assertFalse(list(self.folder.rglob('ignored.txt')))
        p=Path(items[0]['path'])
        self.assertEqual(p.read_bytes(),data)
        p.write_bytes(b'changed')
        self.assertIn('SHA-256',core.Engine({}).scan(items[0],self.targets)['error'])

    def test_browser_dns(self):
        rules=core.Engine({p.name:p.read_text('utf8') for p in (core.ASSETS/'自编').glob('Lab*.yml')})
        event=dict(EventID=22,Image=r'C:\iexplore.exe',QueryStatus=9852,QueryName='www.malwareanalysisbook.com')
        def matched():
            return [k for k,test,_ in rules.sigma[22] if test(event)]
        self.assertEqual(matched(),['Lab07_02_exe.yml'])
        event['Image']=r'C:\Lab07_01.exe'
        self.assertEqual(matched(),['Lab07_01_dns.yml'])
        event['QueryName']='notmalwareanalysisbook.com'
        self.assertFalse(matched())
