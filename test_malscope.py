import os
import tempfile
import unittest
import json
from pathlib import Path
import core
import evaluation as ev
import sigma_engine as se


class Lab(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp=tempfile.TemporaryDirectory()
        cls.orig=core.HOME
        core.HOME=Path(cls.temp.name)
        core.init()
        cls.files=core.current_rules()[0]
        cls.eng=core.Engine(cls.files)

    @classmethod
    def tearDownClass(cls):
        core.HOME=cls.orig
        cls.temp.cleanup()

    def test_compilation(self):
        self.assertEqual(len(core.COURSE),23)
        self.assertEqual(sum(len(core.validate(k,v)) for k,v in self.files.items() if core.is_yara(k)),219)
        self.assertEqual(sum(not core.is_yara(k) for k in self.files),102)

    def test_demo_and_export(self):
        items=[core.infer(f,label='恶意' if f.stem=='positive' else '良性') for f in (core.ASSETS/'demo').iterdir()]
        job=core.create_job('<demo>',items)
        core.run(job)
        core.run(job)
        rs=core.records(job)
        self.assertEqual(len(rs),4)
        for r in rs:
            self.assertFalse(r['error'],r)
            self.assertEqual(bool(r['hits']),r['label']=='恶意')
        for kind in ('文件','日志'):
            a,b,n=ev.evaluate(rs+rs,kind,core.GROUPS)
            self.assertEqual(a[-1][1:5],[1,0,1,0])
            self.assertTrue(b)
        for ext in ('.html','.csv'):
            out=core.HOME/('demo'+ext)
            ev.report(out,core.jobs()[0],rs,core.GROUPS)
            self.assertNotIn('<demo>',out.read_text('utf-8-sig'))

    def test_lab_rules(self):
        cases=core.COURSE[5:17]
        for c in cases:
            p=Path(c['name'])
            base=p.stem.replace('-','_')+'_'+p.suffix[1:]
            src=self.files['自编/'+base+'.yar']
            strings=[json.loads(s.split(' = ')[1].split(' ascii')[0]) for s in src.splitlines() if ' = "' in s and '$s' in s]
            data=('MZ  '+' '.join(strings)).encode()
            self.assertIn('Course_'+base,[m['name'] for m in self.eng.static(data)['hits']])
            self.assertNotIn('Course_'+base,[m['name'] for m in self.eng.static(data[2:])['hits']])

    def test_registry(self):
        r=self.eng.sigma[13]
        e={'TargetObject':r'HKLM\Run\VideoDriver','Details':r'C:\vmx32to64.exe'}
        match=lambda: any(test(e) for k,test,m in r if 'Lab03_01' in k)
        self.assertTrue(match())
        e['Details']='other'
        self.assertFalse(match())

    def test_unique(self):
        rows=[dict(sha='test',kind='文件',hits=[],label=v,error='') for v in ('恶意','良性')]
        self.assertEqual(ev.usable(rows,'文件'),([],1))
        self.assertEqual(ev.percent(0,0),'—')
        self.assertEqual(ev.regression(rows[:1],[dict(rows[0],name='test',hits=[{'rule':'x'}])],'文件')[0][0],'新增检出')

    def test_link(self):
        p=core.HOME/'session.jsonl'
        rows=[json.loads(line) for line in (core.ASSETS/'demo/positive.jsonl').read_text().splitlines()]
        rows[0]['Hashes']='SHA256='+'a'*64
        p.write_text('\n'.join(json.dumps(r) for r in rows))
        a=se.analyze(p,self.eng.sigma,{'a'*64:'demo'})
        self.assertEqual(a['hits'][0]['linked'],{'demo':1})
        self.assertEqual(len(a['tree']),2)

    def test_reject(self):
        with self.assertRaises(ValueError):
            se.condition('a or unknown',{'a':lambda d:True})
        with self.assertRaises(ValueError):
            se.field_test('Image|re','invalid')
        with self.assertRaises(ValueError):
            se.yaml.load('a: 1\na: 2',Loader=se.UniqueLoader)

    def test_paired(self):
        f=dict(kind='文件',error='',sha='1',case='a',hits=[])
        log=dict(kind='日志',error='',sha='2',verified={'p':'1'},case='a',hits=[dict(linked={'a':1})])
        self.assertEqual(ev.paired([f,log])[0][-1],'命中')
        log['hits'][0]['linked']={}
        self.assertEqual(ev.paired([f,log])[0][-1],'未命中')
        log['verified']={}
        self.assertFalse(ev.paired([f,log]))

    def test_error(self):
        r=self.eng.scan(core.infer(core.HOME/'absent'),{})
        self.assertTrue(r['error'])
        self.assertFalse(r['hits'])

    def test_known_pe(self):
        r=self.eng.scan(core.infer(core.sys.executable),{})
        self.assertTrue(r['sections'])
        self.assertTrue(r['imports'])

    def test_xml(self):
        p=core.HOME/'log.xml'
        p.write_text('<Events><Event><System><EventID>11</EventID><Channel>Microsoft-Windows-Sysmon/Operational</Channel></System><EventData><Data Name="TargetFilename">C:\\Demo\\inet_epar32.dll</Data></EventData></Event></Events>')
        self.assertTrue(se.analyze(p,self.eng.sigma,{})['hits'])
        p.write_text('<Events/>')
        with self.assertRaises(ValueError):
            se.analyze(p,self.eng.sigma,{})

if __name__=='__main__':
    unittest.main()
