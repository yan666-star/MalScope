"""Integration boundaries, with synthetic signatures and no native dependency."""
import csv
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import clam_engine
import core
import evaluation as ev


def fixture(status='命中',signature='Test.Synthetic'):
    return dict(version='1.5.test',database='main 1 / daily 2 / bytecode 3',
                count=5,status=status,signature=signature,scanned=42)


class ClamTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home=Path(tmp.name)
        override=patch.object(core,'HOME',self.home)
        override.start()
        self.addCleanup(override.stop)
        core.init()
        self.file=self.home/'test.dat'
        self.file.write_bytes(b'innocent')
        self.item=core.infer(self.file,label='良性')

    def test_offline_and_logs(self):
        with patch.object(clam_engine,'snapshot',side_effect=ValueError('缺少病毒库')):
            with self.assertRaisesRegex(ValueError,'病毒库'):
                core.create_job('absent',[self.item],clam=True)
            core.create_job('offline',[self.item])
            core.create_job('only logs',[dict(self.item,kind='日志')],clam=True)
        for job in core.jobs():
            self.assertNotIn('clam',core.unpack(job['config']))

    def test_snapshot_and_update(self):
        db=clam_engine.database(self.home)
        db.mkdir(parents=True)
        (db.parent/'libclamav.dll').write_bytes(b'test only')
        (db.parent/'freshclam.exe').write_bytes(b'test only')
        with patch.object(clam_engine,'location',return_value=db.parent):
            with self.assertRaises(ValueError):
                clam_engine.snapshot(self.home)
            for name in ('daily','main','bytecode'):
                (db/(name+'.cvd')).write_bytes(b'ClamAV-VDB:date:12:9:2:3:4:5:6'.ljust(512))
            snap=clam_engine.snapshot(self.home)
            clam_engine.validated(self.home,snap)
            (db/'daily.cvd').write_bytes(b'ClamAV-VDB:date:14:9:2:3:4:5:6'.ljust(512))
            with self.assertRaisesRegex(ValueError,'变化'):
                clam_engine.validated(self.home,snap)
            with patch.object(clam_engine,'getproxies',return_value={'https':'http://127.0.0.1:1111'}):
                exe,args=clam_engine.update_command(self.home)
                self.assertIn('--datadir='+str(db),args)
                text=(db.parent/'malscope.conf').read_text()
                self.assertIn('HTTPProxyPort 1111',text)
                self.assertIn('database.clamav.net',text)

    def test_union_job_and_reports(self):
        with patch.object(clam_engine,'snapshot',return_value={'version':'test'}),patch.object(clam_engine,'Scanner') as cls:
            cls.return_value.scan.return_value=fixture()
            j=core.create_job('combined',[self.item,self.item],['自编'],clam=True)
            core.run(j)
            cls.assert_called_once()
            cls.return_value.close.assert_called_once()
            cls.return_value.scan.assert_called_with(self.file.read_bytes())
            rows=core.records(j)
        self.assertEqual(ev.engine_counts(rows)[1][1],1)
        self.assertEqual(ev.engine_class(rows[0]),'仅 ClamAV 命中')
        self.assertEqual(ev.engine_class(rows[0],{'ClamAV/Test.Synthetic'}),'均未命中')
        self.assertEqual(ev.evaluate(rows,'文件',['自编'])[0][-1][2],1)
        self.assertEqual(ev.yara_breakdown(rows),[])
        for ext in ['html','csv']:
            path=self.home/('out.'+ext)
            ev.report(path,core.jobs()[0],rows,['自编'])
            body=path.read_text('utf-8-sig')
            self.assertIn('Test.Synthetic',body)
            self.assertIn('main 1 / daily 2',body)
            if ext=='csv':
                with path.open(encoding='utf-8-sig') as stream:
                    self.assertEqual(next(csv.DictReader(stream))['ClamAV 状态'],'命中')

    def test_incomplete_excluded_and_yara_retained(self):
        engine=core.Engine({'自编/fixture.yar':'rule A { condition: true }'})
        with patch.object(clam_engine,'Scanner') as cls:
            engine.clam=cls.return_value
            engine.clam.info=dict(version='demo',count=1,database='demo')
            engine.clam.scan.return_value=fixture('检测不完整','Heuristics.Encrypted.Zip')
            r=engine.scan(self.item,{})
            self.assertTrue(r['error'])
            self.assertEqual(ev.vote(r),{'自编/fixture.yar#A'})
            self.assertFalse(ev.usable([r],'文件')[0])
            self.assertFalse(ev.engine_counts([r]))
            engine.clam.scan.side_effect=RuntimeError('timeout')
            r=engine.scan(self.item,{})
            self.assertIn('timeout',r['error'])
            self.assertEqual(r['clam']['status'],'失败')
            self.assertEqual(len(r['hits']),1)
            engine.clam.scan.side_effect=None
            engine.clam.scan.return_value=fixture()
            self.assertEqual(ev.engine_class(engine.scan(self.item,{})),'双引擎命中')

