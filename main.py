import sys
import os
from pathlib import Path
import core
import evidence
import clam_engine

if __name__=='__main__' and len(sys.argv)==3 and sys.argv[1]=='--worker':
    sys.exit(core.worker(int(sys.argv[2])))

from PySide6.QtCore import QProcess,QTimer,Qt,QLockFile,QSettings
from PySide6.QtGui import QIcon,QColor
from PySide6.QtWidgets import (QApplication,QMainWindow,QStackedWidget,QFileDialog,QMessageBox,QProgressBar,
                               QInputDialog,QListWidget,QListWidgetItem,QCheckBox,QStackedLayout)
from widgets import *
from evaluation import *
from core import COURSE,HOME,GROUPS,unpack,closing

TITLES=['工作概览','扫描任务','检测结果','课程覆盖','规则中心','实验评测','历史记录']
HINTS=['本地离线工作台    ·    仅读取文件，不执行或上传样本','文件静态检测与 Sysmon 日志回放','双击任意记录查看命中证据、原始字段与规则快照',
       '按课程文件展示最近任务结果，日志匹配与进程归属单独核对','本地版本管理    /    启用状态在新任务中生效',
       '同一任务内按 SHA-256 去重，分别统计文件与日志会话','选择任务查看结果、导出报告或按原规则快照继续']



from ink_theme import (Panel,Ornament,NavButton,Roundel,InkProgress,PagesVeil,hairline)
from ink_icons import seal,icon
from scenery import Landscape
from ink_views import Editor,Plum,ScrollGauge,SummaryTile

def logo():
    return seal(128)


def section(text):
    stamp=label('')
    stamp.setFixedSize(4,17)
    stamp.setStyleSheet('background:#b75439;border-radius:2px')
    return row(stamp,label(text,'strong'))


def link(text,fn):
    b=btn(text,fn)
    b.setObjectName('link')
    b.setIcon(icon('arrow','#296455',16))
    b.setLayoutDirection(Qt.RightToLeft)
    return b


def popup(parent,message):
    msg=QMessageBox(parent)
    msg.setWindowTitle('MalScope')
    msg.setTextFormat(Qt.PlainText)
    msg.setText(str(message))
    msg.exec()


class Window(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle('MalScope   /   恶意代码检测与分析')
        self.setWindowIcon(QIcon(logo()))
        available=QApplication.primaryScreen().availableGeometry()
        self.setMinimumSize(1000,635)
        self.resize(min(1370,available.width()-40),min(870,available.height()-64))
        self.setAcceptDrops(True)
        self.prefs=QSettings(str(core.HOME/'appearance.ini'),QSettings.IniFormat)
        self.setProperty('motion',self.prefs.value('motion',True,type=bool))
        self.pending=[]
        self.data=[]
        self.task=None
        self.running=None
        self.page=QStackedWidget()
        self.page.setObjectName('canvas')
        self.title=label('','title')
        self.hint=label('','sub')
        self.active=combo([])
        self.active.setFixedWidth(255)
        self.active.setAccessibleName('当前分析任务')
        self.active.currentIndexChanged.connect(self.choose)
        self.go_scan=btn('新建扫描',lambda:self.go(1),True)
        self.hint.setWordWrap(True)
        self.headline=col(row(self.title,Ornament(),None),self.hint)
        self.headline.layout().setSpacing(4)
        self.sprig=Plum()
        head=row((self.headline,1),self.sprig,self.active,self.go_scan)
        main=col(head,(self.page,1))
        main.setObjectName('canvas')
        main.layout().setContentsMargins(26,21,26,22)
        main.layout().setSpacing(18)
        self.workspace=main
        self.nav=[]
        mark=label('')
        pix=logo().scaled(88,88,Qt.KeepAspectRatio,Qt.SmoothTransformation)
        pix.setDevicePixelRatio(2)
        mark.setPixmap(pix)
        brand=row(mark,col(label('MalScope','brand'),label('安全分析实验室','navSub')),None)
        brand.layout().itemAt(1).widget().layout().setSpacing(1)
        for i,(s,glyph) in enumerate(zip(TITLES,['home','scan','results','course','rules','stats','history'])):
            button=NavButton(s,glyph,lambda n=i:self.go(n))
            self.nav.append(button)
        self.motion_button=btn('',self.toggle_motion)
        self.motion_button.setObjectName('motion')
        self.motion_button.setIcon(icon('motion','#d7c493',18))
        self.motion_button.setToolTip('控制飞鸟、页面过渡及进度动效')
        self.motion_button.setCheckable(True)
        foot=label('本地离线  ·  v'+core.VERSION,'navFoot')
        foot.setAlignment(Qt.AlignCenter)
        self.side=Panel()
        side=col(brand,Ornament(True),*self.nav,None,self.motion_button,foot)
        side.layout().setSpacing(9)
        self.side.setFixedWidth(204)
        margin=QVBoxLayout(self.side)
        margin.setContentsMargins(16,25,16,22)
        margin.addWidget(side)
        shell=row(self.side,(main,1))
        shell.layout().setSpacing(0)
        self.setCentralWidget(shell)
        for build in (self.dashboard,self.scanner,self.results,self.course,self.rule_page,self.evaluation,self.history):
            self.page.addWidget(build())
        self.veil=PagesVeil(self.page)
        self.update_motion()
        self.timer=QTimer(self)
        self.timer.timeout.connect(self.tick)
        self.load_rules()
        self.refresh()
        self.go(0)

    def resizeEvent(self,event):
        super().resizeEvent(event)
        if hasattr(self,'veil'):
            self.veil.clear()
            narrow=self.width()<1190
            self.side.setFixedWidth(198 if narrow else 204)
            self.active.setFixedWidth(210 if narrow else 305)
            self.stats.horizontalHeader().setMinimumSectionSize(38)
            for grid,small,normal in [
                (self.matrix,[65,144,79,88,96,105,112],[78,163,90,98,103,111,128]),
                (self.sessions,[139,109,123,91,115,104],[175,122,150,103,136,117]),
                (self.stats,[66,42,42,42,42,84,84,84,84],[86,60,60,60,60,100,100,100,100]),
                (self.out,[0,57,60,68,75,206,70],[0,65,70,75,90,280,75]),
                (self.queue,[165,65,65,165],[240,70,70,190])]:
                for j,size in enumerate(small if narrow else normal):
                    if size:
                        grid.setColumnWidth(j,size)
            self.matrix.setColumnHidden(7,narrow)
            self.gauge.setVisible(self.height()>=735)
            self.sprig.setVisible(not narrow and self.page.currentIndex()!=0)
            pad=16 if narrow or self.height()<740 else 26
            self.workspace.layout().setContentsMargins(pad,pad-4,pad,pad-4)
            self.workspace.layout().setSpacing(12 if self.height()<740 else 18)
            self.hero.setFixedHeight(max(138,min(196,int(self.height()*.228))))
            self.metrics.setFixedHeight(85 if self.height()<740 else 103)
            self.hint.setVisible(self.height()>=700)

    def update_motion(self):
        enabled=self.property('motion')
        self.motion_button.setChecked(enabled)
        self.motion_button.setText('界面动效  ·  '+('开' if enabled else '关'))
        self.landscape.set_motion(enabled)
        self.queue.sync_zone()
        self.progress.busy(bool(self.running) and self.page.currentIndex()==1)
        self.gauge.play()
        if not enabled:
            self.veil.clear()
            for bar in [self.progress]+[b for b,n in self.bars]:
                bar.target(bar.value())

    def toggle_motion(self):
        enabled=not self.property('motion')
        self.setProperty('motion',enabled)
        self.prefs.setValue('motion',enabled)
        self.prefs.sync()
        self.update_motion()

    def go(self,i):
        self.veil.clear()
        transition=self.isVisible() and self.property('motion') and self.page.currentIndex()!=i
        if transition:
            previous=self.page.grab()
        self.page.setCurrentIndex(i)
        self.progress.busy(bool(self.running) and i==1)
        self.title.setText(TITLES[i])
        self.sprig.setVisible(i!=0 and self.width()>=1190)
        self.hint.setText(HINTS[i])
        self.go_scan.setVisible(i!=1)
        self.active.setVisible(i in (2,5))
        for n,b in enumerate(self.nav):
            b.setChecked(i==n)
        if i==3:
            self.render_course()
        if transition:
            self.veil.reveal(previous)
        if i==0 and self.property('motion'):
            for bar,num in self.bars:
                bar.paint_step(0)
                bar.target(bar.value())

    def dashboard(self):
        self.hero=QWidget()
        self.hero.setObjectName('hero')
        self.hero.setAttribute(Qt.WA_StyledBackground)
        self.hero.setStyleSheet('QWidget#hero {background:#eeeade;border:1px solid #ddd9ca;border-radius:12px}')
        stack=QStackedLayout(self.hero)
        stack.setStackingMode(QStackedLayout.StackAll)
        self.landscape=Landscape()
        actions=row(btn('选择文件或日志',self.add_files,True),btn('教材证据包',self.add_package),btn('五份真实日志',self.add_logs),None)
        hero_text=col(None,label('恶意代码检测与分析','heroTitle'),
                      label('YARA + ClamAV 文件检测     /     Sigma 日志分析','caption'),actions,None)
        hero_text.layout().setContentsMargins(28,1,10,1)
        hero_text.layout().setSpacing(10)
        stack.addWidget(hero_text)
        stack.addWidget(self.landscape)
        self.cards=[]
        cards=[]
        stats=[('课程文件','course','#255d4c','#e2eee4'),('真实样本日志','file','#91672b','#f5edd8'),
               ('启用规则文件','rules','#376267','#e1edeb'),('分析任务','history','#ad5139','#f6e7dc')]
        for title,glyph,fg,bg in stats:
            value=label('—','value')
            self.cards.append(value)
            stat=col(label(title,'sub'),value)
            stat.layout().setSpacing(2)
            if cards:
                cards.append(hairline(True))
            cards.append((row(None,Roundel(glyph,fg,bg),stat,None),1))
        self.metrics=row(*cards,card=True)
        self.metrics.layout().setContentsMargins(5,15,5,15)
        self.bars=[]
        self.location=label('','sub')
        block=col(row(section('课程日志准备度'),None,link('课程覆盖',lambda:self.go(3))),
                  self.location,hairline())
        for title in ['Lab 01','Lab 03','Lab 07','Lab 11','真实样本']:
            bar=InkProgress()
            num=label('','sub')
            txt=label(title)
            txt.setFixedWidth(68)
            block.layout().addWidget(row(txt,(bar,1),num),1)
            self.bars.append((bar,num))
        self.recent=table(['任务名称','创建时间','条目','状态'],[0,136,55,90])
        self.recent.cellDoubleClicked.connect(lambda i,j:self.open_job(i))
        self.recent.prompt='还没有任务，可以先试用演示数据'
        self.recent.symbol='history'
        self.recent.setMinimumHeight(84)
        recent=col(row(section('最近任务'),None,link('全部历史',lambda:self.go(6))),
                   (self.recent,1),row(label('双击任务查看证据','sub'),None,btn('加载无害演示数据',self.demo)),card=True)
        bottom=row((col((block,1),card=True),4),(recent,6))
        bottom.layout().setSpacing(16)
        page=col(self.hero,self.metrics,(bottom,1))
        page.layout().setSpacing(16)
        return page
    def demo(self):
        if self.running or self.updater:
            return self.go(1)
        items=[core.infer(f,label='恶意' if f.stem=='positive' else '良性') for f in sorted((core.ASSETS/'demo').iterdir())]
        try:
            self.launch(core.create_job('功能演示 · 合成正反例（非实测）',items))
        except Exception as e:
            popup(self,e)

    def scanner(self):
        self.group=combo(['自编 + 公共','仅自编','仅公共'])
        self.dual=QCheckBox('启用 ClamAV')
        self.dual.setToolTip('同批文件统一使用 YARA 与 ClamAV，任一引擎命中即告警。日志仍由 Sigma 回放。')
        self.av_state=label('','sub')
        self.av_state.setWordWrap(True)
        self.updater=None
        self.update_av=btn('更新病毒库',self.update_clam)
        self.update_av.setToolTip('通过 FreshClam 联网更新官方库，仅下载特征，不上传文件。')
        self.dual.setChecked(self.clam_status())
        self.sel_label=combo(['未知','恶意','良性'])
        self.job_name=QLineEdit()
        self.job_name.setPlaceholderText('任务名称（可选）')
        self.queue=table(['对象','类型','真值','课程编号','本地路径'],[240,70,70,190,0])
        self.queue.prompt='拖入文件、日志或文件夹，开始新的分析'
        self.queue.symbol='upload'
        self.queue.setup_drop_zone()
        self.queue.cellDoubleClicked.connect(self.change_item)
        self.qinfo=label('','sub')
        self.begin=btn('开始分析',self.start,True)
        self.remove_button=btn('移除选中',self.remove)
        self.clear_button=btn('清空',self.clear)
        self.queue.itemSelectionChanged.connect(lambda:self.remove_button.setEnabled(bool(self.queue.selectedItems())))
        self.stop=btn('取消',self.cancel)
        self.stop.setEnabled(False)
        self.progress=InkProgress()
        self.progress.setTextVisible(False)
        self.progress.setValue(0)
        self.step=label('就绪','accent')
        self.queue.setAccessibleName('待分析文件和日志')
        return col(col(row(btn('文件 / 日志',self.add_files),btn('目录',self.add_dir),btn('CSV 清单',self.add_csv),
                           btn('教材证据包',self.add_package),btn('真实日志',self.add_logs),None,label('新增标签'),self.sel_label),
                       row(self.dual,(self.av_state,1),self.update_av),card=True),
                   row(section('分析队列'),self.qinfo,None,self.remove_button,self.clear_button),
                   self.queue,col(row(self.job_name,self.group,self.begin,self.stop),self.progress,self.step,card=True))

    def clam_status(self):
        try:
            snap=clam_engine.snapshot(core.HOME)
            self.av_state.setText('本地病毒库  ·  '+snap['version'])
            self.av_state.setToolTip(str(clam_engine.database(core.HOME)))
            return True
        except (OSError,ValueError) as ex:
            self.av_state.setText(str(ex))
            return False

    def update_clam(self):
        if self.running or self.updater:
            return
        try:
            exe,args=clam_engine.update_command(core.HOME)
        except (OSError,ValueError) as ex:
            return popup(self,ex)
        self.updater=QProcess(self)
        self.updater.setWorkingDirectory(str(Path(exe).parent))
        self.updater.setProcessChannelMode(QProcess.MergedChannels)
        self.updater.finished.connect(self.update_done)
        self.updater.errorOccurred.connect(lambda err:self.update_done(-1) if err==QProcess.FailedToStart else None)
        self.av_state.setText('FreshClam 正在联网更新并校验官方病毒库…')
        self.update_av.setEnabled(False)
        self.begin.setEnabled(False)
        self.updater.start(exe,args)

    def update_done(self,code,*args):
        proc=self.updater
        if not proc:
            return
        self.updater=None
        detail=bytes(proc.readAllStandardOutput()).decode('utf8','replace')[-700:]
        proc.deleteLater()
        self.update_av.setEnabled(True)
        self.render_queue()
        ready=self.clam_status()
        if code or not ready:
            popup(self,f'病毒库更新失败（{code}）。请检查网络和磁盘空间。\n'+detail)
        else:
            self.dual.setChecked(True)
            self.av_state.setText('校验完成  ·  '+clam_engine.snapshot(core.HOME)['version'])

    def add(self,items):
        have={(x['path'].casefold(),x['kind'],x['case'],x['label']) for x in self.pending}
        for x in items:
            key=(x['path'].casefold(),x['kind'],x['case'],x['label'])
            if key not in have:
                self.pending.append(x)
                have.add(key)
        self.render_queue()
        self.go(1)

    def collect(self,paths):
        items=[]
        for path in paths:
            p=Path(path)
            files=(f for f in p.rglob('*') if f.is_file() and not f.is_symlink()) if p.is_dir() else [p]
            for f in files:
                items.append(core.infer(f,label=self.sel_label.currentText()))
        self.add(items)

    def dragEnterEvent(self,event):
        if event.mimeData().hasUrls():
            event.acceptProposedAction()

    def dropEvent(self,event):
        self.collect([u.toLocalFile() for u in event.mimeData().urls() if u.isLocalFile()])

    def add_files(self):
        paths=QFileDialog.getOpenFileNames(self,'选择待分析对象')[0]
        if paths:
            self.collect(paths)

    def add_dir(self):
        folder=QFileDialog.getExistingDirectory(self,'选择已整理好的数据集目录')
        if folder:
            self.collect([folder])

    def add_csv(self):
        path=QFileDialog.getOpenFileName(self,'清单','','CSV (*.csv)')[0]
        if path:
            try:
                items=core.read_csv(path)
                if not items:
                    raise ValueError('请提供 file_path 或 evtx_path 列')
                self.add(items)
            except Exception as e:
                popup(self,e)


    def add_package(self):
        path=QFileDialog.getOpenFileName(self,'选择含 MalScope导入.csv 的教材包',
                str(Path.home()/'Desktop'),'教材证据包 (*.zip)')[0]
        if not path:
            return
        try:
            items=core.read_package(path)
            self.add(items)
            if not self.job_name.text():
                self.job_name.setText(f'教材回放 · {len(items)} 份 Sysmon 日志')
            self.step.setText(f'已校验 {len(items)} 份日志文件。开始分析后将核验进程和模块身份。')
        except Exception as e:
            popup(self,'教材证据包导入失败，检查清单与日志。'+str(e))

    def add_logs(self):
        root=core.DEFAULT_LOG
        if not root.is_dir():
            folder=QFileDialog.getExistingDirectory(self,'选择 sigma规则 文件夹')
            if not folder:
                return
            root=Path(folder)
        logs=[core.infer(root/c['log'],'日志','恶意',c['name']) for c in COURSE if c['log']]
        self.add(logs)
        if not self.job_name.text():
            self.job_name.setText('课程实验 · 五份 Sysmon 日志')

    def change_item(self,i,j):
        it=self.pending[i]
        opts=['未知','恶意','良性']
        new,ok=QInputDialog.getItem(self,'设置真值','根据已知来源选择标签',opts,opts.index(it['label']),False)
        if ok:
            it['label']=new
            if it.get('manifest_case'):
                self.render_queue()
                return
            cases=['']+list(core.CATALOG)
            case,ok=QInputDialog.getItem(self,'指定课程编号','仅作清单关联，不作为命中证据',cases,cases.index(it['case']),False)
            if ok:
                it['case']=case
            self.render_queue()

    def remove(self):
        i=self.queue.currentRow()
        if i>=0:
            self.pending.pop(i)
            self.render_queue()

    def clear(self):
        self.pending.clear()
        self.job_name.clear()
        self.render_queue()

    def render_queue(self):
        fill(self.queue,[[Path(x['path']).name,x['kind'],x['label'],x['case'],x['path']] for x in self.pending])
        self.qinfo.setText(f'共 {len(self.pending)} 项    ·    标签仅用于评测')
        self.remove_button.setEnabled(False)
        self.clear_button.setEnabled(bool(self.pending))
        self.begin.setEnabled(bool(self.pending) and not self.running and not self.updater)
        if not self.running:
            self.progress.setValue(0)
            self.step.setText('就绪' if self.pending else '请添加待分析对象')

    def start(self):
        try:
            groups=[GROUPS,['自编'],['公共']][self.group.currentIndex()]
            name=self.job_name.text().strip() or '本地扫描 · '+core.time.strftime('%m-%d %H:%M')
            job=core.create_job(name,self.pending,groups,clam=self.dual.isChecked())
        except Exception as e:
            popup(self,e)
            return
        self.launch(job)

    def launch(self,job):
        if self.updater:
            return popup(self,'请等待病毒库更新完成。')
        if self.running:
            return
        config=unpack(next(j for j in core.jobs() if j['id']==job)['config'])
        if config.get('clam'):
            try:
                clam_engine.validated(core.HOME,config['clam'])
            except (ValueError,OSError) as ex:
                return popup(self,ex)
        self.update_av.setEnabled(False)
        self.dual.setEnabled(False)
        self.go(1)
        self.running=job
        self.cancelled=False
        self.progress.busy(True)
        self.begin.setEnabled(False)
        self.stop.setEnabled(True)
        self.progress.setValue(0)
        self.step.setText('加载规则快照…')
        self.n=len(config['items'])
        self.using_clam=bool(config.get('clam'))
        self.process=QProcess(self)
        self.process.finished.connect(self.finished)
        self.process.errorOccurred.connect(self.process_error)
        args=[] if getattr(sys,'frozen',False) else [str(Path(__file__).resolve())]
        self.timer.start(400)
        self.process.start(sys.executable,[*args,'--worker',str(job)])

    def process_error(self,error):
        if error==QProcess.FailedToStart:
            self.finished(1)

    def tick(self):
        if self.running:
            with closing(core.db()) as c:
                n=c.execute('select count(*) from results where job=?',(self.running,)).fetchone()[0]
            state='加载 ClamAV 病毒库并扫描首批文件' if self.using_clam and not n else '正在分析'
            self.step.setText(f'任务 #{self.running}    已处理 {n} / {self.n}    ·    '+state)
            self.progress.setValue(int(n*100/self.n))

    def cancel(self):
        if self.running:
            self.cancelled=True
            self.process.kill()

    def finished(self,code,*args):
        if not self.running:
            return
        job=self.running
        self.running=None
        self.timer.stop()
        self.update_av.setEnabled(True)
        self.dual.setEnabled(True)
        self.progress.busy(False)
        self.begin.setEnabled(True)
        self.stop.setEnabled(False)
        if self.cancelled or code:
            core.status(job,'已取消' if self.cancelled else '异常')
            self.step.setText('已停止，已完成的结果保存在历史记录中')
            if not self.cancelled:
                path=core.HOME/f'error-{job}.txt'
                reason=path.read_text('utf8',errors='replace').strip().splitlines()[-1][:350] if path.is_file() and path.stat().st_size else ''
                popup(self,'分析进程异常，请检查 '+str(path)+'\n'+reason)
        else:
            self.progress.setValue(100)
            self.step.setText('任务已结束，可在历史记录中查看')
        feedback=self.step.text()
        value=self.progress.value()
        self.refresh(job)
        if self.pending:
            self.step.setText(feedback)
            self.progress.setValue(value)
        if not self.cancelled:
            self.go(2)

    def closeEvent(self,event):
        if self.updater:
            event.ignore()
            return popup(self,'请等待病毒库更新完成后关闭。')
        if self.running:
            self.cancel()
            self.process.waitForFinished(3000)
        event.accept()

    def results(self):
        self.find=search('搜索文件、哈希、规则、家族、样本簇或行为',lambda:self.render_results())
        self.filter=combo(['全部结果','命中','未命中','失败','误报','漏报','文件','日志','ClamAV 命中',*ENGINE_CLASSES,*evidence.STATIC_FIELDS.values(),'仅辅助指标','样本指纹告警','进程链关联','同宿主待核验','仅会话命中'])
        self.filter.currentIndexChanged.connect(self.render_results)
        self.summary=label('','sub')
        self.quick={}
        for k,title,symbol,color in [('全部结果','全部对象','archive','#194e43'),('命中','命中','results','#ad4935'),('未命中','未命中','shield','#35695e'),('失败','分析失败','close','#9c6b27')]:
            self.quick[k]=SummaryTile(title,symbol,color,lambda key=k:self.quick_filter(key))
        self.out=table(['对象','类型','真值','规则数','状态','家族 / 特征 / 归属','秒'],[0,65,70,75,90,280,75])
        self.out.cellDoubleClicked.connect(lambda i,j:self.inspect())
        self.out.symbol='results'
        self.inspect_button=btn('查看证据',self.inspect,True)
        self.out.itemSelectionChanged.connect(lambda:self.inspect_button.setEnabled(bool(self.out.selectedItems())))
        self.tags=label('','sub')
        self.tags.setWordWrap(True)
        return col(row(*[(v,1) for v in self.quick.values()]),
                   row(self.find,self.filter,self.inspect_button,btn('导出报告',self.export)),
                   (self.out,1),self.tags,row(self.summary,None,label('文件与日志分别判定，未命中不代表安全。','sub')))

    def quick_filter(self,key):
        self.find.clear()
        self.filter.setCurrentText(key)
        self.quick[key].setChecked(True)

    def render_results(self):
        q=self.find.text().lower()
        mode=self.filter.currentText()
        self.visible=[]
        rows=[]
        tags=Counter()
        for r in self.data:
            result='失败' if r['error'] else '命中' if r['hits'] else '未命中'
            verdict='误报' if result=='命中' and r['label']=='良性' else '漏报' if result=='未命中' and r['label']=='恶意' else ''
            labels=evidence.static_labels(r) if r['kind']=='文件' else []
            if mode in ENGINE_CLASSES:
                if engine_class(r)!=mode:
                    continue
            elif mode=='ClamAV 命中':
                if not any(h.get('engine')=='ClamAV' for h in r['hits']):
                    continue
            elif mode in evidence.STATIC_FIELDS.values():
                field=next(k for k,v in evidence.STATIC_FIELDS.items() if v==mode)
                if not any(h.get(field) and q in h[field].lower() for h in r['hits']):
                    continue
            elif mode=='仅辅助指标':
                if not evidence.indicator_only(r):
                    continue
            elif mode=='样本指纹告警':
                if not any(h.get('sample_ioc') for h in r['hits']):
                    continue
            elif mode not in ('全部结果',result,r['kind'],verdict,evidence.relation(r) if r['kind']=='日志' else ''):
                continue
            if q and q not in (' '.join([r['case'],r['name'],r['sha'],*labels,*[h['rule']+' '+h['name'] for h in r['hits']]])).lower():
                continue
            self.visible.append(r)
            for h in r['hits']:
                tags.update(h['tags'])
            summary=('仅辅助指标 · ' if evidence.indicator_only(r) else '')+' · '.join(v for v in labels if v)
            if r.get('clam'):
                summary=' · '.join(x for x in (engine_class(r),r['clam']['signature'],summary) if x)
            rows.append([r['name'],r['kind'],r['label'],len(vote(r)),
                         verdict or result,r['error'] or summary or r.get('note') or r['case'] or '—',r['seconds']])
        self.out.prompt='未找到符合条件的记录' if self.data else '完成扫描后，可在这里查看规则命中和证据'
        self.inspect_button.setEnabled(bool(rows))
        fill(self.out,rows)
        counts=Counter('失败' if r['error'] else '命中' if r['hits'] else '未命中' for r in self.data)
        for key,button in self.quick.items():
            button.set_value(len(self.data) if key=='全部结果' else counts[key])
            button.setChecked(mode==key)
        if rows:
            self.out.selectRow(0)
        self.summary.setText(f'显示 {len(rows)} / {len(self.data)} 项')
        self.tags.setVisible(bool(tags))
        self.tags.setText('ATT&CK 规则标签    '+('      '.join(f'{k} × {n}' for k,n in tags.most_common(14)) or '暂无标签'))

    def inspect(self):
        if self.out.currentRow()>=0:
            detail(self,self.visible[self.out.currentRow()],core.snapshot(self.task['version']))

    def export(self):
        if not self.task:
            return popup(self,'请先完成或选择一项任务')
        path,typ=QFileDialog.getSaveFileName(self,'导出当前任务全部结果','MalScope-'+str(self.task['id']),'HTML (*.html);;CSV (*.csv)')
        if path:
            try:
                report(path,self.task,self.data,self.groups)
                popup(self,'已导出至 '+path)
            except OSError as e:
                popup(self,e)

    def course(self):
        self.matrix=table(['章节','课程文件','原始日志','自编 YARA','自编 Sigma','身份核验','告警归属','关联线索'],[78,163,90,98,103,111,128,0])
        self.matrix.cellDoubleClicked.connect(self.course_detail)
        self.chapter=combo(['全部章节','Lab01','Lab03','Lab07','Lab11','真实样本','扩展'])
        self.chapter.currentIndexChanged.connect(self.filter_course)
        self.missing=QCheckBox('仅缺日志')
        self.missing.toggled.connect(self.filter_course)
        return col(row(self.chapter,self.missing,None,label('17 个教材文件   /   5 个真实样本','sub'),btn('教材证据包',self.add_package,True),btn('真实日志',self.add_logs)),
                   self.matrix,label('双击检测列查看最新证据。告警归属含该任务的公共规则。同宿主行为需单独复核。','sub'))

    def render_course(self):
        self.latest={}
        with closing(core.db()) as c:
            for j in self.history_data:
                if j['id']==self.running:
                    continue
                conf=unpack(j['config'])
                if '自编' not in conf['groups']:
                    continue
                for pos,blob in c.execute('select pos,data from results where job=?',(j['id'],)):
                    r=unpack(blob)
                    if r['case']:
                        self.latest.setdefault((r['case'],r['kind']),(r,j))
        rows=[]
        for x in COURSE:
            n=x['name']
            def result(kind):
                pair=self.latest.get((n,kind))
                if not pair:
                    return '待检'
                r=pair[0]
                return '失败' if r['error'] else '命中' if vote(r,'自编') else '未命中'
            log=self.latest.get((n,'日志'))
            state='已导入' if log and not log[0]['error'] else '已备' if x['log'] and (core.DEFAULT_LOG/x['log']).is_file() else '待补充'
            identity=link='—'
            if log and not log[0]['error']:
                identity=evidence.identity_label(log[0])
                link=evidence.relation(log[0])
            rows.append([x['group'],n,state,result('文件'),result('日志'),identity,link,x['desc']])
        fill(self.matrix,rows)
        self.filter_course()

    def filter_course(self,*args):
        for i in range(self.matrix.rowCount()):
            group=self.matrix.item(i,0).text()
            missing=self.matrix.item(i,2).text()=='待补充'
            self.matrix.setRowHidden(i,(self.chapter.currentIndex()>0 and group!=self.chapter.currentText()) or (self.missing.isChecked() and not missing))

    def course_detail(self,i,j):
        x=COURSE[i]
        entry=self.latest.get((x['name'],'文件' if j==3 else '日志'))
        if entry:
            detail(self,entry[0],core.snapshot(entry[1]['version']))
        else:
            popup(self,'\n'.join([x['name'],x['desc'],x['sha'] or '文件身份待采集',x['log'] or '待补 Sysmon 日志']))

    def rule_page(self):
        self.rule_list=QListWidget()
        self.rule_list.currentItemChanged.connect(self.pick_rule)
        self.rule_filter=search('搜索规则或正文',lambda:self.list_rules())
        self.rule_type=combo(['全部','自编','公共','YARA','Sigma','已停用'])
        self.rule_type.currentIndexChanged.connect(self.list_rules)
        self.rule_list.setHorizontalScrollBarPolicy(Qt.ScrollBarAlwaysOff)
        self.rule_list.setTextElideMode(Qt.ElideMiddle)
        self.rule_list.setMouseTracking(True)
        self.rule_count=label('','sub')
        self.editor=Editor()
        self.highlighter=Highlight(self.editor.document())
        self.rule_name=label('','accent')
        self.rule_name.setMinimumWidth(80)
        self.rule_name.setWordWrap(True)
        self.enabled=QCheckBox('启用')
        self.diagnosis=label('','sub')
        self.diagnosis.setWordWrap(True)
        self.diagnosis.setMaximumHeight(70)
        split=QSplitter()
        split.setHandleWidth(14)
        split.setChildrenCollapsible(False)
        split.addWidget(col(row(section('规则库'),None,self.rule_count),row(self.rule_filter,self.rule_type),self.rule_list,btn('导入规则文件',self.import_rules),card=True))
        split.addWidget(col(row((self.rule_name,1),self.enabled),self.editor,self.diagnosis,
                           row(btn('版本记录',self.versions),btn('校验语法',self.check_rule),None,btn('保存新版本',self.save_rule,True)),card=True))
        split.setSizes([340,650])
        return col((split,1),label('Yara-Rules  ·  0f935701     /     SigmaHQ  ·  9860d0e7     /     本地规则支持 .yar、.yara、.yml、.yaml','sub'))

    def load_rules(self,select=None):
        self.files,self.disabled=core.current_rules()
        self.list_rules(select)
        self.cards[2].setText(str(len(self.files)-len(self.disabled)))

    def list_rules(self,select=None):
        if not hasattr(self,'files'):
            return
        self.rule_list.clear()
        self.editor.setReadOnly(True)
        self.editor.clear()
        self.rule_name.clear()
        self.diagnosis.clear()
        query=self.rule_filter.text().lower()
        mode=self.rule_type.currentText()
        target=0
        for key,src in self.files.items():
            if query and query not in (key+' '+src).lower():
                continue
            if mode not in ('全部',key.split('/')[0],'YARA' if core.is_yara(key) else 'Sigma','已停用' if key in self.disabled else ''):
                continue
            if key==select:
                target=self.rule_list.count()
            item=QListWidgetItem(('○  ' if key in self.disabled else '●  ')+key)
            item.setData(Qt.UserRole,key)
            item.setToolTip(key.replace('<','＜'))
            item.setForeground(QColor('#8b8c82' if key in self.disabled else '#206452' if key.startswith('自编') else '#445a55'))
            self.rule_list.addItem(item)
        self.rule_count.setText(f'{self.rule_list.count()} 个文件')
        self.rule_list.setCurrentRow(target)
        self.editor.setPlaceholderText('没有匹配的规则，请调整筛选条件')

    def pick_rule(self,item,*args):
        if item:
            key=item.data(Qt.UserRole)
            self.rule_name.setText(key)
            self.editor.setReadOnly(False)
            self.editor.setPlainText(self.files[key])
            self.enabled.setChecked(key not in self.disabled)
            self.diagnosis.setText('启用状态和内容均需保存。切换规则会放弃未保存的修改。')

    def check_rule(self):
        key=self.rule_name.text()
        if key:
            try:
                names=core.validate(key,self.editor.toPlainText())
                self.diagnosis.setText('校验通过    '+str(len(names))+' 条    '+', '.join(names)[:105])
                return True
            except Exception as e:
                self.diagnosis.setText('校验失败    '+str(e)[:190])
        return False

    def save_rule(self):
        if self.check_rule():
            key=self.rule_name.text()
            core.edit(key,self.editor.toPlainText(),self.enabled.isChecked())
            self.load_rules(key)
            self.diagnosis.setText('已保存，历史任务的规则快照保持不变。')

    def import_rules(self):
        paths=QFileDialog.getOpenFileNames(self,'导入可信规则','','检测规则 (*.yar *.yara *.yaml *.yml)')[0]
        if not paths:
            return
        group,ok=QInputDialog.getItem(self,'来源','规则分组',GROUPS,0,False)
        if not ok:
            return
        errors=[]
        last=None
        for p in paths:
            try:
                key=group+'/'+Path(p).name
                src=Path(p).read_text('utf-8-sig')
                core.validate(key,src)
                core.edit(key,src,True)
                last=key
            except Exception as e:
                errors.append(Path(p).name+'   '+str(e))
        self.rule_filter.clear()
        self.rule_type.setCurrentIndex(0)
        self.load_rules(last)
        popup(self,f'已导入 {len(paths)-len(errors)} 个文件，失败 {len(errors)} 个。\n'+'\n'.join(errors)[:1400])

    def versions(self):
        key=self.rule_name.text()
        if not key:
            return
        with closing(core.db()) as c:
            choices={f"v{r[0]}   {r[1]} UTC":(r[2],r[3]) for r in c.execute('select id,stamp,content,enabled from edits where key=? order by id desc',(key,))}
        orig=core.ASSETS/key
        if orig.is_file():
            choices['内置版本']=(orig.read_text('utf-8-sig'),1)
        v,ok=QInputDialog.getItem(self,'查看旧版本','载入编辑区，保存后生效',list(choices),0,False)
        if ok:
            self.editor.setPlainText(choices[v][0])
            self.enabled.setChecked(bool(choices[v][1]))

    def evaluation(self):
        self.unit=combo(['文件','日志'])
        self.unit.currentIndexChanged.connect(self.recalc)
        self.compare=combo([])
        self.compare.setMinimumWidth(190)
        self.compare.currentIndexChanged.connect(self.recalc)
        self.meta=label('','sub')
        self.stats=table(METRICS,[86,60,60,60,60,100,100,100,100,0])
        self.stats.setFixedHeight(169)
        self.gauge=ScrollGauge()
        self.gauge.setToolTip('展示下表最后一行的数据，模拟移除规则时会同步更新')
        self.cont=table(CONTRIB,[0,93,93,93,93,160])
        self.changes=table(['变化','对象','SHA-256','新增规则','移除规则'],[105,185,160,0,0])
        self.changes.prompt='请选择旧任务，对比同一批对象'
        self.cont.prompt='添加已标注的样本后，可查看各条规则的贡献'
        self.changes_title=label('','sub')
        self.off=set()
        self.sim_label=label('','accent')
        tabs=QTabWidget()
        tabs.addTab(col(row(self.sim_label,None,btn('模拟移除选中规则',self.simulate),btn('重置',self.reset_sim)),self.cont),'规则贡献')
        tabs.addTab(col(row(label('旧任务'),self.compare,None,self.changes_title),self.changes),'版本回归')
        self.yara_table=table(YARA_COLUMNS,[125,230,85,85,0])
        self.yara_table.prompt='选择文件评测查看带分类的 YARA 命中'
        self.yara_table.cellDoubleClicked.connect(self.show_yara_class)
        tabs.addTab(col(self.yara_table,label('按文件哈希去重，包含未知标签。类别可重叠，双击查看原始记录。','sub')),'YARA 分类')
        self.dual_table=table(['引擎对照','文件数','占比'],[0,70,90])
        self.dual_table.prompt='选择已完成双引擎检测的文件任务'
        self.dual_table.cellDoubleClicked.connect(lambda i,j:self.show_engine_class(i))
        self.av_table=table(['ClamAV 特征名','文件数'],[0,75])
        self.av_table.prompt='暂无 ClamAV 特征命中'
        self.av_table.cellDoubleClicked.connect(lambda i,j:self.show_engine_class(i,True))
        tabs.addTab(col((row((self.dual_table,4),(self.av_table,5)),1),
                        label('完整扫描按 SHA-256 去重，含未知标签。双击查看原始结果。','sub')),'双引擎')
        self.pairs=table(['课程文件','哈希核验日志','静态检测','关联 Sigma','综合结果'],[0,180,130,155,130])
        self.pairs.prompt='需要同一任务中的课程文件和可核验的日志'
        self.pair_summary=label('','accent')
        tabs.addTab(col(self.pair_summary,self.pairs,label('仅列出本任务内同时具备样本和哈希匹配进程或模块的课程文件。按原始快照统计。','sub')),'静动态联查')
        self.sessions=table(SESSION_COLUMNS,[175,122,150,103,136,117,0])
        self.sessions.prompt='选择含日志的任务查看身份核验与告警归属'
        tabs.addTab(col(self.sessions,label('按原始快照展示。时差异常指两个 UTC 字段相差超过 5 分钟。同宿主线索需复核。','sub')),'会话核验')
        self.tech=table(['ATT&CK','对象数','规则数','相对频次','命中规则'],[140,85,85,210,0])
        tabs.addTab(col(self.tech,label('按当前评测单位统计带技术标签的命中。标签描述规则意图，实际行为请复核原始证据。','sub')),'技术分布')
        self.gauge_scope=label('','accent')
        return col(row(self.unit,self.gauge_scope,None,btn('查看误报',self.false_positives),btn('导出原始评测',self.export)),
                   self.gauge,self.meta,self.stats,(tabs,1),label('独有检出按规则计算。— 表示分母为零。日志按整份会话统计，不与文件混算。','sub'))

    def show_yara_class(self,i,j):
        self.filter.setCurrentText(self.yara_table.item(i,0).text())
        self.find.setText(self.yara_table.item(i,1).text())
        self.go(2)

    def show_engine_class(self,i,signature=False):
        self.find.setText(self.av_table.item(i,0).text() if signature else '')
        self.filter.setCurrentText('ClamAV 命中' if signature else self.dual_table.item(i,0).text())
        self.go(2)

    def false_positives(self):
        self.find.clear()
        self.filter.setCurrentText('误报')
        self.go(2)

    def simulate(self):
        i=self.cont.currentRow()
        if i>=0:
            self.off.add(self.cont.item(i,0).text())
            self.recalc()

    def reset_sim(self):
        self.off.clear()
        self.recalc()

    def recalc(self,*args):
        kind=self.unit.currentText()
        stats,contrib,note=evaluate(self.data,kind,self.groups,self.off)
        self.meta.setText(note+('   ·   含开发集' if any(r.get('split')=='dev' and r['kind']==kind for r in self.data) else ''))
        self.sim_label.setText(f'模拟移除 {len(self.off)} 条规则    ·    不修改规则库')
        self.gauge.set_rows(stats[-1:])
        self.gauge_scope.setText(stats[-1][0]+'规则'+('  ·  模拟结果' if self.off else ''))
        fill(self.stats,stats[-1:])
        fill(self.yara_table,yara_breakdown(self.data,self.off) if kind=='文件' else [])
        fill(self.dual_table,engine_counts(self.data,self.off) if kind=='文件' else [])
        fill(self.av_table,signature_counts(self.data,self.off) if kind=='文件' else [])
        fill(self.cont,contrib)
        prev=self.compare.currentData()
        changes=regression(core.records(prev),self.data,kind) if prev else []
        self.changes_title.setText(f'共同可评测 {len(changes)} 项，按哈希及相同真值对齐')
        fill(self.changes,sorted(changes,key=lambda x:x[0]=='无变化'))
        pairs=paired(self.data)
        fill(self.pairs,pairs)
        self.pair_summary.setText(f'已配对 {len(pairs)} 项    联合命中 {sum(x[-1]=="命中" for x in pairs)} 项')
        tags=defaultdict(set)
        objects=defaultdict(set)
        for r in self.data:
            if r['kind']==kind and not r['error']:
                for hit in r['hits']:
                    for tag in hit['tags']:
                        tags[tag].add(credited(hit))
                        objects[tag].add(r['sha'])
        order=sorted(tags,key=lambda tag:-len(objects[tag]))
        fill(self.tech,[[t,len(objects[t]),len(tags[t]),'',', '.join(sorted(tags[t]))] for t in order])
        for i,t in enumerate(order):
            bar=QProgressBar()
            bar.setTextVisible(False)
            bar.setValue(round(100*len(objects[t])/len(objects[order[0]])))
            self.tech.setCellWidget(i,3,col(None,bar,None))

    def history(self):
        self.past=table(['任务','创建时间','条目','状态','规则快照','用时 (s)'],[0,190,85,105,135,100])
        self.past.cellDoubleClicked.connect(lambda i,j:self.open_job(i))
        self.past.prompt='暂无历史任务，可从工作概览加载演示数据'
        self.past.symbol='history'
        self.history_filter=search('搜索任务名称、时间、状态或快照',self.filter_history)
        return col(row(self.history_filter,btn('继续 / 重试失败项',self.resume),btn('查看选中任务',lambda:self.open_job(self.past.currentRow()),True)),
                   self.past,label('继续任务会保留原快照。若要比较新规则，请重新提交同一批文件。','sub'))

    def filter_history(self,q):
        for i in range(self.past.rowCount()):
            self.past.setRowHidden(i,not any(q.casefold() in self.past.item(i,j).text().casefold() for j in range(self.past.columnCount())))
        if self.past.currentRow()>=0 and self.past.isRowHidden(self.past.currentRow()):
            self.past.setCurrentCell(-1,-1)

    def resume(self):
        i=self.past.currentRow()
        if i>=0 and not self.running:
            j=self.history_data[i]
            if j['status']=='已完成':
                return popup(self,'任务已经完成')
            self.launch(j['id'])

    def open_job(self,i):
        if i>=0 and i<len(self.history_data):
            self.active.setCurrentIndex(i)
            self.go(2)

    def refresh(self,select=None):
        self.history_data=core.jobs()
        self.cards[0].setText('22')
        ready={x['name'] for x in COURSE if x['log'] and (core.DEFAULT_LOG/x['log']).is_file()}
        with closing(core.db()) as db:
            for job in self.history_data:
                conf=unpack(job['config'])
                for pos,it in enumerate(conf['items']):
                    if it['kind']!='日志' or not it['case'] or it['case'] in ready:
                        continue
                    saved=db.execute('select data from results where job=? and pos=?',(job['id'],pos)).fetchone()
                    if saved:
                        r=unpack(saved[0])
                        if not r['error'] and r['case']==it['case']:
                            ready.add(it['case'])
        self.cards[1].setText(f'{sum(x["name"] in ready for x in COURSE if x["log"])} / 5')
        self.cards[3].setText(str(len(self.history_data)))
        self.location.setText('按默认目录与历史成功回放统计，含未命中会话')
        for (bar,num),group in zip(self.bars,['Lab01','Lab03','Lab07','Lab11','真实样本']):
            items=[x for x in COURSE if x['group']==group]
            n=sum(x['name'] in ready for x in items)
            num.setText(f'{n} / {len(items)}')
            bar.setValue(int(n*100/len(items)))
        self.active.blockSignals(True)
        self.active.clear()
        rows=[]
        for j in self.history_data:
            cfg=unpack(j['config'])
            name=('双引擎 · ' if cfg.get('clam') else '')+j['name']
            self.active.addItem(f"#{j['id']}  {name}",j['id'])
            rows.append([name,j['created'],len(cfg['items']),j['status'],j['version'][:12],round(j['seconds'],2)])
        if not rows:
            self.active.addItem('暂无任务')
        self.active.setCurrentIndex(max(0,self.active.findData(select)))
        self.active.blockSignals(False)
        fill(self.past,rows)
        for i,j in enumerate(self.history_data):
            av=unpack(j['config']).get('clam')
            self.past.item(i,4).setToolTip(j['version']+('\nClamAV · '+av['version'] if av else ''))
        self.filter_history(self.history_filter.text())
        fill(self.recent,[[r[0],r[1][5:16],r[2],r[3]] for r in rows[:6]])
        self.choose()
        self.render_queue()

    def choose(self,*args):
        i=self.active.currentIndex()
        self.task=self.history_data[i] if self.history_data and i>=0 else None
        self.active.setToolTip(self.active.currentText().replace('<','＜'))
        self.data=core.records(self.task['id']) if self.task else []
        self.groups=unpack(self.task['config'])['groups'] if self.task else GROUPS
        fill(self.sessions,[session_row(r) for r in self.data if r['kind']=='日志' and not r['error']])
        self.find.clear()
        self.filter.setCurrentIndex(0)
        self.render_results()
        self.off.clear()
        self.compare.blockSignals(True)
        self.compare.clear()
        self.compare.addItem('选择对照任务')
        for j in self.history_data:
            if j!=self.task:
                self.compare.addItem(f"#{j['id']}  {j['name'][:24]}",j['id'])
        self.compare.blockSignals(False)
        self.unit.setCurrentText('日志' if self.data and all(r['kind']=='日志' for r in self.data) else '文件')
        self.recalc()
        if self.page.currentIndex()==3:
            self.render_course()


def main():
    app=QApplication(sys.argv)
    app.setStyle('Fusion')
    app.setStyleSheet(STYLE)
    core.init()
    lock=QLockFile(str(HOME/'instance.lock'))
    if not lock.tryLock(100):
        popup(None,'已有 MalScope 窗口在使用当前数据库。')
        return 1
    window=Window()
    window.show()
    if '--smoke' in sys.argv:
        QTimer.singleShot(500,app.quit)
    return app.exec()


if __name__=='__main__':
    sys.exit(main())

