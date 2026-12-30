from PySide6.QtCore import Qt,QRegularExpression
from PySide6.QtWidgets import (QWidget,QLabel,QPushButton,QHBoxLayout,QVBoxLayout,QTableWidget,QHeaderView,
    QTableWidgetItem,QAbstractItemView,QComboBox,QPlainTextEdit,QTreeWidget,QTreeWidgetItem,QDialog,QTabWidget,
    QSplitter,QLineEdit)
from PySide6.QtGui import QColor,QSyntaxHighlighter,QTextCharFormat,QFont
import json
import evidence
from collections import Counter
from core import CATALOG

from ink_theme import STYLE, InkTable, InkCombo, Marks
from ink_icons import icon
from PySide6.QtCore import QSize
from PySide6.QtWidgets import QSizePolicy

BUTTON_ICONS={
    '新建扫描':'plus','文件 / 日志':'file','目录':'folder','CSV 清单':'upload','课程日志':'course',
    '移除选中':'close','清空':'trash','开始分析':'play','取消':'stop','查看证据':'eye',
    '导出报告':'export','导入已有日志':'upload','导入规则文件':'upload','版本记录':'history','校验语法':'check',
    '保存新版本':'save','查看误报':'results','导出原始评测':'export','模拟移除选中规则':'close','重置':'refresh',
    '继续 / 重试失败项':'refresh','查看选中任务':'eye','选择文件或日志':'folder',
    '教材证据包':'upload','真实日志':'course','五份真实日志':'course','加载无害演示数据':'play','导入课程日志':'upload','选择文件':'folder',
    '从目录添加':'folder','查看历史':'history'
}

def label(s,style=''):
    w=QLabel()
    w.setTextFormat(Qt.PlainText)
    w.setText(s)
    w.setObjectName(style)
    w.setTextInteractionFlags(Qt.TextSelectableByMouse)
    return w


def btn(s,fn,primary=False):
    s=s.removeprefix('＋').strip()
    w=QPushButton(s)
    w.setCursor(Qt.PointingHandCursor)
    if s in BUTTON_ICONS:
        w.setIcon(icon(BUTTON_ICONS[s],'#fffef6' if primary else '#346959',17))
        w.setIconSize(QSize(17,17))
    if primary:
        w.setObjectName('primary')
    w.clicked.connect(lambda checked=False:fn())
    return w


def box(vertical,*items,card=False):
    w=QWidget()
    if card:
        w.setObjectName('card')
        w.setAttribute(Qt.WA_StyledBackground)
    lay=(QVBoxLayout if vertical else QHBoxLayout)(w)
    pad=16 if card else 0
    lay.setContentsMargins(pad,pad,pad,pad)
    lay.setSpacing(10)
    for x in items:
        if x is None:
            lay.addStretch(1)
        elif isinstance(x,tuple):
            lay.addWidget(*x)
        else:
            lay.addWidget(x)
    return w


def row(*items,**kwargs):
    return box(False,*items,**kwargs)


def col(*items,**kwargs):
    return box(True,*items,**kwargs)


def combo(items):
    w=InkCombo()
    w.setCursor(Qt.PointingHandCursor)
    w.setSizeAdjustPolicy(QComboBox.AdjustToContents)

    w.addItems(items)
    return w


def text_area(content=''):
    w=QPlainTextEdit()
    w.setReadOnly(True)
    w.setPlainText(content)
    return w


def search(placeholder,fn):
    w=QLineEdit()
    w.addAction(icon('search','#749182',18),QLineEdit.LeadingPosition)
    w.setPlaceholderText(placeholder)
    w.setClearButtonEnabled(True)
    w.textChanged.connect(fn)
    return w


def table(cols,widths=()):
    w=InkTable(0,len(cols))
    w.setItemDelegate(Marks(w))
    w.setHorizontalScrollMode(QAbstractItemView.ScrollPerPixel)
    w.setVerticalScrollMode(QAbstractItemView.ScrollPerPixel)
    w.horizontalHeader().setMinimumSectionSize(55)
    w.setMouseTracking(True)
    w.setHorizontalHeaderLabels(cols)
    w.verticalHeader().hide()
    w.verticalHeader().setDefaultSectionSize(41)
    w.horizontalHeader().setDefaultAlignment(Qt.AlignLeft|Qt.AlignVCenter)
    w.setEditTriggers(QAbstractItemView.NoEditTriggers)
    w.setSelectionBehavior(QAbstractItemView.SelectRows)
    w.setSelectionMode(QAbstractItemView.SingleSelection)
    w.setShowGrid(False)
    w.setAlternatingRowColors(True)
    w.setWordWrap(False)
    for i in range(len(cols)):
        size=widths[i] if i<len(widths) else 0
        if size:
            w.setColumnWidth(i,size)
        else:
            w.horizontalHeader().setSectionResizeMode(i,QHeaderView.Stretch)
    return w


def fill(w,rows):
    w.setUpdatesEnabled(False)
    w.setRowCount(0)
    w.setRowCount(len(rows))
    for i,r in enumerate(rows):
        for j,v in enumerate(r):
            s=str(v)
            item=QTableWidgetItem(s)
            item.setToolTip(Qt.convertFromPlainText(s) if hasattr(Qt,'convertFromPlainText') else s.replace('<','＜'))
            w.setItem(i,j,item)
    w.setUpdatesEnabled(True)


class Highlight(QSyntaxHighlighter):
    def highlightBlock(self,line):
        for pat,color in [(r'\b(rule|condition|strings|meta|and|or|not|import|selection|detection|logsource|title|tags|level|status)\b','#ad432b'),
                          (r'\$\w+|".*?"|\b\d+\b','#106e50'),(r'//.*|^#.*','#7b7f6d')]:
            matches=QRegularExpression(pat).globalMatch(line)
            while matches.hasNext():
                m=matches.next()
                self.setFormat(m.capturedStart(),m.capturedLength(),QColor(color))


def show_tree(tree):
    w=QTreeWidget()
    w.setHeaderLabels(['命中进程及其祖先','PID','ProcessGuid'])
    w.setUniformRowHeights(True)
    w.setAlternatingRowColors(True)
    w.setColumnWidth(0,470)
    w.setColumnWidth(1,90)
    w.setTextElideMode(Qt.ElideMiddle)
    w.setIndentation(22)
    nodes={g:QTreeWidgetItem([str(img),str(pid),g]) for g,(_,img,pid) in tree.items()}
    for g,node in nodes.items():
        for i in range(3):
            node.setToolTip(i,node.text(i).replace('<','＜'))
        node.setForeground(1,QColor('#ae5138'))
        par=tree[g][0]
        # Break self-references and cycles in imported logs before Qt owns the nodes.
        ancestor=nodes.get(par)
        while ancestor is not None and ancestor is not node:
            ancestor=ancestor.parent()
        if par in nodes and ancestor is None:
            nodes[par].addChild(node)
        else:
            w.addTopLevelItem(node)
    w.expandToDepth(2)
    return w


def detail(parent,r,sources):
    from PySide6.QtCore import QTimer
    from PySide6.QtWidgets import QApplication,QSizePolicy

    w=QDialog(parent)
    w.setObjectName('caseFile')
    w.setWindowTitle('检测证据  ·  '+r['name'])
    w.setWindowFlag(Qt.WindowMaximizeButtonHint)
    screen=w.screen().availableGeometry()
    w.resize(min(1100,screen.width()-42),min(750,screen.height()-64))
    lay=QVBoxLayout(w)
    lay.setContentsMargins(24,21,24,20)
    lay.setSpacing(12)
    w.setStyleSheet("""
        QDialog#caseFile {background:#f6f4eb}
        QLabel#caseSeal {color:#fff8e8;background:#aa4634;border:2px solid #aa4634;
             border-radius:5px;font: bold 18px 'KaiTi','SimSun','Microsoft YaHei UI'}
        QLabel#caseHash {color:#506c62;font:13px 'Consolas','Microsoft YaHei UI'}
        QLabel#caseName {color:#183e39;font:bold 23px 'Georgia','Segoe UI','Microsoft YaHei UI'}
        QLabel#caseAlert {color:#9c3e2d;font-weight:bold}
        QTextBrowser#caseSheet {background:#fffef9;color:#213f36;border:1px solid #dcded1;
             border-radius:7px;selection-background-color:#b8d7cb;selection-color:#183e3c}
        QTreeWidget::item {padding:7px}
        QTabWidget#caseTabs::pane {border:0;padding-top:9px}
        QSplitter::handle {background:transparent}
    """)
    hits=r['hits']
    log=r['kind']=='日志'
    engine='Sigma' if log else 'YARA + ClamAV' if r.get('clam') else 'YARA'
    seal=label('\n'.join(r['kind']),'caseSeal')
    seal.setFixedSize(36,58)
    seal.setAlignment(Qt.AlignCenter)
    class FileName(QLabel):
        def resizeEvent(self,event):
            self.setText(self.fontMetrics().elidedText(self.toolTip(),Qt.ElideMiddle,self.width()))
            super().resizeEvent(event)
    title=FileName()
    title.setTextFormat(Qt.PlainText)
    title.setObjectName('caseName')
    title.setSizePolicy(QSizePolicy.Ignored,QSizePolicy.Preferred)
    title.setToolTip(r['name'].replace('<','＜'))
    fingerprint=label('SHA-256    '+(r['sha'] or '未取得'),'caseHash')
    fingerprint.setSizePolicy(QSizePolicy.Ignored,QSizePolicy.Preferred)
    fingerprint.setToolTip(r['sha'])
    def copy_hash():
        QApplication.clipboard().setText(r['sha'])
        copy.setText('已复制')
        QTimer.singleShot(1300,w,lambda:copy.setText('复制哈希'))
    copy=btn('复制哈希',copy_hash)
    copy.setFixedWidth(106)
    copy.setEnabled(bool(r['sha']))
    header=row(seal,(col(title,fingerprint),1),copy)
    header.layout().setSpacing(15)
    lay.addWidget(header)
    status='分析失败' if r['error'] else (f'命中 {len(hits)} 条规则' if hits else '未命中')
    info=[label(engine,'accent'),label(status,'caseAlert' if hits or r['error'] else 'accent'),
          label(f"{r['size']:,} B",'sub')]
    if log:
        info.extend([label(f"Sysmon 事件  {r.get('total',0):,} 条",'sub'),
                     label(f"命中事件  {r.get('matched_events','—')}",'sub')])
    info.append(None)
    if r.get('note'):
        info.append(label(r['note'],'caseAlert'))
    strip=row(*info,card=True)
    strip.layout().setContentsMargins(14,10,14,10)
    strip.layout().setSpacing(20)
    lay.addWidget(strip)
    if r['case'] in CATALOG:
        lay.addWidget(label('课程线索    '+r['case']+'    '+CATALOG[r['case']]['desc'],'sub'))
    tabs=QTabWidget()
    tabs.setObjectName('caseTabs')
    lay.addWidget(tabs,1)
    motion=parent is None or parent.property('motion') is not False
    if hits:
        overview=_rule_evidence(hits,sources,log)
    else:
        summary=label('未能完成分析' if r['error'] else '未触发告警规则','strong')
        message=label(r['error'] or ('请检查日志来源、采集范围及当前规则快照。' if log else '仍可查看文件结构与可见字符串。未命中不代表安全。'),'sub')
        message.setWordWrap(True)
        for item in (summary,message):
            item.setAlignment(Qt.AlignCenter)
        overview=col(None,summary,message,None,card=True)
    tabs.addTab(overview,'规则与证据')
    if r.get('clam'):
        av=r['clam']
        summary=table(['项目','结果'],[180,0])
        fill(summary,[['判定',av['status']],['特征名',av['signature'] or '—'],['引擎版本',av['version']],
                      ['官方病毒库',av['database']],['已加载特征',f"{av['count']:,}"],
                      ['引擎扫描字节数',f"{av['scanned']:,}"],['异常信息',r['error'] or '—']])
        tabs.addTab(col(summary,label('扫描量可包含解包和重复解析的内容，未命中不代表安全。','sub')),'ClamAV')
    if log:
        if r.get('identities') or r.get('missing_creations'):
            tabs.addTab(_identities(r),'身份核验')
            if not hits:
                tabs.setCurrentIndex(1)
        if r.get('observations'):
            index=tabs.addTab(col(label('仅供核对实验环境与异常退出，不计入告警、检出率或误报率。','accent'),
                                  _rule_evidence(r['observations'],sources,True)),'观察线索')
            if not hits:
                tabs.setCurrentIndex(index)
        tabs.addTab(_timeline(hits),'告警时间线')
        tree=show_tree(r.get('tree',{}))
        tree.setAnimated(bool(motion))
        tabs.addTab(col(row(label(f"关联进程  {len(r.get('tree',{})):,} 个",'sub'),None,
                            btn('全部展开',tree.expandAll),btn('全部收起',tree.collapseAll)),tree),'进程树')
        iocs=table(['指标类型','关联内容'],[200,0])
        fill(iocs,[(k,v) for k,vals in r.get('iocs',{}).items() for v in vals])
        raw_iocs=text_area(json.dumps(r.get('iocs',{}),ensure_ascii=False,indent=2))
        raw_iocs.hide()
        def toggle_iocs():
            showing_raw=raw_iocs.isHidden()
            raw_iocs.setVisible(showing_raw)
            iocs.setVisible(not showing_raw)
            toggle.setText('返回列表' if showing_raw else '查看 JSON')
        toggle=btn('查看 JSON',toggle_iocs)
        tabs.addTab(col(row(label('来自规则命中事件，每类最多展示 100 项。','sub'),None,toggle),iocs,raw_iocs),'关联指标')
        tabs.addTab(_coverage(r),'采集范围')
    else:
        tabs.addTab(_pe_page(r),'PE 结构与导入导出')
        strings=r.get('strings',[])
        preview=text_area('\n'.join(strings))
        filt=search('筛选字符串',lambda q:preview.setPlainText('\n'.join(s for s in strings if q.casefold() in s.casefold())))
        tabs.addTab(col(row(filt,label(f'已提取 {len(strings)} 条','sub')),preview),'可见字符串')
    if motion:
        _page_motion(tabs)
    w.exec()
    w.deleteLater()


def _page_motion(tabs):
    from PySide6.QtCore import QEasingCurve,QPropertyAnimation
    from PySide6.QtWidgets import QGraphicsOpacityEffect

    def reveal(i):
        page=tabs.widget(i)
        effect=QGraphicsOpacityEffect(page)
        page.setGraphicsEffect(effect)
        animation=QPropertyAnimation(effect,b'opacity',effect)
        animation.setStartValue(.52)
        animation.setEndValue(1.)
        animation.setEasingCurve(QEasingCurve.OutCubic)
        animation.setDuration(170)
        animation.finished.connect(lambda:page.setGraphicsEffect(None) if page.graphicsEffect() is effect else None)
        animation.start()
    tabs.currentChanged.connect(reveal)


def _rule_evidence(hits,sources,log):
    from PySide6.QtWidgets import QTextBrowser
    cols=['命中规则','次数','已关联'] if log else ['命中规则','类型','位置预览']
    grid=table(cols,[0,74,82])
    fill(grid,[[h['name'],f"{h['count']:,}",f"{sum(h.get('identified' if h.get('sample_ioc') else 'linked',{}).values()):,}"] if log
               else [h['name'],h.get('engine') or next((s for k,s in [('family','家族'),('cluster','样本簇'),('behavior','特征'),('indicator','指标')] if h.get(k)),'规则'),len(h['evidence'])] for h in hits])
    for i in range(len(hits)):
        for j in range(1,len(cols)):
            grid.item(i,j).setTextAlignment(Qt.AlignCenter)
    sheet=QTextBrowser()
    sheet.setObjectName('caseSheet')
    sheet.setOpenLinks(False)
    sheet.document().setDocumentMargin(17)
    side=QTabWidget()
    side.addTab(sheet,'命中依据')
    source=text_area()
    raw=text_area()
    if log:
        side.addTab(raw,'事件字段')
    side.addTab(source,'快照源码')
    def changed():
        i=grid.currentRow()
        if i<0:
            return
        h=hits[i]
        source.setPlainText(h['desc']+'\n'+h['name']+'\n官方病毒库不包含可展示的 YARA 源码。'
                            if h.get('engine')=='ClamAV' else sources.get(h['rule'].split('#')[0],''))
        if log:
            raw.setPlainText(json.dumps(h['events'],ensure_ascii=False,indent=2))
        sheet.setHtml(_evidence_html(h,log))
        sheet.verticalScrollBar().setValue(0)
    grid.currentCellChanged.connect(changed)
    grid.selectRow(0)
    split=QSplitter()
    split.setHandleWidth(14)
    split.setChildrenCollapsible(False)
    split.addWidget(grid)
    split.addWidget(side)
    split.setSizes([410,615])
    return split


def _evidence_html(hit,log):
    from html import escape
    def safe(v):
        return escape(str(v))
    html=['''<style>p{margin:0 0 9px 0}h3{font-size:17px;color:#193e36;margin:0 0 8px 0}
    h4{font-size:13px;color:#a64630;margin:16px 0 5px 0}
    .soft{color:#64796f;font-size:13px}.mono{font-family:Consolas,"Microsoft YaHei UI";font-size:13px;color:#526c63}</style>''',
          f"<h3>{safe(hit['name'])}</h3>",f"<p>{safe(hit['desc'])}</p>" if str(hit['desc']) not in hit['name'] else '',
          f"<p class='soft'>{safe(hit['rule'])}</p>"]
    if hit.get('engine')=='ClamAV':
        html.append('<p>来自 ClamAV 官方病毒库。压缩包告警可能来自内部成员，不能证明文件已运行。</p>')
        return ''.join(html)
    if hit.get('author'):
        html.append("<p><b>规则作者　</b>"+safe(hit['author'])+"</p>")
    if hit.get('sigma_id'):
        html.append("<p class='mono'>Sigma ID　"+safe(hit['sigma_id'])+"</p>")
    if hit.get('tags'):
        html.append("<p><b>ATT&amp;CK　"+safe('   '.join(hit['tags']))+"</b></p>")
    if log:
        if hit.get('observation'):
            html.append('<p><b>观察线索 · 不计入告警</b></p>')
        if hit.get('sample_ioc'):
            names='　'.join(f'{k} × {v:,}' for k,v in hit.get('identified',{}).items())
            html.append('<h4>样本指纹告警 · SHA-256</h4><p>'+safe(names or '已命中已知哈希，课程归属待核验')+'</p>')
        else:
            links='　'.join(f'{k} × {v:,}' for k,v in hit.get('linked',{}).items())
            html.append('<h4>进程哈希关联</h4><p>'+safe(links or '暂无可核验的进程关联')+'</p>')
        if hit.get('hosted'):
            hosts='　'.join(f'{k} × {v:,}' for k,v in hit['hosted'].items())
            html.append('<h4>同宿主线索 · 待核验</h4><p>'+safe(hosts)+'</p>')
        if hit.get('traces'):
            html.append('<h4>进程追溯 · 从事件进程向上查找</h4>')
            html.extend('<p class="mono">'+safe(t)+'</p>' for t in evidence.trace_lines(hit))
        html.append('<h4>事件摘录</h4><p class="soft">按日志顺序展示前 5 条，更多内容见事件字段。</p>')
        for e in hit['events'][:5]:
            html.append(f"<p><b>Event {safe(e['EventID'])}　#{safe(e.get('RecordID','—'))}</b>　{safe(e.get('UtcTime',''))}</p>")
            data=[e[k] for k in ('Image','ParentImage','CommandLine','TargetFilename','TargetObject','Details','ImageLoaded','DestinationIp','QueryName') if k in e]
            data.extend(f"{k} = {e[k]}" for k in ('Signed','SignatureStatus') if k in e)
            if hit.get('sample_ioc'):
                data.append(e.get('Hashes',''))
            html.append('<p class="mono">'+'<br>'.join(safe(v) for v in data)+'</p>')
    else:
        for key,title in evidence.STATIC_FIELDS.items():
            if hit.get(key):
                html.append(f"<p><b>{title}　</b>{safe(hit[key])}</p>")
        html.append('<p class="soft">静态特征不证明行为已发生。打包、导入表等辅助指标不能独立确认恶意性。</p>')
        if hit.get('upstream'):
            html.append('<p class="mono">'+safe(hit['upstream'])+'</p>')
        for e in hit['evidence']:
            html.append(f"<h4>{safe(e['id'])}　 ·　0x{e['offset']:08X}</h4><p>{safe(e['sample'])}</p>")
            html.append(f"<p class='mono'>{safe(e['hex'])}</p>")
        if not hit['evidence']:
            html.append('<p>结构条件命中，无字符串位置。</p>')
    return ''.join(html)


def _identities(r):
    grid=table(['核验项目','记录与字段'],[195,0])
    rows=[['会话编号',r.get('run_id') or '—'],['EVTX 与清单','SHA-256、事件数、样本路径一致' if r.get('manifest_case') else '未提供会话清单'],
          ['清单退出码',evidence.exit_label(r)],['时间差超过 5 分钟',f"{r.get('clock_skew',0):,} 条"]]
    for d in r.get('identities',[]):
        rows.extend([['课程文件',d['case']],['创建或加载',f"Event {d['eid']}   #{d['record']}     {d['utc']} UTC"],
                     ['样本路径',d['path']],['样本 SHA-256',d['sha']],['进程 / 宿主 GUID',d['guid']],
                     ['进程创建 / 终止记录',f"#{d['start'] or '—'}    /    #{d['stop'] or '—'}"]])
    rows.extend(['核验缺口',line] for line in evidence.gap_lines(r))
    fill(grid,rows)
    return col(label('身份按事件哈希核验。模块同宿主告警不能直接归因到 DLL。','accent'),grid,
               label('时间差按 SystemTime 和 UtcTime 核对。记录号反映写入顺序，可能存在延迟。','sub'))


def _timeline(hits):
    timeline=table(['时间 · UTC','ID','记录号','进程','对象或命令','规则'],[195,54,84,160,0,163])
    entries=[]
    for h in hits:
        for e in h['events']:
            target=next((e[k] for k in ['TargetFilename','TargetObject','CommandLine','QueryName','DestinationIp','ImageLoaded'] if k in e),'')
            title=h['name']+(' · '+h['author'] if h.get('author') else '')
            entries.append([e.get('UtcTime',''),e['EventID'],e.get('RecordID',''),e.get('Image',''),target,title])
    entries.sort(key=lambda x:x[0])
    fill(timeline,entries)
    index=[' '.join(map(str,v)).casefold() for v in entries]
    count=label(f'展示 {len(entries):,} 条','accent')
    def filter_rows(q):
        q=q.casefold()
        timeline.setUpdatesEnabled(False)
        visible=0
        for i,text in enumerate(index):
            timeline.setRowHidden(i,q not in text)
            visible+=q in text
        count.setText(f'展示 {visible:,} 条')
        timeline.setUpdatesEnabled(True)
    filt=search('搜索时间、进程、命令或事件 ID',filter_rows)
    return col(row(filt,count),timeline,label('每条规则预览前 80 条匹配记录，命中次数按完整日志计算。','sub'))


def _coverage(r):
    from PySide6.QtWidgets import QProgressBar
    counts=sorted(r.get('counts',{}).items(),key=lambda kv:-kv[1])
    grid=table(['事件 ID','记录数','占比','分布'],[135,128,115,0])
    total=r.get('total',0) or 1
    fill(grid,[[k,f'{n:,}',f'{n/total:.2%}',''] for k,n in counts])
    for i,(_,n) in enumerate(counts):
        bar=QProgressBar()
        bar.setTextVisible(False)
        bar.setRange(0,total)
        bar.setValue(n)
        grid.setCellWidget(i,3,col(None,bar,None))
    return col(label(f'采集到 {len(counts)} 种 Sysmon 事件，按记录数降序排列。','sub'),grid)


def _pe_page(r):
    pe=table(['节区','虚拟地址','原始大小 · B','熵'])
    fill(pe,r.get('sections',[]))
    summary='       '.join(f"{name}    {r.get(k,'—')}" for k,name in [('machine','体系结构'),('timestamp','时间戳'),('entry','入口地址')])
    symbols=QTabWidget()
    for key,title in [('imports','导入'),('exports','导出')]:
        values=r.get(key,[])
        symbols.addTab(text_area('\n'.join(values) or '未提取到相关符号'),f'{title}  {len(values)}')
    warning=r.get('pe_warning','')
    note=label(warning,'caseAlert')
    note.setVisible(bool(warning))
    note.setWordWrap(True)
    return col(label(summary,'accent'),note,pe,symbols)
