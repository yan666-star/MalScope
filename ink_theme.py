"""Paper, mineral pigments and ink. No external assets or web requests."""
from math import sin,pi
from random import Random

from PySide6.QtCore import Qt,QRectF,QPointF,QVariantAnimation,QEasingCurve,QTimer,QSize
from PySide6.QtGui import (QColor,QPainter,QPainterPath,QPen,QBrush,QFont,QLinearGradient,
                           QPixmap,QPolygonF,QFontMetrics)
from PySide6.QtWidgets import (QWidget,QLabel,QPushButton,QComboBox,QProgressBar,QTableWidget,
                               QStyledItemDelegate,QStyle,QStyleOptionViewItem,QApplication)
from ink_icons import icon

STYLE="""
QWidget {font:14px 'Microsoft YaHei UI','Microsoft YaHei',sans-serif;color:#243f3a}
QWidget#canvas,QDialog,QMessageBox {background:#f5f3eb}
QLabel {background:transparent}
QLabel#brand {font:bold 23px 'Georgia','Cambria',serif;color:#fffae9}
QLabel#navSub {font-size:12px;color:#b3c9bd;letter-spacing:2px}
QLabel#navFoot {font-size:12px;color:#cfdbd1}
QLabel#title {font:bold 28px 'KaiTi','STKaiti','SimSun',serif;color:#163b34;letter-spacing:2px}
QLabel#heroTitle {font:bold 33px 'KaiTi','STKaiti','SimSun',serif;color:#153e38;letter-spacing:2px}
QLabel#sub {color:#64746c;font-size:13px}
QLabel#caption {color:#66776f;font-size:13px;letter-spacing:1px}
QLabel#strong {font: bold 18px 'KaiTi','STKaiti','SimSun',serif;color:#173e37;letter-spacing:1px}
QLabel#value {font: 31px 'Georgia','Cambria',serif;color:#133f39}
QLabel#accent {color:#216456;font-weight:bold}
QLabel#note {color:#935334;background:#f5ebd8;border:1px solid #ead8b7;border-radius:4px;padding:4px 10px;font-size:12px}
QWidget#card {background:#fffef9;border:1px solid #deded1;border-radius:10px}
QWidget#divider {background:#e4e2d7}
QPushButton,QComboBox,QLineEdit {background:#fffef9;border:1px solid #cfd6c9;border-radius:6px;padding:8px 13px;min-height:20px;selection-background-color:#246658;selection-color:white}
QComboBox {padding:8px 30px 8px 12px}
QComboBox::drop-down {width:22px;border:none}
QComboBox::down-arrow {image:none}
QComboBox QAbstractItemView {border:1px solid #c9d5c6;outline:0;background:#fffef9;selection-background-color:#dcece2;selection-color:#183b33;padding:4px}
QComboBox QAbstractItemView::item {min-height:30px}
QPushButton:hover,QComboBox:hover,QLineEdit:focus,QPushButton:focus,QComboBox:focus {border-color:#6b9c86;background:#f3f8ef;color:#12483e}
QPushButton:pressed {background:#e2eae0}
QPushButton#primary {background:#1a594c;color:#fffef6;border-color:#1a594c;font-weight:bold}
QPushButton#primary:hover,QPushButton#primary:focus {background:#246e5e;border-color:#4d8e78}
QPushButton#primary:pressed {background:#133e37}
QPushButton#link {background:transparent;color:#2c6759;padding:3px 5px;font-size:13px;border:1px solid transparent}
QPushButton#link:hover {background:#edf3ea;border-color:#dfe7dd}
QPushButton#motion {background:rgba(6,32,31,85);color:#e9e7d5;border:1px solid rgba(209,214,181,60);font-size:13px;padding:6px}
QPushButton#motion:hover {background:rgba(174,187,164,45)}
QPushButton:disabled,QPushButton#primary:disabled {background:#eeeee6;color:#828e85;border-color:#e1e3d9}
QTableWidget,QTreeWidget,QPlainTextEdit,QListWidget {background:#fffef9;alternate-background-color:#f9f8f2;border:1px solid #dcded1;border-radius:7px;selection-background-color:#dcebe1;selection-color:#164a3e;outline:0}
QTableWidget::item,QTreeWidget::item {padding:4px 6px;border:none;border-bottom:1px solid #eeeee6}
QListWidget::item {padding:7px 5px;border-bottom:1px solid #edeee7}
QTableWidget::item:hover,QTreeWidget::item:hover,QListWidget::item:hover {background:#f0f3e9}
QTableWidget::item:selected,QTreeWidget::item:selected,QListWidget::item:selected {background:#e0eee4;color:#154c40}
QListWidget::item:selected {border-left:3px solid #2f705d}
QHeaderView::section,QTableCornerButton::section {background:#ebece2;color:#435e52;padding:10px 6px;border:none;border-bottom:1px solid #d9dfd1;font-size:13px;font-weight:bold}
QPlainTextEdit {font:14px 'Consolas','Microsoft YaHei UI';padding:10px}
QPlainTextEdit:focus {border-color:#83a293}
QProgressBar {border:none;border-radius:4px;background:#e9ece2;max-height:8px;min-height:6px}
QProgressBar::chunk {background:#43816f;border-radius:4px}
QTabWidget::pane {border:none;padding-top:7px}
QTabBar::tab {background:transparent;padding:10px 16px;color:#5f766a;border-bottom:2px solid #deded2}
QTabBar::tab:hover {background:#eeeede}
QTabBar::tab:selected {color:#174c40;border-color:#af513a;font-weight:bold}
QSplitter::handle {background:transparent;width:10px}
QSplitter::handle:hover {background:#dddccf}
QToolTip {background:#173f37;color:#fcfbf3;padding:6px;border:1px solid #28594f}
QScrollBar:vertical {background:transparent;width:11px;margin:2px}
QScrollBar:horizontal {background:transparent;height:11px;margin:2px}
QScrollBar::handle {background:#c6d2c7;border-radius:3px;min-height:26px;min-width:26px}
QScrollBar::handle:hover {background:#8ca699}
QScrollBar::add-line,QScrollBar::sub-line {width:0;height:0;border:0}
QScrollBar::add-page,QScrollBar::sub-page {background:transparent}
QCheckBox {spacing:7px}
QCheckBox::indicator {width:16px;height:16px;border:1px solid #859e90;background:#fffef9;border-radius:4px}
QCheckBox::indicator:checked {background:#206250;border:4px solid #d5e6dc;width:10px;height:10px}
"""

def animate(parent,duration,start,end,fn):
    a=QVariantAnimation(parent)
    a.setDuration(duration)
    a.setStartValue(float(start))
    a.setEndValue(float(end))
    a.setEasingCurve(QEasingCurve.OutCubic)
    a.valueChanged.connect(fn)
    return a


def hairline(vertical=False):
    w=QWidget()
    w.setObjectName('divider')
    if vertical:
        w.setFixedWidth(1)
    else:
        w.setFixedHeight(1)
    return w


class Panel(QWidget):
    """Ink-dyed silk ground with gold contour lines running behind the footer."""
    def __init__(self):
        super().__init__()
        self.cache=None

    def paintEvent(self,event):
        if not self.cache or self.cache.size()!=self.size()*self.devicePixelRatioF():
            ratio=self.devicePixelRatioF()
            self.cache=QPixmap(self.size()*ratio)
            self.cache.setDevicePixelRatio(ratio)
            p=QPainter(self.cache)
            p.setRenderHint(QPainter.Antialiasing)
            w,h=self.width(),self.height()
            grad=QLinearGradient(0,0,w,h)
            grad.setColorAt(0,QColor('#102f2c'))
            grad.setColorAt(.65,QColor('#173f39'))
            grad.setColorAt(1,QColor('#092b27'))
            p.fillRect(self.rect(),grad)
            rng=Random(332)
            p.setPen(QColor(232,239,202,10))
            for _ in range(5300):
                p.drawPoint(rng.randrange(w),rng.randrange(h))
            p.setPen(Qt.NoPen)
            for k in range(4):
                path=QPainterPath(QPointF(-4,h))
                for x in range(-4,w+6,3):
                    y=h-176+k*38-22*sin(x/37+k*1.6)-9*sin(x/11+k)-.0013*(x-80)**2+rng.uniform(-2,2)
                    path.lineTo(x,y)
                path.lineTo(w+4,h)
                p.fillPath(path,QColor(128,172,148,22) if k<2 else QColor(6,37,31,85))
            for n in range(15):
                p.setPen(QPen(QColor(220,192,128,62-n*3),.75))
                path=QPainterPath(QPointF(-2,h-165+n*7))
                path.cubicTo(69,h-230+n*8,92,h-122+n*4,w+10,h-212+n*8)
                p.drawPath(path)
            p.end()
        QPainter(self).drawPixmap(0,0,self.cache)


class Ornament(QWidget):
    """Small double rhombus, inspired by a lattice window."""
    def __init__(self,dark=False):
        super().__init__()
        self.dark=dark
        self.setFixedHeight(16)
        if not dark:
            self.setFixedWidth(54)

    def paintEvent(self,event):
        p=QPainter(self)
        p.setRenderHint(QPainter.Antialiasing)
        x=self.width()//2 if self.dark else 10
        p.setPen(QPen(QColor('#a89164') if not self.dark else QColor(205,183,133,115),1))
        if self.dark:
            p.drawLine(2,8,x-11,8)
        p.drawLine(x+11,8,self.width()-2,8)
        for a in (x-3,x+3):
            p.drawPolygon(QPolygonF([QPointF(a-5,8),QPointF(a,3),QPointF(a+5,8),QPointF(a,13)]))


class NavButton(QPushButton):
    def __init__(self,title,glyph,action):
        super().__init__(title)
        self.glyph=glyph
        self.setAccessibleName(title)
        self.setStyleSheet('padding:0;min-height:47px')
        self.setFixedHeight(47)
        self.setCheckable(True)
        self.setCursor(Qt.PointingHandCursor)
        self.clicked.connect(lambda:action())
        self.hover=0
        self.anim=animate(self,175,0,1,self._frame)
        self.icons=[icon(glyph,'#c5d8ce',22),icon(glyph,'#e7c990',22)]

    def _frame(self,value):
        self.hover=value
        self.update()

    def _enter(self,end):
        self.anim.stop()
        if self.window().property('motion'):
            self.anim.setStartValue(float(self.hover))
            self.anim.setEndValue(float(end))
            self.anim.start()
        else:
            self._frame(end)

    def enterEvent(self,event):
        self._enter(1)

    def leaveEvent(self,event):
        self._enter(0)

    def paintEvent(self,event):
        p=QPainter(self)
        p.setRenderHint(QPainter.Antialiasing)
        active=self.isChecked()
        p.setPen(QPen(QColor(227,204,154,95),1) if self.hasFocus() and self.testAttribute(Qt.WA_KeyboardFocusChange) else Qt.NoPen)
        p.setBrush(QColor('#31594d') if active else QColor(196,217,196,int(23*self.hover)))
        p.drawRoundedRect(QRectF(self.rect()).adjusted(1,1,-1,-1),6,6)
        if active:
            p.setPen(Qt.NoPen)
            p.setBrush(QColor('#e9c789'))
            p.drawRoundedRect(QRectF(1,12,3,23),1,1)
            x=self.width()-20
            p.drawPolygon(QPolygonF([QPointF(x-3,23),QPointF(x,20),QPointF(x+3,23),QPointF(x,26)]))
        x=18+int(3*self.hover)
        self.icons[int(active)].paint(p,x,12,22,22)
        font=self.font()
        font.setPixelSize(15)
        font.setBold(active)
        p.setFont(font)
        p.setPen(QColor('#f9e5b9' if active else '#d5e2da'))
        p.drawText(self.rect().adjusted(x+36,0,0,0),Qt.AlignVCenter|Qt.AlignLeft,self.text())


class Roundel(QWidget):
    def __init__(self,name,fg='#246552',bg='#e6efe5',size=44):
        super().__init__()
        self.setFixedSize(size,size)
        self.glyph=icon(name,fg,26)
        self.bg=QColor(bg)

    def paintEvent(self,event):
        p=QPainter(self)
        p.setRenderHint(QPainter.Antialiasing)
        p.setPen(Qt.NoPen)
        p.setBrush(self.bg)
        p.drawEllipse(self.rect())
        self.glyph.paint(p,(self.width()-25)//2,(self.height()-25)//2,25,25)


class PagesVeil(QWidget):
    """Paint the previous page on top as a short, non-blocking transition."""
    def __init__(self,parent):
        super().__init__(parent)
        self.setAttribute(Qt.WA_TransparentForMouseEvents)
        self.hide()
        self.frame=None
        self.opacity=0.
        self.anim=animate(self,245,1,0,self._step)
        self.anim.finished.connect(self.clear)

    def clear(self):
        self.anim.stop()
        self.hide()
        self.frame=None

    def reveal(self,pixmap):
        self.setGeometry(self.parent().rect())
        self.frame=pixmap
        self.opacity=1
        self.raise_()
        self.show()
        self.anim.start()

    def _step(self,v):
        self.opacity=v
        self.update()

    def paintEvent(self,event):
        if self.frame:
            p=QPainter(self)
            p.setOpacity(self.opacity)
            p.drawPixmap(0,-round((1-self.opacity)*12),self.frame)


class InkProgress(QProgressBar):
    """Ease measured progress. A travelling glint denotes a live job even at 0%."""
    def __init__(self):
        super().__init__()
        self.setTextVisible(False)
        self.shown=0
        self.phase=0
        self.ease=animate(self,500,0,100,self.paint_step)
        self.clock=QTimer(self)
        self.clock.setInterval(35)
        self.clock.timeout.connect(self.advance)
        self.valueChanged.connect(self.target)

    def advance(self):
        self.phase=(self.phase+.016)%1
        self.update()

    def busy(self,flag):
        if flag and self.window().property('motion'):
            self.clock.start()
        else:
            self.clock.stop()
            self.phase=0
            self.update()

    def paint_step(self,v):
        self.shown=v
        self.update()

    def target(self,v):
        self.ease.stop()
        if v>0 and self.window().property('motion') and self.isVisible():
            self.ease.setStartValue(float(self.shown))
            self.ease.setEndValue(float(v))
            self.ease.start()
        else:
            self.paint_step(v)

    def paintEvent(self,event):
        p=QPainter(self)
        p.setRenderHint(QPainter.Antialiasing)
        p.setPen(Qt.NoPen)
        p.setBrush(QColor('#e9ebe1'))
        r=QRectF(self.rect())
        path=QPainterPath()
        path.addRoundedRect(r,4,4)
        p.drawPath(path)
        p.setClipPath(path)
        if self.shown:
            g=QLinearGradient(0,0,r.width(),0)
            g.setColorAt(0,QColor('#1c5748'))
            g.setColorAt(1,QColor('#639681'))
            p.fillRect(QRectF(0,0,r.width()*self.shown/100,r.height()),g)
        if self.clock.isActive():
            x=(r.width()+180)*self.phase-90
            g=QLinearGradient(x-90,0,x+90,0)
            g.setColorAt(0,QColor(204,180,123,0))
            g.setColorAt(.5,QColor(202,170,107,216))
            g.setColorAt(1,QColor(204,180,123,0))
            p.fillRect(r,g)


class InkCombo(QComboBox):
    def paintEvent(self,event):
        super().paintEvent(event)
        p=QPainter(self)
        p.setRenderHint(QPainter.Antialiasing)
        p.setPen(QPen(QColor('#477465'),1.5))
        x,y=self.width()-16,self.height()/2
        p.drawPolyline(QPolygonF([QPointF(x-4,y-2),QPointF(x,y+2),QPointF(x+4,y-2)]))


class Marks(QStyledItemDelegate):
    palettes={
        'ok':('#225d4d','#e1eee4'),'alert':('#9f432e','#f7e6de'),
        'wait':('#866025','#f7edd6'),'rest':('#68776c','#ecefe9')
    }
    states={state:key for key,states in {
        'ok':'已完成 已核验 已启用 新增检出 消除误报 已备 已导入 良性',
        'alert':'命中 失败 丢失检出 新增误报 恶意 有失败项 异常 误报 漏报',
        'wait':'待补充 待核验 已取消 分析中 排队',
        'rest':'待检 未命中 未知'}.items() for state in states.split()}

    def paint(self,painter,option,index):
        text=index.data()
        if text not in self.states:
            return super().paint(painter,option,index)
        fg,bg=self.palettes[self.states[text]]
        o=QStyleOptionViewItem(option)
        self.initStyleOption(o,index)
        o.text=''
        o.widget.style().drawControl(QStyle.CE_ItemViewItem,o,painter,o.widget)
        painter.save()
        painter.setRenderHint(QPainter.Antialiasing)
        f=option.font
        f.setPixelSize(12)
        painter.setFont(f)
        w=min(option.rect.width()-8,QFontMetrics(f).horizontalAdvance(text)+16)
        r=QRectF(option.rect.x()+6,option.rect.center().y()-11,w,23)
        painter.setPen(Qt.NoPen)
        painter.setBrush(QColor(bg))
        painter.drawRoundedRect(r,5,5)
        painter.setPen(QColor(fg))
        painter.drawText(r,Qt.AlignCenter,text)
        painter.restore()


class InkTable(QTableWidget):
    prompt='暂无记录'
    symbol='archive'

    def setup_drop_zone(self):
        self.phase=0.
        self.clock=QTimer(self)
        self.clock.setInterval(42)
        self.clock.timeout.connect(self.advance)
        self.model().rowsInserted.connect(self.sync_zone)
        self.model().rowsRemoved.connect(self.sync_zone)

    def sync_zone(self,*args):
        if not hasattr(self,'clock'):
            return
        if self.isVisible() and not self.rowCount() and self.window().property('motion'):
            self.clock.start()
        else:
            self.clock.stop()
            self.phase=0.
        self.viewport().update()

    def showEvent(self,event):
        super().showEvent(event)
        self.sync_zone()

    def hideEvent(self,event):
        super().hideEvent(event)
        if hasattr(self,'clock'):
            self.clock.stop()

    def advance(self):
        self.phase=(self.phase+.006)%1
        area=self.viewport().rect()
        self.viewport().update(area.center().x()-66,area.center().y()-92,132,132)

    def paint_zone(self,p,r):
        p.save()
        p.setRenderHint(QPainter.Antialiasing)
        p.setPen(QPen(QColor('#d9ddce'),1,Qt.DashLine))
        p.drawRoundedRect(QRectF(r).adjusted(16,16,-16,-16),8,8)
        p.translate(r.center().x(),r.center().y()-27)
        p.setPen(Qt.NoPen)
        p.setBrush(QColor('#edf3e9'))
        p.drawEllipse(QPointF(),36,36)
        p.setBrush(Qt.NoBrush)
        p.setPen(QPen(QColor('#a5b8a6'),.8))
        p.drawEllipse(QPointF(),41,41)
        for n in range(2):
            p.setPen(QPen(QColor('#c5ac7c'),1.1))
            p.drawArc(QRectF(-47,-47,94,94),int((self.phase*360+n*180)*16),96*16)
        for i in range(4):
            p.rotate(90)
            p.setBrush(QColor('#b0563e'))
            p.setPen(Qt.NoPen)
            p.drawPolygon(QPolygonF([QPointF(0,47),QPointF(3,51),QPointF(0,55),QPointF(-3,51)]))
        dy=round(2.8*sin(4*pi*self.phase))
        icon('upload','#2b685a',34).paint(p,-17,dy-17,34,34)
        p.restore()
        p.setPen(QColor('#264e43'))
        f=QFont('KaiTi')
        f.setBold(True)
        f.setPixelSize(19)
        p.setFont(f)
        p.drawText(r.translated(0,54),Qt.AlignCenter,'将文件或文件夹拖到此处')
        p.setFont(self.font())
        p.setPen(QColor('#738176'))
        p.drawText(r.translated(0,83),Qt.AlignCenter,'支持本地文件、EVTX、XML 和 JSONL 日志')

    def paintEvent(self,event):
        super().paintEvent(event)
        if self.rowCount() or not self.prompt:
            return
        p=QPainter(self.viewport())
        r=self.viewport().rect()
        if hasattr(self,'clock') and r.height()>250:
            self.paint_zone(p,r)
            return
        if r.height()>92:
            size=38
            icon(self.symbol,'#86a093',size).paint(p,(r.width()-size)//2,r.height()//2-37,size,size)
            r.translate(0,22)
        p.setPen(QColor('#6c7e73'))
        p.drawText(r,Qt.AlignCenter,self.prompt)
