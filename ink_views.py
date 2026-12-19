"""Small visual components for MalScope's task views."""
from math import sin,cos,pi

from PySide6.QtWidgets import (QWidget,QPlainTextEdit,QTextEdit,QPushButton,
                               QHBoxLayout,QVBoxLayout,QLabel,QStyle)
from PySide6.QtCore import Qt,QPointF,QRectF,QSize,QTimer,QMargins,QRect
from PySide6.QtGui import (QPainter,QColor,QPen,QPainterPath,QFont,QTextFormat,
                           QTextCursor,QPolygonF,QLinearGradient)
from ink_theme import animate
from ink_icons import icon


class Plum(QWidget):
    """A small flowering branch that disappears on narrow layouts."""
    def __init__(self):
        super().__init__()
        self.setMinimumWidth(0)
        self.setMaximumWidth(235)
        self.setFixedHeight(54)
        self.setAttribute(Qt.WA_TransparentForMouseEvents)

    def sizeHint(self):
        return QSize(235,54)

    def paintEvent(self,event):
        if self.width()<155:
            return
        p=QPainter(self)
        p.setRenderHint(QPainter.Antialiasing)
        p.translate(self.width()-234,0)
        p.setPen(Qt.NoPen)
        p.setBrush(QColor('#cab484'))
        # Tapered branch in two strokes.
        path=QPainterPath(QPointF(229,45))
        path.quadTo(187,37,162,27)
        path.lineTo(126,24)
        path.lineTo(99,15)
        path.lineTo(71,16)
        path.lineTo(42,10)
        path.lineTo(75,15)
        path.lineTo(101,13)
        path.lineTo(128,22)
        path.lineTo(164,24)
        path.quadTo(196,35,230,39)
        path.closeSubpath()
        p.fillPath(path,QColor(56,88,76,137))
        for pts in ([(163,25),(128,32),(112,43),(76,45)],[(128,32),(107,34),(97,30)],
                    [(190,34),(187,21),(165,8),(145,7)],[(187,21),(182,6)],
                    [(98,14),(82,5),(55,6)],[(76,15),(58,23),(21,20)]):
            for i,(a,b) in enumerate(zip(pts,pts[1:])):
                p.setPen(QPen(QColor(57,88,72,128),2-i*.7,Qt.SolidLine,Qt.RoundCap))
                p.drawLine(QPointF(*a),QPointF(*b))
        p.setPen(Qt.NoPen)
        for index,(x,y,r) in enumerate([(167,10,5),(149,6,2),(181,9,3),(130,31,6),
                  (103,35,4),(75,15,5.6),(54,23,3.5),(91,9,2.6),(39,10,2),(113,43,3)]):
            for k in range(5):
                a=k*2*pi/5+index
                p.setBrush(QColor(171,62,43,110+(index+k)%4*21))
                p.drawEllipse(QPointF(x+cos(a)*r*.62,y+sin(a)*r*.62),r*.48,r*.5)
            p.setBrush(QColor('#edcd84'))
            p.drawEllipse(QPointF(x,y),r*.25,r*.25)


class Editor(QPlainTextEdit):
    """Number the logical source lines, including when a long line wraps."""
    def __init__(self):
        super().__init__()
        self.gutter=Gutter(self)
        self.setTabStopDistance(32)
        self.blockCountChanged.connect(self.update_margin)
        self.updateRequest.connect(self.scroll_margin)
        self.cursorPositionChanged.connect(self.mark_line)
        self.update_margin()
        self.mark_line()

    def update_margin(self):
        self.width_hint=22+self.fontMetrics().horizontalAdvance('9')*max(2,len(str(self.blockCount())))
        self.setViewportMargins(self.width_hint,0,0,0)
        self.gutter.setGeometry(1,self.viewport().y(),self.width_hint,self.viewport().height())
        self.gutter.update()

    def resizeEvent(self,event):
        super().resizeEvent(event)
        self.update_margin()

    def scroll_margin(self,rect,dy):
        if dy:
            self.gutter.scroll(0,dy)
        else:
            self.gutter.update(0,rect.y(),self.width_hint,rect.height())

    def mark_line(self):
        sel=QTextEdit.ExtraSelection()
        sel.format.setProperty(QTextFormat.FullWidthSelection,True)
        sel.format.setBackground(QColor('#eff3e9'))
        sel.cursor=self.textCursor()
        sel.cursor.clearSelection()
        self.setExtraSelections([sel])
        self.gutter.update()


class Gutter(QWidget):
    def paintEvent(self,event):
        e=self.parent()
        p=QPainter(self)
        p.fillRect(self.rect(),QColor('#f3f3ea'))
        block=e.firstVisibleBlock()
        active=e.textCursor().blockNumber()
        while block.isValid():
            y=int(e.blockBoundingGeometry(block).translated(e.contentOffset()).top())
            if y>self.height():
                break
            p.setPen(QColor('#ac4934' if block.blockNumber()==active else '#7d8c7e'))
            p.drawText(0,y,self.width()-7,e.fontMetrics().height(),Qt.AlignRight|Qt.AlignVCenter,str(block.blockNumber()+1))
            block=block.next()


class SummaryTile(QPushButton):
    """Quick filter with a painted roundel and count."""
    def __init__(self,title,symbol,color,action):
        super().__init__()
        self.title=title
        self.glyph=icon(symbol,color,23)
        self.fg=QColor(color)
        self.value='0'
        self.setCursor(Qt.PointingHandCursor)
        self.setCheckable(True)
        self.setMinimumHeight(52)
        self.setMaximumHeight(68)
        self.setObjectName('summaryTile')
        self.setStyleSheet('min-height:54px;padding:0;')
        self.clicked.connect(lambda:action())
        self.set_value('0')

    def set_value(self,value):
        self.value=str(value)
        self.setAccessibleName(f'{self.title} {self.value}')
        self.update()

    def paintEvent(self,event):
        p=QPainter(self)
        p.setRenderHint(QPainter.Antialiasing)
        active=self.isChecked() or self.hasFocus()
        shade=QColor(self.fg)
        shade.setAlpha(14 if active else 7)
        r=QRectF(self.rect()).adjusted(1,1,-1,-1)
        p.setBrush(QColor('#fffef9'))
        p.setPen(QPen(self.fg if active else QColor('#dadfd1'),1))
        p.drawRoundedRect(r,7,7)
        p.setPen(Qt.NoPen)
        if active or self.underMouse():
            p.setBrush(shade)
            p.drawRoundedRect(r,7,7)
        mid=self.height()//2
        self.glyph.paint(p,15,mid-11,22,22)
        p.setPen(QColor('#35564b'))
        p.drawText(self.rect().adjusted(45,0,0,0),Qt.AlignVCenter|Qt.AlignLeft,self.title)
        f=QFont('Georgia')
        f.setPixelSize(23 if len(self.value)<6 else 18)
        p.setFont(f)
        p.setPen(self.fg)
        p.drawText(self.rect().adjusted(0,0,-15,0),Qt.AlignVCenter|Qt.AlignRight,self.value)


class ScrollGauge(QWidget):
    """Brush-coloured comparison strips on top of the exact metric values."""
    def __init__(self):
        super().__init__()
        self.values=[]
        self.setMinimumHeight(58)
        self.setMaximumHeight(74)
        self.amount=1.
        self.anim=animate(self,580,0,1,self.frame)

    def set_rows(self,stats):
        self.values=stats
        self.play()
        self.update()

    def frame(self,v):
        self.amount=v
        self.update()

    def play(self):
        self.anim.stop()
        if self.window().property('motion') and self.isVisible():
            self.amount=0
            self.anim.start()
        else:
            self.amount=1
            self.update()

    def showEvent(self,event):
        super().showEvent(event)
        self.play()

    def paintEvent(self,event):
        if not self.values:
            return
        p=QPainter(self)
        p.setRenderHint(QPainter.Antialiasing)
        r=QRectF(self.rect()).adjusted(.5,.5,-.5,-.5)
        p.setBrush(QColor('#fffef9'))
        p.setPen(QColor('#deded1'))
        p.drawRoundedRect(r,8,8)
        width=self.width()/4
        for i,(name,v,color) in enumerate(zip(('检出率','误报率','精确率','F1'),self.values[-1][5:9],('#206658','#ad4935','#347676','#966d33'))):
            x=i*width
            if i:
                p.setPen(QColor('#e7e5d9'))
                p.drawLine(QPointF(x,11),QPointF(x,self.height()-11))
            p.setPen(QColor('#506555'))
            p.setFont(self.font())
            p.drawText(QRectF(x+16,4,width-32,self.height()-22),Qt.AlignVCenter|Qt.AlignLeft,name)
            f=QFont('Georgia')
            f.setPixelSize(19)
            p.setFont(f)
            p.setPen(QColor(color))
            p.drawText(QRectF(x+16,4,width-32,self.height()-22),Qt.AlignVCenter|Qt.AlignRight,v)
            p.setPen(Qt.NoPen)
            p.setBrush(QColor('#eceee5'))
            p.drawRoundedRect(QRectF(x+16,self.height()-15,width-32,5),2.5,2.5)
            if v.endswith('%'):
                p.setBrush(QColor(color))
                p.drawRoundedRect(QRectF(x+16,self.height()-15,(width-32)*float(v[:-1])*.01*self.amount,5),2.5,2.5)
