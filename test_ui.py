"""Headless integration check. Run separately with python test_ui.py."""
import os
import tempfile
import sys
from pathlib import Path
from time import monotonic
from PySide6.QtGui import QFontDatabase
import main
from main import QApplication,Window,STYLE,core,QTimer


def smoke():
    app=QApplication([])
    for file in ('msyh.ttc','msyhbd.ttc','segoeui.ttf','segoeuib.ttf','consola.ttf','simkai.ttf','georgia.ttf','georgiab.ttf','simsun.ttc'):
        QFontDatabase.addApplicationFont('C:/Windows/Fonts/'+file)
    app.setStyle('Fusion')
    app.setStyleSheet(STYLE)
    core.init()
    w=Window()
    w.resize(1330,840)
    w.show()
    app.processEvents()
    if Path('.work').exists():
        w.grab().save('.work/empty.png')
    assert w.property('motion')
    w.go(3)
    assert w.veil.isVisible()
    w.go(6)
    w.go(0)
    w.motion_button.click()
    assert not w.property('motion')
    w.demo()
    start=monotonic()
    while w.running and monotonic()-start<35:
        app.processEvents()
    assert len(w.data)==4 and not w.running
    for i in range(7):
        w.go(i)
        app.processEvents()
        if Path('.work').exists():
            w.grab().save(f'.work/page{i}.png')
    w.go(2)
    w.quick['命中'].click()
    assert len(w.visible)==2
    w.quick['全部结果'].click()
    assert len(w.visible)==4
    for i in range(4):
        w.out.selectRow(i)
        QTimer.singleShot(80,lambda:app.activeModalWidget().accept())
        w.inspect()
    w.go(3)
    w.chapter.setCurrentIndex(1)
    assert sum(not w.matrix.isRowHidden(i) for i in range(w.matrix.rowCount()))==5
    w.chapter.setCurrentIndex(0)
    w.go(4)
    assert w.check_rule()
    w.save_rule()
    w.go(5)
    w.cont.selectRow(0)
    w.simulate()
    assert w.off
    w.reset_sim()
    w.go(0)
    w.add_logs()
    assert len(w.pending)==5
    w.clear()
    w.resize(1000,635)
    for i in range(7):
        w.go(i)
        app.processEvents()
        if Path('.work').is_dir():
            w.grab().save(f'.work/compact{i}.png')
    print('Compact window', w.width(),w.height(),w.minimumSizeHint())
    w.motion_button.click()
    assert w.property('motion')
    w.close()
    print('GUI smoke OK')


if __name__=='__main__':
    with tempfile.TemporaryDirectory() as t:
        os.environ['QT_QPA_PLATFORM']='offscreen'
        os.environ['MALSCOPE_HOME']=t
        core.HOME=Path(t)
        smoke()
