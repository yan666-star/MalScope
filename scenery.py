"""A hand-composed ink landscape for the overview, rendered entirely by Qt."""
from functools import lru_cache
from math import cos, sin, pi
from random import Random

from PySide6.QtCore import QPointF, QRectF, Qt, QTimer, QElapsedTimer
from PySide6.QtGui import (
    QColor, QLinearGradient, QPainter, QPainterPath, QPen, QPixmap, QPolygonF,
)
from PySide6.QtWidgets import QWidget


def _ink(hex_rgb, opacity=255):
    c = QColor(hex_rgb)
    c.setAlpha(int(opacity))
    return c


def _stroke(p, color, width, points):
    p.setPen(QPen(color, width, Qt.SolidLine, Qt.RoundCap, Qt.RoundJoin))
    p.setBrush(Qt.NoBrush)
    p.drawPolyline(QPolygonF([QPointF(x, y) for x, y in points]))


def _wash(p, color, points):
    p.setPen(Qt.NoPen)
    p.setBrush(color)
    p.drawPolygon(QPolygonF([QPointF(x, y) for x, y in points]))


def _ridge(p, rng, edges, base, color, opacity, depth):
    """Splinter the skyline, then pull broken strokes down the rock face."""
    contour = []

    def split(x, y, xx, yy):
        if xx - x < 2:
            contour.append((x, y))
            return
        span = min(22, xx - x + abs(yy - y) * .6)
        mx = (x + xx) / 2
        my = (y + yy) / 2 + rng.uniform(-1, 1) * span**.74 * depth
        split(x, y, mx, my)
        split(mx, my, xx, yy)

    for a, b in zip(edges, edges[1:]):
        split(*a, *b)
    contour.append(edges[-1])
    top = min(y for x, y in contour)
    gradient = QLinearGradient(0, top, 0, base)
    for pos, alpha in [(0, 1), (.36, .86), (.64, .54), (.88, .16), (1, 0)]:
        gradient.setColorAt(pos, _ink(color, opacity * alpha))
    _wash(p, gradient, contour + [(edges[-1][0], base), (edges[0][0], base)])

    # Textural brush marks are denser and longer on slopes facing the shade.
    for i in range(2, len(contour)-2):
        x, y = contour[i]
        fade = max(0, min(1, (base-y)/(base-top)))**.85
        dark = contour[i-2][1] > contour[i+2][1]
        length = (base-y)*rng.uniform(.25, .95 if dark else .43)
        lean = length*rng.uniform(-.75, -.18)
        if fade > .1 and rng.random() < .72:
            alpha = opacity*fade*rng.uniform(.06, .35)
            _wash(p, _ink(color, alpha), [
                (x, y), (x+lean*.4, y+length*.24),
                (x+lean*.56+1, y+length*.39), (x+lean, y+length),
                (x+lean*.39+4, y+length*.35), (x+2, y+2)])
        if depth >= .45 and rng.random() < .48:
            for j in range(3):
                delta = rng.uniform(0, .68)
                a, b = x+lean*delta, y+length*delta
                _stroke(p, _ink(color, opacity*fade*rng.uniform(.1, .4)),
                        rng.uniform(.4, 1.3), [(a, b), (a+lean*.15-.6, b+length*.13)])
            for j in range(rng.randrange(6)):
                cx, cy = x+rng.uniform(-2, 3), y+rng.uniform(-2.2, 5)
                _stroke(p, _ink(color, opacity*fade*.65), rng.uniform(.4, 1.7),
                        [(cx, cy), (cx+rng.uniform(.3, 2.1), cy-.5)])


def _pine(p, rng, x, y, scale):
    """Wind-shaped trunk and tiered masses of pine needles."""
    p.save()
    p.translate(x, y)
    p.scale(scale, scale)
    dark = _ink('#193f3d', 238)
    _wash(p, dark, [(-4, 2), (-1, -11), (-4, -27), (-2, -39), (-10, -52),
                    (-4, -63), (-9, -74), (-2, -63), (-6, -52), (1, -40),
                    (-1, -27), (3, -11), (2, 2)])
    for branch, tip in [
        ([(-2, -29), (-13, -36), (-25, -35)], (-37, -42)),
        ([(-1, -35), (9, -39), (19, -38)], (30, -46)),
        ([(-2, -40), (-11, -42)], (-19, -50)),
        ([(-7, -52), (5, -57)], (17, -56)),
        ([(-5, -54), (-16, -59)], (-26, -59)),
        ([(-5, -64), (0, -64)], (4, -69)),
        ([(-6, -65)], (-10, -76)),
    ]:
        _stroke(p, dark, 1.65, branch + [tip])
        tx, ty = tip
        for j in range(6):
            dx, dy = rng.uniform(-11, 11), rng.uniform(-3, 1)
            cx, cy = tx+dx, ty+dy+abs(dx)*.2
            _stroke(p, dark, .8, [branch[-1], (cx, cy)])
            _wash(p, _ink('#214a43', rng.randrange(80, 174)),
                  [(cx-7, cy+.6), (cx-3, cy-4), (cx+1, cy-5),
                   (cx+5, cy-3), (cx+9, cy), (cx+3, cy+1.5)])
            for k in range(9):
                angle = rng.uniform(.12, 3.04)
                _stroke(p, _ink('#123c39', rng.randrange(102, 210)),
                        rng.uniform(.5, 1.3), [(cx, cy+1),
                        (cx+cos(angle)*rng.uniform(5, 10), cy-sin(angle)*rng.uniform(3, 7))])
    p.restore()


def _pavilion(p):
    p.save()
    p.translate(763, 106)
    ink = _ink('#345554')
    for x in (-11, -6, 6, 11):
        _stroke(p, ink, 1.25, [(x, 0), (x, -12)])
    _stroke(p, ink, 1.1, [(-14, -10), (14, -10)])
    _stroke(p, ink, 1.1, [(-14, -3), (14, -3)])
    _stroke(p, ink, 1.1, [(0, -17), (0, -25)])
    _wash(p, ink, [(-20, -16), (-15, -14), (-9, -15), (-3, -19), (0, -23),
                   (3, -19), (9, -15), (15, -14), (20, -16), (15, -11), (-15, -11)])
    _stroke(p, _ink('#f5eedb', 143), .6, [(-9, -13), (0, -20), (9, -13)])
    _stroke(p, ink, 2.1, [(-14, 0), (14, 0)])
    p.restore()


@lru_cache(maxsize=1)
def _sun():
    """The seal-red sun keeps its circular outline when the banner resizes."""
    rng = Random(1327)
    layer = QPixmap(260, 96)
    layer.fill(Qt.transparent)
    p = QPainter(layer)
    p.setRenderHint(QPainter.Antialiasing)
    p.scale(2, 2)
    p.translate(-564, -28)
    p.setPen(Qt.NoPen)
    p.setBrush(_ink('#c84e35', 225))
    p.drawEllipse(QPointF(629, 52), 21, 21)
    for i in range(420):
        dx, dy = rng.uniform(-21, 21), rng.uniform(-21, 21)
        if dx*dx+dy*dy < 435:
            p.setBrush(_ink('#ffe3a8', rng.randrange(14, 55)))
            p.drawEllipse(QPointF(629+dx, 52+dy), rng.uniform(.25, 1.15), .38)
    # Fine horizontal cloud breaks cut across the bottom of the sun.
    for x, y, w in [(588, 63, 63), (610, 65, 80), (633, 53, 49)]:
        _wash(p, _ink('#faf5e7', 148), [(x, y), (x+w*.32, y-1), (x+w, y),
                                       (x+w*.58, y+1.8)])
    p.end()
    return layer


@lru_cache(maxsize=1)
def _painting():
    """Keep the stationary brushwork on one high-resolution transparent layer."""
    rng = Random(1327)
    layer = QPixmap(1320, 340)
    layer.fill(Qt.transparent)
    p = QPainter(layer)
    p.setRenderHint(QPainter.Antialiasing)
    p.scale(2, 2)
    p.translate(-340, 0)
    _ridge(p, rng, [(355,134),(448,95),(485,89),(529,69),(569,96),(617,83),
                    (656,66),(699,77),(758,53),(825,40),(920,30),(1000,57)],
           142, '#82a49d', 88, .42)
    _ridge(p, rng, [(387,131),(458,114),(494,106),(535,91),(580,98),(638,118),
                    (695,89),(736,82),(811,54),(859,80),(979,55),(1000,57)],
           135, '#71958e', 130, .47)
    _ridge(p, rng, [(585,124),(672,102),(723,75),(745,62),(778,70),(799,47),
                    (820,38),(837,19),(850,26),(867,56),(886,47),(917,78),
                    (956,53),(1000,69)], 134, '#51807c', 168, .55)
    _ridge(p, rng, [(754,125),(810,97),(832,74),(858,58),(867,38),(888,50),
                    (907,73),(920,68),(945,93),(1000,68)],
           140, '#3b6865', 161, .58)
    _ridge(p, rng, [(360,158),(425,129),(471,113),(506,108),(537,121),
                    (572,125),(598,138),(641,143)],
           157, '#487771', 137, .46)
    _pavilion(p)
    _ridge(p, rng, [(645,145),(672,136),(709,125),(732,111),(750,106),
                    (772,106),(788,99),(803,87),(826,101),(839,95),
                    (865,125),(916,119),(1000,128)], 150, '#275956', 181, .5)
    for x, y, s in [(718, 124, .23), (735, 116, .21), (740, 113, .32),
                    (785, 103, .19), (791, 102, .32), (802, 95, .23)]:
        _pine(p, rng, x, y, s)
    # River ripples and a single skiff.
    for i in range(108):
        x = rng.uniform(426, 883)
        y = rng.uniform(136, 169)
        w = rng.uniform(3, 65)
        _wash(p, _ink('#436f6d', rng.randrange(14, 63)),
              [(x, y), (x+w*.4, y-.45), (x+w, y), (x+w*.67, y+.4)])
    _wash(p, _ink('#214846'), [(609,146),(616,148),(631,148),(641,145),
                               (635,150),(614,150)])
    _stroke(p, _ink('#214846'), 1.08, [(622,142),(632,153)])
    _wash(p, _ink('#2c4640'), [(619,148),(621,140),(622,140),(624,148)])
    _wash(p, _ink('#2c4640'), [(618,141),(622,138),(625,141)])
    _ridge(p, rng, [(747,180),(800,151),(846,144),(873,128),(890,117),
                    (917,103),(949,110),(985,85),(1000,85)],
           221, '#224f4b', 234, .55)
    for x, y, s in [(858,150,.35),(885,130,.52),(916,111,.63),(991,101,.75),
                    (963,117,1.0)]:
        _pine(p, rng, x, y, s)
    fade = QLinearGradient(355, 0, 565, 0)
    fade.setColorAt(0, _ink('#ffffff', 0))
    fade.setColorAt(1, _ink('#ffffff'))
    p.setCompositionMode(QPainter.CompositionMode_DestinationIn)
    p.fillRect(QRectF(340, 0, 660, 170), fade)
    p.end()
    return layer


class Landscape(QWidget):
    """A transparent, click-through banner. The left 38% is reserved for type."""
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setAttribute(Qt.WA_TransparentForMouseEvents)
        self._clock = QElapsedTimer()
        self._clock.start()
        self._motion = True
        self._timer = QTimer(self)
        self._timer.setInterval(40)
        self._timer.timeout.connect(self._frame)

    def _frame(self):
        # Update only the patch of sky containing the moving flock.
        self.update(int(self.width()*.45), int(self.height()*.06),
                    int(self.width()*.17), int(self.height()*.34))

    def set_motion(self, enabled):
        self._motion = bool(enabled)
        if self._motion and self.isVisible():
            self._timer.start()
        else:
            self._timer.stop()
        self.update()

    def showEvent(self, event):
        super().showEvent(event)
        self.set_motion(self._motion)

    def hideEvent(self, event):
        self._timer.stop()
        super().hideEvent(event)

    def paintEvent(self, event):
        p = QPainter(self)
        p.setRenderHints(QPainter.Antialiasing | QPainter.SmoothPixmapTransform)
        clip = QPainterPath()
        clip.addRoundedRect(QRectF(self.rect()), 12, 12)
        p.setClipPath(clip)
        sun = _sun()
        radius = min(self.width()/1000, self.height()/170)
        target = QRectF(0, 0, 130*radius, 48*radius)
        target.moveCenter(QPointF(self.width()*.629, self.height()*52/170))
        p.drawPixmap(target, sun, QRectF(sun.rect()))
        p.scale(self.width()/1000, self.height()/170)
        art = _painting()
        p.drawPixmap(QRectF(340, 0, 660, 170), art, QRectF(art.rect()))
        t = self._clock.elapsed()/1000 if self._motion else 0
        drift = sin(t*.28)*24
        for i, (x, y, s) in enumerate([(500, 41, .72), (526, 32, 1),
                                        (549, 44, .78), (565, 50, .57)]):
            p.save()
            p.translate(x+drift, y+sin(t*.65+i)*3)
            p.scale(s, s)
            flap = sin(2*pi*t*.56 + i*1.8)*2.9
            bird = QPainterPath()
            bird.moveTo(-9, -3-flap)
            bird.quadTo(-4, -4.5-flap, 0, -1)
            bird.quadTo(3, -6-flap, 9, -6-flap)
            bird.quadTo(3, -4-flap, 0, 1.5)
            bird.quadTo(-4, -3-flap, -9, -3-flap)
            p.fillPath(bird, _ink('#304b46', 213))
            p.restore()
        p.end()
