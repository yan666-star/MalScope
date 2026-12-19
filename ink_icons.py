"""Small, font-independent ink pictograms for MalScope.

All icons share a 24-unit drawing grid. The seal has its own 64-unit grid so
the fillets and breaks in the impression remain visible at window-icon sizes.
"""

from functools import lru_cache

from PySide6.QtCore import QPointF, QRectF, Qt
from PySide6.QtGui import QColor, QIcon, QPainter, QPainterPath, QPen, QPixmap


def _draw(painter: QPainter, name: str) -> None:
    """Render one glyph in the painter's current ink and coordinate system."""
    ink = painter.pen().color()

    def stroke(start, *segments, fill=False):
        path = QPainterPath(QPointF(*start))
        for segment in segments:
            if len(segment) == 2:
                path.lineTo(*segment)
            elif len(segment) == 4:
                path.quadTo(*segment)
            else:
                path.cubicTo(*segment)
        if fill:
            painter.fillPath(path, ink)
        else:
            painter.drawPath(path)

    def ring(cx, cy, radius):
        painter.drawEllipse(QPointF(cx, cy), radius, radius)

    def rect(x, y, width, height, radius=1.25):
        painter.drawRoundedRect(QRectF(x, y, width, height), radius, radius)

    if name == 'home':
        # The central finial, sweeping tiled roof and upturned eaves are one
        # silhouette, separate from the three bays and the stone foundation.
        stroke((12, 2), (12, 4))
        stroke((2, 8), (5.5, 8.3, 9.5, 6.4, 12, 3.8),
               (14.5, 6.4, 18.5, 8.3, 22, 8), (20, 11),
               (4, 11), (2, 8))
        for x in (6, 10, 14, 18):
            stroke((x, 11), (x, 18))
        stroke((4.5, 18), (19.5, 18))
        stroke((3, 21), (21, 21))
    elif name == 'scan':
        stroke((3, 8), (3, 5), (3, 3, 5, 3), (8, 3))
        stroke((16, 3), (19, 3), (21, 3, 21, 5), (21, 8))
        stroke((21, 16), (21, 19), (21, 21, 19, 21), (16, 21))
        stroke((8, 21), (5, 21), (3, 21, 3, 19), (3, 16))
        stroke((2, 12), (22, 12))
        stroke((8, 8), (16, 8))
        stroke((8, 16), (16, 16))
    elif name == 'results':
        stroke((10, 21), (5, 21), (3, 21, 3, 19), (3, 5),
               (3, 3, 5, 3), (16, 3), (18, 3, 18, 5), (18, 7))
        stroke((7, 7), (13, 7))
        stroke((7, 11), (9, 11))
        ring(15, 14, 4.8)
        stroke((18.4, 17.4), (22, 21))
    elif name == 'course':
        stroke((12, 6), (8.8, 4.1, 6, 4, 2.5, 4.7), (2.5, 18.3),
               (6, 17.6, 8.8, 17.7, 12, 19.6),
               (15.2, 17.7, 18, 17.6, 21.5, 18.3), (21.5, 4.7),
               (18, 4, 15.2, 4.1, 12, 6), (12, 19.6))
        stroke((6, 8), (6, 14))
        stroke((18, 8), (18, 14))
    elif name == 'rules':
        stroke((6, 3), (18, 3), (21, 3, 21, 6), (21, 8), (16, 8))
        stroke((18, 3), (16, 3, 16, 6), (16, 18), (16, 21, 13, 21),
               (6, 21), (3, 21, 3, 18), (3, 16), (12, 16),
               (12, 19, 12, 21, 14, 21))
        stroke((5.5, 16), (5.5, 5.5), (5.5, 3, 7, 3))
        stroke((9, 7.5), (12.5, 7.5))
        stroke((9, 11.5), (12.5, 11.5))
    elif name == 'stats':
        stroke((2, 21), (22, 21))
        for x, y in ((5, 12), (12, 4), (19, 8)):
            stroke((x - 1.8, 17), (x - 1.8, y), (x + 1.8, y), (x + 1.8, 17))
    elif name == 'history':
        stroke((2.5, 4), (2.5, 9.5), (8, 9.5))
        stroke((2.8, 9), (4.8, 3.6, 10.5, 1.5, 15.2, 3.2),
               (21.3, 5.1, 23.4, 12.4, 19.9, 17.4),
               (16.1, 23, 6.5, 22.7, 3.3, 15))
        stroke((12, 7), (12, 12.4), (15.5, 14.5))
    elif name == 'plus':
        stroke((12, 4), (12, 20))
        stroke((4, 12), (20, 12))
    elif name == 'folder':
        stroke((4, 5), (9, 5), (11.5, 7.5), (20, 7.5), (22, 7.5, 22, 9.5),
               (22, 17), (22, 19, 20, 19), (4, 19), (2, 19, 2, 17),
               (2, 7), (2, 5, 4, 5))
        stroke((2, 10.5), (22, 10.5))
    elif name == 'file':
        stroke((13.5, 2.5), (19, 8), (19, 19.5), (19, 21.5, 17, 21.5),
               (7, 21.5), (5, 21.5, 5, 19.5), (5, 4.5),
               (5, 2.5, 7, 2.5), (13.5, 2.5), (13.5, 8), (19, 8))
        stroke((9, 12), (15, 12))
        stroke((9, 16), (13, 16))
    elif name in ('upload', 'export'):
        stroke((3, 14), (3, 18), (3, 20, 5, 20), (19, 20),
               (21, 20, 21, 18), (21, 14))
        if name == 'upload':
            stroke((6.5, 9), (12, 3.5), (17.5, 9))
            stroke((12, 3.5), (12, 15))
        else:
            stroke((6.5, 10), (12, 15.5), (17.5, 10))
            stroke((12, 3), (12, 15.5))
    elif name == 'play':
        stroke((6, 4), (6, 2.9, 7.3, 3.6), (20, 11.3), (21.2, 12, 20, 12.7),
               (7.3, 20.4), (6, 21.1, 6, 20), (6, 4), fill=True)
    elif name == 'check':
        stroke((4, 12), (9.5, 17.5), (20, 6.5))
    elif name == 'shield':
        stroke((12, 2), (16.1, 4.6, 21, 5.5), (20.6, 11),
               (20.4, 16.8, 16.5, 20, 12, 22),
               (7.5, 20, 3.6, 16.8, 3.4, 11), (3, 5.5),
               (7.9, 4.6, 12, 2))
        stroke((8, 11.6), (11, 14.6), (16.2, 9))
    elif name == 'close':
        stroke((5, 5), (19, 19))
        stroke((5, 19), (19, 5))
    elif name == 'trash':
        stroke((3, 6), (21, 6))
        stroke((9, 6), (9, 3), (15, 3), (15, 6))
        stroke((5, 6), (6.5, 20), (6.6, 21, 8, 21), (16, 21),
               (17.4, 21, 17.5, 20), (19, 6))
        stroke((10, 10), (10, 17))
        stroke((14, 10), (14, 17))
    elif name == 'refresh':
        stroke((3, 9), (5, 1.7, 15, 0.2, 21, 8))
        stroke((21, 3), (21, 8.5), (15.5, 8.5))
        stroke((21, 15), (19, 22.3, 9, 23.8, 3, 16))
        stroke((3, 21), (3, 15.5), (8.5, 15.5))
    elif name == 'search':
        ring(10.5, 10.5, 7.5)
        stroke((16, 16), (21, 21))
    elif name == 'pause':
        rect(5.5, 5, 4, 14, 0.75)
        rect(14.5, 5, 4, 14, 0.75)
    elif name == 'motion':
        # Three curls based on the outline of a ruyi cloud.
        stroke((3, 8), (10, 8), (14, 8, 14, 2.5, 10.5, 2.5),
               (9, 2.5, 8, 3.2, 8, 4.5))
        stroke((2, 12), (18, 12), (23.5, 12, 23, 5, 19, 5),
               (17, 5, 16, 6, 16, 7.5))
        stroke((5, 16), (14, 16), (18.5, 16, 18.5, 21.5, 15, 21.5),
               (13.5, 21.5, 12.5, 20.8, 12.5, 19.5))
    elif name == 'info':
        ring(12, 12, 9.5)
        stroke((12, 7), (12, 7.5))
        stroke((11, 11), (12, 11), (12, 17))
    elif name in ('arrow', 'back'):
        if name == 'back':
            painter.translate(24, 0)
            painter.scale(-1, 1)
        stroke((3, 12), (20, 12))
        stroke((14, 5.5), (20.5, 12), (14, 18.5))
    elif name == 'down':
        stroke((5, 9), (12, 16), (19, 9))
    elif name == 'stop':
        rect(5, 5, 14, 14, 1.75)
    elif name == 'eye':
        stroke((2, 12), (6.6, 3, 17.4, 3, 22, 12), (17.4, 21, 6.6, 21, 2, 12))
        ring(12, 12, 3.5)
    elif name == 'edit':
        stroke((4, 15), (15.5, 3.5), (16.8, 2.2, 18, 3.4), (20.5, 5.9),
               (21.7, 7.1, 20.5, 8.3), (9, 19.8), (3, 21), (4, 15))
        stroke((13.5, 5.5), (18.5, 10.3))
        stroke((13, 21), (21, 21))
    elif name == 'save':
        stroke((3, 4.5), (3, 3, 4.5, 3), (16, 3), (21, 8), (21, 19.5),
               (21, 21, 19.5, 21), (4.5, 21), (3, 21, 3, 19.5), (3, 4.5))
        stroke((7, 3), (7, 8.5), (15, 8.5), (15, 3))
        stroke((7, 21), (7, 13), (17, 13), (17, 21))
    elif name == 'archive':
        rect(2, 4, 20, 4.5)
        stroke((4, 8.5), (4, 18), (4, 20, 6, 20), (18, 20),
               (20, 20, 20, 18), (20, 8.5))
        stroke((9.5, 13), (14.5, 13))
    else:
        raise ValueError(f'Unknown icon {name!r}')


@lru_cache(maxsize=192)
def _icon(name: str, color: str, size: int) -> QIcon:
    result = QIcon()
    for scale in (1, 1.25, 1.5, 2, 3):
        n = max(1, round(size * scale))
        pix = QPixmap(n, n)
        pix.fill(Qt.transparent)
        with QPainter(pix) as p:
            p.setRenderHint(QPainter.Antialiasing)
            p.scale(n / 24, n / 24)
            width = 2.0 if size < 18 else 1.7
            p.setPen(QPen(QColor(color), width, Qt.SolidLine, Qt.RoundCap, Qt.RoundJoin))
            _draw(p, name)
        pix.setDevicePixelRatio(n / size)
        result.addPixmap(pix)
    return result


def icon(name: str, color: str = '#214945', size: int = 24) -> QIcon:
    """Return an implicit-shared copy, so consumers can add hover states."""
    return QIcon(_icon(name, QColor(color).name(QColor.HexArgb), max(1, int(size))))


def seal(size: int = 64) -> QPixmap:
    """Cinnabar seal of peaks and a river, drawn without any font dependency."""
    n = max(1, int(size))
    pix = QPixmap(n, n)
    pix.fill(Qt.transparent)
    with QPainter(pix) as p:
        p.setRenderHint(QPainter.Antialiasing)
        p.scale(n / 64, n / 64)
        p.setPen(Qt.NoPen)
        pigment = QColor('#b64530')
        paper = QColor('#fff8e6')
        p.setBrush(pigment)
        p.drawRoundedRect(QRectF(1, 1, 62, 62), 6, 6)
        p.setBrush(Qt.NoBrush)
        if n >= 26:
            p.setPen(QPen(paper, 1.8, Qt.SolidLine, Qt.RoundCap, Qt.RoundJoin))
            p.drawRoundedRect(QRectF(5.5, 5.5, 53, 53), 3, 3)
        p.setPen(QPen(paper, 3.5 if n >= 26 else 4.6, Qt.SolidLine, Qt.RoundCap, Qt.RoundJoin))
        path = QPainterPath()
        # Mid-distance peak, with a second ridge dropping into the valley.
        path.moveTo(12, 33)
        path.lineTo(25, 13)
        path.lineTo(36, 30)
        path.moveTo(25, 24)
        path.lineTo(19, 33)
        path.moveTo(31, 36)
        path.lineTo(42, 20)
        path.lineTo(52, 36)
        path.lineTo(42, 36)
        path.moveTo(12, 40)
        path.lineTo(29, 40)
        path.cubicTo(39, 40, 39, 45, 29, 45)
        path.lineTo(22, 45)
        path.cubicTo(13, 45, 13, 51, 22, 51)
        path.lineTo(52, 51)
        path.moveTo(43, 44)
        path.lineTo(52, 44)
        p.drawPath(path)
        p.setPen(Qt.NoPen)
        p.setBrush(paper)
        p.drawEllipse(QPointF(37.5, 14.3), 3.2, 3.2)
    return pix
