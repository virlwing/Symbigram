// Symbigram S60 - a Discofi-style Qt Widgets frontend.
// Copyright (C) 2026 - GPL-3.0-or-later, see LICENSE.
#include "s60ui.h"

#include "appcontroller.h"
#include "../core/mtprotoclient.h"
#include "../core/callproxy.h"
#include "chatsmodel.h"
#include "messagesmodel.h"

#ifdef Q_OS_SYMBIAN
#include <e32base.h>
#endif
#include <QAbstractAnimation>
#include <QAction>
#include <QApplication>
#include <QCoreApplication>
#include <QEasingCurve>
#include <QFontMetrics>
#include <QImageReader>
#include <QKeyEvent>
#include <QLabel>
#include <QVBoxLayout>
#include <QHBoxLayout>
#include <QGridLayout>
#include <QVariant>
#include <QLineEdit>
#include <QMenu>
#include <QMessageBox>
#include <QMouseEvent>
#include <QPaintEvent>
#include <QPainter>
#include <QPainterPath>
#include <QPixmap>
#include <QPixmapCache>
#include <QPolygonF>
#include <QPropertyAnimation>
#include <QPushButton>
#include <QScrollBar>
#include <QSettings>
#include <QStyleOptionViewItem>
#include <QTimer>
#include <QUrl>

namespace {

const int ChatRowHeight = 64;
const int SettingsRowHeight = 62;
const int MeterHeight = 20;
const int SettingsCount = 7;

QString T(const char *text)
{
    return QCoreApplication::translate("S60Ui", text);
}

QFont uiFont(int pixelSize, bool bold = false, bool italic = false)
{
    QFont f = QApplication::font();
    f.setPixelSize(pixelSize);
    f.setBold(bold);
    f.setItalic(italic);
    return f;
}

int wrappedHeight(const QFont &font, int width, const QString &text)
{
    if (text.isEmpty() || width <= 0) return 0;
    return QFontMetrics(font).boundingRect(QRect(0, 0, width, 100000),
                                           Qt::TextWordWrap, text).height();
}

QString initialsOf(const QString &name)
{
    const QStringList words = name.simplified().split(QLatin1Char(' '), QString::SkipEmptyParts);
    if (words.isEmpty()) return QLatin1String("?");
    if (words.size() == 1) return words.first().left(1).toUpper();
    return (words.first().left(1) + words.last().left(1)).toUpper();
}

QColor colorForName(const QString &name)
{
    static const char *const colors[] = {
        "#e17076", "#7bc862", "#e5ca77", "#65aadd",
        "#a695e7", "#ee7aae", "#6ec9cb", "#faa774"
    };
    uint hash = 0;
    for (int i = 0; i < name.size(); ++i) hash = hash * 31u + name.at(i).unicode();
    return QColor(QLatin1String(colors[hash % 8]));
}

void paintAvatar(QPainter &p, const QRect &rect, const QString &initials, const QColor &fill,
                 const QColor &textColor, int textPx, const QString &url = QString())
{
    p.save();
    p.setRenderHint(QPainter::Antialiasing, true);
    QPainterPath clip;
    clip.addEllipse(rect);
    p.setClipPath(clip);

    bool loaded = false;
    if (!url.isEmpty()) {
        QPixmap pixmap;
        const QString key = QString::fromLatin1("s60avatar%1:%2").arg(rect.width()).arg(url);
        if (QPixmapCache::find(key, pixmap)) {
            loaded = true;
        } else {
            // Decode near display size. QPixmap::load also caches the original
            // file, which wastes RAM when only a 32 or 42 px crop is displayed.
            QImageReader reader(QUrl(url).toLocalFile());
            const QSize original = reader.size();
            if (original.isValid() && !original.isEmpty()) {
                QSize target = original;
                target.scale(rect.size(), Qt::KeepAspectRatioByExpanding);
                if (target.width() <= 512 && target.height() <= 512)
                    reader.setScaledSize(target);
            }
            const QImage scaled = reader.scaledSize().isValid() ? reader.read() : QImage();
            if (!scaled.isNull()) {
                const QRect crop((scaled.width() - rect.width()) / 2,
                                 (scaled.height() - rect.height()) / 2, rect.width(), rect.height());
                pixmap = QPixmap::fromImage(scaled.rect() == crop ? scaled : scaled.copy(crop));
                QPixmapCache::insert(key, pixmap);
                loaded = true;
            }
        }
        if (loaded) p.drawPixmap(rect.topLeft(), pixmap);
    }

    if (!loaded) {
        p.fillRect(rect, fill.isValid() ? fill : QColor(QLatin1String("#65aadd")));
        p.setPen(textColor);
        p.setFont(uiFont(textPx, true));
        p.drawText(rect, Qt::AlignCenter, initials);
    }
    p.restore();
}

void drawChevron(QPainter &p, int cx, int cy, const QColor &color)
{
    p.save();
    p.setRenderHint(QPainter::Antialiasing, true);
    QPen pen(color, 2);
    pen.setCapStyle(Qt::RoundCap);
    pen.setJoinStyle(Qt::RoundJoin);
    p.setPen(pen);
    p.setBrush(Qt::NoBrush);
    p.drawEllipse(QPointF(cx, cy), 9.5, 9.5);
    QPolygonF arrow;
    arrow << QPointF(cx - 2.0, cy - 4.0) << QPointF(cx + 2.0, cy) << QPointF(cx - 2.0, cy + 4.0);
    p.drawPolyline(arrow);
    p.restore();
}

void drawElided(QPainter &p, const QRect &rect, const QString &text, const QFont &font,
                const QColor &color, int alignment = Qt::AlignLeft | Qt::AlignVCenter)
{
    p.save();
    p.setFont(font);
    p.setPen(color);
    p.drawText(rect, alignment, QFontMetrics(font).elidedText(text, Qt::ElideRight, rect.width()));
    p.restore();
}

void drawEmptyState(QPainter &p, const QRect &area, const QString &title, const QString &subtitle,
                    const S60Theme &theme)
{
    if (area.height() < 20) return;
    const int width = qMin(area.width() - 32, 340);
    if (width <= 20) return;
    const QFont titleFont = uiFont(17, true);
    const QFont subFont = uiFont(13);
    const int titleH = QFontMetrics(titleFont).height();
    const int subH = wrappedHeight(subFont, width, subtitle);
    const int total = titleH + (subH > 0 ? 7 + subH : 0);
    const int x = area.left() + (area.width() - width) / 2;
    const int y = area.top() + qMax(20, (area.height() - total) / 2);

    p.save();
    p.setFont(titleFont);
    p.setPen(theme.text);
    p.drawText(QRect(x, y, width, titleH + 2), Qt::AlignHCenter | Qt::AlignTop, title);
    if (subH > 0) {
        p.setFont(subFont);
        p.setPen(theme.secondary);
        p.drawText(QRect(x, y + titleH + 7, width, subH),
                   Qt::TextWordWrap | Qt::AlignHCenter | Qt::AlignTop, subtitle);
    }
    p.restore();
}

QString buttonStyle(const S60Theme &theme, const QColor &fill, const QColor &fg)
{
    return QString::fromLatin1(
        "QPushButton { background-color: %1; color: %2; border: 1px solid %3; "
        "border-radius: 3px; padding: 7px; }"
        "QPushButton:pressed { background-color: %4; }"
        "QPushButton:disabled { background-color: %5; color: %6; border-color: %5; }")
        .arg(fill.name()).arg(fg.name()).arg(fill.darker(130).name())
        .arg(fill.darker(112).name()).arg(theme.softButton.name()).arg(theme.subtle.name());
}

QString inputStyle(const S60Theme &theme)
{
    return QString::fromLatin1(
        "QLineEdit { background-color: %1; color: %2; border: 1px solid %3; "
        "border-radius: 2px; padding: 5px 8px; selection-background-color: %4; "
        "selection-color: %5; }"
        "QLineEdit:disabled { color: %6; }")
        .arg(theme.inputBg.name()).arg(theme.inputText.name()).arg(theme.inputBorder.name())
        .arg(theme.buttonBg.name()).arg(theme.buttonText.name()).arg(theme.subtle.name());
}

QString mediaLabel(const QString &kind)
{
    if (kind == QLatin1String("photo")) return T("Photo");
    if (kind == QLatin1String("video")) return T("Video");
    if (kind == QLatin1String("voice")) return T("Voice message");
    if (kind == QLatin1String("audio")) return T("Audio");
    if (kind == QLatin1String("sticker")) return T("Sticker");
    if (kind == QLatin1String("gif")) return T("GIF");
    if (kind == QLatin1String("document")) return T("Document");
    return kind;
}

QString messageBodyText(const QModelIndex &index)
{
    QString body = index.data(MessagesModel::BodyRole).toString();
    const QString note = index.data(MessagesModel::NoteRole).toString();
    const QString kind = index.data(MessagesModel::MediaKindRole).toString();
    const QString info = index.data(MessagesModel::MediaInfoRole).toString();
    const QString state = index.data(MessagesModel::MediaStateRole).toString();
    const int progress = index.data(MessagesModel::MediaProgressRole).toInt();

    if (!kind.isEmpty()) {
        QString head = QLatin1Char('[') + mediaLabel(kind);
        if (!info.isEmpty()) head += QLatin1Char(' ') + info;
        if (state == QLatin1String("loading"))
            head += progress > 0 ? QString::fromLatin1(" %1%").arg(progress) : QLatin1String(" ...");
        else if (state == QLatin1String("failed"))
            head += QLatin1String(" - ") + T("failed");
        head += QLatin1Char(']');
        if (!body.isEmpty()) return head + QLatin1Char('\n') + body;
        if (!note.isEmpty()) return head + QLatin1Char('\n') + note;
        return head;
    }
    if (body.isEmpty()) body = note;
    return body;
}

QString messageSender(const QModelIndex &index, const QString &peerTitle)
{
    if (index.data(MessagesModel::OutRole).toBool()) return T("You");
    QString sender = index.data(MessagesModel::SenderRole).toString();
    if (sender.isEmpty()) sender = peerTitle;
    return sender;
}

} // namespace

S60Theme s60Theme(bool dark)
{
    S60Theme t;
    if (!dark) {
        t.window = QColor(QLatin1String("#ffffff"));
        t.text = QColor(QLatin1String("#111111"));
        t.secondary = QColor(QLatin1String("#555555"));
        t.subtle = QColor(QLatin1String("#888888"));
        t.divider = QColor(QLatin1String("#dddddd"));
        t.tabBar = QColor(QLatin1String("#dddddd"));
        t.tabSelected = QColor(QLatin1String("#aaddff"));
        t.tabText = QColor(QLatin1String("#111111"));
        t.tabSelectedText = QColor(QLatin1String("#111111"));
        t.headerBar = QColor(QLatin1String("#dddddd"));
        t.headerText = QColor(QLatin1String("#111111"));
        t.headerSecondary = QColor(QLatin1String("#555555"));
        t.rowSelected = QColor(QLatin1String("#aaddff"));
        t.softBar = QColor(QLatin1String("#dddddd"));
        t.softButton = QColor(QLatin1String("#dddddd"));
        t.softBorder = QColor(QLatin1String("#888888"));
        t.softText = QColor(QLatin1String("#111111"));
        t.accent = QColor(QLatin1String("#22679e"));
        t.date = QColor(QLatin1String("#777777"));
        t.failed = QColor(QLatin1String("#b33a3a"));
        t.green = QColor(QLatin1String("#3a9d5d"));
        t.red = QColor(QLatin1String("#c94a4a"));
        t.inputBg = QColor(QLatin1String("#ffffff"));
        t.inputText = QColor(QLatin1String("#111111"));
        t.inputBorder = QColor(QLatin1String("#999999"));
        t.buttonBg = QColor(QLatin1String("#aaddff"));
        t.buttonText = QColor(QLatin1String("#111111"));
        t.buttonBorder = QColor(QLatin1String("#7fb8dd"));
    } else {
        t.window = QColor(QLatin1String("#333340"));
        t.text = QColor(QLatin1String("#ffffff"));
        t.secondary = QColor(QLatin1String("#c8c8d0"));
        t.subtle = QColor(QLatin1String("#9999a8"));
        t.divider = QColor(QLatin1String("#444455"));
        t.tabBar = QColor(QLatin1String("#22222a"));
        t.tabSelected = QColor(QLatin1String("#515164"));
        t.tabText = QColor(QLatin1String("#f2f2f5"));
        t.tabSelectedText = QColor(QLatin1String("#ffffff"));
        t.headerBar = QColor(QLatin1String("#22222a"));
        t.headerText = QColor(QLatin1String("#f2f2f5"));
        t.headerSecondary = QColor(QLatin1String("#c8c8d0"));
        t.rowSelected = QColor(QLatin1String("#525264"));
        t.softBar = QColor(QLatin1String("#333340"));
        t.softButton = QColor(QLatin1String("#111115"));
        t.softBorder = QColor(QLatin1String("#555568"));
        t.softText = QColor(QLatin1String("#ffffff"));
        t.accent = QColor(QLatin1String("#8cc4ff"));
        t.date = QColor(QLatin1String("#9999a8"));
        t.failed = QColor(QLatin1String("#ff7a7a"));
        t.green = QColor(QLatin1String("#49b86a"));
        t.red = QColor(QLatin1String("#e05b5b"));
        t.inputBg = QColor(QLatin1String("#22222a"));
        t.inputText = QColor(QLatin1String("#ffffff"));
        t.inputBorder = QColor(QLatin1String("#555568"));
        t.buttonBg = QColor(QLatin1String("#515164"));
        t.buttonText = QColor(QLatin1String("#ffffff"));
        t.buttonBorder = QColor(QLatin1String("#6c6c86"));
    }
    return t;
}

// ---------------------------------------------------------------------------------------------
// Touch-aware list view

TouchListView::TouchListView(QWidget *parent)
    : QListView(parent), m_dragging(false), m_velocity(0.0), m_startValue(0), m_flick(0)
{
    m_flick = new QPropertyAnimation(verticalScrollBar(), "value", this);
    m_flick->setEasingCurve(QEasingCurve::OutCubic);
}

void TouchListView::stopFlick()
{
    if (m_flick && m_flick->state() == QAbstractAnimation::Running) m_flick->stop();
}

void TouchListView::mousePressEvent(QMouseEvent *event)
{
    m_dragging = false;
    m_velocity = 0.0;
    if (event->button() == Qt::LeftButton) {
        stopFlick();
        m_pressPos = event->pos();
        m_lastPos = event->pos();
        m_lastTime = QTime::currentTime();
        m_startValue = verticalScrollBar()->value();
    }
    QListView::mousePressEvent(event);
}

void TouchListView::mouseMoveEvent(QMouseEvent *event)
{
    if (event->buttons() & Qt::LeftButton) {
        const int dx = event->pos().x() - m_pressPos.x();
        const int dy = event->pos().y() - m_pressPos.y();
        if (!m_dragging) {
            const int threshold = qMax(8, QApplication::startDragDistance());
            if (qAbs(dy) > threshold && qAbs(dy) > qAbs(dx)) m_dragging = true;
        }
        if (m_dragging) {
            const QTime now = QTime::currentTime();
            const int dt = m_lastTime.msecsTo(now);
            if (dt >= 10) {
                m_velocity = qreal(event->pos().y() - m_lastPos.y()) * 1000.0 / qreal(dt);
                m_lastTime = now;
                m_lastPos = event->pos();
            }
            verticalScrollBar()->setValue(m_startValue - dy);
            event->accept();
            return;
        }
    }
    QListView::mouseMoveEvent(event);
}

void TouchListView::mouseReleaseEvent(QMouseEvent *event)
{
    if (event->button() == Qt::LeftButton && m_dragging) {
        m_dragging = false;
        startFlick();
        event->accept();
        return;
    }
    QListView::mouseReleaseEvent(event);
}

void TouchListView::startFlick()
{
    if (qAbs(m_velocity) < 240.0) return;
    QScrollBar *bar = verticalScrollBar();
    const int current = bar->value();
    const int target = qBound(0, current - int(m_velocity * 0.20), bar->maximum());
    if (target == current) return;
    m_flick->stop();
    m_flick->setDuration(qBound(150, int(qAbs(m_velocity) * 0.32), 650));
    m_flick->setStartValue(current);
    m_flick->setEndValue(target);
    m_flick->start();
}

// ---------------------------------------------------------------------------------------------
// Chat list row

S60ChatDelegate::S60ChatDelegate(const S60Theme *theme, QObject *parent)
    : QStyledItemDelegate(parent), m_theme(theme)
{
}

QSize S60ChatDelegate::sizeHint(const QStyleOptionViewItem &option, const QModelIndex &index) const
{
    Q_UNUSED(option);
    Q_UNUSED(index);
    return QSize(0, ChatRowHeight);
}

void S60ChatDelegate::paint(QPainter *p, const QStyleOptionViewItem &option,
                            const QModelIndex &index) const
{
    const int w = option.rect.width();
    const int h = option.rect.height();
    const int left = option.rect.left();
    const int top = option.rect.top();
    if (w <= 0 || h <= 0) return;

    p->save();
    p->setRenderHint(QPainter::Antialiasing, true);
    p->fillRect(option.rect, m_theme->window);
    p->setPen(m_theme->divider);
    p->drawLine(left + 12, top + h - 1, left + w - 12, top + h - 1);

    const QString title = index.data(ChatsModel::TitleRole).toString();
    const QString subtitle = index.data(ChatsModel::SubtitleRole).toString().simplified();
    const QString time = index.data(ChatsModel::TimeTextRole).toString();
    const bool typing = index.data(ChatsModel::TypingRole).toBool();
    const bool online = index.data(ChatsModel::OnlineRole).toBool();
    const int unread = index.data(ChatsModel::UnreadRole).toInt();
    const bool muted = index.data(ChatsModel::MutedRole).toBool();

    QColor fill(index.data(ChatsModel::ColorRole).toString());
    if (!fill.isValid()) fill = m_theme->accent;
    const QRect avatar(left + 10, top + 11, 42, 42);
    paintAvatar(*p, avatar, index.data(ChatsModel::InitialsRole).toString(), fill,
                QColor(QLatin1String("#ffffff")), 18,
                index.data(ChatsModel::AvatarRole).toString());
    if (online) {
        const QPointF c(avatar.right() - 2.0, avatar.bottom() - 2.0);
        p->setPen(Qt::NoPen);
        p->setBrush(m_theme->window);
        p->drawEllipse(c, 6.0, 6.0);
        p->setBrush(m_theme->green);
        p->drawEllipse(c, 4.0, 4.0);
    }

    const int rightEdge = left + w - 38;
    const QFont timeFont = uiFont(11);
    const int timeW = time.isEmpty() ? 0 : QFontMetrics(timeFont).width(time);
    const int titleRight = rightEdge - (timeW > 0 ? timeW + 8 : 0);
    drawElided(*p, QRect(left + 64, top + 7, qMax(10, titleRight - (left + 64)), 22), title,
               uiFont(15, true), m_theme->text);
    if (timeW > 0) {
        p->save();
        p->setFont(timeFont);
        p->setPen(m_theme->subtle);
        p->drawText(QRect(rightEdge - timeW, top + 10, timeW, 16),
                    Qt::AlignRight | Qt::AlignVCenter, time);
        p->restore();
    }

    const QFont bubbleFont = uiFont(11, true);
    int bubbleW = 0;
    QString bubbleText;
    if (unread > 0) {
        bubbleText = unread > 99 ? QString::fromLatin1("99+") : QString::number(unread);
        bubbleW = qMax(22, QFontMetrics(bubbleFont).width(bubbleText) + 14);
    }
    const int subRight = rightEdge - (bubbleW > 0 ? bubbleW + 8 : 0);
    drawElided(*p, QRect(left + 64, top + 33, qMax(10, subRight - (left + 64)), 20), subtitle,
               uiFont(14), typing ? m_theme->accent : m_theme->secondary);

    if (unread > 0) {
        const QRect bubble(rightEdge - bubbleW, top + 33, bubbleW, 18);
        p->setPen(Qt::NoPen);
        p->setBrush(muted ? m_theme->secondary : m_theme->buttonBg);
        p->drawRoundedRect(QRectF(bubble), 9.0, 9.0);
        p->setPen(muted ? m_theme->window : m_theme->buttonText);
        p->setFont(bubbleFont);
        p->drawText(bubble, Qt::AlignCenter, bubbleText);
    }

    drawChevron(*p, left + w - 18, top + 32, m_theme->subtle);
    p->restore();
}

// ---------------------------------------------------------------------------------------------
// Message row

S60MessageDelegate::S60MessageDelegate(const S60Theme *theme, const int *rowWidth,
                                       const QString *peerTitle, QObject *parent)
    : QStyledItemDelegate(parent), m_theme(theme), m_rowWidth(rowWidth), m_peerTitle(peerTitle)
{
}

QSize S60MessageDelegate::sizeHint(const QStyleOptionViewItem &option, const QModelIndex &index) const
{
    Q_UNUSED(option);
    if (!index.isValid() || !m_rowWidth) return QSize();
    const int width = *m_rowWidth;
    const int dateH = index.data(MessagesModel::ShowDateRole).toBool() ? 26 : 0;
    const QString body = messageBodyText(index);
    const bool service = index.data(MessagesModel::ServiceRole).toBool();

    if (service) {
        const int h = dateH + 8 + qMax(18, wrappedHeight(uiFont(12, false, true), width - 60, body)) + 8;
        return QSize(width, h);
    }

    const int headerH = QFontMetrics(uiFont(11)).height();
    const int bodyH = wrappedHeight(uiFont(14), width - 64, body);
    const int content = 6 + headerH + (bodyH > 0 ? 3 + bodyH : 0) + 7;
    return QSize(width, dateH + qMax(content, 6 + 32 + 7));
}

void S60MessageDelegate::paint(QPainter *p, const QStyleOptionViewItem &option,
                               const QModelIndex &index) const
{
    const int width = m_rowWidth ? *m_rowWidth : option.rect.width();
    const int left = option.rect.left();
    const int top = option.rect.top();
    if (width <= 20) return;

    p->save();
    p->setRenderHint(QPainter::Antialiasing, true);
    p->fillRect(option.rect, m_theme->window);

    bool showDate = index.data(MessagesModel::ShowDateRole).toBool();
    int dateH = 0;
    if (showDate) {
        dateH = 26;
        p->setFont(uiFont(11, true));
        p->setPen(m_theme->date);
        p->drawText(QRect(left, top, width, dateH), Qt::AlignCenter,
                    index.data(MessagesModel::DateTextRole).toString());
    }

    const QString body = messageBodyText(index);
    const int contentTop = top + dateH + 6;
    const bool service = index.data(MessagesModel::ServiceRole).toBool();
    if (service) {
        const QFont serviceFont = uiFont(12, false, true);
        const int h = qMax(18, wrappedHeight(serviceFont, width - 60, body));
        p->setFont(serviceFont);
        p->setPen(m_theme->secondary);
        p->drawText(QRect(left + 30, contentTop, width - 60, h),
                    Qt::TextWordWrap | Qt::AlignHCenter | Qt::AlignTop, body);
        p->restore();
        return;
    }

    const bool out = index.data(MessagesModel::OutRole).toBool();
    const bool failed = index.data(MessagesModel::FailedRole).toBool();
    const bool pending = index.data(MessagesModel::PendingRole).toBool();
    const bool read = index.data(MessagesModel::ReadRole).toBool();
    QString sender = messageSender(index, m_peerTitle ? *m_peerTitle : QString());
    if (sender.isEmpty()) sender = T("Chat");

    const QRect avatar(left + 10, contentTop, 32, 32);
    paintAvatar(*p, avatar, initialsOf(sender), colorForName(sender),
                QColor(QLatin1String("#ffffff")), 14);

    const QFont headerFont = uiFont(11);
    const int headerH = QFontMetrics(headerFont).height();
    QString header = sender;
    const QString time = index.data(MessagesModel::TimeTextRole).toString();
    if (!time.isEmpty()) header += QLatin1String("  ") + time;
    if (out) {
        if (failed) header += QLatin1String("  ") + T("not sent");
        else if (pending) header += QLatin1String("  ") + T("sending");
        else if (read) header += QLatin1String("  ") + T("read");
    }
    drawElided(*p, QRect(left + 52, contentTop, width - 66, 16), header, headerFont,
               failed ? m_theme->failed : (out ? m_theme->accent : m_theme->secondary));

    const QFont bodyFont = uiFont(14);
    const int bodyH = wrappedHeight(bodyFont, width - 64, body);
    if (!body.isEmpty()) {
        p->setFont(bodyFont);
        p->setPen(pending ? m_theme->secondary : m_theme->text);
        p->drawText(QRect(left + 52, contentTop + headerH + 3, width - 64, bodyH),
                    Qt::TextWordWrap | Qt::AlignLeft | Qt::AlignTop, body);
    }
    p->restore();
}

// ---------------------------------------------------------------------------------------------
// Main shell

S60Ui::S60Ui(AppController *app, QWidget *parent)
    : QWidget(parent), m_app(app), m_theme(s60Theme(false)), m_dark(false),
      m_chatDelegate(0), m_messageDelegate(0), m_chatList(0), m_messageList(0),
      m_phone(0), m_code(0), m_password(0), m_composer(0), m_loginButton(0), m_proxyPanel(0), m_probe(0),
      m_voiceProbe(0), m_voiceForm(false), m_voiceProxyEnabled(CallProxySettings::load().enabled),
      m_joinButton(0), m_callAnswer(0), m_callDecline(0), m_toast(0),
      m_noticeTimer(0), m_callTimer(0), m_heapTimer(new QTimer(this)),
      m_heapKiB(-1), m_peakKiB(0), m_meterHeight(0), m_page(LoginPage), m_tab(ChatsTab),
      m_softH(48), m_topH(38), m_chatHeaderH(56), m_composerH(46), m_messageWidth(360),
      m_forceBottom(false), m_loginStatusY(0), m_loginStatusH(0), m_loginErrorY(0),
      m_loginErrorH(0), m_loginLabelY(0), m_loginFieldY(0), m_loginHintY(0),
      m_loginHintH(0), m_loginButtonY(0)
{
    setWindowTitle(QLatin1String("Symbigram"));
    setFocusPolicy(Qt::StrongFocus);
    setAttribute(Qt::WA_OpaquePaintEvent, true);

    QSettings settings(QLatin1String("Symbigram"), QLatin1String("Symbigram"));
    connect(m_heapTimer, SIGNAL(timeout()), this, SLOT(sampleHeap()));
    m_heapTimer->setInterval(3000);
#ifdef Q_OS_SYMBIAN
    if (settings.value(QLatin1String("ui/liveHeap"), true).toBool()) {
        m_meterHeight = MeterHeight;
        m_heapTimer->start();
    }
#endif
    m_dark = settings.value(QLatin1String("ui/s60Theme"), QLatin1String("light")).toString()
             == QLatin1String("dark");
    m_theme = s60Theme(m_dark);

    m_chatList = new TouchListView(this);
    m_chatList->setModel(m_app->chats());
    m_chatDelegate = new S60ChatDelegate(&m_theme, this);
    m_chatList->setItemDelegate(m_chatDelegate);
    m_chatList->setSelectionMode(QAbstractItemView::NoSelection);
    m_chatList->setEditTriggers(QAbstractItemView::NoEditTriggers);
    m_chatList->setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
    m_chatList->setVerticalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
    m_chatList->setVerticalScrollMode(QAbstractItemView::ScrollPerPixel);
    m_chatList->setUniformItemSizes(true);
    m_chatList->setFrameShape(QFrame::NoFrame);
    m_chatList->viewport()->setAutoFillBackground(false);
    connect(m_chatList, SIGNAL(clicked(QModelIndex)), this, SLOT(onChatClicked(QModelIndex)));
    connect(m_chatList->verticalScrollBar(), SIGNAL(valueChanged(int)), this,
            SLOT(onChatListScrolled(int)));

    m_messageList = new TouchListView(this);
    m_messageList->setModel(m_app->chat());
    m_messageDelegate = new S60MessageDelegate(&m_theme, &m_messageWidth, &m_chatTitle, this);
    m_messageList->setItemDelegate(m_messageDelegate);
    m_messageList->setSelectionMode(QAbstractItemView::NoSelection);
    m_messageList->setEditTriggers(QAbstractItemView::NoEditTriggers);
    m_messageList->setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
    m_messageList->setVerticalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
    m_messageList->setVerticalScrollMode(QAbstractItemView::ScrollPerPixel);
    m_messageList->setUniformItemSizes(false);
    m_messageList->setFrameShape(QFrame::NoFrame);
    m_messageList->viewport()->setAutoFillBackground(false);
    connect(m_messageList->verticalScrollBar(), SIGNAL(valueChanged(int)), this,
            SLOT(onMessageListScrolled(int)));

    m_phone = new QLineEdit(this);
    m_phone->setMaxLength(24);
    m_phone->setFocusPolicy(Qt::ClickFocus);
    m_phone->setPlaceholderText(QLatin1String("+1 555 0100"));
    m_phone->setInputMethodHints(Qt::ImhNoAutoUppercase | Qt::ImhNoPredictiveText);
    m_code = new QLineEdit(this);
    m_code->setMaxLength(16);
    m_code->setFocusPolicy(Qt::ClickFocus);
    m_code->setPlaceholderText(QLatin1String("12345"));
    m_code->setInputMethodHints(Qt::ImhDigitsOnly);
    m_password = new QLineEdit(this);
    m_password->setMaxLength(128);
    m_password->setFocusPolicy(Qt::ClickFocus);
    m_password->setEchoMode(QLineEdit::Password);
    m_password->setInputMethodHints(Qt::ImhNoAutoUppercase | Qt::ImhNoPredictiveText);
    connect(m_phone, SIGNAL(returnPressed()), this, SLOT(onLoginButtonClicked()));
    connect(m_code, SIGNAL(returnPressed()), this, SLOT(onLoginButtonClicked()));
    connect(m_password, SIGNAL(returnPressed()), this, SLOT(onLoginButtonClicked()));

    m_composer = new QLineEdit(this);
    m_composer->setMaxLength(4096);
    m_composer->setFocusPolicy(Qt::ClickFocus);
    m_composer->setPlaceholderText(tr("Message"));
    connect(m_composer, SIGNAL(returnPressed()), this, SLOT(onComposerReturnPressed()));
    connect(m_composer, SIGNAL(textChanged(QString)), this, SLOT(onComposerChanged(QString)));

    m_loginButton = new QPushButton(this);
    m_loginButton->setFocusPolicy(Qt::NoFocus);
    connect(m_loginButton, SIGNAL(clicked()), this, SLOT(onLoginButtonClicked()));
    m_joinButton = new QPushButton(tr("Join"), this);
    m_joinButton->setFocusPolicy(Qt::NoFocus);
    connect(m_joinButton, SIGNAL(clicked()), this, SLOT(onJoinClicked()));
    m_callAnswer = new QPushButton(tr("Answer"), this);
    m_callAnswer->setFocusPolicy(Qt::NoFocus);
    connect(m_callAnswer, SIGNAL(clicked()), this, SLOT(onAnswerClicked()));
    m_callDecline = new QPushButton(tr("Decline"), this);
    m_callDecline->setFocusPolicy(Qt::NoFocus);
    connect(m_callDecline, SIGNAL(clicked()), this, SLOT(onDeclineClicked()));

    m_toast = new QLabel(this);
    m_toast->setWordWrap(true);
    m_toast->setAlignment(Qt::AlignCenter);
    m_toast->setTextFormat(Qt::PlainText);
    m_toast->setAttribute(Qt::WA_TransparentForMouseEvents, true);
    m_toast->hide();

    m_noticeTimer = new QTimer(this);
    m_noticeTimer->setSingleShot(true);
    m_callTimer = new QTimer(this);
    connect(m_noticeTimer, SIGNAL(timeout()), this, SLOT(onNoticeTimeout()));
    connect(m_callTimer, SIGNAL(timeout()), this, SLOT(onCallTick()));

    connect(m_app, SIGNAL(stateChanged()), this, SLOT(onStateChanged()));
    connect(m_app, SIGNAL(loginChanged()), this, SLOT(onLoginChanged()));
    connect(m_app, SIGNAL(noticeChanged()), this, SLOT(onNoticeChanged()));
    connect(m_app, SIGNAL(callChanged()), this, SLOT(onCallChanged()));
    connect(m_app, SIGNAL(connectionChanged()), this, SLOT(onRepaintUi()));
    connect(m_app, SIGNAL(settingsChanged()), this, SLOT(onRepaintUi()));
    connect(m_app, SIGNAL(selfChanged()), this, SLOT(onRepaintUi()));
    connect(m_app->chats(), SIGNAL(countChanged()), this, SLOT(onChatsRepaint()));
    connect(m_app->chats(), SIGNAL(foldersChanged()), this, SLOT(onChatsRepaint()));
    connect(m_app->chat(), SIGNAL(chatChanged()), this, SLOT(onChatChanged()));
    connect(m_app->chat(), SIGNAL(peerChanged()), this, SLOT(onChatChanged()));
    connect(m_app->chat(), SIGNAL(countChanged()), this, SLOT(onMessagesRepaint()));
    connect(m_app->chat(), SIGNAL(loadingChanged()), this, SLOT(onMessagesRepaint()));
    connect(m_app->chat(), SIGNAL(initialLoaded(int)), this, SLOT(onInitialLoaded(int)));
    connect(m_app->chat(), SIGNAL(messageAppended()), this, SLOT(onMessageAppended()));
    connect(m_app->chat(), SIGNAL(olderPrepended(int)), this, SLOT(onOlderPrepended(int)));
    connect(m_app->chat(), SIGNAL(newerAppended(int)), this, SLOT(onMessagesRepaint()));
    connect(m_app->chat(), SIGNAL(jumpToRow(int)), this, SLOT(onJumpToRow(int)));

    applyTheme();
    resize(360, 640);
    onChatChanged();
    onStateChanged();
    onNoticeChanged();
}

S60Ui::~S60Ui()
{
}

void S60Ui::applyTheme()
{
    const QString viewStyle = QLatin1String("QListView { background: transparent; border: 0px; }");
    m_chatList->setStyleSheet(viewStyle);
    m_messageList->setStyleSheet(viewStyle);
    m_chatList->viewport()->setAutoFillBackground(false);
    m_messageList->viewport()->setAutoFillBackground(false);

    const QString fieldStyle = inputStyle(m_theme);
    m_phone->setStyleSheet(fieldStyle);
    m_code->setStyleSheet(fieldStyle);
    m_password->setStyleSheet(fieldStyle);
    m_composer->setStyleSheet(fieldStyle);

    m_loginButton->setStyleSheet(buttonStyle(m_theme, m_theme.buttonBg, m_theme.buttonText));
    m_joinButton->setStyleSheet(buttonStyle(m_theme, m_theme.buttonBg, m_theme.buttonText));
    m_callAnswer->setStyleSheet(buttonStyle(m_theme, m_theme.green, QColor(QLatin1String("#ffffff"))));
    m_callDecline->setStyleSheet(buttonStyle(m_theme, m_theme.red, QColor(QLatin1String("#ffffff"))));
    m_loginButton->setFont(uiFont(16, true));
    m_joinButton->setFont(uiFont(16, true));
    m_callAnswer->setFont(uiFont(16, true));
    m_callDecline->setFont(uiFont(16, true));

    m_toast->setFont(uiFont(13));
    m_toast->setStyleSheet(QString::fromLatin1(
        "QLabel { background-color: #222222; color: #ffffff; border: 1px solid #555555; "
        "border-radius: 4px; padding: 6px 10px; }"));
    update();
}

void S60Ui::refreshSoftKeys()
{
    m_softLeft.clear();
    m_softRight.clear();
    if (m_page == ChatPage) {
        const bool send = m_composer->isVisible() && !m_composer->text().trimmed().isEmpty();
        m_softLeft = send ? tr("Send") : tr("Options");
        m_softRight = tr("Back");
    } else if (m_page == LoginPage) {
        if (m_app->state() == QLatin1String("login") && loginStep() == 1)
            m_softLeft = tr("Back");
        else if (m_app->state() == QLatin1String("login") && loginStep() == 0 && !m_app->codeBusy())
            m_softLeft = m_app->proxyEnabled() ? tr("Proxy: On") : tr("Proxy");
        m_softRight = tr("Quit");
    } else {
        m_softLeft = tr("Options");
        m_softRight = tr("Quit");
    }
}

void S60Ui::refreshControls()
{
    const bool loginState = m_page == LoginPage && m_app->state() == QLatin1String("login");
    const int step = loginStep();
    m_phone->setVisible(loginState && step == 0);
    m_phone->setReadOnly(m_app->codeBusy());
    m_code->setVisible(loginState && step == 1);
    m_password->setVisible(loginState && step == 2);
    m_loginButton->setVisible(loginState);
    m_loginButton->setEnabled(loginState && !m_app->codeBusy() && !m_app->checkingPassword());
    if (step == 2) m_loginButton->setText(tr("Sign in"));
    else if (step == 1) m_loginButton->setText(tr("Sign in"));
    else m_loginButton->setText(m_app->codeBusy() ? tr("Please wait...") : tr("Send code"));

    m_chatList->setVisible(m_page == TabsPage && m_tab == ChatsTab);
    m_messageList->setVisible(m_page == ChatPage);

    const bool chatPage = m_page == ChatPage;
    const bool join = chatPage && m_app->chat()->canJoin();
    const bool secretReady = !chatPage || !m_app->chat()->isSecret()
                             || m_app->chat()->secretState() == 2;
    m_joinButton->setVisible(join);
    m_joinButton->setEnabled(join);
    m_composer->setVisible(chatPage && !join);
    m_composer->setEnabled(chatPage && !join && secretReady);
    m_composer->setPlaceholderText(chatPage && !secretReady ? tr("Secret chat is not ready yet")
                                                            : tr("Message"));

    const bool callShown = m_page == TabsPage && m_tab == CallsTab && m_app->callActive();
    const bool incoming = callShown && m_app->callIncoming();
    m_callAnswer->setVisible(incoming);
    m_callAnswer->setText(tr("Answer"));
    m_callDecline->setVisible(callShown);
    m_callDecline->setText(incoming ? tr("Decline") : tr("End call"));
    m_toast->raise();
}

void S60Ui::layoutLogin()
{
    const int w = width();
    m_loginStatusY = 64;
    m_loginStatusH = 0;
    m_loginErrorY = 0;
    m_loginErrorH = 0;
    m_loginLabelY = 0;
    m_loginFieldY = 0;
    m_loginHintY = 0;
    m_loginHintH = 0;
    m_loginButtonY = 64;

    if (m_app->state() == QLatin1String("login")) {
        const QFont statusFont = uiFont(14);
        m_loginStatusH = wrappedHeight(statusFont, w - 32, m_app->loginStatus());
        m_loginErrorY = m_loginStatusY + m_loginStatusH + 4;
        const QFont errorFont = uiFont(13);
        m_loginErrorH = wrappedHeight(errorFont, w - 32, m_app->loginError());
        int y = m_loginErrorY + m_loginErrorH + 4;
        if (m_loginStatusH == 0 && m_loginErrorH == 0) y = m_loginStatusY + 4;
        m_loginLabelY = y + 10;
        m_loginFieldY = m_loginLabelY + 18;
        m_loginHintY = m_loginFieldY + 40 + 4;
        if (loginStep() == 2)
            m_loginHintH = wrappedHeight(uiFont(12), w - 32, m_app->passwordHint());
        m_loginButtonY = m_loginHintY + m_loginHintH
                         + (m_loginHintH > 0 ? 8 : 4);
    }

    const QRect fieldRect(16, m_loginFieldY, w - 32, 40);
    m_phone->setGeometry(fieldRect);
    m_code->setGeometry(fieldRect);
    m_password->setGeometry(fieldRect);
    m_loginButton->setGeometry(16, m_loginButtonY, w - 32, 44);
}

void S60Ui::layoutCallButtons()
{
    const int w = width();
    const int y = height() - m_softH - 56;
    if (m_app->callActive() && m_app->callIncoming() && m_page == TabsPage
        && m_tab == CallsTab) {
        const int bw = (w - 28) / 2;
        m_callAnswer->setGeometry(10, y, bw, 44);
        m_callDecline->setGeometry(10 + bw + 8, y, w - 20 - bw - 8, 44);
    } else {
        m_callDecline->setGeometry(10, y, w - 20, 44);
    }
}

void S60Ui::layoutChildren()
{
    if (m_proxyPanel) m_proxyPanel->setGeometry(rect());
    const int w = width();
    const int h = height();
    m_softH = qBound(44, h / 12, 52) + m_meterHeight;
    m_messageWidth = w;

    m_chatList->setGeometry(0, m_topH, w, qMax(0, h - m_topH - m_softH));
    const int messageBottom = h - m_softH - m_composerH;
    m_messageList->setGeometry(0, m_chatHeaderH, w, qMax(0, h - m_chatHeaderH - m_softH - m_composerH));
    m_composer->setGeometry(8, messageBottom + 5, w - 16, m_composerH - 10);
    m_joinButton->setGeometry(10, messageBottom + 4, w - 20, m_composerH - 8);

    layoutLogin();
    layoutCallButtons();
    positionToast();
}

void S60Ui::refreshUi()
{
    refreshSoftKeys();
    refreshControls();
    layoutChildren();
    update();
}

void S60Ui::positionToast()
{
    if (!m_toast || !m_toast->isVisible() || m_notice.isEmpty()) return;
    const int w = width();
    int bottom = height() - m_softH - 8;
    if (m_page == ChatPage && m_composer->isVisible()) bottom -= m_composerH;
    const int toastW = qMax(80, w - 24);
    const int textH = wrappedHeight(m_toast->font(), toastW - 20, m_notice);
    const int toastH = qBound(32, textH + 20, qMax(32, bottom - 16));
    m_toast->setGeometry(12, qMax(8, bottom - toastH), toastW, toastH);
    m_toast->raise();
}

void S60Ui::focusForPage()
{
    if (m_page == TabsPage) {
        if (m_tab == ChatsTab) m_chatList->setFocus(Qt::OtherFocusReason);
        else setFocus(Qt::OtherFocusReason);
    } else if (m_page == ChatPage) {
        m_messageList->setFocus(Qt::OtherFocusReason);
    } else {
        setFocus(Qt::OtherFocusReason);
    }
}

void S60Ui::setPage(Page page)
{
    if (m_page == ChatPage && page != ChatPage) {
        m_composer->clearFocus();
        m_composer->clear();
        m_app->chat()->close();
        m_forceBottom = false;
    }
    m_page = page;
    refreshUi();
    focusForPage();
}

void S60Ui::setTab(Tab tab)
{
    m_tab = tab;
    if (m_page != TabsPage) setPage(TabsPage);
    else {
        refreshUi();
        focusForPage();
    }
}

int S60Ui::loginStep() const
{
    if (m_app->passwordNeeded()) return 2;
    if (m_app->codeNeeded()) return 1;
    return 0;
}

QString S60Ui::connectionLabel() const
{
    const QString c = m_app->connection();
    if (c == QLatin1String("online")) return tr("Online");
    if (c == QLatin1String("connecting")) return tr("Connecting...");
    if (c == QLatin1String("offline")) return tr("Offline");
    return c;
}

QString S60Ui::cellDuration(int seconds) const
{
    if (seconds < 0) seconds = 0;
    const int h = seconds / 3600;
    const int m = (seconds % 3600) / 60;
    const int s = seconds % 60;
    if (h > 0) {
        return QString::fromLatin1("%1:%2:%3").arg(h)
            .arg(QString::number(m).rightJustified(2, QLatin1Char('0')))
            .arg(QString::number(s).rightJustified(2, QLatin1Char('0')));
    }
    return QString::fromLatin1("%1:%2")
        .arg(QString::number(m).rightJustified(2, QLatin1Char('0')))
        .arg(QString::number(s).rightJustified(2, QLatin1Char('0')));
}

bool S60Ui::canCallOpenChat() const
{
    const MessagesModel *chat = m_app->chat();
    return m_page == ChatPage && !chat->peerKey().isEmpty() && !chat->isSecret()
           && !chat->peerIsGroup();
}

int S60Ui::settingsRowAt(int y) const
{
    if (m_page != TabsPage || m_tab != SettingsTab) return -1;
    if (y < m_topH || y >= height() - m_softH) return -1;
    const int row = (y - m_topH) / SettingsRowHeight;
    return (row >= 0 && row < SettingsCount) ? row : -1;
}

bool S60Ui::onSoftKey(int x, int y, bool *left)
{
    if (y < height() - m_softH + m_meterHeight) return false;
    const int margin = 2;
    const int gap = 2;
    const int bw = (width() - 2 * margin - gap) / 2;
    if (x >= margin && x < margin + bw) {
        *left = true;
        return !m_softLeft.isEmpty();
    }
    if (x >= margin + bw + gap && x < width() - margin) {
        *left = false;
        return !m_softRight.isEmpty();
    }
    return false;
}

void S60Ui::activateSoftKey(bool left)
{
    const QString label = left ? m_softLeft : m_softRight;
    if (m_proxyPanel) return;
    if (label == tr("Proxy") || label == tr("Proxy: On")) {
        openProxy();
    } else if (label == tr("Options")) {
        showOptionsMenu();
    } else if (label == tr("Send")) {
        onComposerReturnPressed();
    } else if (label == tr("Back")) {
        if (m_page == LoginPage) {
            if (m_app->state() == QLatin1String("login") && loginStep() == 1) {
                m_app->changeLoginNumber();
                m_code->clear();
                refreshUi();
            }
        } else if (m_page == ChatPage) {
            m_tab = ChatsTab;
            setPage(TabsPage);
        } else if (m_page == TabsPage) {
            setTab(ChatsTab);
        }
    } else if (label == tr("Quit")) {
        confirmQuit();
    }
}

void S60Ui::mousePressEvent(QMouseEvent *event)
{
    if (m_proxyPanel) { event->accept(); return; }
    const QPoint pos = event->pos();
    bool left = false;
    if (onSoftKey(pos.x(), pos.y(), &left)) {
        activateSoftKey(left);
        event->accept();
        return;
    }

    if (m_page == TabsPage) {
        if (pos.y() < m_topH) {
            const int tab = width() > 0 ? pos.x() * 3 / width() : 0;
            if (tab >= 0 && tab <= 2 && tab != int(m_tab)) setTab(static_cast<Tab>(tab));
            event->accept();
            return;
        }
        if (m_tab == SettingsTab) {
            const int row = settingsRowAt(pos.y());
            if (row == 1) {
                setDark(!m_dark);
            } else if (row == 2) {
                openProxy();
            } else if (row == 3) {
                showProxyForm(true);
            } else if (row == 6) {
                confirmLogOut();
            } else if (row == 4) {
                showAbout();
            } else if (row == 5) {
#ifdef Q_OS_SYMBIAN
                m_meterHeight = m_meterHeight ? 0 : MeterHeight;
                QSettings settings(QLatin1String("Symbigram"), QLatin1String("Symbigram"));
                settings.setValue(QLatin1String("ui/liveHeap"), m_meterHeight != 0);
                if (m_meterHeight) {
                    m_heapTimer->start();
                    sampleHeap();
                } else m_heapTimer->stop();
                refreshUi();
#endif
            }
            event->accept();
            return;
        }
    }
    QWidget::mousePressEvent(event);
}

void S60Ui::keyPressEvent(QKeyEvent *event)
{
    if (m_proxyPanel) {
        if (event->key() == Qt::Key_Escape || event->key() == Qt::Key_Back) closeProxy();
        return;
    }
    if (event->key() == Qt::Key_Escape) {
        if (m_page == ChatPage) {
            m_tab = ChatsTab;
            setPage(TabsPage);
        } else if (m_page == TabsPage && m_tab != ChatsTab) {
            setTab(ChatsTab);
        } else if (m_page == LoginPage && m_app->state() == QLatin1String("login")
                   && loginStep() == 1) {
            activateSoftKey(true);
        } else {
            QWidget::keyPressEvent(event);
        }
        return;
    }
    QWidget::keyPressEvent(event);
}

void S60Ui::onStateChanged()
{
    const QString state = m_app->state();
    if (state == QLatin1String("login")) {
        m_tab = ChatsTab;
        if (m_app->loginMethod() != QLatin1String("phone")) {
            m_app->usePhoneLogin();
        }
        if (m_page != LoginPage) setPage(LoginPage);
        else refreshUi();
        focusForPage();
    } else if (state == QLatin1String("ready")) {
        if (m_page == LoginPage) setPage(TabsPage);
        else refreshUi();
        focusForPage();
    } else {
        if (m_page != LoginPage) setPage(LoginPage);
        else refreshUi();
        focusForPage();
    }
}

void S60Ui::onLoginChanged()
{
    if (m_app->state() == QLatin1String("login")
        && m_app->loginMethod() != QLatin1String("phone")) {
        m_app->usePhoneLogin();
        return;
    }
    refreshUi();
}

void S60Ui::onChatsRepaint()
{
    update();
}

void S60Ui::onChatChanged()
{
    m_chatTitle = m_app->chat()->title();
    if (m_chatTitle.isEmpty()) m_chatTitle = tr("Chat");
    m_chatSubtitle = m_app->chat()->subtitle();
    refreshUi();
}

void S60Ui::onMessagesRepaint()
{
    update();
}

void S60Ui::onChatListScrolled(int value)
{
    QScrollBar *bar = m_chatList->verticalScrollBar();
    if (value >= bar->maximum() - 40 && m_app->chats()->hasMore()
        && !m_app->chats()->loading()) {
        m_app->chats()->loadMore();
    }
}

void S60Ui::onMessageListScrolled(int value)
{
    if (m_page != ChatPage) return;
    MessagesModel *chat = m_app->chat();
    if (chat->loading()) return;
    QScrollBar *bar = m_messageList->verticalScrollBar();
    if (value <= 10 && chat->hasOlder()) {
        chat->loadOlder();
    } else if (value >= bar->maximum() - 10 && chat->hasNewer()) {
        chat->loadNewer();
    }
}

void S60Ui::onChatClicked(const QModelIndex &index)
{
    const QString key = index.data(ChatsModel::PeerKeyRole).toString();
    if (key.isEmpty()) return;
    m_chatList->stopFlick();
    m_forceBottom = false;
    m_composer->clear();
    m_app->chat()->open(key);
    m_tab = ChatsTab;
    if (m_page != ChatPage) setPage(ChatPage);
    else refreshUi();
    focusForPage();
    if (!m_app->chat()->loading() && m_app->chat()->rowCount() > 0)
        m_messageList->scrollToBottom();
}

void S60Ui::onInitialLoaded(int firstUnreadRow)
{
    if (m_page != ChatPage) return;
    if (firstUnreadRow >= 0 && firstUnreadRow < m_app->chat()->rowCount())
        m_messageList->scrollTo(m_app->chat()->index(firstUnreadRow, 0),
                                QAbstractItemView::PositionAtCenter);
    else
        m_messageList->scrollToBottom();
    m_app->chat()->markRead();
    update();
}

void S60Ui::onMessageAppended()
{
    QScrollBar *bar = m_messageList->verticalScrollBar();
    const bool nearBottom = bar->value() >= bar->maximum() - 40;
    if (m_page == ChatPage && (m_forceBottom || nearBottom)) {
        m_forceBottom = false;
        m_messageList->scrollToBottom();
    }
    update();
}

void S60Ui::onOlderPrepended(int count)
{
    if (m_page == ChatPage && count > 0 && count < m_app->chat()->rowCount())
        m_messageList->scrollTo(m_app->chat()->index(count, 0),
                                QAbstractItemView::PositionAtTop);
    update();
}

void S60Ui::onJumpToRow(int row)
{
    if (row >= 0 && row < m_app->chat()->rowCount())
        m_messageList->scrollTo(m_app->chat()->index(row, 0),
                                QAbstractItemView::PositionAtCenter);
}

void S60Ui::onCallChanged()
{
    const bool active = m_app->callActive();
    if (active) {
        if (!m_callTimer->isActive()) m_callTimer->start(1000);
        if (m_app->state() == QLatin1String("ready")
            && (m_page != TabsPage || m_tab != CallsTab)) {
            m_tab = CallsTab;
            setPage(TabsPage);
        } else {
            refreshUi();
        }
    } else {
        m_callTimer->stop();
        refreshUi();
    }
}

void S60Ui::onCallTick()
{
    if (!m_app->callActive()) {
        m_callTimer->stop();
        return;
    }
    update();
}

void S60Ui::onRepaintUi()
{
    update();
}

void S60Ui::onNoticeChanged()
{
    const QString notice = m_app->notice();
    if (notice.isEmpty()) {
        m_notice.clear();
        m_noticeTimer->stop();
        m_toast->hide();
        update();
        return;
    }
    m_notice = notice;
    m_toast->setText(notice);
    positionToast();
    m_toast->show();
    m_toast->raise();
    m_noticeTimer->start(4500);
    update();
}

void S60Ui::onNoticeTimeout()
{
    m_noticeTimer->stop();
    m_notice.clear();
    m_toast->hide();
    if (!m_app->notice().isEmpty()) m_app->clearNotice();
    update();
}

void S60Ui::onLoginButtonClicked()
{
    if (m_page != LoginPage || m_app->state() != QLatin1String("login")) return;
    const int step = loginStep();
    if (step == 2) {
        const QString password = m_password->text();
        if (password.isEmpty()) { m_password->setFocus(); return; }
        m_password->clear();
        m_app->checkPassword(password);
    } else if (step == 1) {
        const QString code = m_code->text().trimmed();
        if (code.isEmpty()) { m_code->setFocus(); return; }
        m_code->clear();
        m_app->submitLoginCode(code);
    } else {
        const QString phone = m_phone->text().trimmed();
        if (phone.isEmpty()) { m_phone->setFocus(); return; }
        m_app->sendLoginCode(phone);
    }
}

void S60Ui::onComposerReturnPressed()
{
    if (m_page != ChatPage || !m_composer->isEnabled()) return;
    const QString text = m_composer->text();
    if (text.trimmed().isEmpty()) return;
    m_forceBottom = true;
    m_app->chat()->send(text);
    m_composer->clear();
}

void S60Ui::onComposerChanged(const QString &text)
{
    if (m_page == ChatPage) m_app->chat()->composing(text);
    refreshSoftKeys();
    update();
}

void S60Ui::onJoinClicked()
{
    m_app->chat()->join();
}

void S60Ui::onAnswerClicked()
{
    m_app->acceptVoiceCall();
}

void S60Ui::onDeclineClicked()
{
    if (m_app->callIncoming()) m_app->declineVoiceCall();
    else m_app->endVoiceCall();
}

void S60Ui::onFolderChosen()
{
    QAction *action = qobject_cast<QAction *>(sender());
    if (!action) return;
    m_app->chats()->selectFolder(action->data().toInt());
    m_chatList->scrollToTop();
    update();
}

void S60Ui::onRefreshChats()
{
    m_app->chats()->refresh();
    m_chatList->scrollToTop();
}

void S60Ui::openProxy()
{
    showProxyForm(false);
}

void S60Ui::showProxyForm(bool voice)
{
    if (m_proxyPanel || m_app->codeBusy() || m_app->checkingPassword()) return;
    m_voiceForm = voice;
    const CallProxySettings call = voice ? CallProxySettings::load() : CallProxySettings();
    m_proxyTarget = 0;
    m_proxyPanel = new QWidget(this);
    m_proxyPanel->setGeometry(rect());
    m_proxyPanel->setAutoFillBackground(true);
    QPalette pal = m_proxyPanel->palette();
    pal.setColor(QPalette::Window, m_theme.window);
    pal.setColor(QPalette::WindowText, m_theme.text);
    m_proxyPanel->setPalette(pal);
    QVBoxLayout *layout = new QVBoxLayout(m_proxyPanel);
    layout->setContentsMargins(16, 14, 16, 12);
    layout->setSpacing(4);
    QLabel *title = new QLabel(voice ? tr("Call proxy") : tr("Telegram proxy"), m_proxyPanel);
    title->setFont(uiFont(22, true));
    layout->addWidget(title);
    QHBoxLayout *types = new QHBoxLayout;
    layout->addLayout(types);
    const QStringList names = QStringList() << tr("Direct") << tr("SOCKS5") << tr("MTProto");
    for (int i = 0; i < 3; ++i) {
        QPushButton *b = m_modes[i] = new QPushButton(names.at(i), m_proxyPanel);
        if (voice && i == 2) b->hide();
        b->setCheckable(true);
        b->setAutoExclusive(true);
        b->setFocusPolicy(Qt::NoFocus);
        b->setFixedHeight(42);
        b->setFont(uiFont(13, true));
        b->setStyleSheet(buttonStyle(m_theme, m_theme.softButton, m_theme.text)
            + QString::fromLatin1("QPushButton:checked {background:%1;color:%2;border-color:%3;}")
              .arg(m_theme.buttonBg.name()).arg(m_theme.buttonText.name()).arg(m_theme.buttonBg.darker(130).name()));
        types->addWidget(b, 1);
        connect(b, SIGNAL(clicked()), this, SLOT(updateProxyFields()));
    }
    const QStringList labels = QStringList() << tr("Server") << tr("Port") << tr("Username (optional)")
        << tr("Password (optional)") << tr("MTProto secret");
    QStringList values;
    if (voice) values << call.host << call.port << call.user << call.password << QString();
    else values << m_app->proxyHost() << m_app->proxyPort()
                << m_app->proxyUser() << m_app->proxyPass() << m_app->proxySecret();
    for (int i = 0; i < 5; ++i) {
        QLabel *label = m_proxyLabels[i] = new QLabel(labels.at(i), m_proxyPanel);
        label->setFont(uiFont(13, true));
        layout->addWidget(label);
        QLineEdit *edit = m_proxyFields[i] = new QLineEdit(m_proxyPanel);
        edit->installEventFilter(this);
        edit->setFixedHeight(voice ? 36 : 40);
        edit->setFocusPolicy(Qt::ClickFocus);
        edit->setFont(uiFont(15));
        edit->setStyleSheet(inputStyle(m_theme));
        edit->setInputMethodHints(Qt::ImhNoAutoUppercase | Qt::ImhNoPredictiveText);
        if (i >= 3) edit->setEchoMode(QLineEdit::Password);
        edit->setText(values.at(i));
        connect(edit, SIGNAL(textEdited(QString)), this, SLOT(resetProxyTest()));
        layout->addWidget(edit);
    }
    m_proxyFields[0]->setPlaceholderText(tr("IPv4 address or hostname"));
    m_proxyFields[1]->setMaxLength(5);
    m_proxyFields[1]->setInputMethodHints(Qt::ImhDigitsOnly);
    m_proxyFields[4]->setPlaceholderText(tr("Hex or base64url"));
    m_proxyHint = new QLabel(m_proxyPanel);
    m_proxyHint->setTextFormat(Qt::PlainText);
    m_proxyHint->setWordWrap(true);
    m_proxyHint->setFont(uiFont(13));
    layout->addWidget(m_proxyHint);
    layout->addStretch();
    // EKA2L1 may deliver only digits from its host keyboard. These keys
    // insert directly into the focused edit without invoking the S60 FEP.
    m_proxyKeyboard = new QWidget(m_proxyPanel);
    m_proxyKeyboard->setFixedHeight(166);
    QGridLayout *grid = new QGridLayout(m_proxyKeyboard);
    grid->setContentsMargins(0, 0, 0, 0);
    grid->setSpacing(2);
    const QString keyStyle = buttonStyle(m_theme, m_theme.softButton, m_theme.text)
        + QLatin1String("QPushButton { padding: 0px; }");
    for (int i = 0; i < 44; ++i) {
        QPushButton *key = m_proxyKeys[i] = new QPushButton(m_proxyKeyboard);
        key->setStyleSheet(keyStyle);
        key->setFont(uiFont(14, true));
        key->setFocusPolicy(Qt::NoFocus);
        key->setSizePolicy(QSizePolicy::Ignored, QSizePolicy::Ignored);
        if (i < 40) grid->addWidget(key, i / 10, i % 10);
        else grid->addWidget(key, 4, i == 43 ? 8 : (i - 40) * 2, 1, i == 42 ? 4 : 2);
        connect(key, SIGNAL(clicked()), this, SLOT(proxyKeyPressed()));
    }
    m_proxyKeys[42]->setText(tr("Space"));
    m_proxyKeys[43]->setText(tr("Del"));
    m_proxyKeys[43]->setAutoRepeat(true);
    m_proxySymbols = m_proxyUpper = false;
    updateProxyKeys();
    layout->addWidget(m_proxyKeyboard);
    QHBoxLayout *actions = new QHBoxLayout;
    layout->addLayout(actions);
    QPushButton *cancel = new QPushButton(tr("Cancel"), m_proxyPanel);
    QPushButton *save = new QPushButton(tr("Save"), m_proxyPanel);
    cancel->setStyleSheet(buttonStyle(m_theme, m_theme.softButton, m_theme.text));
    save->setStyleSheet(buttonStyle(m_theme, m_theme.buttonBg, m_theme.buttonText));
    cancel->setFixedHeight(44);
    save->setFixedHeight(44);
    actions->addWidget(cancel);
    m_testButton = new QPushButton(tr("Test"), m_proxyPanel);
    m_testButton->setFixedHeight(44);
    m_testButton->setStyleSheet(cancel->styleSheet());
    connect(m_testButton, SIGNAL(clicked()), this, SLOT(testMtProxy()));
    actions->addWidget(m_testButton);
    actions->addWidget(save);
    connect(cancel, SIGNAL(clicked()), this, SLOT(closeProxy()));
    connect(save, SIGNAL(clicked()), this, SLOT(saveProxy()));
    const int mode = voice ? (call.enabled ? 1 : 0)
                           : (m_app->proxyEnabled() ? (m_app->proxyKind() == 1 ? 2 : 1) : 0);
    m_modes[mode]->setChecked(true);
    updateProxyFields();
    m_proxyPanel->show();
    m_proxyPanel->raise();
    m_proxyPanel->setFocus();
}

void S60Ui::updateProxyKeys()
{
    QString keys = QLatin1String("1234567890qwertyuiopasdfghjkl-zxcvbnm._/");
    if (m_proxySymbols) keys = QLatin1String("!@#$%^&*()[]{}<>:;?=+~|\\,`'\"-_1234567890");
    else if (m_proxyUpper) keys = keys.toUpper();
    for (int i = 0; i < 40; ++i) {
        const QString c = keys.mid(i, 1);
        m_proxyKeys[i]->setText(c == QLatin1String("&") ? QLatin1String("&&") : c);
        m_proxyKeys[i]->setProperty("character", c);
    }
    m_proxyKeys[40]->setText(m_proxyUpper ? QLatin1String("abc") : QLatin1String("ABC"));
    m_proxyKeys[41]->setText(m_proxySymbols ? QLatin1String("abc") : QLatin1String("#+="));
}

bool S60Ui::eventFilter(QObject *object, QEvent *event)
{
    // On S60 even a NoFocus button can clear focus on pen down.
    if (m_proxyPanel && (event->type() == QEvent::FocusIn || event->type() == QEvent::MouseButtonPress)) {
        for (int i = 0; i < 5; ++i)
            if (object == m_proxyFields[i]) m_proxyTarget = i;
    }
    return QWidget::eventFilter(object, event);
}

void S60Ui::proxyKeyPressed()
{
    if (!m_proxyPanel) return;
    QObject *key = sender();
    if (key == m_proxyKeys[40] || key == m_proxyKeys[41]) {
        if (key == m_proxyKeys[40]) {
            m_proxyUpper = !m_proxyUpper;
            m_proxySymbols = false;
        } else {
            m_proxySymbols = !m_proxySymbols;
            m_proxyUpper = false;
        }
        updateProxyKeys();
        return;
    }
    QLineEdit *edit = m_proxyFields[m_proxyTarget];
    if (!edit->isVisible()) return;
    edit->setFocus(Qt::OtherFocusReason);
    if (key == m_proxyKeys[43]) edit->backspace();
    else {
        const QString value = key == m_proxyKeys[42] ? QLatin1String(" ") : key->property("character").toString();
        if (m_proxyTarget != 1 || (!value.isEmpty() && value.at(0).isDigit())) edit->insert(value);
    }
}

void S60Ui::updateProxyFields()
{
    const bool direct = m_modes[0]->isChecked();
    resetProxyTest();
    m_testButton->setVisible(m_voiceForm ? !direct : m_modes[2]->isChecked());
    m_proxyKeyboard->setVisible(!direct);
    m_proxyTarget = 0;
    const bool mt = m_modes[2]->isChecked();
    for (int i = 0; i < 5; ++i) {
        const bool show = !direct && (i < 2 || (mt ? i == 4 : i != 4));
        m_proxyLabels[i]->setVisible(show);
        m_proxyFields[i]->setVisible(show);
    }
    m_proxyHint->setStyleSheet(QString::fromLatin1("color:%1").arg(m_theme.secondary.name()));
    if (m_voiceForm) {
        m_proxyHint->setText(direct ? tr("Voice uses your network. Chat proxy settings stay unchanged.")
            : tr("Use trusted SOCKS5 UDP. Password encrypted on device. No direct fallback."));
        return;
    }
    m_proxyHint->setText(direct ? tr("Connect directly to Telegram without a proxy.")
        : tr("Use a trusted proxy. Saved locally. Call audio connects separately."));
}

void S60Ui::resetProxyTest()
{
    if (!m_proxyPanel) return;
    if (m_voiceProbe) {
        m_voiceProbe->deleteLater();
        m_voiceProbe = 0;
    }
    if (m_probe) {
        m_probe->disconnect(this);
        m_probe->close();
        m_probe->deleteLater();
        m_probe = 0;
    }
    m_testButton->setEnabled(true);
    m_proxyHint->clear();
}

bool S60Ui::readVoiceProxy(CallProxySettings &c)
{
    c.enabled = m_modes[1]->isChecked();
    c.host = m_proxyFields[0]->text().trimmed();
    c.port = m_proxyFields[1]->text().trimmed();
    c.user = m_proxyFields[2]->text();
    c.password = m_proxyFields[3]->text();
    if (!c.enabled) return true;
    QString error = m_app->proxyValidationError(c.host, c.port, c.user, c.password, false, QString(), true);
    if (error.isEmpty() && !c.user.isEmpty() && c.password.isEmpty())
        error = tr("Enter both username and password, or leave both blank.");
    if (error.isEmpty()) return true;
    resetProxyTest();
    m_proxyHint->setText(error);
    return false;
}

void S60Ui::pollCallProxy()
{
    if (!m_voiceProbe || !sender() || sender()->parent() != m_voiceProbe) return;
    m_voiceProbe->poll();
    const QString error = m_voiceProbe->error();
    if (!error.isEmpty()) proxyTestFailed(error);
    else if (m_voiceProbe->ready()) {
        resetProxyTest();
        m_proxyHint->setText(tr("UDP association accepted. Save to use for calls."));
    }
}

void S60Ui::testMtProxy()
{
    if (m_voiceForm && m_proxyPanel && !m_voiceProbe) {
        CallProxySettings c;
        if (!readVoiceProxy(c) || !c.enabled) return;
        m_testButton->setEnabled(false);
        m_proxyHint->setStyleSheet(QString::fromLatin1("color:%1").arg(m_theme.secondary.name()));
        m_proxyHint->setText(tr("Checking SOCKS5 UDP support..."));
        m_voiceProbe = new CallProxy(m_proxyPanel);
        QTimer *timer = new QTimer(m_voiceProbe);
        connect(timer, SIGNAL(timeout()), this, SLOT(pollCallProxy()));
        timer->start(100);
        m_voiceProbe->open(c);
        return;
    }
    if (!m_proxyPanel || m_probe || !m_modes[2]->isChecked()) return;
    const QString host = m_proxyFields[0]->text().trimmed();
    const QString port = m_proxyFields[1]->text().trimmed();
    const QString secret = m_proxyFields[4]->text().trimmed();
    const QString error = m_app->proxyValidationError(host, port, QString(), QString(), true, secret);
    if (!error.isEmpty()) { proxyTestFailed(error); return; }

    // A fresh, unsaved client only becomes ready after the DC key exchange.
    // Never reuse the user's session or issue a login RPC.
    m_probe = new MtprotoClient(m_proxyPanel);
    m_testButton->setEnabled(false);
    m_proxyHint->setStyleSheet(QString::fromLatin1("color:%1").arg(m_theme.secondary.name()));
    m_proxyHint->setText(tr("Testing Telegram handshake..."));
    connect(m_probe, SIGNAL(connected()), this, SLOT(proxyTestReady()));
    connect(m_probe, SIGNAL(disconnected(QString)), this, SLOT(proxyTestFailed(QString)));
    QTimer *timer = new QTimer(m_probe);
    timer->setSingleShot(true);
    connect(timer, SIGNAL(timeout()), this, SLOT(proxyTestTimeout()));
    timer->start(60000);
    m_probe->setObfuscation(AppController::decodeProxySecret(secret));
    m_probe->connectToDc(host, port.toInt(), 2);
}

void S60Ui::proxyTestTimeout()
{
    if (m_probe && sender()->parent() == m_probe) proxyTestFailed(tr("Timed out."));
}

void S60Ui::proxyTestReady()
{
    if (!m_probe || sender() != m_probe) return;
    resetProxyTest();
    m_proxyHint->setText(tr("Telegram DC 2 handshake succeeded. Proxy not saved by test."));
}

void S60Ui::proxyTestFailed(const QString &reason)
{
    if (!m_proxyPanel) return;
    resetProxyTest();
    m_proxyHint->setStyleSheet(QString::fromLatin1("color:%1").arg(m_theme.failed.name()));
    m_proxyHint->setText(tr("Test failed. %1").arg(reason.left(90)));
}

void S60Ui::saveProxy()
{
    if (m_voiceForm) {
        CallProxySettings c;
        if (!readVoiceProxy(c)) return;
        if (!c.save()) { m_proxyHint->setText(tr("Could not save call proxy.")); return; }
        m_voiceProxyEnabled = c.enabled;
        closeProxy();
        return;
    }
    if (m_modes[0]->isChecked()) {
        if (m_app->proxyEnabled()) m_app->setProxyEnabled(false);
    } else {
        const bool mt = m_modes[2]->isChecked();
        const QString host = m_proxyFields[0]->text().trimmed();
        const QString port = m_proxyFields[1]->text().trimmed();
        const QString user = mt ? QString() : m_proxyFields[2]->text();
        const QString pass = mt ? QString() : m_proxyFields[3]->text();
        const QString secret = mt ? m_proxyFields[4]->text().trimmed() : QString();
        const QString error = m_app->proxyValidationError(host, port, user, pass, mt, secret);
        if (!error.isEmpty()) {
            m_proxyHint->setStyleSheet(QString::fromLatin1("color:%1").arg(m_theme.failed.name()));
            m_proxyHint->setText(error);
            return;
        }
        if (!m_app->saveProxy(true, host, port, user, pass, mt ? 1 : 0, secret)) {
            m_proxyHint->setText(tr("Could not securely save the proxy."));
            return;
        }
    }
    closeProxy();
}

void S60Ui::closeProxy()
{
    if (!m_proxyPanel) return;
    resetProxyTest();
    m_proxyPanel->hide();
    m_proxyPanel->deleteLater();
    m_proxyPanel = 0;
    refreshUi();
    focusForPage();
}

void S60Ui::onOpenSettings()
{
    setTab(SettingsTab);
}

void S60Ui::onOpenChats()
{
    setTab(ChatsTab);
}

void S60Ui::onReconnect()
{
    m_app->reconnect();
}

void S60Ui::onVoiceCall()
{
    if (!canCallOpenChat()) return;
    m_app->startVoiceCall(m_app->chat()->peerKey());
}

void S60Ui::onCloseChat()
{
    m_tab = ChatsTab;
    setPage(TabsPage);
}

void S60Ui::onMarkRead()
{
    m_app->chat()->markRead();
}

void S60Ui::onAcceptSecret()
{
    m_app->chat()->acceptSecret();
}

void S60Ui::onDiscardSecret()
{
    m_app->chat()->discardSecret();
}

void S60Ui::onEndCallMenu()
{
    m_app->endVoiceCall();
}

void S60Ui::onMuteToggled(bool muted)
{
    m_app->setCallMuted(muted);
}

void S60Ui::showOptionsMenu()
{
    QMenu menu(this);
    const QString menuStyle = QString::fromLatin1(
        "QMenu { background-color: %1; color: %2; border: 1px solid %3; padding: 2px; }"
        "QMenu::item { padding: 8px 20px 8px 12px; }"
        "QMenu::item:selected { background-color: %4; color: %5; }"
        "QMenu::separator { height: 1px; background: %6; margin: 4px 6px; }")
        .arg(m_theme.window.name()).arg(m_theme.text.name()).arg(m_theme.softBorder.name())
        .arg(m_theme.tabSelected.name()).arg(m_theme.tabSelectedText.name())
        .arg(m_theme.divider.name());
    menu.setStyleSheet(menuStyle);

    if (m_page == ChatPage) {
        MessagesModel *chat = m_app->chat();
        if (canCallOpenChat() && !m_app->callActive()) {
            QAction *a = menu.addAction(tr("Voice call"));
            connect(a, SIGNAL(triggered()), this, SLOT(onVoiceCall()));
        }
        if (chat->canJoin()) {
            QAction *a = menu.addAction(tr("Join chat"));
            connect(a, SIGNAL(triggered()), this, SLOT(onJoinClicked()));
        }
        if (chat->isSecret()) {
            if (chat->secretState() == 1) {
                QAction *a = menu.addAction(tr("Accept secret chat"));
                connect(a, SIGNAL(triggered()), this, SLOT(onAcceptSecret()));
            }
            if (chat->secretState() == 0 || chat->secretState() == 1) {
                QAction *a = menu.addAction(tr("Discard secret chat"));
                connect(a, SIGNAL(triggered()), this, SLOT(onDiscardSecret()));
            }
        } else {
            QAction *a = menu.addAction(tr("Mark as read"));
            connect(a, SIGNAL(triggered()), this, SLOT(onMarkRead()));
        }
        menu.addSeparator();
        QAction *close = menu.addAction(tr("Close chat"));
        connect(close, SIGNAL(triggered()), this, SLOT(onCloseChat()));
    } else if (m_page == TabsPage && m_tab == ChatsTab) {
        QMenu *folders = menu.addMenu(tr("Folders"));
        folders->setStyleSheet(menuStyle);
        const QStringList names = m_app->chats()->folderNames();
        for (int i = 0; i < names.size(); ++i) {
            QAction *a = folders->addAction(names.at(i));
            a->setCheckable(true);
            a->setChecked(i == m_app->chats()->folder());
            a->setData(i);
            connect(a, SIGNAL(triggered()), this, SLOT(onFolderChosen()));
        }
        menu.addSeparator();
        QAction *refresh = menu.addAction(tr("Refresh"));
        connect(refresh, SIGNAL(triggered()), this, SLOT(onRefreshChats()));
        QAction *settings = menu.addAction(tr("Settings"));
        connect(settings, SIGNAL(triggered()), this, SLOT(onOpenSettings()));
    } else if (m_page == TabsPage && m_tab == CallsTab) {
        if (m_app->callActive()) {
            if (m_app->callMediaActive()) {
                QAction *mute = menu.addAction(tr("Mute"));
                mute->setCheckable(true);
                mute->setChecked(m_app->callMuted());
                connect(mute, SIGNAL(toggled(bool)), this, SLOT(onMuteToggled(bool)));
            }
            QAction *end = menu.addAction(tr("End call"));
            connect(end, SIGNAL(triggered()), this, SLOT(onEndCallMenu()));
            menu.addSeparator();
        }
        QAction *chats = menu.addAction(tr("Open chats"));
        connect(chats, SIGNAL(triggered()), this, SLOT(onOpenChats()));
    } else {
        QAction *reconnect = menu.addAction(tr("Reconnect"));
        connect(reconnect, SIGNAL(triggered()), this, SLOT(onReconnect()));
        QAction *chats = menu.addAction(tr("Open chats"));
        connect(chats, SIGNAL(triggered()), this, SLOT(onOpenChats()));
    }

    menu.exec(mapToGlobal(QPoint(4, height() - m_softH - 4)));
}

void S60Ui::confirmQuit()
{
    if (m_app->callActive()) {
        const QMessageBox::StandardButton answer = QMessageBox::question(
            this, tr("Quit"), tr("A call is in progress. End it and quit?"),
            QMessageBox::Yes | QMessageBox::No, QMessageBox::No);
        if (answer != QMessageBox::Yes) return;
        m_app->endVoiceCall();
    }
    close();
}

void S60Ui::confirmLogOut()
{
    const QMessageBox::StandardButton answer = QMessageBox::question(
        this, tr("Log out"), tr("Log out of this Telegram account?"),
        QMessageBox::Yes | QMessageBox::No, QMessageBox::No);
    if (answer == QMessageBox::Yes) m_app->signOut();
}

void S60Ui::showAbout()
{
    const QString text = tr("Symbigram %1\n\nA Telegram client for Symbian S60 5th Edition.\n\n"
                            "Telegram signaling and chat core: Symbigram.\n"
                            "Frontend: Discofi-style Qt Widgets.")
                             .arg(m_app->version());
    QMessageBox::information(this, tr("About Symbigram"), text, QMessageBox::Ok);
}

void S60Ui::setDark(bool dark)
{
    if (m_dark == dark) return;
    m_dark = dark;
    m_theme = s60Theme(dark);
    QSettings settings(QLatin1String("Symbigram"), QLatin1String("Symbigram"));
    settings.setValue(QLatin1String("ui/s60Theme"),
                      dark ? QLatin1String("dark") : QLatin1String("light"));
    applyTheme();
    refreshUi();
}

void S60Ui::resizeEvent(QResizeEvent *event)
{
    QWidget::resizeEvent(event);
    if (m_chatList) refreshUi();
}

// ---------------------------------------------------------------------------------------------
// Painting

void S60Ui::paintTopTabs(QPainter &p)
{
    const int w = width();
    p.fillRect(QRect(0, 0, w, m_topH), m_theme.tabBar);
    p.setPen(m_theme.divider);
    p.drawLine(0, m_topH - 1, w, m_topH - 1);

    const QString labels[3] = { tr("Chats"), tr("Calls"), tr("Settings") };
    for (int i = 0; i < 3; ++i) {
        const QRect cell(i * w / 3, 0, (i + 1) * w / 3 - i * w / 3, m_topH - 1);
        const bool selected = i == int(m_tab);
        if (selected) p.fillRect(cell, m_theme.tabSelected);
        drawElided(p, cell, labels[i], uiFont(15), selected ? m_theme.tabSelectedText : m_theme.tabText,
                   Qt::AlignCenter);
    }
}

void S60Ui::paintHeader(QPainter &p, const QString &title, const QString &subtitle)
{
    const int w = width();
    p.fillRect(QRect(0, 0, w, m_chatHeaderH), m_theme.headerBar);
    p.setPen(m_theme.divider);
    p.drawLine(0, m_chatHeaderH - 1, w, m_chatHeaderH - 1);
    drawElided(p, QRect(12, 7, w - 24, 24), title, uiFont(16, true), m_theme.headerText);
    if (!subtitle.isEmpty())
        drawElided(p, QRect(12, 31, w - 24, 18), subtitle.simplified(), uiFont(12),
                   m_theme.headerSecondary);
}

void S60Ui::paintLogin(QPainter &p)
{
    const int w = width();
    const bool login = m_app->state() == QLatin1String("login");
    p.setPen(m_theme.text);
    p.setFont(uiFont(24, true));
    p.drawText(QRect(16, 15, w - 32, 38), Qt::AlignLeft | Qt::AlignVCenter,
               login ? tr("Log in") : QString::fromLatin1("Symbigram"));

    if (!login) {
        drawEmptyState(p, QRect(0, 64, w, height() - 64 - m_softH), tr("Starting Symbigram..."),
                       tr("Connecting to Telegram."), m_theme);
        return;
    }

    if (m_loginStatusH > 0) {
        p.save();
        p.setFont(uiFont(14));
        p.setPen(m_theme.secondary);
        p.drawText(QRect(16, m_loginStatusY, w - 32, m_loginStatusH),
                   Qt::TextWordWrap | Qt::AlignLeft | Qt::AlignTop, m_app->loginStatus());
        p.restore();
    }
    if (m_loginErrorH > 0) {
        p.save();
        p.setFont(uiFont(13));
        p.setPen(m_theme.failed);
        p.drawText(QRect(16, m_loginErrorY, w - 32, m_loginErrorH),
                   Qt::TextWordWrap | Qt::AlignLeft | Qt::AlignTop, m_app->loginError());
        p.restore();
    }

    const int step = loginStep();
    const QString label = step == 2 ? tr("Password") : (step == 1 ? tr("Login code") : tr("Phone number"));
    p.save();
    p.setFont(uiFont(12, true));
    p.setPen(m_theme.secondary);
    p.drawText(QRect(16, m_loginLabelY, w - 32, 18), Qt::AlignLeft | Qt::AlignVCenter, label);
    p.restore();

    if (step == 2 && m_loginHintH > 0) {
        p.save();
        p.setFont(uiFont(12));
        p.setPen(m_theme.subtle);
        p.drawText(QRect(16, m_loginHintY, w - 32, m_loginHintH),
                   Qt::TextWordWrap | Qt::AlignLeft | Qt::AlignTop,
                   tr("Hint: %1").arg(m_app->passwordHint()));
        p.restore();
    }
}

void S60Ui::paintChatsEmpty(QPainter &p)
{
    QRect area(0, m_topH, width(), height() - m_topH - m_softH);
    const ChatsModel *chats = m_app->chats();
    if (chats->rowCount() > 0) return;
    if (chats->loading()) {
        drawEmptyState(p, area, tr("Loading chats..."), QString(), m_theme);
    } else {
        drawEmptyState(p, area, tr("No chats yet"),
                       tr("Chats from your Telegram account will appear here."), m_theme);
    }
}

void S60Ui::paintCalls(QPainter &p)
{
    const int w = width();
    const int top = m_topH;
    const int bottom = height() - m_softH;
    if (!m_app->callActive()) {
        const QString last = m_app->callMediaStatus();
        drawEmptyState(p, QRect(0, top, w, bottom - top),
                       last.isEmpty() ? tr("No calls") : tr("Last call"),
                       last.isEmpty() ? tr("Call history isn't available yet.") : last, m_theme);
        return;
    }

    const QString name = m_app->callPeerName().isEmpty() ? tr("Unknown") : m_app->callPeerName();
    const QString state = m_app->callState();
    QString stateText;
    if (state == QLatin1String("incoming")) stateText = tr("Incoming call");
    else if (state == QLatin1String("waiting")) stateText = tr("Calling...");
    else if (state == QLatin1String("connecting")) stateText = tr("Connecting...");
    else if (state == QLatin1String("active"))
        stateText = m_app->callMediaActive() ? tr("In call") : m_app->callMediaStatus();
    else stateText = tr("Call");

    drawElided(p, QRect(16, top + 62, w - 32, 36), name, uiFont(24, true), m_theme.text,
               Qt::AlignHCenter | Qt::AlignVCenter);
    drawElided(p, QRect(16, top + 104, w - 32, 26), stateText, uiFont(15), m_theme.secondary,
               Qt::AlignHCenter | Qt::AlignVCenter);
    if (state == QLatin1String("active") && m_app->callMediaActive()) {
        p.save();
        p.setFont(uiFont(30, true));
        p.setPen(m_theme.text);
        p.drawText(QRect(16, top + 136, w - 32, 46), Qt::AlignHCenter | Qt::AlignVCenter,
                   cellDuration(m_app->callDuration()));
        p.restore();
    }

    const int noteY = height() - m_softH - 56 - 28;
    const QString note = m_app->callMediaActive()
        ? (m_app->callMuted() ? tr("Encrypted voice - muted") : tr("Encrypted voice - 16 kHz Opus"))
        : tr("Call signaling only - audio is not connected yet.");
    drawElided(p, QRect(16, noteY, w - 32, 20), note, uiFont(11),
               m_theme.subtle, Qt::AlignHCenter | Qt::AlignVCenter);
}

void S60Ui::paintSettings(QPainter &p)
{
    const int w = width();
    const int top = m_topH;
    QString name = m_app->myName();
    if (name.isEmpty()) name = tr("Not signed in");
    QString account = name;
    if (!m_app->mySubtitle().isEmpty()) account += QLatin1String(" - ") + m_app->mySubtitle();

    for (int i = 0; i < SettingsCount; ++i) {
        const QRect row(0, top + i * SettingsRowHeight, w, SettingsRowHeight);
        if (row.top() >= height() - m_softH) break;
        p.fillRect(row, m_theme.window);
        p.setPen(m_theme.divider);
        p.drawLine(0, row.bottom(), w, row.bottom());

        QString title;
        QString subtitle;
        bool action = false;
        switch (i) {
        case 0:
            title = tr("Account");
            subtitle = account;
            break;
        case 1:
            title = tr("Theme");
            subtitle = m_dark ? tr("Dark") : tr("Light");
            action = true;
            break;
        case 2:
            title = tr("Connection and proxy");
            subtitle = connectionLabel() + QLatin1String(" / ") + (m_app->proxyEnabled()
                ? (m_app->proxyKind() == 1 ? tr("MTProto") : tr("SOCKS5")) : tr("Direct"));
            action = true;
            break;
        case 3:
            title = tr("Call proxy");
            subtitle = m_voiceProxyEnabled ? tr("SOCKS5 UDP / voice only") : tr("Off / voice uses your network");
            action = true;
            break;
        case 6:
            title = tr("Log out");
            subtitle = tr("Sign out of this Telegram account");
            action = true;
            break;
        case 4:
            title = tr("About Symbigram");
            subtitle = tr("Version %1").arg(m_app->version());
            action = true;
            break;
        case 5:
            title = tr("Live heap monitor");
#ifdef Q_OS_SYMBIAN
            subtitle = m_meterHeight ? tr("On / sampled every 3 seconds") : tr("Off / tap to enable");
            action = true;
#else
            subtitle = tr("Available on Symbian");
#endif
            break;
        default: break;
        }

        const int textW = w - 24 - (action ? 30 : 0);
        drawElided(p, QRect(12, row.top() + 9, textW, 22), title, uiFont(15, true),
                   i == 6 ? m_theme.failed : m_theme.text);
        drawElided(p, QRect(12, row.top() + 32, textW, 20), subtitle, uiFont(13),
                   m_theme.secondary);
        if (action) drawChevron(p, w - 20, row.center().y(), m_theme.subtle);
    }
}

// User::AllocSize reports this thread's allocator, not device RAM.
// Keep only two counters. The peak is a sample, not an allocation trace.
void S60Ui::sampleHeap()
{
#ifdef Q_OS_SYMBIAN
    if (!m_meterHeight || !isVisible() || isMinimized() || m_proxyPanel) return;
    TInt bytes = 0;
    User::AllocSize(bytes);
    const int used = bytes / 1024;
    if (m_heapKiB == used) return;
    m_heapKiB = used;
    m_peakKiB = qMax(m_peakKiB, used);
    update(0, height() - m_softH, width(), m_meterHeight);
#endif
}

void S60Ui::paintSoftKeys(QPainter &p)
{
    const int w = width();
    const int buttonHeight = m_softH - m_meterHeight;
    const int y = height() - buttonHeight;
    if (m_meterHeight) {
        const QRect strip(0, y - m_meterHeight, w, m_meterHeight);
        p.fillRect(strip, m_theme.tabBar);
        const QString label = m_heapKiB < 0 ? tr("Measuring heap...")
            : tr("Heap %1 KiB    Peak %2 KiB").arg(m_heapKiB).arg(m_peakKiB);
        drawElided(p, strip, label, uiFont(13, true), m_theme.tabText, Qt::AlignCenter);
    }
    p.fillRect(QRect(0, y, w, buttonHeight), m_theme.softBar);
    p.setPen(m_theme.softBorder);
    p.drawLine(0, y, w, y);

    const int margin = 2;
    const int gap = 2;
    const int bw = (w - 2 * margin - gap) / 2;
    const QRect left(margin, y + 2, bw, buttonHeight - 4);
    const QRect right(margin + bw + gap, y + 2, w - margin - (margin + bw + gap), buttonHeight - 4);
    const QStringList labels = QStringList() << m_softLeft << m_softRight;
    const QRect rects[2] = { left, right };
    for (int i = 0; i < 2; ++i) {
        if (labels.at(i).isEmpty()) continue;
        p.fillRect(rects[i], m_theme.softButton);
        p.setPen(m_theme.softBorder);
        p.setBrush(Qt::NoBrush);
        p.drawRect(rects[i].adjusted(0, 0, -1, -1));
        p.setFont(uiFont(16));
        p.setPen(m_theme.softText);
        p.drawText(rects[i], Qt::AlignCenter, labels.at(i));
    }
}

void S60Ui::paintEvent(QPaintEvent *event)
{
    QPainter p(this);
    if (m_meterHeight && event->rect().top() >= height() - m_softH) {
        paintSoftKeys(p);
        return;
    }
    p.setRenderHint(QPainter::Antialiasing, true);
    p.fillRect(rect(), m_theme.window);

    if (m_page == LoginPage) {
        paintLogin(p);
    } else if (m_page == ChatPage) {
        paintHeader(p, m_chatTitle, m_chatSubtitle);
        if (m_app->chat()->rowCount() == 0) {
            const QRect area(0, m_chatHeaderH, width(),
                             height() - m_chatHeaderH - m_softH - m_composerH);
            if (m_app->chat()->isSecret() && m_app->chat()->secretState() != 2) {
                if (m_app->chat()->secretState() == 1)
                    drawEmptyState(p, area, tr("Secret chat request"),
                                   tr("Use Options to accept or discard it."), m_theme);
                else
                    drawEmptyState(p, area, tr("Secret chat pending"),
                                   tr("Waiting for the other person to accept."), m_theme);
            } else if (m_app->chat()->loading()) {
                drawEmptyState(p, area, tr("Loading messages..."), QString(), m_theme);
            } else if (!m_app->chat()->error().isEmpty()) {
                drawEmptyState(p, area, tr("Couldn't load messages"), m_app->chat()->error(), m_theme);
            } else {
                drawEmptyState(p, area, tr("No messages yet"), QString(), m_theme);
            }
        }
    } else {
        paintTopTabs(p);
        if (m_tab == ChatsTab) paintChatsEmpty(p);
        else if (m_tab == CallsTab) paintCalls(p);
        else paintSettings(p);
    }
    paintSoftKeys(p);
}
