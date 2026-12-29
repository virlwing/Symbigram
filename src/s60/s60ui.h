// Symbigram S60 - a Discofi-style Qt Widgets frontend.
// Copyright (C) 2026 - GPL-3.0-or-later, see LICENSE.
//
// This is deliberately a small, plain Qt Widgets shell: tab bar, flat list rows, two softkeys
// and a chat/phone/call view.  It binds directly to AppController, ChatsModel and
// MessagesModel; there is no parallel state or fake backend data.
#ifndef S60UI_H
#define S60UI_H

#include <QColor>
#include <QListView>
#include <QPoint>
#include <QStyledItemDelegate>
#include <QString>
#include <QTime>
#include <QWidget>

class MtprotoClient;
class CallProxy;
struct CallProxySettings;
class AppController;
class QKeyEvent;
class QLabel;
class QLineEdit;
class QMouseEvent;
class QPainter;
class QPropertyAnimation;
class QPushButton;
class QTimer;

struct S60Theme {
    QColor window;
    QColor text;
    QColor secondary;
    QColor subtle;
    QColor divider;
    QColor tabBar;
    QColor tabSelected;
    QColor tabText;
    QColor tabSelectedText;
    QColor headerBar;
    QColor headerText;
    QColor headerSecondary;
    QColor rowSelected;
    QColor softBar;
    QColor softButton;
    QColor softBorder;
    QColor softText;
    QColor accent;
    QColor date;
    QColor failed;
    QColor green;
    QColor red;
    QColor inputBg;
    QColor inputText;
    QColor inputBorder;
    QColor buttonBg;
    QColor buttonText;
    QColor buttonBorder;
};

S60Theme s60Theme(bool dark);

/// QListView with a touch drag/flick scroll.  Qt 4.7 has no public QScroller, and the plain
/// QListView would select a row on touch-down instead of scrolling a finger-dragged list.
class TouchListView : public QListView
{
public:
    explicit TouchListView(QWidget *parent = 0);
    void stopFlick();

protected:
    void mousePressEvent(QMouseEvent *event);
    void mouseMoveEvent(QMouseEvent *event);
    void mouseReleaseEvent(QMouseEvent *event);

private:
    void startFlick();

    bool m_dragging;
    QPoint m_pressPos;
    QPoint m_lastPos;
    QTime m_lastTime;
    qreal m_velocity;          // pixels per second, positive when the finger moves down
    int m_startValue;
    QPropertyAnimation *m_flick;
};

class S60ChatDelegate : public QStyledItemDelegate
{
public:
    explicit S60ChatDelegate(const S60Theme *theme, QObject *parent = 0);
    QSize sizeHint(const QStyleOptionViewItem &option, const QModelIndex &index) const;
    void paint(QPainter *painter, const QStyleOptionViewItem &option,
               const QModelIndex &index) const;

private:
    const S60Theme *m_theme;
};

class S60MessageDelegate : public QStyledItemDelegate
{
public:
    S60MessageDelegate(const S60Theme *theme, const int *rowWidth, const QString *peerTitle,
                       QObject *parent = 0);
    QSize sizeHint(const QStyleOptionViewItem &option, const QModelIndex &index) const;
    void paint(QPainter *painter, const QStyleOptionViewItem &option,
               const QModelIndex &index) const;

private:
    const S60Theme *m_theme;
    const int *m_rowWidth;
    const QString *m_peerTitle;
};

class S60Ui : public QWidget
{
    Q_OBJECT
public:
    explicit S60Ui(AppController *app, QWidget *parent = 0);
    ~S60Ui();

protected:
    void paintEvent(QPaintEvent *event);
    void resizeEvent(QResizeEvent *event);
    void mousePressEvent(QMouseEvent *event);
    void keyPressEvent(QKeyEvent *event);

private slots:
    void onStateChanged();
    void onLoginChanged();
    void onChatsRepaint();
    void onChatChanged();
    void onMessagesRepaint();
    void onChatListScrolled(int value);
    void onMessageListScrolled(int value);
    void onChatClicked(const QModelIndex &index);
    void onInitialLoaded(int firstUnreadRow);
    void onMessageAppended();
    void onOlderPrepended(int count);
    void onJumpToRow(int row);
    void onCallChanged();
    void onCallTick();
    void sampleHeap();
    void onRepaintUi();
    void onNoticeChanged();
    void onNoticeTimeout();
    void onLoginButtonClicked();
    void onComposerReturnPressed();
    void onComposerChanged(const QString &text);
    void onJoinClicked();
    void onAnswerClicked();
    void onDeclineClicked();
    void onFolderChosen();
    void onRefreshChats();
    void onOpenSettings();
    void openProxy();
    void closeProxy();
    void saveProxy();
    void testMtProxy();
    void pollCallProxy();
    void proxyTestReady();
    void proxyTestFailed(const QString &reason);
    void proxyTestTimeout();
    void resetProxyTest();
    void updateProxyFields();
    void proxyKeyPressed();
    void updateProxyKeys();
    void onOpenChats();
    void onReconnect();
    void onVoiceCall();
    void onCloseChat();
    void onMarkRead();
    void onAcceptSecret();
    void onDiscardSecret();
    void onEndCallMenu();
    void onMuteToggled(bool muted);

private:
    enum Page { LoginPage, TabsPage, ChatPage };
    enum Tab { ChatsTab, CallsTab, SettingsTab };

    void setPage(Page page);
    void setTab(Tab tab);
    void focusForPage();
    void refreshUi();
    void refreshControls();
    void refreshSoftKeys();
    void layoutChildren();
    void layoutLogin();
    void layoutCallButtons();
    void applyTheme();
    void setDark(bool dark);
    void positionToast();
    void activateSoftKey(bool left);
    void showOptionsMenu();
    void confirmQuit();
    void confirmLogOut();
    void showAbout();
    int settingsRowAt(int y) const;
    int loginStep() const;            // 0 phone, 1 code, 2 password
    QString connectionLabel() const;
    QString cellDuration(int seconds) const;
    bool canCallOpenChat() const;
    bool onSoftKey(int x, int y, bool *left);

    void paintTopTabs(QPainter &p);
    void paintHeader(QPainter &p, const QString &title, const QString &subtitle);
    void paintLogin(QPainter &p);
    void paintChatsEmpty(QPainter &p);
    void paintCalls(QPainter &p);
    void paintSettings(QPainter &p);
    void paintSoftKeys(QPainter &p);

    AppController *m_app;
    S60Theme m_theme;
    bool m_dark;
    S60ChatDelegate *m_chatDelegate;
    S60MessageDelegate *m_messageDelegate;
    TouchListView *m_chatList;
    TouchListView *m_messageList;
    QLineEdit *m_phone;
    QLineEdit *m_code;
    QLineEdit *m_password;
    QLineEdit *m_composer;
    QPushButton *m_loginButton;
    QWidget *m_proxyPanel;
    MtprotoClient *m_probe;
    CallProxy *m_voiceProbe;
    bool m_voiceForm;
    bool m_voiceProxyEnabled;
    void showProxyForm(bool voice);
    bool readVoiceProxy(CallProxySettings &config);
    QPushButton *m_testButton;
    int m_proxyTarget;
    bool eventFilter(QObject *object, QEvent *event);
    QPushButton *m_modes[3];
    QLabel *m_proxyLabels[5];
    QLineEdit *m_proxyFields[5];
    QLabel *m_proxyHint;
    QWidget *m_proxyKeyboard;
    QPushButton *m_proxyKeys[44];
    bool m_proxySymbols;
    bool m_proxyUpper;
    QPushButton *m_joinButton;
    QPushButton *m_callAnswer;
    QPushButton *m_callDecline;
    QLabel *m_toast;
    QTimer *m_noticeTimer;
    QTimer *m_callTimer;
    QTimer *m_heapTimer;
    int m_heapKiB;
    int m_peakKiB;
    int m_meterHeight;

    Page m_page;
    Tab m_tab;
    int m_softH;
    int m_topH;
    int m_chatHeaderH;
    int m_composerH;
    int m_messageWidth;
    QString m_softLeft;
    QString m_softRight;
    QString m_notice;
    QString m_chatTitle;
    QString m_chatSubtitle;
    bool m_forceBottom;

    // Geometry of the login page's painted lines, filled in by layoutLogin() so the painter
    // and the QLineEdit children always agree.
    int m_loginStatusY;
    int m_loginStatusH;
    int m_loginErrorY;
    int m_loginErrorH;
    int m_loginLabelY;
    int m_loginFieldY;
    int m_loginHintY;
    int m_loginHintH;
    int m_loginButtonY;
};

#endif // S60UI_H
