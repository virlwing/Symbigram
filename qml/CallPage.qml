// Symbigram - a Telegram client for Symbian Anna/Belle.
// Copyright (C) 2026 - GPL-3.0-or-later, see LICENSE.
//
// The voice-call screen: an incoming call with Answer/Decline, the outgoing and
// handshake states, and the connected call with a running duration. The MTProto
// signaling is in TelegramSession; audio transport is added separately.
import QtQuick 1.1
import com.nokia.symbian 1.1

Page {
    id: page
    objectName: "callPage"

    // Seconds since the call's start_date. A QML timer asks the controller once a
    // second; it never runs the clock itself, so it agrees with Telegram's time.
    property int elapsed: 0
    function durationText(seconds) {
        var s = seconds < 0 ? 0 : seconds
        var m = Math.floor(s / 60)
        var h = Math.floor(m / 60)
        var mm = m % 60
        var ss = s % 60
        if (h > 0) return h + ":" + (mm < 10 ? "0" : "") + mm + ":" + (ss < 10 ? "0" : "") + ss
        return mm + ":" + (ss < 10 ? "0" : "") + ss
    }

    Rectangle {
        anchors.fill: parent
        color: "#0b1118"
    }

    Column {
        anchors.horizontalCenter: parent.horizontalCenter
        anchors.top: parent.top
        anchors.topMargin: platformStyle.graphicSizeLarge * 2
        width: parent.width - 2 * platformStyle.paddingLarge
        spacing: platformStyle.paddingLarge

        Rectangle {
            width: platformStyle.graphicSizeLarge * 2.4
            height: width
            radius: width / 2
            color: "#28445f"
            anchors.horizontalCenter: parent.horizontalCenter
            Label {
                anchors.centerIn: parent
                text: app.callPeerName.length > 0 ? app.callPeerName.charAt(0).toUpperCase() : "?"
                color: "white"
                font.pixelSize: platformStyle.fontSizeLarge * 1.8
                font.bold: true
            }
        }

        Label {
            width: parent.width
            horizontalAlignment: Text.AlignHCenter
            elide: Text.ElideRight
            text: app.callPeerName
            color: "white"
            font.pixelSize: platformStyle.fontSizeLarge * 1.4
            font.bold: true
        }

        Label {
            width: parent.width
            horizontalAlignment: Text.AlignHCenter
            text: app.callIncoming ? qsTr("Incoming voice call")
                  : app.callEstablished ? qsTr("Connected")
                  : app.callState == "connecting" ? qsTr("Connecting...")
                  : qsTr("Calling...")
            color: app.callEstablished ? "#8fd18f" : "#9fb3c8"
            font.pixelSize: platformStyle.fontSizeMedium
        }

        Label {
            width: parent.width
            horizontalAlignment: Text.AlignHCenter
            visible: app.callEstablished
            text: page.durationText(page.elapsed)
            color: "white"
            font.pixelSize: platformStyle.fontSizeLarge * 1.2
            font.bold: true
        }

        Label {
            width: parent.width
            horizontalAlignment: Text.AlignHCenter
            wrapMode: Text.Wrap
            visible: app.callEstablished
            text: qsTr("End-to-end encrypted voice")
            color: "#9fb3c8"
            font.pixelSize: platformStyle.fontSizeSmall
        }
    }

    // Incoming: two equally sized buttons at the bottom.
    Row {
        anchors.bottom: parent.bottom
        anchors.bottomMargin: platformStyle.paddingLarge * 2
        anchors.horizontalCenter: parent.horizontalCenter
        spacing: platformStyle.paddingLarge
        visible: app.callIncoming

        Button {
            width: (page.width - 3 * platformStyle.paddingLarge) / 2
            text: qsTr("Decline")
            onClicked: app.declineVoiceCall()
        }
        Button {
            width: (page.width - 3 * platformStyle.paddingLarge) / 2
            text: qsTr("Answer")
            onClicked: app.acceptVoiceCall()
        }
    }

    // Outgoing / connecting: Cancel. Connected: End call.
    Button {
        anchors.bottom: parent.bottom
        anchors.bottomMargin: platformStyle.paddingLarge * 2
        anchors.horizontalCenter: parent.horizontalCenter
        width: page.width - 2 * platformStyle.paddingLarge
        visible: !app.callIncoming
        text: app.callEstablished ? qsTr("End call") : qsTr("Cancel")
        onClicked: app.endVoiceCall()
    }

    Timer {
        interval: 1000
        repeat: true
        running: page.visible && app.callEstablished
        onTriggered: page.elapsed = app.callDuration()
    }

    Connections {
        target: app
        onCallChanged: {
            if (app.callEstablished) page.elapsed = app.callDuration()
        }
    }
}
