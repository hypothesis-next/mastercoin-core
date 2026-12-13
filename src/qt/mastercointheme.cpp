// Copyright (c) 2026 The Mastercoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <qt/mastercointheme.h>

#include <QApplication>
#include <QColor>
#include <QStyle>
#include <QStyleFactory>

namespace MastercoinTheme {

Mode parseMode(const QString& name)
{
    const QString lower = name.trimmed().toLower();
    if (lower == QStringLiteral("light")) return Mode::Light;
    if (lower == QStringLiteral("system") || lower == QStringLiteral("classic")) return Mode::System;
    return Mode::Dark;
}

QString modeToString(Mode mode)
{
    switch (mode) {
    case Mode::Light: return QStringLiteral("light");
    case Mode::System: return QStringLiteral("system");
    case Mode::Dark:
    default:
        return QStringLiteral("dark");
    }
}

QPalette buildPalette(Mode mode)
{
    if (mode == Mode::System) {
        return QApplication::style() ? QApplication::style()->standardPalette() : QPalette();
    }

    QPalette p;
    if (mode == Mode::Light) {
        // Mastercoin Clean Light — crisp porcelain canvas + official Mastercoin Blue (#016fa2 -> #084987)
        p.setColor(QPalette::Window, QColor(0xf3, 0xf7, 0xfc));
        p.setColor(QPalette::WindowText, QColor(0x0f, 0x1c, 0x2e));
        p.setColor(QPalette::Base, QColor(0xff, 0xff, 0xff));
        p.setColor(QPalette::AlternateBase, QColor(0xeb, 0xf2, 0xfa));
        p.setColor(QPalette::ToolTipBase, QColor(0x0b, 0x16, 0x28));
        p.setColor(QPalette::ToolTipText, QColor(0xf0, 0xf7, 0xff));
        p.setColor(QPalette::Text, QColor(0x0f, 0x1c, 0x2e));
        p.setColor(QPalette::Button, QColor(0xe6, 0xef, 0xf9));
        p.setColor(QPalette::ButtonText, QColor(0x0f, 0x1c, 0x2e));
        p.setColor(QPalette::BrightText, QColor(0xff, 0xff, 0xff));
        p.setColor(QPalette::Highlight, QColor(0x01, 0x6f, 0xa2));
        p.setColor(QPalette::HighlightedText, QColor(0xff, 0xff, 0xff));
        p.setColor(QPalette::Link, QColor(0x04, 0x5c, 0x95));
        p.setColor(QPalette::LinkVisited, QColor(0x08, 0x49, 0x87));
        p.setColor(QPalette::Mid, QColor(0xc9, 0xd8, 0xea));
        p.setColor(QPalette::Dark, QColor(0xa6, 0xbc, 0xd4));
        p.setColor(QPalette::Disabled, QPalette::Text, QColor(0x88, 0x9b, 0xb2));
        p.setColor(QPalette::Disabled, QPalette::ButtonText, QColor(0x88, 0x9b, 0xb2));
        return p;
    }

    // Mastercoin Obsidian Dark (Default) — deep navy-obsidian + official Mastercoin Blue (#016fa2 / #1ea3de)
    p.setColor(QPalette::Window, QColor(0x0a, 0x10, 0x1b));
    p.setColor(QPalette::WindowText, QColor(0xe6, 0xf0, 0xff));
    p.setColor(QPalette::Base, QColor(0x0f, 0x18, 0x29));
    p.setColor(QPalette::AlternateBase, QColor(0x14, 0x20, 0x36));
    p.setColor(QPalette::ToolTipBase, QColor(0x12, 0x22, 0x3a));
    p.setColor(QPalette::ToolTipText, QColor(0xeb, 0xf5, 0xff));
    p.setColor(QPalette::Text, QColor(0xe6, 0xf0, 0xff));
    p.setColor(QPalette::Button, QColor(0x13, 0x21, 0x38));
    p.setColor(QPalette::ButtonText, QColor(0xe6, 0xf0, 0xff));
    p.setColor(QPalette::BrightText, QColor(0xff, 0xff, 0xff));
    p.setColor(QPalette::Highlight, QColor(0x01, 0x6f, 0xa2));
    p.setColor(QPalette::HighlightedText, QColor(0xff, 0xff, 0xff));
    p.setColor(QPalette::Link, QColor(0x28, 0xb4, 0xf0));
    p.setColor(QPalette::LinkVisited, QColor(0x58, 0xa6, 0xff));
    p.setColor(QPalette::Mid, QColor(0x1e, 0x32, 0x52));
    p.setColor(QPalette::Dark, QColor(0x07, 0x0c, 0x15));
    p.setColor(QPalette::Disabled, QPalette::WindowText, QColor(0x5c, 0x73, 0x96));
    p.setColor(QPalette::Disabled, QPalette::Text, QColor(0x5c, 0x73, 0x96));
    p.setColor(QPalette::Disabled, QPalette::ButtonText, QColor(0x5c, 0x73, 0x96));
    return p;
}

QString buildStyleSheet(Mode mode)
{
    if (mode == Mode::System) {
        return QString();
    }

    if (mode == Mode::Light) {
        return QStringLiteral(R"QSS(
QMainWindow, QDialog, QWidget {
    background-color: #f3f7fc;
    color: #0f1c2e;
    font-size: 13px;
}

QMenuBar {
    background-color: #ffffff;
    color: #16263d;
    border-bottom: 1px solid #d5e2f0;
    padding: 3px 6px;
}
QMenuBar::item {
    background: transparent;
    padding: 5px 10px;
    border-radius: 5px;
}
QMenuBar::item:selected {
    background-color: #e4effa;
    color: #045c95;
}
QMenu {
    background-color: #ffffff;
    color: #0f1c2e;
    border: 1px solid #c9d9eb;
    border-radius: 8px;
    padding: 4px;
}
QMenu::item {
    padding: 6px 24px 6px 12px;
    border-radius: 5px;
}
QMenu::item:selected {
    background-color: #016fa2;
    color: #ffffff;
}
QMenu::separator {
    height: 1px;
    background: #dbe6f2;
    margin: 4px 8px;
}

/* Monero-inspired Left Vertical Sidebar in Mastercoin Blue */
QToolBar#mastercoinSidebar {
    background: qlineargradient(x1:0, y1:0, x2:0, y2:1, stop:0 #062b52, stop:0.55 #043d70, stop:1 #06264a);
    border: none;
    border-right: 1px solid #0a4e86;
    padding: 10px 8px;
    spacing: 4px;
    min-width: 196px;
}
QToolBar#mastercoinSidebar QToolButton {
    background: transparent;
    color: #d7ecff;
    border: none;
    border-left: 3px solid transparent;
    border-radius: 8px;
    padding: 9px 12px;
    text-align: left;
    font-size: 13px;
    font-weight: 500;
    min-width: 168px;
}
QToolBar#mastercoinSidebar QToolButton:hover {
    background-color: rgba(255, 255, 255, 0.10);
    color: #ffffff;
}
QToolBar#mastercoinSidebar QToolButton:checked {
    background: qlineargradient(x1:0, y1:0, x2:1, y2:0, stop:0 rgba(1, 111, 162, 0.95), stop:1 rgba(8, 73, 135, 0.90));
    color: #ffffff;
    border-left: 3px solid #67d4ff;
    font-weight: 600;
}
QToolBar#mastercoinSidebar QToolButton:disabled {
    color: rgba(215, 236, 255, 0.35);
}
QToolBar#mastercoinSidebar QLabel {
    background: transparent;
    color: #e6f4ff;
}
QToolBar#mastercoinSidebar QComboBox {
    background-color: rgba(7, 25, 48, 0.65);
    color: #ffffff;
    border: 1px solid rgba(103, 212, 255, 0.35);
    border-radius: 6px;
    padding: 5px 8px;
}

QGroupBox {
    background-color: #ffffff;
    border: 1px solid #d5e2f0;
    border-radius: 10px;
    margin-top: 14px;
    padding: 14px 12px 12px 12px;
    font-weight: 600;
    color: #084987;
}
QGroupBox::title {
    subcontrol-origin: margin;
    subcontrol-position: top left;
    left: 12px;
    padding: 0 6px;
    color: #045c95;
}

QLineEdit, QPlainTextEdit, QTextEdit, QSpinBox, QDoubleSpinBox, QComboBox {
    background-color: #ffffff;
    color: #0f1c2e;
    border: 1px solid #c3d4e6;
    border-radius: 7px;
    padding: 6px 10px;
    selection-background-color: #016fa2;
    selection-color: #ffffff;
}
QLineEdit:focus, QPlainTextEdit:focus, QTextEdit:focus, QSpinBox:focus, QComboBox:focus {
    border: 1.5px solid #016fa2;
}

QPushButton {
    background: qlineargradient(x1:0, y1:0, x2:0, y2:1, stop:0 #016fa2, stop:1 #084987);
    color: #ffffff;
    border: 1px solid #045c95;
    border-radius: 7px;
    padding: 7px 14px;
    font-weight: 600;
}
QPushButton:hover {
    background: qlineargradient(x1:0, y1:0, x2:0, y2:1, stop:0 #0a82ba, stop:1 #045c95);
}
QPushButton:pressed {
    background-color: #084987;
}
QPushButton:disabled {
    background: #d5e0ec;
    color: #7d92ab;
    border-color: #c5d3e3;
}

QTabWidget::pane {
    background-color: #ffffff;
    border: 1px solid #d5e2f0;
    border-radius: 8px;
    padding: 6px;
}
QTabBar::tab {
    background-color: #e6eff9;
    color: #355070;
    border: 1px solid #d0deee;
    border-bottom: none;
    border-top-left-radius: 7px;
    border-top-right-radius: 7px;
    padding: 7px 16px;
    margin-right: 3px;
    font-weight: 500;
}
QTabBar::tab:selected {
    background-color: #ffffff;
    color: #016fa2;
    font-weight: 600;
}

QTableView, QTableWidget, QTreeView, QListView {
    background-color: #ffffff;
    alternate-background-color: #f4f8fd;
    color: #0f1c2e;
    border: 1px solid #d5e2f0;
    border-radius: 8px;
    gridline-color: #e6eef7;
    selection-background-color: #016fa2;
    selection-color: #ffffff;
}
QHeaderView::section {
    background-color: #ebf2fa;
    color: #244061;
    border: none;
    border-bottom: 1px solid #d0deee;
    padding: 7px 10px;
    font-weight: 600;
}

QStatusBar {
    background-color: #ffffff;
    color: #284260;
    border-top: 1px solid #d5e2f0;
    padding: 2px 8px;
}
QProgressBar {
    background-color: #e2ecf7;
    border: 1px solid #c5d7eb;
    border-radius: 7px;
    text-align: center;
    color: #0f1c2e;
    min-height: 16px;
}
QProgressBar::chunk {
    background: qlineargradient(x1:0, y1:0, x2:1, y2:0, stop:0 #084987, stop:1 #016fa2);
    border-radius: 6px;
}

QScrollBar:vertical {
    background: transparent;
    width: 8px;
    margin: 2px;
}
QScrollBar::handle:vertical {
    background: #b8cde3;
    border-radius: 4px;
    min-height: 28px;
}
QScrollBar::handle:vertical:hover {
    background: #016fa2;
}
QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical {
    height: 0px;
}
)QSS");
    }

    // Mastercoin Obsidian Dark (Default) — official Mastercoin Blue (#016fa2 -> #045c95 -> #084987)
    return QStringLiteral(R"QSS(
QMainWindow, QDialog, QWidget {
    background-color: #0a101b;
    color: #e6f0ff;
    font-size: 13px;
}

QMenuBar {
    background-color: #070c15;
    color: #c9ddf5;
    border-bottom: 1px solid #16243d;
    padding: 3px 6px;
}
QMenuBar::item {
    background: transparent;
    padding: 5px 10px;
    border-radius: 5px;
}
QMenuBar::item:selected {
    background-color: #13233d;
    color: #ffffff;
}
QMenu {
    background-color: #0f1829;
    color: #e6f0ff;
    border: 1px solid #1f3354;
    border-radius: 8px;
    padding: 4px;
}
QMenu::item {
    padding: 6px 24px 6px 12px;
    border-radius: 5px;
}
QMenu::item:selected {
    background-color: #016fa2;
    color: #ffffff;
}
QMenu::separator {
    height: 1px;
    background: #1b2c47;
    margin: 4px 8px;
}

/* Monero-GUI-caliber Left Vertical Navigation Rail in Mastercoin Blue */
QToolBar#mastercoinSidebar {
    background: qlineargradient(x1:0, y1:0, x2:0, y2:1, stop:0 #08101d, stop:0.65 #070e1a, stop:1 #061326);
    border: none;
    border-right: 1px solid #162742;
    padding: 10px 8px;
    spacing: 4px;
    min-width: 196px;
}
QToolBar#mastercoinSidebar QToolButton {
    background: transparent;
    color: #9fb8d9;
    border: none;
    border-left: 3px solid transparent;
    border-radius: 8px;
    padding: 9px 12px;
    text-align: left;
    font-size: 13px;
    font-weight: 500;
    min-width: 168px;
}
QToolBar#mastercoinSidebar QToolButton:hover {
    background-color: #111e33;
    color: #f0f7ff;
}
QToolBar#mastercoinSidebar QToolButton:checked {
    background: qlineargradient(x1:0, y1:0, x2:1, y2:0, stop:0 rgba(1, 111, 162, 0.36), stop:1 rgba(8, 73, 135, 0.22));
    color: #ffffff;
    border-left: 3px solid #1ea3de;
    font-weight: 600;
}
QToolBar#mastercoinSidebar QToolButton:disabled {
    color: #3f526e;
}
QToolBar#mastercoinSidebar QLabel {
    background: transparent;
    color: #c9ddf5;
}
QToolBar#mastercoinSidebar QComboBox {
    background-color: #0f1b2e;
    color: #e6f0ff;
    border: 1px solid #1f3557;
    border-radius: 6px;
    padding: 5px 8px;
}

QGroupBox {
    background-color: #10192b;
    border: 1px solid #1c2e4d;
    border-radius: 10px;
    margin-top: 14px;
    padding: 14px 12px 12px 12px;
    font-weight: 600;
    color: #6bc6f5;
}
QGroupBox::title {
    subcontrol-origin: margin;
    subcontrol-position: top left;
    left: 12px;
    padding: 0 6px;
    color: #6bc6f5;
}

QFrame[frameShape="4"], QFrame[frameShape="5"] {
    color: #1b2d4a;
}

QLineEdit, QPlainTextEdit, QTextEdit, QSpinBox, QDoubleSpinBox, QComboBox {
    background-color: #0c1424;
    color: #edf4ff;
    border: 1px solid #1e3354;
    border-radius: 7px;
    padding: 6px 10px;
    selection-background-color: #016fa2;
    selection-color: #ffffff;
}
QLineEdit:focus, QPlainTextEdit:focus, QTextEdit:focus, QSpinBox:focus, QComboBox:focus {
    border: 1.5px solid #1ea3de;
    background-color: #0e182b;
}
QLineEdit:disabled, QPlainTextEdit:disabled, QComboBox:disabled {
    background-color: #0b111e;
    color: #566b8c;
}
QComboBox::drop-down {
    border: none;
    width: 22px;
}
QComboBox QAbstractItemView {
    background-color: #0f1829;
    color: #e6f0ff;
    border: 1px solid #22385c;
    selection-background-color: #016fa2;
    selection-color: #ffffff;
}

QPushButton {
    background: qlineargradient(x1:0, y1:0, x2:0, y2:1, stop:0 #016fa2, stop:1 #084987);
    color: #ffffff;
    border: 1px solid #0e7bb0;
    border-radius: 7px;
    padding: 7px 14px;
    font-weight: 600;
}
QPushButton:hover {
    background: qlineargradient(x1:0, y1:0, x2:0, y2:1, stop:0 #0c84bc, stop:1 #045c95);
    border-color: #29b6f6;
}
QPushButton:pressed {
    background-color: #063d72;
}
QPushButton:disabled {
    background: #141e30;
    color: #4f6485;
    border-color: #1b2a42;
}

QCheckBox, QRadioButton {
    spacing: 8px;
    color: #dce9fa;
}
QCheckBox::indicator {
    width: 16px;
    height: 16px;
    border-radius: 4px;
    border: 1px solid #2b4875;
    background-color: #0c1424;
}
QCheckBox::indicator:checked {
    background-color: #016fa2;
    border-color: #29b6f6;
}

QTabWidget::pane {
    background-color: #10192b;
    border: 1px solid #1c2e4d;
    border-radius: 8px;
    padding: 6px;
}
QTabBar::tab {
    background-color: #0d1626;
    color: #8ea7cc;
    border: 1px solid #1a2b47;
    border-bottom: none;
    border-top-left-radius: 7px;
    border-top-right-radius: 7px;
    padding: 7px 16px;
    margin-right: 3px;
    font-weight: 500;
}
QTabBar::tab:hover {
    color: #e6f0ff;
    background-color: #132138;
}
QTabBar::tab:selected {
    background-color: #10192b;
    color: #6bc6f5;
    border-top: 2px solid #016fa2;
    font-weight: 600;
}

QTableView, QTableWidget, QTreeView, QListView {
    background-color: #0d1626;
    alternate-background-color: #111d33;
    color: #e6f0ff;
    border: 1px solid #1c2e4d;
    border-radius: 8px;
    gridline-color: #162640;
    selection-background-color: #016fa2;
    selection-color: #ffffff;
}
QHeaderView::section {
    background-color: #0a1220;
    color: #8ab2db;
    border: none;
    border-bottom: 1px solid #1c2e4d;
    padding: 7px 10px;
    font-weight: 600;
}

QStatusBar {
    background-color: #070c15;
    color: #93add1;
    border-top: 1px solid #16243d;
    padding: 2px 8px;
}
QProgressBar {
    background-color: #0e182b;
    border: 1px solid #1e3354;
    border-radius: 7px;
    text-align: center;
    color: #e6f0ff;
    min-height: 16px;
}
QProgressBar::chunk {
    background: qlineargradient(x1:0, y1:0, x2:1, y2:0, stop:0 #084987, stop:1 #016fa2);
    border-radius: 6px;
}

QScrollBar:vertical {
    background: transparent;
    width: 8px;
    margin: 2px;
}
QScrollBar::handle:vertical {
    background: #1f3557;
    border-radius: 4px;
    min-height: 28px;
}
QScrollBar::handle:vertical:hover {
    background: #016fa2;
}
QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical {
    height: 0px;
}
QScrollBar:horizontal {
    background: transparent;
    height: 8px;
    margin: 2px;
}
QScrollBar::handle:horizontal {
    background: #1f3557;
    border-radius: 4px;
    min-width: 28px;
}
QScrollBar::handle:horizontal:hover {
    background: #016fa2;
}
QScrollBar::add-line:horizontal, QScrollBar::sub-line:horizontal {
    width: 0px;
}
)QSS");
}

void apply(QApplication& app, Mode mode)
{
    if (mode != Mode::System) {
        if (QStyle* fusion = QStyleFactory::create(QStringLiteral("Fusion"))) {
            app.setStyle(fusion);
        }
    }
    app.setPalette(buildPalette(mode));
    app.setStyleSheet(buildStyleSheet(mode));
}

} // namespace MastercoinTheme
