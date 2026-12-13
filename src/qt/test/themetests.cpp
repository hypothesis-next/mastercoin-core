// Copyright (c) 2026 The Mastercoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <qt/test/themetests.h>

#include <qt/mastercointheme.h>

#include <QApplication>
#include <QColor>
#include <QPalette>

void ThemeTests::modeParsingRoundtrip()
{
    QCOMPARE(MastercoinTheme::parseMode(QStringLiteral("dark")), MastercoinTheme::Mode::Dark);
    QCOMPARE(MastercoinTheme::parseMode(QStringLiteral("LIGHT")), MastercoinTheme::Mode::Light);
    QCOMPARE(MastercoinTheme::parseMode(QStringLiteral("system")), MastercoinTheme::Mode::System);
    QCOMPARE(MastercoinTheme::parseMode(QStringLiteral("classic")), MastercoinTheme::Mode::System);
    QCOMPARE(MastercoinTheme::parseMode(QStringLiteral("unknown")), MastercoinTheme::Mode::Dark);

    QCOMPARE(MastercoinTheme::modeToString(MastercoinTheme::Mode::Dark), QStringLiteral("dark"));
    QCOMPARE(MastercoinTheme::modeToString(MastercoinTheme::Mode::Light), QStringLiteral("light"));
    QCOMPARE(MastercoinTheme::modeToString(MastercoinTheme::Mode::System), QStringLiteral("system"));
}

void ThemeTests::darkAndLightPalettesUseMastercoinBlue()
{
    const QPalette dark = MastercoinTheme::buildPalette(MastercoinTheme::Mode::Dark);
    QCOMPARE(dark.color(QPalette::Highlight), QColor(0x01, 0x6f, 0xa2));
    QVERIFY(dark.color(QPalette::Window).lightness() < 40);
    QVERIFY(dark.color(QPalette::WindowText).lightness() > 200);

    const QPalette light = MastercoinTheme::buildPalette(MastercoinTheme::Mode::Light);
    QCOMPARE(light.color(QPalette::Highlight), QColor(0x01, 0x6f, 0xa2));
    QVERIFY(light.color(QPalette::Window).lightness() > 220);
    QVERIFY(light.color(QPalette::WindowText).lightness() < 60);
}

void ThemeTests::styleSheetsIncludeSidebarAndApplyCleanly()
{
    const QString darkQss = MastercoinTheme::buildStyleSheet(MastercoinTheme::Mode::Dark);
    QVERIFY(darkQss.contains(QStringLiteral("#mastercoinSidebar")));
    QVERIFY(darkQss.contains(QStringLiteral("#016fa2")));
    QVERIFY(darkQss.contains(QStringLiteral("#084987")));

    const QString lightQss = MastercoinTheme::buildStyleSheet(MastercoinTheme::Mode::Light);
    QVERIFY(lightQss.contains(QStringLiteral("#mastercoinSidebar")));
    QVERIFY(lightQss.contains(QStringLiteral("#016fa2")));

    QVERIFY(MastercoinTheme::buildStyleSheet(MastercoinTheme::Mode::System).isEmpty());

    QApplication* app = qobject_cast<QApplication*>(QCoreApplication::instance());
    QVERIFY(app != nullptr);
    MastercoinTheme::apply(*app, MastercoinTheme::Mode::Dark);
    QVERIFY(app->styleSheet().contains(QStringLiteral("#mastercoinSidebar")));
    MastercoinTheme::apply(*app, MastercoinTheme::Mode::Light);
    QVERIFY(app->styleSheet().contains(QStringLiteral("#f3f7fc")));
    MastercoinTheme::apply(*app, MastercoinTheme::Mode::Dark);
}
