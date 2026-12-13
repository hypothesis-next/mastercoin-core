// Copyright (c) 2026 The Mastercoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_QT_MASTERCOINTHEME_H
#define BITCOIN_QT_MASTERCOINTHEME_H

#include <QPalette>
#include <QString>

class QApplication;

/**
 * Modern Mastercoin-Qt theme system (Monero-GUI-caliber left-sidebar layout
 * styled in authentic Mastercoin Blue: #016fa2 -> #045c95 -> #084987).
 */
namespace MastercoinTheme {

enum class Mode {
    Dark,
    Light,
    System,
};

constexpr const char* SETTINGS_KEY_THEME = "strMastercoinTheme";

/** Parse "dark", "light", or "system" (defaults to Dark). */
Mode parseMode(const QString& name);

/** Canonical string name ("dark", "light", or "system"). */
QString modeToString(Mode mode);

/** Build the QPalette for the selected Mastercoin theme. */
QPalette buildPalette(Mode mode);

/** Build the complete Qt QSS stylesheet for the selected Mastercoin theme. */
QString buildStyleSheet(Mode mode);

/** Apply Fusion style, QPalette, and QSS stylesheet to the QApplication. */
void apply(QApplication& app, Mode mode);

} // namespace MastercoinTheme

#endif // BITCOIN_QT_MASTERCOINTHEME_H
