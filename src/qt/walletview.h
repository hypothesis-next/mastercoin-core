// Copyright (c) 2011-2021 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_QT_WALLETVIEW_H
#define BITCOIN_QT_WALLETVIEW_H

#include <consensus/amount.h>
#include <qt/bitcoinunits.h>

#include <QStackedWidget>

class BalancesDialog;
class ClientModel;
class CommerceDialog;
class LightModeDialog;
class OverviewPage;
class PlatformStyle;
class QsbDialog;
class ReceiveCoinsDialog;
class SendCoinsDialog;
class SendMPDialog;
class ShieldedDialog;
class TradeHistoryDialog;
class LookupSPDialog;
class LookupTXDialog;
class LookupAddressDialog;
class MetaDExDialog;
class MetaDExCancelDialog;
class SendCoinsRecipient;
class TransactionView;
class TXHistoryDialog;
class WalletModel;
class AddressBookPage;

QT_BEGIN_NAMESPACE
class QModelIndex;
class QProgressDialog;
class QTabWidget;
QT_END_NAMESPACE

/*
  WalletView class. This class represents the view to a single wallet.
  It was added to support multiple wallet functionality. Each wallet gets its own WalletView instance.
  It communicates with both the client and the wallet models to give the user an up-to-date view of the
  current core state.
*/
class WalletView : public QStackedWidget
{
    Q_OBJECT

public:
    explicit WalletView(WalletModel* wallet_model, const PlatformStyle* platformStyle, QWidget* parent);
    ~WalletView();

    /** Set the client model.
        The client model represents the part of the core that communicates with the P2P network, and is wallet-agnostic.
    */
    void setClientModel(ClientModel *clientModel);
    WalletModel* getWalletModel() const noexcept { return walletModel; }

    bool handlePaymentRequest(const SendCoinsRecipient& recipient);

    void showOutOfSyncWarning(bool fShow);

private:
    ClientModel *clientModel;

    //!
    //! The wallet model represents a bitcoin wallet, and offers access to
    //! the list of transactions, address book and sending functionality.
    //!
    WalletModel* const walletModel;

    OverviewPage *overviewPage;
    BalancesDialog *balancesPage;
    QWidget *transactionsPage;
    QWidget *exchangePage;
    QWidget *smartPropertyPage;
    QWidget *toolboxPage;
    ShieldedDialog *shieldedPage;
    CommerceDialog *commercePage;
    QsbDialog *qsbPage;
    LightModeDialog *lightPage;
    ReceiveCoinsDialog *receiveCoinsPage;
    AddressBookPage *usedSendingAddressesPage;
    AddressBookPage *usedReceivingAddressesPage;
    QWidget *sendCoinsPage;
    SendCoinsDialog *sendCoinsTab;
    SendMPDialog *sendMPTab;
    LookupSPDialog *spLookupTab;
    LookupTXDialog *txLookupTab;
    LookupAddressDialog *addressLookupTab;
    TradeHistoryDialog *tradeHistoryTab;
    MetaDExDialog *metaDExTab;
    MetaDExCancelDialog *cancelTab;
    TransactionView *transactionView;
    TXHistoryDialog *mpTXTab;
    QWidget *bitcoinTXTab;

    QProgressDialog* progressDialog{nullptr};
    const PlatformStyle *platformStyle;

    QTabWidget *txTabHolder;
    QTabWidget *sendTabHolder;

public Q_SLOTS:
    /** Switch to overview (home) page */
    void gotoOverviewPage();
    /** Switch to balances page */
    void gotoBalancesPage();
    /** Switch to exchange page */
    void gotoExchangePage();
    /** Switch to history (transactions) page */
    void gotoHistoryPage();
    /** Switch to receive coins page */
    void gotoReceiveCoinsPage();
    /** Switch to send coins page */
    void gotoSendCoinsPage(QString addr = "");
    /** Switch specifically to omni tx history tab */
    void gotoOmniHistoryTab();
    /** Switch specifically to bitcoin tx history tab */
    void gotoBitcoinHistoryTab();
    /** Switch to utility page */
    void gotoToolboxPage();
    /** Switch to shielded layer page */
    void gotoShieldedPage();
    /** Switch to commerce & swap page */
    void gotoCommercePage();
    /** Switch to Quantum (QSB) page */
    void gotoQsbPage();
    /** Switch to 0-download Light Mode page */
    void gotoLightPage();

    /** Show Sign/Verify Message dialog and switch to sign message tab */
    void gotoSignMessageTab(QString addr = "");
    /** Show Sign/Verify Message dialog and switch to verify message tab */
    void gotoVerifyMessageTab(QString addr = "");

    /** Show incoming transaction notification for new transactions.

        The new items are those between start and end inclusive, under the given parent item.
    */
    void processNewTransaction(const QModelIndex& parent, int start, int /*end*/);
    /** Encrypt the wallet */
    void encryptWallet();
    /** Backup the wallet */
    void backupWallet();
    /** Change encrypted wallet passphrase */
    void changePassphrase();
    /** Ask for passphrase to unlock wallet temporarily */
    void unlockWallet();

    /** Show used sending addresses */
    void usedSendingAddresses();
    /** Show used receiving addresses */
    void usedReceivingAddresses();

    /** Show progress dialog e.g. for rescan */
    void showProgress(const QString &title, int nProgress);

Q_SIGNALS:
    void setPrivacy(bool privacy);
    void transactionClicked();
    void coinsSent();
    /**  Fired when a message should be reported to the user */
    void message(const QString &title, const QString &message, unsigned int style);
    /** Encryption status of wallet changed */
    void encryptionStatusChanged();
    /** Notify that a new transaction appeared */
    void incomingTransaction(const QString& date, BitcoinUnit unit, const CAmount& amount, const QString& type, const QString& address, const QString& label, const QString& walletName);
    /** Notify that the out of sync warning icon has been pressed */
    void outOfSyncWarningClicked();
};

#endif // BITCOIN_QT_WALLETVIEW_H
