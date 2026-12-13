// Copyright (c) 2011-2014 The Bitcoin developers
// Distributed under the MIT/X11 software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <qt/lookupaddressdialog.h>
#include <qt/forms/ui_lookupaddressdialog.h>

#include <qt/walletmodel.h>
#include <qt/guiutil.h>

#include <omnicore/omnicore.h>
#include <omnicore/rules.h>
#include <omnicore/script.h>
#include <omnicore/sp.h>
#include <omnicore/walletutils.h>

#include <base58.h>
#include <key_io.h>
#include <wallet/ismine.h>

#include <stdint.h>
#include <sstream>
#include <string>

#include <QAction>
#include <QClipboard>
#include <QContextMenuEvent>
#include <QDialog>
#include <QDrag>
#include <QImage>
#include <QLabel>
#include <QMenu>
#include <QMessageBox>
#include <QMimeData>
#include <QMouseEvent>
#include <QPixmap>
#include <QString>
#include <QWidget>

#if defined(HAVE_CONFIG_H)
#include <bitcoin-config.h> /* for USE_QRCODE */
#endif

#ifdef USE_QRCODE
#include <qrencode.h>
#endif

using std::ostringstream;

using namespace mastercore;

MPQRImageWidget::MPQRImageWidget(QWidget *parent):
    QLabel(parent), contextMenu(nullptr)
{
    contextMenu = new QMenu();
    QAction *saveImageAction = new QAction(tr("&Save Image..."), this);
    connect(saveImageAction, &QAction::triggered, this, &MPQRImageWidget::saveImage);
    contextMenu->addAction(saveImageAction);
    QAction *copyImageAction = new QAction(tr("&Copy Image"), this);
    connect(copyImageAction, &QAction::triggered, this, &MPQRImageWidget::copyImage);
    contextMenu->addAction(copyImageAction);
}

QImage MPQRImageWidget::exportImage()
{
    return pixmap(Qt::ReturnByValueConstant{}).toImage().scaled(256,256);
}

void MPQRImageWidget::mousePressEvent(QMouseEvent *event)
{
    if(event->button() == Qt::LeftButton)
    {
        event->accept();
        QMimeData *mimeData = new QMimeData;
        mimeData->setImageData(exportImage());

        QDrag *drag = new QDrag(this);
        drag->setMimeData(mimeData);
        drag->exec();
    } else {
        QLabel::mousePressEvent(event);
    }
}

void MPQRImageWidget::saveImage()
{
    QString fn = GUIUtil::getSaveFileName(this, tr("Save QR Code"), QString(), tr("PNG Image (*.png)"), nullptr);
    if (!fn.isEmpty())
    {
        exportImage().save(fn);
    }
}

void MPQRImageWidget::copyImage()
{
    QApplication::clipboard()->setImage(exportImage());
}

void MPQRImageWidget::contextMenuEvent(QContextMenuEvent *event)
{
    contextMenu->exec(event->globalPos());
}

LookupAddressDialog::LookupAddressDialog(QWidget *parent) :
    QDialog(parent),
    ui(new Ui::LookupAddressDialog)
{
    ui->setupUi(this);

#if QT_VERSION >= 0x040700
    ui->searchLineEdit->setPlaceholderText("Search address");
#endif

    // connect actions
    connect(ui->searchButton, &QPushButton::clicked, this, &LookupAddressDialog::searchButtonClicked);

    // hide balance labels
    QLabel* balances[] = { ui->propertyLabel1, ui->propertyLabel2, ui->propertyLabel3, ui->propertyLabel4, ui->propertyLabel5, ui->propertyLabel6, ui->propertyLabel7, ui->propertyLabel8, ui->propertyLabel9, ui->propertyLabel10 };
    QLabel* labels[] = { ui->property1, ui->property2, ui->property3, ui->property4, ui->property5, ui->property6, ui->property7, ui->property8, ui->property9, ui->property10 };
    int pItem = 0;
    for (pItem = 1; pItem < 11; pItem++)
    {
        labels[pItem-1]->setVisible(false);
        balances[pItem-1]->setVisible(false);
    }
    ui->onlyLabel->setVisible(false);
    ui->frame->setVisible(false);
}

LookupAddressDialog::~LookupAddressDialog()
{
    delete ui;
}

void LookupAddressDialog::setWalletModel(WalletModel *model)
{
    this->walletModel = model;
}

void LookupAddressDialog::searchAddress()
{
    // search function to lookup address
    std::string searchText = ui->searchLineEdit->text().trimmed().toStdString();

    // first let's check if we have a searchText, if not do nothing
    if (searchText.empty()) return;

    searchText = TryDecodeOmniAddress(searchText);
    // lets see if the string is a valid bitcoin address
    CTxDestination address = DecodeDestination(searchText); // no null check on searchText required we've already checked it's not empty above
    if (IsValidDestination(address)) //do what?
    {
        const bool isQsb = std::holds_alternative<QSBHash>(address);
        // Canonicalize valid destination (e.g. lowercase Bech32/QSB) for balance lookup.
        searchText = EncodeDestination(address);
        // update top fields
        QString addressToShow = isQsb
            ? QString::fromStdString(searchText)
            : QString::fromStdString(TryEncodeOmniAddress(searchText));
        ui->addressLabel->setText(addressToShow);
        if (isQsb) {
            ui->addressTypeLabel->setText(tr("Quantum-Safe Bitcoin (QSB Bare Script)"));
            ui->isMineLabel->setText(tr("Managed in Quantum (QSB) tab"));
        } else {
            if (std::holds_alternative<PKHash>(address)) {
                ui->addressTypeLabel->setText(tr("Public Key Hash"));
            } else if (std::holds_alternative<ScriptHash>(address)) {
                ui->addressTypeLabel->setText(tr("Pay to Script Hash"));
            } else if (std::holds_alternative<WitnessV0KeyHash>(address)) {
                ui->addressTypeLabel->setText(tr("Pay to Witness Public Key Hash"));
            } else if (std::holds_alternative<WitnessV0ScriptHash>(address)) {
                ui->addressTypeLabel->setText(tr("Pay to Witness Script Hash"));
            } else if (std::holds_alternative<WitnessV1Taproot>(address)) {
                ui->addressTypeLabel->setText(tr("Taproot (Bech32m)"));
            } else {
                ui->addressTypeLabel->setText(tr("Other"));
            }
            if (!walletModel) {
                ui->isMineLabel->setText(tr("N/A"));
            } else if (IsMyAddress(searchText, &walletModel->wallet())) {
                ui->isMineLabel->setText("Yes");
            } else {
                ui->isMineLabel->setText("No");
            }
        }
        ui->balanceLabel->setText(QString::fromStdString(FormatDivisibleMP(GetAvailableTokenBalance(searchText, 1)) + " OMNI"));
        // QR
        #ifdef USE_QRCODE
        if (isQsb) {
            ui->QRCode->setPixmap(QPixmap());
            ui->QRCode->setWordWrap(true);
            ui->QRCode->setText(tr("QSB addresses require full bare scriptPubKey — export from Quantum (QSB) tab."));
        } else {
            ui->QRCode->setText("");
            QRcode *code = QRcode_encodeString(addressToShow.toUtf8().constData(), 0, QR_ECLEVEL_L, QR_MODE_8, 1);
            if (!code)
            {
                ui->QRCode->setText(tr("Error encoding address into QR Code."));
            }
            else
            {
                QImage myImage = QImage(code->width + 4, code->width + 4, QImage::Format_RGB32);
                myImage.fill(0xffffff);
                unsigned char *p = code->data;
                for (int y = 0; y < code->width; y++)
                {
                    for (int x = 0; x < code->width; x++)
                    {
                        myImage.setPixel(x + 2, y + 2, ((*p & 1) ? 0x0 : 0xffffff));
                        p++;
                    }
                }
                QRcode_free(code);
                ui->QRCode->setPixmap(QPixmap::fromImage(myImage).scaled(96, 96));
            }
        }
        #endif

        //scrappy way to do this, find a more efficient way of interacting with labels
        //show first 10 SPs with balances - needs to be converted to listwidget or something
        unsigned int propertyId;
        unsigned int lastFoundPropertyIdMainEco = 1;
        unsigned int lastFoundPropertyIdTestEco = 1;
        std::string pName[12]; // TODO: enough slots?
        uint64_t pBal[12];
        bool pDivisible[12];
        bool pFound[12];
        unsigned int pItem;
        bool foundProperty = false;
        for (pItem = 1; pItem < 12; pItem++)
        {
            pFound[pItem] = false;
            for (propertyId = lastFoundPropertyIdMainEco+1; propertyId<10000; propertyId++)
            {
                foundProperty=false;
                if (GetAvailableTokenBalance(searchText, propertyId) > 0)
                {
                    lastFoundPropertyIdMainEco = propertyId;
                    foundProperty=true;
                    pName[pItem] = getPropertyName(propertyId).c_str();
                    if(pName[pItem].size()>32) pName[pItem]=pName[pItem].substr(0,32)+"...";
                    pName[pItem] += strprintf(" (#%d)", propertyId);
                    pBal[pItem] = GetAvailableTokenBalance(searchText, propertyId);
                    pDivisible[pItem] = isPropertyDivisible(propertyId);
                    pFound[pItem] = true;
                    break;
                }
            }

            // have we found a property in main eco?  If not let's try test eco
            if (!foundProperty)
            {
                for (propertyId = lastFoundPropertyIdTestEco+1; propertyId<10000; propertyId++)
                {
                    if (GetAvailableTokenBalance(searchText, propertyId+2147483647) > 0)
                    {
                        lastFoundPropertyIdTestEco = propertyId;
                        foundProperty=true;
                        pName[pItem] = getPropertyName(propertyId+2147483647).c_str();
                        if(pName[pItem].size()>32) pName[pItem]=pName[pItem].substr(0,32)+"...";
                        pName[pItem] += strprintf(" (#%d)", propertyId+2147483647);
                        pBal[pItem] = GetAvailableTokenBalance(searchText, propertyId+2147483647);
                        pDivisible[pItem] = isPropertyDivisible(propertyId+2147483647);
                        pFound[pItem] = true;
                        break;
                    }
                }
            }
        }

        // set balance info
        ui->frame->setVisible(true);
        QLabel* balances[] = { ui->propertyLabel1, ui->propertyLabel2, ui->propertyLabel3, ui->propertyLabel4, ui->propertyLabel5, ui->propertyLabel6, ui->propertyLabel7, ui->propertyLabel8, ui->propertyLabel9, ui->propertyLabel10 };
        QLabel* labels[] = { ui->property1, ui->property2, ui->property3, ui->property4, ui->property5, ui->property6, ui->property7, ui->property8, ui->property9, ui->property10 };
        for (pItem = 1; pItem < 11; pItem++)
        {
            if (pFound[pItem])
            {
                labels[pItem-1]->setVisible(true);
                balances[pItem-1]->setVisible(true);
                labels[pItem-1]->setText(pName[pItem].c_str());
                std::string tokenLabel = " SPT";
                if (pName[pItem]=="Test Omni (#2)") { tokenLabel = " TOMN"; }
                if (pDivisible[pItem])
                {
                    balances[pItem-1]->setText(QString::fromStdString(FormatDivisibleMP(pBal[pItem]) + tokenLabel));
                }
                else
                {
                    std::string balText = strprintf("%d", pBal[pItem]);
                    balText += tokenLabel;
                    balances[pItem-1]->setText(balText.c_str());
                }
            }
            else
            {
                labels[pItem-1]->setVisible(false);
                balances[pItem-1]->setVisible(false);
            }
        }
        if (pFound[11]) { ui->onlyLabel->setVisible(true); } else { ui->onlyLabel->setVisible(false); }
    }
    else
    {
         // hide balance labels
        QLabel* balances[] = { ui->propertyLabel1, ui->propertyLabel2, ui->propertyLabel3, ui->propertyLabel4, ui->propertyLabel5, ui->propertyLabel6, ui->propertyLabel7, ui->propertyLabel8, ui->propertyLabel9, ui->propertyLabel10 };
        QLabel* labels[] = { ui->property1, ui->property2, ui->property3, ui->property4, ui->property5, ui->property6, ui->property7, ui->property8, ui->property9, ui->property10 };
        int pItem = 0;
        for (pItem = 1; pItem < 11; pItem++)
        {
            labels[pItem-1]->setVisible(false);
            balances[pItem-1]->setVisible(false);
        }
        ui->addressLabel->setText("N/A");
        ui->addressTypeLabel->setText("N/A");
        ui->isMineLabel->setText("N/A");
        ui->frame->setVisible(false);
        // show error message
        std::string strText = "The address entered was not valid.";
        QString strQText = QString::fromStdString(strText);
        QMessageBox errorDialog;
        errorDialog.setIcon(QMessageBox::Critical);
        errorDialog.setWindowTitle("Address error");
        errorDialog.setText(strQText);
        errorDialog.setStandardButtons(QMessageBox::Ok);
        errorDialog.setDefaultButton(QMessageBox::Ok);
        if(errorDialog.exec() == QMessageBox::Ok) { } // no other button to choose, acknowledged
    }
}

void LookupAddressDialog::searchButtonClicked()
{
    searchAddress();
}
