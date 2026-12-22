#include "test_sendcoinsentry.h"

#include "base58.h"
#include "bitcoinamountfield.h"
#include "bitcoinunits.h"
#include "chain.h"
#include "clientmodel.h"
#include "coincontroldialog.h"
#include "libspark/params.h"
#include "optionsmodel.h"
#include "platformstyle.h"
#include "policy/policy.h"
#include "pubkey.h"
#include "sendcoinsdialog.h"
#include "ui_interface.h"
#include "validation.h"
#include "wallet/coincontrol.h"
#include "wallet/wallet.h"
#include "walletmodeltransaction.h"

#include <QApplication>
#include <QCheckBox>
#include <QLabel>
#include <QLineEdit>
#include <QMessageBox>
#include <QRadioButton>
#include <QScopedValueRollback>
#include <QScopeGuard>
#include <QTextDocument>
#include <QTimer>

#include <limits>
#include <memory>

void TestSendCoinsEntry::testGenerateWarningText()
{
    QCOMPARE(SendCoinsEntry::generateWarningText("EXRSxX8yJHudk4QswGf3N5aPVTUi5Q1ZdX56", false), QObject::tr(" You are sending Firo to an Exchange Address. Exchange Addresses can only receive funds from a transparent address."));
    QCOMPARE(SendCoinsEntry::generateWarningText("TLyNUvysvUyt2u6vL74NEkB6ed8LTQd3mz", false), QObject::tr(" You are sending Firo from a transparent address to another transparent address. To protect your privacy, we recommend using Spark addresses instead."));
    QCOMPARE(SendCoinsEntry::generateWarningText("sr1ek2uspg2v4qu0lmccrnj90tfkdpp5zmpykr4ffdprqlf0s4devl8n0674s4d4cthxsa5w9p66s5x0zgw982t80xx9uzmxysxuawmupgfa0xecj9shm6pj7l3rshqxqtg94k88fg5u856r", false), QObject::tr(" You are sending Firo from a transparent address to a Spark address."));
    QCOMPARE(SendCoinsEntry::generateWarningText("sr1ek2uspg2v4qu0lmccrnj90tfkdpp5zmpykr4ffdprqlf0s4devl8n0674s4d4cthxsa5w9p66s5x0zgw982t80xx9uzmxysxuawmupgfa0xecj9shm6pj7l3rshqxqtg94k88fg5u856r", true), QObject::tr(" You are sending Firo from a Spark address to another Spark address. This transaction is fully private."));
    QCOMPARE(SendCoinsEntry::generateWarningText("TLyNUvysvUyt2u6vL74NEkB6ed8LTQd3mz", true), QObject::tr(" You are sending Firo from a private Spark pool to a transparent address. Please note that some exchanges do not accept direct Spark deposits."));
}

void TestSendCoinsEntry::testTransactionCreationErrorDetails()
{
    const QString reason = "Transaction is too large. Select fewer inputs.";
    const WalletModel::SendCoinsReturn result(WalletModel::TransactionCreationFailed, reason);

    QCOMPARE(result.status, WalletModel::TransactionCreationFailed);
    QCOMPARE(result.reasonCommitFailed, reason);
}

void TestSendCoinsEntry::testMemoByteLimit()
{
    CWallet wallet;
    CWallet* previousWallet = pwalletMain;
    const auto restoreWallet = qScopeGuard([previousWallet] { pwalletMain = previousWallet; });
    pwalletMain = &wallet;
    OptionsModel options;
    const std::unique_ptr<const PlatformStyle> style(PlatformStyle::instantiate("other"));
    QVERIFY(style);
    WalletModel model(style.get(), &wallet, &options);
    SendCoinsEntry entry(style.get());
    entry.setModel(&model);
    QLineEdit* memo = entry.findChild<QLineEdit*>("messageTextLabel");
    QVERIFY(memo);

    SendCoinsRecipient recipient;
    recipient.address = "sr1ek2uspg2v4qu0lmccrnj90tfkdpp5zmpykr4ffdprqlf0s4devl8n0674s4d4cthxsa5w9p66s5x0zgw982t80xx9uzmxysxuawmupgfa0xecj9shm6pj7l3rshqxqtg94k88fg5u856r";
    recipient.amount = COIN;
    const int limit = spark::Params::get_default()->get_memo_bytes();
    const QString ascii(limit, QLatin1Char('a'));
    const QString multibyte = QString(limit - 2, QLatin1Char('a')) + QChar(0x00e9);

    for (bool privateFunds : {false, true}) {
        entry.setfAnonymousMode(privateFunds);
        entry.setValue(recipient);
        for (const QString& text : {ascii, multibyte}) {
            memo->setText(text);
            QVERIFY(!memo->property("invalidInput").toBool());
            QVERIFY(entry.validate());
            QCOMPARE(entry.getValue().message, text);

            memo->setText(text + QLatin1Char('b'));
            QVERIFY(memo->property("invalidInput").toBool());
            QVERIFY(!entry.validate());
            QCOMPARE(entry.getValue().message, text + QLatin1Char('b'));
        }

        // Remove unsupported controls before measuring the memo's encoded size.
        memo->setText(ascii + QChar(0x007f));
        QCOMPARE(memo->text(), ascii);
        QVERIFY(entry.validate());

        // Transparent payment messages are local metadata, not Spark memos.
        entry.setAddress("TLyNUvysvUyt2u6vL74NEkB6ed8LTQd3mz");
        memo->setText(ascii + QLatin1Char('b'));
        QVERIFY(entry.validate());
        QCOMPARE(entry.getValue().message, ascii + QLatin1Char('b'));
    }
}

void TestSendCoinsEntry::testPrivateModeUpdatesExistingEntries()
{
    const std::unique_ptr<const PlatformStyle> platformStyle(PlatformStyle::instantiate("other"));
    QVERIFY(platformStyle);

    SendCoinsDialog dialog(platformStyle.get());
    SendCoinsEntry* firstEntry = dialog.entry;
    SendCoinsEntry* secondEntry = dialog.addEntry();
    QCheckBox* firstSubtractFee =
        firstEntry->findChild<QCheckBox*>("checkboxSubtractFeeFromAmount");
    QCheckBox* secondSubtractFee =
        secondEntry->findChild<QCheckBox*>("checkboxSubtractFeeFromAmount");
    QVERIFY(firstSubtractFee);
    QVERIFY(secondSubtractFee);

    QVERIFY(QMetaObject::invokeMethod(
        &dialog, "setAnonymizeMode", Qt::DirectConnection, Q_ARG(bool, false)));
    firstSubtractFee->setChecked(true);
    secondSubtractFee->setChecked(true);

    QVERIFY(QMetaObject::invokeMethod(
        &dialog, "setAnonymizeMode", Qt::DirectConnection, Q_ARG(bool, true)));
    QVERIFY(!firstSubtractFee->isChecked());
    QVERIFY(!secondSubtractFee->isChecked());
    QVERIFY(!firstSubtractFee->isEnabled());
    QVERIFY(!secondSubtractFee->isEnabled());

    QVERIFY(QMetaObject::invokeMethod(
        &dialog, "setAnonymizeMode", Qt::DirectConnection, Q_ARG(bool, false)));
    QVERIFY(firstSubtractFee->isEnabled());
    QVERIFY(secondSubtractFee->isEnabled());
}

void TestSendCoinsEntry::testCoinControlDust()
{
    CWallet wallet;
    OptionsModel options;
    const auto features = options.index(OptionsModel::CoinControlFeatures);
    const bool enabled = options.getCoinControlFeatures();
    auto& control = *CoinControlDialog::coinControl;
    const QScopedValueRollback restoreWallet(pwalletMain, &wallet);
    const QScopedValueRollback restoreControl(control, CCoinControl{});
    const QScopedValueRollback restorePayments(CoinControlDialog::payAmounts);
    const QScopedValueRollback restoreBytes(CoinControlDialog::extraOutputBytes);
    const QScopedValueRollback restoreFee(payTxFee);
    const QScopedValueRollback restoreDustFee(dustRelayFee);
    const auto restoreFeatures = qScopeGuard([&] { options.setData(features, enabled); });
    options.setData(features, true);
    const std::unique_ptr<const PlatformStyle> style(PlatformStyle::instantiate("other"));
    WalletModel model(style.get(), &wallet, &options);
    SendCoinsDialog dialog(style.get());
    dialog.setModel(&model);

    CMutableTransaction funding;
    funding.vout.emplace_back(COIN, GetScriptForDestination(CKeyID()));
    wallet.mapWallet.emplace(funding.GetHash(), CWalletTx(&wallet, MakeTransactionRef(funding)));
    control.Select(COutPoint(funding.GetHash(), 0));
    payTxFee = CFeeRate(1000);
    control.nMinimumTotalFee = 10000;
    const QString p2pkh = QString::fromStdString(CBitcoinAddress(CKeyID()).ToString());
    const QString p2sh = QString::fromStdString(CBitcoinAddress(CScriptID()).ToString());
    auto* dust = dialog.findChild<QLabel*>("labelCoinControlLowOutput");
    auto* change = dialog.findChild<QLabel*>("labelCoinControlChange");
    auto* custom = dialog.findChild<QCheckBox*>("checkBoxCoinControlChange");
    auto* address = dialog.findChild<QLineEdit*>("lineEditCoinControlChange");
    QVERIFY(dust && change && custom && address);

    // The same net 543 units are dust for P2PKH but standard for P2SH.
    SendCoinsRecipient payment;
    payment.address = p2pkh;
    payment.amount = 10543;
    dialog.entry->setValue(payment);
    QVERIFY(!dust->property("dust").toBool());
    dialog.entry->setSubtractFeeFromAmount(true);
    QVERIFY(dust->property("dust").toBool());
    dialog.entry->setAddress(p2sh);
    QVERIFY(!dust->property("dust").toBool());

    payment.amount = COIN - 543;
    dialog.entry->setValue(payment);
    dialog.entry->setSubtractFeeFromAmount(true);
    const auto formatted = [&](CAmount amount) {
        return BitcoinUnits::formatWithUnit(options.getDisplayUnit(), amount);
    };
    QCOMPARE(change->text(), formatted(546));
    const auto answerChangePrompt = [&](QMessageBox::StandardButton answer) {
        QTimer::singleShot(0, &dialog, [answer] {
            if (auto* box = qobject_cast<QMessageBox*>(QApplication::activeModalWidget()))
                box->button(answer)->click();
        });
    };
    address->setText(p2sh);
    answerChangePrompt(QMessageBox::Yes);
    custom->setChecked(true);
    QCOMPARE(change->text(), formatted(543));
    custom->setChecked(false);
    QCOMPARE(change->text(), formatted(546));
    answerChangePrompt(QMessageBox::Yes);
    custom->setChecked(true);
    answerChangePrompt(QMessageBox::Cancel);
    address->textEdited(p2sh);
    QVERIFY(address->text().isEmpty());
    QCOMPARE(change->text(), formatted(546));

    // The first of two fee payers covers the odd unit and any change shortfall.
    control.nMinimumTotalFee = 10001;
    payment.amount = 5547;
    dialog.entry->setValue(payment);
    dialog.entry->setSubtractFeeFromAmount(true);
    auto* second = dialog.addEntry();
    payment.address = p2sh;
    payment.amount = COIN - 5547;
    second->setValue(payment);
    second->setSubtractFeeFromAmount(true);
    QVERIFY(!dust->property("dust").toBool());
    payment.amount -= 545;
    second->setValue(payment);
    second->setSubtractFeeFromAmount(true);
    QVERIFY(dust->property("dust").toBool());

    // Recipient scripts have different sizes, which affects net dust near the boundary.
    dialog.clear();
    control.nMinimumTotalFee = 0;
    payment.address = p2sh;
    payment.amount = 764;
    payment.fSubtractFeeFromAmount = true;
    dialog.entry->setValue(payment);
    QVERIFY(dialog.entry->getValue().fSubtractFeeFromAmount);
    QVERIFY(control.HasSelected());
    QCOMPARE(CoinControlDialog::payAmounts.size(), qsizetype(1));
    QCOMPARE(CoinControlDialog::payAmounts.front().address, payment.address);
    QCOMPARE(CoinControlDialog::payAmounts.front().amount, payment.amount);
    QVERIFY(CoinControlDialog::payAmounts.front().subtractFee);
    QVERIFY(!dust->property("dust").toBool());
    payment.address = QString::fromStdString(CBitcoinAddress(CExchangeKeyID()).ToString());
    payment.amount = 775;
    dialog.entry->setValue(payment);
    QVERIFY(dust->property("dust").toBool());
    payment.amount = 776;
    dialog.entry->setValue(payment);
    QVERIFY(!dust->property("dust").toBool());

    // A configured threshold can exceed MIN_CHANGE. Check both ways of paying the fee.
    CMutableTransaction smallFunding;
    smallFunding.vout.emplace_back(COIN / 10, GetScriptForDestination(CKeyID()));
    wallet.mapWallet.emplace(smallFunding.GetHash(), CWalletTx(&wallet, MakeTransactionRef(smallFunding)));
    control.UnSelectAll();
    control.Select(COutPoint(smallFunding.GetHash(), 0));
    control.nMinimumTotalFee = 10000;
    dustRelayFee = CFeeRate(COIN / 10);
    payment.address = p2pkh;
    payment.amount = 8 * COIN / 100;
    dialog.entry->setValue(payment);
    QCOMPARE(change->text(), formatted(5460000));
    QVERIFY(dust->property("dust").toBool());
    dialog.entry->setSubtractFeeFromAmount(false);
    QCOMPARE(change->text(), formatted(0));
    QVERIFY(!dust->property("dust").toBool());
}

void TestSendCoinsEntry::testTransparentConfirmationAmounts()
{
    ECCVerifyHandle verifyHandle;
    CWallet wallet;
    const QScopedValueRollback restoreWallet(pwalletMain, &wallet);
    auto& control = *CoinControlDialog::coinControl;
    const QScopedValueRollback restoreControl(control, CCoinControl{});
    const QScopedValueRollback restorePayments(CoinControlDialog::payAmounts);
    const QScopedValueRollback restoreBytes(CoinControlDialog::extraOutputBytes);
    const QScopedValueRollback restoreFee(payTxFee);
    const QScopedValueRollback restoreDustFee(dustRelayFee, CFeeRate(1000));
    CBlockIndex* previousTip = chainActive.Tip();
    const uint256 blockHash = uint256S("2043");
    CBlockIndex tip;
    tip.phashBlock = &blockHash;
    tip.nHeight = 0;
    {
        LOCK(cs_main);
        QVERIFY(!mapBlockIndex.count(blockHash));
    }
    const auto restoreChain = qScopeGuard([&] {
        LOCK(cs_main);
        chainActive.SetTip(previousTip);
        mapBlockIndex.erase(blockHash);
    });
    {
        LOCK(cs_main);
        mapBlockIndex.emplace(blockHash, &tip);
        chainActive.SetTip(&tip);
    }

    CKey key;
    key.MakeNewKey(true);
    {
        LOCK(wallet.cs_wallet);
        QVERIFY(wallet.AddKeyPubKey(key, key.GetPubKey()));
    }
    CMutableTransaction funding;
    funding.vin.emplace_back(COutPoint(uint256S("01"), 0));
    funding.vout.emplace_back(COIN, GetScriptForDestination(key.GetPubKey().GetID()));
    CWalletTx received(&wallet, MakeTransactionRef(funding));
    received.hashBlock = blockHash;
    received.nIndex = 1;
    wallet.mapWallet.emplace(received.GetHash(), received);
    control.Select(COutPoint(funding.GetHash(), 0));
    control.destChange = key.GetPubKey().GetID();

    OptionsModel options;
    const auto features = options.index(OptionsModel::CoinControlFeatures);
    const bool enabled = options.getCoinControlFeatures();
    const auto restoreFeatures = qScopeGuard([&] { options.setData(features, enabled); });
    options.setData(features, true);
    const std::unique_ptr<const PlatformStyle> style(PlatformStyle::instantiate("other"));
    WalletModel model(style.get(), &wallet, &options);
    SendCoinsDialog dialog(style.get());
    dialog.setModel(&model);
    QVERIFY(QMetaObject::invokeMethod(&dialog, "setAnonymizeMode", Qt::DirectConnection, Q_ARG(bool, false)));
    auto* custom = dialog.findChild<QRadioButton*>("radioCustomFee");
    auto* atLeast = dialog.findChild<QRadioButton*>("radioCustomAtLeast");
    auto* fee = dialog.findChild<BitcoinAmountField*>("customFee");
    QVERIFY(custom && atLeast && fee);
    custom->setChecked(true);
    atLeast->setChecked(true);
    fee->setValue(10000);
    QVERIFY(QMetaObject::invokeMethod(&dialog, "updateGlobalFeeVariables", Qt::DirectConnection));

    SendCoinsRecipient payment;
    payment.address = QString::fromStdString(CBitcoinAddress(CKeyID()).ToString());
    payment.amount = COIN - 1;
    payment.fSubtractFeeFromAmount = true;
    WalletModelTransaction prepared({payment});
    QCOMPARE(model.prepareTransaction(prepared, &control).status, WalletModel::OK);
    QCOMPARE(prepared.getTransactionFee(), CAmount(10000));
    QCOMPARE(prepared.getRecipients().front().amount, COIN - 10000 - 546);
    dialog.entry->setValue(payment);
    QVERIFY(dialog.entry->getValue().fSubtractFeeFromAmount);

    QString confirmation;
    QTimer closeConfirmation;
    connect(&closeConfirmation, &QTimer::timeout, &dialog, [&] {
        if (auto* box = qobject_cast<QMessageBox*>(QApplication::activeModalWidget())) {
            if (qobject_cast<SendConfirmationDialog*>(box)) {
                QTextDocument text;
                text.setHtml(box->text());
                confirmation = text.toPlainText();
            }
            box->done(QMessageBox::No);
        }
    });
    closeConfirmation.start(10);
    QVERIFY(QMetaObject::invokeMethod(&dialog, "on_sendButton_clicked", Qt::DirectConnection));
    closeConfirmation.stop();
    const QString net = BitcoinUnits::formatWithUnit(options.getDisplayUnit(), prepared.getRecipients().front().amount);
    const QString gross = BitcoinUnits::formatWithUnit(options.getDisplayUnit(), payment.amount);
    QVERIFY(confirmation.contains(net + " to " + payment.address));
    QVERIFY(!confirmation.contains(gross + " to " + payment.address));
    QCOMPARE(wallet.mapWallet.size(), size_t(1));
}

void TestSendCoinsEntry::testSparkCoinControlSizeEstimate()
{
    QCOMPARE(CoinControlDialog::estimateSparkTxBytes(1, 1, 0), 3'371U);
    QCOMPARE(CoinControlDialog::estimateSparkTxBytes(1, 0, 1), 3'083U);
    QCOMPARE(CoinControlDialog::estimateSparkTxBytes(1, 1, 1), 3'405U);
    QCOMPARE(CoinControlDialog::estimateSparkTxBytes(1, 1, 0, true), 3'403U);
    QCOMPARE(CoinControlDialog::estimateSparkTxBytes(2, 1, 0, true), 5'304U);
    QCOMPARE(
        CoinControlDialog::estimateSparkTxBytes(
            std::numeric_limits<size_t>::max(),
            std::numeric_limits<size_t>::max(),
            std::numeric_limits<size_t>::max(),
            true),
        std::numeric_limits<unsigned int>::max());
}

void TestSendCoinsEntry::testBlockHeightCacheIgnoresHeaders()
{
    ClientModel client(nullptr);
    CBlockIndex block;
    block.nHeight = 100;
    uiInterface.NotifyBlockTip(false, &block);
    QCOMPARE(client.cachedNumBlocks.load(), 100);

    // Spark send controls must not use a header-only activation height.
    CBlockIndex header;
    header.nHeight = 200;
    uiInterface.NotifyHeaderTip(false, &header);
    QCOMPARE(client.cachedBestHeaderHeight.load(), 200);
    QCOMPARE(client.cachedNumBlocks.load(), 100);

    block.nHeight = 99;
    uiInterface.NotifyBlockTip(false, &block);
    QCOMPARE(client.cachedNumBlocks.load(), 99);
}
