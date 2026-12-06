#ifndef BITCOIN_QT_ASSETSPAGE_H
#define BITCOIN_QT_ASSETSPAGE_H

#include <QWidget>

#include <cstdint>
#include <map>
#include <string>
#include <utility>

class ClientModel;
class PlatformStyle;
class WalletModel;

namespace spark {
class CSparkAssetTxData;
}

QT_BEGIN_NAMESPACE
class QCheckBox;
class QComboBox;
class QLabel;
class QLineEdit;
class QPushButton;
class QTableWidget;
class QTextEdit;
class QTimer;
class QWidget;
QT_END_NAMESPACE

/** Spark assets page: portfolio, created assets, and registration. */
class AssetsPage : public QWidget
{
    Q_OBJECT

public:
    explicit AssetsPage(const PlatformStyle *platformStyle, QWidget *parent = nullptr);

    void setModel(WalletModel *model);
    void setClientModel(ClientModel *clientModel);

protected:
    void showEvent(QShowEvent* event) override;

private Q_SLOTS:
    void applyCreateFieldState();
    void clearCreateForm();
    void estimateCreateFee();
    void updateAdminField();
    void scheduleRefreshAssets();
    void refreshAssets();
    void updateMintButton();
    void updateBurnButton();
    void updateEditButton();
    void updateTransferButton();
    void updateReceiveAssetButton();
    void refreshActivity();
    void refreshPortfolio(const std::map<std::pair<std::uint64_t, std::uint64_t>, std::uint64_t>& balances);
    void applyPortfolioFilter();
    void applyCreatedFilter(bool refreshSelectionActivity = false);
    void updatePortfolioDetails();
    void updateSendButton();
    void sendSelectedAsset();
    void receiveSelectedAsset();
    void receiveCreatedAsset();
    void mintSelectedAsset();
    void burnSelectedAsset();
    void editSelectedAsset();
    void transferSelectedAsset();
    void submitCreateAsset();

private:
    /** Fill \p addressOut when the selected admin address can sign. */
    bool resolveAdminAddress(std::string& addressOut, QString& errorOut) const;
    /** Check the form and fill \p assetData. Does not unlock the wallet or build a transaction. */
    bool readCreateForm(spark::CSparkAssetTxData& assetData, QString& errorOut) const;

private:
    ClientModel *clientModel;
    WalletModel *model;
    bool assetsRefreshScheduled;
    QTimer *syncRefreshTimer;

    QCheckBox *fungible;
    QLineEdit *symbol;
    QLineEdit *name;
    QComboBox *precision;
    QLineEdit *supply;
    QComboBox *resupply;
    QTextEdit *description;
    QTextEdit *metadata;
    QCheckBox *useDefaultAdmin;
    QLabel *adminAddress;
    QLineEdit *customAdmin;
    QWidget *customAdminField;
    QLabel *adminError;
    QPushButton *createAssetButton;
    QPushButton *mintButton;
    QPushButton *burnButton;
    QPushButton *editButton;
    QPushButton *transferButton;
    QPushButton *sendButton;
    QPushButton *receiveButton;
    QPushButton *receiveAssetButton;
    QTableWidget *createdAssetsTable;
    QLabel *createdAssetsCount;
    QWidget *createdAssetsEmpty;
    QLabel *createdEmptyTitle;
    QLabel *createdEmptyHint;
    QLineEdit *createdSearch;
    QPushButton *createdFilters[2];
    int createdFilter;
    bool createdSelectionShown;
    int activityCacheHeight;
    int activityCacheWalletSize;
    uint64_t activityCacheState;
    QString activityCacheSymbol;
    QTableWidget *activityTable;
    QLabel *activityEmpty;
    QLabel *activitySubtitle;
    QLineEdit *portfolioSearch;
    QTableWidget *portfolioTable;
    QLabel *portfolioCount;
    QWidget *portfolioEmpty;
    QLabel *portfolioDetails[9];
    /** Admin address to "this wallet controls it". Cleared when the wallet changes. */
    mutable std::map<std::string, bool> adminOwnership;

    bool walletControlsAddress(const std::string& admin) const;
    void showReceiveAddress(const QString& symbol, const QString& name);
    void applyTheme();
};

#endif // BITCOIN_QT_ASSETSPAGE_H
