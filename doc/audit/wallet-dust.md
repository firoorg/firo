# Wallet dust handling

The transparent dust limit is relay policy. `IsStandardTx` applies it during
mempool admission, while block validation continues to accept otherwise valid
transactions containing historical dust.

Wallet construction must check the final output values after fee adjustments.
`CWallet::CreateTransaction` keeps change above both `MIN_FINAL_CHANGE` and its
script's dust threshold when taking the fee from change. Adding discarded
change to the fee must respect `maxTxFee` in both transparent and Spark mint
construction.

A fee-inclusive Spark mint may raise small change to the dust threshold by
reducing the first mint. The mint values, change and fee must conserve the
selected input value, and the sender's debit must not exceed the requested
fee-inclusive amount. `spark_wallet_tests` covers these invariants at one unit
of change and immediately below, at and above the default threshold.

Mixed Spark and transparent RPC sends use separate transactions. A later
failure can leave a mint committed. `sendtoaddress` and `sendmany` report those
transaction IDs in `committed_txids` with a retry warning. Reserving the
transparent preview's inputs independently would prevent a single input from
funding both transactions through the mint's change. `sendtoaddress.py` covers
both a partial failure and that successful single-input workflow.

`bumpfee` validates every retained output before signing or changing replacement
metadata. `dust_policy.py` covers an old dust recipient after a policy upgrade,
valid recipients at the limit, and intentional offline replacements.
