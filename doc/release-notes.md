Bitcoin Core version 0.14.x is now available from:

  <https://bitcoin.org/bin/bitcoin-core-0.14.x/>

This is a new minor version release, including various bugfixes and
performance improvements.

Please report bugs using the issue tracker at github:

  <https://github.com/bitcoin/bitcoin/issues>

To receive security and update notifications, please subscribe to:

  <https://bitcoincore.org/en/list/announcements/join/>

Compatibility
==============

Bitcoin Core is extensively tested on multiple operating systems using
the Linux kernel, macOS 10.8+, and Windows Vista and later.

Microsoft ended support for Windows XP on [April 8th, 2014](https://www.microsoft.com/en-us/WindowsForBusiness/end-of-xp-support),
No attempt is made to prevent installing or running the software on Windows XP, you
can still do so at your own risk but be aware that there are known instabilities and issues.
Please do not report issues about Windows XP to the issue tracker.

Bitcoin Core should also work on most other Unix-like systems but is not
frequently tested on them.

From 0.13.1 onwards OS X 10.7 is no longer supported. 0.13.0 was intended to work on 10.7+, 
but severe issues with the libc++ version on 10.7.x keep it from running reliably. 
0.13.1 now requires 10.8+, and will communicate that to 10.7 users, rather than crashing unexpectedly.

Notable changes
===============

Wallet GUI
----------

- **File > Consolidate outputs** combines an affordable batch of confirmed
  outputs at one transparent address, returning funds to that same address
  after deducting a network fee. It is available after full synchronization.
  Oversized transparent sends and Make Private transactions explain how to
  access consolidation.

RPC
---

- `consolidateaddress "address" (dryrun)`: previews one affordable batch within
  transaction limits, returning confirmed transparent funds to the same
  address. `dryrun` defaults to `true` and works with a locked wallet without
  signing or spending. Pass `false` with an unlocked wallet to submit one batch;
  the result includes its transaction ID and remaining eligible output count.
  Each batch incurs a network fee. Outputs from other addresses are never used.

- `getblocktemplate`: the template request accepts `coinbase_message`, a text of
  at most 80 UTF-8 bytes that is put into the coinbase of the block the node
  builds for `pprpcsb`. The result echoes it as `coinbase_message` even without
  a `reward_address`, which is required to retain the job for submission.
  Up to 64 jobs are kept; adding a job at this limit evicts the job with the
  oldest block timestamp, and rebuilding the template drops all jobs.

- `getsparknametxdetails`: For confirmed Spark name transactions, `validUntil`
  reports the expiry height recorded in the containing block
  (`sparkNameValidityHeight`) rather than the name manager's current state.
  Later renewals or transfers therefore no longer change the details of an
  earlier confirmed registration. Unconfirmed transactions report the pending
  expiry if they are included in the next block.

Dust limit for transparent outputs
----------------------------------

Nodes no longer accept transactions with a transparent output below the dust
limit into their mempool, and wallets no longer create such outputs. At the
default `-dustrelayfee` of 0.00001000 FIRO/kB, the limit is 546 atomic units
for P2PKH, 540 for P2SH and 549 for exchange addresses. Nodes reject smaller
outputs with `dust`, so exchanges and pools should hold back such payouts until
they reach the limit.

The limit includes the transparent outputs of Spark spends. Spark mints and
private outputs are exempt, existing small outputs remain spendable, and block
validity is unchanged.

Wallets that have not been upgraded can still create change below the limit,
which upgraded nodes do not relay. After upgrading, `abandontransaction` can
release the inputs once the transaction is unconfirmed, absent from the local
mempool and stempool, and not InstantSend locked. This does not cancel copies
held by other nodes. Fee bumps reject retained dust outputs before recording a
replacement.

Mixed Spark and transparent sends can use multiple transactions. If a later
step fails after a mint commits, the RPC error includes `committed_txids` and a
retry warning. Check those transactions before retrying any unpaid recipients.


Detailed release notes follow. This overview includes changes that affect
behavior, not code moves, refactors and string updates. For convenience in locating
the code changes and accompanying discussion, both the pull request and
git merge commit are mentioned.

[to be filled in at release]

Credits
=======

Thanks to everyone who directly contributed to this release:

[to be filled in at release]

As well as everyone that helped translating on [Transifex](https://www.transifex.com/projects/p/bitcoin/).
=======
...

Known Bugs
==========

Since 0.14.0 the approximate transaction fee shown in Bitcoin-Qt when using coin
control and smart fee estimation does not reflect any change in target from the
smart fee slider. It will only present an approximate fee calculated using the
default target. The fee calculated using the correct target is still applied to
the transaction and shown in the final send confirmation dialog.

0.14.x Change log
=================

...

Credits
=======

Thanks to everyone who directly contributed to this release:

...
