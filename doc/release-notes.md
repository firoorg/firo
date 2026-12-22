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

Transparent payments and payouts
--------------------------------

Nodes now check transparent outputs before accepting a transaction into the
mempool. Exchanges and mining pools should check each payout and any change
after deducting fees.

- `dust` means a transparent output is below its minimum. At the default
  `-dustrelayfee` of 0.00001000 FIRO/kB, the minimum is 546 atomic units
  for P2PKH, 540 for P2SH and 549 for exchange addresses. An output at the
  minimum is accepted. Accumulate smaller payouts until they reach it.
- `too-many-outputs-to-script` means more than 1,000 outputs in one
  transaction pay the same transparent script, including any change to
  that script. Combine repeated payouts or split the batch. This limit
  does not restrict the number of distinct payees.

These checks also apply to transparent outputs of Spark spends. Spark mints
and private change are exempt. Existing small outputs remain spendable.
Block validity is unchanged.

An unconfirmed wallet transaction made before upgrading that fails either
check is no longer relayed by upgraded nodes. `bumpfee` rejects replacements
that still fail these checks. A miner can still confirm the original
transaction. If it is eligible for abandonment, `abandontransaction`
releases its inputs locally. This does not cancel copies held by other nodes.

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
