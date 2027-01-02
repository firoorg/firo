#!/usr/bin/env python3
# Copyright (c) 2027 The Firo Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""A received Spark mint must not stay pending after a double spend replaces it."""

import os
from decimal import Decimal

from test_framework.mininode import wait_until
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import (
    assert_equal,
    connect_nodes_bi,
    start_node,
    start_nodes,
    stop_node,
    sync_blocks,
    sync_mempools,
)


class SparkMintConflictTest(BitcoinTestFramework):
    def __init__(self):
        super().__init__()
        self.num_nodes = 2
        self.setup_clean_chain = True

    def setup_network(self, split=False):
        self.nodes = start_nodes(self.num_nodes, self.options.tmpdir)
        connect_nodes_bi(self.nodes, 0, 1)
        self.is_network_split = False

    def wait_for_balance(self, available, unconfirmed):
        def reached():
            balance = self.nodes[0].getsparkbalance()
            return (balance['availableBalance'], balance['unconfirmedBalance']) == (available, unconfirmed)
        if not wait_until(reached, timeout=30):
            raise AssertionError("expected %d/%d, got %s" % (available, unconfirmed, self.nodes[0].getsparkbalance()))

    def run_test(self):
        receiver, sender = self.nodes
        sender.generate(501)
        self.sync_all()

        address = receiver.getnewsparkaddress()[0]
        mint = sender.mintspark({address: {'amount': 9, 'memo': ''}})[0]
        sync_mempools(self.nodes)
        self.wait_for_balance(0, 9 * 10**8)

        # Mine a transaction that spends the same input on a node that never saw the mint.
        mint_hex = sender.getrawtransaction(mint)
        inputs = [{'txid': i['txid'], 'vout': i['vout']} for i in sender.decoderawtransaction(mint_hex)['vin']]
        value = sum(sender.gettxout(i['txid'], i['vout'], False)['value'] for i in inputs)
        stop_node(sender, 1)
        mempool_dat = os.path.join(self.options.tmpdir, 'node1', 'regtest', 'mempool.dat')
        if os.path.exists(mempool_dat):
            os.remove(mempool_dat)
        sender = self.nodes[1] = start_node(1, self.options.tmpdir, ['-walletbroadcast=0'])
        assert_equal(sender.getrawmempool(), [])
        raw = sender.createrawtransaction(inputs, {sender.getnewaddress(): value - Decimal('0.01')})
        sender.sendrawtransaction(sender.signrawtransaction(raw)['hex'])
        conflict_block = sender.generate(1)[0]
        connect_nodes_bi(self.nodes, 0, 1)
        sync_blocks(self.nodes)

        assert_equal(receiver.gettransaction(mint)['confirmations'], -1)
        self.wait_for_balance(0, 0)

        # The mint counts again when a reorg removes the conflict.
        receiver.invalidateblock(conflict_block)
        receiver.clearmempool()
        receiver.sendrawtransaction(mint_hex)
        self.wait_for_balance(0, 9 * 10**8)
        receiver.generate(2)
        self.wait_for_balance(9 * 10**8, 0)


if __name__ == '__main__':
    SparkMintConflictTest().main()
