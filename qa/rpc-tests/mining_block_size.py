#!/usr/bin/env python3
# Copyright (c) 2026 The Firo Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Check that the default block assembler can fill a two-megabyte block."""

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, connect_nodes_bi, create_lots_of_big_transactions, gen_return_txouts


class MiningBlockSizeTest(BitcoinTestFramework):
    def set_test_params(self):
        # getblocktemplate refuses to run without a peer.
        self.num_nodes = 2
        self.setup_clean_chain = True

    def setup_network(self):
        self.nodes = self.setup_nodes()
        connect_nodes_bi(self.nodes, 0, 1)
        self.is_network_split = False

    def run_test(self):
        node = self.nodes[0]
        node.generate(130)

        # Each transaction is about 67.6 kB. Only 29 of the 30 fit in a block.
        fee = 100 * node.getnetworkinfo()['relayfee']
        create_lots_of_big_transactions(node, gen_return_txouts(), node.listunspent(), 30, fee)
        template = node.getblocktemplate()
        assert_equal(template['weightlimit'], 4 * template['sizelimit'])
        assert_equal(len(template['transactions']), 29)
        assert sum(tx['weight'] for tx in template['transactions']) <= template['weightlimit']

        block = node.getblock(node.generate(1)[0])
        assert 1_900_000 < block['size'] <= 2_000_000, block['size']
        assert_equal(len(node.getrawmempool()), 1)

        # Block 513 is empty. The template for 514 adds two quorum commitments.
        node.generate(513 - node.getblockcount())
        empty_weight = node.getmininginfo()['currentblockweight']
        commitments = node.getblocktemplate()['transactions']
        assert_equal(len(commitments), 2)
        assert_equal(node.getmininginfo()['currentblockweight'] - empty_weight,
                     sum(tx['weight'] for tx in commitments))


if __name__ == '__main__':
    MiningBlockSizeTest().main()
