#!/usr/bin/env python3
# Copyright (c) 2026 The Firo developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

"""Check that the dust limit binds relay and wallets, but not block validity."""

from decimal import Decimal

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import (
    assert_equal, assert_raises_jsonrpc, connect_nodes_bi, start_nodes, sync_blocks,
)

UNIT = Decimal("0.00000001")


class DustPolicyTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 2
        self.setup_clean_chain = True

    def setup_network(self):
        self.nodes = start_nodes(self.num_nodes, self.options.tmpdir,
                                 [["-acceptnonstdtxn=0"], ["-acceptnonstdtxn=1"]])
        connect_nodes_bi(self.nodes, 0, 1)
        self.is_network_split = False

    def run_test(self):
        node, miner = self.nodes
        node.generate(1000)  # Exchange addresses activate at height 1000 on regtest.
        sync_blocks(self.nodes)

        # The limit depends on the size of the output.
        recipient = miner.getnewaddress()
        limits = {
            recipient: 546,
            miner.addmultisigaddress(1, [recipient]): 540,
            miner.getnewexchangeaddress(): 549,
        }
        coins = node.listunspent()
        rejected = []
        for address, limit in limits.items():
            for amount in (limit - 1, limit):
                coin = coins.pop()
                raw = node.createrawtransaction(
                    [{"txid": coin["txid"], "vout": coin["vout"]}],
                    {address: amount * UNIT, node.getnewaddress(): coin["amount"] - Decimal("0.002")})
                raw = node.signrawtransaction(raw)["hex"]
                if amount < limit:
                    assert_raises_jsonrpc(-26, "dust", node.sendrawtransaction, raw)
                    rejected.append(miner.sendrawtransaction(raw))
                else:
                    node.sendrawtransaction(raw)

        # A node that rejects these transactions still accepts a block with them.
        block = miner.generate(1)[0]
        sync_blocks(self.nodes)
        assert_equal(node.getbestblockhash(), block)
        assert set(rejected).issubset(node.getblock(block)["tx"])

        assert_raises_jsonrpc(-4, "amount too small", node.sendtransparent, recipient, 545 * UNIT)
        node.sendtransparent(recipient, 546 * UNIT)

        # Change below the limit is added to the fee.
        coin = node.listunspent()[0]
        inputs = [{"txid": coin["txid"], "vout": coin["vout"]}]
        fee = node.fundrawtransaction(node.createrawtransaction(inputs, {recipient: 1}))["fee"]
        funded = node.fundrawtransaction(
            node.createrawtransaction(inputs, {recipient: coin["amount"] - fee - UNIT}))
        assert_equal((funded["fee"], funded["changepos"]), (fee + UNIT, -1))

        # The same holds for mints, whose own outputs have no limit.
        spark = node.getnewsparkaddress()[0]
        sources = [node.getnewaddress(), node.getnewaddress()]
        node.sendmany("", {source: 1 for source in sources})
        node.generate(1)
        mint, = node.mintspark({spark: {"amount": UNIT}}, False, sources[:1])
        fee = node.getrawmempool(True)[mint]["fee"]
        mint, = node.mintspark({spark: {"amount": 1 - fee - UNIT}}, False, sources[1:])
        assert_equal(node.getrawmempool(True)[mint]["fee"], fee + UNIT)
        assert_equal(len(node.getrawtransaction(mint, 1)["vout"]), 1)
        node.generate(6)

        # A mixed payment that would create dust fails before its mint is sent.
        mixed = {spark: Decimal("0.1"), recipient: 545 * UNIT}
        assert_raises_jsonrpc(-6, "amount too small", node.sendmany, "", mixed)
        node.settxfee(Decimal("0.0002"))
        mixed[recipient] = 4750 * UNIT
        assert_raises_jsonrpc(-6, "too small to send after the fee", node.sendmany, "", mixed, 1, "", [recipient])
        assert_equal(node.getrawmempool(), [])
        mixed[recipient] = 546 * UNIT
        assert_equal(set(node.sendmany("", mixed)), set(node.getrawmempool()))
        node.generate(6)

        # A Spark spend has the limit for its transparent output, not for private ones.
        spend = {
            miner.getnewsparkaddress()[0]: {"amount": UNIT, "subtractFee": False},
            recipient: {"amount": 545 * UNIT, "subtractFee": False},
        }
        assert_raises_jsonrpc(-4, "Spark spend creation failed", node.sendspark, spend)
        spend[recipient]["amount"] = 546 * UNIT
        assert_equal([node.sendspark(spend)], node.getrawmempool())


if __name__ == "__main__":
    DustPolicyTest().main()
