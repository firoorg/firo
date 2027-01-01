#!/usr/bin/env python3
# Copyright (c) 2026 The Firo developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

"""Check that the dust limit binds relay and wallets, but not block validity."""

from decimal import Decimal

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import (
    assert_equal, assert_raises_jsonrpc, connect_nodes_bi, create_tx_multi_input, start_node, start_nodes, sync_blocks,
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
                raw = create_tx_multi_input(
                    node, [{"txid": coin["txid"], "vout": coin["vout"]}],
                    {address: amount * UNIT, node.getnewaddress(): coin["amount"] - Decimal("0.002")})
                if amount < limit:
                    assert_raises_jsonrpc(-26, "dust", node.sendrawtransaction, raw)
                    rejected.append(miner.sendrawtransaction(raw))
                else:
                    node.sendrawtransaction(raw)

        # A node that rejects these transactions still accepts a block with them.
        block = miner.generate(1)[0]
        sync_blocks(self.nodes)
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

        sources = [node.getnewaddress() for _ in range(8)]
        node.sendmany("", {source: 1 for source in sources})
        node.generate(6)
        node.settxfee(Decimal("0.00001"))

        # A fee-inclusive mint must not charge discarded change on top.
        for source, leftover in zip(sources, (545, 546, 547)):
            amount = 1 - leftover * UNIT
            mint, = node.mintspark({spark: {"amount": amount}}, True, [source])
            outputs = node.getrawtransaction(mint, True)["vout"]
            change, = [out["value"] for out in outputs if out["scriptPubKey"]["type"] == "pubkeyhash"]
            minted = sum(out["value"] for out in outputs if out["scriptPubKey"]["type"] == "sparkmint")
            fee = node.getrawmempool(True)[mint]["fee"]
            assert_equal(change, max(546, leftover) * UNIT)
            assert_equal(minted + change + fee, 1)
            assert minted + fee <= amount
        node.generate(1)

        # Discarding change cannot push a fee above the configured cap.
        source = sources[3]
        coin, = node.listunspent(1, 9999999, [source])
        self.stop_node(0)
        node = self.nodes[0] = start_node(
            0, self.options.tmpdir, ["-acceptnonstdtxn=0", "-maxtxfee=0.00019500", "-paytxfee=0.001"])
        inputs = [{"txid": coin["txid"], "vout": coin["vout"]}]
        for leftover in (0, 546):
            raw = node.createrawtransaction(inputs, {recipient: 1 - (19500 + leftover) * UNIT})
            funded = node.fundrawtransaction(raw)
            assert_equal(funded["fee"], 19500 * UNIT)
            assert_equal(len(node.decoderawtransaction(funded["hex"])["vout"]), 2 if leftover else 1)
        node.lockunspent(False, [{"txid": c["txid"], "vout": c["vout"]}
                                 for c in node.listunspent() if c.get("address") != source])
        amount = 1 - 19501 * UNIT
        raw = node.createrawtransaction(inputs, {recipient: amount})
        transactions = node.getwalletinfo()["txcount"]
        unspent = node.listunspent()
        assert_raises_jsonrpc(-32603, "maximum", node.fundrawtransaction, raw)
        assert_raises_jsonrpc(-4, "maximum", node.mintspark, {spark: {"amount": amount}}, False, [source])
        assert_raises_jsonrpc(-4, "maximum", node.sendtransparent, recipient, amount)
        assert_equal(node.getwalletinfo()["txcount"], transactions)
        assert_equal(node.listunspent(), unspent)
        assert_equal(node.getrawmempool(), [])

        # Taking the fee from change must recheck a higher configured dust limit.
        self.stop_node(0)
        node = self.nodes[0] = start_node(
            0, self.options.tmpdir, ["-acceptnonstdtxn=0", "-dustrelayfee=0.01", "-paytxfee=0.00001"])
        source = sources[4]
        coin, = node.listunspent(1, 9999999, [source])
        node.lockunspent(False, [{"txid": c["txid"], "vout": c["vout"]}
                                 for c in node.listunspent() if c.get("address") != source])
        amount = Decimal("0.99454000")
        raw = node.createrawtransaction([{"txid": coin["txid"], "vout": coin["vout"]}], {recipient: amount})
        funded = node.fundrawtransaction(raw)
        assert_equal((funded["fee"], funded["changepos"]), (1 - amount, -1))
        txid = node.sendtransparent(recipient, amount)
        assert_equal(node.getrawmempool(), [txid])
        assert_equal([out["value"] for out in node.getrawtransaction(txid, True)["vout"]], [amount])
        node.generate(1)

        # An old dust recipient must fail replacement before the wallet changes.
        self.stop_node(0)
        node = self.nodes[0] = start_node(0, self.options.tmpdir, ["-acceptnonstdtxn=1"])
        originals = []
        for source, value in zip(sources[5:], (545, 546, 547)):
            coin, = node.listunspent(1, 9999999, [source])
            raw = node.createrawtransaction(
                [{"txid": coin["txid"], "vout": coin["vout"], "sequence": 0xfffffffd}],
                {recipient: value * UNIT, node.getrawchangeaddress(): 1 - Decimal("0.002") - value * UNIT})
            signed = node.signrawtransaction(raw)
            assert_equal(signed["complete"], True)
            txid = node.sendrawtransaction(signed["hex"])
            originals.append((source, value, txid))
        self.stop_node(0)
        node = self.nodes[0] = start_node(0, self.options.tmpdir, ["-acceptnonstdtxn=0"])
        replacements = []
        for source, value, txid in originals:
            if value < 546:
                assert txid not in node.getrawmempool()
                original = node.gettransaction(txid)
                transactions = node.getwalletinfo()["txcount"]
                mempool = node.getrawmempool()
                for fee in (400000, 500000):
                    assert_raises_jsonrpc(-4, "Transaction amount too small", node.bumpfee, txid, {"totalFee": fee})
                    assert_equal(node.gettransaction(txid), original)
                    assert_equal(node.getwalletinfo()["txcount"], transactions)
                    assert_equal(node.getrawmempool(), mempool)
                node.abandontransaction(txid)
                coin, = node.listunspent(1, 9999999, [source])
                assert_equal(coin["amount"], 1)
            else:
                bumped = node.bumpfee(txid, {"totalFee": 400000})
                assert_equal(bumped["errors"], [])
                assert bumped["txid"] in node.getrawmempool()
                assert_equal(node.gettransaction(txid)["replaced_by_txid"], bumped["txid"])
                replacements.append(bumped["txid"])

        # Valid replacements can still be created for intentional offline use.
        self.stop_node(0)
        node = self.nodes[0] = start_node(0, self.options.tmpdir, ["-acceptnonstdtxn=0", "-walletbroadcast=0"])
        bumped = node.bumpfee(replacements[0], {"totalFee": 500000})
        assert_equal(bumped["errors"], [])
        assert bumped["txid"] not in node.getrawmempool()
        assert_equal(node.gettransaction(bumped["txid"])["replaces_txid"], replacements[0])


if __name__ == "__main__":
    DustPolicyTest().main()
