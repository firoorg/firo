#!/usr/bin/env python3
# Copyright (c) 2026 The Firo developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

"""Check transparent output relay policy independently of block validity."""

from decimal import Decimal

from test_framework.mininode import COIN, CTransaction, CTxOut, FromHex, ToHex
from test_framework.script import CScript, OP_CHECKSIG, OP_DUP, OP_EQUALVERIFY, OP_HASH160, OP_RETURN
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import JSONRPCException, assert_equal, assert_raises_jsonrpc, connect_nodes_bi, start_node, start_nodes, sync_blocks


def signed_payment(node, coin, outputs):
    change = coin["amount"] - Decimal("0.002") - Decimal(sum(out.nValue for out in outputs)) / COIN
    tx = FromHex(CTransaction(), node.createrawtransaction(
        [{"txid": coin["txid"], "vout": coin["vout"]}], {node.getnewaddress(): change}))
    tx.vout.extend(outputs)
    signed = node.signrawtransaction(ToHex(tx))
    assert_equal(signed["complete"], True)
    return signed["hex"]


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
        coins = node.listunspent()
        recipient = miner.getnewaddress()
        p2pkh = bytes.fromhex(node.validateaddress(recipient)["scriptPubKey"])
        exchange = bytes.fromhex(node.validateaddress(miner.getnewexchangeaddress())["scriptPubKey"])

        # A standard node must accept these same transactions once mined.
        rejected = []
        for outputs, reason in [
            ([CTxOut(545, p2pkh)], "dust"),
            ([CTxOut(548, exchange)], "dust"),
            ([CTxOut(600, p2pkh)] * 1001, "too-many-outputs-to-script"),
        ]:
            raw = signed_payment(node, coins.pop(), outputs)
            assert_raises_jsonrpc(-26, reason, node.sendrawtransaction, raw)
            rejected.append(miner.sendrawtransaction(raw))
        assert_equal(node.getrawmempool(), [])
        block = miner.generate(1)[0]
        sync_blocks(self.nodes)
        assert_equal(node.getbestblockhash(), block)
        assert set(rejected).issubset(node.getblock(block)["tx"])

        # Wallet funding must catch the same limit before any signing or broadcast.
        repeated = CTransaction()
        repeated.vout = [CTxOut(600, p2pkh)] * 1001
        assert_raises_jsonrpc(-32603, "Too many outputs", node.fundrawtransaction, ToHex(repeated))

        # Pool payouts to distinct scripts can exceed the per-script limit.
        payouts = [CTxOut(546, CScript([OP_DUP, OP_HASH160, i.to_bytes(20, "little"),
                                       OP_EQUALVERIFY, OP_CHECKSIG])) for i in range(1001)]
        payouts.extend([CTxOut(600, p2pkh)] * 1000)
        payouts.extend([CTxOut(549, exchange), CTxOut(0, CScript([OP_RETURN, b"pool"]))])
        pool_tx = CTransaction()
        pool_tx.vout = payouts
        funded = node.fundrawtransaction(ToHex(pool_tx))
        assert_equal(len(node.decoderawtransaction(funded["hex"])["vout"]), len(payouts) + 1)
        signed = node.signrawtransaction(funded["hex"])
        assert_equal(signed["complete"], True)
        batch = node.sendrawtransaction(signed["hex"])
        assert batch in node.getrawmempool()

        assert_raises_jsonrpc(-4, "amount too small", node.sendtransparent, recipient, Decimal("0.00000545"))
        payment = node.sendtransparent(recipient, Decimal("0.00000546"))
        # Stack Wallet uses a 1,000-unit owner payment when registering a masternode.
        owner_payment = node.sendtransparent(recipient, Decimal("0.00001000"))
        mined = node.getblock(node.generate(1)[0])["tx"]
        assert {batch, payment, owner_payment}.issubset(mined)

        # Bumping the fee keeps exactly standard change and discards only smaller change.
        for fee, expected_fee, output_count in [(19454, 19454, 2), (19455, 20000, 1)]:
            coin = node.listunspent()[0]
            raw = node.createrawtransaction(
                [{"txid": coin["txid"], "vout": coin["vout"], "sequence": 0xfffffffd}],
                {recipient: coin["amount"] - Decimal("0.0002"), node.getrawchangeaddress(): Decimal("0.0001")})
            txid = node.sendrawtransaction(node.signrawtransaction(raw)["hex"])
            bumped = node.bumpfee(txid, {"totalFee": fee})
            assert_equal(bumped["fee"], Decimal(expected_fee) / COIN)
            assert_equal(len(node.getrawtransaction(bumped["txid"], 1)["vout"]), output_count)
            node.generate(1)

        # A rejected mixed payout must not leave a Spark mint in the mempool.
        spark = node.getnewsparkaddress()[0]
        node.mintspark({spark: {"amount": 1}})
        node.generate(6)
        mixed = {spark: Decimal("0.1"), recipient: Decimal("0.00000545")}
        assert_raises_jsonrpc(-6, "amount too small", node.sendmany, "", mixed)
        assert_equal(node.getrawmempool(), [])

        # The gross amount can be valid while the net payment is dust.
        node.settxfee(Decimal("0.0002"))
        mixed[recipient] = Decimal("0.00004750")
        assert_raises_jsonrpc(-6, "too small to send after the fee", node.sendmany, "", mixed, 1, "", [recipient])
        assert_equal(node.getrawmempool(), [])

        # A mixed batch at the exact transparent minimum still pays both recipients.
        mixed[recipient] = Decimal("0.00000546")
        txids = node.sendmany("", mixed)
        assert_equal(len(txids), 2)
        assert set(txids).issubset(node.getblock(node.generate(1)[0])["tx"])

        # The mint can spend the coin the transparent payment needed. The error
        # must then name the committed mint so the caller does not pay it twice.
        funding = node.getnewaddress()
        node.sendtransparent(funding, Decimal("0.1"))
        node.generate(1)
        node.lockunspent(False, [{"txid": c["txid"], "vout": c["vout"]}
                                 for c in node.listunspent() if c.get("address") != funding])
        try:
            node.sendmany("", {spark: Decimal("0.06"), recipient: Decimal("0.06")})
            raise AssertionError("the transparent payment should have failed")
        except JSONRPCException as e:
            minted, = node.getrawmempool()
            assert_equal(e.error["code"], -6)
            assert_equal(e.error["message"], "Spark transaction(s) already committed: " + minted +
                         ". Do not retry the whole payment. Transparent payment failed: Insufficient funds")
        node.lockunspent(True)
        assert minted in node.getblock(node.generate(1)[0])["tx"]

        # A real Spark spend can pay a one-unit private recipient alongside
        # an exact-minimum transparent output and private change.
        node.generate(6)
        private_recipient = miner.getnewsparkaddress()[0]
        spend = node.sendspark({
            private_recipient: {"amount": Decimal("0.00000001"), "subtractFee": False},
            recipient: {"amount": Decimal("0.00000546"), "subtractFee": False},
        })
        assert spend in node.getrawmempool()
        assert spend in node.getblock(node.generate(1)[0])["tx"]
        sync_blocks(self.nodes)
        assert_equal(miner.getbestblockhash(), node.getbestblockhash())

        # Folding small change into the fee must respect the configured maximum.
        source = node.getnewaddress()
        sources = [node.getnewaddress(), node.getnewaddress()]
        node.sendmany("", {source: 1, sources[0]: Decimal("0.1"), sources[1]: Decimal("0.1")})
        node.generate(1)
        coin = node.listunspent(1, 9999999, [source])[0]
        self.stop_node(0)
        node = self.nodes[0] = start_node(
            0, self.options.tmpdir, ["-acceptnonstdtxn=0", "-maxtxfee=0.00019500", "-paytxfee=0.001"])
        inputs = [{"txid": coin["txid"], "vout": coin["vout"], "sequence": 0xfffffffd}]
        for delta in (0, 1, 546):
            amount = 1 - Decimal(19500 + delta) / COIN
            raw = node.createrawtransaction(inputs, {recipient: amount})
            if delta == 1:
                assert_raises_jsonrpc(-32603, "maximum", node.fundrawtransaction, raw)
                assert_raises_jsonrpc(-4, "maximum", node.mintspark, {spark: {"amount": amount}}, False, [source])
            else:
                funded = node.fundrawtransaction(raw)
                assert_equal(funded["fee"], Decimal("0.00019500"))
                assert_equal(len(node.decoderawtransaction(funded["hex"])["vout"]), 2 if delta else 1)

        raw = node.createrawtransaction(inputs, {recipient: Decimal("0.9998"),
                                                node.getrawchangeaddress(): Decimal("0.0001")})
        txid = node.sendrawtransaction(node.signrawtransaction(raw)["hex"])
        assert_raises_jsonrpc(-4, "too high", node.bumpfee, txid, {"totalFee": 19500})
        assert_equal(node.getrawmempool(), [txid])

        # A fee-on-top estimate would discard one unit and exceed the cap.
        # Only the marked Spark recipient may fund the fee or a change top-up.
        node.generate(6)
        for address, leftover in zip(sources, (19501, 1)):
            node.lockunspent(True)
            node.lockunspent(False, [{"txid": c["txid"], "vout": c["vout"]}
                                     for c in node.listunspent() if c.get("address") != address])
            txid = node.sendtoaddress({
                spark: {"amount": Decimal("0.00000001"), "subtractFee": False},
                private_recipient: {"amount": Decimal(10000000 - leftover - 1) / COIN, "subtractFee": True},
            })
            outputs = node.getrawtransaction(txid, 1)["vout"]
            change = max(546, leftover)
            values = sorted((o["scriptPubKey"]["type"], int(o["value"] * COIN)) for o in outputs)
            assert_equal(values, [("pubkeyhash", change), ("sparkmint", 1),
                                  ("sparkmint", 10000000 - change - 19500 - 1)])
            assert txid in node.getblock(node.generate(1)[0])["tx"]

        # A wallet can retain unconfirmed payments made before a policy change.
        # Refuse a nonstandard replacement without recording it or marking the original.
        node.lockunspent(True)
        self.stop_node(0)
        node = self.nodes[0] = start_node(0, self.options.tmpdir, ["-acceptnonstdtxn=1"])
        coins = [coin for coin in node.listunspent() if coin["amount"] > 1]
        originals = []
        for outputs, error in [
            ([CTxOut(545, p2pkh)], "Transaction amount too small"),
            ([CTxOut(546, p2pkh)], None),
            ([CTxOut(547, p2pkh)], None),
            ([CTxOut(600, p2pkh)] * 999, None),
            ([CTxOut(600, p2pkh)] * 1000, None),
            ([CTxOut(600, p2pkh)] * 1001, "Too many outputs to the same destination"),
        ]:
            coin = coins.pop()
            change = coin["amount"] - Decimal("0.002") - Decimal(sum(out.nValue for out in outputs)) / COIN
            tx = FromHex(CTransaction(), node.createrawtransaction(
                [{"txid": coin["txid"], "vout": coin["vout"], "sequence": 0xfffffffd}],
                {node.getrawchangeaddress(): change}))
            tx.vout.extend(outputs)
            signed = node.signrawtransaction(ToHex(tx))
            assert_equal(signed["complete"], True)
            txid = node.sendrawtransaction(signed["hex"])
            assert txid in node.getrawmempool()
            originals.append((txid, error))

        self.stop_node(0)
        node = self.nodes[0] = start_node(0, self.options.tmpdir, ["-acceptnonstdtxn=0"])
        valid_replacements = []
        for txid, error in originals:
            if error:
                assert txid not in node.getrawmempool()
                original = node.gettransaction(txid)
                wallet = node.getwalletinfo()
                mempool = node.getrawmempool()
                for fee in (400000, 500000):
                    assert_raises_jsonrpc(-4, error, node.bumpfee, txid, {"totalFee": fee})
                    assert_equal(node.gettransaction(txid), original)
                    assert_equal(node.getwalletinfo(), wallet)
                    assert_equal(node.getrawmempool(), mempool)
                # The owner can still release the inputs of a payment that no longer relays.
                node.abandontransaction(txid)
                assert_equal(node.gettransaction(txid)["details"][0]["abandoned"], True)
            else:
                bumped = node.bumpfee(txid, {"totalFee": 400000})
                assert_equal(bumped["errors"], [])
                assert bumped["txid"] in node.getrawmempool()
                assert_equal(node.gettransaction(txid)["replaced_by_txid"], bumped["txid"])
                valid_replacements.append(bumped["txid"])

        # Policy checks must also preserve intentional offline transaction creation.
        self.stop_node(0)
        node = self.nodes[0] = start_node(
            0, self.options.tmpdir, ["-acceptnonstdtxn=0", "-walletbroadcast=0"])
        bumped = node.bumpfee(valid_replacements[0], {"totalFee": 500000})
        assert_equal(bumped["errors"], [])
        assert bumped["txid"] not in node.getrawmempool()
        assert_equal(node.gettransaction(bumped["txid"])["replaces_txid"], valid_replacements[0])


if __name__ == "__main__":
    DustPolicyTest().main()
