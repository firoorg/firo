#!/usr/bin/env python3
# Copyright (c) 2026 The Firo developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Import multiple Spark spending keys into encrypted HD and legacy wallets."""

from pathlib import Path

from test_framework.mininode import COIN, hash256, sha256, wait_until
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import (
    assert_equal, assert_raises_jsonrpc, connect_nodes_bi, start_node,
    start_nodes, sync_blocks, wait_node,
)


# Public regtest fixture, including leading zeros to check fixed-width encoding.
SPEND_KEY = "00" + "12ab" * 15 + "34"
OTHER_KEY = "00" + "bc56" * 15 + "78"
PASSPHRASE = "spark import test"


class SparkImportSpendKeyTest(BitcoinTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.node_args = [[], ["-usehd=0"], ["-usehd=0"], ["-sparkcacheverify=1"]]
        self.num_nodes = len(self.node_args)

    def setup_network(self):
        self.nodes = start_nodes(self.num_nodes, self.options.tmpdir, self.node_args)

    def start_wallet(self, index):
        self.nodes[index] = start_node(index, self.options.tmpdir, self.node_args[index])
        return self.nodes[index]

    def run_test(self):
        donor = self.nodes[0]
        original = self.nodes[3].getsparkdefaultaddress()[0]
        original_view = self.nodes[3].dumpsparkviewkey()
        original_child = self.nodes[3].getnewsparkaddress()[0]

        for index in (1, 2, 3):
            node = self.nodes[index]
            assert_raises_jsonrpc(-15, None, node.importsparkspendkey, SPEND_KEY)
            node.encryptwallet(PASSPHRASE)
            wait_node(index)
            node = self.start_wallet(index)
            assert_raises_jsonrpc(-13, None, node.importsparkspendkey, SPEND_KEY)

        source = self.nodes[1]
        source.walletpassphrase(PASSPHRASE, 60)
        assert_raises_jsonrpc(-1, "importsparkspendkey", source.importsparkspendkey)
        assert_raises_jsonrpc(-1, "importsparkspendkey", source.importsparkspendkey, SPEND_KEY, True)
        assert_raises_jsonrpc(-3, None, source.importsparkspendkey, 123)
        for invalid in ("", SPEND_KEY[:-1], SPEND_KEY + "00", "gg" * 32, "00" * 32, "ff" * 32):
            assert_raises_jsonrpc(-5, None, source.importsparkspendkey, invalid)

        result = source.importsparkspendkey(spendkey=SPEND_KEY)
        assert result["restart_required"] is True
        assert_raises_jsonrpc(-4, None, source.importsparkspendkey, SPEND_KEY)
        second = source.importsparkspendkey(OTHER_KEY)
        assert second["restart_required"] is True
        assert second["address"] != result["address"]
        assert_raises_jsonrpc(-4, None, source.importsparkspendkey, OTHER_KEY)
        backup = Path(self.options.tmpdir) / "imported.bak"
        source.backupwallet(str(backup))
        data = backup.read_bytes()
        for key in (SPEND_KEY, OTHER_KEY):
            assert bytes.fromhex(key) not in data and key.encode() not in data
        self.stop_node(1)
        source = self.start_wallet(1)
        assert_equal(source.getsparkdefaultaddress()[0], result["address"])
        assert_equal(source.getallsparkaddresses()["1:0"], second["address"])
        # The first field of FullViewKey is s1, derived from the serialized r.
        expected_s1 = sha256(hash256(b"s1_generation" + bytes.fromhex(SPEND_KEY)))
        assert source.dumpsparkviewkey()[:64] == expected_s1.hex()
        # An imported address beyond the HD wallet's child index must not advance it.
        address = [source.getnewsparkaddress()[0] for _ in range(3)][-1]

        # Both destinations have already synced the payment before either import.
        connect_nodes_bi(self.nodes, 0, 2)
        connect_nodes_bi(self.nodes, 0, 3)
        donor.generate(701)  # Allow multi-input spends on regtest.
        mint_id = donor.mintspark({
            address: {"amount": 5}, second["address"]: {"amount": 9}, original: {"amount": 2},
        })[0]
        donor.generate(6)
        target = self.nodes[2]
        hd = self.nodes[3]
        sync_blocks([donor, target, hd])
        assert wait_until(lambda: hd.getsparkbalance()["availableBalance"] == 2 * COIN)

        # A legacy wallet restores its first key as the primary key.
        target.walletpassphrase(PASSPHRASE, 60)
        assert_equal(target.importsparkspendkey(SPEND_KEY)["address"], result["address"])
        target.walletlock()
        target.walletpassphrasechange(PASSPHRASE, "new test passphrase")
        self.stop_node(2)
        target = self.start_wallet(2)
        target.setnetworkactive(False)  # Spend the legacy copy on an isolated node.
        assert_equal(target.getallsparkaddresses()["3"], address)
        assert_equal(target.getsparkbalance()["availableBalance"], 5 * COIN)
        assert target.dumpsparkviewkey() == source.dumpsparkviewkey()

        message = "Spark import ownership test"
        assert_raises_jsonrpc(-13, None, target.signmessagewithsparkaddress, address, message)
        target.walletpassphrase("new test passphrase", 300)
        assert_raises_jsonrpc(-4, None, target.importsparkspendkey, SPEND_KEY)
        signature = target.signmessagewithsparkaddress(address, message)
        assert donor.verifymessagewithsparkaddress(address, signature, message)
        txid = target.spendspark({donor.getnewaddress(): {"amount": 1, "subtractFee": False}})
        assert txid in target.getrawmempool()

        # Each import rescans the same transaction, retaining the primary HD key
        # and counting previously recovered payments only once.
        for key, expected, total in ((SPEND_KEY, result, 7), (OTHER_KEY, second, 16)):
            hd.walletpassphrase(PASSPHRASE, 60)
            imported = hd.importsparkspendkey(key)
            assert imported["restart_required"] is True
            assert_equal(imported["address"], expected["address"])
            assert_raises_jsonrpc(-4, None, hd.importsparkspendkey, key)
            self.stop_node(3)
            hd = self.start_wallet(3)
            assert_equal(hd.getsparkdefaultaddress()[0], original)
            assert hd.dumpsparkviewkey() == original_view
            assert_equal(hd.getsparkbalance()["availableBalance"], total * COIN)

        # A normal restart loads the saved coins without another import scan.
        self.stop_node(3)
        hd = self.start_wallet(3)
        assert_equal(hd.getsparkbalance()["availableBalance"], 16 * COIN)
        assert_equal({c["address"]: c["amount"] for c in hd.getsparkcoinaddr(mint_id)},
                     {original: 2, address: 5, second["address"]: 9})
        addresses = hd.getallsparkaddresses()
        assert_equal(addresses["0"], original)
        assert_equal(addresses["1"], original_child)
        assert_equal(addresses["1:0"], result["address"])
        assert_equal(addresses["1:3"], address)
        assert_equal(addresses["2:0"], second["address"])
        next_child = hd.getnewsparkaddress()[0]
        assert_equal(hd.getallsparkaddresses()["2"], next_child)
        hd.walletpassphrase(PASSPHRASE, 60)
        for key in (SPEND_KEY, OTHER_KEY):
            assert_raises_jsonrpc(-4, None, hd.importsparkspendkey, key)
        for owned in (original, original_child, next_child, address, second["address"]):
            signature = hd.signmessagewithsparkaddress(owned, message)
            assert donor.verifymessagewithsparkaddress(owned, signature, message)

        def payment(amount):
            return {donor.getnewaddress(): {"amount": amount, "subtractFee": False}}

        # No individual key controls 10 FIRO, although the aggregate balance is 16.
        assert_raises_jsonrpc(-4, "different spending keys", hd.spendspark, payment(10))
        outputs = donor.decoderawtransaction(donor.gettransaction(mint_id)["hex"])["vout"]
        locked = [{"txid": mint_id, "vout": out["n"]} for out in outputs if out["value"] == 9]
        assert_equal(len(locked), 1)
        hd.lockunspent(False, locked)
        assert_raises_jsonrpc(-4, None, hd.spendspark, payment(8))
        hd.lockunspent(True, locked)

        # Prefer the default key, then spend each imported key's coin separately.
        for amount, remaining, owner in ((1, [5, 9], hd), (8, [5], source), (4, [], target)):
            txid = hd.spendspark(payment(amount))
            assert txid in hd.getrawmempool()
            assert wait_until(lambda: sorted(m["amount"] for m in hd.listunspentsparkmints()) == remaining)
            assert wait_until(lambda: len(hd.getsparkcoinaddr(txid)) == 1)
            change = hd.getsparkcoinaddr(txid)[0]["address"]
            if owner is source:
                assert_raises_jsonrpc(-4, None, target.signmessagewithsparkaddress, change, message)
                owner.walletpassphrase(PASSPHRASE, 60)
            signature = owner.signmessagewithsparkaddress(change, message)
            assert donor.verifymessagewithsparkaddress(change, signature, message)


if __name__ == "__main__":
    SparkImportSpendKeyTest().main()
