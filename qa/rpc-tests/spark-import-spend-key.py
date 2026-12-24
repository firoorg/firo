#!/usr/bin/env python3
# Copyright (c) 2026 The Firo developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Restore an encrypted Spark wallet from a standalone spending key."""

from pathlib import Path

from test_framework.mininode import COIN, hash256, sha256
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import (
    assert_equal, assert_raises_jsonrpc, connect_nodes_bi, start_node,
    start_nodes, sync_blocks, wait_node,
)


# Public regtest fixture, including leading zeros to check fixed-width encoding.
SPEND_KEY = "00" + "12ab" * 15 + "34"
OTHER_KEY = "00" * 30 + "5678"
PASSPHRASE = "spark import test"


class SparkImportSpendKeyTest(BitcoinTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 3

    def setup_network(self):
        self.nodes = start_nodes(self.num_nodes, self.options.tmpdir, [[], ["-usehd=0"], ["-usehd=0"]])

    def start_legacy(self, index):
        self.nodes[index] = start_node(index, self.options.tmpdir, ["-usehd=0"])
        return self.nodes[index]

    def run_test(self):
        donor = self.nodes[0]
        original = donor.getsparkdefaultaddress()[0]
        assert_raises_jsonrpc(-4, None, donor.importsparkspendkey, SPEND_KEY)
        assert_equal(donor.getsparkdefaultaddress()[0], original)

        for index in (1, 2):
            node = self.nodes[index]
            assert_raises_jsonrpc(-15, None, node.importsparkspendkey, SPEND_KEY)
            node.encryptwallet(PASSPHRASE)
            wait_node(index)
            node = self.start_legacy(index)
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
        assert_raises_jsonrpc(-4, None, source.importsparkspendkey, OTHER_KEY)
        backup = Path(self.options.tmpdir) / "imported.bak"
        source.backupwallet(str(backup))
        data = backup.read_bytes()
        assert bytes.fromhex(SPEND_KEY) not in data and SPEND_KEY.encode() not in data
        self.stop_node(1)
        source = self.start_legacy(1)
        assert_equal(source.getsparkdefaultaddress()[0], result["address"])
        # The first field of FullViewKey is s1, derived from the serialized r.
        expected_s1 = sha256(hash256(b"s1_generation" + bytes.fromhex(SPEND_KEY)))
        assert source.dumpsparkviewkey()[:64] == expected_s1.hex()
        address = source.getnewsparkaddress()[0]

        # Sync the second wallet through the payment before importing the key.
        connect_nodes_bi(self.nodes, 0, 2)
        donor.generate(501)  # Regtest accepts special transaction types from block 500.
        donor.mintspark({address: {"amount": 5}, original: {"amount": 1}})
        donor.generate(6)
        target = self.nodes[2]
        sync_blocks([donor, target])
        target.walletpassphrase(PASSPHRASE, 60)
        assert_equal(target.importsparkspendkey(SPEND_KEY)["address"], result["address"])
        target.walletlock()
        target.walletpassphrasechange(PASSPHRASE, "new test passphrase")
        self.stop_node(2)
        target = self.start_legacy(2)
        assert_equal(target.getallsparkaddresses()["1"], address)
        assert_equal(target.getsparkbalance()["availableBalance"], 5 * COIN)
        assert target.dumpsparkviewkey() == source.dumpsparkviewkey()

        message = "Spark import ownership test"
        assert_raises_jsonrpc(-13, None, target.signmessagewithsparkaddress, address, message)
        target.walletpassphrase("new test passphrase", 60)
        assert_raises_jsonrpc(-4, None, target.importsparkspendkey, OTHER_KEY)
        signature = target.signmessagewithsparkaddress(address, message)
        assert donor.verifymessagewithsparkaddress(address, signature, message)
        txid = target.spendspark({donor.getnewaddress(): {"amount": 1, "subtractFee": False}})
        assert txid in target.getrawmempool()


if __name__ == "__main__":
    SparkImportSpendKeyTest().main()
