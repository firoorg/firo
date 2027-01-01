#!/usr/bin/env python3
# Copyright (c) 2026 The Firo developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test default and address-specific Spark spending key export."""

import re

from test_framework.authproxy import JSONRPCException
from test_framework.mininode import hash256, sha256
from test_framework.test_framework import BitcoinTestFramework
from test_framework.test_helper import get_dumpwallet_otp
from test_framework.util import (
    assert_equal, assert_raises_jsonrpc, start_node, start_nodes, wait_node,
)


WARNING = "WARNING! Your one time authorization code is:"


def get_code(node, *args, **kwargs):
    try:
        node.dumpsparkspendkey(*args, **kwargs)
    except JSONRPCException as exc:
        assert_equal(exc.error["code"], -1)
        message = exc.error["message"]
        assert message.startswith(WARNING) and "Spark" in message
        return get_dumpwallet_otp(message)
    raise AssertionError("Export succeeded without authorization")


class SparkSpendKeyTest(BitcoinTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 3

    def setup_network(self):
        self.nodes = start_nodes(self.num_nodes, self.options.tmpdir, [[], [], ["-usehd=0"]])

    def run_test(self):
        node, other, legacy = self.nodes
        primary = node.getsparkdefaultaddress()[0]
        child = node.getnewsparkaddress()[0]
        foreign = other.getnewsparkaddress()[0]
        assert_raises_jsonrpc(-4, "Spark wallet", legacy.dumpsparkspendkey)
        assert_raises_jsonrpc(-1, "dumpsparkspendkey", node.dumpsparkspendkey, "a", "b", "c")
        assert_raises_jsonrpc(-3, None, node.dumpsparkspendkey, 123)
        assert_raises_jsonrpc(-3, None, node.dumpsparkspendkey, child, 123)
        assert_raises_jsonrpc(-1, WARNING, node.dumpsparkspendkey, "12aB")
        for invalid in ("", "invalid", node.getnewaddress(), child[:-1]):
            assert_raises_jsonrpc(-5, "Invalid Spark address", node.dumpsparkspendkey, invalid)
        testnet = ("st172la2wfu5npkcunze9ufx0n7d4p65xmv7ktqy0ethw4ynl838yr3esd3rmg933prnlga8"
                   "uhn0p4gn8r9hm4wjj2yd0xzerrvp6zlmn5e9w2jdgns2nlmyd9vzue7p85c0kpxsxsnmerqk")
        assert_raises_jsonrpc(-5, "different network", node.dumpsparkspendkey, testnet)
        assert_raises_jsonrpc(-5, "does not belong", node.dumpsparkspendkey, foreign)

        code = get_code(node)
        key = node.dumpsparkspendkey(code)
        assert re.fullmatch("[0-9a-f]{64}", key)
        assert_raises_jsonrpc(-1, WARNING, node.dumpsparkspendkey, code)

        # Verify the exported r against s1, the first field of the full view key.
        # Scalar::memberFromSeed applies another SHA256 to the double-hashed seed.
        s1 = sha256(hash256(b"s1_generation" + bytes.fromhex(key)))
        view_key = node.dumpsparkviewkey()
        assert s1.hex() == view_key[:64]

        # A code must confirm the exact selector, even for two addresses sharing a key.
        assert_raises_jsonrpc(-1, WARNING, node.dumpsparkspendkey, primary, get_code(node))
        assert_raises_jsonrpc(-1, WARNING, node.dumpsparkspendkey, get_code(node, child))
        assert_raises_jsonrpc(-1, WARNING, node.dumpsparkspendkey, child, get_code(node, primary))
        assert_raises_jsonrpc(-5, None, node.dumpsparkspendkey, foreign, get_code(node, child))
        for address in (primary, child):
            code = get_code(node, address)
            assert node.dumpsparkspendkey(address, code) == key
            assert_raises_jsonrpc(-1, WARNING, node.dumpsparkspendkey, address, code)
        assert node.dumpsparkspendkey(**{"one-time-auth-code": get_code(node)}) == key
        code = get_code(node, address=child)
        assert node.dumpsparkspendkey(**{"address": child, "one-time-auth-code": code}) == key
        other_key = other.dumpsparkspendkey(get_code(other))
        assert other_key != key

        # A different derivation index must not export a key for the wrong wallet.
        self.stop_node(1)
        other = self.nodes[1] = start_node(1, self.options.tmpdir, ["-sparkncount=2"])
        assert_raises_jsonrpc(-4, "does not match", other.dumpsparkspendkey, get_code(other))
        assert_raises_jsonrpc(-4, "does not match", other.dumpsparkspendkey, foreign, get_code(other, foreign))

        node.encryptwallet("spark test")
        wait_node(0)
        node = self.nodes[0] = start_node(0, self.options.tmpdir)
        assert_raises_jsonrpc(-13, "walletpassphrase", node.dumpsparkspendkey)
        assert_raises_jsonrpc(-13, "walletpassphrase", node.dumpsparkspendkey, child)
        node.walletpassphrase("spark test", 60)
        unlocked_key = node.dumpsparkspendkey(get_code(node))
        assert unlocked_key == key
        code = get_code(node, child)
        node.walletlock()
        assert_raises_jsonrpc(-13, "walletpassphrase", node.dumpsparkspendkey, child, code)

        # Also exercise imported keys when the wallet supports standalone imports.
        if "importsparkspendkey" in node.help():
            node.walletpassphrase("spark test", 60)
            imported = node.importsparkspendkey(other_key)["address"]
            self.stop_node(0)
            node = self.nodes[0] = start_node(0, self.options.tmpdir)
            node.walletpassphrase("spark test", 60)
            for address in (imported, foreign):
                assert node.dumpsparkspendkey(address, get_code(node, address)) == other_key
            assert node.dumpsparkspendkey(child, get_code(node, child)) == key
            assert node.dumpsparkspendkey(get_code(node)) == key


if __name__ == "__main__":
    SparkSpendKeyTest().main()
