#!/usr/bin/env python3
# Copyright (c) 2026 The Firo developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test wallet-wide Spark spend key export and authorization."""

import re

from test_framework.authproxy import JSONRPCException
from test_framework.mininode import hash256, sha256
from test_framework.test_framework import BitcoinTestFramework
from test_framework.test_helper import get_dumpwallet_otp
from test_framework.util import (
    assert_equal, assert_raises_jsonrpc, start_node, start_nodes, wait_node,
)


WARNING = "WARNING! Your one time authorization code is:"


def get_code(node):
    try:
        node.dumpsparkspendkey()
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
        assert_raises_jsonrpc(-4, "Spark wallet", legacy.dumpsparkspendkey)
        assert_raises_jsonrpc(-1, "dumpsparkspendkey", node.dumpsparkspendkey, "a", "b")
        assert_raises_jsonrpc(-3, None, node.dumpsparkspendkey, 123)
        assert_raises_jsonrpc(-1, WARNING, node.dumpsparkspendkey, "invalid")

        code = get_code(node)
        key = node.dumpsparkspendkey(code)
        assert re.fullmatch("[0-9a-f]{64}", key)
        assert_raises_jsonrpc(-1, WARNING, node.dumpsparkspendkey, code)

        # Verify the exported r against s1, the first field of the full view key.
        # Scalar::memberFromSeed applies another SHA256 to the double-hashed seed.
        s1 = sha256(hash256(b"s1_generation" + bytes.fromhex(key)))
        view_key = node.dumpsparkviewkey()
        assert s1.hex() == view_key[:64]

        node.getnewsparkaddress()
        node.getnewsparkaddress()
        same_key = node.dumpsparkspendkey(get_code(node))
        other_key = other.dumpsparkspendkey(get_code(other))
        assert same_key == key
        assert other_key != key

        # A different derivation index must not export a key for the wrong wallet.
        self.stop_node(1)
        other = self.nodes[1] = start_node(1, self.options.tmpdir, ["-sparkncount=2"])
        assert_raises_jsonrpc(-4, "does not match", other.dumpsparkspendkey, get_code(other))

        node.encryptwallet("spark test")
        wait_node(0)
        node = self.nodes[0] = start_node(0, self.options.tmpdir)
        assert_raises_jsonrpc(-13, "walletpassphrase", node.dumpsparkspendkey)
        node.walletpassphrase("spark test", 60)
        unlocked_key = node.dumpsparkspendkey(get_code(node))
        assert unlocked_key == key
        code = get_code(node)
        node.walletlock()
        assert_raises_jsonrpc(-13, "walletpassphrase", node.dumpsparkspendkey, code)


if __name__ == "__main__":
    SparkSpendKeyTest().main()
