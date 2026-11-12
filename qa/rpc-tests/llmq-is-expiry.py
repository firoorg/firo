#!/usr/bin/env python3
# Copyright (c) 2026 The Firo Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
import os

from test_framework import mininode
from test_framework.mininode import *
from test_framework.test_framework import EvoZnodeTestFramework, REGTEST_INSTANTSEND_LOCK_LIFETIME
from test_framework.util import *
from decimal import Decimal
from time import *

'''
llmq-is-expiry.py

Checks that past the deterministic InstantSend lock activation height a lock stops protecting its inputs a lifetime
after its cycle block, which is the first block of the DKG cycle of the quorum that signed it.
'''

ISDLOCK_HEIGHT = 600
ISDLOCK_PROTO_VERSION = 90032
MSG_ISLOCK = 30
MSG_ISDLOCK = 31

class TestNode(SingleNodeConnCB):
    def __init__(self):
        SingleNodeConnCB.__init__(self)
        self.islocks = {}
        self.isdlocks = {}  # txid -> msg_isdlock

    def send_islock(self, islock):
        hash = uint256_from_str(hash256(islock.serialize()))
        self.islocks[hash] = islock

        inv = msg_inv([CInv(MSG_ISDLOCK if isinstance(islock, msg_isdlock) else MSG_ISLOCK, hash)])
        self.send_message(inv)

    def on_getdata(self, conn, message):
        for inv in message.inv:
            if inv.hash in self.islocks:
                self.send_message(self.islocks[inv.hash])

    def on_isdlock(self, conn, message):
        self.isdlocks[message.txid] = message


class LLMQ_IS_Expiry(EvoZnodeTestFramework):
    def __init__(self):
        super().__init__(6, 5, extra_args=[['-debug=instantsend', '-isdlockheight=%d' % ISDLOCK_HEIGHT]] * 6)

    def run_test(self):
        # isdlock inventory is only announced to peers that understand it
        mininode.MY_VERSION = ISDLOCK_PROTO_VERSION
        self.test_node = TestNode()
        self.test_node.add_connection(NodeConn('127.0.0.1', p2p_port(0), self.nodes[0], self.test_node))
        NetworkThread().start()  # Start up network handling in another thread
        self.test_node.wait_for_verack()

        self.nodes[0].generate(ISDLOCK_HEIGHT - self.nodes[0].getblockcount())
        self.sync_all()
        # The only quorum, so it signs all locks from now on
        self.quorum_hash = self.mine_quorum()
        self.cycle_height = self.nodes[0].getblockheader(self.quorum_hash)['height']
        assert(self.cycle_height >= ISDLOCK_HEIGHT)

        self.test_masternodes_create_isdlocks()
        self.test_lock_expires()

    def log_count(self, node_num, text):
        with open(os.path.join(self.options.tmpdir, "node%d" % node_num, "regtest", "debug.log"), errors='replace') as f:
            return f.read().count(text)

    def test_masternodes_create_isdlocks(self):
        txid = self.nodes[0].sendtoaddress(self.nodes[0].getnewaddress(), 1)
        for node in self.nodes:
            self.wait_for_instantlock(txid, node, do_assert=True)
        txid = int(txid, 16)
        assert(wait_until(lambda: txid in self.test_node.isdlocks, timeout=10))
        assert_equal(self.test_node.isdlocks[txid].cycleHash, int(self.quorum_hash, 16))

    def test_lock_expires(self):
        # Two pairs of TXs conflicting with each other. Only tx2 and tx4 get locked, tx2 and tx4 are never relayed.
        rawtx1 = self.create_raw_tx(self.nodes[0], self.nodes[0], 1, 1, 100)['hex']
        rawtx2 = self.create_raw_tx(self.nodes[0], self.nodes[0], 1, 1, 100)['hex']
        rawtx1_txid = encode(hash256(hex_str_to_bytes(rawtx1))[::-1], 'hex_codec').decode('ascii')
        tx1_inputs = set(("%064x" % txin.prevout.hash, txin.prevout.n) for txin in FromHex(CTransaction(), rawtx1).vin)
        tx2_inputs = set(("%064x" % txin.prevout.hash, txin.prevout.n) for txin in FromHex(CTransaction(), rawtx2).vin)
        assert(tx1_inputs & tx2_inputs)

        utxos = [u for u in self.nodes[0].listunspent()
                 if u['amount'] > 2 and (u['txid'], u['vout']) not in tx1_inputs | tx2_inputs]
        rawtx3, rawtx4 = self.create_conflicting_pair(utxos[-1])

        # tx4's lock is signed now, but only sent once it is expired
        expired_islock = self.create_islock(rawtx4, deterministic=True)
        islock = self.create_islock(rawtx2, deterministic=True)
        assert_equal(islock.cycleHash, int(self.quorum_hash, 16))
        assert_equal(expired_islock.cycleHash, int(self.quorum_hash, 16))

        locks_before = self.nodes[0].getmempoolinfo()['instantsendlocks']
        self.test_node.send_islock(islock)
        assert(wait_until(lambda: self.nodes[0].getmempoolinfo()['instantsendlocks'] > locks_before, timeout=15))
        assert_raises_jsonrpc(-26, "tx-txlock-conflict", self.nodes[0].sendrawtransaction, rawtx1)
        self.nodes[0].sendrawtransaction(rawtx3)

        # The lock still applies to the block a lifetime after the cycle block minus one...
        self.nodes[0].generate(self.cycle_height + REGTEST_INSTANTSEND_LOCK_LIFETIME - 2 - self.nodes[0].getblockcount())
        self.sync_all()
        assert_raises_jsonrpc(-26, "tx-txlock-conflict", self.nodes[0].sendrawtransaction, rawtx1)

        # ...but not to the next one
        self.nodes[0].generate(1)
        self.sync_all()
        self.nodes[0].sendrawtransaction(rawtx1)

        # A lock that arrives expired is dropped without being stored
        expired_count = self.log_count(0, "is expired")
        locks_before = self.nodes[0].getmempoolinfo()['instantsendlocks']
        self.test_node.send_islock(expired_islock)
        assert(wait_until(lambda: self.log_count(0, "is expired") > expired_count, timeout=15))
        assert_equal(self.nodes[0].getmempoolinfo()['instantsendlocks'], locks_before)

        # Not locked TXs are only mined once they are old enough
        set_mocktime(get_mocktime() + int(60 * 11))
        set_node_times(self.nodes, get_mocktime())
        self.nodes[0].generate(1)
        self.sync_all()
        for node in self.nodes:
            assert(node.getrawtransaction(rawtx1_txid, True)['confirmations'] > 0)

    def create_conflicting_pair(self, utxo):
        txs = []
        for i in range(2):
            raw = self.nodes[0].createrawtransaction([{"txid": utxo['txid'], "vout": utxo['vout']}],
                                                     {self.nodes[0].getnewaddress(): satoshi_round(utxo['amount'] - Decimal('0.01') * (i + 1))})
            txs.append(self.nodes[0].signrawtransaction(raw)['hex'])
        return txs


if __name__ == '__main__':
    LLMQ_IS_Expiry().main()
