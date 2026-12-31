#!/usr/bin/env python3
# Copyright (c) 2018 Bradley Denby
# Distributed under the MIT software license. See the accompanying file COPYING
# or http://www.opensource.org/licenses/mit-license.php.
"""Test transaction behaviors under the Dandelion spreading policy

Tests:
1. Resistance to active probing:
   Stem:  0 --> 1 --> 2 --> 0 where each node has argument "-dandelion=1"
   Probe: TestNode --> 0
   Node 0 generates a Dandelion transaction "tx": 1.0 BTC from Node 0 to Node 2
   TestNode immediately sends getdata for tx to Node 0
   Assert that Node 0 does not reply with tx

2. Resistance to later probing:
   Stem:  0 --> 1 --> 2 --> 0 where each node has argument "-dandelion=1"
   Probe: TestNode --> 0
   Wait 5 seconds after Test 1, then TestNode sends getdata for the same tx to Node 0
   Assert that Node 0 does not reply with tx

3. Resistance to black holes:
   Stem:  3 --> 4 where Node 4 has argument "-blocksonly" and never requests tx
   Probe: TestNode --> 3
   Node 3 generates a Dandelion transaction "tx"
   Assert that tx is not in the mempool of Node 3 at first
   Assert that Node 3 announces tx itself, but only after the embargo
   TestNode sends getdata for tx to Node 3
   Assert that Node 3 replies with tx
"""

from collections import defaultdict
from test_framework.mininode import *                          # NodeConnCB
from test_framework.test_framework import BitcoinTestFramework # BitcoinTestFramework
from test_framework.util import *                              # other stuff
import time                                                    # sleep

class TestP2PConn(NodeConnCB):
    def __init__(self):
        NodeConnCB.__init__(self)
        self.connection = None

        # Track number of messages of each type received and the most recent
        # message of each type
        self.message_count = defaultdict(int)
        self.last_message = {}

        # Arrival times of the regular tx announcements, and hashes of the txs received
        self.announced_txs = {}
        self.received_txs = set()

        self.ping_counter = 1
        self.last_pong = msg_pong()

    def add_connection(self, conn):
        self.connection = conn
        self.peer_disconnected = False

    def deliver(self, conn, message):
        """Receive message and dispatch message to appropriate callback.

        We keep a count of how many of each message type has been received
        and the most recent message of each type."""
        with mininode_lock:
            command = message.command.decode('ascii')
            self.message_count[command] += 1
            self.last_message[command] = message
        NodeConnCB.deliver(self, conn, message)

    # Don't getdata announced txs, so we only receive txs we ask for ourselves
    def on_inv(self, conn, message):
        for inv in message.inv:
            if inv.type == 1: # 1: "Tx"
                self.announced_txs.setdefault(inv.hash, time.time())

    def on_tx(self, conn, message):
        self.received_txs.add(message.tx.calc_sha256(True))

    # Track the last getdata message we receive (used in the test)
    def on_getdata(self, conn, message):
        self.last_getdata = message

    # Spin until verack message is received from the node.
    # We use this to signal that our test can begin. This
    # is called from the testing thread, so it needs to acquire
    # the global lock.
    def wait_for_verack(self):
        def veracked():
            return self.verack_received
        return wait_until(veracked, timeout=10)

    def wait_for_disconnect(self):
        def disconnected():
            return self.peer_disconnected
        return wait_until(disconnected, timeout=10)

    # Wrapper for the NodeConn's send_message function
    def send_message(self, message):
        self.connection.send_message(message)

    def on_pong(self, conn, message):
        self.last_pong = message

    def on_close(self, conn):
        self.peer_disconnected = True

    # Sync up with the node after delivery of a block
    def sync_with_ping(self, timeout=30):
        def received_pong():
            return (self.last_pong.nonce == self.ping_counter)
        self.connection.send_message(msg_ping(nonce=self.ping_counter))
        success = wait_until(received_pong, timeout=timeout)
        self.ping_counter += 1
        return success

    def send_dandeliontx_getdata(self, dandeliontx_hash):
        msg = msg_getdata([CInv(5,dandeliontx_hash)]) # 5: "DandelionTx"
        print("Dandelion hash is ", dandeliontx_hash )
        self.connection.send_message(msg)


class DandelionTest(BitcoinTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 8
        self.extra_args = []
        for i in range(self.num_nodes):
            self.extra_args.append(["-dandelion=1"]) # ,"-debug=dandelion","-printtoconsole=1"
        # Black hole: never requests the transactions announced to it
        self.extra_args[4].append("-blocksonly")

    def setup_nodes(self):
        print("setup_nodes");
        return start_nodes(
            self.num_nodes, self.options.tmpdir, 
            extra_args=[args + ['-regtest', '-debug', '-whitelist=127.0.0.1'] for args in self.extra_args])

    def setup_network(self):
        print("Setting up network for dandelion.")
        self.nodes = self.setup_nodes()
        # Tests 1,2: 0 --> 1 --> 2 --> 0
        connect_nodes(self.nodes[0],1)
        connect_nodes(self.nodes[1],2)
        connect_nodes(self.nodes[2],0)
        # Test 3: 3 --> 4
        connect_nodes(self.nodes[3],4)
        self.is_network_split = True
        self.sync_all()
        print("Finished setting up network for dandelion.")

    def assert_not_served(self, test_node, tx_hash):
        test_node.message_count['notfound'] = 0
        test_node.send_dandeliontx_getdata(tx_hash)
        # Node replies in order, so the reply to getdata arrives before the pong
        assert(test_node.sync_with_ping())
        assert(test_node.message_count['notfound'] == 1)

    def test_black_hole(self, node, test_node):
        start = time.time()
        txid = node.sendtoaddress(node.getnewaddress(),1.0)
        tx_hash = int(txid,16)
        # Without Dandelion the wallet adds tx to the mempool right away
        assert(txid not in node.getrawmempool())

        # Node only checks embargoes when it receives a message, so keep pinging.
        # The embargo is 10 seconds plus a random time, 20 seconds on average.
        while tx_hash not in test_node.announced_txs:
            assert(time.time() - start < 400)
            assert(test_node.sync_with_ping())
            time.sleep(0.5)
        assert(test_node.announced_txs[tx_hash] - start >= 10)

        test_node.send_message(msg_getdata([CInv(1,tx_hash)])) # 1: "Tx"
        assert(wait_until(lambda: tx_hash in test_node.received_txs, timeout=10))
        self.log.info('Success: resistance to black holes')

    def run_test(self):
        # Convenience variables
        node0 = self.nodes[0]
        node1 = self.nodes[1]
        node2 = self.nodes[2]
        node3 = self.nodes[3]

        # Setup TestP2PConns
        test_node0 = TestP2PConn()

        connection = NodeConn('127.0.0.1', p2p_port(0), node0, test_node0)
        test_node0.add_connection(connection)

        test_node3 = TestP2PConn()
        test_node3.add_connection(NodeConn('127.0.0.1', p2p_port(3), node3, test_node3))

        # Start networking thread
        NetworkThread().start()
        test_node0.wait_for_verack()
        test_node3.wait_for_verack()
        print("Dandelion test: verack " + ("received." if test_node0.verack_received else "failed."))

        # Get out of Initial Block Download (IBD)
        for node in self.nodes:
          node.generate(1)
        # Generate funds for node0 and node3
        node0.generate(101)
        node3.generate(101)

        print('Starting tests...')
        node0_txid = node0.sendtoaddress(node2.getnewaddress(),1.0)
        tx_hash = int(node0_txid,16)

        # Test 1: Resistance to active probing
        self.assert_not_served(test_node0, tx_hash)
        self.log.info('Success: resistance to active probing')

        # Test 2: Resistance to later probing
        time.sleep(5)
        self.assert_not_served(test_node0, tx_hash)
        self.log.info('Success: resistance to later probing')

        # Test 3: Resistance to black holes
        self.test_black_hole(node3, test_node3)

if __name__ == '__main__':
    DandelionTest().main()
