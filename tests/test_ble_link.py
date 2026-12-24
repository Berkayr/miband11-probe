import contextlib
import io
import struct
import unittest
from unittest.mock import Mock, patch

import band_link as bl
import force_local
import le_gatt
import miproto as pb


class FakeAtt:
    """ATT socket stand-in: records sent PDUs, replays queued ones."""

    def __init__(self, incoming):
        self.sent, self.incoming = [], list(incoming)

    def send(self, pdu):
        self.sent.append(pdu)

    def recv(self, _size):
        return self.incoming.pop(0) if self.incoming else b''

    def settimeout(self, _value):
        pass


def notify(handle, data):
    return struct.pack('<BH', 0x1B, handle) + data


class BleLink(unittest.TestCase):
    def link(self, incoming):
        link = bl.BleBandLink('AA:BB:CC:DD:EE:FF')
        link.sock = FakeAtt(incoming)  # type: ignore[assignment]
        return link

    def test_write_splits_into_write_commands(self):
        link = self.link([])
        link.write(bytes(600))
        sent = link.sock.sent  # type: ignore[union-attr]
        self.assertEqual([len(p) - 3 for p in sent], [244, 244, 112])
        self.assertTrue(all(p[:3] == struct.pack('<BH', 0x52, bl.TX_HANDLE) for p in sent))

    def test_read_skips_other_pdus(self):
        link = self.link([b'\x0a\x01\x00', notify(0x0099, b'x'), notify(bl.RX_HANDLE, b'frame')])
        self.assertEqual(link.read(), b'frame')

    def test_read_reports_disconnect(self):
        self.assertEqual(self.link([]).read(), b'')

    def test_disconnect_during_setup_stops_and_closes(self):
        sock = Mock()
        sock.recv.side_effect = [b'', AssertionError('read after disconnect')]
        with patch.object(bl, 'le_att_socket', return_value=sock):
            with self.assertRaisesRegex(bl.BindError, 'disconnected'):
                with bl.BleBandLink('AA:BB:CC:DD:EE:FF'):
                    self.fail('opened a disconnected link')
        sock.close.assert_called_once()

    def test_disconnect_during_discovery_stops_after_a_notification(self):
        sock = Mock()
        sock.recv.side_effect = [b'\x1b', b'', AssertionError('read after disconnect')]
        with self.assertRaisesRegex(ConnectionError, 'disconnected'):
            le_gatt.request(sock, b'\x10')

    def test_disconnect_while_waiting_for_a_reply_is_named(self):
        # The band drops the link after 1/18 AppVerify, so this is the usual end of the experiment.
        force_link = object.__new__(force_local.Link)
        force_link.sock, force_link.buffer = FakeAtt([]), bytearray()  # type: ignore[assignment]
        with self.assertRaisesRegex(ConnectionError, 'disconnected'):
            force_link.wait(pb.KIND_DATA, 5)
        with self.assertRaisesRegex(ConnectionError, 'disconnected'):
            force_link._att(b'\x02')

        sock = Mock()
        sock.recv.side_effect = [b'\x03\xf7\x00', b'\x13', b'']
        with patch.object(le_gatt, 'socket', Mock(socket=Mock(return_value=sock))):
            with contextlib.redirect_stdout(io.StringIO()):
                with self.assertRaisesRegex(ConnectionError, 'disconnected'):
                    le_gatt.bind_probe('AA:BB:CC:DD:EE:FF')

    def test_exchange_acks_and_parses_split_frame(self):
        command = pb.pb_varint(1, 1) + pb.pb_varint(2, 26) + pb.pb_bytes(3, pb.pb_bytes(31, b'ok'))
        frame = pb.encode_frame(pb.KIND_DATA, 7, pb.data_payload(command))
        link = self.link([notify(bl.RX_HANDLE, frame[:5]), notify(bl.RX_HANDLE, frame[5:])])
        account = link.exchange(b'cmd', 26)
        self.assertEqual(account[31], b'ok')
        ack = pb.encode_frame(pb.KIND_ACK, 7, b'')
        self.assertEqual(link.sock.sent[-1][3:], ack)  # type: ignore[union-attr]

    def test_l2_address_is_little_endian(self):
        # Some Python builds, such as the CI ones, lack the Bluetooth constants.
        with patch.object(bl.socket, 'AF_BLUETOOTH', 31, create=True):
            addr = bl._l2_address('11:22:33:44:55:66')
        self.assertEqual(bytes(addr.bdaddr), bytes.fromhex('665544332211'))
        self.assertEqual((addr.cid, addr.bdaddr_type), (4, 1))


if __name__ == '__main__':
    unittest.main()
