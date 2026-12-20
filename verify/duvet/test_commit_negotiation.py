"""Only the linked EXCHANGE_ID and CREATE_SESSION describe a COMMIT session."""
from types import SimpleNamespace as NS
import unittest
from unittest.mock import patch

import commit_wire as wire


class Negotiation(unittest.TestCase):
    def setUp(self):
        self.offer = NS(eia_flags=0)
        self.exchange = NS(eir_clientid=91, eir_sequenceid=7, eir_flags=0x10001,
                           eir_server_scope=b"scope", eir_server_owner=NS(so_major_id=b"owner", so_minor_id=1))
        self.request = NS(csa_clientid=91, csa_sequence=7, csa_flags=0)
        self.grant = NS(csr_sessionid=b"S"*16, csr_sequence=7, csr_flags=0,
                        csr_fore_chan_attrs=NS(ca_maxoperations=8))

    def read(self, candidate=True, duplicate=False):
        # Stub the XDR decoder only. A separate successful grant in the
        # same trace must neither supply nor override the requested flags.
        exchange = ([NS(argop=42, opexchange_id=self.offer)], NS(status=0, resarray=[
            NS(resop=42, opexchange_id=NS(eir_status=0, eir_resok4=self.exchange))]))

        def create(req, grant):
            return ([NS(argop=43, opcreate_session=req)], NS(status=0, resarray=[
                NS(resop=43, opcreate_session=NS(csr_status=0, csr_resok4=grant))]))

        target = create(self.request, self.grant)
        other = create(NS(csa_flags=1), NS(csr_sessionid=b"T"*16, csr_flags=1))
        stream = [(bytes(76) + wire.words(1, op), bytes(28)) for op in (42, 43, 43)]
        if duplicate:
            other = target
        with patch.object(wire, "decode", side_effect=[exchange, target, other]):
            return wire.setup(stream, b"S"*16, False, candidate, min_ops=4)[-1]

    def test_masks_only_role_bits(self):
        for candidate, role in ((True, 0x10000), (False, 0x20000)):
            self.exchange.eir_flags = role | 0x100
            self.assertEqual(self.read(candidate), dict(requested=0, granted=0, role=role))

    def test_negotiation_is_bound_to_the_exact_session(self):
        for record, field, value in ((self.request, "csa_flags", 1), (self.grant, "csr_flags", 1),
                                     (self.exchange, "eir_flags", 0x20000), (self.offer, "eia_flags", 1),
                                     (self.request, "csa_clientid", 92), (self.request, "csa_sequence", 8),
                                     (self.grant, "csr_sequence", 8), (self.grant, "csr_sessionid", b"U"*16)):
            with self.subTest(field=field), patch.object(record, field, value), self.assertRaises(ValueError):
                self.read()
        with self.assertRaises(ValueError):
            self.read(duplicate=True)
