"""
card_test_kdf_full.py - test KDF data object

Copyright (C) 2018, 2019  g10 Code GmbH
Author: NIIBE Yutaka <gniibe@fsij.org>

This file is a part of Gnuk, a GnuPG USB Token implementation.

Gnuk is free software: you can redistribute it and/or modify it
under the terms of the GNU General Public License as published by
the Free Software Foundation, either version 3 of the License, or
(at your option) any later version.

Gnuk is distributed in the hope that it will be useful, but WITHOUT
ANY WARRANTY; without even the implied warranty of MERCHANTABILITY
or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU General Public
License for more details.

You should have received a copy of the GNU General Public License
along with this program.  If not, see <http://www.gnu.org/licenses/>.
"""

from struct import pack

import pytest

from card_const import *
from constants_for_test import *
from kdf_calc import kdf_calc


def make_kdf_config(hash_algorithm, salt_user, salt_reset=None, salt_admin=None):
    iterations = 1024
    hash_user = kdf_calc(FACTORY_PASSPHRASE_PW1, salt_user, iterations, hash_algorithm)
    hash_admin = kdf_calc(FACTORY_PASSPHRASE_PW3, salt_admin or salt_user, iterations, hash_algorithm)
    kdf = (b"\x81\x01\x03\x82\x01" + bytes((hash_algorithm,)) + b"\x83\x04" + pack(">I", iterations) +
           b"\x84\x08" + salt_user)
    if salt_reset is not None:
        kdf += b"\x85\x08" + salt_reset + b"\x86\x08" + salt_admin
    kdf += bytes((0x87, len(hash_user))) + hash_user + bytes((0x88, len(hash_admin))) + hash_admin
    return kdf

class Test_Card_KDF_full(object):

    def test_verify_pw3(self, card):
        v = card.verify(3, FACTORY_PASSPHRASE_PW3)
        assert v

    def test_kdf_put_full(self, card):
        r = card.configure_kdf(KDF_FULL)
        assert r

    def test_kdf_rekeys_pin_references(self, card):
        assert card.cmd_verify(1, KDF_FULL_HASH_PW1)
        assert card.cmd_verify(3, KDF_FULL_HASH_PW3)

    def test_kdf_changes_pw3(self, card):
        assert card.change_passwd(3, FACTORY_PASSPHRASE_PW3, PW3_TEST0)
        assert card.verify(3, PW3_TEST0)
        assert card.change_passwd(3, PW3_TEST0, FACTORY_PASSPHRASE_PW3)
        assert card.verify(3, FACTORY_PASSPHRASE_PW3)

    def test_kdf_disable_does_not_reset_custom_pin(self, card):
        assert card.change_passwd(3, FACTORY_PASSPHRASE_PW3, PW3_TEST0)
        with pytest.raises(ValueError, match="^6985$"):
            card.cmd_put_data(0x00, 0xF9, b"\x81\x01\x00")
        assert card.change_passwd(3, PW3_TEST0, FACTORY_PASSPHRASE_PW3)

    @pytest.mark.parametrize("offset,value", [(2, b"\x04"), (5, b"\x09"), (5, b"\x0a"), (8, b"\0\0\0\0")])
    def test_kdf_rejects_invalid_algorithm_parameters(self, card, offset, value):
        assert card.verify(3, FACTORY_PASSPHRASE_PW3)
        data = bytearray(KDF_FULL)
        data[offset:offset + len(value)] = value
        with pytest.raises(ValueError, match="^6700$"):
            card.cmd_put_data(0x00, 0xF9, bytes(data))

    def test_kdf_update_preserves_reset_code_when_its_settings_match(self, card):
        reset_code = b"12345678"
        kdf = make_kdf_config(0x08, b"user1234", b"reset123", b"admin123")
        assert card.verify(3, FACTORY_PASSPHRASE_PW3)
        try:
            assert card.configure_kdf(kdf)
            assert card.setup_reset_code(reset_code)
            assert card.cmd_get_data(0x00, 0xC4)[5] == 3
            assert card.configure_kdf(kdf)
            assert card.cmd_get_data(0x00, 0xC4)[5] == 3
            assert card.reset_passwd_by_resetcode(reset_code, FACTORY_PASSPHRASE_PW1)
            assert card.verify(1, FACTORY_PASSPHRASE_PW1)
            assert card.verify(3, FACTORY_PASSPHRASE_PW3)
            changed_kdf = make_kdf_config(0x08, b"user1234", b"newreset", b"admin123")
            assert card.configure_kdf(changed_kdf)
            assert card.cmd_get_data(0x00, 0xC4)[5] == 0
        finally:
            assert card.verify(3, FACTORY_PASSPHRASE_PW3)
            assert card.configure_kdf(KDF_FULL)

    def test_kdf_sha512_single_and_full_layouts(self, card):
        kdf_single = make_kdf_config(0x0a, b"user5120")
        kdf_full = make_kdf_config(0x0a, b"user5121", b"reset512", b"admin512")
        assert card.verify(3, FACTORY_PASSPHRASE_PW3)
        try:
            assert card.configure_kdf(kdf_single)
            assert len(kdf_single) == 154
            assert card.verify(1, FACTORY_PASSPHRASE_PW1)
            assert card.verify(3, FACTORY_PASSPHRASE_PW3)
            assert card.configure_kdf(kdf_full)
            assert len(kdf_full) == 174
            assert card.verify(1, FACTORY_PASSPHRASE_PW1)
            assert card.verify(3, FACTORY_PASSPHRASE_PW3)
        finally:
            assert card.verify(3, FACTORY_PASSPHRASE_PW3)
            assert card.configure_kdf(KDF_FULL)
