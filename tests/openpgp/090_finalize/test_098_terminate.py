import pytest

from card_const import FACTORY_PASSPHRASE_PW3
from openpgp_card import iso7816_compose


def _select_piv(reader):
    response = reader.send_cmd(iso7816_compose(0xA4, 0x04, 0x00, bytes.fromhex("A000000308"), le=0))
    while response[-2] == 0x61:
        response = reader.send_cmd(iso7816_compose(0xC0, 0x00, 0x00, b"", le=response[-1]))
    return response


def test_terminate_blocks_openpgp_until_activate_resets_it(card):
    assert card.verify(3, FACTORY_PASSPHRASE_PW3)
    assert card.change_passwd(3, FACTORY_PASSPHRASE_PW3, b"new-passphrase")

    reader = card._OpenPGP_Card__reader
    response = reader.send_cmd(iso7816_compose(0x44, 0x00, 0x00, b""))
    assert response[-2:] == b"\x90\x00"
    card.cmd_select_openpgp()
    assert card.verify(3, b"new-passphrase")
    assert card.cmd_terminate_df()

    with pytest.raises(ValueError) as raised:
        card.cmd_get_data(0x00, 0xF9)
    assert str(raised.value) == "6285"

    response = reader.send_cmd(iso7816_compose(0x44, 0x00, 0x00, b""))
    assert response[-2:] == b"\x90\x00"

    response = reader.send_cmd(iso7816_compose(0xDA, 0x00, 0x5B, b"still needs PW3"))
    assert response[-2:] == b"\x69\x82"

    card.cmd_select_openpgp()
    assert card.verify(3, FACTORY_PASSPHRASE_PW3)
    assert card.cmd_get_data(0x00, 0xF9) == b"\x81\x01\x00"


def test_terminate_restores_openpgp_retries_and_preserves_piv_retries(card):
    assert card.verify(3, FACTORY_PASSPHRASE_PW3)
    card.deauthenticate(3)

    reader = card._OpenPGP_Card__reader
    response = _select_piv(reader)
    assert response[-2:] == b"\x90\x00"
    response = reader.send_cmd(iso7816_compose(0x20, 0x00, 0x80, b"000000\xff\xff"))
    assert response[-2:] == b"\x63\xc2"
    response = reader.send_cmd(iso7816_compose(0x2C, 0x00, 0x80, b"00000000" + b"654321\xff\xff"))
    assert response[-2:] == b"\x63\xc2"

    card.cmd_select_openpgp()
    card.deauthenticate(1)
    remaining = card.cmd_get_data(0x00, 0xC4)[4]
    for _ in range(remaining + 1):
        with pytest.raises(ValueError) as raised:
            card.cmd_verify(1, b"000000")
    assert str(raised.value) == "6983"

    card.deauthenticate(3)
    remaining = card.cmd_get_data(0x00, 0xC4)[6]
    for _ in range(remaining + 1):
        with pytest.raises(ValueError) as raised:
            card.cmd_verify(3, b"00000000")
    assert str(raised.value) == "6983"

    assert card.cmd_terminate_df()
    card.cmd_select_openpgp()
    with pytest.raises(ValueError) as raised:
        card.cmd_verify(3, FACTORY_PASSPHRASE_PW3)
    assert str(raised.value) == "6285"

    response = reader.send_cmd(iso7816_compose(0x44, 0x00, 0x00, b""))
    assert response[-2:] == b"\x90\x00"
    card.cmd_select_openpgp()
    assert card.verify(1, b"123456")
    assert card.verify(3, FACTORY_PASSPHRASE_PW3)

    response = _select_piv(reader)
    assert response[-2:] == b"\x90\x00"
    response = reader.send_cmd(iso7816_compose(0x20, 0x00, 0x80, b""))
    assert response[-2:] == b"\x63\xc2"
    response = reader.send_cmd(iso7816_compose(0x2C, 0x00, 0x80, b"00000000" + b"654321\xff\xff"))
    assert response[-2:] == b"\x63\xc1"
