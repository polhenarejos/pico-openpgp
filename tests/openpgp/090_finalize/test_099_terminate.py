import pytest

from card_const import FACTORY_PASSPHRASE_PW3
from openpgp_card import iso7816_compose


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
