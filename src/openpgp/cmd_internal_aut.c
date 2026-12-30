/*
 * This file is part of the Pico OpenPGP distribution (https://github.com/polhenarejos/pico-openpgp).
 * Copyright (c) 2022 Pol Henarejos.
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU Affero General Public License as published by
 * the Free Software Foundation, version 3.
 *
 * This program is distributed in the hope that it will be useful, but
 * WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the GNU
 * Affero General Public License for more details.
 *
 * You should have received a copy of the GNU Affero General Public License
 * along with this program. If not, see <https://www.gnu.org/licenses/>.
 */

#include "openpgp.h"
#include "do.h"
#include "random.h"

int cmd_internal_aut(void) {
    if (P1(apdu) != 0x00 || P2(apdu) != 0x00) {
        return SW_WRONG_P1P2();
    }
    if (!has_pw3 && !has_pw2) {
        return SW_SECURITY_STATUS_NOT_SATISFIED();
    }
    file_t *algo_ef = file_search_by_fid(algo_aut, NULL, SPECIFY_EF);
    if (!algo_ef) {
        return SW_REFERENCE_NOT_FOUND();
    }
    const uint8_t *algo = algorithm_attr_rsa2k + 1;
    uint16_t algo_len = algorithm_attr_rsa2k[0];
    if (algo_ef && algo_ef->data) {
        algo = file_get_data(algo_ef);
        algo_len = file_get_size(algo_ef);
        if (algo_len == 0 || algo_len > OPENPGP_MAX_ALGORITHM_ATTR_SIZE) {
            return SW_WRONG_DATA();
        }
    }
    if (!openpgp_algorithm_attr_supported(algo, algo_len)) {
        return SW_WRONG_DATA();
    }
    file_t *ef = file_search_by_fid(pk_aut, NULL, SPECIFY_EF);
    if (!ef) {
        return SW_REFERENCE_NOT_FOUND();
    }
    uint16_t uif_fid = pk_aut == EF_PK_DEC ? EF_UIF_DEC : EF_UIF_AUT;
    if (wait_button_pressed_fid(uif_fid) == true) {
        return SW_SECURE_MESSAGE_EXEC_ERROR();
    }
    int r = PICOKEYS_OK;
    if (algo[0] == ALGO_RSA) {
        mbedtls_rsa_context ctx;
        mbedtls_rsa_init(&ctx);
        r = load_private_key_rsa(&ctx, ef, true);
        if (r != PICOKEYS_OK) {
            mbedtls_rsa_free(&ctx);
            return SW_EXEC_ERROR();
        }
        if (!openpgp_algorithm_attr_matches_rsa_key(algo, algo_len, &ctx)) {
            mbedtls_rsa_free(&ctx);
            return SW_WRONG_DATA();
        }
        size_t olen = mbedtls_rsa_get_len(&ctx);
        if (apdu.nc > olen * 40u / 100u) {
            mbedtls_rsa_free(&ctx);
            return SW_WRONG_DATA();
        }
        r = mbedtls_rsa_pkcs1_sign(&ctx, random_fill_iterator, NULL, MBEDTLS_MD_NONE, apdu.nc, apdu.data, res_APDU);
        mbedtls_rsa_free(&ctx);
        if (r != 0) {
            return SW_EXEC_ERROR();
        }
        res_APDU_size = olen;
    }
    else if (algo[0] == ALGO_ECDH || algo[0] == ALGO_ECDSA || algo[0] == ALGO_EDDSA) {
        mbedtls_ecp_keypair ctx;
        mbedtls_ecp_keypair_init(&ctx);
        r = load_private_key_ecdsa(&ctx, ef, true);
        if (r != PICOKEYS_OK) {
            mbedtls_ecp_keypair_free(&ctx);
            return SW_EXEC_ERROR();
        }
        if ((algo[0] != ALGO_ECDSA && algo[0] != ALGO_EDDSA) || !openpgp_algorithm_attr_matches_ec_group(algo, algo_len, ctx.grp.id)) {
            mbedtls_ecp_keypair_free(&ctx);
            return SW_WRONG_DATA();
        }
        size_t olen = 0;
        r = ecdsa_sign(&ctx, apdu.data, apdu.nc, res_APDU, &olen);
        mbedtls_ecp_keypair_free(&ctx);
        if (r != 0) {
            return SW_EXEC_ERROR();
        }
        res_APDU_size = olen;
    }
#ifdef ENABLE_PQC
    else if (algo[0] == ALGO_MLDSA65_ED25519) {
        size_t response_size = 0;
        r = openpgp_pqc_sign(pk_aut, apdu.data, apdu.nc, res_APDU, OPENPGP_MAX_RESPONSE_SIZE, &response_size);
        if (r != PICOKEYS_OK) {
            return r == PICOKEYS_WRONG_DATA ? SW_WRONG_DATA() : SW_EXEC_ERROR();
        }
        res_APDU_size = (uint16_t)response_size;
    }
#endif
    else {
        return SW_FUNC_NOT_SUPPORTED();
    }
    signal_private_key_use(uif_fid);
    return SW_OK();
}
