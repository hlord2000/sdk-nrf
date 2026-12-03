/*
 * Copyright (c) 2026 Nordic Semiconductor ASA (Local PQC PoC)
 *
 * SPDX-License-Identifier: LicenseRef-Nordic-5-Clause
 */

#include <errno.h>
#include <zephyr/types.h>
#include <bl_crypto.h>
#include "bl_crypto_internal.h"
#include <psa/crypto.h>

int get_hash(uint8_t *hash, const uint8_t *data, uint32_t data_len, bool external)
{
	ARG_UNUSED(external);
	size_t hash_len = 0;
	psa_status_t status;

	if (!hash || !data || data_len == 0U) {
		return -EINVAL;
	}

	status = psa_crypto_init();
	if (status != PSA_SUCCESS) {
		return -EIO;
	}

	status = psa_hash_compute(PSA_ALG_SHA_256, data, data_len,
				  hash, CONFIG_SB_HASH_LEN, &hash_len);
	if (status != PSA_SUCCESS || hash_len != CONFIG_SB_HASH_LEN) {
		return -EIO;
	}

	return 0;
}
