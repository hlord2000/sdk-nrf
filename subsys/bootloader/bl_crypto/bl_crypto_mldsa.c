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
#include <zephyr/logging/log.h>

LOG_MODULE_REGISTER(sb_crypto_mldsa, CONFIG_SB_CRYPTO_LOG_LEVEL);

int bl_mldsa_validate(const uint8_t *data, uint32_t data_len,
		      const uint8_t *public_key, const uint8_t *signature)
{
	psa_status_t status;
	psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
	psa_key_id_t kid = PSA_KEY_ID_NULL;

	if (!data || (data_len == 0U) || !public_key || !signature) {
		return -EINVAL;
	}

	status = psa_crypto_init();
	if (status != PSA_SUCCESS) {
		LOG_ERR("PSA crypto init failed: %d", (int)status);
		return -EIO;
	}

	psa_set_key_usage_flags(&attr, PSA_KEY_USAGE_VERIFY_MESSAGE);
	psa_set_key_lifetime(&attr, PSA_KEY_LIFETIME_VOLATILE);
	psa_set_key_algorithm(&attr, PSA_ALG_ML_DSA);
	psa_set_key_type(&attr, PSA_KEY_TYPE_ML_DSA_PUBLIC_KEY);

	status = psa_import_key(&attr, public_key, CONFIG_SB_PUBLIC_KEY_LEN, &kid);
	psa_reset_key_attributes(&attr);
	if (status != PSA_SUCCESS) {
		LOG_ERR("PSA ML-DSA key import failed: %d", (int)status);
		return -EIO;
	}

	status = psa_verify_message(kid, PSA_ALG_ML_DSA,
				    data, data_len,
				    signature, CONFIG_SB_SIGNATURE_LEN);
	(void)psa_destroy_key(kid);

	if (status != PSA_SUCCESS) {
		LOG_ERR("ML-DSA signature verification failed: %d", (int)status);
		return -ESIGINV;
	}

	return 0;
}
