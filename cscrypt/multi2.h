#ifndef MULTI2_H
#define MULTI2_H

#include <stdint.h>

/*
 * MULTI2 block cipher (ARIB STD-B25 / STD-B1), used by Japanese
 * B-CAS (CAID 0005) and SKY PerfecTV (CAID 0001) conditional access.
 *
 * 64-bit block, 256-bit system key, 64-bit scramble key (even/odd),
 * CBC mode with OFB-style handling of the final partial block,
 * as specified for transport stream descrambling.
 */

typedef struct {
	uint32_t work_even[8];
	uint32_t work_odd[8];
	uint8_t  init_cbc[8];
	int32_t  round;
} MULTI2_CTX;

void multi2_init(MULTI2_CTX *ctx, const uint8_t system_key[32],
		 const uint8_t init_cbc[8], const uint8_t scramble_key[16]);
void multi2_set_scramble_key(MULTI2_CTX *ctx, const uint8_t system_key[32],
			     const uint8_t scramble_key[16]);
/* type: 0 = even key, 2 = odd key (TS scrambling_control values) */
void multi2_encrypt(MULTI2_CTX *ctx, int32_t type, uint8_t *buf, int32_t size);
void multi2_decrypt(MULTI2_CTX *ctx, int32_t type, uint8_t *buf, int32_t size);

#endif
