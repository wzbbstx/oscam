/*
 * MULTI2 block cipher (ARIB STD-B25 / STD-B1)
 * Clean implementation of the published MULTI2 algorithm:
 * Feistel-like rounds built from pi1..pi4 functions, key schedule
 * deriving 8 work keys from the 256-bit system key and the
 * 64-bit scramble key. CBC mode, final partial block via OFB.
 */
#include "multi2.h"
#include <string.h>

typedef struct { uint32_t l, r; } m2_data;

static uint32_t rol32(uint32_t x, int32_t n)
{
	return (x << n) | (x >> (32 - n));
}

static void pi1(m2_data *dst, const m2_data *src)
{
	dst->l = src->l;
	dst->r = src->r ^ src->l;
}

static void pi2(m2_data *dst, const m2_data *src, uint32_t a)
{
	uint32_t t0 = src->r + a;
	uint32_t t1 = rol32(t0, 1) + t0 - 1;
	uint32_t t2 = rol32(t1, 4) ^ t1;
	dst->l = src->l ^ t2;
	dst->r = src->r;
}

static void pi3(m2_data *dst, const m2_data *src, uint32_t a, uint32_t b)
{
	uint32_t t0 = src->l + a;
	uint32_t t1 = rol32(t0, 2) + t0 + 1;
	uint32_t t2 = rol32(t1, 8) ^ t1;
	uint32_t t3 = t2 + b;
	uint32_t t4 = rol32(t3, 1) - t3;
	uint32_t t5 = rol32(t4, 16) ^ (t4 | src->l);
	dst->l = src->l;
	dst->r = src->r ^ t5;
}

static void pi4(m2_data *dst, const m2_data *src, uint32_t a)
{
	uint32_t t0 = src->r + a;
	uint32_t t1 = rol32(t0, 2) + t0 + 1;
	dst->l = src->l ^ t1;
	dst->r = src->r;
}

static uint32_t load_be32(const uint8_t *p)
{
	return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
	       ((uint32_t)p[2] << 8) | p[3];
}

static void save_be32(uint8_t *p, uint32_t v)
{
	p[0] = v >> 24; p[1] = v >> 16; p[2] = v >> 8; p[3] = v;
}

static void key_schedule(uint32_t work[8], const uint32_t skey[8], const m2_data *dkey)
{
	m2_data b;
	pi1(&b, dkey);
	pi2(&b, &b, skey[0]);          work[0] = b.l;
	pi3(&b, &b, skey[1], skey[2]); work[1] = b.r;
	pi4(&b, &b, skey[3]);          work[2] = b.l;
	pi1(&b, &b);                   work[3] = b.r;
	pi2(&b, &b, skey[4]);          work[4] = b.l;
	pi3(&b, &b, skey[5], skey[6]); work[5] = b.r;
	pi4(&b, &b, skey[7]);          work[6] = b.l;
	pi1(&b, &b);                   work[7] = b.r;
}

static void block_encrypt(m2_data *dst, const m2_data *src, const uint32_t w[8], int32_t round)
{
	m2_data tmp;
	int32_t i;
	*dst = *src;
	for(i = 0; i < round; i++)
	{
		pi1(&tmp, dst);
		pi2(dst, &tmp, w[0]);
		pi3(&tmp, dst, w[1], w[2]);
		pi4(dst, &tmp, w[3]);
		pi1(&tmp, dst);
		pi2(dst, &tmp, w[4]);
		pi3(&tmp, dst, w[5], w[6]);
		pi4(dst, &tmp, w[7]);
	}
}

static void block_decrypt(m2_data *dst, const m2_data *src, const uint32_t w[8], int32_t round)
{
	m2_data tmp;
	int32_t i;
	*dst = *src;
	for(i = 0; i < round; i++)
	{
		pi4(&tmp, dst, w[7]);
		pi3(dst, &tmp, w[5], w[6]);
		pi2(&tmp, dst, w[4]);
		pi1(dst, &tmp);
		pi4(&tmp, dst, w[3]);
		pi3(dst, &tmp, w[1], w[2]);
		pi2(&tmp, dst, w[0]);
		pi1(dst, &tmp);
	}
}

void multi2_set_scramble_key(MULTI2_CTX *ctx, const uint8_t system_key[32],
			     const uint8_t scramble_key[16])
{
	uint32_t skey[8];
	m2_data dkey;
	int32_t i;
	for(i = 0; i < 8; i++)
		{ skey[i] = load_be32(system_key + i * 4); }
	dkey.l = load_be32(scramble_key);
	dkey.r = load_be32(scramble_key + 4);
	key_schedule(ctx->work_even, skey, &dkey);
	dkey.l = load_be32(scramble_key + 8);
	dkey.r = load_be32(scramble_key + 12);
	key_schedule(ctx->work_odd, skey, &dkey);
}

void multi2_init(MULTI2_CTX *ctx, const uint8_t system_key[32],
		 const uint8_t init_cbc[8], const uint8_t scramble_key[16])
{
	ctx->round = 4;
	memcpy(ctx->init_cbc, init_cbc, 8);
	multi2_set_scramble_key(ctx, system_key, scramble_key);
}

void multi2_encrypt(MULTI2_CTX *ctx, int32_t type, uint8_t *buf, int32_t size)
{
	const uint32_t *w = (type == 2) ? ctx->work_odd : ctx->work_even;
	m2_data src, dst;
	dst.l = load_be32(ctx->init_cbc);
	dst.r = load_be32(ctx->init_cbc + 4);
	while(size >= 8)
	{
		src.l = load_be32(buf) ^ dst.l;
		src.r = load_be32(buf + 4) ^ dst.r;
		block_encrypt(&dst, &src, w, ctx->round);
		save_be32(buf, dst.l);
		save_be32(buf + 4, dst.r);
		buf += 8;
		size -= 8;
	}
	if(size > 0)
	{
		uint8_t tmp[8];
		int32_t i;
		src = dst;
		block_encrypt(&dst, &src, w, ctx->round);
		save_be32(tmp, dst.l);
		save_be32(tmp + 4, dst.r);
		for(i = 0; i < size; i++)
			{ buf[i] ^= tmp[i]; }
	}
}

void multi2_decrypt(MULTI2_CTX *ctx, int32_t type, uint8_t *buf, int32_t size)
{
	const uint32_t *w = (type == 2) ? ctx->work_odd : ctx->work_even;
	m2_data src, dst, cbc;
	cbc.l = load_be32(ctx->init_cbc);
	cbc.r = load_be32(ctx->init_cbc + 4);
	while(size >= 8)
	{
		src.l = load_be32(buf);
		src.r = load_be32(buf + 4);
		block_decrypt(&dst, &src, w, ctx->round);
		dst.l ^= cbc.l;
		dst.r ^= cbc.r;
		cbc = src;
		save_be32(buf, dst.l);
		save_be32(buf + 4, dst.r);
		buf += 8;
		size -= 8;
	}
	if(size > 0)
	{
		uint8_t tmp[8];
		int32_t i;
		block_encrypt(&dst, &cbc, w, ctx->round);
		save_be32(tmp, dst.l);
		save_be32(tmp + 4, dst.r);
		for(i = 0; i < size; i++)
			{ buf[i] ^= tmp[i]; }
	}
}
