/*
 * B-CAS / SKY PerfecTV reader (ARIB STD-B25 / STD-B1, MULTI2)
 *
 * Japanese conditional access:
 *   CAID 0005 - B-CAS (ISDB-T/S terrestrial & BS/CS satellite)
 *   CAID 0001 - SKY PerfecTV Premium Service (STD-B1)
 *
 * Card protocol (ISO 7816, T=1):
 *   INT  90 30 00 00 00          -> system key, init CBC, card ID
 *        80 5E 00 00 00          (STD-B1 variant)
 *   ECM  90 34 00 00 Lc <body> 00 -> scramble key (even/odd Ks)
 *        80 34 ...               (STD-B1 variant)
 *   EMM  90 36 00 00 Lc <body> 00
 *
 * The scramble key is returned as the OSCam CW (even|odd, 8+8 bytes).
 * MULTI2 TS descrambling additionally needs the system key and init
 * CBC obtained at card init; they are kept in the reader struct and
 * the cipher itself lives in cscrypt/multi2.c.
 */
#include "globals.h"
#ifdef READER_BCAS
#include "reader-common.h"
#include "cscrypt/multi2.h"

static int32_t bcas_apdu(struct s_reader *reader, const uint8_t *apdu, int32_t len,
			 uint8_t *res, uint16_t *res_len)
{
	*res_len = CTA_RES_LEN;
	return reader_cmd2icc(reader, apdu, len, res, res_len);
}

static int32_t bcas_card_init(struct s_reader *reader, ATR *newatr)
{
	(void)newatr;
	uint8_t res[CTA_RES_LEN];
	uint16_t res_len;
	/* B-CAS initial setting conditions (INT) */
	static const uint8_t int_cmd[]  = {0x90, 0x30, 0x00, 0x00, 0x00};
	/* SKY PerfecTV Premium (STD-B1) variant */
	static const uint8_t int_cmd_b1[] = {0x80, 0x5E, 0x00, 0x00, 0x00};

	reader->bcas_b1 = 0;
	if(bcas_apdu(reader, int_cmd, sizeof(int_cmd), res, &res_len) || res_len < 57
			|| res[4] != 0x21 || res[5] != 0x00)
	{
		/* Try STD-B1 (SKY PerfecTV) */
		if(bcas_apdu(reader, int_cmd_b1, sizeof(int_cmd_b1), res, &res_len) || res_len < 46)
		{
			rdr_log(reader, "B-CAS: initial setting conditions failed (res_len=%d)", res_len);
			return ERROR;
		}
		reader->bcas_b1 = 1;
		reader->caid = 0x0001;
		reader->bcas_ca_system_id = (res[0] << 8) | res[1];
		memcpy(reader->bcas_system_key, res + 8, 32);
		memcpy(reader->bcas_init_cbc, res + 8, 8);
		memset(reader->hexserial, 0, 8);
		rdr_log(reader, "SKY PerfecTV (STD-B1) card detected, ca_system_id=%04X",
			reader->bcas_ca_system_id);
	}
	else
	{
		reader->caid = 0x0005;
		reader->bcas_ca_system_id = (res[6] << 8) | res[7];
		memcpy(reader->bcas_system_key, res + 16, 32);
		memcpy(reader->bcas_init_cbc, res + 48, 8);
		memset(reader->hexserial, 0, 8);
		memcpy(reader->hexserial + 2, res + 8, 6);
		rdr_log(reader, "B-CAS card detected, ca_system_id=%04X, card_id=%02X%02X%02X%02X%02X%02X",
			reader->bcas_ca_system_id,
			res[8], res[9], res[10], res[11], res[12], res[13]);
	}
	reader->nprov = 1;
	memset(reader->prid, 0, sizeof(reader->prid));
	/* Verify MULTI2 context can be built from card data */
	{
		MULTI2_CTX ctx;
		static const uint8_t zero_key[16] = {0};
		multi2_init(&ctx, reader->bcas_system_key, reader->bcas_init_cbc, zero_key);
	}
	rdr_log(reader, "type: %s, caid: %04X, MULTI2 system key/CBC obtained",
		reader->bcas_b1 ? "SKY PerfecTV" : "B-CAS", reader->caid);
	return OK;
}

/* Strip MPEG section header (table id + length) and CRC32 if present */
static const uint8_t *bcas_section_body(const uint8_t *data, int32_t len, int32_t *body_len)
{
	if(len > 3 && (data[0] == 0x82 || data[0] == 0x83 || data[0] == 0x84 || data[0] == 0x85))
	{
		int32_t sect_len = ((data[1] & 0x0F) << 8) | data[2];
		int32_t body = sect_len - 4; /* minus CRC32 */
		if(body > 0 && body <= len - 3)
		{
			*body_len = body;
			return data + 3;
		}
	}
	*body_len = len;
	return data;
}

static int32_t bcas_do_ecm(struct s_reader *reader, const ECM_REQUEST *er, struct s_ecm_answer *ea)
{
	uint8_t apdu[5 + 255 + 1];
	uint8_t res[CTA_RES_LEN];
	uint16_t res_len;
	int32_t body_len;
	const uint8_t *body = bcas_section_body(er->ecm, er->ecmlen, &body_len);
	if(body_len < 1 || body_len > 255)
	{
		rdr_log(reader, "B-CAS: invalid ECM length %d", body_len);
		return ERROR;
	}
	apdu[0] = reader->bcas_b1 ? 0x80 : 0x90;
	apdu[1] = 0x34;
	apdu[2] = 0x00;
	apdu[3] = 0x00;
	apdu[4] = (uint8_t)body_len;
	memcpy(apdu + 5, body, body_len);
	apdu[5 + body_len] = 0x00; /* Le */
	if(bcas_apdu(reader, apdu, 5 + body_len + 1, res, &res_len))
	{
		rdr_log(reader, "B-CAS: ECM transmit failed");
		return ERROR;
	}
	if(reader->bcas_b1)
	{
		uint16_t code;
		if(res_len < 22)
		{
			rdr_log(reader, "B-CAS: ECM response too short (%d)", res_len);
			return ERROR;
		}
		code = (res[18] << 8) | res[19];
		if(code != 0xC001)
		{
			rdr_log(reader, "B-CAS: ECM not purchased (code %04X)", code);
			return ERROR;
		}
		memcpy(ea->cw, res, 16);
	}
	else
	{
		uint16_t code;
		if(res_len < 25)
		{
			rdr_log(reader, "B-CAS: ECM response too short (%d)", res_len);
			return ERROR;
		}
		code = (res[4] << 8) | res[5];
		/* 0x0800/0x0400/0x0200 = purchased */
		if(code != 0x0800 && code != 0x0400 && code != 0x0200)
		{
			rdr_log(reader, "B-CAS: ECM not purchased (return code %04X)", code);
			return ERROR;
		}
		memcpy(ea->cw, res + 6, 16);
	}
	return OK;
}

static int32_t bcas_do_emm(struct s_reader *reader, EMM_PACKET *ep)
{
	uint8_t apdu[5 + 255 + 1];
	uint8_t res[CTA_RES_LEN];
	uint16_t res_len;
	int32_t body_len;
	const uint8_t *body;
	if(reader->bcas_b1)
	{
		rdr_log(reader, "B-CAS: EMM not supported on STD-B1 card");
		return ERROR;
	}
	body = bcas_section_body(ep->emm, ep->emmlen, &body_len);
	if(body_len < 1 || body_len > 255)
	{
		return ERROR;
	}
	apdu[0] = 0x90;
	apdu[1] = 0x36;
	apdu[2] = 0x00;
	apdu[3] = 0x00;
	apdu[4] = (uint8_t)body_len;
	memcpy(apdu + 5, body, body_len);
	apdu[5 + body_len] = 0x00;
	if(bcas_apdu(reader, apdu, 5 + body_len + 1, res, &res_len) || res_len < 6)
	{
		rdr_log(reader, "B-CAS: EMM transmit failed");
		return ERROR;
	}
	rdr_log(reader, "B-CAS: EMM processed, return code %02X%02X", res[4], res[5]);
	return OK;
}

static int32_t bcas_get_emm_type(EMM_PACKET *ep, struct s_reader *reader)
{
	(void)reader;
	ep->type = UNIQUE;
	return 1;
}

static int32_t bcas_get_emm_filter(struct s_reader *reader, struct s_csystem_emm_filter **filters, uint32_t *filter_count)
{
	(void)reader;
	*filters = NULL;
	*filter_count = 0;
	return OK;
}

const struct s_cardsystem reader_bcas =
{
	.desc           = "bcas",
	.caids          = (uint16_t[]){ 0x0005, 0x0001, 0 },
	.do_emm         = bcas_do_emm,
	.do_ecm         = bcas_do_ecm,
	.card_init      = bcas_card_init,
	.get_emm_type   = bcas_get_emm_type,
	.get_emm_filter = bcas_get_emm_filter,
};

#endif
