/*
 * Quanzhi (全智) conditional access, CAID 1234
 *
 * No public protocol specification exists for this CAS, so this
 * reader is a diagnostic framework: it registers CAID 1234, logs
 * the card ATR and every ECM/EMM it receives, and probes a few
 * read-only ISO 7816 commands. The log output (ATR + ECM sample,
 * or an APDU capture from the original set-top box) is what is
 * needed to fill in the real ECM/EMM command set.
 */
#include "globals.h"
#ifdef READER_QUANZHI
#include "reader-common.h"

/* Log the full buffer, 32 bytes per line: ECM/EMM bodies are usually
 * well over 64 bytes and truncating them would lose exactly the data
 * needed to work out the command set from a single test run. */
static void qz_log_hex(struct s_reader *reader, const char *what,
		       const uint8_t *data, int32_t len)
{
	char buf[3 * 32 + 1];
	int32_t off, i, n;
	rdr_log(reader, "quanzhi: %s (%d bytes):", what, len);
	for(off = 0; off < len; off += 32)
	{
		n = len - off > 32 ? 32 : len - off;
		for(i = 0; i < n; i++)
			{ snprintf(buf + i * 3, 4, "%02X ", data[off + i]); }
		buf[n * 3] = '\0';
		rdr_log(reader, "quanzhi:   +%04X: %s", off, buf);
	}
}

static int32_t quanzhi_card_init(struct s_reader *reader, ATR *newatr)
{
	uint8_t atr[64];
	uint32_t atr_len = 0;
	uint8_t res[CTA_RES_LEN];
	uint16_t res_len;
	/* read-only probes: SELECT MF, GET CHALLENGE-free info commands */
	static const uint8_t probe_select[] = {0x00, 0xA4, 0x00, 0x00, 0x02, 0x3F, 0x00};
	static const uint8_t probe_serial[] = {0x80, 0x46, 0x00, 0x00, 0x04};

	if(newatr && ATR_GetRaw(newatr, atr, &atr_len) == OK && atr_len > 0)
	{
		char ascii[65];
		uint32_t i, n = atr_len > 64 ? 64 : atr_len;
		qz_log_hex(reader, "ATR", atr, atr_len);
		/* historical bytes often carry a vendor string (cf. NTIC) */
		for(i = 0; i < n; i++)
			{ ascii[i] = (atr[i] >= 0x20 && atr[i] < 0x7F) ? atr[i] : '.'; }
		ascii[n] = '\0';
		rdr_log(reader, "quanzhi: ATR as text: %s", ascii);
	}

	reader->caid = 0x1234;
	reader->nprov = 1;
	memset(reader->prid, 0, sizeof(reader->prid));
	memset(reader->hexserial, 0, 8);

	res_len = CTA_RES_LEN;
	if(!reader_cmd2icc(reader, probe_select, sizeof(probe_select), res, &res_len))
		{ qz_log_hex(reader, "SELECT 3F00 response", res, res_len); }
	res_len = CTA_RES_LEN;
	if(!reader_cmd2icc(reader, probe_serial, sizeof(probe_serial), res, &res_len))
		{ qz_log_hex(reader, "80 46 serial probe response", res, res_len); }

	rdr_log(reader, "quanzhi card accepted, caid: 1234 (diagnostic mode, "
		"send ATR/ECM log or STB APDU capture to complete protocol)");
	return OK;
}

static int32_t quanzhi_do_ecm(struct s_reader *reader, const ECM_REQUEST *er,
			      struct s_ecm_answer *ea)
{
	/* ECMs repeat every few seconds; the first few (odd+even) are
	 * enough to analyse, logging every one would flood the log. */
	static int32_t ecm_logged = 0;
	(void)ea;
	if(ecm_logged < 4)
	{
		ecm_logged++;
		rdr_log(reader, "quanzhi: ECM #%d caid=%04X provid=%06X srvid=%04X "
			"chid=%04X pid=%04X", ecm_logged, er->caid, er->prid,
			er->srvid, er->chid, er->pid);
		qz_log_hex(reader, "ECM received", er->ecm, er->ecmlen);
		if(ecm_logged == 4)
			{ rdr_log(reader, "quanzhi: further ECMs not logged"); }
	}
	rdr_log(reader, "quanzhi: ECM command set not yet known, cannot produce CW");
	return ERROR;
}

static int32_t quanzhi_do_emm(struct s_reader *reader, EMM_PACKET *ep)
{
	static int32_t emm_logged = 0;
	if(emm_logged < 4)
	{
		emm_logged++;
		qz_log_hex(reader, "EMM received", ep->emm, ep->emmlen);
		if(emm_logged == 4)
			{ rdr_log(reader, "quanzhi: further EMMs not logged"); }
	}
	return ERROR;
}

static int32_t quanzhi_get_emm_type(EMM_PACKET *ep, struct s_reader *reader)
{
	(void)reader;
	ep->type = UNIQUE;
	return 1;
}

static int32_t quanzhi_get_emm_filter(struct s_reader *reader,
				      struct s_csystem_emm_filter **filters,
				      uint32_t *filter_count)
{
	(void)reader;
	*filters = NULL;
	*filter_count = 0;
	return OK;
}

const struct s_cardsystem reader_quanzhi =
{
	.desc           = "quanzhi",
	.caids          = (uint16_t[]){ 0x1234, 0 },
	.do_emm         = quanzhi_do_emm,
	.do_ecm         = quanzhi_do_ecm,
	.card_init      = quanzhi_card_init,
	.get_emm_type   = quanzhi_get_emm_type,
	.get_emm_filter = quanzhi_get_emm_filter,
};

#endif
