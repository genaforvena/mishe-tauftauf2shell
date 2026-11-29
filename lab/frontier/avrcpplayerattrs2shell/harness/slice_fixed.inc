/* Verbatim from bluez b21c216d580cf303681bfe9eab60a5414d8b6cc0
 * profiles/audio/avrcp.c. The second sink is unchanged by the fix and is
 * copied from the same file; the first function is the patched one. */
static void avrcp_get_current_player_value(struct avrcp *session,
						uint8_t *attrs, uint8_t count)
{
	uint8_t buf[AVRCP_HEADER_LENGTH + AVRCP_ATTRIBUTE_LAST + 1];
	struct avrcp_header *pdu = (void *) buf;
	uint16_t length = AVRCP_HEADER_LENGTH + count + 1;

	memset(buf, 0, sizeof(buf));

	set_company_id(pdu->company_id, IEEEID_BTSIG);
	pdu->pdu_id = AVRCP_GET_CURRENT_PLAYER_VALUE;
	pdu->packet_type = AVRCP_PACKET_TYPE_SINGLE;
	pdu->params_len = cpu_to_be16(count + 1);
	pdu->params[0] = count;

	memcpy(pdu->params + 1, attrs, count);

	avctp_send_vendordep_req(session->conn, AVC_CTYPE_STATUS,
					AVC_SUBUNIT_PANEL, buf, length,
					avrcp_player_value_rsp, session);
}

static gboolean avrcp_list_player_attributes_rsp(struct avctp *conn,
					uint8_t code, uint8_t subunit,
					uint8_t transaction, uint8_t *operands,
					size_t operand_count, void *user_data)
{
	struct iovec iov = { operands, operand_count };
	uint8_t attrs[AVRCP_ATTRIBUTE_LAST];
	struct avrcp *session = user_data;
	struct avrcp_header *pdu;
	uint8_t len, count = 0;
	int i;

	if (code == AVC_CTYPE_REJECTED || code == AVC_CTYPE_NOT_IMPLEMENTED)
		return FALSE;

	pdu = util_iov_pull_mem(&iov, sizeof(*pdu));
	if (!pdu) {
		error("Invalid AVRCP header");
		return FALSE;
	}

	if (be16_to_cpu(pdu->params_len) != iov.iov_len) {
		error("Invalid parameters");
		return FALSE;
	}

	if (!util_iov_pull_u8(&iov, &len))
		return FALSE;

	len = MIN(len, AVRCP_ATTRIBUTE_LAST);

	for (i = 0; i < len; i++) {
		uint8_t attr;

		if (!util_iov_pull_u8(&iov, &attr))
			break;

		/* Don't query invalid attributes */
		if (attr == AVRCP_ATTRIBUTE_ILLEGAL ||
					attr > AVRCP_ATTRIBUTE_LAST)
			continue;

		attrs[count++] = attr;
	}

	if (!count)
		return FALSE;

	avrcp_get_current_player_value(session, attrs, count);

	return FALSE;
}
