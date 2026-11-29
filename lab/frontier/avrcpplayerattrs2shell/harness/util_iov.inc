/* Verbatim from bluez-5.87 src/shared/util.c lines 555-577 and 675-685.
 * get_u8 is the upstream accessor from src/shared/util.h. */
#define get_u8(ptr) (*(const uint8_t *) (ptr))

void *util_iov_pull(struct iovec *iov, size_t len)
{
	if (!iov)
		return NULL;

	if (iov->iov_len < len)
		return NULL;

	iov->iov_base += len;
	iov->iov_len -= len;

	return iov->iov_base;
}

void *util_iov_pull_mem(struct iovec *iov, size_t len)
{
	void *data = iov->iov_base;

	if (util_iov_pull(iov, len))
		return data;

	return NULL;
}

void *util_iov_pull_u8(struct iovec *iov, uint8_t *val)
{
	void *data = iov->iov_base;

	if (util_iov_pull(iov, sizeof(*val))) {
		*val = get_u8(data);
		return data;
	}

	return NULL;
}
