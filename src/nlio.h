#ifndef TUNDRA_NLIO_H
#define TUNDRA_NLIO_H

#include <stddef.h>
#include <stdint.h>

#define NLIO_TIMEOUT_MS 5000
#define NLIO_STATE_MAX 32

int nlio_open(size_t sndbuf);

int nlio_commit(int fd, const unsigned char *data, size_t len, uint32_t first,
                uint32_t last);

int nlio_table_state(int fd, const unsigned char *data, size_t len,
                     uint32_t seq, char state[NLIO_STATE_MAX]);

#endif
