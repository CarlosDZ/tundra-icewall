#ifndef TUNDRA_STATE_H
#define TUNDRA_STATE_H

#include "onion.h"
#include "store.h"

#define STATE_ERR_MAX 320

int state_lock(int create);

int state_read_store(struct store *s, char err[STATE_ERR_MAX]);

int state_read_active(struct active *a, char err[STATE_ERR_MAX]);

int state_read_onions(struct onion_set *o, char err[STATE_ERR_MAX]);

int state_stage_store(int dirfd, const struct store *s);

int state_commit_store(int dirfd);

int state_write_active(const struct active *a);

#endif
