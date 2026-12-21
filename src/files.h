#ifndef TUNDRA_FILES_H
#define TUNDRA_FILES_H

#include "rules.h"

#include <sys/types.h>

#define FILES_MAX 128
#define FILES_NAME_MAX 64
#define FILES_ERR_MAX 320

ssize_t files_slurp(int dirfd, const char *name, int follow, char *buf,
                    size_t size);

int files_load(const char *dir, struct ruleset *rs, char err[FILES_ERR_MAX]);

#endif
