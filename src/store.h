#ifndef TUNDRA_STORE_H
#define TUNDRA_STORE_H

#include "rules.h"

#define STORE_ONION_MAX 32
#define STORE_NAME_MAX 64
#define STORE_ACTIVE_MAX 32
#define STORE_ERR_MAX 200
#define STORE_TEXT_MAX (256 * 1024)

struct store {
	unsigned int next;
	struct ruleset rs;
	char closed[STORE_ONION_MAX][STORE_NAME_MAX];
	int nclosed;
};

struct active {
	char name[STORE_ACTIVE_MAX][RULES_PROFILE_MAX + 1];
	int n;
};

void store_init(struct store *s);

int store_parse(struct store *s, const char *text, size_t len,
                char err[STORE_ERR_MAX]);

size_t store_format(const struct store *s, char *buf, size_t size);

int store_parse_id(const char *s, unsigned int *out);

int store_find(const struct store *s, unsigned int id);

unsigned int store_add(struct store *s, const struct rule *r);

int store_replace(struct store *s, unsigned int id, const struct rule *r);

int store_remove(struct store *s, unsigned int id);

int store_move(struct store *s, unsigned int id, int position);

int store_is_closed(const struct store *s, const char *name);

int store_close(struct store *s, const char *name, int closed);

int store_valid_name(const char *s);

void active_init(struct active *a);

int active_parse(struct active *a, const char *text, size_t len,
                 char err[STORE_ERR_MAX]);

size_t active_format(const struct active *a, char *buf, size_t size);

int active_set(struct active *a, int n, const char *const *names,
               char err[STORE_ERR_MAX]);

int active_has(const struct active *a, const char *name);

int profiles_rename(struct store *s, struct active *a, int n,
                    const char *const *pairs, char err[STORE_ERR_MAX]);

int profiles_forget(struct store *s, struct active *a, int n,
                    const char *const *names, char err[STORE_ERR_MAX]);

#endif
