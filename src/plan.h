#ifndef TUNDRA_PLAN_H
#define TUNDRA_PLAN_H

#include "onion.h"
#include "policy.h"
#include "rules.h"
#include "store.h"

typedef void (*plan_emit)(void *ctx, const char *line);

void plan_merge(struct ruleset *out, const struct ruleset *root,
                const struct store *st, const struct active *a);

int plan_closures(struct closures *cl, const struct onion_set *o,
                  const struct store *st);

int plan_list(const struct ruleset *root, const struct store *st,
              const struct active *a, const struct onion_set *o,
              const struct closures *cl, plan_emit emit, void *ctx);

#endif
