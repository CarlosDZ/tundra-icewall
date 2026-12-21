#ifndef TUNDRA_SANDBOX_H
#define TUNDRA_SANDBOX_H

int sandbox_enter(int nl_fd, int dir_fd);

int sandbox_drop(void);

#endif
