#include "state.h"
#include "files.h"

#include <errno.h>
#include <fcntl.h>
#include <glob.h>
#include <limits.h>
#include <stdio.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>

#ifndef TUNDRA_ICEWALL_STATE_DIR
#define TUNDRA_ICEWALL_STATE_DIR "/var/lib/tundra-icewall"
#endif
#ifndef TUNDRA_ICEWALL_RUN_DIR
#define TUNDRA_ICEWALL_RUN_DIR "/run/tundra/icewall"
#endif
#ifndef TUNDRA_ICEWALL_TOR_DIR
#define TUNDRA_ICEWALL_TOR_DIR "/etc/tor/torrc.d"
#endif

#define STORE_FILE "added"
#define STORE_TMP ".added.tmp"
#define ACTIVE_FILE "active"
#define ACTIVE_TMP ".active.tmp"
#define ACTIVE_TEXT_MAX 4096
#define TOR_CONF_MAX (64 * 1024)

static char text[STORE_TEXT_MAX];

static int make_dirs(const char *path) {
	char buf[PATH_MAX];
	if (snprintf(buf, sizeof(buf), "%s", path) >= (int)sizeof(buf)) {
		errno = ENAMETOOLONG;
		return -1;
	}
	for (char *p = buf + 1; *p; p++) {
		if (*p != '/')
			continue;
		*p = '\0';
		if (mkdir(buf, 0755) < 0 && errno != EEXIST)
			return -1;
		*p = '/';
	}
	return mkdir(buf, 0755) < 0 && errno != EEXIST ? -1 : 0;
}

int state_lock(int create) {
	int fd = open(TUNDRA_ICEWALL_STATE_DIR, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	if (fd < 0 && errno == ENOENT && create) {
		if (make_dirs(TUNDRA_ICEWALL_STATE_DIR) < 0) {
			perror("mkdir error");
			return -2;
		}
		fd = open(TUNDRA_ICEWALL_STATE_DIR, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	}
	if (fd < 0) {
		if (errno == ENOENT)
			return -1;
		perror("open error");
		return -2;
	}
	while (flock(fd, LOCK_EX) < 0)
		if (errno != EINTR) {
			perror("flock error");
			close(fd);
			return -2;
		}
	return fd;
}

static ssize_t read_in(const char *dir, const char *name, char *buf,
                       size_t size) {
	int d = open(dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	if (d < 0)
		return -1;
	ssize_t n = files_slurp(d, name, 0, buf, size);
	int saved = errno;
	close(d);
	errno = saved;
	return n;
}

int state_read_store(struct store *s, char err[STATE_ERR_MAX]) {
	char why[STORE_ERR_MAX];
	store_init(s);
	ssize_t n =
	    read_in(TUNDRA_ICEWALL_STATE_DIR, STORE_FILE, text, sizeof(text));
	if (n < 0 && errno == ENOENT)
		return 0;
	if (n < 0) {
		snprintf(err, STATE_ERR_MAX, "%s/%s: %s", TUNDRA_ICEWALL_STATE_DIR,
		         STORE_FILE, strerror(errno));
		return -1;
	}
	if (store_parse(s, text, (size_t)n, why) < 0) {
		snprintf(err, STATE_ERR_MAX, "%s/%s: %s", TUNDRA_ICEWALL_STATE_DIR,
		         STORE_FILE, why);
		return -2;
	}
	return 0;
}

int state_read_active(struct active *a, char err[STATE_ERR_MAX]) {
	static char buf[ACTIVE_TEXT_MAX];
	char why[STORE_ERR_MAX];
	active_init(a);
	ssize_t n = read_in(TUNDRA_ICEWALL_RUN_DIR, ACTIVE_FILE, buf, sizeof(buf));
	if (n < 0 && errno == ENOENT)
		return 0;
	if (n < 0) {
		snprintf(err, STATE_ERR_MAX, "%s/%s: %s", TUNDRA_ICEWALL_RUN_DIR,
		         ACTIVE_FILE, strerror(errno));
		return -1;
	}
	if (active_parse(a, buf, (size_t)n, why) < 0) {
		snprintf(err, STATE_ERR_MAX, "%s/%s: %s", TUNDRA_ICEWALL_RUN_DIR,
		         ACTIVE_FILE, why);
		return -2;
	}
	return 0;
}

int state_read_onions(struct onion_set *o, char err[STATE_ERR_MAX]) {
	static char buf[TOR_CONF_MAX];
	glob_t g;
	onion_init(o);
	int r = glob(TUNDRA_ICEWALL_TOR_DIR "/*.conf", 0, NULL, &g);
	if (r == GLOB_NOMATCH)
		return 0;
	if (r != 0) {
		snprintf(err, STATE_ERR_MAX, "%s: cannot be read",
		         TUNDRA_ICEWALL_TOR_DIR);
		return -1;
	}
	int rc = 0;
	for (size_t i = 0; i < g.gl_pathc && rc == 0; i++) {
		char why[ONION_ERR_MAX];
		ssize_t n = files_slurp(AT_FDCWD, g.gl_pathv[i], 1, buf, sizeof(buf));
		if (n < 0) {
			snprintf(err, STATE_ERR_MAX, "%.200s: %s", g.gl_pathv[i],
			         strerror(errno));
			rc = -1;
		} else if (onion_parse(o, buf, (size_t)n, why) < 0) {
			snprintf(err, STATE_ERR_MAX, "%.150s: %s", g.gl_pathv[i], why);
			rc = -2;
		}
	}
	globfree(&g);
	return rc;
}

static int write_tmp(int dirfd, const char *name, const char *buf, size_t len) {
	int fd =
	    openat(dirfd, name,
	           O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC | O_NOFOLLOW, 0644);
	if (fd < 0)
		return -1;
	size_t done = 0;
	while (done < len) {
		ssize_t w = write(fd, buf + done, len - done);
		if (w < 0 && errno == EINTR)
			continue;
		if (w < 0) {
			close(fd);
			return -1;
		}
		done += (size_t)w;
	}
	if (fchmod(fd, 0644) < 0 || fsync(fd) < 0) {
		close(fd);
		return -1;
	}
	return close(fd);
}

int state_stage_store(int dirfd, const struct store *s) {
	size_t len = store_format(s, text, sizeof(text));
	if (!len) {
		fprintf(stderr, "the added rules do not fit in %d bytes\n",
		        STORE_TEXT_MAX);
		return -1;
	}
	if (write_tmp(dirfd, STORE_TMP, text, len) < 0) {
		perror("state write error");
		return -1;
	}
	return 0;
}

int state_commit_store(int dirfd) {
	if (renameat(dirfd, STORE_TMP, dirfd, STORE_FILE) < 0) {
		perror("rename error");
		return -1;
	}
	return 0;
}

int state_write_active(const struct active *a) {
	static char buf[ACTIVE_TEXT_MAX];
	size_t len = active_format(a, buf, sizeof(buf));
	if (a->n && !len) {
		fprintf(stderr, "the active profiles do not fit\n");
		return -1;
	}
	if (make_dirs(TUNDRA_ICEWALL_RUN_DIR) < 0) {
		perror("mkdir error");
		return -1;
	}
	int d = open(TUNDRA_ICEWALL_RUN_DIR, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	if (d < 0) {
		perror("open error");
		return -1;
	}
	int rc = write_tmp(d, ACTIVE_TMP, buf, len);
	if (rc == 0)
		rc = renameat(d, ACTIVE_TMP, d, ACTIVE_FILE);
	if (rc < 0)
		perror("active write error");
	close(d);
	return rc;
}
