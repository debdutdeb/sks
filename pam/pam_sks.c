#define _GNU_SOURCE

#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <pwd.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <syslog.h>
#include <unistd.h>

#define PAM_SM_AUTH
#define PAM_SM_SESSION
#define PAM_SM_PASSWORD
#include <security/pam_ext.h>
#include <security/pam_modules.h>

#define SKS_DATA_AUTHTOK "sks_authtok"
#define DEFAULT_SKS_BIN "/usr/local/bin/sks"

struct sks_opts {
	const char *sks_bin;
	int auto_start;
	int lock_on_close;
};

static void parse_opts(int argc, const char **argv, struct sks_opts *opts) {
	opts->sks_bin = DEFAULT_SKS_BIN;
	opts->auto_start = 0;
	opts->lock_on_close = 0;

	for (int i = 0; i < argc; i++) {
		if (strncmp(argv[i], "sks_bin=", 8) == 0 && argv[i][8] != '\0') {
			opts->sks_bin = argv[i] + 8;
		} else if (strcmp(argv[i], "auto_start") == 0) {
			opts->auto_start = 1;
		} else if (strcmp(argv[i], "lock_on_close") == 0) {
			opts->lock_on_close = 1;
		}
	}
}

static void sks_cleanup_secret(pam_handle_t *pamh __attribute__((unused)), void *data,
			       int error_status __attribute__((unused))) {
	if (data != NULL) {
		explicit_bzero(data, strlen((const char *)data));
		free(data);
	}
}

static int send_secret(int fd, const char *secret) {
	size_t len = strlen(secret);
	size_t sent = 0;
	while (sent < len) {
		ssize_t n = send(fd, secret + sent, len - sent, MSG_NOSIGNAL);
		if (n < 0) {
			if (errno == EINTR)
				continue;
			return -1;
		}
		sent += (size_t)n;
	}
	while (send(fd, "\n", 1, MSG_NOSIGNAL) < 0) {
		if (errno != EINTR)
			return -1;
	}
	return 0;
}

static void copy_pam_env(pam_handle_t *pamh, const char *name) {
	const char *val = pam_getenv(pamh, name);
	if (val != NULL && val[0] != '\0') {
		setenv(name, val, 1);
	}
}

static int prepare_child_fd(int src_fd, int target_fd) {
	if (src_fd == target_fd) {
		return fcntl(target_fd, F_SETFD, 0);
	}
	if (dup2(src_fd, target_fd) < 0) {
		return -1;
	}
	close(src_fd);
	return 0;
}

static int run_sks_as_user(pam_handle_t *pamh, const struct passwd *pw,
			   const char *sks_bin, char *const argv[],
			   const char *secret1, const char *secret2) {
	int sv1[2] = {-1, -1};
	int sv2[2] = {-1, -1};

	if (access(sks_bin, X_OK) != 0) {
		pam_syslog(pamh, LOG_WARNING, "sks binary not executable: %s", sks_bin);
		return -1;
	}

	if (secret1 != NULL && socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sv1) < 0) {
		pam_syslog(pamh, LOG_WARNING, "socketpair(1) failed: %m");
		return -1;
	}
	if (secret2 != NULL && socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sv2) < 0) {
		pam_syslog(pamh, LOG_WARNING, "socketpair(2) failed: %m");
		close(sv1[0]);
		close(sv1[1]);
		return -1;
	}

	pid_t pid = fork();
	if (pid < 0) {
		pam_syslog(pamh, LOG_WARNING, "fork failed: %m");
		if (sv1[0] >= 0) { close(sv1[0]); close(sv1[1]); }
		if (sv2[0] >= 0) { close(sv2[0]); close(sv2[1]); }
		return -1;
	}

	if (pid == 0) {
		if (sv1[1] >= 0) close(sv1[1]);
		if (sv2[1] >= 0) close(sv2[1]);

		if (initgroups(pw->pw_name, pw->pw_gid) != 0 ||
		    setgid(pw->pw_gid) != 0 ||
		    setuid(pw->pw_uid) != 0) {
			_exit(126);
		}

		int devnull = open("/dev/null", O_RDWR | O_CLOEXEC);
		if (devnull >= 0) {
			dup2(devnull, STDIN_FILENO);
			dup2(devnull, STDOUT_FILENO);
			dup2(devnull, STDERR_FILENO);
			if (devnull > STDERR_FILENO) {
				close(devnull);
			}
		}

		/* Move read ends above fd 4 first so dup2 onto 3 and 4 cannot collide. */
		int r1 = -1;
		int r2 = -1;
		if (sv1[0] >= 0) {
			r1 = fcntl(sv1[0], F_DUPFD_CLOEXEC, 10);
			close(sv1[0]);
			if (r1 < 0 || prepare_child_fd(r1, 3) < 0) {
				_exit(125);
			}
		}
		if (sv2[0] >= 0) {
			r2 = fcntl(sv2[0], F_DUPFD_CLOEXEC, 10);
			close(sv2[0]);
			if (r2 < 0 || prepare_child_fd(r2, 4) < 0) {
				_exit(125);
			}
		}

		char runtime_buf[128];
		char bus_buf[192];
		setenv("HOME", pw->pw_dir, 1);
		setenv("USER", pw->pw_name, 1);
		setenv("LOGNAME", pw->pw_name, 1);
		copy_pam_env(pamh, "XDG_CONFIG_HOME");
		copy_pam_env(pamh, "XDG_DATA_HOME");
		copy_pam_env(pamh, "XDG_STATE_HOME");
		copy_pam_env(pamh, "XDG_RUNTIME_DIR");
		copy_pam_env(pamh, "DBUS_SESSION_BUS_ADDRESS");
		copy_pam_env(pamh, "DISPLAY");
		copy_pam_env(pamh, "XAUTHORITY");
		copy_pam_env(pamh, "WAYLAND_DISPLAY");

		if (getenv("XDG_RUNTIME_DIR") == NULL) {
			snprintf(runtime_buf, sizeof(runtime_buf), "/run/user/%lu", (unsigned long)pw->pw_uid);
			setenv("XDG_RUNTIME_DIR", runtime_buf, 1);
		}
		if (getenv("DBUS_SESSION_BUS_ADDRESS") == NULL) {
			snprintf(bus_buf, sizeof(bus_buf), "%s/bus", getenv("XDG_RUNTIME_DIR"));
			struct stat st;
			if (stat(bus_buf, &st) == 0 && S_ISSOCK(st.st_mode)) {
				char addr[224];
				snprintf(addr, sizeof(addr), "unix:path=%s", bus_buf);
				setenv("DBUS_SESSION_BUS_ADDRESS", addr, 1);
			}
		}

		execv(sks_bin, argv);
		_exit(127);
	}

	if (sv1[0] >= 0) close(sv1[0]);
	if (sv2[0] >= 0) close(sv2[0]);

	if (secret1 != NULL) {
		(void)send_secret(sv1[1], secret1);
		close(sv1[1]);
	}
	if (secret2 != NULL) {
		(void)send_secret(sv2[1], secret2);
		close(sv2[1]);
	}

	int status = 0;
	while (waitpid(pid, &status, 0) < 0) {
		if (errno != EINTR) {
			return -1;
		}
	}
	if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
		pam_syslog(pamh, LOG_INFO, "sks helper exited with status %d",
			   WIFEXITED(status) ? WEXITSTATUS(status) : -1);
		return -1;
	}
	return 0;
}

PAM_EXTERN int pam_sm_authenticate(pam_handle_t *pamh, int flags __attribute__((unused)),
				   int argc __attribute__((unused)),
				   const char **argv __attribute__((unused))) {
	const void *item = NULL;
	if (pam_get_item(pamh, PAM_AUTHTOK, &item) != PAM_SUCCESS || item == NULL) {
		return PAM_SUCCESS;
	}
	const char *tok = (const char *)item;
	if (tok[0] == '\0') {
		return PAM_SUCCESS;
	}
	char *copy = strdup(tok);
	if (copy != NULL) {
		if (pam_set_data(pamh, SKS_DATA_AUTHTOK, copy, sks_cleanup_secret) != PAM_SUCCESS) {
			explicit_bzero(copy, strlen(copy));
			free(copy);
		}
	}
	return PAM_SUCCESS;
}

PAM_EXTERN int pam_sm_setcred(pam_handle_t *pamh __attribute__((unused)),
			      int flags __attribute__((unused)),
			      int argc __attribute__((unused)),
			      const char **argv __attribute__((unused))) {
	return PAM_SUCCESS;
}

PAM_EXTERN int pam_sm_open_session(pam_handle_t *pamh, int flags __attribute__((unused)),
				   int argc, const char **argv) {
	struct sks_opts opts;
	parse_opts(argc, argv, &opts);

	const void *data = NULL;
	if (pam_get_data(pamh, SKS_DATA_AUTHTOK, &data) != PAM_SUCCESS || data == NULL) {
		return PAM_SUCCESS;
	}
	const char *tok = (const char *)data;

	const char *user = NULL;
	if (pam_get_user(pamh, &user, NULL) == PAM_SUCCESS && user != NULL) {
		struct passwd *pw = getpwnam(user);
		if (pw != NULL && pw->pw_uid != 0) {
			if (opts.auto_start) {
				char *const cmd[] = {
					(char *)opts.sks_bin, "unlock", "--if-exists",
					"--start", "--passphrase-fd", "3", NULL
				};
				(void)run_sks_as_user(pamh, pw, opts.sks_bin, cmd, tok, NULL);
			} else {
				char *const cmd[] = {
					(char *)opts.sks_bin, "unlock", "--if-exists",
					"--passphrase-fd", "3", NULL
				};
				(void)run_sks_as_user(pamh, pw, opts.sks_bin, cmd, tok, NULL);
			}
		}
	}

	/* Trigger sks_cleanup_secret to zero and free the cached password. */
	pam_set_data(pamh, SKS_DATA_AUTHTOK, NULL, NULL);
	return PAM_SUCCESS;
}

PAM_EXTERN int pam_sm_close_session(pam_handle_t *pamh, int flags __attribute__((unused)),
				    int argc, const char **argv) {
	struct sks_opts opts;
	parse_opts(argc, argv, &opts);
	if (!opts.lock_on_close) {
		return PAM_SUCCESS;
	}

	const char *user = NULL;
	if (pam_get_user(pamh, &user, NULL) == PAM_SUCCESS && user != NULL) {
		struct passwd *pw = getpwnam(user);
		if (pw != NULL && pw->pw_uid != 0) {
			char *const cmd[] = {(char *)opts.sks_bin, "lock", NULL};
			(void)run_sks_as_user(pamh, pw, opts.sks_bin, cmd, NULL, NULL);
		}
	}
	return PAM_SUCCESS;
}

PAM_EXTERN int pam_sm_chauthtok(pam_handle_t *pamh, int flags, int argc, const char **argv) {
	if (flags & PAM_PRELIM_CHECK) {
		return PAM_SUCCESS;
	}
	if (!(flags & PAM_UPDATE_AUTHTOK)) {
		return PAM_SUCCESS;
	}

	struct sks_opts opts;
	parse_opts(argc, argv, &opts);

	const void *old_item = NULL;
	const void *new_item = NULL;
	if (pam_get_item(pamh, PAM_OLDAUTHTOK, &old_item) != PAM_SUCCESS || old_item == NULL ||
	    pam_get_item(pamh, PAM_AUTHTOK, &new_item) != PAM_SUCCESS || new_item == NULL) {
		return PAM_SUCCESS;
	}
	const char *old_tok = (const char *)old_item;
	const char *new_tok = (const char *)new_item;
	if (old_tok[0] == '\0' || new_tok[0] == '\0') {
		return PAM_SUCCESS;
	}

	const char *user = NULL;
	if (pam_get_user(pamh, &user, NULL) == PAM_SUCCESS && user != NULL) {
		struct passwd *pw = getpwnam(user);
		if (pw != NULL && pw->pw_uid != 0) {
			char *const cmd[] = {
				(char *)opts.sks_bin, "store", "passwd", "--if-exists",
				"--passphrase-fd", "3", "--new-passphrase-fd", "4", NULL
			};
			(void)run_sks_as_user(pamh, pw, opts.sks_bin, cmd, old_tok, new_tok);
		}
	}
	return PAM_SUCCESS;
}
