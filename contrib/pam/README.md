# PAM Integration (`pam_sks.so`)

`pam_sks.so` always returns `PAM_SUCCESS` so it can never lock you out of logging in.
It skips unlocking cleanly if your vault (`sks.db`) has not been initialized yet via `sks store init`.

## Install

```sh
sudo make install
sudo make install-pam
make install-user
```

## Module Options

- `sks_bin=/usr/local/bin/sks` — path to the `sks` binary (default `/usr/local/bin/sks`)
- `auto_start` — start `sks serve` automatically on login if the daemon is not yet running
- `lock_on_close` — run `sks lock` when the PAM session closes

## Login Manager / `system-login` Setup

Add the following lines to your login stack (e.g. `/etc/pam.d/lightdm`, `/etc/pam.d/sddm`, `/etc/pam.d/login`, or `/etc/pam.d/system-login`):

- In the `auth` section (after `pam_unix.so` or the main auth module):
  ```
  -auth optional pam_sks.so
  ```
- In the `session` section (**after** `pam_systemd.so` so `$XDG_RUNTIME_DIR` and the user bus exist):
  ```
  -session optional pam_sks.so auto_start
  ```

## Password Change Sync (`passwd`)

In `/etc/pam.d/passwd` (or your distribution's password include file, after `pam_unix.so`):

```
-password optional pam_sks.so
```

When you change your login password, `pam_sks.so` calls `sks store passwd --if-exists`, rekeying the running daemon in place (or updating `sks.db` on disk if stopped).
