doas
====

Run a command as another user, the way OpenBSD's doas does: one C file on c.h, static, setuid root. It is kept
apart from rifle on purpose: what runs setuid should be small enough to read in one sitting.

    ./build.sh                                   builds doas with clang and lld
    install -o root -g root -m 4755 doas /usr/bin/doas

    doas [-Lns] [-C config] [-u user] command [arg ...]
    -u user    as user (root by default)        -s    the shell: SHELL, or yours from passwd
    -n         fail if a password is needed     -L    forget the persist timestamp of this terminal
    -C config  check config, and with a command, say whether it is permitted (as you, not as root)

The rules
---------

/etc/doas.conf, then the .conf files of /etc/doas.d in order; there has to be at least one. Every one of them
must be a regular file (no links), owned by root:root, mode 0600 or 0640 (0400 and 0440 too), and /etc/doas.d
must be root's and not writable by others, or doas refuses to run. The syntax is OpenBSD's doas.conf(5):

    permit|deny [options] identity [as target] [cmd command [args ...]]

    options: nopass  persist  keepenv  nolog  setenv { VAR VAR=value VAR=$OTHER -VAR }
    identity: a user, or :group (names or numbers)

The last rule that matches decides. Without `as`, a rule is for root. `args` with nothing after it means no
arguments at all.

What the command gets
---------------------

DISPLAY, WAYLAND_DISPLAY and TERM from you; DOAS_USER, and HOME, LOGNAME, USER and SHELL of the target. PATH is
yours, except under a rule with `cmd`: there it is /usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin,
for finding the command and in its environment, since your PATH would let a command you may run as root run your
programs as root. keepenv keeps your whole environment, setenv changes it last. The groups are the target's
(/etc/group), then its group and its user are set, and doas checks they took before it runs anything.

Passwords
---------

Yours, from /etc/shadow: yescrypt ($y$), SHA-512 and SHA-256 crypt ($6$ $5$) and bcrypt ($2b$ $2a$ $2y$), all
written here and checked against libxcrypt. One try, from /dev/tty with echo off (back on even after Ctrl-C), then
two seconds of waiting if it was wrong. Locked accounts (! or *) and empty passwords get no way in.

persist remembers for 5 minutes, in /run/doas (root's alone), one file per user, terminal and session: the session
is told apart by its leader's start time, so a new session with an old number is not let in, and the time is read
from the boot clock and the boot id is checked, so neither setting the date nor rebooting stretches it.

Every run goes to syslog (authpriv), unless the rule says nolog.
