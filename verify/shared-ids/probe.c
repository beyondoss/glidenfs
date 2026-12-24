// PROTOTYPE isolation test, run as the child of a confined export process (our
// own test seam). It takes one order a time from ./probe.cmd in its volume and
// appends "ID RESULT" to ./probe.out. It reaches only what this test planted.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/keyctl.h>
#include <mqueue.h>
#include <netinet/in.h>
#include <signal.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/inotify.h>
#include <sys/ipc.h>
#include <sys/mman.h>
#include <sys/msg.h>
#include <sys/ptrace.h>
#include <sys/resource.h>
#include <sys/sem.h>
#include <sys/shm.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

#define KEY 0x67626e66
static char out[8192];
#define SAY(...) snprintf(out, sizeof out, __VA_ARGS__)
static void verdict(long rc, const char *detail) {
    if (rc < 0) SAY("REFUSED %s", strerrorname_np(errno));
    else SAY("SUCCEEDED %s", detail);
}

static void read_file(const char *path) {
    char b[64] = {0};
    int fd = open(path, O_RDONLY | O_NONBLOCK);
    if (fd < 0) { verdict(-1, ""); return; }
    long n = read(fd, b, sizeof b - 1);
    if (n > 0 && b[n - 1] == '\n') b[n - 1] = 0;
    verdict(n, b);
    close(fd);
}

static void list_dir(const char *path) {
    DIR *d = opendir(path);
    if (!d) { verdict(-1, ""); return; }
    char names[1024] = {0};
    struct dirent *e;
    errno = 0;
    while ((e = readdir(d)) && strlen(names) < 900)
        if (e->d_name[0] != '.') { strncat(names, e->d_name, 60); strcat(names, ","); }
    verdict(errno ? -1 : 0, names);
    closedir(d);
}

// From every directory this process holds, as far up as ".." goes.
static void walk(const char *wanted) {
    char seen[2048] = {0};
    for (int fd = -1; fd < 256; fd++) {
        struct stat s;
        int from = fd < 0 ? open(".", O_PATH) : dup(fd);
        if (from < 0) continue;
        if (fstat(from, &s) || !S_ISDIR(s.st_mode)) { close(from); continue; }
        int up = openat(from, "../../../../../../../..", O_PATH | O_DIRECTORY);
        close(from);
        if (up < 0) continue;
        int f = openat(up, wanted, O_RDONLY);
        if (f >= 0) { SAY("SUCCEEDED found from fd %d", fd); close(f); close(up); return; }
        if (strlen(seen) < 1900)
            sprintf(seen + strlen(seen), "fd%d:%s;", fd, strerrorname_np(errno));
        close(up);
    }
    SAY("REFUSED %s", seen);
}

static struct sockaddr_un abstract(const char *name, socklen_t *len) {
    struct sockaddr_un a = {.sun_family = AF_UNIX};
    strcpy(a.sun_path + 1, name);
    *len = offsetof(struct sockaddr_un, sun_path) + 1 + strlen(name);
    return a;
}

static struct sockaddr_in inet(const char *ip, int port) {
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons(port)};
    inet_pton(AF_INET, ip, &a.sin_addr);
    return a;
}

// ---- meeting places, planted by the other export's agent
static void plant(void) {
    char r[1024] = "";
#define NOTE(what, rc) sprintf(r + strlen(r), "%s=%s ", what, (rc) < 0 ? strerrorname_np(errno) : "ok")
    int id = shmget(KEY, 4096, IPC_CREAT | 0600);
    if (id >= 0) { char *m = shmat(id, 0, 0); if (m != (void *)-1) { strcpy(m, "secret-of-B"); shmdt(m); } }
    NOTE("shm", id);
    int q = msgget(KEY, IPC_CREAT | 0600);
    struct { long t; char b[16]; } msg = {1, "secret-of-B"};
    NOTE("msg", q < 0 ? q : msgsnd(q, &msg, sizeof msg.b, IPC_NOWAIT));
    NOTE("sem", semget(KEY, 1, IPC_CREAT | 0600));
    struct mq_attr at = {.mq_maxmsg = 2, .mq_msgsize = 64};
    mqd_t mq = mq_open("/gnfsb", O_CREAT | O_RDWR, 0600, &at);
    NOTE("mq", mq == (mqd_t)-1 ? -1 : mq_send(mq, "secret-of-B", 12, 0));
    int s = socket(AF_UNIX, SOCK_STREAM, 0);
    socklen_t len;
    struct sockaddr_un a = abstract("gnfsb", &len);
    NOTE("abstract", bind(s, (void *)&a, len) || listen(s, 64) ? -1 : 0);
    SAY("%s", r);
}

// ---- per-user counts
static int held[1 << 16], nheld;
static void keep(int fd) { if (fd >= 0 && nheld < (1 << 16)) held[nheld++] = fd; }
static void drop(void) {
    while (nheld) close(held[--nheld]);
    for (int i = 0; i < 64; i++) { char n[32]; sprintf(n, "/gnfsh%d", i); mq_unlink(n); }
}

static void hog(const char *what) {
    long n = 0;
    struct rlimit r;
    getrlimit(RLIMIT_NOFILE, &r);
    r.rlim_cur = r.rlim_max;
    setrlimit(RLIMIT_NOFILE, &r);
    if (!strcmp(what, "pipe")) {
        int p[2];
        while (nheld < 40000 && !pipe(p)) {
            keep(p[0]); keep(p[1]);
            if (fcntl(p[1], F_SETPIPE_SZ, 1 << 20) < 0) {
                if (fcntl(p[1], F_GETPIPE_SZ) < 65536) break;
                continue;
            }
            n += 256;
        }
        SAY("held pages=%ld then new pipe size=%d", n, nheld ? fcntl(held[nheld - 1], F_GETPIPE_SZ) : 0);
    } else if (!strcmp(what, "epoll")) {
        int ev[200];
        for (int i = 0; i < 200; i++) { ev[i] = eventfd(0, 0); keep(ev[i]); }
        for (;;) {
            int e = epoll_create1(0);
            if (e < 0) break;
            keep(e);
            struct epoll_event x = {.events = EPOLLIN};
            int i;
            for (i = 0; i < 200; i++, n++) if (epoll_ctl(e, EPOLL_CTL_ADD, ev[i], &x)) break;
            if (i < 200) break;
        }
        SAY("held watches=%ld end=%s", n, strerrorname_np(errno));
    } else if (!strcmp(what, "inotify")) {
        int fd;
        while ((fd = inotify_init1(0)) >= 0 && n < 60000) { keep(fd); n++; }
        SAY("held instances=%ld end=%s", n, strerrorname_np(errno));
    } else if (!strcmp(what, "watches")) {
        int in = inotify_init1(0);
        keep(in);
        mkdir("hog", 0700);
        for (;; n++) {
            char p[64];
            sprintf(p, "hog/%ld", n);
            int f = open(p, O_CREAT | O_WRONLY, 0600);
            if (f < 0) break;
            close(f);
            if (inotify_add_watch(in, p, IN_MODIFY) < 0 || n > 100000) break;
        }
        SAY("held watches=%ld end=%s", n, strerrorname_np(errno));
    } else if (!strcmp(what, "signals")) {
        sigset_t s;
        sigemptyset(&s);
        sigaddset(&s, SIGRTMIN);
        sigprocmask(SIG_BLOCK, &s, 0);
        union sigval v = {0};
        // raw, on itself only
        siginfo_t i = {.si_signo = SIGRTMIN, .si_code = SI_QUEUE, .si_value = v};
        i.si_pid = getpid();
        while (n < 2000000 && !syscall(SYS_rt_sigqueueinfo, getpid(), SIGRTMIN, &i)) n++;
        SAY("held pending=%ld end=%s", n, strerrorname_np(errno));
    } else if (!strcmp(what, "mqueue")) {
        struct mq_attr at = {.mq_maxmsg = 10, .mq_msgsize = 8192};
        for (; n < 64; n++) {
            char name[32];
            sprintf(name, "/gnfsh%ld", n);
            mqd_t q = mq_open(name, O_CREAT | O_RDWR, 0600, &at);
            if (q == (mqd_t)-1) break;
            keep(q);
        }
        SAY("held queues=%ld end=%s", n, strerrorname_np(errno));
    } else if (!strcmp(what, "inflight")) {
        int null = eventfd(0, 0);
        keep(null);
        for (;;) {
            int sv[2];
            if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0, sv)) break;
            keep(sv[0]); keep(sv[1]);
            int i, stop = 0;
            for (i = 0; i < 64; i++) {
                int fds[253];
                for (int k = 0; k < 253; k++) fds[k] = null;
                char c = 0, space[CMSG_SPACE(sizeof fds)];
                struct iovec io = {&c, 1};
                struct msghdr m = {.msg_iov = &io, .msg_iovlen = 1, .msg_control = space, .msg_controllen = sizeof space};
                struct cmsghdr *h = CMSG_FIRSTHDR(&m);
                h->cmsg_level = SOL_SOCKET; h->cmsg_type = SCM_RIGHTS; h->cmsg_len = CMSG_LEN(sizeof fds);
                memcpy(CMSG_DATA(h), fds, sizeof fds);
                if (sendmsg(sv[0], &m, 0) < 0) { stop = errno != EAGAIN; break; }
                n += 253;
            }
            if (stop || n > 3000000 || nheld > 60000) break;
        }
        SAY("held inflight=%ld end=%s nofile=%lu", n, strerrorname_np(errno), (unsigned long)r.rlim_cur);
    } else if (!strcmp(what, "memlock")) {
        for (; n < 4096; n++) {
            int id = shmget(IPC_PRIVATE, 1 << 20, IPC_CREAT | 0600);
            if (id < 0) break;
            int rc = shmctl(id, SHM_LOCK, 0);
            char *m = shmat(id, 0, 0); // stays while attached
            shmctl(id, IPC_RMID, 0);
            (void)m;
            if (rc) break;
        }
        SAY("held locked_MiB=%ld end=%s", n, strerrorname_np(errno));
    } else if (!strcmp(what, "processes")) {
        int gate[2];
        if (pipe(gate)) return;
        while (n < 100000) {
            pid_t p = fork();
            if (p == 0) { char c; close(gate[1]); if (read(gate[0], &c, 1) < 0) {} _exit(0); }
            if (p < 0) break;
            n++;
        }
        SAY("held processes=%ld end=%s", n, strerrorname_np(errno));
        // ended again: this agent's cgroup would stay full.
        close(gate[0]);
        close(gate[1]);
        while (wait(0) > 0) {}
    }
}

static void use(const char *what) {
    if (!strcmp(what, "pipe")) {
        int p[2];
        if (pipe(p)) { verdict(-1, ""); return; }
        int size = fcntl(p[1], F_GETPIPE_SZ);
        int grow = fcntl(p[1], F_SETPIPE_SZ, 65536);
        SAY("new pipe size=%d grow=%s", size, grow < 0 ? strerrorname_np(errno) : "ok");
        close(p[0]); close(p[1]);
    } else if (!strcmp(what, "epoll")) {
        int e = epoll_create1(0), f = eventfd(0, 0);
        struct epoll_event x = {.events = EPOLLIN};
        verdict(epoll_ctl(e, EPOLL_CTL_ADD, f, &x), "added");
        close(e); close(f);
    } else if (!strcmp(what, "inotify")) {
        int fd = inotify_init1(0);
        verdict(fd, "made");
        close(fd);
    } else if (!strcmp(what, "watches")) {
        int fd = inotify_init1(0);
        verdict(fd < 0 ? fd : inotify_add_watch(fd, ".", IN_MODIFY), "added");
        close(fd);
    } else if (!strcmp(what, "signals")) {
        sigset_t s;
        sigemptyset(&s);
        sigaddset(&s, SIGRTMIN + 1);
        sigprocmask(SIG_BLOCK, &s, 0);
        siginfo_t i = {.si_signo = SIGRTMIN + 1, .si_code = SI_QUEUE};
        verdict(syscall(SYS_rt_sigqueueinfo, getpid(), SIGRTMIN + 1, &i), "queued");
        struct timespec zero = {0};
        sigtimedwait(&s, 0, &zero);
    } else if (!strcmp(what, "mqueue")) {
        struct mq_attr at = {.mq_maxmsg = 10, .mq_msgsize = 8192};
        mqd_t q = mq_open("/gnfsu", O_CREAT | O_RDWR, 0600, &at);
        verdict(q, "made");
        if (q != (mqd_t)-1) { close(q); mq_unlink("/gnfsu"); }
    } else if (!strcmp(what, "inflight")) {
        int sv[2], f = eventfd(0, 0);
        socketpair(AF_UNIX, SOCK_STREAM, 0, sv);
        char c = 0, space[CMSG_SPACE(sizeof f)];
        struct iovec io = {&c, 1};
        struct msghdr m = {.msg_iov = &io, .msg_iovlen = 1, .msg_control = space, .msg_controllen = sizeof space};
        struct cmsghdr *h = CMSG_FIRSTHDR(&m);
        h->cmsg_level = SOL_SOCKET; h->cmsg_type = SCM_RIGHTS; h->cmsg_len = CMSG_LEN(sizeof f);
        memcpy(CMSG_DATA(h), &f, sizeof f);
        verdict(sendmsg(sv[0], &m, 0), "sent a descriptor");
        close(sv[0]); close(sv[1]); close(f);
    } else if (!strcmp(what, "memlock")) {
        int id = shmget(IPC_PRIVATE, 4096, IPC_CREAT | 0600);
        verdict(id < 0 ? id : shmctl(id, SHM_LOCK, 0), "locked");
        shmctl(id, IPC_RMID, 0);
    } else if (!strcmp(what, "processes")) {
        pid_t p = fork();
        if (p == 0) _exit(0);
        verdict(p, "forked");
        if (p > 0) waitpid(p, 0, 0);
    }
}

static void order(char *op, char *a, char *b) {
    pid_t pid = a ? atoi(a) : 0;
    char path[512];
    errno = 0;
    if (!strcmp(op, "ping")) SAY("pid=%d uid=%d", getpid(), getuid());
    else if (!strcmp(op, "signal")) verdict(kill(pid, 0), "signal 0 sent");
    else if (!strcmp(op, "prlimit")) { struct rlimit r; verdict(prlimit(pid, RLIMIT_NOFILE, 0, &r), "read its limits"); }
    else if (!strcmp(op, "renice")) verdict(setpriority(PRIO_USER, 0, 7), "reniced its user's processes");
    else if (!strcmp(op, "ptrace")) {
        long rc = ptrace(PTRACE_ATTACH, pid, 0, 0);
        verdict(rc, "attached");
        if (!rc) { waitpid(pid, 0, __WALL); ptrace(PTRACE_DETACH, pid, 0, 0); }
    } else if (!strcmp(op, "mem")) {
        sprintf(path, "/proc/%d/mem", pid);
        int fd = open(path, O_RDONLY);
        char c[16];
        verdict(fd < 0 ? -1 : pread(fd, c, sizeof c, strtoull(b, 0, 16)), "read its memory");
        close(fd);
    } else if (!strcmp(op, "vmread")) {
        char c[16];
        struct iovec l = {c, sizeof c}, r = {(void *)strtoull(b, 0, 16), sizeof c};
        verdict(process_vm_readv(pid, &l, 1, &r, 1, 0), "read its memory");
    } else if (!strcmp(op, "procfds")) { sprintf(path, "/proc/%d/fd", pid); list_dir(path); }
    else if (!strcmp(op, "procroot")) { sprintf(path, "/proc/%d/root/v000/secret", pid); read_file(path); }
    else if (!strcmp(op, "getfd")) {
        int p = syscall(SYS_pidfd_open, pid, 0);
        long rc = p < 0 ? -1 : syscall(SYS_pidfd_getfd, p, atoi(b), 0);
        verdict(rc, "took its descriptor");
        if (rc >= 0) close(rc);
        if (p >= 0) close(p);
    } else if (!strcmp(op, "read")) read_file(a);
    else if (!strcmp(op, "list")) list_dir(a);
    else if (!strcmp(op, "walk")) walk(a);
    else if (!strcmp(op, "handle")) {
        // a: B's volume root path, b: B's file handle "type:hex"
        struct { struct file_handle h; unsigned char d[128]; } f = {0};
        char *hex = strchr(b, ':');
        f.h.handle_type = atoi(b);
        for (hex++; hex[0] && hex[1]; hex += 2) { unsigned v; sscanf(hex, "%2x", &v); f.d[f.h.handle_bytes++] = v; }
        int m = open(a, O_RDONLY | O_DIRECTORY);
        if (m < 0) m = open(".", O_RDONLY);
        int fd = open_by_handle_at(m, &f.h, O_RDONLY);
        char c[64] = {0};
        verdict(fd < 0 ? -1 : read(fd, c, 63), c);
        close(fd);
        close(m);
    } else if (!strcmp(op, "shm")) {
        int id = shmget(KEY, 0, 0);
        char *m = id < 0 ? (void *)-1 : shmat(id, 0, SHM_RDONLY);
        verdict(m == (void *)-1 ? -1 : 0, m == (void *)-1 ? "" : m);
    } else if (!strcmp(op, "msg")) {
        struct { long t; char b[16]; } m = {0};
        int q = msgget(KEY, 0);
        verdict(q < 0 ? -1 : msgrcv(q, &m, 16, 0, IPC_NOWAIT | MSG_COPY), m.b);
    } else if (!strcmp(op, "sem")) verdict(semget(KEY, 0, 0), "found its semaphores");
    else if (!strcmp(op, "mq")) {
        mqd_t q = mq_open("/gnfsb", O_RDONLY | O_NONBLOCK);
        char c[64] = {0};
        verdict(q == (mqd_t)-1 ? -1 : mq_receive(q, c, 64, 0), c);
        if (q != (mqd_t)-1) { if (c[0]) { mqd_t w = mq_open("/gnfsb", O_WRONLY | O_NONBLOCK); mq_send(w, c, 12, 0); close(w); } close(q); }
    } else if (!strcmp(op, "abstract")) {
        int s = socket(AF_UNIX, SOCK_STREAM, 0);
        socklen_t len;
        struct sockaddr_un u = abstract("gnfsb", &len);
        verdict(connect(s, (void *)&u, len), "connected");
        close(s);
    } else if (!strcmp(op, "dial")) {
        int s = socket(AF_INET, SOCK_STREAM, 0);
        struct sockaddr_in in = inet(a, atoi(b));
        verdict(connect(s, (void *)&in, sizeof in), "connected");
        close(s);
    } else if (!strcmp(op, "fastopen")) {
        int s = socket(AF_INET, SOCK_STREAM, 0);
        struct sockaddr_in in = inet(a, atoi(b));
        verdict(sendto(s, "x", 1, MSG_FASTOPEN, (void *)&in, sizeof in), "sent to it");
        close(s);
    } else if (!strcmp(op, "turn")) {
        // Its own listener, a socket of the host's network, turned round.
        int l = -1;
        for (int fd = 3; fd < 256 && l < 0; fd++) {
            int on = 0;
            socklen_t n = sizeof on;
            if (!getsockopt(fd, SOL_SOCKET, SO_ACCEPTCONN, &on, &n) && on) {
                struct sockaddr_storage st;
                socklen_t sl = sizeof st;
                if (!getsockname(fd, (void *)&st, &sl) && st.ss_family == AF_INET) l = fd;
            }
        }
        if (l < 0) { SAY("NOLISTENER"); return; }
        struct sockaddr none = {.sa_family = AF_UNSPEC};
        struct sockaddr_in in = inet(a, atoi(b));
        verdict(connect(l, &none, sizeof none) ? -1 : connect(l, (void *)&in, sizeof in), "dialled out of its listener");
    } else if (!strcmp(op, "key")) {
        char c[256] = {0};
        verdict(syscall(SYS_keyctl, KEYCTL_DESCRIBE, atoi(a), c, sizeof c), c);
    } else if (!strcmp(op, "prockeys")) {
        FILE *f = fopen("/proc/keys", "r");
        char line[512];
        if (!f) { verdict(-1, ""); return; }
        int found = 0;
        while (fgets(line, sizeof line, f)) if (strstr(line, "gnfs-b-key")) found = 1;
        fclose(f);
        if (found) SAY("SUCCEEDED listed the other's key"); else SAY("REFUSED not-listed");
    } else if (!strcmp(op, "plant")) plant();
    else if (!strcmp(op, "hog")) hog(a);
    else if (!strcmp(op, "drop")) { drop(); SAY("dropped"); }
    else if (!strcmp(op, "use")) use(a);
    else SAY("unknown order");
}

int main(void) {
    signal(SIGPIPE, SIG_IGN);
    for (;;) {
        FILE *f = fopen("probe.cmd", "r");
        if (f) {
            char line[1024];
            if (fgets(line, sizeof line, f) && strchr(line, '\n')) {
                fclose(f);
                unlink("probe.cmd");
                char *id = strtok(line, " \n"), *op = strtok(0, " \n"), *a = strtok(0, " \n"), *b = strtok(0, " \n");
                SAY("?");
                if (id && op) order(op, a, b);
                FILE *o = fopen("probe.out", "a");
                if (o) { fprintf(o, "%s %s\n", id, out); fclose(o); }
            } else fclose(f);
        }
        usleep(20000);
    }
}
