// discord-drover-mac: "direct mode" for Discord voice and video on macOS.
//
// pf routes Discord's voice and video UDP into a utun device. For every new flow the relay
// opens an ordinary UDP socket, sends two 1-byte datagrams (0x00, 0x01), waits
// 50 ms and then passes traffic through unchanged. Replies are handed back to
// the app through a raw socket. Discord itself is not modified.
//
// Two processes:
//   parent (root)    sets up utun + pf, then only waits so that it can clean up;
//                    it never reads a network packet
//   child (nobody)   chrooted, no privileges, cannot fork; handles all packets
//
//   discord-drover-mac            run until Ctrl+C / SIGTERM (needs root)
//   discord-drover-mac --fd N     test mode, refused as root: datagram socket N
//                                 stands in for the utun device
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <net/if_utun.h>
#include <netinet/in.h>
#include <netinet/ip.h>
#include <netinet/udp.h>
#include <poll.h>
#include <pwd.h>
#include <signal.h>
#include <spawn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/ioctl.h>
#include <sys/kern_control.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/sys_domain.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define ANCHOR "com.apple/discord-drover-mac"   // evaluated by the stock /etc/pf.conf
#define LOCKFILE "/var/run/discord-drover-mac.lock"
#define TUN_LOCAL "10.77.0.1"
#define TUN_PEER "10.77.0.2"

#define MAX_FLOWS 400
#define PORT_LO 41000      // the relay's own source ports; pf lets these pass
#define PORT_N 1000
#define DELAY_MS 50
#define IDLE_MS 120000
#define MAX_QUEUE 64
#define BUFSZ 65536
#define HDR 32             // 4 byte utun family + 20 IPv4 + 8 UDP

static void die(const char *m) { perror(m); exit(1); }

// ---------------------------------------------------------------- relay (child)

struct pkt { struct pkt *next; size_t len; unsigned char data[]; };
struct flow {
  int fd;
  uint32_t src, dst;                  // network byte order
  uint16_t sport, dport;
  uint64_t ready, last;
  int open;                           // delay is over and the queue was flushed
  struct pkt *head, *tail;
  int queued;
};
static struct flow flows[MAX_FLOWS];
static int nflows, tun = -1, raw = -1;
static unsigned nextport;

static uint64_t now(void) { return clock_gettime_nsec_np(CLOCK_MONOTONIC_RAW) / 1000000; }

static uint16_t sum(const void *p, size_t n, uint32_t s) {
  const unsigned char *b = p;
  for (; n > 1; n -= 2, b += 2) s += (uint32_t)b[0] << 8 | b[1];
  if (n) s += (uint32_t)b[0] << 8;
  while (s >> 16) s = (s & 0xffff) + (s >> 16);
  return (uint16_t)s;
}

static void flush_queue(struct flow *f, int transmit) {
  for (struct pkt *q = f->head, *next; q; q = next) {
    next = q->next;
    if (transmit) send(f->fd, q->data, q->len, 0);
    free(q);
  }
  f->head = f->tail = NULL;
  f->queued = 0;
}

static void drop_flow(int i) {
  flush_queue(&flows[i], 0);
  close(flows[i].fd);
  flows[i] = flows[--nflows];
}

static struct flow *get_flow(uint32_t src, uint16_t sport, uint32_t dst, uint16_t dport) {
  for (int i = 0; i < nflows; i++) {
    struct flow *f = &flows[i];
    if (f->sport == sport && f->dport == dport && f->dst == dst && f->src == src) return f;
  }
  if (nflows == MAX_FLOWS) {
    int oldest = 0;
    for (int i = 1; i < nflows; i++) if (flows[i].last < flows[oldest].last) oldest = i;
    drop_flow(oldest);
  }
  int s = socket(AF_INET, SOCK_DGRAM, 0);
  if (s < 0) return NULL;
  struct sockaddr_in a = {.sin_len = sizeof a, .sin_family = AF_INET};
  int ok = 0;
  for (int t = 0; t < PORT_N && !ok; t++) {
    a.sin_port = htons((uint16_t)(PORT_LO + nextport++ % PORT_N));
    ok = bind(s, (void *)&a, sizeof a) == 0;
  }
  a.sin_addr.s_addr = dst;
  a.sin_port = dport;
  // connect(): the kernel then only delivers replies from this very server
  if (!ok || connect(s, (void *)&a, sizeof a) || fcntl(s, F_SETFL, O_NONBLOCK)) {
    close(s);
    return NULL;
  }
  int size = 1 << 20;
  setsockopt(s, SOL_SOCKET, SO_RCVBUF, &size, sizeof size);
  setsockopt(s, SOL_SOCKET, SO_SNDBUF, &size, sizeof size);
  send(s, "\x00", 1, 0);
  send(s, "\x01", 1, 0);
  struct flow *f = &flows[nflows++];
  *f = (struct flow){.fd = s, .src = src, .dst = dst, .sport = sport, .dport = dport,
                     .ready = now() + DELAY_MS};
  return f;
}

static void from_app(const unsigned char *b, size_t n) {
  struct ip ip;
  struct udphdr udp;
  if (n < HDR) return;
  b += 4; n -= 4;
  memcpy(&ip, b, sizeof ip);
  size_t hl = (size_t)ip.ip_hl * 4;
  if (ip.ip_v != 4 || ip.ip_p != IPPROTO_UDP || hl < sizeof ip || n < hl + sizeof udp) return;
  if (ntohs(ip.ip_off) & (IP_MF | IP_OFFMASK)) return;
  memcpy(&udp, b + hl, sizeof udp);
  size_t ulen = ntohs(udp.uh_ulen);
  if (ulen < sizeof udp || ulen > n - hl) return;
  const unsigned char *data = b + hl + sizeof udp;
  size_t len = ulen - sizeof udp;

  struct flow *f = get_flow(ip.ip_src.s_addr, udp.uh_sport, ip.ip_dst.s_addr, udp.uh_dport);
  if (!f) return;
  f->last = now();
  if (f->open) { send(f->fd, data, len, 0); return; }
  if (f->queued >= MAX_QUEUE) return;
  struct pkt *q = malloc(sizeof *q + len);
  if (!q) return;
  q->next = NULL;
  q->len = len;
  memcpy(q->data, data, len);
  if (f->tail) f->tail->next = q; else f->head = q;
  f->tail = q;
  f->queued++;
}

static void to_app(struct flow *f, unsigned char *b, size_t n) {   // payload is at b + HDR
  struct ip ip = {.ip_v = 4, .ip_hl = 5, .ip_ttl = 64, .ip_p = IPPROTO_UDP};
  struct udphdr udp = {.uh_sport = f->dport, .uh_dport = f->sport};
  uint32_t family = htonl(AF_INET);
  ip.ip_len = htons((uint16_t)(28 + n));
  ip.ip_src.s_addr = f->dst;
  ip.ip_dst.s_addr = f->src;
  udp.uh_ulen = htons((uint16_t)(8 + n));
  memcpy(b + 24, &udp, sizeof udp);
  uint16_t c = (uint16_t)~sum(b + 24, 8 + n, sum(&ip.ip_src, 8, IPPROTO_UDP + 8 + (uint32_t)n));
  udp.uh_sum = htons(c ? c : 0xffff);
  ip.ip_sum = htons((uint16_t)~sum(&ip, sizeof ip, 0));
  // macOS raw sockets take ip_len in host byte order and fill in the checksum
  if (raw >= 0) ip.ip_len = (uint16_t)(28 + n);
  memcpy(b, &family, 4);
  memcpy(b + 4, &ip, sizeof ip);
  memcpy(b + 24, &udp, sizeof udp);
  f->last = now();
  if (raw < 0) { send(tun, b, HDR + n, 0); return; }
  struct sockaddr_in a = {.sin_len = sizeof a, .sin_family = AF_INET, .sin_addr = ip.ip_dst};
  sendto(raw, b + 4, 28 + n, 0, (void *)&a, sizeof a);
}

// Runs until the tunnel closes or the other end of `parent` (if >= 0) goes away.
static void relay(int parent) {
  static unsigned char b[BUFSZ];
  static struct pollfd p[MAX_FLOWS + 2];
  if (fcntl(tun, F_SETFL, O_NONBLOCK)) die("fcntl");
  for (;;) {
    uint64_t t = now();
    int wait = 5000;
    for (int i = nflows - 1; i >= 0; i--) {
      struct flow *f = &flows[i];
      if (!f->open && t >= f->ready) {
        flush_queue(f, 1);
        f->open = 1;
      }
      if (!f->open) {
        if ((int)(f->ready - t) < wait) wait = (int)(f->ready - t);
      } else if (t > f->last && t - f->last > IDLE_MS) {
        drop_flow(i);
      }
    }
    int n = nflows;
    p[0] = (struct pollfd){.fd = tun, .events = POLLIN};
    p[1] = (struct pollfd){.fd = parent, .events = POLLIN};   // poll() skips fd -1
    for (int i = 0; i < n; i++) p[i + 2] = (struct pollfd){.fd = flows[i].fd, .events = POLLIN};
    if (poll(p, (nfds_t)n + 2, wait) < 0) {
      if (errno == EINTR) continue;
      die("poll");
    }
    if (p[1].revents) return;
    for (int i = 0; i < n; i++)          // before from_app(), which may reorder flows
      if (p[i + 2].revents)
        for (int k = 0; k < 64; k++) {
          ssize_t r = recv(flows[i].fd, b + HDR, BUFSZ - 2 * HDR, 0);
          if (r < 0) break;
          to_app(&flows[i], b, (size_t)r);
        }
    if (p[0].revents & (POLLHUP | POLLNVAL | POLLERR)) return;
    if (p[0].revents)
      for (int k = 0; k < 64; k++) {
        ssize_t r = read(tun, b, sizeof b);
        if (r <= 0) break;
        from_app(b, (size_t)r);
      }
  }
}

static void set_limit(int what, rlim_t n) {
  struct rlimit r = {n, n};
  if (setrlimit(what, &r)) die("setrlimit");
}

static void drop_privileges(void) {
  struct passwd *pw = getpwnam("nobody");
  if (!pw || pw->pw_uid == 0 || pw->pw_gid == 0) {
    fprintf(stderr, "no usable 'nobody' account\n");
    exit(1);
  }
  uid_t uid = pw->pw_uid;
  gid_t gid = pw->pw_gid;
  set_limit(RLIMIT_NOFILE, MAX_FLOWS + 32);
  set_limit(RLIMIT_CORE, 0);
  if (chroot("/var/empty") || chdir("/")) die("chroot");
  if (setgroups(1, &gid) || setgid(gid) || setuid(uid)) die("drop privileges");
  if (setuid(0) == 0 || seteuid(0) == 0 || getuid() != uid || geteuid() != uid ||
      getgid() != gid || getegid() != gid) {
    fprintf(stderr, "privileges were not dropped\n");
    exit(1);
  }
  set_limit(RLIMIT_NPROC, 0);
}

// --------------------------------------------------------------- setup (parent)

// Runs a system tool by absolute path, without a shell and with a fixed
// environment. `in` is fed to stdin; what it writes to `capfd` lands in `out`.
static int run(char *const argv[], const char *in, int capfd, char *out, size_t outsz) {
  int pi[2], po[2];
  if (pipe(pi) || pipe(po)) die("pipe");
  posix_spawn_file_actions_t fa;
  posix_spawnattr_t at;
  sigset_t none;
  sigemptyset(&none);
  posix_spawn_file_actions_init(&fa);
  posix_spawn_file_actions_adddup2(&fa, pi[0], 0);
  posix_spawn_file_actions_addopen(&fa, 1, "/dev/null", O_WRONLY, 0);
  if (capfd != 2) posix_spawn_file_actions_adddup2(&fa, 2, 2);
  posix_spawn_file_actions_adddup2(&fa, po[1], capfd);
  posix_spawnattr_init(&at);
  posix_spawnattr_setsigmask(&at, &none);
  posix_spawnattr_setpgroup(&at, 0);   // Ctrl+C must not interrupt the cleanup
  posix_spawnattr_setflags(&at, POSIX_SPAWN_SETSIGMASK | POSIX_SPAWN_SETPGROUP |
                                POSIX_SPAWN_CLOEXEC_DEFAULT);
  char *env[] = {"PATH=/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL=C", NULL};
  pid_t pid;
  int err = posix_spawn(&pid, argv[0], &fa, &at, argv, env);
  posix_spawn_file_actions_destroy(&fa);
  posix_spawnattr_destroy(&at);
  close(pi[0]);
  close(po[1]);
  if (!err && in) {                    // our input is far smaller than a pipe buffer
    size_t len = strlen(in);
    if (write(pi[1], in, len) != (ssize_t)len) err = EIO;
  }
  close(pi[1]);
  size_t used = 0;
  char tmp[4096];
  ssize_t r;
  while ((r = read(po[0], tmp, sizeof tmp)) > 0 || (r < 0 && errno == EINTR))
    for (ssize_t i = 0; i < r; i++)
      if (outsz && used < outsz - 1) out[used++] = tmp[i];
  if (outsz) out[used] = 0;
  close(po[0]);
  if (err) { fprintf(stderr, "%s: %s\n", argv[0], strerror(err)); return -1; }
  int st;
  while (waitpid(pid, &st, 0) < 0) if (errno != EINTR) return -1;
  return WIFEXITED(st) ? WEXITSTATUS(st) : -1;
}
#define ARGS(...) ((char *const[]){__VA_ARGS__, NULL})
#define PFCTL "/sbin/pfctl"

static char pf_token[32];

static void pf_down(void) {
  run(ARGS(PFCTL, "-q", "-a", ANCHOR, "-F", "all"), NULL, 1, NULL, 0);
  // Give back only our own reference: pf stays on if something else uses it.
  if (pf_token[0]) run(ARGS(PFCTL, "-q", "-X", pf_token), NULL, 1, NULL, 0);
  pf_token[0] = 0;
}

static int pf_up(const char *ifname) {
  static char out[65536];
  char rules[1024];
  if (run(ARGS(PFCTL, "-q", "-s", "rules"), NULL, 1, out, sizeof out)) return -1;
  if (!out[strspn(out, " \n")]) {      // nothing loaded at all: load Apple's default
    if (run(ARGS(PFCTL, "-q", "-f", "/etc/pf.conf"), NULL, 1, NULL, 0)) return -1;
    if (run(ARGS(PFCTL, "-q", "-s", "rules"), NULL, 1, out, sizeof out)) return -1;
  }
  if (!strstr(out, "\nanchor \"com.apple/*\"") && strncmp(out, "anchor \"com.apple/*\"", 20)) {
    fprintf(stderr, "Your pf rules do not contain macOS's default anchor \"com.apple/*\".\n"
                    "Not touching a custom firewall setup.\n");
    return -1;
  }
  int n = snprintf(rules, sizeof rules,
    "table <discord> const { 104.29.128.0/17, 66.22.192.0/18, 34.0.0.0/16 }\n"
    "pass out quick on %s all no state\n"
    "pass out quick inet proto udp from any port %d:%d to any no state\n"
    "pass out quick route-to (%s %s) inet proto udp from any to any port 19294:19344\n"
    "pass out quick route-to (%s %s) inet proto udp from any to <discord> port 50000:65535\n",
    ifname, PORT_LO, PORT_LO + PORT_N - 1, ifname, TUN_PEER, ifname, TUN_PEER);
  if (n < 0 || (size_t)n >= sizeof rules) return -1;
  if (run(ARGS(PFCTL, "-q", "-a", ANCHOR, "-f", "-"), rules, 1, NULL, 0)) return -1;
  if (run(ARGS(PFCTL, "-E"), NULL, 2, out, sizeof out)) { fputs(out, stderr); return -1; }
  char *t = strstr(out, "Token : ");
  if (t) {
    t += 8;
    size_t len = strspn(t, "0123456789");
    if (len && len < sizeof pf_token) { memcpy(pf_token, t, len); pf_token[len] = 0; }
  }
  return 0;
}

static void open_tun(char *name, socklen_t len) {
  struct ctl_info ci = {0};
  strlcpy(ci.ctl_name, UTUN_CONTROL_NAME, sizeof ci.ctl_name);
  if ((tun = socket(PF_SYSTEM, SOCK_DGRAM, SYSPROTO_CONTROL)) < 0) die("utun socket");
  if (ioctl(tun, CTLIOCGINFO, &ci)) die("utun lookup");
  struct sockaddr_ctl sc = {.sc_len = sizeof sc, .sc_family = AF_SYSTEM,
                            .ss_sysaddr = AF_SYS_CONTROL, .sc_id = ci.ctl_id};
  if (connect(tun, (void *)&sc, sizeof sc)) die("utun connect");
  if (getsockopt(tun, SYSPROTO_CONTROL, UTUN_OPT_IFNAME, name, &len)) die("utun name");
  if ((raw = socket(AF_INET, SOCK_RAW, IPPROTO_RAW)) < 0) die("raw socket");
  int on = 1, size = 1 << 20;
  if (setsockopt(raw, IPPROTO_IP, IP_HDRINCL, &on, sizeof on)) die("IP_HDRINCL");
  setsockopt(raw, SOL_SOCKET, SO_SNDBUF, &size, sizeof size);
}

int main(int argc, char **argv) {
  if (argc == 3 && !strcmp(argv[1], "--fd")) {
    if (geteuid() == 0 || getuid() == 0) { fprintf(stderr, "--fd is a test mode, not for root\n"); return 2; }
    tun = atoi(argv[2]);
    relay(-1);
    return 0;
  }
  if (argc != 1) { fprintf(stderr, "usage: sudo %s\n", argv[0]); return 2; }
  if (geteuid() != 0) { fprintf(stderr, "Needs root, run it with sudo.\n"); return 1; }
  // Guarantee fds 0-2 exist so no later descriptor can end up as stdout/stderr.
  for (int fd = 0; fd < 3; fd++)
    if (fcntl(fd, F_GETFD) < 0 && open("/dev/null", O_RDWR) != fd) return 1;
  umask(077);
  if (chdir("/")) die("chdir");

  int lock = open(LOCKFILE, O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0600);
  if (lock < 0) die(LOCKFILE);
  if (flock(lock, LOCK_EX | LOCK_NB)) { fprintf(stderr, "Already running.\n"); return 1; }

  sigset_t set;
  sigemptyset(&set);
  int sigs[] = {SIGINT, SIGTERM, SIGHUP, SIGQUIT, SIGTSTP, SIGCHLD};
  for (size_t i = 0; i < sizeof sigs / sizeof *sigs; i++) sigaddset(&set, sigs[i]);
  signal(SIGPIPE, SIG_IGN);

  char ifname[32] = "";
  open_tun(ifname, sizeof ifname);
  if (run(ARGS("/sbin/ifconfig", ifname, "inet", TUN_LOCAL, TUN_PEER, "mtu", "1500", "up"),
          NULL, 1, NULL, 0)) return 1;

  int alive[2], ready[2];              // alive: child exits when the parent is gone
  if (pipe(alive) || pipe(ready)) die("pipe");
  sigprocmask(SIG_BLOCK, &set, NULL);
  pid_t child = fork();
  if (child < 0) die("fork");
  if (child == 0) {
    close(alive[1]);
    close(ready[0]);
    close(lock);
    drop_privileges();
    if (write(ready[1], "", 1) != 1) _exit(1);
    close(ready[1]);
    relay(alive[0]);                   // signals stay blocked: only the parent stops us
    _exit(0);
  }
  close(alive[0]);
  close(ready[1]);
  close(tun);
  close(raw);
  char c;
  int rc = 1, sig = 0, st;
  if (read(ready[0], &c, 1) == 1) {    // no traffic is redirected before this point
    if (pf_up(ifname) == 0) {
      printf("READY (%s). Now open Discord and join a voice channel.\n"
             "Keep this running; press Ctrl+C to stop.\n", ifname);
      fflush(stdout);
      do sigwait(&set, &sig);
      while (sig == SIGTSTP || (sig == SIGCHLD && waitpid(child, &st, WNOHANG) == 0));
      if (sig == SIGCHLD) fprintf(stderr, "The relay stopped unexpectedly.\n");
      else rc = 0;
    } else {
      fprintf(stderr, "Could not set up the pf rules.\n");
    }
    pf_down();
  }
  close(alive[1]);
  if (sig != SIGCHLD) waitpid(child, &st, 0);
  printf("Stopped, network rules removed.\n");
  return rc;
}
