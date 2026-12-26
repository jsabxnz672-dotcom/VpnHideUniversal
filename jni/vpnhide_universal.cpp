#include <jni.h>
#include <android/log.h>
#include <shadowhook.h>
#include <zygisk.hpp>

#include <cstring>
#include <cstdio>
#include <cstdlib>
#include <cstdarg>
#include <cstdint>
#include <cerrno>
#include <fcntl.h>
#include <unistd.h>
#include <dirent.h>
#include <dlfcn.h>
#include <atomic>
#include <mutex>
#include <string>
#include <vector>
#include <sys/stat.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <net/if.h>
#include <ifaddrs.h>
#include <arpa/inet.h>
#include <linux/if_tun.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <linux/memfd.h>

#ifndef SO_BINDTOIFINDEX
#define SO_BINDTOIFINDEX 62
#endif

#define TAG "VpnHideUniv"
#define LOGI(...) __android_log_print(ANDROID_LOG_INFO, TAG, __VA_ARGS__)

// ---------------- Recursion Guard ----------------
static __thread int g_hook_depth = 0;
struct HookGuard {
    bool active;
    HookGuard() : active(g_hook_depth == 0) { if (active) g_hook_depth++; }
    ~HookGuard() { if (active) g_hook_depth--; }
};

// Lock-free netlink FD tracker
static constexpr int MAX_FD_TRACK = 65536;
static std::atomic<uint8_t> g_fd_is_netlink[MAX_FD_TRACK];

static std::mutex g_mtx;
static std::vector<int> g_vpn_ifindexes;
static std::vector<DIR*> g_sysnet_dirs;
static std::vector<std::string> g_exclude_prefixes;

static bool is_vpn_iface(const char* name) {
    if (!name || !*name) return false;
    return (strncmp(name, "tun", 3) == 0 ||
            strncmp(name, "ppp", 3) == 0 ||
            strncmp(name, "vpn", 3) == 0 ||
            strncmp(name, "wg", 2) == 0 ||
            strncmp(name, "tap", 3) == 0 ||
            strncmp(name, "ipsec", 5) == 0 ||
            strncmp(name, "utun", 4) == 0);
}

static bool is_vpn_path(const char* path) {
    if (!path) return false;
    return (strstr(path, "/sys/class/net/tun") != nullptr ||
            strstr(path, "/sys/class/net/ppp") != nullptr ||
            strstr(path, "/sys/class/net/vpn") != nullptr ||
            strstr(path, "/sys/class/net/wg") != nullptr ||
            strstr(path, "/sys/class/net/tap") != nullptr);
}

static bool is_proc_net_filterable(const char* path) {
    if (!path) return false;
    return (strcmp(path, "/proc/net/route") == 0 ||
            strcmp(path, "/proc/net/dev") == 0 ||
            strcmp(path, "/proc/net/if_inet6") == 0 ||
            strcmp(path, "/proc/net/arp") == 0 ||
            strcmp(path, "/proc/net/ipv6_route") == 0 ||
            strcmp(path, "/proc/net/igmp") == 0 ||
            strcmp(path, "/proc/net/fib_trie") == 0);
}

// ---------------- File filtering (memfd) ----------------
static bool line_has_vpn_iface(const char* line, size_t len) {
    const char* p = line;
    const char* end = line + len;
    while (p < end) {
        while (p < end && (*p == ' ' || *p == '\t' || *p == ':' || *p == '|' || *p == '-' || *p == '+')) p++;
        const char* tok = p;
        while (p < end && *p != ' ' && *p != '\t' && *p != '\n' && *p != ':' && *p != '\r' && *p != '/') p++;
        size_t tlen = (size_t)(p - tok);
        if (tlen >= 2 && tlen < IFNAMSIZ) {
            char buf[IFNAMSIZ];
            memcpy(buf, tok, tlen);
            buf[tlen] = 0;
            if (is_vpn_iface(buf)) return true;
        }
        if (p == tok) p++;
    }
    return false;
}

static int create_memfd(const char* name) {
#ifdef __NR_memfd_create
    int fd = (int)syscall(__NR_memfd_create, name, MFD_CLOEXEC);
    if (fd >= 0) return fd;
#endif
    return -1;
}

static int filter_file_to_memfd(const char* path) {
    int real_fd = (int)syscall(__NR_openat, AT_FDCWD, path, O_RDONLY | O_CLOEXEC, 0);
    if (real_fd < 0) return -1;

    std::string content;
    char buf[8192];
    size_t total = 0;
    while (true) {
        ssize_t n = read(real_fd, buf, sizeof(buf));
        if (n <= 0) break;
        content.append(buf, (size_t)n);
        total += (size_t)n;
        if (total > 1024 * 1024) break;
    }
    close(real_fd);

    std::string out;
    out.reserve(content.size());
    const char* p = content.c_str();
    const char* end = p + content.size();
    while (p < end) {
        const char* nl = (const char*)memchr(p, '\n', (size_t)(end - p));
        size_t len = nl ? (size_t)(nl - p + 1) : (size_t)(end - p);
        if (!line_has_vpn_iface(p, len)) out.append(p, len);
        p += len;
    }

    int mfd = create_memfd("vpnhide");
    if (mfd < 0) return -1;
    const char* w = out.c_str();
    size_t left = out.size();
    while (left > 0) {
        ssize_t wn = write(mfd, w, left);
        if (wn <= 0) break;
        w += wn;
        left -= (size_t)wn;
    }
    lseek(mfd, 0, SEEK_SET);
    return mfd;
}

// ---------------- Hooks prototypes ----------------
static int (*orig_getifaddrs)(struct ifaddrs**) = nullptr;
static unsigned int (*orig_if_nametoindex)(const char*) = nullptr;
static char* (*orig_if_indextoname)(unsigned int, char*) = nullptr;
static struct if_nameindex* (*orig_if_nameindex)(void) = nullptr;
static void (*orig_if_freenameindex)(struct if_nameindex*) = nullptr;
static int (*orig_ioctl)(int, unsigned long, void*) = nullptr;
static int (*orig_setsockopt)(int, int, int, const void*, socklen_t) = nullptr;
static int (*orig_openat)(int, const char*, int, ...) = nullptr;
static int (*orig_open)(const char*, int, ...) = nullptr;
static FILE* (*orig_fopen)(const char*, const char*) = nullptr;
static FILE* (*orig_fopen64)(const char*, const char*) = nullptr;
static int (*orig_stat)(const char*, struct stat*) = nullptr;
static int (*orig_lstat)(const char*, struct stat*) = nullptr;
static int (*orig_fstatat)(int, const char*, struct stat*, int) = nullptr;
static int (*orig_access)(const char*, int) = nullptr;
static int (*orig_faccessat)(int, const char*, int, int) = nullptr;
static DIR* (*orig_opendir)(const char*) = nullptr;
static struct dirent* (*orig_readdir)(DIR*) = nullptr;
static int (*orig_closedir)(DIR*) = nullptr;
static int (*orig_socket)(int, int, int) = nullptr;
static int (*orig_close)(int) = nullptr;
static ssize_t (*orig_recvmsg)(int, struct msghdr*, int) = nullptr;
static ssize_t (*orig_recv)(int, void*, size_t, int) = nullptr;
static ssize_t (*orig_recvfrom)(int, void*, size_t, int, struct sockaddr*, socklen_t*) = nullptr;

// ---------------- Hook 1: getifaddrs ----------------
static int hook_getifaddrs(struct ifaddrs** ifap) {
    HookGuard guard;
    if (!guard.active || !orig_getifaddrs) return orig_getifaddrs ? orig_getifaddrs(ifap) : -1;
    int ret = orig_getifaddrs(ifap);
    if (ret != 0 || !ifap || !*ifap) return ret;

    struct ifaddrs* cur = *ifap;
    struct ifaddrs* prev = nullptr;
    while (cur) {
        struct ifaddrs* next = cur->ifa_next;
        if (cur->ifa_name && is_vpn_iface(cur->ifa_name)) {
            if (prev) prev->ifa_next = next;
            else *ifap = next;
        } else {
            prev = cur;
        }
        cur = next;
    }
    return ret;
}

// ---------------- Hook 2: if_nametoindex / if_indextoname / if_nameindex ----------------
static unsigned int hook_if_nametoindex(const char* ifname) {
    HookGuard guard;
    if (is_vpn_iface(ifname)) return 0;
    return orig_if_nametoindex ? orig_if_nametoindex(ifname) : 0;
}

static char* hook_if_indextoname(unsigned int idx, char* name) {
    HookGuard guard;
    if (!guard.active || !orig_if_indextoname) return orig_if_indextoname ? orig_if_indextoname(idx, name) : nullptr;
    char* res = orig_if_indextoname(idx, name);
    if (res && is_vpn_iface(res)) { errno = ENXIO; return nullptr; }
    return res;
}

static struct if_nameindex* hook_if_nameindex(void) {
    HookGuard guard;
    if (!orig_if_nameindex || !orig_if_freenameindex) return nullptr;
    struct if_nameindex* arr = orig_if_nameindex();
    if (!arr) return arr;
    int count = 0;
    while (arr[count].if_index || arr[count].if_name) count++;

    struct if_nameindex* out = (struct if_nameindex*)calloc((size_t)count + 1, sizeof(struct if_nameindex));
    if (!out) { orig_if_freenameindex(arr); return nullptr; }
    int w = 0;
    for (int i = 0; i < count; i++) {
        if (arr[i].if_name && !is_vpn_iface(arr[i].if_name)) {
            out[w].if_index = arr[i].if_index;
            out[w].if_name = strdup(arr[i].if_name);
            w++;
        }
    }
    out[w].if_index = 0;
    out[w].if_name = nullptr;
    orig_if_freenameindex(arr);
    return out;
}

static void hook_if_freenameindex(struct if_nameindex* ptr) {
    HookGuard guard;
    if (!ptr) return;
    if (!guard.active || !orig_if_freenameindex) {
        if (orig_if_freenameindex) { orig_if_freenameindex(ptr); return; }
    }
    int i = 0;
    while (ptr[i].if_index || ptr[i].if_name) {
        if (ptr[i].if_name) free((void*)ptr[i].if_name);
        i++;
    }
    free(ptr);
}

// ---------------- Hook 3: ioctl ----------------
static int hook_ioctl(int fd, unsigned long req, void* arg) {
    HookGuard guard;
    if (!guard.active || !orig_ioctl) return orig_ioctl ? orig_ioctl(fd, req, arg) : -1;

    if (req == SIOCGIFFLAGS && arg) {
        struct ifreq* ifr = (struct ifreq*)arg;
        if (is_vpn_iface(ifr->ifr_name)) { errno = ENODEV; return -1; }
    }
    if (req == SIOCGIFINDEX && arg) {
        struct ifreq* ifr = (struct ifreq*)arg;
        if (is_vpn_iface(ifr->ifr_name)) { errno = ENODEV; return -1; }
    }
    if (req == SIOCGIFNAME && arg) {
        int r = orig_ioctl(fd, req, arg);
        if (r == 0 && is_vpn_iface(((struct ifreq*)arg)->ifr_name)) {
            errno = ENODEV; return -1;
        }
        return r;
    }
    if (req == SIOCGIFCONF && arg) {
        int r = orig_ioctl(fd, req, arg);
        if (r != 0) return r;
        struct ifconf* ifc = (struct ifconf*)arg;
        if (!ifc->ifc_req || ifc->ifc_len <= 0) return r;
        char* base = (char*)ifc->ifc_req;
        int count = ifc->ifc_len / (int)sizeof(struct ifreq);
        int out = 0;
        for (int i = 0; i < count; i++) {
            struct ifreq* cur = (struct ifreq*)(base + (size_t)i * sizeof(struct ifreq));
            if (!is_vpn_iface(cur->ifr_name)) {
                if (out != i) {
                    struct ifreq* dst = (struct ifreq*)(base + (size_t)out * sizeof(struct ifreq));
                    memcpy(dst, cur, sizeof(struct ifreq));
                }
                out++;
            }
        }
        ifc->ifc_len = out * (int)sizeof(struct ifreq);
        return r;
    }
    if (req == TUNSETIFF) { errno = EPERM; return -1; }
    return orig_ioctl(fd, req, arg);
}

// ---------------- Hook 4: setsockopt ----------------
static int hook_setsockopt(int fd, int level, int optname, const void* optval, socklen_t optlen) {
    HookGuard guard;
    if (!guard.active || !orig_setsockopt) return orig_setsockopt ? orig_setsockopt(fd, level, optname, optval, optlen) : -1;
    if ((optname == SO_BINDTODEVICE || optname == SO_BINDTOIFINDEX) && optval) {
        if (optlen > 0 && optlen <= IFNAMSIZ) {
            char name[IFNAMSIZ];
            memcpy(name, optval, optlen);
            name[IFNAMSIZ - 1] = 0;
            if (is_vpn_iface(name)) { errno = ENODEV; return -1; }
        }
    }
    return orig_setsockopt(fd, level, optname, optval, optlen);
}

// ---------------- Hook 5: open / openat / fopen ----------------
static int hook_openat(int dirfd, const char* path, int flags, ...) {
    HookGuard guard;
    mode_t mode = 0;
    if (flags & O_CREAT) {
        va_list ap; va_start(ap, flags); mode = (mode_t)va_arg(ap, int); va_end(ap);
    }
    if (!guard.active || !orig_openat) return orig_openat ? orig_openat(dirfd, path, flags, mode) : -1;
    if (path) {
        if (is_vpn_path(path)) { errno = ENOENT; return -1; }
        if (is_proc_net_filterable(path)) {
            int mfd = filter_file_to_memfd(path);
            if (mfd >= 0) return mfd;
        }
    }
    return orig_openat(dirfd, path, flags, mode);
}

static int hook_open(const char* path, int flags, ...) {
    HookGuard guard;
    mode_t mode = 0;
    if (flags & O_CREAT) {
        va_list ap; va_start(ap, flags); mode = (mode_t)va_arg(ap, int); va_end(ap);
    }
    if (!guard.active || !orig_open) return orig_open ? orig_open(path, flags, mode) : -1;
    if (path) {
        if (is_vpn_path(path)) { errno = ENOENT; return -1; }
        if (is_proc_net_filterable(path)) {
            int mfd = filter_file_to_memfd(path);
            if (mfd >= 0) return mfd;
        }
    }
    return orig_open(path, flags, mode);
}

static FILE* hook_fopen(const char* path, const char* mode) {
    HookGuard guard;
    if (!guard.active || !orig_fopen) return orig_fopen ? orig_fopen(path, mode) : nullptr;
    if (path) {
        if (is_vpn_path(path)) { errno = ENOENT; return nullptr; }
        if (is_proc_net_filterable(path)) {
            int mfd = filter_file_to_memfd(path);
            if (mfd >= 0) {
                FILE* f = fdopen(mfd, "r");
                if (f) return f;
                close(mfd);
            }
        }
    }
    return orig_fopen(path, mode);
}

static FILE* hook_fopen64(const char* path, const char* mode) {
    return hook_fopen(path, mode);
}

// ---------------- Hook 6: stat / lstat / fstatat / access ----------------
static int hook_stat(const char* path, struct stat* st) {
    HookGuard guard;
    if (path && is_vpn_path(path)) { errno = ENOENT; return -1; }
    return orig_stat ? orig_stat(path, st) : -1;
}
static int hook_lstat(const char* path, struct stat* st) {
    HookGuard guard;
    if (path && is_vpn_path(path)) { errno = ENOENT; return -1; }
    return orig_lstat ? orig_lstat(path, st) : -1;
}
static int hook_fstatat(int dirfd, const char* path, struct stat* st, int flags) {
    HookGuard guard;
    if (path && is_vpn_path(path)) { errno = ENOENT; return -1; }
    return orig_fstatat ? orig_fstatat(dirfd, path, st, flags) : -1;
}
static int hook_access(const char* path, int mode) {
    HookGuard guard;
    if (path && is_vpn_path(path)) { errno = ENOENT; return -1; }
    return orig_access ? orig_access(path, mode) : -1;
}
static int hook_faccessat(int dirfd, const char* path, int mode, int flags) {
    HookGuard guard;
    if (path && is_vpn_path(path)) { errno = ENOENT; return -1; }
    return orig_faccessat ? orig_faccessat(dirfd, path, mode, flags) : -1;
}

// ---------------- Hook 7: opendir / readdir / closedir ----------------
static DIR* hook_opendir(const char* name) {
    HookGuard guard;
    if (!orig_opendir) return nullptr;
    DIR* d = orig_opendir(name);
    if (d && name && strcmp(name, "/sys/class/net") == 0) {
        std::lock_guard<std::mutex> lk(g_mtx);
        g_sysnet_dirs.push_back(d);
    }
    return d;
}

static struct dirent* hook_readdir(DIR* dirp) {
    HookGuard guard;
    if (!orig_readdir) return nullptr;
    bool is_sysnet = false;
    {
        std::lock_guard<std::mutex> lk(g_mtx);
        for (DIR* d : g_sysnet_dirs) {
            if (d == dirp) { is_sysnet = true; break; }
        }
    }
    if (!guard.active || !is_sysnet) return orig_readdir(dirp);

    struct dirent* ent;
    while ((ent = orig_readdir(dirp)) != nullptr) {
        if (!is_vpn_iface(ent->d_name)) return ent;
    }
    return nullptr;
}

static int hook_closedir(DIR* dirp) {
    HookGuard guard;
    if (!orig_closedir) return -1;
    {
        std::lock_guard<std::mutex> lk(g_mtx);
        for (size_t i = 0; i < g_sysnet_dirs.size(); i++) {
            if (g_sysnet_dirs[i] == dirp) {
                g_sysnet_dirs.erase(g_sysnet_dirs.begin() + i);
                break;
            }
        }
    }
    return orig_closedir(dirp);
}

// ---------------- Hook 8: socket / close / netlink recv ----------------
static int hook_socket(int domain, int type, int protocol) {
    HookGuard guard;
    if (!orig_socket) return -1;
    int fd = orig_socket(domain, type, protocol);
    if (fd >= 0 && fd < MAX_FD_TRACK) {
        if (domain == AF_NETLINK && (protocol == NETLINK_ROUTE || protocol == 0)) {
            g_fd_is_netlink[fd].store(1, std::memory_order_relaxed);
        } else {
            g_fd_is_netlink[fd].store(0, std::memory_order_relaxed);
        }
    }
    return fd;
}

static int hook_close(int fd) {
    HookGuard guard;
    if (fd >= 0 && fd < MAX_FD_TRACK) {
        g_fd_is_netlink[fd].store(0, std::memory_order_relaxed);
    }
    return orig_close ? orig_close(fd) : -1;
}

static bool is_vpn_index(int idx) {
    if (idx <= 0) return false;
    std::lock_guard<std::mutex> lk(g_mtx);
    for (int v : g_vpn_ifindexes) if (v == idx) return true;
    return false;
}

static bool parse_ifname_attr(struct rtattr* rta, int len, char* out) {
    for (; RTA_OK(rta, len); rta = RTA_NEXT(rta, len)) {
        if (rta->rta_type == IFLA_IFNAME) {
            strncpy(out, (char*)RTA_DATA(rta), IFNAMSIZ - 1);
            out[IFNAMSIZ - 1] = 0;
            return true;
        }
    }
    return false;
}

static bool parse_label_attr(struct rtattr* rta, int len, char* out) {
    for (; RTA_OK(rta, len); rta = RTA_NEXT(rta, len)) {
        if (rta->rta_type == IFA_LABEL) {
            strncpy(out, (char*)RTA_DATA(rta), IFNAMSIZ - 1);
            out[IFNAMSIZ - 1] = 0;
            return true;
        }
    }
    return false;
}

static bool parse_route_oif(struct rtattr* rta, int len) {
    for (; RTA_OK(rta, len); rta = RTA_NEXT(rta, len)) {
        if (rta->rta_type == RTA_OIF || rta->rta_type == RTA_IIF) {
            if (RTA_PAYLOAD(rta) >= sizeof(int)) {
                int idx = *(int*)RTA_DATA(rta);
                if (is_vpn_index(idx)) return true;
            }
        }
    }
    return false;
}

static size_t filter_netlink_buffer(void* buf, size_t n) {
    size_t offset = 0, write_off = 0;
    uint8_t* bytes = (uint8_t*)buf;

    while (offset + sizeof(struct nlmsghdr) <= n) {
        struct nlmsghdr* nh = (struct nlmsghdr*)(bytes + offset);
        if (nh->nlmsg_len < sizeof(struct nlmsghdr) || offset + nh->nlmsg_len > n) break;

        bool drop = false;

        if (nh->nlmsg_type == RTM_NEWLINK || nh->nlmsg_type == RTM_DELLINK) {
            if (nh->nlmsg_len >= NLMSG_LENGTH(sizeof(struct ifinfomsg))) {
                auto* ifi = (struct ifinfomsg*)NLMSG_DATA(nh);
                char name[IFNAMSIZ] = {0};
                int attr_len = (int)(nh->nlmsg_len - NLMSG_LENGTH(sizeof(struct ifinfomsg)));
                auto* rta = (struct rtattr*)((char*)ifi + NLMSG_ALIGN(sizeof(struct ifinfomsg)));
                bool found = parse_ifname_attr(rta, attr_len, name);
                if (found && name[0]) {
                    if (is_vpn_iface(name)) {
                        drop = true;
                        if (nh->nlmsg_type == RTM_NEWLINK) {
                            std::lock_guard<std::mutex> lk(g_mtx);
                            g_vpn_ifindexes.push_back(ifi->ifi_index);
                        }
                    } else {
                        std::lock_guard<std::mutex> lk(g_mtx);
                        for (size_t i = 0; i < g_vpn_ifindexes.size(); i++) {
                            if (g_vpn_ifindexes[i] == ifi->ifi_index) {
                                g_vpn_ifindexes.erase(g_vpn_ifindexes.begin() + i);
                                break;
                            }
                        }
                    }
                } else {
                    if (is_vpn_index(ifi->ifi_index)) drop = true;
                }
            }
        } else if (nh->nlmsg_type == RTM_NEWADDR || nh->nlmsg_type == RTM_DELADDR) {
            if (nh->nlmsg_len >= NLMSG_LENGTH(sizeof(struct ifaddrmsg))) {
                auto* ifa = (struct ifaddrmsg*)NLMSG_DATA(nh);
                if (is_vpn_index((int)ifa->ifa_index)) {
                    drop = true;
                } else {
                    char label[IFNAMSIZ] = {0};
                    int attr_len = (int)(nh->nlmsg_len - NLMSG_LENGTH(sizeof(struct ifaddrmsg)));
                    auto* rta = (struct rtattr*)((char*)ifa + NLMSG_ALIGN(sizeof(struct ifaddrmsg)));
                    if (parse_label_attr(rta, attr_len, label) && is_vpn_iface(label)) drop = true;
                }
            }
        } else if (nh->nlmsg_type == RTM_NEWROUTE || nh->nlmsg_type == RTM_DELROUTE) {
            if (nh->nlmsg_len >= NLMSG_LENGTH(sizeof(struct rtmsg))) {
                auto* rtm = (struct rtmsg*)NLMSG_DATA(nh);
                int attr_len = (int)(nh->nlmsg_len - NLMSG_LENGTH(sizeof(struct rtmsg)));
                auto* rta = (struct rtattr*)((char*)rtm + NLMSG_ALIGN(sizeof(struct rtmsg)));
                if (parse_route_oif(rta, attr_len)) drop = true;
            }
        }

        size_t aligned = NLMSG_ALIGN(nh->nlmsg_len);
        if (aligned > n - offset) aligned = n - offset;
        if (!drop) {
            if (write_off != offset) memmove(bytes + write_off, bytes + offset, aligned);
            write_off += aligned;
        }
        offset += aligned;
    }
    return write_off;
}

static ssize_t hook_recvmsg(int sockfd, struct msghdr* msg, int flags) {
    HookGuard guard;
    if (!orig_recvmsg) return -1;
    ssize_t n = orig_recvmsg(sockfd, msg, flags);
    if (n <= 0 || !guard.active) return n;
    if (sockfd < 0 || sockfd >= MAX_FD_TRACK) return n;
    if (g_fd_is_netlink[sockfd].load(std::memory_order_relaxed) != 1) return n;
    if (!msg || !msg->msg_iov || msg->msg_iovlen < 1 || !msg->msg_iov[0].iov_base) return n;
    size_t total = (size_t)n;
    if (total > msg->msg_iov[0].iov_len) total = msg->msg_iov[0].iov_len;
    return (ssize_t)filter_netlink_buffer(msg->msg_iov[0].iov_base, total);
}

static ssize_t hook_recv(int sockfd, void* buf, size_t len, int flags) {
    HookGuard guard;
    if (!orig_recv) return -1;
    ssize_t n = orig_recv(sockfd, buf, len, flags);
    if (n <= 0 || !guard.active) return n;
    if (sockfd < 0 || sockfd >= MAX_FD_TRACK) return n;
    if (g_fd_is_netlink[sockfd].load(std::memory_order_relaxed) != 1) return n;
    if (!buf) return n;
    return (ssize_t)filter_netlink_buffer(buf, (size_t)n);
}

static ssize_t hook_recvfrom(int sockfd, void* buf, size_t len, int flags,
                             struct sockaddr* src, socklen_t* addrlen) {
    HookGuard guard;
    if (!orig_recvfrom) return -1;
    ssize_t n = orig_recvfrom(sockfd, buf, len, flags, src, addrlen);
    if (n <= 0 || !guard.active) return n;
    if (sockfd < 0 || sockfd >= MAX_FD_TRACK) return n;
    if (g_fd_is_netlink[sockfd].load(std::memory_order_relaxed) != 1) return n;
    if (!buf) return n;
    return (ssize_t)filter_netlink_buffer(buf, (size_t)n);
}

// ---------------- Cache populate ----------------
static void populate_vpn_cache() {
    auto real_getifaddrs = (int(*)(struct ifaddrs**))dlsym(RTLD_DEFAULT, "getifaddrs");
    auto real_freeifaddrs = (void(*)(struct ifaddrs*))dlsym(RTLD_DEFAULT, "freeifaddrs");
    auto real_if_nametoindex = (unsigned int(*)(const char*))dlsym(RTLD_DEFAULT, "if_nametoindex");
    if (!real_getifaddrs || !real_freeifaddrs || !real_if_nametoindex) return;
    struct ifaddrs* list = nullptr;
    if (real_getifaddrs(&list) == 0 && list) {
        for (struct ifaddrs* p = list; p; p = p->ifa_next) {
            if (p->ifa_name && is_vpn_iface(p->ifa_name)) {
                unsigned int idx = real_if_nametoindex(p->ifa_name);
                if (idx > 0) {
                    std::lock_guard<std::mutex> lk(g_mtx);
                    g_vpn_ifindexes.push_back((int)idx);
                }
            }
        }
        real_freeifaddrs(list);
    }
}

// ---------------- Exclude logic ----------------
static void init_exclude_list() {
    static const char* prefixes[] = {
        "com.guoshi.httpcanary",
        "app.greyshirts.sslcapture",
        "com.android.",
        "com.google.android.",
        "com.miui.",
        "com.xiaomi.",
        "com.huawei.",
        "com.samsung.",
        "com.oplus.",
        "com.coloros.",
        "com.oneplus.",
        "com.termux",
        "me.weishu.kernelsu",
        "com.rifsxd.ksunext",
        "com.dergoogler.mmrl",
        "org.lsposed.",
        "io.github.lsposed.",
        "io.github.vvb2060.",
        nullptr
    };
    g_exclude_prefixes.clear();
    for (int i = 0; prefixes[i]; i++) g_exclude_prefixes.emplace_back(prefixes[i]);

    FILE* f = fopen("/data/adb/modules/vpn_hide_universal/exclude.txt", "r");
    if (f) {
        char line[256];
        while (fgets(line, sizeof(line), f)) {
            char* p = line;
            while (*p == ' ' || *p == '\t') p++;
            char* end = p + strlen(p);
            while (end > p && (end[-1] == '\n' || end[-1] == '\r' || end[-1] == ' ' || end[-1] == '\t')) *--end = 0;
            if (*p && *p != '#') g_exclude_prefixes.emplace_back(p);
        }
        fclose(f);
    }
}

static bool is_excluded_proc(const char* nice_name) {
    if (!nice_name) return false;
    std::string pkg(nice_name);
    size_t colon = pkg.find(':');
    if (colon != std::string::npos) pkg = pkg.substr(0, colon);
    for (const auto& pre : g_exclude_prefixes) {
        if (pkg.rfind(pre, 0) == 0) return true;
    }
    return false;
}

// ---------------- Zygisk Module ----------------
class VpnHideUniversal : public zygisk::ModuleBase {
public:
    void onLoad(zygisk::Api* api, JNIEnv* env) override {
        this->api = api;
        this->env = env;
    }

    void preAppSpecialize(zygisk::AppSpecializeArgs* args) override {
        bool skip = false;
        int uid = (int)args->uid;
        if (uid < 10000 || uid >= 90000) {
            skip = true;
        } else if (args->nice_name) {
            const char* name = env->GetStringUTFChars(args->nice_name, nullptr);
            if (name) {
                if (is_excluded_proc(name)) skip = true;
                env->ReleaseStringUTFChars(args->nice_name, name);
            }
        }
        if (skip) {
            api->setOption(zygisk::DLCLOSE_MODULE_LIBRARY);
        }
    }

    void postAppSpecialize(const zygisk::AppSpecializeArgs*) override {
        for (int i = 0; i < MAX_FD_TRACK; i++) g_fd_is_netlink[i].store(0, std::memory_order_relaxed);
        init_exclude_list();
        populate_vpn_cache();

        shadowhook_init(SHADOWHOOK_MODE_UNIQUE, false);
        auto hook = [](const char* sym, void* repl, void** orig) {
            shadowhook_hook_sym_name("libc.so", sym, repl, orig);
        };

        hook("getifaddrs", (void*)hook_getifaddrs, (void**)&orig_getifaddrs);
        hook("if_nametoindex", (void*)hook_if_nametoindex, (void**)&orig_if_nametoindex);
        hook("if_indextoname", (void*)hook_if_indextoname, (void**)&orig_if_indextoname);
        hook("if_nameindex", (void*)hook_if_nameindex, (void**)&orig_if_nameindex);
        hook("if_freenameindex", (void*)hook_if_freenameindex, (void**)&orig_if_freenameindex);
        hook("ioctl", (void*)hook_ioctl, (void**)&orig_ioctl);
        hook("setsockopt", (void*)hook_setsockopt, (void**)&orig_setsockopt);
        hook("openat", (void*)hook_openat, (void**)&orig_openat);
        hook("open", (void*)hook_open, (void**)&orig_open);
        hook("fopen", (void*)hook_fopen, (void**)&orig_fopen);
        hook("fopen64", (void*)hook_fopen64, (void**)&orig_fopen64);
        hook("stat", (void*)hook_stat, (void**)&orig_stat);
        hook("lstat", (void*)hook_lstat, (void**)&orig_lstat);
        hook("fstatat", (void*)hook_fstatat, (void**)&orig_fstatat);
        hook("access", (void*)hook_access, (void**)&orig_access);
        hook("faccessat", (void*)hook_faccessat, (void**)&orig_faccessat);
        hook("opendir", (void*)hook_opendir, (void**)&orig_opendir);
        hook("readdir", (void*)hook_readdir, (void**)&orig_readdir);
        hook("closedir", (void*)hook_closedir, (void**)&orig_closedir);
        hook("socket", (void*)hook_socket, (void**)&orig_socket);
        hook("close", (void*)hook_close, (void**)&orig_close);
        hook("recvmsg", (void*)hook_recvmsg, (void**)&orig_recvmsg);
        hook("recv", (void*)hook_recv, (void**)&orig_recv);
        hook("recvfrom", (void*)hook_recvfrom, (void**)&orig_recvfrom);

        LOGI("Universal VPN native hooks installed");
    }

private:
    zygisk::Api* api = nullptr;
    JNIEnv* env = nullptr;
};

REGISTER_ZYGISK_MODULE(VpnHideUniversal)
