// One root process per launchd-accepted connection. Never log request or reply data.
#import "session.h"
#include <arpa/inet.h>
#include <pwd.h>
#include <spawn.h>
#include <sys/event.h>
#include <sys/resource.h>
#include <sys/wait.h>

static NSDictionary *request(void) {
    uint8_t buf[(16 << 10) + 1];
    size_t n = 0;
    while (n < sizeof(buf)) {
        ssize_t count = read(STDIN_FILENO, buf + n, sizeof(buf) - n);
        if (count < 0) return nil;
        if (!count) break;
        n += count;
    }
    if (!n || n == sizeof(buf) || ![[NSString alloc] initWithBytes:buf length:n encoding:NSUTF8StringEncoding]) return nil;
    NSDictionary *req = object([NSData dataWithBytesNoCopy:buf length:n freeWhenDone:NO]);
    if (![@[@"catalog", @"targets", @"status", @"grant", @"read", @"revoke", @"remind", @"observe"] containsObject:req[@"op"]]) return nil;
    for (NSString *key in req) {
        id field = req[key];
        if ([key isEqual:@"items"]) {
            if (field == NSNull.null) continue; // A nil Go slice encodes as null.
            if (![field isKindOfClass:NSArray.class]) return nil;
            for (id item in field) if (![item isKindOfClass:NSString.class]) return nil;
        } else if ([key isEqual:@"minutes"]) {
            if (![field isKindOfClass:NSNumber.class] || CFGetTypeID((__bridge CFTypeRef)field) == CFBooleanGetTypeID() ||
                CFNumberIsFloatType((__bridge CFNumberRef)field)) return nil;
        } else if (![@[@"op", @"method", @"reason", @"ref"] containsObject:key] || ![field isKindOfClass:NSString.class]) {
            return nil;
        }
    }
    if ([req[@"op"] isEqual:@"grant"]) {
        if (![req[@"method"] isEqual:@"phone"] && ![req[@"method"] isEqual:@"laptop"]) return nil;
    } else if ([req[@"method"] length]) return nil;
    return req;
}

static NSString *bootID(void) {
    char idString[37];
    size_t n = sizeof(idString);
    if (sysctlbyname("kern.bootsessionuuid", idString, &n, NULL, 0) || n != sizeof(idString) || idString[36]) return nil;
    NSString *uuid = [NSString stringWithUTF8String:idString].lowercaseString;
    return canonicalID(uuid) ? uuid : nil;
}

static BOOL trusted(const char *path, mode_t type, mode_t forbidden) {
    struct stat st;
    return !lstat(path, &st) && st.st_uid == 0 && (st.st_mode & S_IFMT) == type && !(st.st_mode & forbidden);
}

// Read exactly one nonempty line, with an optional final LF. Validate the
// opened file, not a pathname that could refer to a different object.
static BOOL configLine(const char *path, char *line, size_t capacity) {
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) return NO;
    struct stat st;
    BOOL ok = !fstat(fd, &st) && S_ISREG(st.st_mode) && !st.st_uid && !(st.st_mode & 022) &&
              st.st_size > 0 && st.st_size < (off_t)capacity && read(fd, line, capacity) == st.st_size;
    close(fd);
    if (!ok) return NO;
    size_t n = st.st_size;
    if (line[n - 1] == '\n') n--;
    line[n] = 0;
    return n && strcspn(line, "\r\n") == n;
}

static pid_t connectSSH(int input, int output) {
    if (!trusted("/etc/fleet-relay", S_IFDIR, 022) || !trusted("/etc/fleet-relay/known_hosts", S_IFREG, 022) ||
        !trusted("/etc/fleet-relay/id_ed25519", S_IFREG, 077)) return -1;
    char option[sizeof("-oHostName=") + 255] = "-oHostName=";
    char *host = option + strlen(option);
    if (!configLine("/etc/fleet-relay/host", host, 256) || host[0] == '-' ||
        host[strspn(host, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.-:")]) return -1;
    char *argv[] = {"/usr/bin/ssh", "-F", "/dev/null", "-oBatchMode=yes", "-oIdentitiesOnly=yes", "-oIdentityAgent=none",
                    "-oStrictHostKeyChecking=yes", "-oUserKnownHostsFile=/etc/fleet-relay/known_hosts", "-oGlobalKnownHostsFile=/dev/null",
                    "-oHostKeyAlias=fleet-approvals", option, "-oConnectTimeout=10", "-T", "-i", "/etc/fleet-relay/id_ed25519",
                    "root@fleet-approvals", NULL};
    char *env[] = {"PATH=/usr/bin:/bin", "HOME=/var/root", "LANG=C", NULL};
    posix_spawn_file_actions_t actions;
    posix_spawnattr_t attr;
    pid_t pid = -1;
    if (posix_spawn_file_actions_init(&actions) || posix_spawnattr_init(&attr)) return -1;
    if (!posix_spawnattr_setflags(&attr, POSIX_SPAWN_CLOEXEC_DEFAULT) &&
        !posix_spawn_file_actions_adddup2(&actions, input, STDIN_FILENO) &&
        !posix_spawn_file_actions_adddup2(&actions, output, STDOUT_FILENO) &&
        !posix_spawn_file_actions_addopen(&actions, STDERR_FILENO, "/dev/null", O_WRONLY, 0)) {
        if (posix_spawn(&pid, argv[0], &actions, &attr, argv, env)) pid = -1;
    }
    posix_spawnattr_destroy(&attr);
    posix_spawn_file_actions_destroy(&actions);
    return pid;
}

static BOOL watch(int queue, uintptr_t id, int16_t filter, uint32_t flags) {
    struct kevent event;
    EV_SET(&event, id, filter, EV_ADD, flags, 0, NULL);
    return kevent(queue, &event, 1, NULL, 0, NULL) == 0;
}

static BOOL refusal(NSString *op, const uint8_t *header) {
    if ([op isEqual:@"read"])
        return !memcmp(header, "-FLDS", 5) || !memcmp(header, "-NEED", 5);
    return [op isEqual:@"grant"] &&
        (!memcmp(header, "-SIZE", 5) || !memcmp(header, "-AUTO", 5) ||
         !memcmp(header, "-PREP", 5) || !memcmp(header, "-WAKE", 5) ||
         !memcmp(header, "-DENY", 5) || !memcmp(header, "-TIME", 5) ||
         !memcmp(header, "-OFFL", 5) || !memcmp(header, "-NOPE", 5) ||
         !memcmp(header, "-LATE", 5));
}

// Drain exactly one frame while the peer and harness remain alive.
// Positive replies require a clean SSH exit; refusals never carry data.
static BOOL exchange(int queue, NSData *json, NSMutableData *reply, size_t limit, NSString *op) {
    int in[2], out[2];
    if (pipe(in) || pipe(out) || fcntl(in[1], F_SETFL, O_NONBLOCK) ||
        !watch(queue, in[1], EVFILT_WRITE, 0) || !watch(queue, out[0], EVFILT_READ, 0)) return NO;
    pid_t ssh = connectSSH(in[0], out[1]);
    close(in[0]);
    close(out[1]);
    if (ssh <= 1) return NO;
    BOOL exited = NO, eof = NO;
    size_t sent = 0, received = 0;
    uint64_t end = clock_gettime_nsec_np(CLOCK_MONOTONIC) + 155 * NSEC_PER_SEC;
    if (!watch(queue, ssh, EVFILT_PROC, NOTE_EXIT)) goto deny;
    while (!eof || !exited) {
        uint64_t now = clock_gettime_nsec_np(CLOCK_MONOTONIC);
        if (now >= end) goto deny;
        uint64_t left = end - now;
        struct timespec timeout = {left / NSEC_PER_SEC, left % NSEC_PER_SEC};
        struct kevent event;
        if (kevent(queue, NULL, 0, &event, 1, &timeout) != 1 || event.flags & EV_ERROR) goto deny;
        if (event.filter == EVFILT_PROC) {
            if (event.ident != (uintptr_t)ssh) goto deny;
            exited = YES;
        } else if (event.filter == EVFILT_WRITE) {
            ssize_t n = write(in[1], (const uint8_t *)json.bytes + sent, json.length - sent);
            if (n <= 0) goto deny;
            sent += n;
            if (sent == json.length) close(in[1]);
        } else {
            if (sent != json.length) goto deny;
            if (received == reply.length) {
                uint8_t extra;
                if (read(out[0], &extra, 1) != 0) goto deny;
                close(out[0]);
                eof = YES;
                continue;
            }
            ssize_t n = read(out[0], (uint8_t *)reply.mutableBytes + received, reply.length - received);
            if (n <= 0) goto deny;
            received += n;
            if (received == 5) {
                uint32_t length;
                const uint8_t *header = reply.bytes;
                // A fixed refusal has no body. Still require EOF.
                if (header[0] == '-' && refusal(op, header)) continue;
                memcpy(&length, header + 1, sizeof(length));
                length = ntohl(length);
                if (header[0] != '+' || !length || length > limit) goto deny;
                [reply increaseLengthBy:length];
            }
        }
    }
    int status;
    return waitpid(ssh, &status, 0) == ssh &&
        (reply.length == 5 || (WIFEXITED(status) && !WEXITSTATUS(status)));
deny:
    kill(ssh, SIGKILL);
    waitpid(ssh, NULL, 0);
    return NO;
}

static BOOL relay(void) {
    alarm(5);
    audit_token_t token;
    socklen_t len = sizeof(token);
    // /var/run is group-writable on macOS. Trust the installed launchd
    // configuration, not the pathname of a potentially replaced socket.
    NSString *path = @"/Library/LaunchDaemons/org.fleet-approvals.relay.plist";
    if (!trusted("/Library/LaunchDaemons", S_IFDIR, 022) ||
        !trusted(path.fileSystemRepresentation, S_IFREG, 022)) return NO;
    NSDictionary *job = [NSDictionary dictionaryWithContentsOfURL:[NSURL fileURLWithPath:path] error:nil];
    NSDictionary *listener = job[@"Sockets"][@"Listener"];
    NSNumber *peerUID = listener[@"SockPathOwner"];
    if (![peerUID isKindOfClass:NSNumber.class] || !peerUID.unsignedIntValue ||
        ![listener[@"SockPathMode"] isEqual:@0600] ||
        ![listener[@"SockPathName"] isEqual:@"/var/run/fleet-approvals.sock"] ||
        !getpwuid(peerUID.unsignedIntValue) || getsockopt(STDIN_FILENO, SOL_LOCAL, LOCAL_PEERTOKEN, &token, &len) ||
        len != sizeof(token) || peerUID.unsignedLongLongValue != audit_token_to_euid(token) || audit_token_to_pid(token) <= 1) return NO;
    char ompPath[PROC_PIDPATHINFO_MAXSIZE];
    if (!trusted("/etc/fleet-relay", S_IFDIR, 022) ||
        !configLine("/etc/fleet-relay/omp-path", ompPath, sizeof(ompPath)) || ompPath[0] != '/') return NO;
    uint8_t first;
    if (recv(STDIN_FILENO, &first, 1, MSG_PEEK) != 1) return NO;
    BOOL review = first == '?';
    uint64_t peerStart, current;
    NSDictionary *owner = nil;
    if (review) {
        owner = agentForPeer(token, ompPath, &peerStart, NO, YES);
        if (!owner || read(STDIN_FILENO, &first, 1) != 1 || write(STDIN_FILENO, "?", 1) != 1) return NO;
        alarm(180);
    }
    NSDictionary *req = request();
    alarm(5);
    NSString *boot = bootID();
    if (!req || !boot || (review && ![req[@"op"] isEqual:@"grant"])) return NO;
    BOOL catalog = [req[@"op"] isEqual:@"catalog"] || [req[@"op"] isEqual:@"targets"];
    if (!review) owner = agentForPeer(token, ompPath, &peerStart, catalog, YES);
    int queue = kqueue();
    if (!owner || queue < 0 || !watch(queue, audit_token_to_pid(token), EVFILT_PROC, NOTE_EXIT | NOTE_EXEC) ||
        (!catalog && !watch(queue, [owner[@"PID"] intValue], EVFILT_PROC, NOTE_EXIT | NOTE_EXEC))) return NO;
    NSData *json = [NSJSONSerialization dataWithJSONObject:@{@"owner": owner, @"boot": boot, @"request": req} options:0 error:NULL];
    if (!json || ![owner isEqual:agentForPeer(token, ompPath, &current, catalog, NO)] || current != peerStart) return NO;
    alarm(0);
    NSMutableData *reply = [NSMutableData dataWithLength:5];
    size_t limit = [req[@"op"] isEqual:@"read"] ? 1 << 20 : 16 << 20;
    BOOL ok = exchange(queue, json, reply, limit, req[@"op"]);
    alarm(5);
    ok = ok && [owner isEqual:agentForPeer(token, ompPath, &current, catalog, NO)] && current == peerStart;
    for (size_t sent = 0; ok && sent < reply.length;) {
        ssize_t n = write(STDIN_FILENO, (const uint8_t *)reply.bytes + sent, reply.length - sent);
        if (n <= 0) ok = NO;
        else sent += n;
    }
    [reply resetBytesInRange:NSMakeRange(0, reply.length)];
    return ok;
}

int main(void) {
    struct rlimit noCore = {0, 0};
    if (getuid() || geteuid() || setrlimit(RLIMIT_CORE, &noCore)) return 1;
    // inetd also attaches stdout/stderr to the client. Only fd 0 carries frames.
    int null = open("/dev/null", O_WRONLY);
    if (null < 0 || dup2(null, STDOUT_FILENO) < 0 || dup2(null, STDERR_FILENO) < 0) return 1;
    close(null);
    signal(SIGPIPE, SIG_IGN);
    @autoreleasepool { return relay() ? 0 : 1; }
}
