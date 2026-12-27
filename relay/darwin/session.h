// Only the managed omp harness is supported.
#import <Foundation/Foundation.h>
#include <bsm/libbsm.h>
#include <fcntl.h>
#include <libproc.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <sys/un.h>
#include <unistd.h>

static NSDictionary *object(NSData *data) {
    id value = [NSJSONSerialization JSONObjectWithData:data options:0 error:NULL];
    return [value isKindOfClass:NSDictionary.class] ? value : nil;
}

static BOOL canonicalID(id value) {
    if (![value isKindOfClass:NSString.class] || [value length] != 36) return NO;
    NSUUID *uuid = [[NSUUID alloc] initWithUUIDString:value];
    return [uuid.UUIDString.lowercaseString isEqual:value];
}

// KERN_PROCARGS2: argc, executable, padding, argv[argc], then environment.
// Read the immediate child of omp, never the socket client's environment.
static NSDictionary *toolEnvironment(pid_t child) {
    int mib[] = {CTL_KERN, KERN_PROCARGS2, child};
    int limit;
    size_t n = sizeof(limit);
    if (sysctlbyname("kern.argmax", &limit, &n, NULL, 0) || limit <= 0) return nil;
    NSMutableData *buffer = [NSMutableData dataWithLength:limit];
    n = limit;
    char *p = buffer.mutableBytes;
    NSMutableDictionary *env = [NSMutableDictionary dictionary];
    @try {
        if (sysctl(mib, 3, p, &n, NULL, 0) || n <= sizeof(int)) return nil;
        char *end = p + n;
        int argc;
        memcpy(&argc, p, sizeof(argc));
        if (argc < 1) return nil;
        p += sizeof(argc);
        while (p < end && *p) p++;
        while (p < end && !*p) p++;
        while (p < end) {
            char *next = memchr(p, 0, end - p);
            if (!next) return nil;
            if (argc) {
                argc--;
            } else {
                if (next == p) break;
                const char *keys[] = {"PI_SESSION_FILE", "PI_SESSION_ID", "PI_TOOL_CALL_ID"};
                for (size_t i = 0; i < 3; i++) {
                    size_t k = strlen(keys[i]);
                    if ((size_t)(next - p) <= k || p[k] != '=' || memcmp(keys[i], p, k)) continue;
                    NSString *key = @(keys[i]);
                    NSString *value = [NSString stringWithUTF8String:p + k + 1];
                    if (env[key] || !value) return nil;
                    env[key] = value;
                }
            }
            p = next + 1;
        }
        if (!canonicalID(env[@"PI_SESSION_ID"]) || ![env[@"PI_SESSION_FILE"] hasPrefix:@"/"] ||
            ![env[@"PI_SESSION_FILE"] hasSuffix:@".jsonl"]) return nil;
        return env;
    } @finally {
        [buffer resetBytesInRange:NSMakeRange(0, buffer.length)];
    }
}

static NSData *section(int fd, off_t offset, size_t size) {
    NSMutableData *data = [NSMutableData dataWithLength:size];
    return pread(fd, data.mutableBytes, size, offset) == (ssize_t)size ? data : nil;
}

// A partial first line in the bounded tail is not evidence of a pending call.
static NSData *lineAt(NSData *data, NSUInteger *offset) {
    if (*offset >= data.length) return nil;
    const uint8_t *start = (const uint8_t *)data.bytes + *offset;
    NSUInteger remaining = data.length - *offset;
    const uint8_t *end = memchr(start, '\n', remaining);
    NSUInteger length = end ? (NSUInteger)(end - start) : remaining;
    *offset += length + (end != NULL);
    return [NSData dataWithBytesNoCopy:(void *)start length:length freeWhenDone:NO];
}

static BOOL journalMatches(int fd, off_t size, NSDictionary *env, BOOL entering) {
    __attribute__((objc_precise_lifetime)) NSData *header = section(fd, 0, MIN(size, 128 << 10));
    NSUInteger offset = 0;
    NSData *line = lineAt(header, &offset);
    if (!line) return NO;
    NSDictionary *row = object(line);
    if ([row[@"type"] isEqual:@"title"]) {
        line = lineAt(header, &offset);
        if (!line) return NO;
        row = object(line);
    }
    if (![row[@"type"] isEqual:@"session"] || ![row[@"id"] isEqual:env[@"PI_SESSION_ID"]]) return NO;
    // The phone interaction can outlast the foreground tool wait. Recheck
    // identity and open journal at delivery, but only require pending on entry.
    if (!entering) return YES;
    NSString *call = env[@"PI_TOOL_CALL_ID"];
    if (!call.length || [call lengthOfBytesUsingEncoding:NSUTF8StringEncoding] > 512) return NO;
    off_t start = MAX(0, size - (4 << 20));
    __attribute__((objc_precise_lifetime)) NSData *tail = section(fd, start, size - start);
    offset = 0;
    if (start) lineAt(tail, &offset);
    BOOL pending = NO;
    while ((line = lineAt(tail, &offset))) @autoreleasepool {
        NSDictionary *entry = object(line);
        if (!entry) return NO;
        if (![entry[@"type"] isEqual:@"message"]) continue;
        NSDictionary *msg = entry[@"message"];
        if (![msg isKindOfClass:NSDictionary.class]) return NO;
        if ([msg[@"role"] isEqual:@"toolResult"] &&
            ([msg[@"toolCallId"] isEqual:call] || [msg[@"toolCallID"] isEqual:call])) return NO;
        if (![msg[@"role"] isEqual:@"assistant"] || ![msg[@"content"] isKindOfClass:NSArray.class]) continue;
        for (NSDictionary *part in msg[@"content"]) {
            if ([part isKindOfClass:NSDictionary.class] && [part[@"type"] isEqual:@"toolCall"] &&
                [part[@"id"] isEqual:call]) pending = YES;
        }
    }
    return pending;
}

static BOOL vnode(pid_t pid, int fd, struct vnode_fdinfowithpath *info) {
    return proc_pidfdinfo(pid, fd, PROC_PIDFDVNODEPATHINFO, info, sizeof(*info)) == sizeof(*info);
}

static BOOL sameFile(struct vnode_fdinfowithpath *info, const struct stat *st) {
    struct vinfo_stat *v = &info->pvip.vip_vi.vi_stat;
    return S_ISREG(st->st_mode) && st->st_uid == v->vst_uid &&
           (uint32_t)st->st_dev == v->vst_dev && st->st_ino == v->vst_ino;
}

// Darwin has no /proc/<pid>/fd. Reopen only a kernel-reported regular vnode,
// without following symlinks, and compare device/inode before and after reading.
static NSString *openSession(pid_t pid, uid_t uid, pid_t child, BOOL entering) {
    NSDictionary *env = toolEnvironment(child);
    if (!env) return nil;
    int bytes = proc_pidinfo(pid, PROC_PIDLISTFDS, 0, NULL, 0);
    if (bytes <= 0 || bytes > 8 << 20) return nil;
    __attribute__((objc_precise_lifetime)) NSMutableData *list = [NSMutableData dataWithLength:bytes];
    struct proc_fdinfo *fds = list.mutableBytes;
    int used = proc_pidinfo(pid, PROC_PIDLISTFDS, 0, fds, bytes);
    if (used <= 0 || used > bytes) return nil;
    for (size_t i = 0; i < used / sizeof(*fds); i++) {
        if (fds[i].proc_fdtype != PROX_FDTYPE_VNODE) continue;
        struct vnode_fdinfowithpath info;
        int journal = fds[i].proc_fd;
        if (!vnode(pid, journal, &info)) continue;
        struct vinfo_stat *v = &info.pvip.vip_vi.vi_stat;
        const char *path = info.pvip.vip_path;
        if (!S_ISREG(v->vst_mode) || v->vst_uid != uid || !memchr(path, 0, MAXPATHLEN) ||
            strcmp(path, [env[@"PI_SESSION_FILE"] fileSystemRepresentation])) continue;
        int fd = open(path, O_RDONLY | O_NOFOLLOW_ANY | O_NONBLOCK | O_CLOEXEC);
        if (fd < 0) return nil;
        struct stat st, after;
        BOOL ok = !fstat(fd, &st) && sameFile(&info, &st) && journalMatches(fd, st.st_size, env, entering) &&
                  (!entering || (!fstat(fd, &after) && st.st_size == after.st_size)) &&
                  vnode(pid, journal, &info) && sameFile(&info, &st);
        close(fd);
        if (ok) return env[@"PI_SESSION_ID"];
    }
    return nil;
}

static BOOL process(pid_t pid, uid_t uid, struct proc_bsdinfo *p) {
    return pid > 1 && proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, p, sizeof(*p)) == sizeof(*p) &&
           p->pbi_pid == (uint32_t)pid && p->pbi_uid == uid && p->pbi_ruid == uid && p->pbi_start_tvsec;
}

static uint64_t started(struct proc_bsdinfo *p) {
    return p->pbi_start_tvsec * 1000000 + p->pbi_start_tvusec;
}

// The audit token also ties the accepted socket to a PID generation across
// exit/reuse or exec. Recheck it, peer start and the full owner at delivery.
static NSDictionary *agentForPeer(audit_token_t token, const char *ompPath, uint64_t *peerStart, BOOL catalog, BOOL entering) {
    char executable[PROC_PIDPATHINFO_MAXSIZE];
    if (proc_pidpath_audittoken(&token, executable, sizeof(executable)) <= 0) return nil;
    uid_t uid = audit_token_to_euid(token);
    pid_t pid = audit_token_to_pid(token), child = 0;
    uint64_t childStart = 0;
    for (int depth = 0; depth < 64; depth++) {
        struct proc_bsdinfo p;
        if (!process(pid, uid, &p)) return nil;
        if (!depth) {
            *peerStart = started(&p);
            if (catalog) return @{@"UID": @0, @"PID": @0, @"Name": @"", @"Start": @0, @"Session": @""};
        }
        if (!strcmp(p.pbi_comm, "omp")) {
            if (!child || proc_pidpath(pid, executable, sizeof(executable)) <= 0 || strcmp(executable, ompPath)) return nil;
            NSString *session = openSession(pid, uid, child, entering);
            struct proc_bsdinfo current;
            if (!session || !process(child, uid, &current) || current.pbi_ppid != (uint32_t)pid ||
                started(&current) != childStart || !process(pid, uid, &current) || started(&current) != started(&p)) return nil;
            return @{@"UID": @(uid), @"PID": @(pid), @"Start": @(started(&p)), @"Name": @"omp", @"Session": session};
        }
        child = pid;
        childStart = started(&p);
        pid = p.pbi_ppid;
    }
    return nil;
}
