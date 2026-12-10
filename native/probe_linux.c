/* Linux scanner: the `scan` and `size` subcommands of probe.c with the same
   input and output, built on openat/fdopendir/readdir and fstatat. The other
   subcommands of the Mac scanner are macOS-only: `writers` and `watch` are done
   in Python on Linux (/proc and inotify) and `access` (Full Disk Access) has no
   Linux counterpart.

   scan MIN_BYTES

   stdin carries NUL-framed control records:
     R<path>  scan root            T<path>  always report (previously recorded)
     S<path>  skip
     P<bytes>\t<files>\t<dirs>\t<unreadable>\t<attributed>\t<exclusive>\t<path>
              unchanged subtree: reuse totals ("-" for a size not known)
   stdout carries NUL-framed records:
     kind\tbytes\tfiles\tdirs\tunreadable\tmtime\tattributed\texclusive\tpath
     d directory, f file, s skipped, x unreadable, p reused, - missing root, n progress,
     g shared groups: <files> hard-linked files seen whole, whose links sit in
       <dirs> recorded folders, listed by the <dirs> m records that follow (each
       the lowest recorded folder holding a link). <exclusive> is what they free
       together, at the lowest folder holding them all; <attributed> is 0 and
       <path> empty (no owner charge on Linux). An incremental scan that reuses
       a subtree holding some links cannot see them whole, so the caller keeps
       these and carries them forward.
   attributed and exclusive are "-" when not known (out of memory).

   Sizes are allocated bytes (st_blocks * 512). Linux has no APFS clones and
   reports no private size, so of the three sizes probe.c gives:
     bytes       allocated size; a file with several hard links contributes an
                 equal share at each link, so any scan scope sums correctly
     attributed  the same as bytes: each block is counted once already
     exclusive   what deleting the folder frees: all of a file with one link,
                 and a hard-linked file once all its links are inside, at the
                 lowest folder holding them (the g records above)
   Reflinked copies (cp --reflink on XFS or Btrfs) count in full, as du counts
   them. The walk never leaves the root's device, never follows symbolic links
   and never triggers automounts. Bind mounts that show a folder of the same
   device a second time are skipped (see mark_binds). */
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/sysmacros.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#ifndef AT_NO_AUTOMOUNT  // <fcntl.h> defines it only for _GNU_SOURCE
#define AT_NO_AUTOMOUNT 0x800
#endif

typedef struct { uint64_t bytes, files, dirs, unreadable, attr, excl; bool unsized; } Totals;
enum { MARK_TRACK = 1, MARK_PRUNE = 2, MARK_SKIP = 4, MARK_BIND = 8 };
typedef struct { char *key; size_t len; uint32_t hash; int mark; Totals stored; } Slot;
static Slot *slots;
static size_t slot_cap;
static uint64_t min_bytes, seen_files, next_progress = 65536;

#define PATH_CAP 16384
static char path[PATH_CAP];

static uint32_t fnv(const char *s, size_t n) {
    uint32_t h = 2166136261u;
    for (size_t i = 0; i < n; i++) h = (h ^ (unsigned char)s[i]) * 16777619u;
    return h ? h : 1;
}

static Slot *lookup(const char *key, size_t n, bool create) {
    uint32_t h = fnv(key, n);
    for (size_t i = h & (slot_cap - 1);; i = (i + 1) & (slot_cap - 1)) {
        Slot *s = &slots[i];
        if (!s->key) {
            if (!create) return NULL;
            s->key = strndup(key, n);
            s->len = n;
            s->hash = h;
            return s->key ? s : NULL;
        }
        if (s->hash == h && s->len == n && !memcmp(s->key, key, n)) return s;
    }
}

static void emit(char kind, Totals t, long mtime, const char *where) {
    printf("%c\t%" PRIu64 "\t%" PRIu64 "\t%" PRIu64 "\t%" PRIu64 "\t%ld\t", kind, t.bytes, t.files, t.dirs,
           t.unreadable, mtime);
    if (t.unsized) {
        printf("-\t-\t%s%c", where, 0);
        return;
    }
    printf("%" PRIu64 "\t%" PRIu64 "\t%s%c", t.attr, t.excl, where, 0);
}

static void add(Totals *into, Totals t) {
    into->bytes += t.bytes;
    into->files += t.files;
    into->dirs += t.dirs;
    into->unreadable += t.unreadable;
    into->attr += t.attr;
    into->excl += t.excl;
    into->unsized |= t.unsized;
}

static bool denied(int error) { return error == EPERM || error == EACCES; }
static bool missing(int error) { return error == ENOENT || error == ENOTDIR; }

/* Hard links, as in probe.c without its clone families. Exclusive needs the
   lowest folder holding every link: each open folder has a preorder number,
   and a group keeps the number and depth of the lowest open folder that holds
   all links seen so far. Folders above it on the walk stack are its ancestors
   exactly when their number is not larger. When the last link is seen, that
   folder is still open and its exclusive total takes the file's bytes. Groups
   spread over two scan roots get depth -1 and never count as exclusive here.

   Each group also lists the folders its links sit in (cells), as nodes of the
   folder tree with their parents. After the walk every link counts at the
   lowest recorded folder holding it (a folder the scan reported), which is
   what an incremental scan reuses or walks again. */
typedef struct { uint64_t pre; Totals *total; size_t len; int32_t dir; } Frame;
typedef struct {
    bool used, done;
    int32_t depth, cells;
    uint32_t total, seen;
    uint64_t key, pre, bytes;
} Group;
typedef struct { Group *slots; size_t cap, used; } GroupSet;
// path is kept only for recorded folders; up is the lowest recorded one at or above.
typedef struct { int32_t parent, up; bool recorded; char *path; } Dir;
typedef struct { int32_t dir, next; } Cell;

static Frame *frames;
static size_t frame_cap;
static uint64_t preorder;
static GroupSet links;
static Dir *dirs;
static size_t dir_count, dir_cap;
static Cell *cells;
static size_t cell_count, cell_cap;

static Group *group_get(GroupSet *set, uint64_t key) {
    if ((set->used + 1) * 4 > set->cap * 3) {
        size_t cap = set->cap ? set->cap * 2 : 4096;
        Group *grown = calloc(cap, sizeof(*grown));
        if (!grown) return NULL;
        for (size_t i = 0; i < set->cap; i++) {
            if (!set->slots[i].used) continue;
            size_t j = (size_t)(set->slots[i].key * 0x9E3779B97F4A7C15ull) & (cap - 1);
            while (grown[j].used) j = (j + 1) & (cap - 1);
            grown[j] = set->slots[i];
        }
        free(set->slots);
        set->slots = grown;
        set->cap = cap;
    }
    size_t j = (size_t)(key * 0x9E3779B97F4A7C15ull) & (set->cap - 1);
    while (set->slots[j].used && set->slots[j].key != key) j = (j + 1) & (set->cap - 1);
    if (!set->slots[j].used) {
        set->slots[j] = (Group){.used = true, .key = key, .cells = -1};
        set->used++;
    }
    return &set->slots[j];
}

// Nothing more can be known about shared sizes in the folders still open.
static void sizes_lost(int depth) {
    for (int d = 0; d <= depth; d++) frames[d].total->unsized = true;
}

// A link seen in the folder at depth: lower the group's folder to the lowest
// open folder holding it and that link.
static void group_join(Group *g, int depth) {
    if (!g->seen) {
        g->depth = depth;
        g->pre = frames[depth].pre;
    } else if (g->depth >= 0) {
        int k = g->depth < depth ? g->depth : depth;
        while (k >= 0 && frames[k].pre > g->pre) k--;
        g->depth = k;
        if (k >= 0) g->pre = frames[k].pre;
    }
    g->seen++;
}

// The node of the open folder at depth, made with its parents' on first use.
static int32_t frame_dir(int depth) {
    if (frames[depth].dir >= 0) return frames[depth].dir;
    int32_t up = depth ? frame_dir(depth - 1) : -1;
    if (depth && up < 0) return -1;
    if (dir_count == dir_cap) {
        size_t cap = dir_cap ? dir_cap * 2 : 1024;
        Dir *grown = realloc(dirs, cap * sizeof(*grown));
        if (!grown) return -1;
        dirs = grown;
        dir_cap = cap;
    }
    // The root "/" walks with length 0, so its children are "/name".
    char *copy = frames[depth].len ? strndup(path, frames[depth].len) : strdup("/");
    if (!copy) return -1;
    dirs[dir_count] = (Dir){up, -1, false, copy};
    return frames[depth].dir = (int32_t)dir_count++;
}

// A folder closed: keep its path only when the scan reports it.
static void dir_closed(int32_t dir, bool recorded) {
    if (dir < 0) return;
    dirs[dir].recorded = recorded;
    if (!recorded) {
        free(dirs[dir].path);
        dirs[dir].path = NULL;
    }
}

// A link of g sits in the folder dir.
static bool group_cell(Group *g, int32_t dir) {
    if (dir < 0) return false;
    if (g->cells >= 0 && cells[g->cells].dir == dir) return true;
    if (cell_count == cell_cap) {
        size_t cap = cell_cap ? cell_cap * 2 : 4096;
        Cell *grown = realloc(cells, cap * sizeof(*grown));
        if (!grown) return false;
        cells = grown;
        cell_cap = cap;
    }
    cells[cell_count] = (Cell){dir, g->cells};
    g->cells = (int32_t)cell_count++;
    return true;
}

/* Sizes of one regular file. A file is freed only with its last link: it
   joins its group, at the folder holding every link. Returns false when
   memory runs out. */
static bool scan_file(const struct stat *st, int depth, Totals *f) {
    uint64_t alloc = (uint64_t)st->st_blocks * 512;
    uint32_t nlink = st->st_nlink > 1 ? (uint32_t)st->st_nlink : 1;
    *f = (Totals){alloc / nlink, 1, 0, 0, alloc / nlink, 0, false};
    if (nlink == 1) {
        f->excl = alloc;
        return true;
    }
    Group *g = group_get(&links, (uint64_t)st->st_ino);
    if (!g) return false;
    if (!g->seen) {
        g->total = nlink;
        g->bytes = alloc;
    }
    group_join(g, depth);
    if (!group_cell(g, frame_dir(depth))) return false;
    if (g->done || g->seen < g->total || g->depth < 0) return true;
    g->done = true;
    frames[g->depth].total->excl += g->bytes;
    return true;
}

/* Mounts from /proc/self/mountinfo: device, source folder within it (root) and
   mount point, octal escapes such as \040 decoded. */
typedef struct { dev_t dev; char *root, *point; } Mount;
static Mount *mounts;
static size_t mount_count;

static char *unescape(char *s) {
    char *out = s;
    for (char *in = s; *in; in++) {
        if (in[0] == '\\' && in[1] && in[2] && in[3]) {
            *out++ = (char)((in[1] - '0') * 64 + (in[2] - '0') * 8 + (in[3] - '0'));
            in += 3;
        } else {
            *out++ = *in;
        }
    }
    *out = 0;
    return s;
}

static void read_mounts(void) {
    FILE *f = fopen("/proc/self/mountinfo", "re");
    if (!f) return;
    char *line = NULL;
    size_t cap = 0, room = 0;
    while (getline(&line, &cap, f) > 0) {
        unsigned major_id, minor_id;
        char *root = malloc(strlen(line) + 1), *point = malloc(strlen(line) + 1);
        if (!root || !point || sscanf(line, "%*s %*s %u:%u %s %s", &major_id, &minor_id, root, point) != 4) {
            free(root);
            free(point);
            continue;
        }
        if (mount_count == room) {
            room = room ? room * 2 : 32;
            Mount *grown = realloc(mounts, room * sizeof(*mounts));
            if (!grown) break;
            mounts = grown;
        }
        mounts[mount_count++] = (Mount){makedev(major_id, minor_id), unescape(root), unescape(point)};
    }
    free(line);
    fclose(f);
}

static bool inside(const char *p, const char *base) {
    size_t n = strlen(base);
    return !strcmp(base, "/") || (!strncmp(p, base, n) && (p[n] == '/' || !p[n]));
}

/* A bind mount below the scan root's mount that shows a folder this mount already
   shows elsewhere is skipped by path, so the result never depends on walk order. */
static void mark_binds(dev_t device, const char *root) {
    const Mount *own = NULL;
    for (size_t i = 0; i < mount_count; i++)
        if (mounts[i].dev == device && inside(root, mounts[i].point)
            && (!own || strlen(mounts[i].point) >= strlen(own->point)))
            own = &mounts[i];  // the deepest, and for stacked mounts the topmost
    for (size_t i = 0; own && i < mount_count; i++) {
        const Mount *m = &mounts[i];
        if (m->dev != device || !strcmp(m->point, own->point) || !inside(m->point, own->point)
            || !inside(m->root, own->root))
            continue;
        Slot *s = lookup(m->point, strlen(m->point), true);
        if (s) s->mark |= MARK_BIND;
    }
}

// Takes ownership of fd. Return errno on failure so the caller can tell absence from denied access.
static int walk(int fd, size_t len, dev_t device, Totals *total, int depth) {
    if ((size_t)depth >= frame_cap) {
        size_t cap = frame_cap ? frame_cap * 2 : 256;
        Frame *grown = realloc(frames, cap * sizeof(*grown));
        if (!grown) {
            close(fd);
            return ENOMEM;
        }
        frames = grown;
        frame_cap = cap;
    }
    frames[depth] = (Frame){++preorder, total, len, -1};
    DIR *dir = fdopendir(fd);
    if (!dir) {
        int error = errno;
        close(fd);
        return error;
    }
    bool listed = false;
    for (;;) {
        errno = 0;
        struct dirent *entry = readdir(dir);
        if (!entry) {
            int error = errno;
            closedir(dir);
            // Rows already emitted from a partial listing cannot be committed.
            return error ? (listed ? EIO : error) : 0;
        }
        listed = true;
        const char *name = entry->d_name;
        if (name[0] == '.' && (!name[1] || (name[1] == '.' && !name[2]))) continue;
        if (entry->d_type != DT_REG && entry->d_type != DT_DIR && entry->d_type != DT_UNKNOWN) continue;
        struct stat st;
        if (fstatat(dirfd(dir), name, &st, AT_SYMLINK_NOFOLLOW | AT_NO_AUTOMOUNT)) {
            int error = errno;
            if (missing(error)) continue;
            if (denied(error)) { total->unreadable++; continue; }
            closedir(dir);
            return error;
        }
        size_t name_len = strlen(name);
        if (len + 1 + name_len >= PATH_CAP) {
            closedir(dir);
            return ENAMETOOLONG;
        }
        size_t child_len = len + 1 + name_len;
        path[len] = '/';
        memcpy(path + len + 1, name, name_len + 1);
        Slot *mark = lookup(path, child_len, false);
        bool tracked = mark && mark->mark & MARK_TRACK;
        if (S_ISREG(st.st_mode)) {
            Totals f;
            if (!scan_file(&st, depth, &f)) sizes_lost(depth);
            add(total, f);
            if (f.bytes >= min_bytes || tracked) emit('f', f, st.st_mtim.tv_sec, path);
            if (++seen_files >= next_progress) {
                next_progress += 65536;
                emit('n', (Totals){0, seen_files, 0, 0, 0, 0, false}, 0, "");
                fflush(stdout);
            }
        } else if (S_ISDIR(st.st_mode) && st.st_dev == device && !(mark && mark->mark & MARK_BIND)) {
            Totals sub = {0};
            if (mark && mark->mark & MARK_SKIP) {
                emit('s', sub, st.st_mtim.tv_sec, path);
            } else if (mark && mark->mark & MARK_PRUNE) {
                sub = mark->stored;
                emit('p', sub, st.st_mtim.tv_sec, path);
            } else {
                int child = openat(dirfd(dir), name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
                int error = child < 0 ? errno : walk(child, child_len, device, &sub, depth + 1);
                // The child's folder node, when a link sat at or below it.
                int32_t node = child >= 0 && (size_t)depth + 1 < frame_cap ? frames[depth + 1].dir : -1;
                if (denied(error)) {
                    sub = (Totals){0, 0, 1, 1, 0, 0, false};
                    emit('x', sub, st.st_mtim.tv_sec, path);
                    dir_closed(node, false);
                } else if (!error) {
                    sub.dirs++;
                    bool recorded = sub.bytes >= min_bytes || tracked;
                    if (recorded) emit('d', sub, st.st_mtim.tv_sec, path);
                    dir_closed(node, recorded);
                } else if (missing(error)) {
                    dir_closed(node, false);
                } else {
                    closedir(dir);
                    return error;
                }
            }
            add(total, sub);
        }
        path[len] = 0;
    }
}

/* Groups seen whole whose links sit in more than one recorded folder, added up
   by those folders: incremental scans carry them forward (g and m records). */
typedef struct {
    int32_t *at;  // sorted lowest recorded folders of the links
    uint32_t count, hash;
    uint64_t excl, groups;
} Share;
static Share *shares;
static size_t share_count, share_cap;
static int32_t *share_slots;
static size_t share_slot_cap;
static int32_t *scratch;
static size_t scratch_cap;

static int by_node(const void *a, const void *b) {
    int32_t x = *(const int32_t *)a, y = *(const int32_t *)b;
    return (x > y) - (x < y);
}

static bool share_add(const int32_t *at, uint32_t count, uint64_t excl) {
    if ((share_count + 1) * 2 > share_slot_cap) {
        size_t cap = share_slot_cap ? share_slot_cap * 2 : 1024;
        int32_t *grown = malloc(cap * sizeof(*grown));
        if (!grown) return false;
        memset(grown, 0xff, cap * sizeof(*grown));
        for (size_t i = 0; i < share_count; i++) {
            size_t j = shares[i].hash & (cap - 1);
            while (grown[j] >= 0) j = (j + 1) & (cap - 1);
            grown[j] = (int32_t)i;
        }
        free(share_slots);
        share_slots = grown;
        share_slot_cap = cap;
    }
    uint32_t h = fnv((const char *)at, count * sizeof(*at));
    size_t j = h & (share_slot_cap - 1);
    for (; share_slots[j] >= 0; j = (j + 1) & (share_slot_cap - 1)) {
        Share *s = &shares[share_slots[j]];
        if (s->hash == h && s->count == count && !memcmp(s->at, at, count * sizeof(*at))) {
            s->excl += excl;
            s->groups++;
            return true;
        }
    }
    if (share_count == share_cap) {
        size_t cap = share_cap ? share_cap * 2 : 256;
        Share *grown = realloc(shares, cap * sizeof(*grown));
        if (!grown) return false;
        shares = grown;
        share_cap = cap;
    }
    int32_t *copy = malloc(count * sizeof(*copy));
    if (!copy) return false;
    memcpy(copy, at, count * sizeof(*copy));
    shares[share_count] = (Share){copy, count, h, excl, 1};
    share_slots[j] = (int32_t)share_count++;
    return true;
}

// The lowest recorded folders holding the links of g, sorted, into scratch.
static int64_t group_places(const Group *g) {
    size_t n = 0;
    for (int32_t c = g->cells; c >= 0; c = cells[c].next) {
        int32_t up = dirs[cells[c].dir].up;
        if (up < 0) continue;
        if (n == scratch_cap) {
            size_t cap = scratch_cap ? scratch_cap * 2 : 64;
            int32_t *grown = realloc(scratch, cap * sizeof(*grown));
            if (!grown) return -1;
            scratch = grown;
            scratch_cap = cap;
        }
        scratch[n++] = up;
    }
    qsort(scratch, n, sizeof(*scratch), by_node);
    size_t kept = 0;
    for (size_t i = 0; i < n; i++)
        if (!kept || scratch[kept - 1] != scratch[i]) scratch[kept++] = scratch[i];
    return (int64_t)kept;
}

static void emit_share(char kind, uint64_t groups, uint32_t count, uint64_t excl, const char *where) {
    printf("%c\t0\t%" PRIu64 "\t%" PRIu32 "\t0\t0\t0\t%" PRIu64 "\t%s%c", kind, groups, count, excl, where, 0);
}

static void finish_groups(void) {
    for (size_t i = 0; i < dir_count; i++)
        dirs[i].up = dirs[i].recorded ? (int32_t)i : dirs[i].parent >= 0 ? dirs[dirs[i].parent].up : -1;
    for (size_t i = 0; i < links.cap; i++) {
        Group *g = &links.slots[i];
        if (!g->used || !g->total || g->seen < g->total || !g->bytes) continue;
        int64_t count = group_places(g);
        if (count < 0) return;  // out of memory: no carried shares
        // Always seen whole when walked again: nothing to carry.
        if (count >= 2 && !share_add(scratch, (uint32_t)count, g->bytes)) return;
    }
    for (size_t i = 0; i < share_count; i++) {
        Share *s = &shares[i];
        emit_share('g', s->groups, s->count, s->excl, "");
        for (uint32_t k = 0; k < s->count; k++) emit_share('m', 0, 0, 0, dirs[s->at[k]].path);
    }
}

static void lower_priority(void) {
    // Background work: lower CPU priority and the lowest best-effort I/O priority
    // (the idle class can starve on a busy disk).
    errno = 0;
    if (nice(10) == -1 && errno) errno = 0;
    syscall(SYS_ioprio_set, 1 /* IOPRIO_WHO_PROCESS */, 0, (2 << 13) | 7 /* IOPRIO_CLASS_BE, 7 */);
}

static int scan(const char *minimum) {
    min_bytes = strtoull(minimum, NULL, 10);
    lower_priority();
    size_t cap = 0, used = 0;
    char *input = NULL;
    for (;;) {
        if (used + 65536 > cap) {
            cap = cap ? cap * 2 : 1 << 20;
            char *grown = realloc(input, cap);
            if (!grown) return 1;
            input = grown;
        }
        ssize_t n = read(STDIN_FILENO, input + used, cap - used);
        if (n < 0 && errno == EINTR) continue;
        if (n < 0) return 1;
        if (n == 0) break;
        used += n;
    }
    // The read loop reserves space before checking EOF, even for a full last chunk.
    input[used++] = '\0';
    size_t records = 0;
    for (size_t i = 0; i < used; i++) records += !input[i];
    read_mounts();
    slot_cap = 1024;
    while (slot_cap < (records + mount_count) * 2 + 16) slot_cap <<= 1;
    slots = calloc(slot_cap, sizeof(*slots));
    char **roots = calloc(records + 1, sizeof(*roots));
    if (!slots || !roots) return 1;
    size_t root_count = 0;
    for (char *p = input; p < input + used;) {
        size_t n = strnlen(p, input + used - p);
        if (n > 1) {
            char kind = p[0], *rest = p + 1;
            if (kind == 'R') {
                roots[root_count++] = rest;
            } else {
                Totals t = {0};
                if (kind == 'P') {
                    uint64_t *fields[] = {&t.bytes, &t.files, &t.dirs, &t.unreadable, &t.attr, &t.excl};
                    for (int k = 0; k < 6; k++) {
                        if (k >= 4 && *rest == '-') {
                            t.unsized = true;
                            rest++;
                        } else {
                            *fields[k] = strtoull(rest, &rest, 10);
                        }
                        if (*rest == '\t') rest++;
                    }
                }
                Slot *s = lookup(rest, strlen(rest), true);
                if (!s) return 1;
                s->mark |= kind == 'T' ? MARK_TRACK : kind == 'P' ? MARK_PRUNE : kind == 'S' ? MARK_SKIP : 0;
                if (kind == 'P') s->stored = t;
            }
        }
        p += n + 1;
    }
    for (size_t r = 0; r < root_count; r++) {
        size_t len = strlen(roots[r]);
        if (!len || len >= PATH_CAP) continue;
        memcpy(path, roots[r], len + 1);
        while (len > 1 && path[len - 1] == '/') path[--len] = 0;
        struct stat st;
        memset(&st, 0, sizeof(st));
        Slot *mark = lookup(path, len, false);
        bool skip = mark && (mark->mark & MARK_SKIP);
        Totals t = {0};
        int error = 0;
        bool walked = false;
        if (skip) {
            if (lstat(path, &st) < 0) error = errno;
            else if (!S_ISDIR(st.st_mode)) error = ENOTDIR;
        } else {
            int fd = open(path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
            if (fd < 0) error = errno;
            else if (fstat(fd, &st) < 0) {
                error = errno;
                close(fd);
            } else {
                mark_binds(st.st_dev, path);
                // Children of "/" are "/name", not "//name".
                error = walk(fd, len == 1 ? 0 : len, st.st_dev, &t, 0);
                walked = true;
            }
        }
        memcpy(path, roots[r], len);
        path[len] = 0;
        if (missing(error)) emit('-', (Totals){0}, 0, path);
        else if (denied(error)) emit('x', (Totals){0, 0, 1, 1, 0, 0, false}, 0, path);
        else if (error) return error;
        else if (skip) emit('s', t, st.st_mtim.tv_sec, path);
        else {
            t.dirs++;
            emit('d', t, st.st_mtim.tv_sec, path);
            if (walked) dir_closed(frames[0].dir, true);
        }
    }
    finish_groups();
    fflush(stdout);
    return 0;
}

/* ---------- size: what deleting items would free ----------
   size MAX_ENTRIES MAX_MS SNAPSHOT PATH... [--skip SKIP...]
   Same arguments and output as on macOS. Walks each PATH without following any
   symlink (in the path or below it), stays on its file system, does not enter
   the SKIP folders and stops after MAX_ENTRIES entries or MAX_MS. Several paths
   are measured together, so hard links between them count as inside. Linux has
   no APFS clones or snapshots and reports no private size, so:
     allocated  bytes the item occupies, hard links counted once
     private    allocated less hard-linked files with links outside the item
     snapshots, cloned  always 0
     unknown    files counted, as none has a private size
   kind, linked, entries, unreadable, skipped, protected and partial are as on
   macOS. A single PATH that cannot be read prints error=<errno>. */
#define SIZE_DEPTH_CAP 256

typedef struct { bool used; dev_t dev; ino_t ino; uint64_t alloc; uint32_t seen, total; } Link;

typedef struct {
    uint64_t allocated, private_bytes, linked, unknown;
    uint64_t entries, unreadable, skipped, protected_hits, max_entries, deadline;
    const char *partial;
    dev_t device;
    Link *links;
    size_t link_cap, link_used;
    char **skip;
    int skip_count;
} SizeState;

static uint64_t now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000 + (uint64_t)ts.tv_nsec / 1000000;
}

static size_t link_slot(const Link *table, size_t cap, dev_t dev, ino_t ino) {
    size_t j = (size_t)(((uint64_t)ino ^ ((uint64_t)dev << 32)) * 0x9E3779B97F4A7C15ull) & (cap - 1);
    while (table[j].used && (table[j].dev != dev || table[j].ino != ino)) j = (j + 1) & (cap - 1);
    return j;
}

static Link *link_get(SizeState *s, dev_t dev, ino_t ino) {
    if ((s->link_used + 1) * 2 > s->link_cap) {
        size_t cap = s->link_cap ? s->link_cap * 2 : 256;
        Link *grown = calloc(cap, sizeof(*grown));
        if (!grown) return NULL;
        for (size_t i = 0; i < s->link_cap; i++)
            if (s->links[i].used) grown[link_slot(grown, cap, s->links[i].dev, s->links[i].ino)] = s->links[i];
        free(s->links);
        s->links = grown;
        s->link_cap = cap;
    }
    size_t j = link_slot(s->links, s->link_cap, dev, ino);
    if (!s->links[j].used) {
        s->links[j] = (Link){.used = true, .dev = dev, .ino = ino};
        s->link_used++;
    }
    return &s->links[j];
}

// One non-directory. Hard links are settled after the walk.
static bool size_file(SizeState *s, const struct stat *st) {
    uint64_t alloc = (uint64_t)st->st_blocks * 512;
    if (S_ISREG(st->st_mode)) s->unknown++;
    if (S_ISREG(st->st_mode) && st->st_nlink > 1) {
        Link *link = link_get(s, st->st_dev, st->st_ino);
        if (!link) return false;
        if (!link->seen++) {
            link->alloc = alloc;
            link->total = (uint32_t)st->st_nlink;
            s->allocated += alloc;
        }
        return true;
    }
    s->allocated += alloc;
    s->private_bytes += alloc;
    return true;
}

static bool size_skipped(const SizeState *s) {
    for (int i = 0; i < s->skip_count; i++)
        if (!strcmp(s->skip[i], path)) return true;
    return false;
}

// Takes ownership of fd.
static void size_walk(int fd, size_t len, SizeState *s, int depth) {
    if (depth > SIZE_DEPTH_CAP) {
        s->partial = "depth";
        close(fd);
        return;
    }
    DIR *dir = fdopendir(fd);
    if (!dir) {
        s->unreadable++;
        close(fd);
        return;
    }
    while (!s->partial) {
        if (now_ms() >= s->deadline) {
            s->partial = "time";
            break;
        }
        errno = 0;
        struct dirent *entry = readdir(dir);
        if (!entry) {
            if (errno) s->unreadable++;
            break;
        }
        const char *name = entry->d_name;
        if (name[0] == '.' && (!name[1] || (name[1] == '.' && !name[2]))) continue;
        if (++s->entries > s->max_entries) {
            s->entries--;
            s->partial = "entries";
            break;
        }
        struct stat st;
        if (fstatat(dirfd(dir), name, &st, AT_SYMLINK_NOFOLLOW | AT_NO_AUTOMOUNT)) {
            if (!missing(errno)) s->unreadable++;
            continue;
        }
        if (!S_ISDIR(st.st_mode)) {
            if (!size_file(s, &st)) s->partial = "memory";
            continue;
        }
        if (st.st_dev != s->device) {  // a mount point
            s->skipped++;
            continue;
        }
        size_t name_len = strlen(name);
        if (len + 1 + name_len >= PATH_CAP) {
            s->unreadable++;
            continue;
        }
        path[len] = '/';
        memcpy(path + len + 1, name, name_len + 1);
        if (size_skipped(s)) {
            s->protected_hits++;
        } else {
            int child = openat(dirfd(dir), name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
            if (child < 0) {
                if (errno == EMFILE || errno == ENFILE) s->partial = "depth";
                else if (!missing(errno)) s->unreadable++;
            } else {
                struct stat inner;
                if (fstat(child, &inner) || inner.st_dev != s->device || inner.st_ino != st.st_ino) {
                    s->skipped++;  // replaced or mounted over since the listing
                    close(child);
                } else {
                    size_walk(child, len + 1 + name_len, s, depth + 1);
                }
            }
        }
        path[len] = 0;
    }
    closedir(dir);
}

/* Open every component of root without following a symlink, so the item
   measured is the one the path names. Returns 0 or the errno that stopped it. */
static int size_root(SizeState *s, const char *root, char *kind) {
    size_t len = strlen(root);
    if (!len || len >= PATH_CAP || root[0] != '/') return EINVAL;
    memcpy(path, root, len + 1);
    while (len > 1 && path[len - 1] == '/') path[--len] = 0;
    int fd = open("/", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (fd < 0) return errno;
    char *part = path + 1, *last = strrchr(path, '/') + 1;
    while (part < last) {  // every folder above the item
        char *slash = strchr(part, '/');
        *slash = 0;
        int next = *part ? openat(fd, part, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC) : dup(fd);
        int error = errno;
        struct stat link;
        // With O_DIRECTORY a symlink fails as ENOTDIR; report it as one, as macOS does.
        if (next < 0 && error == ENOTDIR && !fstatat(fd, part, &link, AT_SYMLINK_NOFOLLOW) &&
            S_ISLNK(link.st_mode))
            error = ELOOP;
        *slash = '/';
        close(fd);
        if (next < 0) return error;
        fd = next;
        part = slash + 1;
    }
    struct stat st;
    if (!*last) {  // the root folder itself
        if (fstat(fd, &st)) {
            int error = errno;
            close(fd);
            return error;
        }
    } else if (fstatat(fd, last, &st, AT_SYMLINK_NOFOLLOW | AT_NO_AUTOMOUNT)) {
        int error = errno;
        close(fd);
        return error;
    }
    if (!S_ISDIR(st.st_mode)) {
        close(fd);
        *kind = S_ISREG(st.st_mode) ? 'f' : S_ISLNK(st.st_mode) ? 'l' : 'o';
        s->device = st.st_dev;
        s->entries++;
        if (!size_file(s, &st)) s->partial = "memory";
        return 0;
    }
    *kind = 'd';
    int dir = *last ? openat(fd, last, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC) : dup(fd);
    int error = errno;
    close(fd);
    if (dir < 0) return error;
    if (fstat(dir, &st)) {
        error = errno;
        close(dir);
        return error;
    }
    s->device = st.st_dev;
    size_walk(dir, len == 1 ? 0 : len, s, 0);
    return 0;
}

static int size_main(int argc, char **argv) {
    lower_priority();
    // Each nesting level keeps a folder open; allow the whole depth cap.
    struct rlimit files;
    if (!getrlimit(RLIMIT_NOFILE, &files) && files.rlim_cur < SIZE_DEPTH_CAP + 64) {
        files.rlim_cur = files.rlim_max < SIZE_DEPTH_CAP + 64 ? files.rlim_max : SIZE_DEPTH_CAP + 64;
        setrlimit(RLIMIT_NOFILE, &files);
    }
    SizeState s = {0};
    s.max_entries = strtoull(argv[0], NULL, 10);
    s.deadline = now_ms() + strtoull(argv[1], NULL, 10);
    int roots = 0;
    while (3 + roots < argc && strcmp(argv[3 + roots], "--skip")) roots++;
    if (3 + roots < argc) {
        s.skip = argv + 4 + roots;
        s.skip_count = argc - 4 - roots;
    }
    char kind = 'o';
    for (int r = 0; r < roots && !s.partial; r++) {
        int error = size_root(&s, argv[3 + r], &kind);
        if (error && roots == 1) {
            printf("error=%d\n", error);
            return 0;
        }
        if (error && !missing(error)) s.unreadable++;
    }
    if (roots > 1) kind = 'm';
    // Hard links: freed only when every link is inside the item.
    for (size_t i = 0; i < s.link_cap; i++) {
        Link *link = &s.links[i];
        if (!link->used) continue;
        if (link->seen >= link->total) s.private_bytes += link->alloc;
        else s.linked += link->alloc;
    }
    if (s.private_bytes > s.allocated) s.private_bytes = s.allocated;
    printf("kind=%c allocated=%" PRIu64 " private=%" PRIu64 " snapshots=0 linked=%" PRIu64
           " cloned=0 unknown=%" PRIu64 " entries=%" PRIu64 " unreadable=%" PRIu64
           " skipped=%" PRIu64 " protected=%" PRIu64 " partial=%s\n",
           kind, s.allocated, s.private_bytes, s.linked, s.unknown, s.entries, s.unreadable, s.skipped,
           s.protected_hits, s.partial ? s.partial : "no");
    free(s.links);
    return 0;
}

int main(int argc, char **argv) {
    if (argc > 2 && !strcmp(argv[2], "--own")) {  // Full Disk Access is macOS-only
        argv[2] = argv[1];
        argv++;
        argc--;
    }
    if (argc == 3 && !strcmp(argv[1], "scan")) return scan(argv[2]);
    if (argc > 5 && !strcmp(argv[1], "size")) return size_main(argc - 2, argv + 2);
    return 2;
}
