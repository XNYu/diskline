#include <CoreServices/CoreServices.h>
#include <dirent.h>
#include <dlfcn.h>
#include <errno.h>
#include <spawn.h>
#include <sys/wait.h>
#include <fcntl.h>
#include <inttypes.h>
#include <libproc.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/attr.h>
#include <sys/proc_info.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/vnode.h>
#include <unistd.h>

static int writers(void) {
    int capacity = proc_listallpids(NULL, 0) + 256;
    int *pids = calloc(capacity, sizeof(*pids));
    if (!pids) return 1;
    int count = proc_listallpids(pids, capacity * sizeof(*pids));
    for (int i = 0; i < count; i++) {
        struct proc_bsdinfo info;
        struct rusage_info_v2 usage;
        int pid = pids[i];
        if (proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &info, sizeof(info)) != sizeof(info)
            || info.pbi_uid != getuid() || proc_pid_rusage(pid, RUSAGE_INFO_V2, (rusage_info_t *)&usage)) continue;
        char path[PROC_PIDPATHINFO_MAXSIZE] = {0};
        const char *name = info.pbi_name[0] ? info.pbi_name : info.pbi_comm;
        if (proc_pidpath(pid, path, sizeof(path)) > 0 && strrchr(path, '/')) name = strrchr(path, '/') + 1;
        // NUL framing preserves tabs, spaces and newlines in process names and paths.
        printf("%d\t%" PRIu64 "\t%" PRIu64 "\t%" PRIu64 "\t%s%c", pid,
               usage.ri_proc_start_abstime, info.pbi_start_tvsec, usage.ri_diskio_byteswritten, name, 0);
    }
    free(pids);
    return count > 0 ? 0 : 1;
}

static void changed(ConstFSEventStreamRef stream, void *ctx, size_t count, void *paths,
                    const FSEventStreamEventFlags flags[], const FSEventStreamEventId ids[]) {
    (void)stream; (void)ctx;
    char **names = paths;
    for (size_t i = 0; i < count; i++)
        printf("%u\t%" PRIu64 "\t%s%c", flags[i], (uint64_t)ids[i], names[i], 0);
    fflush(stdout);
}

static int watch(FSEventStreamEventId since, int count, char **paths) {
    CFMutableArrayRef roots = CFArrayCreateMutable(NULL, count, &kCFTypeArrayCallBacks);
    for (int i = 0; i < count; i++) {
        CFStringRef path = CFStringCreateWithFileSystemRepresentation(NULL, paths[i]);
        if (!path) continue;
        CFArrayAppendValue(roots, path);
        CFRelease(path);
    }
    FSEventStreamRef stream = FSEventStreamCreate(NULL, changed, NULL, roots, since, 4.0,
                                                  kFSEventStreamCreateFlagWatchRoot);
    CFRelease(roots);
    if (!stream) return 1;
    dispatch_queue_t queue = dispatch_queue_create("diskline.events", DISPATCH_QUEUE_SERIAL);
    FSEventStreamSetDispatchQueue(stream, queue);
    if (!FSEventStreamStart(stream)) return 1;
    // EOF on the parent-owned stdin pipe ends the helper, including after parent death.
    while (getchar() != EOF) {}
    FSEventStreamStop(stream);
    FSEventStreamInvalidate(stream);
    FSEventStreamRelease(stream);
    return 0;
}

/* ---------- file attributes shared by scan and size ---------- */

#ifndef ATTR_CMNEXT_CLONE_REFCNT
#define ATTR_CMNEXT_CLONE_REFCNT 0x00001000
#endif
#ifndef EF_SHARES_ALL_BLOCKS
#define EF_SHARES_ALL_BLOCKS 0x00000040
#endif
#define CLONE_ATTRS (ATTR_CMNEXT_PRIVATESIZE | ATTR_CMNEXT_CLONEID | ATTR_CMNEXT_EXT_FLAGS | ATTR_CMNEXT_CLONE_REFCNT)

typedef struct {
    uint32_t error;
    const char *name;
    size_t name_len;
    dev_t dev;
    fsobj_type_t type;
    uint64_t fileid, cloneid, flags;
    uint32_t nlink, refcnt;
    off_t alloc, priv;
    long mtime;
    bool has_dev, has_priv, has_flags, has_refcnt;
} SizeEntry;

// Older systems reject newer attributes: drop clone counts first, then clone
// details, then private sizes.
static attrgroup_t size_fallback(attrgroup_t cmnext) {
    if (cmnext & ATTR_CMNEXT_CLONE_REFCNT) return cmnext & ~(attrgroup_t)ATTR_CMNEXT_CLONE_REFCNT;
    if (cmnext & (ATTR_CMNEXT_CLONEID | ATTR_CMNEXT_EXT_FLAGS)) return ATTR_CMNEXT_PRIVATESIZE;
    return 0;
}

// One attribute group as laid out by getattrlist and getattrlistbulk.
static void size_parse(char *entry, SizeEntry *e) {
    char *field = entry + 4;
    attribute_set_t got;
    memcpy(&got, field, sizeof(got));
    field += sizeof(got);
    *e = (SizeEntry){.nlink = 1};
    if (got.commonattr & ATTR_CMN_ERROR) { memcpy(&e->error, field, 4); field += 4; }
    if (got.commonattr & ATTR_CMN_NAME) {
        attrreference_t ref;
        memcpy(&ref, field, sizeof(ref));
        e->name = field + ref.attr_dataoffset;
        e->name_len = ref.attr_length ? strnlen(e->name, ref.attr_length) : 0;
        field += sizeof(ref);
    }
    if (got.commonattr & ATTR_CMN_DEVID) { memcpy(&e->dev, field, sizeof(e->dev)); field += sizeof(e->dev); e->has_dev = true; }
    if (got.commonattr & ATTR_CMN_OBJTYPE) { memcpy(&e->type, field, sizeof(e->type)); field += sizeof(e->type); }
    if (got.commonattr & ATTR_CMN_MODTIME) {
        struct timespec mt;
        memcpy(&mt, field, sizeof(mt));
        field += sizeof(mt);
        e->mtime = mt.tv_sec;
    }
    if (got.commonattr & ATTR_CMN_FILEID) { memcpy(&e->fileid, field, 8); field += 8; }
    if (got.fileattr & ATTR_FILE_LINKCOUNT) { memcpy(&e->nlink, field, 4); field += 4; }
    if (got.fileattr & ATTR_FILE_ALLOCSIZE) { memcpy(&e->alloc, field, sizeof(e->alloc)); field += sizeof(e->alloc); }
    if (got.forkattr & ATTR_CMNEXT_PRIVATESIZE) { memcpy(&e->priv, field, sizeof(e->priv)); field += sizeof(e->priv); e->has_priv = true; }
    if (got.forkattr & ATTR_CMNEXT_CLONEID) { memcpy(&e->cloneid, field, 8); field += 8; }
    if (got.forkattr & ATTR_CMNEXT_EXT_FLAGS) { memcpy(&e->flags, field, 8); field += 8; e->has_flags = true; }
    if (got.forkattr & ATTR_CMNEXT_CLONE_REFCNT) { memcpy(&e->refcnt, field, 4); field += 4; e->has_refcnt = true; }
    if (e->priv > e->alloc) e->priv = e->alloc;
    if (e->priv < 0) e->priv = 0;
}

/* ---------- scan: three sizes per directory via getattrlistbulk ----------
   stdin carries NUL-framed control records:
     R<path>  scan root            T<path>  always report (previously recorded)
     S<path>  skip (privacy-protected until the owner opts in)
     P<bytes>\t<files>\t<dirs>\t<unreadable>\t<attributed>\t<exclusive>\t<path>
              unchanged subtree: reuse totals ("-" for a size not known)
   stdout carries NUL-framed records:
     kind\tbytes\tfiles\tdirs\tunreadable\tmtime\tattributed\texclusive\tpath
     d directory, f file, s skipped, x unreadable, p reused, - missing root, n progress,
     c charge: add <attributed> to the item at <path> and everything above it
     g shared groups: <files> clone families or hard-linked files seen whole,
       whose members sit in <dirs> recorded folders, listed by the <dirs> m
       records that follow (each the lowest recorded folder holding a member).
       <exclusive> is what they free together, at the lowest folder holding
       them all; <attributed> is the owner charge at <path> (empty: none).
       An incremental scan that reuses a subtree holding some members cannot
       see them whole, so the caller keeps these and carries them forward.
   attributed and exclusive are "-" when not known (a reused subtree without them,
   or a volume that does not report private sizes and clones).

   Sizes, per file (hard links split each by the link count, as bytes always was):
     bytes       allocated size; every clone in full (what du says)
     attributed  each block once: private bytes, plus shared bytes charged to one
                 owner. A full clone family (same clone ID, all blocks shared) is
                 owned by its oldest member, the file whose data the others were
                 cloned from (file ID <= clone ID). When it is gone, the oldest
                 member the scan saw owns it once the whole family was seen (a c
                 record). A file that shares only part of its blocks (a clone
                 edited later) keeps half its shared bytes: exact for one copy
                 and its original. An edited original whose copies are still
                 full clones keeps none of them: the copies' owner holds that
                 data (a negative c record). A file that never shared blocks
                 with another file counts in full, even when a snapshot also
                 holds it.
     exclusive   what deleting the folder frees, once snapshots holding it expire:
                 private bytes of shared files, all of a file that never shared
                 blocks, a hard-linked file once all its links are inside, and a
                 clone family's shared data once all its members are inside. The
                 shared part of partly shared files is never counted. */

typedef struct { uint64_t bytes, files, dirs, unreadable, attr, excl; bool unsized; } Totals;
enum { MARK_TRACK = 1, MARK_PRUNE = 2, MARK_SKIP = 4 };
typedef struct { char *key; size_t len; uint32_t hash; int mark; Totals stored; } Slot;
static Slot *slots;
static size_t slot_cap;
static uint64_t min_bytes, seen_files, next_progress = 65536;

#define PATH_CAP 16384
#define BULK_CAP (256 * 1024)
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
    // Exclusive can exceed attributed until owner charges (c records) arrive,
    // and by a few bytes where hard-link shares round down: the reader clamps.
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

/* Clone families and hard links. Exclusive needs the lowest folder holding
   every member: each open folder has a preorder number, and a group keeps the
   number and depth of the lowest open folder that holds all members seen so
   far. Folders above it on the walk stack are its ancestors exactly when their
   number is not larger. When the last member is seen, that folder is still
   open and its exclusive total takes the group's bytes. Groups spread over two
   scan roots get depth -1 and never count as exclusive here.

   Each group also lists the folders its members sit in (cells), as nodes of
   the folder tree with their parents. After the walk every member counts at
   the lowest recorded folder holding it (a folder the scan reported), which
   is what an incremental scan reuses or walks again. */
typedef struct { uint64_t pre; Totals *total; size_t len; int32_t dir; } Frame;
typedef struct {
    bool used, done, creator, full;
    int32_t depth, place, cells;
    uint32_t total, seen, refcnt;
    uint64_t key, pre, bytes, owner, clone, shared;
} Group;
typedef struct { Group *slots; size_t cap, used; } GroupSet;
typedef struct { int32_t dir; char *name; } Place;
// path is kept only for recorded folders; up is the lowest recorded one at or above.
typedef struct { int32_t parent, up; bool recorded; char *path; } Dir;
typedef struct { int32_t dir, next; } Cell;

static Frame *frames;
static size_t frame_cap;
static uint64_t preorder;
static GroupSet links, families, edited;
static Place *places;
static size_t place_count, place_cap;
static Dir *dirs;
static size_t dir_count, dir_cap;
static Cell *cells;
static size_t cell_count, cell_cap;
// The listing asks for clone IDs, counts and flags; private sizes only per file.
static attrgroup_t scan_cmnext = ATTR_CMNEXT_CLONEID | ATTR_CMNEXT_EXT_FLAGS | ATTR_CMNEXT_CLONE_REFCNT;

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
        set->slots[j] = (Group){.used = true, .key = key, .place = -1, .cells = -1, .owner = UINT64_MAX};
        set->used++;
    }
    return &set->slots[j];
}

static Group *group_find(const GroupSet *set, uint64_t key) {
    if (!set->cap) return NULL;
    size_t j = (size_t)(key * 0x9E3779B97F4A7C15ull) & (set->cap - 1);
    for (; set->slots[j].used; j = (j + 1) & (set->cap - 1))
        if (set->slots[j].key == key) return &set->slots[j];
    return NULL;
}

// Nothing more can be known about shared sizes in the folders still open.
static void sizes_lost(int depth) {
    for (int d = 0; d <= depth; d++) frames[d].total->unsized = true;
}

// A group member seen in the folder at depth: lower the group's folder to the
// lowest open folder holding it and that member.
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
    char *copy = strndup(path, frames[depth].len);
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

// A member of g sits in the folder dir.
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

// Where the lowest file ID of a family without its original sits: the folder
// at depth, and the file's name when the scan records the file itself.
static bool family_place(Group *g, int depth, const char *name, size_t name_len) {
    int32_t dir = frame_dir(depth);
    if (dir < 0) return false;
    if (g->place < 0) {
        if (place_count == place_cap) {
            size_t cap = place_cap ? place_cap * 2 : 1024;
            Place *grown = realloc(places, cap * sizeof(*grown));
            if (!grown) return false;
            places = grown;
            place_cap = cap;
        }
        places[place_count] = (Place){-1, NULL};
        g->place = (int32_t)place_count++;
    }
    Place *p = &places[g->place];
    free(p->name);
    p->dir = dir;
    p->name = name ? strndup(name, name_len) : NULL;
    return !name || p->name;
}

/* A full clone joins its family: at depth for exclusive, and from the folder
   at here (the folder being listed) for the owner. The original (file ID not
   above the clone ID: every copy was made after its data existed) owns the
   family and was charged when seen. A hard-linked clone joins once all its
   links were seen, and sits in the folders of its links (via, their cells). */
static bool family_join(uint64_t clone, uint32_t refcnt, uint64_t shared, uint64_t fileid, int depth,
                        int here, const char *name, size_t name_len, int32_t via) {
    Group *g = group_get(&families, clone);
    if (!g) return false;
    if (refcnt > g->total) g->total = refcnt;
    if (shared > g->bytes) g->bytes = shared;
    group_join(g, depth);
    if (via < 0 && !group_cell(g, frame_dir(here))) return false;
    for (int32_t c = via; c >= 0; c = cells[c].next)
        if (!group_cell(g, cells[c].dir)) return false;
    if (fileid <= clone) g->creator = true;
    else if (!g->creator && fileid < g->owner) {
        g->owner = fileid;
        if (!family_place(g, here, name, name_len)) return false;
    }
    if (!g->done && g->seen >= g->total && g->depth >= 0) {
        frames[g->depth].total->excl += g->bytes;
        g->done = true;
    }
    return true;
}

/* A file that shares only part of its blocks and has a clone ID above its file
   ID got its data stream after it existed: it was edited after sharing. When
   it is the original of a family whose copies are still full clones (its file
   ID is their clone ID), their owner holds the shared data, so it keeps only
   its private bytes: finish_groups takes back the half charged here. */
static bool edited_join(uint64_t fileid, uint64_t half, int depth, const char *name, size_t name_len) {
    Group *g = group_get(&edited, fileid);
    if (!g) return false;
    g->bytes = half;
    g->seen = g->total = 1;
    return family_place(g, depth, name, name_len) && group_cell(g, frame_dir(depth));
}

/* Private bytes of one partly shared file. The listing leaves them out:
   working them out walks every file's blocks and costs more than the rest of
   the listing together, and the other files do not need them. A full clone
   shares every block (none private); a file that never shared blocks with
   another counts in full whatever a snapshot holds. */
static bool private_size(int dirfd, const char *name, uint64_t alloc, uint64_t *priv) {
    struct attrlist al = {0};
    al.bitmapcount = ATTR_BIT_MAP_COUNT;
    al.commonattr = ATTR_CMN_RETURNED_ATTRS;
    al.forkattr = ATTR_CMNEXT_PRIVATESIZE;
    char buffer[64];
    if (getattrlistat(dirfd, name, &al, buffer, sizeof(buffer), FSOPT_NOFOLLOW | FSOPT_ATTR_CMN_EXTENDED))
        return false;
    attribute_set_t got;
    memcpy(&got, buffer + 4, sizeof(got));
    if (!(got.forkattr & ATTR_CMNEXT_PRIVATESIZE)) return false;
    off_t value;
    memcpy(&value, buffer + 4 + sizeof(got), sizeof(value));
    *priv = value < 0 ? 0 : (uint64_t)value > alloc ? alloc : (uint64_t)value;
    return true;
}

/* Sizes of one regular file listed in dirfd. Returns false when memory runs out. */
static bool scan_file(int dirfd, const SizeEntry *e, int depth, Totals *f, bool recorded) {
    uint64_t alloc = e->alloc > 0 ? (uint64_t)e->alloc : 0;
    uint32_t nlink = e->nlink > 1 ? e->nlink : 1;
    *f = (Totals){alloc / nlink, 1, 0, 0, 0, 0, false};
    bool may_share = e->has_flags && (e->flags & EF_MAY_SHARE_BLOCKS);
    if (!e->has_flags || (may_share && !e->has_refcnt)) {
        f->unsized = true;  // the volume cannot say what is shared
        return true;
    }
    bool full = may_share && (e->flags & EF_SHARES_ALL_BLOCKS) && e->refcnt > 1;
    bool creator = full && e->fileid <= e->cloneid;
    uint64_t priv = 0, attr, excl;
    // Unreadable now (replaced meanwhile): nothing private, the safe side for exclusive.
    if (may_share && !full && !private_size(dirfd, e->name, alloc, &priv)) priv = 0;
    uint64_t shared = may_share ? alloc - priv : 0;
    if (!may_share) attr = excl = alloc;  // shared with snapshots at most
    else if (full) attr = creator ? alloc : 0, excl = 0;
    else attr = priv + shared / 2, excl = priv;
    f->attr = attr / nlink;
    const char *name = recorded ? e->name : NULL;
    if (nlink == 1) {
        f->excl = excl;
        if (may_share && !full && shared && e->cloneid > e->fileid)
            return edited_join(e->fileid, shared / 2, depth, name, e->name_len);
        return !full || family_join(e->cloneid, e->refcnt, shared, e->fileid, depth, depth, name, e->name_len, -1);
    }
    // Hard links: the file is freed only with its last link, and joins its
    // clone family then, at the folder holding every link.
    Group *g = group_get(&links, e->fileid);
    if (!g) return false;
    if (!g->seen) {
        g->total = nlink;
        g->bytes = excl;
        g->full = full;
        g->clone = e->cloneid;
        g->refcnt = e->refcnt;
        g->shared = shared;
    }
    group_join(g, depth);
    if (!group_cell(g, frame_dir(depth))) return false;
    if (g->done || g->seen < g->total || g->depth < 0) return true;
    g->done = true;
    frames[g->depth].total->excl += g->bytes;
    return !g->full ||
           family_join(g->clone, g->refcnt, g->shared, g->key, g->depth, depth, name, e->name_len, g->cells);
}

static bool denied(int error) { return error == EPERM || error == EACCES; }
static bool missing(int error) { return error == ENOENT || error == ENOTDIR; }

/* The file system can interrupt an open or a listing (EINTR); each is tried a
   few times. A failure that ends the scan is reported with its path before
   the scan stops (e, errno, path), so the parent knows which folder it was. */
enum { EINTR_TRIES = 5 };
static int fail(const char *where, int error) {
    printf("e\t%d\t0\t0\t0\t0\t-\t-\t%s%c", error, where, 0);
    fflush(stdout);
    return error;
}
static int open_dir_at(int fd, const char *name) {
    int dir, tries = 0;
    do dir = openat(fd, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    while (dir < 0 && errno == EINTR && ++tries < EINTR_TRIES);
    return dir;
}

// Return errno on failure so the caller can distinguish absence from denied access.
static int walk(int fd, size_t len, dev_t device, Totals *total, int depth) {
    if ((size_t)depth >= frame_cap) {
        size_t cap = frame_cap ? frame_cap * 2 : 256;
        Frame *grown = realloc(frames, cap * sizeof(*grown));
        if (!grown) return ENOMEM;
        frames = grown;
        frame_cap = cap;
    }
    frames[depth] = (Frame){++preorder, total, len, -1};
    struct attrlist al = {0};
    al.bitmapcount = ATTR_BIT_MAP_COUNT;
    al.commonattr = ATTR_CMN_RETURNED_ATTRS | ATTR_CMN_NAME | ATTR_CMN_ERROR | ATTR_CMN_DEVID |
                    ATTR_CMN_OBJTYPE | ATTR_CMN_MODTIME | ATTR_CMN_FILEID;
    al.fileattr = ATTR_FILE_LINKCOUNT | ATTR_FILE_ALLOCSIZE;
    al.forkattr = scan_cmnext;
    char *buffer = malloc(BULK_CAP);
    if (!buffer) return ENOMEM;
    bool listed = false;
    int interrupted = 0;
    for (;;) {
        int count = getattrlistbulk(fd, &al, buffer, BULK_CAP, scan_cmnext ? FSOPT_ATTR_CMN_EXTENDED : 0);
        if (count < 0) {
            int error = errno;
            if (error == EINTR && ++interrupted < EINTR_TRIES) continue;
            if (error == EINVAL && scan_cmnext && !listed) {
                // Older systems: no clone counts, then no clone details (sizes unknown).
                scan_cmnext = scan_cmnext & ATTR_CMNEXT_CLONE_REFCNT
                                  ? scan_cmnext & ~(attrgroup_t)ATTR_CMNEXT_CLONE_REFCNT
                                  : 0;
                al.forkattr = scan_cmnext;
                continue;
            }
            free(buffer);
            // Rows already emitted from a partial listing cannot be committed.
            // An interruption stays EINTR: the parent scans again without this folder.
            int result = error == EINTR ? EINTR : listed ? EIO : error;
            return denied(result) || missing(result) ? result : fail(path, result);
        }
        interrupted = 0;
        listed = true;
        if (!count) break;
        char *entry = buffer;
        for (int i = 0; i < count; i++) {
            uint32_t length;
            memcpy(&length, entry, 4);
            SizeEntry e;
            size_parse(entry, &e);
            entry += length;
            dev_t dev = e.has_dev ? e.dev : device;
            if (missing(e.error)) continue;
            if (denied(e.error)) { total->unreadable++; continue; }
            if (e.error) {  // reported for the folder holding the entry
                free(buffer);
                return fail(path, (int)e.error);
            }
            if (!e.name_len || len + 1 + e.name_len >= PATH_CAP) {
                free(buffer);
                return fail(path, !e.name_len ? EIO : ENAMETOOLONG);
            }
            size_t child_len = len + 1 + e.name_len;
            path[len] = '/';
            memcpy(path + len + 1, e.name, e.name_len);
            path[child_len] = 0;
            Slot *mark = lookup(path, child_len, false);
            bool tracked = mark && mark->mark & MARK_TRACK;
            if (e.type == VREG) {
                uint64_t share = (e.alloc > 0 ? (uint64_t)e.alloc : 0) / (e.nlink > 1 ? e.nlink : 1);
                bool recorded = share >= min_bytes || tracked;
                Totals f;
                if (!scan_file(fd, &e, depth, &f, recorded)) sizes_lost(depth);
                add(total, f);
                if (recorded) emit('f', f, e.mtime, path);
                if (++seen_files >= next_progress) {
                    next_progress += 65536;
                    emit('n', (Totals){0, seen_files, 0, 0, 0, 0, false}, 0, "");
                    fflush(stdout);
                }
            } else if (e.type == VDIR && dev == device) {
                Totals sub = {0};
                if (mark && mark->mark & MARK_SKIP) {
                    emit('s', sub, e.mtime, path);
                } else if (mark && mark->mark & MARK_PRUNE) {
                    sub = mark->stored;
                    emit('p', sub, e.mtime, path);
                } else {
                    int child = open_dir_at(fd, e.name);
                    int error = child < 0 ? errno : walk(child, child_len, device, &sub, depth + 1);
                    if (child >= 0) close(child);
                    // The child's folder node, when a group member sat at or below it.
                    int32_t node = child >= 0 && (size_t)depth + 1 < frame_cap ? frames[depth + 1].dir : -1;
                    if (denied(error)) {
                        sub = (Totals){0, 0, 1, 1, 0, 0, false};
                        emit('x', sub, e.mtime, path);
                        dir_closed(node, false);
                    } else if (!error) {
                        sub.dirs++;
                        bool recorded = sub.bytes >= min_bytes || tracked;
                        if (recorded) emit('d', sub, e.mtime, path);
                        dir_closed(node, recorded);
                    } else if (missing(error)) {
                        dir_closed(node, false);
                    } else {
                        free(buffer);
                        // A walk that failed inside the child reported it there.
                        return child < 0 ? fail(path, error) : error;
                    }
                }
                add(total, sub);
            }
            path[len] = 0;
        }
    }
    free(buffer);
    return 0;
}

/* Groups seen whole, added up by where their owner charge goes and the
   recorded folders their members sit in. */
typedef struct {
    int32_t owner;     // folder node of the owner charge, -1 for none
    const char *name;  // the owner file's name when the scan records it
    int32_t *at;       // sorted lowest recorded folders of the members
    uint32_t count, hash;
    int64_t charge;    // negative for an edited original's half taken back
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

static uint32_t share_hash(int32_t owner, const char *name, const int32_t *at, uint32_t count) {
    uint32_t h = fnv((const char *)&owner, sizeof(owner));
    if (name) h = h * 31 + fnv(name, strlen(name));
    return count ? h * 31 + fnv((const char *)at, count * sizeof(*at)) : h;
}

static bool share_same(const Share *s, int32_t owner, const char *name, const int32_t *at, uint32_t count) {
    return s->owner == owner && s->count == count && (!count || !memcmp(s->at, at, count * sizeof(*at))) &&
           (s->name == name || (s->name && name && !strcmp(s->name, name)));
}

static bool share_add(int32_t owner, const char *name, const int32_t *at, uint32_t count, int64_t charge,
                      uint64_t excl) {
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
    uint32_t h = share_hash(owner, name, at, count);
    size_t j = h & (share_slot_cap - 1);
    for (; share_slots[j] >= 0; j = (j + 1) & (share_slot_cap - 1)) {
        Share *s = &shares[share_slots[j]];
        if (s->hash == h && share_same(s, owner, name, at, count)) {
            s->charge += charge;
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
    int32_t *copy = malloc((count ? count : 1) * sizeof(*copy));
    if (!copy) return false;
    if (count) memcpy(copy, at, count * sizeof(*copy));
    shares[share_count] = (Share){owner, name, copy, count, h, charge, excl, 1};
    share_slots[j] = (int32_t)share_count++;
    return true;
}

// The lowest recorded folders holding the members of g (and of also), sorted, into scratch.
static int64_t group_places(const Group *g, const Group *also) {
    size_t n = 0;
    for (int k = 0; k < 2; k++) {
        const Group *from = k ? also : g;
        for (int32_t c = from ? from->cells : -1; c >= 0; c = cells[c].next) {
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
    }
    qsort(scratch, n, sizeof(*scratch), by_node);
    size_t kept = 0;
    for (size_t i = 0; i < n; i++)
        if (!kept || scratch[kept - 1] != scratch[i]) scratch[kept++] = scratch[i];
    return (int64_t)kept;
}

// One group seen whole: its owner charge, and its shares when it spans folders.
static bool group_done(const Group *g, const Group *also, int64_t charge, int32_t owner, const char *name,
                       uint64_t excl) {
    int64_t count = group_places(g, also);
    if (count < 0) return false;
    if (count < 2) {  // always seen whole when walked again: only the charge matters
        return !charge || share_add(owner, name, NULL, 0, charge, 0);
    }
    return (!charge && !excl) || share_add(owner, name, scratch, (uint32_t)count, charge, excl);
}

static void emit_share(char kind, uint64_t groups, uint32_t count, int64_t charge, uint64_t excl,
                       const char *where) {
    printf("%c\t0\t%" PRIu64 "\t%" PRIu32 "\t0\t0\t%" PRId64 "\t%" PRIu64 "\t%s%c", kind, groups, count, charge,
           excl, where, 0);
}

// Where a charge to the member at place goes: its file when the scan records
// it, else the lowest recorded folder holding it (-1: none).
static int32_t place_owner(int32_t place, const char **name) {
    Place *p = &places[place];
    *name = NULL;
    if (p->name && dirs[p->dir].path) {
        *name = p->name;
        return p->dir;
    }
    return dirs[p->dir].up;
}

// The owner's path: its file when the scan records it, else its folder.
static const char *owner_path(const Share *s) {
    const char *dir = s->owner >= 0 ? dirs[s->owner].path : NULL;
    if (!dir) return "";
    if (!s->name) return dir;
    if (strlen(dir) + 1 + strlen(s->name) >= PATH_CAP) return NULL;
    snprintf(path, PATH_CAP, "%s/%s", dir, s->name);
    return path;
}

/* After the walk: families whose original was not seen are owned by their
   oldest member seen, once every member was (a c record); an edited original
   of such a family gives back the half of its shared bytes it was charged
   (a negative c record); and every group seen whole whose members sit in more
   than one recorded folder is reported (g and m records) for incremental
   scans to carry forward. */
static void finish_groups(void) {
    for (size_t i = 0; i < dir_count; i++)
        dirs[i].up = dirs[i].recorded ? (int32_t)i : dirs[i].parent >= 0 ? dirs[dirs[i].parent].up : -1;
    bool ok = true;
    for (size_t i = 0; ok && i < families.cap; i++) {
        Group *g = &families.slots[i];
        if (!g->used || !g->total || g->seen < g->total) continue;
        int64_t charge = 0;
        int32_t owner = -1;
        const char *name = NULL;
        if (!g->creator && g->place >= 0) {
            owner = place_owner(g->place, &name);
            if (owner >= 0) charge = (int64_t)g->bytes;
        }
        ok = group_done(g, NULL, charge, owner, name, g->bytes);
        // The edited original: its file ID is the copies' clone ID.
        Group *e = charge ? group_find(&edited, g->key) : NULL;
        if (ok && e && e->place >= 0 && (owner = place_owner(e->place, &name)) >= 0)
            ok = group_done(g, e, -(int64_t)e->bytes, owner, name, 0);
    }
    // Hard-linked full clones free nothing themselves: their family does.
    for (size_t i = 0; ok && i < links.cap; i++) {
        Group *g = &links.slots[i];
        if (g->used && g->total && g->seen >= g->total && g->bytes) ok = group_done(g, NULL, 0, -1, NULL, g->bytes);
    }
    if (!ok) return;  // out of memory: no carried shares, and the sizes are unknown anyway
    for (size_t i = 0; i < share_count; i++) {
        Share *s = &shares[i];
        const char *where = owner_path(s);
        if (!where) continue;
        if (s->charge) emit_share('c', s->groups, 0, s->charge, 0, where);
        if (s->count < 2) continue;
        emit_share('g', s->groups, s->count, s->charge, s->excl, where);
        for (uint32_t k = 0; k < s->count; k++) emit_share('m', 0, 0, 0, 0, dirs[s->at[k]].path);
    }
}

static int scan(const char *minimum) {
    min_bytes = strtoull(minimum, NULL, 10);
    setiopolicy_np(IOPOL_TYPE_DISK, IOPOL_SCOPE_PROCESS, IOPOL_UTILITY);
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
    slot_cap = 1024;
    while (slot_cap < records * 2 + 16) slot_cap <<= 1;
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
        Slot *mark = lookup(path, len, false);
        bool skip = mark && (mark->mark & MARK_SKIP);
        Totals t = {0};
        int error = 0;
        bool walked = false;  // a failed walk reported its own path
        if (skip) {
            if (lstat(path, &st) < 0) error = errno;
            else if (!S_ISDIR(st.st_mode)) error = ENOTDIR;
        } else {
            int fd = open_dir_at(AT_FDCWD, path);
            if (fd < 0) error = errno;
            else {
                walked = fstat(fd, &st) == 0;
                error = walked ? walk(fd, len, st.st_dev, &t, 0) : errno;
                close(fd);
            }
        }
        path[len] = 0;
        if (missing(error)) emit('-', (Totals){0}, 0, path);
        else if (denied(error)) emit('x', (Totals){0, 0, 1, 1, 0, 0, false}, 0, path);
        else if (error) return walked ? error : fail(path, error);
        else if (skip) emit('s', t, st.st_mtimespec.tv_sec, path);
        else {
            t.dirs++;
            emit('d', t, st.st_mtimespec.tv_sec, path);
            dir_closed(frames[0].dir, true);
        }
    }
    finish_groups();
    fflush(stdout);
    return 0;
}

/* ---------- size: what deleting items would free ----------
   size MAX_ENTRIES MAX_MS SNAPSHOT PATH... [--skip SKIP...]
   Walks each PATH without following any symlink, stays on its device, does
   not enter the SKIP folders and stops after MAX_ENTRIES entries or MAX_MS.
   Several paths are measured together, so hard links and clones shared
   between them count as inside. SNAPSHOT is the newest local snapshot's
   time in seconds (0: none): full clones written before it stay in it.
   Prints one line of key=value fields:
     kind       d folder, f file, l symlink (not followed), o other, m several
     allocated  bytes the item occupies, hard links counted once
     private    bytes no clone or snapshot outside the item shares
     snapshots  bytes held only by snapshots (files that share no blocks)
     linked     bytes of hard-linked files with links outside the item
     cloned     bytes of full clones (counted once) whose other clones are outside
     unknown    files without a private size (the volume does not report it)
     entries, unreadable, skipped (other volumes), protected (SKIP folders met)
     partial    no, entries, time, depth (nesting or open-file limit) or memory
   A single PATH that cannot be read prints error=<errno>; with several, an
   unreadable one counts as unreadable and a missing one is left out. */

#define SIZE_BULK_CAP (32 * 1024)
#define SIZE_DEPTH_CAP 256

typedef struct {
    bool used, may_share, full_clone;
    uint64_t key, clone, alloc, priv, held;
    uint32_t seen, total, refcnt;
    long mtime;  // oldest modification time among the members
} Shared;
typedef struct { Shared *slots; size_t cap, used; } SharedSet;

typedef struct {
    uint64_t allocated, private_bytes, snapshots, linked, cloned, unknown;
    uint64_t entries, unreadable, skipped, protected_hits, max_entries, deadline;
    long snapshot;
    const char *partial;
    dev_t device;
    attrgroup_t cmnext;
    SharedSet links, clones;
    char **skip;
    int skip_count;
} SizeState;

static uint64_t now_ms(void) { return clock_gettime_nsec_np(CLOCK_UPTIME_RAW) / 1000000; }

static Shared *shared_get(SharedSet *set, uint64_t key) {
    if ((set->used + 1) * 2 > set->cap) {
        size_t cap = set->cap ? set->cap * 2 : 256;
        Shared *grown = calloc(cap, sizeof(*grown));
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
        set->slots[j] = (Shared){.used = true, .key = key};
        set->used++;
    }
    return &set->slots[j];
}

// Full clones of one data stream are freed together when every clone is inside.
static bool size_clone(SizeState *s, uint64_t clone, uint32_t refcnt, uint64_t alloc, uint64_t priv,
                       long mtime) {
    Shared *group = shared_get(&s->clones, clone);
    if (!group) return false;
    if (!group->seen) {
        group->total = refcnt;
        group->alloc = alloc;
        group->mtime = mtime;
    }
    if (mtime < group->mtime) group->mtime = mtime;
    group->seen++;
    group->priv += priv;
    return true;
}

// Account for one non-directory. Hard links and clones are settled after the walk.
static bool size_file(SizeState *s, const SizeEntry *e) {
    uint64_t alloc = e->alloc > 0 ? (uint64_t)e->alloc : 0;
    uint64_t priv = e->has_priv ? (uint64_t)e->priv : alloc;
    // Without flags a shared file cannot be told from one held by a snapshot.
    bool may_share = !e->has_flags || (e->flags & EF_MAY_SHARE_BLOCKS);
    bool full_clone = e->type == VREG && e->has_flags && e->has_refcnt && e->refcnt > 1 &&
                      (e->flags & EF_SHARES_ALL_BLOCKS);
    if (e->type == VREG && e->nlink > 1) {
        Shared *link = shared_get(&s->links, e->fileid);
        if (!link) return false;
        if (!link->seen++) {
            *link = (Shared){.used = true, .key = e->fileid, .seen = 1, .total = e->nlink, .alloc = alloc,
                             .priv = priv, .held = alloc - priv, .may_share = may_share,
                             .full_clone = full_clone, .clone = e->cloneid, .refcnt = e->refcnt,
                             .mtime = e->mtime};
            s->allocated += alloc;
            if (!e->has_priv) s->unknown++;
        }
        return true;
    }
    s->allocated += alloc;
    if (!e->has_priv) s->unknown++;
    s->private_bytes += priv;
    if (!may_share) s->snapshots += alloc - priv;
    return !full_clone || size_clone(s, e->cloneid, e->refcnt, alloc, priv, e->mtime);
}

static bool size_skipped(const SizeState *s) {
    for (int i = 0; i < s->skip_count; i++)
        if (!strcmp(s->skip[i], path)) return true;
    return false;
}

static void size_walk(int fd, size_t len, SizeState *s, int depth) {
    if (depth > SIZE_DEPTH_CAP) {
        s->partial = "depth";
        return;
    }
    struct attrlist al = {0};
    al.bitmapcount = ATTR_BIT_MAP_COUNT;
    al.commonattr = ATTR_CMN_RETURNED_ATTRS | ATTR_CMN_NAME | ATTR_CMN_ERROR | ATTR_CMN_DEVID |
                    ATTR_CMN_OBJTYPE | ATTR_CMN_MODTIME | ATTR_CMN_FILEID;
    al.fileattr = ATTR_FILE_LINKCOUNT | ATTR_FILE_ALLOCSIZE;
    al.forkattr = s->cmnext;
    char *buffer = malloc(SIZE_BULK_CAP);
    if (!buffer) {
        s->unreadable++;
        return;
    }
    while (!s->partial) {
        if (now_ms() >= s->deadline) {
            s->partial = "time";
            break;
        }
        int count = getattrlistbulk(fd, &al, buffer, SIZE_BULK_CAP, s->cmnext ? FSOPT_ATTR_CMN_EXTENDED : 0);
        if (count < 0 && errno == EINTR) continue;
        if (count < 0 && errno == EINVAL && s->cmnext) {
            s->cmnext = size_fallback(s->cmnext);
            al.forkattr = s->cmnext;
            continue;
        }
        if (count < 0) {
            s->unreadable++;
            break;
        }
        if (!count) break;
        char *entry = buffer;
        for (int i = 0; i < count && !s->partial; i++) {
            uint32_t length;
            memcpy(&length, entry, 4);
            SizeEntry e;
            size_parse(entry, &e);
            entry += length;
            if (++s->entries > s->max_entries) {
                s->entries--;
                s->partial = "entries";
                break;
            }
            if (missing(e.error)) continue;
            if (e.error) {
                s->unreadable++;
                continue;
            }
            if (e.type != VDIR) {
                if (!size_file(s, &e)) s->partial = "memory";
                continue;
            }
            if (e.has_dev && e.dev != s->device) {
                s->skipped++;
                continue;
            }
            if (!e.name_len || len + 1 + e.name_len >= PATH_CAP) {
                s->unreadable++;
                continue;
            }
            size_t child_len = len + 1 + e.name_len;
            path[len] = '/';
            memcpy(path + len + 1, e.name, e.name_len);
            path[child_len] = 0;
            if (size_skipped(s)) {
                s->protected_hits++;
            } else {
                int child = openat(fd, e.name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
                struct stat st;
                if (child < 0) {
                    if (errno == EMFILE || errno == ENFILE) s->partial = "depth";
                    else if (!missing(errno)) s->unreadable++;
                } else if (fstat(child, &st) || st.st_dev != s->device) {
                    // A mount point reports the parent's device in the listing.
                    s->skipped++;
                    close(child);
                } else {
                    size_walk(child, child_len, s, depth + 1);
                    close(child);
                }
            }
            path[len] = 0;
        }
    }
    free(buffer);
}

// Add one root to the totals. Returns 0 or the errno that stopped it.
static int size_root(SizeState *s, const char *root, char *kind) {
    size_t len = strlen(root);
    if (!len || len >= PATH_CAP || root[0] != '/') return EINVAL;
    memcpy(path, root, len + 1);
    while (len > 1 && path[len - 1] == '/') path[--len] = 0;
    struct attrlist al = {0};
    al.bitmapcount = ATTR_BIT_MAP_COUNT;
    al.commonattr = ATTR_CMN_RETURNED_ATTRS | ATTR_CMN_DEVID | ATTR_CMN_OBJTYPE | ATTR_CMN_MODTIME | ATTR_CMN_FILEID;
    al.fileattr = ATTR_FILE_LINKCOUNT | ATTR_FILE_ALLOCSIZE;
    char buffer[1024];
    SizeEntry e;
    for (;;) {
        al.forkattr = s->cmnext;
        // FSOPT_NOFOLLOW_ANY refuses a symlink anywhere in the path.
        int rc = getattrlist(path, &al, buffer, sizeof(buffer),
                             FSOPT_NOFOLLOW_ANY | (s->cmnext ? FSOPT_ATTR_CMN_EXTENDED : 0));
        if (!rc) break;
        if (errno == EINVAL && s->cmnext) {
            s->cmnext = size_fallback(s->cmnext);
            continue;
        }
        return errno;
    }
    size_parse(buffer, &e);
    s->device = e.dev;
    if (e.type != VDIR) {
        *kind = e.type == VREG ? 'f' : e.type == VLNK ? 'l' : 'o';
        s->entries++;
        if (!size_file(s, &e)) s->partial = "memory";
        return 0;
    }
    *kind = 'd';
    int fd = open(path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW_ANY | O_CLOEXEC);
    if (fd < 0) return errno;
    struct stat st;
    if (!fstat(fd, &st)) s->device = st.st_dev;
    size_walk(fd, len, s, 0);
    close(fd);
    return 0;
}

static int size_main(int argc, char **argv) {
    setiopolicy_np(IOPOL_TYPE_DISK, IOPOL_SCOPE_PROCESS, IOPOL_UTILITY);
    // Each nesting level keeps a folder open; allow the whole depth cap.
    struct rlimit files;
    if (!getrlimit(RLIMIT_NOFILE, &files) && files.rlim_cur < SIZE_DEPTH_CAP + 64) {
        files.rlim_cur = files.rlim_max < SIZE_DEPTH_CAP + 64 ? files.rlim_max : SIZE_DEPTH_CAP + 64;
        setrlimit(RLIMIT_NOFILE, &files);
    }
    SizeState s = {0};
    s.max_entries = strtoull(argv[0], NULL, 10);
    s.deadline = now_ms() + strtoull(argv[1], NULL, 10);
    s.snapshot = strtol(argv[2], NULL, 10);
    s.cmnext = CLONE_ATTRS;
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
    for (size_t i = 0; i < s.links.cap; i++) {
        Shared *link = &s.links.slots[i];
        if (!link->used) continue;
        if (link->seen >= link->total) {
            s.private_bytes += link->priv;
            if (!link->may_share) s.snapshots += link->held;
            if (link->full_clone &&
                !size_clone(&s, link->clone, link->refcnt, link->alloc, link->priv, link->mtime))
                s.partial = "memory";
        } else {
            s.linked += link->alloc;
        }
    }
    // Full clones that all sit inside the item free their shared data once,
    // unless a snapshot taken after the data was written still holds it.
    for (size_t i = 0; i < s.clones.cap; i++) {
        Shared *group = &s.clones.slots[i];
        if (!group->used) continue;
        if (group->seen < group->total) s.cloned += group->alloc;
        else if (group->alloc <= group->priv) continue;
        else if (s.snapshot && group->mtime <= s.snapshot) s.snapshots += group->alloc - group->priv;
        else s.private_bytes += group->alloc - group->priv;
    }
    if (s.private_bytes > s.allocated) s.private_bytes = s.allocated;
    printf("kind=%c allocated=%" PRIu64 " private=%" PRIu64 " snapshots=%" PRIu64 " linked=%" PRIu64
           " cloned=%" PRIu64 " unknown=%" PRIu64 " entries=%" PRIu64 " unreadable=%" PRIu64
           " skipped=%" PRIu64 " protected=%" PRIu64 " partial=%s\n",
           kind, s.allocated, s.private_bytes, s.snapshots, s.linked, s.cloned, s.unknown, s.entries,
           s.unreadable, s.skipped, s.protected_hits, s.partial ? s.partial : "no");
    free(s.links.slots);
    free(s.clones.slots);
    return 0;
}

/* ---------- own: run as this binary's own responsible process ----------
   macOS attributes privacy checks to the responsible process, which for a
   helper is the interpreter that launched it. Respawning with responsibility
   disclaimed makes Full Disk Access granted to this binary (and only to it)
   apply, without granting anything to the parent.
   The child holds that access, so it gets a fixed environment instead of the
   caller's: nothing the caller sets (DYLD_INSERT_LIBRARIES and the like) can
   reach it. The scanner reads no other variable. */
static int run_as_self(char **argv) {
    if (getenv("DISKLINE_OWN")) return -1;  // already the respawned child
    int (*disclaim)(posix_spawnattr_t *, int) =
        (int (*)(posix_spawnattr_t *, int))dlsym(RTLD_DEFAULT, "responsibility_spawnattrs_setdisclaim");
    char exe[PROC_PIDPATHINFO_MAXSIZE];
    if (!disclaim || proc_pidpath(getpid(), exe, sizeof(exe)) <= 0) return 3;
    char own[] = "DISKLINE_OWN=1";
    char *child_env[] = {own, NULL};
    posix_spawnattr_t attr;
    if (posix_spawnattr_init(&attr)) return 3;
    pid_t pid;
    int rc = disclaim(&attr, 1);
    if (!rc) rc = posix_spawn(&pid, exe, NULL, &attr, argv, child_env);
    posix_spawnattr_destroy(&attr);
    if (rc) return 3;
    int status;
    while (waitpid(pid, &status, 0) < 0)
        if (errno != EINTR) return 3;
    return WIFEXITED(status) ? WEXITSTATUS(status) : 128 + WTERMSIG(status);
}

// 0: readable, 1: permission denied, 2: absent or inconclusive.
static int access_check(int count, char **paths) {
    bool permission_denied = false, unknown = false;
    for (int i = 0; i < count; i++) {
        DIR *dir = opendir(paths[i]);
        int error = errno;
        if (dir) {
            errno = 0;
            bool listed = readdir(dir) || !errno;
            error = errno;
            closedir(dir);
            if (listed) return 0;
        }
        if (denied(error)) permission_denied = true;
        else if (!missing(error)) unknown = true;
    }
    return permission_denied && !unknown ? 1 : 2;
}

int main(int argc, char **argv) {
    if (argc > 2 && !strcmp(argv[2], "--own")) {
        int rc = run_as_self(argv);
        if (rc >= 0) return rc;
        argv[2] = argv[1];  // respawned child: drop the flag and run in place
        argv++;
        argc--;
    }
    if (argc == 2 && !strcmp(argv[1], "writers")) return writers();
    if (argc == 3 && !strcmp(argv[1], "scan")) return scan(argv[2]);
    if (argc > 2 && !strcmp(argv[1], "access")) return access_check(argc - 2, argv + 2);
    if (argc > 5 && !strcmp(argv[1], "size")) return size_main(argc - 2, argv + 2);
    if (argc > 4 && !strcmp(argv[1], "watch") && !strcmp(argv[2], "--since"))
        return watch(strtoull(argv[3], NULL, 10), argc - 4, argv + 4);
    if (argc > 2 && !strcmp(argv[1], "watch")) return watch(kFSEventStreamEventIdSinceNow, argc - 2, argv + 2);
    return 2;
}
