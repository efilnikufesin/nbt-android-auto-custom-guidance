/* Update from the phone over USB (2026-12-05): "Install update from phone" on the Android Auto page.
 * native_service switches the phone to accessory mode with the updater identity (nbt_android_auto --switch-update),
 * the NBT Updater app opens it and this side asks for the files of the release it downloaded:
 *   phone -> NBT  "NBTUPD1 <release>\n"            (once, when the app opened the accessory)
 *   NBT -> phone  "GET <name>\n"                    phone answers: 4-byte big-endian length + the bytes
 *   NBT -> phone  "MSG <text>\n"                    progress for the app's screen
 *   NBT -> phone  "END OK|ERR <text>\n"             the result
 * manifest.json must carry a valid signature (manifest.json.sig, ECDSA P-256, installer/make_payload.py --sign-key)
 * of the key below, and every file its SHA-256 from that manifest. All files are written as <target>.new first and only
 * renamed once every one arrived complete (the plugin manifest last, as the PC installer does): a pulled cable leaves
 * the installed version as it was.
 * SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0 */
#include "aa_update.h"
#include <mbedtls/pk.h>
#include <mbedtls/sha256.h>
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#ifndef RT_DIR /* overridable for a test on the PC */
#define RT_DIR "/var/opt/hmi/data/rw/NbtAndroidAutoRT"
#define PLUGIN_DIR "/var/opt/hmi/data/rw/Plugins/NbtAndroidAuto"
#define CARPANEL_DIR "/var/opt/hmi/data/rw/Plugins/NbtCarPanel"
#define STATUS_FILE "/fs/ram3/nbt-aa-update.log"
#endif
#define CHUNK 16384
#define MAX_MANIFEST 262144
#define MAX_FILES 64
#define MAX_FILE_SIZE (32UL << 20)

/* public half of the release signing key (private key: the maintainer's, never in the repository) */
static const char update_public_key[] =
    "-----BEGIN PUBLIC KEY-----\n"
    "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEUDlfVDLLbpdceYLq7vCJC/mAWDH3\n"
    "bKsAnsbOx/UFVOwGyflZyJddIPZyzjEKu1EFvrn5o5rEo6eJxxS4JmAEGw==\n"
    "-----END PUBLIC KEY-----\n";

/* JayJay3071's sound path: boot.sh turns it on when these are in RT_DIR (as SOUND_RT_FILES in nbt_aa_installer.py) */
static const char* const sound_files[] = {"nbt_a2i_play", "nbt_aa_wms", "nbt_ipod_tap", "nbt_aa_ipod", "iap.sh",
                                          "nbt_bt_inject", "bt-inject.sh"};

struct entry {
    char source[96], target[160], sha256[65], component[16];
    unsigned mode;
    unsigned long size;
};

struct link {
    nbt_update_io io;
    void* context;
    int connected;
    unsigned char buffer[CHUNK];
    unsigned have, at;
};

static struct entry entries[MAX_FILES];
static int entry_count;
static char version[64] = "?";

static void say(struct link* l, const char* format, ...)
{
    char text[200], line[220];
    va_list a;
    FILE* f;
    unsigned n;
    va_start(a, format);
    vsnprintf(text, sizeof(text), format, a);
    va_end(a);
    printf("UPDATE %s\n", text);
    f = fopen(STATUS_FILE, "a");
    if (f) {
        fprintf(f, "%s\n", text);
        fclose(f);
    }
    if (l && l->connected) {
        n = (unsigned)snprintf(line, sizeof(line), "MSG %s\n", text);
        if (n >= sizeof(line))
            n = sizeof(line) - 1;
        l->io(l->context, 0, (unsigned char*)line, &n);
    }
}

/* one line to the phone; never a multiple of 64 bytes, so it needs no zero-length packet at any USB speed */
static int send_line(struct link* l, const char* format, ...)
{
    char line[256];
    va_list a;
    int n;
    unsigned size;
    va_start(a, format);
    n = vsnprintf(line, sizeof(line) - 2, format, a);
    va_end(a);
    if (n < 0 || n > (int)sizeof(line) - 3)
        return 0;
    if ((n + 1) % 64 == 0)
        line[n++] = ' ';
    line[n++] = '\n';
    size = (unsigned)n;
    return l->io(l->context, 0, (unsigned char*)line, &size) == 1 && size == (unsigned)n;
}

static int fill(struct link* l)
{
    int tries;
    for (tries = 0; tries < 3; ++tries) {
        unsigned n = CHUNK;
        int r = l->io(l->context, 1, l->buffer, &n);
        if (r < 0)
            return 0;
        if (r == 1 && n) {
            l->have = n;
            l->at = 0;
            return 1;
        }
        if (r == 1)
            tries = -1; /* a zero-length packet ends a full transfer: not a failure */
    }
    return 0;
}

static int receive(struct link* l, unsigned char* out, unsigned long n)
{
    while (n) {
        unsigned take;
        if (l->at == l->have && !fill(l))
            return 0;
        take = l->have - l->at < n ? l->have - l->at : (unsigned)n;
        memcpy(out, l->buffer + l->at, take);
        l->at += take;
        out += take;
        n -= take;
    }
    return 1;
}

static int ask(struct link* l, const char* name, unsigned long* size)
{
    unsigned char b[4];
    if (!send_line(l, "GET %s", name) || !receive(l, b, 4))
        return 0;
    *size = ((unsigned long)b[0] << 24) | ((unsigned long)b[1] << 16) | ((unsigned long)b[2] << 8) | b[3];
    return 1;
}

static void hex(const unsigned char* d, char* out)
{
    int i;
    for (i = 0; i < 32; ++i)
        sprintf(out + 2 * i, "%02x", d[i]);
}

/* ---- manifest.json (as make_payload.py writes it) ---- */

static const char* skip(const char* p)
{
    while (*p == ' ' || *p == '\n' || *p == '\r' || *p == '\t')
        ++p;
    return p;
}

static const char* string(const char* p, char* out, size_t size)
{
    size_t n = 0;
    if (*p != '"')
        return 0;
    for (++p; *p && *p != '"'; ++p) {
        char c = *p;
        if (c == '\\') {
            c = *++p;
            if (c != '"' && c != '\\' && c != '/')
                return 0;
        }
        if (n + 1 >= size)
            return 0;
        out[n++] = c;
    }
    if (*p != '"')
        return 0;
    out[n] = 0;
    return p + 1;
}

static int safe_name(const char* s)
{
    const char* p;
    if (!*s || strstr(s, ".."))
        return 0;
    for (p = s; *p; ++p)
        if (!((*p >= 'a' && *p <= 'z') || (*p >= 'A' && *p <= 'Z') || (*p >= '0' && *p <= '9') || *p == '.' ||
              *p == '_' || *p == '-' || *p == '/'))
            return 0;
    return 1;
}

/* targets only directly inside the three folders the PC installer writes */
static int safe_target(const char* t)
{
    static const char* const dirs[] = {RT_DIR "/", PLUGIN_DIR "/", CARPANEL_DIR "/"};
    unsigned i;
    if (!safe_name(t))
        return 0;
    for (i = 0; i < 3; ++i) {
        size_t n = strlen(dirs[i]);
        if (!strncmp(t, dirs[i], n) && t[n] && !strchr(t + n, '/'))
            return 1;
    }
    return 0;
}

static int parse_manifest(const char* m)
{
    const char *p = strstr(m, "\"version\""), *files = strstr(m, "\"files\"");
    if (!files)
        return 0;
    if (p && p < files) {
        p = skip(p + 9);
        if (*p == ':' && !string(skip(p + 1), version, sizeof(version)))
            return 0;
    }
    p = skip(files + 7);
    if (*p != ':')
        return 0;
    p = skip(p + 1);
    if (*p != '[')
        return 0;
    p = skip(p + 1);
    entry_count = 0;
    while (*p == '{') {
        struct entry* e;
        int fields = 0;
        if (entry_count == MAX_FILES)
            return 0;
        e = &entries[entry_count];
        memset(e, 0, sizeof(*e));
        p = skip(p + 1);
        while (*p == '"') {
            char key[32], value[192];
            p = string(p, key, sizeof(key));
            if (!p)
                return 0;
            p = skip(p);
            if (*p != ':')
                return 0;
            p = skip(p + 1);
            if (*p == '"') {
                p = string(p, value, sizeof(value));
                if (!p)
                    return 0;
            } else {
                size_t n = 0;
                while (*p >= '0' && *p <= '9' && n < 15)
                    value[n++] = *p++;
                if (!n)
                    return 0;
                value[n] = 0;
            }
            if (!strcmp(key, "source") && strlen(value) < sizeof(e->source))
                strcpy(e->source, value), fields |= 1;
            else if (!strcmp(key, "target") && strlen(value) < sizeof(e->target))
                strcpy(e->target, value), fields |= 2;
            else if (!strcmp(key, "mode") && strlen(value) == 3 && strspn(value, "01234567") == 3)
                e->mode = (unsigned)strtoul(value, 0, 8), fields |= 4;
            else if (!strcmp(key, "size"))
                e->size = strtoul(value, 0, 10), fields |= 8;
            else if (!strcmp(key, "sha256") && strlen(value) == 64 && strspn(value, "0123456789abcdef") == 64)
                strcpy(e->sha256, value), fields |= 16;
            else if (!strcmp(key, "component") && strlen(value) < sizeof(e->component))
                strcpy(e->component, value);
            p = skip(p);
            if (*p == ',')
                p = skip(p + 1);
        }
        if (*p != '}' || fields != 31 || !safe_name(e->source) || !safe_target(e->target) ||
            e->size > MAX_FILE_SIZE)
            return 0;
        ++entry_count;
        p = skip(p + 1);
        if (*p == ',')
            p = skip(p + 1);
    }
    return *p == ']' && entry_count > 0;
}

static int signature_ok(const unsigned char* manifest, size_t size, const unsigned char* sig, size_t sig_size)
{
    mbedtls_pk_context key;
    unsigned char digest[32];
    int ok;
    mbedtls_pk_init(&key);
    ok = mbedtls_pk_parse_public_key(&key, (const unsigned char*)update_public_key, sizeof(update_public_key)) == 0 &&
         mbedtls_sha256(manifest, size, digest, 0) == 0 &&
         mbedtls_pk_verify(&key, MBEDTLS_MD_SHA256, digest, sizeof(digest), sig, sig_size) == 0;
    mbedtls_pk_free(&key);
    return ok;
}

static int file_sha256(const char* path, char* out)
{
    mbedtls_sha256_context c;
    unsigned char b[CHUNK], d[32];
    ssize_t n;
    int fd = open(path, O_RDONLY);
    if (fd < 0)
        return 0;
    mbedtls_sha256_init(&c);
    mbedtls_sha256_starts(&c, 0);
    while ((n = read(fd, b, sizeof(b))) > 0)
        mbedtls_sha256_update(&c, b, (size_t)n);
    close(fd);
    mbedtls_sha256_finish(&c, d);
    mbedtls_sha256_free(&c);
    hex(d, out);
    return n == 0;
}

/* <target>.new from the phone, checked against the manifest while it arrives and once more read back from flash */
static int fetch(struct link* l, const struct entry* e)
{
    char path[200], got[65];
    unsigned char d[32];
    unsigned long size, left;
    mbedtls_sha256_context c;
    int fd, ok = 1;
    if (!ask(l, e->source, &size) || size != e->size)
        return 0;
    snprintf(path, sizeof(path), "%s.new", e->target);
    fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd < 0)
        return 0;
    mbedtls_sha256_init(&c);
    mbedtls_sha256_starts(&c, 0);
    for (left = size; left && ok;) {
        unsigned take;
        if (l->at == l->have && !fill(l)) {
            ok = 0;
            break;
        }
        take = l->have - l->at < left ? l->have - l->at : (unsigned)left;
        mbedtls_sha256_update(&c, l->buffer + l->at, take);
        ok = write(fd, l->buffer + l->at, take) == (ssize_t)take;
        l->at += take;
        left -= take;
    }
    mbedtls_sha256_finish(&c, d);
    mbedtls_sha256_free(&c);
    if (fsync(fd) || close(fd))
        ok = 0;
    hex(d, got);
    if (ok && strcmp(got, e->sha256))
        ok = 0;
    if (ok && (!file_sha256(path, got) || strcmp(got, e->sha256)))
        ok = 0;
    if (!ok)
        unlink(path);
    return ok;
}

static void remove_new(const int* wanted)
{
    int i;
    char path[200];
    for (i = 0; i < entry_count; ++i)
        if (wanted[i]) {
            snprintf(path, sizeof(path), "%s.new", entries[i].target);
            unlink(path);
        }
}

static int ends_with(const char* s, const char* tail)
{
    size_t a = strlen(s), b = strlen(tail);
    return a >= b && !strcmp(s + a - b, tail);
}

static int shipped_rt(const char* name, const int* wanted)
{
    char target[160];
    int i;
    snprintf(target, sizeof(target), RT_DIR "/%s", name);
    for (i = 0; i < entry_count; ++i)
        if (wanted[i] && !strcmp(entries[i].target, target))
            return 1;
    return 0;
}

static int write_text(const char* path, const char* text)
{
    FILE* f = fopen(path, "w");
    int ok;
    if (!f)
        return 0;
    ok = fputs(text, f) >= 0;
    return fclose(f) == 0 && ok;
}

int nbt_update_run(nbt_update_io io, void* context)
{
    static struct link l;
    static unsigned char manifest[MAX_MANIFEST + 1];
    unsigned char sig[160];
    char release[64] = "";
    int wanted[MAX_FILES];
    int i, pass, count = 0, carpanel, ok;
    unsigned long size;
    time_t deadline = time(0) + 180;
    memset(&l, 0, sizeof(l));
    l.io = io;
    l.context = context;

    /* the app speaks first: the phone may still be asking whether NBT Updater may open the accessory */
    say(0, "Open NBT Updater on the phone (tap OK if Android asks)");
    while (!l.connected) {
        unsigned n = CHUNK;
        int r = io(context, 1, l.buffer, &n);
        if (r < 0 || time(0) > deadline) {
            say(0, r < 0 ? "The phone was unplugged" : "NBT Updater did not answer: is it installed on the phone?");
            return 3;
        }
        if (r == 1 && n >= 8 && !memcmp(l.buffer, "NBTUPD1", 7)) {
            unsigned k = 0;
            for (i = 8; i < (int)n && l.buffer[i] != '\n' && k + 1 < sizeof(release); ++i)
                if (l.buffer[i] >= ' ' && l.buffer[i] < 127)
                    release[k++] = (char)l.buffer[i];
            release[k] = 0;
            l.connected = 1;
        }
    }
    say(&l, "Connected to NBT Updater (%s)", *release ? release : "release ?");

    if (!ask(&l, "manifest.json", &size) || size == 0 || size > MAX_MANIFEST || !receive(&l, manifest, size)) {
        say(&l, "Could not read the package from the phone");
        send_line(&l, "END ERR no manifest");
        return 4;
    }
    manifest[size] = 0;
    {
        unsigned long sig_size;
        if (!ask(&l, "manifest.json.sig", &sig_size) || sig_size == 0 || sig_size > sizeof(sig) ||
            !receive(&l, sig, sig_size) || !signature_ok(manifest, size, sig, sig_size)) {
            say(&l, "The package is not signed for this head unit: nothing installed");
            send_line(&l, "END ERR bad signature");
            return 5;
        }
    }
    if (!parse_manifest((const char*)manifest)) {
        say(&l, "The package list is damaged: nothing installed");
        send_line(&l, "END ERR bad manifest");
        return 5;
    }
    /* the Car Panel's files only when the Car Panel is installed already (the PC installer's checkbox) */
    carpanel = access(CARPANEL_DIR, F_OK) == 0;
    for (i = 0; i < entry_count; ++i) {
        wanted[i] = strcmp(entries[i].component, "carpanel") || carpanel;
        count += wanted[i];
    }
    say(&l, "Package %s: %d files%s", version, count, carpanel ? " (with the Car Panel)" : "");
    mkdir(PLUGIN_DIR, 0755);

    for (i = 0, pass = 0; i < entry_count; ++i) {
        const char* leaf;
        if (!wanted[i])
            continue;
        leaf = strrchr(entries[i].target, '/') + 1;
        say(&l, "Copying %d of %d: %s", ++pass, count, leaf);
        if (!fetch(&l, &entries[i])) {
            remove_new(wanted);
            say(&l, "Copy of %s failed: nothing installed, the old version stays", leaf);
            send_line(&l, "END ERR copy of %s failed", entries[i].source);
            return 6;
        }
    }

    /* every file is complete: put them in place, the plugin's .manifest last (the HMI never sees a half package) */
    ok = 1;
    for (pass = 0; pass < 2; ++pass)
        for (i = 0; i < entry_count; ++i) {
            char path[200];
            if (!wanted[i] || ends_with(entries[i].target, ".manifest") != pass)
                continue;
            snprintf(path, sizeof(path), "%s.new", entries[i].target);
            if (chmod(path, entries[i].mode) || rename(path, entries[i].target)) {
                printf("UPDATE rename %s failed errno=%d\n", entries[i].target, errno);
                ok = 0;
            }
        }
    for (i = 0; i < (int)(sizeof(sound_files) / sizeof(sound_files[0])); ++i)
        if (!shipped_rt(sound_files[i], wanted)) {
            char path[160];
            snprintf(path, sizeof(path), RT_DIR "/%s", sound_files[i]);
            unlink(path);
        }
    if (access(RT_DIR "/vid.dpi", F_OK))
        write_text(RT_DIR "/vid.dpi", "100\n");
    unlink(RT_DIR "/disabled");
    if (shipped_rt("iap.sh", wanted))
        unlink(RT_DIR "/iap.off");
    {
        char line[80];
        snprintf(line, sizeof(line), "%s\n", version);
        ok = write_text(RT_DIR "/VERSION", line) && ok;
    }
    sync();
    if (!ok) {
        say(&l, "Some files could not be put in place: install again from the PC");
        send_line(&l, "END ERR rename failed");
        return 7;
    }
    say(&l, "Installed %s. Now restart the head unit: Restart system", version);
    send_line(&l, "END OK %s", version);
    return 0;
}
