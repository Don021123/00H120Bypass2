#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdarg.h>
#include <string.h>
#include <dlfcn.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/stat.h>
#include <objc/runtime.h>
#include <objc/message.h>
#include <substrate.h>

#if defined(__arm64e__) && __has_include(<ptrauth.h>)
#include <ptrauth.h>
#endif

#define H120_DISPATCH_TIME_FOREVER (~0ULL)

typedef void (*set_bool_fn)(id, SEL, BOOL);
typedef BOOL (*ret_bool_fn)(id, SEL);
typedef BOOL (*ret_bool_id_fn)(id, SEL, id);
typedef id (*ret_id_obj_fn)(id, SEL, id);
typedef id (*cdu_fn)(id, SEL, BOOL, BOOL);
typedef BOOL (*bundle_load_fn)(id, SEL);
typedef BOOL (*bundle_load_err_fn)(id, SEL, id *);
typedef Class (*bundle_principal_fn)(id, SEL);

extern unsigned char SecKeyVerifySignature(void *key, const void *algorithm, const void *signedData, const void *signature, void **error);
extern const void *SecKeyCreateDecryptedData(void *key, const void *algorithm, const void *ciphertext, void **error);
extern uint32_t notify_register_check(const char *name, int *out_token);
extern uint32_t notify_get_state(int token, uint64_t *state64);
extern uint32_t notify_set_state(int token, uint64_t state64);
extern void dispatch_source_set_timer(void *source, uint64_t start, uint64_t interval, uint64_t leeway);

static __thread int g_in_trace = 0;
static __thread int g_in_ywbyww = 0;
static int g_tqfmms_dumped = 0;

static FILE *(*orig_fopen)(const char *path, const char *mode) = NULL;
static int (*orig_open)(const char *path, int oflag, ...) = NULL;
static int (*orig_openat)(int dirfd, const char *path, int oflag, ...) = NULL;
static int (*orig_access)(const char *path, int mode) = NULL;
static int (*orig_stat)(const char *path, struct stat *buf) = NULL;
static int (*orig_lstat)(const char *path, struct stat *buf) = NULL;
static void *(*orig_dlsym)(void *handle, const char *symbol) = NULL;
static uint32_t (*orig_notify_reg)(const char *name, int *out_token) = NULL;
static uint32_t (*orig_notify_get)(int token, uint64_t *state64) = NULL;
static uint32_t (*orig_notify_set)(int token, uint64_t state64) = NULL;
static const void *(*orig_SecKeyDecrypt)(void *key, const void *algorithm, const void *ciphertext, void **error) = NULL;

static int is_preferences_proc(void) {
    const char *p = getprogname();
    return (p && strcmp(p, "Preferences") == 0);
}

static const char *hello120_caller_name(void *ret) {
#if defined(__arm64e__) && __has_include(<ptrauth.h>)
    ret = ptrauth_strip(ret, ptrauth_key_return_address);
#endif
    Dl_info info;
    if (dladdr(ret, &info) && info.dli_fname && strstr(info.dli_fname, "hello120hz")) {
        const char *slash = strrchr(info.dli_fname, '/');
        return slash ? slash + 1 : info.dli_fname;
    }
    return NULL;
}

static const char *nsstr_cstr(id s) {
    if (!s) return "(nil)";
    SEL sel = sel_registerName("UTF8String");
    if (!((BOOL (*)(id, SEL, SEL))objc_msgSend)(s, sel_registerName("respondsToSelector:"), sel)) {
        return "(obj)";
    }
    const char *c = ((const char *(*)(id, SEL))objc_msgSend)(s, sel);
    return c ? c : "(null)";
}

static void h120_log(const char *fmt, ...) {
    FILE *(*fn)(const char *, const char *) = orig_fopen ? orig_fopen : fopen;
    FILE *fp = fn("/var/mobile/Documents/h120_debug.log", "a");
    if (!fp) {
        const char *tmpdir = getenv("TMPDIR");
        if (tmpdir && tmpdir[0] != '\0') {
            char path[512];
            snprintf(path, sizeof(path), "%s/h120_debug.log", tmpdir);
            fp = fn(path, "a");
        }
    }
    if (!fp) fp = fn("/tmp/h120_debug.log", "a");
    if (!fp) return;
    va_list ap;
    va_start(ap, fmt);
    vfprintf(fp, fmt, ap);
    va_end(ap);
    fflush(fp);
    fclose(fp);
}

static int has_own_method(Class cls, SEL sel) {
    unsigned int count = 0;
    Method *list = class_copyMethodList(cls, &count);
    int found = 0;
    if (list) {
        for (unsigned int i = 0; i < count; i++) {
            if (method_getName(list[i]) == sel) {
                found = 1;
                break;
            }
        }
        free(list);
    }
    return found;
}

static void dump_class_info(const char *name) {
    Class cls = objc_getClass(name);
    if (!cls) {
        h120_log("[dump] class %s = NULL\n", name);
        return;
    }
    Class super_cls = class_getSuperclass(cls);
    h120_log("=== Class %s : %s (proc=%s) ===\n",
             name, super_cls ? class_getName(super_cls) : "(none)",
             getprogname() ? getprogname() : "?");

    unsigned int icount = 0;
    Ivar *ivars = class_copyIvarList(cls, &icount);
    if (ivars) {
        for (unsigned int i = 0; i < icount; i++) {
            h120_log("  ivar %s (%s) @ +%td\n",
                     ivar_getName(ivars[i]),
                     ivar_getTypeEncoding(ivars[i]),
                     ivar_getOffset(ivars[i]));
        }
        free(ivars);
    }

    unsigned int mcount = 0;
    Method *methods = class_copyMethodList(cls, &mcount);
    if (methods) {
        for (unsigned int i = 0; i < mcount; i++) {
            h120_log("  - %s  [%s]\n",
                     sel_getName(method_getName(methods[i])),
                     method_getTypeEncoding(methods[i]));
        }
        free(methods);
    }

    Class meta = object_getClass((id)cls);
    unsigned int cmcount = 0;
    Method *cmethods = meta ? class_copyMethodList(meta, &cmcount) : NULL;
    if (cmethods) {
        for (unsigned int i = 0; i < cmcount; i++) {
            h120_log("  + %s  [%s]\n",
                     sel_getName(method_getName(cmethods[i])),
                     method_getTypeEncoding(cmethods[i]));
        }
        free(cmethods);
    }
}

// 1. 放行 ECDSA 验签 + 首次命中时转储 TQFMMS
static unsigned char (*orig_SecKeyVerifySignature)(void *key, const void *algorithm, const void *signedData, const void *signature, void **error);
static unsigned char hook_SecKeyVerifySignature(void *key, const void *algorithm, const void *signedData, const void *signature, void **error) {
    const char *caller = hello120_caller_name(__builtin_return_address(0));
    if (caller) {
        if (!g_in_trace) {
            g_in_trace = 1;
            h120_log("[verify] proc=%s caller=%s -> forced TRUE\n",
                     getprogname() ? getprogname() : "?", caller);
            if (!g_tqfmms_dumped && strstr(caller, "0hello120hz") && is_preferences_proc()) {
                g_tqfmms_dumped = 1;
                dump_class_info("TQFMMS");
            }
            g_in_trace = 0;
        }
        if (error) *error = NULL;
        return 1;
    }
    return orig_SecKeyVerifySignature(key, algorithm, signedData, signature, error);
}

// 2. 拦截 3 分钟后台自检定时器
static void (*orig_dispatch_source_set_timer)(void *source, uint64_t start, uint64_t interval, uint64_t leeway);
static void hook_dispatch_source_set_timer(void *source, uint64_t start, uint64_t interval, uint64_t leeway) {
    if (interval == 180000000000ULL && leeway == 250000000ULL) {
        orig_dispatch_source_set_timer(source, H120_DISPATCH_TIME_FOREVER, H120_DISPATCH_TIME_FOREVER, leeway);
        return;
    }
    orig_dispatch_source_set_timer(source, start, interval, leeway);
}

// 3. 追踪 RSA 解密与 Darwin notify 状态通信
static const void *hook_SecKeyDecrypt(void *key, const void *algorithm, const void *ciphertext, void **error) {
    const void *res = orig_SecKeyDecrypt(key, algorithm, ciphertext, error);
    if (!g_in_trace) {
        g_in_trace = 1;
        const char *caller = hello120_caller_name(__builtin_return_address(0));
        if (caller || g_in_ywbyww) {
            h120_log("[rsaDecrypt] proc=%s caller=%s yw=%d -> %s\n",
                     getprogname() ? getprogname() : "?",
                     caller ? caller : "indirect", g_in_ywbyww,
                     res ? "DATA" : "NULL");
        }
        g_in_trace = 0;
    }
    return res;
}

static uint32_t hook_notify_reg(const char *name, int *out_token) {
    uint32_t st = orig_notify_reg(name, out_token);
    if (!g_in_trace) {
        g_in_trace = 1;
        const char *caller = hello120_caller_name(__builtin_return_address(0));
        if (caller || g_in_ywbyww) {
            h120_log("[notify_reg] proc=%s caller=%s yw=%d name=%s tok=%d st=%u\n",
                     getprogname() ? getprogname() : "?",
                     caller ? caller : "indirect", g_in_ywbyww,
                     name ? name : "(null)", out_token ? *out_token : -1, st);
        }
        g_in_trace = 0;
    }
    return st;
}

static uint32_t hook_notify_get(int token, uint64_t *state64) {
    uint32_t st = orig_notify_get(token, state64);
    if (!g_in_trace) {
        g_in_trace = 1;
        const char *caller = hello120_caller_name(__builtin_return_address(0));
        if (caller || g_in_ywbyww) {
            h120_log("[notify_get] proc=%s caller=%s yw=%d tok=%d val=%llu st=%u\n",
                     getprogname() ? getprogname() : "?",
                     caller ? caller : "indirect", g_in_ywbyww,
                     token, state64 ? (unsigned long long)*state64 : 0ULL, st);
        }
        g_in_trace = 0;
    }
    return st;
}

static uint32_t hook_notify_set(int token, uint64_t state64) {
    uint32_t st = orig_notify_set(token, state64);
    if (!g_in_trace) {
        g_in_trace = 1;
        const char *caller = hello120_caller_name(__builtin_return_address(0));
        if (caller || g_in_ywbyww) {
            h120_log("[notify_set] proc=%s caller=%s yw=%d tok=%d val=%llu st=%u\n",
                     getprogname() ? getprogname() : "?",
                     caller ? caller : "indirect", g_in_ywbyww,
                     token, (unsigned long long)state64, st);
        }
        g_in_trace = 0;
    }
    return st;
}

// 4. 仅在 Preferences 内追踪 POSIX 与 Foundation（YWBYWW 期间无盲区全记录）
static FILE *hook_fopen(const char *path, const char *mode) {
    FILE *res = orig_fopen(path, mode);
    if (!g_in_trace) {
        g_in_trace = 1;
        const char *caller = hello120_caller_name(__builtin_return_address(0));
        if ((caller || g_in_ywbyww) && path) {
            h120_log("[fopen] %s yw=%d -> %s (%s) = %s\n",
                     caller ? caller : "indirect", g_in_ywbyww,
                     path, mode ? mode : "?", res ? "OK" : "NULL");
        }
        g_in_trace = 0;
    }
    return res;
}

static int hook_open(const char *path, int oflag, ...) {
    mode_t mode = 0;
    if (oflag & O_CREAT) {
        va_list ap;
        va_start(ap, oflag);
        mode = (mode_t)va_arg(ap, int);
        va_end(ap);
    }
    int fd = (oflag & O_CREAT) ? orig_open(path, oflag, mode) : orig_open(path, oflag);
    if (!g_in_trace) {
        g_in_trace = 1;
        const char *caller = hello120_caller_name(__builtin_return_address(0));
        if ((caller || g_in_ywbyww) && path) {
            h120_log("[open] %s yw=%d -> %s (0x%x) = %d\n",
                     caller ? caller : "indirect", g_in_ywbyww, path, oflag, fd);
        }
        g_in_trace = 0;
    }
    return fd;
}

static int hook_openat(int dirfd, const char *path, int oflag, ...) {
    mode_t mode = 0;
    if (oflag & O_CREAT) {
        va_list ap;
        va_start(ap, oflag);
        mode = (mode_t)va_arg(ap, int);
        va_end(ap);
    }
    int fd = (oflag & O_CREAT) ? orig_openat(dirfd, path, oflag, mode) : orig_openat(dirfd, path, oflag);
    if (!g_in_trace) {
        g_in_trace = 1;
        const char *caller = hello120_caller_name(__builtin_return_address(0));
        if ((caller || g_in_ywbyww) && path) {
            h120_log("[openat] %s yw=%d -> %s (0x%x) = %d\n",
                     caller ? caller : "indirect", g_in_ywbyww, path, oflag, fd);
        }
        g_in_trace = 0;
    }
    return fd;
}

static int hook_access(const char *path, int mode) {
    int r = orig_access(path, mode);
    if (!g_in_trace) {
        g_in_trace = 1;
        const char *caller = hello120_caller_name(__builtin_return_address(0));
        if ((caller || g_in_ywbyww) && path) {
            h120_log("[access] %s yw=%d -> %s = %d\n",
                     caller ? caller : "indirect", g_in_ywbyww, path, r);
        }
        g_in_trace = 0;
    }
    return r;
}

static int hook_stat(const char *path, struct stat *buf) {
    int r = orig_stat(path, buf);
    if (!g_in_trace) {
        g_in_trace = 1;
        const char *caller = hello120_caller_name(__builtin_return_address(0));
        if ((caller || g_in_ywbyww) && path) {
            h120_log("[stat] %s yw=%d -> %s = %d\n",
                     caller ? caller : "indirect", g_in_ywbyww, path, r);
        }
        g_in_trace = 0;
    }
    return r;
}

static int hook_lstat(const char *path, struct stat *buf) {
    int r = orig_lstat(path, buf);
    if (!g_in_trace) {
        g_in_trace = 1;
        const char *caller = hello120_caller_name(__builtin_return_address(0));
        if ((caller || g_in_ywbyww) && path) {
            h120_log("[lstat] %s yw=%d -> %s = %d\n",
                     caller ? caller : "indirect", g_in_ywbyww, path, r);
        }
        g_in_trace = 0;
    }
    return r;
}

static void *hook_dlsym(void *handle, const char *symbol) {
    void *res = orig_dlsym(handle, symbol);
    if (!g_in_trace) {
        g_in_trace = 1;
        const char *caller = hello120_caller_name(__builtin_return_address(0));
        if ((caller || g_in_ywbyww) && symbol) {
            h120_log("[dlsym] %s yw=%d -> %s = %p\n",
                     caller ? caller : "indirect", g_in_ywbyww, symbol, res);
        }
        g_in_trace = 0;
    }
    return res;
}

static ret_bool_id_fn orig_fileExists = NULL;
static BOOL hook_fileExists(id self, SEL _cmd, id path) {
    BOOL ok = orig_fileExists ? orig_fileExists(self, _cmd, path) : 0;
    if (!g_in_trace) {
        g_in_trace = 1;
        const char *caller = hello120_caller_name(__builtin_return_address(0));
        if (caller || g_in_ywbyww) {
            h120_log("[fileExists] %s yw=%d -> %s = %d\n",
                     caller ? caller : "indirect", g_in_ywbyww, nsstr_cstr(path), (int)ok);
        }
        g_in_trace = 0;
    }
    return ok;
}

static ret_id_obj_fn orig_dataWithFile = NULL;
static id hook_dataWithFile(id self, SEL _cmd, id path) {
    id res = orig_dataWithFile ? orig_dataWithFile(self, _cmd, path) : NULL;
    if (!g_in_trace) {
        g_in_trace = 1;
        const char *caller = hello120_caller_name(__builtin_return_address(0));
        if (caller || g_in_ywbyww) {
            h120_log("[dataWithFile] %s yw=%d -> %s = %s\n",
                     caller ? caller : "indirect", g_in_ywbyww, nsstr_cstr(path), res ? "DATA" : "nil");
        }
        g_in_trace = 0;
    }
    return res;
}

static ret_id_obj_fn orig_dictWithFile = NULL;
static id hook_dictWithFile(id self, SEL _cmd, id path) {
    id res = orig_dictWithFile ? orig_dictWithFile(self, _cmd, path) : NULL;
    if (!g_in_trace) {
        g_in_trace = 1;
        const char *caller = hello120_caller_name(__builtin_return_address(0));
        if (caller || g_in_ywbyww) {
            h120_log("[dictWithFile] %s yw=%d -> %s = %s\n",
                     caller ? caller : "indirect", g_in_ywbyww, nsstr_cstr(path), res ? "DICT" : "nil");
        }
        g_in_trace = 0;
    }
    return res;
}

// 5. 设置包 Hook
static BOOL hook_ret_yes(id self, SEL _cmd) { return 1; }
static BOOL hook_ret_no(id self, SEL _cmd) { return 0; }

static ret_bool_fn orig_root_YWBYWW = NULL;
static BOOL hook_root_YWBYWW(id self, SEL _cmd) {
    h120_log("[hook] YWBYWW >>> ENTER\n");
    g_in_ywbyww++;
    BOOL orig = orig_root_YWBYWW ? orig_root_YWBYWW(self, _cmd) : 0;
    g_in_ywbyww--;
    h120_log("[hook] YWBYWW <<< EXIT orig=%d -> forced 1\n", (int)orig);
    return 1;
}

static cdu_fn orig_root_CDUIUZ = NULL;
static id hook_root_CDUIUZ(id self, SEL _cmd, BOOL arg1, BOOL failed) {
    return orig_root_CDUIUZ ? orig_root_CDUIUZ(self, _cmd, arg1, 0) : NULL;
}

static set_bool_fn orig_root_setFail = NULL;
static void hook_root_setFail(id self, SEL _cmd, BOOL v) {
    if (orig_root_setFail) orig_root_setFail(self, _cmd, 0);
}

static set_bool_fn orig_act_setAct = NULL;
static void hook_act_setAct(id self, SEL _cmd, BOOL v) {
    if (orig_act_setAct) orig_act_setAct(self, _cmd, 1);
}

static int g_prefs_hooked = 0;

static void try_hook_prefs(const char *trigger) {
    if (g_prefs_hooked || !is_preferences_proc()) return;
    Class rootCls = objc_getClass("hello120hzPreRootListController");
    if (!rootCls) return;

    g_prefs_hooked = 1;
    if (!g_tqfmms_dumped) {
        g_tqfmms_dumped = 1;
        dump_class_info("TQFMMS");
    }

    if (has_own_method(rootCls, sel_registerName("YWBYWW")))
        MSHookMessageEx(rootCls, sel_registerName("YWBYWW"), (IMP)hook_root_YWBYWW, (IMP *)&orig_root_YWBYWW);
    if (has_own_method(rootCls, sel_registerName("CDUIUZ:failed:")))
        MSHookMessageEx(rootCls, sel_registerName("CDUIUZ:failed:"), (IMP)hook_root_CDUIUZ, (IMP *)&orig_root_CDUIUZ);
    if (has_own_method(rootCls, sel_registerName("revalidationFailed")))
        MSHookMessageEx(rootCls, sel_registerName("revalidationFailed"), (IMP)hook_ret_no, NULL);
    if (has_own_method(rootCls, sel_registerName("setRevalidationFailed:")))
        MSHookMessageEx(rootCls, sel_registerName("setRevalidationFailed:"), (IMP)hook_root_setFail, (IMP *)&orig_root_setFail);

    Class actCls = objc_getClass("H120ActivationController");
    if (actCls) {
        if (has_own_method(actCls, sel_registerName("activated")))
            MSHookMessageEx(actCls, sel_registerName("activated"), (IMP)hook_ret_yes, NULL);
        if (has_own_method(actCls, sel_registerName("setActivated:")))
            MSHookMessageEx(actCls, sel_registerName("setActivated:"), (IMP)hook_act_setAct, (IMP *)&orig_act_setAct);
    }
    h120_log("[hook] v1.0.8 ready via %s\n", trigger);
}

static bundle_load_fn orig_bundle_load = NULL;
static bundle_load_err_fn orig_bundle_loadErr = NULL;
static bundle_principal_fn orig_bundle_principal = NULL;

static BOOL hook_bundle_load(id self, SEL _cmd) {
    BOOL ok = orig_bundle_load ? orig_bundle_load(self, _cmd) : 0;
    if (ok && !g_prefs_hooked) try_hook_prefs("NSBundle.load");
    return ok;
}

static BOOL hook_bundle_loadErr(id self, SEL _cmd, id *err) {
    BOOL ok = orig_bundle_loadErr ? orig_bundle_loadErr(self, _cmd, err) : 0;
    if (ok && !g_prefs_hooked) try_hook_prefs("NSBundle.loadAndReturnError:");
    return ok;
}

static Class hook_bundle_principal(id self, SEL _cmd) {
    Class cls = orig_bundle_principal ? orig_bundle_principal(self, _cmd) : NULL;
    if (!g_prefs_hooked) try_hook_prefs("NSBundle.principalClass");
    return cls;
}

__attribute__((constructor))
static void h120_bypass_init(void) {
    const char *pname = getprogname();
    if (pname && (strcmp(pname, "Preferences") == 0 || strcmp(pname, "SpringBoard") == 0)) {
        h120_log("[init] 00H120Bypass v1.0.8 loaded in %s\n", pname);
    }

    MSHookFunction((void *)SecKeyVerifySignature, (void *)hook_SecKeyVerifySignature, (void **)&orig_SecKeyVerifySignature);
    MSHookFunction((void *)SecKeyCreateDecryptedData, (void *)hook_SecKeyDecrypt, (void **)&orig_SecKeyDecrypt);
    MSHookFunction((void *)notify_register_check, (void *)hook_notify_reg, (void **)&orig_notify_reg);
    MSHookFunction((void *)notify_get_state, (void *)hook_notify_get, (void **)&orig_notify_get);
    MSHookFunction((void *)notify_set_state, (void *)hook_notify_set, (void **)&orig_notify_set);
    MSHookFunction((void *)dispatch_source_set_timer, (void *)hook_dispatch_source_set_timer, (void **)&orig_dispatch_source_set_timer);

    if (is_preferences_proc()) {
        MSHookFunction((void *)fopen, (void *)hook_fopen, (void **)&orig_fopen);
        MSHookFunction((void *)open, (void *)hook_open, (void **)&orig_open);
        MSHookFunction((void *)openat, (void *)hook_openat, (void **)&orig_openat);
        MSHookFunction((void *)access, (void *)hook_access, (void **)&orig_access);
        MSHookFunction((void *)stat, (void *)hook_stat, (void **)&orig_stat);
        MSHookFunction((void *)lstat, (void *)hook_lstat, (void **)&orig_lstat);
        MSHookFunction((void *)dlsym, (void *)hook_dlsym, (void **)&orig_dlsym);

        Class fmCls = objc_getClass("NSFileManager");
        if (fmCls) {
            MSHookMessageEx(fmCls, sel_registerName("fileExistsAtPath:"), (IMP)hook_fileExists, (IMP *)&orig_fileExists);
        }
        Class dataMeta = object_getClass((id)objc_getClass("NSData"));
        if (dataMeta) {
            MSHookMessageEx(dataMeta, sel_registerName("dataWithContentsOfFile:"), (IMP)hook_dataWithFile, (IMP *)&orig_dataWithFile);
        }
        Class dictMeta = object_getClass((id)objc_getClass("NSDictionary"));
        if (dictMeta) {
            MSHookMessageEx(dictMeta, sel_registerName("dictionaryWithContentsOfFile:"), (IMP)hook_dictWithFile, (IMP *)&orig_dictWithFile);
        }

        Class nsBundle = objc_getClass("NSBundle");
        if (nsBundle) {
            MSHookMessageEx(nsBundle, sel_registerName("load"), (IMP)hook_bundle_load, (IMP *)&orig_bundle_load);
            MSHookMessageEx(nsBundle, sel_registerName("loadAndReturnError:"), (IMP)hook_bundle_loadErr, (IMP *)&orig_bundle_loadErr);
            MSHookMessageEx(nsBundle, sel_registerName("principalClass"), (IMP)hook_bundle_principal, (IMP *)&orig_bundle_principal);
        }
    }
}
