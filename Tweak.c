#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdarg.h>
#include <string.h>
#include <dlfcn.h>
#include <objc/runtime.h>
#include <objc/message.h>
#include <substrate.h>

#if defined(__arm64e__) && __has_include(<ptrauth.h>)
#include <ptrauth.h>
#endif

#define H120_DISPATCH_TIME_FOREVER (~0ULL)

typedef void (*set_bool_fn)(id, SEL, BOOL);
typedef void (*set_id_fn)(id, SEL, id);
typedef BOOL (*ret_bool_fn)(id, SEL);
typedef BOOL (*ret_bool_id_fn)(id, SEL, id);
typedef BOOL (*file_exists_dir_fn)(id, SEL, id, BOOL *);
typedef long (*ret_long_fn)(id, SEL);
typedef id (*ret_id_fn)(id, SEL);
typedef id (*ret_id_obj_fn)(id, SEL, id);
typedef id (*cdu_fn)(id, SEL, BOOL, BOOL);
typedef BOOL (*bundle_load_fn)(id, SEL);
typedef BOOL (*bundle_load_err_fn)(id, SEL, id *);
typedef Class (*bundle_principal_fn)(id, SEL);

extern unsigned char SecKeyVerifySignature(void *key, const void *algorithm, const void *signedData, const void *signature, void **error);
extern void dispatch_source_set_timer(void *source, uint64_t start, uint64_t interval, uint64_t leeway);

static FILE *(*orig_fopen)(const char *path, const char *mode) = NULL;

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

// 1. 放行 hello120hz / 0hello120hz 的 ECDSA 验签
static unsigned char (*orig_SecKeyVerifySignature)(void *key, const void *algorithm, const void *signedData, const void *signature, void **error);
static unsigned char hook_SecKeyVerifySignature(void *key, const void *algorithm, const void *signedData, const void *signature, void **error) {
    const char *caller = hello120_caller_name(__builtin_return_address(0));
    if (caller) {
        h120_log("[verify] proc=%s caller=%s -> forced TRUE\n",
                 getprogname() ? getprogname() : "?", caller);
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

// 3. 仅在 Preferences 进程追踪 hello120hz 读取的本地授权文件路径
static FILE *hook_fopen(const char *path, const char *mode) {
    const char *caller = hello120_caller_name(__builtin_return_address(0));
    FILE *res = orig_fopen(path, mode);
    if (caller && path) {
        h120_log("[fopen] %s -> %s (%s) = %s\n", caller, path, mode ? mode : "?", res ? "OK" : "NULL");
    }
    return res;
}

static ret_bool_id_fn orig_fileExists = NULL;
static BOOL hook_fileExists(id self, SEL _cmd, id path) {
    const char *caller = hello120_caller_name(__builtin_return_address(0));
    BOOL ok = orig_fileExists ? orig_fileExists(self, _cmd, path) : 0;
    if (caller) {
        h120_log("[fileExists] %s -> %s = %d\n", caller, nsstr_cstr(path), (int)ok);
    }
    return ok;
}

static file_exists_dir_fn orig_fileExistsDir = NULL;
static BOOL hook_fileExistsDir(id self, SEL _cmd, id path, BOOL *isDir) {
    const char *caller = hello120_caller_name(__builtin_return_address(0));
    BOOL ok = orig_fileExistsDir ? orig_fileExistsDir(self, _cmd, path, isDir) : 0;
    if (caller) {
        h120_log("[fileExistsDir] %s -> %s = %d\n", caller, nsstr_cstr(path), (int)ok);
    }
    return ok;
}

static ret_id_obj_fn orig_dataWithFile = NULL;
static id hook_dataWithFile(id self, SEL _cmd, id path) {
    const char *caller = hello120_caller_name(__builtin_return_address(0));
    id res = orig_dataWithFile ? orig_dataWithFile(self, _cmd, path) : NULL;
    if (caller) {
        h120_log("[dataWithFile] %s -> %s = %s\n", caller, nsstr_cstr(path), res ? "DATA" : "nil");
    }
    return res;
}

static ret_id_obj_fn orig_dictWithFile = NULL;
static id hook_dictWithFile(id self, SEL _cmd, id path) {
    const char *caller = hello120_caller_name(__builtin_return_address(0));
    id res = orig_dictWithFile ? orig_dictWithFile(self, _cmd, path) : NULL;
    if (caller) {
        h120_log("[dictWithFile] %s -> %s = %s\n", caller, nsstr_cstr(path), res ? "DICT" : "nil");
    }
    return res;
}

// 4. Hook 设置包核心授权方法与状态追踪
static BOOL hook_ret_yes(id self, SEL _cmd) { return 1; }
static BOOL hook_ret_no(id self, SEL _cmd) { return 0; }

static ret_bool_fn orig_root_YWBYWW = NULL;
static BOOL hook_root_YWBYWW(id self, SEL _cmd) {
    BOOL orig = orig_root_YWBYWW ? orig_root_YWBYWW(self, _cmd) : 0;
    h120_log("[hook] YWBYWW orig=%d -> forced 1\n", (int)orig);
    return 1;
}

static cdu_fn orig_root_CDUIUZ = NULL;
static id hook_root_CDUIUZ(id self, SEL _cmd, BOOL arg1, BOOL failed) {
    h120_log("[hook] CDUIUZ:(%d) failed:(%d) -> pass (%d, 0)\n", (int)arg1, (int)failed, (int)arg1);
    return orig_root_CDUIUZ ? orig_root_CDUIUZ(self, _cmd, arg1, 0) : NULL;
}

static ret_long_fn orig_root_YIAYGO = NULL;
static long hook_root_YIAYGO(id self, SEL _cmd) {
    long val = orig_root_YIAYGO ? orig_root_YIAYGO(self, _cmd) : 0;
    h120_log("[hook] YIAYGO orig=%ld\n", val);
    return val;
}

static ret_bool_id_fn orig_root_ZHUKMJ = NULL;
static BOOL hook_root_ZHUKMJ(id self, SEL _cmd, id blk) {
    BOOL ok = orig_root_ZHUKMJ ? orig_root_ZHUKMJ(self, _cmd, blk) : 0;
    h120_log("[hook] ZHUKMJ: orig=%d\n", (int)ok);
    return ok;
}

static set_id_fn orig_root_setNotice = NULL;
static void hook_root_setNotice(id self, SEL _cmd, id notice) {
    h120_log("[hook] setActivationNotice: %s\n", nsstr_cstr(notice));
    if (orig_root_setNotice) orig_root_setNotice(self, _cmd, notice);
}

static set_bool_fn orig_root_setFail = NULL;
static void hook_root_setFail(id self, SEL _cmd, BOOL v) {
    if (orig_root_setFail) orig_root_setFail(self, _cmd, 0);
}

static ret_id_fn orig_root_spec = NULL;
static id hook_root_spec(id self, SEL _cmd) {
    h120_log("[hook] root specifiers enter\n");
    id res = orig_root_spec ? orig_root_spec(self, _cmd) : NULL;
    h120_log("[hook] root specifiers exit\n");
    return res;
}

static ret_bool_fn orig_set_DKBPFL = NULL;
static BOOL hook_set_DKBPFL(id self, SEL _cmd) {
    BOOL ok = orig_set_DKBPFL ? orig_set_DKBPFL(self, _cmd) : 0;
    h120_log("[hook] DKBPFL orig=%d\n", (int)ok);
    return ok;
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
    int count = 0;

    if (has_own_method(rootCls, sel_registerName("YWBYWW"))) {
        MSHookMessageEx(rootCls, sel_registerName("YWBYWW"), (IMP)hook_root_YWBYWW, (IMP *)&orig_root_YWBYWW);
        count++;
    }
    if (has_own_method(rootCls, sel_registerName("CDUIUZ:failed:"))) {
        MSHookMessageEx(rootCls, sel_registerName("CDUIUZ:failed:"), (IMP)hook_root_CDUIUZ, (IMP *)&orig_root_CDUIUZ);
        count++;
    }
    if (has_own_method(rootCls, sel_registerName("YIAYGO"))) {
        MSHookMessageEx(rootCls, sel_registerName("YIAYGO"), (IMP)hook_root_YIAYGO, (IMP *)&orig_root_YIAYGO);
        count++;
    }
    if (has_own_method(rootCls, sel_registerName("ZHUKMJ:"))) {
        MSHookMessageEx(rootCls, sel_registerName("ZHUKMJ:"), (IMP)hook_root_ZHUKMJ, (IMP *)&orig_root_ZHUKMJ);
        count++;
    }
    if (has_own_method(rootCls, sel_registerName("setActivationNotice:"))) {
        MSHookMessageEx(rootCls, sel_registerName("setActivationNotice:"), (IMP)hook_root_setNotice, (IMP *)&orig_root_setNotice);
        count++;
    }
    if (has_own_method(rootCls, sel_registerName("revalidationFailed"))) {
        MSHookMessageEx(rootCls, sel_registerName("revalidationFailed"), (IMP)hook_ret_no, NULL);
        count++;
    }
    if (has_own_method(rootCls, sel_registerName("setRevalidationFailed:"))) {
        MSHookMessageEx(rootCls, sel_registerName("setRevalidationFailed:"), (IMP)hook_root_setFail, (IMP *)&orig_root_setFail);
        count++;
    }
    if (has_own_method(rootCls, sel_registerName("specifiers"))) {
        MSHookMessageEx(rootCls, sel_registerName("specifiers"), (IMP)hook_root_spec, (IMP *)&orig_root_spec);
        count++;
    }

    Class setCls = objc_getClass("H120SettingsListController");
    if (setCls && has_own_method(setCls, sel_registerName("DKBPFL"))) {
        MSHookMessageEx(setCls, sel_registerName("DKBPFL"), (IMP)hook_set_DKBPFL, (IMP *)&orig_set_DKBPFL);
        count++;
    }

    Class actCls = objc_getClass("H120ActivationController");
    if (actCls) {
        if (has_own_method(actCls, sel_registerName("activated"))) {
            MSHookMessageEx(actCls, sel_registerName("activated"), (IMP)hook_ret_yes, NULL);
            count++;
        }
        if (has_own_method(actCls, sel_registerName("setActivated:"))) {
            MSHookMessageEx(actCls, sel_registerName("setActivated:"), (IMP)hook_act_setAct, (IMP *)&orig_act_setAct);
            count++;
        }
    }

    h120_log("[hook] v1.0.6 hooked %d methods via %s\n", count, trigger);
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
    if (pname && (strcmp(pname, "Preferences") == 0 ||
                  strcmp(pname, "SpringBoard") == 0 ||
                  strcmp(pname, "backboardd") == 0)) {
        h120_log("[init] 00H120Bypass v1.0.6 loaded in %s\n", pname);
    }

    MSHookFunction((void *)SecKeyVerifySignature, (void *)hook_SecKeyVerifySignature, (void **)&orig_SecKeyVerifySignature);
    MSHookFunction((void *)dispatch_source_set_timer, (void *)hook_dispatch_source_set_timer, (void **)&orig_dispatch_source_set_timer);

    if (is_preferences_proc()) {
        MSHookFunction((void *)fopen, (void *)hook_fopen, (void **)&orig_fopen);

        Class fmCls = objc_getClass("NSFileManager");
        if (fmCls) {
            MSHookMessageEx(fmCls, sel_registerName("fileExistsAtPath:"), (IMP)hook_fileExists, (IMP *)&orig_fileExists);
            MSHookMessageEx(fmCls, sel_registerName("fileExistsAtPath:isDirectory:"), (IMP)hook_fileExistsDir, (IMP *)&orig_fileExistsDir);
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
