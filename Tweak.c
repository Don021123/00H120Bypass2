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
typedef BOOL (*ret_bool_fn)(id, SEL);
typedef id (*ret_id_obj_fn)(id, SEL, id);
typedef id (*cdu_fn)(id, SEL, BOOL, BOOL);
typedef BOOL (*bundle_load_fn)(id, SEL);
typedef BOOL (*bundle_load_err_fn)(id, SEL, id *);
typedef Class (*bundle_principal_fn)(id, SEL);

extern unsigned char SecKeyVerifySignature(void *key, const void *algorithm, const void *signedData, const void *signature, void **error);
extern void dispatch_source_set_timer(void *source, uint64_t start, uint64_t interval, uint64_t leeway);

static __thread int g_in_trace = 0;
static __thread int g_in_ywbyww = 0;
static int g_tqfmms_dumped = 0;

static void *g_tracked_dicts[16];
static int g_tracked_idx = 0;

static void track_dict(id d) {
    if (!d) return;
    g_tracked_dicts[g_tracked_idx & 15] = (void *)d;
    g_tracked_idx++;
}

static int is_tracked_dict(id d) {
    if (!d) return 0;
    for (int i = 0; i < 16; i++) {
        if (g_tracked_dicts[i] == (void *)d) return 1;
    }
    return 0;
}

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
    FILE *fp = fopen("/var/mobile/Documents/h120_debug.log", "a");
    if (!fp) {
        const char *tmpdir = getenv("TMPDIR");
        if (tmpdir && tmpdir[0] != '\0') {
            char path[512];
            snprintf(path, sizeof(path), "%s/h120_debug.log", tmpdir);
            fp = fopen(path, "a");
        }
    }
    if (!fp) fp = fopen("/tmp/h120_debug.log", "a");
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
        h120_log("[dump] class %s = NULL (proc=%s)\n", name, getprogname() ? getprogname() : "?");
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

// 1. 放行 ECDSA 验签 + 首次命中 0hello120hz 时转储 TQFMMS
static unsigned char (*orig_SecKeyVerifySignature)(void *key, const void *algorithm, const void *signedData, const void *signature, void **error);
static unsigned char hook_SecKeyVerifySignature(void *key, const void *algorithm, const void *signedData, const void *signature, void **error) {
    const char *caller = hello120_caller_name(__builtin_return_address(0));
    if (caller) {
        if (!g_in_trace) {
            g_in_trace = 1;
            const char *pname = getprogname() ? getprogname() : "?";
            h120_log("[verify] proc=%s caller=%s -> forced TRUE\n", pname, caller);
            if (!g_tqfmms_dumped && strstr(caller, "0hello120hz") &&
                (strcmp(pname, "SpringBoard") == 0 || strcmp(pname, "Preferences") == 0)) {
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

// 3. 仅在 Preferences 内追踪 cn.zqbb.fix120hz.plist 字典被查询的每一个键名
static ret_id_obj_fn orig_dictWithFile = NULL;
static id hook_dictWithFile(id self, SEL _cmd, id path) {
    id res = orig_dictWithFile ? orig_dictWithFile(self, _cmd, path) : NULL;
    if (!g_in_trace) {
        g_in_trace = 1;
        const char *p = nsstr_cstr(path);
        const char *caller = hello120_caller_name(__builtin_return_address(0));
        if (res && p && strstr(p, "fix120hz.plist")) {
            track_dict(res);
            h120_log("[dictTrack] caller=%s yw=%d ptr=%p path=%s\n",
                     caller ? caller : "indirect", g_in_ywbyww, (void *)res, p);
        }
        g_in_trace = 0;
    }
    return res;
}

static void log_dict_lookup(const char *tag, id self, id key, id val, void *ret_addr) {
    if (__builtin_expect(g_in_trace == 0 && (g_in_ywbyww > 0 || is_tracked_dict(self)), 0)) {
        g_in_trace = 1;
        const char *caller = hello120_caller_name(ret_addr);
        h120_log("[%s] caller=%s yw=%d key=%s -> %s\n",
                 tag, caller ? caller : "indirect", g_in_ywbyww,
                 nsstr_cstr(key), val ? "HIT" : "nil");
        g_in_trace = 0;
    }
}

#define DEFINE_DICT_HOOK(NAME, TAG) \
static ret_id_obj_fn orig_##NAME = NULL; \
static id hook_##NAME(id self, SEL _cmd, id key) { \
    id val = orig_##NAME ? orig_##NAME(self, _cmd, key) : NULL; \
    log_dict_lookup(TAG, self, key, val, __builtin_return_address(0)); \
    return val; \
}

DEFINE_DICT_HOOK(nsdict_sub, "sub")
DEFINE_DICT_HOOK(dictI_sub, "subI")
DEFINE_DICT_HOOK(dictM_sub, "subM")
DEFINE_DICT_HOOK(dictI_get, "getI")
DEFINE_DICT_HOOK(dictM_get, "getM")
DEFINE_DICT_HOOK(dictS_get, "getS")
DEFINE_DICT_HOOK(dict0_get, "get0")

static void hook_dict_sel(const char *cls_name, const char *sel_name, IMP hook_fn, ret_id_obj_fn *orig_out) {
    Class cls = objc_getClass(cls_name);
    if (!cls) return;
    SEL sel = sel_registerName(sel_name);
    if (has_own_method(cls, sel)) {
        MSHookMessageEx(cls, sel, hook_fn, (IMP *)orig_out);
    }
}

// 4. 设置包 Hook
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
    h120_log("[hook] v1.0.9 ready via %s\n", trigger);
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
        h120_log("[init] 00H120Bypass v1.0.9 loaded in %s\n", pname);
    }

    MSHookFunction((void *)SecKeyVerifySignature, (void *)hook_SecKeyVerifySignature, (void **)&orig_SecKeyVerifySignature);
    MSHookFunction((void *)dispatch_source_set_timer, (void *)hook_dispatch_source_set_timer, (void **)&orig_dispatch_source_set_timer);

    if (is_preferences_proc()) {
        Class dictMeta = object_getClass((id)objc_getClass("NSDictionary"));
        if (dictMeta) {
            MSHookMessageEx(dictMeta, sel_registerName("dictionaryWithContentsOfFile:"), (IMP)hook_dictWithFile, (IMP *)&orig_dictWithFile);
        }

        hook_dict_sel("NSDictionary", "objectForKeyedSubscript:", (IMP)hook_nsdict_sub, &orig_nsdict_sub);
        hook_dict_sel("__NSDictionaryI", "objectForKeyedSubscript:", (IMP)hook_dictI_sub, &orig_dictI_sub);
        hook_dict_sel("__NSDictionaryM", "objectForKeyedSubscript:", (IMP)hook_dictM_sub, &orig_dictM_sub);
        hook_dict_sel("__NSDictionaryI", "objectForKey:", (IMP)hook_dictI_get, &orig_dictI_get);
        hook_dict_sel("__NSDictionaryM", "objectForKey:", (IMP)hook_dictM_get, &orig_dictM_get);
        hook_dict_sel("__NSSingleEntryDictionaryI", "objectForKey:", (IMP)hook_dictS_get, &orig_dictS_get);
        hook_dict_sel("__NSDictionary0", "objectForKey:", (IMP)hook_dict0_get, &orig_dict0_get);

        Class nsBundle = objc_getClass("NSBundle");
        if (nsBundle) {
            MSHookMessageEx(nsBundle, sel_registerName("load"), (IMP)hook_bundle_load, (IMP *)&orig_bundle_load);
            MSHookMessageEx(nsBundle, sel_registerName("loadAndReturnError:"), (IMP)hook_bundle_loadErr, (IMP *)&orig_bundle_loadErr);
            MSHookMessageEx(nsBundle, sel_registerName("principalClass"), (IMP)hook_bundle_principal, (IMP *)&orig_bundle_principal);
        }
    }
}
