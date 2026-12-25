#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdarg.h>
#include <string.h>
#include <dlfcn.h>
#include <objc/runtime.h>
#include <substrate.h>

#if defined(__arm64e__) && __has_include(<ptrauth.h>)
#include <ptrauth.h>
#endif

#define H120_DISPATCH_TIME_FOREVER (~0ULL)

typedef void (*set_bool_fn)(id, SEL, BOOL);
typedef id (*specifiers_fn)(id, SEL);
typedef void (*view_will_appear_fn)(id, SEL, BOOL);
typedef BOOL (*bundle_load_fn)(id, SEL);
typedef BOOL (*bundle_load_err_fn)(id, SEL, id *);
typedef Class (*bundle_principal_fn)(id, SEL);

extern unsigned char SecKeyVerifySignature(void *key, const void *algorithm, const void *signedData, const void *signature, void **error);
extern void dispatch_source_set_timer(void *source, uint64_t start, uint64_t interval, uint64_t leeway);

static int is_preferences_proc(void) {
    const char *p = getprogname();
    return (p && strcmp(p, "Preferences") == 0);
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

static void force_ivars(id self) {
    if (!self) return;
    Class cls = object_getClass(self);
    Ivar iv_act = class_getInstanceVariable(cls, "_activated");
    if (iv_act) {
        *((signed char *)((uint8_t *)self + ivar_getOffset(iv_act))) = 1;
    }
    Ivar iv_fail = class_getInstanceVariable(cls, "_revalidationFailed");
    if (iv_fail) {
        *((signed char *)((uint8_t *)self + ivar_getOffset(iv_fail))) = 0;
    }
}

static void dump_class_info(const char *name) {
    Class cls = objc_getClass(name);
    if (!cls) {
        h120_log("[dump] class %s = NULL\n", name);
        return;
    }
    Class super_cls = class_getSuperclass(cls);
    h120_log("=== Class %s : %s ===\n", name, super_cls ? class_getName(super_cls) : "(none)");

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

static unsigned char (*orig_SecKeyVerifySignature)(void *key, const void *algorithm, const void *signedData, const void *signature, void **error);
static unsigned char hook_SecKeyVerifySignature(void *key, const void *algorithm, const void *signedData, const void *signature, void **error) {
    void *ret = __builtin_return_address(0);
#if defined(__arm64e__) && __has_include(<ptrauth.h>)
    ret = ptrauth_strip(ret, ptrauth_key_return_address);
#endif
    Dl_info info;
    if (dladdr(ret, &info) && info.dli_fname && strstr(info.dli_fname, "hello120hz")) {
        h120_log("[verify] proc=%s caller=%s -> forced TRUE\n",
                 getprogname() ? getprogname() : "?",
                 info.dli_fname);
        if (error) *error = NULL;
        return 1;
    }
    return orig_SecKeyVerifySignature(key, algorithm, signedData, signature, error);
}

static void (*orig_dispatch_source_set_timer)(void *source, uint64_t start, uint64_t interval, uint64_t leeway);
static void hook_dispatch_source_set_timer(void *source, uint64_t start, uint64_t interval, uint64_t leeway) {
    if (interval == 180000000000ULL && leeway == 250000000ULL) {
        orig_dispatch_source_set_timer(source, H120_DISPATCH_TIME_FOREVER, H120_DISPATCH_TIME_FOREVER, leeway);
        return;
    }
    orig_dispatch_source_set_timer(source, start, interval, leeway);
}

static BOOL hook_ret_yes(id self, SEL _cmd) { return 1; }
static BOOL hook_ret_no(id self, SEL _cmd) { return 0; }

static set_bool_fn orig_root_setAct = NULL, orig_root_setFail = NULL;
static specifiers_fn orig_root_spec = NULL;
static view_will_appear_fn orig_root_vwa = NULL;

static void hook_root_setAct(id self, SEL _cmd, BOOL v) {
    if (orig_root_setAct) orig_root_setAct(self, _cmd, 1);
    force_ivars(self);
}
static void hook_root_setFail(id self, SEL _cmd, BOOL v) {
    if (orig_root_setFail) orig_root_setFail(self, _cmd, 0);
    force_ivars(self);
}
static id hook_root_spec(id self, SEL _cmd) {
    force_ivars(self);
    h120_log("[hook] root specifiers called\n");
    id res = orig_root_spec ? orig_root_spec(self, _cmd) : NULL;
    force_ivars(self);
    return res;
}
static void hook_root_vwa(id self, SEL _cmd, BOOL animated) {
    force_ivars(self);
    if (orig_root_vwa) orig_root_vwa(self, _cmd, animated);
    force_ivars(self);
}

static set_bool_fn orig_set_setAct = NULL, orig_set_setFail = NULL;
static specifiers_fn orig_set_spec = NULL;
static view_will_appear_fn orig_set_vwa = NULL;

static void hook_set_setAct(id self, SEL _cmd, BOOL v) {
    if (orig_set_setAct) orig_set_setAct(self, _cmd, 1);
    force_ivars(self);
}
static void hook_set_setFail(id self, SEL _cmd, BOOL v) {
    if (orig_set_setFail) orig_set_setFail(self, _cmd, 0);
    force_ivars(self);
}
static id hook_set_spec(id self, SEL _cmd) {
    force_ivars(self);
    h120_log("[hook] settings specifiers called\n");
    id res = orig_set_spec ? orig_set_spec(self, _cmd) : NULL;
    force_ivars(self);
    return res;
}
static void hook_set_vwa(id self, SEL _cmd, BOOL animated) {
    force_ivars(self);
    if (orig_set_vwa) orig_set_vwa(self, _cmd, animated);
    force_ivars(self);
}

static set_bool_fn orig_act_setAct = NULL, orig_act_setFail = NULL;
static void hook_act_setAct(id self, SEL _cmd, BOOL v) {
    if (orig_act_setAct) orig_act_setAct(self, _cmd, 1);
    force_ivars(self);
}
static void hook_act_setFail(id self, SEL _cmd, BOOL v) {
    if (orig_act_setFail) orig_act_setFail(self, _cmd, 0);
    force_ivars(self);
}

static int hook_one_class(const char *cls_name,
                          set_bool_fn h_setAct, set_bool_fn *o_setAct,
                          set_bool_fn h_setFail, set_bool_fn *o_setFail,
                          specifiers_fn h_spec, specifiers_fn *o_spec,
                          view_will_appear_fn h_vwa, view_will_appear_fn *o_vwa) {
    Class cls = objc_getClass(cls_name);
    if (!cls) return 0;

    int count = 0;
    SEL s_act = sel_registerName("activated");
    SEL s_setAct = sel_registerName("setActivated:");
    SEL s_fail = sel_registerName("revalidationFailed");
    SEL s_setFail = sel_registerName("setRevalidationFailed:");
    SEL s_spec = sel_registerName("specifiers");
    SEL s_vwa = sel_registerName("viewWillAppear:");

    if (has_own_method(cls, s_act)) {
        MSHookMessageEx(cls, s_act, (IMP)hook_ret_yes, NULL);
        count++;
    }
    if (h_setAct && has_own_method(cls, s_setAct)) {
        MSHookMessageEx(cls, s_setAct, (IMP)h_setAct, (IMP *)o_setAct);
        count++;
    }
    if (has_own_method(cls, s_fail)) {
        MSHookMessageEx(cls, s_fail, (IMP)hook_ret_no, NULL);
        count++;
    }
    if (h_setFail && has_own_method(cls, s_setFail)) {
        MSHookMessageEx(cls, s_setFail, (IMP)h_setFail, (IMP *)o_setFail);
        count++;
    }
    if (h_spec && has_own_method(cls, s_spec)) {
        MSHookMessageEx(cls, s_spec, (IMP)h_spec, (IMP *)o_spec);
        count++;
    }
    if (h_vwa && has_own_method(cls, s_vwa)) {
        MSHookMessageEx(cls, s_vwa, (IMP)h_vwa, (IMP *)o_vwa);
        count++;
    }
    return count;
}

static int g_prefs_hooked = 0;

static void try_hook_prefs(const char *trigger) {
    if (g_prefs_hooked || !is_preferences_proc()) return;
    if (!objc_getClass("hello120hzPreRootListController") &&
        !objc_getClass("H120SettingsListController")) {
        return;
    }

    g_prefs_hooked = 1;
    h120_log("[hook] hello120hz classes ready via %s\n", trigger);

    dump_class_info("hello120hzPreRootListController");
    dump_class_info("H120SettingsListController");
    dump_class_info("H120ActivationController");
    dump_class_info("Mode3Controller");
    dump_class_info("H120MorePluginsController");

    int total = 0;
    total += hook_one_class("hello120hzPreRootListController",
                            hook_root_setAct, &orig_root_setAct,
                            hook_root_setFail, &orig_root_setFail,
                            hook_root_spec, &orig_root_spec,
                            hook_root_vwa, &orig_root_vwa);
    total += hook_one_class("H120SettingsListController",
                            hook_set_setAct, &orig_set_setAct,
                            hook_set_setFail, &orig_set_setFail,
                            hook_set_spec, &orig_set_spec,
                            hook_set_vwa, &orig_set_vwa);
    total += hook_one_class("H120ActivationController",
                            hook_act_setAct, &orig_act_setAct,
                            hook_act_setFail, &orig_act_setFail,
                            NULL, NULL, NULL, NULL);
    h120_log("[hook] installed %d method hooks\n", total);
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
        h120_log("[init] 00H120Bypass v1.0.5 loaded in %s\n", pname);
    }

    MSHookFunction((void *)SecKeyVerifySignature, (void *)hook_SecKeyVerifySignature, (void **)&orig_SecKeyVerifySignature);
    MSHookFunction((void *)dispatch_source_set_timer, (void *)hook_dispatch_source_set_timer, (void **)&orig_dispatch_source_set_timer);

    if (is_preferences_proc()) {
        Class nsBundle = objc_getClass("NSBundle");
        if (nsBundle) {
            MSHookMessageEx(nsBundle, sel_registerName("load"), (IMP)hook_bundle_load, (IMP *)&orig_bundle_load);
            MSHookMessageEx(nsBundle, sel_registerName("loadAndReturnError:"), (IMP)hook_bundle_loadErr, (IMP *)&orig_bundle_loadErr);
            MSHookMessageEx(nsBundle, sel_registerName("principalClass"), (IMP)hook_bundle_principal, (IMP *)&orig_bundle_principal);
        }
    }
}
