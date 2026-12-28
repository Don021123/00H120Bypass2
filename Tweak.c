#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdarg.h>
#include <string.h>
#include <dlfcn.h>
#include <dispatch/dispatch.h>
#include <mach-o/dyld.h>
#include <objc/runtime.h>
#include <substrate.h>

#if defined(__arm64e__) && __has_include(<ptrauth.h>)
#include <ptrauth.h>
#endif

typedef void (*set_bool_fn)(id, SEL, BOOL);
typedef id (*cdu_fn)(id, SEL, BOOL, BOOL);
typedef BOOL (*bundle_load_fn)(id, SEL);
typedef BOOL (*bundle_load_err_fn)(id, SEL, id *);
typedef Class (*bundle_principal_fn)(id, SEL);

extern unsigned char SecKeyVerifySignature(void *key, const void *algorithm, const void *signedData, const void *signature, void **error);

typedef struct {
    uintptr_t tbl_va;
    uintptr_t t0_va;
    uintptr_t t1_va;
    int keep_idx; // 0: tbl[1]=tbl[0], 1: tbl[0]=tbl[1]
} gate_patch_t;

// 0hello120hz.dylib (v3.3.12) 全库 34 处门控跳转表（__DATA,__data，addrDiv=0）
static const gate_patch_t k_h120_3312_gates[] = {
    // init_0 (0xe7ec & 0x25410) 入口完整性门控
    { 0x289f78, 0x00f2cc, 0x00f1a8, 1 }, // 0xe7ec SHA256 gate (0xf350)
    { 0x28d218, 0x026a90, 0x026d54, 0 }, // 0x25410 post-init gate

    // 0x2c5a4 空凭证前置拦截
    { 0x28de08, 0x02ddbc, 0x02d968, 1 }, // post-0x2f198
    { 0x28de18, 0x02da0c, 0x02ddb4, 0 }, // post-0x345a4

    // 第一级 SHA256/完整性门控
    { 0x28de78, 0x02dcec, 0x02dda8, 0 }, // 0x2c5a4 integrity gate
    { 0x297328, 0x092000, 0x092038, 1 }, // 0x8f950 SHA256 gate
    { 0x297448, 0x096b0c, 0x096b1c, 1 }, // 0x926d8 SHA256 gate
    { 0x297558, 0x09b1d0, 0x09b208, 1 }, // 0x97884 SHA256 gate

    // 后台定时器 SHA256 回调放行
    { 0x29aa58, 0x0b1f60, 0x0b1f94, 1 }, // 0xb1e84 timer SHA callback
    { 0x2a3198, 0x0ecfac, 0x0ecfe0, 1 }, // 0xeced0 timer SHA callback

    // 第二级授权门控（主初始化 + 3 个 Hook 安装器 + helper）
    { 0x28de88, 0x02ddb4, 0x02dd70, 1 }, // 0x2c5a4 main init -> install hooks
    { 0x297338, 0x092318, 0x09207c, 1 }, // 0x8f950 MSHookMessageEx installer
    { 0x297458, 0x096e80, 0x096b58, 1 }, // 0x926d8 MSHookFunction/notify installer
    { 0x297528, 0x097858, 0x0977e0, 1 }, // 0x96ef8 helper gate
    { 0x297568, 0x09b244, 0x09b264, 1 }, // 0x97884 dlopen/MSHookFunction installer

    // 8 处刷新率回调门控
    { 0x29dae8, 0x0c6400, 0x0c6404, 1 }, // 0xc6288
    { 0x29db08, 0x0c65f4, 0x0c65f8, 1 }, // 0xc6480
    { 0x29db28, 0x0c67f4, 0x0c67f8, 1 }, // 0xc6670
    { 0x29db48, 0x0c69ec, 0x0c69f0, 1 }, // 0xc6878
    { 0x29db68, 0x0c6bc0, 0x0c6bec, 1 }, // 0xc6a68
    { 0x29db88, 0x0c6d90, 0x0c6d94, 1 }, // 0xc6c18
    { 0x29dba8, 0x0c6f80, 0x0c6f84, 1 }, // 0xc6e0c
    { 0x29dbc8, 0x0c714c, 0x0c7178, 1 }, // 0xc6ff4

    // 5 处扩展门控
    { 0x2a6228, 0x101880, 0x101838, 1 }, // 0x101504 gate 1
    { 0x2a6248, 0x101944, 0x1018f8, 1 }, // 0x101504 gate 2
    { 0x2a6278, 0x1021d8, 0x101edc, 1 }, // 0x1019cc
    { 0x2a62f8, 0x10254c, 0x102580, 1 }, // 0x1022d4
    { 0x2a6338, 0x102918, 0x102934, 1 }, // 0x1026cc

    // 3.3.12 新增 6 处门控（0x1211ac..0x1227f8）
    { 0x2aa928, 0x121598, 0x121494, 1 }, // 0x1211ac
    { 0x2aa9a8, 0x1218e4, 0x121870, 1 }, // 0x1215cc
    { 0x2aaa48, 0x122548, 0x122560, 1 }, // 0x121c5c SHA
    { 0x2aaa58, 0x122750, 0x12266c, 1 }, // 0x121c5c GATE
    { 0x2aaab8, 0x124118, 0x124134, 1 }, // 0x1227f8 SHA
    { 0x2aaac8, 0x124170, 0x124450, 1 }, // 0x1227f8 GATE
};

// 0HelloCPU.dylib 核心 5 处门控跳转表（__DATA,__data，addrDiv=0）
static const gate_patch_t k_hcpu_gates[] = {
    { 0x20cbd0, 0x03d95c, 0x03d9b0, 1 }, // 0x3b7cc init_0 -> install all thermalmonitord/Prefs hooks
    { 0x238b88, 0x0850b4, 0x085104, 1 }, // 0x82f80 SHA256 integrity gate
    { 0x23bdc8, 0x09ae58, 0x09ae64, 1 }, // 0x9ad14 SHA256 gate
    { 0x23bde8, 0x09aec4, 0x09aecc, 1 }, // 0x9ad14 skip periodic license recheck
    { 0x24c408, 0x138558, 0x138594, 1 }, // 0x138194 skip notification license recheck
};

static int g_h120_patched = 0;
static int g_hcpu_patched = 0;
static int g_prefs_hooked = 0;

static int is_preferences_proc(void) {
    const char *p = getprogname();
    return (p && strcmp(p, "Preferences") == 0);
}

static int is_log_proc(void) {
    const char *p = getprogname();
    if (!p) return 0;
    return (strcmp(p, "SpringBoard") == 0 ||
            strcmp(p, "Preferences") == 0 ||
            strcmp(p, "thermalmonitord") == 0 ||
            strcmp(p, "backboardd") == 0);
}

static void h120_log(const char *fmt, ...) {
    if (!is_log_proc()) return;
    FILE *fp = fopen("/var/mobile/Documents/h120_debug.log", "a");
    if (!fp) fp = fopen("/tmp/h120_debug.log", "a");
    if (!fp) return;
    va_list ap;
    va_start(ap, fmt);
    vfprintf(fp, fmt, ap);
    va_end(ap);
    fflush(fp);
    fclose(fp);
}

static uintptr_t strip_code_ptr(uintptr_t ptr) {
#if defined(__arm64e__) && __has_include(<ptrauth.h>)
    return (uintptr_t)ptrauth_strip((void *)ptr, ptrauth_key_function_pointer);
#else
    return ptr;
#endif
}

static int is_target_caller(void *ret) {
#if defined(__arm64e__) && __has_include(<ptrauth.h>)
    ret = ptrauth_strip(ret, ptrauth_key_return_address);
#endif
    Dl_info info;
    if (!dladdr(ret, &info) || !info.dli_fname) return 0;
    return (strstr(info.dli_fname, "hello120hz") != NULL ||
            strstr(info.dli_fname, "HelloCPU") != NULL ||
            strstr(info.dli_fname, "holdcpu") != NULL);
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

static size_t apply_gates(uintptr_t slide, const gate_patch_t *gates, size_t total) {
    size_t ok = 0;
    for (size_t i = 0; i < total; i++) {
        uintptr_t *tbl = (uintptr_t *)(slide + gates[i].tbl_va);
        uintptr_t s0 = strip_code_ptr(tbl[0]);
        uintptr_t s1 = strip_code_ptr(tbl[1]);
        uintptr_t want = slide + (gates[i].keep_idx ? gates[i].t1_va : gates[i].t0_va);

        if (s0 == slide + gates[i].t0_va && s1 == slide + gates[i].t1_va) {
            if (gates[i].keep_idx) tbl[0] = tbl[1];
            else tbl[1] = tbl[0];
            ok++;
        } else if (s0 == want && s1 == want) {
            ok++;
        } else if (i == 0) {
            h120_log("[miss] proc=%s tbl=0x%lx raw=(0x%lx,0x%lx) off=(0x%lx,0x%lx) want=(0x%lx,0x%lx)\n",
                     getprogname() ? getprogname() : "?",
                     (unsigned long)gates[i].tbl_va,
                     (unsigned long)tbl[0], (unsigned long)tbl[1],
                     (unsigned long)(s0 - slide), (unsigned long)(s1 - slide),
                     (unsigned long)gates[i].t0_va, (unsigned long)gates[i].t1_va);
        }
    }
    return ok;
}

static void on_image_added(const struct mach_header *mh, intptr_t vmaddr_slide) {
    if (!mh) return;
    Dl_info info;
    if (!dladdr(mh, &info) || !info.dli_fname) return;

    uintptr_t slide = (uintptr_t)vmaddr_slide;

    if (!g_h120_patched && strstr(info.dli_fname, "0hello120hz.dylib")) {
        g_h120_patched = 1;
        size_t total = sizeof(k_h120_3312_gates) / sizeof(k_h120_3312_gates[0]);
        size_t ok = apply_gates(slide, k_h120_3312_gates, total);
        h120_log("[patch-120hz] v1.2.0 proc=%s patched=%zu/%zu\n",
                 getprogname() ? getprogname() : "?", ok, total);
    } else if (!g_hcpu_patched && strstr(info.dli_fname, "0HelloCPU.dylib")) {
        g_hcpu_patched = 1;
        size_t total = sizeof(k_hcpu_gates) / sizeof(k_hcpu_gates[0]);
        size_t ok = apply_gates(slide, k_hcpu_gates, total);
        h120_log("[patch-cpu] v1.2.0 proc=%s patched=%zu/%zu\n",
                 getprogname() ? getprogname() : "?", ok, total);
    }
}

static unsigned char (*orig_SecKeyVerifySignature)(void *key, const void *algorithm, const void *signedData, const void *signature, void **error);
static unsigned char hook_SecKeyVerifySignature(void *key, const void *algorithm, const void *signedData, const void *signature, void **error) {
    if (is_target_caller(__builtin_return_address(0))) {
        if (error) *error = NULL;
        return 1;
    }
    return orig_SecKeyVerifySignature(key, algorithm, signedData, signature, error);
}

static void (*orig_dispatch_source_set_timer)(dispatch_source_t source, dispatch_time_t start, uint64_t interval, uint64_t leeway);
static void hook_dispatch_source_set_timer(dispatch_source_t source, dispatch_time_t start, uint64_t interval, uint64_t leeway) {
    if ((interval == 180000000000ULL && leeway == 250000000ULL) ||
        (interval >= 60000000000ULL && is_target_caller(__builtin_return_address(0)))) {
        orig_dispatch_source_set_timer(source, DISPATCH_TIME_FOREVER, DISPATCH_TIME_FOREVER, leeway);
        return;
    }
    orig_dispatch_source_set_timer(source, start, interval, leeway);
}

// Hello 120Hz 设置页解锁
static BOOL hook_ret_yes(id self, SEL _cmd) { return 1; }
static BOOL hook_ret_no(id self, SEL _cmd) { return 0; }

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

static void try_hook_prefs(void) {
    if (g_prefs_hooked || !is_preferences_proc()) return;
    Class rootCls = objc_getClass("hello120hzPreRootListController");
    if (!rootCls) return;

    g_prefs_hooked = 1;
    if (has_own_method(rootCls, sel_registerName("YWBYWW")))
        MSHookMessageEx(rootCls, sel_registerName("YWBYWW"), (IMP)hook_ret_yes, NULL);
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
}

static bundle_load_fn orig_bundle_load = NULL;
static bundle_load_err_fn orig_bundle_loadErr = NULL;
static bundle_principal_fn orig_bundle_principal = NULL;

static BOOL hook_bundle_load(id self, SEL _cmd) {
    BOOL ok = orig_bundle_load ? orig_bundle_load(self, _cmd) : 0;
    if (ok && !g_prefs_hooked) try_hook_prefs();
    return ok;
}

static BOOL hook_bundle_loadErr(id self, SEL _cmd, id *err) {
    BOOL ok = orig_bundle_loadErr ? orig_bundle_loadErr(self, _cmd, err) : 0;
    if (ok && !g_prefs_hooked) try_hook_prefs();
    return ok;
}

static Class hook_bundle_principal(id self, SEL _cmd) {
    Class cls = orig_bundle_principal ? orig_bundle_principal(self, _cmd) : NULL;
    if (!g_prefs_hooked) try_hook_prefs();
    return cls;
}

__attribute__((constructor))
static void h120_bypass_init(void) {
    _dyld_register_func_for_add_image(on_image_added);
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
