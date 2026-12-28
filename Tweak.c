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
extern uint32_t notify_register_dispatch(const char *name, int *out_token, dispatch_queue_t queue, void *handler);

typedef struct {
    uintptr_t tbl_va;
    uintptr_t t0_va;
    uintptr_t t1_va;
    int keep_idx; // 0: tbl[1]=tbl[0], 1: tbl[0]=tbl[1]
} h120_gate_t;

// 0hello120hz.dylib 全库 26 处门控跳转表（2 处 init_0 + 2 处空凭证拦截 + 4 处第一级自检 + 18 处授权门控）
static const h120_gate_t k_gates[] = {
    // init_0 (0xb6c0) 入口完整性门控
    { 0x255db0, 0x00d87c, 0x00d384, 1 }, // 0xb6c0 SHA256 gate (0xd990: [0]=exit, [1]=continue)
    { 0x255dd0, 0x00d5b8, 0x00d86c, 0 }, // 0xb6c0 post-0x1806a8 gate (0x235c0: [0]=continue, [1]=exit)

    // 0x28688 空凭证前置拦截（检查 plist 中 upLicense/license 是否存在及长度）
    { 0x259a60, 0x029fb8, 0x029b04, 1 }, // 0x28688 post-0x2b5f8 gate ([0]=exit, [1]=continue)
    { 0x259a90, 0x029bd8, 0x029fb8, 0 }, // 0x28688 post-0x3049c gate ([0]=continue, [1]=exit)

    // 第一级 SHA256/完整性门控
    { 0x259af0, 0x029e8c, 0x029f48, 0 }, // 0x28688 integrity gate ([0]=continue, [1]=fail)
    { 0x262e80, 0x08f0d0, 0x08f108, 1 }, // 0x8c9c4 integrity gate ([0]=fail, [1]=continue)
    { 0x262fa0, 0x093af8, 0x093b08, 1 }, // 0x8f7a0 integrity gate ([0]=fail, [1]=continue)
    { 0x2630b0, 0x097e44, 0x097e7c, 1 }, // 0x947a8 integrity gate ([0]=fail, [1]=continue)

    // 第二级授权门控
    { 0x259b00, 0x029fb0, 0x029f10, 1 }, // 0x28688 main init -> install hooks
    { 0x262e90, 0x08f3e8, 0x08f14c, 1 }, // 0x8c9c4 MSHookMessageEx installer
    { 0x262fb0, 0x093e6c, 0x093b44, 1 }, // 0x8f7a0 MSHookFunction/notify installer
    { 0x263080, 0x09477c, 0x094704, 1 }, // 0x93ef0 helper gate
    { 0x2630c0, 0x097eb8, 0x097ed8, 1 }, // 0x947a8 dlopen/MSHookFunction installer
    { 0x269640, 0x0c3500, 0x0c3504, 1 }, // 0xc3388 FPS hook 1
    { 0x269660, 0x0c36f4, 0x0c36f8, 1 }, // 0xc3580 FPS hook 2
    { 0x269680, 0x0c38f4, 0x0c38f8, 1 }, // 0xc3770 FPS hook 3
    { 0x2696a0, 0x0c3aec, 0x0c3af0, 1 }, // 0xc3978 FPS hook 4
    { 0x2696c0, 0x0c3cc0, 0x0c3cec, 1 }, // 0xc3b68 FPS hook 5
    { 0x2696e0, 0x0c3e90, 0x0c3e94, 1 }, // 0xc3d18 FPS hook 6
    { 0x269700, 0x0c407c, 0x0c4080, 1 }, // 0xc3f08 FPS hook 7
    { 0x269720, 0x0c4254, 0x0c4280, 1 }, // 0xc40fc FPS hook 8
    { 0x271ed0, 0x1007a0, 0x100758, 1 }, // 0x100418 gate 1
    { 0x271ef0, 0x100864, 0x100818, 1 }, // 0x100418 gate 2
    { 0x271f20, 0x1010dc, 0x100dfc, 1 }, // 0x1008ec gate
    { 0x271fa0, 0x101450, 0x101484, 1 }, // 0x1011d8 gate
    { 0x271fe0, 0x10181c, 0x101838, 1 }, // 0x1015d0 gate
};

static int g_engine_patched = 0;
static int g_prefs_hooked = 0;
static __thread int g_in_mshook = 0;

static void (*orig_MSHookMessageEx)(Class _class, SEL message, IMP hook, IMP *old) = NULL;
static void (*orig_MSHookFunction)(void *symbol, void *replace, void **result) = NULL;
static uint32_t (*orig_notify_register_dispatch)(const char *name, int *out_token, dispatch_queue_t queue, void *handler) = NULL;

static int is_preferences_proc(void) {
    const char *p = getprogname();
    return (p && strcmp(p, "Preferences") == 0);
}

static int is_log_proc(void) {
    const char *p = getprogname();
    if (!p) return 0;
    return (strcmp(p, "SpringBoard") == 0 ||
            strcmp(p, "Preferences") == 0 ||
            strcmp(p, "backboardd") == 0 ||
            strcmp(p, "replayd") == 0 ||
            strcmp(p, "NewTerm") == 0);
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

static int is_hello120_caller(void *ret) {
#if defined(__arm64e__) && __has_include(<ptrauth.h>)
    ret = ptrauth_strip(ret, ptrauth_key_return_address);
#endif
    Dl_info info;
    return (dladdr(ret, &info) && info.dli_fname && strstr(info.dli_fname, "hello120hz") != NULL);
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

static void log_state_cb(void *ctx) {
    uintptr_t slide = (uintptr_t)ctx;
    uint8_t en = *(volatile uint8_t *)(slide + 0x2a7598);
    float minf = *(volatile float *)(slide + 0x2a759c);
    float r0 = *(volatile float *)(slide + 0x2a75a0);
    float r1 = *(volatile float *)(slide + 0x2a75a4);
    float r2 = *(volatile float *)(slide + 0x2a75a8);
    uint32_t f0 = *(volatile uint32_t *)(slide + 0x2215f0);
    uint32_t f4 = *(volatile uint32_t *)(slide + 0x2215f4);
    uint32_t f8 = *(volatile uint32_t *)(slide + 0x2215f8);
    uint32_t fc = *(volatile uint32_t *)(slide + 0x2215fc);
    uint32_t f10 = *(volatile uint32_t *)(slide + 0x221600);
    h120_log("[state] proc=%s en=%u min=%.1f range=(%.1f,%.1f,%.1f) flags=(%x,%x,%x,%x,%x)\n",
             getprogname() ? getprogname() : "?",
             (unsigned)en, minf, r0, r1, r2, f0, f4, f8, fc, f10);
}

// 1. 0hello120hz.dylib 映射完成、构造函数运行前，覆写全部 26 张 __DATA 门控跳转表
static void on_image_added(const struct mach_header *mh, intptr_t vmaddr_slide) {
    if (g_engine_patched || !mh) return;
    Dl_info info;
    if (!dladdr(mh, &info) || !info.dli_fname) return;
    if (!strstr(info.dli_fname, "0hello120hz.dylib")) return;

    g_engine_patched = 1;
    uintptr_t slide = (uintptr_t)vmaddr_slide;
    size_t total = sizeof(k_gates) / sizeof(k_gates[0]);
    size_t ok = 0;

    for (size_t i = 0; i < total; i++) {
        uintptr_t *tbl = (uintptr_t *)(slide + k_gates[i].tbl_va);
        uintptr_t s0 = strip_code_ptr(tbl[0]);
        uintptr_t s1 = strip_code_ptr(tbl[1]);
        uintptr_t want = slide + (k_gates[i].keep_idx ? k_gates[i].t1_va : k_gates[i].t0_va);

        if (s0 == slide + k_gates[i].t0_va && s1 == slide + k_gates[i].t1_va) {
            if (k_gates[i].keep_idx) tbl[0] = tbl[1];
            else tbl[1] = tbl[0];
            ok++;
        } else if (s0 == want && s1 == want) {
            ok++;
        }
    }

    h120_log("[patch] v1.0.13 proc=%s patched=%zu/%zu slide=0x%lx\n",
             getprogname() ? getprogname() : "?", ok, total, (unsigned long)slide);

    if (is_log_proc()) {
        dispatch_after_f(dispatch_time(DISPATCH_TIME_NOW, 3LL * NSEC_PER_SEC),
                         dispatch_get_global_queue(0, 0),
                         (void *)slide,
                         log_state_cb);
    }
}

// 2. 放行完整性 ECDSA 验签
static unsigned char (*orig_SecKeyVerifySignature)(void *key, const void *algorithm, const void *signedData, const void *signature, void **error);
static unsigned char hook_SecKeyVerifySignature(void *key, const void *algorithm, const void *signedData, const void *signature, void **error) {
    if (is_hello120_caller(__builtin_return_address(0))) {
        if (error) *error = NULL;
        h120_log("[verify] proc=%s -> forced TRUE\n", getprogname() ? getprogname() : "?");
        return 1;
    }
    return orig_SecKeyVerifySignature(key, algorithm, signedData, signature, error);
}

// 3. 屏蔽 0hello120hz 的 3 分钟后台自检/回查定时器
static void (*orig_dispatch_source_set_timer)(dispatch_source_t source, dispatch_time_t start, uint64_t interval, uint64_t leeway);
static void hook_dispatch_source_set_timer(dispatch_source_t source, dispatch_time_t start, uint64_t interval, uint64_t leeway) {
    if ((interval == 180000000000ULL && leeway == 250000000ULL) ||
        (interval == 180000000000ULL && is_hello120_caller(__builtin_return_address(0)))) {
        orig_dispatch_source_set_timer(source, DISPATCH_TIME_FOREVER, DISPATCH_TIME_FOREVER, leeway);
        return;
    }
    orig_dispatch_source_set_timer(source, start, interval, leeway);
}

// 4. 透传观测入口通知注册与 MSHook 调用
static uint32_t hook_notify_register_dispatch(const char *name, int *out_token, dispatch_queue_t queue, void *handler) {
    if (is_log_proc() && is_hello120_caller(__builtin_return_address(0))) {
        h120_log("[notify] proc=%s name=%s\n",
                 getprogname() ? getprogname() : "?",
                 name ? name : "(null)");
    }
    return orig_notify_register_dispatch(name, out_token, queue, handler);
}

static void hook_MSHookMessageEx(Class _class, SEL message, IMP hook, IMP *old) {
    if (!g_in_mshook && is_log_proc()) {
        g_in_mshook = 1;
        if (is_hello120_caller(__builtin_return_address(0))) {
            h120_log("[mshook_msg] proc=%s cls=%s sel=%s\n",
                     getprogname() ? getprogname() : "?",
                     _class ? class_getName(_class) : "(null)",
                     message ? sel_getName(message) : "(null)");
        }
        g_in_mshook = 0;
    }
    orig_MSHookMessageEx(_class, message, hook, old);
}

static void hook_MSHookFunction(void *symbol, void *replace, void **result) {
    if (!g_in_mshook && is_log_proc()) {
        g_in_mshook = 1;
        if (is_hello120_caller(__builtin_return_address(0))) {
            Dl_info si;
            const char *sn = (dladdr(symbol, &si) && si.dli_sname) ? si.dli_sname : "(anon)";
            h120_log("[mshook_fn] proc=%s sym=%s (%p)\n",
                     getprogname() ? getprogname() : "?", sn, symbol);
        }
        g_in_mshook = 0;
    }
    orig_MSHookFunction(symbol, replace, result);
}

// 5. 设置界面解锁（仅在 Preferences 进程启用）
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
    void (*hookMsg)(Class, SEL, IMP, IMP *) = orig_MSHookMessageEx ? orig_MSHookMessageEx : MSHookMessageEx;

    if (has_own_method(rootCls, sel_registerName("YWBYWW")))
        hookMsg(rootCls, sel_registerName("YWBYWW"), (IMP)hook_ret_yes, NULL);
    if (has_own_method(rootCls, sel_registerName("CDUIUZ:failed:")))
        hookMsg(rootCls, sel_registerName("CDUIUZ:failed:"), (IMP)hook_root_CDUIUZ, (IMP *)&orig_root_CDUIUZ);
    if (has_own_method(rootCls, sel_registerName("revalidationFailed")))
        hookMsg(rootCls, sel_registerName("revalidationFailed"), (IMP)hook_ret_no, NULL);
    if (has_own_method(rootCls, sel_registerName("setRevalidationFailed:")))
        hookMsg(rootCls, sel_registerName("setRevalidationFailed:"), (IMP)hook_root_setFail, (IMP *)&orig_root_setFail);

    Class actCls = objc_getClass("H120ActivationController");
    if (actCls) {
        if (has_own_method(actCls, sel_registerName("activated")))
            hookMsg(actCls, sel_registerName("activated"), (IMP)hook_ret_yes, NULL);
        if (has_own_method(actCls, sel_registerName("setActivated:")))
            hookMsg(actCls, sel_registerName("setActivated:"), (IMP)hook_act_setAct, (IMP *)&orig_act_setAct);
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

    if (is_log_proc()) {
        MSHookFunction((void *)notify_register_dispatch, (void *)hook_notify_register_dispatch, (void **)&orig_notify_register_dispatch);
        MSHookFunction((void *)MSHookMessageEx, (void *)hook_MSHookMessageEx, (void **)&orig_MSHookMessageEx);
        MSHookFunction((void *)MSHookFunction, (void *)hook_MSHookFunction, (void **)&orig_MSHookFunction);
    }
}
