//! Process-wide app-context callbacks work before a Tauri Activity exists.
use super::*;
use jni::{
    JavaVM,
    objects::{GlobalRef, JObject, JValue},
    sys::{JNI_FALSE, JNI_TRUE, jboolean},
};

struct Bridge {
    vm: JavaVM,
    class: GlobalRef,
    context: GlobalRef,
}

static BRIDGE: OnceLock<Bridge> = OnceLock::new();
static ACTIONS: Mutex<()> = Mutex::new(());

#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_passhkey_plugin_WakeBridge_nativeRegisterBridge(
    env: JNIEnv,
    class: JClass,
    context: JObject,
) -> jboolean {
    if BRIDGE.get().is_some() {
        return JNI_TRUE;
    }
    if class.is_null() || context.is_null() {
        log_mobile("Could not register relay UI bridge: null class or context");
        return JNI_FALSE;
    }
    let init = || -> jni::errors::Result<Bridge> {
        Ok(Bridge {
            vm: env.get_java_vm()?,
            class: env.new_global_ref(class)?,
            context: env.new_global_ref(context)?,
        })
    };
    match init() {
        Ok(bridge) => {
            let _ = BRIDGE.set(bridge);
            JNI_TRUE
        }
        Err(_) => {
            if env.exception_check().unwrap_or(false) {
                let _ = env.exception_clear();
            }
            log_mobile("Could not register relay UI bridge");
            JNI_FALSE
        }
    }
}

fn callback<T>(
    f: impl FnOnce(&mut JNIEnv, &Bridge) -> jni::errors::Result<T>,
) -> anyhow::Result<T> {
    let bridge = BRIDGE.get().context("Android UI bridge unavailable")?;
    let mut env = bridge.vm.attach_current_thread()?;
    let result = env.with_local_frame(4, |env| f(env, bridge));
    if env.exception_check()? {
        env.exception_clear()?;
    }
    Ok(result?)
}

pub(crate) fn ble_running() -> bool {
    callback(|env, bridge| {
        let class: &JClass = bridge.class.as_obj().into();
        env.call_static_method(class, "isBleRunning", "()Z", &[])?
            .z()
    })
    .unwrap_or(false)
}

pub(crate) fn service_command(command: &str, args: &str) -> Result<(), String> {
    let error = callback(|env, bridge| {
        let class: &JClass = bridge.class.as_obj().into();
        let command = env.new_string(command)?;
        let args = env.new_string(args)?;
        let error = env
            .call_static_method(
                class,
                "dispatchServiceCommand",
                "(Landroid/content/Context;Ljava/lang/String;Ljava/lang/String;)Ljava/lang/String;",
                &[
                    JValue::Object(bridge.context.as_obj()),
                    JValue::Object(&command),
                    JValue::Object(&args),
                ],
            )?
            .l()?;
        if error.is_null() {
            return Ok(None);
        }
        Ok(Some(String::from(env.get_string(&JString::from(error))?)))
    })
    .map_err(|e| e.to_string())?;
    match error {
        Some(message) => Err(message),
        None => Ok(()),
    }
}

pub(crate) fn state_dir() -> Result<String, String> {
    let dir = callback(|env, bridge| {
        let class: &JClass = bridge.class.as_obj().into();
        let ret = env
            .call_static_method(
                class,
                "stateDir",
                "(Landroid/content/Context;)Ljava/lang/String;",
                &[JValue::Object(bridge.context.as_obj())],
            )?
            .l()?;
        if ret.is_null() {
            return Ok(None);
        }
        Ok(Some(String::from(env.get_string(&JString::from(ret))?)))
    })
    .map_err(|e| e.to_string())?;
    dir.filter(|s| !s.is_empty())
        .ok_or_else(|| "WakeBridge.stateDir returned empty path".into())
}

pub(crate) fn delete_key(alias: &str) -> bool {
    service_command("deleteKey", &json!({ "alias": alias }).to_string()).is_ok()
}

pub(crate) fn foreground() -> bool {
    callback(|env, bridge| {
        let class: &JClass = bridge.class.as_obj().into();
        env.call_static_method(class, "isRelayForeground", "()Z", &[])?
            .z()
    })
    .unwrap_or(false)
}

/// Only from a blocking import job, without the state or dispatch lock.
pub(crate) fn await_certificate(handle: &str) -> Result<(), String> {
    let approved = callback(|env, bridge| {
        let class: &JClass = bridge.class.as_obj().into();
        let handle = env.new_string(handle)?;
        env.call_static_method(
            class,
            "awaitCertificate",
            "(Landroid/content/Context;Ljava/lang/String;)Z",
            &[
                JValue::Object(bridge.context.as_obj()),
                JValue::Object(&handle),
            ],
        )?
        .z()
    })
    .map_err(|e| e.to_string())?;
    approved
        .then_some(())
        .ok_or_else(|| "Certificate attachment declined or expired".into())
}

pub(crate) fn action(action: serde_json::Value) {
    let _dispatch = ACTIONS.lock().unwrap();
    if callback(|env, bridge| {
        let class: &JClass = bridge.class.as_obj().into();
        let json = env.new_string(action.to_string())?;
        env.call_static_method(
            class,
            "dispatchRelayAction",
            "(Landroid/content/Context;Ljava/lang/String;)V",
            &[
                JValue::Object(bridge.context.as_obj()),
                JValue::Object(&json),
            ],
        )?;
        Ok(())
    })
    .is_err()
    {
        log_mobile("Could not present relay action");
    }
}

// Called with the state lock held. Never acquire state from ACTIONS or
// synchronously call back into Rust from the Android notification bridge.
pub(crate) fn show_approval(view: &PendingApprovalView) {
    action(json!({
        "action": "notify",
        "requestHandle": view.request_handle,
        "title": view.notification_title,
        "body": view.notification_body,
        "expiresAt": view.expires_at,
        "allowQuickApprove": view.allow_quick_approve,
    }));
}
