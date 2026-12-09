//! Only an explicit user choice may initialize Firebase or select a new relay.
//! The FCM challenge can arrive during setup, before a desktop has been paired.
use super::*;
use passhkey_protocol::wake;
use std::sync::LazyLock;

pub(super) const CONFIRMATION_WINDOW_SECS: u64 = 60;

// Serialize changes with refreshes. Do not hold the app state mutex across JNI
// or network I/O: the challenge handler must be able to run concurrently.
static REGISTRATION: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
static REGISTRATION_CANCEL: LazyLock<tokio::sync::watch::Sender<u64>> =
    LazyLock::new(|| tokio::sync::watch::channel(0).0);
// Lock order: `SharedState` -> `PENDING_TOKEN` (never lock `SharedState` inside `PENDING_TOKEN`).
static PENDING_TOKEN: Mutex<Option<(String, String)>> = Mutex::new(None);

fn subscribe_cancel() -> tokio::sync::watch::Receiver<u64> {
    let mut rx = REGISTRATION_CANCEL.subscribe();
    let _ = rx.borrow_and_update();
    rx
}

fn bump_cancel() {
    REGISTRATION_CANCEL.send_modify(|v| *v = v.wrapping_add(1));
}

async fn until_cancelled<T>(
    cancel: &mut tokio::sync::watch::Receiver<u64>,
    fut: impl std::future::Future<Output = anyhow::Result<T>>,
) -> anyhow::Result<T> {
    if cancel.has_changed().unwrap_or(true) {
        anyhow::bail!("relay registration cancelled");
    }
    tokio::select! {
        biased;
        _ = cancel.changed() => anyhow::bail!("relay registration cancelled"),
        res = fut => res,
    }
}

fn clear_matching_pending_token(token: &str) {
    let mut slot = PENDING_TOKEN.lock().unwrap();
    if slot.as_ref().is_some_and(|(_, queued)| queued == token) {
        *slot = None;
    }
}

fn clear_enrolling_if(shared: &SharedState, broker_id: [u8; 32], token_hash: [u8; 32]) {
    let mut s = shared.lock().unwrap();
    if s.persisted
        .remote
        .enrolling
        .as_ref()
        .is_some_and(|e| e.broker.id() == broker_id && e.token_hash == token_hash)
    {
        s.persisted.remote.enrolling = None;
    }
}

fn normalize_relay_url(input: &str) -> anyhow::Result<String> {
    let url = wake::base_url(input.trim())?;
    ensure!(
        url.len() <= MAX_RELAY_URL_BYTES,
        "Relay URL must be {MAX_RELAY_URL_BYTES} bytes or fewer"
    );
    Ok(url)
}

pub(crate) fn registration_in_flight() -> bool {
    REGISTRATION.try_lock().is_err()
}

pub(crate) fn enabled(st: &PersistedMobileState) -> bool {
    st.settings.remote_setup_complete && st.settings.remote_enabled && st.remote.firebase.is_some()
}

pub(super) fn broker(st: &PersistedMobileState) -> anyhow::Result<Broker> {
    ensure!(enabled(st), "Remote relay is disabled");
    Broker::new(&st.settings.wake_url)
}

/// Return the `(broker, token_hash)` only during an active, unexpired
/// enrollment or token-rotation window; never fall back to the steady-state broker.
#[cfg(any(target_os = "android", test))]
pub(super) fn confirmation_target(
    st: &PersistedMobileState,
    now: u64,
) -> Option<(Broker, [u8; 32])> {
    st.remote
        .enrolling
        .as_ref()
        .filter(|e| now < e.expires_at)
        .map(|e| (e.broker.clone(), e.token_hash))
}

pub(super) fn check_selection(st: &PersistedMobileState, client: &Broker) -> anyhow::Result<()> {
    ensure!(
        grants(st, unix_now()).all(|(_, g, _)| g.credentials.broker == client.id()),
        "Unpair relay clients before changing the relay URL"
    );
    ensure!(
        !st.settings.remote_enabled || matches_service(&st.settings, client.id()),
        "Disable the current relay before changing its URL"
    );
    Ok(())
}

async fn token<R: Runtime>(app: AppHandle<R>, config: &AndroidConfig) -> anyhow::Result<String> {
    let options = serde_json::to_value(config)?;
    tauri::async_runtime::spawn_blocking(move || {
        app.state::<PasshkeyNative<R>>()
            .fcm_token(options)
            .map_err(|e| anyhow::anyhow!("FCM unavailable: {e}"))
    })
    .await?
}

async fn disable_native<R: Runtime>(app: AppHandle<R>) -> anyhow::Result<()> {
    tauri::async_runtime::spawn_blocking(move || {
        app.state::<PasshkeyNative<R>>()
            .disable_fcm()
            .map_err(|e| anyhow::anyhow!("Could not disable Firebase messaging: {e}"))
    })
    .await?
}

// Never persist an in-progress enrollment, even if another command saves the
// phone state while we wait for a push. Drop also handles cancellation.
struct Enrollment<'a> {
    shared: &'a SharedState,
    broker_id: [u8; 32],
    token_hash: [u8; 32],
}
impl Drop for Enrollment<'_> {
    fn drop(&mut self) {
        clear_enrolling_if(self.shared, self.broker_id, self.token_hash);
    }
}

async fn enroll<R: Runtime>(
    app: AppHandle<R>,
    shared: &SharedState,
    client: &Broker,
    config: &AndroidConfig,
    cancel: &mut tokio::sync::watch::Receiver<u64>,
) -> anyhow::Result<()> {
    let token = until_cancelled(cancel, token(app, config)).await?;
    clear_matching_pending_token(&token);
    let token_hash = wake::token_hash(&token);
    let broker_id = client.id();
    let (phone, min_epoch, now) = {
        let mut s = shared.lock().unwrap();
        ensure!(
            !cancel.has_changed().unwrap_or(true),
            "relay registration cancelled"
        );
        check_selection(&s.persisted, client)?;
        let now = unix_now();
        s.persisted.remote.enrolling = Some(PendingConfirmation {
            broker: client.clone(),
            token_hash,
            expires_at: now.saturating_add(CONFIRMATION_WINDOW_SECS),
        });
        (s.phone_id.clone(), s.persisted.min_grant_epoch, now)
    };
    let _enrollment = Enrollment {
        shared,
        broker_id,
        token_hash,
    };
    let registration = Registration::new(&phone, broker_id, token, min_epoch, now)?;
    until_cancelled(cancel, async {
        client
            .register(&registration, true)
            .await
            .map_err(anyhow::Error::from)
    })
    .await
}

pub(super) fn commit(
    s: &mut MobileAppState,
    selection: Option<(String, AndroidConfig)>,
) -> anyhow::Result<(MobileSettings, approval::PolicyCancelled)> {
    let cancelled = s
        .commit_policy(|next, _| {
            next.settings.remote_setup_complete = true;
            next.settings.remote_enabled = selection.is_some();
            if let Some((url, config)) = selection {
                next.settings.wake_url = url;
                next.remote.firebase = Some(config);
            } else {
                next.remote.firebase = None;
                next.remote.enrolling = None;
            }
            Ok(())
        })
        .map_err(anyhow::Error::msg)?;
    Ok((s.persisted.settings.clone(), cancelled))
}

/// Editing the address alone must never contact the relay or initialize Firebase.
pub(crate) async fn set_url(shared: &SharedState, input: &str) -> anyhow::Result<MobileSettings> {
    let url = normalize_relay_url(input)?;
    let client = Broker::new(&url)?;
    let guard = REGISTRATION.lock().await;
    let res = (|| {
        let mut s = shared.lock().unwrap();
        check_selection(&s.persisted, &client)?;
        s.commit_policy(|next, _| {
            next.settings.wake_url = url;
            Ok(())
        })
        .map_err(anyhow::Error::msg)?;
        Ok(s.persisted.settings.clone())
    })();
    drop(guard);
    spawn_drain_pending_token(shared);
    res
}

pub(crate) async fn configure<R: Runtime>(
    app: AppHandle<R>,
    shared: SharedState,
    enable: bool,
    wake_url: String,
) -> anyhow::Result<MobileSettings> {
    if !enable {
        // Cancel any in-flight registration and commit disable immediately so
        // callers never block behind a slow broker/FCM wait.
        let (settings, cancelled) = {
            let mut s = shared.lock().unwrap();
            bump_cancel();
            *PENDING_TOKEN.lock().unwrap() = None;
            commit(&mut s, None)?
        };
        #[cfg(target_os = "android")]
        approval::cancel_android_imports(&cancelled.imports);
        approval::dismiss_stale(&app, cancelled.signs);
        let guard = REGISTRATION.lock().await;
        let still_disabled = !shared.lock().unwrap().persisted.settings.remote_enabled;
        let disabled = if still_disabled {
            disable_native(app).await
        } else {
            Ok(())
        };
        drop(guard);
        spawn_drain_pending_token(&shared);
        disabled?;
        return Ok(settings);
    }

    let url = normalize_relay_url(&wake_url)?;
    let client = Broker::new(&url)?;
    let guard = REGISTRATION.lock().await;
    let mut cancel = subscribe_cancel();
    let already_enabled = {
        let s = shared.lock().unwrap();
        check_selection(&s.persisted, &client)
            .map(|()| enabled(&s.persisted).then(|| s.persisted.settings.clone()))
    };
    match already_enabled {
        Ok(Some(settings)) => {
            drop(guard);
            spawn_drain_pending_token(&shared);
            return Ok(settings);
        }
        Ok(None) => {}
        Err(err) => {
            drop(guard);
            spawn_drain_pending_token(&shared);
            return Err(err);
        }
    }
    let config = match until_cancelled(&mut cancel, async {
        client.android_config().await.map_err(anyhow::Error::from)
    })
    .await
    {
        Ok(config) => config,
        Err(err) => {
            drop(guard);
            spawn_drain_pending_token(&shared);
            return Err(err);
        }
    };
    let result = async {
        enroll(app.clone(), &shared, &client, &config, &mut cancel).await?;
        let mut s = shared.lock().unwrap();
        ensure!(
            !cancel.has_changed().unwrap_or(true),
            "relay registration cancelled"
        );
        check_selection(&s.persisted, &client)?;
        commit(&mut s, Some((url, config)))
    }
    .await;
    if result.is_err() {
        let still_disabled = !shared.lock().unwrap().persisted.settings.remote_enabled;
        if still_disabled && disable_native(app.clone()).await.is_err() {
            log_mobile("Failed to stop Firebase after unsuccessful enrollment");
        }
    }
    drop(guard);
    spawn_drain_pending_token(&shared);
    let (settings, cancelled) = result?;
    #[cfg(target_os = "android")]
    approval::cancel_android_imports(&cancelled.imports);
    approval::dismiss_stale(&app, cancelled.signs);
    reset_revocation_backoff();
    flush_revocations(shared);
    Ok(settings)
}

pub(crate) fn refresh<R: Runtime>(app: AppHandle<R>, shared: SharedState) {
    tauri::async_runtime::spawn(async move {
        let guard = REGISTRATION.lock().await;
        let mut cancel = subscribe_cancel();
        let active = {
            let s = shared.lock().unwrap();
            broker(&s.persisted)
                .ok()
                .zip(s.persisted.remote.firebase.clone())
        };
        let Some((client, config)) = active else {
            // Reconcile any incomplete setup after process death without fetching
            // configuration or registering an installation on a BLE-only launch.
            let _ = disable_native(app).await;
            drop(guard);
            spawn_drain_pending_token(&shared);
            return;
        };
        let mut refreshed = false;
        if let Ok(token) = until_cancelled(&mut cancel, token(app, &config)).await {
            if register_current(&shared, &client, token, &mut cancel)
                .await
                .is_ok()
            {
                refreshed = true;
            } else {
                log_mobile("Failed to refresh wake registration");
            }
        }
        drop(guard);
        spawn_drain_pending_token(&shared);
        if refreshed {
            reset_revocation_backoff();
            flush_revocations(shared);
        }
    });
}

async fn register_current(
    shared: &SharedState,
    client: &Broker,
    token: String,
    cancel: &mut tokio::sync::watch::Receiver<u64>,
) -> anyhow::Result<()> {
    clear_matching_pending_token(&token);
    let token_hash = wake::token_hash(&token);
    let broker_id = client.id();
    let (phone, min_epoch, now) = {
        let mut s = shared.lock().unwrap();
        ensure!(
            !cancel.has_changed().unwrap_or(true),
            "relay registration cancelled"
        );
        ensure!(
            enabled(&s.persisted) && matches_service(&s.persisted.settings, broker_id),
            "Remote relay is disabled"
        );
        let now = unix_now();
        s.persisted.remote.enrolling = Some(PendingConfirmation {
            broker: client.clone(),
            token_hash,
            expires_at: now.saturating_add(CONFIRMATION_WINDOW_SECS),
        });
        (s.phone_id.clone(), s.persisted.min_grant_epoch, now)
    };
    let registration = Registration::new(&phone, broker_id, token, min_epoch, now)?;
    let res = until_cancelled(cancel, async {
        client
            .register(&registration, false)
            .await
            .map_err(anyhow::Error::from)
    })
    .await;
    if res.is_err() {
        clear_enrolling_if(shared, broker_id, token_hash);
    }
    res
}

async fn drain_pending_token(shared: &SharedState) -> anyhow::Result<()> {
    let mut last_err = None;
    loop {
        if PENDING_TOKEN.lock().unwrap().is_none() {
            break;
        }
        let Ok(guard) = REGISTRATION.try_lock() else {
            // The current holder drains `PENDING_TOKEN` once it drops `REGISTRATION`.
            return Ok(());
        };
        loop {
            let next = PENDING_TOKEN.lock().unwrap().take();
            let Some((app_id, token)) = next else {
                break;
            };
            let mut cancel = subscribe_cancel();
            let client = {
                let s = shared.lock().unwrap();
                if !s
                    .persisted
                    .remote
                    .firebase
                    .as_ref()
                    .is_some_and(|c| c.app_id == app_id)
                {
                    continue;
                }
                match broker(&s.persisted) {
                    Ok(client) => client,
                    Err(err) => {
                        last_err = Some(err);
                        continue;
                    }
                }
            };
            if let Err(err) = register_current(shared, &client, token, &mut cancel).await {
                last_err = Some(err);
            } else {
                last_err = None;
            }
        }
        drop(guard);
        if PENDING_TOKEN.lock().unwrap().is_none() {
            break;
        }
    }
    match last_err {
        Some(err) => Err(err),
        None => Ok(()),
    }
}

fn spawn_drain_pending_token(shared: &SharedState) {
    if PENDING_TOKEN.lock().unwrap().is_none() {
        return;
    }
    let shared = shared.clone();
    tauri::async_runtime::spawn(async move {
        if drain_pending_token(&shared).await.is_err() {
            log_mobile("FCM registration refresh failed");
        }
    });
}

#[cfg(target_os = "android")]
pub(super) async fn rotate_token(
    shared: &SharedState,
    app_id: String,
    token: String,
) -> anyhow::Result<()> {
    // Coalesce to the latest token instead of dropping rotations on lock
    // contention; an in-flight `getFcmToken` clears its own token when matched.
    *PENDING_TOKEN.lock().unwrap() = Some((app_id, token));
    drain_pending_token(shared).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn editing_url_is_local_and_keeps_relay_disabled() -> anyhow::Result<()> {
        let dir = std::env::temp_dir().join(format!(
            "passhkey-url-{}",
            hex::encode(random_bytes::<8>()?)
        ));
        let path = default_mobile_state_path(&dir);
        let mut state = MobileAppState::load_or_create(path.clone())?;
        commit(&mut state, None)?;
        let shared = Arc::new(Mutex::new(state));
        let saved = set_url(&shared, " https://Relay.Example:443/custom/ ").await?;
        assert_eq!(saved.wake_url, "https://relay.example/custom");
        assert!(saved.remote_setup_complete && !saved.remote_enabled);
        assert!(set_url(&shared, "http://bad.example").await.is_err());
        let too_long = format!("https://relay.example/{}", "a".repeat(MAX_RELAY_URL_BYTES));
        assert!(set_url(&shared, &too_long).await.is_err());
        let loaded = MobileAppState::load_or_create(path)?;
        assert_eq!(loaded.persisted.settings.wake_url, saved.wake_url);
        assert!(loaded.persisted.remote.firebase.is_none());
        commit(
            &mut shared.lock().unwrap(),
            Some((saved.wake_url, crate::remote::tests::config())),
        )?;
        assert!(set_url(&shared, wake::DEFAULT_WAKE_URL).await.is_err());
        std::fs::remove_dir_all(dir)?;
        Ok(())
    }

    #[test]
    fn first_launch_and_pending_enrollment_are_not_authorization() -> anyhow::Result<()> {
        let dir = std::env::temp_dir().join(format!(
            "passhkey-onboard-{}",
            hex::encode(random_bytes::<8>()?)
        ));
        let path = default_mobile_state_path(&dir);
        let load = || MobileAppState::load_or_create(path.clone());
        let mut s = load()?;
        assert!(!s.persisted.settings.remote_setup_complete);
        assert!(!s.persisted.settings.ble_server_enabled);
        assert_eq!(s.persisted.settings.wake_url, wake::DEFAULT_WAKE_URL);
        let now = unix_now();
        assert!(!enabled(&s.persisted));
        assert!(confirmation_target(&s.persisted, now).is_none());

        // Only registration confirmations can reach the chosen endpoint during
        // an active window, and that permission does not survive expiry or restart.
        let url = wake::base_url("https://Relay.Example:443/custom/api/")?;
        let client = Broker::new(&url)?;
        let th = wake::token_hash("fcm-token");
        s.persisted.remote.enrolling = Some(PendingConfirmation {
            broker: client.clone(),
            token_hash: th,
            expires_at: now + CONFIRMATION_WINDOW_SECS,
        });
        let (target, target_hash) = confirmation_target(&s.persisted, now).unwrap();
        assert_eq!(target.id(), client.id());
        assert_eq!(target_hash, th);
        assert!(confirmation_target(&s.persisted, now + CONFIRMATION_WINDOW_SECS).is_none());
        assert!(broker(&s.persisted).is_err());
        s.save().map_err(anyhow::Error::msg)?;
        let mut s = load()?;
        assert!(confirmation_target(&s.persisted, now).is_none());
        assert!(!s.persisted.settings.remote_setup_complete);

        let (off, _) = commit(&mut s, None)?;
        assert!(off.remote_setup_complete && !off.remote_enabled);
        let mut s = load()?;
        assert!(s.persisted.settings.remote_setup_complete);
        assert!(broker(&s.persisted).is_err());

        let config = crate::remote::tests::config();
        commit(&mut s, Some((url.clone(), config.clone())))?;
        let mut s = load()?;
        assert!(s.persisted.remote.firebase.as_ref() == Some(&config));
        assert_eq!(broker(&s.persisted)?.id(), client.id());
        // Steady-state enabled relay must NOT answer unsolicited challenges.
        assert!(confirmation_target(&s.persisted, now).is_none());
        assert!(check_selection(&s.persisted, &Broker::new(wake::DEFAULT_WAKE_URL)?).is_err());
        let settings = serde_json::to_value(&s.persisted.settings)?;
        assert_eq!(settings["wakeUrl"], "https://relay.example/custom/api");
        assert_eq!(settings["remoteSetupComplete"], true);
        assert!(!settings.to_string().contains(&config.api_key));

        commit(&mut s, None)?;
        let s = load()?;
        assert!(confirmation_target(&s.persisted, now).is_none());
        assert!(s.persisted.remote.firebase.is_none());
        assert_eq!(s.persisted.settings.wake_url, url);
        std::fs::remove_dir_all(dir)?;
        Ok(())
    }
}
